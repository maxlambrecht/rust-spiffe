#!/usr/bin/env python3
"""Writes seed corpora for the spiffe and spiffe-rustls fuzz targets.

Seeds are built from the checked-in test fixtures; nothing here creates key
material. Corpus directories are not checked in (see .gitignore), so run this
before fuzzing. `make fuzz` does. Output is deterministic: each seed is named by
the SHA-1 of its bytes, as libFuzzer names corpus entries, so rerunning adds no
duplicates.

Usage (from anywhere): python3 spiffe/fuzz/seed_corpus.py
"""

import base64
import hashlib
import json
import struct
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SPIFFE_TESTDATA = REPO / "spiffe" / "tests" / "testdata"
X509_VERIFY = SPIFFE_TESTDATA / "x509_verify"
ISSUER_KU = REPO / "spiffe-rustls" / "tests" / "fixtures" / "issuer_key_usage"


def read(path):
    return path.read_bytes()


def write_corpus(directory, seeds):
    directory.mkdir(parents=True, exist_ok=True)
    for seed in seeds:
        (directory / hashlib.sha1(seed).hexdigest()).write_bytes(seed)
    print(f"{directory.relative_to(REPO)}: {len(seeds)} seeds")


# --- chain_input format (spiffe/fuzz/fuzz_targets/chain_input/mod.rs) ---

FUZZED_AUTHORITIES = 0b001
SELECTORS = (0b000, 0b010, 0b100, 0b110)


def raw_item(der):
    assert len(der) <= 0xFFFF
    return b"\x00" + struct.pack(">H", len(der)) + der


def chain_seed(flags, chain, authorities=None):
    seed = bytes([flags]) + b"".join(raw_item(der) for der in chain)
    if authorities is not None:
        seed += b"\x03" + b"".join(raw_item(der) for der in authorities)
    return seed


def chain_seeds(directory, valid_chains, other_certs, issuer, authority_sets):
    """Valid chains under each selector, every other certificate as a leaf
    above `issuer`, and a valid chain against each fuzzed-authority set."""
    seeds = []
    for chain in valid_chains:
        for selector in SELECTORS:
            seeds.append(chain_seed(selector, [read(directory / f"{c}.der") for c in chain]))
    for cert in other_certs:
        seeds.append(chain_seed(0, [read(directory / f"{cert}.der"), read(directory / f"{issuer}.der")]))
    first = [read(directory / f"{c}.der") for c in valid_chains[0]]
    for authorities in authority_sets:
        seeds.append(
            chain_seed(FUZZED_AUTHORITIES, first, [read(directory / f"{a}.der") for a in authorities])
        )
    return seeds


def verify_chain_seeds():
    names = sorted(p.stem for p in X509_VERIFY.glob("*.der"))
    valid = [
        ["leaf", "intermediate-a"],
        ["leaf-direct"],
        ["leaf-below-a2", "intermediate-a2", "intermediate-a"],
        ["leaf-other", "intermediate-b"],
        ["ec-leaf"],
        ["leaf-below-self-issued", "intermediate-a-self-issued", "intermediate-a"],
    ]
    roots = [[n] for n in names if n.startswith("root-a")] + [["root-a-rekeyed", "root-a"]]
    seeds = chain_seeds(X509_VERIFY, valid, names, "intermediate-a", roots)
    # `leaf.der` with an EKU of serverAuth followed by a non-OID: the clientAuth
    # OID's tag becomes OCTET STRING, keeping the DER valid. The TLS purposes
    # stop at their OID and `Any` reads every element, so they disagree on the
    # EKU. The signature no longer verifies; the fuzzer starts from here.
    eku = bytes.fromhex("3014" "06082b06010505070301" "06082b06010505070302")
    leaf = read(X509_VERIFY / "leaf.der")
    assert leaf.count(eku) == 1
    bad_eku = leaf.replace(eku, eku[:12] + b"\x04" + eku[13:])
    intermediate = read(X509_VERIFY / "intermediate-a.der")
    for selector in SELECTORS:
        seeds.append(chain_seed(selector, [bad_eku, intermediate]))
    return seeds


def rustls_verifier_seeds():
    names = sorted(p.stem for p in ISSUER_KU.glob("*.der"))
    valid = [
        ["leaf", "issuer-good"],
        ["leaf-direct"],
        ["leaf-wrong-domain", "issuer-untrusted"],
        ["leaf", "issuer-cross-good", "upper-good"],
        ["leaf-below-self-issued", "issuer-self-issued", "issuer-good"],
        ["leaf-blocked-name", "issuer-name-constraints"],
    ]
    roots = [[n] for n in names if n.startswith("root") and n != "root-b"]
    seeds = chain_seeds(ISSUER_KU, valid, names, "issuer-good", roots)
    # Every issuer variant under the leaf it can sign.
    for name in names:
        if name.startswith("issuer-"):
            seeds.append(chain_seed(0, [read(ISSUER_KU / "leaf.der"), read(ISSUER_KU / f"{name}.der")]))
    return seeds


# --- protobuf (spiffe/src/proto/workload.proto) ---


def varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def field(number, payload):
    """A length-delimited field (string, bytes or message)."""
    if isinstance(payload, str):
        payload = payload.encode()
    return varint(number << 3 | 2) + varint(len(payload)) + payload


def double_field(number, value):
    return varint(number << 3 | 1) + struct.pack("<d", value)


def map_entry(number, key, value):
    return field(number, field(1, key) + field(2, value))


def x509_svid(spiffe_id, cert, key, bundle, hint=""):
    message = field(1, spiffe_id) + field(2, cert) + field(3, key) + field(4, bundle)
    return message + (field(5, hint) if hint else b"")


def x509_response_seeds():
    svid_dir = SPIFFE_TESTDATA / "svid" / "x509"
    bundle_dir = SPIFFE_TESTDATA / "bundle" / "x509"
    cert, key = read(svid_dir / "1-svid-chain.der"), read(svid_dir / "1-key.der")
    bundle, cert1, cert2 = (read(bundle_dir / n) for n in ("bundle.der", "cert1.der", "cert2.der"))
    svid = x509_svid("spiffe://example.org/service", cert, key, bundle)
    hinted = x509_svid("spiffe://example.org/service", cert, key, bundle, "internal")
    seeds = [
        # X509SVIDResponse: svids = 1, crl = 2, federated_bundles = 3.
        field(1, svid),
        field(1, hinted),
        field(1, svid) + field(1, hinted),
        field(1, svid) + field(2, cert1),
        field(1, svid) + map_entry(3, "other.org", cert1),
        field(1, svid) + map_entry(3, "spiffe://other.org", cert1 + cert2),
        field(1, svid) + map_entry(3, "example.org", cert1),
        field(1, x509_svid("spiffe://example.org/service", cert, key, b"")),
        # X509BundlesResponse: crl = 1, bundles = 2.
        map_entry(2, "example.org", bundle),
        map_entry(2, "spiffe://example.org", bundle) + map_entry(2, "other.org", cert1),
        field(1, cert2) + map_entry(2, "example.org", cert1 + cert2),
    ]
    for path in sorted(svid_dir.glob("*.der")):
        if not path.stem.endswith("key"):
            key_path = svid_dir / f"{path.stem.removesuffix('-svid-chain')}-key.der"
            other_key = read(key_path) if key_path.exists() else key
            seeds.append(field(1, x509_svid("spiffe://example.org/service", read(path), other_key, bundle)))
    return seeds


def jwt_policy():
    return json.loads(read(SPIFFE_TESTDATA / "jwt" / "authority-policy.json"))


def jwks(entries):
    return json.dumps({"keys": [entry["jwk"] for entry in entries]}, sort_keys=True).encode()


def jwt_response_seeds():
    policy = jwt_policy()
    by_name = {entry["name"]: entry for entry in policy}
    token = by_name["ec_ES256"]["token"]
    seeds = []
    # JWTSVIDResponse: svids = 1; JWTSVID: spiffe_id = 1, svid = 2, hint = 3.
    for entry in policy:
        if entry["name"].startswith("control_") or entry["name"] in ("ec_ES256", "ec_ES384", "rsa_2048_RS256"):
            seeds.append(field(1, field(1, "spiffe://example.org/workload") + field(2, entry["token"])))
    seeds.append(
        field(1, field(1, "spiffe://example.org/workload") + field(2, token) + field(3, "internal"))
        + field(1, field(1, "spiffe://example.org/other") + field(2, by_name["control_domain"]["token"]))
    )
    # JWTBundlesResponse: bundles = 1.
    ec = [by_name["ec_ES256"], by_name["ec_ES384"]]
    seeds.append(map_entry(1, "example.org", jwks(ec)))
    seeds.append(map_entry(1, "spiffe://example.org", jwks(ec)) + map_entry(1, "other.org", jwks([by_name["rsa_2048_RS256"]])))
    # ValidateJWTSVIDResponse: spiffe_id = 1, claims = 2 (google.protobuf.Struct).
    # Struct: fields = 1 (map<string, Value>). Value: number = 2, string = 3, list = 6.
    def struct(entries):
        return b"".join(field(1, field(1, k) + field(2, v)) for k, v in entries)

    def string_value(s):
        return field(3, s)

    sub = ("sub", string_value("spiffe://example.org/workload"))
    exp = ("exp", double_field(2, 4294967295.0))
    seeds.append(field(1, "spiffe://example.org/workload") + field(2, struct([sub, ("aud", string_value("receiver")), exp])))
    audiences = field(6, field(1, string_value("receiver")) + field(1, string_value("other")))
    seeds.append(field(1, "spiffe://example.org/workload") + field(2, struct([sub, ("aud", audiences), exp])))
    return seeds


# --- fuzz_jwt_verify: header, claims and JWK, one per line ---


def token_parts(token):
    """The decoded header and claims, or None if there aren't three segments."""
    segments = token.split(".")
    if len(segments) != 3:
        return None
    return [base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)) for s in segments[:2]]


def jwt_verify_seeds():
    vectors = json.loads(read(SPIFFE_TESTDATA / "spiffe-conformance" / "jwt-svid.json"))
    tokens = [(c["input"]["token"], c["input"]["jwt_authorities"]["keys"][0]) for c in vectors["cases"]]
    tokens += [(entry["token"], entry["jwk"]) for entry in jwt_policy()]
    seeds = []
    for token, jwk in tokens:
        parts = token_parts(token)
        if parts is not None:
            seeds.append(b"\n".join(parts + [json.dumps(jwk).encode()]))

    # An empty line stands for the target's valid default.
    sub, aud, exp = '"sub":"spiffe://example.org/workload"', '"aud":["reports"]', '"exp":253402300799'
    now = 1893456000  # NOW_SECS in the target.
    for claims in (
        [sub, '"aud":["billing","reports"]', exp],
        [sub, '"aud":["reports-archive","report"]', exp],
        [sub, aud, f'"exp":{now}'],
        [sub, aud, exp, f'"nbf":{now}'],
        [sub, aud, exp, f'"nbf":{now}.5'],
        [sub, aud, exp, f'"nbf":{now}.000000000'],
        [sub, aud, exp, f'"nbf":{now}.000000001'],
        [sub, aud, exp, '"nbf":1700000000.0000000000'],
        [sub, aud, exp, '"nbf":1700000000.0000000001'],
        [sub, aud, exp, '"nbf":1.893456e9'],
        [sub, aud, exp, '"iss":"a"', '"name":"b"'],
        [sub, sub, aud, exp],
        [sub, aud, exp, exp],
        [sub, aud, exp, '"iss":"a"', '"iss":"a"'],
    ):
        seeds.append(b"\n{" + ",".join(claims).encode() + b"}")
    default_jwk = tokens[0][1]
    for extra in (
        {"use": "sig", "alg": "ES256", "key_ops": ["verify"]},
        {"use": "jwt-svid", "key_ops": ["sign", "verify"]},
        {"key_ops": ["verify", "encrypt"]},
        {"use": "x509-svid"},
    ):
        seeds.append(b"\n\n" + json.dumps({**default_jwk, **extra}).encode())
    return list(dict.fromkeys(seeds))


# --- the original targets ---


def x509_svid_parse_seeds():
    svid_dir = SPIFFE_TESTDATA / "svid" / "x509"
    return [read(p) for p in sorted(svid_dir.glob("*.der"))]


def jwt_parse_seeds():
    policy = jwt_policy()
    return [entry["token"].encode() for entry in policy[:12]] + [jwks(policy[:3])]


def id_seeds():
    ids = [
        "spiffe://example.org",
        "spiffe://example.org/workload",
        "spiffe://domain.test/path/to/service",
        "example.org",
        "spiffe://EXAMPLE.org/a/../b",
    ]
    return [s.encode() for s in ids]


def main():
    spiffe_corpus = REPO / "spiffe" / "fuzz" / "corpus"
    write_corpus(spiffe_corpus / "fuzz_verify_chain", verify_chain_seeds())
    write_corpus(spiffe_corpus / "fuzz_workload_api_x509_response", x509_response_seeds())
    write_corpus(spiffe_corpus / "fuzz_workload_api_jwt_response", jwt_response_seeds())
    write_corpus(spiffe_corpus / "fuzz_x509_svid_parse", x509_svid_parse_seeds())
    write_corpus(spiffe_corpus / "fuzz_jwt_and_jwks_parse", jwt_parse_seeds())
    write_corpus(spiffe_corpus / "fuzz_jwt_verify", jwt_verify_seeds())
    write_corpus(spiffe_corpus / "fuzz_spiffe_id_parse", id_seeds())
    write_corpus(spiffe_corpus / "fuzz_trust_domain_parse", id_seeds())
    write_corpus(REPO / "spiffe-rustls" / "fuzz" / "corpus" / "fuzz_rustls_verifiers", rustls_verifier_seeds())


if __name__ == "__main__":
    main()
