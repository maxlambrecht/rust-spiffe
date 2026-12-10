"""Regenerate synthetic issuer KeyUsage fixtures: Python 3 + cryptography.

All keys are deterministically derived public test credentials, never secrets.
Certificates are valid 2025-2035; verifier tests evaluate at 2030-01-01 UTC.
Ed25519 signatures make regeneration byte-for-byte reproducible.
"""

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID, ObjectIdentifier

OUT = Path(__file__).resolve().parent
KU = ObjectIdentifier("2.5.29.15")
BC = ObjectIdentifier("2.5.29.19")
DEFAULT_BC = object()
START = datetime(2025, 1, 1, tzinfo=timezone.utc)
END = datetime(2035, 1, 1, tzinfo=timezone.utc)


def key(label):
    return Ed25519PrivateKey.from_private_bytes(sha256(label.encode()).digest())


def name(label):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])


def tlv(tag, value):
    length = len(value)
    if length < 128:
        encoded_length = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        encoded_length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + encoded_length + value


def split(data):
    """Split a DER sequence's contents for test-only extension mutations."""
    values = []
    while data:
        length = data[1]
        offset = 2
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(data[2:2 + count], "big")
            offset += count
        end = offset + length
        values.append((data[0], data[offset:end], data[:end]))
        data = data[end:]
    return values


def issue(label, subject, subject_key, issuer, issuer_key, *, ca=True,
          ku=b"\x03\x02\x01\x06", critical=True, path_length=None,
          duplicate=False, nonminimal_oid=False, eku=None, uri="spiffe://example.org/workload",
          start=START, end=END, constraints=None, dns=None, bc=DEFAULT_BC):
    builder = (x509.CertificateBuilder().subject_name(name(subject))
               .issuer_name(name(issuer)).public_key(subject_key.public_key())
               .serial_number(int.from_bytes(sha256(label.encode()).digest()[:16], "big"))
               .not_valid_before(start).not_valid_after(end))
    if bc is DEFAULT_BC:
        builder = builder.add_extension(x509.BasicConstraints(ca, path_length), True)
    elif bc is not None:
        builder = builder.add_extension(x509.UnrecognizedExtension(BC, bc), True)
    if ku is not None:
        builder = builder.add_extension(x509.UnrecognizedExtension(KU, ku), critical)
    if not ca:
        uris = [uri] if isinstance(uri, str) else uri
        names = [x509.UniformResourceIdentifier(u) for u in uris]
        if dns is not None:
            names.append(x509.DNSName(dns))
        builder = builder.add_extension(x509.SubjectAlternativeName(names), False)
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(
            [ObjectIdentifier(oid) for oid in eku]), False)
    if constraints is not None:
        builder = builder.add_extension(constraints, True)
    cert = builder.sign(issuer_key, None)
    der = cert.public_bytes(serialization.Encoding.DER)
    if duplicate or nonminimal_oid:
        outer = split(split(der)[0][1])
        tbs = split(outer[0][1])
        extensions = split(split(tbs[-1][1])[0][1])
        ku_extension = next(raw for _, value, raw in extensions
                            if value.startswith(b"\x06\x03\x55\x1d\x0f"))
        if nonminimal_oid:
            fields = split(split(ku_extension)[0][1])
            fields[0] = (0x06, b"", tlv(0x06, b"\x55\x1d\x80\x0f"))
            replacement = tlv(0x30, b"".join(raw for _, _, raw in fields))
            encoded_extensions = b"".join(replacement if raw == ku_extension else raw
                                          for _, _, raw in extensions)
        else:
            encoded_extensions = b"".join(raw for _, _, raw in extensions) + ku_extension
        tbs[-1] = (0xA3, b"", tlv(0xA3, tlv(0x30, encoded_extensions)))
        encoded_tbs = tlv(0x30, b"".join(raw for _, _, raw in tbs))
        der = tlv(0x30, encoded_tbs + outer[1][2]
                  + tlv(0x03, b"\x00" + issuer_key.sign(encoded_tbs)))
    (OUT / (label + ".der")).write_bytes(der)


def downgrade(label, der, issuer_key, version):
    """Re-sign `der` as an X.509 version 1 or 2 certificate, without extensions.

    cryptography only builds version 3, so drop the TBS `[0] version` and
    `[3] extensions` fields, add `[0] INTEGER 1` for version 2, and sign again.
    """
    outer = split(split(der)[0][1])
    tbs = [raw for tag, _, raw in split(outer[0][1]) if tag not in (0xA0, 0xA3)]
    if version == 2:
        tbs.insert(0, tlv(0xA0, tlv(0x02, b"\x01")))
    encoded_tbs = tlv(0x30, b"".join(tbs))
    der = tlv(0x30, encoded_tbs + outer[1][2]
              + tlv(0x03, b"\x00" + issuer_key.sign(encoded_tbs)))
    (OUT / (label + ".der")).write_bytes(der)


root, root_b, issuer, upper_a, upper_b, leaf = map(key,
    ["issuer-ku-root", "issuer-ku-root-b", "issuer-ku-issuer", "issuer-ku-upper-a",
     "issuer-ku-upper-b", "issuer-ku-leaf"])
issue("root", "root", root, "root", root)
issue("root-b", "root-b", root_b, "root-b", root_b)
# Variants of root with the same subject and key, so every issuer-* variant and
# leaf-direct chain to them. Only root-missing-ku and the root-pathlen* variants
# may anchor a path.
root_variants = {
    "expired": dict(end=datetime(2029, 1, 1, tzinfo=timezone.utc)),
    "not-yet-valid": dict(start=datetime(2031, 1, 1, tzinfo=timezone.utc)),
    "not-ca": dict(bc=b"\x30\x00"),
    "no-basic-constraints": dict(bc=None),
    "malformed-basic-constraints": dict(bc=b"\x01\x01\xff"),
    "ber-ca": dict(bc=b"\x30\x03\x01\x01\x01"),
    "expired-name-constraints": dict(
        end=datetime(2029, 1, 1, tzinfo=timezone.utc),
        constraints=x509.NameConstraints(None, [x509.DNSName("blocked.example")])),
    "digital-signature": dict(ku=b"\x03\x02\x07\x80"),
    # KeyUsage with no bits, or keyCertSign and cRLSign with a non-minimal
    # unused-bits count. Go accepts both as a root; the anchor rule does not.
    "empty-ku": dict(ku=b"\x03\x01\x00"),
    "nonminimal-ku": dict(ku=b"\x03\x02\x00\x06"),
    "missing-ku": dict(ku=None),
    # pathLenConstraint 1 anchors leaf <- issuer-good but not a path with two
    # intermediates; 0 anchors only leaf-direct. Go applies a root's path
    # length, and so do the verifiers.
    "pathlen": dict(path_length=1),
    "pathlen0": dict(path_length=0),
    "pathlen2": dict(path_length=2),
    # pathLenConstraint 2**32, which Go reads and x509-parser does not: the
    # authority is skipped.
    "pathlen-unreadable": dict(bc=b"\x30\x0a\x01\x01\xff\x02\x05\x01\x00\x00\x00\x00"),
}
for label, options in root_variants.items():
    issue("root-" + label, "root", root, "root", root, **options)
for version in (1, 2):
    downgrade("root-v%d" % version, (OUT / "root.der").read_bytes(), root, version)
# The subject of root with another key, as during a rotation that keeps the
# subject. Signatures by root's key do not verify under it.
issue("root-rekeyed", "root", key("issuer-ku-root-rekeyed"), "root", key("issuer-ku-root-rekeyed"))
variants = {
    "good": b"\x03\x02\x01\x06",
    "key-cert-sign": b"\x03\x02\x02\x04",
    "digital-signature": b"\x03\x02\x07\x80",
    "crl-sign": b"\x03\x02\x01\x02",
    "missing": None,
    "wrong-tag": b"\x01\x01\xff",
    "trailing": b"\x03\x02\x02\x04\x05\x00",
    "truncated": b"\x03\x02\x02",
    "empty": b"\x03\x01\x00",
    "invalid-unused": b"\x03\x03\x08\x04\x00",
    "invalid-padding": b"\x03\x02\x02\x05",
    "nonminimal-bits": b"\x03\x03\x00\x04\x00",
    "nonminimal-length": b"\x03\x81\x02\x02\x04",
    "undefined-bit": b"\x03\x03\x00\x04\x01",
    "constructed": b"\x23\x02\x02\x04",
    "indefinite": b"\x03\x80\x02\x04\x00\x00",
    "decipher-only": b"\x03\x03\x07\x0c\x80",
}
for label, value in variants.items():
    issue("issuer-" + label, "issuer", issuer, "root", root, ku=value)
issue("issuer-noncritical", "issuer", issuer, "root", root,
      ku=variants["digital-signature"], critical=False)
issue("issuer-good-noncritical", "issuer", issuer, "root", root, critical=False)
issue("issuer-duplicate", "issuer", issuer, "root", root, duplicate=True)
issue("issuer-nonminimal-oid", "issuer", issuer, "root", root,
      ku=variants["digital-signature"], critical=False, nonminimal_oid=True)
issue("issuer-not-ca", "issuer", issuer, "root", root, ca=False)
issue("issuer-untrusted", "issuer", issuer, "root-b", root_b)
issue("upper-restricted", "upper-a", upper_a, "root", root,
      ku=variants["digital-signature"])
issue("upper-good", "upper-b", upper_b, "root", root)
issue("upper-pathlen", "upper-b", upper_b, "root", root, path_length=0)
issue("issuer-cross-restricted", "issuer", issuer, "upper-a", upper_a)
issue("issuer-cross-good", "issuer", issuer, "upper-b", upper_b)
# A self-issued intermediate: subject and issuer "issuer", another key, signed
# by issuer-good's key. leaf-below-self-issued <- issuer-self-issued <-
# issuer-good has two intermediates below root, self-issued one included.
issuer_self_issued = key("issuer-ku-issuer-self-issued")
issue("issuer-self-issued", "issuer", issuer_self_issued, "issuer", issuer)
issue("issuer-wrong-eku", "issuer", issuer, "root", root,
      eku=["1.3.6.1.5.5.7.3.3"])
issue("issuer-name-constraints", "issuer", issuer, "root", root,
      constraints=x509.NameConstraints(None, [x509.DNSName("blocked.example")]))
leaf_options = dict(ca=False, ku=b"\x03\x02\x07\x80")
issue("leaf", "leaf", leaf, "issuer", issuer, **leaf_options)
# Peer-leaf controls retain the leaf key, identity, KU, validity and issuer.
peer_leaf_options = dict(**leaf_options,
    eku=["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"])
issue("leaf-basic-constraints", "leaf", leaf, "issuer", issuer, **peer_leaf_options)
issue("leaf-suffix-ku", "leaf", leaf, "issuer", issuer,
      **dict(peer_leaf_options, ku=peer_leaf_options["ku"] + b"\x05\x00"))
issue("leaf-no-basic-constraints", "leaf", leaf, "issuer", issuer,
      bc=None, **peer_leaf_options)
issue("leaf-ca", "leaf", leaf, "issuer", issuer,
      bc=b"\x30\x03\x01\x01\xff", **peer_leaf_options)
issue("leaf-malformed-basic-constraints", "leaf", leaf, "issuer", issuer,
      bc=b"\x01\x01\x00", **peer_leaf_options)
# Signing-capable KU bits on an otherwise valid peer leaf: digitalSignature
# plus keyCertSign, or plus cRLSign.
issue("leaf-key-cert-sign", "leaf", leaf, "issuer", issuer,
      **dict(peer_leaf_options, ku=b"\x03\x02\x02\x84"))
issue("leaf-crl-sign", "leaf", leaf, "issuer", issuer,
      **dict(peer_leaf_options, ku=b"\x03\x02\x01\x82"))
# The authorized SPIFFE ID plus a second URI SAN, and the allowed control with
# a DNS SAN instead.
issue("leaf-two-uris", "leaf", leaf, "issuer", issuer,
      uri=["spiffe://example.org/workload", "https://example.org/workload"],
      **peer_leaf_options)
issue("leaf-dns-san", "leaf", leaf, "issuer", issuer,
      dns="workload.example.org", **peer_leaf_options)
issue("leaf-direct", "leaf", leaf, "root", root, **leaf_options)
issue("leaf-below-self-issued", "leaf", leaf, "issuer", issuer_self_issued, **leaf_options)
issue("leaf-expired", "leaf", leaf, "issuer", issuer,
      end=datetime(2029, 1, 1, tzinfo=timezone.utc), **leaf_options)
issue("leaf-invalid-id", "leaf", leaf, "issuer", issuer,
      uri="spiffe://example.org", **leaf_options)
issue("leaf-wrong-domain", "leaf", leaf, "issuer", issuer,
      uri="spiffe://other.org/workload", **leaf_options)
issue("leaf-unauthorized", "leaf", leaf, "issuer", issuer,
      uri="spiffe://example.org/unauthorized", **leaf_options)
issue("leaf-blocked-name", "leaf", leaf, "issuer", issuer,
      dns="blocked.example", **leaf_options)
for role, oid in [("client", "1.3.6.1.5.5.7.3.2"),
                  ("server", "1.3.6.1.5.5.7.3.1")]:
    issue("leaf-" + role + "-eku", "leaf", leaf, "issuer", issuer,
          eku=[oid], **leaf_options)
bad_signature = bytearray((OUT / "leaf.der").read_bytes())
bad_signature[-1] ^= 1
(OUT / "leaf-bad-signature.der").write_bytes(bad_signature)
bad_signature = bytearray((OUT / "issuer-digital-signature.der").read_bytes())
bad_signature[-1] ^= 1
(OUT / "issuer-bad-signature.der").write_bytes(bad_signature)
(OUT / "leaf.pkcs8").write_bytes(leaf.private_bytes(serialization.Encoding.DER,
    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
