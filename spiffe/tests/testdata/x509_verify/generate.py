"""Regenerate X509-SVID chain verification fixtures: Python 3 + cryptography.

All keys are deterministically derived public test credentials, never secrets.
Certificates are valid 2025-2125 unless named otherwise; tests verify at
2030-01-01 UTC. Ed25519 and deterministic ECDSA (RFC 6979) signatures make
regeneration byte-for-byte reproducible.
"""

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

OUT = Path(__file__).resolve().parent
START = datetime(2025, 1, 1, tzinfo=timezone.utc)
END = datetime(2125, 1, 1, tzinfo=timezone.utc)
SERVER_AUTH = ExtendedKeyUsageOID.SERVER_AUTH
CLIENT_AUTH = ExtendedKeyUsageOID.CLIENT_AUTH


def ed25519(label):
    return Ed25519PrivateKey.from_private_bytes(sha256(label.encode()).digest())


def p256(label):
    return ec.derive_private_key(
        int.from_bytes(sha256(label.encode()).digest(), "big"), ec.SECP256R1())


def name(label):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])


def key_usage(digital_signature=False, key_encipherment=False, key_cert_sign=False,
              crl_sign=False):
    return x509.KeyUsage(digital_signature, False, key_encipherment, False, False,
                         key_cert_sign, crl_sign, False, False)


CA_KU = key_usage(key_cert_sign=True, crl_sign=True)
LEAF_KU = key_usage(digital_signature=True)
DEFAULT = object()


def issue(label, subject, subject_key, issuer, issuer_key, *, ca, leaf=None, ku=DEFAULT,
          sans=None, eku=(SERVER_AUTH, CLIENT_AUTH), bc=True, start=START, end=END,
          constraints=None, path_length=None, ca_eku=None, extra=None):
    """`ca` sets the BasicConstraints cA flag; `leaf` (default: not ca) adds SANs and EKU.

    `path_length` sets the BasicConstraints pathLenConstraint, `ca_eku` adds an EKU
    extension to a non-leaf, and `extra` adds a critical extension.
    """
    if leaf is None:
        leaf = not ca
    builder = (x509.CertificateBuilder().subject_name(name(subject))
               .issuer_name(name(issuer)).public_key(subject_key.public_key())
               .serial_number(int.from_bytes(sha256(label.encode()).digest()[:16], "big"))
               .not_valid_before(start).not_valid_after(end))
    if bc:
        builder = builder.add_extension(x509.BasicConstraints(ca, path_length), True)
    if ku is DEFAULT:
        ku = LEAF_KU if leaf else CA_KU
    if ku is not None:
        builder = builder.add_extension(ku, True)
    if leaf:
        if sans is None:
            sans = [x509.UniformResourceIdentifier("spiffe://example.org/workload")]
        if sans:
            builder = builder.add_extension(x509.SubjectAlternativeName(sans), False)
        if eku:
            builder = builder.add_extension(x509.ExtendedKeyUsage(list(eku)), False)
    if ca_eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(list(ca_eku)), False)
    if constraints is not None:
        builder = builder.add_extension(constraints, True)
    if extra is not None:
        builder = builder.add_extension(extra, True)
    if isinstance(issuer_key, ec.EllipticCurvePrivateKey):
        cert = builder.sign(issuer_key, hashes.SHA256(), ecdsa_deterministic=True)
    else:
        cert = builder.sign(issuer_key, None)
    der = cert.public_bytes(serialization.Encoding.DER)
    (OUT / (label + ".der")).write_bytes(der)
    return der


def uri(value):
    return x509.UniformResourceIdentifier(value)


root_a, int_a, root_b, int_b, leaf, int_a2 = map(ed25519, [
    "x509-verify-root-a", "x509-verify-intermediate-a", "x509-verify-root-b",
    "x509-verify-intermediate-b", "x509-verify-leaf", "x509-verify-intermediate-a2"])

# Trust domain example.org: root-a -> intermediate-a.
issue("root-a", "example.org root", root_a, "example.org root", root_a, ca=True)
issue("intermediate-a", "example.org intermediate", int_a, "example.org root", root_a,
      ca=True)
# Variants of intermediate-a with the same subject and key, so leaves issued by
# intermediate-a chain through any of them.
issue("intermediate-a-no-ku", "example.org intermediate", int_a, "example.org root",
      root_a, ca=True, ku=None)
issue("intermediate-a-no-key-cert-sign", "example.org intermediate", int_a,
      "example.org root", root_a, ca=True, ku=key_usage(digital_signature=True))
issue("intermediate-a-not-ca", "example.org intermediate", int_a, "example.org root",
      root_a, ca=False, leaf=False, ku=CA_KU)
issue("intermediate-a-uri-constraint", "example.org intermediate", int_a,
      "example.org root", root_a, ca=True,
      constraints=x509.NameConstraints([uri(".example.org")], None))
issue("intermediate-a-path-len-zero", "example.org intermediate", int_a,
      "example.org root", root_a, ca=True, path_length=0)
issue("intermediate-a-client-eku", "example.org intermediate", int_a,
      "example.org root", root_a, ca=True, ca_eku=(CLIENT_AUTH,))
issue("intermediate-a-unknown-critical", "example.org intermediate", int_a,
      "example.org root", root_a, ca=True,
      extra=x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.4.1.55555.1"), b"\x05\x00"))
# A second-level intermediate below intermediate-a: invalid under the
# pathLenConstraint of intermediate-a-path-len-zero.
issue("intermediate-a2", "example.org intermediate 2", int_a2,
      "example.org intermediate", int_a, ca=True)

# Trust domain other.org: root-b -> intermediate-b.
issue("root-b", "other.org root", root_b, "other.org root", root_b, ca=True)
issue("intermediate-b", "other.org intermediate", int_b, "other.org root", root_b,
      ca=True)

A = ("example.org intermediate", int_a)
issue("leaf", "workload", leaf, *A, ca=False)
issue("leaf-direct", "workload", leaf, "example.org root", root_a, ca=False)
issue("leaf-below-a2", "workload", leaf, "example.org intermediate 2", int_a2, ca=False)
issue("leaf-other", "workload", leaf, "other.org intermediate", int_b, ca=False,
      sans=[uri("spiffe://other.org/workload")])
# Claims example.org but is signed by other.org's intermediate.
issue("leaf-domain-mismatch", "workload", leaf, "other.org intermediate", int_b,
      ca=False)
issue("leaf-two-uris", "workload", leaf, *A, ca=False,
      sans=[uri("spiffe://example.org/workload"), uri("https://example.org/workload")])
issue("leaf-two-spiffe-ids", "workload", leaf, *A, ca=False,
      sans=[uri("spiffe://example.org/workload"), uri("spiffe://example.org/other")])
issue("leaf-no-uri", "workload", leaf, *A, ca=False,
      sans=[x509.DNSName("workload.example.org")])
issue("leaf-pathless", "workload", leaf, *A, ca=False,
      sans=[uri("spiffe://example.org")])
issue("leaf-invalid-id", "workload", leaf, *A, ca=False,
      sans=[uri("spiffe://example.org/a/../b")])
issue("leaf-ca", "workload", leaf, *A, ca=True, leaf=True)
issue("leaf-key-cert-sign", "workload", leaf, *A, ca=False,
      ku=key_usage(digital_signature=True, key_cert_sign=True))
issue("leaf-crl-sign", "workload", leaf, *A, ca=False,
      ku=key_usage(digital_signature=True, crl_sign=True))
issue("leaf-no-digital-signature", "workload", leaf, *A, ca=False,
      ku=key_usage(key_encipherment=True))
issue("leaf-no-ku", "workload", leaf, *A, ca=False, ku=None)
issue("leaf-no-bc", "workload", leaf, *A, ca=False, bc=False)
issue("leaf-expired", "workload", leaf, *A, ca=False,
      end=datetime(2029, 1, 1, tzinfo=timezone.utc))
issue("leaf-not-yet-valid", "workload", leaf, *A, ca=False,
      start=datetime(2031, 1, 1, tzinfo=timezone.utc))
issue("leaf-client-eku", "workload", leaf, *A, ca=False, eku=(CLIENT_AUTH,))
issue("leaf-server-eku", "workload", leaf, *A, ca=False, eku=(SERVER_AUTH,))
issue("leaf-no-eku", "workload", leaf, *A, ca=False, eku=())
bad_signature = bytearray((OUT / "leaf.der").read_bytes())
bad_signature[-1] ^= 1
(OUT / "leaf-bad-signature.der").write_bytes(bad_signature)

# An ECDSA P-256 chain in example.org: ec-root -> ec-leaf.
ec_root, ec_leaf = map(p256, ["x509-verify-ec-root", "x509-verify-ec-leaf"])
issue("ec-root", "example.org ec root", ec_root, "example.org ec root", ec_root, ca=True)
issue("ec-leaf", "ec workload", ec_leaf, "example.org ec root", ec_root, ca=False,
      sans=[uri("spiffe://example.org/ec")])
