# Issuer KeyUsage synthetic credentials

These are public test credentials, derived deterministically from labels in
`generate.py`. Never use these keys outside tests. Regenerate with Python 3 and
`cryptography` (`python3 generate.py`); neither is a Rust build/test dependency.
Ed25519 keys and signatures produce byte-for-byte reproducible fixtures.

Verification time is **2030-01-01 00:00:00 UTC** (Unix 1893456000). Certificates
are valid from 2025-01-01 through 2035-01-01, except `leaf-expired.der` and
`root-expired.der`, which expire on 2029-01-01, and `root-not-yet-valid.der`,
valid from 2031-01-01. No test uses wall time or validity sleeps.

All leaves use the same key (`leaf.pkcs8`) and normally identify
`spiffe://example.org/workload`. Every issuer variant named `issuer-*` has the
same subject and public key. A leaf signature can therefore be checked with
any variant, independently of that variant's KU eligibility or higher path.

| Fixtures                                                      | Property                                                                                          |
|---------------------------------------------------------------|---------------------------------------------------------------------------------------------------|
| `root.der`, `root-b.der`                                      | Independent explicit trust anchors                                                                |
| `root-expired.der`, `root-not-yet-valid.der`                  | `root` subject and key, expired or not yet valid at the verification time                         |
| `root-not-ca.der`, `root-no-basic-constraints.der`            | `root` subject and key, BC with cA=false, or no BC                                                |
| `root-malformed-basic-constraints.der`                        | `root` subject and key, BOOLEAN instead of the BC SEQUENCE                                        |
| `root-digital-signature.der`, `root-missing-ku.der`           | `root` subject and key, KU digitalSignature only, or no KU (eligible)                             |
| `root-ber-ca.der`                                             | `root` subject and key, cA TRUE encoded as the BER BOOLEAN 0x01                                   |
| `root-expired-name-constraints.der`                           | `root` subject and key, expired, excludes DNS name blocked.example                                |
| `root-v1.der`, `root-v2.der`                                  | `root` re-signed as version 1 (eligible) or version 2, without extensions                         |
| `root-empty-ku.der`, `root-nonminimal-ku.der`                 | `root` subject and key, KU `03 01 00` (no bits) or `03 02 00 06` (non-minimal)                    |
| `root-pathlen.der`, `root-pathlen0.der`                       | `root` subject and key, pathLenConstraint=1 or 0 (anchors at most that many intermediates)        |
| `root-pathlen2.der`                                           | `root` subject and key, pathLenConstraint=2                                                       |
| `root-pathlen-unreadable.der`                                 | `root` subject and key, pathLenConstraint=2^32, which x509-parser cannot read (ineligible)        |
| `root-rekeyed.der`                                            | `root` subject with another key, as in a rotation that keeps the subject                          |
| `issuer-self-issued.der`, `leaf-below-self-issued.der`       | Self-issued issuer (another key, signed by issuer-good's key) and a leaf it issued                |
| `issuer-good.der`                                             | Critical KU: keyCertSign + cRLSign                                                                |
| `issuer-key-cert-sign.der`                                    | Critical KU: keyCertSign only                                                                     |
| `issuer-good-noncritical.der`                                 | Noncritical signing-permitted KU                                                                  |
| `issuer-decipher-only.der`                                    | Two-octet KU: keyAgreement, keyCertSign, decipherOnly                                             |
| `issuer-missing.der`                                          | KU absent                                                                                         |
| `issuer-digital-signature.der`, `issuer-crl-sign.der`         | Critical KU without keyCertSign                                                                   |
| `issuer-noncritical.der`                                      | Noncritical digitalSignature-only KU                                                              |
| `issuer-wrong-tag.der`                                        | BOOLEAN instead of BIT STRING                                                                     |
| `issuer-duplicate.der`                                        | Two identical signing-permitted KU extensions; re-signed after injection                          |
| `leaf-suffix-ku.der`                                          | Leaf digitalSignature BIT STRING followed by inner NULL                                           |
| `issuer-trailing.der`                                         | Signing-permitted BIT STRING followed by inner NULL                                               |
| `issuer-truncated.der`, `issuer-empty.der`                    | Truncated or empty BIT STRING                                                                     |
| `issuer-invalid-unused.der`, `issuer-invalid-padding.der`     | Unused count 8 or nonzero padding                                                                 |
| `issuer-nonminimal-bits.der`, `issuer-nonminimal-length.der`  | Trailing zero named bits or nonminimal DER length                                                 |
| `issuer-nonminimal-oid.der`                                   | Noncritical digitalSignature-only KU hidden behind a nonminimal KU OID; re-signed after injection |
| `issuer-undefined-bit.der`                                    | keyCertSign plus an undefined KU bit                                                              |
| `issuer-constructed.der`, `issuer-indefinite.der`             | Constructed tag or indefinite length                                                              |
| `issuer-not-ca.der`, `issuer-wrong-eku.der`                   | Non-CA or codeSigning-only issuer control                                                         |
| `issuer-name-constraints.der`                                 | Excludes DNS name blocked.example                                                                 |
| `issuer-untrusted.der`                                        | Permitted KU, signed by untrusted root-b                                                          |
| `issuer-bad-signature.der`                                    | Restricted KU and deliberately corrupted issuer signature                                         |
| `issuer-cross-restricted.der`, `issuer-cross-good.der`        | Same issuer key cross-signed by upper-a or upper-b                                                |
| `upper-restricted.der`, `upper-good.der`, `upper-pathlen.der` | Restricted upper-a, permitted upper-b, or upper-b with pathLenConstraint=0                        |
| `leaf.der`, `leaf-direct.der`                                 | Issuer-signed or directly root-signed leaf                                                        |
| `leaf-bad-signature.der`, `leaf-expired.der`                  | Corrupted signature or expired leaf                                                               |
| `leaf-invalid-id.der`, `leaf-wrong-domain.der`                | Pathless SPIFFE identity or other.org identity                                                    |
| `leaf-unauthorized.der`                                       | Valid identity outside the protocol tests' exact authorizer                                       |
| `leaf-client-eku.der`, `leaf-server-eku.der`                  | Role-specific EKU controls                                                                        |
| `leaf-blocked-name.der`                                       | SPIFFE identity plus excluded DNS name                                                            |

The peer leaf BasicConstraints controls `leaf-no-basic-constraints.der`, `leaf-ca.der`, and
`leaf-malformed-basic-constraints.der` omit BC, set cA=true, or encode a BOOLEAN
instead of the BC SEQUENCE. Apart from serial numbers and BC, they are equivalent
to `leaf-basic-constraints.der` (including the matching key, issuer, and explicit
serverAuth/clientAuth EKU). The positive control has cA=false.
`leaf-key-cert-sign.der` and `leaf-crl-sign.der` keep cA=false and add keyCertSign
or cRLSign to digitalSignature. `leaf-two-uris.der` adds a second URI SAN
(`https://example.org/workload`) after the SPIFFE ID, and `leaf-dns-san.der` adds a
DNS SAN instead, as the allowed control.

Tests are in `src/verifier/issuer_key_usage_tests.rs` and its nested
`leaf_basic_constraints_tests.rs`, `trust_anchor_tests.rs` and
`verify_chain_parity_tests.rs` modules. Every `root-*` variant has the subject
and key of `root`, so the issuer variants and `leaf-direct` chain to any of
them. Callback cases exercise
both actual SPIFFE verifiers. Protocol cases use those verifiers with fixed
rustls time providers, mandatory client authentication, disabled resumption,
and an in-memory record pump. Successful peers complete both sides of the
handshake and exchange application data in both directions. Rejections are
asserted on the verifier side, before authorization for invalid paths.

TLS 1.3 runs normally. TLS 1.2 is exercised when explicitly enabled with
`--features rustls/tls12`; otherwise that test's body is skipped. Run the
provider lanes in separate processes:

```sh
cargo test --locked -p spiffe-rustls --lib issuer_key_usage_tests --features rustls/tls12
cargo test --locked -p spiffe-rustls --lib issuer_key_usage_tests --no-default-features --features aws-lc-rs,rustls/tls12
```

The original verifier must succeed before issuer filtering. The 101 repeated
bad-signature issuer candidates exhaust webpki's signature budget before the
good alternative can be reached; filtering first would incorrectly rescue
that originally rejected input. This control protects the original acceptance
boundary, as well as the independent signature, validity, path length, EKU,
name-constraint, identity, trust-domain, bundle, and authorization controls.
