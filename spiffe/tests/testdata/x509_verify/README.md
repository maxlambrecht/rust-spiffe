# X509-SVID chain verification fixtures

Public test credentials for `spiffe::svid::x509::verify_chain`, derived
deterministically from labels in `generate.py`. Never use these keys outside
tests. Regenerate with Python 3 and `cryptography` (`python3 generate.py`);
neither is a Rust build or test dependency. Ed25519 and deterministic ECDSA
(RFC 6979) signatures make regeneration byte-for-byte reproducible.

Verification time is **2030-01-01 00:00:00 UTC** (Unix 1893456000). Certificates
are valid from 2025-01-01 through 2035-01-01 unless their name says otherwise.

Unless noted, leaves use one Ed25519 key, identify `spiffe://example.org/workload`,
and have critical `BasicConstraints` with `cA=false`, critical `KeyUsage` with
`digitalSignature` only, and `serverAuth` plus `clientAuth` EKU. Every
`intermediate-a*` variant has the same subject and key, so a leaf issued by
`intermediate-a` chains through any of them.

| Fixtures | Property |
| --- | --- |
| `root-a.der`, `intermediate-a.der` | example.org trust anchor and intermediate |
| `root-b.der`, `intermediate-b.der` | other.org trust anchor and intermediate |
| `intermediate-a-no-ku.der` | No `KeyUsage` (eligible) |
| `intermediate-a-no-key-cert-sign.der` | `KeyUsage` without `keyCertSign` (ineligible) |
| `intermediate-a-not-ca.der` | `cA=false` |
| `intermediate-a-uri-constraint.der` | Permitted URI name constraint `.example.org` |
| `leaf.der` | Issued by `intermediate-a` |
| `leaf-direct.der` | Issued by `root-a` |
| `leaf-other.der` | `spiffe://other.org/workload`, issued by `intermediate-b` |
| `leaf-domain-mismatch.der` | `spiffe://example.org/workload`, issued by `intermediate-b` |
| `leaf-two-uris.der`, `leaf-two-spiffe-ids.der` | A SPIFFE ID plus an `https` URI, or two SPIFFE IDs |
| `leaf-no-uri.der` | DNS SAN only |
| `leaf-pathless.der` | `spiffe://example.org` |
| `leaf-invalid-id.der` | `spiffe://example.org/a/../b` |
| `leaf-ca.der` | `cA=true` |
| `leaf-key-cert-sign.der`, `leaf-crl-sign.der` | `digitalSignature` plus `keyCertSign` or `cRLSign` |
| `leaf-no-digital-signature.der` | `keyEncipherment` only |
| `leaf-no-ku.der`, `leaf-no-bc.der` | No `KeyUsage`, or no `BasicConstraints` |
| `leaf-expired.der`, `leaf-not-yet-valid.der` | Valid until 2029-01-01, or from 2031-01-01 |
| `leaf-client-eku.der`, `leaf-server-eku.der`, `leaf-no-eku.der` | `clientAuth` only, `serverAuth` only, or no EKU |
| `leaf-bad-signature.der` | `leaf.der` with its signature's last byte flipped |
| `ec-root.der`, `ec-leaf.der` | ECDSA P-256 example.org anchor and leaf `spiffe://example.org/ec` |
