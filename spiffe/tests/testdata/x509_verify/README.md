# X509-SVID chain verification fixtures

Public test credentials for `spiffe::svid::x509::verify_chain`, derived
deterministically from labels in `generate.py`. Never use these keys outside
tests. Regenerate with Python 3 and `cryptography` (`python3 generate.py`);
neither is a Rust build or test dependency. Ed25519 and deterministic ECDSA
(RFC 6979) signatures make regeneration byte-for-byte reproducible.

Verification time is **2030-01-01 00:00:00 UTC** (Unix 1893456000). Certificates
are valid from 2025-01-01 through 2125-01-01 unless their name says otherwise.

Unless noted, leaves use one Ed25519 key, identify `spiffe://example.org/workload`,
and have critical `BasicConstraints` with `cA=false`, critical `KeyUsage` with
`digitalSignature` only, and `serverAuth` plus `clientAuth` EKU. Every
`intermediate-a*` variant has the same subject and key, so a leaf issued by
`intermediate-a` chains through any of them. Likewise every `root-a*` variant
has the subject and key of `root-a`, so `intermediate-a` and `leaf-direct`
chain to any of them as a bundle authority.

| Fixtures | Property |
| --- | --- |
| `root-a.der`, `intermediate-a.der` | example.org trust anchor and intermediate |
| `root-b.der`, `intermediate-b.der` | other.org trust anchor and intermediate |
| `root-a-expired.der`, `root-a-not-yet-valid.der` | `root-a` subject and key, valid until 2029-01-01 or from 2031-01-01 |
| `root-a-not-ca.der`, `root-a-no-bc.der` | `root-a` subject and key, `cA=false` or no `BasicConstraints` |
| `root-a-no-key-cert-sign.der`, `root-a-no-ku.der` | `root-a` subject and key, `KeyUsage` without `keyCertSign`, or none (eligible) |
| `root-a-ber-ca.der` | `root-a` subject and key, `cA` TRUE encoded as the BER BOOLEAN `0x01` |
| `root-a-v1.der`, `root-a-v2.der` | `root-a` re-signed as version 1 (eligible) or version 2, without extensions |
| `root-a-empty-ku.der`, `root-a-nonminimal-ku.der` | `root-a` subject and key, `KeyUsage` `03 01 00` (no bits) or `03 02 00 06` (non-minimal) |
| `root-a-pathlen.der`, `root-a-pathlen0.der` | `root-a` subject and key, `pathLenConstraint` 1 or 0 (eligible; anchors at most that many intermediates) |
| `root-a-pathlen2.der` | `root-a` subject and key, `pathLenConstraint` 2 (eligible) |
| `root-a-pathlen-unreadable.der` | `root-a` subject and key, `pathLenConstraint` 2^32, which x509-parser cannot read (ineligible) |
| `root-a-rekeyed.der` | `root-a` subject with another key, as in a rotation that keeps the subject |
| `intermediate-a-self-issued.der`, `leaf-below-self-issued.der` | Self-issued intermediate (another key, signed by `intermediate-a`'s key) and a leaf it issued |
| `intermediate-a-no-ku.der` | No `KeyUsage` (eligible) |
| `intermediate-a-no-key-cert-sign.der` | `KeyUsage` without `keyCertSign` (ineligible) |
| `intermediate-a-not-ca.der` | `cA=false` |
| `intermediate-a-uri-constraint.der` | Permitted URI name constraint `.example.org` |
| `intermediate-a-path-len-zero.der` | `pathLenConstraint` 0 |
| `intermediate-a-client-eku.der` | EKU `clientAuth` only |
| `intermediate-a-unknown-critical.der` | An unrecognized critical extension (`1.3.6.1.4.1.55555.1`) |
| `intermediate-a2.der` | example.org second-level intermediate, issued by `intermediate-a` |
| `leaf.der` | Issued by `intermediate-a` |
| `leaf-direct.der` | Issued by `root-a` |
| `leaf-below-a2.der` | Issued by `intermediate-a2` |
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
