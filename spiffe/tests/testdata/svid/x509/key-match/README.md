# X509-SVID private key match credentials

These are public test credentials generated with `generate.sh` using OpenSSL.
They are never used outside tests. Every leaf identifies
`spiffe://example.org/workload`, has critical `BasicConstraints` with
`cA=false` and critical `KeyUsage` with `digitalSignature` only, and is issued
by a throwaway P-256 CA that is not kept. Each chain is the leaf alone.
`generate.sh` builds the PKCS#8 v2 keys and `rsa-other-exponent-key.der` with
`openssl asn1parse -genconf` from the fields of the generated keys.

| Fixtures | Property |
| --- | --- |
| `p256-leaf.der`, `p256-key.der` | ECDSA P-256 leaf and its key, whose public point has an even y-coordinate |
| `p256-odd-leaf.der`, `p256-odd-compressed-key.der` | ECDSA P-256 leaf and its key, whose public point has an odd y-coordinate, embedding its public key in compressed form |
| `p384-leaf.der`, `p384-key.der` | ECDSA P-384 leaf and its key |
| `rsa-leaf.der`, `rsa-key.der` | RSA 2048 leaf and its key |
| `ed25519-leaf.der`, `ed25519-key.der` | Ed25519 leaf and its key (PKCS#8 v1, no public key) |
| `p256-other-key.der`, `rsa-other-key.der` | Another P-256 or RSA 2048 key, matching no leaf |
| `p256-compressed-key.der` | `p256-key.der`, embedding its public key in compressed form |
| `p256-no-public-key.der` | `p256-key.der`, without the optional embedded public key |
| `p256-v2-key.der` | `p256-key.der` as PKCS#8 v2, its public key only in the PKCS#8 `publicKey` field |
| `p256-v2-both-key.der` | `p256-key.der` as PKCS#8 v2, its public key in the PKCS#8 `publicKey` field and, compressed, in `ECPrivateKey` |
| `p256-v2-conflicting-key.der` | PKCS#8 v2 key whose `publicKey` field holds the point of `p256-key.der` and whose `ECPrivateKey` is `p256-other-key.der`'s, with its point |
| `p256-conflicting-curves-key.der` | `p256-key.der` with P-256 in its PKCS#8 algorithm and P-384 in its embedded `ECPrivateKey` parameters |
| `rsa-other-exponent-key.der` | `rsa-key.der` with public exponent 65539: the leaf's modulus, another public key |

Certificates generated on 2026-12-07 expire in 2046.

Regenerate from the repository root with:

```sh
sh spiffe/tests/testdata/svid/x509/key-match/generate.sh
```

Regeneration intentionally creates new test keys and certificate serial numbers.

Regenerate only the conflicting-curve variant from the existing `p256-key.der` with:

```sh
sh spiffe/tests/testdata/svid/x509/key-match/generate.sh --curve-conflicts-only
```
