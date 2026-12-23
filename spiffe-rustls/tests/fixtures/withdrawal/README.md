# Withdrawal test credentials

These are public test credentials generated with `generate.sh` using OpenSSL.
They are never used outside tests. A and B use independent P-256 CAs and
private keys. A and B identify `spiffe://example.org/service`; `other` identifies
`spiffe://example.org/other`, and `foreign` identifies
`spiffe://foreign.example/service`. Both additional leaves use B's key and CA. All
leaves also carry the DNS SAN `example.org`, for the hostname verification of a plain
rustls peer. The intentionally unsupported key is secp256k1, and `unsupported.der` is its
leaf, identifying `spiffe://example.org/service` and issued by A's CA. SPIFFE
accepts that SVID, while both supported rustls providers reject TLS key
conversion. SPIFFE rejects pairing A with B's P-256 key as a key mismatch.

Certificates generated on 2026-12-07 expire in 2046. The expired key and chain are
copies from `spiffe/tests/testdata/svid/x509/`, so that the packaged tests are
self-contained. The generator leaves them unchanged.

Regenerate from the repository root with:

```sh
sh spiffe-rustls/tests/fixtures/withdrawal/generate.sh
```

Regeneration intentionally creates new test keys and certificate serial numbers.
