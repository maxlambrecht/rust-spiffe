# JWT authority policy fixtures

`authority-policy.json` contains public JWKs and signed JWTs, with no private key
material. The tests verify the signatures with OpenSSL on every run. Negative
metadata and encoding tests change only the trusted JWK, never the signed token.

`generate.rs` generates fresh EC and RSA keys with OpenSSL, signs the tokens and
verifies each signature before writing the fixtures. Private keys stay in memory.

The corpus covers ES256/P-256, ES384/P-384, all six RS/PS algorithms at
1024/1536/2040/2047/2048/3072/4096/5120 bits, and a 2048-bit exponent-3 key.
An 8192-bit key is included for RS256 only. PS512/1024 is omitted because
digest-length PSS salt cannot fit. Required-claim,
audience, domain, key-ID, expiration and wrong-signing-key controls are separately
signed. The wrong-signing-key control intentionally fails against its stored
authority and verifies against the signing key during generation.

Normal tokens expire at Unix timestamp 4294967295 (2106-02-07). The expired
control has `exp=1`; test execution requires a host clock between those dates.
Keys and signatures are random, so regeneration changes the fixture bytes. Review
the change.

From the repository root:

```sh
cargo test --offline --locked -p spiffe --no-default-features --features jwt-verify-rust-crypto --test jwt_authority_policy regenerate_authority_policy_fixtures -- --ignored --nocapture
```

Run the ordinary `jwt_authority_policy` integration target separately with each
verification backend after regeneration. Neither backend is used for signing
these fixtures.
