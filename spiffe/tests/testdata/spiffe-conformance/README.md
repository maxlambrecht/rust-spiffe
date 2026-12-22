# Vendored spiffe-conformance vectors

[spiffe-conformance](https://github.com/maxlambrecht/spiffe-conformance) is an independent corpus of SPIFFE test vectors. It isn't part of, or endorsed by, the SPIFFE project.

| | |
| --- | --- |
| Tag | `v0.4.0` |
| Commit | `816c4fd451464093804c00353be26ced46090afe` |
| License | Apache-2.0 |

Each file is an unmodified copy of the file of the same name in `vectors/`.

| File | SHA-256 | Run by |
| --- | --- | --- |
| `spiffe-id.json` | `b9ee0a4bc92e4943dcadfadfa8dc1acde39a0590810de71d82f6f256984111e3` | [`spiffe_id_conformance.rs`](../../spiffe_id_conformance.rs), against the SPIFFE ID and trust domain parsers |
| `x509-svid.json` | `2cd3782e562637a5bdc5bccfdbaf4cf88bd19d936e53cbc41e55f86d38c70f7e` | [`x509_svid_conformance.rs`](../../x509_svid_conformance.rs), against `verify_chain` (`x509-verify` feature) |
| `jwt-svid.json` | `fd305364865dc5b302430c45dbcdf4b302b2b2b21d28e5d006e09960c75e5b1d` | [`jwt_svid_conformance.rs`](../../jwt_svid_conformance.rs), against `JwtSvid::parse_and_validate` (`jwt-verify-rust-crypto` or `jwt-verify-aws-lc-rs` feature) |

Passing the cases covers only what this corpus version tests; it doesn't establish compliance with the SPIFFE specifications.

To move to another tag, follow the corpus [integration guide](https://github.com/maxlambrecht/spiffe-conformance/blob/v0.4.0/docs/integration.md#upgrade-to-a-new-tag), then update these tables and the digests and counts in the tests.
