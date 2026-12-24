# Vendored spiffe-conformance vectors

[spiffe-conformance](https://github.com/maxlambrecht/spiffe-conformance) is an independent corpus of SPIFFE test vectors. It isn't part of, or endorsed by, the SPIFFE project.

| | |
| --- | --- |
| Tag | `v0.6.0` |
| Commit | `337afeb7577a1da553b61563778fa5824d1e2826` |
| License | Apache-2.0 |

Each file is an unmodified copy of the file of the same name in `vectors/`.

| File | SHA-256 | Run by |
| --- | --- | --- |
| `spiffe-id.json` | `b9ee0a4bc92e4943dcadfadfa8dc1acde39a0590810de71d82f6f256984111e3` | [`spiffe_id_conformance.rs`](../../spiffe_id_conformance.rs), against the SPIFFE ID and trust domain parsers |
| `x509-svid.json` | `2cd3782e562637a5bdc5bccfdbaf4cf88bd19d936e53cbc41e55f86d38c70f7e` | [`x509_svid_conformance.rs`](../../x509_svid_conformance.rs), against `verify_chain` (`x509-verify` feature) |
| `x509-path.json` | `df1eb83d941738ca263071e3f0b681f79fb45fc0de70d53c7e0a9633036b19fe` | [`x509_svid_conformance.rs`](../../x509_svid_conformance.rs), against `verify_chain` (`x509-verify` feature) |
| `jwt-svid.json` | `fd305364865dc5b302430c45dbcdf4b302b2b2b21d28e5d006e09960c75e5b1d` | [`jwt_svid_conformance.rs`](../../jwt_svid_conformance.rs), against `JwtSvid::parse_and_validate` (`jwt-verify-rust-crypto` or `jwt-verify-aws-lc-rs` feature) |
| `bundle-selection.json` | `c0116ecd288cc62745c6077e5f95658c58d5c16822dfe1ceac124f93d180a98f` | [`bundle_selection_conformance.rs`](../../bundle_selection_conformance.rs), against `JwtSvid::parse_and_validate` (`jwt-verify-rust-crypto` or `jwt-verify-aws-lc-rs` feature) and `verify_chain` (`x509-verify` feature) |

The X.509 path cases test the validation of the path from the leaf to an authority. The two setup cases, with one and two intermediates, must be accepted, and the library must reject the 20 scored cases. It rejects the two URI name constraint cases, V-XPATH-070 and V-XPATH-071, because it supports no URI name constraints, so passing them doesn't show that a constraint was evaluated.

The bundle selection cases give the library an SVID and the bundles of two trust domains. The four setup cases check that each trust domain's own SVID is accepted. In the 15 scored cases the SVID verifies only with the bundle of a trust domain other than its own, and the library must reject it.

Passing the cases covers only what this corpus version tests; it doesn't establish compliance with the SPIFFE specifications.

To move to another tag, follow the corpus [integration guide](https://github.com/maxlambrecht/spiffe-conformance/blob/v0.6.0/docs/integration.md#upgrade-to-a-new-tag), then update these tables, the tag in [`conformance/mod.rs`](../../conformance/mod.rs), and the digests and counts in the tests.
