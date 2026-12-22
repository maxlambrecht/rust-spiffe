# Vendored spiffe-conformance vectors

[spiffe-conformance](https://github.com/maxlambrecht/spiffe-conformance) is an independent corpus of SPIFFE test vectors. It isn't part of, or endorsed by, the SPIFFE project.

| | |
| --- | --- |
| File | `spiffe-id.json`, an unmodified copy of `vectors/spiffe-id.json` |
| Tag | `v0.2.0` |
| Commit | `a3dcf056ca52410303d2040abe2099cd084a26f5` |
| SHA-256 | `b9ee0a4bc92e4943dcadfadfa8dc1acde39a0590810de71d82f6f256984111e3` |
| License | Apache-2.0 |

[`spiffe_id_conformance.rs`](../../spiffe_id_conformance.rs) runs the cases. Passing them covers only what this corpus version tests; it doesn't establish compliance with the SPIFFE specifications.

To move to another tag, follow the corpus [integration guide](https://github.com/maxlambrecht/spiffe-conformance/blob/v0.2.0/docs/integration.md#upgrade-to-a-new-tag), then update this table and the digest and counts in the test.
