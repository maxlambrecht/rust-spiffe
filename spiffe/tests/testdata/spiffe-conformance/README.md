# Vendored spiffe-conformance vectors

[spiffe-conformance](https://github.com/maxlambrecht/spiffe-conformance) is an independent corpus of SPIFFE test vectors. It isn't part of, or endorsed by, the SPIFFE project.

| | |
| --- | --- |
| File | `spiffe-id.json`, an unmodified copy of `vectors/spiffe-id.json` |
| Tag | `v0.1.1` |
| Commit | `18e0bbeeba76769428726c81c0e18b3077ed0d6e` |
| SHA-256 | `068e474d0901682625f04189841bacad23ae6fe3afd2ab0df40d40c6c73d4415` |
| License | Apache-2.0 |

[`spiffe_id_conformance.rs`](../../spiffe_id_conformance.rs) runs the cases. Passing them covers only what this corpus version tests; it doesn't establish compliance with the SPIFFE specifications.

To move to another tag, follow the corpus [integration guide](https://github.com/maxlambrecht/spiffe-conformance/blob/v0.1.1/docs/integration.md#upgrade-to-a-new-tag), then update this table and the digest and counts in the test.
