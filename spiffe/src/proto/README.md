# Protobuf sources

| File | Upstream source in `spiffe/spiffe` | Difference, ignoring comments and formatting |
| --- | --- | --- |
| `workload.proto` | `standards/workloadapi.proto` at `88f6cdd` | X.509 and JWT RPCs and messages match. WIT is unsupported. |
| `broker.proto` | `standards/brokerapi.proto` at `69464c3` | None; the files are identical. |

## WIT is unsupported

The comparison covers only the X.509-SVID and JWT-SVID profiles. These parts of
the upstream WIT-SVID profile are absent from `workload.proto`:

- RPCs: `FetchWITSVID`, `FetchWITBundles`
- Messages: `WITSVIDRequest`, `WITSVIDResponse`, `WITSVID`, `WITBundlesRequest`,
  `WITBundlesResponse`

`WITSVID.wit_svid_key` is a private key, and `WITSVID.wit_svid` is the SVID
token. Adding WIT requires redacting them. `make secret-inventory` fails until
the new fields are classified.

To regenerate the Rust code, run `cargo run -p xtask -- gen spiffe` from the
repository root. Check it with `make codegen-check`.
