# Observability

> This page describes the `main` branch. For a released version, open it at that release's [tag](https://github.com/maxlambrecht/rust-spiffe/tags), for example `spiffe-0.20.1`.

What the crates report about their SPIFFE material, and what to log, count and alert on in
a service that uses them. It covers `X509Source` and `JwtSource` from `spiffe`, and the
rustls configurations from `spiffe-rustls`.

There are three signals:

- Logs, through `log` or `tracing`, if you enable a feature.
- Metrics, through a `MetricsRecorder` you give a source's builder. No feature is needed.
- State you read when you want it: `is_healthy()`, `state()`, and `TlsStatus` in
  `spiffe-rustls`.

`spire-api` and `spiffe-rustls-tokio` have none of these. They emit no logs and record no
metrics; every failure is returned to the caller as an error or a stream item, so log it
there.

## Logs

### Turning them on

| Crate | Feature | Emits through |
| --- | --- | --- |
| `spiffe` | `logging` | [`log`](https://crates.io/crates/log) |
| `spiffe` | `tracing` | [`tracing`](https://crates.io/crates/tracing). Includes `logging`; with both, events go through `tracing` only |
| `spiffe-rustls` | `logging`, `tracing` | The same, and each enables the same feature of `spiffe` |

With neither feature a crate emits nothing. Install a `log` logger or a `tracing` subscriber
in the application to see the events.

Cargo unifies features per crate across the whole build, so the two crates can end up on
different facades. If you enable `spiffe-rustls/logging` and another dependency enables
`spiffe/tracing`, `spiffe` emits through `tracing` and `spiffe-rustls` through `log`. To see
both:

- With a `tracing` subscriber, forward `log` records to it with
  [`tracing-log`](https://crates.io/crates/tracing-log). `tracing_subscriber`'s `init()`
  does this when its default `tracing-log` feature is on.
- With only a `log` logger, enable the `log` feature of `tracing`, so that its events are
  also emitted as `log` records while no subscriber is installed.

`cargo tree -e features -i spiffe` shows which features are enabled and by whom.

Log lines don't contain private keys, tokens, or status messages sent by the agent.

### What the sources log

`X509Source` and `JwtSource` log the same events. Where a message names X.509 material, the
`JwtSource` message names JWT bundles.

| Level | Message starts with | Meaning |
| --- | --- | --- |
| `info` | `Starting update supervisor` | The source finished startup. Once per source |
| `info` | `Connected to Workload API ... stream` | A stream opened. `debug` after a failed startup attempt or when the stream before it failed quickly, so a flapping stream logs one line per failure, not two |
| `info` | `X509 context updated`, `JWT bundle set updated` | New material was applied. Re-deliveries of unchanged material are logged at `debug` |
| `warn` | `Failed to create WorkloadApiClient` | The endpoint can't be reached: no agent, or a wrong socket. The line names the endpoint |
| `warn` | `Failed to connect to Workload API stream` | The agent is reachable but the stream can't be opened |
| `warn` | `No identity issued yet` | SPIRE has no registration entry for this workload |
| `warn` | `Workload API denied permission` | The agent refused the request for another reason |
| `warn` | `X509 material withdrawn`, `JWT bundles withdrawn` | The source dropped its material after a permission error. Reads fail. Logged once per withdrawal |
| `info` | `... reauthorized by a valid response` | The withdrawal ended |
| `warn` | `Workload API stream error`, `Workload API stream ended`, `... on Workload API stream`, `Workload API denied permission on stream` | An open stream failed, closed, or was refused; the source reconnects |
| `warn` | `Rejected response on Workload API stream` | The agent sent a response the client could not parse; the source keeps its material and reconnects |
| `warn` | `Rejected ... update` | A response broke a resource limit, or had an empty bundle or bundle value, or an empty X.509-SVID certificate or key. When that drops held trust or SVIDs, the line says so |
| `info` | `Workload API stream recovered after ...`, `Update validation recovered after ...` | A run of failures or rejections ended |
| `warn` | `... identity ... is unavailable per local clock`, `updated context selects no SVID` | `X509Source` applied an update whose selected SVID is expired or missing; `svid()` fails until a better update. Check for clock skew |
| `warn` | `Initial ... rejected; will retry`, `Initial sync: ...; will retry` | A startup attempt failed; `build()` keeps trying |
| `warn` | `Initial sync: ... not retrying` | Startup failed for good: `INVALID_ARGUMENT` or `UNIMPLEMENTED` from the agent |
| `warn` | `MetricsRecorder panicked` | A method of your recorder panicked; the panic message, which Rust prints to stderr by default, has the cause. The source carries on. Logged once per source |
| `warn` | `Shutdown grace expired` | `shutdown()` hit its timeout, requested an abort of the background task and waited for it to finish |

A failure that repeats, during startup or later, is logged at `warn` the first three times
in a row, then at `debug`, with another `warn` every five minutes while it continues. A
failure of a different kind is logged at `warn` and restarts the count. Each failure line
carries `consecutive_failures`, which counts failures of every kind since the last success,
and `outage_secs`. The end of the outage is logged at `info` with the same two numbers:
`Workload API stream recovered after ...`, or `Initial sync succeeded after ...` when
`build()` returns.

### What `spiffe-rustls` logs

| Level | Message starts with | Meaning |
| --- | --- | --- |
| `error` | `TLS material blocked at source revision` | A source revision could not be converted to TLS material. New handshakes fail until a later revision converts |
| `error` | `... trust domain policy excludes all trust domains` | The `TrustDomainPolicy` accepts none of the bundles the source holds. Every handshake fails |
| `warn` | `The bundle for trust domain ... has no authorities`, `No authority in the bundle ... can anchor a path` | Peers of that trust domain are rejected |
| `info` | `x509 source closed; material watcher stopped` | The source shut down |

A rejected peer is not logged. The handshake fails with a `rustls::Error`; log it where you
accept or connect, with its `spiffe_rustls::Error` payload when it has one. Path validation
failures, such as an unknown issuer, have none. The
[`spiffe_rustls::Error` docs](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/enum.Error.html#handshake-errors)
show how to read the payload.

## Metrics

Implement `MetricsRecorder` and pass it to the source's builder. There is one trait per
source: `spiffe::x509_source::MetricsRecorder` and `spiffe::jwt_source::MetricsRecorder`.

```rust
use spiffe::x509_source::{MetricsErrorKind, MetricsRecorder};
use spiffe::X509Source;
use std::sync::Arc;
use std::time::Duration;

struct SourceMetrics; // Holds your metrics library's counters.

impl MetricsRecorder for SourceMetrics {
    fn record_update(&self) {
        // x509_source_updates_total += 1
    }
    fn record_reconnect(&self) {
        // x509_source_reconnects_total += 1
    }
    fn record_error(&self, kind: MetricsErrorKind) {
        // x509_source_errors_total{kind = kind.as_str()} += 1
        let _label: &'static str = kind.as_str();
    }
}

let source = X509Source::builder()
    .metrics(Arc::new(SourceMetrics))
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;
```

The methods run on the caller's task during `build()`, which records the startup attempts, on
the source's background task afterwards, and on the task that shuts the source down when it
records `supervisor_join_failed`. They must not block: that delays the task they run on, and so
credential updates.

A panic in a recorder doesn't stop the source or reach the caller of `build()` or `shutdown()`.
The source logs the first one, ignores the rest, and keeps calling the recorder. Avoid panics
anyway: they can lose metrics, and with `panic = "abort"` the process still ends.

- `record_update()`: new material was applied. Re-deliveries of unchanged material are not
  counted.
- `record_reconnect()`: the source is about to wait and reconnect after a failure. Not
  counted during startup.
- `record_error(kind)`: one call per event, with a low-cardinality kind. Label with
  `kind.as_str()`; the enum's discriminant values are not stable.

Both sources record the labels below, except where a row names one source.

| Label | Recorded when |
| --- | --- |
| `client_creation` | The client could not be created: the endpoint is unreachable |
| `stream_connect` | The stream could not be opened |
| `stream_error` | An open stream failed |
| `stream_ended` | An open stream closed |
| `permission_denied` | The agent answered `PERMISSION_DENIED`. After startup, the source withdraws its material |
| `no_identity_issued` | SPIRE has no registration entry for this workload. After startup, the source withdraws its material |
| `update_rejected` | A response was rejected: the client could not parse it, it broke a resource limit, or a required value in it was empty. Of these, only an [empty bundle, JWT bundle map, certificate or key](#empty-values) drops held material |
| `limit_max_svids`, `limit_max_bundles`, `limit_max_bundle_der_bytes` | `X509Source`: a response broke that resource limit. `update_rejected` is recorded as well |
| `limit_max_bundles`, `limit_max_bundle_jwks_bytes` | `JwtSource`: a response broke that resource limit. `update_rejected` is recorded as well |
| `no_suitable_svid` | `X509Source` only: the selected SVID is missing or expired, at startup or in an applied update. Not recorded when a held SVID simply expires and no update arrives |
| `initial_sync_failed` | A startup attempt failed. The attempt's specific kind is recorded as well |
| `supervisor_join_failed` | The background task ended abnormally during shutdown |

`update_rejected` and `initial_sync_failed` overlap with other kinds, so don't add them to a
total of the others.

## State

Read these from a health check or a periodic task.

| Call | Tells you |
| --- | --- |
| `source.is_healthy()` | The source is running and has usable material: for `X509Source`, an unexpired selected SVID and a non-empty bundle for its trust domain; for `JwtSource`, at least one JWT authority |
| `source.state().withdrawal()` | `Some` while a permission error has withdrawn the material |
| `source.state().last_rejection()`, `consecutive_rejections()` | The latest rejected response and how many in a row, since the last accepted one. Most rejections keep the material, so `is_healthy()` doesn't show them. The exception is an [empty value](#empty-values) |
| `source.state().is_closed()` | The source has shut down or its task has ended |
| `TlsStatus::current().is_available()` | A `spiffe-rustls` configuration can acquire local material for a new handshake now. The handshake can still fail, for example when the peer fails verification or authorization |
| `TlsStatus::current().error()` | Why it can't: `SourceClosed`, `PendingRevision`, `MaterialUnavailable` and so on |

`TlsStatus` comes from a builder's `build_with_status()`.

### Empty values

A rejected response with an empty X.509-SVID bundle, certificate or key, or an empty JWT bundle
map or value, also drops the held material it replaces. The
[security model](security-model.md#empty-required-values) says which. Peers of an emptied trust
domain are rejected, and a dropped SVID is no longer presented. `is_healthy()` turns `false` if
this leaves no selected SVID, no authority for its trust domain or, for `JwtSource`, no JWT
authority at all. The source records `update_rejected`, not `no_suitable_svid`.

## What to alert on

| Condition | Watch | Usual cause |
| --- | --- | --- |
| The workload lost its identity | `state().withdrawal().is_some()`, or a rate of `permission_denied` or `no_identity_issued` | The registration entry was deleted or no longer matches; the agent's policy changed |
| The source has no usable material | `!is_healthy()` | Withdrawal, an expired SVID, an empty bundle, an empty certificate or key for the selected SVID, or a stopped source |
| The agent sends responses the source rejects | `consecutive_rejections() > 0`, or a rate of `update_rejected` | An agent bug or a resource limit set too low. For most rejections the source keeps serving the last good material, which will expire. An [empty value](#empty-values) drops what it replaces right away |
| The agent has been unreachable for a while | A sustained rate of `reconnect`, `client_creation`, `stream_connect` or `stream_error`, or `outage_secs` in the logs | The agent is down or restarting, or its socket moved |
| The selected SVID is expired | `!is_healthy()`; `no_suitable_svid` when an update brings it | Clock skew, or the agent stopped rotating |
| TLS handshakes can't complete | `TlsStatus::current().is_available() == false`, or an `error` from `spiffe-rustls` | Any of the above, or a `TrustDomainPolicy` that excludes every bundle |
| Peers are rejected | Handshake errors counted by `spiffe_rustls::Error` variant in your accept and connect code | An authorizer or policy that doesn't match the peers, or a missing federation bundle |

Nothing reports how long a source has been without a working stream. During an outage the
source keeps its last material, so an outage that lasts longer than the SVID lifetime shows
up only as `!is_healthy()` once the SVID expires; no metric is recorded for it.

See also [Workload API startup](workload-api-startup.md) for what happens before `build()`
returns, and the [security model](security-model.md) for what the crates check.
