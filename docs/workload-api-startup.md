# Workload API startup

> This page describes the `main` branch. For a released version, open it at that release's [tag](https://github.com/maxlambrecht/rust-spiffe/tags), for example `spiffe-0.20.0`.

`X509SourceBuilder::build()` and `JwtSourceBuilder::build()` wait for accepted
initial material before publishing a source or spawning its supervisor. The
following policy also applies to their default constructors.

Two phases have different policies. **Initial acquisition** is the work done by
`build()`: it either returns a ready source or an error, and no supervisor exists
until it succeeds. (Before that, `build()` panics if there is no current Tokio
runtime, or if it has no time driver; see the `# Runtime` section of `X509Source` and `JwtSource`.) **Steady-state recovery** is the supervisor's work after
`build()` returns `Ok`: it reconnects indefinitely and never returns an error to
the caller. The "During construction" column below describes initial acquisition;
"After readiness" describes steady-state recovery.

Readiness means different things for the two sources:

- `X509Source` is ready when it holds an accepted X.509 context with a selected,
  unexpired SVID. Readiness implies an identity.
- `JwtSource` is ready when it holds an accepted JWT bundle set from
  `FetchJWTBundles`. Readiness implies trust bundles only. JWT-SVIDs are fetched on
  demand by `fetch_jwt_svid`, which can still fail after `build()` returns `Ok`.
  For example, a SPIRE agent configured with `allow_unauthenticated_verifiers = true`
  serves bundles to workloads that have no registration entry, so an unregistered
  workload can build a `JwtSource` and then receive `FetchJwtSvid(NoIdentityIssued)`
  or `FetchJwtSvid(PermissionDenied(_))`. Applications that need to issue JWT-SVIDs
  should fetch one at startup.

| Failure | During construction | After readiness |
| --- | --- | --- |
| Invalid explicit `.endpoint(...)` URI | Return `Source(Endpoint(_))` before transport work | The fixed endpoint is already parsed |
| `SPIFFE_ENDPOINT_SOCKET` unset, not Unicode, or not a valid endpoint URI (default setup) | Return `Source(MissingEndpointSocket)`, `Source(NotUnicodeEndpointSocket(_))` or `Source(Endpoint(_))` before transport work | The endpoint was resolved once by `build()`; later changes to the variable are not read |
| `InvalidArgument` from the client factory or required material stream RPC | Return the `Source` error without retry | Reconnect with backoff. Snapshot and permission are unchanged |
| `Unimplemented` from the required material stream RPC | Return `UnsupportedRpc` with the original cause, without retry | Reconnect with backoff. Snapshot and permission are unchanged |
| `Unimplemented` from the client factory | Retry with backoff | Reconnect with backoff. Snapshot and permission are unchanged |
| `Unavailable`, refused connection, absent Unix socket, interrupted HTTP/2 handshake | Retry with backoff | Retry and retain accepted material |
| `PermissionDenied`, `NoIdentityIssued` from the material stream RPC | Retry while provisioning or authorization can recover | Withdraw the affected material, notify, and retry until a valid complete response reauthorizes it |
| `DeadlineExceeded`, `Unauthenticated`, `Internal`, `Unknown`, `Cancelled` | Retry with backoff | Retry with backoff |
| Other malformed or over-limit responses | Reject atomically and retry | Reject the update without withdrawing material |
| `X509SVID.bundle` empty (`X509Source`) | Reject atomically and retry | Reject the update (`UpdateRejected`, stream stays open) and drop the held bundles of the trust domains of that SVID's leaf certificate and `spiffe_id` (all held SVIDs' if the leaf is not valid); the SVIDs and other bundles stay |
| `X509SVID.x509_svid` or `X509SVID.x509_svid_key` empty (`X509Source`) | Reject atomically and retry | Reject the update (`UpdateRejected`, stream stays open) and drop the held SVIDs with the SPIFFE ID of that SVID's leaf certificate or `spiffe_id` (all held SVIDs if neither can be read); the bundles and other SVIDs stay |
| `JWTBundlesResponse.bundles` empty (`JwtSource`) | Reject atomically and retry | Reject the update (`UpdateRejected`, stream stays open) and drop every held JWT bundle |
| Zero-length values in `JWTBundlesResponse.bundles` (`JwtSource`) | Reject atomically and retry | Reject the update (`UpdateRejected`, stream stays open) and drop the held bundles of the trust domains of every zero-length value in the response (every held bundle if any of their keys can't be read as a trust domain), even when other entries are malformed; the rest of the response is not adopted, and the other bundles stay |
| Other custom factory errors, including endpoint errors returned by the factory | Retry with backoff, including repeated identical errors | Retry with backoff |
| `initial_sync_timeout(...)` elapsed while retrying or while an attempt is pending | Return `InitialSyncTimeout { last_error }` | Not applicable: the deadline bounds construction only |

A few details the table leaves out:

- The required RPC is `FetchX509SVID` for `X509Source` and `FetchJWTBundles` for
  `JwtSource`. `UnsupportedRpc` covers `Unimplemented` from it at any point before the
  first accepted response, and keeps the original `WorkloadApiError::Transport` as its
  cause. `Unimplemented` from a client factory isn't about that RPC, so it's retried.
- The endpoint uses the `Endpoint::parse` grammar: an absolute Unix socket URI or a TCP
  IP-address and port URI, without user info, query or fragment. TCP is plaintext; see
  the [security model](security-model.md#assumptions-and-non-goals). It's parsed once in
  `build()`, from `.endpoint(...)` or `SPIFFE_ENDPOINT_SOCKET`, and reused for every
  connection the source makes, including `JwtSource`'s JWT-SVID client. go-spiffe and
  java-spiffe also resolve the address once. If both `.endpoint(...)` and
  `.client_factory(...)` are set, the last one wins. Errors don't echo endpoint
  credentials. A custom factory is called on every attempt, and its errors are retried.
- Failing startup on `Unimplemented` means a profile that's disabled only briefly, for
  example during a rolling deployment, needs a new `build()` once it's fixed. In
  exchange, an unsupported profile fails with a clear error instead of waiting forever.
- After readiness, retrying `InvalidArgument` is a deliberate choice for availability:
  the source keeps serving its material while it reconnects, and the usual withdrawal
  and expiry checks still apply.

## Bounding and cancelling startup

By default `build()` has no deadline and no retry-count limit. It waits
indefinitely, including for a workload that is not registered, which SPIRE reports
as `NoIdentityIssued` and the source retries. go-spiffe's `NewX509Source` and
`NewJWTSource` likewise return on the first update or when their context is cancelled,
whichever comes first. `X509Source::new()` and
`JwtSource::new()` use this default and can't take a deadline; to bound startup,
use the builder.

`initial_sync_timeout(...)` is a single deadline around the whole initial
acquisition: client creation, stream connection, the first response, and the
backoff sleeps between attempts. On timeout `build()` returns
`InitialSyncTimeout { last_error }`. Terminal failures never wait for it.

Each wake-up advances the sync before checking the deadline, so the deadline is
not a hard cutoff. If the task is polled late, for example on a busy runtime, that
poll can still complete `build()` with a source or a terminal error, or record a
newer recoverable failure before the timeout is returned.

`last_error` is the latest recoverable failure seen before the timeout was
returned, or `None`. It's a clue rather than necessarily the cause: when the timeout
was returned, a later attempt may have been pending for another reason. The
timeout's `Display` and `source()` include it, for example `initial synchronization
timed out; last error: x509 source error: no identity issued`. A gRPC status in that
error is shown by its code only; read the agent's text with
`GrpcStatusError::message()` and treat it as untrusted.

Wrapping `build()` in `tokio::time::timeout` cancels construction in the same way
but yields `Elapsed`, without a cause. Prefer `initial_sync_timeout`.

Dropping the `build()` future, for example in `tokio::select!` or by aborting its
task, is cancellation-safe. No source supervisor exists before accepted initial
material, and source-owned work (client creation, the stream, and backoff timers)
is dropped with the future. This does not guarantee the immediate termination of
dependency-owned transport workers, such as connection tasks spawned by the gRPC
stack, or of tasks spawned by custom factories.

## Application-managed retries

The source's retry classification is fixed: the classes in the table above are
retried or returned regardless of `last_error`. `last_error` does not make a
recoverable class terminal, and it is only available once a deadline has elapsed,
not when the failure first occurs. An application that wants its own policy, such
as giving up on a workload that stays unregistered, can loop over `build()` with a
per-attempt `initial_sync_timeout` and decide from `last_error`. Return at once on
any other error variant, which is already terminal. Each attempt consumes the
builder, so build a new one. The `x509_source` module documentation has a
compiled example.

This bounds how long an unregistered workload waits. It does not reproduce a
policy that fails on the first occurrence of a selected status: each decision is
made only after a full attempt window has elapsed, from the last failure observed
in it.

## Preliminary probes

`WorkloadApiClient::fetch_x509_context()` is a one-shot request, not a readiness
check for a source. It skips source admission (the SVID picker, expiry, and
resource limits), opens an additional `FetchX509SVID` stream, and its result can be
stale by the time `build()` runs. A successful probe followed by an unbounded
`build()` can still wait indefinitely. If you probe, also set
`initial_sync_timeout`.

## Kubernetes

Registration entries may be created after the pod starts, so `NoIdentityIssued`
during startup is expected and retried. Either run `build()` in a task and report
not-ready until it returns, or block on `build()` with `initial_sync_timeout` and
exit non-zero on `InitialSyncTimeout`, so the restart policy and its backoff apply.
Do not treat `is_healthy() == false` immediately after `Ok` as a startup failure:
health also reflects supervisor liveness, which can lag construction briefly.

## References

- [SPIFFE Workload Endpoint, error codes](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_Endpoint.md#appendix-a-list-of-error-codes),
  which the startup classification follows.
- [SPIFFE Workload API](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_API.md),
  which defines withdrawal.
