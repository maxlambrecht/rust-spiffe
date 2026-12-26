# Migration guide: `spiffe` 0.19 → 0.20

> **Coming from an older version?** This guide covers one version step. On `spiffe` 0.18 or
> earlier, or `spire-api` 0.10 or earlier, first apply the
> [`spiffe` 0.19.0](../spiffe/CHANGELOG.md#0190---2026-10-28) and
> [`spire-api` 0.11.0](../spire-api/CHANGELOG.md#0110---2026-10-28) CHANGELOG entries
> (and any older ones you skipped); `spire-api` 0.11.0 changed
> `DelegateAttestationRequest::Selectors` to take a validated `DelegateSelectors`.

This guide covers the changes in `spiffe` 0.20 that need code changes or change what
an application sees at runtime: the X.509 and JWT sources, JWT-SVIDs, certificates and
errors. The
[CHANGELOG](../spiffe/CHANGELOG.md) lists every change. If you use `spiffe-rustls` or
`spiffe-rustls-tokio`, read the [`spiffe-rustls` 0.12 migration guide](migration-spiffe-rustls-0.12.md)
too.

---

## What most applications change

Edits, most of them for code that no longer compiles:

| If your code | Change | Details |
| --- | --- | --- |
| calls `shutdown()` on a source | Handle the `Result`. A bare `source.shutdown().await;` compiles with a warning | [Shutdown](#shutdown-returns-a-result-and-honors-the-configured-timeout) |
| parses a token with `token.parse::<JwtSvid>()` | `JwtSvid::parse_and_validate` for a token a peer sent you, with the `jwt-verify-rust-crypto` or `jwt-verify-aws-lc-rs` feature; `JwtSvid::parse_insecure` only for one from a trusted source | [`FromStr`](#fromstr-is-removed) |
| fetches JWT-SVIDs with `WorkloadApiClient` | Drop a `None` argument, and use the `_for` methods instead of `Some(&id)` (`fetch_jwt_svid_by_hint` has none; see the details). Replace `fetch_jwt_token` with `fetch_jwt_svid` or `fetch_jwt_svid_for` | [Fetch API](#one-jwt-svid-fetch-api) |
| reads `JwtSvid::expiry()` or `Claims::exp()` | Use `SystemTime` | [Times](#times-are-systemtime) |
| matches `InitialSyncTimeout`, `InvalidAudience` or another error with fields | Name the fields and add `..` | [`InitialSyncTimeout`](#initialsynctimeout-carries-the-last-error), [section 4](#4-struct-error-variants-need-) |
| uses a removed item, such as `bundle_for` on a bundle set, or serializes `Claims` | See the replacement | [Section 5](#5-removed-items) |
| implements `BundleSource`, `SvidSource` or `SvidPicker` for a type and also for a reference or `Box` of it | Remove the second impl, or move it to a wrapper | [Other source changes](#other-source-changes) |
| uses `spire-api` | It has breaking changes of its own | [Section 7](#7-spire-api-012) |

Behavior that changes without a compile error:

* **`shutdown()` has a grace period**, 30 seconds by default. When it expires, `shutdown()`
  requests an abort of the source's task, waits for it to end and returns `ShutdownTimeout`.
  [Details](#shutdown-returns-a-result-and-honors-the-configured-timeout).
* **Startup fails earlier.** `build()` returns an error at once if `SPIFFE_ENDPOINT_SOCKET` is
  [unset or invalid](#spiffe_endpoint_socket-is-read-once-at-build) and the builder sets no
  endpoint or client factory, and panics on a runtime
  [without a time driver](#build-needs-the-tokio-time-driver).
* **JWT audiences are checked** in requests and responses, `validate_jwt_token` checks the
  audience and times itself, and offline verification reports a wrong audience as
  `InvalidAudience`. [Details](#audiences-are-checked).
* **Errors and logs show a gRPC status by its code**, without the agent's message.
  [Details](#3-errors-no-longer-echo-untrusted-text).
* **Some metric kinds and log levels changed.** Check your alerts.
  [Details](#other-source-changes).

If Cargo reports a conflict, run `cargo update -p serde_json -p tokio-util`: `spiffe` now needs
`serde_json` 1.0.118 or later for JWTs, and `tokio-util` 0.7.5 or later for the Workload API.

The rest of the guide has the details, and changes that affect fewer applications. Two parts
matter mostly if you don't use SPIRE: [empty values from the Workload
API](#empty-values-from-the-workload-api) and [stricter certificates and
parsing](#6-stricter-certificates-and-parsing). Section 6 also covers Unix socket paths that
contain `%`, `TrustDomain::new` with a SPIFFE ID, and rustls verifiers you build yourself.

## 1. Sources

### `shutdown()` returns a `Result` and honors the configured timeout

`X509Source::shutdown()` and `JwtSource::shutdown()` honor the builder's
`shutdown_timeout` (30 seconds by default) and return `Result<(), X509SourceError>` and
`Result<(), JwtSourceError>`. In 0.19, `shutdown()` returned `()`, ignored the configured
deadline and could wait indefinitely, so a service that called it on SIGTERM could
overrun its grace period. When the deadline expires, `shutdown()` requests an abort of
the source's background task, keeps waiting until the task has finished, and returns
`ShutdownTimeout`.

```rust
// 0.19
source.shutdown().await;

// 0.20
source.shutdown().await?;
// or, where the caller can't return the error:
if let Err(e) = source.shutdown().await {
    eprintln!("source shutdown: {e}");
}
```

`let () = source.shutdown().await;` no longer compiles, and a bare
`source.shutdown().await;` warns about an unused `Result`.

To keep 0.19's unbounded wait, build the source with `.shutdown_timeout(None)`;
`shutdown()` then never aborts and always returns `Ok(())`. `shutdown_with_timeout(d)`
is unchanged. `shutdown_configured()`, which did what `shutdown()` now does, is
deprecated and forwards to `shutdown()`.

### `InitialSyncTimeout` carries the last error

`X509SourceError::InitialSyncTimeout` and `JwtSourceError::InitialSyncTimeout` are
non-exhaustive struct variants with `last_error: Option<Box<Self>>`, the latest
recoverable failure before the timeout, such as the agent refusing the connection.
`Display` and `source()` include it.

```rust
// 0.19
Err(X509SourceError::InitialSyncTimeout) => ...

// 0.20
Err(X509SourceError::InitialSyncTimeout { last_error, .. }) => {
    eprintln!("no SVID before the timeout; last error: {last_error:?}");
}
```

See [Workload API startup](workload-api-startup.md) for how the timeout and retries work.

### `SPIFFE_ENDPOINT_SOCKET` is read once, at `build()`

Without `.endpoint(...)` or `.client_factory(...)`, source `build()` reads
`SPIFFE_ENDPOINT_SOCKET` once, before connecting, and uses that endpoint for the life
of the source. An unset or invalid value fails `build()` immediately, with
`Source(MissingEndpointSocket)`, `Source(NotUnicodeEndpointSocket(_))` or
`Source(Endpoint(_))`, instead of retrying until the initial sync times out. An agent
that isn't reachable yet is still retried.

### `build()` needs the Tokio time driver

Build sources on a runtime with Tokio's I/O and time drivers: `#[tokio::main]`, or
`enable_all()` (or `enable_io()` and `enable_time()`) on a runtime you build yourself.
Without the time driver, `X509Source` and `JwtSource` `build()` now panic in the calling
task before contacting the Workload API. In 0.19, `build()` returned a source on such a
runtime, and the source closed for good at its first reconnect.

### Other source changes

* `x509_source::ReconnectConfig`, `jwt_source::ReconnectConfig` and the root aliases
  `X509ReconnectConfig` and `JwtReconnectConfig` are no longer public. Set the backoff
  with the builders' `reconnect_backoff(min, max)`.
* `ResourceLimitExceeded` is non-exhaustive on both source errors: match
  `{ kind, limit, actual, .. }`.
* `BundleSource` and `SvidSource` are implemented for `&T` and `Box<T>`, and
  `SvidPicker` for `&'static T` and `Box<T>`, forwarding every call. If you implemented
  one of these traits for both `MyType` and `&MyType` or `Box<MyType>`, the second impl
  now overlaps with the one in `spiffe` and fails with E0119. If it only forwarded to
  `MyType`, remove it. If it behaved differently, for example by filtering trust domains,
  move that behavior to a local wrapper type and implement the trait on the wrapper.
* `X509Source` publishes a new context, with a new revision, when the Workload API's
  default SVID changes, even if a custom SVID picker still selects the same credential.
  Code that waits for updates may see a revision whose selected SVID didn't change.
* With a custom SVID picker, `X509Source` publishes what a response changed before it calls
  the picker. Until the picker returns, `svid()` fails with `NoSuitableSvid` if the response
  rotated or removed the selected SVID. In 0.19, the source kept using the old material for
  that time.
* New: `X509SourceState::last_rejection()` and `consecutive_rejections()`, and the same
  on `JwtSourceState`, report Workload API responses the source rejected. A rejection
  keeps the current material, except for an
  [empty value](#empty-values-from-the-workload-api). Alert on them, or on
  the `update_rejected` metric, which now counts every rejected response, including one
  the client could not parse; `is_healthy()` doesn't look at them.
* Metrics (`MetricsErrorKind`) record one kind per event, and some events moved to a
  more specific kind:
  * A response the client could not parse (an invalid SVID or bundle, an empty `svids`
    list) records `update_rejected` instead of `stream_error`.
  * A `PERMISSION_DENIED` from the material RPC, which withdraws the source's material,
    records the new `permission_denied` instead of `stream_connect` or `stream_error`,
    as "no identity issued" records `no_identity_issued`. Alert on either to catch a
    lost identity, or on `state().withdrawal()`.
  * An accepted `X509Source` update whose selected SVID is missing or expired records
    `no_suitable_svid` in addition to the update. It is not recorded when a held SVID
    simply expires and no new update arrives; check `svid()` or `is_healthy()` for that.

  Label metrics with `as_str()`. Discriminant values are not stable; 0.20.0 keeps every
  0.19 value and adds the new kinds after them.
* Source logs (`logging` or `tracing`) repeat less: a failure that repeats is logged at `warn`
  for the first three times in a row, then at `debug`, with another `warn` every five minutes
  while it continues. [What the sources log](observability.md#what-the-sources-log) has the
  messages and fields.

### Empty values from the Workload API

After a response with an empty SVID bundle, certificate or key, or an empty JWT bundle map or
value, the sources no longer keep the material that the value replaces, as the Workload API
specification requires. SPIRE doesn't send these in normal operation, so this affects only
non-conforming servers.

The [security model](security-model.md#empty-required-values) says which SVIDs and bundles are
dropped, also when the response doesn't show whose value is empty. In each case:

* The response is still rejected, and `last_rejection()` reports `MissingRequiredField`. Nothing
  else in it is applied: the other SVIDs and bundles keep their last accepted values until a
  valid complete response arrives, and a withdrawal stays in place.
* The rejection is recorded as `MetricsErrorKind::UpdateRejected` instead of `StreamError`, and
  the stream stays open instead of reconnecting.
* The revision advances with an update notification if this drops an SVID, an X.509 bundle with
  authorities or a JWT bundle, and the source isn't withdrawn. A repeated empty value counts as
  a rejection, but doesn't advance the revision again.

Malformed and over-limit responses, and an empty `svids` list, still keep the last accepted
material.

### An empty X.509 bundle drops that trust domain's bundle

After an `X509SVIDResponse` in which an SVID has an empty `bundle`, `X509Source` empties the held
bundles that the value [may be for](#empty-values-from-the-workload-api), local or federated:
normally the one of that SVID's trust domain.
`last_rejection()` names `X509SVID.bundle`. Until a valid complete response arrives:

* `bundle_for_trust_domain` returns a bundle with no authorities for that trust domain,
  and `svid::x509::verify_chain` fails for its peers with `X509SvidError::InvalidChain`;
* `spiffe-rustls` configurations reject its peers with `NoBundle`, and keep presenting
  their SVID;
* `is_healthy()` returns `false` if it is the selected SVID's trust domain: it now also
  requires that trust domain to have a bundle with at least one authority.

### An empty X.509-SVID certificate or key drops that SVID

After an `X509SVIDResponse` in which an SVID has an empty `x509_svid` (certificate chain) or
`x509_svid_key`, `X509Source` removes the held SVIDs that the value
[may be for](#empty-values-from-the-workload-api): normally those with that SVID's SPIFFE ID.
`last_rejection()` names one empty field of the response, which may be another one; the
[security model](security-model.md#empty-required-values) has the order. An SVID with both an
empty bundle and an empty key loses both together. Until a valid complete response arrives:

* a configured picker selects among the SVIDs left; without a picker, `svid()` returns
  `NoSuitableSvid` if the selected SVID was removed, instead of promoting another
  identity;
* `spiffe-rustls` configurations whose SVID was removed stop presenting it, and new
  handshakes fail;
* `is_healthy()` returns `false` if no SVID is selected.

### An empty JWT bundle map or value drops those JWT bundles

After a `FetchJWTBundles` response with an empty `bundles` map, `JwtSource` holds an empty bundle
set until a valid complete response arrives: `bundle_for_trust_domain` returns `None`,
`JwtSvid::parse_and_validate` fails, and `is_healthy()` returns `false`.

A zero-length value in the map does the same for its trust domain only, or for every trust
domain if its key isn't a trust domain name or a SPIFFE ID without a path. `is_healthy()` stays
`true` while another trust domain still has JWT keys. In 0.19, such a value failed as a JWT
bundle parse error and the source kept the old bundle; direct `WorkloadApiClient` bundle calls
still report it that way.

## 2. JWT-SVIDs

### `FromStr` is removed

`token.parse::<JwtSvid>()` parsed a token without verifying its signature, but read like
validation. Choose explicitly:

```rust
// 0.19
let svid: JwtSvid = token.parse()?;

// 0.20, for a token from a trusted source, such as the Workload API
let svid = JwtSvid::parse_insecure(&token)?;

// 0.20, for a token a peer sent you: verifies the signature and the audience
let svid = JwtSvid::parse_and_validate(&token, &bundles, &["my-audience"])?;
```

Both take `&str`: borrow an owned `String`, where `parse()` borrowed it for you.
`parse_and_validate` also needs a feature that `parse()` didn't: `jwt-verify-rust-crypto` or
`jwt-verify-aws-lc-rs`. See
[Choose a JWT verification backend](#choose-a-jwt-verification-backend-or-supply-a-verifier).

### Times are `SystemTime`

`JwtSvid::expiry()` and `Claims::exp()` return `std::time::SystemTime` instead of
`time::OffsetDateTime` and `i64`, and `time` is no longer a public dependency. Parsing
rejects an `exp` that `SystemTime` can't represent with `JwtSvidError::InvalidExpiration`.

```rust
use std::time::UNIX_EPOCH;

// 0.19
let unix_seconds: i64 = svid.claims().exp();

// 0.20
let unix_seconds: u64 = svid.claims().exp().duration_since(UNIX_EPOCH)?.as_secs();
```

`duration_since` fails for an `exp` before the Unix epoch, which parsing accepts, for
example when you inspect an expired token. To keep 0.19's signed seconds:

```rust
let unix_seconds: i64 = match svid.claims().exp().duration_since(UNIX_EPOCH) {
    Ok(after) => i64::try_from(after.as_secs())?,
    Err(before) => -i64::try_from(before.duration().as_secs())?,
};
```

`Claims` also gains `nbf()`, `iat()`, `iss()`, `jti()` and `claim(name)`. Trust them only
after `parse_and_validate`, `validate_jwt_token` or a fetch from the Workload API.

### `Claims` has no serde implementations

`Claims` no longer implements `Serialize` or `Deserialize`. Get the claims of a parsed
`JwtSvid` with `claims()`, and read individual claims with the accessors above.

### One JWT-SVID fetch API

`WorkloadApiClient`'s JWT-SVID fetches take the same arguments as `JwtSource`'s, with no
`Option`, so the same call compiles against both:

| 0.19 | 0.20 |
| --- | --- |
| `client.fetch_jwt_svid(aud, None)` | `client.fetch_jwt_svid(aud)` |
| `client.fetch_jwt_svid(aud, Some(&id))` | `client.fetch_jwt_svid_for(aud, &id)` |
| `client.fetch_all_jwt_svids(aud, None)` | `client.fetch_all_jwt_svids(aud)` |
| `client.fetch_all_jwt_svids(aud, Some(&id))` | `client.fetch_all_jwt_svids_for(aud, &id)` |
| `client.fetch_jwt_svid_by_hint(aud, None, hint)` | `client.fetch_jwt_svid_by_hint(aud, hint)` |
| `let token = client.fetch_jwt_token(aud, None).await?;` | `let svid = client.fetch_jwt_svid(aud).await?;`, then `svid.token()` |
| `let token = client.fetch_jwt_token(aud, Some(&id)).await?;` | `let svid = client.fetch_jwt_svid_for(aud, &id).await?;`, then `svid.token()` |
| `source.fetch_jwt_svid_with_id(aud, None)` (deprecated) | `source.fetch_jwt_svid(aud)` |
| `source.fetch_jwt_svid_with_id(aud, Some(&id))` (deprecated) | `source.fetch_jwt_svid_for(aud, &id)` |

* `fetch_jwt_svid_by_hint` lost its SPIFFE ID argument, because the hint selects the
  SVID. If you passed `Some(&id)`, compare `svid.spiffe_id()` with it, or call
  `fetch_all_jwt_svids_for(aud, &id)` and select by `hint()`.
* `fetch_jwt_token` is removed. It returned the bearer token as a plain `String`, which
  isn't zeroized and which `Debug` prints, without checking its audience or subject.
  Keep the `JwtSvid` while you use its `token()`: `token()` borrows from it, so
  `let token = client.fetch_jwt_svid(aud).await?.token();` doesn't compile (E0716).
  A response that `fetch_jwt_token` returned and the typed fetch rejects, such as a
  token for an unrequested audience, now fails.
* `JwtSource::fetch_jwt_svid_with_id` still works, and is removed at the earliest in the
  next scheduled breaking release.

### Choose a JWT verification backend, or supply a verifier

The `jwt-verify` feature set is restructured around a new backend-free `jwt-verify`
feature, and enabling both backends no longer fails to compile.

* **`jwt-verify-rust-crypto` and `jwt-verify-aws-lc-rs`** keep their meaning and now
  include `jwt-verify`. `parse_and_validate` works as before with exactly one of them
  enabled.
* **Both backends enabled** no longer fails to compile: unless a `jsonwebtoken` process
  default is installed, `parse_and_validate` returns
  `JwtSvidError::AmbiguousCryptoProvider` for every token. Without a process default, it
  returns the same error, instead of panicking, when another crate enables the second
  backend. Enable only one, or use
  `parse_and_validate_with_verifier`. `cargo tree -e features -i jsonwebtoken` finds
  the crate that enabled the other one.
* **No backend**: `parse_and_validate` returns the new `JwtSvidError::NoCryptoProvider`
  for every token, before any input is read. The old `JwtVerifyNotEnabled`, which no
  code path returned, is removed. With `jwt-verify`, match `NoCryptoProvider` where you
  matched it. With only `jwt` or `jwt-source`, `NoCryptoProvider` doesn't exist: remove
  the arm.
* **Your own crypto implementation** (new): with `jwt-verify` alone, verify through
  `JwtSvid::parse_and_validate_with_verifier(token, bundle_source, expected_audience, verifier)`,
  for example to use the system OpenSSL in a FIPS deployment. You implement
  `JwtSignatureVerifier`, which checks only the signature; `spiffe` enforces everything else.
  The trait's documentation states its contract.
* **Libraries** should not enable a `jwt-verify-*` backend; leave the choice to the
  application.

### Audiences are checked

* **Offline verification** (`parse_and_validate`) requires an `aud` claim and an exact,
  case-sensitive match of the expected audience, after the signature is verified. A
  mismatch fails with `JwtSvidError::InvalidAudience { .. }` on both verification
  paths, like `validate_jwt_token`; `JwtVerificationErrorKind::AudienceMismatch` is
  deprecated and no longer returned.
* **Workload API fetches** that return a `JwtSvid` reject the response with
  `WorkloadApiError::InvalidResponseField { field: "JWTSVID.svid.aud" }` when a token's
  `aud` holds a value you didn't request. A token for a subset of the requested
  audiences is accepted. This is stricter than go-spiffe, which accepts a token that
  shares any one audience with the request. SPIRE returns the requested list, so SPIRE
  deployments are unaffected.
* **Requests** are checked before they are sent: an empty audience list, or an empty
  value in it such as `["receiver", ""]`, fails with the new
  `WorkloadApiError::EmptyAudience`, and more than
  `svid::jwt::MAX_JWT_AUDIENCE_COUNT` (32) values fail with the new
  `WorkloadApiError::TooManyAudiences { count, .. }`. `JwtSource` wraps both in
  `FetchJwtSvid`. Filter out empty values before the call.
* Typed fetches also reject a token whose subject differs from the requested SPIFFE ID.
* **`validate_jwt_token`** checks the token after the agent accepts it, instead of
  returning any token the agent accepts. Handle these errors like a rejection by the agent:

  | Condition | Error |
  | --- | --- |
  | The token's `aud` doesn't contain the requested audience (other values are allowed) | `JwtSvidError::InvalidAudience` |
  | Its `exp` is at or before the current time | `JwtSvidError::Expired` (new) |
  | A present `nbf` is after the current time | `JwtSvidError::NotYetValid` (new) |
  | A present `nbf` is malformed | `JwtSvidError::InvalidNotBefore` |
  | The response names another identity than the token's `sub` | `InvalidResponseField` for `ValidateJWTSVIDResponse.spiffe_id` |

  `WorkloadApiError::JwtSvid` wraps the token errors. SPIRE checks the audience and times
  itself, but with a one-minute leeway after `exp` and before `nbf`, which this check doesn't
  allow: a token in that minute is now rejected. From 0.20.1, a token over the size limits
  [below](#other-jwt-changes) is rejected without being sent to the agent.

### Other JWT changes

* JWT-SVID parsing rejects tokens over 176,130 bytes and signature segments over 1,366
  encoded bytes, before decoding, and rejects a JOSE header or claim set that is a JSON
  array.
* The two verification paths apply the same header, claims, authority, audience and
  time checks. Only the signature check depends on the verifier: a caller verifier that
  can't use the token's algorithm or key fails it with `InvalidToken` of kind `Other`,
  where the built-in backend may accept it. Several inputs changed error:

  | Input | Error in 0.20 |
  | --- | --- |
  | A duplicate `iss` key, also in `parse_insecure` and `from_workload_api_token`. The last value used to win | `InvalidJson` |
  | A signature segment that is not canonical base64url | `InvalidBase64` |
  | A decodable signature of the wrong length for the algorithm and key | `InvalidToken` with kind `Other`, never `InvalidSignature` |
  | A correctly signed token with a negative `exp` | `InvalidToken` with kind `Expired`, not `Other` |
  | An RSA authority whose exponent is even, 1, or above `2^33 - 1` | `InvalidAuthorityKeyComponent("e")`, before any verifier runs |
  | An RSA authority with an even modulus | `InvalidAuthorityKeyComponent("n")`, before any verifier runs |
* `JwtVerificationError` reports by kind: `Display` prints the kind's text only, and
  `Debug` prints the kind without the backend's error. A backend error is still
  available as `source()`; its type is not public API, and logging the source chain
  can expose backend error text, which may quote token bytes. Classify with `kind()`
  and sanitize `source()` chains before logging them.
* `jsonwebtoken` is upgraded to 12.

## 3. Errors no longer echo untrusted text

Errors and library logs no longer include text an attacker or the environment controls:

| Error | 0.20 |
| --- | --- |
| `GrpcStatusError`, and the errors that wrap it (`TransportError::Status`, `WorkloadApiError::Transport`, `X509SourceError`, `JwtSourceError`) | Format as `gRPC status {code}`; `Debug` shows `message: <redacted>`. `source()` is no longer the `tonic::Status` |
| `WorkloadApiError::PermissionDenied` | Formats as `permission denied` |
| `WorkloadApiError::NotUnicodeEndpointSocket` | Doesn't show the `SPIFFE_ENDPOINT_SOCKET` value |
| `JwtSvidError::InvalidJson`, `InvalidJoseHeader` | Carry the new `JwtSvidJsonError`, with only `kind()`, `line()` and `column()` |
| `JwtSvidError::AuthorityNotFound` | `Display` and `Debug` don't show the key ID |

Classify gRPC failures with `GrpcStatusError::code()`, as before. To read the agent's
text, call `GrpcStatusError::message()` or read the `PermissionDenied` field, and
sanitize it before logging it. A JSON error no longer has a parser message; decode the
token yourself to inspect the reported position.

A subject alternative name extension that can't be decoded fails with
`CertificateError::ParseX509Certificate`, with the parser's error as `source()`, instead
of `UnexpectedExtension` with the parser's `Debug` output as its message.

## 4. Struct error variants need `..`

`JwtSvidError::InvalidAudience` has named fields, `expected` (the audiences you accept)
and `actual` (the token's `aud` values):

```rust
// 0.19
Err(JwtSvidError::InvalidAudience(expected, actual)) => ...
// 0.20
Err(JwtSvidError::InvalidAudience { expected, actual, .. }) => ...
```

It and these struct variants are non-exhaustive, so a minor release can add fields.
Patterns need `..`, and code outside the crate can't construct them:

* `InitialSyncTimeout` and `ResourceLimitExceeded` on both source errors ([section 1](#1-sources))
* `WorkloadApiError::MissingRequiredField`, `InvalidResponseField`
* `TransportError::UnsupportedEndpointTransport`
* `CertificateError::OversizedUriSan`, `TooManyCertificates` (`TooManyUriSanEntries` is
  non-exhaustive too, but it is never returned and is deprecated: remove the arm, see
  [section 5](#5-removed-items))
* `SpiffeIdError::SpiffeIdTooLong`, `TrustDomainTooLong`
* `X509SvidError::UnparseableExtension`
* `JwtSvidError::AuthorityAlgorithmMismatch`
* `CertificateError::UnexpectedExtension`, now `UnexpectedExtension { oid }` with a typed
  `X509ExtensionId` instead of a `String`
* in `spire-api`, `DelegatedIdentityError::InvalidBundleKey`, `DuplicateTrustDomain`,
  `MissingRequiredField`, `InvalidResponseField`

Write `MissingRequiredField { field, .. }`, `UnexpectedExtension { oid, .. }` or
`TooManyCertificates { .. }`.

## 5. Removed items

| Removed | Use instead |
| --- | --- |
| `X509BundleSet::bundle_for`, `JwtBundleSet::bundle_for` (deprecated since 0.9) | `get` or `get_ref` |
| `impl FromStr for JwtSvid` | `JwtSvid::parse_insecure` or `JwtSvid::parse_and_validate` |
| `WorkloadApiClient::fetch_jwt_token` | `fetch_jwt_svid(aud)` or `fetch_jwt_svid_for(aud, &id)`, then `token()` |
| `ReconnectConfig` types | the builders' `reconnect_backoff(min, max)` |
| `Serialize`/`Deserialize` for `Claims` | `JwtSvid::claims()` and its accessors |
| `JwtSvidError::JwtVerifyNotEnabled` | `NoCryptoProvider` with `jwt-verify`; without it, remove the arm |

Deprecated, and removed at the earliest in the next scheduled breaking release:

| Deprecated | Use instead |
| --- | --- |
| `X509Source::shutdown_configured`, `JwtSource::shutdown_configured` | `shutdown()` |
| `JwtSource::fetch_jwt_svid_with_id` | `fetch_jwt_svid` or `fetch_jwt_svid_for` |
| `spire_api::DelegatedIdentityClient::fetch_x509_svid` | `fetch_x509_svids` (see [section 7](#7-spire-api-012)) |
| `constants::DEFAULT_SVID` | `X509Context::default_svid()`, or index `0` |
| `constants::SPIFFE_SOCKET_ENV` | `workload_api::endpoint::WORKLOAD_API_ENDPOINT_ENV` (needs `workload-api-x509` or `workload-api-jwt`), or the literal `"SPIFFE_ENDPOINT_SOCKET"` |
| `WorkloadApiClient::new_with_channel` | `connect_to` or `connect_env` for a Unix socket or plain TCP endpoint; for a custom transport such as TLS, a client builder planned for a 0.20.x release |
| `WorkloadApiClient::new_with_channel_and_interceptor`, `InterceptorFn` | The same client builder, which covers per-RPC metadata; these stay until it ships |
| `CertificateError::MultipleSpiffeIds`, `CertificateError::TooManyUriSanEntries` (never returned) | `CertificateError::MultipleUriSanEntries` |
| `JwtVerificationErrorKind::AudienceMismatch` (no longer returned) | `JwtSvidError::InvalidAudience { .. }` |

## 6. Stricter certificates and parsing

These reject input that 0.19 accepted. A conforming SPIRE deployment sends none of it.

* Certificates with unsigned bytes outside their `tbsCertificate` are rejected with
  `CertificateError::ParseX509Certificate`: bytes after `signatureValue`, an outer
  `signatureAlgorithm` that differs from the one inside `tbsCertificate`, or a
  non-minimal length on the outer SEQUENCE or one of its members. This applies to
  `Certificate::try_from`, `cert::spiffe_id_from_der`, `X509Svid::parse_from_der`,
  `X509Bundle::parse_from_der`, `from_x509_authorities` and `add_authority`, and so to
  SVIDs and bundles in Workload API responses. Go accepts bytes after `signatureValue`,
  so a certificate go-spiffe loads can be rejected here; fix the issuer that pads its
  certificates.
* `X509Svid::parse_from_der` and `parse_from_der_with_hint` check that the private key
  matches the leaf certificate's public key. A key that doesn't match, including one of
  another type or curve, fails with `X509SvidError::PrivateKeyMismatch`. A key whose
  match can't be checked fails with `X509SvidError::UnsupportedPrivateKey`: a key that is
  neither RSA nor EC, such as Ed25519, and an EC key encoded without its public point.
  A Workload API or delegated identity response holding such an SVID is rejected as a
  whole. `X509Source` keeps its last accepted material and reports `last_rejection()` as
  `InvalidSvid`, so `spiffe-rustls` configurations keep presenting the last accepted
  SVID instead of failing with `Error::CertifiedKey`. SPIRE is unaffected: it issues RSA
  and EC keys and encodes EC keys with their public point. Elsewhere, pair each
  certificate with its own key, and use RSA or EC keys encoded with their public point,
  as Go, OpenSSL, ring and RustCrypto write them by default.
* Unix endpoint paths are percent-decoded once; malformed escapes, encoded slashes,
  encoded NUL, raw ASCII control characters, raw leading or trailing spaces and empty
  user info are rejected. Other percent-encoded controls and encoded spaces are path
  data. Don't decode the path yourself, and write a literal `%` in a socket name as
  `%25`. This also applies to `spire-api`'s admin endpoint.
* Malformed URI SAN entries, and trailing data inside the Subject Alternative Name
  extension, are rejected. X.509-SVID parsing also rejects trailing data inside Basic
  Constraints and Key Usage; `cert::spiffe_id_from_der` and `Certificate::spiffe_id`
  don't read those extensions.
* `TrustDomain::new`, `TryFrom` and `FromStr` validate a SPIFFE ID input whole, path
  included, and return the error `SpiffeId::new` gives for it, as go-spiffe does.
  `spiffe://example.org/../x`, `spiffe://example.org/a?x` and `spiffe://example.org/`
  no longer yield `example.org`. Pass a valid SPIFFE ID or a bare trust-domain name.
* Workload API bundle maps are rejected when a key is a SPIFFE ID with a path, or two
  keys name the same trust domain. X.509 contexts also reject a federated bundle for the
  local trust domain. The source keeps its last accepted material.

### If you build your own rustls verifier

`X509Bundle::authorities()` returns every authority in the bundle, as before. The new
`svid::x509::verify_chain` and the `spiffe-rustls` 0.12 verifiers don't use all of them: an
authority anchors a path only while it is valid, only if it is a CA whose `KeyUsage`, if
present, includes `keyCertSign`, and only within its `pathLenConstraint`. The
[security model](security-model.md#verifying-a-peers-chain) has the exact rules.

A rustls `RootCertStore` built from `authorities()`, given to a
`WebPkiServerVerifier` or `WebPkiClientVerifier`, gets none of these anchor rules: an expired
authority still anchors paths, and so does one that is not a CA. One
store that holds several trust domains' authorities has a second gap: a CA of one trust
domain can issue an SVID with another trust domain's SPIFFE ID, and a verifier built on
that store accepts it unless it also checks that the chain ends at an authority of the
peer's own trust domain. Two routes apply the anchor rules and that check.

**Route A: the `spiffe-rustls` verifiers in your own configuration.**
`spiffe_rustls::server_cert_verifier(source, authorizer)` builds a verifier for a
`ClientConfig`, and `client_cert_verifier(source, authorizer)` one for a `ServerConfig`.
You keep your crypto provider (pass it with `.crypto_provider(..)`), certificate, ALPN and
the rest of the configuration, and the verifier follows bundle rotation without being
rebuilt. Your current checks map as follows:

| With a `RootCertStore` | With `spiffe-rustls` |
| --- | --- |
| The trust domains whose authorities you add | `.trust_domain_policy(TrustDomainPolicy::allow_list([...])?)` |
| A pinned SPIFFE ID | `authorizer::exact([...])?` |
| Any other pin, for example on a DNS SAN | `authorizer::from_fn`, reading `peer.leaf()` |

The configuration must disable session resumption and use the verifier's crypto provider;
[Your own rustls configuration](../spiffe-rustls/README.md#your-own-rustls-configuration)
has an example. The client-certificate verifier sends no CA names in the certificate
request, where `WebPkiClientVerifier` sends the subjects of its roots; SPIFFE clients don't
need them. This route needs an `X509Source`.

**Route B: `spiffe::svid::x509::verify_chain` inside your own verifier.** With the
`x509-verify` feature, call it from `verify_server_cert` or `verify_client_cert`. Pass the
chain as the end-entity certificate followed by the intermediates rustls gives you, any
`BundleSource<Item = X509Bundle>`, and `X509VerifyOptions` built for each handshake, with your
provider's signature algorithms, the handshake time (rustls passes a `UnixTime`; the options
take a `SystemTime`) and the key purpose: `X509KeyPurpose::ServerAuth` when verifying a server,
`ClientAuth` when verifying a client. The default, `Any`, accepts any extended key usage,
which the `spiffe-rustls` verifiers don't. Then authorize the returned SPIFFE ID. It
enforces the X509-SVID leaf profile, so a listener that also accepts non-SVID certificates
must decide which check a peer gets before calling it.

You map its `X509SvidError` to a `rustls::Error` yourself. The mapping below gives
peers the alerts the `spiffe-rustls` verifiers send (see [Handshake errors](https://docs.rs/spiffe-rustls/0.12/spiffe_rustls/enum.Error.html#handshake-errors))
in most cases, but `kind()` is coarser than the errors they map: malformed DER, for
example, has kind `Other`, and the built-in verifiers report it as
`CertificateError::BadEncoding`. Use Route A where the exact errors and alerts matter.

| `X509SvidError` | `rustls::Error` | Alert |
| --- | --- | --- |
| `InvalidChain` whose `kind()` is `Expired`, `NotYetValid`, `UnknownIssuer`, `InvalidSignature`, `UnsupportedSignatureAlgorithm` or `KeyPurposeNotAllowed` | `InvalidCertificate` with the matching `CertificateError` (`Expired`, `NotValidYet`, `UnknownIssuer`, `BadSignature`, `UnsupportedSignatureAlgorithm`, `InvalidPurpose`) | the one rustls sends for that error |
| `InvalidChain` of any other kind, such as `PathTooLong` or `IssuerNotCa`; a leaf that violates the profile (`Certificate`, a `Leaf*` variant, `UnparseableExtension`); `BundleNotFound` | `InvalidCertificate(CertificateError::Other(_))` | `certificate_unknown` |
| `BundleSourceError`, `InvalidVerificationTime` | `Other(_)` | `handshake_failure` |

## 7. `spire-api` 0.12

`spire-api` 0.12 builds on `spiffe` 0.20 and has breaking changes of its own:

* `DelegatedIdentityClient::stream_x509_svids` yields `DelegatedX509Svids` instead of
  `X509Svid`. Each item holds every X.509-SVID of the agent's response, in agent order,
  and the trust domains the workload federates with (`federates_with()`); 0.11 returned
  only the first SVID and dropped the rest. Replace your previous value with each new
  item. `svids().first()` matches the old behavior, but which entry comes first can
  change when registration entries change. Choose an SVID by the SPIFFE ID or hint you
  expect instead; neither is unique (SPIRE allows two entries with the same SPIFFE ID, and
  hints are often empty), so decide how to handle several matches.
* An item with no SVID means the workload has no identity. SPIRE sends one as the first
  response when no registration entry matches, and on an open stream when the workload's
  last entry is deleted. It is now `Ok` with `is_empty()` set, not `Err(EmptyResponse)`.
  Stop serving every SVID of that workload when you see it. `EmptyResponse` now means only
  that the stream ended before
  its first response (or, for the deprecated `fetch_x509_svid`, that there was no SVID),
  and an entry with no `X509SVID` message fails with `MissingRequiredField`.
* `connect`, `connect_to`, `connect_env` and `admin_endpoint_from_env` reject a `tcp:`
  endpoint with `DelegatedIdentityError::NonUnixEndpoint`, before any connection
  attempt. Point `SPIRE_ADMIN_ENDPOINT_SOCKET`, or the argument, at the agent's admin Unix
  socket. To use another transport on purpose, build a `tonic::transport::Channel` and
  pass it to `DelegatedIdentityClient::new`, which doesn't check the transport.
* A `federates_with` value that is not a trust domain name or a SPIFFE ID with an empty
  path, or that repeats a trust domain, rejects the whole response with
  `InvalidResponseField { field: "SubscribeToX509SVIDsResponse.federates_with", .. }`,
  also for the deprecated `fetch_x509_svid` and when every SVID is valid. 0.11 ignored
  `federates_with`. An agent must send each trust domain once.
* `fetch_x509_svid` is deprecated in favor of `fetch_x509_svids`, which returns a
  `DelegatedX509Svids`. Choose from `svids()`, and read `federates_with()` to scope the
  trust store. A workload with no identity gets an empty result, not an error.
* `DelegatedIdentityClient::fetch_jwt_svids` applies the audience rules above: it
  rejects more than 32 audiences before the request, rejects a returned token whose
  `aud` holds a value you didn't request, and fails with `MissingRequiredField` on a
  response with no JWT-SVID. It takes the audience as any iterator of strings; drop a
  turbofish such as `fetch_jwt_svids::<String>(...)`. A call that relied on deref
  coercion to a slice no longer compiles: for `audience: Arc<[String]>`, pass
  `audience.iter()` or `&audience[..]` instead of `&audience`.
* `DelegatedIdentityError::Transport` no longer includes the agent's status message: it
  formats as `gRPC status {code}`. Read the message with `GrpcStatusError::message()`
  and treat it as untrusted.
* Delegated X.509-SVIDs go through the key check in section 6: a response holding an
  SVID whose private key doesn't match its leaf certificate, or whose match can't be
  checked, fails as a whole with `DelegatedIdentityError::X509Svid` holding
  `X509SvidError::PrivateKeyMismatch` or `UnsupportedPrivateKey`.
* `DelegatePid::get()` returns `u32` instead of `i32`, like `for_pid` and
  `UnixPid::get()`. Where an API still takes `i32`, use `i32::try_from(pid.get())`,
  which can't fail for a `DelegatePid`.
* `Selector::Generic` is a struct variant: write `Generic { kind, value }` instead of
  `Generic((kind, value))`.
* `selectors::Unix` is no longer `Copy`, so a later release can add selectors with
  string values. Call `.clone()` where a `Unix` is used after it was moved, and where
  `*unix` copied one out of a `&Selector` or `&Unix`, for example in a `match`.
* `selectors::InvalidUnixPid` is non-exhaustive: get it from `UnixPid::try_from(0)`
  instead of writing it, and match it as `InvalidUnixPid { .. }`.
* `DelegatedIdentityError::InvalidBundleKey`, `DuplicateTrustDomain`,
  `MissingRequiredField` and `InvalidResponseField` are non-exhaustive: patterns need
  `..` (section 4).

The [`spire-api` CHANGELOG](../spire-api/CHANGELOG.md) has the complete list.
