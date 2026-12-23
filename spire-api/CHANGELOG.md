# Changelog

## [0.12.1] - 2026-12-23

### Documentation

- Correct the [quick start](README.md#quick-start) and the other examples, which could wait forever for the agent: each call now has a timeout, because `DelegatedIdentityClient` has none of its own.
- Correct the documentation of `DelegatedIdentityError::Transport`: it also reports failed calls and streams, not only a failed connection.

## [0.12.0] - 2026-12-22

Upgrading from 0.11: see [`spire-api` 0.12](../docs/migration-spiffe-0.20.md#7-spire-api-012) in the `spiffe` 0.20 migration guide.

From this release on, the crates follow the [stability and versioning policy](../STABILITY.md).

### Breaking changes

- Requires `spiffe` 0.20, whose types appear in this crate's API. See the [`spiffe` 0.20.0 changelog](../spiffe/CHANGELOG.md#0200---2026-12-22).
- `DelegatedIdentityClient::stream_x509_svids` yields `Result<DelegatedX509Svids, DelegatedIdentityError>` instead of `Result<X509Svid, DelegatedIdentityError>`. Each item holds every X.509-SVID of the agent's response, in agent order, and the trust domains the workload federates with. Before, only the first SVID was returned and the others were dropped. An update with no SVID, which SPIRE sends when the workload's last registration entry is deleted, is now `Ok` with `is_empty()` set instead of `Err(EmptyResponse)` (see Security). Migration: replace each previous value with the new snapshot, choose an SVID from `svids()` by SPIFFE ID or hint (`svids().first()` matches the old behavior, but the first entry can change when entries change), and stop serving every SVID when `is_empty()` is `true`.
- `DelegatedIdentityClient::connect`, `connect_to`, `connect_env` and `admin_endpoint_from_env` reject a `tcp:` endpoint with the new `DelegatedIdentityError::NonUnixEndpoint`, before any connection attempt (see Security). Migration: point `SPIRE_ADMIN_ENDPOINT_SOCKET` or the argument at the agent's admin Unix socket. To use another transport deliberately, build a `tonic::transport::Channel` and pass it to `DelegatedIdentityClient::new`, which does not check the transport.
- A delegated X.509-SVID entry with no `X509SVID` message fails with `DelegatedIdentityError::MissingRequiredField { field: "X509SVIDWithKey.x509_svid" }` instead of `EmptyResponse`. `EmptyResponse` now means that the stream ended before its first response, or, for the deprecated `fetch_x509_svid`, that the response had no SVID. Migration: match `MissingRequiredField` where `EmptyResponse` was matched for a malformed entry.
- Delegated X.509-SVID responses are rejected as a whole with `DelegatedIdentityError::InvalidResponseField { field: "SubscribeToX509SVIDsResponse.federates_with" }` when a `federates_with` value is not a trust domain name or a SPIFFE ID with an empty path, or when two values name the same trust domain. This applies to `stream_x509_svids`, `fetch_x509_svids` and the deprecated `fetch_x509_svid`, even when the SVIDs are valid. Before, `federates_with` was ignored. Migration: handle the error like other invalid responses; an agent must send each trust domain once.
- Delegated X.509-SVIDs whose private key doesn't match the leaf certificate, or whose match can't be checked, are rejected with `DelegatedIdentityError::X509Svid(X509SvidError::PrivateKeyMismatch)` or `X509Svid(X509SvidError::UnsupportedPrivateKey)`, as `spiffe` 0.20 now parses SVIDs. Migration: none for SPIRE.
- `DelegatedIdentityClient::fetch_jwt_svids` takes the audience as `impl IntoIterator<Item: AsRef<str>>`, like `spiffe`'s JWT-SVID fetches, instead of `&[T] where T: AsRef<str> + Sync + ToString`. Arrays, slices, `&Vec`s, `Vec`s and iterators of strings all work, so most calls compile unchanged. Migration: drop a turbofish such as `fetch_jwt_svids::<String>(...)`. An argument that relied on deref coercion to a slice, such as `&Arc<[String]>`, `&Arc<Vec<String>>` or `&Cow<[String]>`, no longer compiles: pass `&*x`, `x.iter()` or `x.as_ref()`.
- `fetch_jwt_svids` fails with `DelegatedIdentityError::InvalidResponseField { field: "JWTSVID.token.aud" }` when a returned token's `aud` holds a value the caller did not request (see Security); before, the token was returned. Migration: request every audience the token is meant for.
- `fetch_jwt_svids` fails with the new `DelegatedIdentityError::MissingRequiredField { field: "FetchJWTSVIDsResponse.svids" }` when the response has no JWT-SVID, as `spiffe` does for the Workload API. Before, it returned `Ok` with an empty list. SPIRE answers `PermissionDenied` instead of an empty response. Migration: none for SPIRE; handle the error where an empty list was handled.
- `fetch_jwt_svids` rejects more than `spiffe::svid::jwt::MAX_JWT_AUDIENCE_COUNT` (32) audience values with `InvalidRequest(DelegateAttestationRequestError::TooManyAudiences { count, .. })` before sending the request. Before, SPIRE issued a token whose `aud` `spiffe`'s parser rejects, so the call failed after the request with `JwtSvid(InvalidJson)`. Migration: request at most 32 audiences.
- `DelegatedIdentityError::Transport` no longer includes the status message sent by the SPIRE agent: it formats as `gRPC status {code}`, and `source()` is no longer the `tonic::Status`. Migration: read the message with `GrpcStatusError::message()` from `TransportError::Status`, and treat it as untrusted.
- `DelegatedIdentityError::InvalidBundleKey` and `DuplicateTrustDomain` are non-exhaustive, so they can gain fields in a minor release. Code outside the crate can no longer construct them, and patterns need `..`. Migration: write `InvalidBundleKey { key, .. }` and `DuplicateTrustDomain { trust_domain, .. }`.
- `DelegatePid::get()` returns `u32` instead of `i32`, like `for_pid` and `UnixPid::get()`; the range is unchanged. Migration: use the `u32` directly; where an API still takes `i32`, use `i32::try_from(pid.get())`, which can't fail for a `DelegatePid`.
- `Selector::Generic` is a struct variant. Migration: write `Generic { kind, value }` instead of `Generic((kind, value))`; the selector sent to the agent is unchanged.
- `selectors::Unix` no longer implements `Copy`, so a later release can add selectors with string values, such as SPIRE's `unix:user` or `unix:path`. `UnixId` and `UnixPid` are still `Copy`. Migration: call `.clone()` where a `Unix` is used after it was moved, and where `*unix` copied one out of a `&Selector` or `&Unix`, for example in a `match`.
- `selectors::InvalidUnixPid` is non-exhaustive, so it can gain fields in a minor release. Code outside the crate can no longer construct it. Migration: get it from `UnixPid::try_from(0)`, and match it as `InvalidUnixPid { .. }`.

### Changed

- The published package no longer contains the `spire-api-sdk` submodule checkout, the Go and protobuf sources that only the code generator reads. The package shrinks from about 1.1 MiB to about 255 KiB uncompressed, and the generated `src/pb` code is unchanged.

### Added

- `DelegatedX509Svids` (non-exhaustive), the result of a delegated X.509-SVID fetch or stream update: `svids()`, `into_svids()`, `federates_with()` and `is_empty()`. `Debug` prints no private key. It is re-exported at the crate root and in the prelude.
- `DelegatedIdentityClient::fetch_x509_svids`, which returns a `DelegatedX509Svids`. A workload with no identity returns an empty result, not an error: SPIRE answers with an empty response, not `PermissionDenied`, when no registration entry matches.
- `federates_with` is parsed into `TrustDomain`s. A value may be a bare trust-domain name or a SPIFFE ID with an empty path, as for X.509 bundle keys. A malformed or repeated value rejects the response (see Breaking changes).
- `DelegatedIdentityError::NonUnixEndpoint`.
- `DelegatedIdentityError::MissingRequiredField { field, .. }` and `InvalidResponseField { field, .. }` (non-exhaustive), which report only the protocol field path, like `spiffe`'s `WorkloadApiError` variants of the same names.
- `DelegateAttestationRequestError::TooManyAudiences { count, .. }` (non-exhaustive).
- `DelegatedIdentityClient::stream_x509_svids`, `stream_x509_bundles` and `stream_jwt_bundles` declare `Unpin` in their return types. The streams were already `Unpin`; now a compatible release can't take it away, so `while let Some(update) = stream.next().await` keeps compiling without `pin!`.

### Deprecated

Deprecated items still work and are removed at the earliest in the next scheduled breaking release, at least six months from now.

- `DelegatedIdentityClient::fetch_x509_svid`. It forwards to `fetch_x509_svids` and returns the first SVID, or `EmptyResponse` if there is none. Every SVID of the response is now validated, so an invalid later SVID fails the call. Migration: call `fetch_x509_svids` and choose from `svids()`; read `federates_with()` to scope the trust store.

### Fixed

- `DelegatedIdentityClient::connect_to`, `connect_env` and `admin_endpoint_from_env` parse a `unix:` endpoint as `spiffe` 0.20 does: the path is percent-decoded once, so `unix:///tmp/admin%20sock` selects `/tmp/admin sock`, and malformed escapes, encoded slashes or NUL, non-UTF-8 paths, raw ASCII controls and leading or trailing spaces are rejected with the new `EndpointError` variants. Migration: check `SPIRE_ADMIN_ENDPOINT_SOCKET` and `connect_to` arguments that contain `%`, and write a literal `%` in a socket name as `%25`: `admin%2520sock` for a file named `admin%20sock`.

### Security

- The delegated identity client's endpoint constructors (`connect`, `connect_to` and `connect_env`) accept only a Unix-socket admin endpoint. Before, they accepted a `tcp:` endpoint and connected without TLS, so a mistyped or injected `SPIRE_ADMIN_ENDPOINT_SOCKET=tcp://...` sent the request to whatever listened there and received other workloads' X.509-SVID private keys in cleartext. SPIRE serves the admin API only on a Unix socket. `DelegatedIdentityClient::new` still accepts a caller-built `tonic` channel without checking its transport.
- A withdrawn delegated identity is no longer reported as an error. When the workload's last registration entry is deleted, SPIRE sends an update with no X.509-SVID and keeps the stream open. `stream_x509_svids` reported it as `Err(EmptyResponse)`, the error for a stream that ended early, so a consumer that logged item errors and kept its last SVID kept serving the withdrawn identity. It is now an `Ok` snapshot with `is_empty()` set.
- Every X.509-SVID in a delegated response is returned and validated. Before, only the first was parsed and the rest were dropped, so a workload that matched two entries could not use the second, and the one returned could change when the agent reordered entries.
- `DelegatedIdentityClient::fetch_jwt_svids` rejects the response when a token's `aud` holds a value that was not requested. Before, a token for another audience was returned, and sending it could let the wrong receiver replay it. The rule is the one `spiffe` 0.20 applies to Workload API fetches: the match is exact, and a token for a subset of the requested audiences is accepted. SPIRE returns the requested list. An empty audience list, or an empty value in it, is still rejected with `InvalidRequest(EmptyAudience)` before the request is sent.
- `DelegatedIdentityError::NotUnicodeEndpointSocket` no longer includes the raw `SPIRE_ADMIN_ENDPOINT_SOCKET` value, which can contain credentials, in `Display` or `Debug`. `Debug` shows `NotUnicodeEndpointSocket(<redacted>)`. The variant and its `OsString` field are unchanged.

### Documentation

- Documented that `fetch_x509_bundles` and `stream_x509_bundles` are not scoped to a delegated workload: the bundle sets they return cover every trust domain the agent tracks, not just the ones the workload federates with. Do not build a workload's trust store directly from them; keep only the bundles of the workload's own trust domain and of `DelegatedX509Svids::federates_with()`.

## [0.11.0] - 2026-10-28

### Breaking changes

- Bumped the `spiffe` dependency from `0.18` to `0.19` for the dependency-independent parser and transport error wrappers.
- Replaced raw delegated PIDs and selector vectors with validated `DelegatePid` and `DelegateSelectors` values, available through `DelegateAttestationRequest::for_pid` and `for_selectors`.
- Changed Unix PID selectors to validated `UnixPid` values and Unix UID/GID selectors to full-width `UnixId` values.
- `DelegatedIdentityClient::new` now returns `Self` directly.
- Selector and delegated-attestation enums are now non-exhaustive.
- Removed the public `From<tonic::Status>` and `From<tonic::transport::Error>` implementations for `DelegatedIdentityError`; tonic failures are mapped privately by the client.

### Fixed

- Reject malformed delegated bundle keys and duplicate canonical trust domains in X.509 and JWT bundle fetches and stream updates with `InvalidBundleKey` or `DuplicateTrustDomain`, instead of silently replacing normalized entries, including identical values. X.509 accepts both the SDK protobuf's bare-domain names and the root SPIFFE URIs emitted by released SPIRE agents as an interoperability accommodation, with full key validation. JWT remains root-URI-only. Workload paths and malformed suffixes reject; valid multi-domain/federated responses, empty maps, and empty authority sets remain supported.
- Redact X.509 private keys and JWT bearer tokens in generated SPIRE credential message `Debug` output, including nested responses. Length-only placeholders retain useful diagnostics without changing public fields or protobuf encoding.
- Preserve original delegated gRPC statuses and their nested diagnostic causes through the standard error source chain.
- Update README delegated request examples and dependency versions.

- Reject invalid delegated PIDs, empty selector lists, and JWT-SVID requests containing an empty audience before sending a request.
- The stream returned by `DelegatedIdentityClient::stream_x509_svids` no longer unnecessarily borrows the client.
- Corrected Delegated Identity documentation to refer to `SPIRE_ADMIN_ENDPOINT_SOCKET` and the Agent Admin API.
- Documented generated protobuf bindings as unstable low-level API.

## [0.10.0] – 2026-10-06

### Breaking changes

- Bumped the `spiffe` dependency from `0.17` to `0.18`. `spire-api` exposes `spiffe` types in its public API, so downstream users must use compatible `spiffe` `0.18` types.

## [0.9.0] – 2026-10-05

### Breaking changes

- Bumped the `spiffe` dependency from `0.16` to `0.17`. `spire-api` exposes `spiffe` types in its public API, so downstream users must use compatible `spiffe` `0.17` types.

### Fixed

- Preserve non-empty SVID hints from Delegated Identity X.509 and JWT responses (empty hints still map to `None`), matching Workload API client behavior.

## [0.8.0] – 2026-06-08

### Breaking changes

- Bumped the `spiffe` dependency from `0.15` to `0.16`. `spire-api` exposes `spiffe` types in its public API, so downstream users must use compatible `spiffe` `0.16` types.

## [0.7.0] – 2026-05-08

### Breaking changes

- Bumped the `spiffe` dependency from `0.14` to `0.15`. `spire-api` exposes `spiffe` types in its public API, so downstream users must use compatible `spiffe` `0.15` types.

## [0.6.0] – 2026-04-25

### Breaking changes

- Bump the `spiffe` dependency from 0.13 to 0.14. `spire-api` exposes `spiffe` types in its public API, so downstream users must use compatible `spiffe` 0.14 types.

## [0.5.5] – 2026-04-18

### Changed

- Bump `spiffe` dependency from 0.12 to 0.13.

## [0.5.4] – 2026-02-25

### Changed
- Bump `spiffe` dependency from 0.11 to 0.12.


## [0.5.3] – 2026-02-14

### Changed
- MSRV raised to 1.88 (inherited from workspace; required by `spiffe` 0.11.4).
- Replaced `tokio-stream` with `futures` for stream types.
- Moved `tokio` from runtime dependency to dev-dependency.
- Removed `once_cell` in favor of `std` equivalents.
- Removed dead code and unused protobuf module re-exports.
- Added `default-features = false` to `prost`, `thiserror`, and `tonic-prost`.
- Workspace lints now inherited via `[lints] workspace = true`.
- Tightened rustdoc across modules.

### Notes
- No public API changes.


## [0.5.2] – 2026-01-21

### Changed

Updated spiffe dependency to 0.11.x, aligning with the latest SPIFFE core improvements and fixes.

## [0.5.1] – 2026-01-03

### Changed

- Updated `spiffe` dependency to `0.10` with `features = ["x509", "jwt", "transport-grpc"]`
- Removed feature `integration-tests`


## [0.5.0] – 2025-12-30

### Changed

- Updated dependency to **spiffe 0.9** using `default-features = false` and `features = ["transport"]`
- Delegated Identity client now returns `DelegatedIdentityError`
- **MSRV** bumped to Rust **1.85**


## [0.4.0] – 2025-12-26

### Changed

- Updated dependency to `spiffe` v0.8 with `grpc` enabled
- Replaced custom Unix domain socket connector with `spiffe::Endpoint` and the shared gRPC connector
- Updated `DelegatedIdentityClient` methods to take `&self` instead of `&mut self`

### Added

- New client constructors: `connect_env()`, `connect_to(...)`, and `connect(Endpoint)`

### Removed

- Removed custom transport plumbing and unused dependencies (`tower`, `hyper-util`)
- Dropped direct socket-path parsing in favor of typed endpoint parsing


## [0.3.9] – 2025-12-24

### Changed

- Migrated to the Rust 2021 edition
- Minimum supported Rust version (MSRV) is now 1.83


## [0.3.8] – 2025-12-24

### Changed

- Removed build-time protobuf generation (`build.rs`)
- Committed generated SPIRE API bindings
- Updated `spiffe` requirement to 0.7.3


## [0.3.7] – 2025-12-23

### Changed

- Updated `spiffe` requirement to 0.7.0


## [0.3.6] – 2025-07-30

### Changed

- Bumped `tonic` and `prost` dependencies to version 0.14 (#165)
- Bumped `protox` dependency to 0.9.0 (#165)
- Updated `spiffe` requirement to 0.6.7


## [0.3.5] – 2025-05-25

### Changed

- Bumped `tonic` dependencies to version 0.13 (#144)
- Bumped `protox` dependency to 0.8.0 (#151)


## [0.3.4] – 2025-03-04

### Changed

- Directly include generated Protobuf code from `OUT_DIR` (#138)


## [0.3.3] – 2025-01-31

### Changed

- Use `protox` to avoid the need to have `protoc` installed (#133)
- Updated `spiffe` requirement from 0.6.3 to 0.6.4
- Bumped `Swatinem/rust-cache` from 2.7.5 to 2.7.7 (#131)
- Bumped `coverallsapp/github-action` from 2.3.4 to 2.3.6 (#134)
- Updated `x509-parser` requirement from 0.16 to 0.17 (#135)


## [0.3.2] – 2024-11-07

### Changed

- Depend explicitly on `tonic 0.12.3` (#120)
- Updated `thiserror` requirement from `1` to `2` (#127)
- Depend on `spiffe 0.6.3`


## [0.3.1] – 2024-10-07

### Changed

- Bumped `tonic` dependencies to latest `0.12` (#111)
- Removed `jwk-rs` as a runtime dependency (#115)


## [0.3.0] – 2024-09-12

### Changed

- Updated Rust edition to 2021 (#82)
- Enhanced usability with core type re-exports (#83)
- Synced delegated API changes and bumped `spire-api-sdk` to 1.10.2 (#96)


## [0.2.0] – 2024-03-07

### Changed

- Updated `prost`, `prost-types`, and `prost-build` to 0.12 (#73)
- Updated `tonic` and `tonic-build` to 0.11 (#73)


## [0.1.0] – 2023-09-03

### Added

- SPIRE Delegated Identity API support (#43)
