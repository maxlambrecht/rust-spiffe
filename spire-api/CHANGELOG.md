# Changelog

## [Unreleased]

### Breaking changes

- `DelegatedIdentityError::Transport` no longer includes the status message sent by the SPIRE agent: it formats as `gRPC status {code}`, and `source()` is no longer the `tonic::Status`. Migration: read the message with `GrpcStatusError::message()` from `TransportError::Status`, and treat it as untrusted. Requires `spiffe` 0.20.
- `DelegatePid::get()` returns `u32` instead of `i32`, like `for_pid` and `UnixPid::get()`; the range is unchanged. Migration: drop any `i32` conversion.
- `Selector::Generic` is a struct variant. Migration: write `Generic { kind, value }` instead of `Generic((kind, value))`; the selector sent to the agent is unchanged.
- `DelegatedIdentityClient::fetch_jwt_svids` takes the audience as `impl IntoIterator<Item: AsRef<str>>`, like `spiffe`'s JWT-SVID fetches, instead of `&[T] where T: AsRef<str> + Sync + ToString`. Arrays, slices, `&Vec`s, `Vec`s and iterators of strings all work, so most calls compile unchanged. Migration: drop a turbofish such as `fetch_jwt_svids::<String>(...)`. An argument that relied on deref coercion to a slice, such as `&Arc<[String]>`, `&Arc<Vec<String>>` or `&Cow<[String]>`, no longer compiles: pass `&*x`, `x.iter()` or `x.as_ref()`. A returned token whose `aud` holds a value the caller did not request now fails the call with `DelegatedIdentityError::InvalidResponseField { field: "JWTSVID.token.aud" }` (see Security); before, it was returned. Migration: request every audience the token is meant for.
- `fetch_jwt_svids` fails with the new `DelegatedIdentityError::MissingRequiredField { field: "FetchJWTSVIDsResponse.svids" }` when the response has no JWT-SVID, as `spiffe` does for the Workload API. Before, it returned `Ok` with an empty list. SPIRE answers `PermissionDenied` instead of an empty response. Migration: none for SPIRE; handle the error where an empty list was handled.
- `fetch_jwt_svids` rejects more than `spiffe::svid::jwt::MAX_JWT_AUDIENCE_COUNT` (32) audience values with `InvalidRequest(DelegateAttestationRequestError::TooManyAudiences { count, .. })` before sending the request. Before, SPIRE issued a token whose `aud` `spiffe`'s parser rejects, so the call failed after the request with `JwtSvid(InvalidJson)`. Migration: request at most 32 audiences.

### Added

- `DelegatedIdentityError::MissingRequiredField { field }` and `InvalidResponseField { field }`, which report only the protocol field path, like `spiffe`'s `WorkloadApiError` variants of the same names.
- `DelegateAttestationRequestError::TooManyAudiences { count, .. }` (non-exhaustive).

### Security

- `DelegatedIdentityClient::fetch_jwt_svids` rejects the response with `DelegatedIdentityError::InvalidResponseField { field: "JWTSVID.token.aud" }` when a token's `aud` holds a value that was not requested. Before, a token for another audience was returned, and sending it could let the wrong receiver replay it. The rule is the one `spiffe` applies to Workload API fetches: the match is exact, and a token for a subset of the requested audiences is accepted. This is stricter than go-spiffe, which accepts a token that shares any one audience with the request. SPIRE returns the requested list. An empty audience list, or an empty value in it, is still rejected with `InvalidRequest(EmptyAudience)` before the request is sent.

- `DelegatedIdentityError::NotUnicodeEndpointSocket` no longer includes the raw `SPIRE_ADMIN_ENDPOINT_SOCKET` value, which can contain credentials, in `Display` or `Debug`. `Debug` shows `NotUnicodeEndpointSocket(<redacted>)`. The variant and its `OsString` field are unchanged.

### Documentation

- Documented that `fetch_x509_svid`, `stream_x509_svids`, `fetch_x509_bundles`, and `stream_x509_bundles` drop or do not scope the agent's `federates_with` field: the bundle sets they return cover every trust domain the agent tracks, not just the ones the delegated workload federates with. Do not build a workload's trust store directly from them.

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
