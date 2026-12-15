# Changelog

## [Unreleased]

Upgrading from 0.19: see the [migration guide](../docs/migration-spiffe-0.20.md).

From this release on, the crates follow the [stability and versioning policy](../STABILITY.md). Verification with a caller-supplied `JwtSignatureVerifier` (feature `jwt-verify`) is experimental under it.

### Breaking changes

- Error output and library logs no longer include the status message sent by the Workload API. `GrpcStatusError` formats as `gRPC status {code}` (`Debug` shows `message: <redacted>`), and so do the errors that wrap it: `TransportError::Status`, `WorkloadApiError::Transport`, `X509SourceError` and `JwtSourceError`. `WorkloadApiError::PermissionDenied` formats as `permission denied`. `source()` is no longer the `tonic::Status`; for a status produced locally, it returns that local cause, such as an I/O error. Migration: classify with `GrpcStatusError::code()` as before. Read the agent's text with `GrpcStatusError::message()` or the `PermissionDenied` field, and sanitize it before logging it.
- `X509SourceError::InitialSyncTimeout` and `JwtSourceError::InitialSyncTimeout` are now non-exhaustive struct variants with `last_error: Option<Box<Self>>`, the latest recoverable failure seen before the timeout. `Display` and `source()` include it. Migration: match `InitialSyncTimeout { .. }` or `InitialSyncTimeout { last_error, .. }`. See [Workload API startup](../docs/workload-api-startup.md).
- `Claims` no longer implements `Serialize` or `Deserialize`. Migration: get claims from a parsed `JwtSvid` with `claims()`.
- `JwtSvid::expiry()` and `Claims::exp()` return `std::time::SystemTime` instead of `time::OffsetDateTime` and `i64`, and `time` is no longer a public dependency. Parsing rejects an `exp` that `SystemTime` can't represent on the platform with `JwtSvidError::InvalidExpiration`. Migration: use `SystemTime`, or `duration_since(UNIX_EPOCH)` and `as_secs()` for Unix seconds. That gives a `u64`, and `duration_since` fails for an `exp` before the epoch, which parsing accepts; the migration guide shows how to keep signed seconds.
- Removed `X509BundleSet::bundle_for` and `JwtBundleSet::bundle_for`, deprecated since 0.9.0. Migration: use `get` or `get_ref`.
- `x509_source::ReconnectConfig`, `jwt_source::ReconnectConfig` and the root aliases `X509ReconnectConfig` and `JwtReconnectConfig` are no longer public; no public API used them. Migration: set backoff with the builders' `reconnect_backoff(min, max)`.
- `X509SourceError::ResourceLimitExceeded` and `JwtSourceError::ResourceLimitExceeded` are non-exhaustive. Migration: match `{ kind, limit, actual, .. }`.
- `JwtSvidError::InvalidAudience` is a non-exhaustive struct variant, `InvalidAudience { expected, actual }`, instead of `InvalidAudience(Vec<String>, Vec<String>)`. `expected` holds the audiences the caller accepts and `actual` the token's `aud` values, in the same order as before. `Display` is unchanged; `Debug` shows the field names. Migration: replace `InvalidAudience(expected, actual)` with `InvalidAudience { expected, actual, .. }`, or `InvalidAudience { .. }`.
- These struct variants are non-exhaustive, so they can gain fields in a minor release: `WorkloadApiError::MissingRequiredField` and `InvalidResponseField`, `TransportError::UnsupportedEndpointTransport`, `CertificateError::OversizedUriSan` and `TooManyCertificates`, `SpiffeIdError::SpiffeIdTooLong` and `TrustDomainTooLong`, `X509SvidError::UnparseableExtension` and `JwtSvidError::AuthorityAlgorithmMismatch`. Code outside the crate can no longer construct them, and patterns need `..`. Migration: write `MissingRequiredField { field, .. }` or `TooManyCertificates { .. }`. `CertificateError::TooManyUriSanEntries` is non-exhaustive too, but it is never returned and is deprecated (see Deprecated): remove the arm instead.
- A certificate whose subject alternative name extension can't be decoded fails with `CertificateError::ParseX509Certificate`, whose `source()` holds the parser's error, instead of `UnexpectedExtension` with the parser's `Debug` output (`unexpected X.509 extension: ParseError { ... }`) as its message. `CertificateError::UnexpectedExtension(String)` is now the non-exhaustive struct variant `UnexpectedExtension { oid }`, where `oid` is an `X509ExtensionId`, like `MissingX509Extension`. Migration: match `ParseX509Certificate` where `UnexpectedExtension` was matched for a malformed SAN, and write `UnexpectedExtension { oid, .. }` instead of `UnexpectedExtension(text)`.
- `JwtSvidError::InvalidJson` and `JwtSvidError::InvalidJoseHeader` carry the new `JwtSvidJsonError` instead of `JsonError`. It keeps only `kind()` (`JwtSvidJsonErrorKind`: `Syntax`, `Data` or `Eof`), `line()` and `column()`, formats as, for example, `invalid JSON syntax at line 1 column 8`, and has no `source()`. The JSON parser's message, which quoted the token's field names and values, is no longer available. Migration: match the new type, and decode the token to inspect the reported position. Bundle and authority JWK errors still carry `JsonError`.
- `JwtSvid` no longer implements `FromStr`. `token.parse::<JwtSvid>()` parsed the token without verifying its signature, like `parse_insecure`, but read like validation, so a server could accept a forged bearer token. Migration: replace `token.parse::<JwtSvid>()` (or `JwtSvid::from_str(token)`) with `JwtSvid::parse_insecure(&token)` for a token from a trusted source, such as the Workload API, or with `JwtSvid::parse_and_validate(&token, &bundles, audience)` to verify an untrusted one. Both take `&str`, so borrow an owned `String`.
- After an `X509SVIDResponse` whose SVID has an empty `bundle`, `X509Source` holds an empty bundle instead of the previous one for the trust domain of that SVID's leaf certificate and for the one its `spiffe_id` names (and, if the leaf is not valid, for every held SVID's trust domain), and `X509Source::is_healthy()` also requires the selected SVID's trust domain to have a bundle with at least one authority. Peers of the emptied trust domain fail validation, including in live `spiffe-rustls` configurations (which keep presenting the SVID), until a valid complete response arrives (see Security). Migration: alert on `state().last_rejection()` or the `update_rejected` metric; nothing changes for SPIRE agents in normal operation.
- After an `X509SVIDResponse` whose SVID has an empty `x509_svid` or `x509_svid_key`, `X509Source` no longer holds the SVIDs with the SPIFFE ID of that SVID's leaf certificate or of its `spiffe_id` (every held SVID if neither can be read). `svid()` then returns `NoSuitableSvid` if the selected SVID was dropped and no picker selects another one, `is_healthy()` returns `false`, and live `spiffe-rustls` configurations stop presenting it, until a valid complete response arrives (see Security). Migration: alert on `state().last_rejection()` or the `update_rejected` metric; nothing changes for SPIRE agents, which always send both.
- The JWT-SVID fetches of `WorkloadApiClient` take the same arguments as `JwtSource`'s: `fetch_jwt_svid(audience)` fetches the default identity and the new `fetch_jwt_svid_for(audience, &spiffe_id)` fetches one SPIFFE ID, with no `Option`. The same call expression now compiles against both. `WorkloadApiClient::fetch_jwt_svid` keeps its name with one argument fewer, so it can't be kept as a deprecated wrapper. Migration: replace `client.fetch_jwt_svid(audience, None)` with `client.fetch_jwt_svid(audience)`, and `client.fetch_jwt_svid(audience, Some(&id))` with `client.fetch_jwt_svid_for(audience, &id)`.
- `WorkloadApiClient::fetch_all_jwt_svids` takes only the audience and asks for every identity; the new `fetch_all_jwt_svids_for(audience, &spiffe_id)` asks for one. Migration: replace `fetch_all_jwt_svids(audience, None)` with `fetch_all_jwt_svids(audience)`, and `fetch_all_jwt_svids(audience, Some(&id))` with `fetch_all_jwt_svids_for(audience, &id)`.
- `WorkloadApiClient::fetch_jwt_svid_by_hint` takes `(audience, hint)`; the SPIFFE ID argument is gone, because the hint selects the SVID. Migration: replace `fetch_jwt_svid_by_hint(audience, None, hint)` with `fetch_jwt_svid_by_hint(audience, hint)`. For `Some(&id)`, drop the ID and compare `svid.spiffe_id()` with it if you need the check, or use `fetch_all_jwt_svids_for(audience, &id)` and select by `hint()`.
- Removed `WorkloadApiClient::fetch_jwt_token`. It returned the bearer token as a plain `String`, which is not zeroized and which `Debug` prints, without parsing it or checking its audience and subject, next to `JwtSvid::token()`, which does all that. Migration: replace `let token = client.fetch_jwt_token(audience, None).await?;` with `let svid = client.fetch_jwt_svid(audience).await?;` and use `svid.token()`, and `client.fetch_jwt_token(audience, Some(&id))` with `client.fetch_jwt_svid_for(audience, &id)` the same way. `token()` borrows the `JwtSvid`, so keep `svid` in scope while you use the token. A response that `fetch_jwt_token` returned and the typed fetch rejects (a token the parser rejects, an unrequested `aud` value, or a different subject) now fails.
- JWT-SVID fetches (`WorkloadApiClient` and `JwtSource`) return `WorkloadApiError::EmptyAudience` for an audience list with an empty value, such as `["receiver", ""]`, and `WorkloadApiError::TooManyAudiences` for more than 32 values, without sending the request. Before, the first was sent and SPIRE dropped the empty value; the second always failed after the request. Migration: filter out empty values before the call, and request at most `svid::jwt::MAX_JWT_AUDIENCE_COUNT` audiences.
- `TrustDomain::new`, and so `TryFrom<&str>`, `TryFrom<String>` and `FromStr` for `TrustDomain`, validate a SPIFFE ID input whole, as go-spiffe's `TrustDomainFromString` does, and fail with the error `SpiffeId::new` returns for it. Before, they returned the trust domain of a `spiffe://` URI and ignored its path, so `spiffe://example.org/../..`, `spiffe://example.org/%00`, `spiffe://example.org/a?x#y` and `spiffe://example.org/` (trailing slash) all gave `example.org`; they now fail with `DotSegment`, `BadPathSegmentChar` or `TrailingSlash`. Bare names, `spiffe://example.org` and IDs with a valid path are unchanged. Migration: pass a valid SPIFFE ID or a bare trust-domain name; drop a trailing slash from `spiffe://example.org/`.
- `BundleSource` and `SvidSource` are implemented for `&T` and `Box<T>`, and `SvidPicker` for `&'static T` and `Box<T>` (see Added). A crate that implemented one of these traits for both its own `MyType` and `&MyType` or `Box<MyType>` no longer compiles, because the impls overlap (E0119). Migration: if the reference or `Box` impl only forwarded to `MyType`, remove it; the new one forwards every call the same way. If it behaved differently, for example by filtering trust domains, move that behavior to a local wrapper type and implement the trait on the wrapper.

- `X509Source::shutdown()` and `JwtSource::shutdown()` honor the builder's `shutdown_timeout` (30 seconds by default) and return `Result<(), X509SourceError>` and `Result<(), JwtSourceError>`, as `shutdown_configured()` did. Before, `shutdown()` returned `()`, ignored the configured deadline and could wait indefinitely, so a service that set a short `shutdown_timeout` and called `shutdown()` on SIGTERM could overrun its grace period. When the deadline expires, the supervisor is aborted and joined, and `shutdown()` returns `ShutdownTimeout`. Migration: handle the `Result`, for example with `?` or by logging the error; `let () = source.shutdown().await;` no longer compiles, and a bare `source.shutdown().await;` warns about an unused `Result`. To keep the old unbounded wait, build the source with `.shutdown_timeout(None)`; `shutdown()` then never aborts and always returns `Ok(())`. `shutdown_with_timeout(duration)` is unchanged.
- `X509Source` and `JwtSource` `build()` panic in the caller when the current Tokio runtime has no time driver (a runtime built with `enable_io()` but without `enable_time()`), before contacting the Workload API. Before, `build()` returned a healthy source, and its supervisor panicked on the first reconnect: the source closed for good, and the only signal was a panic message on a worker thread. Tokio exposes no non-panicking check for the time driver, so this is a panic, not an error. Their rustdoc and the README now list the runtime requirements: the I/O and time drivers, and a build-time runtime that outlives the source and keeps being polled. Migration: build sources on a runtime with both drivers: `#[tokio::main]`, or `enable_all()` (or `enable_io()` and `enable_time()`) on a runtime you build yourself.

- `X509Svid::parse_from_der` and `parse_from_der_with_hint` reject an SVID whose private key doesn't match the leaf certificate's public key, including a key of another type or elliptic curve, with the new `X509SvidError::PrivateKeyMismatch`. They also reject a key whose match can't be checked with the new `X509SvidError::UnsupportedPrivateKey`: a key that is neither RSA nor EC, such as Ed25519, and an EC key whose encoding omits its optional public key. The Workload API client, `X509Source` and `spire-api` parse SVIDs with them, so a response holding such an SVID is rejected as a whole, as for other invalid SVIDs: `X509Source` keeps its last accepted material and reports `last_rejection()` as `InvalidSvid` (see Security). Before, the SVID was accepted and the first TLS handshake or key load that used it failed. Nothing changes for SPIRE, which issues RSA and EC keys and encodes EC keys with their public key. Migration: pair each certificate with its own key, and use RSA or EC keys, encoded with their public key as Go, OpenSSL, ring and RustCrypto do by default.

- `WorkloadApiClient::validate_jwt_token` checks the agent's answer instead of returning every token the agent accepts (see Security). After a successful `ValidateJWTSVID` call it fails with `WorkloadApiError::JwtSvid(JwtSvidError::InvalidAudience { .. })` when the token's `aud` doesn't contain the requested audience, with `WorkloadApiError::JwtSvid(JwtSvidError::Expired)` (new) when the token's `exp` is at or before the current time, with `WorkloadApiError::JwtSvid(JwtSvidError::NotYetValid)` (new) when a present `nbf` is after it, with `WorkloadApiError::JwtSvid(JwtSvidError::InvalidNotBefore)` when a present `nbf` is not a `NumericDate` offline verification accepts, and with `WorkloadApiError::InvalidResponseField { field: "ValidateJWTSVIDResponse.spiffe_id" }` when the response's `spiffe_id` is not the token's `sub`. The time checks have no clock-skew leeway, as in offline verification, while SPIRE accepts a token up to one minute after its `exp` or before its `nbf`: such a token was accepted and is now rejected. Nothing else changes for SPIRE, which checks the audience and times and returns the token's subject. Migration: handle these errors like a rejection by the agent.
- The `jwt-verify` feature set is restructured around a new backend-free `jwt-verify` feature, and enabling both backends no longer fails to compile. `jwt-verify` compiles the offline-verification machinery with no signature backend and adds `JwtSvid::parse_and_validate_with_verifier`, which takes a caller-supplied `JwtSignatureVerifier`: an embedder runs the signature check with its own crypto implementation, for example the system OpenSSL module in a FIPS deployment, while this crate keeps the header, claims, authority, audience and temporal policy. `jwt-verify-rust-crypto` and `jwt-verify-aws-lc-rs` keep their meaning and now include `jwt-verify`. The `compile_error!` on enabling both is gone: `parse_and_validate` returns `JwtSvidError::AmbiguousCryptoProvider` at runtime when both are compiled in and no `jsonwebtoken` process default is installed, as it already did when another crate enabled the second backend (see Security). `JwtSvidError::JwtVerifyNotEnabled` is removed; no code path returned it. Without a backend feature, `parse_and_validate` returns the new `JwtSvidError::NoCryptoProvider` for every token, before any input is read; verification is then available through `parse_and_validate_with_verifier`. `NoCryptoProvider` exists only with `jwt-verify`. Migration: with only `jwt` or `jwt-source`, remove the `JwtVerifyNotEnabled` arm. With `jwt-verify`, match `NoCryptoProvider` where `JwtVerifyNotEnabled` was matched, enable exactly one backend, or pass a `JwtSignatureVerifier`.
- `JwtSvid::parse_and_validate` and `parse_and_validate_with_verifier` apply the same header, claims, authority, audience and time checks, and several inputs changed error on the built-in path. Only the signature check depends on the verifier: a caller verifier that can't use the token's algorithm or key fails it with `InvalidToken` of kind `Other`, where the built-in backend may accept it. A wrong audience returns `JwtSvidError::InvalidAudience { .. }` on both paths, like `WorkloadApiClient::validate_jwt_token`, instead of `InvalidToken(AudienceMismatch)` on the built-in path; `JwtVerificationErrorKind::AudienceMismatch` is deprecated and no longer returned. A duplicate `iss` key rejects during claims parsing with `InvalidJson`, like a duplicate `sub` or `exp`; the `iss` value itself stays unvalidated. A signature segment that is not canonical base64url returns `InvalidBase64` on both paths. A decodable signature of the wrong length for the algorithm and key (64 bytes for ES256, 96 for ES384, the modulus size for RSA) returns `InvalidToken` with kind `Other`, checked before either path verifies. A correctly signed token with a negative `exp` returns `InvalidToken` with kind `Expired`, not `Other`. An RSA authority whose exponent is even, 1, or above `2^33 - 1` returns `InvalidAuthorityKeyComponent("e")` before any verifier runs (see Security). Migration: match `InvalidAudience { .. }` for audience failures and treat kind `AudienceMismatch` as unreachable.
- `JwtVerificationError` reports by kind: `Display` prints the kind's text only ("token expired", "invalid signature", ...) and never text derived from the token, and `Debug` prints the kind without the backend's error. When a verification backend reported the failure, its own error is kept as `source()`: the backend error type is not part of this crate's public API and may change between releases, and logging the source chain can still expose backend error text, which may quote token bytes. The audience and temporal decisions moved out of the backend entirely: the built-in path now runs only the signature check, through the verifier of the resolved `jsonwebtoken` crypto provider, so claims validation is this crate's alone. That verifier must report the token's algorithm, or the token rejects with kind `Other`, so a custom provider installed as the process default cannot answer for another algorithm; a failed signature check keeps the backend's error as `source()`. Migration: classify with `kind()` and sanitize `source()` chains before logging them.

### Deprecated

Deprecated items still work and are removed at the earliest in the next scheduled breaking release, at least six months from now.

- `JwtSource::fetch_jwt_svid_with_id(audience, Option<&SpiffeId>)`. Migration: replace `fetch_jwt_svid_with_id(audience, None)` with `fetch_jwt_svid(audience)`, and `fetch_jwt_svid_with_id(audience, Some(&id))` with `fetch_jwt_svid_for(audience, &id)`.
- `X509Source::shutdown_configured()` and `JwtSource::shutdown_configured()`. They forward to `shutdown()`, which now does the same. Migration: call `shutdown()`.
- `constants::DEFAULT_SVID`, a name for `0`. Migration: use `X509Context::default_svid()`, or index `0`.
- `constants::SPIFFE_SOCKET_ENV`, a duplicate of `workload_api::endpoint::WORKLOAD_API_ENDPOINT_ENV`. Migration: use `WORKLOAD_API_ENDPOINT_ENV`, which needs the `workload-api-x509` or `workload-api-jwt` feature; without them, use the literal `"SPIFFE_ENDPOINT_SOCKET"`.
- `WorkloadApiClient::new_with_channel`, `WorkloadApiClient::new_with_channel_and_interceptor` and `InterceptorFn`. They take `tonic` types, which tie `spiffe`'s API to `tonic`'s releases. Migration: for a Unix socket or plain TCP endpoint, use `WorkloadApiClient::connect_to` or `connect_env`. For a custom transport such as TLS, or per-RPC metadata, a client builder without `tonic` types is planned for a 0.20.x release. All three stay until it ships.
- `CertificateError::MultipleSpiffeIds` and `CertificateError::TooManyUriSanEntries`, which are never returned: a certificate with a second URI SAN, of any scheme, fails with `MultipleUriSanEntries`. Migration: match `MultipleUriSanEntries`, or remove the arm.
- `JwtVerificationErrorKind::AudienceMismatch`, which no code path returns. A wrong audience fails with `JwtSvidError::InvalidAudience { .. }` on both verification paths, like `WorkloadApiClient::validate_jwt_token`. Migration: match `InvalidAudience { .. }`.

### Changed

- `transport::connect` and `transport::connector` are hidden from the documentation and no longer part of the supported API. They return a `tonic` channel and exist for `spire-api`, which shares this crate's transport. They still compile.
- Without `.endpoint(...)` or `.client_factory(...)`, source `build()` reads `SPIFFE_ENDPOINT_SOCKET` once, before connecting, and uses that endpoint for the life of the source. An unset or invalid value now fails immediately with `Source(MissingEndpointSocket)`, `Source(NotUnicodeEndpointSocket(_))` or `Source(Endpoint(_))` instead of retrying until a timeout. An agent that isn't reachable yet is still retried. Custom factories and `WorkloadApiClient::connect_env()` are unchanged.
- The `jwt-verify-rust-crypto` backend accepts RSA authorities larger than 4096 bits, up to the 8192-bit token signature limit, like `jwt-verify-aws-lc-rs`.
- A `NoIdentityIssued` error read from an open material stream is recorded as `MetricsErrorKind::NoIdentityIssued` instead of `StreamError`.
- `X509Source` and `JwtSource` record one `MetricsErrorKind` per event. A Workload API response the client could not parse (an invalid SVID, bundle or trust domain, or an empty `svids` list), which the source already counted in `state().consecutive_rejections()`, is recorded as `UpdateRejected` instead of `StreamError`. A `PERMISSION_DENIED` from the material RPC, which withdraws the source's material, is recorded as the new `PermissionDenied` instead of `StreamConnect` or `StreamError`, during initial synchronization and steady state. Migration: alert on `update_rejected` for rejected responses and on `permission_denied` or `no_identity_issued` for withdrawals.
- An accepted `X509Source` update whose selected SVID is missing or expired per the local clock also records `MetricsErrorKind::NoSuitableSvid`, after `record_update()`, and logs a warning with the SPIFFE ID and expiry. The update is still published. A held SVID that expires without a new update records nothing; check `svid()` or `is_healthy()`.
- `MetricsErrorKind::NoIdentityIssued` comes after every 0.19 kind in both enums, so each 0.19 discriminant keeps its value. Discriminant values are not stable: label metrics with `as_str()`.
- After an open stream re-delivers unchanged material and then fails or ends, `X509Source` and `JwtSource` keep backing off instead of reconnecting at the minimum backoff. The backoff resets only after a stream applies an update or stays open for the maximum backoff (10 seconds by default). Before, an agent or proxy that kept closing streams after re-sending the current material got a new stream about every 200 ms.
- Source logs: repeated failures, during initial synchronization and later, including stream errors, stream ends and rejected responses, are logged at `warn` for the first three in a row, then at `debug`, with another `warn` every five minutes while they continue; a failure of another kind is logged at `warn` and restarts the three warnings. Each line carries `consecutive_failures`, which counts failures of every kind since the last success, and the outage duration. The end of an outage is logged at `info` with the count and duration, and reconnects after a stream that failed quickly are logged at `debug`. A withdrawal is logged once at `warn` and its reauthorization once at `info`. A repeated empty-bundle rejection is logged at `debug` instead of not at all. A failure to create the client names the endpoint the source resolved (`unix:` path or `tcp://` address; never user info, which endpoints can't contain). The per-attempt "no identity issued" backoff messages are logged at `debug`.
- Requires `serde_json` 1.0.118 or later (`jwt` and the features that include it) and `tokio-util` 0.7.5 or later (the Workload API features). The previous `1` and `0.7` requirements admitted versions that don't compile: with `serde_json` 1.0.117 or earlier, `jsonwebtoken` 12 fails to build (`serde_json::Value: Hash` is not satisfied), and with `tokio-util` before 0.7.5, `tonic` 0.14 fails to build. Cargo kept an older locked version, so a project that already locked one failed when it added `spiffe`. Migration: none; run `cargo update -p serde_json -p tokio-util` if Cargo reports a conflict.
- Enables `tokio`'s `macros` feature with the Workload API features, because the sources use `tokio::select!`. `tonic` already enabled it, so the dependency graph doesn't change.
- `arc-swap` and `fastrand` come with `x509-source` and `jwt-source`, which use them, instead of with every Workload API feature. `workload-api-x509`, `workload-api-jwt` and `workload-api` no longer compile them.
- docs.rs shows the cargo feature that each feature-gated item needs ("Available on crate feature `x509-source` only").

### Added

- `x509-verify` feature with `svid::x509::verify_chain`, which authenticates a peer's X.509-SVID chain against the bundle of the leaf's trust domain, like go-spiffe's `x509svid.ParseAndVerify`, and returns a `VerifiedX509Svid` with the peer's SPIFFE ID and the verified path. A bundle authority anchors a path only while its validity period covers the verification time, and only if its `BasicConstraints` has `cA=true` (only a version 1 certificate may omit it) and its `KeyUsage`, if present, includes `keyCertSign` in minimal DER; other authorities are skipped. An authority with a `pathLenConstraint` of `n` anchors only paths with at most `n` intermediates, counting every intermediate. A longer path fails with `X509VerificationErrorKind::PathTooLong` when that is the most specific failure webpki finds; an expired or not-yet-valid certificate, a bad signature, a signature algorithm mismatch, a key purpose (EKU) failure or a name constraint violation on another candidate path is reported instead. An authority whose path length cannot be read, such as one over `u32::MAX`, is skipped. This follows go-spiffe, except that go-spiffe also accepts an authority whose `KeyUsage` has no bits set or is not minimally encoded: the X509-SVID specification requires signing certificates to set `keyCertSign`, and intermediates already need the minimal encoding. Callers pass the signature algorithms in `X509VerifyOptions`, so the feature adds no crypto backend. It doesn't authorize the peer. `X509SvidError` gains feature-gated variants for bundle lookup, chain and clock failures.
- Experimental `broker-api-server` feature, which adds the generated `spiffe.broker` server to `broker-api`: the `Api` trait and the `ApiServer` service in `broker_api::pb::spiffe::broker::api_server`. A provider implements `Api`, and so does a fake provider in a broker's tests. Each method that the provider does not implement answers `Unimplemented`, so an RPC added to the Broker API does not break a provider. The generated server does not check the security header or the caller's SPIFFE ID; the provider must check both. Without the feature, the compiled code does not change.
- `Claims` exposes the full JWT-SVID claim set: `nbf()` and `iat()` as `SystemTime`, converted like the offline `nbf` check (on Windows, to 100-nanosecond resolution; a time `SystemTime` can't represent is `JwtClaimError::InvalidValue`), plus `iss()`, `jti()`, and `claim(name)` for any other claim as a `serde_json::Value`. An absent claim returns `Ok(None)`, and a present claim that can't be read returns the new `JwtClaimError`; the token is still accepted. A repeated top-level claim name returns `JwtClaimError::Duplicate`, except for `sub`, `aud`, `exp` and `iss`, whose repetition already fails parsing with `JwtSvidError::InvalidJson`, and a claim whose value holds an object that repeats a member name, at any depth, returns `JwtClaimError::DuplicateMember` naming the top-level claim; other claims stay readable. Trust the claims after `parse_and_validate`, `validate_jwt_token` or a fetch from a trusted Workload API, not after `parse_insecure` alone. Equality compares every retained claim. The `jwt` feature enables `serde_json/raw_value`, which adds no crate.
- `X509SourceState::last_rejection()` and `consecutive_rejections()` report Workload API responses rejected after initial synchronization. A rejection keeps the current material, except an SVID with an empty `bundle`, which drops the held bundles of the trust domains it may have been for, or an empty certificate or key, which drops the held SVIDs it may have been for (see Security). The next accepted response clears it.
- `JwtSourceState::last_rejection()` and `consecutive_rejections()`, with the new `jwt_source::JwtUpdateRejection`, report rejected JWT bundle responses. A rejection keeps the current bundles, except an empty `bundles` map, which also drops them, and a zero-length value in it, which drops that trust domain's bundle (see Security). `JwtSource::is_healthy()` doesn't look at rejections, like `X509Source::is_healthy()`; it returns `false` after an empty map because no authority is left. The struct variants of `X509UpdateRejection` and `JwtUpdateRejection` are non-exhaustive; match them with `..`.
- `WorkloadApiClient::fetch_jwt_svid_for` and `JwtSource::fetch_jwt_svid_for` fetch a JWT-SVID for one SPIFFE ID, and `WorkloadApiClient::fetch_all_jwt_svids_for` fetches every JWT-SVID for one SPIFFE ID. Each rejects the response if a token's subject differs from the ID.
- `WorkloadApiError::EmptyAudience` and `WorkloadApiError::TooManyAudiences { count, .. }`. Every `WorkloadApiClient` and `JwtSource` JWT-SVID fetch returns `EmptyAudience` for an empty audience list or an empty value in it (`["receiver", ""]`, `[""]`), and `TooManyAudiences` for more than `svid::jwt::MAX_JWT_AUDIENCE_COUNT` (32, now public) values, without sending the request. `JwtSource` wraps them in `FetchJwtSvid` and doesn't create a client. This is the check `spire-api` applies to delegated requests. Before, the request went to the agent: SPIRE drops empty values and rejects an empty list, which the agent reports as `Unavailable`, so `JwtSource` reconnected and retried a caller error; with more than 32 audiences SPIRE issued a token whose `aud` the parser then rejected as `InvalidJson`.
- `JwtSvidError::Expired` and `JwtSvidError::NotYetValid`, returned by `WorkloadApiClient::validate_jwt_token` for an expired or not yet valid token. `JwtSvidError::InvalidNotBefore` and `JwtSvidError::InvalidVerificationTime` no longer require a `jwt-verify-*` feature; `validate_jwt_token` returns them for a malformed `nbf` and for a clock before the Unix epoch or out of range.
- `MetricsErrorKind::NoIdentityIssued` (`"no_identity_issued"`), recorded for `X509Source` and `JwtSource` when the material RPC reports that no identity is issued. `InitialSyncFailed` is still recorded once per failed initial attempt.
- `MetricsErrorKind::PermissionDenied` (`"permission_denied"`), recorded for `X509Source` and `JwtSource` when the material RPC fails with `PERMISSION_DENIED` (other than "no identity issued"), which withdraws the source's material. `InitialSyncFailed` is still recorded once per failed initial attempt.
- `BundleSource` and `SvidSource` for `&T` and `Box<T>`, and `SvidPicker` for `&'static T` and `Box<T>`, where `T` implements the trait and may be unsized. They forward every call, so a `Box<dyn SvidPicker>` chosen at runtime can be passed to `X509SourceBuilder::picker`, and a borrowed or boxed bundle or SVID source can be passed where one is taken by value.
- `WorkloadApiClient::stream_x509_contexts`, `stream_x509_svids`, `stream_x509_bundles` and `stream_jwt_bundles` declare `Unpin` in their return types. The streams were already `Unpin`; now a compatible release can't take it away, so `while let Some(update) = stream.next().await` keeps compiling without `pin!`.
- `jwt-verify` feature: `JwtSvid::parse_and_validate_with_verifier` verifies a JWT-SVID with a caller-supplied `JwtSignatureVerifier`, for embedders that run the signature check with their own crypto implementation, such as the system OpenSSL module in a FIPS deployment. Everything except the signature check (header, claims, authority, audience and temporal policy) is enforced by this crate and is identical across verification backends; the trait's documentation states the verifier's contract (raw `R || S` ECDSA signatures, RSASSA-PKCS1-v1_5 and RSASSA-PSS parameters, fail closed on unsupported algorithms). `JwtSignatureError` wraps the verifier's own error with the constructor matching the failure (`invalid_signature`, `unsupported_algorithm` or `invalid_key`), and `kind()` reports that category; spiffe keeps the error as the `source()` of the reported `InvalidToken` error. Only `invalid_signature` classifies the `InvalidToken` as `JwtVerificationErrorKind::InvalidSignature`; the other kinds report `Other`, because a verifier that rejects the algorithm or the key has not seen a forged signature. `jwt-verify-rust-crypto` and `jwt-verify-aws-lc-rs` include the feature.

### Fixed

- Unix endpoint paths are percent-decoded once, so `agent%20sock` and a literal space select the same socket, and `.` and `..` are left for the operating system to resolve. Malformed escapes, encoded slashes (`%2F`), encoded NUL, non-UTF-8 bytes, raw ASCII controls, leading or trailing spaces, and empty user info such as `unix://:@/tmp/api.sock` (`HasUserInfo`) are rejected, with the new `EndpointError` variants `UnixBadPercentEscape`, `UnixEncodedSeparator`, `UnixEncodedNul`, `UnixPathNotUtf8` and `UnixInvalidCharacter`. A percent-encoded control other than NUL, or an encoded space, is path data. Migration: don't decode the path yourself, and write a literal `%` in a socket name as `%25`.
- `WorkloadApiError::NotUnicodeEndpointSocket` no longer shows the raw `SPIFFE_ENDPOINT_SOCKET` value, which can contain credentials, in `Display` or `Debug`.
- Typed JWT-SVID fetches, including `JwtSource`, reject a response with `InvalidResponseField` when a token's subject differs from the requested SPIFFE ID.
- SPIFFE ID extraction and local X.509-SVID admission reject malformed URI SAN entries with `CertificateError::ParseX509Certificate` instead of ignoring them, and trailing data inside the Subject Alternative Name extension. Local X.509-SVID admission also rejects trailing data inside Basic Constraints and Key Usage; SPIFFE ID extraction alone (`cert::spiffe_id_from_der`, `Certificate::spiffe_id`) doesn't read them.
- `X509Source` publishes a new context, with a new revision, when the Workload API's default SVID changes, even if a custom picker selects the same credential.
- Workload API bundle maps are rejected when a key is a SPIFFE ID with a path (pathless IDs and bare trust domain names are still accepted) or when two keys name the same trust domain. X.509 contexts also reject a federated bundle for the local trust domain and conflicting local bundles. A source discards the whole update and keeps its last accepted material.
- `JwtSvidError::AuthorityNotFound` no longer shows the key ID, which comes from the unverified token header, in `Display` or `Debug`; `Debug` shows `AuthorityNotFound(<redacted>)`. The `String` field is unchanged.
- `X509Source` and `JwtSource` raise a `reconnect_backoff(min, max)` value below 1 ms to 1 ms when they are built. Before, a `min` below 1 ms, such as `Duration::ZERO` or `Duration::from_micros(500)`, made every reconnect delay zero whatever `max` was, so while the agent was down or kept failing the source reconnected in a tight loop, using a full core and flooding the agent socket. The delay now starts at 1 ms or more and grows to `max`.
- Concurrent `JwtSource` JWT-SVID fetches that fail on the same Workload API client with a retryable error share one replacement client. Before, each fetch built its own replacement in turn, so after an agent restart N waiting fetches opened N new connections.
- `X509SourceUpdates::changed` and `JwtSourceUpdates::changed` no longer return the same sequence number twice. When the source published an update while `changed()` was returning, it returned the new sequence number but left it unseen, so the next `changed()` returned it again at once, and a caller that reloads on each notification reloaded twice.
- `X509SourceUpdates::changed` and `JwtSourceUpdates::changed` return an update published before the source closed before they return `Closed`. Before, `changed()` could return `Closed` while `last()` already showed the unseen sequence number: always after the last source handle dropped, and when the source published and closed while `changed()` was checking for updates. It now returns that sequence number once, then `Closed`.
- `X509SourceUpdates::wait_for` and `JwtSourceUpdates::wait_for` mark the sequence number seen when the predicate already holds for it. Before, the next `changed()` returned that same sequence number again at once.
- `X509Source::state()` and `JwtSource::state()` no longer pair a closed source with an older snapshot. When the source published a new revision and closed while `state()` was reading, the result could report `is_closed()` with the revision before that publication.

### Security

- Offline JWT-SVID verification enforces the same claims policy on both entry points. `parse_and_validate` no longer runs `jsonwebtoken`'s own claims validation: this crate parses the claims and checks the audience and times itself, so the two paths cannot drift. A duplicate `iss` key rejects during claims parsing, like a duplicate `sub` or `exp`, before any signature verification; before, the last value won. The single clock reading is now taken after signature verification: a caller-supplied verifier may take much longer than the built-in backends (for example a busy HSM), and a token must not be accepted after its `exp` because the clock was read before that call.
- The signature segment is decoded and its length checked in shared code before either path verifies. Text that is not canonical base64url rejects with `InvalidBase64`, and a decodable signature whose length doesn't match the algorithm and key (64 bytes for ES256, 96 for ES384, the modulus size for RSA) rejects with `InvalidToken` with kind `Other`, so neither path reports `InvalidSignature` for a malformed signature and a caller-supplied verifier never sees one of the wrong length.
- An RSA authority whose exponent is even, 1, or above `2^33 - 1` rejects with `InvalidAuthorityKeyComponent("e")`, and one with an even modulus with `InvalidAuthorityKeyComponent("n")`, before any verifier runs. The exponent range is what both compiled backends' key factories accept; exponent 3 stays supported. Until now both were only checked by the backend key factory, so a caller-supplied verifier built on raw primitives could have accepted an authority with exponent 1, under which every signature is trivially forgeable, or an even modulus.
- `JwtSvid::parse_and_validate` returns the new `JwtSvidError::AmbiguousCryptoProvider` instead of panicking when another crate in the build enables a second crypto backend of `jsonwebtoken`, for example `aws_lc_rs` next to `jwt-verify-rust-crypto`'s `rust_crypto`, and no process default is installed. Cargo combined the two, `jsonwebtoken` could not pick a provider, and every verification panicked, including one of an unauthenticated token; with `panic = "abort"` each such request ended the process. spiffe's former compile-time check that only one `jwt-verify-*` feature is enabled could not see another crate's features. `cargo tree -e features -i jsonwebtoken` shows which crate enabled the second backend.
- `Certificate::try_from`, `Certificate::spiffe_id`, `cert::spiffe_id_from_der`, `X509Svid::parse_from_der`, `X509Bundle::parse_from_der`, `X509Bundle::from_x509_authorities` and `X509Bundle::add_authority` reject a certificate with unsigned bytes outside its `tbsCertificate`, with `CertificateError::ParseX509Certificate`: bytes after `signatureValue` inside its outer SEQUENCE, an outer `signatureAlgorithm` that differs from the TBS `signature` field (including bytes in or after its parameters), or a non-minimal length on the outer SEQUENCE or one of its members. Before, x509-parser dropped or ignored those bytes and the certificate was accepted and stored with them, against the rule that trailing bytes are never part of a certificate. They are not covered by the signature, and peer verification already rejected such a certificate, as Go's `crypto/x509` and webpki do for the algorithm mismatch and the non-minimal lengths. Go accepts bytes after `signatureValue`, so a certificate go-spiffe loads can be rejected here. **An SVID or bundle holding such a certificate is now rejected**, including in a Workload API response, as other malformed certificates are. Migration: fix the issuer that pads its certificates.
- Upgraded to `jsonwebtoken` 12, removing the `jwt-verify-rust-crypto` dependency path affected by [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html).
- Offline JWT-SVID verification requires `aud` and checks for an exact, case-sensitive audience match after signature verification.
- JWT-SVID parsing and offline verification reject compact tokens over 176,130 bytes, or signature segments over 1,366 encoded bytes, before decoding or looking up a bundle. The signature limit allows 8,192-bit RSA keys.
- JWT-SVID fetches (every `WorkloadApiClient` and `JwtSource` method that returns a `JwtSvid`) reject the response with `WorkloadApiError::InvalidResponseField { field: "JWTSVID.svid.aud" }` when a token's `aud` holds a value that was not requested. Before, a token for another audience was returned, and sending it could let the wrong receiver replay it. The match is exact, and a token for a subset of the requested audiences is accepted. This deliberately differs from go-spiffe, which accepts a token that shares any one audience with the request, so a token that also names an unrequested receiver would still pass. SPIRE returns the requested list. spire-api's delegated `fetch_jwt_svids` applies the same rule.
- JWT-SVID parsing and offline verification reject a JOSE header or claim set that is a JSON array with `JwtSvidError::InvalidJoseHeader` or `InvalidJson`, as RFC 7519 §7.2 requires objects. Before, parse-only APIs and typed Workload API fetches filled the fields from the array by position and accepted the token.
- JSON errors from a JWT-SVID's header or claims no longer show text from the token. Before, `Debug` and the `source()` chain of `JwtSvidError::InvalidJson` and `InvalidJoseHeader` quoted the offending field name or value unescaped, including newlines, terminal escapes and the `kid` that `AuthorityNotFound` hides, before the signature was checked.
- `JwtSource` no longer keeps trusting its previous JWT bundles after a `FetchJWTBundles` response with an empty `bundles` map. The response is still rejected (`last_rejection()` reports `MissingRequiredField`), but the source now holds an empty set, as the Workload API requires: `bundle_for_trust_domain` returns `None`, `JwtSvid::parse_and_validate` fails and `is_healthy()` returns `false` until a valid complete response arrives. When this drops held bundles, the revision advances with an update notification; a repeated empty response, or one during a withdrawal, doesn't advance it again. A withdrawal stays in place. A zero-length value in the map is handled the same way for its trust domain: the response is rejected with the same `MissingRequiredField` (in 0.19, it failed as a JWT bundle parse error and the source kept that trust domain's previous keys; direct `WorkloadApiClient` calls still report it that way), the source removes that trust domain's bundle, and the rest of the response is not applied, so every other trust domain keeps its last accepted bundle. The value's key is read as in an accepted response (a trust domain name or a SPIFFE ID without a path); if it can't be read, the value could be for any trust domain, so every held JWT bundle is dropped, as for an empty map. The rejection is recorded as `MetricsErrorKind::UpdateRejected` instead of `StreamError`, and the stream stays open. SPIRE always sends the local trust domain's bundle, so this affects only non-conforming servers. Malformed and over-limit responses still keep the last accepted bundles. For an empty map, go-spiffe ends in the same state but installs the empty set as a successful update, with no error or diagnostic.
- `X509Source` no longer keeps trusting a trust domain's previous bundle after an `X509SVIDResponse` in which an SVID of that trust domain has an empty `bundle`. The response is still rejected (`last_rejection()` reports `MissingRequiredField` for `X509SVID.bundle`), but the source now replaces the held bundles that the empty value may replace with empty ones, as the Workload API requires: that of the trust domain of the SVID's leaf certificate, which keys the bundle when a response is accepted, and that of the trust domain its `spiffe_id` names, which nothing compares with the certificate, whether a held SVID is in that trust domain or it is only federated. The leaf is parsed and validated as `X509Svid::parse_from_der` does, without the private key; if it is not valid, such as one with bytes outside its signature, a CA flag, no `digitalSignature` key usage or a SPIFFE ID without a path, every held SVID's trust domain is emptied too, since the bundle could have been for any of them. Every SVID with an empty `bundle` in the response adds its trust domains. No bundle is added for a trust domain the source doesn't hold. Until a valid complete response arrives, `bundle_for_trust_domain` returns a bundle with no authorities for it, `svid::x509::verify_chain` fails with `X509SvidError::InvalidChain` for its peers, `spiffe-rustls` mTLS configurations reject them with `NoBundle` while still presenting the SVID (also without federated bundles), `is_healthy()` returns `false` if it is the selected SVID's trust domain, and, when this empties a held bundle that had authorities, the revision advances with an update notification. A repeated empty value, or one during a withdrawal, doesn't advance it again. The rest of the rejected response is not applied: the held SVIDs stay, every other bundle keeps its last accepted value even if the response's `federated_bundles` omits it, and a withdrawal stays in place. The rejection is recorded as `MetricsErrorKind::UpdateRejected` instead of `StreamError`, and the stream stays open instead of reconnecting, as for `JwtSource`. SPIRE builds the field from the local bundle's X.509 authorities, which are not empty in normal operation, so this affects only non-conforming servers. Malformed and over-limit responses, and an empty `svids` list, still keep the last accepted material. go-spiffe instead installs the response as a successful update with no error or diagnostic, so its bundle set becomes the response's.
- `X509Source` no longer keeps an SVID after an `X509SVIDResponse` in which the SVID for that identity has an empty `x509_svid` (certificate chain) or `x509_svid_key`. Before, the response was rejected through the ordinary path and the source kept the held SVID, so TLS configurations kept presenting an identity the agent had replaced with an empty value, which the Workload API forbids (§4.4). The response is still rejected (`last_rejection()` reports `MissingRequiredField` for the field `WorkloadApiClient` callers see: `X509SVID.x509_svid` or `X509SVID.x509_svid_key`, or `X509SVID.bundle` if an SVID's bundle is empty too, or an earlier SVID's empty `X509SVID.spiffe_id`), but the source now removes every held SVID with the SPIFFE ID of that SVID's leaf certificate, parsed and validated as `X509Svid::parse_from_der` does without the private key, or with the one its `spiffe_id` names; if neither can be read, every held SVID is removed. A configured picker then selects among the SVIDs left; without a picker, `svid()` returns `NoSuitableSvid` if the selected SVID was removed, rather than promote another identity. When this removes a held SVID outside a withdrawal, the revision advances with an update notification, so `spiffe-rustls` configurations stop presenting it: new handshakes fail and `TlsStatus` is unavailable, as for an expired SVID. The bundles and the other SVIDs stay, a withdrawal stays in place (the hidden SVIDs are removed without a new revision), and an SVID with both an empty bundle and an empty certificate or key drops both in one revision. The rejection is recorded as `MetricsErrorKind::UpdateRejected`, as before, and the stream now stays open instead of reconnecting. Initial synchronization still rejects such a response and retries. SPIRE always sends the certificate and key, so this affects only non-conforming servers.
- With a picker set, `X509Source` no longer keeps using removed SVIDs and bundle authorities while the picker runs. Before, after an accepted response that removed a bundle, an authority or an SVID, or a rejected response with an empty certificate or key, `svid()`, `x509_context()`, `state()`, the bundle getters and `spiffe-rustls` handshakes kept using the removed material until the picker returned; for accepted responses, this was also the case in 0.19. The source now publishes the response's material, or the rejection's drops, before it calls the picker. Until the picker returns, the selected SVID stays selected only if the source still holds it, and `svid()` otherwise returns `NoSuitableSvid`, so a rotation of the selected SVID has no selected SVID for that time. A withdrawn source doesn't call the picker, so a response that reauthorizes it keeps only the SVID selected before the withdrawal. If the picker then selects another SVID, the source publishes that selection as a further revision, so one response can advance the revision by two. The picker is a selection preference among authorized SVIDs, not an authorization control. Sources without a picker are unchanged.
- `WorkloadApiClient::validate_jwt_token` no longer trusts the agent's answer, as every JWT-SVID fetch already doesn't. After the agent accepts the token, the method checks locally that the token's `aud` contains the requested audience and that the token is within its `exp` and `nbf`, as go-spiffe's `ValidateJWTSVID` does by re-parsing the token with the audience and the clock, and that the response's `spiffe_id` is the token's `sub`, which go-spiffe doesn't check. A present `nbf` that offline verification would reject fails closed, although `parse_insecure` accepts it. Before, an agent that answered success for a token issued to another receiver, an expired one or one not yet valid, made the method return `Ok`, and a server that authenticated peers with it accepted the token. The signature is still verified only by the agent. No error includes the token; see Breaking changes.
- X.509-SVID parsing checks that the private key matches the leaf certificate, as go-spiffe's `x509svid.Parse` does; see Breaking changes. The SVID comes from the local agent, which is trusted, so this is hardening and no advisory is issued: before, a mismatched SVID was accepted and failed only when used, with an error that didn't name the cause. Neither new error shows key material. The comparison reads the public key from the key's own encoding (the RSA modulus and exponent, or the EC point), so it adds no crypto backend, and a key whose encoded public key doesn't belong to its private part is not detected here. go-spiffe rejects SVID keys other than RSA and ECDSA, as this does now.
- `svid::x509::verify_chain` and `JwtSvid::parse_and_validate` reject a bundle whose own trust domain differs from the one they asked the `BundleSource` for, with `X509SvidError::BundleNotFound` and `JwtSvidError::BundleNotFound`. Before, a caller-supplied source that returned another trust domain's bundle, for example from a miskeyed cache, let a leaf or token of one trust domain verify against the authorities of another. The bundles and sources in this crate key bundles by their own trust domain, so they were not affected.
- `JwtAuthority`, and so `JwtBundle`, `JwtBundleSet` and `JwtSourceState`, no longer print the JWK in `Debug`. `Debug` shows the key ID and the JWK's length: `JwtAuthority { kid: "...", jwk_json: Jwk { len: 167 } }`. Parsing keeps every member of the JWK, so a misconfigured bundle that held private (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`) or symmetric (`k`) key material printed it as bytes wherever a bundle or source state was formatted with `{:?}`, such as in a log line. Such a bundle is still accepted, as go-spiffe accepts it; `jwk_json()` still returns the whole JWK.
- `TrustDomain::new` no longer returns a trust domain for a string that is not a SPIFFE ID, such as `spiffe://example.org/../admin`, so an application that derives a trust domain from an untrusted ID string rejects it, as go-spiffe does; see Breaking changes.

## [0.19.0] - 2026-10-28

### Fixed

- Workload API clients now reject empty mandatory SVID wire identities, SVID lists, standalone bundle maps, certificate/key/token fields, and missing successful JWT validation identity/claims with `MissingRequiredField`. SVID fetches validate every returned entry, including non-default entries and their local bundles. Successful `ValidateJWTSVID` responses require structurally valid SPIFFE `sub`, `aud`, and `exp` claims; malformed present claims return the new `WorkloadApiError::InvalidResponseField` with only the field path. Parsed identity derivation, agent-side JWT verification, optional federation removal, empty authority bundles, source authorization and retry policies are preserved.

- X.509 and JWT source construction now returns `UnsupportedRpc` when its required `FetchX509SVID` or `FetchJWTBundles` RPC returns `UNIMPLEMENTED` in headers or before the first accepted stream item. RPC identity and the original status cause are preserved. Steady-state reconnects retain their existing retry/authorization policy.
- Explicit fixed source endpoints are parsed once during `build()`, before initialization or transport work. Invalid endpoint syntax now returns its `WorkloadApiError::Endpoint` cause immediately. Valid unavailable endpoints, custom factories, and environment discovery retain retries; builder signatures and optional initial-sync timeouts are unchanged.

- X.509 and JWT source supervisors now cancel pending client creation and stream setup. Cancellation does not count as a reconnect or setup error.
- Source shutdown retains shared join ownership across cancelled, concurrent, and repeated callers. Graceful deadlines now request abort and then join before returning `ShutdownTimeout`; they do not bound synchronous callbacks or destructors. Dropping the last public handle also requests abort without blocking.

### Security

- **JwtSvid offline verification:** Enforce a present `nbf` without rounding the NumericDate value and reject `exp == now`. Both checks share one nanosecond clock observation with zero skew. `nbf` remains optional and supports negative dates, decimals, and exponent notation exactly representable at nanosecond precision in years -9999 through 9999; other types, finer nonzero precision, exponents outside the signed 32-bit range, and out-of-range dates reject. `exp` remains required integer seconds. The dependency still checks signatures, required expiration presence, and audiences; local checks own temporal decisions.
- **JwtSvid offline verification:** Reject every JOSE header field except `alg`, required `kid`, and optional string `typ` (`JWT` or `JOSE`). Present-null `typ`, wrongly typed fields, duplicates, critical extensions, and key references reject. Parse-only and Workload API token handling, optional private payload claims, and trusted JWK ingestion are unchanged.
- **JwtSvid offline verification:** Enforce the selected trusted JWK’s explicit `alg`, `use`, and `key_ops` restrictions, and require EC curves and coordinate widths to match the verification algorithm. Optional metadata omissions and parse-only storage remain supported; RSA keys without `alg` are not restricted to a single RSA algorithm.
- **JwtSvid offline verification:** Require canonical unpadded Base64urlUInt RSA components and at least 2048 significant modulus bits under both verification backends. Reject leading-zero encodings that could inflate apparent key strength. Existing backend maximum-size limits remain unchanged.
- Monitored X.509 and JWT bundle RPC permission denials now withdraw their respective material until a valid complete response reauthorizes that RPC. Byte-identical recovery notifies subscribers; transport outages and rejected malformed/over-limit updates preserve accepted permission. Independent JWT issuance errors remain scoped to that request.
- Valid complete X.509 updates replace trust even if selection fails or the selected identity is expired. `svid()` then returns `NoSuitableSvid`, without falling back; bundles expose current accepted trust. Initial synchronization still requires a usable identity. Empty mandatory X.509 SVID lists/identity metadata and JWT bundle maps cannot reauthorize sources.

### Added

- Immutable `X509SourceState` and `JwtSourceState` observations expose authoritative revisions, coherent material, withdrawal reasons, usability, and terminal status. Source getters return the new `Withdrawn` error while withdrawn. Previously acquired credentials remain caller-owned.
- Dedicated `JwtSvidError` variants distinguish trusted-authority metadata, encoding, and strength failures from backend verification failures.
- `JwtVerificationError::kind()` returns a non-exhaustive `JwtVerificationErrorKind` (`Expired`, `NotYetValid`, `AudienceMismatch`, `InvalidSignature`, or `Other`) for consumer decisions without backend downcasts. `Expired` retains its existing classification; `NotYetValid` identifies activation failure.
- Offline-only `JwtSvidError::InvalidJoseHeader`, `InvalidNotBefore`, and `InvalidVerificationTime` distinguish header policy/type errors, malformed or unsupported present activation dates, and unsafe clock observations. Verification reports the first encountered failure; ordering remains unspecified.
- `TransportError::status_with_source` preserves a type-erased diagnostic source alongside the authoritative status code and message.

### Breaking changes

- `PrivateKeyError::DecodePkcs8` now carries the crate-owned `Pkcs8DecodeError` wrapper instead of `pkcs8::Error`. The wrapper is not constructible from a foreign error.
- `JwtSvidError::InvalidToken` now carries the crate-owned `JwtVerificationError` wrapper instead of `jsonwebtoken::errors::Error`. `From<jsonwebtoken::errors::Error> for JwtSvidError` is removed. The wrapper is not constructible from a foreign error.
- JWT parsing and bundle errors now carry the crate-owned `JsonError` wrapper instead of `serde_json::Error`. `From<serde_json::Error>` is removed for `JwtBundleError` and, when JWT verification is enabled, for `JwtSvidError`. `JsonError` is not constructible from a foreign error.
- X.509 certificate errors now carry crate-owned `X509ParseError` and `X509ExtensionId` types instead of `x509-parser` types. `From<x509_parser::error::X509Error> for CertificateError` is removed, as is `From<x509_parser::certificate::X509Certificate> for Certificate`. Construct certificates from DER bytes. `X509ExtensionId` is `Hash`; the new error wrappers intentionally do not copy `Clone` or `Copy` from the foreign errors.
- `EndpointError::Parse` now carries the crate-owned `EndpointParseError` wrapper instead of `url::ParseError`. `From<url::ParseError> for EndpointError` is removed. The wrapper is not constructible from a foreign error.
- `TransportError::Status` now carries `GrpcStatusError` instead of `tonic::Status`, and `TransportError::Tonic(_)` is renamed to `TransportError::Connect(_)`, which carries `TransportConnectError` instead of `tonic::transport::Error`. Update matches to use `Connect`. `WorkloadApiError` no longer implements `From<tonic::Status>` or `From<tonic::transport::Error>`. Convert a foreign gRPC status with `TransportError::status(code, message)` or a connection error with `TransportError::connect`. The status code and message are authoritative for formatting and classification.
- `Endpoint`, `EndpointError`, `LimitKind`, and `MetricsErrorKind` are now `#[non_exhaustive]`, separately from the error-wrapper work, so a later patch can add a scheme, a validation failure, a resource limit, or a metric label. External matches must include a wildcard.
- Opaque dependency-error wrappers and their owning X.509 and endpoint error enums no longer implement `PartialEq`/`Eq`; their foreign error equality was not a stable contract.

Parser and verification wrappers (`JsonError`, `X509ParseError`, `Pkcs8DecodeError`, `JwtVerificationError`, and `EndpointParseError`) are transparent. Formatting one of them formats the dependency error, and `source()` returns that error's source. `TransportError::status` constructs a source-free status, while `status_with_source` retains the supplied diagnostic. Concrete source types and diagnostic text are implementation details, not a behavioral API contract.

The shared transport helpers and Workload API errors are dependency-independent, but the channel constructors and interceptor APIs remain an intentional public `tonic` boundary.

## [0.18.0] - 2026-10-06

### Breaking changes

- Updated `pkcs8` from 0.10 to 0.11. `PrivateKeyError::DecodePkcs8` now carries `pkcs8` 0.11's `Error`.
- Updated `jsonwebtoken` from 10 to 11 on the JWT verification features. `JwtSvidError::InvalidToken` now carries `jsonwebtoken` 11's error type.

### Security

- **JwtSvid:** Reject JWT-SVIDs whose `aud` claim is an empty array, as required by JWT-SVID §3.2. This surfaces as `JwtSvidError::InvalidJson`.

## [0.17.0] - 2026-10-05

### Security

- **JwtSvid:** `Debug` no longer includes the compact JWT token; only the token length is shown (matching `PrivateKey` redaction).

### Added

- **Broker API (experimental):** New `broker-api` feature with bindings for the [SPIFFE Broker API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Broker_API.md): the generated `spiffe.broker` client and messages, a `SecurityHeader` interceptor for the required `broker.spiffe.io` metadata, and `From` conversions that pack PID and Kubernetes object references into a `WorkloadReference` with the full type URL. The `Debug` output of the SVID messages shows only the length of private keys and JWT tokens. `broker-api` is experimental and may change in a semver-incompatible release. While `spiffe` remains pre-1.0, breaking changes require a minor version bump; patch releases remain compatible.

### Fixed

- **X509Source:** A Workload API update is no longer suppressed when an SVID-list reorder changes the default or picker-selected SVID. Reorders that leave the selected SVID unchanged remain suppressed.
- **WorkloadApiClient / X509Source:** Reject `FetchX509SVID` responses whose mandatory per-SVID `bundle` field is empty, reporting `WorkloadApiError::MissingRequiredField` instead of accepting malformed identity material. `X509Source` discards such responses: initial synchronization keeps retrying with backoff until a valid response arrives, and steady-state malformed updates retain the previous complete SVID and bundle snapshot without notifying subscribers. Empty standalone and federated X.509 bundles remain valid for bundle revocation.

### Documentation

- **JWT bundles / JWT-SVID:** Clarified that Workload API JWT JWKS entries may omit `use`, and documented the deliberate fail-closed requirement for JWT-SVID `kid` headers, including interoperability implications for non-SPIRE issuers.

## [0.16.1] - 2026-08-08

### Fixed

- **X509Source / JwtSource:** `updated()` no longer notifies for unchanged material re-delivered after reconnect, matching the documented rotation-only contract. For X.509, SVID list order and bundle authority order are ignored, while certificate chain changes still notify. Unchanged re-deliveries are no longer logged as updates, and reconnect backoff still treats them as healthy stream data.
- **X509Source / JwtSource:** Initial sync now fails fast on Workload API gRPC `INVALID_ARGUMENT` instead of retrying forever. Steady-state reconnect behavior is unchanged.

### Added

- **WorkloadApiError:** Added `WorkloadApiError::is_invalid_argument()`.

### Documentation

- **X509Source:** Documented the pre-existing expired-SVID update rejection behavior, including snapshot retention, clock-skew implications, and the dedicated `WARN` log for this case.
- **WorkloadApiClient:** Documented ignored X.509 response CRLs, default-only `stream_x509_svids`, SPIRE-specific `NoIdentityIssued` message matching, and federated-bundle overwrite precedence.

## [0.16.0] - 2026-06-08

### Breaking changes

- **Features:** `x509-source` now enables only `workload-api-x509`, and `jwt-source` only `workload-api-jwt`, so each source no longer pulls in the other SVID type's parsing dependencies.
- **Features:** Removed the redundant `workload-api-full` feature; use `workload-api` instead.
- **Re-exports:** Dropped the unprefixed `ReconnectConfig` and `ResourceLimits` re-exports at the crate root; use the `X509`/`Jwt`-prefixed aliases (`X509ReconnectConfig`, `X509ResourceLimits`, `JwtReconnectConfig`, `JwtResourceLimits`) or the `x509_source`/`jwt_source` module paths.
- **Source limits:** Marked `X509ResourceLimits` and `JwtResourceLimits` as non-exhaustive; construct resource limits with `new`, `default`, `default_limits`, or `unlimited`.
- **JwtSource:** Renamed `get_jwt_svid` to `fetch_jwt_svid` and `get_jwt_svid_with_id` to `fetch_jwt_svid_with_id`.
- **Source reconnect config:** Marked `X509ReconnectConfig` and `JwtReconnectConfig` as non-exhaustive; construct them with `ReconnectConfig::new(min_backoff, max_backoff)`, `default`, or the builder's `reconnect_backoff(...)`.

### Added

- **Re-exports:** Re-exported `Certificate` and `PrivateKey` at the crate root (previously only available under `spiffe::cert`).
- **Re-exports:** Re-exported the `BundleSource` and `SvidSource` traits at the crate root, so the trait no longer needs to be imported from `spiffe::bundle` / `spiffe::svid`.

## [0.15.1] - 2026-05-11

### Fixed

- **Trust bundles and federation:** Fail closed when trust-domain selection excludes all available bundles, instead of treating verification as successful (#350).
- **Certificates:** Return an error when a URI SAN exceeds size limits, instead of silently skipping it (#348).
- **X.509-SVID:** Avoid a panic when encoding a non-empty certificate chain whose leaf certificate was extracted separately (#349).
- **JWT source and Workload API:** Retry JWT-SVID fetches only for transient errors (#347).


## [0.15.0] – 2026-05-08

### Added

- **WorkloadApiClient:** Added `new_with_channel_and_interceptor(...)` for callers that need to inject custom per-RPC gRPC metadata.

## [0.14.0] – 2026-04-25

### Breaking changes

- `X509SourceError` and `JwtSourceError` are now `#[non_exhaustive]`; exhaustive matches must include a wildcard arm.
- `is_healthy()` is stricter and now returns `false` when the supervisor has stopped, the selected X.509 SVID is expired, or the JWT bundle set has no signing authorities.

### Added

- **X509Source / JwtSource:** Added `initial_sync_timeout(Duration)` builder support. The timeout applies only to construction-time initial sync and does not affect background reconnects.
- **X509Source / JwtSource:** Added `InitialSyncTimeout` error variants, returned only when `initial_sync_timeout()` is configured.

### Fixed

- **X509Source / JwtSource:** Dropping the last source handle now cancels the background supervisor.
- **X509Source / JwtSource:** `changed()` and `wait_for()` now return `Closed` after shutdown or supervisor exit instead of potentially blocking indefinitely.
- **X509Source / JwtSource:** Successful updates now notify subscribers before recording success metrics.

### Changed

- **JwtSource:** The on-demand JWT SVID client is now created lazily on the first `get_jwt_svid` call instead of during `build()`.


## [0.13.0] – 2026-04-18

### Breaking changes

- **JWT:** Added ES512 parsing support; offline verification errors are backend-specific (#322).

### Fixed

- **X509 source:** Only cancel the underlying source when the last `X509Source` is dropped (#327).
- **X.509-SVID:** Reject leaf certificates with multiple URI SAN entries (#325).
- **X.509-SVID:** Reject root-only leaf SPIFFE IDs.
- **SPIFFE ID:** Enforce trust domain length limits and adjust parse-time URI limits.
- **SPIFFE ID:** Accept the `spiffe:` scheme case-insensitively and canonicalize the trust domain (#320).


## [0.12.0] – 2026-02-24

### Breaking changes
- `WorkloadApiClient::validate_jwt_token` now accepts `audience: &str` instead of a generic `IntoIterator`, matching the protobuf `ValidateJWTSVIDRequest` schema (single `audience` field).
- JWT `parse_and_validate` leeway set to 0, enforcing the documented “no clock skew” behavior. Tokens previously accepted within 60 seconds of expiry are now rejected.

### Fixed
- Reject certificates with unparseable `BasicConstraints` or `KeyUsage` extensions instead of silently skipping validation (`X509SvidError::UnparseableExtension`).
- Reject trailing bytes in single-certificate DER parsing.
- Supervisor backoff improvements:
  - Reset backoff only after successfully processing a stream update.
  - Respect user-configured `max_backoff` in the no-identity policy.
  - Preserve jitter at maximum backoff to prevent thundering-herd reconnections.
- Retry `JwtSource` client creation with a short delay after initial sync succeeds.
- Enforce SPIFFE ID URI length limit (2048 bytes) in `SpiffeId::from_segments`.
- Reject password-only user info in endpoint URI validation.
- Require bracketed IPv6 addresses in TCP connector URIs.

### Changed
- Document plaintext security implications of the TCP transport.


## [0.11.4] – 2026-02-14

### Security
- Bumped `time` dependency to `>=0.3.47` to address RUSTSEC-2026-0009 / CVE-2026-25727.

### Changed
- MSRV raised from 1.87 to 1.88 (required by `time` 0.3.47+).
- Replaced `tokio-stream` with `futures` for stream types.
- Removed `once_cell` in favor of `std` equivalents.
- Promoted several public accessors and constructors to `const fn`.
- Workspace lints now inherited via `[lints] workspace = true`.
- Tightened rustdoc across modules.


## [0.11.3] – 2026-01-22

### Changed
- Tightened README and crate-level documentation for clarity and consistency; no functional changes.


## [0.11.2] – 2026-01-21

### Fixed
- Ensure observability macros always consume their arguments to avoid
  `unused_variable` warnings when neither `logging` nor `tracing` is enabled.
- Resolve clippy warnings in edge-case feature combinations.

### Notes
- No public API changes.


## [0.11.1] - 2026-01-11

### Fixed

* Fixed incorrect retry behavior when the Workload API returns `NoIdentityIssued`, avoiding tight retry loops and excessive log noise.
* Ensured consistent retry and backoff semantics across X.509 and JWT supervisors.

### Changed

* Refactored shared supervisor logic into a new `supervisor_common` module to remove duplication and improve maintainability.
* Improved supervisor diagnostics, including clearer lifecycle, recovery, and stream connectivity logging.

### Security / Hardening

* Enforced a maximum X.509 certificate chain length (16) to mitigate resource-exhaustion inputs.
* Clarified parsing behavior by allowing unbounded X.509 bundles while keeping certificate chains bounded.
* Enforced the SPIFFE spec maximum URI length (2048 bytes) for SPIFFE IDs.
* Capped JWT-SVID `aud` claim entries (32) during deserialization to limit pre-verification allocations.


## [0.11.0] - 2026-01-18

### Highlights
- **New: `JwtSource`** — high-level API for automatic JWT bundle watching and cached, on-demand JWT-SVID fetching.  
  Provides API parity with `X509Source` and aligns with the canonical SPIFFE implementation (go-spiffe).

### Added
- `JwtSource`, a managed source for JWT bundles and JWT-SVIDs backed by the Workload API.
- Automatic JWT bundle watching with in-memory caching and rotation handling.
- On-demand JWT-SVID fetching via `get_jwt_svid()` and `get_jwt_svid_with_id()`.
- Update notifications through the `updated()` handle.
- Configurable resource limits for bundle count and JWKS size.
- Optional metrics recorder integration.
- Health checks via `is_healthy()`.
- Graceful shutdown support (`shutdown()` and `shutdown_with_timeout()`).
- Automatic reconnection with exponential backoff on transient failures.

### Notes
- This is an additive change and does not introduce breaking API changes.
- `JwtSource` is opt-in and does not affect existing `X509Source` behavior.


## [0.10.2] – 2026-01-17

### Fixed

- Fixed `to_certificate_vec` to preserve original DER bytes when parsing certificate chains, ensuring byte-for-byte equality with input data.

### Changed

- Improved performance of URI SAN extraction by iterating directly over `general_names` and applying early filtering for SPIFFE IDs.
- Added security bounds to URI SAN processing: a maximum of 32 URI SAN entries and 2048 bytes per URI, preventing resource exhaustion from malformed or adversarial certificates.
- Changed `MissingX509Extension` error variant to use `Oid<'static>` instead of `String` for better type safety and consistency with `oid_registry` constants.

### Added

- Added `TooManyUriSanEntries` error variant to `CertificateError` for certificates exceeding the URI SAN entry limit.
- Added tests covering certificate parsing edge cases and error conditions.


## [0.10.1] – 2026-01-05

### Changed

- Improved performance of SPIFFE ID and TrustDomain parsing by switching to byte-level validation, reducing allocations, and optimizing common parsing paths.

### Added

- Added fuzz targets for SPIFFE ID and TrustDomain parsing to validate parser invariants and harden input handling.


## [0.10.0] – 2026-01-03

### Breaking changes

- Default feature set is now empty (`default = []`). Feature-gated capabilities (Workload API, X.509 parsing, JWT, etc.) must be explicitly enabled.
- `X509Source::new()` return type changed from `Arc<X509Source>` to `X509Source` (cloneable).
- Module layout changes: X.509 source moved to `spiffe::x509_source`; endpoint parsing moved under `spiffe::transport`.

### Added / Changed

- Clear feature matrix separating X.509, JWT, transport, and Workload API concerns.
- Heavy X.509 and JWT parsing dependencies are now fully feature-gated (`x509`, `jwt`).
- New Workload API tiers: `workload-api-core`, `workload-api-x509`, `workload-api-jwt`, `workload-api-full`
  (`workload-api` remains an alias for `-full`).
- Improved endpoint parsing: supports `tcp:IP:PORT`, IPv6, stricter unix path validation, and `FromStr`.
- Polished `X509Source` builder API and documentation.
- Integration tests are now feature-gated and `#[ignore]`.

**Migration:** see `docs/migration-spiffe-0.10.md`.


## [0.9.2] – 2025-12-30

### Changed

- Expose `Endpoint` and `EndpointError` in `transport` feature.


## [0.9.1] – 2025-12-30

### Changed

- Observability is now fully opt-in via features:
  - `logging` enables `log`
  - `tracing` enables `tracing`
  - precedence: `tracing` > `logging` > no-op
- `workload-api` no longer enables `log` implicitly (reduced default dependency surface).

### Documentation

- Documented observability feature precedence and clarified that features are additive / opt-in.

### Migration notes

- If you relied on `workload-api` enabling logging implicitly, enable `logging` explicitly:
  `spiffe = { version = "0.9.1", features = ["workload-api", "logging"] }`


## [0.9.0] – 2025-12-30

### Breaking changes

- Offline JWT verification is now feature-gated.
  - `JwtSvid::parse_and_validate` requires enabling a `jwt-verify-*` feature.
- `SvidPicker::pick_svid` now returns `Option<usize>` instead of a reference.
- Internal feature renamed: `grpc` → `transport`.
- `GrpcClientError` replaced by `WorkloadApiError` and `TransportError`.
- MSRV bumped from 1.83 to 1.85.

### Added

- X509Source hardening:
  - Resource limits (SVIDs, bundles, bundle size)
  - Graceful shutdown with timeout
  - Metrics hooks and categorized error reporting
- Optional `tracing` feature for structured logging.
- New `X509SourceUpdates` API for update notifications.
- Stricter and more defensive JWT / JWKS parsing.

### Changed

- `JwtBundleSet` now uses deterministic ordering (`BTreeMap`).
- Default dependency and cryptography surface reduced via feature gating.

### Deprecated

- `JwtBundleSet::bundle_for` (use `get` instead).


## [0.8.0] – 2025-12-26

### Breaking changes

- Removed the `spiffe-types` feature; core SPIFFE types are now always enabled.
- Refactored `WorkloadApiClient` to be non-mutable; all client methods now take `&self`.
- Removed legacy `Bundle`, `BundleRefSource`, `Svid`, and `SvidRefSource` traits.
- Introduced `BundleSource` and `SvidSource` returning shared `Arc` values.
- Standardized bundle lookup APIs (`get_bundle*` → `bundle_for*`).
- Replaced string-based socket handling with a typed `Endpoint` abstraction.
- Updated JWT-SVID parsing to use spec-correct `exp` handling.
- Refined `GrpcClientError` with explicit semantic variants and gRPC status mapping.

### Added

- First-class support for SVID hints for both X.509 and JWT identities.
- Multi-SVID fetch APIs and hint-based JWT SVID selection.
- Explicit Unix and TCP endpoint handling with strict validation.


## [0.7.4] – 2025-12-24

- Migrated to the Rust 2021 edition.
- Minimum supported Rust version (MSRV) is now 1.83.


## [0.7.3] – 2025-12-24

### Fixed

- Fixed compilation when building with `--no-default-features`.
- Correctly feature-gated public re-exports and error variants tied to optional dependencies.
- Prevented optional dependencies from being required in minimal builds.


## [0.7.2] – 2025-12-24

### Changed

- Moved protobuf code generation out of build scripts and into an explicit `xtask` workflow.
- Committed generated Workload API sources.

### Removed

- Removed build-time protobuf generation (`build.rs`) from the `spiffe` crate.


## [0.7.1] – 2025-12-23

### Added

- Added `JwtSvid::claims()` accessor to expose parsed JWT claims in a read-only, safe manner.
- Added `X509Source::x509_context()` convenience method to retrieve a snapshot of the current X.509 SVIDs and bundle set.

### Documentation

- Fixed doctest examples to correctly handle `Option`-returning APIs (`default_svid()`).
- Updated examples to use `bundle_set()` instead of non-existent `bundles()` accessor.
- Clarified `X509Source` as the primary entry point for X.509 workloads.
- Improved overall structure and readability of crate-level docs.

### Notes

- No breaking changes: existing APIs remain unchanged; additions are purely additive.


## [0.7.0] – 2025-12-23

### Breaking changes

- The `X509Source` construction API has changed from `default()` to `new()`.

### Added

- Automatic reconnection handling in `X509Source` when the SPIRE agent becomes unavailable and later recovers.

### Changed

- `X509Source::default()` has been replaced by `X509Source::new()` for clearer and more explicit construction.
- `X509Context` now includes federated bundles in addition to the trust domain bundle (#175).
- Updated `x509-parser` dependency from `0.17` to `0.18` (#171).
- Updated `jsonwebkey` dependency from `0.3` to `0.4` (#182).

### Migration notes

- Replace any usage of `X509Source::default()` with `X509Source::new()` when upgrading to v0.7.0.


## [0.6.7] – 2025-07-30

### Changed

- Bump tonic and prost dependencies to version 0.14 (#165)
- Bump protox dependency to 0.9.0 (#165)


## [0.6.6] – 2025-05-25

### Changed

- Bump tonic dependencies to version 0.13 (#144)
- Bump protox dependency to 0.8.0 (#151)


## [0.6.5] – 2025-03-04

### Changed

- Directly include generated Protobuf code from `OUT_DIR` (#138)


## [0.6.4] – 2025-01-31

### Changed

- Use protox to avoid the need to have `protoc` installed (#133)
- Bump Swatinem/rust-cache from 2.7.5 to 2.7.7 (#131)
- Bump coverallsapp/github-action from 2.3.4 to 2.3.6 (#134)
- Update x509-parser requirement from 0.16 to 0.17 (#135)


## [0.6.3] – 2024-11-07

### Changed

- Depend explicitly on tonic 0.12.3 (#120)
- Update thiserror requirement from 1 to 2 (#127)


## [0.6.2] – 2024-10-07

### Changed

- Bump tonic dependencies to latest tonic release `0.12` (#111)
- Remove `jwk-rs` as a runtime dependency (#115)


## [0.6.1] – 2024-09-11

### Changed

- Update Rust edition to 2021 (#82)
- Enhance usability with core type re-exports (#83)


## [0.5.0] – 2024-03-07

### Changed

- Updated `prost`, `prost-types`, and `prost-build` to 0.12 (#73)
- Updated `tonic` and `tonic-build` to 0.11 (#73)
- Updated `x509-parser` to 0.16 (#73)


## [0.4.0] – 2023-08-23

### Added

- Refactor of `spiffe` crate introducing `spiffe-types` and `workload-api` features (#44).
- Implemented `X509Source` for fetching X.509 materials (#50).
- Added dependencies `log` and `tokio-util` to the `workload-api` feature (#50, #51).

### Changed

- Renamed `stream_` methods in `WorkloadApiClient` (#44).
- Moved `SocketPathError` and `GrpcClientError` to `spiffe::errors` as part of `spiffe-types` (#44).
- Replaced `unreachable!()` in `find_spiffe_id` with `UnexpectedExtension` for SAN parsing robustness (#48).


## [0.3.1] – 2023-08-12

### Fixed

- Integrated `google/protobuf/Struct.proto`, removing the need for system versions (#36).


## [0.3.0] – 2023-08-08

### Breaking changes

- Workload API client methods transitioned from synchronous to asynchronous and now require `&mut self`.

### Added

- Support for watching and streaming updates for X.509 and JWT SVIDs and bundles.
- New integration tests covering watch / stream functionality.
- New dependencies: `tonic`, `prost`, `prost-types`, `tokio`, `tokio-stream`, and `tower`.

### Changed

- Code generation migrated from `protobuf` and `grpcio` to `tonic` and `prost`.

### Removed

- Removed `protobuf`, `grpcio`, and `futures` dependencies.


## [0.2.2] – 2023-08-05

- Added `watch_x509_context_stream` method to `WorkloadApiClient` (#28)
- Updated `grpcio` to 0.12.0 (#27)
- Updated dependencies (#26)
- Added error info to `grpcio::Error` (#25)


## [0.2.1] – 2022-04-22

- Fixed the `chrono` RUSTSEC advisory (#17)
- Replaced `chrono` with `time`.


## [0.2.0] – 2021-07-06

- Strict SPIFFE ID parsing (#8)
- `validate_jwt_token` now returns a parsed `JwtSvid` after validation via the Workload API (#9)


## [0.1.1] – 2021-06-18

- Added `validate_jwt_token` method to `WorkloadApiClient` (#2).


## [0.1.0] – 2021-06-14

- Initial implementation:
  - Workload API client with one-shot call methods
  - Certificate and private key types
  - X.509 SVID and bundle types
  - JWT SVID and bundle types
  - `TrustDomain` and `SpiffeId` types
