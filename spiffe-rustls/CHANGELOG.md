# Changelog

## [Unreleased]

### Breaking changes

- To keep the 0.11 behavior, call `terminal_source_policy(TerminalSourcePolicy::RetainFinal)` before `build()`. The default `TerminalSourcePolicy` is now `FailClosed`: after the source is shut down or fails permanently, new handshakes fail instead of reusing the final SVID and bundles, which no longer follow rotations or bundle removals. Established connections are not affected. Builders that already set a policy are unchanged.

- The TLS material watcher runs on the Tokio runtime that is current at `build()`. If that runtime shuts down, the watcher stops and, under the default `FailClosed`, new handshakes fail with a generic rustls error; `TlsStatus::current().error()` reports `Error::SourceClosed` (or `Error::PendingRevision` once the source publishes another revision). Build the config on a runtime that outlives it. `RetainFinal` does not replace the watcher: it keeps the last converted revision only until the source publishes another revision or the SVID expires, after which new handshakes fail and do not recover.

- The authorizer is now a required argument. `mtls_client`, `mtls_server`, `ClientConfigBuilder::new` and `ServerConfigBuilder::new` take it as a second parameter, and the `authorize` setter is removed. Builders no longer fall back to `authorizer::any()`. Pass `authorizer::any()` to keep accepting every authenticated SPIFFE ID, or a narrower authorizer such as `authorizer::exact` or `authorizer::trust_domains`. `mtls_client(source)` and `.authorize(...)` no longer compile.

- `TrustDomainAllowList::new` and `authorizer::trust_domains` reject SPIFFE ID strings with a path, including a trailing slash, with `Error::AuthorizerConfig`. Bare trust-domain names, pathless SPIFFE IDs, and `TrustDomain` values are still accepted. To intentionally extract a domain from a workload SPIFFE ID, pass the result of `TrustDomain::new`.
- Both entry points now take entries implementing the sealed `TrustDomainEntry` trait in place of `TryInto<TrustDomain>`. It is implemented for `&str`, `&&str`, `String`, `&String`, `TrustDomain` and `&TrustDomain`, so borrowed collections such as `&Vec<String>` work. Callers with custom converters can convert their entries to `TrustDomain` before passing them to the allow-list.

- Removed the crate-root re-exports of the `TrustDomainPolicy` variants (`AllowList`, `AnyInBundleSet`, `LocalOnly`) and of the authorizer constructors (`any`, `exact`, `trust_domains`). Call `authorizer::exact` (likewise `authorizer::any` and `authorizer::trust_domains`) and `TrustDomainPolicy::only` (likewise `any_in_bundle_set`, `own_trust_domain` and `allow_list`) instead of `exact` and `LocalOnly` at the crate root. The type re-exports (`Authorizer`, `TrustDomainPolicy`, `SpiffeId`, `TrustDomain`) are unchanged.

- Custom `Authorizer` implementations must change `fn authorize(&self, peer: &SpiffeId) -> bool` to `fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError>`, returning `Ok(())` or `Err(AuthorizationError::new(...))` instead of `true` or `false`. Closures of type `Fn(&SpiffeId) -> bool` compile unchanged; `false` maps to a generic reason. `PeerContext` exposes the peer SPIFFE ID, the leaf certificate validated against the peer's trust-domain bundle (`leaf()`), and the `PeerRole` (the peer is the TLS server or the TLS client). The other certificates the peer presents are not exposed, because the peer controls them. `AuthorizationError` carries a human-readable reason.

- `Error::UnauthorizedSpiffeId` is now a non-exhaustive struct variant with the peer `spiffe_id` and the authorizer's `error`, so the rejection reason reaches the rustls handshake error and logs. Its message now includes the SPIFFE ID and the reason. Match `Error::UnauthorizedSpiffeId { spiffe_id, error, .. }` and read `error.reason()` instead of `Error::UnauthorizedSpiffeId(id)`.

- Replace the `TrustDomainPolicy` variants with constructors:
  - `AnyInBundleSet` becomes `any_in_bundle_set()` (still the default).
  - `LocalOnly(domain)` becomes `only(domain)`, which pins a named trust domain, or `own_trust_domain()`, which follows the workload's own SVID (suited to non-federated deployments).
  - `AllowList(set)` becomes `allow_list(domains)?`.

  `TrustDomainPolicy` is now a struct with a private representation instead of an enum, so new policies can be added without breaking callers. `own_trust_domain()` is new. `allow_list` returns `Result<_, TrustDomainPolicyError>`, and `Error::TrustDomainPolicy` wraps that error, so `allow_list(...)?` works in functions returning `spiffe_rustls::Result`. Code that matched on the variants cannot inspect a policy any more; keep the inputs you built it from instead. `Debug` output still names the policy and its trust domains.

- `TlsStatusSnapshot` fields are now private. Read `source_revision` with `source_revision()`, `applied_revision` with `applied_revision()`, `refreshing` with `is_refreshing()`, `available` with `is_available()`, and `error` with `error()`. `error()` returns `Option<&Error>` instead of `Option<Arc<Error>>`. A snapshot can no longer be built with a struct literal or destructured; obtain one from `TlsStatus::current()`. `last_rejection()` and `consecutive_rejections()` are new.

- `TlsStatus::changed()` now returns `spiffe_rustls::Result<()>` and reports a closed watcher as `Error::SourceClosed`, instead of `tokio::sync::watch::error::RecvError`.

- `TerminalSourcePolicy` is now `#[non_exhaustive]`. Add a wildcard arm to matches on `RetainFinal` and `FailClosed`.

- Removed `authorizer::TrustDomains`, the alias deprecated since 0.4.1. Use the type `authorizer::TrustDomainAllowList`; `authorizer::trust_domains` is unchanged.

- Removed `Error` variants that the crate no longer returns: `NoSvid` (source failures are reported as `Error::Source` since 0.11), `Rustls` (never constructed by the crate; `impl From<rustls::Error> for Error` is removed with it, so `?` on a `rustls::Error` no longer converts to `spiffe_rustls::Error`: return your own error type from such functions), `EmptyRootStore` (only used internally; a bundle with no usable root is skipped and logged, and `NoUsableRootStores` still reports when none is left) and `MultipleSpiffeIds` (a leaf with several URI SANs is reported as `CertParse`, as before). Remove match arms for them.

- `Error::CertifiedKey`, `Error::CertParse`, `Error::InvalidLeaf` and `Error::VerifierBuilder` carry opaque error types instead of `String`: `CertifiedKeyError`, `CertParseError`, `InvalidLeafError` and `VerifierBuilderError`. `AuthorizerConfigError::InvalidTrustDomain` and `TrustDomainPolicyError::InvalidTrustDomain` carry the new `TrustDomainEntryError`, and `AuthorizerConfigError::InvalidSpiffeId` carries the new `InvalidSpiffeIdError`. Each type implements `Debug`, `Clone`, `Display` and `std::error::Error`, and its `source()` returns the underlying error when there is one: the `rustls::Error` for a rejected certificate chain or private key, the `spiffe::cert::error::CertificateError` for an unreadable SPIFFE ID, the X.509 parser error for an unparsable leaf, the `rustls::server::VerifierBuilderError`, the `spiffe::SpiffeIdError` for an invalid allow-list entry, or the conversion error for an authorizer SPIFFE ID that cannot be converted. `InvalidLeafError::kind()` returns the violated X509-SVID leaf constraint as an `InvalidLeafErrorKind`, such as `CaUsedAsEndEntity`, `MissingDigitalSignature`, `PathlessSpiffeId` or `BadEncoding`. The `Error` variants' messages still include the payload and its cause, because rustls reports only that text for a rejected handshake; the payload is not chained as the variant's `source()`, so error-chain printers do not repeat it. Patterns such as `Error::InvalidLeaf(_)` compile unchanged. Messages are for logs and may change: to tell failures apart in code, match `InvalidLeafError::kind()`, or call `source()` and `downcast_ref` to inspect the cause, instead of comparing the former `String`.

- Peer rejections are now reported to rustls as `rustls::Error::InvalidCertificate(rustls::CertificateError::Other(_))` instead of `rustls::Error::Other(_)`, so rustls sends the peer a `certificate_unknown` alert instead of `handshake_failure`. This covers a defective peer certificate (`MissingSpiffeId`, `CertParse`, `InvalidLeaf`) and an unacceptable peer identity (`TrustDomainNotAllowed`, `NoBundle`, `UnauthorizedSpiffeId`). `certificate_unknown` is the alert rustls attaches to `CertificateError::Other`, the only certificate error that can carry the `spiffe_rustls::Error`; `access_denied` and `unknown_ca` would fit an unacceptable identity better, but their rustls variants carry no payload. Failures on the verifying side, such as `SourceClosed`, `PendingRevision` or `MaterialUnavailable`, are still `rustls::Error::Other(_)` and still send `handshake_failure`. Both forms wrap the `spiffe_rustls::Error` in a `rustls::OtherError`. Code that matched `rustls::Error::Other(other)` to read a rejection should match `rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other))` and downcast `other.0` the same way; keep the `Other(other)` arm to handle failures on the verifying side. Code that treats every `InvalidCertificate` as a certificate rejected by rustls now also sees SPIFFE rejections, which carry a `spiffe_rustls::Error`. The README's "Handshake errors" section documents this mapping as part of the API.

- `authorizer::exact`, `authorizer::id_prefix`, `Exact::new` and `IdPrefix::new` require the input's `TryInto<SpiffeId>::Error` to implement `std::error::Error + Send + Sync + 'static` instead of only `Display`, so `InvalidSpiffeIdError::source()` can return it. `&str`, `String` and `SpiffeId` inputs are unaffected. Convert inputs whose conversion error is only `Display` to `SpiffeId` first.

- `spiffe-rustls` no longer installs a process-default rustls `CryptoProvider`. Builders used to call `CryptoProvider::install_default()` with the `ring` or `aws-lc-rs` provider the first time one ran, so an application's own later `install_default()` failed depending on call order. Now each `build()` chooses one provider for that configuration: the one passed to the new `crypto_provider(...)` setter, else the process default (`CryptoProvider::get_default()`), else the enabled backend's `default_provider()`, used for that configuration only and not installed. That provider is used for the rustls configuration, the peer verifiers and every SVID private key. Applications that install a process default themselves, or that enable exactly one of rustls's `ring` and `aws_lc_rs` features across their dependency graph, need no change. Code that calls `CryptoProvider::get_default()` and relied on `spiffe-rustls` having installed a provider now gets `None`; install one at startup.

  **Warning:** an application that relied on `spiffe-rustls` installing the process default, and that has both `ring` and `aws-lc-rs` enabled on `rustls` anywhere in its dependency graph, can now panic in its *other* rustls configurations at `ClientConfig::builder()` or `ServerConfig::builder()`, because rustls cannot pick a default from its crate features when both are enabled. Fix it by installing a provider at startup, before building any rustls configuration:

  ```rust
  rustls::crypto::ring::default_provider()
      .install_default()
      .expect("no process-default crypto provider is installed yet");
  ```

- Building with neither `ring` nor `aws-lc-rs` is now supported instead of a compile-time error, for example to use a FIPS provider from another crate. Disable default features and pass a provider with `crypto_provider(...)` or install a process default. Without either, `build()` returns the new `Error::NoCryptoProvider`. Enabling both features is still a compile-time error.

- `Error` has two new variants: `NoCryptoProvider`, and `CryptoProvider(CryptoProviderError)`, which reports that rustls rejected the chosen provider, for example one with no cipher suite for the default protocol versions (this used to panic inside `ClientConfig::builder()`). `Error` is `#[non_exhaustive]`, so matches with a wildcard arm are unaffected. `CertifiedKeyError` and `VerifierBuilderError` no longer report a missing provider; their `source()` is now always the rustls error.

- `TrustDomainPolicy::allows` is no longer public. It could not see the source, so it answered `false` for `own_trust_domain()` even for the workload's own trust domain. The verifiers apply the policy. To check a trust domain yourself, compare it with the `TrustDomain` you passed to `only` or recorded for `allow_list`, instead of calling `policy.allows(&peer_trust_domain)`.

### Deprecated

- `with_alpn_protocols` and `with_config_customizer` on `ClientConfigBuilder` and `ServerConfigBuilder` are renamed to `alpn_protocols` and `config_customizer`. The new `TlsServerConfigBuilder` has only the new names. The old names remain for this release as `#[deprecated]` methods that forward to the new ones and will be removed in the next breaking release.

### Added

- Added `crypto_provider(Arc<rustls::crypto::CryptoProvider>)` to `ClientConfigBuilder`, `ServerConfigBuilder` and `TlsServerConfigBuilder`, which sets the provider for that configuration, and `CryptoProviderError`, re-exported at the crate root.
- Added `authorizer::id_prefix` and `authorizer::IdPrefix`, which accept a SPIFFE ID and every SPIFFE ID under its path in the same trust domain, matching whole path segments: the prefix `spiffe://example.org/api` accepts `/api` and `/api/v1`, not `/apiary` or another trust domain. A prefix without a path is rejected with `Error::AuthorizerConfig`; use `authorizer::trust_domains` to accept a whole trust domain.
- `TlsStatusSnapshot` reports the source's rejection diagnostics through `last_rejection()` and `consecutive_rejections()`, mirroring `X509SourceState::last_rejection` and `consecutive_rejections`. They are reported, not enforced: TLS material acquisition is unchanged, and the next accepted response clears them.
- Added `PeerContext`, `PeerRole` and `AuthorizationError`, re-exported at the crate root. The built-in authorizers report why they reject a peer. `PeerContext::new(spiffe_id, leaf, role)` builds a context to test an authorizer; it verifies nothing. `AuthorizationError` and `TrustDomainPolicyError` implement `Debug` and `Clone` but not `PartialEq`, so match with `matches!` or compare `reason()`.
- Added `authorizer::from_fn` and `authorizer::FromFn`, an authorizer from a closure that takes a `&PeerContext` and returns `Result<(), AuthorizationError>`.
- Added `tls_client` and `tls_server` for one-way TLS with a live SPIFFE X.509 source, and `TlsServerConfigBuilder::new`, equivalent to `tls_server`. `tls_client` presents no certificate but still needs a source with a usable X.509-SVID, because TLS material is built from the SVID and bundles together.
- Added `peer_spiffe_id`, which reads the SPIFFE ID of the leaf certificate in a peer chain. It verifies nothing; use it only on connections accepted by a `spiffe-rustls` verifier.
- Added `TrustDomainPolicy::allow_list`, which builds an allow-list policy from the inputs accepted by `authorizer::trust_domains` and reports invalid entries as `TrustDomainPolicyError`.
- Added `TrustDomainPolicy::own_trust_domain`, which trusts only the trust domain of the workload's own SVID as read from the source. It fails closed when the source has no usable SVID. The default is unchanged.

### Fixed

- `Error::UnauthorizedSpiffeId` documents that its `Display` text, which rustls reports for a rejected handshake, includes the authorizer's reason, and that code reads the reason from the variant's `error` field.
- Both peer verifiers reject trailing data inside a leaf Key Usage extension before authorization.

### Docs

- The `config_customizer` examples set `max_fragment_size` instead of referring to cipher suites, which a built rustls 0.23 configuration does not expose.
- `mtls_client` and `mtls_server` examples keep a clone of the `X509Source` and shut it down. Clones share one supervisor, so the retained clone is the shutdown handle; established TLS sessions are not affected.

## [0.11.0] - 2026-10-28

### Security

- SPIFFE peer verifiers now reject leaf certificates missing `BasicConstraints` with `Error::InvalidLeaf`. Both authentication directions require the extension with `cA=false`; `cA=true` and malformed values remain rejected. This closes a SPIFFE certificate-profile validation gap, not an established trust, signature, or authorization bypass. Custom issuers omitting the extension must correct their certificate profile. Public APIs, issuer/anchor handling, and caller-supplied ordinary rustls verification policies are unchanged.
- Both certificate resolvers and verifiers synchronously check the current source revision and permission. Accepted trust replacements block superseded TLS generations immediately, including while conversion is pending. Conversion failures publish Blocked material instead of retaining old roots or verifier caches; valid later revisions recover.
- Identity and bundles now come from the same source observation. Missing/expired selections, withdrawal, unusable roots, and key conversion failures block new acquisitions without changing signature, SPIFFE identity, trust-domain, or authorization policy.
- Builders preserve source error detail (including withdrawal and unusable selection) instead of flattening source getter failures to `NoSvid`; terminal sources return `SourceClosed`.
- Fixed issuer `KeyUsage` validation in both TLS peer-verification directions: non-anchor issuers with present `KeyUsage` must have a correctly encoded, unique extension containing `keyCertSign`. Restricted or malformed candidates are excluded and the existing rustls path verifier searches the remaining candidates before authorization. Valid alternative paths, missing/noncritical issuer `KeyUsage`, and explicit trust-anchor semantics are preserved. Deployments relying solely on restricted or malformed issuers must reissue those certificates. Original verification failures and rustls certificate-error mappings are preserved; if exclusions leave no usable path, rustls normally reports `UnknownIssuer`.
- Issuer extension OIDs are checked for minimal, terminated DER encoding before looking up `KeyUsage`, preventing a malformed KU identifier from being treated as an absent extension.

### Added

- Both builders accept `TerminalSourcePolicy` (`RetainFinal` compatibility default or `FailClosed`) and provide `build_with_status()`. `TlsStatus` reports source/applied revisions, availability, current error, and truthful refresh lifecycle. Final retention never restores withdrawn or failed material. Existing connections remain unaffected; explicit resumption/customizer overrides retain their existing caller-owned security consequences.

### Breaking changes

- Bumped the `spiffe` dependency from `0.18` to `0.19`. Because `spiffe-rustls` exposes `spiffe` types in its public API, downstream users must use compatible `spiffe` `0.19` types.
- Marked `TrustDomainPolicy` non-exhaustive so additional policy variants can be added compatibly.

## [0.10.0] - 2026-10-06

### Breaking changes

- Bumped the `spiffe` dependency from `0.17` to `0.18`. Because `spiffe-rustls` exposes `spiffe` types in its public API (`SpiffeId`, `TrustDomain`, and `X509Source`), downstream users must use compatible `spiffe` `0.18` types.

## [0.9.0] - 2026-10-05

### Breaking changes

- Bumped the `spiffe` dependency from `0.16` to `0.17`. Because `spiffe-rustls` exposes `spiffe` types in its public API (`SpiffeId`, `TrustDomain`, and `X509Source`), downstream users must use compatible `spiffe` `0.17` types.

### Security

- Rustls peer verification now rejects X.509-SVID leaf certificates whose SPIFFE ID has no path component (for example, `spiffe://example.org`). Bare trust-domain SPIFFE IDs remain valid in non-leaf contexts. This tightens previously accepted peer behavior and aligns both client and server verifiers with core `X509Svid` validation.

## [0.8.0] - 2026-07-18

### Security

- Hardened rustls peer leaf validation: peer leaf certificates whose `KeyUsage` extension is missing or does not include `digitalSignature` are now rejected with `Error::InvalidLeaf`. This may affect deployments using non-conformant X.509-SVID leaf certificates.
- TLS session resumption is now disabled by default in both `mtls_server` and `mtls_client` configurations. rustls skips certificate re-verification on a resumed handshake, so a resumed session could outlive the peer SVID's expiry or bypass a bundle/authorizer change (e.g. defederation) until the cached session or ticket aged out — matching SPIRE's own mitigation ([spiffe/spire#6715](https://github.com/spiffe/spire/pull/6715)). No interop impact: peers requesting resumption simply fall back to a full handshake. Re-enable via `with_config_customizer` (client: `cfg.resumption`; server: `cfg.session_storage` and `cfg.send_tls13_tickets`).

### Added

- Re-exported `AuthorizerConfigError` at the crate root. It is the source error behind `Error::AuthorizerConfig` and was previously unnameable by downstream callers.

### Changed

- `certified_key_from_chain_and_key` now verifies the private key matches the leaf certificate's public key, failing at material-build time (`Error::CertifiedKey`) instead of later at TLS signing time. Mismatched SVID material that previously built "successfully" is now rejected.

### Fixed

- `MaterialWatcher` now subscribes to `X509Source` rotation updates before building its initial snapshot, closing a window where a rotation landing between the two could be missed until the next one.
- If the underlying `X509Source` is closed, `MaterialWatcher` now logs at `error` (previously `info`) when it freezes on its last known-good snapshot, including trust roots, until process restart.
- The per-trust-domain verifier build cache no longer risks wedging in a "building" state forever if a build panics or otherwise fails to reach its error-handling path; other handshakes waiting on that cache entry now reliably observe an error instead of hanging.


## [0.7.0] - 2026-06-08

### Breaking changes

- Bumped the `spiffe` dependency from `0.15` to `0.16`. Because `spiffe-rustls` exposes `spiffe` types in its public API (`SpiffeId`, `TrustDomain`, and `X509Source`), downstream users must use compatible `spiffe` `0.16` types.

## [0.6.2] - 2026-06-07

### Security

- Reject peer certificates that are signing-capable (`cA=true`, `keyCertSign`, or `cRLSign`) before accepting them as X509-SVID leaf identities. This aligns the client-side server verifier and server-side client verifier with X509-SVID leaf validation requirements; rejected peers fail with `Error::InvalidLeaf`. The verifier cache now keys entries by full certificate DER and caches the leaf check with the extracted SPIFFE ID, keeping cache hits exact without re-parsing certificates.

## [0.6.1] - 2026-05-11

### Fixed

- **Outbound TLS server certificate verification:** Removed handling that treated rustls `NotValidForName` and `NotValidForNameContext` errors from `WebPkiServerVerifier` as successful verification after combined chain-and-name validation. That behavior assumed path validation had already succeeded whenever rustls reported a TLS name mismatch, which is not a safe invariant. In some cases, this could allow a handshake to succeed without a validated trust path. Path validation is now performed explicitly with `verify_server_cert_signed_by_trust_anchor` before SPIFFE ID authorization (#346).


## [0.6.0] – 2026-05-08

### Breaking changes

- Bumped the `spiffe` dependency from `0.14` to `0.15`. Because `spiffe-rustls` exposes `spiffe` types in its public API, downstream users must use compatible `spiffe` `0.15` types.

### Changed

- Clarified documentation around the default SPIFFE verification posture and the risks of advanced rustls configuration customization.

## [0.5.0] – 2026-04-25

### Breaking changes

- Bumped the `spiffe` dependency from `0.13` to `0.14`. Because
  `spiffe-rustls` exposes `spiffe` types in its public API, downstream users
  must use compatible `spiffe` `0.14` types.

### Changed

- Updated `spiffe-rustls` to use the latest `spiffe` source lifecycle,
  health-check, and initial-sync timeout behavior.

## [0.4.9] – 2026-04-18

### Changed

- Bump the `spiffe` dependency from 0.12 to 0.13.

### Fixed

- Skip TLS hostname mismatch checks during SPIFFE server X.509-SVID verification (#329). WebPKI hostname and SNI mismatches are no longer treated as fatal during server certificate verification. SPIFFE TLS relies on trust bundle validation and SPIFFE ID authorization through the `Authorizer`, not on DNS or IP SAN matching.


## [0.4.8] – 2026-02-24

### Changed
- Bump `spiffe` dependency from 0.11 to 0.12.

### Fixed
- Replace single-entry verifier cache with a bounded multi-entry FIFO cache (capacity 8) to reduce federation thrashing. Alternating peers across trust domains previously triggered repeated verifier rebuilds.


## [0.4.7] – 2026-02-14

### Changed
- MSRV raised to 1.88 (workspace-wide; required by spiffe 0.11.4).
- Workspace lints now inherited via `[lints] workspace = true`.
- Resolved clippy lints across verifier, resolver, and example code.
- Tightened rustdoc across modules.

### Notes
- No public API changes.


## [0.4.6] – 2026-01-22

### Changed
- Tightened README and crate-level documentation for clarity and consistency; no functional changes.

## [0.4.5] – 2026-01-21

### Added
- Add `with_alpn_protocols(...)` to client and server builders to configure rustls ALPN protocols.
- Add `with_config_customizer(...)` as an advanced escape hatch to customize
  the final rustls configuration after SPIFFE verification is wired.

### Changed
- Expand documentation with an “Advanced Configuration” section covering
  ALPN and configuration customization.

### Notes
- No changes to SPIFFE verification or authentication behavior.


## [0.4.4] – 2026-01-21

### Changed

Updated spiffe dependency to 0.11.x, aligning with the latest SPIFFE core improvements and fixes.


## [0.4.3] – 2026-01-17

### Changed

- Updated dependency to `spiffe ^0.10.2` to benefit from improved certificate parsing performance and security enhancements.
    - Improved URI SAN extraction performance through direct iteration and early filtering
    - Added security bounds (32 URI SAN entries max, 2048 bytes per URI) to prevent resource exhaustion attacks
    - Fixed DER byte preservation in certificate chain parsing
    - Enhanced type safety for X.509 extension error handling

## [0.4.2] – 2026-01-06

### Changed

- Improved verifier cache concurrency to reduce contention under high concurrency and cold-start bursts.

### Added

- Optional `parking-lot` feature to use a faster internal synchronization strategy.


## [0.4.1] – 2026-01-04

### Changed
- Certificate parse cache in the verifier is now a bounded **LRU** cache with a stronger, non-cryptographic fingerprint key (DER hash + length + prefix) to reduce collision risk without adding dependencies.
- Internal verifier constructors now accept `authorizer: impl Authorizer` (public builder API unchanged).
- Certificate parse cache mutex poisoning is handled best-effort: verification proceeds by re-parsing rather than failing the handshake.

### Added
- Backwards-compatible alias `TrustDomains` for the renamed `TrustDomainAllowList` authorizer type.
- Additional test coverage for trust-domain verification policies, missing bundle errors, LRU eviction behavior, cache hit wiring, and verifier stability across material generations.

### Deprecated
- `authorizer::TrustDomains` — renamed to `authorizer::TrustDomainAllowList`.  
  The old name remains available as a compatibility alias and will be removed in a future breaking release.

### Docs
- Clarified README sections on federation behavior, trust-domain verification vs authorization, common authorization patterns, and closure-based authorizers.


## [0.4.0] – 2026-01-03

### Breaking changes

- Public builders (`mtls_client`, `mtls_server`, `ClientConfigBuilder`, `ServerConfigBuilder`)
  now accept `X509Source` by value instead of `Arc<X509Source>`.

### Changed
- Observability macros emit events via tracing when the tracing feature is enabled,
  fall back to log when only the logging feature is enabled, and are no-ops when
  neither feature is enabled.


## [0.3.0] – 2025-12-30

### Breaking changes

- Authorization API redesigned
    - String-based authorization hooks have been replaced with a typed `Authorizer` trait operating on `SpiffeId`.
    - Existing authorization logic must be migrated to `Authorizer` implementations or helper constructors
      (`authorizer::any`, `authorizer::exact`, `authorizer::trust_domains`).

- Builder APIs reshaped
    - Client and server builders were updated to support trust domain policies and stricter verifier guarantees.
    - Method signatures and configuration flow have changed accordingly.

- MSRV bump
    - Minimum Supported Rust Version increased from 1.83 → 1.85.

### Added

- Federation-aware by default
    - Verifiers automatically handle multiple trust domains when SPIFFE federation is configured.
- Trust domain policy enforcement
    - New `TrustDomainPolicy` type with the following variants:
        - `AnyInBundleSet` (default)
        - `AllowList`
        - `LocalOnly`
    - Allows explicit restriction of accepted trust domains as a defense-in-depth mechanism.
- Typed authorization helpers
    - Strongly typed authorization helpers built on `SpiffeId`.
- Optional `tracing` and `logging` support

### Changed

- Verifier hardening
    - Reject certificates containing multiple SPIFFE ID URI SANs.
    - Bound and validate URI SAN parsing.
    - Cache parsed certificate results to avoid repeated parsing.

- Improved TLS failure semantics
    - When trust domain policies exclude all trust domains, verification now fails with
      clear `TrustDomainNotAllowed` errors instead of opaque TLS handshake failures.

- Dependency updates
    - Bumped `spiffe` dependency to 0.9.

### Migration notes

- Replace string-based authorization logic with `Authorizer` implementations.
- Review trust domain behavior and configure `TrustDomainPolicy` explicitly if needed.
- Ensure toolchains are updated to Rust 1.85+.


## [0.2.0] – 2025-12-26

### Changed
- Updated dependency to `spiffe 0.8.0`.
- Made `ClientConfigBuilder::build()` and `ServerConfigBuilder::build()` synchronous (removed async/await).
- Refactored material construction to use `rustls::pki_types::CertificateDer` and renamed helpers for clarity.
- Added generation tracking to material snapshots and implemented verifier caching keyed by generation.
- Tightened crate linting and documentation policy (`missing_docs`, `unsafe_code`, clippy incl. `pedantic`).

### Fixed
- Improved internal correctness and performance under trust bundle rotation by avoiding verifier rebuilds on every handshake.

### Notes
- Building configs now requires a Tokio runtime to spawn the rotation watcher; initialization returns an error if no runtime is available.


## [0.1.3] – 2025-12-24

- Documentation improvements only. No functional changes.


## [0.1.2] – 2025-12-24

- Migrated to the Rust 2021 edition.
- Minimum supported Rust version (MSRV) is now 1.83.


## [0.1.1] – 2025-12-24

### Fixed
- Fixed handling of X.509 trust bundle rotation so that rustls trust roots are updated when bundles change.

### Changed
- Moved gRPC examples into a separate crate.
- Removed `build.rs` and gRPC-related build dependencies from the core crate.


## [0.1.0] – 2025-12-23

### Added
- Initial release of `spiffe-rustls`.
- Integration of SPIFFE X.509 identity with `rustls`.
- Support for dynamic SVID and trust bundle updates via `X509Source`.
