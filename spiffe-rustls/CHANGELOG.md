# Changelog

## [Unreleased]

### Fixed

- Fix a rare handshake failure, typically in a verifier's first handshake. If a bundle update removed or replaced every trust domain the verifier allowed while it listed its signature schemes, a `rustls` peer failed with `NoSignatureSchemes`, and this side saw only a `DecodeError` alert. The peer is now checked against the updated bundles.

## [0.12.1] - 2026-12-23

### Fixed

- Fix a deadlock when waking a task that waits on `TlsStatus::changed()` drops the last owner of the TLS configuration. The thread publishing the new TLS material (a runtime worker, or a thread doing a handshake) hung, and the runtime's shutdown could hang too. Dropping that last owner from the `Drop` of a signing key loaded by a custom crypto provider had the same effect.
- `TerminalSourcePolicy::RetainFinal` no longer fails new handshakes with `Error::PendingRevision` when the source closes during a rotation. The fix is in `spiffe` 0.20.1, which this release requires: a source no longer publishes an update after it closes. See the [`spiffe` changelog](../spiffe/CHANGELOG.md).

### Documentation

- Document that `TlsStatus` holds a handle to the `X509Source` it was built from, so dropping the configuration and every other source handle doesn't stop the source while a status is kept. Drop the status along with the configuration, for example when a reload replaces it.
- Correct the API documentation examples, the [integration recipes](../docs/spiffe-rustls-integrations.md) and the example programs, which could wait forever: startup and requests now have timeouts. So do TLS handshakes, except on the `tonic-rustls` server, which has an idle timeout.
- Add [connection limits and idle timeouts](../docs/spiffe-rustls-integrations.md#server-limits) to the server recipes and example programs, which now also keep accepting after an accept error. One client could exhaust a server copied from an earlier version.
- Correct the documentation of `TerminalSourcePolicy::RetainFinal`: if the Tokio runtime that built the configuration shuts down while the source keeps running, the source's next revision ends the retention, even before the SVID expires.
- For builds with both crypto backends, the [README](README.md#crypto-provider) and the [migration guide](../docs/migration-spiffe-rustls-0.12.md#1-dependencies-and-the-crypto-provider) now install the aws-lc-rs provider as the process default, because rustls 0.23.48 deprecates `ring::default_provider()`.

## [0.12.0] - 2026-12-22

Upgrading from 0.11: see the [migration guide](../docs/migration-spiffe-rustls-0.12.md).

From this release on, the crates follow the [stability and versioning policy](../STABILITY.md).

### Breaking changes

#### Dependencies and the crypto provider

- Requires `spiffe` 0.20, whose `X509Source`, `SpiffeId` and `TrustDomain` appear in this crate's API. See the [`spiffe` 0.20.0 changelog](../spiffe/CHANGELOG.md#0200---2026-12-22).
- The default crypto backend feature is `aws-lc-rs` instead of `ring`, matching the `rustls` and `tokio-rustls` defaults, so `spiffe-rustls` no longer adds a second backend next to a default `rustls`. Building `aws-lc-rs` needs a C compiler. **If another crate in your dependency graph enables rustls's `ring` feature** (your own `rustls`, tonic's `tls-ring`, or `tonic-rustls`), upgrading enables both backends on `rustls`, and your application's own `rustls::ClientConfig::builder()` and `ServerConfig::builder()` panic at runtime unless a process-default provider is installed; `cargo tree -e features -i rustls` listing both `ring` and `aws_lc_rs` means you are affected. `spiffe-rustls` itself uses aws-lc-rs while its own `ring` feature stays off. If something else also enables `spiffe-rustls`'s `ring` feature, its builders return `Error::AmbiguousCryptoProvider` (next entry). Neither applies when a provider is passed to the builders or installed as the process default. Migration: install a process default at startup, for example `rustls::crypto::ring::default_provider().install_default()`; your own rustls builders and `spiffe-rustls` then use it. Libraries built on `spiffe-rustls` should use `default-features = false`. To keep aws-lc-rs out of the build instead, see the [migration guide](../docs/migration-spiffe-rustls-0.12.md#the-default-backend-is-aws-lc-rs), which explains when that is enough.
- The `ring` and `aws-lc-rs` features are additive: enabling both is no longer a compile-time error. With both enabled, including through feature unification (for example a library with `features = ["ring"]` next to the default), `build()` uses the explicit provider or the process default, and returns the new `Error::AmbiguousCryptoProvider` if there is neither. Migration: pass `crypto_provider(...)` to the builders, or install a process default at startup.
- `spiffe-rustls` no longer installs a process-default `CryptoProvider`. Each `build()` uses the provider passed to the new `crypto_provider(...)` setter, else the process default, else the single enabled backend's provider, for that configuration only. Migration: an application with both `ring` and `aws-lc-rs` enabled on `rustls` that relied on this crate installing a default must install one at startup; see [Crypto provider](README.md#crypto-provider).
- Removed the `parking-lot` feature and the `parking_lot` dependency, which only changed the lock type inside the verifier cache. Migration: drop `parking-lot` from your `features` list.

#### Authorization and trust-domain policy

- The authorizer is a required argument of `mtls_client`, `mtls_server`, `ClientConfigBuilder::new` and `ServerConfigBuilder::new`, and the `authorize` setter is removed: builders no longer default to `authorizer::any()`. Migration: pass `authorizer::any()` to keep accepting every authenticated SPIFFE ID, or a narrower one such as `authorizer::exact` or `authorizer::trust_domains`.
- Custom `Authorizer` implementations change from `fn authorize(&self, peer: &SpiffeId) -> bool` to `fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError>`. `PeerContext` gives the peer's SPIFFE ID, its leaf certificate validated against the peer's trust-domain bundle, and its `PeerRole`. Closures of type `Fn(&SpiffeId) -> bool` still compile.
- `Error::UnauthorizedSpiffeId` is a non-exhaustive struct variant with the peer's `spiffe_id` and the authorizer's `error`, and its message includes the reason. Migration: match `Error::UnauthorizedSpiffeId { spiffe_id, error, .. }` and read `error.reason()`.
- `authorizer::exact`, `authorizer::id_prefix`, `authorizer::trust_domains` and the `new` constructors of `Exact`, `IdPrefix` and `TrustDomainAllowList` return `Result<_, AuthorizerConfigError>` instead of `spiffe_rustls::Result<_>`, since a configuration error is the only failure they report, like `TrustDomainPolicy::allow_list`. `AuthorizerConfigError` now implements `Clone`. `exact`, `id_prefix`, `Exact::new` and `IdPrefix::new` also require the input's conversion error to implement `std::error::Error + Send + Sync + 'static` instead of only `Display`. Migration: `?` into a function returning `spiffe_rustls::Result` or `Box<dyn Error>` compiles unchanged. Replace patterns such as `Err(Error::AuthorizerConfig(e))` on these results with `Err(e)`, and call `.map_err(spiffe_rustls::Error::from)` where you need the crate error as a value. `&str`, `String` and `SpiffeId` inputs are unaffected; convert other inputs to `SpiffeId` first.
- `TrustDomainAllowList::new` and `authorizer::trust_domains` reject a SPIFFE ID with a path, including a trailing slash, and take entries of the sealed `TrustDomainEntry` trait, implemented for `&str`, `&&str`, `String`, `&String`, `TrustDomain` and `&TrustDomain`, instead of `TryInto<TrustDomain>`. Migration: pass a bare trust-domain name. For the trust domain of a workload ID, pass `TrustDomain::new(id_str)?` for a string or `id.trust_domain()` for a `SpiffeId`. Convert other entries to `TrustDomain` first.
- `TrustDomainPolicy` is a struct built with constructors instead of an enum: `AnyInBundleSet` becomes `any_in_bundle_set()` (still the default), `LocalOnly(domain)` becomes `only(domain)` or the new `own_trust_domain()`, and `AllowList(set)` becomes `allow_list(domains)?`, which returns `TrustDomainPolicyError`. `TrustDomainPolicy::allows` is no longer public, because it can't answer for `own_trust_domain()`; compare against the trust domains you built the policy from instead.
- The crate-root re-exports of the `TrustDomainPolicy` variants and of the authorizer constructors are removed. Migration: use `authorizer::exact` (and `any`, `trust_domains`) and `TrustDomainPolicy::only` (and the other constructors).

#### Builders and source lifecycle

- `ClientConfigBuilder`, `ServerConfigBuilder` and `TlsServerConfigBuilder` are `Sync` as well as `Send`, so they can be shared between threads, and the deprecated `with_config_customizer` requires the closure to be `Send + Sync + 'static` instead of `Send + 'static`. Migration: closures that capture only `Sync` values compile unchanged. For one that captures a `Cell` or `RefCell`, compute the value before calling `with_config_customizer` and move the result into the closure, or replace the cell with a `Mutex`; see the [migration guide](../docs/migration-spiffe-rustls-0.12.md#other-builder-changes).
- `TerminalSourcePolicy` defaults to `FailClosed`: once the source is shut down or fails permanently, new handshakes fail instead of reusing the final SVID and bundles. Established connections are not affected. `TerminalSourcePolicy` is now `#[non_exhaustive]`. Migration: call `terminal_source_policy(TerminalSourcePolicy::RetainFinal)` to keep the 0.11 behavior, and add a wildcard arm to matches on the policy.
- The TLS material watcher runs on the Tokio runtime that is current at `build()`, and stops if that runtime shuts down. Under the default `FailClosed`, new handshakes then fail with a generic rustls error, and `TlsStatus::current().error()` gives the reason. Under `RetainFinal`, they keep using the last converted material while the source still permits it and its SVID is valid. Under either policy, a source revision the watcher hadn't converted fails them. Migration: build the configuration on a runtime that outlives it.
- `TlsStatusSnapshot` fields are private. Migration: use `source_revision()`, `applied_revision()`, `is_refreshing()`, `is_available()` and `error()`, which returns `Option<&Error>`. `TlsStatus::changed()` returns `spiffe_rustls::Result<()>` and reports a closed watcher as `Error::SourceClosed`.

#### Errors

- `Error::CertifiedKey`, `CertParse`, `InvalidLeaf`, `VerifierBuilder` and `Internal`, and the trust-domain and SPIFFE ID entry errors, carry opaque error types instead of `String`. Each implements `std::error::Error`, and `source()` returns the underlying error where there is one. `Error::Internal` carries `InternalError` and still reports a verifier cache lock poisoned by a panic in another thread, with the same message. Migration: patterns such as `Error::InvalidLeaf(_)` compile unchanged. Use `to_string()` for logs, and to tell failures apart use `InvalidLeafError::kind()` or `source()`, not the message.
- Removed `Error` variants the crate no longer returns: `NoSvid`, `Rustls` (with `impl From<rustls::Error>`), `EmptyRootStore` and `MultipleSpiffeIds`. Removed the `authorizer::TrustDomains` alias, deprecated since 0.4.1; use `TrustDomainAllowList`. Migration: a function that returns `spiffe_rustls::Result<_>` and uses `?` on a `rustls::Error` no longer compiles; return your own error type with conversions from both, or `Box<dyn std::error::Error>`.
- `Error::PendingRevision` is non-exhaustive. Migration: match `{ source_revision, applied_revision, .. }`.
- Rejections by the SPIFFE ID, leaf-profile, trust domain and authorization checks are reported to rustls as `rustls::Error::InvalidCertificate(CertificateError::Other(_))`, so the peer gets a `certificate_unknown` alert; path validation failures keep the rustls certificate error, as before. Failures on the verifying side, such as `SourceClosed`, stay `rustls::Error::Other(_)` with `handshake_failure`. Both wrap the `spiffe_rustls::Error`. Migration: match both arms when reading a rejection; see [Handshake errors](https://docs.rs/spiffe-rustls/0.12/spiffe_rustls/enum.Error.html#handshake-errors) in the `spiffe_rustls::Error` docs.

#### Peer verification

- Bundle authorities that are expired, not yet valid, not CA certificates, or CA certificates whose `KeyUsage` lacks `keyCertSign` no longer anchor peer paths, so peers whose chains lead only to such an authority are rejected. The [migration guide](../docs/migration-spiffe-rustls-0.12.md#7-bundle-authorities-must-be-able-to-issue-certificates) gives the error for each case. Migration: rotate workloads onto a current authority before the old one expires, and remove retired or non-CA certificates from bundles.
- A bundle authority's `pathLenConstraint` applies: an authority with `pathLenConstraint` `n` anchors only peer paths with at most `n` intermediates, so **a peer whose chain has more intermediates below such an authority is now rejected** in both roles. The error is `rustls::Error::InvalidCertificate(CertificateError::Other(_))` with the `certificate_unknown` alert, unless another candidate path fails more specifically. Like other path validation failures, the error, the alert and the `rustls-webpki` payload follow `rustls` and `rustls-webpki` and are not covered by the stability policy. Migration: issue SVIDs at a depth the authority allows, or reissue the authority with a larger or no `pathLenConstraint`.

### Changed

- An `X509Source` update whose SVID's private key doesn't match its leaf certificate is now rejected by `spiffe` 0.20, so the configurations keep the last accepted SVID and bundles instead of applying the update and failing with `Error::CertifiedKey`. A key that matches its leaf but that the crypto provider can't use, such as a secp256k1 key, still fails with `Error::CertifiedKey`.
- The verifiers search a peer chain once, and apply the intermediate `KeyUsage` rule and the anchor's path length to each path found, as `spiffe::svid::x509::verify_chain` does, instead of verifying a second time without the ineligible intermediates. Accepted chains are unchanged. When no path verifies and the chain allows several, the reported error is the one `verify_chain` reports, which can differ from 0.11's.
- A peer leaf with unsigned bytes outside its `tbsCertificate` (bytes after its signature inside its outer SEQUENCE, a non-minimal length on that SEQUENCE or its members, or an outer signature algorithm that differs from the TBS one) fails with `Error::CertParse` before path validation, as `spiffe` 0.20 rejects it, instead of failing path validation with `CertificateError::BadEncoding` or the `rustls-webpki` algorithm mismatch error. The alert is `certificate_unknown`; it was `bad_certificate` for the first two.
- Requires `rustls` 0.23.29 or later, the first 0.23 release with the certificate error details the verifiers report (such as `CertificateError::UnsupportedSignatureAlgorithmContext`), and depends on `rustls-webpki` 0.103 directly, the version `rustls` uses. Migration: `cargo update -p rustls` if your lockfile holds an older 0.23 release.
- Requires `tokio-util` 0.7.5 or later; the previous `0.7` requirement admitted versions that make `tonic` 0.14 fail to build. Migration: run `cargo update -p tokio-util` if Cargo reports a conflict.
- Enables `tokio`'s `macros` feature, because the resolver uses `tokio::select!`. `tonic` already enabled it, so the dependency graph doesn't change.
- From `rustls` 0.23.48, rustls marks its `ring` provider deprecated, because it has no post-quantum key exchange. The `ring` feature keeps using it, on every `rustls` 0.23.29 or later. `aws-lc-rs`, the default backend, supports post-quantum key exchange.

### Deprecated

Deprecated items still work and are removed at the earliest in the next scheduled breaking release, at least six months from now.

- `with_alpn_protocols`, renamed to `alpn_protocols`. The old name forwards to the new one.
- `with_config_customizer` on `ClientConfigBuilder` and `ServerConfigBuilder`, with no replacement setter. It still runs last, on the finished configuration. Migration: change the `ClientConfig` or `ServerConfig` that `build()` returns, for example `let mut cfg = mtls_client(source, authorizer).build()?; cfg.max_fragment_size = Some(4096);`.

### Added

- `server_cert_verifier` and `client_cert_verifier`, which build the SPIFFE verifiers `SpiffeServerCertVerifier` and `SpiffeClientCertVerifier` (now public), and `server_cert_resolver` and `client_cert_resolver`, which build `SpiffeServerCertResolver` and `SpiffeClientCertResolver` (now public) to present the workload's rotating SVID, for rustls configurations you build yourself. They use the same checks, material, crypto provider, source lifecycle and fail-closed behavior as the built-in configurations. Your configuration must keep session resumption disabled and use the same crypto provider; see [Your own rustls configuration](README.md#your-own-rustls-configuration).
- `disable_client_resumption` and `disable_server_resumption`, which turn off TLS session resumption on a rustls configuration you build, since rustls skips the verifier on a resumed handshake. The built-in configurations use them too, with unchanged behavior.
- `crypto_provider(Arc<CryptoProvider>)` on the configuration builders, and support for building with neither `ring` nor `aws-lc-rs`, for example with a FIPS provider. Without a provider, `build()` returns `Error::NoCryptoProvider`; a provider rustls rejects returns `Error::CryptoProvider` instead of panicking.
- `tls_client` and `tls_server` for one-way TLS with a live SPIFFE source, and `TlsServerConfigBuilder`.
- `authorizer::id_prefix`, which accepts a SPIFFE ID and the IDs under its path in the same trust domain, matching whole segments, and `authorizer::from_fn`, an authorizer from a closure over `&PeerContext`.
- `PeerContext`, `PeerRole` and `AuthorizationError`. `PeerContext::new` builds a context to test an authorizer and verifies nothing.
- `TrustDomainPolicy::own_trust_domain` and `allow_list`, and `Error::TrustDomainPolicy`, which `?` produces from the `TrustDomainPolicyError` that `allow_list` returns in a function returning `spiffe_rustls::Result<_>`.
- `peer_spiffe_id`, which reads the SPIFFE ID of a peer chain's leaf without verifying it, for connections a `spiffe-rustls` verifier accepted.
- `TlsStatusSnapshot::last_rejection()` and `consecutive_rejections()`, which report the source's rejected updates. A rejected update normally keeps the accepted revision in use; an SVID with an empty `bundle`, certificate or key is the exception (see Security).

### Fixed

- Both peer verifiers reject trailing data inside a leaf Key Usage extension.
- A source rotation no longer fails new handshakes until the background TLS material watcher has converted the new revision. Before, on a busy `current_thread` runtime each rotation failed nearly every handshake in flight, and a configuration built under a runtime that was entered but never driven failed every handshake after the first rotation. A handshake, or `TlsStatus::current()`, now converts a revision the watcher hasn't converted yet, so `applied_revision()` can advance before the watcher runs. `Error::PendingRevision` is reported only for a revision the watcher stopped without converting, or for a call or handshake made during a conversion on the same thread, for example from a custom crypto provider's key loading. Formatting a `TlsStatus` with `Debug` never converts. Material from a superseded revision still never authenticates a new handshake, a revision that fails to convert still blocks handshakes until a later one converts, and nothing converts after the watcher stops.

### Security

- The SPIFFE verifiers use a bundle authority as a trust anchor only if it may issue certificates at the handshake time, as `spiffe::svid::x509::verify_chain` does: valid at that time, `cA=true` (only a version 1 certificate may omit `BasicConstraints`), and `keyCertSign` in its `KeyUsage`, if present, in minimal DER. go-spiffe also accepts a `KeyUsage` with no bits set or not minimally encoded, so such a bundle can work there and not here. Before, the authority's own certificate wasn't checked, so a leaf issued under an expired authority, a non-CA certificate or a CA without `keyCertSign` was accepted. Other authorities in the bundle still anchor paths. **A deployment with an expired authority still in its bundle now rejects peers whose chains lead only to that authority**, with `CertificateError::UnknownIssuer`. Validity is checked at each handshake, so a bundle whose authorities are all expired still builds. If no bundle has an authority that meets the `BasicConstraints` and `KeyUsage` conditions, `build()` fails, or every new handshake fails after a source update, including serving this workload's own SVID, unless the workload's own trust domain's bundle is empty (see below). See the [migration guide](../docs/migration-spiffe-rustls-0.12.md#7-bundle-authorities-must-be-able-to-issue-certificates) for the error in each case.
- The SPIFFE verifiers apply a bundle authority's `pathLenConstraint`. Before, a rustls trust anchor carried no path length, so a chain `leaf <- intermediate <- authority` was accepted under an authority with `pathLenConstraint` 0. Every intermediate below the authority counts, self-issued ones included. Another path through another authority or intermediate may still verify. An authority whose path length cannot be read, such as one over `u32::MAX`, is skipped and logged with that reason.
- With `spiffe` 0.20, an `X509Source` that receives an SVID with an empty `bundle` drops the bundle of that SVID's trust domain, local or federated. Configurations built on it stop trusting that trust domain's previous CA: they reject each of its peers with `Error::NoBundle` and keep presenting their SVID, until a valid complete response restores trust. This holds without federated bundles too: material with no root store now builds when the workload's own trust domain's bundle is empty, and the verifiers then advertise the crypto provider's signature schemes. Other bundle sets without a usable root still fail with `NoUsableRootStores`. `TlsStatus` stays available, and `changed()` fires when the source drops a bundle that had authorities, but not for a repeat of the same empty value or while the source is withdrawn. See [An empty bundle from the Workload API drops trust](../docs/migration-spiffe-rustls-0.12.md#an-empty-bundle-from-the-workload-api-drops-trust) for the TLS error and alert.
- With `spiffe` 0.20, an `X509Source` that receives an SVID with an empty certificate or key drops the held SVID for that identity, and publishes a new revision if that removes a held SVID while the source isn't withdrawn. When it is the SVID a configuration presents, and no picker selects another one, `TlsStatus` becomes unavailable and new handshakes fail, as for an expired SVID, until a valid complete response restores it. If the same SVID's `bundle` is empty too, the source drops the SVID and the bundle together, in one revision, or without a new revision while it is withdrawn.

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
