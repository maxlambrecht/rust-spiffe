# Changelog

## [Unreleased]

### Documentation

- Correct the [README quick start](README.md#quick-start), the API documentation examples and the TCP examples, which could wait forever: startup and handshakes now have timeouts, as do the TCP examples' reads and writes, and the accept loops continue after an accept error. The quick-start server and the TCP examples also stop before using a connection whose peer has no SPIFFE ID.

## [0.8.0] - 2026-12-22

Upgrading from 0.7: see the [`spiffe-rustls` 0.12 migration guide](../docs/migration-spiffe-rustls-0.12.md#9-spiffe-rustls-tokio-08).

From this release on, the crates follow the [stability and versioning policy](../STABILITY.md).

### Breaking changes

- Requires `spiffe` 0.20. `PeerIdentity` exposes `spiffe::SpiffeId`, so use it from `spiffe` 0.20.
- `TlsAcceptor::accept`, `TlsConnector::connect` and `TlsConnector::connect_addr` return `Error::Rustls` when rustls rejects the handshake, for example a failed peer verification or authorization, instead of `Error::Io` with kind `InvalidData`. Transport failures still return `Error::Io`. With `spiffe-rustls` 0.12, a peer rejected as an X.509-SVID or for its SPIFFE ID is `Error::Rustls(rustls::Error::InvalidCertificate(CertificateError::Other(_)))`, a path that does not validate is rustls's own variant, such as `InvalidCertificate(CertificateError::UnknownIssuer)`, and the peer gets `AlertReceived(_)` when it reads the alert; see [Handshake errors](https://docs.rs/spiffe-rustls/0.12/spiffe_rustls/enum.Error.html#handshake-errors) in the `spiffe_rustls::Error` docs.
- `TlsAcceptor::accept` and `TlsConnector::connect` are generic over `IO: AsyncRead + AsyncWrite + Unpin` and return `tokio_rustls` streams over `IO`. Calls that pass a `tokio::net::TcpStream` compile unchanged. Migration: if the stream type was inferred from the old `TcpStream` parameter, state it, and convert a `std::net::TcpStream` with `tokio::net::TcpStream::from_std` instead of `try_into()`.
- `TlsConnector::connect_addr` takes `(server_name, addr)` instead of `(addr, server_name)`, and `addr` is any `tokio::net::ToSocketAddrs`, such as `"host:port"`. Migration: swap the arguments; a call in the old order doesn't compile. Pass the address string directly instead of `"...".parse()?`.
- `Error::CertParse` carries the opaque `CertParseError` instead of a `String`; its `source()` is the `spiffe::cert::error::CertificateError`. Patterns such as `Error::CertParse(_)` compile unchanged.
- Peer identity extraction returns a `PeerIdentity` without a SPIFFE ID, instead of `Error::CertParse`, when the peer leaf has no subject alternative name extension. The `spiffe-rustls` verifiers already reject such peers. Migration: call `identity.require_spiffe_id()`, which returns `Error::MissingSpiffeId`.
- No longer enables `tokio`'s `rt` feature, and no longer brings in `tokio`'s `macros` feature through `spiffe` and `tonic`: the crate uses only `tokio::net` and the I/O traits, and depends on `spiffe` with only `x509`. A build that relied on getting either through feature unification no longer compiles. Migration: enable what you use on your own `tokio` dependency: `rt` for `tokio::spawn`, `macros` and `rt` for `#[tokio::main(flavor = "current_thread")]`, `macros` and `rt-multi-thread` for `#[tokio::main]`.

### Changed

- Requires `rustls` 0.23.29 or later, as `spiffe-rustls` does.
- Depends on `spiffe` with only the `x509` feature, so it no longer pulls in the Workload API client (`tonic`, `prost`, `hyper`, `tower`). If you use `X509Source` without depending on `spiffe-rustls`, enable `spiffe`'s `x509-source` feature yourself.

## [0.7.0] - 2026-10-28

### Breaking changes

- Bumped the `spiffe` dependency from `0.18` to `0.19` and the example/dev dependency on `spiffe-rustls` from `0.10` to `0.11`.
- Made `PeerIdentity::spiffe_id` private; use the existing `spiffe_id()` or `require_spiffe_id()` accessors.

## [0.6.0] – 2026-10-06

### Breaking changes

- Bumped the `spiffe` dependency from `0.17` to `0.18`. `spiffe-rustls-tokio` exposes `spiffe::SpiffeId` through `PeerIdentity`, so downstream users must use compatible `spiffe` `0.18` types.
- Updated examples and development dependency to `spiffe-rustls` `0.10`.

## [0.5.0] – 2026-10-05

### Breaking changes

- Bumped the `spiffe` dependency from `0.16` to `0.17`. `spiffe-rustls-tokio` exposes `spiffe::SpiffeId` through `PeerIdentity`, so downstream users must use compatible `spiffe` `0.17` types.
- Updated examples and development dependency to `spiffe-rustls` `0.9`.

### Added

- `PeerIdentity::require_spiffe_id()`, a fail-closed accessor that returns the peer's SPIFFE ID or `Error::MissingSpiffeId` when absent.


## [0.4.0] – 2026-06-08

### Breaking changes

- Bumped the `spiffe` dependency from `0.15` to `0.16`. `spiffe-rustls-tokio` exposes `spiffe::SpiffeId` through `PeerIdentity`, so downstream users must use compatible `spiffe` `0.16` types.
- Updated examples and development dependency to `spiffe-rustls` `0.7`.

## [0.3.0] – 2026-05-08

### Breaking changes

- Bumped the `spiffe` dependency from `0.14` to `0.15`. `spiffe-rustls-tokio` exposes `spiffe::SpiffeId` through `PeerIdentity`, so downstream users must use compatible `spiffe` `0.15` types.
- Updated examples and development dependency to `spiffe-rustls` `0.6`.

## [0.2.0] – 2026-04-25

### Breaking changes

- Bump the `spiffe` dependency from 0.13 to 0.14. `spiffe-rustls-tokio` exposes `spiffe::SpiffeId` through `PeerIdentity`, so downstream users must use compatible `spiffe` 0.14 types.
- Update examples and development dependency to `spiffe-rustls` 0.5.

## [0.1.4] – 2026-04-18

### Changed

- Bump `spiffe` dependency from 0.12 to 0.13.


## [0.1.3] – 2026-02-25

### Changed
- Bump `spiffe` dependency from 0.11 to 0.12.


## [0.1.2] – 2026-02-14

### Changed
- MSRV raised to 1.88 (inherited from workspace; required by `spiffe` 0.11.4).
- Moved `spiffe-rustls` from runtime dependency to dev-dependency (only used in examples).
- Workspace lints now inherited via `[lints] workspace = true`.
- Resolved clippy lints and tightened rustdoc.

### Notes
- No public API changes.


## [0.1.1] – 2026-01-22

### Changed
- Tightened README and crate-level documentation for clarity and consistency; no functional changes.

## [0.1.0] – 2026-01-21

### Added

- Initial release of `spiffe-rustls-tokio`
- `TlsAcceptor` for server-side TLS connections with post-handshake peer identity extraction
- `TlsConnector` for client-side TLS connections with post-handshake peer identity extraction
- `PeerIdentity` struct for accessing extracted SPIFFE IDs from peer certificates
- `connect_addr()` convenience method that combines TCP connection and TLS handshake
- Complete working examples (`mtls_tcp_server` and `mtls_tcp_client`) demonstrating real mTLS connections with SPIRE

### Notes

- This crate provides a small adapter layer over `tokio-rustls`, operating on already-verified TLS connections created with `spiffe-rustls`
- Peer identity extraction occurs **after a successful TLS handshake**
- Peer identity extraction errors occur only on certificate parse failures; missing or multiple SPIFFE IDs result in `PeerIdentity::spiffe_id = None` (no error)
- In SPIFFE-compliant configurations, certificates are expected to contain exactly one SPIFFE ID; `None` typically indicates misconfiguration or a non-SPIFFE peer
