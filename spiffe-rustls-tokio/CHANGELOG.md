# Changelog

## [Unreleased]

### Breaking changes

- `TlsAcceptor::accept`, `TlsConnector::connect` and `TlsConnector::connect_addr` return `Error::Rustls` when rustls rejects the handshake, such as a failed peer verification or authorization. Previously the rustls error was wrapped in `Error::Io` with kind `InvalidData`. Transport failures still return `Error::Io`.

  Code that matched `Error::Io` to detect a rejected handshake must match `Error::Rustls` instead.

  Before:

  ```rust
  match connector.connect(server_name, stream).await {
      Err(Error::Io(io)) if io.kind() == std::io::ErrorKind::InvalidData => {
          // peer rejected by the handshake, rustls error inside `io`
      }
      _ => {}
  }
  ```

  After:

  ```rust
  match connector.connect(server_name, stream).await {
      Err(Error::Rustls(error)) => {
          // peer rejected by the handshake
      }
      Err(Error::Io(error)) => {
          // transport failure
      }
      _ => {}
  }
  ```

- `TlsAcceptor::accept` and `TlsConnector::connect` are now generic over `IO: AsyncRead + AsyncWrite + Unpin` and return `tokio_rustls` streams over `IO`, so they accept any async transport, not only `TcpStream`. Calls that pass a `tokio::net::TcpStream` compile unchanged. Code that relied on the old `TcpStream` parameter type to infer a conversion, or that names the methods as values with an explicit function type, must now state the stream type. `connect_addr` still connects over TCP.

  Before:

  ```rust
  let std_stream: std::net::TcpStream = /* ... */;
  std_stream.set_nonblocking(true)?;
  let (tls, peer) = acceptor.accept(std_stream.try_into()?).await?;
  ```

  After:

  ```rust
  let std_stream: std::net::TcpStream = /* ... */;
  std_stream.set_nonblocking(true)?;
  let stream = tokio::net::TcpStream::from_std(std_stream)?;
  let (tls, peer) = acceptor.accept(stream).await?;
  ```

### Docs

- README examples keep a clone of the `X509Source` passed to `mtls_client` and shut it down; established TLS sessions are not affected.
- The README notes that new handshakes fail after that shutdown, because `spiffe-rustls` now defaults to `TerminalSourcePolicy::FailClosed`.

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
