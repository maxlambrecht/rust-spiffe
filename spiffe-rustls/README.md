# spiffe-rustls

[![spiffe-rustls on crates.io](https://img.shields.io/crates/v/spiffe-rustls.svg)](https://crates.io/crates/spiffe-rustls)
[![spiffe-rustls on docs.rs](https://docs.rs/spiffe-rustls/badge.svg)](https://docs.rs/spiffe-rustls)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88+-orange.svg)](https://www.rust-lang.org)

Mutual TLS with [SPIFFE](https://spiffe.io) identities and peer authorization for [rustls](https://crates.io/crates/rustls).

Upgrading from 0.11? See the [0.12 migration guide](../docs/migration-spiffe-rustls-0.12.md).

The crate builds `rustls::ClientConfig` and `rustls::ServerConfig` values from a
[`spiffe::X509Source`](https://crates.io/crates/spiffe). For mutual TLS, a configuration
presents the workload's X.509-SVID (SPIFFE Verifiable Identity Document), verifies the peer's
chain against the bundle of the peer's trust domain, and accepts the peer only if an authorizer
you supply accepts its SPIFFE ID. Each new handshake uses the source's current SVID and
bundles, so rotation needs no restart.

It does no I/O and has no HTTP or gRPC layer: the configurations work with any stack on
rustls 0.23. [`spiffe-rustls-tokio`](https://crates.io/crates/spiffe-rustls-tokio) adds an
acceptor and connector that return the peer's SPIFFE ID, and the
[integration recipes](../docs/spiffe-rustls-integrations.md) cover tokio-rustls, axum, hyper,
reqwest and tonic.

## Installation

```toml
[dependencies]
spiffe = { version = "0.20", features = ["x509-source"] }
spiffe-rustls = "0.12"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

The default crypto backend is `aws-lc-rs`, as in rustls, and building it needs a C compiler.
For `ring` or another provider see [Crypto provider](#crypto-provider).

## Quick start

A server that accepts clients of its own trust domain, and a client that accepts one server
identity. Both read `SPIFFE_ENDPOINT_SOCKET`. This is the body of an async function that
returns `Result<(), Box<dyn std::error::Error>>`:

```rust
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_client, mtls_server, TrustDomainPolicy};
use std::time::Duration;

// Bound startup if the Workload API is unavailable.
let source = X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;

// Server: requires a client certificate and accepts any ID in `example.org`.
let server_config = mtls_server(source.clone(), authorizer::trust_domains(["example.org"])?)
    .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
    .build()?;

// Client: accepts only the server `spiffe://example.org/api`.
let client_config = mtls_client(source.clone(), authorizer::exact(["spiffe://example.org/api"])?)
    .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
    .build()?;
```

Pass the configurations to `tokio_rustls::TlsAcceptor` and `TlsConnector`, to
`spiffe-rustls-tokio`, or to your HTTP or gRPC stack. The
[integration recipes](../docs/spiffe-rustls-integrations.md) have servers with a connection
limit and timeouts, which the configurations don't set.

Clones of a source share one background task. Keep one clone and call
`source.shutdown().await` when the application stops; see
[Rotation and shutdown](#rotation-and-shutdown) for what that does to the configurations.

## Authorization

`mtls_client`, `mtls_server` and `tls_client` require an authorizer. It runs after the peer's
chain has been verified, and a rejection fails the handshake.

```rust
use spiffe::SpiffeId;
use spiffe_rustls::authorizer;

// These exact SPIFFE IDs.
let auth = authorizer::exact([
    "spiffe://example.org/payment",
    "spiffe://example.org/checkout",
])?;

// Any SPIFFE ID in these trust domains.
let auth = authorizer::trust_domains(["broker.example", "stockmarket.example"])?;

// A SPIFFE ID and every ID under its path: /payments and /payments/eu,
// not /payments-admin.
let auth = authorizer::id_prefix("spiffe://example.org/payments")?;

// Your own rule. Write the parameter type, or the closure does not compile (E0282).
let auth = |peer: &SpiffeId| {
    peer.trust_domain_name() == "example.org" && peer.path().starts_with("/api/")
};
```

A rule that checks only the path accepts matching IDs from every trust domain the
[trust-domain policy](#trust-domain-policy) allows, so check the trust domain too, as above, or
narrow the policy. `authorizer::any()` accepts every authenticated SPIFFE ID from those trust
domains. Use it only when that is what you mean.

For a rejection reason of your own, or to see the leaf certificate and whether the peer is the
client or the server, use `authorizer::from_fn` or implement `Authorizer`:

```rust
use spiffe_rustls::{authorizer, AuthorizationError, PeerRole};

let auth = authorizer::from_fn(|peer| {
    let id = peer.spiffe_id();
    if peer.role() == PeerRole::Server
        && id.trust_domain_name() == "example.org"
        && id.path().starts_with("/api/")
    {
        Ok(())
    } else {
        Err(AuthorizationError::new("only API servers are accepted"))
    }
});
```

The reason appears in errors and logs, so it must not contain secrets. `PeerContext::new`
builds a context for testing an authorizer.
[Testing without SPIRE](../docs/testing-without-spire.md) shows such a test, and one of whole
mTLS handshakes.

## Trust-domain policy

The source holds a bundle for the workload's own trust domain and one for each trust domain it
federates with. A peer is verified against the bundle of the trust domain in its SPIFFE ID, so
federation needs no configuration here. The policy narrows which of those trust domains are
accepted at all, before the authorizer runs.

| Constructor | Accepts peers from |
| --- | --- |
| `TrustDomainPolicy::any_in_bundle_set()` (default) | Every trust domain the source has a bundle for |
| `TrustDomainPolicy::own_trust_domain()` | The trust domain of the workload's own SVID |
| `TrustDomainPolicy::only(trust_domain)` | One named trust domain |
| `TrustDomainPolicy::allow_list([...])?` | The listed trust domains |

Without federation, set `own_trust_domain()`. With the default, a trust domain federated later in
SPIRE widens what `authorizer::any()` and path-only closures accept.

## Server names

The verifiers identify the server by the SPIFFE ID in its certificate and do not match the TLS
server name against DNS or IP SANs. A client can connect to an IP address or any host name;
the `ServerName` it passes is sent as SNI only.

## One-way TLS

When only the server has to prove its identity, use `tls_server` and `tls_client`. The client
verifies and authorizes the server as an mTLS client does and presents no certificate.

```rust
use spiffe_rustls::{authorizer, tls_client, tls_server};

let server_config = tls_server(server_source).build()?;
let client_config = tls_client(
    client_source,
    authorizer::exact(["spiffe://example.org/api"])?,
)
.build()?;
```

`tls_client` still needs a source with a usable X.509-SVID: the source delivers SVID and
bundles together, and the builder fails without one.

## Rotation and shutdown

Once the source publishes a change, such as a rotated SVID or a removed bundle, new handshakes
never use the older material. If the source withdraws its material, or the crate can't convert
a new revision, new handshakes fail until a valid update arrives. While the agent is
unreachable, the configurations keep using the last accepted material.

Open connections are not re-verified or closed. Session resumption is disabled, because
rustls does not call the verifier on a resumed handshake.

After `source.shutdown()`, or if the source's task ends, new handshakes fail. That is the
default, `TerminalSourcePolicy::FailClosed`. With `RetainFinal` they keep using the last
converted material until its SVID expires, without further rotations, bundle removals or
withdrawals:

```rust
use spiffe_rustls::{authorizer, mtls_client, TerminalSourcePolicy};

let (config, mut status) = mtls_client(source, authorizer::exact(["spiffe://example.org/api"])?)
    .terminal_source_policy(TerminalSourcePolicy::RetainFinal)
    .build_with_status()?;

// `status.current()` reports whether material is available and the last error;
// `status.changed().await` waits for the next change.
let snapshot = status.current();
println!("available: {}, error: {:?}", snapshot.is_available(), snapshot.error());
```

The error of a handshake that fails for one of these reasons doesn't always name the cause;
`build_with_status()` gives it. The status holds a handle to the `X509Source`, so
dropping everything else doesn't stop the source. Drop the status together with its
configuration, for example when a reload replaces them.

The Tokio runtime that is current at `build()` must outlive the configuration. If it shuts down,
refresh ends, as if the source had closed.

[`TlsStatus`](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/struct.TlsStatus.html),
[`TerminalSourcePolicy`](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/enum.TerminalSourcePolicy.html)
and [`build()`](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/struct.ClientConfigBuilder.html#method.build)
have the details.

## Handshake errors

The verifiers report a failure as a `rustls::Error`. When the SPIFFE checks or this side's
material caused it, it carries a `spiffe_rustls::Error`; a path validation failure does not. The
[`Error` docs](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/enum.Error.html#handshake-errors)
map each cause to its `rustls::Error` and TLS alert, say which mappings are stable, and show how
to read why a peer was rejected.

## Builder options

```rust
use spiffe_rustls::{authorizer, mtls_server};

let mut config = mtls_server(source, authorizer::trust_domains(["example.org"])?)
    // Most preferred first. gRPC needs "h2".
    .alpn_protocols(["h2", "http/1.1"])
    .build()?;
// The result is a plain rustls configuration; change other settings on it directly.
config.max_fragment_size = Some(4096);
```

No ALPN protocol is set by default. Don't replace the verifier or the certificate resolver
on the returned configuration, or turn session resumption back on: that removes SPIFFE
authentication. Build your own configuration instead, as described next.

## Your own rustls configuration

To choose cipher suites, protocol versions or anything else the builders don't expose, build
the rustls configuration yourself and install only the SPIFFE pieces. They are the ones the
builders install.

| Function | Install in | Role |
| --- | --- | --- |
| `server_cert_verifier(source, authorizer)` | `ClientConfig` | Verifies and authorizes the server |
| `client_cert_resolver(source)` | `ClientConfig` | Presents the client's SVID |
| `client_cert_verifier(source, authorizer)` | `ServerConfig` | Requires, verifies and authorizes the client |
| `server_cert_resolver(source)` | `ServerConfig` | Presents the server's SVID |

```rust
use spiffe_rustls::{
    authorizer, client_cert_resolver, disable_client_resumption, server_cert_verifier,
};
use std::sync::Arc;

let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

let verifier = server_cert_verifier(source.clone(), authorizer::exact(["spiffe://example.org/api"])?)
    .crypto_provider(Arc::clone(&provider))
    .build()?;
let resolver = client_cert_resolver(source)
    .crypto_provider(Arc::clone(&provider))
    .build()?;

let mut config = rustls::ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()?
    .dangerous()
    .with_custom_certificate_verifier(verifier)
    .with_client_cert_resolver(resolver);
disable_client_resumption(&mut config);
```

Such a configuration must:

- go through `disable_client_resumption` or `disable_server_resumption`, after any other change
  to its session settings. Otherwise, rustls skips peer verification on resumed handshakes, and
  a peer that keeps resuming isn't verified again;
- use the same crypto provider as its verifiers and resolvers.

To add a check of your own, such as a revocation list, wrap the verifier; the
[`SpiffeServerCertVerifier` documentation](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/struct.SpiffeServerCertVerifier.html)
has an example. `peer_spiffe_id(certs)` reads the SPIFFE ID from a peer chain, for example
from `peer_certificates()` of an accepted connection. It verifies nothing, so call it only on
a connection that a `spiffe-rustls` verifier accepted. Outside rustls, use
`spiffe::svid::x509::verify_chain`.

## Crypto provider

A configuration uses the provider you pass to `crypto_provider(...)`, else the process default,
else the provider of the enabled backend feature:

| To use | Depend on `spiffe-rustls` with |
| --- | --- |
| aws-lc-rs | the defaults |
| ring | `default-features = false, features = ["ring"]` |
| aws-lc-rs in FIPS mode | the defaults, and rustls's `fips` feature in your application |
| Another provider | `default-features = false`, and pass it to `crypto_provider(...)` or install it as the process default |

With both backend features enabled you have to choose, with `crypto_provider(...)` or a process
default; otherwise `build()` returns `Error::AmbiguousCryptoProvider`. The
[crate documentation](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/#crypto-provider) has the
full rules, and what a library built on `spiffe-rustls` should do.

If another dependency enables a second backend on `rustls` itself (tonic's `tls-ring` does, and
so does `tonic-rustls`), rustls's own `ClientConfig::builder()` panics in your application unless
a process default is installed. Check with `cargo tree -e features -i rustls`. If it lists both
`ring` and `aws_lc_rs`, install one at startup:

```rust
rustls::crypto::aws_lc_rs::default_provider()
    .install_default()
    .expect("no process-default crypto provider is installed yet");
```

### Another provider: OpenSSL

[`rustls-openssl`](https://crates.io/crates/rustls-openssl) is a rustls provider that uses OpenSSL.
It needs the headers and library of an installed OpenSSL, unless you enable its `vendored` feature.
Version 0.4.2 was tested with `spiffe-rustls` 0.12.1 in mTLS handshakes on macOS with OpenSSL 3.6.1.
Other platforms, other OpenSSL versions and FIPS mode weren't tested.

```toml
[dependencies]
rustls-openssl = "0.4.2"
spiffe = { version = "0.20", features = ["x509-source"] }
spiffe-rustls = { version = "0.12", default-features = false }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

With a `source` as in the [Quick start](#quick-start):

```rust
use spiffe_rustls::{authorizer, mtls_client};
use std::sync::Arc;

let client_config = mtls_client(source.clone(), authorizer::exact(["spiffe://example.org/api"])?)
    .crypto_provider(Arc::new(rustls_openssl::default_provider()))
    .build()?;
```

With this or any other provider:

- **JWT-SVIDs** don't use it. [Validate them](../spiffe/README.md#validate-a-token-you-receive)
  through the agent, with your own verifier (experimental), or with a `jwt-verify-*` backend of
  `spiffe`, which uses RustCrypto or aws-lc-rs.
- **Your other dependencies** can still compile in ring or aws-lc-rs. With default features,
  `tokio-rustls` adds aws-lc-rs and `tonic-rustls` 0.3 adds ring. `cargo tree -i aws-lc-rs` and
  `cargo tree -i ring` show where they come from.
- **RSA keys** under 2048 bits can be accepted: `spiffe-rustls` sets no minimum, and
  `rustls-openssl` accepted 1024-bit keys that aws-lc-rs refuses. See the
  [security model](../docs/security-model.md#verifying-a-peers-chain).
- **FIPS mode** isn't turned on by choosing a provider. Follow the provider's instructions, such as
  [those of `rustls-openssl`](https://docs.rs/rustls-openssl/0.4.2/rustls_openssl/fips/index.html),
  and check that `fips()` returns `true` on each `ClientConfig` and `ServerConfig` you build. That
  covers TLS only, and relies on what the provider reports. With `rustls-openssl`, turn FIPS mode on
  in OpenSSL's configuration, or before anything uses OpenSSL. Otherwise `fips()`
  [can report it inaccurately](https://github.com/tofay/rustls-openssl/issues/54).

## Feature flags

`aws-lc-rs` (default) and `ring` select the [crypto provider](#crypto-provider). `logging` and
`tracing` emit diagnostics about the material, and enable the same feature of `spiffe`; a rejected
peer is not logged, because the handshake error carries the reason. The
[crate documentation](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/#feature-flags) describes
each feature, and [Observability](../docs/observability.md) what is logged.

## Examples

The examples need a running SPIRE agent, `SPIFFE_ENDPOINT_SOCKET`, and registration entries
for the workloads. They connect to `127.0.0.1`.

```bash
# tokio-rustls
cargo run -p spiffe-rustls --example mtls_tcp_server
cargo run -p spiffe-rustls --example mtls_tcp_client

# axum, and tonic without a third-party TLS crate
cargo run -p spiffe-rustls-grpc-examples --bin axum_server_mtls
cargo run -p spiffe-rustls-grpc-examples --bin grpc_server_mtls_incoming
cargo run -p spiffe-rustls-grpc-examples --bin grpc_client_mtls_connector
```

### gRPC (`tonic-rustls`)

```bash
cargo run -p spiffe-rustls-grpc-examples --bin grpc_server_mtls
cargo run -p spiffe-rustls-grpc-examples --bin grpc_client_mtls
```

`tonic-rustls` 0.3 always enables rustls's `ring` backend. The
[recipe](../docs/spiffe-rustls-integrations.md#with-tonic-rustls) has the dependencies that
build only that backend, and the limits of its server.

## Security

- Authentication: the peer's leaf must be a valid X.509-SVID leaf, and its chain must validate to
  an authority in the bundle of its trust domain. Bundles come only from the source; system roots
  are never used.
- Authorization: the default trust-domain policy accepts every trust domain the source has a
  bundle for. The authorizer is the only check on which workloads are accepted.
- Not checked: revocation, DNS or IP names.

[Security model](../docs/security-model.md#tls-peer-verification-and-authorization) has the
full rules. Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).

## Stability

`spiffe-rustls` follows SemVer as Cargo applies it, so `0.12.x` releases are compatible. A
compatible release can start to reject input only to fix a vulnerability or because the SPIFFE
specifications forbid that input. The MSRV is Rust 1.88. The
[stability and versioning policy](../STABILITY.md) has the release schedule and the rules for
deprecations.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
