# spiffe-rustls

[![spiffe-rustls on crates.io](https://img.shields.io/crates/v/spiffe-rustls.svg)](https://crates.io/crates/spiffe-rustls)
[![spiffe-rustls on docs.rs](https://docs.rs/spiffe-rustls/badge.svg)](https://docs.rs/spiffe-rustls)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88+-orange.svg)](https://www.rust-lang.org)

SPIFFE-based mutual TLS integration for rustls.

Upgrading from 0.11? See the [0.12 migration guide](../docs/migration-spiffe-rustls-0.12.md).

The crate builds `rustls::ClientConfig` and `rustls::ServerConfig` values from a
[`spiffe::X509Source`](https://crates.io/crates/spiffe). A configuration presents the
workload's X.509-SVID (SPIFFE Verifiable Identity Document), verifies the peer's chain against
the bundle of the peer's trust domain, and accepts the peer only if an authorizer you supply
accepts its SPIFFE ID. Each new handshake uses the source's current SVID and bundles, so
rotation needs no restart.

It does no I/O and has no HTTP or gRPC layer: the configurations work with any stack on
rustls 0.23. [`spiffe-rustls-tokio`](https://crates.io/crates/spiffe-rustls-tokio) adds an
acceptor and connector that return the peer's SPIFFE ID, and the
[integration recipes](../docs/spiffe-rustls-integrations.md) cover tokio-rustls, axum, hyper,
reqwest and tonic. It does not check certificate revocation, and it does not match DNS names (see
[Server names](#server-names)).

## Installation

```toml
[dependencies]
spiffe = { version = "0.20", features = ["x509-source"] }
spiffe-rustls = "0.12"
```

The default crypto backend is `aws-lc-rs`, as in rustls, and building it needs a C compiler.
For `ring` or another provider see [Crypto provider](#crypto-provider).

## Quick start

A server that accepts clients of its own trust domain, and a client that accepts one server
identity. Both read `SPIFFE_ENDPOINT_SOCKET`.

```rust
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_client, mtls_server, TrustDomainPolicy};
use std::time::Duration;

// `X509Source::new()` waits for the agent with no timeout, as go-spiffe does.
// This fails after 30 seconds instead.
let source = X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;

// Server: requires a client certificate and accepts any ID in `example.org`.
let server_config: rustls::ServerConfig =
    mtls_server(source.clone(), authorizer::trust_domains(["example.org"])?)
        .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
        .build()?;

// Client: accepts only the server `spiffe://example.org/api`.
let client_config: rustls::ClientConfig =
    mtls_client(source.clone(), authorizer::exact(["spiffe://example.org/api"])?)
        .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
        .build()?;
```

Pass the configurations to `tokio_rustls::TlsAcceptor` and `TlsConnector`, to
`spiffe-rustls-tokio`, or to your HTTP or gRPC stack. The
[crate documentation](https://docs.rs/spiffe-rustls) has this example with the accept and
connect calls.

Clones of a source share one background task. Keep one clone and call
`source.shutdown().await` when the application stops; see
[Rotation and shutdown](#rotation-and-shutdown) for what that does to the configurations.

## Authorization

The authorizer is a required argument of `mtls_client`, `mtls_server` and `tls_client`. It
runs after the peer's chain has been verified, and a rejection fails the handshake.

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
let auth = |peer: &SpiffeId| peer.path().starts_with("/api/");
```

`authorizer::any()` accepts every authenticated SPIFFE ID from every trust domain the
[trust-domain policy](#trust-domain-policy) allows. Use it only when that is what you mean.

For a rejection reason of your own, or to see the leaf certificate and whether the peer is the
client or the server, use `authorizer::from_fn` or implement `Authorizer`:

```rust
use spiffe_rustls::{authorizer, AuthorizationError, PeerRole};

let auth = authorizer::from_fn(|peer| {
    if peer.role() == PeerRole::Server && peer.spiffe_id().path().starts_with("/api/") {
        Ok(())
    } else {
        Err(AuthorizationError::new("only API servers are accepted"))
    }
});
```

The reason appears in errors and logs, so it must not contain secrets. `PeerContext::new`
builds a context for testing an authorizer.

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

Without federation, set `own_trust_domain()`. With the default, a new federation relationship
configured in SPIRE widens what `authorizer::any()` and path-only closures accept.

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

Each callback a handshake makes, to the certificate resolver or to the verifier (certificate
and signature checks), acquires material from the current source revision on its own. Once the
source publishes a change, such as a rotated SVID or a removed bundle, an acquisition that
starts afterwards never uses the older material. A revision published during a handshake can
apply to its later callbacks and not to the earlier ones.
Open connections are not re-verified or closed. Session resumption is disabled, because
rustls does not call the verifier on a resumed handshake.

While the agent is unreachable the configurations keep using the last accepted material. If
the source withdraws its material, or the crate cannot convert a new revision, new handshakes
fail until a valid update arrives.

After `source.shutdown()`, or if the source's task ends, new handshakes fail. That is the
default, `TerminalSourcePolicy::FailClosed`. `RetainFinal` keeps serving the last converted
material until its SVID expires:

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

A handshake that fails for one of these reasons reports a generic rustls error, so use
`build_with_status()` to see the cause. `status.current()` converts a new source revision
first, as a handshake would; the `Debug` output of `TlsStatus` does not.

A material watcher, spawned on the Tokio runtime that is current when `build()` is called,
converts each new source revision ahead of time. It only pre-warms: a handshake that finds a
revision the watcher hasn't converted yet converts it itself, so handshakes don't wait for
the watcher, and a configuration built on a runtime that is entered but never driven still
follows rotations. The `X509Source` needs a driven runtime of its own to receive them. The
build-time runtime must outlive the configuration: if it shuts down, the watcher stops and
refresh ends, as if the source had closed.
[`TlsStatus`](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/struct.TlsStatus.html) and
[`TerminalSourcePolicy`](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/enum.TerminalSourcePolicy.html)
document the states.

## Handshake errors

The verifiers report a failure to rustls as a `rustls::Error` that wraps a
`spiffe_rustls::Error`:

| Cause | `spiffe_rustls::Error` | `rustls::Error` | Alert sent |
| --- | --- | --- | --- |
| The peer's certificate is not a valid X.509-SVID | `MissingSpiffeId`, `CertParse`, `InvalidLeaf` | `InvalidCertificate(CertificateError::Other(_))` | `certificate_unknown` |
| The peer's identity is not accepted | `TrustDomainNotAllowed`, `NoBundle`, `UnauthorizedSpiffeId` | `InvalidCertificate(CertificateError::Other(_))` | `certificate_unknown` |
| This side has no usable material | `SourceClosed`, `PendingRevision`, `MaterialUnavailable` and the other variants | `Other(_)` | `handshake_failure` |
| The path does not validate (unknown issuer, expired, bad signature) | — | the error rustls gives a `rustls-webpki` failure | the matching alert |

To read why a peer was rejected, downcast the payload:

```rust
use rustls::{CertificateError, Error as TlsError};

if let TlsError::InvalidCertificate(CertificateError::Other(other)) = &handshake_error {
    if let Some(spiffe_rustls::Error::UnauthorizedSpiffeId { spiffe_id, error, .. }) =
        other.0.downcast_ref::<spiffe_rustls::Error>()
    {
        eprintln!("{spiffe_id} rejected: {}", error.reason());
    }
}
```

The `rustls::Error` variant and the alert are stable. A `CertificateError::Other` payload
that is not a `spiffe_rustls::Error`, such as a path longer than a `pathLenConstraint`
allows, is a `rustls-webpki` error and not part of this crate's API. With
`spiffe-rustls-tokio`, the `rustls::Error` is the payload of `Error::Rustls`.

## Builder options

```rust
use spiffe_rustls::{authorizer, mtls_server};

let config = mtls_server(source, authorizer::trust_domains(["example.org"])?)
    // Most preferred first. gRPC needs "h2".
    .alpn_protocols(["h2", "http/1.1"])
    // Runs last, on the finished rustls configuration.
    .config_customizer(|cfg| {
        cfg.max_fragment_size = Some(4096);
    })
    .build()?;
```

No ALPN protocol is set by default. Do not use `config_customizer` to replace the verifier or
the certificate resolver, or to turn session resumption back on: that removes SPIFFE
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

Two things are required of such a configuration. Pass it through `disable_client_resumption`
or `disable_server_resumption` after any other change to its session settings: rustls does not
call the verifier on a resumed handshake, so a peer that keeps reconnecting would never be
verified again. And give the verifiers and resolvers the same crypto provider as the
configuration.

To add a check of your own, such as a revocation list, wrap the verifier; the
[`SpiffeServerCertVerifier` documentation](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/struct.SpiffeServerCertVerifier.html)
has an example. `peer_spiffe_id(certs)` reads the SPIFFE ID from a peer chain, for example
from `peer_certificates()` of an accepted connection. It verifies nothing, so call it only on
a connection that a `spiffe-rustls` verifier accepted. Outside rustls, use
`spiffe::svid::x509::verify_chain`.

## Crypto provider

Each configuration uses one rustls `CryptoProvider` for the TLS session, for verifying peer
certificates and for loading the SVID's private key. `build()` takes the first of:

1. the provider passed to `crypto_provider(...)` on the builder;
2. the process default, `rustls::crypto::CryptoProvider::get_default()`;
3. the provider of the one enabled backend feature, `aws-lc-rs` or `ring`.

With neither feature and no provider, `build()` returns `Error::NoCryptoProvider`. With both
features and no provider, it returns `Error::AmbiguousCryptoProvider`. `spiffe-rustls` never
installs a process default.

| To use | Depend on `spiffe-rustls` with |
| --- | --- |
| aws-lc-rs | the defaults |
| ring | `default-features = false, features = ["ring"]` |
| aws-lc-rs in FIPS mode | the defaults, and rustls's `fips` feature in your application |
| Another provider | `default-features = false`, and pass it to `crypto_provider(...)` or install it as the process default |

Step 3 looks only at `spiffe-rustls`'s own features. If another dependency enables a second
backend on `rustls` itself (tonic's `tls-ring` does, and so does `tonic-rustls`), rustls's own
`ClientConfig::builder()` panics in your application, whatever `spiffe-rustls` does. Check
with `cargo tree -e features -i rustls`. If it lists both `ring` and `aws_lc_rs`, install a
process default at startup:

```rust
rustls::crypto::ring::default_provider()
    .install_default()
    .expect("no process-default crypto provider is installed yet");
```

A library built on `spiffe-rustls` should depend on it with `default-features = false` and
leave the backend to the application, as rustls asks of libraries.

## Feature flags

| Feature | Default | Enables |
| --- | --- | --- |
| `aws-lc-rs` | yes | The aws-lc-rs provider as the fallback in step 3 of [Crypto provider](#crypto-provider) |
| `ring` | no | The ring provider as the fallback |
| `logging` | no | Diagnostics through [`log`](https://crates.io/crates/log), and `spiffe`'s `logging` feature |
| `tracing` | no | Diagnostics through [`tracing`](https://crates.io/crates/tracing), and `spiffe`'s `tracing` feature. With both, events go through `tracing` only |

The features are additive. The diagnostics report problems with the material: a source
revision that could not be converted and a policy that excludes every bundle at `error`, a
bundle with no usable authority at `warn`. A rejected peer is not logged; the handshake error
carries the reason.

Cargo unifies features per crate across the whole build. If another dependency enables
`spiffe`'s `tracing` feature while you enable `logging` here, `spiffe` reports through
`tracing` and this crate through `log`. [Observability](../docs/observability.md) says how to
see both.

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

`tonic-rustls` 0.3 always enables rustls's `ring` backend. Next to it, depend on
`spiffe-rustls` with `default-features = false, features = ["ring"]`, as the example crate
does, so that `spiffe-rustls` adds no aws-lc-rs. If another dependency still enables rustls's
`aws_lc_rs` (a default `rustls = "0.23"` does), install a process default as shown in
[Crypto provider](#crypto-provider).

## Security

- Authentication: the peer's leaf must be a valid X.509-SVID leaf (exactly one URI SAN holding
  a SPIFFE ID, `cA=false`), and its chain must validate, with `rustls-webpki`, to an authority
  in the bundle of its trust domain. A bundle authority anchors a path only while it is
  within its validity period and is a CA that may sign certificates, and only for as many
  intermediates as its `pathLenConstraint` allows.
- Authorization: the default trust-domain policy accepts every trust domain the source has a
  bundle for. The authorizer is the only check on which workloads are accepted.
- Bundles come only from the source. System roots are never used.
- Not checked: revocation, DNS or IP names.

[Security model](../docs/security-model.md#tls-peer-verification-and-authorization) has the
full list. Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).

## Stability

`spiffe-rustls` follows SemVer as Cargo applies it: `0.12.x` releases are compatible,
and breaking changes come in a new `0.y.0` on a published schedule, at most one every
six months. A compatible release can make previously accepted input fail only to fix a
vulnerability or to reject input the SPIFFE specifications forbid, and the CHANGELOG
says what. Deprecated items stay for at least six months. The MSRV is Rust 1.88. See the
[stability and versioning policy](../STABILITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
