# spiffe-rustls

[![Crates.io](https://img.shields.io/crates/v/spiffe-rustls.svg)](https://crates.io/crates/spiffe-rustls)
[![Docs.rs](https://docs.rs/spiffe-rustls/badge.svg)](https://docs.rs/spiffe-rustls/)
[![Safety](https://img.shields.io/badge/unsafe-forbidden-success.svg)](https://github.com/rust-secure-code/safety-dance)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88+-orange.svg)](https://www.rust-lang.org)

SPIFFE-based TLS and mutual TLS integration for rustls.

> **Upgrading from 0.11?** Read the [0.12 migration guide](../docs/migration-spiffe-rustls-0.12.md).

Builds `rustls::ClientConfig` and `rustls::ServerConfig` from [`spiffe`](https://crates.io/crates/spiffe)'s `X509Source`.
Handles certificate rotation, trust domain selection, and TLS-level peer authorization based on SPIFFE IDs.
All cryptography and TLS protocol handling are delegated to `rustls`.

---

## Quick Start

### 1. Create an `X509Source`

The source is configured via the `SPIFFE_ENDPOINT_SOCKET` environment variable.

```rust
let source = spiffe::X509Source::new().await?;
```

`X509Source::new()` waits until the agent delivers an SVID, with no timeout, as go-spiffe
does: a missing agent, a wrong socket path or a workload that isn't registered yet keeps it
waiting. To fail instead, bound the wait:

```rust
use std::time::Duration;

let source = spiffe::X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;
```

On timeout, `build()` returns `X509SourceError::InitialSyncTimeout` with the latest failure
it saw. See [Workload API startup](../docs/workload-api-startup.md).

---

### 2. Build a client configuration (mTLS)

```rust
use spiffe_rustls::{authorizer, mtls_client};

let source = spiffe::X509Source::new().await?;

// Authorize only specific server SPIFFE IDs. Clones share one source;
// keep one to shut it down.
let client_cfg = mtls_client(
    source.clone(),
    authorizer::exact([
        "spiffe://example.org/myservice",
        "spiffe://example.org/myservice2",
    ])?,
)
.build()?;

// ... use `client_cfg` ...

source.shutdown().await?;
```

Source clones share one supervisor, so the retained clone is the shutdown handle.
Shutting it down stops background updates. Established TLS sessions are not affected,
but new handshakes with `client_cfg` fail from then on (the default
`TerminalSourcePolicy::FailClosed`). See “Material updates and terminal policy” below
to keep using the final material instead.

The resulting `ClientConfig` can be used directly with `rustls`, or integrated into
[`spiffe-rustls-tokio`](https://crates.io/crates/spiffe-rustls-tokio), `tokio-rustls`, `tonic-rustls`, or similar libraries.
The [integration recipes](../docs/spiffe-rustls-integrations.md) show axum, hyper, reqwest
and tonic.

For non-federated deployments, also configure `TrustDomainPolicy::own_trust_domain()`.
See “Trust Domain Policy” below for details.

---

## One-way TLS

Use `tls_client` and `tls_server` when only the server needs to authenticate
with a SPIFFE identity. The client verifies and authorizes the server as an
mTLS client would, without presenting a certificate. The server presents its
live workload SVID without requesting a client certificate.

`tls_client` still needs a source with a usable X.509-SVID, although it
presents no certificate: TLS material is built from the source's SVID and
bundles together, so building fails, and later handshakes fail, while the
source has no usable SVID.

`TlsServerConfigBuilder::new(source)` is the same as `tls_server(source)`.

```rust
use spiffe_rustls::{authorizer, tls_client, tls_server};

let client_cfg = tls_client(
    client_source,
    authorizer::exact(["spiffe://example.org/myservice"])?,
)
.build()?;
let server_cfg = tls_server(server_source).build()?;
```

## Verifiers and resolvers for your own configuration

To keep building the rustls configuration yourself, for example to choose cipher
suites or a FIPS provider, install only the SPIFFE pieces you need. They are the
ones `mtls_client` and `mtls_server` install, with the same checks, error mapping,
rotation and source lifecycle:

| Function               | Builds                     | Install in a     | Role                               |
| ---------------------- | -------------------------- | ---------------- | ---------------------------------- |
| `server_cert_verifier` | `SpiffeServerCertVerifier` | `ClientConfig`   | authenticates the server           |
| `client_cert_resolver` | `SpiffeClientCertResolver` | `ClientConfig`   | presents the client's SVID         |
| `client_cert_verifier` | `SpiffeClientCertVerifier` | `ServerConfig`   | authenticates the client           |
| `server_cert_resolver` | `SpiffeServerCertResolver` | `ServerConfig`   | presents the server's SVID         |

```rust
use spiffe_rustls::{
    authorizer, client_cert_resolver, disable_client_resumption, server_cert_verifier,
};
use std::sync::Arc;

let source = spiffe::X509Source::new().await?;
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

Your configuration must:

* disable session resumption, because rustls does not call the verifier on a
  resumed handshake. Each resumed handshake renews the session (TLS 1.3 issues new
  tickets, and so does TLS 1.2 with a ticketer), and TLS 1.2 sessions in rustls's
  default session cache have no lifetime, so a peer that keeps reconnecting would
  never be verified again. Pass client configurations through `disable_client_resumption`
  and server configurations through `disable_server_resumption`, after any other
  change to their session settings. The server helper also removes the ticketer,
  which would otherwise issue TLS 1.2 tickets;
* use the same crypto provider as the verifiers and resolvers: the verifiers
  advertise the signature schemes they can check, and the resolvers load the SVID
  key with their provider.

The client verifier always requires a client certificate. The source must have a
usable X.509-SVID, also for a verifier, which presents none. A resolver presents no
certificate while the source has no usable SVID, or after the source closes under
the default `TerminalSourcePolicy::FailClosed`, so the handshake fails. Use
`build_with_status` to observe each piece's material. Each verifier and resolver
watches the source separately.

To add a check that SPIFFE authentication does not make, for example a revocation
list, wrap the verifier in your own `ServerCertVerifier` or `ClientCertVerifier`:
call it first, then run your check, and delegate the other methods. The
`SpiffeServerCertVerifier` documentation has a complete example.

Without rustls, or to verify a chain outside a handshake, use
`spiffe::svid::x509::verify_chain` (feature `x509-verify` of `spiffe`).

## Peer identity

`peer_spiffe_id(peer_certs)` returns the SPIFFE ID of the leaf (first)
certificate of a peer chain, for example from
`rustls::CommonState::peer_certificates`. It verifies nothing. Call it only on
a connection accepted by a `spiffe-rustls` verifier; otherwise the result is
an unauthenticated claim.

## Material updates and terminal policy

Every handshake uses the certificates and trust bundles of a single source revision.
A handshake loads the converted TLS material, then the source's current revision, and
refuses to proceed if the source is already newer than the material. So once the
source publishes a change, such as a removed bundle, no new handshake uses the old
material. If converting new material fails, handshakes fail until a valid update
arrives. Transport outages and rejected updates keep the accepted revision in use,
except a response whose SVID has an empty `bundle`: the source then drops the bundle
of that SVID's trust domain, local or federated, and publishes a new revision. Until
a valid update arrives, the verifiers reject each peer of that trust domain with
`NoBundle`, even when no other trust domain has roots, and configurations keep
presenting the SVID, as go-spiffe does. `TlsStatus` stays available.

Terminal closure has an explicit policy on each builder. `FailClosed` is the
default: new acquisitions, and so new handshakes, fail once the source is shut down
or fails permanently, or its TLS watcher terminates. `RetainFinal` is an opt-in that
retains only the final permitted, successfully converted revision, while that
identity remains usable; it no longer receives rotations or bundle removals. Neither
policy resurrects withdrawn, pending, expired, or failed material.

The TLS material watcher runs on the Tokio runtime that is current when `build()` is
called. It only converts new source revisions ahead of time: a handshake that finds a
revision the watcher hasn't converted yet converts it itself. Handshakes therefore
don't wait for the watcher to be scheduled, and a config built under a runtime that is
entered but never driven still follows rotations. The `X509Source` needs a driven
runtime of its own to receive them.

The build-time runtime must outlive the config. If it shuts down, the watcher stops,
which ends refresh: under the default `FailClosed`, new handshakes fail. The handshake
reports a generic rustls error, not the cause: use `build_with_status()` and read
`TlsStatus::current().error()`, which reports `Error::SourceClosed`, or
`Error::PendingRevision` once the source publishes another revision. `RetainFinal`
does not replace the watcher: it keeps the last converted revision only until the
source publishes another revision or the SVID expires; after that, new handshakes fail
and do not recover.

```rust
use spiffe_rustls::{authorizer, mtls_client, TerminalSourcePolicy};

let source = spiffe::X509Source::new().await?;
let (config, mut status) = mtls_client(source, authorizer::any())
    // Opt in to serving the final material after the source closes.
    .terminal_source_policy(TerminalSourcePolicy::RetainFinal)
    .build_with_status()?;
let observation = status.current();
// observation: source_revision(), applied_revision(), is_available(), is_refreshing(),
// error(), last_rejection(), consecutive_rejections()
status.changed().await?; // conversion/termination acknowledgment; changes coalesce;
                         // Error::SourceClosed once the watcher has ended
```

`last_rejection()` and `consecutive_rejections()` mirror the source's diagnostics for
Workload API responses it rejected since the last accepted one. They are reported,
not enforced: a rejected response leaves the accepted revision in use, and the next
accepted response clears them. Rejections do not notify `changed()`; read them with
`current()`. The exception is an SVID with an empty `bundle` (above): it advances the
source revision, so `changed()` fires once the new material is applied.

`current()` always reflects whether material is available now: like a handshake, it
converts a revision the watcher hasn't converted yet. `changed()` fires when material
for a new revision is published, by the watcher or by such an acquisition, so a
stalled watcher can delay notifications but never lets old trust through. `is_refreshing()` describes the watcher's lifecycle, not
connectivity. A status subscription keeps a reference to the source until you drop
it, but doesn't keep the TLS watcher alive after its configuration is dropped.

Existing connections are not revoked when material changes. Session resumption is
disabled, because a resumed handshake runs no verifier and the session never ages
out while the peer keeps reconnecting. A `config_customizer` that turns it back on,
or replaces security callbacks, takes responsibility for what that changes.

---

## Federation

When SPIFFE federation is configured, the Workload API delivers trust bundles for multiple
trust domains. `spiffe-rustls` automatically handles this during certificate verification:

1. Extracts the peer’s SPIFFE ID from the certificate
2. Derives the trust domain from that SPIFFE ID
3. Selects the correct root certificate bundle from the bundle set
4. Verifies the certificate chain using the selected bundle

**No federation-specific configuration is required.**
Federation works automatically whenever the Workload API provides bundles for multiple
trust domains.

---

## TLS server name vs SPIFFE identity

`rustls` normally checks that the certificate’s DNS/IP subjectAltNames match the connection’s
server name (e.g. `localhost`). For SPIFFE X.509-SVIDs, this crate instead relies on validating
the chain to the configured **trust bundle** and on the SPIFFE ID (URI SAN), with authorization
via the `Authorizer` trait. This crate does not require the TLS server name to match DNS or IP SANs
on the peer certificate when validating server X.509-SVIDs.

---

## Trust Domain Policy (verification)

You may optionally restrict which trust domains are allowed during **certificate verification**
using `TrustDomainPolicy`.

This is a **defense-in-depth** mechanism. The primary trust model comes from the bundle set
delivered by the Workload API.

By default, `spiffe-rustls` uses `TrustDomainPolicy::any_in_bundle_set()`. This accepts any
trust domain present in the source bundle set. For non-federated deployments, configure
`TrustDomainPolicy::own_trust_domain()` to restrict verification to the workload's own trust
domain. `TrustDomainPolicy::only(...)` pins a named trust domain instead.

```rust
use spiffe_rustls::TrustDomainPolicy;

// Default: trust all domains present in the Workload API bundle set
let policy = TrustDomainPolicy::any_in_bundle_set();

// Restrict verification to a fixed set of trust domains
let policy = TrustDomainPolicy::allow_list(["broker.example", "stockmarket.example"])?;

// Pin exactly one named trust domain
let policy = TrustDomainPolicy::only("example.org".try_into()?);

// Restrict verification to the trust domain of the workload's own SVID,
// read from the source; fails closed when the source has no usable SVID
let policy = TrustDomainPolicy::own_trust_domain();
```

> **Note:** Trust domain policy affects *verification only*.
> Authorization is handled separately via `Authorizer`.

---

## Authorization

Authorization is applied **after** cryptographic verification succeeds.

The crate provides a strongly-typed `Authorizer` trait and constructors for
common authorization strategies.

The authorizer is a required argument of `mtls_client`, `mtls_server` and
`tls_client`; there is no default, and omitting it does not compile.
`authorizer::any()` accepts any authenticated SPIFFE ID from any trust domain
accepted by the configured trust-domain policy; by default that is every trust
domain in the source bundle set. Pass it only when that is intended. Production
deployments should usually pass a more specific authorizer, such as an exact
SPIFFE ID allow-list or a trust-domain allow-list.

### Common authorization patterns

```rust
use spiffe_rustls::authorizer;

// 1) Authentication only (allow any SPIFFE ID)
let auth = authorizer::any();

// 2) Allow only specific SPIFFE IDs
let auth = authorizer::exact([
    "spiffe://example.org/payment",
    "spiffe://example.org/checkout",
])?;

// 3) Allow any SPIFFE ID from specific trust domains
let auth = authorizer::trust_domains([
    "broker.example",
    "stockmarket.example",
])?;

// 4) Allow a SPIFFE ID and every SPIFFE ID under its path, in the same
//    trust domain: accepts /payments and /payments/eu, not /payments-admin
let auth = authorizer::id_prefix("spiffe://example.org/payments")?;
```

### Custom authorization logic

```rust
use spiffe::SpiffeId;

// Custom rule using a closure
let auth = |peer: &SpiffeId| {
    peer.path().starts_with("/api/")
};
```

Closures of type `Fn(&SpiffeId) -> bool` implement `Authorizer`. Returning
`false` rejects the peer with a generic reason. Write the parameter type,
`|id: &SpiffeId|`: a closure passed straight to `mtls_server` or `mtls_client`
without it fails to compile with E0282 (type annotations needed).

For a specific rejection reason, or for access to the leaf certificate and
TLS role, use `authorizer::from_fn` or implement `Authorizer` directly. Either
receives a `PeerContext` with:

* the peer SPIFFE ID;
* `leaf()`, the leaf certificate, validated against the bundle of the peer's
  trust domain before the authorizer runs;
* `role()`, whether the peer is the TLS server or client.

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

`PeerContext::new` builds a context for testing an authorizer. It verifies nothing.

A rejection fails the handshake with a `rustls::Error` whose payload is
`Error::UnauthorizedSpiffeId`, which carries the peer SPIFFE ID and the
`AuthorizationError`; its message includes the reason. Reasons appear in errors and
logs, so they must not contain secrets.

### Handshake errors

The verifiers report a failure to rustls in one of two forms, each wrapping a
`spiffe_rustls::Error` in a `rustls::OtherError`:

| Cause | `spiffe_rustls::Error` | `rustls::Error` | Alert sent to the peer |
| --- | --- | --- | --- |
| The peer's certificate is defective | `MissingSpiffeId`, `CertParse`, `InvalidLeaf` | `InvalidCertificate(CertificateError::Other(_))` | `certificate_unknown` |
| The peer's identity is not acceptable | `TrustDomainNotAllowed`, `NoBundle` (including the local trust domain after the source drops its bundle), `UnauthorizedSpiffeId` | `InvalidCertificate(CertificateError::Other(_))` | `certificate_unknown` |
| This side cannot verify | `SourceClosed`, `PendingRevision`, `MaterialUnavailable`, and any other variant | `Other(_)` | `handshake_failure` |

Rejections use `CertificateError::Other` because it's the only certificate error that
can carry the `spiffe_rustls::Error` for you to downcast. rustls's more specific
variants, such as the ones for `access_denied` and `unknown_ca`, carry no payload.

Path validation failures, such as an unknown issuer or an expired certificate,
keep the `rustls::Error` and alert rustls gives them. The verifiers validate the
path with `rustls-webpki` and map its error with rustls's table, in both roles.
When several candidate paths fail, the most specific failure webpki finds is
reported. A path longer than the `pathLenConstraint` of an intermediate or of
the bundle authority fails with `InvalidCertificate(CertificateError::Other(_))`
and the peer gets `certificate_unknown`, unless another candidate path fails
with an expired or not-yet-valid certificate, a bad signature, a signature algorithm mismatch, a key purpose (EKU) failure or a name constraint violation, which outrank it.

Only the `rustls::Error` variant and the alert are stable. The payload of a
`CertificateError::Other` that is not a `spiffe_rustls::Error`, such as the path
length error, is a `rustls-webpki` error whose type follows the `rustls-webpki`
version `spiffe-rustls` depends on, and is not part of its stable API.

To read the reason of a rejection, downcast the payload:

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

With `spiffe-rustls-tokio`, the `rustls::Error` is the payload of `Error::Rustls`.

---

## Client Configuration

### `ClientConfigBuilder`

Builds a `rustls::ClientConfig` that:

* presents the current SPIFFE X.509 SVID
* validates the server certificate chain using Workload API bundles
* automatically selects the correct trust domain
* authorizes the server by SPIFFE ID (URI SAN)

```rust
use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};

let source = spiffe::X509Source::new().await?;

let client_cfg = mtls_client(
    source,
    authorizer::exact(["spiffe://example.org/myservice"])?,
)
    .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
    .alpn_protocols(&[b"h2"])  // Optional: for gRPC/HTTP/2
    .build()?;
```

---

## Server Configuration

### `ServerConfigBuilder`

Builds a `rustls::ServerConfig` that:

* presents the current SPIFFE X.509 SVID
* requires and validates client certificates (mTLS)
* automatically selects the correct trust domain
* authorizes the client by SPIFFE ID (URI SAN)

```rust
use spiffe_rustls::{authorizer, mtls_server, TrustDomainPolicy};

let source = spiffe::X509Source::new().await?;

let server_cfg = mtls_server(source, authorizer::trust_domains(["example.org"])?)
    .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
    .alpn_protocols(&[b"h2"])  // Optional: for gRPC/HTTP/2
    .build()?;
```

---

### Advanced Configuration

#### ALPN (Application-Layer Protocol Negotiation)

Configure ALPN protocols for protocol negotiation during the TLS handshake.
Protocols are advertised in order of preference (most preferred first):

```rust
use spiffe_rustls::{authorizer, mtls_client};

let source = spiffe::X509Source::new().await?;

// HTTP/2 preferred, HTTP/1.1 fallback
let config = mtls_client(source.clone(), authorizer::any())
    .alpn_protocols(["h2", "http/1.1"])
    .build()?;

// Also accepts owned vectors
let protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
let config = mtls_client(source.clone(), authorizer::any())
    .alpn_protocols(protocols)
    .build()?;
```

Any `AsRef<[u8]>` works, so string literals are the simplest form. Byte-string
literals of different lengths, as in `[b"h2", b"http/1.1"]`, don't compile in one array
(they're arrays of different sizes); write `["h2", "http/1.1"]` instead.

Common protocols:
* `"h2"` — HTTP/2 (required for gRPC)
* `"http/1.1"` — HTTP/1.1

#### Config Customization (Advanced)

For configuration not directly exposed by the builder, use `config_customizer`.
The customizer runs **last**, after all other builder settings (including ALPN)
have been applied, and gives direct access to the underlying rustls configuration:

```rust
use spiffe_rustls::{authorizer, mtls_server};

let source = spiffe::X509Source::new().await?;

let config = mtls_server(source, authorizer::any())
    .config_customizer(|cfg| {
        // Example: cap the size of TLS records this side sends
        cfg.max_fragment_size = Some(4096);
    })
    .build()?;
```

**Warning:** Replacing the verifier or resolver disables SPIFFE authentication. Do not
use this hook for that purpose; build a custom rustls configuration instead.

---

## Crypto provider

Each built configuration uses one rustls `CryptoProvider`, chosen at `build()`, for the TLS
configuration, for verifying peer certificates and handshake signatures, and for loading
every SVID private key, including rotated ones. The builder uses, in order:

1. the provider passed to `crypto_provider(...)` on the builder;
2. the process default, `rustls::crypto::CryptoProvider::get_default()`;
3. the provider of the single enabled `ring` or `aws-lc-rs` feature, used for that
   configuration only.

If none is available, `build()` returns `Error::NoCryptoProvider`. With both of its `ring`
and `aws-lc-rs` features enabled and no explicit or process-default provider, it returns
`Error::AmbiguousCryptoProvider`: `spiffe-rustls` does not pick one for you. `spiffe-rustls`
never installs a process-default provider, so the application decides whether and when one
is installed.

Step 3 depends only on `spiffe-rustls`'s own `ring` and `aws-lc-rs` features. A backend
that another crate enables on `rustls` directly (your own `rustls` dependency, tonic's
`tls-ring`, or `tonic-rustls`, which always enables ring) is invisible to it: with default
features, `spiffe-rustls` uses aws-lc-rs even when rustls also has ring. If something
enables `spiffe-rustls`'s own `ring` feature as well, both of its features are on and step 3
returns `Error::AmbiguousCryptoProvider`.

rustls's `custom-provider` feature does not turn this fallback off. To keep
`spiffe-rustls` from using a compiled-in backend, disable its default features and pass or
install the provider.

### Upgrading from 0.11 with ring

0.11 enabled `ring` by default; 0.12 enables `aws-lc-rs`. If another crate in your
dependency graph enables rustls's `ring` feature (your own `rustls`, tonic's `tls-ring`, or
`tonic-rustls`) and you upgrade without changing features, `rustls` gets both backends:

* your application's own `rustls::ClientConfig::builder()` and `ServerConfig::builder()`
  panic at runtime, because rustls can't choose a provider from its features;
* `spiffe-rustls`, whose own `ring` feature stays off, uses aws-lc-rs for its
  configurations unless a provider is passed to the builder or installed as the process
  default. If its own `ring` feature is enabled as well, for example by a library that
  depends on it with `features = ["ring"]`, its builders return
  `Error::AmbiguousCryptoProvider` instead.

Check which backends `rustls` has:

```bash
cargo tree -e features -i rustls
```

If both `rustls feature "ring"` and `rustls feature "aws_lc_rs"` appear, install a process
default at startup, before building any rustls configuration. Your own rustls builders and
`spiffe-rustls` then use it, whatever enabled the second backend:

```rust
rustls::crypto::ring::default_provider()
    .install_default()
    .expect("no process-default crypto provider is installed yet");
```

To keep aws-lc-rs out of the build instead, use `spiffe-rustls = { version = "0.12",
default-features = false, features = ["ring"] }`. That removes only the aws-lc-rs that
`spiffe-rustls` adds. It fixes the panic only if no other dependency enables rustls's
`aws_lc_rs` (a default `rustls = "0.23"` does) and no other crate depends on `spiffe-rustls`
with default features; run `cargo tree -e features -i rustls` again to check.

Before 0.12, `spiffe-rustls` also installed a process default the first time a builder ran.
An application that relied on that while both backends were enabled needs the same
`install_default()` call.

### Choosing a provider per configuration

```rust
use spiffe_rustls::{authorizer, mtls_client};
use std::sync::Arc;

let source = spiffe::X509Source::new().await?;

// For example, a FIPS provider from another crate, with default features disabled.
let provider: Arc<rustls::crypto::CryptoProvider> = my_fips_provider();

let client_cfg = mtls_client(source, authorizer::any())
    .crypto_provider(provider)
    .build()?;
```

If rustls rejects the chosen provider, for example because it has no cipher suite for the
default protocol versions, `build()` returns `Error::CryptoProvider`.

---

## Features

Most features are additive and opt-in.

### Crypto backends

```toml
[features]
default = ["aws-lc-rs"]
ring = ["rustls/ring"]
aws-lc-rs = ["rustls/aws_lc_rs"]
```

* **Default:** `aws-lc-rs`, the backend `rustls` and `tokio-rustls` enable by default, so
  adding `spiffe-rustls` next to them keeps a single backend in the build.
* **Optional:** `ring`, with default features disabled.
* **Neither:** disable default features and supply a provider as described in
  [Crypto provider](#crypto-provider). No `ring` or `aws-lc-rs` code is then linked
  through `spiffe-rustls`.

**Libraries** built on `spiffe-rustls` should depend on it with `default-features = false`
and leave the backend to the application, as rustls asks of libraries. If you want, expose
your own `ring` and `aws-lc-rs` features that forward to `spiffe-rustls/ring` and
`spiffe-rustls/aws-lc-rs`. A library that keeps the default compiles aws-lc-rs into every
application that uses it, including ring-only ones, which then get both backends.

The features are additive: enabling both compiles, for example when two crates in the
dependency graph choose different backends. With both enabled there is no single fallback,
so pass a provider to the builder or install a process default; otherwise `build()` returns
`Error::AmbiguousCryptoProvider`. A backend feature only sets the fallback; an explicit
provider or a process default takes precedence.

Building `aws-lc-rs` needs a C compiler; see the
[aws-lc-rs requirements](https://aws.github.io/aws-lc-rs/requirements/index.html).

**FIPS:** keep the default `aws-lc-rs` feature and enable rustls's `fips` feature in your
application, for example `rustls = { version = "0.23", features = ["fips"] }`. The aws-lc-rs
provider, and so the `spiffe-rustls` fallback, then runs in FIPS mode; building it also
needs CMake and Go. `ClientConfig::fips()` and `ServerConfig::fips()` report whether a built
configuration uses FIPS-approved cryptography. For a FIPS provider from another crate,
disable default features and pass it with `crypto_provider(...)`.

Example (ring):

```bash
cargo add spiffe-rustls --no-default-features --features ring
```

Example (no backend; the application supplies the provider):

```bash
cargo add spiffe-rustls --no-default-features
```

Provider choice affects only cryptographic primitives.
**SPIFFE semantics and API behavior are identical across providers.**

### Logging and tracing

Both features are off by default. Each also enables the same feature of `spiffe`, so the
`X509Source` underneath reports through the same facade.

```toml
[dependencies]
spiffe-rustls = { version = "0.12", features = ["tracing"] }  # or "logging"
```

* `tracing` emits events through [`tracing`](https://crates.io/crates/tracing).
* `logging` emits records through the [`log`](https://crates.io/crates/log) facade.
* With both enabled, events go through `tracing` only. With neither, nothing is emitted.

`spiffe-rustls` reports problems with its material: at `error`, a source revision it
couldn't convert and a trust-domain policy that excludes every bundle; at `warn`, a
bundle with no authority that can anchor a path; at `info`, the material watcher
stopping after the source closed; and at `debug`, skipped bundle authorities and
verifier construction failures. A rejected peer is not logged: the handshake fails
with the error described in [Handshake errors](#handshake-errors), which the
application can log. Install a `log` logger or a `tracing` subscriber in the application
to see the events.

---

## Examples

### Prerequisites

All examples require:

* a running **SPIRE agent**
* a valid Workload API socket (`SPIFFE_ENDPOINT_SOCKET`)

They connect to `127.0.0.1`. No DNS name or `/etc/hosts` entry is needed: the server is
authenticated by its SPIFFE ID, and the TLS server name the clients pass is not matched
against its certificate.

---

### Raw TLS (`tokio-rustls`)

```bash
cargo run --example mtls_tcp_server
cargo run --example mtls_tcp_client
```

---

### Tokio Integration (`spiffe-rustls-tokio`)

For Tokio integration with automatic peer identity extraction, use the
[`spiffe-rustls-tokio`](https://crates.io/crates/spiffe-rustls-tokio) crate:

```bash
cargo run -p spiffe-rustls-tokio --example mtls_tcp_server
cargo run -p spiffe-rustls-tokio --example mtls_tcp_client
```

See the [`spiffe-rustls-tokio` README](../spiffe-rustls-tokio/README.md) for details.

---

### axum, hyper, reqwest and tonic

The [integration recipes](../docs/spiffe-rustls-integrations.md) show how to use the
configurations with an axum or hyper server, a reqwest client, and a tonic server and
client, without a third-party TLS crate. The server and tonic recipes are runnable
examples in `spiffe-rustls-grpc-examples`:

```bash
cargo run -p spiffe-rustls-grpc-examples --bin axum_server_mtls
cargo run -p spiffe-rustls-grpc-examples --bin grpc_server_mtls_incoming
cargo run -p spiffe-rustls-grpc-examples --bin grpc_client_mtls_connector
```

---

### gRPC (`tonic-rustls`)

gRPC examples live in a **separate crate** (`spiffe-rustls-grpc-examples`) to avoid pulling
gRPC/protobuf dependencies into the library.

`tonic-rustls` 0.3 always enables rustls's `ring` backend. Use
`spiffe-rustls = { version = "0.12", default-features = false, features = ["ring"] }` next to
it, as the example crate does, so `spiffe-rustls` adds no aws-lc-rs. If another dependency
still enables rustls's `aws_lc_rs` (a default `rustls = "0.23"` does), install a process
default; see [Upgrading from 0.11 with ring](#upgrading-from-011-with-ring). The examples also pass the
ring provider with `crypto_provider(...)`, so they keep working when another crate in the
build enables aws-lc-rs.

```bash
cargo run -p spiffe-rustls-grpc-examples --bin grpc_server_mtls
cargo run -p spiffe-rustls-grpc-examples --bin grpc_client_mtls
```

---

## Performance

Performance characteristics:

- **Zero-copy certificate access** — SVIDs and bundles accessed via `Arc` references
- **Atomic updates** — New handshakes automatically use rotated material without locks
- **Low-overhead authorization** — the peer context borrows the validated leaf; authorizing
  allocates nothing
- **Cached verifier reuse** — Verifiers are cached per trust domain and bundle generation,
  avoiding repeated construction under concurrent handshakes.

---

## Architecture

`spiffe-rustls` builds `rustls::ClientConfig` and `rustls::ServerConfig` from `spiffe::X509Source`,
or only the certificate verifiers and resolvers for configurations you build.
Authorization is applied **after** TLS verification succeeds, ensuring cryptographic security before policy checks.

---

## Security Considerations

* A peer leaf must have `BasicConstraints` with `cA=false`
  ([X.509-SVID §5.2](https://github.com/spiffe/spiffe/blob/f97c46dfd0ff0d4e412cce5c73846a9ca32a99a2/standards/X509-SVID.md#52-leaf-validation)),
  or verification fails with `Error::InvalidLeaf`.
* Certificates must contain **exactly one** SPIFFE ID URI SAN
* Trust bundles are sourced exclusively from the Workload API
* The default trust-domain policy accepts any trust domain present in the source bundle set
* `authorizer::any()` accepts any authenticated SPIFFE ID from any trust domain accepted by the configured trust-domain policy. By default, this means every trust domain in the source bundle set. Builders require an explicit authorizer, so it is never applied implicitly.
* Authorization runs **after** cryptographic verification
* An intermediate whose `KeyUsage` is present without `keyCertSign`, or is malformed or
  duplicated, can't be used as an issuer. One without `KeyUsage` can, as RFC 5280
  allows. A path that verifies without such intermediates is still accepted.
* A bundle authority is a trust anchor only while its validity period covers the
  handshake time, and only if its `BasicConstraints` has `cA=true` (a version 1
  certificate, which cannot carry extensions, may omit it) and its `KeyUsage`, if
  present, includes `keyCertSign` in minimal DER. A peer whose chain leads only to
  an expired or non-CA authority is rejected. An authority with a
  `pathLenConstraint` of `n` anchors only paths with at most `n` intermediates,
  counting every intermediate; one whose path length cannot be read is skipped.
  This follows go-spiffe, except that
  go-spiffe also accepts an authority whose `KeyUsage` has no bits set or is not
  minimally encoded: the X509-SVID specification requires signing certificates to
  set `keyCertSign`, and intermediates already need the minimal encoding.
* Material updates are atomic; new handshakes use fresh material

## Stability

`spiffe-rustls` follows SemVer as Cargo applies it: `0.12.x` releases are compatible,
and breaking changes come in a new `0.y.0` on a published schedule, at most one every
six months. A compatible release can make previously accepted input fail only to fix a
vulnerability or to reject input the SPIFFE specifications forbid, and the CHANGELOG
says what. Deprecated items stay for at least six months. The MSRV is Rust 1.88. See the
[stability and versioning policy](../STABILITY.md).

## License

Licensed under the Apache License, Version 2.0.
See [LICENSE](LICENSE) for details.
