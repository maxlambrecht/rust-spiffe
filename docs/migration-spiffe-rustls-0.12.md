# Migration guide: `spiffe-rustls` 0.11 → 0.12

> **Coming from an older version?** This guide covers one version step. On `spiffe-rustls`
> 0.10, `spiffe-rustls-tokio` 0.6 or `spiffe` 0.18 or earlier, first apply the
> [`spiffe-rustls` 0.11.0](../spiffe-rustls/CHANGELOG.md#0110---2026-10-28),
> [`spiffe-rustls-tokio` 0.7.0](../spiffe-rustls-tokio/CHANGELOG.md#070---2026-10-28) and
> [`spiffe` 0.19.0](../spiffe/CHANGELOG.md#0190---2026-10-28) CHANGELOG entries (and any
> older ones you skipped).

This guide covers the upgrade from `spiffe-rustls` 0.11 to 0.12, and from
`spiffe-rustls-tokio` 0.7 to 0.8. Both build on `spiffe` 0.20; if you also use `spiffe`
directly, read the [`spiffe` 0.20 migration guide](migration-spiffe-0.20.md) too.

Most applications need four changes: pass an authorizer to every builder, check which
crypto backend `rustls` ends up with, decide what happens when the source shuts down,
and update any code that matches on errors. The [CHANGELOG](../spiffe-rustls/CHANGELOG.md)
lists every change.

| Crate | From | To |
| --- | --- | --- |
| `spiffe` | 0.19 | 0.20 |
| `spiffe-rustls` | 0.11 | 0.12 |
| `spiffe-rustls-tokio` | 0.7 | 0.8 |
| `rustls` | 0.23 | 0.23.29 or later |

---

## 1. Dependencies and the crypto provider

### The default backend is `aws-lc-rs`

0.11 enabled `ring` by default; 0.12 enables `aws-lc-rs`, the backend `rustls` and
`tokio-rustls` enable by default. Adding `spiffe-rustls` next to a default `rustls` now
keeps one backend in the build. Building `aws-lc-rs` needs a C compiler; see the
[aws-lc-rs requirements](https://aws.github.io/aws-lc-rs/requirements/index.html).

```toml
# 0.11
spiffe-rustls = "0.11"

# 0.12, keeping the default aws-lc-rs backend
spiffe-rustls = "0.12"

# 0.12, staying on ring
spiffe-rustls = { version = "0.12", default-features = false, features = ["ring"] }
```

**Check whether another crate enables `ring` on `rustls`**, for example your own
`rustls` dependency, tonic's `tls-ring` or `tonic-rustls`:

```bash
cargo tree -e features -i rustls
```

If both `rustls feature "ring"` and `rustls feature "aws_lc_rs"` appear, rustls's own
`ClientConfig::builder()` and `ServerConfig::builder()` panic at runtime unless a process
default is installed, because rustls can't choose a provider. Install one at startup,
before building any rustls configuration:

```rust
rustls::crypto::aws_lc_rs::default_provider()
    .install_default()
    .expect("no process-default crypto provider is installed yet");
```

`spiffe-rustls` itself looks only at its own features: with its default `aws-lc-rs`
feature it uses aws-lc-rs even when `rustls` also has ring, unless a provider is passed
to the builder or installed as the process default. If something also enables
`spiffe-rustls`'s own `ring` feature, its builders return `Error::AmbiguousCryptoProvider`
until you do one of the two.

To keep aws-lc-rs out of the build instead, depend on `spiffe-rustls` with
`default-features = false, features = ["ring"]`. That removes only the aws-lc-rs that
`spiffe-rustls` adds: a default `rustls = "0.23"` dependency, or another crate that depends
on `spiffe-rustls` with default features, still brings it in. Run the `cargo tree` command
again to check.

### The provider is chosen per configuration

0.11 installed a process-default `CryptoProvider` the first time a builder ran. 0.12
never installs one. If `rustls` has both backends enabled, an application that relied on that
for its own rustls builders now has to install a process default itself, as above.

Each `build()` uses the provider passed to the builder's new `crypto_provider(...)` method,
else the process default, else the provider of the single enabled `ring` or `aws-lc-rs`
feature of `spiffe-rustls`, for that configuration only. The
[crate documentation](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/#crypto-provider)
has the details, including how to use a FIPS provider.

### The backend features are additive

Enabling both `ring` and `aws-lc-rs` on `spiffe-rustls`, or neither, used to be a compile
error. Both now compile, but there is no single fallback, so pass `crypto_provider(...)` or
install a process default. Otherwise `build()` returns `Error::AmbiguousCryptoProvider` with
both features and `Error::NoCryptoProvider` with neither. A provider that rustls rejects
returns `Error::CryptoProvider` instead of panicking.

**Libraries** built on `spiffe-rustls` should depend on it with
`default-features = false` and leave the backend to the application.

### Other dependency changes

* The `parking-lot` feature is removed; drop it from your `features` list.
* `rustls` 0.23.29 or later is required: `cargo update -p rustls` if your lockfile holds
  an older 0.23 release.

---

## 2. The authorizer is a required argument

0.11 builders accepted every authenticated SPIFFE ID unless you called `authorize(...)`.
0.12 takes the authorizer as an argument of `mtls_client`, `mtls_server`, `tls_client`,
`ClientConfigBuilder::new` and `ServerConfigBuilder::new`. The `authorize` setter is
removed, so omitting the authorizer doesn't compile.

```rust
// 0.11
let config = mtls_client(source)
    .authorize(authorizer::exact(["spiffe://example.org/api"])?)
    .build()?;

// 0.12
let config = mtls_client(source, authorizer::exact(["spiffe://example.org/api"])?)
    .build()?;
```

To keep 0.11's behavior where you didn't call `authorize`, pass `authorizer::any()`. It
accepts every SPIFFE ID that verifies against a bundle the trust-domain policy allows,
which by default is every trust domain in the source's bundle set. Prefer a narrower one:

| Authorizer | Accepts |
| --- | --- |
| `authorizer::exact(ids)?` | exactly these SPIFFE IDs |
| `authorizer::id_prefix(id)?` (new) | this SPIFFE ID and the IDs under its path, matching whole segments |
| `authorizer::trust_domains(names)?` | any SPIFFE ID in these trust domains |
| `authorizer::from_fn(f)` (new) | what a closure over `&PeerContext` accepts |
| `authorizer::any()` | any authenticated SPIFFE ID |

Related changes:

* The crate-root re-exports `spiffe_rustls::{any, exact, trust_domains}` are removed. Use
  `spiffe_rustls::authorizer::{any, exact, trust_domains}`.
* `authorizer::exact`, `id_prefix`, `trust_domains` and the `new` constructors of
  `Exact`, `IdPrefix` and `TrustDomainAllowList` return
  `Result<_, AuthorizerConfigError>` instead of `spiffe_rustls::Result<_>`. `?` into a
  function that returns `spiffe_rustls::Result` or `Box<dyn Error>` compiles unchanged.
  A pattern such as `Err(Error::AuthorizerConfig(e))` on their result becomes `Err(e)`.
* `authorizer::exact` and `id_prefix` require the input's conversion error to implement
  `std::error::Error + Send + Sync + 'static`. `&str`, `String` and `SpiffeId` inputs
  are unaffected; convert other inputs to `SpiffeId` first.
* `authorizer::trust_domains` and `TrustDomainAllowList::new` reject an entry that is a
  SPIFFE ID with a path, such as `spiffe://example.org/api` or `spiffe://example.org/`,
  instead of reading its trust domain. Pass the bare name. For the trust domain of a
  workload ID, use `authorizer::trust_domains([TrustDomain::new(id_str)?])?` for a string
  or `authorizer::trust_domains([id.trust_domain()])?` for a `SpiffeId`. Entries
  implement the sealed `TrustDomainEntry` trait: `&str`, `&&str`, `String`, `&String`,
  `TrustDomain` and `&TrustDomain`.
* The `authorizer::TrustDomains` alias is removed; use `TrustDomainAllowList`.

## 3. Custom authorizers: the `Authorizer` trait

`Authorizer::authorize` receives a `PeerContext` and returns a reason on rejection:

```rust
// 0.11
impl Authorizer for ApiOnly {
    fn authorize(&self, peer: &SpiffeId) -> bool {
        peer.trust_domain_name() == "example.org" && peer.path().starts_with("/api/")
    }
}

// 0.12
use spiffe_rustls::{AuthorizationError, Authorizer, PeerContext};

impl Authorizer for ApiOnly {
    fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError> {
        let id = peer.spiffe_id();
        if id.trust_domain_name() == "example.org" && id.path().starts_with("/api/") {
            Ok(())
        } else {
            Err(AuthorizationError::new("only API workloads are accepted"))
        }
    }
}
```

A rule that checks only the path also accepts matching IDs from federated trust domains,
so check the trust domain too.

`PeerContext` gives the peer's SPIFFE ID, its leaf certificate (`leaf()`, already
validated against the bundle of the peer's trust domain) and its role (`role()`,
`PeerRole::Server` or `PeerRole::Client`). `PeerContext::new` builds one to unit-test an
authorizer; it verifies nothing. The reason appears in error messages and logs, so it
must not contain secrets.

Closures of type `Fn(&SpiffeId) -> bool` still implement `Authorizer` and compile
unchanged; they reject with a generic reason.

A rejection is `Error::UnauthorizedSpiffeId`, now a non-exhaustive struct variant:

```rust
// 0.11
Error::UnauthorizedSpiffeId(id) => ...

// 0.12
Error::UnauthorizedSpiffeId { spiffe_id, error, .. } => {
    eprintln!("{spiffe_id} rejected: {}", error.reason());
}
```

## 4. New handshakes fail after the source shuts down

`TerminalSourcePolicy` defaults to `FailClosed`. Once the `X509Source` is shut down or
fails permanently, new handshakes fail, instead of reusing the last SVID and bundles as
0.11 did. Established connections are not affected.

To keep 0.11's behavior:

```rust
use spiffe_rustls::TerminalSourcePolicy;

let config = mtls_server(source, authorizer::trust_domains(["example.org"])?)
    .terminal_source_policy(TerminalSourcePolicy::RetainFinal)
    .build()?;
```

`RetainFinal` keeps only the final permitted material, and only while its SVID is
valid. It doesn't restore withdrawn, pending, expired or unconvertible material. Use it with
`spiffe` 0.20.1 or later, which `spiffe-rustls` 0.12.1 requires: with 0.20.0, new handshakes can
fail with `Error::PendingRevision` if the source closes during a rotation.

`TerminalSourcePolicy` is `#[non_exhaustive]`: add a wildcard arm to a `match` on it.

In `spiffe` 0.20, `X509Source::shutdown()` honors the builder's `shutdown_timeout`
(30 seconds by default) and returns a `Result`, and `shutdown_configured()` is
deprecated:

```rust
// 0.11 with spiffe 0.19
source.shutdown().await;

// 0.12 with spiffe 0.20
source.shutdown().await?;
```

Build the source with `.shutdown_timeout(None)` to keep an unbounded wait. See
[the `spiffe` 0.20 guide](migration-spiffe-0.20.md#shutdown-returns-a-result-and-honors-the-configured-timeout).

Build configurations on a Tokio runtime that outlives them. It doesn't have to be driven,
although the `X509Source`'s does. A watcher on the runtime that is current at `build()` converts source updates to TLS
material, and stops if that runtime shuts down. Under the default `FailClosed`, new
handshakes then fail, and the error may not name the cause; `build_with_status()` and
`TlsStatus::current().error()` give the reason. Under `RetainFinal`, they keep using the last
converted material while its SVID is valid, but fail for good once the source has a revision
that the watcher didn't convert, a withdrawal included. See
[Runtime](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/struct.ClientConfigBuilder.html#runtime).

## 5. `TrustDomainPolicy` constructors

`TrustDomainPolicy` is a struct with constructors instead of an enum, and the crate-root
re-exports of its variants are removed:

| 0.11 | 0.12 |
| --- | --- |
| `TrustDomainPolicy::AnyInBundleSet` (default) | `TrustDomainPolicy::any_in_bundle_set()` (default) |
| `TrustDomainPolicy::LocalOnly(td)` | `TrustDomainPolicy::only(td)`, or the new `own_trust_domain()` |
| `TrustDomainPolicy::AllowList(set)` | `TrustDomainPolicy::allow_list(domains)?` |

`own_trust_domain()` follows the trust domain of the workload's own SVID, read from the
source, so it needs no name and fails closed while the source has no usable SVID. For a
non-federated deployment, it is usually the policy to use. `allow_list` returns
`TrustDomainPolicyError` for an invalid name.

`allow_list` takes names (`&str`, `String`) or `TrustDomain`s, so it can't infer the
element type of a set you fill with `.try_into()?`, which `AllowList(set)` used to fix.
Annotate the set, or pass the names directly:

```rust
let mut domains = BTreeSet::<TrustDomain>::new();
domains.insert("example.org".try_into()?);
let policy = TrustDomainPolicy::allow_list(domains)?;

// or
let policy = TrustDomainPolicy::allow_list(["example.org"])?;
```

`TrustDomainPolicy::allows` is no longer public, because it can't answer for
`own_trust_domain()`. Compare against the trust domains you built the policy from.

## 6. Errors

### Payloads are opaque types

`Error::CertifiedKey`, `CertParse`, `InvalidLeaf`, `VerifierBuilder` and `Internal`, and
the trust-domain and SPIFFE ID entry errors, carry error types instead of `String`.
Patterns such as `Error::InvalidLeaf(_)` compile unchanged. Use `to_string()` for logs;
to tell failures apart, use `InvalidLeafError::kind()` or `source()`, not the message.

Other changes:

* Removed variants the crate no longer returned: `NoSvid`, `Rustls` (and
  `From<rustls::Error>`), `EmptyRootStore` and `MultipleSpiffeIds`. A function that
  returns `spiffe_rustls::Result<_>` and uses `?` on a `rustls::Error` no longer
  compiles: return your own error type with conversions from both, or
  `Box<dyn std::error::Error>`.
* `Error::PendingRevision` is non-exhaustive: match
  `{ source_revision, applied_revision, .. }`.
* New variants: `NoCryptoProvider`, `AmbiguousCryptoProvider`, `CryptoProvider` and
  `TrustDomainPolicy`, which `?` produces from the `TrustDomainPolicyError` that
  `TrustDomainPolicy::allow_list` returns.
* `TlsStatusSnapshot` fields are private: use `source_revision()`, `applied_revision()`,
  `is_refreshing()`, `is_available()` and `error()`. `TlsStatus::changed()` returns
  `spiffe_rustls::Result<()>` and reports a closed watcher as `Error::SourceClosed`.

### Rejections map to certificate errors and alerts

The verifiers wrap their `spiffe_rustls::Error` in a `rustls::OtherError`, in one of two
forms:

| Cause | `spiffe_rustls::Error` | `rustls::Error` | Alert sent to the peer |
| --- | --- | --- | --- |
| The peer's certificate is defective | `MissingSpiffeId`, `CertParse`, `InvalidLeaf` | `InvalidCertificate(CertificateError::Other(_))` | `certificate_unknown` |
| The peer's identity is not acceptable | `TrustDomainNotAllowed`, `NoBundle` (including after the source drops a trust domain's bundle), `UnauthorizedSpiffeId` | `InvalidCertificate(CertificateError::Other(_))` | `certificate_unknown` |
| This side cannot verify | `SourceClosed`, `PendingRevision`, `MaterialUnavailable`, and any other variant | `Other(_)` | `handshake_failure` |

In 0.11 every `spiffe_rustls` failure, rejections included, was
`rustls::Error::Other(_)`, and the peer got `handshake_failure`. Code that downcasts a rejection must now look inside
`InvalidCertificate(CertificateError::Other(_))`:

```rust
use rustls::{CertificateError, Error as TlsError};

let payload = match &handshake_error {
    TlsError::InvalidCertificate(CertificateError::Other(other)) => Some(other),
    TlsError::Other(other) => Some(other),
    _ => None, // detected by rustls itself, such as an expired certificate
};
if let Some(spiffe_rustls::Error::UnauthorizedSpiffeId { spiffe_id, error, .. }) =
    payload.and_then(|other| other.0.downcast_ref::<spiffe_rustls::Error>())
{
    eprintln!("{spiffe_id} rejected: {}", error.reason());
}
```

Path validation failures, such as an unknown issuer or an expired certificate, keep the
`rustls::Error` and alert that rustls gives them. When several candidate paths fail,
the most specific failure is reported, which can differ from the one 0.11 reported.
Only the `rustls::Error` variant and the alert of a rejection that carries a
`spiffe_rustls::Error` are stable. Path validation failures follow `rustls` and
`rustls-webpki` and can change with them: the payload of a `CertificateError::Other`
that isn't a `spiffe_rustls::Error`, such as a path length violation, is a
`rustls-webpki` error whose type follows the `rustls-webpki` version.
The
[`spiffe_rustls::Error` docs](https://docs.rs/spiffe-rustls/0.12/spiffe_rustls/enum.Error.html#handshake-errors)
keep the current mapping.

## 7. Bundle authorities must be able to issue certificates

A bundle authority is a trust anchor only while its validity period covers the handshake
time, only if its `BasicConstraints` has `cA=true` (a version 1 certificate may omit
it), and only if its `KeyUsage`, if present, includes `keyCertSign`. In 0.11 the
authority's own certificate wasn't checked. The
[security model](security-model.md#verifying-a-peers-chain) has the exact rules, and where
go-spiffe is more lenient.

* A peer whose chain leads only to an authority that is expired or not yet valid at the
  handshake, or that fails the CA checks above while another authority in the bundle
  passes them, is rejected with `CertificateError::UnknownIssuer`. Validity is checked at
  the handshake, so this includes a bundle whose authorities are all expired.
* A bundle with no authority that can ever anchor a path, such as one holding only
  non-CA certificates, is treated like an empty one: its peers fail with
  `Error::NoBundle`.
* If no bundle has such an authority, `build()` fails with `Error::NoUsableRootStores`,
  or, after a source update, every new handshake fails, including serving this
  workload's own SVID. An empty bundle for the workload's own trust domain is the
  exception; see
  [An empty bundle from the Workload API drops trust](#an-empty-bundle-from-the-workload-api-drops-trust).

Before upgrading, rotate workloads onto a current authority before the old one expires,
and remove retired or non-CA certificates from bundles you manage. SPIRE manages its
bundles this way already.

### Authority path length

A bundle authority's `pathLenConstraint` applies, as in go-spiffe: an authority with
`pathLenConstraint` `n` anchors only peer paths with at most `n` intermediates, self-issued
ones included. In 0.11, `leaf <- intermediate <- authority` was accepted under an authority
with `pathLenConstraint` 0. A peer whose chain is too long is now rejected in both roles with
`InvalidCertificate(CertificateError::Other(_))` and `certificate_unknown`, unless
another candidate path fails with a more specific error or another path verifies. An
authority whose path length can't be read is skipped. Issue SVIDs at a depth the
authority allows, or reissue the authority with a larger or no `pathLenConstraint`.

### Unsigned bytes in a peer certificate

A peer leaf with unsigned bytes outside its `tbsCertificate` (bytes after its signature,
a non-minimal length on its outer SEQUENCE or one of its members, or an outer signature
algorithm that differs from the one inside `tbsCertificate`) fails with
`Error::CertParse` before path validation. In 0.11 it failed path validation with
`CertificateError::BadEncoding` or `rustls-webpki`'s algorithm mismatch error. The
alert is `certificate_unknown`; it was `bad_certificate` for the first two cases.

### An empty bundle from the Workload API drops trust

With `spiffe` 0.20, an `X509Source` that receives an SVID with an empty `bundle` drops
the bundle of that SVID's trust domain, local or federated. One with an empty certificate or
key drops that identity's SVID instead. If the response doesn't show which trust domain or
identity an empty value belongs to, the source can drop every held SVID, or the bundles of all
their trust domains; the [security model](security-model.md#empty-required-values) has the
rules. SPIRE agents send neither in normal operation. Alert on `last_rejection()`, which
reports `MissingRequiredField`. A valid complete response restores the material. Until then:

| | Dropped bundle, while the presented SVID is still held | Dropped SVID, if it is the one a configuration presents and no picker selects another |
| --- | --- | --- |
| New handshakes | mTLS clients and servers reject each peer of that trust domain with `Error::NoBundle` (`InvalidCertificate(CertificateError::Other(_))`, alert `certificate_unknown`), and keep presenting their SVID, as go-spiffe does | Fail, as when the selected SVID expires |
| `TlsStatus` | Stays available | Becomes unavailable |

One response can drop both. `last_rejection()` then names only the bundle, so use `TlsStatus`
to tell whether a configuration can still do handshakes.

`changed()` fires when the source drops an SVID, or a bundle that had authorities. A repeat of
the same empty value, or one while the source is withdrawn, doesn't fire it.

A dropped bundle has this effect without federated bundles too: material without any root store builds when the
workload's own trust domain's bundle is empty. Other bundle sets without a usable root still
fail with `NoUsableRootStores`.

## 8. Configurations you build yourself

0.12 makes the SPIFFE pieces available for rustls configurations you build, for example
to choose cipher suites or a FIPS provider:

| Function | Builds | Install in a |
| --- | --- | --- |
| `server_cert_verifier(source, authorizer)` | `SpiffeServerCertVerifier` | `ClientConfig` |
| `client_cert_resolver(source)` | `SpiffeClientCertResolver` | `ClientConfig` |
| `client_cert_verifier(source, authorizer)` | `SpiffeClientCertVerifier` | `ServerConfig` |
| `server_cert_resolver(source)` | `SpiffeServerCertResolver` | `ServerConfig` |

They use the same checks, rotation, crypto provider and fail-closed behavior as the
built-in configurations. Your configuration must:

* pass through `disable_client_resumption` or `disable_server_resumption`, after any
  other change to its session settings. rustls doesn't call the verifier on a resumed
  handshake, and with rustls's defaults a peer that keeps resuming is never verified
  again;
* use the same crypto provider as the verifiers and resolvers.

If you used `with_config_customizer` in 0.11 to replace the verifier or resolver, or to
turn resumption back on, build your own configuration with these pieces instead. See
[Your own rustls configuration](../spiffe-rustls/README.md#your-own-rustls-configuration).

### Other builder changes

* `with_alpn_protocols` is renamed to `alpn_protocols`. The old name still works, is
  deprecated, and is removed at the earliest in the next scheduled breaking release.
* `with_config_customizer` is deprecated, with no replacement setter, on the same
  terms. `build()` returns a plain rustls configuration, so change it directly:

  ```rust
  let mut config = mtls_client(source, authorizer).build()?;
  config.max_fragment_size = Some(4096);
  ```

  Until you migrate, `with_config_customizer` still runs last, on the finished
  configuration. It requires a `Send + Sync + 'static` closure, because the builders
  are now `Sync`. For a closure that captures a `Cell` or `RefCell`, compute the value
  before calling `with_config_customizer` and move the result in, or replace the cell with a
  `Mutex`. To share mutable state with the caller, capture an `Arc<Mutex<T>>`. An `Rc`
  was never accepted, since the closure already had to be `Send`.
* New: `tls_client` and `tls_server` for one-way TLS, `peer_spiffe_id` to read the
  SPIFFE ID of a peer a verifier accepted, and `TlsStatusSnapshot::last_rejection()` and
  `consecutive_rejections()` for the source's rejected Workload API updates. A rejected
  update keeps the accepted revision in use, unless it had an
  [empty bundle, certificate or key](#an-empty-bundle-from-the-workload-api-drops-trust).

## 9. `spiffe-rustls-tokio` 0.8

* **Handshake errors.** `TlsAcceptor::accept`, `TlsConnector::connect` and
  `connect_addr` return `Error::Rustls` when rustls rejects the handshake, including a
  rejected peer, instead of `Error::Io` with kind `InvalidData`. Transport failures are
  still `Error::Io`. The `rustls::Error` inside depends on the cause and on which side
  you are: a peer rejected as an X.509-SVID or for its SPIFFE ID is
  `InvalidCertificate(CertificateError::Other(_))`, a path that does not validate is
  rustls's own variant, such as `InvalidCertificate(CertificateError::UnknownIssuer)`,
  and the peer gets `AlertReceived(_)` when it reads the alert. See
  [Handshake errors](https://docs.rs/spiffe-rustls/0.12/spiffe_rustls/enum.Error.html#handshake-errors)
  in the `spiffe_rustls::Error` docs.
* **`connect_addr` argument order.** It takes `(server_name, addr)` instead of
  `(addr, server_name)`, and `addr` is any `tokio::net::ToSocketAddrs`, such as
  `"127.0.0.1:8443"`:

  ```rust
  // 0.7
  connector.connect_addr("127.0.0.1:8443".parse()?, server_name).await?;

  // 0.8
  connector.connect_addr(server_name, "127.0.0.1:8443").await?;
  ```

* **Generic streams.** `accept` and `connect` take any
  `IO: AsyncRead + AsyncWrite + Unpin` and return `tokio_rustls` streams over it. Calls
  that pass a `tokio::net::TcpStream` compile unchanged. If the stream type was inferred
  from the old parameter, state it, and convert a `std::net::TcpStream` with
  `tokio::net::TcpStream::from_std` instead of `try_into()`.
* **Peer identity.** A peer leaf without a subject alternative name extension gives a
  `PeerIdentity` without a SPIFFE ID instead of `Error::CertParse`. The `spiffe-rustls`
  verifiers already reject such peers. Call `identity.require_spiffe_id()` to get
  `Error::MissingSpiffeId` instead.
* `Error::CertParse` carries the opaque `CertParseError`; patterns such as
  `Error::CertParse(_)` compile unchanged.
* **Tokio features.** `spiffe-rustls-tokio` no longer enables Tokio's `rt` feature, and,
  because it depends on `spiffe` with only `x509`, it no longer brings in `macros` through
  `tonic` either. If you got them only through this crate, enable them on your own
  `tokio` dependency:
  * `tokio::spawn` or `tokio::task::JoinHandle`: `features = ["rt"]`;
  * `#[tokio::main(flavor = "current_thread")]`: `features = ["macros", "rt"]`;
  * `#[tokio::main]`: `features = ["macros", "rt-multi-thread"]`.
* `spiffe-rustls-tokio` depends on `spiffe` with only the `x509` feature. If you use
  `X509Source` without depending on `spiffe-rustls`, enable `spiffe`'s `x509-source`
  feature yourself.
