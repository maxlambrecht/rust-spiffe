# Stability and versioning

This is what you can rely on from one release of `spiffe`, `spire-api`,
`spiffe-rustls` and `spiffe-rustls-tokio` to the next. It applies from `spiffe` 0.20,
`spire-api` 0.12, `spiffe-rustls` 0.12 and `spiffe-rustls-tokio` 0.8.

## Versions

The crates follow SemVer as Cargo applies it ([Cargo's SemVer rules][cargo-semver]).
Before 1.0, Cargo treats the first non-zero number as the major version:

- `0.20.0` → `0.21.0` is a major (breaking) release.
- `0.20.0` → `0.20.1` is a compatible release. It can carry fixes, security fixes, new
  APIs and new features; with only two numbers to work with, additions and fixes share
  the last one. The CHANGELOG separates `Added` from `Fixed`.

So `spiffe = "0.20"` behaves exactly like `spiffe = "1"` would: `cargo update` brings
in every compatible release and never a breaking one. Once a crate is 1.0, additions
bump the minor version and fixes the patch version.

The schedule, deprecation and MSRV rules below are promises on top of SemVer, not
changes to it.

| Crate                 | Line this policy starts with | MSRV |
|-----------------------|------------------------------|------|
| `spiffe`              | 0.20                         | 1.88 |
| `spire-api`           | 0.12                         | 1.88 |
| `spiffe-rustls`       | 0.12                         | 1.88 |
| `spiffe-rustls-tokio` | 0.8                          | 1.88 |

A compatible release doesn't break code that compiles against an earlier release of the
same line, when built with a Rust version the new release supports (see
[Minimum supported Rust version](#minimum-supported-rust-version)). The exceptions are
listed under [Beyond Cargo's SemVer rules](#beyond-cargos-semver-rules): `UnwindSafe` and
`RefUnwindSafe`, `const`-ness that an item's docs don't promise, and discriminants of
enums without a `repr`. A compatible release can make previously accepted input fail in
one case only: a security fix, or rejecting input the SPIFFE specifications forbid. The
CHANGELOG lists what now fails.

## Breaking releases

Breaking releases of the four crates share one schedule, so there is a single date to
plan for. On that date each crate with a breaking change gets a new major version, and
so does each crate that depends on one that did. All three other crates depend on
`spiffe`, so a breaking `spiffe` release moves all four. A crate with no breaking
change and no breaking dependency gets a compatible release instead.

The December 2026 release is the last planned breaking release for at least six
months after it is published; its release notes give the date. After that there is
at most one scheduled breaking release every six months. At least six weeks before
one, a pinned GitHub issue labelled `breaking-release` lists every change it will
make, and the preceding compatible release's notes link to it. Subscribe to that
issue to be notified. The scope freezes two weeks before the release.

Each crate's `CHANGELOG.md` lists breaking changes first, with migration steps. When a
breaking release changes how most callers use a crate, it also gets a migration guide
under [`docs/`](docs/).

There are only two reasons for a breaking release outside this schedule:

1. A vulnerability that can't be fixed without a breaking API change (see
   [Security fixes](#security-fixes)).
2. A published vulnerability in a public dependency that is fixed only in an
   incompatible release of that dependency.

Such a release contains only that change and what it forces, and we announce it as
soon as we know.

When a public dependency publishes a new incompatible line, such as `rustls` 0.24, we
move to it in the next scheduled breaking release, not before.

## Deprecation

When an API is replaced or removed and a deprecation path exists, the replacement and a
`#[deprecated]` attribute pointing to it ship first, in any release.

- A deprecated item stays for at least six months after the release that first marks
  it deprecated.
- It is removed in the first scheduled breaking release at least six months after that
  release, unless its deprecation note says it stays longer. Because scheduled breaking
  releases are at least six months apart, that is the first or second one after the
  deprecation, usually six to twelve months later.
- After the removal, the previous line still gets security fixes for six months (see
  [Security fixes](#security-fixes)). From the first deprecation warning you have at
  least twelve months before code that uses the item is on an unsupported line.

Some breaking changes have no deprecation path, such as a changed signature or trait
bound, or a new required trait method. Those are listed in the `breaking-release`
issue at least six weeks ahead and in the CHANGELOG with migration steps.

Experimental features and the two out-of-schedule cases above are exempt from the
six-month minimum.

## Beyond Cargo's SemVer rules

[Cargo's SemVer reference][cargo-semver] decides which API changes are breaking:
removing or renaming items, changing signatures or trait bounds, and so on. This
section covers what it doesn't.

- Behavior: a change that makes previously accepted input, peers or configurations
  fail is breaking. Two kinds of fix can still ship in a compatible release: fixing a
  vulnerability, and rejecting input the SPIFFE specifications forbid. Both are listed
  under `Security` or `Fixed` in the CHANGELOG with what now fails. A compatible
  release never changes the SPIFFE ID, trust domain or authorization result for input
  that already succeeds, and never loosens a validation or authorization check.
- Defaults: changing a default that affects trust decisions, what a source does after
  it shuts down (`TerminalSourcePolicy`), or how the crypto provider is chosen is
  breaking. Retry and backoff timing can change in a compatible release.
- Feature flags: adding a feature to `default` is breaking. Changing or removing a
  default feature is breaking. `spiffe` has no default features; `spiffe-rustls`
  enables `aws-lc-rs` by default. The `ring` and `aws-lc-rs` features are additive;
  with both enabled and no provider passed or installed, the builders return
  `Error::AmbiguousCryptoProvider`.
- JWT crypto: the JWT-SVID verification backend is chosen by `spiffe`'s `jwt-verify-*`
  features; `jsonwebtoken`, its version and its process-default provider are internal.
  A `jsonwebtoken` process default that the application installs is used, but it isn't
  a supported way to configure `spiffe`; choose the backend with the `jwt-verify-*`
  features.
- Errors: how `spiffe-rustls` maps its own rejections, the ones that carry a
  `spiffe_rustls::Error`, to `rustls::Error` values and TLS alerts is stable, as the
  [`spiffe_rustls::Error` docs](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/enum.Error.html#handshake-errors)
  list it. Path validation failures follow `rustls` and `rustls-webpki` and can change
  with them. A `source()` type is stable only where the docs name the concrete type.
  Public error enums are `#[non_exhaustive]`, so match them with a wildcard arm.
  `Display` and `Debug` text isn't stable, so don't parse error messages.
- Metrics: the strings `MetricsErrorKind::as_str()` returns are stable, because
  dashboards and alerts key on them. A compatible release can add a kind, and can move
  an event to a new, more specific kind; the CHANGELOG lists such a move under
  `Changed`. Label metrics with `as_str()`, not `as` casts. `TlsStatusSnapshot` fields
  keep their meaning.
- Auto traits: `Send`, `Sync` and `Unpin` of public types, and `Send` of the futures
  and streams that public methods return (and `Unpin` where a return type declares
  it), are stable. `UnwindSafe` and `RefUnwindSafe` aren't promised: they can change
  with a feature or with a compatible release of a dependency. The release check still
  flags a change to them, so a release drops one only deliberately and lists it under
  `Changed`.
- `const fn`: whether a function is `const` is stable only where its docs say so. The
  release check is configured not to flag a function that stops being `const`.
- Enum discriminants: discriminant values of public enums without an explicit `repr`
  aren't stable, so a compatible release can reorder their variants or add one in the
  middle. Don't convert such an enum with `as`. Generated protobuf enums are
  `#[repr(i32)]` protocol values, which change only with the generated modules (see
  below).
- Wire formats: what the crates send to the Workload API, the Broker API and the SPIRE
  Agent APIs, and the bundle and SVID formats they read and write, follow the SPIFFE
  specifications and SPIRE's API definitions. A wire change that makes a previously
  working agent or peer fail is breaking, with the same two exceptions as behavior.
- Generated protobuf modules (`spiffe::broker_api::pb`, `spire_api::pb`) follow the
  upstream `.proto` files. Changes to them, including new fields and enum values, ship
  only in breaking releases, because Cargo treats them as breaking. A new generated
  module behind a new feature, such as the `broker-api-server` server, isn't a change
  to them, because builds without the feature don't change. Building generated
  messages with `..Default::default()` and matching generated enums with a wildcard arm
  makes those upgrades easier.
- Public dependencies: moving to an incompatible version of a dependency whose types
  appear in our API is breaking. The table below lists them. A new public dependency
  on a pre-1.0 crate is added only in a breaking release or behind an experimental
  feature.

| Crate                 | Pre-1.0 types in its API                                                                                        | 1.x types in its API                                                                                |
|-----------------------|-----------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------|
| `spiffe`              | `tonic` 0.14, `futures-core` 0.3; with `broker-api` also `prost` and `prost-types` 0.14 and `tower-service` 0.3 | `rustls-pki-types`, `serde_json`, `zeroize`; with `broker-api` also `http`, `http-body` and `bytes` |
| `spire-api`           | `spiffe` 0.20, `tonic` and `prost` 0.14, `tower-service` 0.3, `futures-core` 0.3                                | `http`, `http-body`, `bytes`                                                                        |
| `spiffe-rustls`       | `spiffe` 0.20, `rustls` 0.23                                                                                    | `rustls-pki-types`                                                                                  |
| `spiffe-rustls-tokio` | `spiffe` 0.20, `rustls` 0.23, `tokio-rustls` 0.26                                                               | `rustls-pki-types`, `tokio`                                                                         |

None of this covers `#[doc(hidden)]` items, log output, tests, examples or tooling.
Releases are checked with
[`cargo-semver-checks`](https://github.com/obi1kenobi/cargo-semver-checks); behavior,
wire formats and MSRV are reviewed by hand.

## Experimental features

| Crate    | Feature             | Why                                                                       |
|----------|---------------------|---------------------------------------------------------------------------|
| `spiffe` | `broker-api`        | SPIRE ships the SPIFFE Broker API under its `experimental` configuration. |
| `spiffe` | `broker-api-server` | The generated server for the same API, for providers and test fakes.      |
| `spiffe` | `jwt-verify`        | A new extension point: JWT-SVID verification with a caller's own crypto.  |

For `jwt-verify`, only the caller-supplied verification is experimental:
`JwtSignatureVerifier`, `JwtSignatureError` and `JwtSvid::parse_and_validate_with_verifier`.
The `jwt-verify-rust-crypto` and `jwt-verify-aws-lc-rs` features include `jwt-verify`, and
`JwtSvid::parse_and_validate` with them is stable.

Bindings for a new SPIFFE or SPIRE API, and new extension points whose shape is likely
to change, start out experimental. Ordinary additions to stable types, like a new
method, builder option or error variant, are stable from the start.

Experimental features follow the same SemVer rules, so they don't break in compatible
releases. But they can change or go away in any scheduled breaking release without a
deprecation period. A feature stops being experimental when these hold:

- for a feature that binds an API SPIRE gates behind its experimental configuration
  (`broker-api`, `broker-api-server`), SPIRE no longer gates it;
- a public project outside this repository uses the feature;
- one scheduled breaking release has passed with no change to its Rust API.

We record that in the CHANGELOG, and the feature keeps its name.

## Minimum supported Rust version

The MSRV is Rust 1.88, set as `rust-version` in each crate's `Cargo.toml`, and CI checks
it with the feature combinations in `make msrv`. The promise covers the library crates;
building tests, examples and tooling may need a newer Rust.

We raise it only in a scheduled breaking release, to a Rust release at least six
months old on the release date, and say so in the `breaking-release` issue. The one
exception is a security fix that needs a dependency with a newer MSRV; then a
compatible release may raise it, and the CHANGELOG says so.

This promise covers our code. A dependency such as `rustls` or `tokio` can raise its
own MSRV in a compatible release. To stay on Rust 1.88, use Cargo's MSRV-aware resolver
(`resolver = "3"`, or `incompatible-rust-versions = "fallback"` in Cargo's
configuration), or pin the dependency with `cargo update --precise`.

## Security fixes

Security fixes ship as compatible releases of the current line. After a breaking
release, the previous line also gets security fixes for six months; this starts with
the first breaking release after `spiffe` 0.20, so 0.19 and earlier aren't supported.
If a fix for the previous line would need a breaking change, for example because a
dependency fixed it only in an incompatible release, support for that line ends on the
date of the advisory.

If a vulnerability can't be fixed without a breaking API change, the fix ships as an
out-of-schedule breaking release that contains only that change. A fix that only starts
rejecting input, without changing the API, ships as a compatible release and is listed
under `Security`.

Vulnerabilities are announced with a GitHub security advisory and a
[RustSec](https://rustsec.org) entry; hardening ships with a `Security` entry in the
CHANGELOG. To report a vulnerability, see [`SECURITY.md`](SECURITY.md).

## Toward 1.0

A crate goes 1.0 once its public API exposes no pre-1.0 dependency and has gone through
a scheduled breaking release unchanged. Going 1.0 doesn't change how often a crate can
break; the schedule above still applies. What it adds is a separate minor version for
additions.

Today's blockers:

- `spiffe`: the custom-channel constructors and `InterceptorFn` of `WorkloadApiClient`
  take `tonic` types. They are deprecated in 0.20.0 and are removed once a client
  builder without `tonic` types, covering custom transports and per-RPC metadata, has
  shipped. The `stream_*` methods of `WorkloadApiClient` return `futures-core` 0.3
  `Stream`s. Apart from those and the experimental broker features (`broker-api`,
  `broker-api-server`), `spiffe` exposes only 1.x crates. It is the first candidate.
- `spire-api`: its client takes a `tonic` channel and returns `futures-core` streams, and
  its `pb` modules are generated `tonic` and `prost` code.
- `spiffe-rustls` and `spiffe-rustls-tokio`: their API is `rustls` 0.23 and
  `tokio-rustls` 0.26 types, so they follow those crates to 1.0.

The other three crates expose `spiffe` types, so none of them goes 1.0 before `spiffe`.

[cargo-semver]: https://doc.rust-lang.org/cargo/reference/semver.html
