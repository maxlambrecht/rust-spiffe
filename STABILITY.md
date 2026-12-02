# Stability and versioning

This is what you can rely on from one release of `spiffe`, `spire-api`,
`spiffe-rustls` and `spiffe-rustls-tokio` to the next. It applies from `spiffe` 0.20,
`spire-api` 0.12, `spiffe-rustls` 0.12 and `spiffe-rustls-tokio` 0.8.

## Versions

The crates are pre-1.0 and follow [Cargo's SemVer rules][cargo-semver], so in `0.y.z`
the `y` is what changes on a breaking release. A `0.y.0` release has breaking changes
and only happens as a scheduled breaking release, described below. Patch releases are
compatible with every earlier release of the same `0.y` line, and they carry bug
fixes, security fixes, new APIs and new features. A dependency like `spiffe = "0.20"`
keeps getting all of those until you decide to move to the next breaking release.

| Crate | Current line | MSRV |
| --- | --- | --- |
| `spiffe` | 0.20 | 1.88 |
| `spire-api` | 0.12 | 1.88 |
| `spiffe-rustls` | 0.12 | 1.88 |
| `spiffe-rustls-tokio` | 0.8 | 1.88 |

## Breaking releases

`spire-api`, `spiffe-rustls` and `spiffe-rustls-tokio` use `spiffe` types in their
APIs, so a breaking `spiffe` release breaks all of them. The four crates therefore
make breaking releases together.

The December 2026 release is the last planned breaking release for at least six
months after it is published; its release notes give the date. After that there is
at most one scheduled breaking release every six months. At least six weeks before
one, a GitHub issue labelled `breaking-release` lists what will change, and the scope
freezes two weeks before the release.

When an API is replaced or removed, the replacement and a `#[deprecated]` attribute
pointing to it ship in a patch release, no later than that six-week notice. The old
item goes away only in the next breaking release, with a migration note. This doesn't
apply to experimental features or to changes a security fix forces.

Each crate's `CHANGELOG.md` lists breaking changes first, with migration steps. Larger
changes also get a guide under [`docs/`](docs/).

There are only two reasons for a breaking release outside this schedule: a
vulnerability that can't be fixed compatibly (see [Security fixes](#security-fixes)),
or a public dependency whose release line stops getting security fixes, for example a
new `rustls` that ends support for the version we use. Such a release contains only
that change and what it forces, and we announce it as soon as we know.

## What counts as a breaking change

The baseline is the [Cargo SemVer reference][cargo-semver], and releases are checked
with [`cargo-semver-checks`](https://github.com/obi1kenobi/cargo-semver-checks). On top
of that:

- Public API: removing or renaming a public item, changing a signature or trait bound,
  adding a required trait method, or adding a variant to an exhaustive enum.
- Feature flags: removing or renaming a feature, making one enable less, or adding a
  feature to `default`. New opt-in features are fine. `spiffe` has no default
  features; `spiffe-rustls` enables `ring` by default.
- Defaults: changing a default that affects trust decisions, what a source does after
  it shuts down (`TerminalSourcePolicy`), how the crypto provider is chosen, or which
  features are on by default. Retry and backoff timing can change in a patch release.
- Errors: error types, their variants and payload types, documented `source()` types,
  and how `spiffe-rustls` maps rejections to `rustls::Error` values and TLS alerts.
  Public error enums are `#[non_exhaustive]`, so a new variant isn't breaking; match
  them with a wildcard arm. `Display` and `Debug` text isn't stable, so don't parse
  error messages.
- Behavior: a change that makes previously accepted input, peers or configurations
  fail. Two kinds of fix can still ship in a patch release: fixing a vulnerability, and
  rejecting input the SPIFFE specifications forbid. Both are listed under `Security` or
  `Fixed` in the CHANGELOG with what now fails. A validation or authorization check is
  never loosened in a patch release.
- Wire formats: what the crates send to the Workload API, the Broker API and the SPIRE
  Agent APIs, and the bundle and SVID formats they read and write, follow the SPIFFE
  specifications and SPIRE's API definitions. Changes made to follow them are noted in
  the CHANGELOG.
- Generated protobuf modules (`spiffe::broker_api::pb`, `spire_api::pb`) follow the
  upstream `.proto` files. A patch release may add fields, messages and enum values
  from upstream, so build generated messages with `..Default::default()` and match
  generated enums with a wildcard arm. Removing or renaming generated items is
  breaking.
- Public dependencies: moving to an incompatible version of a dependency whose types
  appear in our API. Today that's `rustls` 0.23, `tokio-rustls` 0.26, `tonic` and
  `prost` 0.14, `tower-service` 0.3 and `futures-core` 0.3, and the 1.x lines of
  `rustls-pki-types`, `serde_json`, `tokio`, `http` and `bytes`.

None of this covers `#[doc(hidden)]` items; `Display`, `Debug`, log and tracing
output; tests, examples, benchmarks, fuzz targets and tooling (`xtask`, `loom-tests`,
`spiffe-rustls-grpc-examples`); or the exact set of transitive dependencies.

## Experimental features

| Crate | Feature | Why |
| --- | --- | --- |
| `spiffe` | `broker-api` | SPIRE ships the SPIFFE Broker API under its `experimental` configuration. |

Bindings for a new SPIFFE or SPIRE API, and new extension points whose shape is likely
to change, start out experimental. Ordinary additions to stable types, like a new
method, builder option or error variant, are stable from the start.

Experimental features follow the same SemVer rules, so they don't break in patch
releases. But they can change or go away in any scheduled breaking release without a
deprecation period, and they aren't part of the path to 1.0. A feature stops being
experimental once the API it implements is no longer experimental upstream, it has at
least one real user, and it has gone through a scheduled breaking release unchanged.
We note that in the CHANGELOG, and the feature keeps its name.

## Minimum supported Rust version

The MSRV is Rust 1.88. It's set as `rust-version` in each crate's `Cargo.toml`, so
Cargo's MSRV-aware resolver can pick compatible versions.

We raise it only in a scheduled breaking release, to a Rust release at least six
months old on the release date, and say so in the `breaking-release` issue. The one
exception is a security fix that needs a dependency with a newer MSRV; then a patch
release may raise it, and the CHANGELOG says so. The MSRV covers the library crates
with the feature combinations CI tests on that version (`make msrv`), not tests,
examples or tooling.

## Security fixes

Security fixes ship as patch releases of the current line. After a breaking release,
the previous line also gets security fixes for six months; this starts with the first
breaking release after `spiffe` 0.20, so 0.19 and earlier aren't supported. If a
vulnerability can't be fixed compatibly, the fix ships in a patch release that breaks
only what the fix requires. Fixes are announced with a GitHub security advisory and a
[RustSec](https://rustsec.org) entry.

To report a vulnerability, see [`SECURITY.md`](SECURITY.md).

## Path to 1.0

There's no 1.0 date yet. An API is ready for 1.0 once it has gone through a scheduled
breaking release unchanged, exposes no types from pre-1.0 dependencies, and has a
documented error contract.

Cargo treats the same type from two `spiffe` versions as two different types, so every
breaking `spiffe` release also breaks the crates that expose `spiffe` types, even when
those types didn't change. The plan to stop that has two steps.

First, the core identity types (`SpiffeId`, `TrustDomain` and `SpiffeIdError`) move to
a small crate released as 1.0, and `spiffe` re-exports them at the same paths. These
types have changed little since 2021; recent changes were new error variants and the
length limits the SPIFFE ID specification requires. After this step
`spiffe-rustls-tokio`, which only exposes `SpiffeId`, no longer has to break when
`spiffe` does.

Second, an X.509 material trait goes into that crate, as an experimental feature at
first, so `spiffe-rustls` can take any source of SVIDs and bundles instead of naming
`X509Source`. From then on `spiffe-rustls` only has to break for `rustls` changes.

The X.509 and JWT SVID and bundle types are the next candidates. The Workload API
client and sources expose `tonic`, `spire-api` exposes `tonic` and `prost`, and
`spiffe-rustls` and `spiffe-rustls-tokio` expose `rustls`, so those stay pre-1.0 until
their dependencies reach 1.0 or the types are no longer exposed.

[cargo-semver]: https://doc.rust-lang.org/cargo/reference/semver.html
