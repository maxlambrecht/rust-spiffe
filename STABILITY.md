# Stability and versioning

This is what you can rely on from one release of `spiffe`, `spire-api`,
`spiffe-rustls` and `spiffe-rustls-tokio` to the next. It applies from `spiffe` 0.20,
`spire-api` 0.12, `spiffe-rustls` 0.12 and `spiffe-rustls-tokio` 0.8.

## Versions

The crates are pre-1.0 and follow [Cargo's SemVer rules][cargo-semver], so in `0.y.z`
the `y` is what changes on a breaking release. A breaking change is always a new
`0.y.0`. Scheduled ones are described below; the only other `0.y.0` releases are the two
exceptions listed there. Patch releases are compatible with every earlier release of the
same `0.y` line, and they carry bug fixes, security fixes, new APIs and new features. A
dependency like `spiffe = "0.20"` keeps getting all of those until you decide to move
to the next breaking release.

| Crate | Line this policy starts with | MSRV |
| --- | --- | --- |
| `spiffe` | 0.20 | 1.88 |
| `spire-api` | 0.12 | 1.88 |
| `spiffe-rustls` | 0.12 | 1.88 |
| `spiffe-rustls-tokio` | 0.8 | 1.88 |

## Breaking releases

The four crates share one breaking-release schedule: a break in any of them is a
`0.y.0` of all four, so there is a single date to plan for.

The December 2026 release is the last planned breaking release for at least six
months after it is published; its release notes give the date. After that there is
at most one scheduled breaking release every six months. At least six weeks before
one, a GitHub issue labelled `breaking-release` lists what will change, and the scope
freezes two weeks before the release.

When an API is replaced or removed, the replacement and a `#[deprecated]` attribute
pointing to it ship in a patch release, no later than that six-week notice. The old
item goes away only in the next breaking release, with a migration note. This doesn't
apply to experimental features or to changes a security fix forces.

Each crate's `CHANGELOG.md` lists breaking changes first, with migration steps. When a
breaking release changes how most callers use a crate, it also gets a migration guide
under [`docs/`](docs/).

There are only two reasons for a breaking release outside this schedule:

1. A vulnerability that can't be fixed without a breaking API change (see
   [Security fixes](#security-fixes)).
2. A public dependency whose release line has lost security support: its project has
   declared that line unsupported, or a published vulnerability is fixed only in an
   incompatible release. A new major version merely being published is not that event.

Such a release contains only that change and what it forces, and we announce it as
soon as we know.

## What counts as a breaking change

The baseline is the [Cargo SemVer reference][cargo-semver]. On top of that:

- Public API: removing or renaming a public item, changing a signature or trait bound,
  adding a required trait method, or adding a variant to an exhaustive enum.
- Feature flags: removing or renaming a feature, making one enable less, or adding a
  feature to `default`. New opt-in features are fine. `spiffe` has no default
  features; `spiffe-rustls` enables `ring` by default.
- Defaults: changing a default that affects trust decisions, what a source does after
  it shuts down (`TerminalSourcePolicy`), how the crypto provider is chosen, or which
  features are on by default. Retry and backoff timing can change in a patch release.
- Errors: error types, their variants and payload types, and how `spiffe-rustls` maps
  rejections to `rustls::Error` values and TLS alerts. A `source()` type is stable only
  where the docs name the concrete type; where they say the underlying error may change,
  it may. Public error enums are `#[non_exhaustive]`, so a new variant isn't breaking:
  match them with a wildcard arm. `Display` and `Debug` text isn't stable, so don't
  parse error messages.
- Behavior: a change that makes previously accepted input, peers or configurations
  fail. Two kinds of fix can still ship in a patch release: fixing a vulnerability, and
  rejecting input the SPIFFE specifications forbid. Both are listed under `Security` or
  `Fixed` in the CHANGELOG with what now fails. A patch release never changes the SPIFFE
  ID, trust domain or authorization result for input that already succeeds, and never
  loosens a validation or authorization check.
- Wire formats: what the crates send to the Workload API, the Broker API and the SPIRE
  Agent APIs, and the bundle and SVID formats they read and write, follow the SPIFFE
  specifications and SPIRE's API definitions. A wire change that makes a previously
  working agent or peer fail is breaking, with the same two patch exceptions.
- Generated protobuf modules (`spiffe::broker_api::pb`, `spire_api::pb`) follow the
  upstream `.proto` files, but changes to them, including new fields and enum values,
  ship only in breaking releases, because Cargo treats them as breaking. Building
  generated messages with `..Default::default()` and matching generated enums with a
  wildcard arm makes those upgrades easier.
- Public dependencies: moving to an incompatible version of a dependency whose types
  appear in our API. Today that's `rustls` 0.23, `tokio-rustls` 0.26, `tonic`, `prost`
  and `prost-types` 0.14, `tower-service` 0.3 and `futures-core` 0.3, and the 1.x
  lines of `rustls-pki-types`, `serde_json`, `tokio`, `http`, `http-body` and `bytes`.

Releases are checked with
[`cargo-semver-checks`](https://github.com/obi1kenobi/cargo-semver-checks) on the
release feature set. It catches changed signatures, removed items and enum changes, but
not behavior, wire formats or MSRV, which are reviewed by hand.

None of this covers `#[doc(hidden)]` items; `Display`, `Debug`, log and tracing
output; tests, examples, benchmarks, fuzz targets and tooling (`xtask`, `loom-tests`,
the example crates); or the exact set of transitive dependencies.

## Experimental features

| Crate | Feature | Why |
| --- | --- | --- |
| `spiffe` | `broker-api` | SPIRE ships the SPIFFE Broker API under its `experimental` configuration. |

Bindings for a new SPIFFE or SPIRE API, and new extension points whose shape is likely
to change, start out experimental. Ordinary additions to stable types, like a new
method, builder option or error variant, are stable from the start.

Experimental features follow the same SemVer rules, so they don't break in patch
releases. But they can change or go away in any scheduled breaking release without a
deprecation period. A feature stops being experimental when all three hold:

- SPIRE no longer gates the API it implements behind its experimental configuration;
- at least one project outside this repository depends on the feature;
- one scheduled breaking release has passed with no change to its Rust API.

We record that in the CHANGELOG, and the feature keeps its name.

## Minimum supported Rust version

The MSRV is Rust 1.88, set as `rust-version` in each crate's `Cargo.toml`. CI builds the
library crates on it with the feature combinations in `make msrv`; tests, examples and
tooling aren't covered.

We raise it only in a scheduled breaking release, to a Rust release at least six
months old on the release date, and say so in the `breaking-release` issue. The one
exception is a security fix that needs a dependency with a newer MSRV; then a patch
release may raise it, and the CHANGELOG says so.

This promise covers our code. A dependency such as `rustls` or `tokio` can raise its
own MSRV in a compatible release. To stay on Rust 1.88, use Cargo's MSRV-aware resolver
(`resolver = "3"`, or `incompatible-rust-versions = "fallback"` in Cargo's
configuration), or pin the dependency with `cargo update --precise`.

## Security fixes

Security fixes ship as patch releases of the current line. After a breaking release,
the previous line also gets security fixes for six months; this starts with the first
breaking release after `spiffe` 0.20, so 0.19 and earlier aren't supported. If a fix
for the previous line would need a breaking change, for example because a dependency
fixed it only in an incompatible release, support for that line ends on the date of the
advisory.

If a vulnerability can't be fixed without a breaking API change, the fix ships as an
out-of-schedule `0.y.0` that contains only that change. A fix that only starts rejecting
input, without changing the API, ships as a patch and is listed under `Security`.

Fixes are announced with a GitHub security advisory and a
[RustSec](https://rustsec.org) entry. To report a vulnerability, see
[`SECURITY.md`](SECURITY.md).

## Toward 1.0

There's no 1.0 date, and the crates stay on 0.x for now. An API is ready for 1.0 once
it has gone through a scheduled breaking release unchanged, exposes no types from
pre-1.0 dependencies, and has a documented error contract. Most of the API exposes
`tonic`, `prost` or `rustls`, which are pre-1.0, so it can't be 1.0 before they are.

Cargo treats the same type from two `spiffe` versions as two different types, so every
breaking `spiffe` release also breaks the crates that expose `spiffe` types, even when
those types didn't change. One way to reduce that would be to move the core identity
types (`SpiffeId`, `TrustDomain` and `SpiffeIdError`) into a small 1.0 crate that
`spiffe` re-exports. They depend on nothing pre-1.0 and have changed little since 2021.
We'll consider it if users ask for it.

[cargo-semver]: https://doc.rust-lang.org/cargo/reference/semver.html
