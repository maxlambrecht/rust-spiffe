# Contributing to Rust SPIFFE Libraries

Thanks for contributing! This project values clear APIs, disciplined changes and a
low-noise contribution process.

---

## Development Setup

### Prerequisites

- Rust 1.88 or later (see `rust-version` in `Cargo.toml` and the [MSRV policy](STABILITY.md#minimum-supported-rust-version))
- `make` (for running the test suite)
- `protoc` (to build the gRPC examples, which `make lint`, `make examples`,
  `make doc-examples` and `make all` include)
- Python 3.8 or later (for `make doc-links`, `make doc-examples`, `make ci` and
  `make fuzz`)
- A C compiler (to build `aws-lc-rs`) and Perl (to build the OpenSSL that `spiffe`'s
  tests use)
- OpenSSL's headers (for `make doc-examples` and `make ci`): `openssl@3` from Homebrew on
  macOS, or `libssl-dev` and `pkg-config` on Debian and Ubuntu
- Linux x86_64, for the [integration tests](#integration-tests) only

### Getting Started

```bash
# Clone the repository
git clone https://github.com/maxlambrecht/rust-spiffe.git
cd rust-spiffe

# Fetch the spire-api-sdk submodule (needed by make codegen-check,
# make secret-inventory and make ci)
git submodule update --init --recursive

# Quick check (formatting + linting + build, no tests)
make check

# Full check (formatting + linting + build + tests)
make all

# Run CI checks locally: everything CI runs except loom, fuzz-check,
# examples and the nightly checks
make ci

# Run integration tests (requires the SPIRE setup in "Integration Tests" below)
make integration-tests

# Before releasing one published crate from a clean commit
# (requires cargo-semver-checks and cargo-deny)
make release-check CRATE=spiffe
```

---

## Code Style

* Follow standard Rust formatting (`make fmt` or `cargo fmt`)
* Run `make lint` to check for clippy warnings (or `cargo clippy` directly). CI uses
  the version in `CLIPPY_TOOLCHAIN` in the `Makefile`, and `make lint` says so when
  yours differs
* Document all public APIs and don't add `unsafe` code. `missing_docs` and
  `unsafe_code` are `warn` in `[workspace.lints.rust]`, and the published crates
  `forbid` `unsafe_code` in their production code. In the feature lanes that
  `make lint` checks for the four published crates, CI fails on both (clippy with
  `-D warnings`), and `make doc-check` also fails on missing docs

---

## Testing

### Unit Tests

```bash
# Test the four published crates (dev feature lanes; `make lanes` lists them)
make test

# Test a specific crate (full feature matrix)
make spiffe
make spiffe-rustls
make spiffe-rustls-tokio
make spire-api
```

### Integration Tests

Integration tests need two federated SPIRE deployments, which
`.github/workflows/scripts/run-spire.sh` sets up on Linux x86_64. On other
platforms, rely on your pull request's CI, which runs these tests.

The script is written for CI. Run it in a disposable virtual machine or container,
because it:

- kills every process whose command line contains `spire-server run` or
  `spire-agent run`, not only its own
- deletes `/tmp/spire-server`, `/tmp/spire-server-federated`, `/tmp/spire-agent` and
  `/tmp/spire-agent-federated`
- downloads SPIRE from GitHub and unpacks it into `spire-1.16.0/` in the current
  directory
- leaves two SPIRE servers and two agents running

`--yes` accepts this. Without it, the script changes nothing and exits. The script
needs `curl`, `tar`, `sha256sum` and `pkill`.

From the repository root, run the script and the tests as the same user, because the
registration entries match its user ID:

```bash
.github/workflows/scripts/run-spire.sh --yes &&
  SPIFFE_ENDPOINT_SOCKET=unix:/tmp/spire-agent/public/api.sock \
  SPIFFE_ENDPOINT_SOCKET_FEDERATED=unix:/tmp/spire-agent-federated/public/api.sock \
  SPIRE_ADMIN_ENDPOINT_SOCKET=unix:/tmp/spire-agent/admin/api.sock \
  make integration-tests
```

SPIRE keeps running, so to run the tests again, repeat the command without its first
line. Running the script again kills the earlier SPIRE and deletes its `/tmp` folders
first. When you're done, discard the virtual machine or container.

The tests check exact trust domains, SPIFFE IDs, hints and SVID counts, so a SPIRE you
already run works only if it's configured as the script does it.

### Documentation Examples

`make doc-examples` compiles the Rust blocks of the READMEs and of the guides in `docs/`
as shown, with `cargo check`, outside the workspace and with the dependencies of the TOML
block above them. It leaves out the migration guides, and runs only the guides in `TESTS`, in
`doc-checks/examples.py`: their blocks are one test file, which goes through `cargo test`.

- A new block needs no registration. If it uses something that its text gives, such as a
  `source` or a value from an earlier block, add that to `CONTEXT` in
  `doc-checks/examples.py`, not to the document.
- `doc-checks/Cargo.lock` fixes the versions, so another crate's release doesn't change
  the result. `make doc-examples-lock` updates it to the workspace's versions, and to the
  newest of the crates that only the documents use, such as `reqwest`. Run it when
  `make doc-examples` asks for it.
- `make doc-examples-published` builds the blocks against crates.io instead, after a
  release. A block that needs an unreleased version has to say so in a comment with the
  word "unreleased", in the block or in its TOML block, and is skipped there.

`make doc-links` checks that links to repository files and their anchors in the Markdown
files resolve, and that links to the SPIFFE specification outside the CHANGELOGs name the
same commit, `SPEC_COMMIT` in `doc-checks/links.py`.

### Fuzz Testing

Fuzz targets live in two `cargo-fuzz` crates that are not published:

- `spiffe/fuzz/`: SPIFFE ID and trust domain parsing, X509-SVID parsing,
  JWT-SVID and JWKS parsing, offline JWT-SVID verification (except the
  signature), `verify_chain` on fuzzed peer chains and bundle authorities, and
  the Workload API response parsers (X.509-SVID, X.509 bundle, JWT-SVID, JWT
  bundle and JWT validation responses, decoded from fuzzed protobuf bytes).
- `spiffe-rustls/fuzz/`: the server and client certificate verifiers on fuzzed
  peer chains, cross-checked against `verify_chain`.

Targets that need crate internals reach them through a `fuzzing` module that
only exists under `--cfg fuzzing`, which `cargo fuzz` sets. It is not public
API. The chain targets share an input format, documented in
`spiffe/fuzz/fuzz_targets/chain_input/mod.rs`.

Corpora are not checked in. `make fuzz` first runs
`python3 spiffe/fuzz/seed_corpus.py`, which writes seeds built from the test
fixtures into each crate's `fuzz/corpus/<target>/`. Each target has a default
`-max_len` in `make/fuzz.mk`; set `FUZZ_MAX_LEN` to override it for every target.

Running fuzz tests locally requires `cargo-fuzz` and a nightly Rust toolchain.
`make fuzz-setup`, `make fuzz-build`, and `make fuzz` use `FUZZ_TOOLCHAIN`
(default `nightly`) and pass `--target` explicitly: `FUZZ_TARGET` when set,
otherwise that toolchain's host triple. CI sets both to a pinned nightly and
`x86_64-unknown-linux-gnu`. AddressSanitizer cannot use the musl triple that
prebuilt Linux `cargo-fuzz` binaries select by default.

```bash
# Install cargo-fuzz if needed. `make fuzz-setup` uses FUZZ_TOOLCHAIN.
cargo +nightly install cargo-fuzz --locked

# Seed the corpora and run all fuzz targets
make fuzz

# Run one target for 20 minutes
python3 spiffe/fuzz/seed_corpus.py
cd spiffe/fuzz && cargo +nightly fuzz run fuzz_verify_chain -- -max_total_time=1200 -max_len=8192
```

Fuzzing isn't required for every pull request, but if you change parsing, validation
or security-sensitive code, you're encouraged to run the targets locally. The scheduled
fuzz workflow builds every target and runs each one only briefly. Longer campaigns are a
local maintainer task: set `FUZZ_SECONDS` to increase the duration.

---

## Pull Request Process

1. **Fork and branch**: Create a feature branch from `main`
2. **Make changes**: Follow the [code style](#code-style)
3. **Test**: Run `make all`, which includes the formatting and lint checks. Then run
   `make msrv`. Or run `make ci` for the [CI checks](#ci-and-policy-checks), which include
   the MSRV. The [integration tests](#integration-tests) also have to pass, if they apply.
   For documentation changes, run `make doc-check`, `make doc-test`, `make doc-links` and
   `make doc-examples`
4. **Document**: Update README/docs if needed. Add an entry to the crate's
   `CHANGELOG.md` if its users can observe the change after upgrading
5. **Submit**: Open a PR and fill in the
   [template](.github/PULL_REQUEST_TEMPLATE.md). Call out any change that is breaking
   under the [stability policy](STABILITY.md#beyond-cargos-semver-rules)

Reviews are done on a best-effort basis. Please allow time for feedback.

### Compatibility

Changes follow the [stability and versioning policy](STABILITY.md):

- New APIs and features ship in compatible releases. A breaking change waits for the next
  scheduled breaking release; say so in the PR.
- Where an API is replaced, add the replacement first and mark the old item
  `#[deprecated(since = "<version>", note = "...")]`. It can be removed six months later
  at the earliest.
- Two kinds of change can ship in a compatible release even though they make input fail:
  a security fix, and rejecting input the SPIFFE specifications forbid. List them under
  `Security` or `Fixed` with what now fails.
- Don't add a public dependency on a pre-1.0 crate outside a breaking release or an
  experimental feature.

---

## Contribution Conventions

This project follows **Conventional Commits** and **Conventional Pull Requests**.

### Pull Requests

* PR titles must follow the format:
  `<type>(<scope>): <description>`
* Example:
  `feat(spiffe): add JwtSource API`
* PRs are squash-merged; the PR title becomes the commit message.

### Branches

* Branches are short-lived and named using:
  `<type>/<short-description>`
* Examples:

    * `feat/jwt-source`
    * `fix/bundle-rotation`
    * `chore/release-0.11.0`
* Branches are deleted after merge.

### Commits

* Commits must follow Conventional Commits.
* Sign off every commit with `git commit -s`. Pull requests have to pass the
  [DCO](https://developercertificate.org/) check.
* Release commits use the format:
  `chore(release): <crate> <version>`

---

## CI and Policy Checks

CI checks pull requests, including:

* Formatting and linting, including `xtask`, the gRPC examples and the fuzz
  targets (`make lint`, `make fuzz-check`)
* Warning-free rustdoc for the published crates (`make doc-check`)
* Links, and the examples in the READMEs and guides (`make doc-links`,
  `make doc-examples`)
* Unit and integration tests, and building the examples (`make examples`). The
  integration job also runs a TCP and a gRPC example pair against SPIRE
* Tests of `xtask`, which holds the release preflight, the generated-code checks and
  the secret inventory (`make xtask-test`)
* MSRV checks (`make msrv`)
* Loom protocol models (`make loom` on Rust 1.88)
* Dependency vulnerability scanning of every committed lockfile (`cargo-audit`)
* Dependency, license, and source policy checks (`cargo-deny`)

`make ci` runs these checks locally, with the full feature matrix where CI uses
reduced test lanes. It leaves out `make loom`, `make fuzz-check`, `make examples` and
the example pairs. It needs the [integration test setup](#integration-tests), the Rust
1.88 toolchain, `cargo-audit` and `cargo-deny`.

Every night, and when started by hand, CI also runs two checks that `make ci` leaves out.
Both build the newest releases on crates.io in new projects:

* `make published-check` builds each crate. If it fails and crates.io was available, find
  out whether a dependency's release broke our crate and it needs a patch release.
* `make dependents-check` builds the crates that use `spiffe` with the `spiffe` of this
  repository. If only this one fails, a compatible `spiffe` release would break them,
  usually because a `#[doc(hidden)]` item they use changed. Restore the item.

Release checks validate package contents, and public API compatibility with
`cargo-semver-checks`. Release checks also verify that the packaged library builds
without development dependencies in every CI feature configuration, and for `spiffe`,
that the published crates that use it build with the packaged one. They run only at
release time, because they can fail when the registry or a tool is unavailable, without
a source regression.

CI runs `make secret-inventory codegen-check`; run both after changing a
`.proto` file, the `spire-api-sdk` submodule, `xtask` or a generator
dependency. Both need the submodule. After changing `xtask`, also run
`make xtask-test`. The generated code also depends on
`rustfmt`, so the CI job pins a Rust toolchain. If your `rustfmt` produces
different output, run the checks and generation with `RUSTUP_TOOLCHAIN` set to
the version named in the `codegen` job of `.github/workflows/ci.yml`.

A new `string`, `bytes`, `StringValue` or `BytesValue` proto field fails
`make secret-inventory` until the field is classified in
`xtask/src/proto_inventory.rs`. After classifying a secret, regenerate, then
implement a redacting `Debug` and add a test for it; `make codegen-check` fails
on code that was not regenerated. Add a new proto input to the target list in
`xtask/src/codegen.rs`.

New dependencies must comply with the existing policy defined in `deny.toml`.
`make deny` checks the graph with all workspace features enabled. Advisory
exceptions are listed in both `.cargo/audit.toml` and `deny.toml`; change them
together and give each one a reason and a reassessment trigger.

---

## Feature Development

### Adding New Features

* Don't add a feature to `default` outside a breaking release (see the
  [feature flag rules](STABILITY.md#beyond-cargos-semver-rules))
* Gate functionality behind feature flags in `Cargo.toml`
* Update the feature matrix in crate documentation
* Add tests for new functionality

---

## Questions?

* Open an issue for bugs or feature requests
* Check existing issues and PRs before creating new ones
* Be respectful and constructive in discussions
