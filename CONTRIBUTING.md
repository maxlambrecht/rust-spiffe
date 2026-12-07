# Contributing to Rust SPIFFE Libraries

Thank you for your interest in contributing to the Rust SPIFFE libraries!

This project values clear APIs, disciplined changes, and a low-noise contribution process.

---

## Development Setup

### Prerequisites

- Rust 1.88 or later (see `rust-version` in `Cargo.toml` and the [MSRV policy](STABILITY.md#minimum-supported-rust-version))
- `make` (for running the test suite)
- SPIRE agent (for integration tests)

### Getting Started

```bash
# Clone the repository
git clone https://github.com/maxlambrecht/rust-spiffe.git
cd rust-spiffe

# Quick check (formatting + linting + build, no tests)
make check

# Full check (formatting + linting + build + tests)
make all

# Run full CI checks locally (includes MSRV verification)
make ci

# Run integration tests (requires SPIRE setup)
make integration-tests

# Before releasing one published crate from a clean commit
# (requires cargo-semver-checks and cargo-deny)
make release-check CRATE=spiffe
```

---

## Code Style

* Follow standard Rust formatting (`make fmt` or `cargo fmt`)
* Run `make lint` to check for clippy warnings (or `cargo clippy` directly)
* Ensure all public APIs are documented (`#![deny(missing_docs)]`)
* No `unsafe` code blocks (enforced by `#![deny(unsafe_code)]`)

---

## Testing

### Unit Tests

```bash
# Run tests on all crates (default features only)
make test

# Test a specific crate (full feature matrix)
make spiffe
make spiffe-rustls
make spire-api
```

### Integration Tests

Integration tests require a running SPIRE agent. See
`.github/workflows/scripts/run-spire.sh` for setup instructions.

```bash
# Run all integration tests
make integration-tests
```

### Fuzz Testing

The project includes fuzz targets for validating SPIFFE ID and TrustDomain
parsing logic, located under `spiffe/fuzz/`.

Fuzzing is used to harden parsing against malformed or adversarial inputs and
to enforce core invariants such as round-trip stability and API consistency.

Running fuzz tests locally requires `cargo-fuzz` and a nightly Rust toolchain.
`make fuzz-setup`, `make fuzz-build`, and `make fuzz` use `FUZZ_TOOLCHAIN`
(default `nightly`) and pass `--target` explicitly: `FUZZ_TARGET` when set,
otherwise that toolchain's host triple. CI sets both to a pinned nightly and
`x86_64-unknown-linux-gnu`. AddressSanitizer cannot use the musl triple that
prebuilt Linux `cargo-fuzz` binaries select by default.

```bash
# Install cargo-fuzz if needed. `make fuzz-setup` uses FUZZ_TOOLCHAIN.
cargo +nightly install cargo-fuzz --locked

# Run all fuzz targets
make fuzz
```

Fuzz tests are not required for every pull request, but contributors touching
parsing, validation, or security-sensitive code are encouraged to run them
locally.

The scheduled fuzz workflow builds every target and performs short bounded smoke
runs. Longer campaigns remain a local maintainer task; set `FUZZ_SECONDS` to
increase the duration.

---

## Pull Request Process

1. **Fork and branch**: Create a feature branch from `main`
2. **Make changes**: Follow code style guidelines
3. **Test**: Ensure all tests pass (`make all` or `make ci` for full CI checks)
4. **Document**: Update README/docs if needed
5. **Submit**: Open a PR with a clear description

Reviews are done on a best-effort basis. Please allow time for feedback.

### PR Checklist

* [ ] Code follows style guidelines (`make fmt-check`, `make lint`)
* [ ] All tests pass (`make all`)
* [ ] MSRV compatibility verified (`make msrv` or `make ci`)
* [ ] Integration tests pass (if applicable)
* [ ] Documentation updated (if needed)
* [ ] CHANGELOG updated (if applicable)
* [ ] Breaking changes called out under the [stability policy](STABILITY.md#beyond-cargos-semver-rules) (if any)

### Compatibility

Changes follow the [stability and versioning policy](STABILITY.md). New APIs and
features ship in compatible releases. A breaking change waits for the next scheduled
breaking release; say so in the PR. Where an API is replaced, add the replacement first
and mark the old item `#[deprecated(since = "<version>", note = "...")]`; it can be
removed six months later at the earliest. Two kinds of change can ship in a compatible
release even though they make input fail: a security fix, and rejecting input the
SPIFFE specifications forbid. List them under `Security` or `Fixed` with what now
fails. Don't add a public dependency on a pre-1.0 crate outside a breaking release or
an experimental feature.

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
* Release commits use the format:
  `chore(release): <crate> <version>`

---

## CI and Policy Checks

Pull requests are checked using automated CI, including:

* Formatting and linting
* Unit and integration tests
* Loom protocol models (`make loom` on Rust 1.88)
* Dependency vulnerability scanning (`cargo-audit`)
* Dependency, license, and source policy checks (`cargo-deny`)

Release checks additionally validate package contents, warning-free rustdoc for
the supported release feature lane, and public API compatibility with
`cargo-semver-checks`. They intentionally run at release time rather than on
every pull request because registry/tool availability failures are not source
regressions.

CI runs `make secret-inventory codegen-check`; run both after changing a
`.proto` file, the `spire-api-sdk` submodule, `xtask` or a generator
dependency. Both need the submodule. The generated code also depends on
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

* Keep features opt-in (no default features)
* Gate functionality behind feature flags in `Cargo.toml`
* Update the feature matrix in crate documentation
* Add tests for new functionality

---

## Questions?

* Open an issue for bugs or feature requests
* Check existing issues and PRs before creating new ones
* Be respectful and constructive in discussions
