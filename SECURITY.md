# Security Policy

## Supported Versions

Security fixes ship as compatible releases of the current release line of each crate.
After a breaking release, the previous line also receives security fixes for six
months, starting with the first breaking release after `spiffe` 0.20. If a fix for the
previous line would itself need a breaking change, that line's support ends on the date
of the advisory. Older lines are not supported. See [`STABILITY.md`](STABILITY.md#security-fixes).

## Reporting a Vulnerability

Please use GitHub’s Security Advisory reporting tool provided by the repository’s
Security tab:

https://github.com/maxlambrecht/rust-spiffe/security/advisories/new

If you are unable to use GitHub Security Advisories, you may contact:

maxlambrecht@gmail.com

Please report issues as soon as possible. You do not need to provide a proof of
concept, patch, or detailed write-up. A short description is sufficient to start
the process.

We aim to acknowledge receipt of security reports within a few business days and
will work with the reporter to assess impact and determine next steps.

Please do not publicly disclose the issue until a fix or mitigation is available,
unless otherwise agreed.

## Security Practices

This project follows standard Rust security best practices, including:

- Workspace Rust sources currently contain no `unsafe` code. The workspace
  configures the `unsafe_code` lint at `warn`.
- Dependency vulnerability scanning using `cargo-audit`
- Dependency, license, and source policy checks using `cargo-deny`
- Release preflight that binds the release tag, crate version, and current
  `main` commit, and verifies the packaged crate, documentation, and SemVer
  compatibility before publishing credentials can be requested
- A publishing workflow configured to use crates.io Trusted Publishing through
  GitHub OIDC; the crates.io publisher configuration, the protected
  `crates-io` GitHub environment, and Trusted-Publishing-only mode are
  external operator prerequisites (see [`RELEASING.md`](RELEASING.md))
- Continuous integration checks on all pull requests

This project consumes cryptographic primitives but does not implement
cryptographic algorithms.

The project's trust boundaries, validation invariants, assumptions, and
non-goals are documented in [`docs/security-model.md`](docs/security-model.md).

These practices are applied on a best-effort basis and are intended to reduce
risk, not to guarantee the absence of vulnerabilities.
