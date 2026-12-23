# Security Policy

## Supported Versions

Security fixes ship as compatible releases of the current release line of each crate.
After a breaking release, the previous line also receives security fixes for six
months, starting with the first breaking release after `spiffe` 0.20. If a fix for the
previous line would itself need a breaking change, that line's support ends on the date
of the advisory. Older lines are not supported. See [`STABILITY.md`](STABILITY.md#security-fixes).

## Reporting a Vulnerability

Report it as a GitHub security advisory:

https://github.com/maxlambrecht/rust-spiffe/security/advisories/new

If you can't use GitHub Security Advisories, email:

maxlambrecht@gmail.com

Please report issues as soon as possible. A short description is enough to start: you
don't need a proof of concept, a patch or a detailed write-up.

We aim to acknowledge receipt of security reports within a few business days and
will work with the reporter to assess impact and determine next steps.

Please do not publicly disclose the issue until a fix or mitigation is available,
unless otherwise agreed.

## Security Practices

These practices are applied on a best-effort basis. They are meant to reduce risk, and
don't guarantee the absence of vulnerabilities.

- Workspace Rust sources currently contain no `unsafe` code. The workspace
  configures the `unsafe_code` lint at `warn`.
- CI runs on all pull requests. It scans dependencies for vulnerabilities with
  `cargo-audit`, and checks dependency, license and source policy with `cargo-deny`.
- The release preflight checks that the release tag, the crate version and the current
  `main` commit match, and verifies the packaged crate, its documentation and its SemVer
  compatibility before publishing credentials can be requested.
- The publishing workflow uses crates.io Trusted Publishing through GitHub OIDC. It
  depends on settings outside this repository: the crates.io publisher configuration, the
  protected `crates-io` GitHub environment and Trusted-Publishing-only mode. See
  [`RELEASING.md`](RELEASING.md).
- The crates use cryptographic primitives from other libraries and implement no
  cryptographic algorithms.

[`docs/security-model.md`](docs/security-model.md) documents the trust boundaries,
validation invariants, assumptions and non-goals.
