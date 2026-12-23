# Releasing crates

Publishing is manual and uses crates.io Trusted Publishing. Pushing a release
tag does not publish it.

## Prepare the release

1. Update the crate version in `Cargo.toml` and update `CHANGELOG.md`.
2. Update the links and versions that name the release. `make release-check` enforces
   these rules, and checks the README links against the files being released:

   - Rustdoc links to repository files must name the release tag (for example
     `blob/spiffe-0.20.0/docs/observability.md`), not a branch.
   - In the crate's `README.md`, replace the `../` of each link with the tag's URL (for
     example `https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.0/`), because
     crates.io resolves relative links against `main`.
   - The crate's dependency versions in every crate `README.md`, the root `README.md` and
     `docs/` must be a minimum the release satisfies: for `0.20.1`, `"0.20"`, `"0.20.0"`
     or `"0.20.1"`; for a prerelease such as `0.20.1-rc.1`, only `"0.20.1-rc.1"`.
     Migration guides and `docs/design/` are version-specific and stay as they are.
3. Update dependent crate requirements or documentation if needed.
4. From a clean commit with pinned submodules initialized, run this with `CRATE` set to
   `spiffe`, `spire-api`, `spiffe-rustls` or `spiffe-rustls-tokio`:

   ```sh
   git submodule update --init --recursive
   make release-check CRATE=spiffe
   ```

5. Open a release PR against `main`, obtain review, require green CI, and merge it.

Do not tag an unreviewed branch.

The crate-local LICENSE files are exact distribution copies of the root LICENSE;
keep them identical and verify that each Cargo package includes its copy.

## Tag the release

After the release commit is the current `main` tip:

```sh
git checkout main
git pull --ff-only
git tag -a spiffe-VERSION -m "spiffe VERSION"
git push origin spiffe-VERSION
```

The tag of any crate is its name, a hyphen and the version, such as
`spiffe-rustls-tokio-VERSION`. Do not move or reuse release tags.

## Publish

In GitHub:

1. Open **Actions → Publish Crates → Run workflow**.
2. Select branch **main**.
3. Enter the existing release tag.
4. Run the workflow.
5. Approve the `crates-io` environment deployment if prompted.

The workflow verifies that the tag matches the crate version and points to the
current `main` tip, runs the release checks, verifies the packaged crate, and
publishes through crates.io Trusted Publishing.

## After publishing

For each crate, after publishing succeeds:

1. Create the GitHub release from the tag, using the reviewed changelog notes.
2. Once docs.rs has rendered the release, follow the docs.rs links and anchors in the
   crate's `README.md` and the root `README.md`, and fix any that 404.

After the last crate of a release:

1. Run `make doc-examples-published` from `main`. It builds the Rust blocks of the
   READMEs and guides against crates.io, with the newest versions a reader gets. Fix the
   documents or the crate if a block fails.
2. Make the crate READMEs' links to repository files on `main` relative again. A link that
   keeps the release tag doesn't reach later corrections to the guides.

## If publishing fails

Fix the release on `main` and create a new release tag.

Do not move, overwrite, or reuse an existing protected or published tag.
