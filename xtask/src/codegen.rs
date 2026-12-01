//! Protobuf code generation and its two checks.
//!
//! [`TARGETS`] is the only list of generation inputs and outputs. Generation, the drift
//! check (`verify codegen`) and the secret inventory (`verify secrets`) all read it, so a
//! new input is covered by all three. The secret list in [`crate::proto_inventory`] decides
//! which messages skip the derived `Debug`.

use crate::proto_inventory;
use anyhow::{ensure, Context as _};
use prost_types::FileDescriptorSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{fs, process};

struct Target {
    /// The `gen` argument that publishes this target.
    crate_name: &'static str,
    /// Proto include directory, relative to the repository root.
    include: &'static str,
    /// Root proto, relative to `include`.
    proto: &'static str,
    /// Directory of the committed generated code, relative to the repository root. No
    /// two targets may share it.
    out_dir: &'static str,
    /// Each file that prost generates, with its committed name. `_.rs` holds the messages
    /// of a proto without a package. Any other generated file is an error.
    outputs: &'static [(&'static str, &'static str)],
    /// Rust edition for `rustfmt`.
    edition: &'static str,
    transport: bool,
    /// Also generate the server, in a module that compiles only with this crate feature.
    server_feature: Option<&'static str>,
    /// Generate full type URLs. Broker API references are packed into
    /// `google.protobuf.Any`, and SPIRE matches the full URL.
    type_urls: bool,
}

const TARGETS: &[Target] = &[
    Target {
        crate_name: "spiffe",
        include: "spiffe/src/proto",
        proto: "workload.proto",
        out_dir: "spiffe/src/workload_api/pb",
        outputs: &[("_.rs", "workload.rs")],
        edition: "2021",
        transport: true,
        server_feature: None,
        type_urls: false,
    },
    Target {
        crate_name: "spiffe",
        include: "spiffe/src/proto",
        proto: "broker.proto",
        out_dir: "spiffe/src/broker_api/pb",
        outputs: &[("spiffe.broker.rs", "broker.rs")],
        edition: "2021",
        // The Broker Endpoint requires mTLS, so the broker client gets no plaintext
        // `connect`.
        transport: false,
        // For a provider, or a fake provider in a broker's tests.
        server_feature: Some("broker-api-server"),
        type_urls: true,
    },
    Target {
        crate_name: "spire-api",
        include: "spire-api/spire-api-sdk/proto",
        proto: "spire/api/agent/delegatedidentity/v1/delegatedidentity.proto",
        out_dir: "spire-api/src/pb",
        outputs: &[
            (
                "spire.api.agent.delegatedidentity.v1.rs",
                "spire.api.agent.delegatedidentity.v1.rs",
            ),
            ("spire.api.types.rs", "spire.api.types.rs"),
        ],
        edition: "2024",
        transport: true,
        server_feature: None,
        type_urls: false,
    },
];

/// A generated file in the staging directory and the committed file it corresponds to.
struct Rendered {
    staged: PathBuf,
    committed: PathBuf,
}

impl Target {
    fn descriptors(&self, root: &Path) -> anyhow::Result<FileDescriptorSet> {
        let include = root.join(self.include);
        let proto = include.join(self.proto);
        ensure!(
            proto.exists(),
            "proto file not found: {} (is the spire-api-sdk submodule initialized?)",
            proto.display()
        );
        protox::compile([&proto], [&include])
            .with_context(|| format!("failed to compile {}", proto.display()))
    }

    /// Fails if the output directory holds a file that this target does not generate.
    fn check_out_dir(&self, root: &Path) -> anyhow::Result<()> {
        let committed: Vec<&str> = self.outputs.iter().map(|&(_, name)| name).collect();
        ensure_only_files(&root.join(self.out_dir), &committed)
    }

    /// Generates formatted code into `staging`, never into the committed directory.
    fn render(&self, root: &Path, staging: &Path) -> anyhow::Result<Vec<Rendered>> {
        let descriptors = self.descriptors(root)?;
        let mut config = prost_build::Config::new();
        config.bytes(["."]);
        if self.type_urls {
            config
                .enable_type_names()
                .type_name_domain(["."], "type.googleapis.com");
        }
        // A message that skips the derived `Debug` has none until its crate implements a
        // redacting one. Until then, formatting it, or deriving `Debug` on a message that
        // contains it, does not compile. `prost::Message` itself does not require `Debug`.
        config.skip_debug(proto_inventory::secret_owners(
            &proto_inventory::messages(&descriptors),
            proto_inventory::SECRET_FIELDS,
        )?);

        reset_dir(staging)?;
        let mut builder = tonic_prost_build::configure()
            .build_client(true)
            .build_server(self.server_feature.is_some())
            // Each server method answers `Unimplemented` until a provider implements it, so
            // an RPC added to the proto does not break existing providers.
            .generate_default_stubs(self.server_feature.is_some())
            .build_transport(self.transport);
        if let Some(feature) = self.server_feature {
            builder = builder.server_mod_attribute(".", format!("#[cfg(feature = \"{feature}\")]"));
        }
        builder
            .out_dir(staging)
            .compile_fds_with_config(descriptors, config)
            .with_context(|| format!("failed to generate code for {}", self.proto))?;

        let generated: Vec<&str> = self.outputs.iter().map(|&(name, _)| name).collect();
        ensure_only_files(staging, &generated)?;
        self.outputs
            .iter()
            .map(|&(generated, committed)| {
                let staged = staging.join(generated);
                ensure!(
                    staged.exists(),
                    "expected generated file not found: {}",
                    staged.display()
                );
                rustfmt("rustfmt", &staged, self.edition)?;
                Ok(Rendered {
                    staged,
                    committed: root.join(self.out_dir).join(committed),
                })
            })
            .collect()
    }
}

/// Each target must own its output directory: the check for unexpected files would
/// otherwise reject another target's output.
fn check_distinct_out_dirs(targets: &[Target]) -> anyhow::Result<()> {
    let mut seen: Vec<&Path> = Vec::new();
    for target in targets {
        let out_dir = Path::new(target.out_dir);
        ensure!(
            !seen.contains(&out_dir),
            "two generation targets share the output directory {}",
            target.out_dir
        );
        seen.push(out_dir);
    }
    Ok(())
}

/// A staging directory inside the repository, so `rustfmt` finds the same configuration
/// as for the committed files.
fn staging_root(root: &Path) -> PathBuf {
    root.join("target/xtask-codegen")
        .join(process::id().to_string())
}

/// Regenerates the committed code of one crate. Nothing is replaced unless every file of
/// the crate generates and formats.
#[expect(clippy::print_stdout, reason = "sloppy CLI")]
pub(crate) fn generate(root: &Path, crate_name: &str) -> anyhow::Result<()> {
    check_distinct_out_dirs(TARGETS)?;
    let targets: Vec<&Target> = TARGETS
        .iter()
        .filter(|target| target.crate_name == crate_name)
        .collect();
    ensure!(!targets.is_empty(), "no generation target for {crate_name}");

    let staging = staging_root(root);
    let mut rendered = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        let out_dir = root.join(target.out_dir);
        fs::create_dir_all(&out_dir)
            .with_context(|| format!("failed to create {}", out_dir.display()))?;
        target.check_out_dir(root)?;
        rendered.extend(target.render(root, &staging.join(index.to_string()))?);
    }

    for file in rendered {
        publish(&file.staged, &file.committed)?;
        println!("Generated {}", file.committed.display());
    }
    fs::remove_dir_all(&staging).with_context(|| format!("failed to remove {}", staging.display()))
}

/// Replaces the directory entry `committed` with a copy of `staged`. Writing into the
/// existing file would also change every hard link to it. The copy goes through a
/// temporary file beside `committed`, because `staged` can be on another filesystem,
/// where it could not be renamed from.
fn publish(staged: &Path, committed: &Path) -> anyhow::Result<()> {
    let temporary = committed.with_extension(format!("{}.tmp", process::id()));
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .with_context(|| format!("failed to create temporary output {}", temporary.display()))?;
    let written = fs::File::open(staged).and_then(|mut source| {
        std::io::copy(&mut source, &mut output)?;
        output.set_permissions(source.metadata()?.permissions())
    });
    drop(output);

    let result = written.and_then(|()| fs::rename(&temporary, committed));
    if result.is_err() {
        // Best effort: the next run reports a leftover as an unexpected file.
        let _unused: std::io::Result<()> = fs::remove_file(&temporary);
    }
    result.with_context(|| format!("failed to write {}", committed.display()))
}

/// Fails unless every committed generated file matches a fresh, formatted generation.
/// Does not modify the committed files.
#[expect(clippy::print_stdout, reason = "sloppy CLI")]
pub(crate) fn verify_codegen(root: &Path) -> anyhow::Result<()> {
    check_distinct_out_dirs(TARGETS)?;
    let staging = staging_root(root);
    let mut drifted = Vec::new();
    for (index, target) in TARGETS.iter().enumerate() {
        target.check_out_dir(root)?;
        for file in target.render(root, &staging.join(index.to_string()))? {
            let fresh = fs::read(&file.staged)
                .with_context(|| format!("failed to read {}", file.staged.display()))?;
            let committed = fs::read(&file.committed)
                .with_context(|| format!("failed to read {}", file.committed.display()))?;
            if fresh != committed {
                drifted.push((file.committed, file.staged));
            }
        }
    }
    ensure!(
        drifted.is_empty(),
        "generated code drifted; run `cargo run -p xtask -- gen <crate>`. \
         (committed, fresh) files: {drifted:#?}"
    );
    fs::remove_dir_all(&staging)
        .with_context(|| format!("failed to remove {}", staging.display()))?;
    println!("Generated code is current.");
    Ok(())
}

/// Fails unless every `string`, `bytes` and wrapper field is classified and each secret is
/// one that skipping a message's derived `Debug` can redact. Checks the protos only:
/// [`verify_codegen`] checks that the committed code applies the list. Needs the
/// `spire-api-sdk` submodule.
#[expect(clippy::print_stdout, reason = "sloppy CLI")]
pub(crate) fn verify_secrets(root: &Path) -> anyhow::Result<()> {
    check_distinct_out_dirs(TARGETS)?;
    let mut messages = Vec::new();
    for target in TARGETS {
        messages.extend(proto_inventory::messages(&target.descriptors(root)?));
    }
    proto_inventory::check_classification(&messages)?;
    proto_inventory::secret_owners(&messages, proto_inventory::SECRET_FIELDS)?;
    println!("Secret inventory is current.");
    Ok(())
}

fn reset_dir(dir: &Path) -> anyhow::Result<()> {
    if dir.exists() {
        fs::remove_dir_all(dir).with_context(|| format!("failed to remove {}", dir.display()))?;
    }
    fs::create_dir_all(dir).with_context(|| format!("failed to create {}", dir.display()))?;
    Ok(())
}

/// Fails on any entry in `dir` that is not an expected generated file, so a stale output or
/// a new generated module cannot go unnoticed. Each entry must be a regular file, so that
/// writing it cannot follow a symlink.
#[expect(
    clippy::filetype_is_file,
    reason = "only a regular file is acceptable; `!is_dir()` would accept a symlink"
)]
pub(crate) fn ensure_only_files(dir: &Path, expected: &[&str]) -> anyhow::Result<()> {
    let mut unexpected = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("failed to read {}", dir.display()))? {
        let entry =
            entry.with_context(|| format!("failed to read an entry of {}", dir.display()))?;
        // The entry's own type: a symlink is not followed.
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed to inspect {}", entry.path().display()))?;
        let name = entry.file_name();
        if !expected.iter().any(|&file| name == file) {
            unexpected.push(name);
            continue;
        }
        ensure!(
            file_type.is_file(),
            "{} is not a regular file",
            entry.path().display()
        );
    }
    unexpected.sort();
    ensure!(
        unexpected.is_empty(),
        "unexpected files in {}: {unexpected:?}; expected only {expected:?}. \
         Delete stale output, or add a new generated module to its target in xtask.",
        dir.display()
    );
    Ok(())
}

pub(crate) fn rustfmt(program: &str, path: &Path, edition: &str) -> anyhow::Result<()> {
    let status = Command::new(program)
        .arg("--edition")
        .arg(edition)
        .arg(path)
        .status()
        .with_context(|| format!("failed to run {program} on {}", path.display()))?;
    ensure!(
        status.success(),
        "{program} failed on {} with {status}",
        path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(out_dir: &'static str) -> Target {
        Target {
            crate_name: "spiffe",
            include: "include",
            proto: "probe.proto",
            out_dir,
            outputs: &[],
            edition: "2021",
            transport: false,
            server_feature: None,
            type_urls: false,
        }
    }

    #[test]
    fn targets_must_not_share_an_output_directory() {
        check_distinct_out_dirs(TARGETS).unwrap();
        check_distinct_out_dirs(&[target("a/pb"), target("b/pb")]).unwrap();
        // The same directory, spelled with a trailing separator.
        let error = check_distinct_out_dirs(&[target("a/pb"), target("a/pb/")]).unwrap_err();
        assert!(
            error.to_string().contains("share the output directory"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_expected_output_must_be_a_regular_file() {
        let dir = std::env::temp_dir().join(format!("rust-spiffe-codegen-test-{}", process::id()));
        reset_dir(&dir).unwrap();
        let out_dir = dir.join("pb");
        fs::create_dir(&out_dir).unwrap();
        fs::write(dir.join("unrelated"), "").unwrap();
        std::os::unix::fs::symlink(dir.join("unrelated"), out_dir.join("expected.rs")).unwrap();

        let error = ensure_only_files(&out_dir, &["expected.rs"]).unwrap_err();
        assert!(error.to_string().contains("not a regular file"), "{error}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An empty `pb` directory next to a staged file.
    fn publish_fixture(name: &str) -> (PathBuf, PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rust-spiffe-{name}-test-{}", process::id()));
        reset_dir(&dir).unwrap();
        let out_dir = dir.join("pb");
        fs::create_dir(&out_dir).unwrap();
        let staged = dir.join("staged.rs");
        fs::write(&staged, "fresh").unwrap();
        (dir, out_dir, staged)
    }

    #[test]
    fn publishing_does_not_write_through_a_hard_link() {
        let (dir, out_dir, staged) = publish_fixture("publish-link");
        let unrelated = dir.join("unrelated");
        fs::write(&unrelated, "sentinel").unwrap();
        let committed = out_dir.join("output.rs");
        fs::hard_link(&unrelated, &committed).unwrap();

        publish(&staged, &committed).unwrap();

        assert_eq!(fs::read_to_string(&unrelated).unwrap(), "sentinel");
        assert_eq!(fs::read_to_string(&committed).unwrap(), "fresh");
        ensure_only_files(&out_dir, &["output.rs"]).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn publishing_preserves_an_existing_temporary_entry() {
        let (dir, out_dir, staged) = publish_fixture("publish-collision");
        let committed = out_dir.join("output.rs");
        fs::write(&committed, "old").unwrap();
        let temporary = committed.with_extension(format!("{}.tmp", process::id()));
        let unrelated = dir.join("unrelated");
        fs::write(&unrelated, "sentinel").unwrap();
        fs::hard_link(&unrelated, &temporary).unwrap();

        for source in [staged, dir.join("missing.rs")] {
            let error = publish(&source, &committed).unwrap_err();
            assert_eq!(
                error.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::AlreadyExists
            );
            assert_eq!(fs::read_to_string(&temporary).unwrap(), "sentinel");
            assert_eq!(fs::read_to_string(&unrelated).unwrap(), "sentinel");
            assert_eq!(fs::read_to_string(&committed).unwrap(), "old");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn failed_publish_keeps_the_output_and_leaves_no_temporary_file() {
        let (dir, out_dir, staged) = publish_fixture("publish-failure");
        let committed = out_dir.join("output.rs");
        fs::write(&committed, "old").unwrap();
        publish(&dir.join("missing.rs"), &committed).unwrap_err();
        assert_eq!(fs::read_to_string(&committed).unwrap(), "old");
        ensure_only_files(&out_dir, &["output.rs"]).unwrap();

        // The copy succeeds, but a file cannot be renamed over a directory.
        let blocked = out_dir.join("blocked.rs");
        fs::create_dir(&blocked).unwrap();
        fs::write(blocked.join("entry"), "").unwrap();
        publish(&staged, &blocked).unwrap_err();
        let mut names: Vec<_> = fs::read_dir(&out_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["blocked.rs", "output.rs"]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
