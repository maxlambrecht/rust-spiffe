#!/usr/bin/env python3
"""Compiles the Rust blocks of the READMEs and guides as a reader would, and runs the tests
of the guides in TESTS.

Each block goes through `cargo check` exactly as its document shows it, in a crate
outside the workspace that has the dependencies of the TOML block above it. A block with
a `main` is a whole program; any other is the body of an async function that returns
`Result<(), Box<dyn std::error::Error>>`. If a block needs more than that, say what in
CONTEXT. The blocks of a guide in TESTS are one test file, and go through `cargo test`.

    examples.py              against this checkout, with the versions in Cargo.lock
    examples.py --published  against crates.io, with the newest versions
    examples.py --lock       update Cargo.lock: the workspace's versions, and the newest
                             of the crates that only the documents use

The crates go to target/doc-examples. A block keeps its line number there, so
`spiffe-readme-55.rs:60` in an error is line 60 of spiffe/README.md.
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK = Path(__file__).resolve().parent / "Cargo.lock"
OUT = ROOT / "target/doc-examples"
CARGO = os.environ.get("CARGO", "cargo")

CRATES = ["spiffe", "spiffe-rustls", "spiffe-rustls-tokio", "spire-api"]
# The READMEs, and every guide in docs/ that git doesn't ignore. The migration guides
# show code of older versions.
LIST = ["git", "ls-files", "--cached", "--others", "--exclude-standard", ":(glob)docs/*.md"]
GUIDES = subprocess.run(LIST, cwd=ROOT, check=True, capture_output=True, text=True).stdout
DOCUMENTS = ["README.md", *(f"{crate}/README.md" for crate in CRATES)] + [
    guide for guide in GUIDES.splitlines() if not guide.startswith("docs/migration-")
]

# The guides whose Rust blocks are one test file, in the order of the document.
TESTS = {"docs/testing-without-spire.md"}

GUIDE = "docs/spiffe-rustls-integrations.md"
EXAMPLES = ROOT / "spiffe-rustls-grpc-examples"
SOURCE = "source: spiffe::X509Source"


def rest_of_program(name, *shown):
    """An example program without its first lines, up to `mod limited_stream;`, and
    without the items that the document shows."""
    text = (EXAMPLES / f"src/bin/{name}.rs").read_text().split("mod limited_stream;\n")[1]
    for item in shown:
        pattern = rf"^(?:(?:///|#\[)[^\n]*\n)*{re.escape(item)}.*?^}}\n"
        text, found = re.subn(pattern, "", text, flags=re.S | re.M)
        if found != 1:
            sys.exit(f"error: {name}.rs has no single item that starts with `{item}`")
    return text


# The languages of blocks that aren't built. Any other tag, or none, is an error, so that
# a mistyped one can't hide a Rust block.
OTHER_LANGUAGES = {"bash", "text", "toml"}

# Documents without a TOML block, and the document whose first one their blocks use.
INSTALL = {"docs/observability.md": "spiffe/README.md"}

# What the blocks of a section need from their surroundings, by document and heading:
#   args       values that the text says the reader has
#   after      an earlier section whose blocks these continue
#   setup      code that the text says the block leaves out
#   commented  use the commented-out line with this text, not the active one for that crate
#   features   the features of `spiffe` that the text names
#   prose      crates whose dependency line is in the text, not in the TOML block
#   deps       dependencies that the document leaves to the reader
CONTEXT = {
    ("spiffe/README.md", "JWT-SVIDs"): {"commented": '["jwt-source"]'},
    ("spiffe/README.md", "Validate a token you receive"): {
        "commented": '["jwt-source", "jwt-verify-rust-crypto"]'
    },
    ("spiffe/README.md", "Workload API client"): {
        "features": '"workload-api"',
        "prose": ["futures-util"],
    },
    ("spiffe/README.md", "Verifying an X.509-SVID chain"): {
        "features": '"x509-source", "x509-verify"',
        "deps": 'rustls = "0.23"',
        "args": f"{SOURCE}, provider: rustls::crypto::CryptoProvider, "
        "peer_chain: Vec<rustls::pki_types::CertificateDer<'static>>",
    },
    ("spiffe-rustls/README.md", "One-way TLS"): {
        "args": "server_source: spiffe::X509Source, client_source: spiffe::X509Source"
    },
    ("spiffe-rustls/README.md", "Rotation and shutdown"): {"args": SOURCE},
    ("spiffe-rustls/README.md", "Builder options"): {"args": SOURCE},
    ("spiffe-rustls/README.md", "Your own rustls configuration"): {
        "args": SOURCE,
        "deps": 'rustls = "0.23"',
    },
    ("spiffe-rustls/README.md", "Crypto provider"): {"deps": 'rustls = "0.23"'},
    ("spiffe-rustls/README.md", "Another provider: OpenSSL"): {"args": SOURCE},
    ("spire-api/README.md", "Streaming updates"): {
        "after": "Quick start",
        "prose": ["futures-util"],
    },
    ("spire-api/README.md", "JWT-SVIDs"): {"after": "Quick start"},
    (GUIDE, "tonic server"): {
        "args": "listener: tokio::net::TcpListener, acceptor: spiffe_rustls_tokio::TlsAcceptor",
        "setup": rest_of_program(
            "grpc_server_mtls_incoming",
            "struct SpiffeConnection ",
            "impl Connected for SpiffeConnection ",
            "async fn accept_loop(",
            "async fn main(",
        ),
    },
}

# The example programs that the document says a section's TOML block builds.
PROGRAMS = {
    (GUIDE, "axum or hyper server"): ["axum_server_mtls"],
    (GUIDE, "tonic server"): ["grpc_server_mtls_incoming"],
    (GUIDE, "tonic client"): ["grpc_client_mtls_connector"],
    (GUIDE, "With `tonic-rustls`"): ["grpc_server_mtls", "grpc_client_mtls"],
}

MANIFEST = """\
[package]
name = "{name}"
version = "0.0.0"
edition = "2024"

[lints.rust]
unused = "allow"
unfulfilled_lint_expectations = "allow"

{install}"""


def slug(text):
    return re.sub(r"\W+", "-", text.lower().replace(".md", "")).strip("-")


def fenced_blocks(document):
    """Yields (language, section, line, text) for each fenced block."""
    fence = section = None
    for number, line in enumerate((ROOT / document).read_text().splitlines(), 1):
        mark = re.match(r" *(```+|~~~+) *(\w*)", line)
        if fence:
            if mark and mark[1].startswith(fence) and not mark[2]:
                yield language, section, start, "\n".join(lines) + "\n"
                fence = None
            else:
                lines.append(line)
        elif mark:
            fence, language, start, lines = mark[1], mark[2].lower(), number + 1, []
        elif re.match(r"#+ ", line):
            section = line.lstrip("#").strip()
    if fence:
        sys.exit(f"error: {document}:{start - 1}: this block has no end")


def test_file(blocks):
    """The same blocks, with the Rust ones joined, each on the lines it has in the document."""
    rust = [block for block in blocks if block[0] in ("rust", "rs")]
    language, section, start, _ = rust[0]
    text = ""
    for _, _, line, block in rust:
        text += "\n" * (line - start - text.count("\n")) + block
    others = [block for block in blocks if block not in rust]
    return [*others, (language, section, start, text + "fn main() {}\n")]


def dependencies(document, install, context):
    """The document's TOML block, with what the context changes in it."""
    if "commented" in context:
        wanted = context["commented"]
        lines = [line[2:] for line in install.splitlines() if line.startswith("# ")]
        chosen = [line for line in lines if wanted in line]
        if len(chosen) != 1:
            sys.exit(f"error: {document}: no single commented-out line with {wanted}")
        line = chosen[0]
        crate = line.split(" = ")[0]
        install = re.sub(rf"^{crate} = .*", lambda _: line, install, flags=re.M)
    if "features" in context:
        features = rf"\g<1>[{context['features']}]"
        install = re.sub(r"^(spiffe = .*features = )\[.*?\]", features, install, flags=re.M)
    added = [context["deps"]] if "deps" in context else []
    for crate in context.get("prose", []):
        line = re.search(rf"`({crate} = .+?)`", (ROOT / document).read_text())
        if not line:
            sys.exit(f"error: {document}: the text has no `{crate} = ...` line")
        added.append(line[1])
    return install.replace("[dependencies]\n", "\n".join(["[dependencies]", *added, ""]), 1)


def program(blocks, context, deps):
    """The blocks as a program, each on the lines it has in the document."""
    if re.search(r"^(async )?fn main\(", blocks[-1][1], re.M):
        text, end = "", ""
    else:
        module = "mod limited_stream;\n" if "setup" in context else ""
        text = (
            f"{module}async fn example({context.get('args', '')}) "
            f"-> Result<(), Box<dyn std::error::Error>> {{\n{context.get('setup', '')}"
        )
        runtime = "#[tokio::main]\nasync " if re.search(r"^tokio = ", deps, re.M) else ""
        end = f"Ok(())\n}}\n{runtime}fn main() {{}}\n"
    for line, block in blocks:
        text += "\n" * (line - 1 - text.count("\n")) + block
    return text + end


def collect(published):
    """Returns {dependencies: (crate name, {program name: code})}, and the example count."""
    crates, sections, count = {}, set(), 0
    for document in DOCUMENTS:
        blocks = list(fenced_blocks(document))
        if document in TESTS:
            blocks = test_file(blocks)
        installs = {}  # line of the TOML block: whether something is built with it
        install = install_line = None
        if document in INSTALL:
            other = fenced_blocks(INSTALL[document])
            install = next(text for language, _, _, text in other if language == "toml")
        for language, section, line, text in blocks:
            key = (document, section)
            sections.add(key)
            if language == "toml" and "[dependencies]" in text:
                deps, install, install_line = text, text, line
                installs[line] = key in PROGRAMS
                programs = {
                    name: (EXAMPLES / f"src/bin/{name}.rs").read_text()
                    for name in PROGRAMS.get(key, [])
                }
            elif language in ("rust", "rs"):
                name = f"{slug(document)}-{line}"
                context = CONTEXT.get(key, {})
                if not install:
                    sys.exit(f"error: {document}:{line}: no TOML block above; see INSTALL")
                installs[install_line] = True
                after = context.get("after")
                before = [b[2:] for b in blocks if b[:2] == (language, after)]
                deps = dependencies(document, install, context)
                programs = {name: program([*before, (line, text)], context, deps)}
            elif language in OTHER_LANGUAGES:
                continue
            else:
                tag = f"`{language}`" if language else "no language"
                sys.exit(
                    f"error: {document}:{line - 1}: this block has {tag}; tag Rust code as `rust`, "
                    "or add the language to OTHER_LANGUAGES in this script"
                )
            if published and "unreleased" in (deps + "".join(programs.values())).lower():
                print(f"skipped, needs an unreleased version: {document}:{line}")
                continue
            if programs:
                crate = crates.setdefault(deps, (f"{slug(document)}-{slug(section)}", {}))
                crate[1].update(programs)
                count += language != "toml"
        for line, used in installs.items():
            if not used:
                sys.exit(f"error: {document}:{line}: nothing is built with this TOML block")
    stale = (CONTEXT.keys() | PROGRAMS.keys()) - sections
    if stale:
        sys.exit(f"error: in CONTEXT or PROGRAMS, but not in the documents: {sorted(stale)}")
    return crates, count


def write(crates, published):
    shutil.rmtree(OUT, ignore_errors=True)
    for deps, (name, programs) in crates.items():
        bins = OUT / name / "src/bin"
        bins.mkdir(parents=True)
        (OUT / name / "Cargo.toml").write_text(MANIFEST.format(name=name, install=deps))
        for program_name, code in programs.items():
            (bins / f"{program_name}.rs").write_text(code)
        shutil.copytree(EXAMPLES / "src/bin/limited_stream", bins / "limited_stream")
        if "[build-dependencies]" in deps:
            shutil.copy(EXAMPLES / "build.rs", OUT / name)
            shutil.copytree(EXAMPLES / "proto", OUT / name / "proto")
    workspace = '[workspace]\nresolver = "3"\nmembers = ["*"]\n'
    if not published:
        workspace += "\n[patch.crates-io]\n"
        workspace += "".join(f'{crate} = {{ path = "../../{crate}" }}\n' for crate in CRATES)
    (OUT / "Cargo.toml").write_text(workspace)


def registry_packages(lock):
    """The packages that the lock file takes from crates.io."""
    return set(re.findall(r'^name = "(.+)"\nversion = "(.+)"\nsource = ', lock.read_text(), re.M))


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "--local"
    if mode not in ("--local", "--published", "--lock") or len(sys.argv) > 2:
        sys.exit(__doc__)
    published = mode == "--published"
    crates, count = collect(published)
    write(crates, published)

    lock = OUT / "Cargo.lock"
    if not published:
        shutil.copy(ROOT / "Cargo.lock" if mode == "--lock" else LOCK, lock)
    resolve = [CARGO, "metadata", "--format-version=1"]
    if subprocess.run(resolve, cwd=OUT, stdout=subprocess.DEVNULL).returncode:
        sys.exit("error: cargo can't resolve the dependencies of the documents")
    packages = registry_packages(lock)
    if published:
        print("built with:", *(f"{n} {v}" for n, v in sorted(packages) if n in CRATES))
    elif any(name in CRATES for name, _ in packages):
        sys.exit("error: a document asks for another version of our crates than this checkout's")
    elif mode == "--lock":
        shutil.copy(lock, LOCK)
        return
    elif new := packages - registry_packages(LOCK):
        print("error: not in doc-checks/Cargo.lock:", *(f"{n} {v}" for n, v in sorted(new)))
        sys.exit("Run `make doc-examples-lock` and commit the result.")

    failed = []
    environment = {**os.environ, "CARGO_TARGET_DIR": str(ROOT / "target")}
    for name, programs in crates.values():
        print(f"==> {name}: {', '.join(programs)}", flush=True)
        tests = name.startswith(tuple(map(slug, TESTS)))
        command = ["test", "--no-fail-fast"] if tests else ["check", "--keep-going"]
        # One crate at a time, so that the features of one don't reach another.
        build = [CARGO, *command, "--quiet", "--package", name]
        if subprocess.run(build, cwd=OUT, env=environment).returncode:
            failed.append(name)
    if failed:
        print("error: these don't build, or their tests fail:", *failed)
        sys.exit("If a block needs something that its text gives, add it to CONTEXT in this script.")
    print(f"{count} examples pass")


if __name__ == "__main__":
    main()
