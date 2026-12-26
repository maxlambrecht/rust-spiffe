# Fuzz targets as <crate fuzz dir>:<target>:<default -max_len>.
# The max_len fits the input: several DER certificates for the chain targets,
# a Workload API response with an SVID, key and bundle for the response targets.
FUZZ_TARGETS := \
	spiffe/fuzz:fuzz_spiffe_id_parse:2048 \
	spiffe/fuzz:fuzz_trust_domain_parse:2048 \
	spiffe/fuzz:fuzz_x509_svid_parse:4096 \
	spiffe/fuzz:fuzz_jwt_and_jwks_parse:4096 \
	spiffe/fuzz:fuzz_jwt_verify:4096 \
	spiffe/fuzz:fuzz_verify_chain:8192 \
	spiffe/fuzz:fuzz_workload_api_x509_response:8192 \
	spiffe/fuzz:fuzz_workload_api_jwt_response:4096 \
	spiffe-rustls/fuzz:fuzz_rustls_verifiers:8192

# Default fuzzing duration (seconds) per target.
# Keep this short to preserve fast developer feedback.
#
# Override for deeper fuzzing:
#   FUZZ_SECONDS=300 make fuzz
#   FUZZ_SECONDS=1800 make fuzz
FUZZ_SECONDS ?= 60
# Leave empty to use each target's default above.
FUZZ_MAX_LEN ?=
FUZZ_DICT ?= $(CURDIR)/spiffe/fuzz/fuzz.dict

# Nightly toolchain for every fuzz recipe.
# CI exports a pinned nightly such as nightly-2026-10-01.
# Local runs default to the rolling nightly channel.
FUZZ_TOOLCHAIN ?= nightly

# Cargo triple passed to cargo-fuzz with --target.
# Leave unset to use the fuzz toolchain's host triple. That keeps macOS on
# Darwin and glibc Linux on the matching linux-gnu triple.
#
# cargo-fuzz otherwise defaults to the triple it was compiled for. Its Linux
# release binary is x86_64-unknown-linux-musl, and AddressSanitizer cannot
# link musl's statically linked libc.
FUZZ_TARGET ?=

# Shell fragment that sets `toolchain` and `target`.
# Expand it in one backslash-continued recipe after `set -euo pipefail`.
FUZZ_RESOLVE = \
	toolchain='$(FUZZ_TOOLCHAIN)'; \
	if [ -n '$(FUZZ_TARGET)' ]; then \
		target='$(FUZZ_TARGET)'; \
	elif ! target="$$(rustc "+$${toolchain}" --print host-tuple 2>/dev/null)"; then \
		target="$$(rustc "+$${toolchain}" -vV | awk '/^host: / { print $$2 }')"; \
	fi; \
	case "$${target}" in \
		*-linux-musl*) \
			printf '%s\n' "error: AddressSanitizer cannot link musl target '$${target}' (libc is statically linked)." >&2; \
			printf '%s\n' "error: set FUZZ_TARGET to the matching linux-gnu triple (CI uses x86_64-unknown-linux-gnu)." >&2; \
			exit 1 ;; \
		'') \
			printf '%s\n' "error: failed to resolve a fuzz target triple for toolchain '$${toolchain}'." >&2; \
			exit 1 ;; \
	esac; \
	printf '%s\n' "==> fuzz toolchain $${toolchain}"; \
	printf '%s\n' "==> fuzz target $${target}"; \
	rustc "+$${toolchain}" -vV | awk '/^(release|host): /'

.PHONY: fuzz-setup fuzz-build fuzz-seed
fuzz-setup:
	@command -v cargo-fuzz >/dev/null 2>&1 || cargo '+$(FUZZ_TOOLCHAIN)' install cargo-fuzz --locked

# Splits a FUZZ_TARGETS entry into `dir`, `name` and `default_max_len`.
FUZZ_SPLIT_ENTRY = \
	IFS=: read -r dir name default_max_len <<<"$${entry}"

fuzz-build: fuzz-setup
	@set -euo pipefail; \
	$(FUZZ_RESOLVE); \
	for entry in $(FUZZ_TARGETS); do \
		$(FUZZ_SPLIT_ENTRY); \
		printf '%s\n' "==> build fuzz target $${name} ($${dir})"; \
		(cd "$${dir}" && cargo "+$${toolchain}" fuzz build "$${name}" --target "$${target}"); \
	done

# Compile and lint every fuzz target with clippy, warnings denied, on the
# current toolchain, without cargo-fuzz or sanitizers. `--cfg fuzzing` enables
# the crate hooks the targets call, which no other build compiles, so CI runs
# this on every pull request.
FUZZ_DIRS := $(sort $(foreach entry,$(FUZZ_TARGETS),$(firstword $(subst :, ,$(entry)))))

.PHONY: fuzz-check
fuzz-check:
	@set -euo pipefail; \
	for dir in $(FUZZ_DIRS); do \
		printf '%s\n' "==> check fuzz targets ($${dir})"; \
		RUSTFLAGS='--cfg fuzzing' CARGO_TARGET_DIR='$(CURDIR)/target/fuzz-check' \
			cargo clippy --locked --bins --manifest-path "$${dir}/Cargo.toml" -- -D warnings; \
	done

# Seed corpora from the test fixtures (see spiffe/fuzz/seed_corpus.py).
# Corpora are not checked in; reseeding adds no duplicates.
fuzz-seed:
	@python3 spiffe/fuzz/seed_corpus.py

.PHONY: fuzz
fuzz: fuzz-setup fuzz-seed
	@set -euo pipefail; \
	$(FUZZ_RESOLVE); \
	for entry in $(FUZZ_TARGETS); do \
		$(FUZZ_SPLIT_ENTRY); \
		max_len='$(FUZZ_MAX_LEN)'; \
		if [ -z "$${max_len}" ]; then max_len="$${default_max_len}"; fi; \
		printf '%s\n' "==> fuzz $${name} ($(FUZZ_SECONDS)s, max_len=$${max_len}, dict=$(FUZZ_DICT))"; \
		(cd "$${dir}" && cargo "+$${toolchain}" fuzz run "$${name}" --target "$${target}" -- \
			-max_total_time=$(FUZZ_SECONDS) \
			-max_len="$${max_len}" \
			-dict='$(FUZZ_DICT)'); \
	done
