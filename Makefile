.PHONY: build check test audit doc lint fmt fmt-check toolchain clean distclean

# Kept in sync with .github/workflows/ci.yaml: `make test` runs the same checks
# as CI (plus the docs build), so a green `make test` means a green CI run.
WASM_TARGET ?= wasm32-unknown-unknown
CLIPPY_FLAGS := --all-targets --all-features -- -D warnings -W clippy::pedantic

build:
	cargo build --all-features

check:
	cargo check --all-features
	cargo check --no-default-features
	cargo check --no-default-features --target $(WASM_TARGET)
	cargo check

audit:
	cargo audit --deny warnings

# CI always installs the latest stable Rust.  A local stable that lags behind
# silently misses newly added clippy lints — Rust 1.101 added
# clippy::try_from_instead_of_from_str, which CI failed on but an older local
# toolchain could not see.  Refreshing first is what keeps `make test` honest.
toolchain:
	@if command -v rustup >/dev/null 2>&1; then \
		rustup update stable --no-self-update; \
		rustup target add --toolchain stable $(WASM_TARGET); \
	else \
		echo "warning: rustup not found; cannot confirm the toolchain matches CI" >&2; \
	fi

test: toolchain fmt-check audit
	cargo test --all-features
	cargo clippy $(CLIPPY_FLAGS)
	cargo check --no-default-features
	cargo check --no-default-features --target $(WASM_TARGET)
	RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps

doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps

lint:
	cargo clippy --all-features -- -D warnings
	mdl *.md doc/*.md

fmt:
	cargo fmt

fmt-check:
	cargo fmt --all --check


clean:
	cargo clean

distclean: clean
	rm -rf Cargo.lock
