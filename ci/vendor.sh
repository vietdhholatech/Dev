#!/usr/bin/env bash
# Populate ./vendor from Cargo.lock so the build needs no registry access.
#
# Plan reference: docs/plans/bip39-offline-mnemonic-tool.md §10, §11.
#
# Run this once on a network-connected machine. Cargo verifies every downloaded
# crate against the SHA-256 checksum recorded in Cargo.lock, and `cargo vendor`
# writes a .cargo-checksum.json per crate that is re-verified on every later
# build. After this completes, all builds (including in an unshared network
# namespace) run --frozen --offline against local bytes only.
#
# `vendor/` and the generated `.cargo/config.toml` are intentionally not
# committed; see docs/SUPPLY_CHAIN.md for the rationale and how to change it.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

if [ ! -f Cargo.lock ]; then
  echo "vendor: Cargo.lock is missing. It is the pinning anchor and must be" >&2
  echo "        committed before vendoring." >&2
  exit 1
fi

echo "== vendoring from Cargo.lock (--locked: no version may change) =="
mkdir -p .cargo
cargo vendor --locked --versioned-dirs vendor > .cargo/config.toml

echo
echo "== wrote .cargo/config.toml =="
cat .cargo/config.toml

echo
echo "== verifying the offline build now works =="
cargo build --workspace --frozen --offline

echo
echo "vendor: ready. Builds are now offline; try:"
echo "  ci/no-network.sh cargo build --workspace --frozen --offline"
