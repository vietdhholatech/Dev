#!/usr/bin/env bash
# Regenerate ci/snapshots/cargo-tree.txt.
#
# Plan reference: docs/plans/bip39-offline-mnemonic-tool.md §10.
#
# Run this after any intentional dependency change, then record what changed and
# why in docs/SUPPLY_CHAIN.md. CI re-runs this and fails on any diff, so an
# unreviewed transitive dependency cannot slip in.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
OUT="ci/snapshots/cargo-tree.txt"

{
  cat <<'EOF'
# Dependency tree snapshot -- ci/snapshots/cargo-tree.txt
#
# Regenerate with: ci/update-tree-snapshot.sh
# A diff here fails CI until the change is reviewed and recorded in
# docs/SUPPLY_CHAIN.md. That is the point: a new transitive dependency must be a
# deliberate, visible decision, not a silent one.
#
# The RUNTIME tree is the security-critical one: those crates are linked into
# the binary that touches entropy. Dev-only crates are listed separately because
# they still execute on developer and CI machines.

================================================================================
RUNTIME TREE  (cargo tree --workspace --all-features --edges normal,build)
Everything here can end up in a shipped binary.
================================================================================
EOF
  cargo tree --workspace --all-features --edges normal,build --offline

  cat <<'EOF'

================================================================================
DEV-ONLY ADDITIONS  (crates reachable only via dev-dependencies)
Never linked into a release binary; still run during `cargo test`.
================================================================================
EOF
  # Set difference: full tree (incl. dev edges) minus the runtime tree.
  comm -13 \
    <(cargo tree --workspace --all-features --edges normal,build --offline --prefix none \
        | sed 's/ (\*)$//' | sort -u) \
    <(cargo tree --workspace --all-features --edges normal,build,dev --offline --prefix none \
        | sed 's/ (\*)$//' | sort -u)
} > "$OUT"

echo "wrote $OUT"
