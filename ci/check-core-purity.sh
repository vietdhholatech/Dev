#!/usr/bin/env bash
# Enforce the crate boundaries that the security posture depends on.
#
# Plan reference: docs/plans/bip39-offline-mnemonic-tool.md §4, §6.1.
#
# These are grep gates, not proofs. They exist to make a boundary violation loud
# at review time; the structural guarantee comes from bip39-core being
# no_std-compatible (checked separately by `cargo check --no-default-features`),
# which makes most of this simply unavailable.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_SRC="$REPO/crates/bip39-core/src"
CLI_MANIFEST="$REPO/crates/bip39-cli/Cargo.toml"
fails=0

fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails + 1)); }
pass() { printf 'ok    %s\n' "$1"; }

# Scope: library sources only. Unit tests live inside these files, so patterns
# are matched outside `#[cfg(test)]` usage by excluding the std-only test module
# via a targeted allowlist where needed.
check_absent() {
  local label="$1" pattern="$2"
  if grep -rInE --include='*.rs' "$pattern" "$CORE_SRC" \
      | grep -vE '^\s*//' | grep -vE '(^|/)[^:]*:[0-9]+:\s*//' >/dev/null 2>&1; then
    fail "$label"
    grep -rInE --include='*.rs' "$pattern" "$CORE_SRC" | grep -vE ':[0-9]+:\s*//' | sed 's/^/      /'
  else
    pass "$label"
  fi
}

echo "== bip39-core must perform no I/O =="
check_absent "no std::fs in core"           '\bstd::fs\b'
check_absent "no std::net in core"          '\bstd::net\b'
check_absent "no std::env in core"          '\bstd::env\b'
check_absent "no std::process in core"      '\bstd::process\b'
check_absent "no std::time/SystemTime"      '\b(std::time|SystemTime|Instant::now)\b'

echo
echo "== bip39-core must never log or print =="
# `write!`/`fmt::Formatter` are permitted: Display on a *non-secret* error type
# is how the CLI renders it. Secret types get a redacted Debug and no Display.
check_absent "no println!/eprintln!"        '\b(println|eprintln)!'
check_absent "no dbg!/print!"               '\b(dbg|print|eprint)!'
check_absent "no log/tracing macros"        '\b(log|tracing)::(trace|debug|info|warn|error)'

echo
echo "== unsafe code =="
# Exclude comment lines: the word "unsafe" legitimately appears in prose
# explaining why a given approach was NOT taken. The compiler is the real
# enforcement here -- the crate declares unsafe_code = "forbid" -- and this grep
# is only a fast, readable second opinion.
if grep -rInE --include='*.rs' '\bunsafe\b' "$CORE_SRC" | grep -vE ':[0-9]+:\s*(//|\*)' >/dev/null 2>&1; then
  fail "no unsafe in core (crate declares unsafe_code = \"forbid\")"
else
  pass "no unsafe in core"
fi

echo
echo "== release binary must not enable the deterministic entropy source =="
if grep -nE 'bip39-core.*features' "$CLI_MANIFEST" >/dev/null 2>&1; then
  fail "bip39-cli enables bip39-core features (test-vectors must never ship)"
  grep -nE 'bip39-core.*features' "$CLI_MANIFEST" | sed 's/^/      /'
else
  pass "bip39-cli enables no bip39-core features"
fi

# Belt and braces: ask cargo what the release feature set actually resolves to.
if command -v cargo >/dev/null 2>&1; then
  if cargo tree -p bip39-cli -e features 2>/dev/null | grep -q 'feature "test-vectors"'; then
    fail "resolved bip39-cli feature graph contains test-vectors"
  else
    pass "resolved bip39-cli feature graph excludes test-vectors"
  fi
fi

echo
if [ "$fails" -ne 0 ]; then
  echo "check-core-purity: $fails violation(s)"
  exit 1
fi
echo "check-core-purity: all checks passed"
