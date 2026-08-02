#!/usr/bin/env bash
# Verify that every vendored data file still matches its recorded provenance.
#
# Plan reference: docs/plans/bip39-offline-mnemonic-tool.md §5, §9.1.
#
# The digests below are the single source of truth in CI. They must agree with
# the values recorded in the two PROVENANCE.md files and, for the wordlist, with
# WORDLIST_SHA256 in crates/bip39-core/src/wordlist.rs. Changing any of them is
# a reviewed change requiring a PROVENANCE.md update in the same commit -- there
# is no legitimate reason for these files to ever differ.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

expected() {
  cat <<'EOF'
2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda  crates/bip39-core/wordlist/english.txt
fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8  tests-vectors/vectors.json
f82223a28bbc687237f269627a7d83319514796dd13d99eeb324345415f169d5  tests-vectors/vectors-bitcoinjs.json
EOF
}

echo "== vendored data digests =="
if ! expected | sha256sum --check --strict -; then
  echo
  echo "verify-provenance: FAILED"
  echo "A vendored data file does not match its pinned digest. Do not 'fix' this"
  echo "by updating the digest: re-fetch from the pinned upstream commit recorded"
  echo "in the relevant PROVENANCE.md and find out why the bytes differ."
  exit 1
fi

echo
echo "== digest constant in source agrees with the pinned wordlist digest =="
# Re-derive the byte array literal from the file and diff it against the source
# constant, so the Rust constant cannot drift from this script.
derived="$(sha256sum crates/bip39-core/wordlist/english.txt | cut -d' ' -f1)"
in_source="$(
  sed -n '/pub const WORDLIST_SHA256/,/];/p' crates/bip39-core/src/wordlist.rs \
    | grep -oE '0x[0-9a-f]{2}' | sed 's/0x//' | tr -d '\n'
)"
if [ "$derived" != "$in_source" ]; then
  echo "FAIL  WORDLIST_SHA256 in wordlist.rs does not match the wordlist file"
  echo "      file:   $derived"
  echo "      source: $in_source"
  exit 1
fi
echo "ok    WORDLIST_SHA256 matches ($derived)"

echo
echo "== provenance records exist and cite their upstream commits =="
for doc in crates/bip39-core/wordlist/PROVENANCE.md tests-vectors/PROVENANCE.md; do
  if [ ! -f "$doc" ]; then
    echo "FAIL  missing $doc"; exit 1
  fi
  if ! grep -qE '\b[0-9a-f]{40}\b' "$doc"; then
    echo "FAIL  $doc records no 40-hex upstream commit"; exit 1
  fi
  echo "ok    $doc"
done

echo
echo "verify-provenance: all checks passed"
