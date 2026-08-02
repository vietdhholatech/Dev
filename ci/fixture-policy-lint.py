#!/usr/bin/env python3
"""Fail the build if a usable recovery phrase appears anywhere in the tree.

Plan reference: docs/plans/bip39-offline-mnemonic-tool.md §9.6.

The rule this enforces: no real, usable mnemonic in source, docs, tests,
fixtures, screenshots or CI output. Only two things may look like a phrase:

  * the vendored official vector files, which are public, burned by design, and
    listed in ALLOWED_PATHS below; and
  * text explicitly marked as a non-production fixture with the marker
    ``INVALID -- NON-PRODUCTION`` on or near the same line.

Detection is deliberately structural rather than clever: tokenize on
non-letters, lowercase, and flag any run of >= MIN_RUN consecutive tokens that
are all BIP-39 English words. Ordinary English prose does not sustain such a run
because articles and prepositions ("the", "a", "of", "and", "to", "is") are not
on the list.

This script prints file paths, line numbers and run lengths. It never prints the
matched words -- a linter that echoes the secret it found would defeat itself.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WORDLIST = REPO / "crates" / "bip39-core" / "wordlist" / "english.txt"

# A 12-word phrase is the shortest valid BIP-39 mnemonic, so that is the
# threshold at which a run becomes potentially usable.
MIN_RUN = 12

# Marker that designates deliberately invalid demo material. Accepted with
# either an ASCII double hyphen or a Unicode em dash.
MARKER = re.compile(r"INVALID\s*(?:--|—|-)\s*NON-PRODUCTION", re.IGNORECASE)

# How far above a hit the marker may appear (allows a marker on a heading line
# above a fenced block rather than on every line inside it).
MARKER_LOOKBACK_LINES = 12

# Paths exempt from the scan, relative to the repo root.
ALLOWED_PATHS = {
    "tests-vectors/vectors.json",
    "tests-vectors/vectors-bitcoinjs.json",
    "crates/bip39-core/wordlist/english.txt",
    "ci/fixture-policy-lint.py",
}

SKIP_DIRS = {".git", "target", "vendor", "node_modules", ".venv", "fuzz/corpus"}

# Binary and archive extensions are skipped; a phrase hidden in a binary blob is
# a different problem than the accidental-commit one this lint addresses.
SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".ico", ".zip", ".gz",
    ".xz", ".zst", ".tar", ".wasm", ".bin", ".so", ".dylib", ".dll", ".exe",
}

TOKEN = re.compile(r"[a-z]+")


def load_wordlist() -> set[str]:
    if not WORDLIST.is_file():
        sys.exit(f"fixture-policy-lint: wordlist not found at {WORDLIST}")
    return {w for w in WORDLIST.read_text(encoding="utf-8").split() if w}


def iter_files() -> list[Path]:
    out = []
    for path in REPO.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(REPO)
        parts = rel.parts
        if any(p in SKIP_DIRS for p in parts):
            continue
        if str(rel).startswith(tuple(SKIP_DIRS)):
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        if str(rel) in ALLOWED_PATHS:
            continue
        out.append(path)
    return out


def scan(path: Path, words: set[str]) -> list[tuple[int, int]]:
    """Return (line_number, run_length) for each unmarked phrase-like run."""
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return []  # not text we can meaningfully scan
    return scan_text(text, words)


def scan_text(text: str, words: set[str]) -> list[tuple[int, int]]:
    lines = text.splitlines()
    hits: list[tuple[int, int]] = []

    # Tokenize the whole file, tracking which line each token started on, so a
    # phrase wrapped across lines is still caught.
    tokens: list[tuple[str, int]] = []
    for lineno, line in enumerate(lines, start=1):
        for m in TOKEN.finditer(line.lower()):
            tokens.append((m.group(0), lineno))

    run_start = 0
    i = 0
    while i <= len(tokens):
        at_end = i == len(tokens)
        if not at_end and tokens[i][0] in words:
            i += 1
            continue
        run_len = i - run_start
        if run_len >= MIN_RUN:
            start_line = tokens[run_start][1]
            lo = max(0, start_line - 1 - MARKER_LOOKBACK_LINES)
            context = "\n".join(lines[lo:start_line])
            if not MARKER.search(context):
                hits.append((start_line, run_len))
        i += 1
        run_start = i
    return hits


def selftest(words: set[str]) -> int:
    """Prove the detector actually fires, and that the marker suppresses it.

    A lint nobody has watched fail is indistinguishable from a lint that cannot
    fail. These cases run in memory: no phrase-shaped bytes are ever written to
    disk, not even temporarily.

    The probe string is the word "abandon" twelve times. That is twelve
    consecutive wordlist words -- enough to trip the detector -- while being a
    checksum-invalid, unusable sequence. (The all-zero-entropy official vector
    ends in a different word, so this repetition cannot be a valid mnemonic.)
    """
    probe = " ".join(["abandon"] * MIN_RUN)
    cases = [
        ("bare run is flagged", probe, 1),
        ("marker on same line suppresses", f"{probe}  # INVALID -- NON-PRODUCTION", 0),
        ("marker on line above suppresses", f"INVALID -- NON-PRODUCTION\n{probe}", 0),
        ("em-dash marker suppresses", f"INVALID — NON-PRODUCTION\n{probe}", 0),
        ("short run is not flagged", " ".join(["abandon"] * (MIN_RUN - 1)), 0),
        ("non-wordlist token breaks the run",
         " ".join(["abandon"] * 6 + ["zzzz"] + ["abandon"] * 6), 0),
        ("run split across lines is still caught", probe.replace(" ", "\n", 5), 1),
    ]
    failures = 0
    for label, text, expected in cases:
        got = len(scan_text(text, words))
        ok = got == expected
        print(f"  [{'PASS' if ok else 'FAIL'}] {label} (expected {expected} hit(s), got {got})")
        if not ok:
            failures += 1
    print(f"fixture-policy-lint selftest: {failures} failure(s)")
    return 1 if failures else 0


def main() -> int:
    words = load_wordlist()

    if "--selftest" in sys.argv[1:]:
        print("fixture-policy-lint selftest: verifying the detector fires")
        return selftest(words)

    failures = 0
    scanned = 0
    for path in sorted(iter_files()):
        scanned += 1
        for lineno, run_len in scan(path, words):
            rel = path.relative_to(REPO)
            print(
                f"FAIL {rel}:{lineno}: {run_len} consecutive BIP-39 words "
                f"with no 'INVALID -- NON-PRODUCTION' marker within "
                f"{MARKER_LOOKBACK_LINES} lines above"
            )
            failures += 1

    print(f"fixture-policy-lint: scanned {scanned} files, {failures} violation(s)")
    if failures:
        print(
            "\nA usable recovery phrase must never be committed. If this is demo "
            "material,\nmake it checksum-invalid and mark it "
            "'INVALID -- NON-PRODUCTION'."
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
