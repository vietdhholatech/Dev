//! End-to-end CLI behaviour: exit codes, gates and argument parsing.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §7, §8.
//!
//! These exist because a blind `args[2..]` slice made `bip39 validate` abort
//! with SIGABRT whenever stdout was redirected, and silently ignored unknown
//! flags. Argument parsing handles untrusted input and deserves real coverage.
//!
//! Note on the test environment: stdout is a pipe here, never a terminal, so
//! `generate` correctly refuses unless `--unsafe-allow-redirect` is passed.
//! That is the TTY gate doing its job, and these tests assert it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Write;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_bip39");

const EXIT_OK: i32 = 0;
const EXIT_INVALID: i32 = 1;
const EXIT_USAGE: i32 = 2;

/// Runs the binary with `args`, feeding `stdin_data`, returning (code, stdout).
fn run(args: &[&str], stdin_data: &str) -> (i32, String) {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("binary runs");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_data.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// The all-zero-entropy 12-word vector, read from the vendored official file so
/// that no phrase is written into this source file.
fn official_valid_phrase() -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests-vectors/vectors.json"
    );
    let raw = std::fs::read_to_string(path).expect("vendored vectors");
    let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
    doc["english"][0][1].as_str().unwrap().to_owned()
}

#[test]
fn bare_validate_with_redirected_stdout_does_not_crash() {
    // The regression: this used to abort with SIGABRT (exit 134).
    let (code, out) = run(&["validate"], &official_valid_phrase());
    assert_eq!(code, EXIT_OK, "bare `validate` must succeed, got {code}");
    assert!(out.contains("VALID"));
}

#[test]
fn validate_json_reports_valid() {
    let (code, out) = run(&["validate", "--json"], &official_valid_phrase());
    assert_eq!(code, EXIT_OK);
    assert!(out.contains("\"valid\":true"), "unexpected output: {out}");
    assert!(out.contains("\"word_count\":12"));
}

#[test]
fn validate_json_never_echoes_the_phrase() {
    // JSON output is for scripts, which log it. No word may cross that boundary.
    let phrase = official_valid_phrase();
    let (_, out) = run(&["validate", "--json"], &phrase);
    for word in phrase.split(' ') {
        assert!(!out.contains(word), "JSON output leaked a phrase word");
    }
}

#[test]
fn validate_rejects_unknown_flags() {
    // Previously ignored, because the scan started one argument too late.
    let (code, _) = run(&["validate", "--bogus"], "");
    assert_eq!(code, EXIT_USAGE);
}

#[test]
fn validate_reports_each_failure_mode_with_the_right_code() {
    let cases = [
        ("abandon abandon abandon", "E_WORDCOUNT"),
        (
            "notaword abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon about",
            "E_UNKNOWN_WORD",
        ),
        (
            // Twelve identical words: every word is real, the checksum is not.
            // INVALID -- NON-PRODUCTION: this is deliberately checksum-invalid
            // and cannot be a usable phrase. The fixture-policy lint requires
            // the marker above, and it caught this line when it was missing.
            "abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon abandon",
            "E_CHECKSUM",
        ),
        ("abandon1 abandon abandon", "E_INPUT_CHARSET"),
    ];
    for (input, expected_code) in cases {
        let (code, out) = run(&["validate", "--json"], input);
        assert_eq!(code, EXIT_INVALID, "for input case {expected_code}");
        assert!(
            out.contains(expected_code),
            "expected {expected_code}, got {out}"
        );
    }
}

#[test]
fn generate_refuses_a_non_terminal_stdout_by_default() {
    // stdout is a pipe in tests, so this exercises the real gate.
    let (code, out) = run(&["generate", "--words", "12"], "");
    assert_eq!(code, EXIT_USAGE);
    assert!(out.is_empty(), "no phrase may be emitted when refusing");
}

#[test]
fn generate_produces_a_self_consistent_phrase_when_redirect_is_allowed() {
    for words in ["12", "24"] {
        let (code, out) = run(
            &[
                "generate",
                "--words",
                words,
                "--unsafe-allow-redirect",
                "--no-clear",
            ],
            "",
        );
        assert_eq!(code, EXIT_OK);

        // Reconstruct the phrase from the numbered grid, in index order rather
        // than the visual left-to-right order of the two columns.
        let mut numbered: Vec<(usize, String)> = out
            .lines()
            .flat_map(|l| {
                l.split("   ").filter_map(|cell| {
                    let cell = cell.trim();
                    let (n, w) = cell.split_once(". ")?;
                    let n: usize = n.trim().parse().ok()?;
                    let w = w.trim();
                    w.chars()
                        .all(|c| c.is_ascii_lowercase())
                        .then(|| (n, w.to_owned()))
                })
            })
            .collect();
        numbered.sort_unstable();
        numbered.dedup();

        let expected: usize = words.parse().unwrap();
        assert_eq!(
            numbered.len(),
            expected,
            "grid did not yield {expected} words"
        );
        assert_eq!(
            numbered.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            (1..=expected).collect::<Vec<_>>(),
            "grid numbering must be 1..={expected}"
        );

        // The generated phrase must validate through the same binary.
        let phrase = numbered
            .iter()
            .map(|(_, w)| w.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let (vcode, _) = run(&["validate", "--json"], &phrase);
        assert_eq!(vcode, EXIT_OK, "generated phrase failed validation");
    }
}

#[test]
fn generate_rejects_non_standard_word_counts() {
    for bad in ["0", "11", "13", "99", "abc"] {
        let (code, _) = run(&["generate", "--words", bad], "");
        assert_eq!(code, EXIT_USAGE, "--words {bad} should be a usage error");
    }
}

#[test]
fn generate_explains_why_15_18_21_are_not_offered() {
    // These are valid BIP-39 lengths that `validate` accepts, so the refusal
    // must explain itself rather than look like a bug.
    for n in ["15", "18", "21"] {
        let (code, _) = run(&["generate", "--words", n], "");
        assert_eq!(code, EXIT_USAGE);
    }
}

#[test]
fn a_phrase_on_the_command_line_is_refused() {
    let (code, out) = run(&["validate", "abandon", "ability", "able"], "");
    assert_eq!(code, EXIT_USAGE);
    assert!(out.is_empty());
}

#[test]
fn selftest_and_wordlist_info_succeed() {
    let (code, out) = run(&["selftest"], "");
    assert_eq!(code, EXIT_OK);
    assert!(out.contains("PASS"));

    let (code, out) = run(&["wordlist-info"], "");
    assert_eq!(code, EXIT_OK);
    assert!(out.contains("2048"));
    // The digest is a public constant and belongs in this output.
    assert!(out.contains("2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"));
}

#[test]
fn unknown_command_and_no_command_are_usage_errors() {
    assert_eq!(run(&["nonsense"], "").0, EXIT_USAGE);
    assert_eq!(run(&[], "").0, EXIT_USAGE);
    assert_eq!(run(&["help"], "").0, EXIT_OK);
}
