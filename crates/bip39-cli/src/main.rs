//! `bip39` — offline BIP-39 recovery-phrase generator and validator.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §7.
//!
//! Exit-code contract:
//!
//! | code | meaning                                                       |
//! |------|---------------------------------------------------------------|
//! | 0    | success, or mnemonic VALID                                    |
//! | 1    | mnemonic INVALID — a verdict, not an error                    |
//! | 2    | usage error (bad flags, refused redirect, secret on argv)     |
//! | 3    | environment or integrity failure (RNG, wordlist, hardening)   |

// `unsafe` is confined to `harden.rs`, which needs two libc calls. Everywhere
// else in this crate it remains denied.
#![deny(unsafe_code)]

mod commands;
mod harden;
mod tty;

use bip39_core::types::Strength;
use std::process::ExitCode;

/// Success, or mnemonic VALID.
pub const EXIT_OK: u8 = 0;
/// Mnemonic INVALID. A verdict, not an error.
pub const EXIT_INVALID: u8 = 1;
/// Usage error.
pub const EXIT_USAGE: u8 = 2;
/// Environment or integrity failure.
pub const EXIT_ENVIRONMENT: u8 = 3;

const HELP: &str = "\
bip39 — generate and validate BIP-39 recovery phrases, entirely offline.

USAGE:
    bip39 <COMMAND> [OPTIONS]

COMMANDS:
    generate        Create a new recovery phrase from OS CSPRNG entropy
    validate        Check an existing phrase (reads stdin; never argv)
    selftest        Verify wordlist integrity and known-answer tests
    wordlist-info   Show wordlist digest and provenance
    help            Show this message

GENERATE OPTIONS:
    --words <12|24>            Phrase length (default: 24)
    --confirm                  Spot-check your transcription of 3 words
    --no-clear                 Do not clear the screen afterwards
    --unsafe-allow-redirect    Permit writing the phrase to a pipe or file.
                               Refused by default: redirection stores your
                               phrase where other software can read it.

VALIDATE OPTIONS:
    --json          Machine-readable verdict. Emits codes and positions only,
                    never any word of the phrase.

SECURITY
    A recovery phrase IS the wallet. Anyone who reads it owns the funds.

    This tool makes no network requests, writes no files, keeps no history and
    has no clipboard integration. It cannot recover, search for or repair a
    phrase, and it will not gain those abilities.

    A phrase is never accepted as a command-line argument: process listings and
    shell history would keep it. `validate` reads stdin.

    For real funds, run this on an offline machine or an amnesic live OS, write
    the phrase on paper or steel, and power the machine off afterwards.
    See docs/SECURITY.md for what this tool cannot protect against.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Before anything else: a phrase must never arrive on the command line.
    if let Some(count) = argv_looks_like_a_phrase(&args) {
        tty::write_err(&format!(
            "refusing to run: {count} command-line arguments are BIP-39 words.\n\
             \n\
             A recovery phrase must never be passed as an argument — it would be\n\
             visible in process listings and saved to your shell history file.\n\
             \n\
             Run `bip39 validate` and enter the phrase when prompted, or pipe it in.\n\
             Consider clearing your shell history: this phrase should be treated as\n\
             compromised."
        ));
        return ExitCode::from(EXIT_USAGE);
    }

    // Hardening runs before any secret can exist. Warnings are surfaced rather
    // than swallowed: degraded protection the user does not know about is worse
    // than no protection they do.
    let hardening = harden::apply();
    if !hardening.fully_applied() {
        for w in &hardening.warnings {
            tty::write_err(&format!("warning: {w}"));
        }
    }

    // A tampered wordlist must stop the process while there is no secret to leak.
    if bip39_core::wordlist::verify_integrity().is_err() {
        tty::write_err(
            "fatal: the embedded BIP-39 wordlist failed its integrity check.\n\
             This binary is not trustworthy — do not use it. Reinstall from a\n\
             signed release and verify its digest.",
        );
        return ExitCode::from(EXIT_ENVIRONMENT);
    }

    let code = match args.first().map(String::as_str) {
        Some("generate") => match parse_generate(args.get(1..).unwrap_or(&[])) {
            Ok((strength, redirect, confirm, clear)) => {
                commands::cmd_generate(strength, redirect, confirm, clear)
            }
            Err(msg) => {
                tty::write_err(&msg);
                EXIT_USAGE
            }
        },
        Some("validate") => {
            // `get(1..)` rather than `[1..]`: a bare `bip39 validate` leaves one
            // argument, and blind slicing panicked on it. Scanning from index 1
            // also matters for correctness -- starting at 2 skipped the first
            // flag, so an unknown option was silently ignored.
            let rest = args.get(1..).unwrap_or(&[]);
            let json = rest.iter().any(|a| a == "--json");
            match unknown_flags(rest, &["--json"]) {
                Some(f) => {
                    tty::write_err(&format!("unknown option: {f}"));
                    EXIT_USAGE
                }
                None => commands::cmd_validate(json),
            }
        }
        Some("selftest") => commands::cmd_selftest(),
        Some("wordlist-info") => commands::cmd_wordlist_info(),
        Some("help" | "--help" | "-h") => {
            tty::write_out(HELP);
            EXIT_OK
        }
        Some(other) => {
            tty::write_err(&format!(
                "unknown command: {other}\n\nRun `bip39 help` for usage."
            ));
            EXIT_USAGE
        }
        None => {
            tty::write_out(HELP);
            EXIT_USAGE
        }
    };

    ExitCode::from(code)
}

/// Returns the number of arguments that are BIP-39 words, if that count is high
/// enough to suggest someone pasted a phrase onto the command line.
///
/// Two is the threshold. A single wordlist word can appear innocently — several
/// are ordinary English — but two or more as bare arguments is a phrase.
fn argv_looks_like_a_phrase(args: &[String]) -> Option<usize> {
    let count = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .filter(|a| bip39_core::wordlist::index_of(&a.to_lowercase()).is_some())
        .count();
    (count >= 2).then_some(count)
}

/// Returns the first unrecognised flag, if any.
fn unknown_flags(args: &[String], allowed: &[&str]) -> Option<String> {
    args.iter()
        .find(|a| a.starts_with('-') && !allowed.contains(&a.as_str()))
        .cloned()
}

type GenerateOpts = (Strength, bool, bool, bool);

fn parse_generate(args: &[String]) -> Result<GenerateOpts, String> {
    // 24 words by default: 256 bits of entropy costs the user nothing extra and
    // is the stronger choice, so it should not require opting in.
    let mut strength = Strength::Words24;
    let mut allow_redirect = false;
    let mut confirm = false;
    let mut clear = true;

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--words" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "--words requires a value (12 or 24)".to_string())?;
                strength = match v.as_str() {
                    "12" => Strength::Words12,
                    "24" => Strength::Words24,
                    // 15, 18 and 21 are valid BIP-39 lengths and `validate`
                    // accepts them, but generating them serves no purpose: 12
                    // and 24 are what every wallet expects.
                    "15" | "18" | "21" => {
                        return Err(format!(
                            "--words {v} is a valid BIP-39 length but is not offered for \
                             generation.\nUse 12 or 24, which is what wallets expect. \
                             `validate` accepts all five lengths."
                        ))
                    }
                    other => {
                        return Err(format!("--words must be 12 or 24, got {other}"));
                    }
                };
                i += 2;
            }
            "--unsafe-allow-redirect" => {
                allow_redirect = true;
                i += 1;
            }
            "--confirm" => {
                confirm = true;
                i += 1;
            }
            "--no-clear" => {
                clear = false;
                i += 1;
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    Ok((strength, allow_redirect, confirm, clear))
}
