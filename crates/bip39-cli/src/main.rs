//! `bip39` — offline BIP-39 recovery-phrase generator and validator.
//!
//! Phase 0 scaffolding: no subcommand is implemented yet. What *is* wired up is
//! the startup integrity gate, so the guard that must run before any secret
//! exists is exercised from the very first commit rather than bolted on later.
//!
//! Exit-code contract (stable from Phase 2 onward):
//!
//! | code | meaning                                                       |
//! |------|---------------------------------------------------------------|
//! | 0    | success, or mnemonic VALID                                    |
//! | 1    | mnemonic INVALID — a verdict, not an error                    |
//! | 2    | usage error (bad flags, refused redirect, secret on argv)     |
//! | 3    | environment or integrity failure (RNG, wordlist, hardening)   |

use std::io::Write;
use std::process::ExitCode;

/// Environment or integrity failure. See the table above.
const EXIT_ENVIRONMENT: u8 = 3;

fn main() -> ExitCode {
    // Runs before anything else could produce or touch a secret. A tampered
    // wordlist must stop the process, never degrade it.
    if let Err(err) = bip39_core::wordlist::verify_integrity() {
        return fail(&format!(
            "fatal: {err}.\n\
             This binary is not trustworthy — do not use it to generate or validate\n\
             a recovery phrase. Reinstall from a signed release and verify its digest."
        ));
    }

    fail(
        "bip39: not implemented yet (Phase 0 scaffolding).\n\
         \n\
         Planned commands: generate, validate, selftest, wordlist-info.\n\
         See docs/plans/bip39-offline-mnemonic-tool.md for the phased plan.",
    )
}

/// Writes a message to stderr and returns the environment-failure exit code.
///
/// Errors are written straight to stderr and never to a file, a log framework
/// or the clipboard. No message in this binary ever contains entropy, a
/// mnemonic, or any part of one.
fn fail(message: &str) -> ExitCode {
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(message.as_bytes());
    let _ = stderr.write_all(b"\n");
    let _ = stderr.flush();
    ExitCode::from(EXIT_ENVIRONMENT)
}
