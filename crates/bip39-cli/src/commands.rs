//! The four subcommands.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §7.

use bip39_core::entropy::{EntropySource, OsEntropy};
use bip39_core::types::Strength;
use bip39_core::{generate, typo_hint, validate, Error};

use crate::tty;
use crate::{EXIT_ENVIRONMENT, EXIT_INVALID, EXIT_OK, EXIT_USAGE};

/// `bip39 generate --words 12|24`
pub fn cmd_generate(strength: Strength, allow_redirect: bool, confirm: bool, clear: bool) -> u8 {
    // The TTY gate. Redirecting stdout writes the phrase into a file, a pipe or
    // a shell log -- exactly the persistence this tool exists to avoid. Refusing
    // by default turns a silent mistake into a deliberate one.
    if !tty::stdout_is_terminal() && !allow_redirect {
        tty::write_err(
            "refusing to write a recovery phrase to a non-terminal.\n\
             \n\
             Output is redirected to a file or a pipe, which would store the phrase\n\
             where other software can read it. Run this in a terminal instead.\n\
             \n\
             If you genuinely intend to redirect it, pass --unsafe-allow-redirect.",
        );
        return EXIT_USAGE;
    }

    let mnemonic = match generate(strength, &mut OsEntropy) {
        Ok(m) => m,
        Err(e) => {
            tty::write_err(&format!("fatal: {e}"));
            return EXIT_ENVIRONMENT;
        }
    };

    // Rendered once, into a buffer built here and dropped at the end of scope.
    let words: Vec<&str> = mnemonic.words().collect();
    let mut out = String::with_capacity(words.len() * 24 + 512);
    out.push_str("\nRecovery phrase — write this down now, on paper or steel.\n");
    out.push_str("Word order matters. Number every word.\n\n");

    // Two columns, numbered. Numbering is not decoration: order is part of the
    // secret, and a transcription that loses it loses the wallet.
    let half = words.len().div_ceil(2);
    for row in 0..half {
        let left = match words.get(row) {
            Some(w) => format!("{:>2}. {:<10}", row + 1, w),
            None => String::new(),
        };
        let right = match words.get(row + half) {
            Some(w) => format!("{:>2}. {}", row + half + 1, w),
            None => String::new(),
        };
        out.push_str("    ");
        out.push_str(&left);
        out.push_str("    ");
        out.push_str(&right);
        out.push('\n');
    }

    out.push_str(
        "\n\
         This phrase IS the wallet. Anyone who reads it can take the funds,\n\
         permanently, and there is no way to revoke it.\n\
         \n\
           - Write it on paper or steel. Verify what you wrote, word by word.\n\
           - Do NOT photograph it, type it into any connected device, or save it\n\
             in a file, notes app, password manager or cloud backup.\n\
           - Nobody legitimate will ever ask you for it.\n",
    );

    tty::write_out(&out);

    if confirm && tty::stdin_is_terminal() && !transcription_spot_check(&words) {
        // Not an error exit: the phrase is valid, the copy of it was not.
        tty::write_err(
            "\ntranscription check failed. Nothing is wrong with the phrase above —\n\
             re-read what you wrote down and try again.",
        );
    }

    if clear && tty::stdout_is_terminal() {
        tty::write_out("\nPress Enter once you have written it down and verified it. ");
        let _ = tty::read_line();
        tty::clear_screen_and_scrollback();
        tty::write_out(
            "Screen cleared — best effort only. Your terminal, multiplexer or\n\
             session log may still hold the phrase. Close this terminal, and power\n\
             the machine off when you are done.\n",
        );
    }

    EXIT_OK
}

/// Asks the user to re-type three randomly chosen words.
///
/// Catches the most common real-world failure: a transcription error that makes
/// the backup useless, discovered years later when it is needed. The positions
/// come from the OS CSPRNG, which is a non-secret use of it.
fn transcription_spot_check(words: &[&str]) -> bool {
    let mut picks: Vec<usize> = Vec::new();
    let mut raw = [0u8; 32];
    if OsEntropy.fill(&mut raw).is_err() {
        return true; // Cannot pick positions; skip rather than block.
    }
    for b in raw {
        if picks.len() == 3 {
            break;
        }
        let idx = (b as usize) % words.len();
        if !picks.contains(&idx) {
            picks.push(idx);
        }
    }
    picks.sort_unstable();

    tty::write_out("\nTranscription check — read these from what you wrote down.\n");
    let mut all_ok = true;
    for idx in picks {
        tty::write_out(&format!("  word #{}: ", idx + 1));
        let Some(line) = tty::read_line() else {
            return true; // No input available; do not fail the run.
        };
        let Some(expected) = words.get(idx) else {
            continue;
        };
        if !line.trim().eq_ignore_ascii_case(expected) {
            tty::write_out(&format!("    does not match word #{}\n", idx + 1));
            all_ok = false;
        }
    }
    if all_ok {
        tty::write_out("  all three match.\n");
    }
    all_ok
}

/// `bip39 validate [--json]`
pub fn cmd_validate(json: bool) -> u8 {
    // Input never comes from argv: process listings and shell history persist it.
    let input = if tty::stdin_is_terminal() {
        tty::write_out(
            "Enter the recovery phrase to check, then press Enter.\n\
             It stays on this machine — nothing is sent anywhere, stored or logged.\n\
             What you type will be visible on screen.\n\n> ",
        );
        tty::read_line().unwrap_or_default()
    } else {
        use std::io::Read;
        let mut buf = String::new();
        if std::io::stdin().read_to_string(&mut buf).is_err() {
            tty::write_err("could not read from stdin");
            return EXIT_USAGE;
        }
        buf
    };

    let interactive = tty::stdin_is_terminal();
    let result = validate(&input);

    match result {
        Ok(report) => {
            if json {
                tty::write_out(&format!(
                    "{{\"valid\":true,\"word_count\":{},\"entropy_bits\":{}}}\n",
                    report.word_count, report.entropy_bits
                ));
            } else {
                tty::write_out(&format!(
                    "\nVALID — {} words, {} bits of entropy.\n\
                     This is a well-formed BIP-39 phrase with a correct checksum.\n\
                     That does not tell you whether it is *your* phrase, or whether\n\
                     it was generated securely.\n",
                    report.word_count, report.entropy_bits
                ));
            }
            EXIT_OK
        }
        Err(e) => {
            if json {
                // Codes and positions only. No word text ever crosses this
                // boundary: JSON output is for scripts, which log their input.
                let positions = match &e {
                    Error::UnknownWord { positions } => positions
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    _ => String::new(),
                };
                tty::write_out(&format!(
                    "{{\"valid\":false,\"code\":\"{}\",\"positions\":[{}]}}\n",
                    e.code(),
                    positions
                ));
            } else {
                tty::write_out(&format!("\nINVALID — {e}\n"));

                // The single deterministic typo hint, interactive terminals only,
                // and only when the wordlist's unique-prefix property yields
                // exactly one candidate. This is never a search: see plan §15.
                if interactive {
                    if let Error::UnknownWord { positions } = &e {
                        let words: Vec<&str> = input.split_whitespace().collect();
                        for p in positions {
                            if let Some(w) = words.get(p.saturating_sub(1)) {
                                if let Some(hint) = typo_hint(&w.to_lowercase()) {
                                    tty::write_out(&format!(
                                        "  word #{p}: did you mean \"{hint}\"?\n"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            EXIT_INVALID
        }
    }
}

/// `bip39 selftest`
pub fn cmd_selftest() -> u8 {
    match bip39_core::selftest() {
        Ok(n) => {
            tty::write_out(&format!(
                "selftest: PASS ({n} checks)\n\
                   wordlist digest matches its pinned provenance\n\
                   wordlist structure is intact (2048 entries, endpoints correct)\n\
                   known-answer tests round-trip for all five phrase lengths\n"
            ));
            EXIT_OK
        }
        Err(e) => {
            tty::write_err(&format!(
                "selftest: FAIL — {e}\n\n\
                 Do not use this binary. Reinstall from a signed release and verify\n\
                 its digest before generating or validating anything."
            ));
            EXIT_ENVIRONMENT
        }
    }
}

/// `bip39 wordlist-info`
pub fn cmd_wordlist_info() -> u8 {
    use bip39_core::wordlist;
    let digest = wordlist::WORDLIST_SHA256
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    tty::write_out(&format!(
        "BIP-39 English wordlist\n\
         \n\
         entries      : {}\n\
         sha256       : {digest}\n\
         first / last : {} / {}\n\
         integrity    : {}\n\
         provenance   : bitcoin/bips @ 9f65bdbad199952b1bb03eb85c1a8670b2d56525\n\
                        cross-checked against trezor/python-mnemonic (byte-identical)\n\
                        and bitcoinjs/bip39 (word sequence identical)\n",
        wordlist::WORDLIST_LEN,
        wordlist::word_at(0).unwrap_or("?"),
        wordlist::word_at(wordlist::WORDLIST_LEN - 1).unwrap_or("?"),
        if wordlist::verify_integrity().is_ok() {
            "OK"
        } else {
            "FAILED"
        },
    ));
    EXIT_OK
}
