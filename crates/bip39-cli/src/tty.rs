//! Terminal detection and output discipline.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §7.1, §6.3.
//!
//! Displaying a recovery phrase is a disclosure to the terminal. This module
//! keeps that disclosure deliberate: the phrase goes to an interactive terminal
//! or it does not go anywhere.

use std::io::{IsTerminal, Write};

/// Whether stdout is an interactive terminal.
pub fn stdout_is_terminal() -> bool {
    std::io::stdout().is_terminal()
}

/// Whether stdin is an interactive terminal.
pub fn stdin_is_terminal() -> bool {
    std::io::stdin().is_terminal()
}

/// Writes to stdout with a single unbuffered call.
///
/// Deliberately not `println!`: that goes through `LineWriter`, which keeps a
/// copy of the secret in a buffer this code does not own and cannot wipe.
pub fn write_out(s: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(s.as_bytes());
    let _ = out.flush();
}

/// Writes to stderr. Used for warnings and errors, which are never secret.
pub fn write_err(s: &str) {
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(s.as_bytes());
    let _ = err.write_all(b"\n");
    let _ = err.flush();
}

/// Best-effort clear of the screen *and* scrollback.
///
/// `2J` clears the visible screen; `3J` clears scrollback, but only on emulators
/// that implement it. Terminal multiplexers and session logging may retain the
/// output regardless. Callers must tell the user this is best effort rather than
/// implying the phrase has been erased — see `docs/SECURITY.md`.
pub fn clear_screen_and_scrollback() {
    write_out("\x1b[3J\x1b[2J\x1b[H");
}

/// Reads one line from stdin, returning `None` at end of input.
pub fn read_line() -> Option<String> {
    let mut buf = String::new();
    match std::io::stdin().read_line(&mut buf) {
        Ok(0) => None,
        Ok(_) => Some(buf),
        Err(_) => None,
    }
}
