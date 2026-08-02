//! Constant-time comparison.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §8, §16.
//!
//! There is no remote timing oracle here — this is a local, offline tool, and
//! an attacker who can time this process can already read its memory. The
//! comparison is constant-time anyway because it costs about ten lines, and
//! because "the threat model said it didn't matter" ages badly if the code is
//! ever reused somewhere it does.

/// Compares two byte slices without early exit.
///
/// Returns `false` immediately on a length mismatch: lengths here are public
/// (they come from the word count), so that branch leaks nothing.
#[must_use]
pub fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    // Library-robustness lints, relaxed for tests only: here a panic IS the
    // failure signal, and indexing a fixed-size fixture cannot surprise anyone.
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::useless_vec,
        clippy::assertions_on_constants
    )]

    use super::*;

    #[test]
    fn matches_ordinary_equality() {
        assert!(bytes_eq(&[], &[]));
        assert!(bytes_eq(&[1, 2, 3], &[1, 2, 3]));
        assert!(!bytes_eq(&[1, 2, 3], &[1, 2, 4]));
        assert!(!bytes_eq(&[1, 2, 3], &[1, 2]));
        // Differing in the first byte must be as detectable as the last.
        assert!(!bytes_eq(&[9, 2, 3], &[1, 2, 3]));
    }
}
