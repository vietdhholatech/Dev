//! The official BIP-39 English wordlist, embedded at compile time.
//!
//! The list is a frozen protocol constant, not configuration. It is baked into
//! the binary with [`include_str!`] so that nothing is read from disk at
//! runtime, and it is guarded by a pinned SHA-256 digest recorded together with
//! its provenance in `wordlist/PROVENANCE.md`.
//!
//! Substituting a custom, shuffled, reduced or "memorable" list would silently
//! produce mnemonics that no other wallet can restore, so there is no API to do
//! so — not even for tests.

use sha2::{Digest, Sha256};

/// Raw embedded wordlist: 2048 lines, LF-separated, with a trailing newline.
const WORDLIST_RAW: &str = include_str!("../wordlist/english.txt");

/// Number of words in the list. Fixed by BIP-39: each mnemonic word encodes
/// exactly 11 bits, and `2^11 == 2048`.
pub const WORDLIST_LEN: usize = 2048;

/// Bits encoded per mnemonic word.
pub const BITS_PER_WORD: usize = 11;

/// Pinned SHA-256 of the embedded `english.txt`, byte for byte.
///
/// Recorded at vendoring time and cross-checked against independent
/// implementations; see `wordlist/PROVENANCE.md` for sources and method. This
/// value must never be updated to match a changed file — a mismatch means the
/// file is wrong, not the constant.
pub const WORDLIST_SHA256: [u8; 32] = [
    0x2f, 0x5e, 0xed, 0x53, 0xa4, 0x72, 0x7b, 0x4b, 0xf8, 0x88, 0x0d, 0x8f, 0x3f, 0x19, 0x9e, 0xfc,
    0x90, 0xe5, 0x85, 0x03, 0x64, 0x6d, 0x9f, 0xf8, 0xef, 0xf3, 0xa2, 0xed, 0x3b, 0x24, 0xdb, 0xda,
];

/// Returns the wordlist as a slice of 2048 words, in BIP-39 index order.
///
/// Index `i` of the returned slice is the word for 11-bit value `i`.
pub fn words() -> impl Iterator<Item = &'static str> {
    WORDLIST_RAW.lines()
}

/// The word for an 11-bit index, or `None` if out of range.
///
/// A linear walk over 2048 short lines. It runs at most 24 times per operation
/// and costs microseconds; an index table would be faster and would need either
/// lazy initialization or `unsafe`, neither of which is worth it here. Clarity
/// is the priority in code that decides what a recovery phrase says.
#[must_use]
pub fn word_at(index: usize) -> Option<&'static str> {
    if index >= WORDLIST_LEN {
        return None;
    }
    words().nth(index)
}

/// The index of a word, or `None` if it is not on the list.
#[must_use]
pub fn index_of(word: &str) -> Option<u16> {
    // The list is sorted, so the scan can stop as soon as it passes the target.
    for (i, candidate) in words().enumerate() {
        match candidate.cmp(word) {
            core::cmp::Ordering::Equal => return u16::try_from(i).ok(),
            core::cmp::Ordering::Greater => return None,
            core::cmp::Ordering::Less => {}
        }
    }
    None
}

/// Recomputes the embedded list's digest and compares it to [`WORDLIST_SHA256`].
///
/// Callers run this before every generate or validate operation. It is cheap
/// (13 KiB of SHA-256) and defends against a patched binary or bit-rot in the
/// embedded data. The comparison is a plain equality check: the digest of a
/// public constant is not a secret, so there is nothing here to leak by timing.
///
/// # Errors
///
/// Returns [`WordlistIntegrityError`] if the embedded bytes do not hash to the
/// pinned digest. Callers must treat this as fatal and must not fall back to
/// any other word source.
pub fn verify_integrity() -> Result<(), WordlistIntegrityError> {
    let digest = Sha256::digest(WORDLIST_RAW.as_bytes());
    if digest.as_slice() == WORDLIST_SHA256 {
        Ok(())
    } else {
        Err(WordlistIntegrityError)
    }
}

/// The embedded wordlist does not match its pinned digest.
///
/// Deliberately carries no detail: there is no useful way for a caller to
/// recover, and the only correct response is to abort before any secret exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct WordlistIntegrityError;

impl core::fmt::Display for WordlistIntegrityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("embedded BIP-39 wordlist failed its integrity check")
    }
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
    use std::collections::BTreeSet;
    use std::vec::Vec;

    fn list() -> Vec<&'static str> {
        words().collect()
    }

    #[test]
    fn digest_matches_pinned_provenance() {
        assert_eq!(verify_integrity(), Ok(()));
    }

    #[test]
    fn has_exactly_2048_words() {
        assert_eq!(list().len(), WORDLIST_LEN);
        assert_eq!(1usize << BITS_PER_WORD, WORDLIST_LEN);
    }

    #[test]
    fn is_strictly_sorted() {
        // BIP-39 requires sorted order, which is also what lets Phase 1 use a
        // binary search for lookup instead of a hash map.
        let words = list();
        assert!(words.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn all_words_unique() {
        assert_eq!(list().iter().collect::<BTreeSet<_>>().len(), WORDLIST_LEN);
    }

    #[test]
    fn first_four_letters_are_unique() {
        // BIP-39's abbreviation property: the first four letters identify a word.
        // 103 entries are shorter than four letters, so the identifying prefix is
        // `min(4, len)` characters -- not a blind four-byte slice, which would
        // panic on "act" and friends.
        let prefixes: BTreeSet<&str> = list().iter().map(|w| &w[..w.len().min(4)]).collect();
        assert_eq!(prefixes.len(), WORDLIST_LEN);
    }

    #[test]
    fn short_words_can_prefix_longer_words() {
        // Guards a false assumption Phase 2 must not build on: the uniqueness
        // property above says a *four-letter* prefix identifies a word, NOT that
        // any shorter prefix does. "act" is a complete word and also the start of
        // "action", "actor", "actress" and "actual".
        //
        // Consequence for the typo hint: only offer a suggestion when the input
        // is at least four characters long. Below that, an input is genuinely
        // ambiguous and the hint must stay silent rather than guess.
        let words = list();
        let short_prefixing_longer = words
            .iter()
            .filter(|s| s.len() < 4)
            .filter(|s| words.iter().any(|o| o != *s && o.starts_with(**s)))
            .count();
        assert!(
            short_prefixing_longer > 0,
            "expected sub-4-character words that prefix longer entries"
        );
    }

    #[test]
    fn every_word_is_ascii_lowercase_alphabetic() {
        for w in list() {
            assert!(
                w.chars().all(|c| c.is_ascii_lowercase()),
                "non [a-z] word found"
            );
            assert!((3..=8).contains(&w.len()), "unexpected word length");
        }
    }

    #[test]
    fn endpoints_match_specification() {
        let words = list();
        assert_eq!(words.first().copied(), Some("abandon"));
        assert_eq!(words.last().copied(), Some("zoo"));
    }

    #[test]
    fn every_word_is_nfkd_invariant() {
        // The English list is pure ASCII, so NFKD is the identity on it. Phase 1
        // still normalizes *input*, because pasted text can carry compatibility
        // characters that must fold before tokenization.
        use unicode_normalization::UnicodeNormalization;
        for w in list() {
            let normalized: std::string::String = w.nfkd().collect();
            assert_eq!(normalized, w, "wordlist entry is not NFKD-invariant");
        }
    }

    #[test]
    fn file_uses_lf_endings_only() {
        assert!(
            !WORDLIST_RAW.contains('\r'),
            "wordlist must be LF-only; CRLF would change the pinned digest"
        );
        assert!(WORDLIST_RAW.ends_with('\n'));
    }
}
