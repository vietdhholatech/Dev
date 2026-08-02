//! Mnemonic → entropy, and validation.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §3.2, §8.
//!
//! Validation is **total**: any byte sequence produces a verdict or a typed
//! error, never a panic, hang or unbounded allocation. Stages run in order and
//! the first failing stage is reported, except word membership, which reports
//! every bad position at once so the user fixes them in one pass.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::ct;
use crate::encode::indexes_to_buffer;
use crate::error::Error;
use crate::normalize::normalize_mnemonic;
use crate::types::{Entropy, Strength, Validation};
use crate::wordlist;

/// Validates a mnemonic and reports what it is, without returning the secret.
///
/// The entropy is reconstructed internally to check the checksum, then wiped.
/// The returned [`Validation`] carries no secret material, so it is safe to
/// print or serialize.
///
/// # Errors
///
/// See [`Error`]. Every failure mode is enumerated there.
pub fn validate(input: &str) -> Result<Validation, Error> {
    let entropy = mnemonic_to_entropy(input)?;
    let strength = entropy.strength();
    // `entropy` drops here, wiping itself. Nothing secret escapes.
    Ok(Validation {
        word_count: strength.word_count(),
        entropy_bits: strength.entropy_bits(),
        strength,
    })
}

/// Recovers the entropy behind a mnemonic, verifying the checksum.
///
/// # Errors
///
/// [`Error::InputCharset`], [`Error::InputTooLong`], [`Error::WordCount`],
/// [`Error::UnknownWord`] or [`Error::Checksum`], in that detection order.
pub fn mnemonic_to_entropy(input: &str) -> Result<Entropy, Error> {
    wordlist::verify_integrity().map_err(|_| Error::WordlistIntegrity)?;

    let normalized = normalize_mnemonic(input)?;

    // An empty normalized string means zero words, which the word-count stage
    // reports -- `split` on "" would otherwise yield one empty token.
    let words: Vec<&str> = if normalized.is_empty() {
        Vec::new()
    } else {
        normalized.split(' ').collect()
    };

    let strength =
        Strength::from_word_count(words.len()).ok_or(Error::WordCount { got: words.len() })?;

    // Membership: collect *every* unknown position rather than stopping at the
    // first, so a user with two typos is told about both.
    let mut indexes: Zeroizing<Vec<u16>> = Zeroizing::new(Vec::with_capacity(words.len()));
    let mut unknown: Vec<usize> = Vec::new();
    for (i, w) in words.iter().enumerate() {
        match wordlist::index_of(w) {
            Some(idx) => indexes.push(idx),
            // 1-based: this is shown to a human counting words on paper.
            None => unknown.push(i.saturating_add(1)),
        }
    }
    if !unknown.is_empty() {
        return Err(Error::UnknownWord { positions: unknown });
    }

    // Repack the indexes into a bit buffer and split ENT ‖ CS.
    let buf = indexes_to_buffer(&indexes);
    let ent_bytes = strength.entropy_bytes();
    let cs_bits = strength.checksum_bits();

    let entropy_slice = buf.get(..ent_bytes).ok_or(Error::Checksum)?;
    let entropy = Entropy::from_bytes(entropy_slice)?;

    // The checksum occupies the top `cs_bits` of the byte just past the entropy.
    let actual_byte = *buf.get(ent_bytes).unwrap_or(&0);
    let expected_byte = {
        let mut raw = Sha256::digest(entropy.as_bytes());
        let first = raw.first().copied().unwrap_or(0);
        raw.as_mut_slice().zeroize();
        first
    };

    // Compare only the significant bits. `cs_bits` is 4..=8, so the shift is
    // 0..=4 and never reaches the width of the type.
    let shift = 8usize.saturating_sub(cs_bits);
    let actual = actual_byte >> shift;
    let expected = expected_byte >> shift;

    if ct::bytes_eq(&[actual], &[expected]) {
        Ok(entropy)
    } else {
        Err(Error::Checksum)
    }
}

/// Suggests the single unambiguous correction for a mistyped word, if one
/// exists.
///
/// This is a **typo aid, not a search**. It returns at most one word, derived
/// deterministically from the wordlist's unique-four-letter-prefix property. It
/// never ranks candidates, never returns a list, and never applies a correction
/// automatically.
///
/// Returns `None` for inputs shorter than four characters. That floor is
/// required, not cosmetic: 103 entries are under four letters and 110 of them
/// strictly prefix a longer entry (`act` is a word *and* the start of `action`,
/// `actor`, `actress`, `actual`), so a shorter input is genuinely ambiguous and
/// guessing would be wrong as often as right.
#[must_use]
pub fn typo_hint(word: &str) -> Option<&'static str> {
    if word.len() < 4 || !word.is_ascii() {
        return None;
    }
    let prefix = word.get(..4)?;
    let mut found: Option<&'static str> = None;
    for candidate in wordlist::words() {
        if candidate.starts_with(prefix) {
            if found.is_some() {
                // Cannot happen given the unique-prefix invariant, but if the
                // invariant ever breaks, stay silent rather than guess.
                return None;
            }
            found = Some(candidate);
        }
    }
    // Only a *correction* is useful; echoing back a word that is already valid
    // is noise.
    found.filter(|w| *w != word)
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
    use crate::types::ALL_STRENGTHS;

    use alloc::vec;

    #[test]
    fn rejects_every_invalid_word_count() {
        for n in [0usize, 1, 2, 11, 13, 14, 16, 23, 25, 48] {
            let phrase = vec!["abandon"; n].join(" ");
            match validate(&phrase) {
                Err(Error::WordCount { got }) => assert_eq!(got, n),
                other => panic!("expected WordCount for {n} words, got {other:?}"),
            }
        }
    }

    #[test]
    fn accepts_all_five_standard_lengths_structurally() {
        // Round-trips through generation, so each length is exercised on a
        // genuinely valid phrase rather than a hand-written one.
        for s in ALL_STRENGTHS {
            let entropy = Entropy::from_bytes(&vec![0x42; s.entropy_bytes()]).unwrap();
            let m = crate::encode::entropy_to_mnemonic(&entropy).unwrap();
            let v = validate(m.as_str()).expect("generated phrase must validate");
            assert_eq!(v.word_count, s.word_count());
            assert_eq!(v.entropy_bits, s.entropy_bits());
        }
    }

    #[test]
    fn reports_all_unknown_word_positions_at_once() {
        // Positions 1 and 12 are off-list; the rest are real words.
        let mut words = vec!["abandon"; 12];
        words[0] = "zzzzz";
        words[11] = "qqqqq";
        match validate(&words.join(" ")) {
            Err(Error::UnknownWord { positions }) => assert_eq!(positions, vec![1, 12]),
            other => panic!("expected UnknownWord, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_words_are_not_an_error_in_themselves() {
        // Repeated words are legitimate; only the checksum decides. A phrase of
        // twelve identical words fails on the checksum, not on duplication.
        let phrase = vec!["abandon"; 12].join(" ");
        assert!(matches!(validate(&phrase), Err(Error::Checksum)));
    }

    #[test]
    fn typo_hint_is_silent_below_four_characters() {
        assert_eq!(typo_hint("act"), None);
        assert_eq!(typo_hint("ac"), None);
        assert_eq!(typo_hint(""), None);
    }

    #[test]
    fn typo_hint_offers_at_most_one_correction() {
        // "abando" shares its four-letter prefix with exactly one entry.
        assert_eq!(typo_hint("abando"), Some("abandon"));
        // An exact word is not a correction.
        assert_eq!(typo_hint("abandon"), None);
        // No entry starts with "zzzz".
        assert_eq!(typo_hint("zzzzzz"), None);
    }

    #[test]
    fn validation_is_total_on_hostile_input() {
        // None of these may panic, hang or allocate unboundedly.
        for input in [
            "",
            " ",
            "\0",
            "\u{FFFD}",
            "a",
            &"a ".repeat(500),
            &"\u{3000}".repeat(100),
            "🙂🙂🙂",
            &"z".repeat(5000),
        ] {
            let _ = validate(input);
        }
    }
}
