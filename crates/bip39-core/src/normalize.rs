//! Input normalization.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §3.2, §8.
//!
//! Policy, in order: NFKD → treat any Unicode whitespace as a separator → trim
//! → collapse runs → ASCII lowercase. Anything left outside `[a-z ]` is an
//! error.
//!
//! Why NFKD matters even though the English wordlist is pure ASCII: the
//! *wordlist* is NFKD-invariant, but *input* is not. Text pasted from a
//! password manager, a PDF or a phone keyboard can carry fullwidth Latin
//! letters, non-breaking or ideographic spaces, or decomposed sequences. Those
//! must fold to the canonical form before tokenization, or a phrase the user
//! typed correctly is rejected with a confusing message.

use alloc::string::String;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::error::{Error, MAX_INPUT_BYTES};

/// Normalizes candidate mnemonic input.
///
/// The result is held in a zeroizing buffer: normalized input is still the
/// secret, just tidier.
///
/// # Errors
///
/// - [`Error::InputTooLong`] if the input exceeds [`MAX_INPUT_BYTES`]. Checked
///   first, so no unbounded work happens on hostile input.
/// - [`Error::InputCharset`] if any character other than `a`–`z` survives.
pub fn normalize_mnemonic(input: &str) -> Result<Zeroizing<String>, Error> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(Error::InputTooLong {
            got: input.len(),
            max: MAX_INPUT_BYTES,
        });
    }

    // Pre-size to the input length: normalization of valid input never grows it,
    // so the buffer will not reallocate and leave a stale copy on the heap.
    let mut out = Zeroizing::new(String::with_capacity(input.len()));
    let mut position = 0usize;
    let mut pending_space = false;
    let mut wrote_any = false;

    for ch in input.nfkd() {
        if ch.is_whitespace() {
            // Collapse any run of whitespace, of any kind, to a single marker.
            // Leading whitespace is dropped because nothing has been written.
            pending_space = wrote_any;
            position = position.saturating_add(1);
            continue;
        }

        let lowered = ch.to_ascii_lowercase();
        if !lowered.is_ascii_lowercase() {
            return Err(Error::InputCharset { position });
        }

        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(lowered);
        wrote_any = true;
        position = position.saturating_add(1);
    }

    // A trailing `pending_space` is simply never flushed, which trims the end.
    Ok(out)
}

/// Normalizes a passphrase for seed derivation.
///
/// BIP-39 requires NFKD here too, but — unlike the mnemonic — a passphrase may
/// legitimately contain any character, so no charset restriction applies and no
/// whitespace is collapsed. Only used under the `seed` feature.
#[cfg(feature = "seed")]
pub fn normalize_passphrase(input: &str) -> Zeroizing<String> {
    Zeroizing::new(input.nfkd().collect())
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
    use alloc::string::String;

    fn norm(s: &str) -> Result<String, Error> {
        normalize_mnemonic(s).map(|z| (*z).clone())
    }

    #[test]
    fn collapses_and_trims_ordinary_whitespace() {
        assert_eq!(norm("  alpha   beta  ").unwrap(), "alpha beta");
        assert_eq!(norm("alpha\tbeta\nsigma").unwrap(), "alpha beta sigma");
    }

    #[test]
    fn lowercases_input() {
        assert_eq!(norm("ALPHA Beta").unwrap(), "alpha beta");
    }

    #[test]
    fn folds_unicode_separators() {
        // U+00A0 no-break space, U+3000 ideographic space, U+2009 thin space.
        assert_eq!(norm("alpha\u{00A0}beta").unwrap(), "alpha beta");
        assert_eq!(norm("alpha\u{3000}beta").unwrap(), "alpha beta");
        assert_eq!(norm("alpha\u{2009}beta").unwrap(), "alpha beta");
    }

    #[test]
    fn folds_fullwidth_latin_via_nfkd() {
        // Fullwidth "ＡＢ" decomposes to "AB", which then lowercases.
        assert_eq!(norm("\u{FF21}\u{FF22}").unwrap(), "ab");
    }

    #[test]
    fn folds_decomposed_and_composed_forms_identically() {
        // NFC "é" and NFD "e" + combining acute both reduce to a bare "e",
        // because NFKD strips the combining mark into a separate char which is
        // then rejected -- so both forms fail the same way rather than one
        // silently succeeding.
        assert!(norm("caf\u{00E9}").is_err());
        assert!(norm("cafe\u{0301}").is_err());
    }

    #[test]
    fn rejects_non_letters() {
        assert!(matches!(
            norm("alpha 1beta"),
            Err(Error::InputCharset { .. })
        ));
        assert!(matches!(
            norm("alpha beta!"),
            Err(Error::InputCharset { .. })
        ));
        assert!(matches!(norm("alpha🙂"), Err(Error::InputCharset { .. })));
    }

    #[test]
    fn rejects_oversized_input_before_doing_work() {
        let huge = "a".repeat(MAX_INPUT_BYTES + 1);
        assert!(matches!(
            norm(&huge),
            Err(Error::InputTooLong {
                max: MAX_INPUT_BYTES,
                ..
            })
        ));
    }

    #[test]
    fn empty_and_whitespace_only_input_normalize_to_empty() {
        assert_eq!(norm("").unwrap(), "");
        assert_eq!(norm("   \t\n ").unwrap(), "");
    }
}
