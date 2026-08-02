//! Entropy → mnemonic.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §3.1.
//!
//! ```text
//! 1. ent  ← caller (OS CSPRNG in production)
//! 2. h    ← SHA-256(ent)                    once, over the raw entropy bytes
//! 3. cs   ← first CS bits of h, MSB-first   CS = ENT/32
//! 4. bits ← ent ‖ cs
//! 5. idx  ← 11-bit windows over bits
//! 6. word ← WORDLIST[idx]
//! 7. join with a single ASCII space
//! ```

use alloc::string::String;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::bits::{write_index, BITS_PER_WORD, BUFFER_BYTES};
use crate::entropy::EntropySource;
use crate::error::Error;
use crate::types::{Entropy, Mnemonic, Strength};
use crate::wordlist;

/// Generates a mnemonic from a fresh draw of entropy.
///
/// This is the production path. In a release build the only `source` that
/// exists is [`crate::entropy::OsEntropy`].
///
/// The wordlist integrity check runs first, before any entropy is drawn: a
/// tampered list must stop the process while there is still no secret to leak.
///
/// # Errors
///
/// - [`Error::WordlistIntegrity`] if the embedded list fails its digest check.
/// - [`Error::EntropySource`] if the CSPRNG fails. Nothing is returned and no
///   fallback source is tried.
pub fn generate<S: EntropySource>(strength: Strength, source: &mut S) -> Result<Mnemonic, Error> {
    wordlist::verify_integrity().map_err(|_| Error::WordlistIntegrity)?;

    let mut entropy = Entropy::zeroed(strength);
    source.fill(entropy.as_mut_significant())?;
    entropy_to_mnemonic(&entropy)
}

/// Converts entropy to its mnemonic. Deterministic and total.
///
/// # Errors
///
/// [`Error::WordlistIntegrity`] if the embedded list fails its digest check.
// Bounds: `word_count <= 24` and `BITS_PER_WORD == 11`, so every product here is
// at most 264. Release builds keep `overflow-checks = on` as a backstop.
#[allow(clippy::arithmetic_side_effects)]
pub fn entropy_to_mnemonic(entropy: &Entropy) -> Result<Mnemonic, Error> {
    wordlist::verify_integrity().map_err(|_| Error::WordlistIntegrity)?;

    let strength = entropy.strength();
    let ent_bytes = strength.entropy_bytes();

    // Working buffer: entropy ‖ checksum byte ‖ slack. Zeroized on drop.
    let mut buf = Zeroizing::new([0u8; BUFFER_BYTES]);

    // SHA-256 over the raw entropy, exactly once. Only the first byte is ever
    // needed (CS is at most 8 bits), so it is copied out and the digest buffer
    // is wiped immediately rather than lingering for the rest of the function.
    let checksum_byte = {
        let mut raw = Sha256::digest(entropy.as_bytes());
        let first = raw.first().copied().unwrap_or(0);
        raw.as_mut_slice().zeroize();
        first
    };

    if let (Some(dst), Some(src)) = (buf.get_mut(..ent_bytes), entropy.as_bytes().get(..)) {
        dst.copy_from_slice(src);
    }
    // Append the whole checksum byte. Only its top CS bits are ever read,
    // because the extraction loop stops after ENT + CS bits -- so there is no
    // need to mask, and masking here would only invite an off-by-one.
    if let Some(slot) = buf.get_mut(ent_bytes) {
        *slot = checksum_byte;
    }

    let word_count = strength.word_count();
    let mut sentence = Zeroizing::new(String::with_capacity(word_count * 9));

    for i in 0..word_count {
        let index = crate::bits::read_index(&*buf, i * BITS_PER_WORD);
        let word = wordlist::word_at(index as usize).ok_or(Error::WordlistIntegrity)?;
        if i > 0 {
            sentence.push(' ');
        }
        sentence.push_str(word);
    }

    Ok(Mnemonic::from_parts(sentence, strength))
}

/// Builds a mnemonic from a caller-supplied index array.
///
/// Used by decode's round-trip check and by tests. Not public API: nothing
/// outside this crate should be constructing phrases from raw indexes.
#[allow(clippy::arithmetic_side_effects)] // i < 24, BITS_PER_WORD == 11
pub(crate) fn indexes_to_buffer(indexes: &[u16]) -> Zeroizing<[u8; BUFFER_BYTES]> {
    let mut buf = Zeroizing::new([0u8; BUFFER_BYTES]);
    for (i, idx) in indexes.iter().enumerate() {
        write_index(&mut *buf, i * BITS_PER_WORD, *idx);
    }
    buf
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
    fn every_strength_produces_the_right_word_count() {
        for s in ALL_STRENGTHS {
            let entropy = Entropy::from_bytes(&vec![0x00; s.entropy_bytes()]).unwrap();
            let m = entropy_to_mnemonic(&entropy).unwrap();
            assert_eq!(m.words().count(), s.word_count());
            assert_eq!(m.word_count(), s.word_count());
        }
    }

    #[test]
    fn every_generated_word_is_on_the_list() {
        for s in ALL_STRENGTHS {
            let entropy = Entropy::from_bytes(&vec![0xFF; s.entropy_bytes()]).unwrap();
            let m = entropy_to_mnemonic(&entropy).unwrap();
            for w in m.words() {
                assert!(
                    wordlist::index_of(w).is_some(),
                    "generated an off-list word"
                );
            }
        }
    }

    #[test]
    fn words_are_joined_by_exactly_one_ascii_space() {
        let entropy = Entropy::from_bytes(&[0x7F; 16]).unwrap();
        let m = entropy_to_mnemonic(&entropy).unwrap();
        assert!(!m.as_str().contains("  "));
        assert!(!m.as_str().starts_with(' '));
        assert!(!m.as_str().ends_with(' '));
        assert_eq!(m.as_str().matches(' ').count(), 11);
    }
}
