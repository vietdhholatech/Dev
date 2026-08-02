//! Secret-bearing types and the BIP-39 strength parameters.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §6.1.
//!
//! The rules encoded here, so that misuse is a compile error rather than a
//! review finding: secret types have **no `Clone`, no `Copy`, no `Display`, no
//! serialization**, a `Debug` that prints `<REDACTED>`, and a `Drop` that wipes
//! the buffer. There is no method that copies a secret out except the explicit
//! accessors the CLI needs to render it once.

use alloc::string::String;
use zeroize::{Zeroize, Zeroizing};

use crate::error::Error;

/// The five standard BIP-39 sizes.
///
/// `ENT` is the entropy size in bits, `CS = ENT / 32` is the checksum size, and
/// `(ENT + CS) / 11` is the word count. All three are derived here rather than
/// written out, so they cannot disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    /// 128 bits of entropy, 12 words.
    Words12,
    /// 160 bits of entropy, 15 words.
    Words15,
    /// 192 bits of entropy, 18 words.
    Words18,
    /// 224 bits of entropy, 21 words.
    Words21,
    /// 256 bits of entropy, 24 words.
    Words24,
}

/// Every strength, ascending. Useful for exhaustive tests.
pub const ALL_STRENGTHS: [Strength; 5] = [
    Strength::Words12,
    Strength::Words15,
    Strength::Words18,
    Strength::Words21,
    Strength::Words24,
];

/// Largest entropy size in bytes, used to size fixed buffers.
pub const MAX_ENTROPY_BYTES: usize = 32;

/// Largest word count.
pub const MAX_WORDS: usize = 24;

impl Strength {
    /// Entropy size in bits (`ENT`).
    #[must_use]
    pub const fn entropy_bits(self) -> usize {
        match self {
            Strength::Words12 => 128,
            Strength::Words15 => 160,
            Strength::Words18 => 192,
            Strength::Words21 => 224,
            Strength::Words24 => 256,
        }
    }

    /// Entropy size in bytes.
    #[must_use]
    pub const fn entropy_bytes(self) -> usize {
        self.entropy_bits() / 8
    }

    /// Checksum size in bits (`CS = ENT / 32`): 4, 5, 6, 7 or 8.
    #[must_use]
    pub const fn checksum_bits(self) -> usize {
        self.entropy_bits() / 32
    }

    /// Number of words: `(ENT + CS) / 11`.
    ///
    /// `ENT <= 256` and `CS <= 8`, so the sum cannot overflow.
    #[must_use]
    #[allow(clippy::arithmetic_side_effects)]
    pub const fn word_count(self) -> usize {
        (self.entropy_bits() + self.checksum_bits()) / 11
    }

    /// The strength for a given word count, if it is a valid BIP-39 length.
    #[must_use]
    pub const fn from_word_count(words: usize) -> Option<Self> {
        match words {
            12 => Some(Strength::Words12),
            15 => Some(Strength::Words15),
            18 => Some(Strength::Words18),
            21 => Some(Strength::Words21),
            24 => Some(Strength::Words24),
            _ => None,
        }
    }

    /// The strength for a given entropy length in bytes.
    #[must_use]
    pub const fn from_entropy_bytes(len: usize) -> Option<Self> {
        match len {
            16 => Some(Strength::Words12),
            20 => Some(Strength::Words15),
            24 => Some(Strength::Words18),
            28 => Some(Strength::Words21),
            32 => Some(Strength::Words24),
            _ => None,
        }
    }
}

/// Raw BIP-39 entropy. **This is the wallet.**
///
/// Held in a fixed-size buffer that never reallocates, so no stale heap copy is
/// left behind, and wiped on drop. It has no `Clone` and no `Display`: every
/// additional copy is another buffer someone has to remember to wipe.
pub struct Entropy {
    bytes: Zeroizing<[u8; MAX_ENTROPY_BYTES]>,
    strength: Strength,
}

impl Entropy {
    /// Wraps entropy bytes, inferring the strength from the length.
    ///
    /// # Errors
    ///
    /// Returns [`Error::WordCount`] if the length is not 16, 20, 24, 28 or 32
    /// bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let strength = Strength::from_entropy_bytes(bytes.len())
            .ok_or(Error::WordCount { got: bytes.len() })?;
        let mut buf = Zeroizing::new([0u8; MAX_ENTROPY_BYTES]);
        buf.get_mut(..bytes.len())
            .ok_or(Error::WordCount { got: bytes.len() })?
            .copy_from_slice(bytes);
        Ok(Self {
            bytes: buf,
            strength,
        })
    }

    /// Creates a zeroed buffer of the right size, to be filled in place.
    ///
    /// Used by generation so that CSPRNG output is written directly into its
    /// final home rather than through a temporary the caller must also wipe.
    #[must_use]
    pub(crate) fn zeroed(strength: Strength) -> Self {
        Self {
            bytes: Zeroizing::new([0u8; MAX_ENTROPY_BYTES]),
            strength,
        }
    }

    /// Mutable access to exactly the significant bytes, for in-place filling.
    ///
    /// The slice is provably in bounds: `entropy_bytes()` returns at most 32 for
    /// every `Strength`, and the backing array is `[u8; MAX_ENTROPY_BYTES]` with
    /// `MAX_ENTROPY_BYTES == 32`.
    #[allow(clippy::indexing_slicing)]
    pub(crate) fn as_mut_significant(&mut self) -> &mut [u8] {
        let n = self.strength.entropy_bytes();
        // Bounded by construction: `entropy_bytes()` never exceeds the buffer.
        &mut self.bytes[..n]
    }

    /// The significant entropy bytes.
    ///
    /// In bounds by the same argument as `as_mut_significant`.
    #[must_use]
    #[allow(clippy::indexing_slicing)]
    pub fn as_bytes(&self) -> &[u8] {
        let n = self.strength.entropy_bytes();
        &self.bytes[..n]
    }

    /// The strength this entropy corresponds to.
    #[must_use]
    pub const fn strength(&self) -> Strength {
        self.strength
    }
}

impl Drop for Entropy {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Redacted: a `Debug` that printed entropy would leak it into any log line,
/// panic message or debugger session that touched it.
impl core::fmt::Debug for Entropy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Entropy(<REDACTED>, {:?})", self.strength)
    }
}

/// A BIP-39 mnemonic sentence. **This is the wallet.**
///
/// Built once into a pre-sized buffer so the allocation never grows and leaves
/// a stale copy behind. No `Clone`, no `Display`, no serialization — rendering
/// it is an explicit act via [`Mnemonic::as_str`], which the CLI does exactly
/// once, to a terminal.
pub struct Mnemonic {
    sentence: Zeroizing<String>,
    strength: Strength,
}

impl Mnemonic {
    pub(crate) fn from_parts(sentence: Zeroizing<String>, strength: Strength) -> Self {
        Self { sentence, strength }
    }

    /// The sentence, space-separated.
    ///
    /// Every call site is a disclosure. There is one in this project: the
    /// terminal renderer in `bip39-cli`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.sentence
    }

    /// The individual words, in order. Order is part of the secret.
    pub fn words(&self) -> impl Iterator<Item = &str> {
        self.sentence.split(' ')
    }

    /// Number of words.
    #[must_use]
    pub const fn word_count(&self) -> usize {
        self.strength.word_count()
    }

    /// The strength this mnemonic encodes.
    #[must_use]
    pub const fn strength(&self) -> Strength {
        self.strength
    }
}

impl Drop for Mnemonic {
    fn drop(&mut self) {
        self.sentence.zeroize();
    }
}

impl core::fmt::Debug for Mnemonic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Mnemonic(<REDACTED>, {} words)", self.word_count())
    }
}

/// The result of validating a mnemonic. Carries no secret material, so it is
/// safe to serialize, print or return over a pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validation {
    /// Number of words in the validated phrase.
    pub word_count: usize,
    /// Entropy strength in bits.
    pub entropy_bits: usize,
    /// The strength enum, for callers that want it typed.
    pub strength: Strength,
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
    fn strength_parameters_match_the_specification() {
        // The table from plan §3.1. Derived rather than hard-coded, so this test
        // is a real check of the derivation, not a restatement of it.
        let expected = [
            (Strength::Words12, 128, 4, 132, 12, 16),
            (Strength::Words15, 160, 5, 165, 15, 20),
            (Strength::Words18, 192, 6, 198, 18, 24),
            (Strength::Words21, 224, 7, 231, 21, 28),
            (Strength::Words24, 256, 8, 264, 24, 32),
        ];
        for (s, ent, cs, total, words, bytes) in expected {
            assert_eq!(s.entropy_bits(), ent);
            assert_eq!(s.checksum_bits(), cs);
            assert_eq!(s.entropy_bits() + s.checksum_bits(), total);
            assert_eq!(s.word_count(), words);
            assert_eq!(s.entropy_bytes(), bytes);
            // Every bit must land in exactly one 11-bit index, with none over.
            assert_eq!(total % 11, 0);
            assert_eq!(total / 11, words);
        }
    }

    #[test]
    fn strength_round_trips_through_word_count_and_length() {
        for s in ALL_STRENGTHS {
            assert_eq!(Strength::from_word_count(s.word_count()), Some(s));
            assert_eq!(Strength::from_entropy_bytes(s.entropy_bytes()), Some(s));
        }
        for bad in [0, 1, 11, 13, 23, 25, 100] {
            assert_eq!(Strength::from_word_count(bad), None);
        }
    }

    #[test]
    fn debug_never_reveals_secret_material() {
        use alloc::format;
        let e = Entropy::from_bytes(&[0xAB; 16]).expect("16 bytes is valid");
        let rendered = format!("{e:?}");
        assert!(rendered.contains("REDACTED"));
        assert!(!rendered.contains("ab"), "Debug leaked entropy bytes");
    }
}
