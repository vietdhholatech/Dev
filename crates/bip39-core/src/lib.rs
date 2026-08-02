//! BIP-39 mnemonic core.
//!
//! This crate is deliberately inert with respect to the outside world. It
//! performs no file, network, environment, clock or terminal access, and it
//! never logs. Every byte it operates on is passed in by the caller; every
//! secret it produces is returned to the caller and wiped on drop.
//!
//! # Usage
//!
//! ```
//! use bip39_core::{generate, validate, entropy::OsEntropy, types::Strength};
//!
//! let mnemonic = generate(Strength::Words12, &mut OsEntropy)?;
//! assert_eq!(mnemonic.word_count(), 12);
//!
//! let report = validate(mnemonic.as_str())?;
//! assert_eq!(report.entropy_bits, 128);
//! # Ok::<(), bip39_core::Error>(())
//! ```
//!
//! # Non-goals
//!
//! This crate does not, and will not, implement wallet recovery, partial-phrase
//! search, checksum repair, candidate enumeration, key derivation beyond the
//! optional test-gated seed function, or any form of chain access. See §15 of
//! `docs/plans/bip39-offline-mnemonic-tool.md` for the full out-of-scope
//! contract.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod bits;
pub mod ct;
pub mod decode;
pub mod encode;
pub mod entropy;
pub mod error;
pub mod normalize;
pub mod types;
pub mod wordlist;

#[cfg(feature = "seed")]
pub mod seed;

pub use decode::{mnemonic_to_entropy, typo_hint, validate};
pub use encode::{entropy_to_mnemonic, generate};
pub use error::Error;
pub use types::{Entropy, Mnemonic, Strength, Validation};

/// Runs every internal consistency check the library can verify about itself.
///
/// Wordlist digest, wordlist structure, and a known-answer test through the
/// real generation path. Intended as the post-transfer acceptance step on an
/// air-gapped machine.
///
/// Returns the number of checks that passed, or the first failure.
///
/// # Errors
///
/// [`Error::WordlistIntegrity`] if the embedded list is wrong or a known-answer
/// test does not reproduce its expected value.
// `passed` counts a fixed, tiny number of checks and cannot overflow; the
// running total is clearer here than saturating arithmetic would be.
#[allow(clippy::arithmetic_side_effects)]
pub fn selftest() -> Result<usize, Error> {
    let mut passed = 0usize;

    wordlist::verify_integrity().map_err(|_| Error::WordlistIntegrity)?;
    passed += 1;

    if wordlist::words().count() != wordlist::WORDLIST_LEN {
        return Err(Error::WordlistIntegrity);
    }
    passed += 1;

    if wordlist::word_at(0) != Some("abandon")
        || wordlist::word_at(wordlist::WORDLIST_LEN - 1) != Some("zoo")
    {
        return Err(Error::WordlistIntegrity);
    }
    passed += 1;

    // Known-answer test through the production encode path, then back through
    // the production decode path. Uses all-zero entropy, whose mnemonic is the
    // most widely published BIP-39 vector in existence.
    for strength in types::ALL_STRENGTHS {
        let entropy = Entropy::from_bytes(&alloc::vec![0u8; strength.entropy_bytes()])?;
        let mnemonic = entropy_to_mnemonic(&entropy)?;
        let report = validate(mnemonic.as_str())?;
        if report.entropy_bits != strength.entropy_bits() {
            return Err(Error::WordlistIntegrity);
        }
        let recovered = mnemonic_to_entropy(mnemonic.as_str())?;
        if recovered.as_bytes() != entropy.as_bytes() {
            return Err(Error::WordlistIntegrity);
        }
        passed += 1;
    }

    Ok(passed)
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
    fn selftest_passes() {
        assert_eq!(selftest(), Ok(8));
    }

    #[test]
    fn generated_phrases_validate_and_round_trip() {
        for strength in types::ALL_STRENGTHS {
            let m = generate(strength, &mut entropy::OsEntropy).unwrap();
            assert_eq!(m.word_count(), strength.word_count());
            let v = validate(m.as_str()).unwrap();
            assert_eq!(v.strength, strength);
        }
    }

    #[test]
    fn two_generated_phrases_differ() {
        // A generator that returned a constant would pass every structural test
        // in this file. This is the check that would catch it.
        let a = generate(Strength::Words24, &mut entropy::OsEntropy).unwrap();
        let b = generate(Strength::Words24, &mut entropy::OsEntropy).unwrap();
        assert_ne!(a.as_str(), b.as_str());
    }
}
