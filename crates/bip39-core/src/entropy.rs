//! Entropy sources.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §3.1, §9.3.
//!
//! There is exactly one entropy source in a release build: the operating
//! system CSPRNG, via `getrandom`, which maps to `getrandom(2)` on Linux,
//! `BCryptGenRandom` on Windows and `SecRandomCopyBytes` on macOS.
//!
//! **It fails closed.** If the OS RNG is unavailable, generation aborts. There
//! is no retry into a different source, no userspace PRNG, no time- or
//! PID-derived fallback. A wallet generated from a degraded source is worse
//! than no wallet, because the user would not know.
//!
//! [`FixedEntropy`] exists only for test vectors and is compiled out of release
//! builds; `ci/check-core-purity.sh` verifies that the CLI cannot enable it.

use crate::error::Error;

/// A source of entropy bytes.
///
/// Implemented by exactly two types: [`OsEntropy`] in production, and
/// [`FixedEntropy`] in tests.
pub trait EntropySource {
    /// Fills `dest` completely with entropy.
    ///
    /// # Errors
    ///
    /// [`Error::EntropySource`] if the source cannot supply the bytes. Callers
    /// must abort — they must not proceed with a partially filled buffer.
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), Error>;
}

/// The operating system CSPRNG. The only source used in production.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsEntropy;

impl EntropySource for OsEntropy {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        // Any error is fatal and deliberately loses its detail: the OS error
        // kind is not actionable here, and the only correct response is to stop.
        getrandom::fill(dest).map_err(|_| Error::EntropySource)
    }
}

/// A deterministic source that replays fixed bytes.
///
/// **Never compiled into a release binary.** It exists so the official test
/// vectors can be driven through the real `generate()` path — proving the
/// production code path is correct, not merely that a parallel test-only path
/// is.
#[cfg(any(test, feature = "test-vectors"))]
pub struct FixedEntropy<'a> {
    bytes: &'a [u8],
    offset: usize,
}

#[cfg(any(test, feature = "test-vectors"))]
impl<'a> FixedEntropy<'a> {
    /// Creates a source that yields `bytes` in order.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
}

#[cfg(any(test, feature = "test-vectors"))]
impl EntropySource for FixedEntropy<'_> {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        let end = self.offset.saturating_add(dest.len());
        let src = self
            .bytes
            .get(self.offset..end)
            .ok_or(Error::EntropySource)?;
        dest.copy_from_slice(src);
        self.offset = end;
        Ok(())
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

    #[test]
    fn os_entropy_produces_bytes() {
        let mut buf = [0u8; 32];
        OsEntropy
            .fill(&mut buf)
            .expect("OS CSPRNG must be available");
        // Not a randomness test -- that would be meaningless at this sample
        // size. It checks only that the buffer was actually written, catching a
        // silently-no-op source.
        assert!(buf.iter().any(|&b| b != 0));
    }

    #[test]
    fn os_entropy_differs_between_calls() {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        OsEntropy.fill(&mut a).unwrap();
        OsEntropy.fill(&mut b).unwrap();
        assert_ne!(a, b, "two CSPRNG reads returned identical bytes");
    }

    #[test]
    fn fixed_entropy_replays_exactly_and_then_refuses() {
        let mut src = FixedEntropy::new(&[1, 2, 3, 4]);
        let mut out = [0u8; 4];
        src.fill(&mut out).unwrap();
        assert_eq!(out, [1, 2, 3, 4]);
        // Exhausted: must error rather than repeat or pad.
        assert_eq!(src.fill(&mut out), Err(Error::EntropySource));
    }
}
