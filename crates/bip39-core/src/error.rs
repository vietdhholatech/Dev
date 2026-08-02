//! The error model.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §8.
//!
//! Two rules govern everything here:
//!
//! 1. **No error ever carries secret material.** Not entropy, not a mnemonic,
//!    not a word from one. Positions and counts only. The one exception is
//!    [`Error::UnknownWord`], which carries positions — never the word text —
//!    and the CLI shows the offending word only on an interactive terminal.
//! 2. **No error helps an attacker search.** A failed checksum reports that it
//!    failed and nothing else: no candidate corrections, no "close" phrases, no
//!    hint about which word is wrong. See §15 of the plan.

use alloc::vec::Vec;

/// Stable machine-readable error codes, used by `--json` output.
///
/// These strings are API. Changing one is a breaking change for any script
/// consuming the JSON output.
pub mod code {
    /// Input contained characters outside `[a-z ]` after normalization.
    pub const INPUT_CHARSET: &str = "E_INPUT_CHARSET";
    /// Word count is not one of 12, 15, 18, 21, 24.
    pub const WORDCOUNT: &str = "E_WORDCOUNT";
    /// One or more words are not on the BIP-39 English list.
    pub const UNKNOWN_WORD: &str = "E_UNKNOWN_WORD";
    /// The BIP-39 checksum does not match the entropy.
    pub const CHECKSUM: &str = "E_CHECKSUM";
    /// The operating system CSPRNG was unavailable or failed.
    pub const ENTROPY_SOURCE: &str = "E_ENTROPY_SOURCE";
    /// The embedded wordlist failed its integrity check.
    pub const WORDLIST_INTEGRITY: &str = "E_WORDLIST_INTEGRITY";
    /// Input exceeded the hard length cap before normalization.
    pub const INPUT_TOO_LONG: &str = "E_INPUT_TOO_LONG";
}

/// Every way a BIP-39 operation in this crate can fail.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A character outside `[a-z ]` survived normalization.
    ///
    /// Carries the 0-based character position, which is not secret: it locates
    /// a typo without revealing what was typed.
    InputCharset {
        /// 0-based character index of the first offending character.
        position: usize,
    },

    /// Input exceeded [`MAX_INPUT_BYTES`]. Rejected before normalization so a
    /// hostile input cannot force unbounded work.
    InputTooLong {
        /// Length of the offending input in bytes.
        got: usize,
        /// The cap that was exceeded.
        max: usize,
    },

    /// Word count is not a valid BIP-39 length.
    WordCount {
        /// Number of words actually supplied.
        got: usize,
    },

    /// One or more words are not on the list.
    ///
    /// Carries **1-based positions only**. The words themselves are
    /// deliberately absent: this value may be serialized to JSON or a pipe.
    UnknownWord {
        /// 1-based positions of every unrecognised word, ascending.
        positions: Vec<usize>,
    },

    /// The checksum does not match.
    ///
    /// Carries no detail on purpose. Any additional information — which word is
    /// suspect, how many bits differ — would turn this into a search oracle.
    Checksum,

    /// The OS CSPRNG failed. Generation aborts; there is no fallback source.
    EntropySource,

    /// The embedded wordlist does not match its pinned digest.
    WordlistIntegrity,
}

/// Hard cap on validation input, applied before any normalization work.
///
/// The longest possible real mnemonic is 24 words of at most 8 characters plus
/// separators. This cap is far above that and still small enough that no input
/// can cause meaningful allocation.
pub const MAX_INPUT_BYTES: usize = 4096;

impl Error {
    /// The stable machine-readable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Error::InputCharset { .. } => code::INPUT_CHARSET,
            Error::InputTooLong { .. } => code::INPUT_TOO_LONG,
            Error::WordCount { .. } => code::WORDCOUNT,
            Error::UnknownWord { .. } => code::UNKNOWN_WORD,
            Error::Checksum => code::CHECKSUM,
            Error::EntropySource => code::ENTROPY_SOURCE,
            Error::WordlistIntegrity => code::WORDLIST_INTEGRITY,
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InputCharset { position } => write!(
                f,
                "unexpected character at position {position}: a recovery phrase \
                 contains only lowercase letters and spaces"
            ),
            Error::InputTooLong { got, max } => {
                write!(f, "input too long: {got} bytes, maximum is {max}")
            }
            Error::WordCount { got } => {
                write!(f, "expected 12, 15, 18, 21 or 24 words, found {got}")
            }
            Error::UnknownWord { positions } => {
                write!(f, "not on the BIP-39 wordlist, at position(s): ")?;
                for (i, p) in positions.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{p}")?;
                }
                Ok(())
            }
            // Deliberately terse. Naming a likely-wrong word would make this a
            // search oracle, which §15 of the plan forbids outright.
            Error::Checksum => f.write_str(
                "checksum does not match. Every word is a real BIP-39 word, but this \
                 combination is not a valid phrase — most often a word is in the wrong \
                 position, or one word was transcribed as a different real word. \
                 This tool will not try to guess the correct phrase.",
            ),
            Error::EntropySource => f.write_str(
                "the operating system random number generator is unavailable. \
                 Refusing to generate: there is no safe fallback.",
            ),
            Error::WordlistIntegrity => {
                f.write_str("the embedded BIP-39 wordlist failed its integrity check")
            }
        }
    }
}
