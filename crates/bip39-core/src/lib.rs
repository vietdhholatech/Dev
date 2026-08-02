//! BIP-39 mnemonic core.
//!
//! This crate is deliberately inert with respect to the outside world. It
//! performs no file, network, environment, clock or terminal access, and it
//! never logs. Every byte it operates on is passed in by the caller; every
//! secret it produces is returned to the caller and wiped on drop.
//!
//! # Phase 0 scope
//!
//! Only the wordlist provenance guard is implemented. The BIP-39 encode,
//! decode, normalization, entropy-source and secret-type modules land in
//! Phase 1 (see `docs/plans/bip39-offline-mnemonic-tool.md` §12).
//!
//! # Non-goals
//!
//! This crate does not, and will not, implement wallet recovery, partial-phrase
//! search, checksum repair, candidate enumeration, key derivation beyond the
//! optional test-gated seed function, or any form of chain access. See §15 of
//! the plan for the full out-of-scope contract.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod wordlist;
