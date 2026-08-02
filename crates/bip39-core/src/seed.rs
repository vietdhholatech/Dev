//! Mnemonic → seed (PBKDF2), behind the off-by-default `seed` feature.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §3.2, §7.5.
//!
//! This exists so the official test vectors can be checked end to end — their
//! third field is a seed, and verifying it proves our NFKD handling and phrase
//! rendering match the reference implementations exactly.
//!
//! **It is not exposed by the CLI in v1.** Seed derivation is the boundary
//! where a mnemonic tool starts becoming a wallet, and this project stops at
//! the mnemonic.
//!
//! ```text
//! seed = PBKDF2-HMAC-SHA512(
//!            password = NFKD(sentence),
//!            salt     = "mnemonic" ‖ NFKD(passphrase),
//!            c        = 2048,
//!            dkLen    = 64)
//! ```

use hmac::Hmac;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::normalize::normalize_passphrase;
use crate::types::Mnemonic;

/// Length of a BIP-39 seed in bytes.
pub const SEED_BYTES: usize = 64;

/// PBKDF2 iteration count, fixed by BIP-39.
pub const PBKDF2_ROUNDS: u32 = 2048;

/// The fixed salt prefix, fixed by BIP-39.
const SALT_PREFIX: &str = "mnemonic";

/// Derives the 64-byte seed from a mnemonic and optional passphrase.
///
/// An empty passphrase is the normal case and is what the "no passphrase"
/// configuration means — it is not a special case in the algorithm.
///
/// The returned buffer wipes itself on drop. **A seed is as sensitive as the
/// mnemonic**: it is the direct input to key derivation.
#[must_use]
pub fn mnemonic_to_seed(mnemonic: &Mnemonic, passphrase: &str) -> Zeroizing<[u8; SEED_BYTES]> {
    // The mnemonic is already normalized: it was either generated from the
    // wordlist or reconstructed through `normalize_mnemonic`.
    let password = mnemonic.as_str().as_bytes();

    let normalized_pass = normalize_passphrase(passphrase);
    let mut salt = Zeroizing::new(alloc::vec::Vec::with_capacity(
        SALT_PREFIX.len().saturating_add(normalized_pass.len()),
    ));
    salt.extend_from_slice(SALT_PREFIX.as_bytes());
    salt.extend_from_slice(normalized_pass.as_bytes());

    let mut out = Zeroizing::new([0u8; SEED_BYTES]);
    // Infallible for a non-zero output length.
    let _ = pbkdf2::pbkdf2::<Hmac<Sha512>>(password, &salt, PBKDF2_ROUNDS, &mut *out);
    out
}
