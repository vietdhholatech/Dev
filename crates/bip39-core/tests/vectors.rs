//! Conformance against the official public BIP-39 test vectors.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §9.
//!
//! This is the test that matters. An off-by-one or an MSB/LSB mixup in the
//! 11-bit windowing produces mnemonics that are structurally perfect and that no
//! other wallet can restore; only comparison against independently produced
//! vectors catches it.
//!
//! **Output discipline:** these vectors are public and burned, but the habit is
//! not negotiable. Nothing here prints a mnemonic or a seed on success.
//! Failures identify a vector by index and entropy hex, never by phrase.

// Library-robustness lints, relaxed for tests: a panic here IS the failure
// signal, and the fixtures are fixed-size vendored files.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use bip39_core::{entropy_to_mnemonic, mnemonic_to_entropy, validate, Entropy};

/// One English test vector, reduced to the fields this project cares about.
/// The trezor set also carries a BIP-32 `xprv`, which is out of scope.
struct Vector {
    source: &'static str,
    index: usize,
    entropy_hex: String,
    mnemonic: String,
    seed_hex: String,
}

impl Vector {
    /// A label safe to print in a failure message: no phrase, no seed.
    fn label(&self) -> String {
        format!(
            "{}[{}] entropy={}",
            self.source, self.index, self.entropy_hex
        )
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn load_vectors() -> Vec<Vector> {
    let root = repo_root().join("tests-vectors");
    let mut out = Vec::new();

    // Primary: trezor/python-mnemonic. 4-tuples [entropy, mnemonic, seed, xprv].
    let raw = fs::read_to_string(root.join("vectors.json")).expect("vendored vectors.json");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
    for (i, entry) in doc["english"]
        .as_array()
        .expect("english vectors")
        .iter()
        .enumerate()
    {
        out.push(Vector {
            source: "trezor",
            index: i,
            entropy_hex: entry[0].as_str().unwrap().to_owned(),
            mnemonic: entry[1].as_str().unwrap().to_owned(),
            seed_hex: entry[2].as_str().unwrap().to_owned(),
        });
    }

    // Secondary cross-check corpus: bitcoinjs/bip39. 3-tuples, no xprv.
    let raw = fs::read_to_string(root.join("vectors-bitcoinjs.json"))
        .expect("vendored vectors-bitcoinjs.json");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
    for (i, entry) in doc["english"]
        .as_array()
        .expect("english vectors")
        .iter()
        .enumerate()
    {
        out.push(Vector {
            source: "bitcoinjs",
            index: i,
            entropy_hex: entry[0].as_str().unwrap().to_owned(),
            mnemonic: entry[1].as_str().unwrap().to_owned(),
            seed_hex: entry[2].as_str().unwrap().to_owned(),
        });
    }

    assert_eq!(
        out.len(),
        48,
        "expected 24 vectors from each of two sources"
    );
    out
}

#[test]
fn entropy_to_mnemonic_matches_every_official_vector() {
    let vectors = load_vectors();
    for v in &vectors {
        let bytes = hex::decode(&v.entropy_hex).expect("vector entropy is hex");
        let entropy = Entropy::from_bytes(&bytes).expect("vector entropy length is standard");
        let produced = entropy_to_mnemonic(&entropy).expect("encoding must succeed");
        assert_eq!(
            produced.as_str(),
            v.mnemonic,
            "mnemonic mismatch for {}",
            v.label()
        );
    }
    eprintln!("entropy -> mnemonic: {} vectors matched", vectors.len());
}

#[test]
fn mnemonic_to_entropy_inverts_every_official_vector() {
    let vectors = load_vectors();
    for v in &vectors {
        let expected = hex::decode(&v.entropy_hex).unwrap();
        let recovered = mnemonic_to_entropy(&v.mnemonic)
            .unwrap_or_else(|e| panic!("decode failed for {}: {e}", v.label()));
        assert_eq!(
            recovered.as_bytes(),
            &expected[..],
            "entropy mismatch for {}",
            v.label()
        );
    }
    eprintln!("mnemonic -> entropy: {} vectors matched", vectors.len());
}

#[test]
fn every_official_vector_validates() {
    let vectors = load_vectors();
    for v in &vectors {
        let report = validate(&v.mnemonic)
            .unwrap_or_else(|e| panic!("validation failed for {}: {e}", v.label()));
        let expected_words = v.mnemonic.split_whitespace().count();
        assert_eq!(report.word_count, expected_words, "{}", v.label());
        assert_eq!(
            report.entropy_bits,
            v.entropy_hex.len() * 4,
            "{}",
            v.label()
        );
    }
}

#[test]
fn twelve_and_twentyfour_word_vectors_are_both_covered() {
    // The two lengths the CLI generates must be genuinely exercised, not merely
    // assumed present in the corpus.
    let vectors = load_vectors();
    let mut counts = std::collections::BTreeMap::new();
    for v in &vectors {
        *counts
            .entry(v.mnemonic.split_whitespace().count())
            .or_insert(0) += 1;
    }
    assert!(
        counts.get(&12).copied().unwrap_or(0) >= 8,
        "no 12-word coverage"
    );
    assert!(
        counts.get(&24).copied().unwrap_or(0) >= 8,
        "no 24-word coverage"
    );
    eprintln!("word-count coverage: {counts:?}");
}

#[test]
fn documented_coverage_gap_still_holds() {
    // Phase 0 recorded that no official 15- or 21-word English vectors exist
    // (tests-vectors/PROVENANCE.md). If an upstream refresh ever adds them, this
    // test fails so the derived-vector workaround can be retired deliberately
    // rather than left in place forever.
    let vectors = load_vectors();
    let lengths: BTreeSet<usize> = vectors
        .iter()
        .map(|v| v.mnemonic.split_whitespace().count())
        .collect();
    assert_eq!(
        lengths,
        BTreeSet::from([12, 18, 24]),
        "vector corpus coverage changed; update tests-vectors/PROVENANCE.md"
    );
}

#[test]
fn cross_source_vectors_agree_where_they_overlap() {
    // The two corpora were compared at vendoring time and agreed on all 12
    // shared entropies. Re-checking here keeps that property honest if either
    // file is ever refreshed.
    let vectors = load_vectors();
    let mut shared = 0usize;
    for a in vectors.iter().filter(|v| v.source == "trezor") {
        for b in vectors.iter().filter(|v| v.source == "bitcoinjs") {
            if a.entropy_hex.eq_ignore_ascii_case(&b.entropy_hex) {
                shared += 1;
                assert_eq!(a.mnemonic, b.mnemonic, "sources disagree for {}", a.label());
                assert!(
                    a.seed_hex.eq_ignore_ascii_case(&b.seed_hex),
                    "sources disagree on seed for {}",
                    a.label()
                );
            }
        }
    }
    assert_eq!(
        shared, 12,
        "expected 12 shared entropy values across sources"
    );
}

#[test]
fn tampered_vectors_are_rejected() {
    // Derived from official vectors by construction, so no phrase is hard-coded
    // here. Each mutation must be caught, and caught with the *right* error.
    let vectors = load_vectors();
    for v in vectors.iter().take(6) {
        let words: Vec<&str> = v.mnemonic.split(' ').collect();

        // Swapping two words keeps every word valid but breaks the checksum,
        // unless the two happen to be identical.
        if words.len() >= 2 && words[0] != words[words.len() - 1] {
            let mut swapped = words.clone();
            let last = swapped.len() - 1;
            swapped.swap(0, last);
            assert!(
                matches!(
                    validate(&swapped.join(" ")),
                    Err(bip39_core::Error::Checksum)
                ),
                "swapped words accepted for {}",
                v.label()
            );
        }

        // Dropping a word must be a word-count error, not a checksum error.
        let mut short = words.clone();
        short.pop();
        assert!(
            matches!(
                validate(&short.join(" ")),
                Err(bip39_core::Error::WordCount { .. })
            ),
            "short phrase accepted for {}",
            v.label()
        );

        // An off-list word must be a membership error naming position 1 only.
        let mut unknown = words.clone();
        unknown[0] = "notaword";
        match validate(&unknown.join(" ")) {
            Err(bip39_core::Error::UnknownWord { positions }) => {
                assert_eq!(positions, vec![1], "{}", v.label());
            }
            other => panic!("expected UnknownWord for {}, got {other:?}", v.label()),
        }
    }
}

#[test]
fn normalization_accepts_cosmetic_variations_of_official_vectors() {
    let vectors = load_vectors();
    for v in vectors.iter().take(6) {
        let expected = hex::decode(&v.entropy_hex).unwrap();
        let variants = [
            v.mnemonic.to_uppercase(),
            format!("   {}   ", v.mnemonic),
            v.mnemonic.replace(' ', "\u{00A0}"), // no-break space
            v.mnemonic.replace(' ', "\u{3000}"), // ideographic space
            v.mnemonic.replace(' ', "   "),      // repeated spaces
            v.mnemonic.replace(' ', "\t"),
        ];
        for (i, variant) in variants.iter().enumerate() {
            let recovered = mnemonic_to_entropy(variant)
                .unwrap_or_else(|e| panic!("variant {i} rejected for {}: {e}", v.label()));
            assert_eq!(
                recovered.as_bytes(),
                &expected[..],
                "variant {i} for {}",
                v.label()
            );
        }
    }
}

/// Deterministic generation through the real production `generate()` path.
///
/// Requires the `test-vectors` feature, which is compiled out of release builds
/// and which `bip39-cli` cannot enable.
#[cfg(feature = "test-vectors")]
#[test]
fn generate_with_injected_entropy_reproduces_official_vectors() {
    use bip39_core::entropy::FixedEntropy;
    use bip39_core::generate;
    use bip39_core::types::Strength;

    let vectors = load_vectors();
    for v in &vectors {
        let bytes = hex::decode(&v.entropy_hex).unwrap();
        let strength = Strength::from_entropy_bytes(bytes.len()).unwrap();
        let mut source = FixedEntropy::new(&bytes);
        let produced = generate(strength, &mut source).expect("generation must succeed");
        assert_eq!(
            produced.as_str(),
            v.mnemonic,
            "generate() mismatch for {}",
            v.label()
        );
    }
    eprintln!(
        "generate() with fixed entropy: {} vectors matched",
        vectors.len()
    );
}

/// Full mnemonic-to-seed conformance, which is what actually exercises NFKD of
/// the sentence and the `"mnemonic" ‖ passphrase` salt.
#[cfg(feature = "seed")]
#[test]
fn mnemonic_to_seed_matches_official_vectors() {
    use bip39_core::seed::mnemonic_to_seed;

    let vectors = load_vectors();
    for v in &vectors {
        let bytes = hex::decode(&v.entropy_hex).unwrap();
        let entropy = Entropy::from_bytes(&bytes).unwrap();
        let mnemonic = entropy_to_mnemonic(&entropy).unwrap();
        // The official vectors all use the passphrase "TREZOR".
        let seed = mnemonic_to_seed(&mnemonic, "TREZOR");
        let expected = hex::decode(&v.seed_hex).unwrap();
        assert_eq!(&seed[..], &expected[..], "seed mismatch for {}", v.label());
    }
    eprintln!("mnemonic -> seed: {} vectors matched", vectors.len());
}
