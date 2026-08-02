# Test-vector provenance

These files hold the public BIP-39 test vectors used for conformance testing.

They are the **only** place in this repository where real, checksum-valid
mnemonics may appear. That is acceptable precisely because they are public and
burned by design — they have been published in every BIP-39 implementation for
over a decade and control nothing. `ci/fixture-policy-lint.py` exempts these two
paths by name and rejects phrase-shaped content everywhere else.

Tests must reference vectors by *index or entropy hex*, and must never print a
mnemonic on success. CI output stays counts-only.

## Files

### `vectors.json` — primary

| Field | Value |
|---|---|
| SHA-256 | `fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8` |
| Size | 152,400 bytes |
| Upstream | `trezor/python-mnemonic`, path `vectors.json` |
| Commit | `b57a5ad77a981e743f4167ab2f7927a55c1e82a8` |
| Retrieved | 2026-08-02 |

This is the vector set referenced by BIP-39 itself. Structure: an object keyed
by language (12 languages), each a list of 4-tuples:

```
[ entropy_hex, mnemonic, seed_hex, xprv ]
```

The seed values use the passphrase `TREZOR`. Field 3 (`xprv`) is BIP-32 and is
**out of scope for this project** — we stop at the mnemonic, with seed
derivation available only under the test-gated `seed` feature. v1 consumes the
`english` key only; the whole file is vendored unmodified so its digest matches
upstream exactly.

### `vectors-bitcoinjs.json` — secondary cross-check corpus

| Field | Value |
|---|---|
| SHA-256 | `f82223a28bbc687237f269627a7d83319514796dd13d99eeb324345415f169d5` |
| Size | 20,288 bytes |
| Upstream | `bitcoinjs/bip39`, path `test/vectors.json` |
| Commit | `a7ecbfe2e60d0214ce17163d610cad9f7b23140c` |
| Retrieved | 2026-08-02 |

Structure: object with `english`, `custom` and `japanese` keys; English entries
are 3-tuples `[ entropy_hex, mnemonic, seed_hex ]`.

## Cross-implementation agreement

The two English sets were compared at vendoring time:

| Measure | Result |
|---|---|
| English vectors, trezor | 24 |
| English vectors, bitcoinjs | 24 |
| Entropy values present in both | 12 |
| Mnemonic mismatches on shared entropies | **0** |
| Seed mismatches on shared entropies | **0** |

The sets are not identical — each project added 12 further cases — but wherever
they overlap they agree exactly. Their union gives **36 distinct English
entropy values**, which is the corpus Phase 1 should test against.

## Coverage gap: no official 15- or 21-word vectors

Recorded because it contradicts a natural assumption and affects Phase 1:

| Words | ENT bits | Official vectors available |
|---|---|---|
| 12 | 128 | yes (8 per source) |
| 15 | 160 | **none** |
| 18 | 192 | yes (8 per source) |
| 21 | 224 | **none** |
| 24 | 256 | yes (8 per source) |

Both sources cover only ENT ∈ {128, 192, 256}. The core supports all five
standard lengths and the CLI validates all five, so 15- and 21-word handling
cannot be covered by official vectors alone.

Phase 1 must close this with **derived** vectors: generate them from fixed
entropy through our own implementation, then confirm each one independently
against a separate implementation used as an oracle (for example
`python-mnemonic` executed locally). Store them in a clearly separate file,
label them derived-not-official, and record the oracle and its version here.
Derived vectors demonstrate cross-implementation agreement; they are not
authority, and must never be presented as official.

## Change control

Both digests are enforced by `ci/verify-provenance.sh`. Updating either file
requires re-fetching from a pinned upstream commit and updating this document in
the same commit.
