# Wordlist provenance

`english.txt` in this directory is the official BIP-39 English wordlist. It is a
frozen protocol constant, not configuration.

## Pinned identity

| Field | Value |
|---|---|
| SHA-256 | `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda` |
| Size | 13,116 bytes |
| Encoding | UTF-8, pure ASCII, LF line endings, trailing newline |
| Entries | 2,048 |

The same digest is pinned in three places, all cross-checked by CI:

* `WORDLIST_SHA256` in `../src/wordlist.rs` (verified at runtime before every
  operation, and by the `digest_matches_pinned_provenance` unit test)
* `ci/verify-provenance.sh` (verified on every CI run, and diffed against the
  Rust constant so the two cannot drift apart)
* this document

## Retrieval

| Field | Value |
|---|---|
| Upstream | `bitcoin/bips`, path `bip-0039/english.txt` |
| Commit | `9f65bdbad199952b1bb03eb85c1a8670b2d56525` |
| URL | `https://raw.githubusercontent.com/bitcoin/bips/9f65bdbad199952b1bb03eb85c1a8670b2d56525/bip-0039/english.txt` |
| Retrieved | 2026-08-02 |

The commit was resolved with `git ls-remote https://github.com/bitcoin/bips.git
HEAD` and the file then fetched at that immutable SHA, so the retrieval is
reproducible by anyone.

## Independent cross-checks

Trusting one upstream is trusting one upstream. Before pinning, the bytes were
checked against three further sources, each an independently maintained
implementation:

| Source | Commit | Path | Result |
|---|---|---|---|
| `trezor/python-mnemonic` | `b57a5ad77a981e743f4167ab2f7927a55c1e82a8` | `src/mnemonic/wordlist/english.txt` | **byte-identical** (same SHA-256) |
| `bitcoinjs/bip39` | `a7ecbfe2e60d0214ce17163d610cad9f7b23140c` | `src/wordlists/english.json` | **word sequence identical** |
| `bitcoinjs/bip39` | `a7ecbfe2e60d0214ce17163d610cad9f7b23140c` | `ts_src/wordlists/english.json` | **word sequence identical** |

The JSON comparisons matter more than a second copy of the same digest would:
they are a different serialization, so agreement demonstrates the *content*
matches rather than that two projects copied one file.

## Structural invariants

Verified at retrieval time and re-verified by unit tests in `../src/wordlist.rs`
on every build:

- exactly 2,048 entries (2^11, one per 11-bit index)
- strictly sorted ascending, all unique
- the `min(4, len)` character prefix is unique across all 2,048 entries
- every entry is ASCII `[a-z]`, 3 to 8 characters
- first entry `abandon`, last entry `zoo`
- every entry is NFKD-invariant
- LF line endings only, trailing newline present

### Caveat recorded for downstream design

103 entries are shorter than four characters, and 110 (short word, longer word)
pairs exist where the short word is a strict prefix of the longer one — `act` is
both a complete word and the start of `action`, `actor`, `actress` and `actual`.

The BIP-39 abbreviation property therefore says *a four-letter prefix identifies
a word*; it does **not** say that any shorter prefix does. Phase 2's typo hint
must only offer a suggestion for inputs of at least four characters. This is
pinned by the `short_words_can_prefix_longer_words` unit test so the assumption
cannot be quietly reintroduced.

## Change control

This file must never change. There is no legitimate reason for the BIP-39
English wordlist to be revised: a different list produces mnemonics no other
wallet can restore.

`ci/verify-provenance.sh` fails the build on any digest mismatch. If it ever
fails, do **not** update the digest to match the file. Re-fetch from the pinned
commit above and establish why the bytes differ.
