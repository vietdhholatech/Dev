# bip39 — offline recovery-phrase generator and validator

A minimal, fully offline utility for generating and validating BIP-39
cryptocurrency wallet recovery phrases.

> ## Status: Phase 0 — scaffolding only
>
> **This build cannot generate or validate a phrase yet.** What exists is the
> foundation the rest is built on: pinned wordlist provenance, crate boundaries,
> dependency policy, and the CI gates that enforce them. The `bip39` binary
> currently runs its integrity check and exits 3.
>
> Do not use this for anything real.

## What it does

| Command | Status |
|---|---|
| `bip39 generate --words 12` | Phase 2 |
| `bip39 generate --words 24` | Phase 2 |
| `bip39 validate` | Phase 2 |
| `bip39 selftest` | Phase 2 |
| `bip39 wordlist-info` | Phase 2 |

Phrases are generated from 128 or 256 bits of operating-system CSPRNG entropy,
following BIP-39 exactly: SHA-256 checksum, 11-bit index split, official English
wordlist. Validation checks word membership, word count, structure and checksum,
locally, and retains nothing.

## What it deliberately does not do

No wallet recovery, missing-word search, checksum repair, candidate enumeration
or brute force. No balance lookup, blockchain access, address derivation or
wallet scanning. No network access of any kind — no telemetry, analytics, crash
reporting, update checks, remote fonts or CDNs. No clipboard integration.

These are not unimplemented. They are refused, and the design makes them
awkward to add: a failed checksum reports only that it failed.

## Security

A recovery phrase *is* the wallet. Read [`docs/SECURITY.md`](docs/SECURITY.md)
before trusting this with funds — in particular the sections on threats it does
not address and where memory clearing cannot be guaranteed.

## Repository layout

```
crates/bip39-core/     BIP-39 logic. No I/O, no logging, no unsafe, no_std-compatible.
crates/bip39-cli/      The `bip39` binary: all I/O and platform code.
tests-vectors/         Official public BIP-39 test vectors, digest-pinned.
ci/                    Provenance, boundary, fixture-policy and no-network harnesses.
docs/SECURITY.md       Threat model and honest limitations.
docs/SUPPLY_CHAIN.md   Dependency controls and audit log.
docs/plans/            Full implementation plan.
```

## Building

```sh
cargo build --workspace          # normal build
cargo test  --workspace          # unit tests, including wordlist invariants
```

To build with no registry access, the way CI and releases do:

```sh
ci/vendor.sh                                                    # once, online
ci/no-network.sh cargo build --workspace --release --frozen --offline
```

## Checks

```sh
ci/verify-provenance.sh              # vendored data matches pinned digests
ci/check-core-purity.sh              # crate boundaries hold
python3 ci/fixture-policy-lint.py    # no usable phrase is committed
python3 ci/fixture-policy-lint.py --selftest
cargo deny check                     # requires cargo-deny >= 0.20
```

## Contributing

Two rules that are enforced mechanically and are not negotiable:

1. **Never commit a real recovery phrase.** Not in tests, docs, screenshots,
   fixtures or CI output. Demo material must be checksum-invalid and marked
   `INVALID -- NON-PRODUCTION`. `ci/fixture-policy-lint.py` fails the build.
2. **Never add a dependency without an entry in `docs/SUPPLY_CHAIN.md`.** The
   committed dependency-tree snapshot is diffed on every CI run.

## License

MIT. See [`LICENSE`](LICENSE).
