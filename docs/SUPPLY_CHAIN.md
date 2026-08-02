# Supply-chain controls and audit log

Plan reference: [`plans/bip39-offline-mnemonic-tool.md`](plans/bip39-offline-mnemonic-tool.md) §10.

Every dependency is code that runs with the same privileges as the code handling
entropy. The budget is deliberately tiny so that reviewing all of it stays
possible.

## Controls

| Control | Mechanism | Enforced by |
|---|---|---|
| Exact version pinning | `Cargo.lock`, committed, with a SHA-256 per crate | `--locked` / `--frozen` in CI |
| No registry access at build time | `ci/vendor.sh` populates `vendor/`; builds run `--frozen --offline` | `ci/no-network.sh` (network namespace) |
| No new transitive dependency without review | `ci/snapshots/cargo-tree.txt` diffed on every run | CI job `supply-chain` |
| No vulnerable or yanked crates | RustSec advisories | `cargo deny check advisories` |
| No network-capable or weak-RNG crates | explicit ban list | `cargo deny check bans` |
| Approved licenses only | allowlist | `cargo deny check licenses` |
| Published crates.io sources only, no git deps | source policy | `cargo deny check sources` |

`cargo-deny` must be **0.20 or newer**. Older releases (0.16.x was tried) fail to
parse CVSS 4.0 scores in current RustSec advisories and abort the advisory check
with a parse error that looks unrelated to this project.

## Runtime dependency budget

Four crates. Adding a fifth requires an entry in the log below.

| Crate | Purpose | Notes |
|---|---|---|
| `sha2` | SHA-256 for the BIP-39 checksum; SHA-512 for the test-gated seed function | RustCrypto, widely reviewed, `no_std` |
| `getrandom` | the OS CSPRNG, and the only entropy source | thin shim over `getrandom(2)`, `BCryptGenRandom`, `SecRandomCopyBytes`; fails closed |
| `zeroize` | compiler-fenced wiping of secret buffers on drop | |
| `unicode-normalization` | NFKD normalization of input | |

Under the off-by-default `seed` feature: `pbkdf2` and `hmac`, used only so the
official vectors can be checked end to end. Not reachable from the CLI.

Dev-only (never linked into a release binary): `hex`, `serde_json`, and their
transitive crates, listed in the snapshot.

We deliberately do **not** depend on a general-purpose BIP-39 or wallet library.
The BIP-39 bit plumbing is about 200 lines; writing it against the official
vectors keeps the audit surface small and keeps full control of the secret
types. Cryptographic primitives are never hand-rolled.

## Why `vendor/` is not committed

`Cargo.lock` records a SHA-256 for every crate, so version and content pinning
do not depend on the sources being in git. Vendoring adds one further property:
building with no registry access at all.

`ci/vendor.sh` reproduces `vendor/` deterministically from the lockfile, and
cargo re-verifies every crate against its recorded checksum. That gives the same
offline-build guarantee without adding roughly 20 MB and 1,300 files to a shared
repository.

The tradeoff: a fresh clone needs one network-connected `ci/vendor.sh` before it
can build offline. This matches the intended workflow — vendor and build on a
connected machine, transfer signed binaries to the air-gapped one — but a
project wanting maximum air-gap fidelity should commit `vendor/` instead, by
removing the `/vendor/` and `/.cargo/config.toml` entries from `.gitignore`.

## Procedure for changing a dependency

1. Make the change and run `cargo update -p <crate> --precise <version>`.
2. Read the upstream diff, specifically for new I/O, network use, `build.rs`
   changes, or new `unsafe`.
3. Run `ci/update-tree-snapshot.sh` and `cargo deny check`.
4. Re-run `ci/vendor.sh`.
5. Add a row to the audit log below. A version bump with no log entry is a CI
   failure, by design.

## Audit log

| Date | Change | Reviewed | Notes |
|---|---|---|---|
| 2026-08-02 | Phases 1–3: added `libc` 0.2 as a unix-only direct dependency of `bip39-cli`; added `serde_json` as a `bip39-cli` dev-dependency | Phase 2–3 | `libc` was already in the runtime tree via `getrandom`, so this adds no new crate — only a direct edge. Used solely by `harden.rs` for `setrlimit(RLIMIT_CORE, 0)` and `mlockall()`. `serde_json` is test-only, so the CLI test can read phrases from the vendored vector file instead of hard-coding one. |
| 2026-08-02 | **Declined**: browser/WASM backend for `getrandom` | Phase 4 | Enabling `getrandom`'s `wasm_js` feature requires `wasm-bindgen` and `js-sys` plus the wasm-bindgen proc-macro toolchain — roughly 8–10 new crates, including macros that run at build time. Declined: that is a large expansion of the audited surface in exchange for the tier that cannot wipe its own memory (JS strings are immutable, the GC copies). See plan §12, Phase 4. |
| 2026-08-02 | Initial dependency set: `sha2` 0.10.9, `getrandom` 0.3.4, `zeroize` 1.9.0, `unicode-normalization` 0.1.25; optional `pbkdf2` 0.12.2, `hmac` 0.12.1; dev-only `hex` 0.4.3, `serde_json` 1.0.151 | Phase 0 | `cargo deny check` passes all four checks (advisories, bans, licenses, sources). Runtime tree is 15 crates including transitives; see `ci/snapshots/cargo-tree.txt`. |

## Known future exception

`proptest` (planned for Phase 1 property tests) depends on `rand`, which is
currently banned outright because non-CSPRNG randomness must be unreachable from
production code. When it lands, narrow the ban rather than removing it:

```toml
{ crate = "rand", wrappers = ["proptest"] }
```

That keeps `rand` unreachable except through the test framework, and records the
exception where a reviewer will see it.
