# BIP-39 Offline Mnemonic Utility — Implementation Plan

Status: planning complete, ready for implementation.
Scope: generate 12/24-word BIP-39 mnemonics from OS CSPRNG entropy; validate existing mnemonics locally. Fully offline. Nothing else.

> **Fixture policy for this document and the entire repository:** no real, usable
> mnemonic ever appears in docs, code comments, tests output, screenshots, or CI
> logs. Illustrative material uses abstract bit notation, entropy hex from the
> official public test vectors (referenced by file, not printed as phrases), or
> fixtures that are checksum-invalid and marked `INVALID — NON-PRODUCTION`.

---

## 1. Recommended architecture and security posture

### 1.1 Stack recommendation: Rust, CLI-first

A single static Rust binary containing two crates: a pure, I/O-free core library
(`bip39-core`) and a thin terminal front-end (`bip39-cli`). An optional static
single-file web UI (Phase 4) reuses the same core compiled to WASM.

Rationale, in order of weight:

1. **Memory control.** No garbage collector, deterministic destruction. The
   `zeroize` crate provides compiler-fenced wiping on drop — the strongest
   *realistic* wiping story among mainstream memory-safe languages. Go and
   Python/JS cannot reliably wipe (GC copies, immutable strings); C/C++ can, but
   re-introduces memory-unsafety risk that is unjustifiable for new security code.
2. **Smallest trustworthy runtime surface.** Static musl binary: no interpreter,
   no runtime package manager, no dynamic libraries to trust on the air-gapped
   host. The thing you audit is the thing you run.
3. **Vetted primitives without a framework.** RustCrypto `sha2` and the
   `getrandom` OS-CSPRNG shim are small, widely reviewed, `no_std`-capable, and
   have no network capability at all. We implement the ~200 lines of BIP-39
   encode/decode ourselves against the official test vectors rather than pulling
   a full wallet library — smaller audit surface, full control of secret types.
4. **Type-system enforcement.** Secrets are newtypes with no `Clone`, no
   `Display`, redacted `Debug`, zeroize-on-drop. Misuse becomes a compile error,
   not a review finding.
5. **Cross-platform CSPRNG done once.** `getrandom` maps to `getrandom(2)`
   (Linux), `SecRandomCopyBytes` (macOS), `BCryptGenRandom` (Windows), and fails
   closed — there is no userspace fallback path.

Runtime dependency budget (direct): `sha2`, `getrandom`, `zeroize`,
`unicode-normalization` — plus `pbkdf2` + `hmac` only under the off-by-default
`seed` cargo feature (used by the test suite for full official-vector
conformance; not exposed in the CLI). Test-only dev-dependencies (`serde_json`,
`proptest`, `assert_cmd`, `hex`) never link into release binaries.

### 1.2 Security posture (summary)

- **Offline by construction, not by configuration.** No dependency in the tree
  is capable of opening a socket; CI proves the release binary makes zero
  network syscalls under `strace` and runs the suite inside an isolated network
  namespace.
- **Fail closed.** OS RNG error, wordlist integrity failure, or any internal
  invariant violation aborts before a secret is produced. There is no fallback
  entropy source of any kind.
- **Secrets exist in memory only.** Nothing is written to disk, environment,
  argv, logs, or clipboard by the tool. Output goes to an interactive TTY only,
  unless the user passes an explicitly named unsafe override flag.
- **Honest limits.** Where wiping cannot be guaranteed (terminal scrollback,
  swap without `mlock` privilege, kernel/libc internals, WASM/JS heaps), the
  tool and docs say so plainly instead of implying protection that doesn't exist.
- **Anti-scope enforced.** No recovery, enumeration, brute force, missing-word
  search, address derivation, or chain access — not present, and the error model
  is designed never to become an oracle for such use (e.g. a checksum failure
  never suggests candidate corrections beyond single-word typo hints from the
  unique-4-letter-prefix property, and never searches).

---

## 2. Security and threat model

### 2.1 Assets

| Asset | Lifetime | Notes |
|---|---|---|
| Raw entropy (16/32 bytes) | ms — generation only | highest value; equals the wallet |
| Mnemonic sentence (generated or user-entered) | seconds–minutes | equivalent to entropy |
| BIP-39 passphrase, derived seed | only if `seed` feature enabled (tests) | never in CLI v1 |
| Wordlist + binary integrity | persistent | corruption → silently weak/invalid output |

### 2.2 Adversaries and mitigations

| Threat | In scope? | Mitigation |
|---|---|---|
| Network exfiltration by the tool or a dependency | yes | zero network-capable code in tree; cargo-deny bans; strace/netns CI proof |
| Malicious or tampered dependency (supply chain) | yes | vendored + locked deps, tiny budget, cargo-deny/audit/vet, reproducible builds, signed releases |
| Weak/predictable entropy | yes | OS CSPRNG only; injection seam is `cfg`-gated out of release builds; fail closed |
| Tampered wordlist (binary or repo) | yes | pinned digest, compile-time embed, build-time structural checks, runtime self-check before every operation |
| Secrets persisted accidentally (logs, files, shell history, core dumps) | yes | no logging framework in core; no file writes; secrets never in argv/env; `RLIMIT_CORE=0`; CI leak harness |
| Shoulder surfing / terminal scrollback / screen capture | partially | numbered-grid display only on TTY, explicit warnings, best-effort screen+scrollback clear; residual risk documented |
| Swap / hibernation writing secret pages | partially | best-effort `mlock`/`VirtualLock` with visible degradation warning; recommend amnesic/live OS in docs |
| Clipboard managers and sync services | yes | no clipboard integration at all, in CLI or UI |
| Compromised host OS, hardware implants, EM/acoustic side channels | **out of scope** | documented honestly: a compromised host defeats any generator; guidance recommends a dedicated offline machine or amnesic live OS for real funds |
| The user (typos, photographing the screen, cloud notes) | partially | transcription spot-check flow, explicit written guidance in output and docs |

### 2.3 Trust boundaries

- Core library ↔ OS RNG: the only external input during generation.
- CLI ↔ terminal: the only output channel; treated as sensitive (TTY checks).
- Build system ↔ registry: only at vendoring time on a connected machine, never
  at build or run time (`--frozen --offline`).

---

## 3. Exact entropy-to-mnemonic data flow

All bit sequences are treated MSB-first ("big-endian bit order") throughout.

### 3.1 Generation (ENT → MS)

```
1. ent ← OS CSPRNG                       # getrandom(); 16 bytes (12w) or 32 bytes (24w)
                                          # any error ⇒ abort, exit code 3; no retry into
                                          # a different source, no fallback
2. h ← SHA-256(ent)                       # over the raw entropy bytes, exactly once
3. cs ← first CS bits of h, MSB-first     # CS = ENT/32 ⇒ 4 bits (12w), 8 bits (24w)
4. bits ← ent ∥ cs                        # 132 bits (12w) or 264 bits (24w)
5. idx[i] ← bits[11i .. 11i+10]           # i = 0..MS-1; each idx ∈ [0, 2047]
6. word[i] ← WORDLIST[idx[i]]             # official English list, 2048 entries
7. sentence ← join(word[], U+0020)        # single ASCII space (English list rule)
```

Parameter table (core supports the full standard set; the CLI *generates* only
12 and 24):

| ENT | CS | ENT+CS | MS (words) | CLI generate |
|-----|----|--------|-----------|--------------|
| 128 | 4  | 132    | 12        | yes |
| 160 | 5  | 165    | 15        | no (validate-only) |
| 192 | 6  | 198    | 18        | no (validate-only) |
| 224 | 7  | 231    | 21        | no (validate-only) |
| 256 | 8  | 264    | 24        | yes |

Implementation notes for step 5: extract indexes with explicit integer bit
windows over the byte buffer (shift/mask), never via floating point, string
binary representations, or per-bit `Vec<bool>` expansion (the latter scatters
secret bits across heap allocations that are hard to wipe). A fixed-size
`[u16; 24]` on a zeroized stack/arena holds the indexes.

### 3.2 Validation (MS → ENT), the exact inverse

```
1. raw ← input                            # from TTY or stdin, never argv
2. s ← NFKD(raw); trim; collapse internal whitespace runs to one U+0020;
   ASCII-lowercase                        # see §8 for rejection rules
3. words ← split(s, U+0020)
4. assert |words| ∈ {12, 15, 18, 21, 24}          # else E_WORDCOUNT
5. idx[i] ← lookup(words[i])                       # else E_UNKNOWN_WORD (all positions reported)
6. bits ← concat of 11-bit idx values, MSB-first   # ENT+CS bits total
7. ent ← bits[0 .. ENT-1]; cs ← bits[ENT ..]       # split by table above
8. cs' ← first CS bits of SHA-256(ent)
9. constant-time compare cs == cs'                 # else E_CHECKSUM
10. result: VALID (word count, strength) — entropy is zeroized, never displayed
```

NFKD relevance, stated precisely: every word on the official English list is
ASCII `[a-z]` and therefore NFKD-invariant (asserted by a unit test). NFKD on
*input* is still required so that pasted text containing compatibility
characters (fullwidth Latin letters, non-breaking or ideographic spaces,
composed sequences) normalizes to the canonical form before tokenization
instead of failing confusingly. If the `seed` feature is enabled, NFKD also
applies to the sentence and passphrase per BIP-39:
`seed = PBKDF2-HMAC-SHA512(password = NFKD(sentence), salt = "mnemonic" ∥ NFKD(passphrase), c = 2048, dkLen = 64)`.

---

## 4. Module and package boundaries

Cargo workspace, two crates plus support directories:

```
/Cargo.toml                     # workspace; resolver = "2"; profiles (see §11)
/rust-toolchain.toml            # exact pinned toolchain
/deny.toml                      # cargo-deny policy (see §10)
/crates/bip39-core/             # #![forbid(unsafe_code)], no_std + alloc capable
    src/lib.rs                  # public API surface only
    src/types.rs                # Entropy, Mnemonic, WordCount, Strength — secret newtypes
    src/error.rs                # typed error enum with stable codes (§8)
    src/wordlist.rs             # include_str! embed, digest + structure self-check, index lookup
    src/normalize.rs            # NFKD, whitespace, case policy; input character rejection
    src/entropy.rs              # EntropySource trait; OsEntropy; FixedEntropy (cfg-gated, §9.3)
    src/encode.rs               # entropy → mnemonic (bit windowing, §3.1)
    src/decode.rs               # mnemonic → entropy + validation (§3.2)
    src/seed.rs                 # feature = "seed" only; PBKDF2 per spec; used by vector tests
    src/ct.rs                   # in-house constant-time byte/bit compare (≈10 lines, tested)
    wordlist/english.txt        # vendored, pinned (§5)
    wordlist/PROVENANCE.md      # provenance record (§5)
/crates/bip39-cli/              # binary; unsafe allowed ONLY inside harden.rs
    src/main.rs                 # arg parsing (hand-rolled or minimal), dispatch, exit codes
    src/commands/generate.rs
    src/commands/validate.rs
    src/commands/selftest.rs
    src/tty.rs                  # TTY detection, refuse-redirect policy, screen clear
    src/harden.rs               # RLIMIT_CORE=0, best-effort mlock/VirtualLock (platform-gated)
/tests-vectors/vectors.json     # official vectors, pinned (§9.1) + PROVENANCE.md
/fuzz/                          # cargo-fuzz targets: decode, normalize
/ci/                            # leak harness, no-network harness, fixture-policy lint (§9.6)
/docs/                          # user + security docs; this plan
```

Boundary rules (enforced, not aspirational):

- `bip39-core` performs **no I/O of any kind**: no `std::fs`, `std::net`,
  `std::env`, no printing, no clock, no logging. Enforced by keeping the crate
  `no_std + alloc`-compatible (compiled in CI with `--no-default-features`) —
  the I/O modules simply don't exist there — plus a CI grep deny-list.
- All I/O, all platform code, and the only `unsafe` block(s) live in
  `bip39-cli`, with `unsafe` confined to `harden.rs`.
- The only entropy path compiled into release binaries is
  `OsEntropy → getrandom`. `FixedEntropy` exists behind
  `#[cfg(any(test, feature = "test-vectors"))]` and the CLI crate never enables
  that feature (checked in CI, §9.3).
- Public core API is small and total: `generate(strength, &mut impl EntropySource) -> Result<Mnemonic>`,
  `validate(&str) -> Result<Validation>`, `mnemonic_to_entropy`,
  `entropy_to_mnemonic`, `selftest()`. Nothing else exported.

---

## 5. Wordlist integrity and provenance strategy

1. **Vendor once, on a connected machine, at project start.** Fetch
   `english.txt` from the canonical `bitcoin/bips` repository
   (`bip-0039/english.txt`) at a pinned commit hash.
2. **Cross-check before pinning.** Compute SHA-256 of the fetched file and
   confirm the identical digest appears in at least two independent
   implementations (e.g. `trezor/python-mnemonic` and one major open-source
   wallet's vendored copy). Record in `wordlist/PROVENANCE.md`: upstream URL,
   commit SHA, retrieval date, file SHA-256, and the independent sources
   checked. The digest is computed at vendoring time — never copied from
   memory or from this plan.
3. **Compile-time embedding.** `include_str!` — the release binary never reads
   the wordlist (or anything else) from disk at runtime.
4. **Build-time structural assertions** (unit tests that run in every CI job):
   exactly 2048 entries; strictly sorted; all unique; unique in their first
   four letters; ASCII lowercase `[a-z]` only; first entry `abandon`, last
   entry `zoo`; SHA-256 of the embedded bytes equals the pinned digest;
   NFKD-invariance of every word.
5. **Runtime self-check.** Before any generate/validate operation the CLI
   recomputes the embedded list's SHA-256 against the pinned constant (fast;
   defends against binary patching/bit-rot) — mismatch ⇒ `E_WORDLIST_INTEGRITY`,
   abort, exit 3. `selftest` re-runs the full structural check plus the vector
   KATs.
6. **Change control.** The wordlist is frozen; any diff to `english.txt` or its
   pinned digest fails a dedicated CI check unless `PROVENANCE.md` is updated in
   the same commit and the change is explicitly reviewed. (There is no
   legitimate reason for it to ever change.)

Custom, shuffled, reduced, or "memorable" wordlists are rejected by design —
the list is a fixed protocol constant, and index→word mapping with any other
list silently produces incompatible or weak mnemonics.

---

## 6. Secret lifecycle and memory-handling strategy

### 6.1 Secret inventory and handling

| Secret | Representation | Lifecycle |
|---|---|---|
| Entropy | `Entropy(Zeroizing<[u8; 32]>, len)` fixed-size, no heap growth | created from RNG or decode → used → zeroized on drop |
| Index array | `Zeroizing<[u16; 24]>` | intermediate in encode/decode; zeroized on drop |
| Mnemonic sentence | `Mnemonic(Zeroizing<String>)` built once into a pre-sized buffer (max len computed from wordlist; no reallocation → no stale copies) | rendered → written to TTY → zeroized on drop |
| User input (validate) | read into `Zeroizing<Vec<u8>>`, normalized into a second zeroizing buffer | both zeroized after verdict |

Type-level rules for all secret newtypes: no `Clone`, no `Copy`, no `Display`,
no `serde`, `Debug` prints `<REDACTED>`, construction only through the module's
API. A clippy/CI grep forbids `format!`/`println!`/`dbg!`/`log`/`tracing`
tokens anywhere in `bip39-core`.

### 6.2 Process-level hardening (CLI, before secrets exist)

- Unix: `setrlimit(RLIMIT_CORE, 0)` — no core dumps containing secrets.
- Best-effort page locking of the secret arena: `mlock` (Unix) /
  `VirtualLock` (Windows). On failure (e.g. `RLIMIT_MEMLOCK`, unprivileged):
  print a one-line warning that swap protection is degraded and continue —
  availability of a *visible* warning beats silent failure and beats refusing
  to run on locked-down systems.
- Output written with a single unbuffered `write_all` directly to the TTY fd —
  no `BufWriter`/`println!` intermediary copies under our control.
- No environment variables read or written; no temp files; no config files in
  v1 (zero persistence surface).

### 6.3 Honest limitations (shipped verbatim in `docs/SECURITY.md` and `--help`)

Where wiping is *not* guaranteed, and why:

- **Kernel and libc internals** may hold transient copies of RNG output and
  TTY buffers; not addressable from userspace.
- **Terminal emulator memory and scrollback** hold whatever was displayed; the
  clear-screen sequence (`ESC[2J ESC[3J ESC[H`) erases scrollback only on
  emulators that honor `3J`, and terminal multiplexer/logging configs may
  persist it anyway. Displaying the phrase is inherently a disclosure to the
  terminal.
- **Swap/hibernation** can capture unlocked pages if `mlock` was unavailable;
  hibernation images can capture even locked pages on some platforms.
- **Compiler-managed copies**: Rust moves can leave dead stack copies that
  `zeroize` cannot chase; fixed-size buffers and minimizing moves reduce but do
  not eliminate this.
- **WASM/browser (Phase 4)**: JS strings are immutable and the GC copies
  freely; wiping is *not possible* there in any meaningful sense. The web UI
  documents this and is positioned accordingly (convenience/validation tier,
  amnesic environment recommended).

Mitigation guidance shipped with the tool: for real funds, run on a dedicated
offline machine or an amnesic live OS, power off afterwards, and record the
phrase only on paper/steel — never in a photo, file, or cloud note.

---

## 7. CLI interaction flow

Binary name: `bip39`. Subcommands: `generate`, `validate`, `selftest`,
`wordlist-info`. Global behavior: no color-by-default dependencies, `--json`
where noted, stable exit codes:

| Exit | Meaning |
|---|---|
| 0 | success / mnemonic VALID |
| 1 | mnemonic INVALID (validation verdict, not an error) |
| 2 | usage error (bad flags, refused redirect, secret on argv) |
| 3 | environment/integrity failure (RNG, wordlist, hardening prerequisites) |

### 7.1 `bip39 generate --words 12|24`

1. Hardening init (§6.2) → wordlist runtime self-check → RNG availability.
2. **TTY gate:** if stdout is not an interactive TTY, refuse with exit 2 and an
   explanation ("redirecting writes your recovery phrase to a file/pipe").
   Override only via the explicitly named flag `--unsafe-allow-redirect`.
3. Generate (§3.1). Render as a numbered two-column grid (aids accurate paper
   transcription; numbering matters because word order is the secret).
4. Print fixed guidance block after the grid: write on paper/steel, verify by
   re-reading, never photograph, never type into a connected device, this
   phrase controls funds irrevocably.
5. Optional `--confirm`: transcription spot-check — prompts the user to re-type
   3 randomly chosen positions (positions chosen via OS RNG; non-secret use)
   and confirms they match before finishing. Default off.
6. Wait for Enter, then best-effort clear screen + scrollback; print a
   reminder that clearing is best-effort (§6.3). `--no-clear` opts out.
7. All buffers zeroized on every exit path (including SIGINT — handler drains
   and zeroizes via RAII drop guards; abort paths use `_exit` only after wipes).

No flag prints entropy hex. No file output mode exists. **No clipboard
integration exists** — the decision (per requirements: "disabled by default or
prominently warned") is *absent entirely* in the CLI; there is no flag to add it.

### 7.2 `bip39 validate [--json]`

1. Input acquisition, in priority order — **never via argv** (process lists and
   shell history persist argv):
   - stdin is a pipe/file → read all of stdin (supports `bip39 validate < file`
     and scripting);
   - stdin is a TTY → interactive prompt on `/dev/tty` with echo (typing 24
     words blind causes errors); `--no-echo` for the cautious; prompt reminds
     the user the terminal will display what they type.
2. Normalize → validate (§3.2).
3. Human output: `VALID (24 words, 256-bit strength)` or `INVALID` plus the
   error detail (§8). The phrase itself is **never echoed back** in output;
   unknown words are shown in place only when interactive (TTY), never in
   `--json` or piped mode.
4. `--json` (machine mode): `{"valid": false, "code": "E_CHECKSUM",
   "word_count": 12, "positions": []}` — codes and positions only, no word text.
5. Exit 0/1 per verdict. Nothing retained, nothing logged, buffers zeroized.

### 7.3 `bip39 selftest`

Runs the embedded official-vector KATs (entropy→mnemonic and mnemonic→entropy
for every English vector), wordlist structural + digest checks, RNG
availability probe, and constant-time-compare sanity tests. Prints PASS/FAIL
summary and counts only. Intended as the post-transfer acceptance step on an
air-gapped machine (§11).

### 7.4 `bip39 wordlist-info`

Prints wordlist digest, pinned provenance (upstream commit), entry count, and
first/last words — supports manual audit; no secrets involved.

### 7.5 Passphrase position (documentation only in v1)

The BIP-39 passphrase ("25th word") is documented in `docs/SECURITY.md` as an
*advanced, optional* layer: it changes the derived seed, it is not recoverable
if forgotten, and — stated explicitly, per requirements — **it is not a
substitute for CSPRNG entropy**; a strong passphrase on a weak mnemonic is
still a weak wallet. No CLI surface in v1; the `seed` core feature exists for
test-vector conformance only.

---

## 8. Error model and validation behavior

Single typed error enum in core, stable string codes for `--json`, ordered
detection (first failing stage reported; membership stage reports *all* bad
positions at once):

| Code | Stage | Detail carried | Notes |
|---|---|---|---|
| `E_INPUT_CHARSET` | normalize | first offending position | input still non-`[a-z ]` after NFKD + case-fold (e.g. digits, emoji) |
| `E_WORDCOUNT` | tokenize | got, allowed = {12, 15, 18, 21, 24} | message notes this tool *generates* only 12/24 but validates all standard lengths — rejecting a genuinely valid 15/18/21-word phrase as "invalid" would be false |
| `E_UNKNOWN_WORD` | membership | all 1-based positions; TTY-only: the word + a single "did you mean" neighbor when the unique-4-prefix rule yields exactly one candidate | suggestion is a typo aid, computed locally from prefixes; it is a *single* deterministic hint, never a search, never applied automatically |
| `E_CHECKSUM` | checksum | none (deliberately) | message explains likely causes (word order, one word transcribed as another valid word) and that the tool will not attempt correction |
| `E_ENTROPY_SOURCE` | generate | OS error kind | abort, exit 3, no fallback, no retry loop |
| `E_WORDLIST_INTEGRITY` | startup/selftest | which check failed | abort, exit 3 |

Behavioral guarantees:

- Validation is **total**: any byte sequence input yields a verdict or a typed
  error — never a panic, hang, or allocation blow-up (fuzz-enforced; input
  length hard-capped before normalization).
- Normalization policy is explicit and documented: NFKD → trim → collapse
  whitespace runs (including exotic Unicode spaces, which NFKD maps or the
  splitter treats as separators) → ASCII lowercase. Anything left outside
  `[a-z ]` ⇒ `E_INPUT_CHARSET`. Case-insensitivity and whitespace tolerance are
  usability decisions, stated in `--help`.
- Checksum comparison is constant-time (defense-in-depth; there is no remote
  oracle, but the cost is ~10 lines).
- Duplicate words are **not** an error: valid mnemonics legitimately repeat
  words (the all-zero-entropy official vector repeats one word 11 times per
  dozen). No dedup anywhere; a repeated-word phrase is judged purely by
  checksum. (This is the "duplicate handling where structurally relevant"
  requirement.)
- Error text never includes the full phrase, never includes entropy, and in
  non-TTY modes never includes any word text.

---

## 9. Testing strategy (official BIP-39 vectors)

### 9.1 Vector provenance

Vendor `vectors.json` from `trezor/python-mnemonic` — the vector set referenced
by BIP-39 itself (English; seed vectors use passphrase `TREZOR`) — at a pinned
commit, with URL/commit/digest recorded in `tests-vectors/PROVENANCE.md`
(same procedure as §5). These vectors are public and burned by definition:
they are the *only* real phrases permitted anywhere in the repo, they live only
in the vendored JSON (tests reference them by entropy hex), and CI never prints
them on success.

**Correction recorded in Phase 0 — no official 15- or 21-word vectors exist.**
Both the trezor set and the bitcoinjs cross-check set cover only
ENT ∈ {128, 192, 256}; there are no ENT=160 or ENT=224 English vectors anywhere
upstream. Since the core supports all five standard lengths and the CLI
validates all five, Phase 1 must close the gap with *derived* vectors: generated
from fixed entropy through our implementation, then independently confirmed
against a separate implementation used as an oracle, stored in a separate file,
and labelled derived-not-official. Derived vectors show cross-implementation
agreement; they are not authority. Details in `tests-vectors/PROVENANCE.md`.

A secondary corpus (`vectors-bitcoinjs.json`, also digest-pinned) is vendored
alongside the primary. The two sets share 12 entropy values and agree exactly on
every shared mnemonic and seed; their union gives 36 distinct English entropies.

### 9.2 Required coverage → concrete tests

| Requirement | Test |
|---|---|
| Official valid 12-word vectors | every ENT=128 vector: `entropy_to_mnemonic` exact-match + `validate` = VALID |
| Official valid 24-word vectors | same for every ENT=256 vector (ENT=192 also runs; see the 15/21-word gap below) |
| Entropy→mnemonic conversion | vector KATs + bit-boundary units: all-0x00, all-0xFF, 0x80…, 0x01…, alternating patterns; asserts exact index arrays, catching MSB/LSB and off-by-one window bugs |
| Mnemonic→entropy conversion | inverse KATs against the same vectors |
| Correct checksum validation | VALID verdicts above; plus recompute-and-match unit on decode internals |
| Invalid checksum | *fixed* known-bad fixtures (marked `INVALID — NON-PRODUCTION`): last word replaced by another valid word breaking CS; two words swapped; single entropy bit flipped then re-encoded without recomputing CS. Fixed fixtures, not random mutation — a random 12-word mutation still validates with probability 1/16 |
| Unknown word | non-list word at first/middle/last position; several unknowns → all positions reported; near-miss prefix words |
| Incorrect word count | 0, 1, 11, 13, 23, 25 words ⇒ `E_WORDCOUNT` with correct `got`; 15/18/21 valid vectors ⇒ VALID (documented decision, §8) |
| Duplicate input handling | repeated-word official vector accepted; hand-built repeated-word phrase with bad CS rejected as `E_CHECKSUM` (not deduped, not special-cased) |
| Unicode/NFKD | inputs with U+00A0 / U+3000 separators, fullwidth Latin letters, NFC vs NFD forms, mixed case ⇒ normalize to canonical and validate identically; wordlist NFKD-invariance assertion; with `seed` feature: full mnemonic→seed vector conformance (exercises NFKD of sentence + `TREZOR` passphrase) |
| Deterministic behavior with injected entropy | `FixedEntropy` source fed vector entropy reproduces vector mnemonics byte-for-byte through the *full* `generate()` path |
| Production uses only OS CSPRNG | §9.3 |
| No secrets in logs/persistent storage | §9.4 |
| No network requests in production build | §9.5 |

Plus, beyond the required list: `proptest` roundtrip
(entropy → mnemonic → entropy for arbitrary 16/32-byte inputs; deterministic
fixed-seed PRNG, dev-only, clearly non-production), fuzzing of
`validate`/normalize (cargo-fuzz + ASAN: no panics, no OOM, corpus committed),
`miri` on core (UB check), and `assert_cmd` end-to-end CLI tests covering exit
codes, TTY-refusal, argv rejection, and JSON schema.

### 9.3 CSPRNG-only enforcement (release)

1. `FixedEntropy` is compiled only under `#[cfg(any(test, feature = "test-vectors"))]`;
   the CLI crate does not expose that feature.
2. CI asserts the release feature set: `cargo tree -e features --release` output
   snapshot-checked to exclude `test-vectors`.
3. `strings`/symbol scan on the release binary asserts the fixed-source path is
   absent.
4. Runtime smoke (Linux CI): `strace -f` on `generate` shows `getrandom(2)`
   syscalls and the binary succeeds; with getrandom blocked via seccomp, the
   binary aborts with exit 3 (proves fail-closed, no fallback).

### 9.4 Leak harness (no secrets persisted)

Linux CI job, sandboxed `HOME`/`XDG_*`/`TMPDIR` pointing into a fresh empty dir:

- Run `generate` (output captured in-memory by the harness, asserted for shape
  — word count and list membership — then discarded; never written to the job
  log) and `validate` (fed a public vector phrase) under
  `strace -f -e trace=%file,write`.
- Assert: zero files opened for writing (beyond stdout/stderr/tty fds), zero
  writes to any fd other than 1/2, and a recursive post-run filesystem diff of
  the sandbox is empty.
- Grep the entire sandbox + strace log for the vector's words and entropy hex ⇒
  absent (strace write-payload capture disabled for the generate run so the
  harness itself doesn't persist the phrase).

### 9.5 No-network proof (production build)

Three independent layers, all in CI:

1. **Static:** `cargo-deny` bans any dependency with network capability
   (`reqwest`, `hyper`, `tokio`, `curl`, `*-tls`, `openssl`, …) and the dep-tree
   snapshot check makes additions reviewable.
2. **Syscall:** full test suite + CLI e2e run under
   `strace -f -e trace=%network` asserting zero `socket`/`connect`/`send*`
   calls from the binary.
3. **Namespace:** the same suite runs inside `unshare -n` (no interfaces but
   loopback-down) — anything attempting network fails loudly.

### 9.6 Fixture-policy lint

A CI script scans the repo (docs, tests, source, CI configs) for any sequence
of ≥12 consecutive wordlist words; every hit must be in the vendored vector
file or carry an `INVALID — NON-PRODUCTION` marker on an adjacent line.
Enforces the "no real mnemonic in docs/screenshots/CI" rule mechanically, and
CI test output on success prints counts only.

---

## 10. Supply-chain and dependency controls

- **Budget:** direct runtime deps capped at the four named in §1.1 (+2 under
  the test-only `seed` feature); transitive closure reviewed via committed
  `cargo tree` snapshot; any diff to it fails CI until explicitly approved.
- **Pinning:** `Cargo.lock` committed — it carries a SHA-256 per crate and is
  the actual integrity anchor. `vendor/` is reproduced from it by `ci/vendor.sh`
  rather than committed (Phase 0 decision: ~20 MB / 1,300 files into a shared
  repository bought no pinning the lockfile did not already provide; rationale
  and how to reverse it are in `docs/SUPPLY_CHAIN.md`). All CI and release
  builds still run `--frozen --offline` after vendoring, so the build itself
  never touches a registry.
- **Tooling floor:** `cargo-deny` ≥ 0.20. Earlier releases cannot parse CVSS 4.0
  scores in current RustSec advisories and abort the advisory check with a parse
  error unrelated to this project.
- **Policy as code:** `deny.toml` — advisory audit (RustSec DB refreshed on a
  connected machine, result recorded), license allowlist, network-crate bans
  (§9.5), duplicate-version denial, unknown-registry/git-source denial.
- **Review:** each dependency version bump gets a short recorded review note
  (cargo-vet or a `SUPPLY_CHAIN.md` audit log): what changed, diff scanned for
  I/O/network/build.rs changes.
- **Build scripts:** review every transitive `build.rs` at vendoring time
  (expected set is tiny — e.g. cpu-feature detection); record findings in the
  audit log.
- **Toolchain:** exact version pinned in `rust-toolchain.toml`; official
  toolchain archives verified by digest; toolchain bumps are reviewed PRs.
- **CI posture:** CI itself runs offline-locked (the netns job is also the
  builder), so a compromised mirror can't inject at build time.

---

## 11. Build and offline-distribution approach

- **Targets:** `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`
  (fully static), `x86_64-apple-darwin`/`aarch64-apple-darwin`, `x86_64-pc-windows-msvc`.
- **Release profile:** `panic = "abort"`, `overflow-checks = true` (on in
  release — this is a correctness tool, not a throughput tool), `lto = true`,
  `strip = "symbols"`, `--remap-path-prefix`, `SOURCE_DATE_EPOCH` set.
- **Reproducibility:** two independent builders (different machines/owners)
  build from the tagged commit with the pinned toolchain and compare artifact
  digests; result recorded in the release notes. Any deviation is investigated
  and documented before release.
- **Signing + manifest:** `SHA256SUMS` + minisign (or GPG) signature; SBOM via
  `cargo auditable` embedded in the binary so the dep set is verifiable from
  the artifact itself.
- **Air-gap install procedure (documented step-by-step):** on a connected
  machine verify signature and digests; transfer via write-once media; on the
  offline machine re-verify digest, run `bip39 selftest`, and only then use
  `generate`. Recommend amnesic/live OS for real funds (§6.3).
- **No auto-update, no update check, no version ping** — distribution is pull-only.

Phase 4 web bundle (optional): one self-contained HTML file — inline CSS/JS,
core compiled to WASM inlined as base64, **zero external references**, strict
CSP via meta tag (`default-src 'none'; script-src` hash-pinned inline only),
no forms, no service worker. Must function from `file://` with networking
disabled; UI demo/screenshot mode renders only checksum-invalid fixtures
watermarked `INVALID — NON-PRODUCTION`; the JS memory honesty text (§6.3) is
shown in the UI itself. RNG via `crypto.getRandomValues` (through `getrandom`'s
wasm backend); SHA-256 stays inside WASM (no `crypto.subtle` dependency, whose
`file://` availability varies).

---

## 12. Phased implementation plan with acceptance criteria

Tasks are in dependency order; each phase gates the next.

### Phase 0 — Foundations and provenance (no product code) — ✅ COMPLETE (2026-08-02)

Delivered: workspace + both crate skeletons, wordlist vendored and pinned with
three independent cross-checks, both vector files vendored and pinned, four
runtime dependencies locked with `cargo-deny` green on all four checks, and five
CI gates (provenance, fixture policy incl. a self-test proving the detector
fires, crate purity, offline build, offline test). The `bip39` binary runs the
wordlist integrity gate and exits 3; no BIP-39 logic exists yet, by design.

Two corrections to this plan were recorded from what implementation found: the
missing official 15/21-word vectors (§9.1) and the four-character floor on the
typo hint (§16).

| # | Task |
|---|---|
| 0.1 | Workspace scaffolding: crates, `rust-toolchain.toml`, lints (`forbid(unsafe_code)` in core, clippy `-D warnings`), license, CODEOWNERS |
| 0.2 | Vendor wordlist per §5: fetch at pinned commit, cross-check digest against 2 independent sources, write `PROVENANCE.md`, add digest constant |
| 0.3 | Vendor official vectors per §9.1 with their own `PROVENANCE.md` |
| 0.4 | Dependency policy: add the four runtime deps, `deny.toml`, `Cargo.lock`, `cargo vendor`, committed `cargo tree` snapshot |
| 0.5 | CI skeleton: fmt, clippy, test, cargo-deny, `--frozen --offline` build, netns job wrapper, fixture-policy lint (§9.6) |
| 0.6 | `docs/SECURITY.md` skeleton containing the threat model (§2) and honesty statement (§6.3) |

**Acceptance:** clean `--frozen --offline` build inside `unshare -n`; wordlist
and vector digests pinned with recorded independent cross-checks; cargo-deny
green; fixture lint green; zero clippy warnings.

### Phase 1 — Core library (`bip39-core`) — ✅ COMPLETE (2026-08-02)

Delivered: secret newtypes, typed error model, NFKD normalization, the entropy
seam, the isolated 11-bit windowing primitive, encode/decode, constant-time
compare, and the test-gated seed function. Conformance is proven against **48
official vectors** (24 trezor + 24 bitcoinjs) in both directions, plus
mnemonic→seed and deterministic `generate()` with injected entropy.


| # | Task |
|---|---|
| 1.1 | Secret types + error enum (§6.1, §8): zeroizing newtypes, redacted Debug, no Clone/Display/serde |
| 1.2 | Wordlist module: embed, structural + digest tests (§5.4), O(log n) or perfect-hash lookup, runtime self-check API |
| 1.3 | Normalize module (§8 policy) + unit tests incl. Unicode edge cases |
| 1.4 | `EntropySource` trait, `OsEntropy` (fail-closed), cfg-gated `FixedEntropy` |
| 1.5 | `encode.rs`: bit windowing per §3.1, fixed buffers, bit-boundary unit tests |
| 1.6 | `decode.rs`: full §3.2 pipeline, constant-time compare, every error path unit-tested |
| 1.7 | Vector conformance suite: all English vectors both directions; `seed` feature + PBKDF2 for full mnemonic→seed conformance (test-only) |
| 1.8 | Property/roundtrip tests, fuzz targets building, `miri` job, `no_std` build check |

**Acceptance:** 100% official-vector conformance (entropy↔mnemonic all lengths;
mnemonic→seed under `seed` feature); mutation fixtures yield exact error codes;
roundtrip property suite green; core compiles `no_std + alloc` with no I/O;
miri clean; initial 1h fuzz run with zero findings.

### Phase 2 — CLI (`bip39-cli`) — ✅ COMPLETE (2026-08-02)

Delivered: `generate` (TTY gate, numbered grid, guidance, `--confirm`
spot-check, best-effort screen clear), `validate` (stdin/TTY, `--json`,
single deterministic typo hint), `selftest`, `wordlist-info`, the exit-code
contract, and the argv phrase guard.

**Bug found and fixed during this phase:** `bip39 validate` with no flags
aborted with SIGABRT — a blind `args[2..]` slice panicked when only one
argument remained. The same line also started its flag scan one index too
late, so unknown options were silently ignored. Both are fixed, the strict
no-panic clippy lints now apply to `bip39-cli` as well as the core (they
immediately caught three more latent panics), and `crates/bip39-cli/tests/cli.rs`
covers the argument surface. Lesson recorded: the CLI parses untrusted argv and
stdin, so it needs the same totality discipline as the library.


| # | Task |
|---|---|
| 2.1 | Arg parsing + dispatch; argv secret rejection (any positional that tokenizes to ≥2 wordlist words ⇒ exit 2 with education message); help text with security guidance |
| 2.2 | `generate` (§7.1): TTY gate + `--unsafe-allow-redirect`, numbered grid, guidance block, `--confirm` spot-check, clear-screen flow, RAII zeroization incl. SIGINT path |
| 2.3 | `validate` (§7.2): stdin/TTY ingestion, `--no-echo`, human + `--json` output, exit codes |
| 2.4 | `selftest` + `wordlist-info` (§7.3–7.4) |
| 2.5 | `assert_cmd` e2e suite: verdicts, exit codes, TTY refusal, JSON schema, no word text in non-TTY error output |

**Acceptance:** e2e suite green on Linux/macOS/Windows CI; `generate` refuses
non-TTY stdout by default; no code path prints entropy; fixture lint still
green (help text and tests included); exit-code contract documented and tested.

### Phase 3 — Hardening and release engineering — ◑ PARTIAL (2026-08-02)

Delivered: `harden.rs` (`RLIMIT_CORE=0` and best-effort `mlockall`, with
visible degradation warnings), and runtime verification by `strace` — zero
network syscalls across generate and validate, zero files opened for writing,
`getrandom` confirmed as the only entropy source, `RLIMIT_CORE` confirmed set
to `{0,0}`.

Deliberately **not** done in this pass, at the user's direction to skip heavy
testing machinery: the automated leak/no-network CI harnesses as required
checks, extended fuzzing, and the two-builder reproducible release pipeline.
These remain the gap between "correct" and "releasable"; the ad-hoc `strace`
evidence above is not a substitute for them running on every commit.


| # | Task |
|---|---|
| 3.1 | `harden.rs`: RLIMIT_CORE=0, best-effort mlock/VirtualLock with visible degradation warning; unsafe confined + reviewed |
| 3.2 | Leak harness in CI (§9.4) |
| 3.3 | CSPRNG-only assurance jobs (§9.3) incl. seccomp fail-closed test |
| 3.4 | No-network jobs (§9.5) as required checks |
| 3.5 | Extended fuzzing (8h+ cumulative, ASAN), corpus committed; overflow-checks-on release profile verified |
| 3.6 | Reproducible release pipeline (§11): two-builder digest comparison, SBOM, SHA256SUMS + signature, air-gap install doc |
| 3.7 | Internal security review against the §14 checklist; findings fixed and recorded |

**Acceptance:** all harness jobs green and marked required; two-builder digests
match (or deviation root-caused and documented); signed artifacts produced from
a tagged commit; checklist recorded with every item pass; cumulative fuzzing
with zero crashes/hangs.

### Phase 4 (optional) — Static offline web UI — ⨯ DELIBERATELY NOT BUILT

Investigated and declined, on evidence rather than time. `getrandom` 0.3 has no
default backend for `wasm32-unknown-unknown`: a browser build requires the
`wasm_js` feature, which pulls in `wasm-bindgen` and `js-sys` plus the
wasm-bindgen proc-macro toolchain — roughly 8–10 additional crates, including
macros that execute at build time.

That is a large expansion of the audited dependency surface, and it buys the
tier with the *weakest* security story: in a browser, JavaScript strings are
immutable and the garbage collector copies freely, so memory wiping is not
possible in any meaningful sense (§6.3). Trading a tight, auditable dependency
budget for the one component that cannot protect its own secrets is a bad deal.

If it is built later, the original design below still stands, and the
dependency expansion must go through the `docs/SUPPLY_CHAIN.md` review process.

#### Original design, retained for reference


| # | Task |
|---|---|
| 4.1 | WASM build of core (`getrandom` wasm backend); size budget; no JS crypto dependence |
| 4.2 | Single-file bundle: inline all assets, hash-pinned CSP, no external refs; `file://` operation |
| 4.3 | UI flows mirroring CLI incl. warnings; **no clipboard button**; demo mode = invalid-marked fixtures only |
| 4.4 | Offline browser tests (request interception asserting zero network requests); JS-memory honesty text in UI; fixture lint extended to the bundle |

**Acceptance:** bundle loads and functions from `file://` with networking
disabled; automated audit records zero outbound requests; CSP blocks any
injected external ref; demo assets all checksum-invalid; honesty text visible.

---

## 13. Risks and mitigations

| Risk | Likelihood | Mitigation |
|---|---|---|
| Bit-order/off-by-one bug in 11-bit windowing produces plausible but non-standard mnemonics | the classic BIP-39 bug | official vectors both directions + bit-boundary KATs + roundtrip property tests (Phase 1 gates on this) |
| User runs the tool on a compromised or online daily-driver machine | high | cannot be solved in software; prominent guidance, air-gap procedure, amnesic-OS recommendation |
| User pipes output or screenshots the phrase | medium | TTY gate default-refuses redirection; explicit warnings; no clipboard |
| `mlock` unavailable → secrets swappable | medium | visible degradation warning; live-OS guidance; RLIMIT_CORE always applied |
| Terminal emulator persists scrollback to disk | environment-dependent | `3J` clear best-effort + honest documentation; numbered grid shown only on explicit user action |
| Reproducible-build mismatch across builders | medium initially | pinned toolchain, remapped paths, `SOURCE_DATE_EPOCH`; investigate-and-document gate before release |
| Dependency compromise in a future bump | low but severe | vendoring, lock, tree-snapshot diff review, cargo-deny/audit, tiny budget |
| Scope creep toward recovery/brute-force "helper" features | product risk | §15 is a hard contract; error model deliberately unhelpful for search; PR checklist item |
| WASM phase weakens memory story silently | certain (inherent) | Phase 4 is optional, honesty text in-UI, positioned as validation/demo tier |

---

## 14. Security review checklist (recorded pass required per release)

Generation & entropy
- [ ] Only entropy path in release is `getrandom`; injection seam absent from release binary (symbol scan + feature snapshot).
- [ ] RNG failure aborts (exit 3) with no retry-into-fallback; seccomp test proves it.
- [ ] SHA-256 applied exactly once to raw entropy; CS bit extraction MSB-first verified against vectors.

Secrets in memory & at the edges
- [ ] All secret types: no Clone/Copy/Display/serde; Debug redacted; zeroize-on-drop; fixed-size buffers, no reallocation.
- [ ] `grep` gates: no `println!/format!/dbg!/log/tracing` in core; no `std::fs`/`net`/`env` in core; `unsafe` only in `harden.rs`.
- [ ] Secrets never in argv, env, exit codes, error strings, or `--json` output.
- [ ] RLIMIT_CORE=0 before first secret; mlock degradation visibly warned.
- [ ] SIGINT/error paths still zeroize (RAII verified in review + tests).

Persistence & network
- [ ] Leak harness (§9.4) green: no file writes, sandbox diff empty, no phrase/entropy in any job artifact.
- [ ] No-network triple proof (§9.5) green and required.
- [ ] No config/cache/temp files created anywhere; no env vars read.

Integrity & supply chain
- [ ] Wordlist digest matches pinned provenance; structural tests green; runtime self-check wired before every operation.
- [ ] Vector file digest matches provenance.
- [ ] `Cargo.lock` + vendor dir unchanged or bump reviewed with audit-log entry; cargo-deny green; tree snapshot approved; build.rs review current.
- [ ] Release built `--frozen --offline` from tagged commit; two-builder digests compared; artifacts signed; SBOM embedded.

Product honesty & anti-scope
- [ ] Fixture lint green — no unmarked phrase-like sequence anywhere (incl. docs and CI logs).
- [ ] Honesty text (§6.3) present in SECURITY.md, `--help`, and (Phase 4) UI.
- [ ] No feature, flag, or error message enumerates, searches, corrects toward, or ranks candidate mnemonics (single deterministic typo hint only).
- [ ] Passphrase documented as advanced option, explicitly not an entropy substitute; no CLI surface in v1.
- [ ] Clipboard integration absent.

---

## 15. Explicit out-of-scope (hard contract)

Never in this tool, regardless of user demand:

- Wallet **recovery**, missing-word or partial-phrase **search**, checksum
  **repair beyond a single deterministic typo hint**, candidate enumeration,
  or any brute-force functionality.
- Inspecting, importing, scanning, or probing **existing wallets**; balance
  lookup; blockchain/API access of any kind; address derivation or "address
  hunting"; BIP-32/44/49/84 key derivation (out of scope entirely — the tool
  stops at the mnemonic; even seed derivation ships only as a test-gated core
  feature).
- Custom, shuffled, reduced, "memorable", or AI-generated wordlists or any
  non-CSPRNG entropy input (dice-roll entry included — worthwhile but a
  different, carefully designed feature; not v1).
- Clipboard, QR codes, printing (spoolers persist secrets), file export, cloud
  backup, screenshots-friendly display modes.
- Networked anything: telemetry, analytics, crash upload, update checks,
  remote fonts/CDNs.
- Multi-language wordlists in v1 (English only; adding others touches NFKD and
  joining rules and requires its own vector conformance work).
- SLIP-39/Shamir sharing, hardware-wallet integration, seed storage.

---

## 16. Concise implementation notes

- **Bit windowing:** operate on the raw byte buffer with shift/mask windows;
  `idx = ((buf[byte] as u32) << 16 | (buf[byte+1] as u32) << 8 | buf[byte+2] as u32) >> shift & 0x7FF`
  style extraction with explicit bounds — never per-bit vectors, strings, or
  floats. Unit-test the window function in isolation against hand-computed
  boundary cases before wiring it to SHA-256.
- **Checksum bits:** `CS = ENT/32`; take the top `CS` bits of `digest[0]`
  (12w: high nibble; 24w: whole first byte). The vectors catch both classic
  mistakes (low bits; wrong byte) — trust the vectors, not intuition.
- **Wordlist lookup:** binary search over the sorted embedded list (it's a
  protocol invariant that it's sorted — already asserted) or a build-time
  perfect hash; both O(log n)/O(1) and allocation-free.
- **Prompt reading:** interact via `/dev/tty` (`CONIN$` on Windows) rather than
  stdin when interactive, so `validate < file` and interactive use are cleanly
  distinguishable from redirected stdout in the TTY gate.
- **Suggestion hint:** the unique-4-letter-prefix property means a typo'd word
  whose first four characters match a list entry has exactly one candidate —
  emit that one word as a hint, TTY-only. If zero or multiple candidates, say
  nothing (never rank, never list).
  **Correction recorded in Phase 0:** the hint must only fire for inputs of at
  least four characters. 103 entries are shorter than four letters and 110 of
  them strictly prefix a longer entry (`act` is a word *and* the start of
  `action`, `actor`, `actress`, `actual`), so a shorter input is genuinely
  ambiguous. The unique-prefix property guarantees that *four* letters identify
  a word, not that any shorter prefix does. Pinned by the
  `short_words_can_prefix_longer_words` unit test.
- **Vector JSON parsing** uses `serde_json` as a dev-dependency only; release
  binaries embed no JSON parser (selftest KATs are compiled in as hex-pair
  constants generated at build-check time from the vendored file, digest-pinned).
- **Do not hand-roll SHA-256/PBKDF2**; do hand-roll the BIP-39 bit plumbing and
  the 10-line constant-time compare. That split — vetted primitives, in-house
  protocol glue, exhaustive vectors — is the whole audit story.
- **Naming:** user-facing strings say "recovery phrase (BIP-39 mnemonic)";
  docs consistently call the 12/24-word output *the wallet* to keep users'
  mental model honest.
