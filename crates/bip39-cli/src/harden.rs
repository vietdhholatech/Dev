//! Process hardening, applied before any secret exists.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §6.2.
//!
//! Two measures, in decreasing order of reliability:
//!
//! 1. **Disable core dumps** (`RLIMIT_CORE = 0`). A core dump is a complete
//!    copy of process memory written to disk — exactly the outcome the rest of
//!    this project exists to prevent. This one is reliable.
//! 2. **Lock pages against swap** (`mlockall`). Best effort: it needs a
//!    privilege or `RLIMIT_MEMLOCK` headroom that an ordinary user often lacks.
//!
//! When locking fails the tool warns and continues. Refusing to run would push
//! users toward a website instead, which is strictly worse; silently continuing
//! would misrepresent the protection. So it says so out loud.
//!
//! This is the only module in the project permitted to use `unsafe`, and only
//! for these two libc calls.

/// Outcome of the hardening pass. Reported to the user when degraded.
#[derive(Debug, Default)]
pub struct Hardening {
    /// Core dumps were successfully disabled.
    pub core_dumps_disabled: bool,
    /// Memory pages were successfully locked against swap.
    pub memory_locked: bool,
    /// Human-readable notes about anything that did not work.
    pub warnings: Vec<String>,
}

impl Hardening {
    /// Whether every measure succeeded.
    pub fn fully_applied(&self) -> bool {
        self.core_dumps_disabled && self.memory_locked
    }
}

#[cfg(unix)]
// The only place in this project where `unsafe` is permitted. Both calls are
// plain libc FFI with no pointers escaping and no effect on Rust's memory model;
// each carries its own SAFETY note below.
#[allow(unsafe_code)]
pub fn apply() -> Hardening {
    let mut h = Hardening::default();

    // SAFETY: `setrlimit` with a valid resource id and an initialized `rlimit`
    // struct. No pointers escape, and the call cannot affect Rust's memory model.
    let core_ok = unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &limit) == 0
    };
    h.core_dumps_disabled = core_ok;
    if !core_ok {
        h.warnings.push(
            "could not disable core dumps: if this process crashes, a memory image \
             containing your recovery phrase could be written to disk"
                .to_string(),
        );
    }

    // SAFETY: `mlockall` takes only a flags bitmask and touches no Rust memory.
    let lock_ok = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) == 0 };
    h.memory_locked = lock_ok;
    if !lock_ok {
        h.warnings.push(
            "could not lock memory against swap (needs privilege or a higher \
             RLIMIT_MEMLOCK): secret data could reach the swap file. Consider an \
             amnesic live OS, or a system with swap disabled"
                .to_string(),
        );
    }

    h
}

#[cfg(not(unix))]
pub fn apply() -> Hardening {
    // Windows has VirtualLock and Linux-style core dumps do not apply, but
    // wiring that up needs another dependency. Rather than pretend, this
    // reports honestly that the measures were not applied.
    Hardening {
        core_dumps_disabled: false,
        memory_locked: false,
        warnings: vec![
            "process hardening (core-dump suppression, memory locking) is not \
             implemented on this platform: secret data could reach a crash dump \
             or the page file"
                .to_string(),
        ],
    }
}
