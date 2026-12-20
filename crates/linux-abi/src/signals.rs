//! Linux x86-64 signals: `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `kill`, `tgkill`,
//! and user-stack signal frame delivery (design §5).
//!
//! Enforces:
//! - Strictly `#![no_std]` and `#![forbid(unsafe_code)]`; all ABI structs use explicit LE codecs.
//! - `SIGKILL` (9) and `SIGSTOP` (19) are uncatchable, unignorable, and unblockable.
//! - `rt_sigaction` / `rt_sigprocmask` strictly validate `sigsetsize == 8` (`SIGSET_SIZE`).
//! - Real-time signals (`32..=64`) are queued FIFO with a bounded per-task / per-group cap
//!   ([`MAX_RT_SIGNALS_PER_TASK`]) so untrusted workloads cannot trigger unbounded heap growth.
//! - `rt_sigreturn` validates alignment, canonical bounds, frame magic, and restored `RIP`/`RSP`
//!   before mutating any task register or signal mask, leaving task state untouched on failure.
//! - Signal frame delivery enforces `SA_RESTORER` on x86-64, preserves the 128-byte red zone,
//!   aligns the stack per System V AMD64 ABI (`RSP % 16 == 8` on handler entry), and supports
//!   `SA_SIGINFO`, `SA_NODEFER`, `SA_RESETHAND`, `SA_NOCLDSTOP`, and `SA_NOCLDWAIT`.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::fmt;
use core::mem::size_of;

use frame_api::VerifiedFrame;
use hv_abi::{UserRegs, PAGE_SIZE, USER_VA_LIMIT};

use crate::errno::Errno;
use crate::frame_alloc::FrameAllocator;
use crate::process::{
    init_pid, Credentials, ExitOutcome, OfdRefHook, ProcessTable, SighandId, MAX_SIGNAL, SIGCHLD,
    SIGKILL, SIGSEGV, SIGTERM,
};
use crate::task::{TaskId, TaskState};
use crate::user_copy::{copy_from_user_chunked, copy_to_user_chunked, validate_user_range};

// ---------------------------------------------------------------------------
// Linux x86-64 signal numbers and ABI constants
// ---------------------------------------------------------------------------

pub const SIGHUP: u32 = 1;
pub const SIGINT: u32 = 2;
pub const SIGQUIT: u32 = 3;
pub const SIGILL: u32 = 4;
pub const SIGTRAP: u32 = 5;
pub const SIGABRT: u32 = 6;
pub const SIGIOT: u32 = SIGABRT;
pub const SIGBUS: u32 = 7;
pub const SIGFPE: u32 = 8;
// `SIGKILL = 9` re-exported from `crate::process`
pub const SIGUSR1: u32 = 10;
// `SIGSEGV = 11` re-exported from `crate::process`
pub const SIGUSR2: u32 = 12;
pub const SIGPIPE: u32 = 13;
pub const SIGALRM: u32 = 14;
// `SIGTERM = 15` re-exported from `crate::process`
pub const SIGSTKFLT: u32 = 16;
// `SIGCHLD = 17` re-exported from `crate::process`
pub const SIGCONT: u32 = 18;
pub const SIGSTOP: u32 = 19;
pub const SIGTSTP: u32 = 20;
pub const SIGTTIN: u32 = 21;
pub const SIGTTOU: u32 = 22;
pub const SIGURG: u32 = 23;
pub const SIGXCPU: u32 = 24;
pub const SIGXFSZ: u32 = 25;
pub const SIGVTALRM: u32 = 26;
pub const SIGPROF: u32 = 27;
pub const SIGWINCH: u32 = 28;
pub const SIGIO: u32 = 29;
pub const SIGPOLL: u32 = SIGIO;
pub const SIGPWR: u32 = 30;
pub const SIGSYS: u32 = 31;

/// First Linux kernel real-time signal number (`32`).
pub const SIGRTMIN: u32 = 32;
/// Last Linux kernel real-time signal number (`64`).
pub const SIGRTMAX: u32 = MAX_SIGNAL;

/// Special `sa_handler` value selecting the kernel default disposition.
pub const SIG_DFL: u64 = 0;
/// Special `sa_handler` value ignoring the signal (except `SIGKILL`/`SIGSTOP`).
pub const SIG_IGN: u64 = 1;
/// Special sentinel error handler value (`(sighandler_t)-1`).
pub const SIG_ERR: u64 = u64::MAX;

/// `rt_sigprocmask` `how`: add `set` to the current blocked mask.
pub const SIG_BLOCK: i32 = 0;
/// `rt_sigprocmask` `how`: remove `set` from the current blocked mask.
pub const SIG_UNBLOCK: i32 = 1;
/// `rt_sigprocmask` `how`: replace the current blocked mask with `set`.
pub const SIG_SETMASK: i32 = 2;

/// Byte size of x86-64 kernel `sigset_t` (`u64`).
pub const SIGSET_SIZE: usize = 8;
/// Byte size of x86-64 `struct kernel_sigaction`.
pub const SIGACTION_SIZE: usize = 32;
/// Byte size of x86-64 `siginfo_t`.
pub const SIGINFO_SIZE: usize = 128;
/// Byte size of x86-64 `struct sigcontext`.
pub const SIGCONTEXT_SIZE: usize = 256;
/// Byte size of x86-64 `struct ucontext` prefix (through `uc_sigmask`).
pub const UCONTEXT_SIZE: usize = 304;
/// Byte size of [`RtSigFrame`] pushed on the user stack.
pub const RT_SIGFRAME_SIZE: usize = 448;

/// Offset of `siginfo` within [`RtSigFrame`].
pub const RT_SIGFRAME_SIGINFO_OFFSET: u64 = 8;
/// Offset of `ucontext` within [`RtSigFrame`].
pub const RT_SIGFRAME_UCONTEXT_OFFSET: u64 = 136;

/// Integrity magic stored at the end of [`RtSigFrame`] to reject garbage stacks in `rt_sigreturn`.
pub const RT_SIGFRAME_MAGIC: u64 = 0x534B_5955_5349_4746; // "SKYUSIGF"

/// System V AMD64 ABI red-zone size preserved below user `RSP` before placing a signal frame.
pub const RED_ZONE_SIZE: u64 = 128;

/// Default maximum number of queued real-time signal instances per task or thread group.
pub const MAX_RT_SIGNALS_PER_TASK: usize = 64;

/// `sigaction.sa_flags` bit constants matching Linux x86-64.
pub const SA_NOCLDSTOP: u64 = 0x0000_0001;
pub const SA_NOCLDWAIT: u64 = 0x0000_0002;
pub const SA_SIGINFO: u64 = 0x0000_0004;
pub const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;

/// Standard `siginfo_t.si_code` values.
pub const SI_USER: i32 = 0;
pub const SI_KERNEL: i32 = 0x80;
pub const SI_QUEUE: i32 = -1;
pub const SI_TKILL: i32 = -6;
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const CLD_DUMPED: i32 = 3;
pub const CLD_STOPPED: i32 = 5;
pub const CLD_CONTINUED: i32 = 6;

/// User-modifiable x86-64 `RFLAGS` bits preserved across `rt_sigreturn`:
/// `CF`, `PF`, `AF`, `ZF`, `SF`, `DF`, `OF`, `AC`, `ID`.
const USER_RFLAGS_MASK: u64 = 0x0024_0CD5;
/// Mandatory x86-64 user-mode `RFLAGS` bits enforced on `rt_sigreturn`: reserved bit 1 + `IF`.
const RFLAGS_REQUIRED_MASK: u64 = 0x0202;
/// `RFLAGS.DF` (direction flag), cleared on signal handler entry per System V AMD64 ABI.
const RFLAGS_DF: u64 = 1 << 10;

/// Bitmask containing `SIGKILL` (9) and `SIGSTOP` (19).
const UNCATCHABLE_MASK: u64 = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));

/// Bitmask of standard job-control stop signals (`SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`).
const STOP_SIGNALS_MASK: u64 = (1u64 << (SIGSTOP - 1))
    | (1u64 << (SIGTSTP - 1))
    | (1u64 << (SIGTTIN - 1))
    | (1u64 << (SIGTTOU - 1));

/// Bitmask of all standard signals (`1..=31`).
const STD_SIGNALS_MASK: u64 = (1u64 << (SIGRTMIN - 1)) - 1;

// Compile-time ABI layout assertions.
const _: () = assert!(MAX_SIGNAL == 64);
const _: () = assert!(size_of::<SigSet>() == SIGSET_SIZE);
const _: () = assert!(size_of::<SigAction>() == SIGACTION_SIZE);
const _: () = assert!(size_of::<SigContext>() == SIGCONTEXT_SIZE);
const _: () = assert!(size_of::<UContext>() == UCONTEXT_SIZE);
const _: () = assert!(size_of::<RtSigFrame>() == RT_SIGFRAME_SIZE);
const _: () =
    assert!(core::mem::offset_of!(RtSigFrame, siginfo) == RT_SIGFRAME_SIGINFO_OFFSET as usize);
const _: () =
    assert!(core::mem::offset_of!(RtSigFrame, ucontext) == RT_SIGFRAME_UCONTEXT_OFFSET as usize);

/// Returns `true` if `sig` is a valid Linux signal number (`1..=64`).
pub const fn is_valid_signal(sig: u32) -> bool {
    sig >= 1 && sig <= MAX_SIGNAL
}

/// Returns `true` if `sig` is a real-time signal (`32..=64`).
pub const fn is_rt_signal(sig: u32) -> bool {
    sig >= SIGRTMIN && sig <= SIGRTMAX
}

/// Returns `true` if `sig` cannot be caught, ignored, or blocked (`SIGKILL` or `SIGSTOP`).
pub const fn is_uncatchable_signal(sig: u32) -> bool {
    sig == SIGKILL || sig == SIGSTOP
}

/// Default kernel action for a signal when its handler is [`SIG_DFL`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DefaultAction {
    /// Terminate the entire thread group without a core dump.
    Terminate,
    /// Terminate the entire thread group with a core dump marker in `wait4`.
    TerminateCore,
    /// Discard the signal silently.
    Ignore,
    /// Stop all threads in the thread group (job control).
    Stop,
    /// Resume all stopped threads in the thread group (job control).
    Continue,
}

/// Returns the Linux x86-64 default action for `sig` (`1..=64`), or `None` if invalid.
pub const fn default_action(sig: u32) -> Option<DefaultAction> {
    match sig {
        SIGCHLD | SIGURG | SIGWINCH => Some(DefaultAction::Ignore),
        SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU => Some(DefaultAction::Stop),
        SIGCONT => Some(DefaultAction::Continue),
        SIGQUIT | SIGILL | SIGTRAP | SIGABRT | SIGBUS | SIGFPE | SIGSEGV | SIGXCPU | SIGXFSZ
        | SIGSYS => Some(DefaultAction::TerminateCore),
        SIGHUP
        | SIGINT
        | SIGKILL
        | SIGUSR1
        | SIGUSR2
        | SIGPIPE
        | SIGALRM
        | SIGTERM
        | SIGSTKFLT
        | SIGVTALRM
        | SIGPROF
        | SIGIO
        | SIGPWR
        | SIGRTMIN..=SIGRTMAX => Some(DefaultAction::Terminate),
        _ => None,
    }
}

/// Sanitizes restored user-mode `RFLAGS` for `rt_sigreturn`.
pub const fn sanitize_user_rflags(rflags: u64) -> u64 {
    (rflags & USER_RFLAGS_MASK) | RFLAGS_REQUIRED_MASK
}

/// Returns `true` if `addr` is a non-zero canonical user-space address below [`USER_VA_LIMIT`].
const fn is_valid_user_addr(addr: u64) -> bool {
    addr != 0 && addr < USER_VA_LIMIT
}

// ---------------------------------------------------------------------------
// SigSet & SigFlags
// ---------------------------------------------------------------------------

/// Linux x86-64 64-bit signal mask (`sigset_t`), where signal `s` (`1..=64`) maps to bit `s - 1`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SigSet(u64);

impl SigSet {
    /// Empty signal set (no signals set).
    pub const EMPTY: Self = Self(0);

    /// Bitmask of signals that can never be blocked or caught (`SIGKILL | SIGSTOP`).
    pub const UNCATCHABLE: Self = Self(UNCATCHABLE_MASK);

    /// Returns the bitmask for a single valid signal (`1..=64`), or `None` if invalid.
    pub const fn sig_bit(sig: u32) -> Option<u64> {
        if is_valid_signal(sig) {
            Some(1u64 << (sig - 1))
        } else {
            None
        }
    }

    /// Creates a [`SigSet`] containing only `sig` if valid, otherwise [`Self::EMPTY`].
    pub const fn from_signal(sig: u32) -> Self {
        match Self::sig_bit(sig) {
            Some(bit) => Self(bit),
            None => Self::EMPTY,
        }
    }

    /// Wraps a raw 64-bit signal mask without stripping uncatchable signals.
    pub const fn from_raw(bits: u64) -> Self {
        Self(bits)
    }

    /// Wraps a raw 64-bit signal mask, stripping `SIGKILL` and `SIGSTOP`.
    pub const fn from_raw_blockable(bits: u64) -> Self {
        Self(bits & !UNCATCHABLE_MASK)
    }

    /// Returns the raw 64-bit bitmask.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` if no signals are present.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `self` with `SIGKILL` and `SIGSTOP` removed.
    pub const fn with_blockable(self) -> Self {
        Self(self.0 & !UNCATCHABLE_MASK)
    }

    /// Returns `true` if `sig` (`1..=64`) is present in `self`.
    pub const fn contains(self, sig: u32) -> bool {
        match Self::sig_bit(sig) {
            Some(bit) => (self.0 & bit) != 0,
            None => false,
        }
    }

    /// Inserts `sig` (`1..=64`) into `self`, returning `false` if `sig` is invalid.
    pub fn insert(&mut self, sig: u32) -> bool {
        let Some(bit) = Self::sig_bit(sig) else {
            return false;
        };
        self.0 |= bit;
        true
    }

    /// Removes `sig` (`1..=64`) from `self`, returning `false` if `sig` is invalid.
    pub fn remove(&mut self, sig: u32) -> bool {
        let Some(bit) = Self::sig_bit(sig) else {
            return false;
        };
        self.0 &= !bit;
        true
    }

    /// Bitwise union (`self | other`).
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Bitwise intersection (`self & other`).
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Bitwise difference (`self & !other`).
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Computes `(self | add)` with `SIGKILL` and `SIGSTOP` stripped.
    pub const fn block(self, add: Self) -> Self {
        Self((self.0 | add.0) & !UNCATCHABLE_MASK)
    }

    /// Computes `(self & !rem)` with `SIGKILL` and `SIGSTOP` stripped.
    pub const fn unblock(self, rem: Self) -> Self {
        Self((self.0 & !rem.0) & !UNCATCHABLE_MASK)
    }

    /// Returns the lowest-numbered signal (`1..=64`) set in `self`, if any.
    pub const fn lowest_signal(self) -> Option<u32> {
        if self.0 == 0 {
            None
        } else {
            Some(self.0.trailing_zeros() + 1)
        }
    }

    /// Encodes `self` as 8 little-endian bytes.
    pub const fn to_le_bytes(self) -> [u8; SIGSET_SIZE] {
        self.0.to_le_bytes()
    }

    /// Decodes a [`SigSet`] from 8 little-endian bytes.
    pub const fn from_le_bytes(bytes: [u8; SIGSET_SIZE]) -> Self {
        Self(u64::from_le_bytes(bytes))
    }
}

/// Bitflag wrapper for `SigAction::sa_flags`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SigFlags(u64);

impl SigFlags {
    pub const EMPTY: Self = Self(0);
    pub const NOCLDSTOP: Self = Self(SA_NOCLDSTOP);
    pub const NOCLDWAIT: Self = Self(SA_NOCLDWAIT);
    pub const SIGINFO: Self = Self(SA_SIGINFO);
    pub const RESTORER: Self = Self(SA_RESTORER);
    pub const ONSTACK: Self = Self(SA_ONSTACK);
    pub const RESTART: Self = Self(SA_RESTART);
    pub const NODEFER: Self = Self(SA_NODEFER);
    pub const RESETHAND: Self = Self(SA_RESETHAND);

    pub const KNOWN_MASK: u64 = SA_NOCLDSTOP
        | SA_NOCLDWAIT
        | SA_SIGINFO
        | SA_RESTORER
        | SA_ONSTACK
        | SA_RESTART
        | SA_NODEFER
        | SA_RESETHAND;

    /// Retains all raw bits supplied in `bits`.
    pub const fn from_bits_retain(bits: u64) -> Self {
        Self(bits)
    }

    /// Truncates `bits` to the known `SA_*` flags.
    pub const fn from_bits_truncate(bits: u64) -> Self {
        Self(bits & Self::KNOWN_MASK)
    }

    /// Returns the raw `u64` flag bits.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` if no flags are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `flag` are set in `self`.
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }

    /// Returns `self | other`.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

// ---------------------------------------------------------------------------
// SigAction, SigInfo, SigContext, UContext, RtSigFrame
// ---------------------------------------------------------------------------

/// Linux x86-64 `struct kernel_sigaction` passed to `rt_sigaction` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigAction {
    /// [`SIG_DFL`], [`SIG_IGN`], or user-space handler entry address.
    pub sa_handler: u64,
    /// Bitmask of `SA_*` flags (see [`SigFlags`]).
    pub sa_flags: u64,
    /// User-space `sa_restorer` trampoline executing `rt_sigreturn` (required when `SA_RESTORER`).
    pub sa_restorer: u64,
    /// Additional signals blocked while this handler runs.
    pub sa_mask: SigSet,
}

impl SigAction {
    /// Default action (`SIG_DFL`, no flags, no restorer, empty mask).
    pub const DEFAULT: Self = Self {
        sa_handler: SIG_DFL,
        sa_flags: 0,
        sa_restorer: 0,
        sa_mask: SigSet::EMPTY,
    };

    /// Returns the flag bitmask wrapper for `sa_flags`.
    pub const fn flags(self) -> SigFlags {
        SigFlags::from_bits_retain(self.sa_flags)
    }

    /// Returns `true` if `sa_handler == SIG_DFL`.
    pub const fn is_default(self) -> bool {
        self.sa_handler == SIG_DFL
    }

    /// Returns `true` if `sa_handler == SIG_IGN`.
    pub const fn is_ignored(self) -> bool {
        self.sa_handler == SIG_IGN
    }

    /// Returns `true` if `sa_handler` installs a user-space signal handler.
    pub const fn is_caught(self) -> bool {
        self.sa_handler != SIG_DFL && self.sa_handler != SIG_IGN
    }

    /// Encodes `self` into 32 little-endian bytes matching x86-64 `rt_sigaction`.
    pub fn to_le_bytes(self) -> [u8; SIGACTION_SIZE] {
        let mut buf = [0u8; SIGACTION_SIZE];
        buf[0..8].copy_from_slice(&self.sa_handler.to_le_bytes());
        buf[8..16].copy_from_slice(&self.sa_flags.to_le_bytes());
        buf[16..24].copy_from_slice(&self.sa_restorer.to_le_bytes());
        buf[24..32].copy_from_slice(&self.sa_mask.to_le_bytes());
        buf
    }

    /// Decodes a [`SigAction`] from 32 little-endian bytes.
    pub fn from_le_bytes(buf: [u8; SIGACTION_SIZE]) -> Self {
        Self {
            sa_handler: u64::from_le_bytes(read_u64_array(&buf, 0)),
            sa_flags: u64::from_le_bytes(read_u64_array(&buf, 8)),
            sa_restorer: u64::from_le_bytes(read_u64_array(&buf, 16)),
            sa_mask: SigSet::from_le_bytes(read_u64_array(&buf, 24)),
        }
    }
}

/// Core fields of Linux x86-64 `siginfo_t` (serialized into 128 bytes when `SA_SIGINFO` is set).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigInfo {
    /// Signal number (`1..=64`).
    pub si_signo: i32,
    /// Optional errno value associated with the signal.
    pub si_errno: i32,
    /// Signal origin code (`SI_USER`, `SI_TKILL`, `SI_QUEUE`, `CLD_*`, etc.).
    pub si_code: i32,
    /// Sender TGID (`_sifields._kill._pid` / `_rt._pid`).
    pub si_pid: i32,
    /// Sender real UID (`_sifields._kill._uid` / `_rt._uid`).
    pub si_uid: u32,
    /// Optional RT signal payload (`_sifields._rt._sigval`).
    pub si_value: u64,
    /// Faulting linear address for synchronous fault signals (`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`).
    pub si_addr: u64,
}

impl SigInfo {
    /// Builds a `SigInfo` for `kill(2)`.
    pub const fn for_kill(sig: u32, sender_pid: TaskId, sender_uid: u32) -> Self {
        Self {
            si_signo: sig as i32,
            si_errno: 0,
            si_code: SI_USER,
            si_pid: sender_pid.get() as i32,
            si_uid: sender_uid,
            si_value: 0,
            si_addr: 0,
        }
    }

    /// Builds a `SigInfo` for `tgkill(2)`.
    pub const fn for_tgkill(sig: u32, sender_pid: TaskId, sender_uid: u32) -> Self {
        Self {
            si_signo: sig as i32,
            si_errno: 0,
            si_code: SI_TKILL,
            si_pid: sender_pid.get() as i32,
            si_uid: sender_uid,
            si_value: 0,
            si_addr: 0,
        }
    }

    /// Builds a `SigInfo` for a real-time queued signal with an integer/pointer payload.
    pub const fn for_rt(sig: u32, sender_pid: TaskId, sender_uid: u32, si_value: u64) -> Self {
        Self {
            si_signo: sig as i32,
            si_errno: 0,
            si_code: SI_QUEUE,
            si_pid: sender_pid.get() as i32,
            si_uid: sender_uid,
            si_value,
            si_addr: 0,
        }
    }

    /// Builds a `SigInfo` for a kernel-originated `SIGCHLD` notification.
    pub const fn for_child(child_pid: TaskId, child_uid: u32, si_code: i32) -> Self {
        Self {
            si_signo: SIGCHLD as i32,
            si_errno: 0,
            si_code,
            si_pid: child_pid.get() as i32,
            si_uid: child_uid,
            si_value: 0,
            si_addr: 0,
        }
    }

    /// Builds a `SigInfo` for a synchronous memory/CPU fault signal.
    pub const fn for_fault(sig: u32, si_code: i32, fault_addr: u64) -> Self {
        Self {
            si_signo: sig as i32,
            si_errno: 0,
            si_code,
            si_pid: 0,
            si_uid: 0,
            si_value: 0,
            si_addr: fault_addr,
        }
    }

    /// Encodes `self` into the 128-byte x86-64 `siginfo_t` layout.
    pub fn to_le_bytes(self) -> [u8; SIGINFO_SIZE] {
        let mut buf = [0u8; SIGINFO_SIZE];
        buf[0..4].copy_from_slice(&self.si_signo.to_le_bytes());
        buf[4..8].copy_from_slice(&self.si_errno.to_le_bytes());
        buf[8..12].copy_from_slice(&self.si_code.to_le_bytes());
        if self.si_addr != 0
            && matches!(
                self.si_signo as u32,
                SIGSEGV | SIGBUS | SIGILL | SIGFPE | SIGTRAP
            )
        {
            buf[16..24].copy_from_slice(&self.si_addr.to_le_bytes());
        } else {
            buf[16..20].copy_from_slice(&self.si_pid.to_le_bytes());
            buf[20..24].copy_from_slice(&self.si_uid.to_le_bytes());
            buf[24..32].copy_from_slice(&self.si_value.to_le_bytes());
        }
        buf
    }

    /// Decodes a [`SigInfo`] from the 128-byte x86-64 `siginfo_t` layout.
    pub fn from_le_bytes(buf: &[u8; SIGINFO_SIZE]) -> Self {
        let si_signo = i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let si_errno = i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let si_code = i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let is_fault = matches!(
            si_signo as u32,
            SIGSEGV | SIGBUS | SIGILL | SIGFPE | SIGTRAP
        ) && si_code > 0;
        if is_fault {
            Self {
                si_signo,
                si_errno,
                si_code,
                si_pid: 0,
                si_uid: 0,
                si_value: 0,
                si_addr: u64::from_le_bytes(read_u64_array(buf, 16)),
            }
        } else {
            Self {
                si_signo,
                si_errno,
                si_code,
                si_pid: i32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
                si_uid: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
                si_value: u64::from_le_bytes(read_u64_array(buf, 24)),
                si_addr: 0,
            }
        }
    }
}

/// Alternate signal stack descriptor (`stack_t`) embedded in [`UContext`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigStack {
    pub ss_sp: u64,
    pub ss_flags: i32,
    pub _pad: i32,
    pub ss_size: u64,
}

impl SigStack {
    fn write_le(self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.ss_sp.to_le_bytes());
        out[8..12].copy_from_slice(&self.ss_flags.to_le_bytes());
        out[12..16].copy_from_slice(&self._pad.to_le_bytes());
        out[16..24].copy_from_slice(&self.ss_size.to_le_bytes());
    }

    fn read_le(src: &[u8]) -> Self {
        Self {
            ss_sp: u64::from_le_bytes(read_u64_array(src, 0)),
            ss_flags: i32::from_le_bytes([src[8], src[9], src[10], src[11]]),
            _pad: i32::from_le_bytes([src[12], src[13], src[14], src[15]]),
            ss_size: u64::from_le_bytes(read_u64_array(src, 16)),
        }
    }
}

/// Linux x86-64 `struct sigcontext` (256 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigContext {
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rdx: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rsp: u64,
    pub rip: u64,
    pub rflags: u64,
    pub cs: u16,
    pub gs: u16,
    pub fs: u16,
    pub ss: u16,
    pub err: u64,
    pub trapno: u64,
    pub oldmask: u64,
    pub cr2: u64,
    pub fpstate: u64,
    pub reserved1: [u64; 8],
}

impl SigContext {
    /// Captures a [`UserRegs`] snapshot and previous blocked mask into a [`SigContext`].
    pub const fn from_user_regs(regs: &UserRegs, oldmask: u64) -> Self {
        Self {
            r8: regs.r8,
            r9: regs.r9,
            r10: regs.r10,
            r11: regs.r11,
            r12: regs.r12,
            r13: regs.r13,
            r14: regs.r14,
            r15: regs.r15,
            rdi: regs.rdi,
            rsi: regs.rsi,
            rbp: regs.rbp,
            rbx: regs.rbx,
            rdx: regs.rdx,
            rax: regs.rax,
            rcx: regs.rcx,
            rsp: regs.rsp,
            rip: regs.rip,
            rflags: regs.rflags,
            cs: 0,
            gs: 0,
            fs: 0,
            ss: 0,
            err: 0,
            trapno: 0,
            oldmask,
            cr2: 0,
            fpstate: 0,
            reserved1: [0; 8],
        }
    }

    /// Restores GPRs, `RIP`, `RSP`, and sanitized `RFLAGS` onto `target`, keeping `fs_base`/`gs_base`.
    pub const fn restore_into(&self, target: &mut UserRegs) {
        target.r8 = self.r8;
        target.r9 = self.r9;
        target.r10 = self.r10;
        target.r11 = self.r11;
        target.r12 = self.r12;
        target.r13 = self.r13;
        target.r14 = self.r14;
        target.r15 = self.r15;
        target.rdi = self.rdi;
        target.rsi = self.rsi;
        target.rbp = self.rbp;
        target.rbx = self.rbx;
        target.rdx = self.rdx;
        target.rax = self.rax;
        target.rcx = self.rcx;
        target.rsp = self.rsp;
        target.rip = self.rip;
        target.rflags = sanitize_user_rflags(self.rflags);
    }

    fn write_le(&self, out: &mut [u8]) {
        let regs = [
            self.r8,
            self.r9,
            self.r10,
            self.r11,
            self.r12,
            self.r13,
            self.r14,
            self.r15,
            self.rdi,
            self.rsi,
            self.rbp,
            self.rbx,
            self.rdx,
            self.rax,
            self.rcx,
            self.rsp,
            self.rip,
            self.rflags,
        ];
        for (i, val) in regs.iter().enumerate() {
            let off = i * 8;
            out[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
        out[144..146].copy_from_slice(&self.cs.to_le_bytes());
        out[146..148].copy_from_slice(&self.gs.to_le_bytes());
        out[148..150].copy_from_slice(&self.fs.to_le_bytes());
        out[150..152].copy_from_slice(&self.ss.to_le_bytes());
        out[152..160].copy_from_slice(&self.err.to_le_bytes());
        out[160..168].copy_from_slice(&self.trapno.to_le_bytes());
        out[168..176].copy_from_slice(&self.oldmask.to_le_bytes());
        out[176..184].copy_from_slice(&self.cr2.to_le_bytes());
        out[184..192].copy_from_slice(&self.fpstate.to_le_bytes());
        for (i, val) in self.reserved1.iter().enumerate() {
            let off = 192 + i * 8;
            out[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
    }

    fn read_le(src: &[u8]) -> Self {
        let mut reserved1 = [0u64; 8];
        for (i, slot) in reserved1.iter_mut().enumerate() {
            *slot = u64::from_le_bytes(read_u64_array(src, 192 + i * 8));
        }
        Self {
            r8: u64::from_le_bytes(read_u64_array(src, 0)),
            r9: u64::from_le_bytes(read_u64_array(src, 8)),
            r10: u64::from_le_bytes(read_u64_array(src, 16)),
            r11: u64::from_le_bytes(read_u64_array(src, 24)),
            r12: u64::from_le_bytes(read_u64_array(src, 32)),
            r13: u64::from_le_bytes(read_u64_array(src, 40)),
            r14: u64::from_le_bytes(read_u64_array(src, 48)),
            r15: u64::from_le_bytes(read_u64_array(src, 56)),
            rdi: u64::from_le_bytes(read_u64_array(src, 64)),
            rsi: u64::from_le_bytes(read_u64_array(src, 72)),
            rbp: u64::from_le_bytes(read_u64_array(src, 80)),
            rbx: u64::from_le_bytes(read_u64_array(src, 88)),
            rdx: u64::from_le_bytes(read_u64_array(src, 96)),
            rax: u64::from_le_bytes(read_u64_array(src, 104)),
            rcx: u64::from_le_bytes(read_u64_array(src, 112)),
            rsp: u64::from_le_bytes(read_u64_array(src, 120)),
            rip: u64::from_le_bytes(read_u64_array(src, 128)),
            rflags: u64::from_le_bytes(read_u64_array(src, 136)),
            cs: u16::from_le_bytes([src[144], src[145]]),
            gs: u16::from_le_bytes([src[146], src[147]]),
            fs: u16::from_le_bytes([src[148], src[149]]),
            ss: u16::from_le_bytes([src[150], src[151]]),
            err: u64::from_le_bytes(read_u64_array(src, 152)),
            trapno: u64::from_le_bytes(read_u64_array(src, 160)),
            oldmask: u64::from_le_bytes(read_u64_array(src, 168)),
            cr2: u64::from_le_bytes(read_u64_array(src, 176)),
            fpstate: u64::from_le_bytes(read_u64_array(src, 184)),
            reserved1,
        }
    }
}

/// Linux x86-64 `struct ucontext` saved inside [`RtSigFrame`] (304 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UContext {
    pub uc_flags: u64,
    pub uc_link: u64,
    pub uc_stack: SigStack,
    pub uc_mcontext: SigContext,
    pub uc_sigmask: SigSet,
}

impl UContext {
    fn write_le(&self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.uc_flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.uc_link.to_le_bytes());
        self.uc_stack.write_le(&mut out[16..40]);
        self.uc_mcontext.write_le(&mut out[40..296]);
        out[296..304].copy_from_slice(&self.uc_sigmask.to_le_bytes());
    }

    fn read_le(src: &[u8]) -> Self {
        Self {
            uc_flags: u64::from_le_bytes(read_u64_array(src, 0)),
            uc_link: u64::from_le_bytes(read_u64_array(src, 8)),
            uc_stack: SigStack::read_le(&src[16..40]),
            uc_mcontext: SigContext::read_le(&src[40..296]),
            uc_sigmask: SigSet::from_le_bytes(read_u64_array(src, 296)),
        }
    }
}

/// Real-time signal frame pushed onto the user stack on signal delivery (448 bytes).
///
/// Stack alignment invariant on handler entry:
/// - `frame_va % 16 == 8` (System V AMD64 ABI entry alignment for `RSP`).
/// - `frame_va + 8` (`siginfo`) and `frame_va + 136` (`ucontext`) are 16-byte aligned.
/// - Handler `ret` pops `pretcode`, leaving `RSP == frame_va + 8` for `rt_sigreturn`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtSigFrame {
    /// Return address pushed for the handler (`sa_restorer` executing `rt_sigreturn`).
    pub pretcode: u64,
    /// Raw 128-byte x86-64 `siginfo_t`.
    pub siginfo: [u8; SIGINFO_SIZE],
    /// Saved machine context and previous blocked signal mask.
    pub ucontext: UContext,
    /// Integrity marker ([`RT_SIGFRAME_MAGIC`]).
    pub magic: u64,
}

impl RtSigFrame {
    /// Builds a signal frame capturing `regs`, `old_mask`, `info`, and `restorer`.
    pub fn new(restorer: u64, info: SigInfo, regs: &UserRegs, old_mask: SigSet) -> Self {
        Self {
            pretcode: restorer,
            siginfo: info.to_le_bytes(),
            ucontext: UContext {
                uc_flags: 0,
                uc_link: 0,
                uc_stack: SigStack::default(),
                uc_mcontext: SigContext::from_user_regs(regs, old_mask.bits()),
                uc_sigmask: old_mask,
            },
            magic: RT_SIGFRAME_MAGIC,
        }
    }

    /// Encodes `self` into 448 little-endian bytes.
    pub fn to_le_bytes(&self) -> [u8; RT_SIGFRAME_SIZE] {
        let mut buf = [0u8; RT_SIGFRAME_SIZE];
        buf[0..8].copy_from_slice(&self.pretcode.to_le_bytes());
        buf[8..136].copy_from_slice(&self.siginfo);
        self.ucontext.write_le(&mut buf[136..440]);
        buf[440..448].copy_from_slice(&self.magic.to_le_bytes());
        buf
    }

    /// Decodes an [`RtSigFrame`] from 448 little-endian bytes.
    pub fn from_le_bytes(buf: &[u8; RT_SIGFRAME_SIZE]) -> Self {
        let mut siginfo = [0u8; SIGINFO_SIZE];
        siginfo.copy_from_slice(&buf[8..136]);
        Self {
            pretcode: u64::from_le_bytes(read_u64_array(buf, 0)),
            siginfo,
            ucontext: UContext::read_le(&buf[136..440]),
            magic: u64::from_le_bytes(read_u64_array(buf, 440)),
        }
    }
}

fn read_u64_array(buf: &[u8], offset: usize) -> [u8; 8] {
    [
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ]
}

// ---------------------------------------------------------------------------
// Pending signal queues (standard coalescing + bounded RT FIFO queue)
// ---------------------------------------------------------------------------

/// A single queued pending signal with its `siginfo_t` metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuedSignal {
    pub sig: u32,
    pub info: SigInfo,
}

/// Per-task or per-thread-group pending signal state.
///
/// - Standard signals (`1..=31`) coalesce in a bitmask (storing the first `SigInfo`).
/// - Real-time signals (`32..=64`) are stored FIFO in a bounded queue capped at `max_rt_queued`
///   (default [`MAX_RT_SIGNALS_PER_TASK`]), returning [`Errno::EAGAIN`] when full.
#[derive(Clone, Debug)]
pub struct PendingSignals {
    std_mask: u64,
    std_info: Box<[Option<SigInfo>; 31]>,
    rt_mask: u64,
    rt_queue: VecDeque<QueuedSignal>,
    max_rt_queued: usize,
}

impl Default for PendingSignals {
    fn default() -> Self {
        Self::new(MAX_RT_SIGNALS_PER_TASK)
    }
}

impl PendingSignals {
    /// Creates an empty pending signal set with real-time queue cap `max_rt_queued`.
    pub fn new(max_rt_queued: usize) -> Self {
        Self {
            std_mask: 0,
            std_info: Box::new([None; 31]),
            rt_mask: 0,
            rt_queue: VecDeque::new(),
            max_rt_queued,
        }
    }

    /// Returns the union bitmask of all pending standard and real-time signals.
    pub const fn pending_mask(&self) -> SigSet {
        SigSet::from_raw(self.std_mask | self.rt_mask)
    }

    /// Returns the number of currently queued real-time signal instances.
    pub fn rt_queued_len(&self) -> usize {
        self.rt_queue.len()
    }

    /// Returns the configured real-time queue capacity.
    pub const fn max_rt_queued(&self) -> usize {
        self.max_rt_queued
    }

    /// Returns `true` if no standard or real-time signals are pending.
    pub fn is_empty(&self) -> bool {
        self.std_mask == 0 && self.rt_queue.is_empty()
    }

    /// Returns `true` if any pending signal is deliverable under `blocked`.
    pub fn has_deliverable(&self, blocked: SigSet) -> bool {
        let effective_blocked = blocked.with_blockable();
        !self.pending_mask().difference(effective_blocked).is_empty()
    }

    /// Enqueues `sig` with `info`.
    ///
    /// Standard signals (`1..=31`) coalesce if already pending (returning `Ok(false)`).
    /// Real-time signals (`32..=64`) append FIFO up to `max_rt_queued`, returning
    /// [`Errno::EAGAIN`] when full.
    pub fn enqueue(&mut self, sig: u32, info: SigInfo) -> Result<bool, Errno> {
        if !is_valid_signal(sig) {
            return Err(Errno::EINVAL);
        }
        let bit = 1u64 << (sig - 1);
        if is_rt_signal(sig) {
            if self.rt_queue.len() >= self.max_rt_queued {
                return Err(Errno::EAGAIN);
            }
            self.rt_queue.push_back(QueuedSignal { sig, info });
            self.rt_mask |= bit;
            Ok(true)
        } else if (self.std_mask & bit) != 0 {
            // Standard signals coalesce; keep the original pending instance.
            Ok(false)
        } else {
            self.std_mask |= bit;
            self.std_info[(sig - 1) as usize] = Some(info);
            Ok(true)
        }
    }

    /// Removes all pending instances of `sig` (`1..=64`).
    pub fn clear_signal(&mut self, sig: u32) {
        if !is_valid_signal(sig) {
            return;
        }
        let bit = 1u64 << (sig - 1);
        if is_rt_signal(sig) {
            self.rt_queue.retain(|item| item.sig != sig);
            self.rt_mask &= !bit;
        } else {
            self.std_mask &= !bit;
            self.std_info[(sig - 1) as usize] = None;
        }
    }

    /// Removes all pending signals whose bit is set in `mask`.
    pub fn clear_mask(&mut self, mask: SigSet) {
        let bits = mask.bits();
        if bits == 0 {
            return;
        }
        let std_clear = bits & STD_SIGNALS_MASK;
        if std_clear != 0 {
            for sig in 1..SIGRTMIN {
                if (std_clear & (1u64 << (sig - 1))) != 0 {
                    self.std_info[(sig - 1) as usize] = None;
                }
            }
            self.std_mask &= !std_clear;
        }
        let rt_clear = bits & !STD_SIGNALS_MASK;
        if rt_clear != 0 {
            self.rt_queue
                .retain(|item| (rt_clear & (1u64 << (item.sig - 1))) == 0);
            self.rt_mask &= !rt_clear;
        }
    }

    /// Peeks the highest-priority deliverable signal number under `blocked` without removing it.
    fn peek_priority(&self, blocked: SigSet) -> Option<u32> {
        let unmasked = self.pending_mask().difference(blocked.with_blockable());
        if unmasked.contains(SIGKILL) {
            return Some(SIGKILL);
        }
        if unmasked.contains(SIGSTOP) {
            return Some(SIGSTOP);
        }
        let std_unmasked = unmasked.bits() & STD_SIGNALS_MASK;
        if std_unmasked != 0 {
            return Some(std_unmasked.trailing_zeros() + 1);
        }
        let rt_unmasked = unmasked.bits() & !STD_SIGNALS_MASK;
        if rt_unmasked != 0 {
            return Some(rt_unmasked.trailing_zeros() + 1);
        }
        None
    }

    /// Removes and returns the oldest queued instance of `sig` (must match `peek_priority`).
    fn take_signal(&mut self, sig: u32) -> Option<QueuedSignal> {
        let bit = 1u64 << (sig - 1);
        if is_rt_signal(sig) {
            let pos = self.rt_queue.iter().position(|item| item.sig == sig)?;
            let item = self.rt_queue.remove(pos)?;
            if !self.rt_queue.iter().any(|q| q.sig == sig) {
                self.rt_mask &= !bit;
            }
            Some(item)
        } else {
            if (self.std_mask & bit) == 0 {
                return None;
            }
            self.std_mask &= !bit;
            let info = self.std_info[(sig - 1) as usize]
                .take()
                .unwrap_or_else(|| SigInfo {
                    si_signo: sig as i32,
                    si_code: SI_KERNEL,
                    ..SigInfo::default()
                });
            Some(QueuedSignal { sig, info })
        }
    }

    /// Dequeues the highest-priority unmasked pending signal under `blocked`.
    ///
    /// Priority order: `SIGKILL`, `SIGSTOP`, lowest standard signal (`1..=31`), then lowest
    /// real-time signal (`32..=64`) in strict FIFO order per signal number.
    pub fn dequeue_next(&mut self, blocked: SigSet) -> Option<QueuedSignal> {
        let sig = self.peek_priority(blocked)?;
        self.take_signal(sig)
    }
}

// ---------------------------------------------------------------------------
// Shared signal dispositions & SignalTable
// ---------------------------------------------------------------------------

/// Fixed 64-entry signal disposition table shared across threads with `CLONE_SIGHAND`.
#[derive(Clone, Debug)]
pub struct SignalDispositions {
    actions: Box<[SigAction; MAX_SIGNAL as usize]>,
}

impl Default for SignalDispositions {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalDispositions {
    /// Creates a disposition table initialized to [`SigAction::DEFAULT`] for all 64 signals.
    pub fn new() -> Self {
        Self {
            actions: Box::new([SigAction::DEFAULT; MAX_SIGNAL as usize]),
        }
    }

    /// Returns the disposition for `sig` (`1..=64`).
    pub fn get(&self, sig: u32) -> Result<SigAction, Errno> {
        if !is_valid_signal(sig) {
            return Err(Errno::EINVAL);
        }
        Ok(self.actions[(sig - 1) as usize])
    }

    /// Installs `action` for `sig` (`1..=64`), returning the previous disposition.
    ///
    /// Rejects `SIGKILL` and `SIGSTOP` with [`Errno::EINVAL`].
    pub fn set(&mut self, sig: u32, action: SigAction) -> Result<SigAction, Errno> {
        if !is_valid_signal(sig) || is_uncatchable_signal(sig) {
            return Err(Errno::EINVAL);
        }
        let slot = &mut self.actions[(sig - 1) as usize];
        let old = *slot;
        *slot = action;
        Ok(old)
    }
}

/// Signal subsystem table layered cleanly over `LX09`'s [`ProcessTable`] and [`SighandId`].
///
/// Tracks:
/// - Shared per-[`SighandId`] [`SignalDispositions`] (`CLONE_SIGHAND` semantics).
/// - Thread-directed pending queues (`pending_by_task`, e.g., `tgkill`).
/// - Process/thread-group-directed pending queues (`pending_by_group`, e.g., `kill`).
/// - Job-control stopped thread groups for `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`/`SIGCONT`.
#[derive(Clone, Debug)]
pub struct SignalTable {
    dispositions: BTreeMap<SighandId, SignalDispositions>,
    pending_by_task: BTreeMap<TaskId, PendingSignals>,
    pending_by_group: BTreeMap<TaskId, PendingSignals>,
    stopped_groups: BTreeSet<TaskId>,
    max_rt_queued: usize,
}

impl Default for SignalTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalTable {
    /// Creates an empty [`SignalTable`] with the default [`MAX_RT_SIGNALS_PER_TASK`] cap.
    pub fn new() -> Self {
        Self::with_rt_cap(MAX_RT_SIGNALS_PER_TASK)
    }

    /// Creates an empty [`SignalTable`] with an explicit per-task/per-group RT queue cap.
    pub fn with_rt_cap(max_rt_queued: usize) -> Self {
        Self {
            dispositions: BTreeMap::new(),
            pending_by_task: BTreeMap::new(),
            pending_by_group: BTreeMap::new(),
            stopped_groups: BTreeSet::new(),
            max_rt_queued,
        }
    }

    /// Returns the configured per-task/per-group RT queue cap.
    pub const fn max_rt_queued(&self) -> usize {
        self.max_rt_queued
    }

    /// Returns the disposition of `sig` for `sighand` (lazily defaulting to `SIG_DFL`).
    pub fn action(&self, sighand: SighandId, sig: u32) -> Result<SigAction, Errno> {
        if !is_valid_signal(sig) {
            return Err(Errno::EINVAL);
        }
        match self.dispositions.get(&sighand) {
            Some(disp) => disp.get(sig),
            None => Ok(SigAction::DEFAULT),
        }
    }

    /// Sets the disposition of `sig` for `sighand`, returning the previous disposition.
    ///
    /// Rejects `SIGKILL` and `SIGSTOP` with [`Errno::EINVAL`].
    pub fn set_action(
        &mut self,
        sighand: SighandId,
        sig: u32,
        action: SigAction,
    ) -> Result<SigAction, Errno> {
        if !is_valid_signal(sig) || is_uncatchable_signal(sig) {
            return Err(Errno::EINVAL);
        }
        let disp = self.dispositions.entry(sighand).or_default();
        disp.set(sig, action)
    }

    /// Copies dispositions from `parent` to `child` when forking without `CLONE_SIGHAND`.
    pub fn fork_sighand(&mut self, parent: SighandId, child: SighandId) {
        if parent == child {
            return;
        }
        if let Some(disp) = self.dispositions.get(&parent).cloned() {
            self.dispositions.insert(child, disp);
        } else {
            self.dispositions.remove(&child);
        }
    }

    /// Removes disposition state when the last reference to `sighand` exits.
    pub fn release_sighand(&mut self, sighand: SighandId) {
        self.dispositions.remove(&sighand);
    }

    /// Removes pending signal state for an exited thread.
    pub fn release_task(&mut self, tid: TaskId) {
        self.pending_by_task.remove(&tid);
    }

    /// Removes pending signal and stop state for a reaped thread group.
    pub fn release_group(&mut self, tgid: TaskId) {
        self.pending_by_group.remove(&tgid);
        self.stopped_groups.remove(&tgid);
    }

    /// Returns `true` if `tgid` is currently stopped by a job-control stop signal.
    pub fn is_group_stopped(&self, tgid: TaskId) -> bool {
        self.stopped_groups.contains(&tgid)
    }

    /// Returns the combined pending signal bitmask visible to thread `tid` in group `tgid`.
    pub fn pending_mask(&self, tid: TaskId, tgid: TaskId) -> SigSet {
        let task_mask = self
            .pending_by_task
            .get(&tid)
            .map(PendingSignals::pending_mask)
            .unwrap_or(SigSet::EMPTY);
        let group_mask = self
            .pending_by_group
            .get(&tgid)
            .map(PendingSignals::pending_mask)
            .unwrap_or(SigSet::EMPTY);
        task_mask.union(group_mask)
    }

    /// Borrows thread-directed pending signals for `tid`.
    pub fn task_pending(&self, tid: TaskId) -> Option<&PendingSignals> {
        self.pending_by_task.get(&tid)
    }

    /// Borrows group-directed pending signals for `tgid`.
    pub fn group_pending(&self, tgid: TaskId) -> Option<&PendingSignals> {
        self.pending_by_group.get(&tgid)
    }

    /// Enqueues a thread-directed signal on `tid`.
    pub fn enqueue_task(&mut self, tid: TaskId, sig: u32, info: SigInfo) -> Result<bool, Errno> {
        let cap = self.max_rt_queued;
        let q = self
            .pending_by_task
            .entry(tid)
            .or_insert_with(|| PendingSignals::new(cap));
        q.enqueue(sig, info)
    }

    /// Enqueues a group-directed signal on `tgid`.
    pub fn enqueue_group(&mut self, tgid: TaskId, sig: u32, info: SigInfo) -> Result<bool, Errno> {
        let cap = self.max_rt_queued;
        let q = self
            .pending_by_group
            .entry(tgid)
            .or_insert_with(|| PendingSignals::new(cap));
        q.enqueue(sig, info)
    }

    /// Discards pending instances of `sig` for all tasks and thread groups sharing `sighand`.
    pub fn discard_ignored_for_sighand(
        &mut self,
        procs: &ProcessTable,
        sighand: SighandId,
        sig: u32,
    ) {
        if !is_valid_signal(sig) || is_uncatchable_signal(sig) {
            return;
        }
        let mut affected_tids = Vec::new();
        let mut affected_tgids = BTreeSet::new();
        for (&tgid, tg) in procs.thread_groups() {
            for &tid in &tg.threads {
                if let Some(rec) = procs.process(tid) {
                    if rec.sighand == sighand {
                        affected_tids.push(tid);
                        affected_tgids.insert(tgid);
                    }
                }
            }
        }
        for tid in affected_tids {
            if let Some(q) = self.pending_by_task.get_mut(&tid) {
                q.clear_signal(sig);
            }
        }
        for tgid in affected_tgids {
            if let Some(q) = self.pending_by_group.get_mut(&tgid) {
                q.clear_signal(sig);
            }
        }
    }

    /// Dequeues the highest-priority unmasked pending signal for `(tid, tgid)`.
    pub fn dequeue_for_task(
        &mut self,
        tid: TaskId,
        tgid: TaskId,
        blocked: SigSet,
    ) -> Option<QueuedSignal> {
        let task_prio = self
            .pending_by_task
            .get(&tid)
            .and_then(|q| q.peek_priority(blocked));
        let group_prio = self
            .pending_by_group
            .get(&tgid)
            .and_then(|q| q.peek_priority(blocked));

        let pick_task = match (task_prio, group_prio) {
            (None, None) => return None,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(t), Some(g)) => signal_priority_rank(t) <= signal_priority_rank(g),
        };

        if pick_task {
            let sig = task_prio?;
            self.pending_by_task.get_mut(&tid)?.take_signal(sig)
        } else {
            let sig = group_prio?;
            self.pending_by_group.get_mut(&tgid)?.take_signal(sig)
        }
    }
}

/// Lower numeric rank means higher delivery priority (`SIGKILL` = 0, `SIGSTOP` = 1, others = `sig + 1`).
const fn signal_priority_rank(sig: u32) -> u32 {
    match sig {
        SIGKILL => 0,
        SIGSTOP => 1,
        s => s + 1,
    }
}

/// Returns `true` if `parent_sighand` has `SA_NOCLDWAIT` or `SIG_IGN` installed for `SIGCHLD`.
pub fn should_auto_reap_child(signals: &SignalTable, parent_sighand: SighandId) -> bool {
    match signals.action(parent_sighand, SIGCHLD) {
        Ok(act) => act.is_ignored() || act.flags().contains(SigFlags::NOCLDWAIT),
        Err(_) => false,
    }
}

/// Returns `true` if `action` ignores `sig` (either `SIG_IGN` or `SIG_DFL` with `Ignore`).
fn is_signal_effectively_ignored(sig: u32, action: SigAction) -> bool {
    if is_uncatchable_signal(sig) {
        return false;
    }
    action.is_ignored()
        || (action.is_default() && matches!(default_action(sig), Some(DefaultAction::Ignore)))
}

/// Permission check matching POSIX/Linux `kill(2)` rules for single-tenant or multi-UID processes.
fn can_signal(caller: Credentials, target: Credentials) -> bool {
    caller.euid == 0
        || caller.uid == target.uid
        || caller.euid == target.uid
        || caller.uid == target.euid
        || caller.euid == target.euid
}

/// Synchronizes `ProcessTable`'s cached per-task `pending_signals` bitmask with [`SignalTable`].
fn sync_task_pending_mask(procs: &mut ProcessTable, signals: &SignalTable, tid: TaskId) {
    let Some(tgid) = procs.process(tid).map(|rec| rec.task.tgid) else {
        return;
    };
    let mask = signals.pending_mask(tid, tgid);
    let _ = procs.take_pending_signals(tid);
    let mut bits = mask.bits();
    while bits != 0 {
        let sig = bits.trailing_zeros() + 1;
        let _ = procs.add_pending_signal(tid, sig);
        bits &= bits - 1;
    }
}

fn sync_group_pending_masks(procs: &mut ProcessTable, signals: &SignalTable, tgid: TaskId) {
    let tids: Vec<TaskId> = match procs.thread_group(tgid) {
        Some(tg) => tg.threads.iter().copied().collect(),
        None => return,
    };
    for tid in tids {
        sync_task_pending_mask(procs, signals, tid);
    }
}

fn apply_job_control_side_effects(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tgid: TaskId,
    sig: u32,
) {
    let stop_mask = SigSet::from_raw(STOP_SIGNALS_MASK);
    if sig == SIGCONT {
        if let Some(q) = signals.pending_by_group.get_mut(&tgid) {
            q.clear_mask(stop_mask);
        }
        if let Some(tids) = procs
            .thread_group(tgid)
            .map(|tg| tg.threads.iter().copied().collect::<Vec<_>>())
        {
            for tid in tids {
                if let Some(q) = signals.pending_by_task.get_mut(&tid) {
                    q.clear_mask(stop_mask);
                }
            }
        }
        if signals.stopped_groups.remove(&tgid) {
            if let Some(tids) = procs
                .thread_group(tgid)
                .map(|tg| tg.threads.iter().copied().collect::<Vec<_>>())
            {
                for tid in tids {
                    if let Some(task) = procs.task_mut(tid) {
                        if task.state == TaskState::Blocked {
                            task.state = TaskState::Runnable;
                        }
                    }
                }
            }
        }
    } else if (stop_mask.bits() & (1u64 << (sig - 1))) != 0 {
        let cont_set = SigSet::from_signal(SIGCONT);
        if let Some(q) = signals.pending_by_group.get_mut(&tgid) {
            q.clear_mask(cont_set);
        }
        if let Some(tids) = procs
            .thread_group(tgid)
            .map(|tg| tg.threads.iter().copied().collect::<Vec<_>>())
        {
            for tid in tids {
                if let Some(q) = signals.pending_by_task.get_mut(&tid) {
                    q.clear_mask(cont_set);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Delivery & rt_sigreturn outcome types
// ---------------------------------------------------------------------------

/// Reason signal handler invocation or `rt_sigreturn` failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalFaultReason {
    /// Handler installed without `SA_RESTORER` on x86-64.
    MissingRestorer,
    /// Handler address is zero or not a canonical user-space address (`>= USER_VA_LIMIT`).
    InvalidHandlerAddress,
    /// Restorer address is zero or not a canonical user-space address (`>= USER_VA_LIMIT`).
    InvalidRestorerAddress,
    /// User stack pointer overflowed, hit the null page, or failed alignment checks.
    StackOverflowOrUnaligned,
    /// Copying the signal frame to/from user memory failed.
    FrameCopyFailed(Errno),
    /// `RtSigFrame::magic` did not match [`RT_SIGFRAME_MAGIC`].
    InvalidFrameMagic,
    /// Saved `RIP` or `RSP` in `ucontext.uc_mcontext` is outside canonical user space.
    InvalidRestoredContext,
}

impl fmt::Display for SignalFaultReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Outcome returned by [`deliver_pending_signal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignalDelivery {
    /// No unmasked deliverable pending signal remained.
    None,
    /// Redirected `task.regs` into a user-space signal handler with an [`RtSigFrame`] on stack.
    HandlerInvoked {
        sig: u32,
        frame_va: u64,
        handler: u64,
        restorer: u64,
    },
    /// Stopped the thread group due to a job-control stop signal.
    Stopped {
        sig: u32,
        parent_notify: Option<(TaskId, u32)>,
    },
    /// Resumed a stopped thread group due to `SIGCONT`.
    Continued {
        sig: u32,
        parent_notify: Option<(TaskId, u32)>,
    },
    /// Terminated the thread group due to `SIGKILL` or a fatal default disposition.
    Terminated {
        sig: u32,
        core_dump: bool,
        exit_outcome: ExitOutcome,
    },
    /// Delivery faulted (e.g., missing `SA_RESTORER` or unmapped stack) and force-killed with `SIGSEGV`.
    Faulted {
        sig: u32,
        reason: SignalFaultReason,
        exit_outcome: Option<ExitOutcome>,
    },
}

/// Error returned by [`sys_rt_sigreturn`] without mutating task state on bad frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigreturnError {
    /// The caller TID was not found in [`ProcessTable`].
    NoSuchTask,
    /// User stack frame validation or copy failed; task registers and mask remain untouched.
    BadFrame(SignalFaultReason),
}

impl From<SigreturnError> for Errno {
    fn from(err: SigreturnError) -> Self {
        match err {
            SigreturnError::NoSuchTask => Errno::ESRCH,
            SigreturnError::BadFrame(SignalFaultReason::FrameCopyFailed(e)) => e,
            SigreturnError::BadFrame(_) => Errno::EFAULT,
        }
    }
}

// ---------------------------------------------------------------------------
// Syscall implementations: rt_sigaction, rt_sigprocmask, rt_sigreturn, kill, tgkill
// ---------------------------------------------------------------------------

/// Direct (non-user-pointer) implementation of `rt_sigaction` (13).
pub fn rt_sigaction(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tid: TaskId,
    signum: i32,
    new_act: Option<SigAction>,
    sigsetsize: usize,
) -> Result<SigAction, Errno> {
    if sigsetsize != SIGSET_SIZE || signum <= 0 || signum > MAX_SIGNAL as i32 {
        return Err(Errno::EINVAL);
    }
    let sig = signum as u32;
    let sighand = procs.process(tid).ok_or(Errno::ESRCH)?.sighand;
    let old = signals.action(sighand, sig)?;
    if let Some(act) = new_act {
        if is_uncatchable_signal(sig) {
            return Err(Errno::EINVAL);
        }
        signals.set_action(sighand, sig, act)?;
        if is_signal_effectively_ignored(sig, act) {
            signals.discard_ignored_for_sighand(procs, sighand, sig);
            sync_group_pending_masks(
                procs,
                signals,
                procs.process(tid).ok_or(Errno::ESRCH)?.task.tgid,
            );
        }
    }
    Ok(old)
}

/// User-pointer implementation of `rt_sigaction` (syscall 13).
///
/// Copies `act` (when non-zero) and writes `oldact` (when non-zero) via checked user copies,
/// validating `oldact` write before committing the new disposition.
#[allow(clippy::too_many_arguments)]
pub fn sys_rt_sigaction<F: VerifiedFrame>(
    frame: &mut F,
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tid: TaskId,
    signum: i32,
    act_ptr: u64,
    oldact_ptr: u64,
    sigsetsize: usize,
) -> Result<u64, Errno> {
    if sigsetsize != SIGSET_SIZE || signum <= 0 || signum > MAX_SIGNAL as i32 {
        return Err(Errno::EINVAL);
    }
    let sig = signum as u32;
    let rec = procs.process(tid).ok_or(Errno::ESRCH)?;
    let asid = rec.task.asid();
    let sighand = rec.sighand;
    let tgid = rec.task.tgid;

    let old = signals.action(sighand, sig)?;
    let new_act = if act_ptr != 0 {
        if is_uncatchable_signal(sig) {
            return Err(Errno::EINVAL);
        }
        let mut buf = [0u8; SIGACTION_SIZE];
        copy_from_user_chunked(frame, asid, act_ptr, &mut buf, |_, _| Ok(()))?;
        Some(SigAction::from_le_bytes(buf))
    } else {
        None
    };

    if oldact_ptr != 0 {
        let out = old.to_le_bytes();
        copy_to_user_chunked(frame, asid, oldact_ptr, &out, |_, _| Ok(()))?;
    }

    if let Some(act) = new_act {
        signals.set_action(sighand, sig, act)?;
        if is_signal_effectively_ignored(sig, act) {
            signals.discard_ignored_for_sighand(procs, sighand, sig);
            sync_group_pending_masks(procs, signals, tgid);
        }
    }

    Ok(0)
}

/// Direct (non-user-pointer) implementation of `rt_sigprocmask` (14).
pub fn rt_sigprocmask(
    procs: &mut ProcessTable,
    tid: TaskId,
    how: i32,
    new_set: Option<SigSet>,
    sigsetsize: usize,
) -> Result<SigSet, Errno> {
    if sigsetsize != SIGSET_SIZE {
        return Err(Errno::EINVAL);
    }
    let old_mask = SigSet::from_raw(procs.sigmask(tid)?);
    if let Some(set) = new_set {
        let updated = match how {
            SIG_BLOCK => old_mask.block(set),
            SIG_UNBLOCK => old_mask.unblock(set),
            SIG_SETMASK => set.with_blockable(),
            _ => return Err(Errno::EINVAL),
        };
        procs.set_sigmask(tid, updated.bits())?;
    }
    Ok(old_mask)
}

/// User-pointer implementation of `rt_sigprocmask` (syscall 14).
///
/// Silently strips `SIGKILL` and `SIGSTOP` from the resulting blocked mask and writes `oldset`
/// before committing the updated mask so an `EFAULT` leaves the task mask unchanged.
pub fn sys_rt_sigprocmask<F: VerifiedFrame>(
    frame: &mut F,
    procs: &mut ProcessTable,
    tid: TaskId,
    how: i32,
    set_ptr: u64,
    oldset_ptr: u64,
    sigsetsize: usize,
) -> Result<u64, Errno> {
    if sigsetsize != SIGSET_SIZE {
        return Err(Errno::EINVAL);
    }
    let asid = procs.process(tid).ok_or(Errno::ESRCH)?.task.asid();
    let old_mask = SigSet::from_raw(procs.sigmask(tid)?);

    let updated = if set_ptr != 0 {
        let mut buf = [0u8; SIGSET_SIZE];
        copy_from_user_chunked(frame, asid, set_ptr, &mut buf, |_, _| Ok(()))?;
        let new_set = SigSet::from_le_bytes(buf);
        let next = match how {
            SIG_BLOCK => old_mask.block(new_set),
            SIG_UNBLOCK => old_mask.unblock(new_set),
            SIG_SETMASK => new_set.with_blockable(),
            _ => return Err(Errno::EINVAL),
        };
        Some(next)
    } else {
        None
    };

    if oldset_ptr != 0 {
        let out = old_mask.to_le_bytes();
        copy_to_user_chunked(frame, asid, oldset_ptr, &out, |_, _| Ok(()))?;
    }

    if let Some(next) = updated {
        procs.set_sigmask(tid, next.bits())?;
    }

    Ok(0)
}

/// Restores task registers and signal mask from an [`RtSigFrame`] on the user stack (syscall 15).
///
/// Leaves all task registers and signal mask completely unmodified if validation or copy fails.
/// Callers must NOT overwrite `task.regs.rax` after a successful return.
pub fn sys_rt_sigreturn<F: VerifiedFrame>(
    frame: &mut F,
    procs: &mut ProcessTable,
    tid: TaskId,
) -> Result<SigSet, SigreturnError> {
    let (asid, cur_rsp) = {
        let rec = procs.process(tid).ok_or(SigreturnError::NoSuchTask)?;
        (rec.task.asid(), rec.task.regs.rsp)
    };

    let frame_va = cur_rsp
        .checked_sub(size_of::<u64>() as u64)
        .ok_or(SigreturnError::BadFrame(
            SignalFaultReason::StackOverflowOrUnaligned,
        ))?;

    if frame_va < PAGE_SIZE || (frame_va & 0xF) != 8 {
        return Err(SigreturnError::BadFrame(
            SignalFaultReason::StackOverflowOrUnaligned,
        ));
    }
    if validate_user_range(frame_va, RT_SIGFRAME_SIZE).is_err() {
        return Err(SigreturnError::BadFrame(
            SignalFaultReason::StackOverflowOrUnaligned,
        ));
    }

    let mut raw = [0u8; RT_SIGFRAME_SIZE];
    copy_from_user_chunked(frame, asid, frame_va, &mut raw, |_, _| Ok(()))
        .map_err(|e| SigreturnError::BadFrame(SignalFaultReason::FrameCopyFailed(e)))?;

    let sigframe = RtSigFrame::from_le_bytes(&raw);
    if sigframe.magic != RT_SIGFRAME_MAGIC {
        return Err(SigreturnError::BadFrame(
            SignalFaultReason::InvalidFrameMagic,
        ));
    }

    let mctx = &sigframe.ucontext.uc_mcontext;
    if !is_valid_user_addr(mctx.rip) || !is_valid_user_addr(mctx.rsp) {
        return Err(SigreturnError::BadFrame(
            SignalFaultReason::InvalidRestoredContext,
        ));
    }

    let restored_mask = sigframe.ucontext.uc_sigmask.with_blockable();
    let rec = procs.process_mut(tid).ok_or(SigreturnError::NoSuchTask)?;
    mctx.restore_into(&mut rec.task.regs);
    rec.sigmask = restored_mask.bits();

    Ok(restored_mask)
}

/// Calls [`sys_rt_sigreturn`], terminating the thread group with `SIGSEGV` if the frame is corrupt.
pub fn sys_rt_sigreturn_or_kill<F: VerifiedFrame>(
    frame: &mut F,
    procs: &mut ProcessTable,
    tid: TaskId,
    alloc: &mut FrameAllocator,
    ofd_hook: &mut impl OfdRefHook,
) -> Result<Option<ExitOutcome>, Errno> {
    match sys_rt_sigreturn(frame, procs, tid) {
        Ok(_) => Ok(None),
        Err(SigreturnError::NoSuchTask) => Err(Errno::ESRCH),
        Err(SigreturnError::BadFrame(_)) => {
            let tgid = procs.process(tid).ok_or(Errno::ESRCH)?.task.tgid;
            let outcome = procs.terminate_by_signal(
                frame.user_space_mut(),
                alloc,
                tgid,
                SIGSEGV,
                true,
                ofd_hook,
            )?;
            Ok(Some(outcome))
        }
    }
}

/// Sends a process-group/process-directed signal (`kill`, syscall 62).
///
/// Target selection:
/// - `pid > 0`: specific live thread group `pid`.
/// - `pid == 0`: all live thread groups in the caller's process group.
/// - `pid == -1`: all live thread groups except `init` (PID 1) and the caller's thread group.
/// - `pid < -1`: all live thread groups in process group `|pid|`.
///
/// `sig == 0` performs liveness and permission checks without queueing a signal.
pub fn kill(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    caller_tid: TaskId,
    pid: i32,
    sig: i32,
) -> Result<u64, Errno> {
    if sig < 0 || sig > MAX_SIGNAL as i32 {
        return Err(Errno::EINVAL);
    }
    let caller = procs.process(caller_tid).ok_or(Errno::ESRCH)?;
    let caller_tgid = caller.task.tgid;
    let caller_pgid = caller.pgid;
    let caller_creds = caller.creds;
    let init = init_pid();

    let candidates: Vec<(TaskId, Credentials, SighandId)> = if pid > 0 {
        let target_tgid = TaskId::new(pid as u32).ok_or(Errno::ESRCH)?;
        let Some(tg) = procs.thread_group(target_tgid) else {
            return Err(Errno::ESRCH);
        };
        if tg.zombie || tg.exiting || tg.threads.is_empty() {
            return Err(Errno::ESRCH);
        }
        let leader = *tg.threads.iter().next().ok_or(Errno::ESRCH)?;
        let rec = procs.process(leader).ok_or(Errno::ESRCH)?;
        alloc::vec![(target_tgid, rec.creds, rec.sighand)]
    } else {
        let target_pgid = if pid == 0 {
            Some(caller_pgid)
        } else if pid == -1 {
            None
        } else {
            let abs = pid.checked_neg().ok_or(Errno::ESRCH)? as u32;
            Some(TaskId::new(abs).ok_or(Errno::ESRCH)?)
        };

        let mut list = Vec::new();
        for (&tgid, tg) in procs.thread_groups() {
            if tg.zombie || tg.exiting || tg.threads.is_empty() {
                continue;
            }
            if pid == -1 && (tgid == init || tgid == caller_tgid) {
                continue;
            }
            if let Some(pg) = target_pgid {
                if tg.pgid != pg {
                    continue;
                }
            }
            if let Some(&leader) = tg.threads.iter().next() {
                if let Some(rec) = procs.process(leader) {
                    list.push((tgid, rec.creds, rec.sighand));
                }
            }
        }
        list
    };

    if candidates.is_empty() {
        return Err(Errno::ESRCH);
    }

    let mut permitted = 0usize;
    let mut delivered = 0usize;
    let mut last_err = None;
    let sig_u32 = sig as u32;

    for (tgid, target_creds, sighand) in candidates {
        if !can_signal(caller_creds, target_creds) {
            continue;
        }
        permitted += 1;
        if sig_u32 == 0 {
            delivered += 1;
            continue;
        }

        let action = signals.action(sighand, sig_u32)?;
        apply_job_control_side_effects(procs, signals, tgid, sig_u32);
        if is_signal_effectively_ignored(sig_u32, action) {
            sync_group_pending_masks(procs, signals, tgid);
            delivered += 1;
            continue;
        }

        let info = SigInfo::for_kill(sig_u32, caller_tgid, caller_creds.uid);
        match signals.enqueue_group(tgid, sig_u32, info) {
            Ok(_) => {
                sync_group_pending_masks(procs, signals, tgid);
                delivered += 1;
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    if permitted == 0 {
        return Err(Errno::EPERM);
    }
    if delivered == 0 {
        return Err(last_err.unwrap_or(Errno::EAGAIN));
    }
    Ok(0)
}

/// Sends a thread-directed signal (`tgkill`, syscall 234).
///
/// Validates `tgid > 0`, `tid > 0`, `0 <= sig <= 64`, verifies `tid` belongs to `tgid`
/// (`ESRCH` otherwise), checks credentials, and supports `sig == 0` liveness probing.
pub fn tgkill(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    caller_tid: TaskId,
    tgid: i32,
    tid: i32,
    sig: i32,
) -> Result<u64, Errno> {
    if tgid <= 0 || tid <= 0 || sig < 0 || sig > MAX_SIGNAL as i32 {
        return Err(Errno::EINVAL);
    }
    let caller = procs.process(caller_tid).ok_or(Errno::ESRCH)?;
    let caller_tgid = caller.task.tgid;
    let caller_creds = caller.creds;

    let target_tgid = TaskId::new(tgid as u32).ok_or(Errno::EINVAL)?;
    let target_tid = TaskId::new(tid as u32).ok_or(Errno::EINVAL)?;

    let (target_creds, target_sighand) = {
        let target = procs.process(target_tid).ok_or(Errno::ESRCH)?;
        if target.task.tgid != target_tgid || target.task.is_terminal() {
            return Err(Errno::ESRCH);
        }
        (target.creds, target.sighand)
    };

    if !can_signal(caller_creds, target_creds) {
        return Err(Errno::EPERM);
    }

    let sig_u32 = sig as u32;
    if sig_u32 == 0 {
        return Ok(0);
    }

    let action = signals.action(target_sighand, sig_u32)?;
    apply_job_control_side_effects(procs, signals, target_tgid, sig_u32);
    if is_signal_effectively_ignored(sig_u32, action) {
        sync_task_pending_mask(procs, signals, target_tid);
        return Ok(0);
    }

    let info = SigInfo::for_tgkill(sig_u32, caller_tgid, caller_creds.uid);
    signals.enqueue_task(target_tid, sig_u32, info)?;
    sync_task_pending_mask(procs, signals, target_tid);
    Ok(0)
}

// ---------------------------------------------------------------------------
// Signal delivery helper
// ---------------------------------------------------------------------------

/// Dequeues and delivers the highest-priority unmasked pending signal for `tid`.
///
/// - `SIGKILL` and `SIGSTOP` are always delivered unmasked before all other signals.
/// - Ignored signals (including `SIG_DFL` ignore) are discarded in-place and delivery continues.
/// - Caught signals push an aligned [`RtSigFrame`] onto the user stack (preserving the 128-byte
///   red zone), require `SA_RESTORER`, update `sigmask` (unless `SA_NODEFER`), reset the handler
///   if `SA_RESETHAND`, and redirect `RIP`/`RSP`/`RDI`/`RSI`/`RDX` cleanly.
/// - Missing `SA_RESTORER`, invalid handler/restorer addresses, stack overflow, or failed frame
///   copies terminate the thread group with `SIGSEGV` and return [`SignalDelivery::Faulted`].
pub fn deliver_pending_signal<F: VerifiedFrame>(
    frame: &mut F,
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tid: TaskId,
    alloc: &mut FrameAllocator,
    ofd_hook: &mut impl OfdRefHook,
) -> Result<SignalDelivery, Errno> {
    let (tgid, asid, sighand, ppid, uid) = {
        let rec = procs.process(tid).ok_or(Errno::ESRCH)?;
        (
            rec.task.tgid,
            rec.task.asid(),
            rec.sighand,
            rec.ppid,
            rec.creds.uid,
        )
    };

    loop {
        let old_mask = SigSet::from_raw(procs.sigmask(tid)?);
        let Some(queued) = signals.dequeue_for_task(tid, tgid, old_mask) else {
            sync_task_pending_mask(procs, signals, tid);
            return Ok(SignalDelivery::None);
        };
        sync_group_pending_masks(procs, signals, tgid);

        let sig = queued.sig;
        let action = signals.action(sighand, sig)?;

        // Uncatchable signals bypass user dispositions unconditionally.
        if sig == SIGKILL {
            let exit_outcome = procs.terminate_by_signal(
                frame.user_space_mut(),
                alloc,
                tgid,
                SIGKILL,
                false,
                ofd_hook,
            )?;
            return Ok(SignalDelivery::Terminated {
                sig,
                core_dump: false,
                exit_outcome,
            });
        }
        if sig == SIGSTOP {
            let parent_notify = stop_thread_group(procs, signals, tgid, ppid, uid, sig);
            return Ok(SignalDelivery::Stopped { sig, parent_notify });
        }

        if action.is_ignored() {
            continue;
        }

        if action.is_default() {
            match default_action(sig).unwrap_or(DefaultAction::Terminate) {
                DefaultAction::Ignore => continue,
                DefaultAction::Stop => {
                    let parent_notify = stop_thread_group(procs, signals, tgid, ppid, uid, sig);
                    return Ok(SignalDelivery::Stopped { sig, parent_notify });
                }
                DefaultAction::Continue => {
                    let parent_notify = continue_thread_group(procs, signals, tgid, ppid, uid);
                    return Ok(SignalDelivery::Continued { sig, parent_notify });
                }
                DefaultAction::Terminate => {
                    let exit_outcome = procs.terminate_by_signal(
                        frame.user_space_mut(),
                        alloc,
                        tgid,
                        sig,
                        false,
                        ofd_hook,
                    )?;
                    return Ok(SignalDelivery::Terminated {
                        sig,
                        core_dump: false,
                        exit_outcome,
                    });
                }
                DefaultAction::TerminateCore => {
                    let exit_outcome = procs.terminate_by_signal(
                        frame.user_space_mut(),
                        alloc,
                        tgid,
                        sig,
                        true,
                        ofd_hook,
                    )?;
                    return Ok(SignalDelivery::Terminated {
                        sig,
                        core_dump: true,
                        exit_outcome,
                    });
                }
            }
        }

        // User-caught signal handler delivery.
        let flags = action.flags();
        if !flags.contains(SigFlags::RESTORER) {
            let exit_outcome = procs
                .terminate_by_signal(frame.user_space_mut(), alloc, tgid, SIGSEGV, true, ofd_hook)
                .ok();
            return Ok(SignalDelivery::Faulted {
                sig,
                reason: SignalFaultReason::MissingRestorer,
                exit_outcome,
            });
        }
        if !is_valid_user_addr(action.sa_handler) {
            let exit_outcome = procs
                .terminate_by_signal(frame.user_space_mut(), alloc, tgid, SIGSEGV, true, ofd_hook)
                .ok();
            return Ok(SignalDelivery::Faulted {
                sig,
                reason: SignalFaultReason::InvalidHandlerAddress,
                exit_outcome,
            });
        }
        if !is_valid_user_addr(action.sa_restorer) {
            let exit_outcome = procs
                .terminate_by_signal(frame.user_space_mut(), alloc, tgid, SIGSEGV, true, ofd_hook)
                .ok();
            return Ok(SignalDelivery::Faulted {
                sig,
                reason: SignalFaultReason::InvalidRestorerAddress,
                exit_outcome,
            });
        }

        let saved_regs = procs.process(tid).ok_or(Errno::ESRCH)?.task.regs;
        let Some(frame_va) = compute_sigframe_va(saved_regs.rsp) else {
            let exit_outcome = procs
                .terminate_by_signal(frame.user_space_mut(), alloc, tgid, SIGSEGV, true, ofd_hook)
                .ok();
            return Ok(SignalDelivery::Faulted {
                sig,
                reason: SignalFaultReason::StackOverflowOrUnaligned,
                exit_outcome,
            });
        };

        let sigframe = RtSigFrame::new(action.sa_restorer, queued.info, &saved_regs, old_mask);
        let bytes = sigframe.to_le_bytes();
        if let Err(err) = copy_to_user_chunked(frame, asid, frame_va, &bytes, |_, _| Ok(())) {
            let exit_outcome = procs
                .terminate_by_signal(frame.user_space_mut(), alloc, tgid, SIGSEGV, true, ofd_hook)
                .ok();
            return Ok(SignalDelivery::Faulted {
                sig,
                reason: SignalFaultReason::FrameCopyFailed(err),
                exit_outcome,
            });
        }

        // Frame copy succeeded; commit mask update, SA_RESETHAND, and register redirection.
        let mut new_mask = old_mask.block(action.sa_mask);
        if !flags.contains(SigFlags::NODEFER) {
            new_mask = new_mask.block(SigSet::from_signal(sig));
        }
        if flags.contains(SigFlags::RESETHAND) {
            let _ = signals.set_action(sighand, sig, SigAction::DEFAULT);
        }

        let rec = procs.process_mut(tid).ok_or(Errno::ESRCH)?;
        rec.sigmask = new_mask.bits();
        rec.task.regs.rip = action.sa_handler;
        rec.task.regs.rsp = frame_va;
        rec.task.regs.rdi = sig as u64;
        rec.task.regs.rsi = if flags.contains(SigFlags::SIGINFO) {
            frame_va + RT_SIGFRAME_SIGINFO_OFFSET
        } else {
            0
        };
        rec.task.regs.rdx = frame_va + RT_SIGFRAME_UCONTEXT_OFFSET;
        rec.task.regs.rax = 0;
        rec.task.regs.rflags &= !RFLAGS_DF;

        return Ok(SignalDelivery::HandlerInvoked {
            sig,
            frame_va,
            handler: action.sa_handler,
            restorer: action.sa_restorer,
        });
    }
}

/// Computes an aligned `frame_va` below `old_rsp - RED_ZONE_SIZE` such that `frame_va % 16 == 8`.
fn compute_sigframe_va(old_rsp: u64) -> Option<u64> {
    let sp = old_rsp.checked_sub(RED_ZONE_SIZE)?;
    let payload_size = (RT_SIGFRAME_SIZE - size_of::<u64>()) as u64;
    let payload_va = sp.checked_sub(payload_size)? & !0xFu64;
    let frame_va = payload_va.checked_sub(size_of::<u64>() as u64)?;
    if frame_va < PAGE_SIZE || validate_user_range(frame_va, RT_SIGFRAME_SIZE).is_err() {
        return None;
    }
    Some(frame_va)
}

fn notify_parent_sigchld(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    child_tgid: TaskId,
    ppid: TaskId,
    child_uid: u32,
    si_code: i32,
) -> Option<(TaskId, u32)> {
    if ppid == child_tgid {
        return None;
    }
    let parent_tg = procs.thread_group(ppid)?;
    if parent_tg.zombie || parent_tg.exiting {
        return None;
    }
    let parent_leader = *parent_tg.threads.iter().next()?;
    let parent_sighand = procs.process(parent_leader)?.sighand;
    let chld_action = signals.action(parent_sighand, SIGCHLD).ok()?;
    if chld_action.flags().contains(SigFlags::NOCLDSTOP)
        && matches!(si_code, CLD_STOPPED | CLD_CONTINUED)
    {
        return None;
    }
    if is_signal_effectively_ignored(SIGCHLD, chld_action) {
        return None;
    }
    let info = SigInfo::for_child(child_tgid, child_uid, si_code);
    let _ = signals.enqueue_group(ppid, SIGCHLD, info);
    sync_group_pending_masks(procs, signals, ppid);
    Some((ppid, SIGCHLD))
}

fn stop_thread_group(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tgid: TaskId,
    ppid: TaskId,
    uid: u32,
    _sig: u32,
) -> Option<(TaskId, u32)> {
    signals.stopped_groups.insert(tgid);
    if let Some(tids) = procs
        .thread_group(tgid)
        .map(|tg| tg.threads.iter().copied().collect::<Vec<_>>())
    {
        for tid in tids {
            if let Some(task) = procs.task_mut(tid) {
                if !task.is_terminal() {
                    task.state = TaskState::Blocked;
                }
            }
        }
    }
    notify_parent_sigchld(procs, signals, tgid, ppid, uid, CLD_STOPPED)
}

fn continue_thread_group(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tgid: TaskId,
    ppid: TaskId,
    uid: u32,
) -> Option<(TaskId, u32)> {
    let was_stopped = signals.stopped_groups.remove(&tgid);
    if was_stopped {
        if let Some(tids) = procs
            .thread_group(tgid)
            .map(|tg| tg.threads.iter().copied().collect::<Vec<_>>())
        {
            for tid in tids {
                if let Some(task) = procs.task_mut(tid) {
                    if task.state == TaskState::Blocked {
                        task.state = TaskState::Runnable;
                    }
                }
            }
        }
        notify_parent_sigchld(procs, signals, tgid, ppid, uid, CLD_CONTINUED)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd_table::{FDTable, DEFAULT_MAX_FDS};
    use crate::process::NoopOfdRefHook;
    use crate::vm_mappings::VmMapSet;
    use frame_api::VmSpaceOps;
    use frame_mock::{MockConfig, MockFrame};
    use hv_abi::ProtFlags;

    const STACK_BASE: u64 = 0x0000_7000_0000_0000;
    const STACK_TOP: u64 = STACK_BASE + PAGE_SIZE;
    const DATA_VA: u64 = 0x0000_6000_0000_0000;
    const HANDLER_VA: u64 = 0x0000_0000_0040_1000;
    const RESTORER_VA: u64 = 0x0000_0000_0040_2000;
    const RETURN_RIP: u64 = 0x0000_0000_0040_0500;

    struct TestEnv {
        frame: MockFrame,
        alloc: FrameAllocator,
        procs: ProcessTable,
        signals: SignalTable,
        next_gpa: u64,
    }

    impl TestEnv {
        fn new() -> Self {
            let frame = MockFrame::new(MockConfig::default());
            let (base, len) = frame.user_space().untyped_ram_range();
            let half = (len / 2) & !(PAGE_SIZE - 1);
            let alloc = FrameAllocator::new(base, half).unwrap();
            Self {
                frame,
                alloc,
                procs: ProcessTable::new(),
                signals: SignalTable::new(),
                next_gpa: base + half,
            }
        }

        fn map_rw_page(&mut self, asid: u16, va: u64) {
            let gpa = self.next_gpa;
            self.next_gpa += PAGE_SIZE;
            let prot = ProtFlags::READ.union(ProtFlags::WRITE);
            self.frame
                .user_space_mut()
                .map_untyped(asid, va, gpa, prot)
                .unwrap();
        }

        fn add_process(&mut self, pid: u32, ppid: u32, asid: u16, creds: Credentials) -> TaskId {
            let pid_id = TaskId::new(pid).unwrap();
            let ppid_id = TaskId::new(ppid).unwrap();
            let regs = UserRegs {
                rax: 0x1111_2222_3333_4444,
                rbx: 0xAAAA_BBBB_CCCC_DDDD,
                rcx: 0x0102_0304_0506_0708,
                rdx: 0x1020_3040_5060_7080,
                rsi: 0x2222_3333_4444_5555,
                rdi: 0x6666_7777_8888_9999,
                rbp: STACK_TOP - 0x40,
                rsp: STACK_TOP - 0x20,
                r8: 8,
                r9: 9,
                r10: 10,
                r11: 11,
                r12: 12,
                r13: 13,
                r14: 14,
                r15: 15,
                rip: RETURN_RIP,
                rflags: 0x0246, // ZF | PF | IF | reserved1
                fs_base: 0x0000_0000_0080_0000,
                gs_base: 0x0000_0000_0080_1000,
            };
            self.procs
                .register_process(
                    pid_id,
                    ppid_id,
                    asid,
                    VmMapSet::new(),
                    FDTable::new(DEFAULT_MAX_FDS),
                    regs,
                    creds,
                )
                .unwrap();
            self.map_rw_page(asid, STACK_BASE);
            self.map_rw_page(asid, DATA_VA);
            pid_id
        }
    }

    fn caught_action(handler: u64, restorer: u64, flags: u64, mask: SigSet) -> SigAction {
        SigAction {
            sa_handler: handler,
            sa_flags: flags,
            sa_restorer: restorer,
            sa_mask: mask,
        }
    }

    #[test]
    fn rt_sigaction_validates_sig_sigsetsize_and_uncatchable() {
        let mut env = TestEnv::new();
        let pid = env.add_process(1, 1, 1, Credentials::default());

        let act = caught_action(HANDLER_VA, RESTORER_VA, SA_RESTORER, SigSet::EMPTY);
        let act_bytes = act.to_le_bytes();
        env.frame
            .user_space_mut()
            .copy_to_user(1, DATA_VA, &act_bytes)
            .unwrap();

        // Invalid signal numbers.
        for bad in [0, -1, 65, 128] {
            assert_eq!(
                sys_rt_sigaction(
                    &mut env.frame,
                    &mut env.procs,
                    &mut env.signals,
                    pid,
                    bad,
                    DATA_VA,
                    0,
                    SIGSET_SIZE
                ),
                Err(Errno::EINVAL)
            );
        }

        // Invalid sigsetsize.
        for bad_sz in [0, 4, 7, 9, 16] {
            assert_eq!(
                sys_rt_sigaction(
                    &mut env.frame,
                    &mut env.procs,
                    &mut env.signals,
                    pid,
                    SIGUSR1 as i32,
                    DATA_VA,
                    0,
                    bad_sz
                ),
                Err(Errno::EINVAL)
            );
        }

        // Cannot change SIGKILL or SIGSTOP.
        for uncatchable in [SIGKILL as i32, SIGSTOP as i32] {
            assert_eq!(
                sys_rt_sigaction(
                    &mut env.frame,
                    &mut env.procs,
                    &mut env.signals,
                    pid,
                    uncatchable,
                    DATA_VA,
                    0,
                    SIGSET_SIZE
                ),
                Err(Errno::EINVAL)
            );
            // Querying SIGKILL/SIGSTOP with act_ptr == 0 succeeds and returns SIG_DFL.
            let old_va = DATA_VA + 64;
            assert_eq!(
                sys_rt_sigaction(
                    &mut env.frame,
                    &mut env.procs,
                    &mut env.signals,
                    pid,
                    uncatchable,
                    0,
                    old_va,
                    SIGSET_SIZE
                ),
                Ok(0)
            );
            let mut old_buf = [0u8; SIGACTION_SIZE];
            env.frame
                .user_space()
                .copy_from_user(1, old_va, &mut old_buf)
                .unwrap();
            assert_eq!(SigAction::from_le_bytes(old_buf), SigAction::DEFAULT);
        }

        // Install and retrieve old action for SIGUSR1.
        let old_va = DATA_VA + 128;
        assert_eq!(
            sys_rt_sigaction(
                &mut env.frame,
                &mut env.procs,
                &mut env.signals,
                pid,
                SIGUSR1 as i32,
                DATA_VA,
                old_va,
                SIGSET_SIZE
            ),
            Ok(0)
        );
        let mut old_buf = [0u8; SIGACTION_SIZE];
        env.frame
            .user_space()
            .copy_from_user(1, old_va, &mut old_buf)
            .unwrap();
        assert_eq!(SigAction::from_le_bytes(old_buf), SigAction::DEFAULT);

        // Replacing returns previous action.
        let act2 = caught_action(
            HANDLER_VA + 0x100,
            RESTORER_VA,
            SA_RESTORER | SA_SIGINFO,
            SigSet::from_signal(SIGUSR2),
        );
        env.frame
            .user_space_mut()
            .copy_to_user(1, DATA_VA, &act2.to_le_bytes())
            .unwrap();
        assert_eq!(
            sys_rt_sigaction(
                &mut env.frame,
                &mut env.procs,
                &mut env.signals,
                pid,
                SIGUSR1 as i32,
                DATA_VA,
                old_va,
                SIGSET_SIZE
            ),
            Ok(0)
        );
        env.frame
            .user_space()
            .copy_from_user(1, old_va, &mut old_buf)
            .unwrap();
        assert_eq!(SigAction::from_le_bytes(old_buf), act);

        // Unmapped oldact leaves existing disposition untouched.
        let bad_old = 0x0000_5555_0000_0000;
        let act3 = SigAction {
            sa_handler: SIG_IGN,
            ..SigAction::DEFAULT
        };
        env.frame
            .user_space_mut()
            .copy_to_user(1, DATA_VA, &act3.to_le_bytes())
            .unwrap();
        assert_eq!(
            sys_rt_sigaction(
                &mut env.frame,
                &mut env.procs,
                &mut env.signals,
                pid,
                SIGUSR1 as i32,
                DATA_VA,
                bad_old,
                SIGSET_SIZE
            ),
            Err(Errno::EFAULT)
        );
        let sighand = env.procs.process(pid).unwrap().sighand;
        assert_eq!(env.signals.action(sighand, SIGUSR1), Ok(act2));
    }

    #[test]
    fn rt_sigprocmask_ops_and_strips_uncatchable() {
        let mut env = TestEnv::new();
        let pid = env.add_process(1, 1, 1, Credentials::default());

        // Bad sigsetsize rejected.
        assert_eq!(
            rt_sigprocmask(&mut env.procs, pid, SIG_BLOCK, Some(SigSet::EMPTY), 4),
            Err(Errno::EINVAL)
        );
        // Bad how rejected when set is present.
        assert_eq!(
            rt_sigprocmask(&mut env.procs, pid, 99, Some(SigSet::EMPTY), SIGSET_SIZE),
            Err(Errno::EINVAL)
        );

        // SIG_BLOCK with SIGKILL | SIGSTOP | SIGUSR1 silently strips SIGKILL and SIGSTOP.
        let req = SigSet::from_raw(
            SigSet::sig_bit(SIGKILL).unwrap()
                | SigSet::sig_bit(SIGSTOP).unwrap()
                | SigSet::sig_bit(SIGUSR1).unwrap(),
        );
        let old = rt_sigprocmask(&mut env.procs, pid, SIG_BLOCK, Some(req), SIGSET_SIZE).unwrap();
        assert_eq!(old, SigSet::EMPTY);
        let cur = SigSet::from_raw(env.procs.sigmask(pid).unwrap());
        assert_eq!(cur, SigSet::from_signal(SIGUSR1));
        assert!(!cur.contains(SIGKILL));
        assert!(!cur.contains(SIGSTOP));

        // SIG_BLOCK adds SIGUSR2.
        let old2 = rt_sigprocmask(
            &mut env.procs,
            pid,
            SIG_BLOCK,
            Some(SigSet::from_signal(SIGUSR2)),
            SIGSET_SIZE,
        )
        .unwrap();
        assert_eq!(old2, SigSet::from_signal(SIGUSR1));
        assert_eq!(
            SigSet::from_raw(env.procs.sigmask(pid).unwrap()),
            SigSet::from_signal(SIGUSR1).union(SigSet::from_signal(SIGUSR2))
        );

        // SIG_UNBLOCK removes SIGUSR1.
        rt_sigprocmask(
            &mut env.procs,
            pid,
            SIG_UNBLOCK,
            Some(SigSet::from_signal(SIGUSR1)),
            SIGSET_SIZE,
        )
        .unwrap();
        assert_eq!(
            SigSet::from_raw(env.procs.sigmask(pid).unwrap()),
            SigSet::from_signal(SIGUSR2)
        );

        // SIG_SETMASK via user pointers strips SIGKILL/SIGSTOP and returns old mask.
        let set_va = DATA_VA;
        let old_va = DATA_VA + 16;
        let all = SigSet::from_raw(u64::MAX);
        env.frame
            .user_space_mut()
            .copy_to_user(1, set_va, &all.to_le_bytes())
            .unwrap();
        assert_eq!(
            sys_rt_sigprocmask(
                &mut env.frame,
                &mut env.procs,
                pid,
                SIG_SETMASK,
                set_va,
                old_va,
                SIGSET_SIZE
            ),
            Ok(0)
        );
        let mut old_bytes = [0u8; 8];
        env.frame
            .user_space()
            .copy_from_user(1, old_va, &mut old_bytes)
            .unwrap();
        assert_eq!(
            SigSet::from_le_bytes(old_bytes),
            SigSet::from_signal(SIGUSR2)
        );
        let final_mask = SigSet::from_raw(env.procs.sigmask(pid).unwrap());
        assert!(!final_mask.contains(SIGKILL));
        assert!(!final_mask.contains(SIGSTOP));
        assert_eq!(final_mask.bits(), !UNCATCHABLE_MASK);

        // Unmapped oldset leaves mask untouched.
        assert_eq!(
            sys_rt_sigprocmask(
                &mut env.frame,
                &mut env.procs,
                pid,
                SIG_SETMASK,
                set_va,
                0x0000_5555_0000_0000,
                SIGSET_SIZE
            ),
            Err(Errno::EFAULT)
        );
    }

    #[test]
    fn deliver_handler_and_rt_sigreturn_round_trip_preserves_regs_and_mask() {
        let mut env = TestEnv::new();
        let pid = env.add_process(1, 1, 1, Credentials::default());
        let orig_regs = env.procs.process(pid).unwrap().task.regs;
        let orig_mask = SigSet::from_signal(SIGTERM);
        env.procs.set_sigmask(pid, orig_mask.bits()).unwrap();

        let sa_mask = SigSet::from_signal(SIGUSR2);
        let act = caught_action(HANDLER_VA, RESTORER_VA, SA_RESTORER | SA_SIGINFO, sa_mask);
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            pid,
            SIGUSR1 as i32,
            Some(act),
            SIGSET_SIZE,
        )
        .unwrap();

        // Set DF before delivery to verify ABI clears it on handler entry and restores on return.
        env.procs.process_mut(pid).unwrap().task.regs.rflags |= RFLAGS_DF;
        let saved_regs = env.procs.process(pid).unwrap().task.regs;
        assert_ne!(saved_regs.rflags & RFLAGS_DF, 0);

        kill(
            &mut env.procs,
            &mut env.signals,
            pid,
            pid.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();

        let delivery = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            pid,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();

        let frame_va = match delivery {
            SignalDelivery::HandlerInvoked {
                sig,
                frame_va,
                handler,
                restorer,
            } => {
                assert_eq!(sig, SIGUSR1);
                assert_eq!(handler, HANDLER_VA);
                assert_eq!(restorer, RESTORER_VA);
                frame_va
            }
            other => panic!("unexpected delivery: {other:?}"),
        };

        // Check System V AMD64 ABI invariants on handler entry.
        assert_eq!(frame_va % 16, 8);
        assert!(frame_va + RT_SIGFRAME_SIZE as u64 <= saved_regs.rsp - RED_ZONE_SIZE);
        let entry_regs = env.procs.process(pid).unwrap().task.regs;
        assert_eq!(entry_regs.rip, HANDLER_VA);
        assert_eq!(entry_regs.rsp, frame_va);
        assert_eq!(entry_regs.rdi, SIGUSR1 as u64);
        assert_eq!(entry_regs.rsi, frame_va + RT_SIGFRAME_SIGINFO_OFFSET);
        assert_eq!(entry_regs.rdx, frame_va + RT_SIGFRAME_UCONTEXT_OFFSET);
        assert_eq!(entry_regs.rflags & RFLAGS_DF, 0);
        assert_eq!(entry_regs.fs_base, orig_regs.fs_base);
        assert_eq!(entry_regs.gs_base, orig_regs.gs_base);

        // Handler mask blocks old_mask | sa_mask | SIGUSR1.
        let handler_mask = SigSet::from_raw(env.procs.sigmask(pid).unwrap());
        assert!(handler_mask.contains(SIGTERM));
        assert!(handler_mask.contains(SIGUSR2));
        assert!(handler_mask.contains(SIGUSR1));

        // Simulate handler reading siginfo & returning into sa_restorer (popping pretcode).
        let mut frame_bytes = [0u8; RT_SIGFRAME_SIZE];
        env.frame
            .user_space()
            .copy_from_user(1, frame_va, &mut frame_bytes)
            .unwrap();
        let mut decoded = RtSigFrame::from_le_bytes(&frame_bytes);
        assert_eq!(decoded.pretcode, RESTORER_VA);
        assert_eq!(decoded.magic, RT_SIGFRAME_MAGIC);
        let si = SigInfo::from_le_bytes(&decoded.siginfo);
        assert_eq!(si.si_signo, SIGUSR1 as i32);
        assert_eq!(si.si_code, SI_USER);
        assert_eq!(si.si_pid, pid.get() as i32);

        // Inject SIGKILL/SIGSTOP bits into uc_sigmask and privileged bits into rflags to confirm
        // rt_sigreturn strips them safely while restoring normal flags.
        decoded.ucontext.uc_sigmask = decoded
            .ucontext
            .uc_sigmask
            .union(SigSet::from_signal(SIGKILL))
            .union(SigSet::from_signal(SIGSTOP));
        decoded.ucontext.uc_mcontext.rflags |= 0x3000; // attempt IOPL=3
        env.frame
            .user_space_mut()
            .copy_to_user(1, frame_va, &decoded.to_le_bytes())
            .unwrap();

        // Simulate handler `ret` popping pretcode.
        let task_regs = &mut env.procs.process_mut(pid).unwrap().task.regs;
        task_regs.rsp = frame_va + 8;
        task_regs.rip = RESTORER_VA;
        task_regs.rax = SYS_RT_SIGRETURN_TEST_VAL;

        let restored_mask = sys_rt_sigreturn(&mut env.frame, &mut env.procs, pid).unwrap();
        assert_eq!(restored_mask, orig_mask);
        assert!(!restored_mask.contains(SIGKILL));
        assert!(!restored_mask.contains(SIGSTOP));

        let after_regs = env.procs.process(pid).unwrap().task.regs;
        assert_eq!(after_regs.rax, saved_regs.rax);
        assert_eq!(after_regs.rbx, saved_regs.rbx);
        assert_eq!(after_regs.rcx, saved_regs.rcx);
        assert_eq!(after_regs.rdx, saved_regs.rdx);
        assert_eq!(after_regs.rsi, saved_regs.rsi);
        assert_eq!(after_regs.rdi, saved_regs.rdi);
        assert_eq!(after_regs.rbp, saved_regs.rbp);
        assert_eq!(after_regs.rsp, saved_regs.rsp);
        assert_eq!(after_regs.r8, saved_regs.r8);
        assert_eq!(after_regs.r15, saved_regs.r15);
        assert_eq!(after_regs.rip, saved_regs.rip);
        assert_eq!(after_regs.rflags, saved_regs.rflags);
        assert_eq!(after_regs.rflags & 0x3000, 0);
        assert_eq!(after_regs.fs_base, orig_regs.fs_base);
        assert_eq!(after_regs.gs_base, orig_regs.gs_base);
    }

    const SYS_RT_SIGRETURN_TEST_VAL: u64 = 15;

    #[test]
    fn sa_nodefer_and_sa_resethand_semantics() {
        let mut env = TestEnv::new();
        let pid = env.add_process(1, 1, 1, Credentials::default());
        let sighand = env.procs.process(pid).unwrap().sighand;

        let act = caught_action(
            HANDLER_VA,
            RESTORER_VA,
            SA_RESTORER | SA_NODEFER | SA_RESETHAND,
            SigSet::from_signal(SIGUSR2),
        );
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            pid,
            SIGUSR1 as i32,
            Some(act),
            SIGSET_SIZE,
        )
        .unwrap();
        kill(
            &mut env.procs,
            &mut env.signals,
            pid,
            pid.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();

        let res = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            pid,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert!(matches!(
            res,
            SignalDelivery::HandlerInvoked { sig: SIGUSR1, .. }
        ));

        // SA_NODEFER leaves SIGUSR1 unblocked while still applying sa_mask (SIGUSR2).
        let mask = SigSet::from_raw(env.procs.sigmask(pid).unwrap());
        assert!(!mask.contains(SIGUSR1));
        assert!(mask.contains(SIGUSR2));

        // SA_RESETHAND resets handler to SIG_DFL.
        assert_eq!(env.signals.action(sighand, SIGUSR1), Ok(SigAction::DEFAULT));
    }

    #[test]
    fn missing_restorer_and_bad_sigreturn_frame_fault_cleanly() {
        let mut env = TestEnv::new();
        let pid = env.add_process(1, 1, 1, Credentials::default());

        // Missing SA_RESTORER faults delivery with SIGSEGV.
        let bad_act = caught_action(HANDLER_VA, RESTORER_VA, 0, SigSet::EMPTY);
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            pid,
            SIGUSR1 as i32,
            Some(bad_act),
            SIGSET_SIZE,
        )
        .unwrap();
        kill(
            &mut env.procs,
            &mut env.signals,
            pid,
            pid.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();
        let res = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            pid,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        match res {
            SignalDelivery::Faulted {
                sig,
                reason,
                exit_outcome,
            } => {
                assert_eq!(sig, SIGUSR1);
                assert_eq!(reason, SignalFaultReason::MissingRestorer);
                assert!(exit_outcome.is_some());
            }
            other => panic!("expected fault, got {other:?}"),
        }

        // Bad rt_sigreturn frame leaves registers and mask completely intact.
        let mut env2 = TestEnv::new();
        let pid2 = env2.add_process(1, 1, 1, Credentials::default());
        env2.procs
            .set_sigmask(pid2, SigSet::from_signal(SIGTERM).bits())
            .unwrap();
        let before_regs = env2.procs.process(pid2).unwrap().task.regs;
        let before_mask = env2.procs.sigmask(pid2).unwrap();

        // Corrupt stack contents (wrong magic) at RSP - 8.
        let frame_va = before_regs.rsp - 8;
        let mut garbage = [0xAAu8; RT_SIGFRAME_SIZE];
        garbage[0] = 0;
        // Pick an aligned bad frame VA within the mapped stack page.
        let aligned_bad = STACK_TOP - 0x208;
        env2.procs.process_mut(pid2).unwrap().task.regs.rsp = aligned_bad + 8;
        let saved_bad_regs = env2.procs.process(pid2).unwrap().task.regs;
        env2.frame
            .user_space_mut()
            .copy_to_user(1, aligned_bad, &garbage)
            .unwrap();
        assert_eq!(
            sys_rt_sigreturn(&mut env2.frame, &mut env2.procs, pid2),
            Err(SigreturnError::BadFrame(
                SignalFaultReason::InvalidFrameMagic
            ))
        );
        assert_eq!(env2.procs.process(pid2).unwrap().task.regs, saved_bad_regs);
        assert_eq!(env2.procs.sigmask(pid2).unwrap(), before_mask);

        // Non-canonical restored RIP is rejected without mutating state.
        let bad_ctx = RtSigFrame::new(
            RESTORER_VA,
            SigInfo::default(),
            &UserRegs {
                rip: USER_VA_LIMIT + 0x1000,
                rsp: before_regs.rsp,
                ..UserRegs::default()
            },
            SigSet::EMPTY,
        );
        env2.frame
            .user_space_mut()
            .copy_to_user(1, aligned_bad, &bad_ctx.to_le_bytes())
            .unwrap();
        assert_eq!(
            sys_rt_sigreturn(&mut env2.frame, &mut env2.procs, pid2),
            Err(SigreturnError::BadFrame(
                SignalFaultReason::InvalidRestoredContext
            ))
        );
        assert_eq!(env2.procs.process(pid2).unwrap().task.regs, saved_bad_regs);
        assert_eq!(env2.procs.sigmask(pid2).unwrap(), before_mask);

        // Unaligned RSP is rejected before reading memory.
        let _ = frame_va;
        env2.procs.process_mut(pid2).unwrap().task.regs.rsp = aligned_bad + 7;
        assert_eq!(
            sys_rt_sigreturn(&mut env2.frame, &mut env2.procs, pid2),
            Err(SigreturnError::BadFrame(
                SignalFaultReason::StackOverflowOrUnaligned
            ))
        );

        // `sys_rt_sigreturn_or_kill` terminates the task with SIGSEGV on bad frame.
        let killed = sys_rt_sigreturn_or_kill(
            &mut env2.frame,
            &mut env2.procs,
            pid2,
            &mut env2.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert!(killed.is_some());
    }

    #[test]
    fn kill_targeting_modes_liveness_and_esrch() {
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let init = env.add_process(1, 1, 1, root);
        let p2 = env.add_process(2, 1, 2, root);
        let p4 = env.add_process(4, 1, 4, root);
        let child_pg2 = env
            .procs
            .fork_process(env.frame.user_space_mut(), &mut env.alloc, p2)
            .unwrap();
        let child_pg4 = env
            .procs
            .fork_process(env.frame.user_space_mut(), &mut env.alloc, p4)
            .unwrap();

        // Missing pid -> ESRCH.
        assert_eq!(
            kill(&mut env.procs, &mut env.signals, p2, 999, 0),
            Err(Errno::ESRCH)
        );
        // i32::MIN -> ESRCH without overflow panic.
        assert_eq!(
            kill(&mut env.procs, &mut env.signals, p2, i32::MIN, 0),
            Err(Errno::ESRCH)
        );
        // Invalid sig -> EINVAL.
        assert_eq!(
            kill(&mut env.procs, &mut env.signals, p2, p2.get() as i32, 65),
            Err(Errno::EINVAL)
        );

        // sig == 0 liveness check queues nothing.
        assert_eq!(
            kill(&mut env.procs, &mut env.signals, p2, p4.get() as i32, 0),
            Ok(0)
        );
        assert!(!env.signals.pending_mask(p4, p4).contains(SIGUSR1));

        // pid == 0 targets caller's process group (p2 and child_pg2, NOT init/p4/child_pg4).
        assert_eq!(
            kill(&mut env.procs, &mut env.signals, p2, 0, SIGUSR1 as i32),
            Ok(0)
        );
        assert!(env.signals.pending_mask(p2, p2).contains(SIGUSR1));
        assert!(env
            .signals
            .pending_mask(child_pg2, child_pg2)
            .contains(SIGUSR1));
        assert!(!env.signals.pending_mask(init, init).contains(SIGUSR1));
        assert!(!env.signals.pending_mask(p4, p4).contains(SIGUSR1));
        assert!(!env
            .signals
            .pending_mask(child_pg4, child_pg4)
            .contains(SIGUSR1));

        // pid == -1 broadcasts to all except init (1) and caller (p2).
        assert_eq!(
            kill(&mut env.procs, &mut env.signals, p2, -1, SIGUSR2 as i32),
            Ok(0)
        );
        assert!(!env.signals.pending_mask(init, init).contains(SIGUSR2));
        assert!(!env.signals.pending_mask(p2, p2).contains(SIGUSR2));
        assert!(env
            .signals
            .pending_mask(child_pg2, child_pg2)
            .contains(SIGUSR2));
        assert!(env.signals.pending_mask(p4, p4).contains(SIGUSR2));
        assert!(env
            .signals
            .pending_mask(child_pg4, child_pg4)
            .contains(SIGUSR2));

        // pid < -1 targets specific process group |pid| = 4 (p4 and child_pg4 only).
        assert_eq!(
            kill(
                &mut env.procs,
                &mut env.signals,
                p2,
                -(p4.get() as i32),
                SIGALRM as i32
            ),
            Ok(0)
        );
        assert!(env.signals.pending_mask(p4, p4).contains(SIGALRM));
        assert!(env
            .signals
            .pending_mask(child_pg4, child_pg4)
            .contains(SIGALRM));
        assert!(!env.signals.pending_mask(p2, p2).contains(SIGALRM));
        assert!(!env
            .signals
            .pending_mask(child_pg2, child_pg2)
            .contains(SIGALRM));
    }

    #[test]
    fn tgkill_validates_tgid_membership_and_liveness() {
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let p1 = env.add_process(1, 1, 1, root);
        let p2 = env.add_process(2, 1, 2, root);

        // Spawn a thread in p1's thread group.
        let mut args = crate::process::CloneArgs::fork();
        args.flags = crate::process::CLONE_VM
            | crate::process::CLONE_THREAD
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND;
        args.exit_signal = 0;
        let t1 = env
            .procs
            .clone3(env.frame.user_space_mut(), &mut env.alloc, p1, &args)
            .unwrap();

        // Invalid parameters -> EINVAL.
        assert_eq!(
            tgkill(
                &mut env.procs,
                &mut env.signals,
                p1,
                0,
                t1.get() as i32,
                SIGUSR1 as i32
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            tgkill(
                &mut env.procs,
                &mut env.signals,
                p1,
                p1.get() as i32,
                0,
                SIGUSR1 as i32
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            tgkill(
                &mut env.procs,
                &mut env.signals,
                p1,
                p1.get() as i32,
                t1.get() as i32,
                65
            ),
            Err(Errno::EINVAL)
        );

        // tgid mismatch (t1 belongs to p1, not p2) -> ESRCH.
        assert_eq!(
            tgkill(
                &mut env.procs,
                &mut env.signals,
                p1,
                p2.get() as i32,
                t1.get() as i32,
                SIGUSR1 as i32
            ),
            Err(Errno::ESRCH)
        );
        // sig == 0 liveness check succeeds without queueing.
        assert_eq!(
            tgkill(
                &mut env.procs,
                &mut env.signals,
                p1,
                p1.get() as i32,
                t1.get() as i32,
                0
            ),
            Ok(0)
        );
        assert!(!env.signals.pending_mask(t1, p1).contains(SIGUSR1));

        // Real tgkill delivers only to thread t1, not leader p1.
        assert_eq!(
            tgkill(
                &mut env.procs,
                &mut env.signals,
                p2,
                p1.get() as i32,
                t1.get() as i32,
                SIGUSR1 as i32
            ),
            Ok(0)
        );
        assert!(env.signals.pending_mask(t1, p1).contains(SIGUSR1));
        assert!(!env.signals.pending_mask(p1, p1).contains(SIGUSR1));
    }

    #[test]
    fn rt_signals_fifo_ordering_priority_and_bounded_cap() {
        let mut q = PendingSignals::new(3);
        let pid = TaskId::new(42).unwrap();

        // Standard signals coalesce.
        assert_eq!(
            q.enqueue(SIGUSR1, SigInfo::for_kill(SIGUSR1, pid, 0)),
            Ok(true)
        );
        assert_eq!(
            q.enqueue(SIGUSR1, SigInfo::for_kill(SIGUSR1, pid, 0)),
            Ok(false)
        );

        // RT signals preserve FIFO per signal and hit bounded cap at 3.
        assert_eq!(
            q.enqueue(SIGRTMIN + 1, SigInfo::for_rt(SIGRTMIN + 1, pid, 0, 100)),
            Ok(true)
        );
        assert_eq!(
            q.enqueue(SIGRTMIN, SigInfo::for_rt(SIGRTMIN, pid, 0, 1)),
            Ok(true)
        );
        assert_eq!(
            q.enqueue(SIGRTMIN, SigInfo::for_rt(SIGRTMIN, pid, 0, 2)),
            Ok(true)
        );
        assert_eq!(
            q.enqueue(SIGRTMIN, SigInfo::for_rt(SIGRTMIN, pid, 0, 3)),
            Err(Errno::EAGAIN)
        );
        assert_eq!(q.rt_queued_len(), 3);

        // Even if SIGKILL is in blocked mask, it is never masked and is delivered first.
        let blocked = SigSet::from_raw(u64::MAX);
        q.enqueue(SIGKILL, SigInfo::for_kill(SIGKILL, pid, 0))
            .unwrap();
        assert_eq!(q.dequeue_next(blocked).unwrap().sig, SIGKILL);

        // Standard signal precedes RT signals.
        let d1 = q.dequeue_next(SigSet::EMPTY).unwrap();
        assert_eq!(d1.sig, SIGUSR1);

        // Lower-numbered RT signal delivered first in FIFO order.
        let d2 = q.dequeue_next(SigSet::EMPTY).unwrap();
        assert_eq!((d2.sig, d2.info.si_value), (SIGRTMIN, 1));
        assert!(q.pending_mask().contains(SIGRTMIN)); // second instance still queued
        let d3 = q.dequeue_next(SigSet::EMPTY).unwrap();
        assert_eq!((d3.sig, d3.info.si_value), (SIGRTMIN, 2));
        assert!(!q.pending_mask().contains(SIGRTMIN));
        let d4 = q.dequeue_next(SigSet::EMPTY).unwrap();
        assert_eq!((d4.sig, d4.info.si_value), (SIGRTMIN + 1, 100));
        assert!(q.is_empty());
    }

    #[test]
    fn stop_continue_and_sa_nocldstop_behavior() {
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let parent = env.add_process(1, 1, 1, root);
        let child = env.add_process(2, 1, 2, root);

        // Install a caught SIGCHLD handler on parent so stop notifications are queued (not ignored).
        let chld_catch = caught_action(HANDLER_VA, RESTORER_VA, SA_RESTORER, SigSet::EMPTY);
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            parent,
            SIGCHLD as i32,
            Some(chld_catch),
            SIGSET_SIZE,
        )
        .unwrap();

        // SIGSTOP stops child even if blocked, notifying parent with SIGCHLD.
        env.procs.set_sigmask(child, u64::MAX).unwrap();
        kill(
            &mut env.procs,
            &mut env.signals,
            parent,
            child.get() as i32,
            SIGSTOP as i32,
        )
        .unwrap();
        let stopped = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            child,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert_eq!(
            stopped,
            SignalDelivery::Stopped {
                sig: SIGSTOP,
                parent_notify: Some((parent, SIGCHLD)),
            }
        );
        assert!(env.signals.is_group_stopped(child));
        assert_eq!(env.procs.task(child).unwrap().state, TaskState::Blocked);
        assert!(env.signals.pending_mask(parent, parent).contains(SIGCHLD));

        // SIGCONT resumes child; with SA_NOCLDSTOP parent is NOT notified.
        let chld_act = caught_action(
            HANDLER_VA,
            RESTORER_VA,
            SA_RESTORER | SA_NOCLDSTOP,
            SigSet::EMPTY,
        );
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            parent,
            SIGCHLD as i32,
            Some(chld_act),
            SIGSET_SIZE,
        )
        .unwrap();
        kill(
            &mut env.procs,
            &mut env.signals,
            parent,
            child.get() as i32,
            SIGCONT as i32,
        )
        .unwrap();
        assert!(!env.signals.is_group_stopped(child));
        assert_eq!(env.procs.task(child).unwrap().state, TaskState::Runnable);

        // Stopping again with SA_NOCLDSTOP suppresses parent notification.
        kill(
            &mut env.procs,
            &mut env.signals,
            parent,
            child.get() as i32,
            SIGSTOP as i32,
        )
        .unwrap();
        let stopped2 = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            child,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert_eq!(
            stopped2,
            SignalDelivery::Stopped {
                sig: SIGSTOP,
                parent_notify: None,
            }
        );
    }

    #[test]
    fn sigkill_preempts_blocked_and_standard_signals_and_terminates_group() {
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let p1 = env.add_process(1, 1, 1, root);
        env.procs.set_sigmask(p1, u64::MAX).unwrap();

        kill(
            &mut env.procs,
            &mut env.signals,
            p1,
            p1.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();
        kill(
            &mut env.procs,
            &mut env.signals,
            p1,
            p1.get() as i32,
            SIGKILL as i32,
        )
        .unwrap();

        let res = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            p1,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        match res {
            SignalDelivery::Terminated {
                sig,
                core_dump,
                exit_outcome,
            } => {
                assert_eq!(sig, SIGKILL);
                assert!(!core_dump);
                assert!(exit_outcome.group_became_zombie);
                assert_eq!(exit_outcome.terminated_tids, alloc::vec![p1]);
            }
            other => panic!("expected termination by SIGKILL, got {other:?}"),
        }
    }

    #[test]
    fn sighand_sharing_fork_isolation_auto_reap_and_eperm() {
        let mut env = TestEnv::new();
        let uid1 = Credentials {
            uid: 1000,
            gid: 1000,
            euid: 1000,
            egid: 1000,
        };
        let uid2 = Credentials {
            uid: 2000,
            gid: 2000,
            euid: 2000,
            egid: 2000,
        };
        let p1 = env.add_process(1, 1, 1, uid1);
        let p2 = env.add_process(2, 1, 2, uid2);

        // Non-root UID mismatch -> EPERM on kill and tgkill.
        assert_eq!(
            kill(
                &mut env.procs,
                &mut env.signals,
                p1,
                p2.get() as i32,
                SIGUSR1 as i32
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            tgkill(
                &mut env.procs,
                &mut env.signals,
                p1,
                p2.get() as i32,
                p2.get() as i32,
                SIGUSR1 as i32
            ),
            Err(Errno::EPERM)
        );

        // CLONE_SIGHAND thread shares dispositions with p1.
        let mut t_args = crate::process::CloneArgs::fork();
        t_args.flags = crate::process::CLONE_VM
            | crate::process::CLONE_THREAD
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND;
        t_args.exit_signal = 0;
        let t1 = env
            .procs
            .clone3(env.frame.user_space_mut(), &mut env.alloc, p1, &t_args)
            .unwrap();
        let p1_sh = env.procs.process(p1).unwrap().sighand;
        assert_eq!(env.procs.process(t1).unwrap().sighand, p1_sh);

        let usr1_act = caught_action(HANDLER_VA, RESTORER_VA, SA_RESTORER, SigSet::EMPTY);
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            t1,
            SIGUSR1 as i32,
            Some(usr1_act),
            SIGSET_SIZE,
        )
        .unwrap();
        assert_eq!(env.signals.action(p1_sh, SIGUSR1), Ok(usr1_act));

        // Fork without CLONE_SIGHAND inherits a private copy.
        let child = env
            .procs
            .fork_process(env.frame.user_space_mut(), &mut env.alloc, p1)
            .unwrap();
        let child_sh = env.procs.process(child).unwrap().sighand;
        assert_ne!(child_sh, p1_sh);
        env.signals.fork_sighand(p1_sh, child_sh);
        assert_eq!(env.signals.action(child_sh, SIGUSR1), Ok(usr1_act));

        let ign_act = SigAction {
            sa_handler: SIG_IGN,
            ..SigAction::DEFAULT
        };
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            child,
            SIGUSR1 as i32,
            Some(ign_act),
            SIGSET_SIZE,
        )
        .unwrap();
        assert_eq!(env.signals.action(child_sh, SIGUSR1), Ok(ign_act));
        assert_eq!(env.signals.action(p1_sh, SIGUSR1), Ok(usr1_act));

        // SA_NOCLDWAIT and SIG_IGN trigger auto-reap helper.
        assert!(!should_auto_reap_child(&env.signals, p1_sh));
        let nocldwait = SigAction {
            sa_handler: SIG_DFL,
            sa_flags: SA_NOCLDWAIT,
            sa_restorer: 0,
            sa_mask: SigSet::EMPTY,
        };
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            p1,
            SIGCHLD as i32,
            Some(nocldwait),
            SIGSET_SIZE,
        )
        .unwrap();
        assert!(should_auto_reap_child(&env.signals, p1_sh));
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            child,
            SIGCHLD as i32,
            Some(ign_act),
            SIGSET_SIZE,
        )
        .unwrap();
        assert!(should_auto_reap_child(&env.signals, child_sh));
    }

    #[test]
    fn consuming_group_signal_clears_sibling_cached_masks() {
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let p1 = env.add_process(1, 1, 1, root);

        let mut t_args = crate::process::CloneArgs::fork();
        t_args.flags = crate::process::CLONE_VM
            | crate::process::CLONE_THREAD
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND;
        t_args.exit_signal = 0;
        let t1 = env
            .procs
            .clone3(env.frame.user_space_mut(), &mut env.alloc, p1, &t_args)
            .unwrap();

        let act = caught_action(HANDLER_VA, RESTORER_VA, SA_RESTORER, SigSet::EMPTY);
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            p1,
            SIGUSR1 as i32,
            Some(act),
            SIGSET_SIZE,
        )
        .unwrap();

        // Queue a process-directed signal and confirm both siblings see it cached.
        kill(
            &mut env.procs,
            &mut env.signals,
            p1,
            p1.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();
        let usr1_bit = SigSet::from_signal(SIGUSR1).bits();
        assert_eq!(env.procs.pending_signals(p1), Ok(usr1_bit));
        assert_eq!(env.procs.pending_signals(t1), Ok(usr1_bit));

        // Consume the group signal on sibling t1.
        let delivered = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            t1,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert!(matches!(
            delivered,
            SignalDelivery::HandlerInvoked { sig: SIGUSR1, .. }
        ));

        // Both siblings' cached masks must match SignalTable (zero stale phantom bits).
        assert_eq!(env.signals.pending_mask(t1, p1), SigSet::EMPTY);
        assert_eq!(env.signals.pending_mask(p1, p1), SigSet::EMPTY);
        assert_eq!(
            env.procs.pending_signals(t1),
            Ok(env.signals.pending_mask(t1, p1).bits())
        );
        assert_eq!(
            env.procs.pending_signals(p1),
            Ok(env.signals.pending_mask(p1, p1).bits())
        );

        // Also ensure consuming a group signal does not disturb a distinct thread-directed signal on p1.
        // Unblock SIGUSR1 on t1 (masked during the first handler invocation since SA_NODEFER is unset).
        rt_sigprocmask(
            &mut env.procs,
            t1,
            SIG_UNBLOCK,
            Some(SigSet::from_signal(SIGUSR1)),
            SIGSET_SIZE,
        )
        .unwrap();
        tgkill(
            &mut env.procs,
            &mut env.signals,
            t1,
            p1.get() as i32,
            p1.get() as i32,
            SIGUSR2 as i32,
        )
        .unwrap();
        kill(
            &mut env.procs,
            &mut env.signals,
            p1,
            p1.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();
        let delivered2 = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            t1,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert!(matches!(
            delivered2,
            SignalDelivery::HandlerInvoked { sig: SIGUSR1, .. }
        ));
        assert_eq!(
            env.procs.pending_signals(t1),
            Ok(env.signals.pending_mask(t1, p1).bits())
        );
        assert_eq!(
            env.procs.pending_signals(p1),
            Ok(env.signals.pending_mask(p1, p1).bits())
        );
        assert_eq!(
            env.procs.pending_signals(p1),
            Ok(SigSet::from_signal(SIGUSR2).bits())
        );
    }
}
