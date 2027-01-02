//! Linux x86-64 signals: `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `kill`, `tkill`,
//! `tgkill`, and user-stack signal frame delivery (design §5).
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

use frame_api::{VerifiedFrame, VmSpaceOps};
use hv_abi::{UserRegs, PAGE_SIZE, USER_VA_LIMIT};

use crate::errno::Errno;
use crate::frame_alloc::FrameAllocator;
use crate::process::{
    init_pid, write_user_bytes_with_cow, Credentials, ExitOutcome, JobEvent, OfdRefHook,
    ProcessTable, SighandId, MAX_SIGNAL, SIGCHLD, SIGKILL, SIGSEGV, SIGTERM,
};
use crate::task::{TaskId, TaskState};
use crate::user_copy::{copy_from_user_chunked, validate_user_range};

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

/// Offset of `ucontext` within [`RtSigFrame`] (matches Linux x86-64 `struct rt_sigframe`).
pub const RT_SIGFRAME_UCONTEXT_OFFSET: u64 = 8;
/// Offset of `siginfo` within [`RtSigFrame`] (immediately after `ucontext`, 16-byte aligned).
pub const RT_SIGFRAME_SIGINFO_OFFSET: u64 = 8 + UCONTEXT_SIZE as u64;

/// `stack_t.ss_flags` value indicating no alternate signal stack is configured (`SS_DISABLE`).
pub const SS_DISABLE: i32 = 2;

/// Default x86-64 64-bit user code segment selector stored in `sigcontext.cs`.
pub const USER_CS: u16 = 0x33;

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
/// `si_code` of a signal from a `timer_create` timer.
pub const SI_TIMER: i32 = -2;
pub const SI_TKILL: i32 = -6;
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const CLD_DUMPED: i32 = 3;
pub const CLD_STOPPED: i32 = 5;
pub const CLD_CONTINUED: i32 = 6;

/// User-modifiable x86-64 `RFLAGS` bits preserved across `rt_sigreturn`:
/// `CF`, `PF`, `AF`, `ZF`, `SF`, `DF`, `OF`, `ID` (`AC`, bit 18, is cleared per design §3.3).
const USER_RFLAGS_MASK: u64 = 0x0020_0CD5;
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
    assert!(core::mem::offset_of!(RtSigFrame, ucontext) == RT_SIGFRAME_UCONTEXT_OFFSET as usize);
const _: () =
    assert!(core::mem::offset_of!(RtSigFrame, siginfo) == RT_SIGFRAME_SIGINFO_OFFSET as usize);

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
    /// Child exit code or signal (`_sifields._sigchld._status`).
    pub si_status: i32,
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
            si_status: 0,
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
            si_status: 0,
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
            si_status: 0,
            si_addr: 0,
        }
    }

    /// Builds a `SigInfo` for an expired `timer_create` timer. `_timer._tid` and
    /// `_timer._overrun` have the places of `si_pid` and `si_uid`.
    pub const fn for_timer(sig: u32, timer_id: i32, overrun: i32, si_value: u64) -> Self {
        Self {
            si_signo: sig as i32,
            si_errno: 0,
            si_code: SI_TIMER,
            si_pid: timer_id,
            si_uid: overrun as u32,
            si_value,
            si_status: 0,
            si_addr: 0,
        }
    }

    /// Builds a `SigInfo` for a signal that the kernel sends for no process, such as the
    /// `SIGALRM` of `alarm`.
    pub const fn for_kernel(sig: u32) -> Self {
        Self {
            si_signo: sig as i32,
            si_errno: 0,
            si_code: SI_KERNEL,
            si_pid: 0,
            si_uid: 0,
            si_value: 0,
            si_status: 0,
            si_addr: 0,
        }
    }

    /// Builds a `SigInfo` for a kernel-originated `SIGCHLD` notification.
    pub const fn for_child(
        child_pid: TaskId,
        child_uid: u32,
        si_code: i32,
        si_status: i32,
    ) -> Self {
        Self {
            si_signo: SIGCHLD as i32,
            si_errno: 0,
            si_code,
            si_pid: child_pid.get() as i32,
            si_uid: child_uid,
            si_value: 0,
            si_status,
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
            si_status: 0,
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
        } else if self.si_signo as u32 == SIGCHLD && self.si_code > 0 {
            buf[16..20].copy_from_slice(&self.si_pid.to_le_bytes());
            buf[20..24].copy_from_slice(&self.si_uid.to_le_bytes());
            buf[24..28].copy_from_slice(&self.si_status.to_le_bytes());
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
                si_status: 0,
                si_addr: u64::from_le_bytes(read_u64_array(buf, 16)),
            }
        } else if si_signo as u32 == SIGCHLD && si_code > 0 {
            Self {
                si_signo,
                si_errno,
                si_code,
                si_pid: i32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
                si_uid: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
                si_value: 0,
                si_status: i32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
                si_addr: 0,
            }
        } else {
            Self {
                si_signo,
                si_errno,
                si_code,
                si_pid: i32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
                si_uid: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
                si_value: u64::from_le_bytes(read_u64_array(buf, 24)),
                si_status: 0,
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
            cs: USER_CS,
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
/// Layout matches Linux x86-64 `struct rt_sigframe` (`pretcode`, `ucontext`, `siginfo`, plus tail
/// integrity magic):
/// - `frame_va % 16 == 8` (System V AMD64 ABI entry alignment for `RSP`).
/// - `frame_va + 8` (`ucontext`) and `frame_va + 312` (`siginfo`) are 16-byte aligned.
/// - Handler `ret` pops `pretcode`, leaving `RSP == frame_va + 8` (pointing directly at
///   `ucontext`, matching `glibc`/`libgcc`/Go/Rust unwind metadata) for `rt_sigreturn`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtSigFrame {
    /// Return address pushed for the handler (`sa_restorer` executing `rt_sigreturn`).
    pub pretcode: u64,
    /// Saved machine context and previous blocked signal mask (offset 8).
    pub ucontext: UContext,
    /// Raw 128-byte x86-64 `siginfo_t` (offset 312).
    pub siginfo: [u8; SIGINFO_SIZE],
    /// Integrity marker ([`RT_SIGFRAME_MAGIC`], offset 440).
    pub magic: u64,
}

impl RtSigFrame {
    /// Builds a signal frame capturing `regs`, `old_mask`, `info`, and `restorer`.
    pub fn new(restorer: u64, info: SigInfo, regs: &UserRegs, old_mask: SigSet) -> Self {
        Self {
            pretcode: restorer,
            ucontext: UContext {
                uc_flags: 0,
                uc_link: 0,
                uc_stack: SigStack {
                    ss_sp: 0,
                    ss_flags: SS_DISABLE,
                    _pad: 0,
                    ss_size: 0,
                },
                uc_mcontext: SigContext::from_user_regs(regs, old_mask.bits()),
                uc_sigmask: old_mask,
            },
            siginfo: info.to_le_bytes(),
            magic: RT_SIGFRAME_MAGIC,
        }
    }

    /// Encodes `self` into 448 little-endian bytes.
    pub fn to_le_bytes(&self) -> [u8; RT_SIGFRAME_SIZE] {
        let mut buf = [0u8; RT_SIGFRAME_SIZE];
        buf[0..8].copy_from_slice(&self.pretcode.to_le_bytes());
        self.ucontext.write_le(&mut buf[8..312]);
        buf[312..440].copy_from_slice(&self.siginfo);
        buf[440..448].copy_from_slice(&self.magic.to_le_bytes());
        buf
    }

    /// Decodes an [`RtSigFrame`] from 448 little-endian bytes.
    pub fn from_le_bytes(buf: &[u8; RT_SIGFRAME_SIZE]) -> Self {
        let mut siginfo = [0u8; SIGINFO_SIZE];
        siginfo.copy_from_slice(&buf[312..440]);
        Self {
            pretcode: u64::from_le_bytes(read_u64_array(buf, 0)),
            ucontext: UContext::read_le(&buf[8..312]),
            siginfo,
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

/// Gives back memory that `queue` needed when it was longer.
fn shrink(queue: &mut VecDeque<QueuedSignal>) {
    if queue.capacity() > 4 * queue.len().max(4) {
        queue.shrink_to(2 * queue.len());
    }
}

/// Per-task or per-thread-group pending signal state.
///
/// - Standard signals (`1..=31`) coalesce in a bitmask (storing the first `SigInfo`).
/// - Real-time signals (`32..=64`) are stored FIFO in a bounded queue capped at `max_rt_queued`
///   (default [`MAX_RT_SIGNALS_PER_TASK`]), returning [`Errno::EAGAIN`] when full.
/// - Signals of `timer_create` timers (`SI_TIMER`) are never merged or refused, as on Linux. Each
///   timer has at most one, see [`ProcessTimers`](crate::process_timers::ProcessTimers).
#[derive(Clone, Debug)]
pub struct PendingSignals {
    std_mask: u64,
    std_info: Box<[Option<SigInfo>; 31]>,
    /// Signals of timers that came while the same standard signal was pending, oldest first.
    std_timer_queue: VecDeque<QueuedSignal>,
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
            std_timer_queue: VecDeque::new(),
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
    /// [`Errno::EAGAIN`] when full. There is always room for the signal of a timer.
    pub fn enqueue(&mut self, sig: u32, info: SigInfo) -> Result<bool, Errno> {
        if !is_valid_signal(sig) {
            return Err(Errno::EINVAL);
        }
        let bit = 1u64 << (sig - 1);
        let from_timer = info.si_code == SI_TIMER;
        if is_rt_signal(sig) {
            if self.rt_queue.len() >= self.max_rt_queued && !from_timer {
                return Err(Errno::EAGAIN);
            }
            self.rt_queue.push_back(QueuedSignal { sig, info });
            self.rt_mask |= bit;
            Ok(true)
        } else if (self.std_mask & bit) != 0 && from_timer {
            self.std_timer_queue.push_back(QueuedSignal { sig, info });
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

    /// Returns the pending `sig` that timer `timer_id` sent.
    fn timer_signal_mut(&mut self, sig: u32, timer_id: i32) -> Option<&mut SigInfo> {
        let from_timer = |info: &SigInfo| info.si_code == SI_TIMER && info.si_pid == timer_id;
        let slot = self.std_info.get_mut((sig as usize).wrapping_sub(1));
        if let Some(info) = slot
            .and_then(Option::as_mut)
            .filter(|info| from_timer(info))
        {
            return Some(info);
        }
        self.rt_queue
            .iter_mut()
            .chain(self.std_timer_queue.iter_mut())
            .find(|item| item.sig == sig && from_timer(&item.info))
            .map(|item| &mut item.info)
    }

    /// Removes the pending signals that `timer_create` timers sent, or only those of `timer_id`.
    fn clear_timer_signals(&mut self, timer_id: Option<i32>) {
        let from_timer = |info: &SigInfo| {
            info.si_code == SI_TIMER && timer_id.is_none_or(|timer_id| info.si_pid == timer_id)
        };
        self.std_timer_queue.retain(|item| !from_timer(&item.info));
        for sig in 1..SIGRTMIN {
            if self.std_info[(sig - 1) as usize].is_some_and(|info| from_timer(&info)) {
                self.take_signal(sig);
            }
        }
        self.rt_queue.retain(|item| !from_timer(&item.info));
        self.rt_mask = self
            .rt_queue
            .iter()
            .fold(0, |mask, item| mask | (1u64 << (item.sig - 1)));
        shrink(&mut self.std_timer_queue);
        shrink(&mut self.rt_queue);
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
            shrink(&mut self.rt_queue);
        } else {
            self.std_mask &= !bit;
            self.std_info[(sig - 1) as usize] = None;
            self.std_timer_queue.retain(|item| item.sig != sig);
            shrink(&mut self.std_timer_queue);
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
            self.std_timer_queue
                .retain(|item| (std_clear & (1u64 << (item.sig - 1))) == 0);
            shrink(&mut self.std_timer_queue);
        }
        let rt_clear = bits & !STD_SIGNALS_MASK;
        if rt_clear != 0 {
            self.rt_queue
                .retain(|item| (rt_clear & (1u64 << (item.sig - 1))) == 0);
            self.rt_mask &= !rt_clear;
            shrink(&mut self.rt_queue);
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
            shrink(&mut self.rt_queue);
            if !self.rt_queue.iter().any(|q| q.sig == sig) {
                self.rt_mask &= !bit;
            }
            Some(item)
        } else {
            if (self.std_mask & bit) == 0 {
                return None;
            }
            let next = self.std_timer_queue.iter().position(|item| item.sig == sig);
            let next = next.and_then(|pos| self.std_timer_queue.remove(pos));
            shrink(&mut self.std_timer_queue);
            if next.is_none() {
                self.std_mask &= !bit;
            }
            let slot = &mut self.std_info[(sig - 1) as usize];
            let info = core::mem::replace(slot, next.map(|item| item.info));
            let info = info.unwrap_or_else(|| SigInfo {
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
    /// Rejects `SIGKILL` and `SIGSTOP` with [`Errno::EINVAL`]. Strips `SIGKILL`/`SIGSTOP` from
    /// `sa_mask` and truncates unknown `sa_flags` bits.
    pub fn set(&mut self, sig: u32, mut action: SigAction) -> Result<SigAction, Errno> {
        if !is_valid_signal(sig) || is_uncatchable_signal(sig) {
            return Err(Errno::EINVAL);
        }
        action.sa_mask = action.sa_mask.with_blockable();
        action.sa_flags &= SigFlags::KNOWN_MASK;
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
/// - Job-control stopped thread groups mapped to the exact TIDs paused by stop signals (so
///   `SIGCONT` never wakes unrelated `Blocked` tasks parked in `wait4`/pipe/epoll).
#[derive(Clone, Debug)]
pub struct SignalTable {
    dispositions: BTreeMap<SighandId, SignalDispositions>,
    pending_by_task: BTreeMap<TaskId, PendingSignals>,
    pending_by_group: BTreeMap<TaskId, PendingSignals>,
    stopped_groups: BTreeMap<TaskId, BTreeSet<TaskId>>,
    /// Signals that threads wait for in `rt_sigtimedwait`. They wake the thread although it
    /// blocks them.
    waited: BTreeMap<TaskId, SigSet>,
    /// The system call that the next handler interrupts and that it may restart.
    restart_nr: Option<u64>,
    /// A signal has been sent since [`Self::take_has_new`].
    has_new: bool,
    max_rt_queued: usize,
}

/// Sets `regs` back to the `syscall` instruction (2 bytes) that made the system call `nr`. The
/// call has changed no other register that it takes arguments in.
pub(crate) fn rewind_to_syscall(regs: &mut UserRegs, nr: u64) {
    regs.rip = regs.rip.wrapping_sub(2);
    regs.rax = nr;
}

/// The pending queue that a signal goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalTarget {
    /// Any thread of the group may take the signal.
    Group(TaskId),
    /// Only this thread may take the signal.
    Task(TaskId),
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
            stopped_groups: BTreeMap::new(),
            waited: BTreeMap::new(),
            restart_nr: None,
            has_new: false,
            max_rt_queued,
        }
    }

    /// Returns `true` if somebody has sent a signal since the last call of this function.
    pub fn take_has_new(&mut self) -> bool {
        core::mem::take(&mut self.has_new)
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

    /// Resets all caught signal handlers for `sighand` to [`SigAction::DEFAULT`] on `execve`,
    /// preserving `SIG_DFL` and `SIG_IGN` dispositions per POSIX.
    pub fn reset_on_exec(&mut self, sighand: SighandId) {
        if let Some(disp) = self.dispositions.get_mut(&sighand) {
            for slot in disp.actions.iter_mut() {
                if slot.is_caught() {
                    *slot = SigAction::DEFAULT;
                }
            }
        }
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
        self.waited.remove(&tid);
        for stopped in self.stopped_groups.values_mut() {
            stopped.remove(&tid);
        }
    }

    /// Moves `from_tid`'s thread-directed pending signal queue (preserving queued `SigInfo`s) to
    /// `to_tid`, removing any stale queue at `to_tid` (used on non-leader `execve` promotion).
    pub fn move_task_queue(&mut self, from_tid: TaskId, to_tid: TaskId) {
        if from_tid == to_tid {
            return;
        }
        self.pending_by_task.remove(&to_tid);
        if let Some(q) = self.pending_by_task.remove(&from_tid) {
            self.pending_by_task.insert(to_tid, q);
        }
        for stopped in self.stopped_groups.values_mut() {
            stopped.remove(&from_tid);
        }
    }

    /// Removes pending signal and stop state for a reaped thread group.
    pub fn release_group(&mut self, tgid: TaskId) {
        self.pending_by_group.remove(&tgid);
        self.stopped_groups.remove(&tgid);
    }

    /// Returns `true` if `tgid` is currently stopped by a job-control stop signal.
    pub fn is_group_stopped(&self, tgid: TaskId) -> bool {
        self.stopped_groups.contains_key(&tgid)
    }

    /// Returns `true` if `tid` in `tgid` was paused by a job-control stop signal.
    pub fn is_task_stopped(&self, tgid: TaskId, tid: TaskId) -> bool {
        self.stopped_groups
            .get(&tgid)
            .is_some_and(|set| set.contains(&tid))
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

    /// Sets the number of the system call that the next handler interrupts. A handler with
    /// `SA_RESTART` returns to the call itself, any other to `EINTR`.
    pub fn set_restart_nr(&mut self, nr: Option<u64>) {
        self.restart_nr = nr;
    }

    /// Returns the signals that `tid` waits for in `rt_sigtimedwait`.
    pub fn waited(&self, tid: TaskId) -> SigSet {
        self.waited.get(&tid).copied().unwrap_or(SigSet::EMPTY)
    }

    /// Sets the signals that `tid` waits for. An empty set ends the wait.
    pub fn set_waited(&mut self, tid: TaskId, set: SigSet) {
        if set.is_empty() {
            self.waited.remove(&tid);
        } else {
            self.waited.insert(tid, set);
        }
    }

    /// Returns the `si_overrun` of the pending `sig` that timer `timer_id` sent to `target`, or
    /// `None` if there is none.
    pub(crate) fn timer_overrun_mut(
        &mut self,
        target: SignalTarget,
        sig: u32,
        timer_id: i32,
    ) -> Option<&mut u32> {
        let queue = match target {
            SignalTarget::Group(tgid) => self.pending_by_group.get_mut(&tgid),
            SignalTarget::Task(tid) => self.pending_by_task.get_mut(&tid),
        }?;
        let info = queue.timer_signal_mut(sig, timer_id)?;
        Some(&mut info.si_uid)
    }

    /// Enqueues a thread-directed signal on `tid`.
    pub fn enqueue_task(&mut self, tid: TaskId, sig: u32, info: SigInfo) -> Result<bool, Errno> {
        let cap = self.max_rt_queued;
        self.has_new = true;
        let q = self
            .pending_by_task
            .entry(tid)
            .or_insert_with(|| PendingSignals::new(cap));
        q.enqueue(sig, info)
    }

    /// Enqueues a group-directed signal on `tgid`.
    pub fn enqueue_group(&mut self, tgid: TaskId, sig: u32, info: SigInfo) -> Result<bool, Errno> {
        let cap = self.max_rt_queued;
        self.has_new = true;
        let q = self
            .pending_by_group
            .entry(tgid)
            .or_insert_with(|| PendingSignals::new(cap));
        q.enqueue(sig, info)
    }

    /// Discards pending instances of `sig` for all tasks and thread groups sharing `sighand`,
    /// returning the affected TGIDs so callers can resynchronize cached masks across every group.
    pub fn discard_ignored_for_sighand(
        &mut self,
        procs: &ProcessTable,
        sighand: SighandId,
        sig: u32,
    ) -> BTreeSet<TaskId> {
        let mut affected_tgids = BTreeSet::new();
        if !is_valid_signal(sig) || is_uncatchable_signal(sig) {
            return affected_tgids;
        }
        let mut affected_tids = Vec::new();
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
        for &tgid in &affected_tgids {
            if let Some(q) = self.pending_by_group.get_mut(&tgid) {
                q.clear_signal(sig);
            }
        }
        affected_tgids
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

    /// Dequeues only a pending `SIGKILL` for `(tid, tgid)`, leaving all ordinary signals queued.
    pub fn dequeue_kill_for_task(&mut self, tid: TaskId, tgid: TaskId) -> Option<QueuedSignal> {
        if let Some(q) = self.pending_by_task.get_mut(&tid) {
            if let Some(sig) = q.take_signal(SIGKILL) {
                return Some(sig);
            }
        }
        self.pending_by_group.get_mut(&tgid)?.take_signal(SIGKILL)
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

/// Permission check of Linux `kill(2)`: the caller's real or effective user ID must be the real or
/// saved one of the target. The effective user ID of the target does not count. `SIGCONT` can also
/// go to any process of the caller's session. `caller` and `target` are thread groups.
fn can_signal(
    procs: &ProcessTable,
    (caller, caller_creds): (TaskId, Credentials),
    (target, target_creds): (TaskId, Credentials),
    sig: u32,
) -> bool {
    caller_creds.euid == 0
        || [caller_creds.uid, caller_creds.euid]
            .iter()
            .any(|&id| id == target_creds.uid || id == target_creds.suid)
        || (sig == SIGCONT && procs.sid(caller) == procs.sid(target))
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

/// Returns `true` if a signal is pending for `tid` that it does not block or that it waits for.
pub(crate) fn has_signal_to_take(procs: &ProcessTable, signals: &SignalTable, tid: TaskId) -> bool {
    let Some(rec) = procs.process(tid) else {
        return false;
    };
    let blocked = SigSet::from_raw(rec.sigmask)
        .with_blockable()
        .difference(signals.waited(tid));
    let pending = signals.pending_mask(tid, rec.task.tgid);
    !pending.difference(blocked).is_empty()
}

/// Removes the pending signals that `tid` does not block but whose delivery would do nothing, so
/// that they don't end a wait.
pub fn discard_ignored_signals(procs: &mut ProcessTable, signals: &mut SignalTable, tid: TaskId) {
    let Some(rec) = procs.process(tid) else {
        return;
    };
    let (tgid, sighand) = (rec.task.tgid, rec.sighand);
    let blocked = SigSet::from_raw(rec.sigmask | UNCATCHABLE_MASK);
    let mut bits = signals.pending_mask(tid, tgid).difference(blocked).bits();
    while bits != 0 {
        let sig = bits.trailing_zeros() + 1;
        bits &= bits - 1;
        let Ok(action) = signals.action(sighand, sig) else {
            continue;
        };
        // `SIGCONT` had its effect when it was sent. PID 1 takes no default action.
        let is_ignored = is_signal_effectively_ignored(sig, action)
            || (action.is_default() && (sig == SIGCONT || tgid == init_pid()));
        if is_ignored {
            let queues = [
                signals.pending_by_task.get_mut(&tid),
                signals.pending_by_group.get_mut(&tgid),
            ];
            for queue in queues.into_iter().flatten() {
                queue.clear_signal(sig);
            }
        }
    }
    sync_group_pending_masks(procs, signals, tgid);
}

/// Takes a pending signal in `set` for `tid`, as `rt_sigtimedwait` does. `SIGKILL` and `SIGSTOP`
/// can't be taken this way.
pub fn take_waited_signal(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tid: TaskId,
    set: SigSet,
) -> Option<QueuedSignal> {
    let tgid = procs.process(tid)?.task.tgid;
    let pending = signals.pending_mask(tid, tgid);
    if (pending.bits() & UNCATCHABLE_MASK) != 0
        || (pending.bits() & set.with_blockable().bits()) == 0
    {
        return None;
    }
    let taken = signals.dequeue_for_task(tid, tgid, SigSet::from_raw(!set.bits()))?;
    sync_group_pending_masks(procs, signals, tgid);
    Some(taken)
}

/// Removes the pending signals of the `timer_create` timers of `tgid`, or only those of
/// `timer_id`. Timers that are set again or deleted, as `execve` does with all, take theirs back.
pub fn discard_timer_signals(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tgid: TaskId,
    timer_id: Option<i32>,
) {
    let Some(group) = procs.thread_group(tgid) else {
        return;
    };
    for tid in &group.threads {
        if let Some(queue) = signals.pending_by_task.get_mut(tid) {
            queue.clear_timer_signals(timer_id);
        }
    }
    if let Some(queue) = signals.pending_by_group.get_mut(&tgid) {
        queue.clear_timer_signals(timer_id);
    }
    sync_group_pending_masks(procs, signals, tgid);
}

fn push_unique(list: &mut Vec<TaskId>, tid: TaskId) {
    if !list.contains(&tid) {
        list.push(tid);
    }
}

fn group_parent_and_uid(procs: &ProcessTable, tgid: TaskId) -> Option<(TaskId, u32)> {
    let tg = procs.thread_group(tgid)?;
    let leader = *tg.threads.iter().next()?;
    let rec = procs.process(leader)?;
    Some((tg.ppid, rec.creds.uid))
}

fn apply_job_control_side_effects(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tgid: TaskId,
    sig: u32,
    outcome: &mut SignalSendOutcome,
) {
    let stop_mask = SigSet::from_raw(STOP_SIGNALS_MASK);
    let tids: Vec<TaskId> = procs
        .thread_group(tgid)
        .map(|tg| tg.threads.iter().copied().collect())
        .unwrap_or_default();

    if sig == SIGCONT {
        if let Some(q) = signals.pending_by_group.get_mut(&tgid) {
            q.clear_mask(stop_mask);
        }
        for &tid in &tids {
            if let Some(q) = signals.pending_by_task.get_mut(&tid) {
                q.clear_mask(stop_mask);
            }
        }
        if let Some(stopped_tids) = signals.stopped_groups.remove(&tgid) {
            let mut resumed_set = BTreeSet::new();
            for tid in stopped_tids {
                if let Some(task) = procs.task_mut(tid) {
                    if task.state == TaskState::Blocked {
                        task.state = TaskState::Runnable;
                        push_unique(&mut outcome.resumed_tids, tid);
                        resumed_set.insert(tid);
                    }
                }
            }
            // Also wake parked siblings (not in `stopped_groups`) that accumulated a deliverable
            // signal while the group was stopped, avoiding a lost wakeup after SIGCONT.
            for &tid in &tids {
                if resumed_set.contains(&tid) {
                    continue;
                }
                let is_live = procs.task(tid).is_some_and(|task| !task.is_terminal());
                if is_live && has_signal_to_take(procs, signals, tid) {
                    push_unique(&mut outcome.wake_tids, tid);
                }
            }
            let waiters = procs.set_job_event(tgid, JobEvent::Continued);
            outcome.woken_waiters.extend(waiters);
            if let Some((ppid, uid)) = group_parent_and_uid(procs, tgid) {
                if let Some(notify) = notify_parent_sigchld(
                    procs,
                    signals,
                    tgid,
                    ppid,
                    uid,
                    CLD_CONTINUED,
                    SIGCONT as i32,
                ) {
                    outcome.parent_notifications.push(notify);
                }
            }
        }
    } else if sig == SIGKILL {
        if let Some(stopped_tids) = signals.stopped_groups.remove(&tgid) {
            for tid in stopped_tids {
                if let Some(task) = procs.task_mut(tid) {
                    if task.state == TaskState::Blocked {
                        task.state = TaskState::Runnable;
                        push_unique(&mut outcome.resumed_tids, tid);
                    }
                }
                push_unique(&mut outcome.wake_tids, tid);
            }
        }
        // Always wake every live thread so SIGKILL terminates stopped/blocked tasks promptly.
        for &tid in &tids {
            if let Some(task) = procs.task(tid) {
                if !task.is_terminal() {
                    push_unique(&mut outcome.wake_tids, tid);
                }
            }
        }
    } else if (stop_mask.bits() & (1u64 << (sig - 1))) != 0 {
        let cont_set = SigSet::from_signal(SIGCONT);
        if let Some(q) = signals.pending_by_group.get_mut(&tgid) {
            q.clear_mask(cont_set);
        }
        for &tid in &tids {
            if let Some(q) = signals.pending_by_task.get_mut(&tid) {
                q.clear_mask(cont_set);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Delivery & rt_sigreturn outcome types
// ---------------------------------------------------------------------------

/// Summary returned by [`kill_with_outcome`], [`tgkill_with_outcome`], [`send_signal_group`],
/// and [`send_signal_task`] so callers (`LX30`) can wake stopped/blocked tasks in the scheduler.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignalSendOutcome {
    /// Number of target thread groups (or tasks for `tgkill`/`send_signal_task`) signaled.
    pub delivered: usize,
    /// Non-terminal thread IDs resumed from a job-control stop (`SIGCONT` / `SIGKILL` on a
    /// stopped group); callers must re-enqueue these unconditionally regardless of `sigmask`
    /// and without injecting `-EINTR` or disturbing unrelated waiters.
    pub resumed_tids: Vec<TaskId>,
    /// Non-terminal thread IDs to wake from the scheduler or interruptible waits.
    pub wake_tids: Vec<TaskId>,
    /// Parent `(parent_tgid, SIGCHLD)` notifications emitted (e.g., `CLD_CONTINUED`).
    pub parent_notifications: Vec<(TaskId, u32)>,
    /// Tasks in `wait4` that have to look at their children again.
    pub woken_waiters: Vec<TaskId>,
}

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

/// Outcome returned by [`deliver_pending_signal`] and [`force_signal`].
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
        stopped_tids: Vec<TaskId>,
        /// Tasks in `wait4` that have to look at their children again.
        woken_waiters: Vec<TaskId>,
    },
    /// Resumed a stopped thread group due to `SIGCONT`.
    Continued {
        sig: u32,
        parent_notify: Option<(TaskId, u32)>,
        woken_tids: Vec<TaskId>,
        /// Tasks in `wait4` that have to look at their children again.
        woken_waiters: Vec<TaskId>,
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
        exit_outcome: ExitOutcome,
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
            let affected = signals.discard_ignored_for_sighand(procs, sighand, sig);
            for tgid in affected {
                sync_group_pending_masks(procs, signals, tgid);
            }
        }
    }
    Ok(old)
}

/// User-pointer implementation of `rt_sigaction` (syscall 13).
///
/// Copies `act` (when non-zero) via checked user copy and writes `oldact` (when non-zero) via
/// `write_user_bytes_with_cow` (resolving demand-zero and post-`fork` CoW pages) before
/// committing the new disposition.
#[allow(clippy::too_many_arguments)]
pub fn sys_rt_sigaction<F: VerifiedFrame>(
    frame: &mut F,
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    alloc: &mut FrameAllocator,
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
    let (asid, as_id, sighand) = {
        let rec = procs.process(tid).ok_or(Errno::ESRCH)?;
        (rec.task.asid(), rec.addr_space, rec.sighand)
    };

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
        let (_, vmas, _) = procs.addr_space_mut(as_id).ok_or(Errno::EINVAL)?;
        write_user_bytes_with_cow(frame.user_space_mut(), alloc, vmas, asid, oldact_ptr, &out)?;
    }

    if let Some(act) = new_act {
        signals.set_action(sighand, sig, act)?;
        if is_signal_effectively_ignored(sig, act) {
            let affected = signals.discard_ignored_for_sighand(procs, sighand, sig);
            for tgid in affected {
                sync_group_pending_masks(procs, signals, tgid);
            }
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
/// via `write_user_bytes_with_cow` before committing the updated mask so an `EFAULT` leaves the
/// task mask unchanged.
#[allow(clippy::too_many_arguments)]
pub fn sys_rt_sigprocmask<F: VerifiedFrame>(
    frame: &mut F,
    procs: &mut ProcessTable,
    alloc: &mut FrameAllocator,
    tid: TaskId,
    how: i32,
    set_ptr: u64,
    oldset_ptr: u64,
    sigsetsize: usize,
) -> Result<u64, Errno> {
    if sigsetsize != SIGSET_SIZE {
        return Err(Errno::EINVAL);
    }
    let (asid, as_id) = {
        let rec = procs.process(tid).ok_or(Errno::ESRCH)?;
        (rec.task.asid(), rec.addr_space)
    };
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
        let (_, vmas, _) = procs.addr_space_mut(as_id).ok_or(Errno::EINVAL)?;
        write_user_bytes_with_cow(frame.user_space_mut(), alloc, vmas, asid, oldset_ptr, &out)?;
    }

    if let Some(next) = updated {
        procs.set_sigmask(tid, next.bits())?;
    }

    Ok(0)
}

/// Required alignment of Linux x86-64 `_fpstate_64` / XSAVE buffers on the user signal stack.
pub const FPSTATE_ALIGN: usize = 64;
/// Legacy FXSAVE prefix size inside `_fpstate_64`.
pub const FPSTATE_FXSAVE_SIZE: usize = 512;
/// Offset of the 64-byte XSAVE header inside `_fpstate_64`.
pub const FPSTATE_XSAVE_HEADER_OFFSET: usize = 512;
/// Size of the XSAVE header (`xstate_bv`, `xcomp_bv`, reserved).
pub const FPSTATE_XSAVE_HEADER_SIZE: usize = 64;
/// Minimum XSAVE area size (FXSAVE + XSAVE header).
pub const FPSTATE_MIN_SIZE: usize = FPSTATE_FXSAVE_SIZE + FPSTATE_XSAVE_HEADER_SIZE;
/// Maximum accepted XSAVE area size in a user signal frame.
pub const FPSTATE_MAX_SIZE: usize = 4096;
/// Offset of Linux `struct _fpx_sw_bytes` inside the 512-byte FXSAVE area (`0x1D0`).
pub const FPSTATE_SW_RESERVED_OFFSET: usize = 464;
/// Linux `FP_XSTATE_MAGIC1` stored in `_fpx_sw_bytes.magic1` (`"SXPF"`).
pub const FP_XSTATE_MAGIC1: u32 = 0x4650_5853;
/// Linux `FP_XSTATE_MAGIC2` stored immediately after the XSAVE region (`"EXPF"`).
pub const FP_XSTATE_MAGIC2: u32 = 0x4650_5845;
/// Default clean x87 control word (`FCW`).
pub const DEFAULT_FCW: u16 = 0x037f;
/// Default clean SSE `MXCSR` (all exceptions masked, round-to-nearest).
pub const DEFAULT_MXCSR: u32 = 0x1f80;
/// Fallback `MXCSR_MASK` when the FXSAVE region reports `0` (Intel SDM Vol. 1 §11.6.6).
pub const FALLBACK_MXCSR_MASK: u32 = 0x0000_ffbf;
/// Byte offset of `MXCSR` inside the FXSAVE region.
pub const FXSAVE_MXCSR_OFFSET: usize = 0x18;
/// Byte offset of `MXCSR_MASK` inside the FXSAVE region.
pub const FXSAVE_MXCSR_MASK_OFFSET: usize = 0x1c;

/// Validates `mxcsr` against `mxcsr_mask` (using [`FALLBACK_MXCSR_MASK`] when `mxcsr_mask == 0`).
pub const fn validate_fpstate_mxcsr(mxcsr: u32, mxcsr_mask: u32) -> Result<u32, Errno> {
    let eff_mask = if mxcsr_mask == 0 {
        FALLBACK_MXCSR_MASK
    } else {
        mxcsr_mask
    };
    if (mxcsr & !eff_mask) != 0 {
        Err(Errno::EINVAL)
    } else {
        Ok(mxcsr)
    }
}

/// Encodes a raw task XSAVE buffer (`576..=4096` bytes) into a Linux x86-64 `_fpstate_64` user
/// frame buffer (appending `SW_RESERVED` at offset 464 and trailing `FP_XSTATE_MAGIC2`).
pub fn encode_fpstate_64(xsave: &[u8]) -> Result<Vec<u8>, Errno> {
    if xsave.len() < FPSTATE_MIN_SIZE || xsave.len() > FPSTATE_MAX_SIZE {
        return Err(Errno::EINVAL);
    }
    let mut out = alloc::vec![0u8; xsave.len() + 4];
    out[..xsave.len()].copy_from_slice(xsave);

    // Ensure MXCSR_MASK is sane and validate MXCSR before publishing to user space.
    let mut mxcsr = u32::from_le_bytes([
        out[FXSAVE_MXCSR_OFFSET],
        out[FXSAVE_MXCSR_OFFSET + 1],
        out[FXSAVE_MXCSR_OFFSET + 2],
        out[FXSAVE_MXCSR_OFFSET + 3],
    ]);
    let mxcsr_mask = u32::from_le_bytes([
        out[FXSAVE_MXCSR_MASK_OFFSET],
        out[FXSAVE_MXCSR_MASK_OFFSET + 1],
        out[FXSAVE_MXCSR_MASK_OFFSET + 2],
        out[FXSAVE_MXCSR_MASK_OFFSET + 3],
    ]);
    let eff_mask = if mxcsr_mask == 0 {
        FALLBACK_MXCSR_MASK
    } else {
        mxcsr_mask
    };
    mxcsr &= eff_mask;
    out[FXSAVE_MXCSR_OFFSET..FXSAVE_MXCSR_OFFSET + 4].copy_from_slice(&mxcsr.to_le_bytes());

    let xfeatures = u64::from_le_bytes([
        out[FPSTATE_XSAVE_HEADER_OFFSET],
        out[FPSTATE_XSAVE_HEADER_OFFSET + 1],
        out[FPSTATE_XSAVE_HEADER_OFFSET + 2],
        out[FPSTATE_XSAVE_HEADER_OFFSET + 3],
        out[FPSTATE_XSAVE_HEADER_OFFSET + 4],
        out[FPSTATE_XSAVE_HEADER_OFFSET + 5],
        out[FPSTATE_XSAVE_HEADER_OFFSET + 6],
        out[FPSTATE_XSAVE_HEADER_OFFSET + 7],
    ]);
    let extended_size = (xsave.len() + 4) as u32;
    let xstate_size = xsave.len() as u32;

    let sw = FPSTATE_SW_RESERVED_OFFSET;
    out[sw..sw + 4].copy_from_slice(&FP_XSTATE_MAGIC1.to_le_bytes());
    out[sw + 4..sw + 8].copy_from_slice(&extended_size.to_le_bytes());
    out[sw + 8..sw + 16].copy_from_slice(&xfeatures.to_le_bytes());
    out[sw + 16..sw + 20].copy_from_slice(&xstate_size.to_le_bytes());
    out[sw + 20..FPSTATE_FXSAVE_SIZE].fill(0);

    out[xsave.len()..xsave.len() + 4].copy_from_slice(&FP_XSTATE_MAGIC2.to_le_bytes());
    Ok(out)
}

/// Validates and decodes a Linux x86-64 `_fpstate_64` user frame buffer back into raw XSAVE bytes.
///
/// Clears `_fpx_sw_bytes` (bytes `464..512`) so the restored area matches architectural XSAVE
/// expectations cleanly, and validates `magic1`, `magic2`, `extended_size`, `xstate_size`, and
/// `MXCSR` masking.
pub fn decode_fpstate_64(user_buf: &[u8]) -> Result<Vec<u8>, Errno> {
    if user_buf.len() < FPSTATE_MIN_SIZE + 4 || user_buf.len() > FPSTATE_MAX_SIZE + 4 {
        return Err(Errno::EINVAL);
    }
    let sw = FPSTATE_SW_RESERVED_OFFSET;
    let magic1 = u32::from_le_bytes([
        user_buf[sw],
        user_buf[sw + 1],
        user_buf[sw + 2],
        user_buf[sw + 3],
    ]);
    let extended_size = u32::from_le_bytes([
        user_buf[sw + 4],
        user_buf[sw + 5],
        user_buf[sw + 6],
        user_buf[sw + 7],
    ]) as usize;
    let xstate_size = u32::from_le_bytes([
        user_buf[sw + 16],
        user_buf[sw + 17],
        user_buf[sw + 18],
        user_buf[sw + 19],
    ]) as usize;
    if magic1 != FP_XSTATE_MAGIC1
        || !(FPSTATE_MIN_SIZE..=FPSTATE_MAX_SIZE).contains(&xstate_size)
        || extended_size != xstate_size + 4
        || user_buf.len() < extended_size
    {
        return Err(Errno::EINVAL);
    }
    let magic2 = u32::from_le_bytes([
        user_buf[xstate_size],
        user_buf[xstate_size + 1],
        user_buf[xstate_size + 2],
        user_buf[xstate_size + 3],
    ]);
    if magic2 != FP_XSTATE_MAGIC2 {
        return Err(Errno::EINVAL);
    }
    let mxcsr = u32::from_le_bytes([
        user_buf[FXSAVE_MXCSR_OFFSET],
        user_buf[FXSAVE_MXCSR_OFFSET + 1],
        user_buf[FXSAVE_MXCSR_OFFSET + 2],
        user_buf[FXSAVE_MXCSR_OFFSET + 3],
    ]);
    let mxcsr_mask = u32::from_le_bytes([
        user_buf[FXSAVE_MXCSR_MASK_OFFSET],
        user_buf[FXSAVE_MXCSR_MASK_OFFSET + 1],
        user_buf[FXSAVE_MXCSR_MASK_OFFSET + 2],
        user_buf[FXSAVE_MXCSR_MASK_OFFSET + 3],
    ]);
    let _ = validate_fpstate_mxcsr(mxcsr, mxcsr_mask)?;

    let mut xsave = user_buf[..xstate_size].to_vec();
    xsave[FPSTATE_SW_RESERVED_OFFSET..FPSTATE_FXSAVE_SIZE].fill(0);
    Ok(xsave)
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
    sys_rt_sigreturn_with_xsave(frame, procs, tid, 0)
}

/// Like [`sys_rt_sigreturn`], also validating and restoring `uc_mcontext.fpstate` into
/// `xsave_ctx_id` when `fpstate != 0`.
pub fn sys_rt_sigreturn_with_xsave<F: VerifiedFrame>(
    frame: &mut F,
    procs: &mut ProcessTable,
    tid: TaskId,
    xsave_ctx_id: u64,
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

    // Validate and decode optional user-space `_fpstate_64` / XSAVE buffer before mutating state.
    let decoded_xsave = if mctx.fpstate != 0 {
        let fp_va = mctx.fpstate;
        if (fp_va & (FPSTATE_ALIGN as u64 - 1)) != 0
            || !is_valid_user_addr(fp_va)
            || validate_user_range(fp_va, FPSTATE_MIN_SIZE + 4).is_err()
        {
            return Err(SigreturnError::BadFrame(
                SignalFaultReason::InvalidRestoredContext,
            ));
        }
        let mut hdr_buf = [0u8; FPSTATE_FXSAVE_SIZE];
        copy_from_user_chunked(frame, asid, fp_va, &mut hdr_buf, |_, _| Ok(()))
            .map_err(|e| SigreturnError::BadFrame(SignalFaultReason::FrameCopyFailed(e)))?;
        let sw = FPSTATE_SW_RESERVED_OFFSET;
        let magic1 = u32::from_le_bytes([
            hdr_buf[sw],
            hdr_buf[sw + 1],
            hdr_buf[sw + 2],
            hdr_buf[sw + 3],
        ]);
        let ext_size = u32::from_le_bytes([
            hdr_buf[sw + 4],
            hdr_buf[sw + 5],
            hdr_buf[sw + 6],
            hdr_buf[sw + 7],
        ]) as usize;
        if magic1 != FP_XSTATE_MAGIC1
            || !(FPSTATE_MIN_SIZE + 4..=FPSTATE_MAX_SIZE + 4).contains(&ext_size)
            || validate_user_range(fp_va, ext_size).is_err()
        {
            return Err(SigreturnError::BadFrame(
                SignalFaultReason::InvalidRestoredContext,
            ));
        }
        let mut full_buf = alloc::vec![0u8; ext_size];
        copy_from_user_chunked(frame, asid, fp_va, &mut full_buf, |_, _| Ok(()))
            .map_err(|e| SigreturnError::BadFrame(SignalFaultReason::FrameCopyFailed(e)))?;
        let xsave = decode_fpstate_64(&full_buf)
            .map_err(|_| SigreturnError::BadFrame(SignalFaultReason::InvalidRestoredContext))?;
        Some(xsave)
    } else {
        None
    };

    if let Some(xsave) = decoded_xsave {
        if xsave_ctx_id != 0 {
            frame
                .user_space_mut()
                .write_task_xsave(xsave_ctx_id, &xsave)
                .map_err(|_| SigreturnError::BadFrame(SignalFaultReason::InvalidRestoredContext))?;
        }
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
    sys_rt_sigreturn_or_kill_with_xsave(frame, procs, tid, alloc, ofd_hook, 0)
}

/// Like [`sys_rt_sigreturn_or_kill`], also restoring `uc_mcontext.fpstate` into `xsave_ctx_id`.
pub fn sys_rt_sigreturn_or_kill_with_xsave<F: VerifiedFrame>(
    frame: &mut F,
    procs: &mut ProcessTable,
    tid: TaskId,
    alloc: &mut FrameAllocator,
    ofd_hook: &mut impl OfdRefHook,
    xsave_ctx_id: u64,
) -> Result<Option<ExitOutcome>, Errno> {
    match sys_rt_sigreturn_with_xsave(frame, procs, tid, xsave_ctx_id) {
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
    kill_with_outcome(procs, signals, caller_tid, pid, sig).map(|_| 0)
}

/// Sends a process-group/process-directed signal (`kill`, syscall 62) and returns the
/// [`SignalSendOutcome`] containing any woken TIDs and emitted parent notifications.
///
/// - Protects `init` (PID 1) from default-action (uncaught) signals sent via `kill`.
/// - Emits `CLD_CONTINUED` immediately when `SIGCONT` resumes a stopped group (respecting
///   `SA_NOCLDSTOP`).
/// - Returns `wake_tids` for stopped/blocked tasks needing scheduler wakeup (including `SIGKILL`).
pub fn kill_with_outcome(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    caller_tid: TaskId,
    pid: i32,
    sig: i32,
) -> Result<SignalSendOutcome, Errno> {
    if sig < 0 || sig > MAX_SIGNAL as i32 {
        return Err(Errno::EINVAL);
    }
    let caller = procs.process(caller_tid).ok_or(Errno::ESRCH)?;
    let caller_tgid = caller.task.tgid;
    let caller_pgid = procs.pgid(caller_tgid).ok_or(Errno::ESRCH)?;
    let caller_creds = caller.creds;
    let init = init_pid();

    let candidates: Vec<(TaskId, Credentials, SighandId)> = if pid > 0 {
        let target_tgid = TaskId::new(pid as u32).ok_or(Errno::ESRCH)?;
        let Some(tg) = procs.thread_group(target_tgid) else {
            return Err(Errno::ESRCH);
        };
        if tg.zombie {
            // Unreaped zombies still occupy their PID on Linux: return success without queueing.
            return Ok(SignalSendOutcome::default());
        }
        if tg.exiting || tg.threads.is_empty() {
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
    let mut outcome = SignalSendOutcome::default();
    let mut last_err = None;
    let sig_u32 = sig as u32;

    for (tgid, target_creds, sighand) in candidates {
        let caller = (caller_tgid, caller_creds);
        if !can_signal(procs, caller, (tgid, target_creds), sig_u32) {
            continue;
        }
        permitted += 1;
        if sig_u32 == 0 {
            outcome.delivered += 1;
            continue;
        }

        let action = signals.action(sighand, sig_u32)?;
        let group_blocked = is_signal_blocked_by_group(procs, signals, tgid, sig_u32);
        // Protect PID 1 (init) from uncaught default-action signals sent via kill.
        if tgid == init && !action.is_caught() && !group_blocked {
            outcome.delivered += 1;
            continue;
        }

        apply_job_control_side_effects(procs, signals, tgid, sig_u32, &mut outcome);
        if is_signal_effectively_ignored(sig_u32, action) && !group_blocked {
            sync_group_pending_masks(procs, signals, tgid);
            outcome.delivered += 1;
            continue;
        }

        let info = SigInfo::for_kill(sig_u32, caller_tgid, caller_creds.uid);
        match signals.enqueue_group(tgid, sig_u32, info) {
            Ok(_) => {
                sync_group_pending_masks(procs, signals, tgid);
                record_unmasked_group_wakes(procs, signals, tgid, sig_u32, action, &mut outcome);
                outcome.delivered += 1;
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    if permitted == 0 {
        return Err(Errno::EPERM);
    }
    if outcome.delivered == 0 {
        return Err(last_err.unwrap_or(Errno::EAGAIN));
    }
    Ok(outcome)
}

fn send_thread_signal_with_outcome(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    caller_tid: TaskId,
    expected_tgid: Option<TaskId>,
    tid: i32,
    sig: i32,
) -> Result<SignalSendOutcome, Errno> {
    if tid <= 0 || sig < 0 || sig > MAX_SIGNAL as i32 {
        return Err(Errno::EINVAL);
    }
    let caller = procs.process(caller_tid).ok_or(Errno::ESRCH)?;
    let caller_tgid = caller.task.tgid;
    let caller_creds = caller.creds;

    let target_tid = TaskId::new(tid as u32).ok_or(Errno::EINVAL)?;

    let (target_tgid, target_creds, target_sighand, target_blocked) = {
        let target = procs.process(target_tid).ok_or(Errno::ESRCH)?;
        let target_tgid = target.task.tgid;
        if let Some(req_tgid) = expected_tgid {
            if target_tgid != req_tgid {
                return Err(Errno::ESRCH);
            }
        }
        if target.task.is_terminal() {
            return Err(Errno::ESRCH);
        }
        (
            target_tgid,
            target.creds,
            target.sighand,
            SigSet::from_raw(target.sigmask),
        )
    };

    let sig_u32 = sig as u32;
    let caller = (caller_tgid, caller_creds);
    if !can_signal(procs, caller, (target_tgid, target_creds), sig_u32) {
        return Err(Errno::EPERM);
    }
    let mut outcome = SignalSendOutcome::default();
    if sig_u32 == 0 {
        outcome.delivered = 1;
        return Ok(outcome);
    }

    let action = signals.action(target_sighand, sig_u32)?;
    // Protect PID 1 (init) from uncaught default-action signals sent via tkill/tgkill.
    if target_tgid == init_pid() && !action.is_caught() && !target_blocked.contains(sig_u32) {
        outcome.delivered = 1;
        return Ok(outcome);
    }

    apply_job_control_side_effects(procs, signals, target_tgid, sig_u32, &mut outcome);
    if is_signal_effectively_ignored(sig_u32, action) && !target_blocked.contains(sig_u32) {
        sync_group_pending_masks(procs, signals, target_tgid);
        outcome.delivered = 1;
        return Ok(outcome);
    }

    let info = SigInfo::for_tgkill(sig_u32, caller_tgid, caller_creds.uid);
    signals.enqueue_task(target_tid, sig_u32, info)?;
    sync_group_pending_masks(procs, signals, target_tgid);
    let stopped = signals.is_group_stopped(target_tgid);
    let is_waited = signals.waited(target_tid).contains(sig_u32);
    if should_wake_for_signal(sig_u32, target_blocked, action, is_waited, stopped)
        && (sig_u32 == SIGKILL || !outcome.resumed_tids.contains(&target_tid))
    {
        push_unique(&mut outcome.wake_tids, target_tid);
    }
    outcome.delivered = 1;
    Ok(outcome)
}

/// Sends a thread-directed signal (`tkill`, syscall 200).
///
/// Validates `tid > 0`, `0 <= sig <= 64`, checks credentials, supports `sig == 0` liveness
/// probing, and protects PID 1 from uncaught default-action signals.
pub fn tkill(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    caller_tid: TaskId,
    tid: i32,
    sig: i32,
) -> Result<u64, Errno> {
    tkill_with_outcome(procs, signals, caller_tid, tid, sig).map(|_| 0)
}

/// Sends a thread-directed signal (`tkill`, syscall 200) and returns the [`SignalSendOutcome`].
pub fn tkill_with_outcome(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    caller_tid: TaskId,
    tid: i32,
    sig: i32,
) -> Result<SignalSendOutcome, Errno> {
    send_thread_signal_with_outcome(procs, signals, caller_tid, None, tid, sig)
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
    tgkill_with_outcome(procs, signals, caller_tid, tgid, tid, sig).map(|_| 0)
}

/// Sends a thread-directed signal (`tgkill`, syscall 234) and returns the [`SignalSendOutcome`].
pub fn tgkill_with_outcome(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    caller_tid: TaskId,
    tgid: i32,
    tid: i32,
    sig: i32,
) -> Result<SignalSendOutcome, Errno> {
    if tgid <= 0 {
        return Err(Errno::EINVAL);
    }
    let target_tgid = TaskId::new(tgid as u32).ok_or(Errno::EINVAL)?;
    send_thread_signal_with_outcome(procs, signals, caller_tid, Some(target_tgid), tid, sig)
}

/// Kernel-originated thread-group signal sender (for `LX30`: `SIGCHLD`, `SIGALRM`, etc.).
///
/// Bypasses user-mode UID permission checks while preserving PID 1 protection (for uncaught
/// non-uncatchable signals), ignore rules, job-control side effects (`CLD_CONTINUED` /
/// stop-queue clearing), and cached-mask synchronization.
pub fn send_signal_group(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tgid: TaskId,
    sig: u32,
    info: SigInfo,
) -> Result<SignalSendOutcome, Errno> {
    if !is_valid_signal(sig) {
        return Err(Errno::EINVAL);
    }
    let sighand = {
        let tg = procs.thread_group(tgid).ok_or(Errno::ESRCH)?;
        if tg.zombie || tg.exiting || tg.threads.is_empty() {
            return Err(Errno::ESRCH);
        }
        let leader = *tg.threads.iter().next().ok_or(Errno::ESRCH)?;
        procs.process(leader).ok_or(Errno::ESRCH)?.sighand
    };

    let mut outcome = SignalSendOutcome::default();
    let action = signals.action(sighand, sig)?;
    let group_blocked = is_signal_blocked_by_group(procs, signals, tgid, sig);
    if tgid == init_pid() && !action.is_caught() && !is_uncatchable_signal(sig) && !group_blocked {
        if sig == SIGCONT {
            apply_job_control_side_effects(procs, signals, tgid, sig, &mut outcome);
        }
        outcome.delivered = 1;
        return Ok(outcome);
    }
    apply_job_control_side_effects(procs, signals, tgid, sig, &mut outcome);
    if is_signal_effectively_ignored(sig, action) && !group_blocked {
        sync_group_pending_masks(procs, signals, tgid);
        outcome.delivered = 1;
        return Ok(outcome);
    }
    signals.enqueue_group(tgid, sig, info)?;
    sync_group_pending_masks(procs, signals, tgid);
    record_unmasked_group_wakes(procs, signals, tgid, sig, action, &mut outcome);
    outcome.delivered = 1;
    Ok(outcome)
}

/// Sends a signal from the kernel itself to all processes of the group `pgid`, such as those that
/// a terminal sends.
pub fn send_signal_process_group(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    pgid: TaskId,
    sig: u32,
) -> SignalSendOutcome {
    let members = procs.thread_groups().filter(|(_, tg)| tg.pgid == pgid);
    let members: Vec<TaskId> = members.map(|(&tgid, _)| tgid).collect();
    let mut all = SignalSendOutcome::default();
    for tgid in members {
        let info = SigInfo::for_kernel(sig);
        if let Ok(sent) = send_signal_group(procs, signals, tgid, sig, info) {
            all.delivered += sent.delivered;
            all.resumed_tids.extend(sent.resumed_tids);
            all.wake_tids.extend(sent.wake_tids);
            all.parent_notifications.extend(sent.parent_notifications);
            all.woken_waiters.extend(sent.woken_waiters);
        }
    }
    all
}

/// Kernel-originated thread-directed signal sender (for `LX30`: `SIGPIPE`, timers, etc.).
///
/// Drops uncaught non-uncatchable signals directed at `init` (PID 1).
pub fn send_signal_task(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tid: TaskId,
    sig: u32,
    info: SigInfo,
) -> Result<SignalSendOutcome, Errno> {
    if !is_valid_signal(sig) {
        return Err(Errno::EINVAL);
    }
    let (tgid, sighand, blocked) = {
        let rec = procs.process(tid).ok_or(Errno::ESRCH)?;
        if rec.task.is_terminal() {
            return Err(Errno::ESRCH);
        }
        (rec.task.tgid, rec.sighand, SigSet::from_raw(rec.sigmask))
    };

    let mut outcome = SignalSendOutcome::default();
    let action = signals.action(sighand, sig)?;
    if tgid == init_pid()
        && !action.is_caught()
        && !is_uncatchable_signal(sig)
        && !blocked.contains(sig)
    {
        if sig == SIGCONT {
            apply_job_control_side_effects(procs, signals, tgid, sig, &mut outcome);
        }
        outcome.delivered = 1;
        return Ok(outcome);
    }
    apply_job_control_side_effects(procs, signals, tgid, sig, &mut outcome);
    if is_signal_effectively_ignored(sig, action) && !blocked.contains(sig) {
        sync_group_pending_masks(procs, signals, tgid);
        outcome.delivered = 1;
        return Ok(outcome);
    }
    signals.enqueue_task(tid, sig, info)?;
    sync_group_pending_masks(procs, signals, tgid);
    let stopped = signals.is_group_stopped(tgid);
    let is_waited = signals.waited(tid).contains(sig);
    if should_wake_for_signal(sig, blocked, action, is_waited, stopped)
        && (sig == SIGKILL || !outcome.resumed_tids.contains(&tid))
    {
        push_unique(&mut outcome.wake_tids, tid);
    }
    outcome.delivered = 1;
    Ok(outcome)
}

/// Forces delivery of a synchronous kernel-generated fault signal (e.g., `SIGSEGV`, `SIGBUS`,
/// `SIGILL`, `SIGFPE`) matching Linux `force_sig_info_to_task`.
///
/// Unblocks `sig` on `tid`, resets an ignored/blocked disposition to `SIG_DFL`, and delivers the
/// forced fault signal immediately (ahead of any unrelated lower-numbered queued signals).
#[allow(clippy::too_many_arguments)]
pub fn force_signal<F: VerifiedFrame>(
    frame: &mut F,
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tid: TaskId,
    sig: u32,
    info: SigInfo,
    alloc: &mut FrameAllocator,
    ofd_hook: &mut impl OfdRefHook,
) -> Result<SignalDelivery, Errno> {
    if !is_valid_signal(sig) {
        return Err(Errno::EINVAL);
    }
    let (tgid, sighand, blocked) = {
        let rec = procs.process(tid).ok_or(Errno::ESRCH)?;
        if rec.task.is_terminal() {
            return Err(Errno::ESRCH);
        }
        (rec.task.tgid, rec.sighand, SigSet::from_raw(rec.sigmask))
    };

    let action = signals.action(sighand, sig)?;
    let is_blocked = blocked.contains(sig);
    if !is_uncatchable_signal(sig) && (action.is_ignored() || is_blocked) {
        let _ = signals.set_action(sighand, sig, SigAction::DEFAULT);
    }
    if is_blocked {
        let unblocked = blocked.unblock(SigSet::from_signal(sig));
        procs.set_sigmask(tid, unblocked.bits())?;
    }
    sync_group_pending_masks(procs, signals, tgid);
    deliver_signal_inner(
        frame,
        procs,
        signals,
        tid,
        Some(QueuedSignal { sig, info }),
        alloc,
        ofd_hook,
        None,
        None,
        0,
        &mut |_, _, _, _, _| {},
    )
}

/// Returns `true` if `sig` must wake a thread that blocks `blocked`. `is_waited` says if the
/// thread waits for `sig` in `rt_sigtimedwait`.
fn should_wake_for_signal(
    sig: u32,
    blocked: SigSet,
    action: SigAction,
    is_waited: bool,
    group_stopped: bool,
) -> bool {
    if sig == SIGKILL {
        return true;
    }
    if group_stopped {
        return false;
    }
    if sig == SIGSTOP || is_waited {
        return true;
    }
    // Without a handler, `SIGCONT` has had its effect already.
    !blocked.contains(sig) && (sig != SIGCONT || action.is_caught())
}

/// Returns `true` if `sig` stays pending for `tgid` even though its action is to ignore it: if
/// every thread blocks it, or one waits for it in `rt_sigtimedwait`.
fn is_signal_blocked_by_group(
    procs: &ProcessTable,
    signals: &SignalTable,
    tgid: TaskId,
    sig: u32,
) -> bool {
    let Some(tg) = procs.thread_group(tgid) else {
        return false;
    };
    if tg.threads.is_empty() {
        return false;
    }
    if tg
        .threads
        .iter()
        .any(|&tid| signals.waited(tid).contains(sig))
    {
        return true;
    }
    tg.threads.iter().all(|&tid| {
        procs
            .process(tid)
            .is_some_and(|rec| SigSet::from_raw(rec.sigmask).contains(sig))
    })
}

fn record_unmasked_group_wakes(
    procs: &ProcessTable,
    signals: &SignalTable,
    tgid: TaskId,
    sig: u32,
    action: SigAction,
    outcome: &mut SignalSendOutcome,
) {
    // Ordinary signals must not wake threads in a job-control-stopped group; only SIGKILL
    // (or SIGCONT via `apply_job_control_side_effects`) acts on a stopped process.
    if signals.is_group_stopped(tgid) && sig != SIGKILL {
        return;
    }
    let Some(tg) = procs.thread_group(tgid) else {
        return;
    };
    for &tid in &tg.threads {
        if sig != SIGKILL && outcome.resumed_tids.contains(&tid) {
            continue;
        }
        if let Some(rec) = procs.process(tid) {
            let blocked = SigSet::from_raw(rec.sigmask);
            let is_waited = signals.waited(tid).contains(sig);
            if !rec.task.is_terminal()
                && should_wake_for_signal(sig, blocked, action, is_waited, false)
            {
                push_unique(&mut outcome.wake_tids, tid);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Signal delivery helper
// ---------------------------------------------------------------------------

/// Dequeues and delivers the highest-priority unmasked pending signal for `tid`.
///
/// - `SIGKILL` and `SIGSTOP` are always delivered unmasked before all other signals.
/// - Ignored signals (including `SIG_DFL` ignore) are discarded in-place and delivery continues.
/// - Caught signals push an aligned [`RtSigFrame`] onto the user stack via
///   `write_user_bytes_with_cow` (resolving demand-zero and post-`fork` CoW stack pages,
///   preserving the 128-byte red zone), require `SA_RESTORER`, update `sigmask` (unless
///   `SA_NODEFER`), reset `sa_handler` to `SIG_DFL` if `SA_RESETHAND`, and redirect
///   `RIP`/`RSP`/`RDI`/`RSI`/`RDX` cleanly (`RSI` always points at `siginfo`).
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
    deliver_signal_inner(
        frame,
        procs,
        signals,
        tid,
        None,
        alloc,
        ofd_hook,
        None,
        None,
        0,
        &mut |_, _, _, _, _| {},
    )
}

/// Like [`deliver_pending_signal`], additionally accepting an optional alternate signal stack
/// (honored when `SA_ONSTACK` is set) and an optional saved signal mask override to store into
/// `ucontext.uc_sigmask` (used when `ppoll` wakes with a temporary signal mask).
#[allow(clippy::too_many_arguments)]
pub fn deliver_pending_signal_with_options<F: VerifiedFrame>(
    frame: &mut F,
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tid: TaskId,
    alloc: &mut FrameAllocator,
    ofd_hook: &mut impl OfdRefHook,
    alt_stack: Option<SigStack>,
    saved_sigmask_override: Option<u64>,
) -> Result<SignalDelivery, Errno> {
    deliver_signal_inner(
        frame,
        procs,
        signals,
        tid,
        None,
        alloc,
        ofd_hook,
        alt_stack,
        saved_sigmask_override,
        0,
        &mut |_, _, _, _, _| {},
    )
}

/// Like [`deliver_pending_signal_with_options`], also serializing `xsave_ctx_id`'s XSAVE state
/// into a 64-byte-aligned Linux `_fpstate_64` buffer on the signal stack when supported by the
/// frame backend.
#[allow(clippy::too_many_arguments)]
pub fn deliver_pending_signal_with_xsave<F: VerifiedFrame>(
    frame: &mut F,
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tid: TaskId,
    alloc: &mut FrameAllocator,
    ofd_hook: &mut impl OfdRefHook,
    alt_stack: Option<SigStack>,
    saved_sigmask_override: Option<u64>,
    xsave_ctx_id: u64,
) -> Result<SignalDelivery, Errno> {
    deliver_pending_signal_with_xsave_and_hook(
        frame,
        procs,
        signals,
        tid,
        alloc,
        ofd_hook,
        alt_stack,
        saved_sigmask_override,
        xsave_ctx_id,
        |_, _, _, _, _| {},
    )
}

/// Like [`deliver_pending_signal_with_xsave`], invoking `before_terminate` strictly before any
/// fatal `procs.terminate_by_signal(...)` teardown (including default fatal signals like `SIGKILL`
/// and frame-fault fatal `SIGSEGV`) so callers can walk robust futex lists while user VMAs are
/// still live.
#[allow(clippy::too_many_arguments)]
pub fn deliver_pending_signal_with_xsave_and_hook<F: VerifiedFrame, H: OfdRefHook>(
    frame: &mut F,
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tid: TaskId,
    alloc: &mut FrameAllocator,
    ofd_hook: &mut H,
    alt_stack: Option<SigStack>,
    saved_sigmask_override: Option<u64>,
    xsave_ctx_id: u64,
    mut before_terminate: impl FnMut(&mut ProcessTable, &mut F, &mut FrameAllocator, &mut H, TaskId),
) -> Result<SignalDelivery, Errno> {
    deliver_signal_inner(
        frame,
        procs,
        signals,
        tid,
        None,
        alloc,
        ofd_hook,
        alt_stack,
        saved_sigmask_override,
        xsave_ctx_id,
        &mut before_terminate,
    )
}

#[allow(clippy::too_many_arguments)]
fn deliver_signal_inner<F: VerifiedFrame, H: OfdRefHook>(
    frame: &mut F,
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tid: TaskId,
    mut forced: Option<QueuedSignal>,
    alloc: &mut FrameAllocator,
    ofd_hook: &mut H,
    alt_stack: Option<SigStack>,
    saved_sigmask_override: Option<u64>,
    xsave_ctx_id: u64,
    before_terminate: &mut impl FnMut(&mut ProcessTable, &mut F, &mut FrameAllocator, &mut H, TaskId),
) -> Result<SignalDelivery, Errno> {
    let (tgid, asid, as_id, sighand, ppid, uid) = {
        let rec = procs.process(tid).ok_or(Errno::ESRCH)?;
        (
            rec.task.tgid,
            rec.task.asid(),
            rec.addr_space,
            rec.sighand,
            rec.ppid,
            rec.creds.uid,
        )
    };

    loop {
        let old_mask = SigSet::from_raw(procs.sigmask(tid)?);
        let this_forced = forced.is_some();
        let queued = if let Some(sig) = forced.take() {
            sig
        } else if signals.is_group_stopped(tgid) {
            // While a thread group is job-control-stopped, only SIGKILL may be delivered.
            if let Some(kill_sig) = signals.dequeue_kill_for_task(tid, tgid) {
                sync_group_pending_masks(procs, signals, tgid);
                kill_sig
            } else {
                // Re-stop a sibling that woke from an unrelated wait while the group is stopped.
                let mut restopped = false;
                if let Some(task) = procs.task_mut(tid) {
                    if task.state == TaskState::Runnable {
                        task.state = TaskState::Blocked;
                        if let Some(set) = signals.stopped_groups.get_mut(&tgid) {
                            set.insert(tid);
                        }
                        restopped = true;
                    }
                }
                if restopped {
                    return Ok(SignalDelivery::Stopped {
                        sig: SIGSTOP,
                        parent_notify: None,
                        stopped_tids: alloc::vec![tid],
                        woken_waiters: Vec::new(),
                    });
                }
                return Ok(SignalDelivery::None);
            }
        } else {
            let Some(q) = signals.dequeue_for_task(tid, tgid, old_mask) else {
                sync_task_pending_mask(procs, signals, tid);
                return Ok(SignalDelivery::None);
            };
            sync_group_pending_masks(procs, signals, tgid);
            q
        };

        let sig = queued.sig;
        let action = signals.action(sighand, sig)?;

        // Uncatchable signals bypass user dispositions unconditionally.
        if sig == SIGKILL {
            before_terminate(procs, frame, alloc, ofd_hook, tgid);
            let exit_outcome = procs.terminate_by_signal(
                frame.user_space_mut(),
                alloc,
                tgid,
                SIGKILL,
                false,
                ofd_hook,
            )?;
            if let Some((notify_ppid, SIGCHLD)) = exit_outcome.parent_notify_signal {
                let _ = notify_parent_sigchld(
                    procs,
                    signals,
                    tgid,
                    notify_ppid,
                    uid,
                    CLD_KILLED,
                    SIGKILL as i32,
                );
            }
            return Ok(SignalDelivery::Terminated {
                sig,
                core_dump: false,
                exit_outcome,
            });
        }
        if sig == SIGSTOP {
            let (parent_notify, stopped_tids) =
                stop_thread_group(procs, signals, tgid, ppid, uid, SIGSTOP);
            return Ok(SignalDelivery::Stopped {
                sig,
                parent_notify,
                stopped_tids,
                woken_waiters: procs.set_job_event(tgid, JobEvent::Stopped(sig)),
            });
        }

        if action.is_ignored() {
            continue;
        }

        if action.is_default() {
            // Protect PID 1 (init) from non-forced default-action signals (except SIGKILL/SIGSTOP).
            if !this_forced && tgid == init_pid() {
                continue;
            }
            match default_action(sig).unwrap_or(DefaultAction::Terminate) {
                DefaultAction::Ignore => continue,
                // Nobody could continue it.
                DefaultAction::Stop
                    if procs
                        .pgid(tgid)
                        .is_some_and(|pgid| procs.is_orphaned_group(pgid)) =>
                {
                    continue
                }
                DefaultAction::Stop => {
                    let (parent_notify, stopped_tids) =
                        stop_thread_group(procs, signals, tgid, ppid, uid, sig);
                    return Ok(SignalDelivery::Stopped {
                        sig,
                        parent_notify,
                        stopped_tids,
                        woken_waiters: procs.set_job_event(tgid, JobEvent::Stopped(sig)),
                    });
                }
                DefaultAction::Continue => {
                    let (parent_notify, woken_tids) =
                        continue_thread_group(procs, signals, tgid, ppid, uid);
                    if woken_tids.is_empty() && parent_notify.is_none() {
                        continue;
                    }
                    return Ok(SignalDelivery::Continued {
                        sig,
                        parent_notify,
                        woken_tids,
                        woken_waiters: procs.set_job_event(tgid, JobEvent::Continued),
                    });
                }
                DefaultAction::Terminate => {
                    before_terminate(procs, frame, alloc, ofd_hook, tgid);
                    let exit_outcome = procs.terminate_by_signal(
                        frame.user_space_mut(),
                        alloc,
                        tgid,
                        sig,
                        false,
                        ofd_hook,
                    )?;
                    if let Some((notify_ppid, SIGCHLD)) = exit_outcome.parent_notify_signal {
                        let _ = notify_parent_sigchld(
                            procs,
                            signals,
                            tgid,
                            notify_ppid,
                            uid,
                            CLD_KILLED,
                            sig as i32,
                        );
                    }
                    return Ok(SignalDelivery::Terminated {
                        sig,
                        core_dump: false,
                        exit_outcome,
                    });
                }
                DefaultAction::TerminateCore => {
                    before_terminate(procs, frame, alloc, ofd_hook, tgid);
                    let exit_outcome = procs.terminate_by_signal(
                        frame.user_space_mut(),
                        alloc,
                        tgid,
                        sig,
                        true,
                        ofd_hook,
                    )?;
                    if let Some((notify_ppid, SIGCHLD)) = exit_outcome.parent_notify_signal {
                        let _ = notify_parent_sigchld(
                            procs,
                            signals,
                            tgid,
                            notify_ppid,
                            uid,
                            CLD_DUMPED,
                            sig as i32,
                        );
                    }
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
            return terminate_delivery_fault(
                frame,
                procs,
                signals,
                tgid,
                uid,
                sig,
                SignalFaultReason::MissingRestorer,
                alloc,
                ofd_hook,
                before_terminate,
            );
        }
        if !is_valid_user_addr(action.sa_handler) {
            return terminate_delivery_fault(
                frame,
                procs,
                signals,
                tgid,
                uid,
                sig,
                SignalFaultReason::InvalidHandlerAddress,
                alloc,
                ofd_hook,
                before_terminate,
            );
        }
        if !is_valid_user_addr(action.sa_restorer) {
            return terminate_delivery_fault(
                frame,
                procs,
                signals,
                tgid,
                uid,
                sig,
                SignalFaultReason::InvalidRestorerAddress,
                alloc,
                ofd_hook,
                before_terminate,
            );
        }

        let mut saved_regs = procs.process(tid).ok_or(Errno::ESRCH)?.task.regs;
        if let Some(nr) = signals.restart_nr.take() {
            if flags.contains(SigFlags::RESTART) {
                rewind_to_syscall(&mut saved_regs, nr);
            }
        }
        let already_on_alt = alt_stack.is_some_and(|ss| {
            if (ss.ss_flags & SS_DISABLE) != 0 || ss.ss_sp == 0 || ss.ss_size == 0 {
                return false;
            }
            ss.ss_sp
                .checked_add(ss.ss_size)
                .is_some_and(|ss_end| saved_regs.rsp >= ss.ss_sp && saved_regs.rsp < ss_end)
        });
        let use_alt_stack = flags.contains(SigFlags::ONSTACK)
            && !already_on_alt
            && alt_stack.is_some_and(|ss| {
                (ss.ss_flags & SS_DISABLE) == 0 && ss.ss_sp != 0 && ss.ss_size != 0
            });
        // Read and encode optional XSAVE state if backend exposes per-task XSAVE slots.
        let fpstate_bytes: Option<Vec<u8>> = if xsave_ctx_id != 0 {
            let mut raw_xsave = alloc::vec![0u8; FPSTATE_MAX_SIZE];
            match frame
                .user_space_mut()
                .read_task_xsave(xsave_ctx_id, &mut raw_xsave)
            {
                Ok(len) if (FPSTATE_MIN_SIZE..=FPSTATE_MAX_SIZE).contains(&len) => {
                    encode_fpstate_64(&raw_xsave[..len]).ok()
                }
                _ => None,
            }
        } else {
            None
        };

        let compute_frame_and_fp = |top_va: u64, min_va: u64| -> Option<(u64, u64)> {
            if let Some(ref fpb) = fpstate_bytes {
                let fp_va = top_va.checked_sub(fpb.len() as u64)? & !(FPSTATE_ALIGN as u64 - 1);
                if fp_va < min_va || fp_va < PAGE_SIZE {
                    return None;
                }
                let payload_size = (RT_SIGFRAME_SIZE - size_of::<u64>()) as u64;
                let payload_va = fp_va.checked_sub(payload_size)? & !0xFu64;
                let va = payload_va.checked_sub(size_of::<u64>() as u64)?;
                if va >= min_va
                    && va >= PAGE_SIZE
                    && validate_user_range(va, RT_SIGFRAME_SIZE).is_ok()
                    && validate_user_range(fp_va, fpb.len()).is_ok()
                {
                    Some((va, fp_va))
                } else {
                    None
                }
            } else {
                let payload_size = (RT_SIGFRAME_SIZE - size_of::<u64>()) as u64;
                let payload_va = top_va.checked_sub(payload_size)? & !0xFu64;
                let va = payload_va.checked_sub(size_of::<u64>() as u64)?;
                if va >= min_va
                    && va >= PAGE_SIZE
                    && validate_user_range(va, RT_SIGFRAME_SIZE).is_ok()
                {
                    Some((va, 0))
                } else {
                    None
                }
            }
        };

        let frame_fp_opt = if use_alt_stack {
            let ss = alt_stack.unwrap();
            ss.ss_sp
                .checked_add(ss.ss_size)
                .and_then(|top| compute_frame_and_fp(top & !0xFu64, ss.ss_sp))
        } else if already_on_alt {
            // Nested signal while already on alt stack: verify frame fits inside `[ss_sp, ss_end)`.
            let ss = alt_stack.unwrap();
            let ss_end = ss.ss_sp.checked_add(ss.ss_size);
            match (saved_regs.rsp.checked_sub(RED_ZONE_SIZE), ss_end) {
                (Some(sp), Some(top)) if sp <= top => compute_frame_and_fp(sp, ss.ss_sp),
                _ => None,
            }
        } else {
            saved_regs
                .rsp
                .checked_sub(RED_ZONE_SIZE)
                .and_then(|sp| compute_frame_and_fp(sp, PAGE_SIZE))
        };
        let Some((frame_va, fpstate_va)) = frame_fp_opt else {
            return terminate_delivery_fault(
                frame,
                procs,
                signals,
                tgid,
                uid,
                sig,
                SignalFaultReason::StackOverflowOrUnaligned,
                alloc,
                ofd_hook,
                before_terminate,
            );
        };

        let frame_sigmask = saved_sigmask_override
            .map(SigSet::from_raw)
            .unwrap_or(old_mask);
        let mut sigframe =
            RtSigFrame::new(action.sa_restorer, queued.info, &saved_regs, frame_sigmask);
        sigframe.ucontext.uc_mcontext.fpstate = fpstate_va;
        if let Some(mut ss) = alt_stack {
            if use_alt_stack || already_on_alt {
                ss.ss_flags |= 1; // SS_ONSTACK
            }
            sigframe.ucontext.uc_stack = ss;
        }
        let bytes = sigframe.to_le_bytes();
        let copy_res = {
            let (_, vmas, _) = procs.addr_space_mut(as_id).ok_or(Errno::EINVAL)?;
            let mut r = write_user_bytes_with_cow(
                frame.user_space_mut(),
                alloc,
                vmas,
                asid,
                frame_va,
                &bytes,
            );
            if r.is_ok() {
                if let Some(ref fpb) = fpstate_bytes {
                    r = write_user_bytes_with_cow(
                        frame.user_space_mut(),
                        alloc,
                        vmas,
                        asid,
                        fpstate_va,
                        fpb,
                    );
                }
            }
            r
        };
        if let Err(err) = copy_res {
            return terminate_delivery_fault(
                frame,
                procs,
                signals,
                tgid,
                uid,
                sig,
                SignalFaultReason::FrameCopyFailed(err),
                alloc,
                ofd_hook,
                before_terminate,
            );
        }

        // Frame copy succeeded; commit mask update, SA_RESETHAND, and register redirection.
        let mut new_mask = old_mask.block(action.sa_mask);
        if !flags.contains(SigFlags::NODEFER) {
            new_mask = new_mask.block(SigSet::from_signal(sig));
        }
        if flags.contains(SigFlags::RESETHAND) {
            let mut reset = action;
            reset.sa_handler = SIG_DFL;
            let _ = signals.set_action(sighand, sig, reset);
        }

        let rec = procs.process_mut(tid).ok_or(Errno::ESRCH)?;
        rec.sigmask = new_mask.bits();
        rec.task.regs.rip = action.sa_handler;
        rec.task.regs.rsp = frame_va;
        rec.task.regs.rdi = sig as u64;
        // Linux x86-64 always populates `RSI` with `siginfo_ptr` regardless of `SA_SIGINFO`.
        rec.task.regs.rsi = frame_va + RT_SIGFRAME_SIGINFO_OFFSET;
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

#[allow(clippy::too_many_arguments)]
fn terminate_delivery_fault<F: VerifiedFrame, H: OfdRefHook>(
    frame: &mut F,
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tgid: TaskId,
    uid: u32,
    sig: u32,
    reason: SignalFaultReason,
    alloc: &mut FrameAllocator,
    ofd_hook: &mut H,
    before_terminate: &mut impl FnMut(&mut ProcessTable, &mut F, &mut FrameAllocator, &mut H, TaskId),
) -> Result<SignalDelivery, Errno> {
    before_terminate(procs, frame, alloc, ofd_hook, tgid);
    let exit_outcome =
        procs.terminate_by_signal(frame.user_space_mut(), alloc, tgid, SIGSEGV, true, ofd_hook)?;
    if let Some((notify_ppid, SIGCHLD)) = exit_outcome.parent_notify_signal {
        let _ = notify_parent_sigchld(
            procs,
            signals,
            tgid,
            notify_ppid,
            uid,
            CLD_DUMPED,
            SIGSEGV as i32,
        );
    }
    Ok(SignalDelivery::Faulted {
        sig,
        reason,
        exit_outcome,
    })
}

fn notify_parent_sigchld(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    child_tgid: TaskId,
    ppid: TaskId,
    child_uid: u32,
    si_code: i32,
    si_status: i32,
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
    let info = SigInfo::for_child(child_tgid, child_uid, si_code, si_status);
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
    stop_sig: u32,
) -> (Option<(TaskId, u32)>, Vec<TaskId>) {
    let mut stopped_tids = Vec::new();
    let tids: Vec<TaskId> = procs
        .thread_group(tgid)
        .map(|tg| tg.threads.iter().copied().collect())
        .unwrap_or_default();
    let has_live_thread = tids
        .iter()
        .any(|&tid| procs.task(tid).is_some_and(|t| !t.is_terminal()));
    if has_live_thread {
        let entry = signals.stopped_groups.entry(tgid).or_default();
        for tid in tids {
            if let Some(task) = procs.task_mut(tid) {
                if task.state == TaskState::Runnable {
                    task.state = TaskState::Blocked;
                    entry.insert(tid);
                    stopped_tids.push(tid);
                }
            }
        }
    }
    let parent_notify = notify_parent_sigchld(
        procs,
        signals,
        tgid,
        ppid,
        uid,
        CLD_STOPPED,
        stop_sig as i32,
    );
    (parent_notify, stopped_tids)
}

fn continue_thread_group(
    procs: &mut ProcessTable,
    signals: &mut SignalTable,
    tgid: TaskId,
    ppid: TaskId,
    uid: u32,
) -> (Option<(TaskId, u32)>, Vec<TaskId>) {
    let Some(stopped_tids) = signals.stopped_groups.remove(&tgid) else {
        return (None, Vec::new());
    };
    let mut woken_tids = Vec::new();
    for tid in stopped_tids {
        if let Some(task) = procs.task_mut(tid) {
            if task.state == TaskState::Blocked {
                task.state = TaskState::Runnable;
                woken_tids.push(tid);
            }
        }
    }
    let group_tids: Vec<TaskId> = procs
        .thread_group(tgid)
        .map(|tg| tg.threads.iter().copied().collect())
        .unwrap_or_default();
    for tid in group_tids {
        let is_live = procs.task(tid).is_some_and(|task| !task.is_terminal());
        if is_live && has_signal_to_take(procs, signals, tid) {
            push_unique(&mut woken_tids, tid);
        }
    }
    let parent_notify = notify_parent_sigchld(
        procs,
        signals,
        tgid,
        ppid,
        uid,
        CLD_CONTINUED,
        SIGCONT as i32,
    );
    (parent_notify, woken_tids)
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd_table::{FDTable, DEFAULT_MAX_FDS};
    use crate::process::NoopOfdRefHook;
    use crate::vm_mappings::{MmapFlags, VmMapSet};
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
    }

    impl TestEnv {
        fn new() -> Self {
            let frame = MockFrame::new(MockConfig::default());
            let (base, len) = frame.user_space().untyped_ram_range();
            let alloc = FrameAllocator::new(base, len).unwrap();
            Self {
                frame,
                alloc,
                procs: ProcessTable::new(),
                signals: SignalTable::new(),
            }
        }

        fn register_with_vmas(
            &mut self,
            pid: u32,
            ppid: u32,
            asid: u16,
            creds: Credentials,
            stack_pages: u64,
            fault_in: bool,
        ) -> TaskId {
            let pid_id = TaskId::new(pid).unwrap();
            let ppid_id = TaskId::new(ppid).unwrap();
            let stack_top = STACK_BASE + stack_pages * PAGE_SIZE;
            let regs = UserRegs {
                rax: 0x1111_2222_3333_4444,
                rbx: 0xAAAA_BBBB_CCCC_DDDD,
                rcx: 0x0102_0304_0506_0708,
                rdx: 0x1020_3040_5060_7080,
                rsi: 0x2222_3333_4444_5555,
                rdi: 0x6666_7777_8888_9999,
                rbp: stack_top - 0x40,
                rsp: stack_top - 0x20,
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
            let mut vmas = VmMapSet::new();
            let rw = ProtFlags::READ.union(ProtFlags::WRITE);
            let flags = MmapFlags::PRIVATE
                .union(MmapFlags::ANONYMOUS)
                .union(MmapFlags::FIXED);
            vmas.mmap(
                self.frame.user_space_mut(),
                &mut self.alloc,
                asid,
                STACK_BASE,
                stack_pages * PAGE_SIZE,
                rw,
                flags,
            )
            .unwrap();
            vmas.mmap(
                self.frame.user_space_mut(),
                &mut self.alloc,
                asid,
                DATA_VA,
                PAGE_SIZE,
                rw,
                flags,
            )
            .unwrap();
            if fault_in {
                for p in 0..stack_pages {
                    crate::process::ensure_user_writable_with_cow(
                        self.frame.user_space_mut(),
                        &mut self.alloc,
                        &mut vmas,
                        asid,
                        STACK_BASE + p * PAGE_SIZE,
                        1,
                    )
                    .unwrap();
                }
                crate::process::ensure_user_writable_with_cow(
                    self.frame.user_space_mut(),
                    &mut self.alloc,
                    &mut vmas,
                    asid,
                    DATA_VA,
                    1,
                )
                .unwrap();
            }
            self.procs
                .register_process(
                    pid_id,
                    ppid_id,
                    asid,
                    vmas,
                    FDTable::new(DEFAULT_MAX_FDS),
                    regs,
                    creds,
                )
                .unwrap();
            pid_id
        }

        fn add_process(&mut self, pid: u32, ppid: u32, asid: u16, creds: Credentials) -> TaskId {
            self.register_with_vmas(pid, ppid, asid, creds, 1, true)
        }

        fn add_process_demand_zero(
            &mut self,
            pid: u32,
            ppid: u32,
            asid: u16,
            creds: Credentials,
            stack_pages: u64,
        ) -> TaskId {
            self.register_with_vmas(pid, ppid, asid, creds, stack_pages, false)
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
                    &mut env.alloc,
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
                    &mut env.alloc,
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
                    &mut env.alloc,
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
                    &mut env.alloc,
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
                &mut env.alloc,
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

        // Replacing returns previous action; sa_mask strips KILL/STOP and unknown sa_flags.
        let act2 = caught_action(
            HANDLER_VA + 0x100,
            RESTORER_VA,
            SA_RESTORER | SA_SIGINFO | 0x0000_0F00,
            SigSet::from_raw(
                SigSet::sig_bit(SIGUSR2).unwrap()
                    | SigSet::sig_bit(SIGKILL).unwrap()
                    | SigSet::sig_bit(SIGSTOP).unwrap(),
            ),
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
                &mut env.alloc,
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

        // Unmapped oldact leaves existing sanitized disposition untouched.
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
                &mut env.alloc,
                pid,
                SIGUSR1 as i32,
                DATA_VA,
                bad_old,
                SIGSET_SIZE
            ),
            Err(Errno::EFAULT)
        );
        let expected_act2 = caught_action(
            HANDLER_VA + 0x100,
            RESTORER_VA,
            SA_RESTORER | SA_SIGINFO,
            SigSet::from_signal(SIGUSR2),
        );
        let sighand = env.procs.process(pid).unwrap().sighand;
        assert_eq!(env.signals.action(sighand, SIGUSR1), Ok(expected_act2));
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
                &mut env.alloc,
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
                &mut env.alloc,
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

        // Check System V AMD64 ABI & Linux rt_sigframe invariants on handler entry.
        assert_eq!(frame_va % 16, 8);
        assert!(frame_va + RT_SIGFRAME_SIZE as u64 <= saved_regs.rsp - RED_ZONE_SIZE);
        assert_eq!(RT_SIGFRAME_UCONTEXT_OFFSET, 8);
        assert_eq!(RT_SIGFRAME_SIGINFO_OFFSET, 312);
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

        // Simulate handler reading ucontext/siginfo & returning into sa_restorer (popping pretcode).
        let mut frame_bytes = [0u8; RT_SIGFRAME_SIZE];
        env.frame
            .user_space()
            .copy_from_user(1, frame_va, &mut frame_bytes)
            .unwrap();
        let mut decoded = RtSigFrame::from_le_bytes(&frame_bytes);
        assert_eq!(decoded.pretcode, RESTORER_VA);
        assert_eq!(decoded.magic, RT_SIGFRAME_MAGIC);
        assert_eq!(decoded.ucontext.uc_mcontext.cs, USER_CS);
        assert_eq!(decoded.ucontext.uc_stack.ss_flags, SS_DISABLE);
        let si = SigInfo::from_le_bytes(&decoded.siginfo);
        assert_eq!(si.si_signo, SIGUSR1 as i32);
        assert_eq!(si.si_code, SI_USER);
        assert_eq!(si.si_pid, pid.get() as i32);

        // Inject SIGKILL/SIGSTOP bits into uc_sigmask and AC/TF/IOPL/NT/RF/VM into rflags to
        // confirm rt_sigreturn strips them safely while restoring normal flags.
        decoded.ucontext.uc_sigmask = decoded
            .ucontext
            .uc_sigmask
            .union(SigSet::from_signal(SIGKILL))
            .union(SigSet::from_signal(SIGSTOP));
        let forbidden_rflags = 0x0007_7100; // VM | RF | NT | IOPL | TF | AC
        decoded.ucontext.uc_mcontext.rflags |= forbidden_rflags;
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
        assert_eq!(after_regs.rflags & forbidden_rflags, 0);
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

        // SA_RESETHAND resets sa_handler to SIG_DFL.
        assert_eq!(
            env.signals.action(sighand, SIGUSR1).unwrap().sa_handler,
            SIG_DFL
        );
        assert!(env.signals.action(sighand, SIGUSR1).unwrap().is_default());
    }

    #[test]
    fn missing_restorer_and_bad_sigreturn_frame_fault_cleanly() {
        let mut env = TestEnv::new();
        let _init = env.add_process(1, 1, 1, Credentials::default());
        let pid = env.add_process(2, 1, 2, Credentials::default());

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
                assert!(exit_outcome.group_became_zombie);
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

        // Spawn a thread in p2's thread group (PID 1 is protected from uncaught default signals).
        let mut args = crate::process::CloneArgs::fork();
        args.flags = crate::process::CLONE_VM
            | crate::process::CLONE_THREAD
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND;
        args.exit_signal = 0;
        let t1 = env
            .procs
            .clone3(env.frame.user_space_mut(), &mut env.alloc, p2, &args)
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
                p2.get() as i32,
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
                p2.get() as i32,
                t1.get() as i32,
                65
            ),
            Err(Errno::EINVAL)
        );

        // tgid mismatch (t1 belongs to p2, not p1) -> ESRCH.
        assert_eq!(
            tgkill(
                &mut env.procs,
                &mut env.signals,
                p1,
                p1.get() as i32,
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
                p2.get() as i32,
                t1.get() as i32,
                0
            ),
            Ok(0)
        );
        assert!(!env.signals.pending_mask(t1, p2).contains(SIGUSR1));

        // Real tgkill delivers only to thread t1, not leader p2.
        assert_eq!(
            tgkill(
                &mut env.procs,
                &mut env.signals,
                p1,
                p2.get() as i32,
                t1.get() as i32,
                SIGUSR1 as i32
            ),
            Ok(0)
        );
        assert!(env.signals.pending_mask(t1, p2).contains(SIGUSR1));
        assert!(!env.signals.pending_mask(p2, p2).contains(SIGUSR1));
    }

    #[test]
    fn tkill_validates_args_permissions_pid1_and_delivers_to_target_thread() {
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let user_a = Credentials {
            uid: 1000,
            euid: 1000,
            suid: 1000,
            gid: 1000,
            egid: 1000,
            sgid: 1000,
        };
        let user_b = Credentials {
            uid: 2000,
            euid: 2000,
            suid: 2000,
            gid: 2000,
            egid: 2000,
            sgid: 2000,
        };
        let p1 = env.add_process(1, 1, 1, root);
        let p2 = env.add_process(2, 1, 2, user_b);
        let p3 = env.add_process(3, 1, 3, user_a);
        let t1 = env
            .procs
            .clone3(
                env.frame.user_space_mut(),
                &mut env.alloc,
                p2,
                &crate::process::CloneArgs::thread(0, 0, 0),
            )
            .unwrap();

        // Invalid tid / sig -> EINVAL.
        assert_eq!(
            tkill(&mut env.procs, &mut env.signals, p1, 0, SIGUSR1 as i32),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            tkill(&mut env.procs, &mut env.signals, p1, -1, SIGUSR1 as i32),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            tkill(&mut env.procs, &mut env.signals, p1, t1.get() as i32, -1),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            tkill(&mut env.procs, &mut env.signals, p1, t1.get() as i32, 65),
            Err(Errno::EINVAL)
        );

        // Non-existent tid -> ESRCH.
        assert_eq!(
            tkill(&mut env.procs, &mut env.signals, p1, 9999, SIGUSR1 as i32),
            Err(Errno::ESRCH)
        );

        // Non-root UID mismatch -> EPERM.
        assert_eq!(
            tkill(
                &mut env.procs,
                &mut env.signals,
                p3,
                t1.get() as i32,
                SIGUSR1 as i32
            ),
            Err(Errno::EPERM)
        );

        // sig == 0 liveness probe succeeds without queueing.
        assert_eq!(
            tkill(&mut env.procs, &mut env.signals, p1, t1.get() as i32, 0),
            Ok(0)
        );
        assert!(!env.signals.pending_mask(t1, p2).contains(SIGUSR1));

        // PID 1 is protected from uncaught default-action signals via tkill.
        assert_eq!(
            tkill(
                &mut env.procs,
                &mut env.signals,
                p1,
                p1.get() as i32,
                SIGUSR1 as i32
            ),
            Ok(0)
        );
        assert!(!env.signals.pending_mask(p1, p1).contains(SIGUSR1));

        // Terminal/zombie task -> ESRCH.
        let p4 = env.add_process(5, 1, 5, root);
        env.procs.process_mut(p4).unwrap().task.state = crate::task::TaskState::Exited(0);
        assert_eq!(
            tkill(
                &mut env.procs,
                &mut env.signals,
                p1,
                p4.get() as i32,
                SIGUSR1 as i32
            ),
            Err(Errno::ESRCH)
        );

        // Real tkill delivers only to thread t1 (not leader p2) with SI_TKILL and wake_tids.
        let out = tkill_with_outcome(
            &mut env.procs,
            &mut env.signals,
            p1,
            t1.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();
        assert_eq!(out.delivered, 1);
        assert!(out.wake_tids.contains(&t1));
        assert!(env.signals.pending_mask(t1, p2).contains(SIGUSR1));
        assert!(!env.signals.pending_mask(p2, p2).contains(SIGUSR1));
        let queued = env
            .signals
            .pending_by_task
            .get_mut(&t1)
            .unwrap()
            .take_signal(SIGUSR1)
            .unwrap();
        assert_eq!(queued.info.si_code, SI_TKILL);
        assert_eq!(queued.info.si_pid, p1.get() as i32);
    }

    #[test]
    fn sigcont_without_a_handler_wakes_only_the_thread_that_waits_for_it() {
        let mut env = TestEnv::new();
        let sender = env.add_process(1, 1, 1, Credentials::default());
        let target = env.add_process(2, 1, 2, Credentials::default());
        let cont = SigSet::from_signal(SIGCONT);
        type Send = fn(&mut TestEnv, TaskId, TaskId) -> SignalSendOutcome;
        let senders: [Send; 4] = [
            |env, from, to| {
                let (pid, sig) = (to.get() as i32, SIGCONT as i32);
                kill_with_outcome(&mut env.procs, &mut env.signals, from, pid, sig).unwrap()
            },
            |env, from, to| {
                let (tid, sig) = (to.get() as i32, SIGCONT as i32);
                tkill_with_outcome(&mut env.procs, &mut env.signals, from, tid, sig).unwrap()
            },
            |env, _, to| {
                let info = SigInfo::for_kernel(SIGCONT);
                send_signal_group(&mut env.procs, &mut env.signals, to, SIGCONT, info).unwrap()
            },
            |env, _, to| {
                let info = SigInfo::for_kernel(SIGCONT);
                send_signal_task(&mut env.procs, &mut env.signals, to, SIGCONT, info).unwrap()
            },
        ];
        for (i, send) in senders.into_iter().enumerate() {
            for blocked in [SigSet::EMPTY, cont] {
                env.procs.set_sigmask(target, blocked.bits()).unwrap();
                for (waited, woken) in [
                    (SigSet::EMPTY, alloc::vec![]),
                    (SigSet::from_signal(SIGUSR1), alloc::vec![]),
                    (cont, alloc::vec![target]),
                ] {
                    env.signals.set_waited(target, waited);
                    let sent = send(&mut env, sender, target);
                    assert_eq!(sent.wake_tids, woken, "sender {i}, waits for {waited:?}");
                    let taken = take_waited_signal(&mut env.procs, &mut env.signals, target, cont);
                    assert_eq!(taken.map(|sig| sig.sig), Some(SIGCONT));
                }
            }
        }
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
    fn terminal_stops_need_a_parent_that_can_continue() {
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let parent = env.add_process(1, 1, 1, root);
        let child = env.add_process(2, 1, 2, root);
        let stop = |env: &mut TestEnv, sig: u32| {
            let pid = child.get() as i32;
            kill(&mut env.procs, &mut env.signals, parent, pid, sig as i32).unwrap();
            let delivery = deliver_pending_signal(
                &mut env.frame,
                &mut env.procs,
                &mut env.signals,
                child,
                &mut env.alloc,
                &mut NoopOfdRefHook,
            );
            matches!(delivery, Ok(SignalDelivery::Stopped { sig: s, .. }) if s == sig)
        };

        // The parent is in another session, so the group of the child is orphaned.
        env.procs.thread_group_mut(child).unwrap().sid = child;
        for sig in [SIGTSTP, SIGTTIN, SIGTTOU] {
            assert!(!stop(&mut env, sig));
        }
        assert!(stop(&mut env, SIGSTOP));
        assert!(!stop(&mut env, SIGCONT));
        env.procs.thread_group_mut(child).unwrap().sid = parent;
        assert!(stop(&mut env, SIGTSTP));
        assert!(env.signals.is_group_stopped(child));

        let sent = send_signal_process_group(&mut env.procs, &mut env.signals, child, SIGCONT);
        assert_eq!((sent.delivered, sent.resumed_tids), (1, alloc::vec![child]));
        let sent = send_signal_process_group(&mut env.procs, &mut env.signals, parent, SIGKILL);
        assert_eq!((sent.delivered, sent.wake_tids), (1, alloc::vec![parent]));
    }

    #[test]
    fn stop_continue_and_sa_nocldstop_behavior() {
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let parent = env.add_process(1, 1, 1, root);
        let child = env.add_process(2, 1, 2, root);

        // Spawn a sibling thread in child that is parked in an unrelated wait (`Blocked`).
        let mut t_args = crate::process::CloneArgs::fork();
        t_args.flags = crate::process::CLONE_VM
            | crate::process::CLONE_THREAD
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND;
        t_args.exit_signal = 0;
        let blocked_sib = env
            .procs
            .clone3(env.frame.user_space_mut(), &mut env.alloc, child, &t_args)
            .unwrap();
        env.procs.task_mut(blocked_sib).unwrap().state = TaskState::Blocked;

        // Install a caught SIGCHLD handler on parent so stop/continue notifications are queued.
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

        // SIGSTOP stops runnable child threads even if blocked, notifying parent with CLD_STOPPED.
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
                stopped_tids: alloc::vec![child],
                woken_waiters: Vec::new(),
            }
        );
        assert!(env.signals.is_group_stopped(child));
        assert!(env.signals.is_task_stopped(child, child));
        assert!(!env.signals.is_task_stopped(child, blocked_sib));
        assert_eq!(env.procs.task(child).unwrap().state, TaskState::Blocked);
        assert!(env.signals.pending_mask(parent, parent).contains(SIGCHLD));
        // Consume CLD_STOPPED from parent so we can verify CLD_CONTINUED arrives independently.
        let q_stop = env
            .signals
            .dequeue_for_task(parent, parent, SigSet::EMPTY)
            .unwrap();
        assert_eq!((q_stop.sig, q_stop.info.si_code), (SIGCHLD, CLD_STOPPED));

        // SIGCONT without SA_NOCLDSTOP resumes ONLY child (not blocked_sib) and emits CLD_CONTINUED.
        let cont_out = kill_with_outcome(
            &mut env.procs,
            &mut env.signals,
            parent,
            child.get() as i32,
            SIGCONT as i32,
        )
        .unwrap();
        assert!(!env.signals.is_group_stopped(child));
        assert_eq!(env.procs.task(child).unwrap().state, TaskState::Runnable);
        assert_eq!(
            env.procs.task(blocked_sib).unwrap().state,
            TaskState::Blocked
        );
        assert!(cont_out.resumed_tids.contains(&child));
        assert!(!cont_out.resumed_tids.contains(&blocked_sib));
        assert!(cont_out.wake_tids.is_empty());
        assert_eq!(
            cont_out.parent_notifications,
            alloc::vec![(parent, SIGCHLD)]
        );
        let q_cont = env
            .signals
            .dequeue_for_task(parent, parent, SigSet::EMPTY)
            .unwrap();
        assert_eq!((q_cont.sig, q_cont.info.si_code), (SIGCHLD, CLD_CONTINUED));

        // tgkill_with_outcome with uncaught SIGCONT must not wake a non-stopped Blocked sibling.
        let tg_cont_out = tgkill_with_outcome(
            &mut env.procs,
            &mut env.signals,
            parent,
            child.get() as i32,
            blocked_sib.get() as i32,
            SIGCONT as i32,
        )
        .unwrap();
        assert!(tg_cont_out.resumed_tids.is_empty());
        assert!(tg_cont_out.wake_tids.is_empty());

        // With SA_NOCLDSTOP, stop/continue suppress parent notification.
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
                stopped_tids: alloc::vec![child],
                woken_waiters: Vec::new(),
            }
        );

        // SIGKILL while stopped wakes the stopped task and terminates the group cleanly.
        let kill_out = kill_with_outcome(
            &mut env.procs,
            &mut env.signals,
            parent,
            child.get() as i32,
            SIGKILL as i32,
        )
        .unwrap();
        assert!(!env.signals.is_group_stopped(child));
        assert_eq!(env.procs.task(child).unwrap().state, TaskState::Runnable);
        assert!(kill_out.resumed_tids.contains(&child));
        assert!(kill_out.wake_tids.contains(&child));
        let term = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            child,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert!(matches!(
            term,
            SignalDelivery::Terminated { sig: SIGKILL, .. }
        ));
    }

    #[test]
    fn sigkill_preempts_blocked_and_standard_signals_and_terminates_group() {
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let _init = env.add_process(1, 1, 1, root);
        let p2 = env.add_process(2, 1, 2, root);
        env.procs.set_sigmask(p2, u64::MAX).unwrap();

        kill(
            &mut env.procs,
            &mut env.signals,
            p2,
            p2.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();
        kill(
            &mut env.procs,
            &mut env.signals,
            p2,
            p2.get() as i32,
            SIGKILL as i32,
        )
        .unwrap();

        let res = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            p2,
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
                assert_eq!(exit_outcome.terminated_tids, alloc::vec![p2]);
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
            suid: 1000,
            sgid: 1000,
        };
        let uid2 = Credentials {
            uid: 2000,
            gid: 2000,
            euid: 2000,
            egid: 2000,
            suid: 2000,
            sgid: 2000,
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
        let _init = env.add_process(1, 1, 1, root);
        let p1 = env.add_process(2, 1, 2, root);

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

    #[test]
    fn cow_and_demand_zero_stack_and_page_boundary_frame() {
        // 1. Demand-zero stack (2 pages) and demand-zero DATA_VA: oldact, oldset, and delivery
        //    resolve untouched demand-zero pages without spurious EFAULT / SIGSEGV.
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let _init = env.add_process(1, 1, 1, root);
        let p2 = env.add_process_demand_zero(2, 1, 2, root, 2);

        // oldact / oldset on untouched demand-zero DATA_VA succeed.
        assert_eq!(
            sys_rt_sigaction(
                &mut env.frame,
                &mut env.procs,
                &mut env.signals,
                &mut env.alloc,
                p2,
                SIGUSR1 as i32,
                0,
                DATA_VA,
                SIGSET_SIZE
            ),
            Ok(0)
        );
        assert_eq!(
            sys_rt_sigprocmask(
                &mut env.frame,
                &mut env.procs,
                &mut env.alloc,
                p2,
                SIG_SETMASK,
                0,
                DATA_VA + 64,
                SIGSET_SIZE
            ),
            Ok(0)
        );

        // Position RSP in page 1 so `frame_va` straddles the page boundary between page 0 and page 1.
        let boundary_rsp = STACK_BASE + PAGE_SIZE + 0x100;
        env.procs.process_mut(p2).unwrap().task.regs.rsp = boundary_rsp;
        let act = caught_action(HANDLER_VA, RESTORER_VA, SA_RESTORER, SigSet::EMPTY);
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            p2,
            SIGUSR1 as i32,
            Some(act),
            SIGSET_SIZE,
        )
        .unwrap();
        kill(
            &mut env.procs,
            &mut env.signals,
            p2,
            p2.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();
        let delivered = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            p2,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        let frame_va = match delivered {
            SignalDelivery::HandlerInvoked { frame_va, .. } => frame_va,
            other => panic!("expected HandlerInvoked on demand-zero boundary stack, got {other:?}"),
        };
        assert!(frame_va < STACK_BASE + PAGE_SIZE);
        assert!(frame_va + RT_SIGFRAME_SIZE as u64 > STACK_BASE + PAGE_SIZE);
        assert_eq!(
            env.procs.process(p2).unwrap().task.regs.rsi,
            frame_va + RT_SIGFRAME_SIGINFO_OFFSET
        );
        assert_eq!(
            env.procs.process(p2).unwrap().task.regs.rdx,
            frame_va + RT_SIGFRAME_UCONTEXT_OFFSET
        );
        env.procs.process_mut(p2).unwrap().task.regs.rsp = frame_va + 8;
        sys_rt_sigreturn(&mut env.frame, &mut env.procs, p2).unwrap();
        assert_eq!(env.procs.process(p2).unwrap().task.regs.rsp, boundary_rsp);

        // 2. Post-fork CoW stack and DATA_VA: delivering signals in BOTH parent and child breaks
        //    CoW cleanly without corrupting each other's stack frames.
        let p2_sh = env.procs.process(p2).unwrap().sighand;
        let child = env
            .procs
            .fork_process(env.frame.user_space_mut(), &mut env.alloc, p2)
            .unwrap();
        let child_sh = env.procs.process(child).unwrap().sighand;
        env.signals.fork_sighand(p2_sh, child_sh);

        // Write oldact/oldset onto post-fork CoW DATA_VA in child.
        assert_eq!(
            sys_rt_sigaction(
                &mut env.frame,
                &mut env.procs,
                &mut env.signals,
                &mut env.alloc,
                child,
                SIGUSR1 as i32,
                0,
                DATA_VA + 128,
                SIGSET_SIZE
            ),
            Ok(0)
        );
        assert_eq!(
            sys_rt_sigprocmask(
                &mut env.frame,
                &mut env.procs,
                &mut env.alloc,
                child,
                SIG_SETMASK,
                0,
                DATA_VA + 192,
                SIGSET_SIZE
            ),
            Ok(0)
        );

        kill(
            &mut env.procs,
            &mut env.signals,
            p2,
            p2.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();
        kill(
            &mut env.procs,
            &mut env.signals,
            child,
            child.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();
        let parent_del = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            p2,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        let child_del = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            child,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert!(matches!(parent_del, SignalDelivery::HandlerInvoked { .. }));
        assert!(matches!(child_del, SignalDelivery::HandlerInvoked { .. }));
    }

    #[test]
    fn kernel_senders_force_signal_exec_reset_and_init_protection() {
        // 1. sanitize_user_rflags clears AC, TF, NT, IOPL, RF, VM and keeps IF | 0x2.
        assert_eq!(sanitize_user_rflags(0x0004_3100), 0x0202);
        assert_eq!(sanitize_user_rflags(0x0007_7100), 0x0202);
        assert_eq!(sanitize_user_rflags(0x0004_0246), 0x0246);

        let mut env = TestEnv::new();
        let root = Credentials::default();
        let init = env.add_process(1, 1, 1, root);
        let p2 = env.add_process(2, 1, 2, root);

        // 2. PID 1 is protected from uncaught default-action signals via kill/tgkill.
        assert_eq!(
            kill(
                &mut env.procs,
                &mut env.signals,
                p2,
                init.get() as i32,
                SIGKILL as i32
            ),
            Ok(0)
        );
        assert_eq!(
            tgkill(
                &mut env.procs,
                &mut env.signals,
                p2,
                init.get() as i32,
                init.get() as i32,
                SIGTERM as i32
            ),
            Ok(0)
        );
        assert_eq!(env.signals.pending_mask(init, init), SigSet::EMPTY);

        // 3. reset_on_exec resets caught handlers to SIG_DFL while preserving SIG_IGN.
        let p2_sh = env.procs.process(p2).unwrap().sighand;
        let caught = caught_action(HANDLER_VA, RESTORER_VA, SA_RESTORER, SigSet::EMPTY);
        let ign = SigAction {
            sa_handler: SIG_IGN,
            ..SigAction::DEFAULT
        };
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            p2,
            SIGUSR1 as i32,
            Some(caught),
            SIGSET_SIZE,
        )
        .unwrap();
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            p2,
            SIGUSR2 as i32,
            Some(ign),
            SIGSET_SIZE,
        )
        .unwrap();
        env.signals.reset_on_exec(p2_sh);
        assert_eq!(env.signals.action(p2_sh, SIGUSR1), Ok(SigAction::DEFAULT));
        assert_eq!(env.signals.action(p2_sh, SIGUSR2), Ok(ign));

        // 4. Kernel send_signal_task / send_signal_group and force_signal.
        let init_chld = caught_action(HANDLER_VA, RESTORER_VA, SA_RESTORER, SigSet::EMPTY);
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            init,
            SIGCHLD as i32,
            Some(init_chld),
            SIGSET_SIZE,
        )
        .unwrap();
        let sg = send_signal_group(
            &mut env.procs,
            &mut env.signals,
            p2,
            SIGUSR1,
            SigInfo::for_kill(SIGUSR1, init, 0),
        )
        .unwrap();
        assert_eq!(sg.delivered, 1);
        assert_eq!(sg.wake_tids, alloc::vec![p2]);
        let st = send_signal_task(
            &mut env.procs,
            &mut env.signals,
            p2,
            SIGPIPE,
            SigInfo::for_fault(SIGPIPE, SI_KERNEL, 0),
        )
        .unwrap();
        assert_eq!(st.delivered, 1);

        // force_signal unblocks and resets ignored SIGSEGV to default, terminating p2 and notifying
        // parent init with CLD_DUMPED.
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            p2,
            SIGSEGV as i32,
            Some(ign),
            SIGSET_SIZE,
        )
        .unwrap();
        env.procs
            .set_sigmask(p2, SigSet::from_signal(SIGSEGV).bits())
            .unwrap();
        let forced = force_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            p2,
            SIGSEGV,
            SigInfo::for_fault(SIGSEGV, 1, 0xDEAD_BEEF),
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert!(matches!(
            forced,
            SignalDelivery::Terminated {
                sig: SIGSEGV,
                core_dump: true,
                ..
            }
        ));
        let chld = env
            .signals
            .dequeue_for_task(init, init, SigSet::EMPTY)
            .unwrap();
        assert_eq!((chld.sig, chld.info.si_code), (SIGCHLD, CLD_DUMPED));
    }

    #[test]
    fn real_uid_permission_ignores_target_euid() {
        let mut env = TestEnv::new();
        let caller_creds = Credentials {
            uid: 1000,
            gid: 1000,
            euid: 1000,
            egid: 1000,
            suid: 1000,
            sgid: 1000,
        };
        let target_creds = Credentials {
            uid: 2000,
            gid: 2000,
            euid: 1000, // temporarily seteuid(1000) must NOT grant caller permission
            egid: 2000,
            suid: 2000,
            sgid: 2000,
        };
        let caller = env.add_process(1, 1, 1, caller_creds);
        let target = env.add_process(2, 1, 2, target_creds);
        assert_eq!(
            kill(
                &mut env.procs,
                &mut env.signals,
                caller,
                target.get() as i32,
                SIGUSR1 as i32
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            tgkill(
                &mut env.procs,
                &mut env.signals,
                caller,
                target.get() as i32,
                target.get() as i32,
                SIGUSR1 as i32
            ),
            Err(Errno::EPERM)
        );
    }

    #[test]
    fn sigcont_may_go_to_any_process_of_the_session() {
        let mut env = TestEnv::new();
        let creds = |uid| Credentials {
            uid,
            euid: uid,
            suid: uid,
            ..Credentials::default()
        };
        let caller = env.add_process(1, 1, 1, creds(1000));
        let target = env.add_process(2, 1, 2, creds(2000));
        let mut send = |sid: TaskId, sig: u32| {
            env.procs.thread_group_mut(target).unwrap().sid = sid;
            let pid = target.get() as i32;
            let by_kill = kill(&mut env.procs, &mut env.signals, caller, pid, sig as i32);
            let by_tkill = tkill(&mut env.procs, &mut env.signals, caller, pid, sig as i32);
            assert_eq!(by_kill.is_ok(), by_tkill.is_ok());
            by_kill.map(|_| ())
        };
        assert_eq!(send(caller, SIGCONT), Ok(()));
        assert_eq!(send(caller, SIGUSR1), Err(Errno::EPERM));
        assert_eq!(send(target, SIGCONT), Err(Errno::EPERM));
    }

    #[test]
    fn stopped_group_blocks_ordinary_signals_until_sigcont() {
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let parent = env.add_process(1, 1, 1, root);
        let child = env.add_process(2, 1, 2, root);

        // Spawn a sibling initially Blocked (e.g., in wait4/epoll).
        let mut t_args = crate::process::CloneArgs::fork();
        t_args.flags = crate::process::CLONE_VM
            | crate::process::CLONE_THREAD
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND;
        t_args.exit_signal = 0;
        let sib = env
            .procs
            .clone3(env.frame.user_space_mut(), &mut env.alloc, child, &t_args)
            .unwrap();
        env.procs.task_mut(sib).unwrap().state = TaskState::Blocked;

        // Install caught SIGCHLD on parent so we can inspect si_status on stop/continue.
        let chld_act = caught_action(HANDLER_VA, RESTORER_VA, SA_RESTORER, SigSet::EMPTY);
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            parent,
            SIGCHLD as i32,
            Some(chld_act),
            SIGSET_SIZE,
        )
        .unwrap();

        // Stop child group.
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
        assert!(matches!(
            stopped,
            SignalDelivery::Stopped { sig: SIGSTOP, .. }
        ));
        let q_stop = env
            .signals
            .dequeue_for_task(parent, parent, SigSet::EMPTY)
            .unwrap();
        assert_eq!(
            (q_stop.sig, q_stop.info.si_code, q_stop.info.si_status),
            (SIGCHLD, CLD_STOPPED, SIGSTOP as i32)
        );
        // Verify si_status survives LE round-trip.
        assert_eq!(
            SigInfo::from_le_bytes(&q_stop.info.to_le_bytes()).si_status,
            SIGSTOP as i32
        );

        // Ordinary signals (SIGTERM via kill, SIGUSR1 via tgkill) return empty wake_tids.
        let term_out = kill_with_outcome(
            &mut env.procs,
            &mut env.signals,
            parent,
            child.get() as i32,
            SIGTERM as i32,
        )
        .unwrap();
        assert!(term_out.wake_tids.is_empty());
        let usr1_out = tgkill_with_outcome(
            &mut env.procs,
            &mut env.signals,
            parent,
            child.get() as i32,
            child.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();
        assert!(usr1_out.wake_tids.is_empty());

        // Delivery while stopped must NOT deliver SIGUSR1 or SIGTERM.
        assert_eq!(
            deliver_pending_signal(
                &mut env.frame,
                &mut env.procs,
                &mut env.signals,
                child,
                &mut env.alloc,
                &mut NoopOfdRefHook,
            )
            .unwrap(),
            SignalDelivery::None
        );
        assert!(env.signals.pending_mask(child, child).contains(SIGTERM));
        assert!(env.signals.pending_mask(child, child).contains(SIGUSR1));

        // A sibling waking from an unrelated wait while the group is stopped gets re-stopped.
        env.procs.task_mut(sib).unwrap().state = TaskState::Runnable;
        let restop = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            sib,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert_eq!(
            restop,
            SignalDelivery::Stopped {
                sig: SIGSTOP,
                parent_notify: None,
                stopped_tids: alloc::vec![sib],
                woken_waiters: Vec::new(),
            }
        );
        assert_eq!(env.procs.task(sib).unwrap().state, TaskState::Blocked);

        // SIGCONT resumes both child and re-stopped sib, emitting CLD_CONTINUED with SIGCONT status.
        let cont_out = kill_with_outcome(
            &mut env.procs,
            &mut env.signals,
            parent,
            child.get() as i32,
            SIGCONT as i32,
        )
        .unwrap();
        assert!(cont_out.resumed_tids.contains(&child));
        assert!(cont_out.resumed_tids.contains(&sib));
        assert!(cont_out.wake_tids.is_empty());
        let q_cont = env
            .signals
            .dequeue_for_task(parent, parent, SigSet::EMPTY)
            .unwrap();
        assert_eq!(
            (q_cont.sig, q_cont.info.si_code, q_cont.info.si_status),
            (SIGCHLD, CLD_CONTINUED, SIGCONT as i32)
        );

        // Now queued SIGUSR1 (10 < SIGTERM 15) is delivered cleanly.
        let delivered = deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            child,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert!(matches!(
            delivered,
            SignalDelivery::Terminated { sig: SIGUSR1, .. }
        ));
    }

    #[test]
    fn pid1_protected_from_kernel_senders_and_default_delivery() {
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let init = env.add_process(1, 1, 1, root);
        let p2 = env.add_process(2, 1, 2, root);

        // Kernel senders drop uncaught non-uncatchable signals targeting PID 1.
        assert_eq!(
            send_signal_task(
                &mut env.procs,
                &mut env.signals,
                init,
                SIGPIPE,
                SigInfo::for_fault(SIGPIPE, SI_KERNEL, 0),
            )
            .unwrap()
            .delivered,
            1
        );
        assert_eq!(
            send_signal_group(
                &mut env.procs,
                &mut env.signals,
                init,
                SIGTERM,
                SigInfo::for_kill(SIGTERM, p2, 0),
            )
            .unwrap()
            .delivered,
            1
        );
        assert_eq!(env.signals.pending_mask(init, init), SigSet::EMPTY);
        assert_eq!(
            deliver_pending_signal(
                &mut env.frame,
                &mut env.procs,
                &mut env.signals,
                init,
                &mut env.alloc,
                &mut NoopOfdRefHook,
            )
            .unwrap(),
            SignalDelivery::None
        );

        // Caught signal queued for init, then disposition reset to SIG_DFL before delivery:
        // delivery must skip the default action and keep init alive.
        let caught = caught_action(HANDLER_VA, RESTORER_VA, SA_RESTORER, SigSet::EMPTY);
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            init,
            SIGUSR1 as i32,
            Some(caught),
            SIGSET_SIZE,
        )
        .unwrap();
        send_signal_task(
            &mut env.procs,
            &mut env.signals,
            init,
            SIGUSR1,
            SigInfo::for_kill(SIGUSR1, p2, 0),
        )
        .unwrap();
        assert!(env.signals.pending_mask(init, init).contains(SIGUSR1));
        rt_sigaction(
            &mut env.procs,
            &mut env.signals,
            init,
            SIGUSR1 as i32,
            Some(SigAction::DEFAULT),
            SIGSET_SIZE,
        )
        .unwrap();
        assert_eq!(
            deliver_pending_signal(
                &mut env.frame,
                &mut env.procs,
                &mut env.signals,
                init,
                &mut env.alloc,
                &mut NoopOfdRefHook,
            )
            .unwrap(),
            SignalDelivery::None
        );
        assert_eq!(env.procs.task(init).unwrap().state, TaskState::Runnable);

        // Default-disposition SIGCONT on a non-stopped group continues loop and returns None.
        send_signal_group(
            &mut env.procs,
            &mut env.signals,
            p2,
            SIGCONT,
            SigInfo::for_kill(SIGCONT, init, 0),
        )
        .unwrap();
        assert_eq!(
            deliver_pending_signal(
                &mut env.frame,
                &mut env.procs,
                &mut env.signals,
                p2,
                &mut env.alloc,
                &mut NoopOfdRefHook,
            )
            .unwrap(),
            SignalDelivery::None
        );

        // force_signal remains lethal on PID 1.
        let forced = force_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            init,
            SIGSEGV,
            SigInfo::for_fault(SIGSEGV, 1, 0x1234),
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert!(matches!(
            forced,
            SignalDelivery::Terminated {
                sig: SIGSEGV,
                core_dump: true,
                ..
            }
        ));
    }

    #[test]
    fn sigcont_wakes_parked_sibling_with_pending_signal_and_rt_sigchld_value() {
        // 1. SI_QUEUE (si_code <= 0) on SIGCHLD preserves si_value across LE codec.
        let pid = TaskId::new(7).unwrap();
        let rt_chld = SigInfo::for_rt(SIGCHLD, pid, 1000, 0xCAFE_BABE_1234_5678);
        let decoded = SigInfo::from_le_bytes(&rt_chld.to_le_bytes());
        assert_eq!(decoded.si_code, SI_QUEUE);
        assert_eq!(decoded.si_value, 0xCAFE_BABE_1234_5678);
        assert_eq!(decoded.si_status, 0);

        // 2. Parked sibling (not in `stopped_groups`) receives thread-directed tgkill while
        //    group is stopped -> empty wake_tids at send time, woken by SIGCONT.
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let init = env.add_process(1, 1, 1, root);
        let child = env.add_process(2, 1, 2, root);

        let mut t_args = crate::process::CloneArgs::fork();
        t_args.flags = crate::process::CLONE_VM
            | crate::process::CLONE_THREAD
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND;
        t_args.exit_signal = 0;
        let sib = env
            .procs
            .clone3(env.frame.user_space_mut(), &mut env.alloc, child, &t_args)
            .unwrap();
        env.procs.task_mut(sib).unwrap().state = TaskState::Blocked;

        // Stop child (sib stays Blocked and is NOT in stopped_groups).
        kill(
            &mut env.procs,
            &mut env.signals,
            init,
            child.get() as i32,
            SIGSTOP as i32,
        )
        .unwrap();
        deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            child,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert!(env.signals.is_group_stopped(child));
        assert!(!env.signals.is_task_stopped(child, sib));

        // Thread-directed SIGUSR1 on parked sib while stopped -> not woken yet.
        let tg_out = tgkill_with_outcome(
            &mut env.procs,
            &mut env.signals,
            init,
            child.get() as i32,
            sib.get() as i32,
            SIGUSR1 as i32,
        )
        .unwrap();
        assert!(tg_out.wake_tids.is_empty());

        // SIGCONT resumes child AND includes parked sib in wake_tids (no lost wakeup).
        let cont_out = kill_with_outcome(
            &mut env.procs,
            &mut env.signals,
            init,
            child.get() as i32,
            SIGCONT as i32,
        )
        .unwrap();
        assert!(cont_out.resumed_tids.contains(&child));
        assert!(!cont_out.resumed_tids.contains(&sib));
        assert!(!cont_out.wake_tids.contains(&child));
        assert!(cont_out.wake_tids.contains(&sib));
        // Clear pending SIGUSR1 so we can also test group-directed SIGTERM while child blocks it.
        env.signals.pending_by_task.remove(&sib);

        // 3. Group-directed SIGTERM while child blocks SIGTERM and sib does not.
        env.procs
            .set_sigmask(child, SigSet::from_signal(SIGTERM).bits())
            .unwrap();
        kill(
            &mut env.procs,
            &mut env.signals,
            init,
            child.get() as i32,
            SIGSTOP as i32,
        )
        .unwrap();
        deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            child,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        let grp_out = kill_with_outcome(
            &mut env.procs,
            &mut env.signals,
            init,
            child.get() as i32,
            SIGTERM as i32,
        )
        .unwrap();
        assert!(grp_out.wake_tids.is_empty());
        let cont_out2 = kill_with_outcome(
            &mut env.procs,
            &mut env.signals,
            init,
            child.get() as i32,
            SIGCONT as i32,
        )
        .unwrap();
        assert!(cont_out2.resumed_tids.contains(&child));
        assert!(!cont_out2.resumed_tids.contains(&sib));
        assert!(!cont_out2.wake_tids.contains(&child));
        assert!(cont_out2.wake_tids.contains(&sib));

        // 4. PID 1 stopped via kernel sender can still be continued via send_signal_group.
        send_signal_task(
            &mut env.procs,
            &mut env.signals,
            init,
            SIGSTOP,
            SigInfo::for_fault(SIGSTOP, SI_KERNEL, 0),
        )
        .unwrap();
        deliver_pending_signal(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            init,
            &mut env.alloc,
            &mut NoopOfdRefHook,
        )
        .unwrap();
        assert!(env.signals.is_group_stopped(init));
        let init_cont = send_signal_group(
            &mut env.procs,
            &mut env.signals,
            init,
            SIGCONT,
            SigInfo::for_fault(SIGCONT, SI_KERNEL, 0),
        )
        .unwrap();
        assert!(!env.signals.is_group_stopped(init));
        assert!(init_cont.resumed_tids.contains(&init));
        assert!(init_cont.wake_tids.is_empty());
        assert_eq!(env.procs.task(init).unwrap().state, TaskState::Runnable);
    }

    #[test]
    fn fpstate_round_trip_preserves_xmm_ymm_and_rejects_corrupt_pointers() {
        let mut env = TestEnv::new();
        let init = env.add_process(1, 1, 1, Credentials::default());
        let asid = env.procs.task(init).unwrap().asid();
        let ctx_id = 7u64;

        // Register SIGUSR1 handler with SA_RESTORER.
        let sighand = env.procs.process(init).unwrap().sighand;
        env.signals
            .set_action(
                sighand,
                SIGUSR1,
                SigAction {
                    sa_handler: HANDLER_VA,
                    sa_flags: SA_RESTORER,
                    sa_restorer: RESTORER_VA,
                    sa_mask: SigSet::EMPTY,
                },
            )
            .unwrap();

        // Seed task XSAVE slot (AVX 832-byte layout) with distinctive XMM0, YMM0 upper, and MXCSR.
        let mut orig_xsave = alloc::vec![0u8; 832];
        orig_xsave[0..2].copy_from_slice(&DEFAULT_FCW.to_le_bytes());
        let custom_mxcsr: u32 = 0x1f80 | 0x20; // PE sticky bit set
        orig_xsave[FXSAVE_MXCSR_OFFSET..FXSAVE_MXCSR_OFFSET + 4]
            .copy_from_slice(&custom_mxcsr.to_le_bytes());
        orig_xsave[FXSAVE_MXCSR_MASK_OFFSET..FXSAVE_MXCSR_MASK_OFFSET + 4]
            .copy_from_slice(&0xffffu32.to_le_bytes());
        // XMM0 sits at offset 160 in FXSAVE area.
        let xmm0 = [
            0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x01,
        ];
        orig_xsave[160..176].copy_from_slice(&xmm0);
        // XSAVE header xstate_bv = X87 | SSE | AVX (0x7).
        orig_xsave[FPSTATE_XSAVE_HEADER_OFFSET..FPSTATE_XSAVE_HEADER_OFFSET + 8]
            .copy_from_slice(&0x7u64.to_le_bytes());
        // YMM0_H sits at offset 576 in standard AVX layout.
        let ymm0_hi = [0xa5u8; 16];
        orig_xsave[576..592].copy_from_slice(&ymm0_hi);
        env.frame
            .user_space_mut()
            .write_task_xsave(ctx_id, &orig_xsave)
            .unwrap();

        // Deliver SIGUSR1 with XSAVE context.
        send_signal_task(
            &mut env.procs,
            &mut env.signals,
            init,
            SIGUSR1,
            SigInfo::for_fault(SIGUSR1, SI_USER, 0),
        )
        .unwrap();
        let frame_va = match deliver_pending_signal_with_xsave(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            init,
            &mut env.alloc,
            &mut NoopOfdRefHook,
            None,
            None,
            ctx_id,
        )
        .unwrap()
        {
            SignalDelivery::HandlerInvoked { frame_va, .. } => frame_va,
            other => panic!("expected HandlerInvoked, got {other:?}"),
        };

        // Inspect serialized frame and fpstate alignment/magic.
        let mut raw_frame = [0u8; RT_SIGFRAME_SIZE];
        env.frame
            .user_space()
            .copy_from_user(asid, frame_va, &mut raw_frame)
            .unwrap();
        let sf = RtSigFrame::from_le_bytes(&raw_frame);
        let fp_va = sf.ucontext.uc_mcontext.fpstate;
        assert_ne!(fp_va, 0);
        assert_eq!(fp_va & (FPSTATE_ALIGN as u64 - 1), 0);

        let mut fp_raw = alloc::vec![0u8; 832 + 4];
        env.frame
            .user_space()
            .copy_from_user(asid, fp_va, &mut fp_raw)
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(
                fp_raw[FPSTATE_SW_RESERVED_OFFSET..FPSTATE_SW_RESERVED_OFFSET + 4]
                    .try_into()
                    .unwrap()
            ),
            FP_XSTATE_MAGIC1
        );
        assert_eq!(
            u32::from_le_bytes(fp_raw[832..836].try_into().unwrap()),
            FP_XSTATE_MAGIC2
        );

        // Clobber live XSAVE slot to simulate signal handler modifying XMM/YMM/MXCSR.
        let mut clobbered = orig_xsave.clone();
        clobbered[160..176].fill(0xde);
        clobbered[576..592].fill(0xad);
        clobbered[FXSAVE_MXCSR_OFFSET..FXSAVE_MXCSR_OFFSET + 4]
            .copy_from_slice(&DEFAULT_MXCSR.to_le_bytes());
        env.frame
            .user_space_mut()
            .write_task_xsave(ctx_id, &clobbered)
            .unwrap();

        // Simulate ret-to-restorer advancing RSP by 8 before sys_rt_sigreturn.
        env.procs.task_mut(init).unwrap().regs.rsp = frame_va + 8;

        // First verify corrupt fpstate rejections (without mutating live state).
        // 1. Unaligned pointer.
        let mut bad_sf = sf;
        bad_sf.ucontext.uc_mcontext.fpstate = fp_va + 8;
        env.frame
            .user_space_mut()
            .copy_to_user(asid, frame_va, &bad_sf.to_le_bytes())
            .unwrap();
        assert_eq!(
            sys_rt_sigreturn_with_xsave(&mut env.frame, &mut env.procs, init, ctx_id),
            Err(SigreturnError::BadFrame(
                SignalFaultReason::InvalidRestoredContext
            ))
        );

        // 2. Out-of-bounds kernel pointer.
        bad_sf.ucontext.uc_mcontext.fpstate = 0xffff_8000_0000_0000;
        env.frame
            .user_space_mut()
            .copy_to_user(asid, frame_va, &bad_sf.to_le_bytes())
            .unwrap();
        assert_eq!(
            sys_rt_sigreturn_with_xsave(&mut env.frame, &mut env.procs, init, ctx_id),
            Err(SigreturnError::BadFrame(
                SignalFaultReason::InvalidRestoredContext
            ))
        );

        // 3. Corrupt magic2.
        env.frame
            .user_space_mut()
            .copy_to_user(asid, frame_va, &raw_frame)
            .unwrap();
        env.frame
            .user_space_mut()
            .copy_to_user(asid, fp_va + 832, &0xdead_beefu32.to_le_bytes())
            .unwrap();
        assert_eq!(
            sys_rt_sigreturn_with_xsave(&mut env.frame, &mut env.procs, init, ctx_id),
            Err(SigreturnError::BadFrame(
                SignalFaultReason::InvalidRestoredContext
            ))
        );

        // Restore valid magic2 and perform real round-trip sigreturn.
        env.frame
            .user_space_mut()
            .copy_to_user(asid, fp_va + 832, &FP_XSTATE_MAGIC2.to_le_bytes())
            .unwrap();
        sys_rt_sigreturn_with_xsave(&mut env.frame, &mut env.procs, init, ctx_id).unwrap();

        let mut restored = alloc::vec![0u8; 832];
        let n = env
            .frame
            .user_space_mut()
            .read_task_xsave(ctx_id, &mut restored)
            .unwrap();
        assert_eq!(n, 832);
        assert_eq!(restored, orig_xsave);
    }

    #[test]
    fn sigreturn_write_task_xsave_error_preserves_regs_and_sigmask() {
        let mut env = TestEnv::new();
        let init = env.add_process(1, 1, 1, Credentials::default());
        let asid = env.procs.task(init).unwrap().asid();
        let ctx_id = 11u64;

        let sighand = env.procs.process(init).unwrap().sighand;
        env.signals
            .set_action(
                sighand,
                SIGUSR1,
                SigAction {
                    sa_handler: HANDLER_VA,
                    sa_flags: SA_RESTORER,
                    sa_restorer: RESTORER_VA,
                    sa_mask: SigSet::EMPTY,
                },
            )
            .unwrap();

        let mut orig_xsave = alloc::vec![0u8; 832];
        orig_xsave[0..2].copy_from_slice(&DEFAULT_FCW.to_le_bytes());
        orig_xsave[FXSAVE_MXCSR_OFFSET..FXSAVE_MXCSR_OFFSET + 4]
            .copy_from_slice(&DEFAULT_MXCSR.to_le_bytes());
        orig_xsave[FXSAVE_MXCSR_MASK_OFFSET..FXSAVE_MXCSR_MASK_OFFSET + 4]
            .copy_from_slice(&0xffffu32.to_le_bytes());
        orig_xsave[FPSTATE_XSAVE_HEADER_OFFSET..FPSTATE_XSAVE_HEADER_OFFSET + 8]
            .copy_from_slice(&0x3u64.to_le_bytes());
        env.frame
            .user_space_mut()
            .write_task_xsave(ctx_id, &orig_xsave)
            .unwrap();

        send_signal_task(
            &mut env.procs,
            &mut env.signals,
            init,
            SIGUSR1,
            SigInfo::for_fault(SIGUSR1, SI_USER, 0),
        )
        .unwrap();
        let frame_va = match deliver_pending_signal_with_xsave(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            init,
            &mut env.alloc,
            &mut NoopOfdRefHook,
            None,
            None,
            ctx_id,
        )
        .unwrap()
        {
            SignalDelivery::HandlerInvoked { frame_va, .. } => frame_va,
            other => panic!("expected HandlerInvoked, got {other:?}"),
        };

        // Read frame and stamp nonzero xcomp_bv (offset 520) into the serialized user fpstate.
        let mut raw_frame = [0u8; RT_SIGFRAME_SIZE];
        env.frame
            .user_space()
            .copy_from_user(asid, frame_va, &mut raw_frame)
            .unwrap();
        let sf = RtSigFrame::from_le_bytes(&raw_frame);
        let fp_va = sf.ucontext.uc_mcontext.fpstate;
        assert_ne!(fp_va, 0);
        env.frame
            .user_space_mut()
            .copy_to_user(asid, fp_va + 520, &1u64.to_le_bytes())
            .unwrap();

        // Snapshot regs and sigmask before calling sigreturn with an invalid xcomp_bv fpstate.
        let handler_rsp = frame_va + 8;
        let handler_mask = env.procs.sigmask(init).unwrap() | (1u64 << (SIGUSR2 - 1));
        env.procs.task_mut(init).unwrap().regs.rsp = handler_rsp;
        env.procs.task_mut(init).unwrap().regs.rax = 0xCAFE_BABE;
        env.procs.set_sigmask(init, handler_mask).unwrap();
        let regs_before = env.procs.task(init).unwrap().regs;

        // MockUserSpace::write_task_xsave rejects xcomp_bv != 0 -> BadFrame(InvalidRestoredContext)
        // and MUST NOT restore mctx GPRs or uc_sigmask!
        assert_eq!(
            sys_rt_sigreturn_with_xsave(&mut env.frame, &mut env.procs, init, ctx_id),
            Err(SigreturnError::BadFrame(
                SignalFaultReason::InvalidRestoredContext
            ))
        );
        assert_eq!(env.procs.task(init).unwrap().regs, regs_before);
        assert_eq!(env.procs.sigmask(init).unwrap(), handler_mask);
    }

    #[test]
    fn sigreturn_mxcsr_reserved_bit_preserves_regs_and_sigmask() {
        let mut env = TestEnv::new();
        let init = env.add_process(1, 1, 1, Credentials::default());
        let asid = env.procs.task(init).unwrap().asid();
        let ctx_id = 12u64;

        let sighand = env.procs.process(init).unwrap().sighand;
        env.signals
            .set_action(
                sighand,
                SIGUSR1,
                SigAction {
                    sa_handler: HANDLER_VA,
                    sa_flags: SA_RESTORER,
                    sa_restorer: RESTORER_VA,
                    sa_mask: SigSet::EMPTY,
                },
            )
            .unwrap();

        let mut orig_xsave = alloc::vec![0u8; 832];
        orig_xsave[0..2].copy_from_slice(&DEFAULT_FCW.to_le_bytes());
        orig_xsave[FXSAVE_MXCSR_OFFSET..FXSAVE_MXCSR_OFFSET + 4]
            .copy_from_slice(&DEFAULT_MXCSR.to_le_bytes());
        orig_xsave[FXSAVE_MXCSR_MASK_OFFSET..FXSAVE_MXCSR_MASK_OFFSET + 4]
            .copy_from_slice(&0xffffu32.to_le_bytes());
        orig_xsave[FPSTATE_XSAVE_HEADER_OFFSET..FPSTATE_XSAVE_HEADER_OFFSET + 8]
            .copy_from_slice(&0x3u64.to_le_bytes());
        env.frame
            .user_space_mut()
            .write_task_xsave(ctx_id, &orig_xsave)
            .unwrap();

        send_signal_task(
            &mut env.procs,
            &mut env.signals,
            init,
            SIGUSR1,
            SigInfo::for_fault(SIGUSR1, SI_USER, 0),
        )
        .unwrap();
        let frame_va = match deliver_pending_signal_with_xsave(
            &mut env.frame,
            &mut env.procs,
            &mut env.signals,
            init,
            &mut env.alloc,
            &mut NoopOfdRefHook,
            None,
            None,
            ctx_id,
        )
        .unwrap()
        {
            SignalDelivery::HandlerInvoked { frame_va, .. } => frame_va,
            other => panic!("expected HandlerInvoked, got {other:?}"),
        };

        let mut raw_frame = [0u8; RT_SIGFRAME_SIZE];
        env.frame
            .user_space()
            .copy_from_user(asid, frame_va, &mut raw_frame)
            .unwrap();
        let fp_va = RtSigFrame::from_le_bytes(&raw_frame)
            .ucontext
            .uc_mcontext
            .fpstate;
        // Set reserved MXCSR bit (0x0001_0000) outside mxcsr_mask (0x0000_FFFF).
        let bad_mxcsr = DEFAULT_MXCSR | 0x0001_0000;
        env.frame
            .user_space_mut()
            .copy_to_user(
                asid,
                fp_va + FXSAVE_MXCSR_OFFSET as u64,
                &bad_mxcsr.to_le_bytes(),
            )
            .unwrap();

        let handler_mask = env.procs.sigmask(init).unwrap() | (1u64 << (SIGUSR2 - 1));
        env.procs.task_mut(init).unwrap().regs.rsp = frame_va + 8;
        env.procs.task_mut(init).unwrap().regs.rax = 0xDEAD_BEEF;
        env.procs.set_sigmask(init, handler_mask).unwrap();
        let regs_before = env.procs.task(init).unwrap().regs;

        assert_eq!(
            sys_rt_sigreturn_with_xsave(&mut env.frame, &mut env.procs, init, ctx_id),
            Err(SigreturnError::BadFrame(
                SignalFaultReason::InvalidRestoredContext
            ))
        );
        assert_eq!(env.procs.task(init).unwrap().regs, regs_before);
        assert_eq!(env.procs.sigmask(init).unwrap(), handler_mask);
    }

    #[test]
    fn masked_sigcont_populates_resumed_tids_without_wake_tids() {
        let mut env = TestEnv::new();
        let root = Credentials::default();
        let parent = env.add_process(1, 1, 1, root);
        let child = env.add_process(2, 1, 2, root);

        let mut t_args = crate::process::CloneArgs::fork();
        t_args.flags = crate::process::CLONE_VM
            | crate::process::CLONE_THREAD
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND;
        t_args.exit_signal = 0;
        let blocked_sib = env
            .procs
            .clone3(env.frame.user_space_mut(), &mut env.alloc, child, &t_args)
            .unwrap();
        env.procs.task_mut(blocked_sib).unwrap().state = TaskState::Blocked;

        // Block SIGCONT on child before stopping it.
        env.procs
            .set_sigmask(child, SigSet::from_signal(SIGCONT).bits())
            .unwrap();
        tkill_with_outcome(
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
        assert!(matches!(
            stopped,
            SignalDelivery::Stopped { sig: SIGSTOP, .. }
        ));
        assert!(env.signals.is_group_stopped(child));
        assert_eq!(env.procs.task(child).unwrap().state, TaskState::Blocked);

        // Sending masked SIGCONT must resume child via resumed_tids (not wake_tids),
        // leave non-stopped blocked_sib Blocked, and keep SIGCONT pending.
        let out = tkill_with_outcome(
            &mut env.procs,
            &mut env.signals,
            parent,
            child.get() as i32,
            SIGCONT as i32,
        )
        .unwrap();
        assert!(!env.signals.is_group_stopped(child));
        assert_eq!(out.resumed_tids, alloc::vec![child]);
        assert!(out.wake_tids.is_empty());
        assert_eq!(env.procs.task(child).unwrap().state, TaskState::Runnable);
        assert_eq!(
            env.procs.task(blocked_sib).unwrap().state,
            TaskState::Blocked
        );
        assert!(env.signals.pending_mask(child, child).contains(SIGCONT));
    }
}
