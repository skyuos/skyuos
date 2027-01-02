//! Process lifecycle, `clone3` (fork & threads), 63-ASID allocation, multi-task `exit` /
//! `exit_group` with bounded tear-down, and `wait4` (design §3.2, §4.2, §5).
//!
//! Enforces:
//! - At most [`MAX_USER_ASIDS`] (63) live user ASIDs (`1..=63`, `asid = 0` is never allocated).
//! - Copy-on-write process duplication via [`VmMapSet::share_cow_into`] (one resumable `MmuBatch`
//!   per ASID; neither `VmMapping` nor `VmMapSet` implements `Clone`).
//! - Explicit refcounted slabs for shared address spaces, [`FDTable`]s, and signal-handler groups
//!   (no `Rc`/`RefCell`, sequential `&self`/`&mut self` per design §4.2).
//! - Bounded `<= MMU_WORK_BUDGET` (64) tear-down steps via [`VmMapSet::teardown_step`], keeping
//!   an ASID reserved until its last PTE and frame are torn down.
//! - Complete rollback of ASIDs, PIDs, refcounts, and external OFD retains on error.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::{offset_of, size_of};

use frame_api::{VerifiedFrame, VmSpaceOps};
use hv_abi::{MAX_USER_ASIDS, PAGE_SIZE, USER_VA_LIMIT};
use snapfs_core::{FilePlace, ObjHandle};

use crate::console::{mask_exit_status, ConsoleRingWriter};
use crate::errno::Errno;
use crate::fd_table::{FDTable, OfdKind, OpenFileDesc};
use crate::file_mmap::FileCacheKey;
use crate::frame_alloc::FrameAllocator;
use crate::page_fault::{
    resolve_page_fault, PageFaultOutcome, PF_ERR_PRESENT, PF_ERR_USER, PF_ERR_WRITE,
};
use crate::proc_files::ProcTask;
use crate::runtime_syscalls::TASK_COMM_LEN;
use crate::scheduler::Scheduler;
use crate::syscall::SyscallOutcome;
use crate::task::{is_valid_user_asid, Task, TaskId, TaskState};
use crate::user_copy::{copy_from_user_chunked, validate_user_range};
use crate::vm_mappings::{align_down_page, PageSlot, VmMapSet};

/// Thread-group ID of the `init` process (PID 1), which adopts orphaned children and publishes
/// its exit status once to `ConsoleRingHeader` (`LX19`).
pub const INIT_PID_RAW: u32 = 1;

/// Minimum `struct clone_args` size (`VER0`, through `tls`).
pub const CLONE_ARGS_SIZE_VER0: usize = 64;
/// `struct clone_args` size through `set_tid_size` (`VER1`).
pub const CLONE_ARGS_SIZE_VER1: usize = 80;
/// Full `struct clone_args` size through `cgroup` (`VER2`).
pub const CLONE_ARGS_SIZE_VER2: usize = 88;

/// Byte size of Linux x86-64 `struct rusage`.
pub const RUSAGE_SIZE: usize = 144;

/// Maximum Linux standard/realtime signal number accepted in `exit_signal` / `ExitStatus`.
pub const MAX_SIGNAL: u32 = 64;

/// Default child exit signal (`SIGCHLD = 17` on x86-64 Linux).
pub const SIGCHLD: u32 = 17;
/// `SIGKILL` (`9`).
pub const SIGKILL: u32 = 9;
/// `SIGSEGV` (`11`).
pub const SIGSEGV: u32 = 11;
/// `SIGTERM` (`15`).
pub const SIGTERM: u32 = 15;

/// Share virtual memory (`VmMapSet` + ASID) between parent and child.
pub const CLONE_VM: u64 = 0x0000_0100;
/// Share filesystem information (cwd/root).
pub const CLONE_FS: u64 = 0x0000_0200;
/// Share file descriptor table (`FDTable`).
pub const CLONE_FILES: u64 = 0x0000_0400;
/// Suspend calling thread until child calls `execve` or exits (POSIX/Linux `vfork`).
pub const CLONE_VFORK: u64 = 0x0000_4000;
/// Share signal handler table (requires [`CLONE_VM`]).
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
/// Create child in the same thread group (requires [`CLONE_SIGHAND`] and `exit_signal == 0`).
pub const CLONE_THREAD: u64 = 0x0001_0000;
/// Share System V semaphore undo values (accepted as no-op; no SysV IPC per design §5).
pub const CLONE_SYSVSEM: u64 = 0x0004_0000;
/// Set child TLS (`FS` base register) to `CloneArgs::tls`.
pub const CLONE_SETTLS: u64 = 0x0008_0000;
/// Store child TID in parent memory at `CloneArgs::parent_tid`.
pub const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
/// Clear child TID to `0` at `CloneArgs::child_tid` on exit (and report for futex wake).
pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
/// Obsolete Linux flag accepted as a no-op (still passed by musl `pthread_create`).
pub const CLONE_DETACHED: u64 = 0x0040_0000;
/// Store child TID in child memory at `CloneArgs::child_tid`.
pub const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
/// Reset all caught signal handlers to `SIG_DFL` in child (incompatible with [`CLONE_SIGHAND`]).
pub const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;

/// Bitmask of all `clone3` flags supported by `LX09`/`LX32`.
///
/// Any bit outside this mask (including legacy `CSIGNAL` bits `0..=0xFF`, namespaces, `pidfd`,
/// `ptrace`, and cgroup flags) is rejected with [`Errno::EINVAL`].
pub const CLONE_SUPPORTED_FLAGS: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_VFORK
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID
    | CLONE_DETACHED
    | CLONE_CHILD_SETTID
    | CLONE_CLEAR_SIGHAND;

/// `wait4` option: return immediately (`0`) if matching children exist but none have exited.
pub const WNOHANG: u32 = 1;
/// `wait4` option: also report children that a signal has stopped.
pub const WUNTRACED: u32 = 2;
/// `wait4` option: also report stopped children that `SIGCONT` has continued.
pub const WCONTINUED: u32 = 8;

/// Valid `wait4` option bitmask.
pub const WAIT4_VALID_OPTIONS: u32 = WNOHANG | WUNTRACED | WCONTINUED;

// Compile-time invariants tying ASID bitmask arithmetic to `hv_abi::MAX_USER_ASIDS`.
const _: () = {
    assert!(MAX_USER_ASIDS == 63);
    assert!(size_of::<CloneArgs>() == CLONE_ARGS_SIZE_VER2);
    assert!(offset_of!(CloneArgs, flags) == 0);
    assert!(offset_of!(CloneArgs, pidfd) == 8);
    assert!(offset_of!(CloneArgs, child_tid) == 16);
    assert!(offset_of!(CloneArgs, parent_tid) == 24);
    assert!(offset_of!(CloneArgs, exit_signal) == 32);
    assert!(offset_of!(CloneArgs, stack) == 40);
    assert!(offset_of!(CloneArgs, stack_size) == 48);
    assert!(offset_of!(CloneArgs, tls) == 56);
    assert!(offset_of!(CloneArgs, set_tid) == 64);
    assert!(offset_of!(CloneArgs, set_tid_size) == 72);
    assert!(offset_of!(CloneArgs, cgroup) == 80);
};

/// Encodes a normal exit code (low 8 bits) into a POSIX/Linux `wstatus` word.
pub const fn w_exitcode(code: i32) -> i32 {
    (code & 0xFF) << 8
}

/// Encodes a terminating signal number (and optional core-dump bit) into a Linux `wstatus` word.
pub const fn w_termsig(sig: u32, core_dump: bool) -> i32 {
    let base = sig & 0x7F;
    if core_dump {
        (base | 0x80) as i32
    } else {
        base as i32
    }
}

/// Returns `true` if `wstatus` represents normal termination (`WIFEXITED`).
pub const fn wifexited(wstatus: i32) -> bool {
    (wstatus & 0x7F) == 0
}

/// Extracts the 8-bit exit code from a normal `wstatus` (`WEXITSTATUS`).
pub const fn wexitstatus(wstatus: i32) -> i32 {
    (wstatus >> 8) & 0xFF
}

/// Returns `true` if `wstatus` represents termination by a signal (`WIFSIGNALED`).
pub const fn wifsignaled(wstatus: i32) -> bool {
    let sig = wstatus & 0x7F;
    sig != 0 && sig != 0x7F
}

/// Extracts the terminating signal number from a signaled `wstatus` (`WTERMSIG`).
pub const fn wtermsig(wstatus: i32) -> u32 {
    (wstatus & 0x7F) as u32
}

/// Returns `true` if `wstatus` includes the core-dump flag (`WCOREDUMP`).
pub const fn wcoredump(wstatus: i32) -> bool {
    (wstatus & 0x80) != 0
}

/// Returns the `init` process identifier (`TaskId(1)`).
pub const fn init_pid() -> TaskId {
    match TaskId::new(INIT_PID_RAW) {
        Some(id) => id,
        None => unreachable!(),
    }
}

/// Linux x86-64 `struct clone_args` (version 2, 88 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CloneArgs {
    /// `CLONE_*` flag bitmask.
    pub flags: u64,
    /// User pointer for `CLONE_PIDFD` (unsupported; must be `0`).
    pub pidfd: u64,
    /// User pointer for `CLONE_CHILD_SETTID` / `CLONE_CHILD_CLEARTID`.
    pub child_tid: u64,
    /// User pointer for `CLONE_PARENT_SETTID`.
    pub parent_tid: u64,
    /// Signal sent to parent when child terminates (`0..=64`; must be `0` with `CLONE_THREAD`).
    pub exit_signal: u64,
    /// Lowest byte address of the child's stack (must be paired with `stack_size`).
    pub stack: u64,
    /// Size of the child's stack in bytes (`rsp = stack + stack_size`).
    pub stack_size: u64,
    /// New TLS (`FS` base) when `CLONE_SETTLS` is set.
    pub tls: u64,
    /// User pointer to `set_tid` array (unsupported; must be `0`).
    pub set_tid: u64,
    /// Number of entries in `set_tid` (unsupported; must be `0`).
    pub set_tid_size: u64,
    /// Target cgroup FD (unsupported; must be `0`).
    pub cgroup: u64,
}

impl CloneArgs {
    /// Creates `CloneArgs` for a standard `fork()` (new ASID, copied FD table, `SIGCHLD`).
    pub const fn fork() -> Self {
        Self {
            flags: 0,
            pidfd: 0,
            child_tid: 0,
            parent_tid: 0,
            exit_signal: SIGCHLD as u64,
            stack: 0,
            stack_size: 0,
            tls: 0,
            set_tid: 0,
            set_tid_size: 0,
            cgroup: 0,
        }
    }

    /// Creates `CloneArgs` for a POSIX thread (`CLONE_VM | CLONE_THREAD | CLONE_FILES | CLONE_SIGHAND`).
    pub const fn thread(stack: u64, stack_size: u64, tls: u64) -> Self {
        let mut flags = CLONE_VM | CLONE_THREAD | CLONE_FILES | CLONE_SIGHAND;
        if tls != 0 {
            flags |= CLONE_SETTLS;
        }
        Self {
            flags,
            pidfd: 0,
            child_tid: 0,
            parent_tid: 0,
            exit_signal: 0,
            stack,
            stack_size,
            tls,
            set_tid: 0,
            set_tid_size: 0,
            cgroup: 0,
        }
    }

    /// Decodes a little-endian `struct clone_args` slice of length `size`
    /// (`CLONE_ARGS_SIZE_VER0..=PAGE_SIZE`).
    ///
    /// Trailing bytes beyond [`CLONE_ARGS_SIZE_VER2`] must all be zero (otherwise `EINVAL`).
    pub fn from_le_bytes(raw: &[u8]) -> Result<Self, Errno> {
        let len = raw.len();
        if len < CLONE_ARGS_SIZE_VER0 || len > PAGE_SIZE as usize {
            return Err(Errno::EINVAL);
        }
        if len > CLONE_ARGS_SIZE_VER2 && raw[CLONE_ARGS_SIZE_VER2..].iter().any(|&b| b != 0) {
            return Err(Errno::EINVAL);
        }
        let mut buf = [0u8; CLONE_ARGS_SIZE_VER2];
        let copy_len = len.min(CLONE_ARGS_SIZE_VER2);
        buf[..copy_len].copy_from_slice(&raw[..copy_len]);

        let read_u64 = |off: usize| -> u64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[off..off + 8]);
            u64::from_le_bytes(b)
        };

        Ok(Self {
            flags: read_u64(0),
            pidfd: read_u64(8),
            child_tid: read_u64(16),
            parent_tid: read_u64(24),
            exit_signal: read_u64(32),
            stack: read_u64(40),
            stack_size: read_u64(48),
            tls: read_u64(56),
            set_tid: read_u64(64),
            set_tid_size: read_u64(72),
            cgroup: read_u64(80),
        })
    }

    /// Encodes `self` into 88 little-endian bytes (`CLONE_ARGS_SIZE_VER2`).
    pub fn to_le_bytes(self) -> [u8; CLONE_ARGS_SIZE_VER2] {
        let mut out = [0u8; CLONE_ARGS_SIZE_VER2];
        out[0..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.pidfd.to_le_bytes());
        out[16..24].copy_from_slice(&self.child_tid.to_le_bytes());
        out[24..32].copy_from_slice(&self.parent_tid.to_le_bytes());
        out[32..40].copy_from_slice(&self.exit_signal.to_le_bytes());
        out[40..48].copy_from_slice(&self.stack.to_le_bytes());
        out[48..56].copy_from_slice(&self.stack_size.to_le_bytes());
        out[56..64].copy_from_slice(&self.tls.to_le_bytes());
        out[64..72].copy_from_slice(&self.set_tid.to_le_bytes());
        out[72..80].copy_from_slice(&self.set_tid_size.to_le_bytes());
        out[80..88].copy_from_slice(&self.cgroup.to_le_bytes());
        out
    }

    /// Validates `clone_args` flags, coupling rules, exit signal, stack range, and unsupported
    /// fields per Linux `clone3` semantics.
    pub fn validate(&self) -> Result<(), Errno> {
        if (self.flags & !CLONE_SUPPORTED_FLAGS) != 0 {
            return Err(Errno::EINVAL);
        }
        // Per Linux clone3(2), `pidfd` is ignored unless `CLONE_PIDFD` is set
        // (which is already rejected above by `CLONE_SUPPORTED_FLAGS`). glibc 2.39
        // populates `pidfd` with the thread's `tid` address even without `CLONE_PIDFD`.
        if self.set_tid != 0 || self.set_tid_size != 0 || self.cgroup != 0 {
            return Err(Errno::EINVAL);
        }
        if self.exit_signal > MAX_SIGNAL as u64 {
            return Err(Errno::EINVAL);
        }
        let has_vm = (self.flags & CLONE_VM) != 0;
        let has_sighand = (self.flags & CLONE_SIGHAND) != 0;
        let has_thread = (self.flags & CLONE_THREAD) != 0;
        if has_thread && !has_sighand {
            return Err(Errno::EINVAL);
        }
        if has_sighand && !has_vm {
            return Err(Errno::EINVAL);
        }
        if has_sighand && (self.flags & CLONE_CLEAR_SIGHAND) != 0 {
            return Err(Errno::EINVAL);
        }
        if has_thread && self.exit_signal != 0 {
            return Err(Errno::EINVAL);
        }
        if (self.stack == 0) != (self.stack_size == 0) {
            return Err(Errno::EINVAL);
        }
        if self.stack != 0 {
            let stack_top = self
                .stack
                .checked_add(self.stack_size)
                .ok_or(Errno::EINVAL)?;
            if self.stack >= USER_VA_LIMIT || stack_top > USER_VA_LIMIT {
                return Err(Errno::EINVAL);
            }
        }
        if (self.flags & CLONE_SETTLS) != 0 && self.tls >= USER_VA_LIMIT {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

/// Copies and decodes a `struct clone_args` from user memory in `asid` using bounded chunked reads.
pub fn copy_clone_args_from_user<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    uargs_ptr: u64,
    size: u64,
    mut on_preempt_point: impl FnMut(&mut F, frame_api::EventMask) -> Result<(), Errno>,
) -> Result<CloneArgs, Errno> {
    if !is_valid_user_asid(asid) {
        return Err(Errno::EINVAL);
    }
    let size_usize = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
    if !(CLONE_ARGS_SIZE_VER0..=PAGE_SIZE as usize).contains(&size_usize) {
        return Err(Errno::EINVAL);
    }
    validate_user_range(uargs_ptr, size_usize)?;
    let mut raw = Vec::new();
    raw.try_reserve_exact(size_usize)
        .map_err(|_| Errno::ENOMEM)?;
    raw.resize(size_usize, 0);
    copy_from_user_chunked(frame, asid, uargs_ptr, &mut raw, &mut on_preempt_point)?;
    CloneArgs::from_le_bytes(&raw)
}

/// Zero-heap bitmap allocator enforcing at most [`MAX_USER_ASIDS`] (63) live user ASIDs (`1..=63`).
///
/// Bit `0` (`KERNEL_ASID`) is permanently reserved and can never be allocated or freed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsidAllocator {
    /// Bit `k` is set iff user ASID `k` is currently allocated (`k in 1..=63`). Bit `0` is ignored.
    in_use: u64,
    /// Number of currently allocated user ASIDs (`0..=63`).
    live_count: usize,
}

impl Default for AsidAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl AsidAllocator {
    /// Valid user ASID bitmask covering bits `1..=63` (excluding bit `0`, `KERNEL_ASID`).
    const VALID_MASK: u64 = !1u64;

    /// Creates an empty allocator with all 63 user ASIDs (`1..=63`) available.
    pub const fn new() -> Self {
        Self {
            in_use: 0,
            live_count: 0,
        }
    }

    /// Returns the number of currently live user ASIDs (`0..=63`).
    pub const fn live_count(&self) -> usize {
        self.live_count
    }

    /// Returns the number of free user ASIDs remaining (`0..=63`).
    pub const fn available_count(&self) -> usize {
        (MAX_USER_ASIDS as usize) - self.live_count
    }

    /// Returns `true` if `asid` is a valid user ASID and is currently allocated.
    pub const fn is_allocated(&self, asid: u16) -> bool {
        if !is_valid_user_asid(asid) {
            return false;
        }
        (self.in_use & (1u64 << asid)) != 0
    }

    /// Allocates the lowest free user ASID in `1..=63`.
    ///
    /// Returns [`Errno::EAGAIN`] when all 63 user ASIDs are already live.
    pub fn alloc(&mut self) -> Result<u16, Errno> {
        let available = !self.in_use & Self::VALID_MASK;
        if available == 0 {
            return Err(Errno::EAGAIN);
        }
        let asid = available.trailing_zeros() as u16;
        debug_assert!(is_valid_user_asid(asid));
        self.in_use |= 1u64 << asid;
        self.live_count += 1;
        Ok(asid)
    }

    /// Reserves an explicit user ASID (`1..=63`), e.g. when registering `init`.
    ///
    /// Returns [`Errno::EINVAL`] for invalid ASIDs (`0` or `> 63`) and [`Errno::EEXIST`] if
    /// already allocated.
    pub fn reserve(&mut self, asid: u16) -> Result<(), Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        let bit = 1u64 << asid;
        if (self.in_use & bit) != 0 {
            return Err(Errno::EEXIST);
        }
        self.in_use |= bit;
        self.live_count += 1;
        Ok(())
    }

    /// Releases a previously allocated user ASID (`1..=63`).
    ///
    /// Returns [`Errno::EINVAL`] if `asid` is invalid or not currently allocated (rejecting
    /// double-free).
    pub fn free(&mut self, asid: u16) -> Result<(), Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        let bit = 1u64 << asid;
        if (self.in_use & bit) == 0 {
            return Err(Errno::EINVAL);
        }
        self.in_use &= !bit;
        self.live_count -= 1;
        Ok(())
    }
}

/// One more than the highest ID of a process or thread, as `/proc/sys/kernel/pid_max` shows it. It is
/// the highest limit that Linux has.
pub const PID_MAX: u32 = 4 * 1024 * 1024;

/// Allocator issuing unique nonzero Linux PID/TID values without reusing live or zombie IDs.
#[derive(Clone, Debug)]
struct PidAllocator {
    next: u32,
    active: BTreeSet<u32>,
}

impl Default for PidAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl PidAllocator {
    const fn new() -> Self {
        Self {
            next: INIT_PID_RAW,
            active: BTreeSet::new(),
        }
    }

    fn reserve(&mut self, pid: TaskId) -> Result<(), Errno> {
        if !self.active.insert(pid.get()) {
            return Err(Errno::EEXIST);
        }
        if self.next <= pid.get() {
            self.next = pid.get().wrapping_add(1).max(INIT_PID_RAW);
        }
        Ok(())
    }

    fn alloc(&mut self) -> Result<TaskId, Errno> {
        // Bound the scan to avoid infinite loops if PID space were somehow exhausted.
        let mut cursor = self.next.max(INIT_PID_RAW);
        for _ in 0..u16::MAX {
            if cursor >= INIT_PID_RAW && !self.active.contains(&cursor) {
                let tid = TaskId::new(cursor).ok_or(Errno::EAGAIN)?;
                self.active.insert(cursor);
                self.next = if cursor >= PID_MAX - 1 {
                    INIT_PID_RAW + 1
                } else {
                    cursor + 1
                };
                return Ok(tid);
            }
            cursor = if cursor >= PID_MAX - 1 {
                INIT_PID_RAW + 1
            } else {
                cursor + 1
            };
        }
        Err(Errno::EAGAIN)
    }

    fn free(&mut self, pid: TaskId) {
        self.active.remove(&pid.get());
    }
}

/// Process credentials inherited across `fork` / `clone3`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Credentials {
    /// Real user ID.
    pub uid: u32,
    /// Real group ID.
    pub gid: u32,
    /// Effective user ID.
    pub euid: u32,
    /// Effective group ID.
    pub egid: u32,
    /// Saved user ID, which an unprivileged process may switch back to.
    pub suid: u32,
    /// Saved group ID.
    pub sgid: u32,
}

/// Most supplementary groups of a task. Linux allows 65,536, which would take a quarter of a megabyte
/// of kernel heap per task.
pub const MAX_GROUPS: usize = 1024;

impl Credentials {
    /// Returns the user IDs.
    pub const fn user_ids(self) -> IdSet {
        IdSet {
            real: self.uid,
            effective: self.euid,
            saved: self.suid,
        }
    }

    /// Returns the group IDs.
    pub const fn group_ids(self) -> IdSet {
        IdSet {
            real: self.gid,
            effective: self.egid,
            saved: self.sgid,
        }
    }

    /// Returns `self` with other user IDs.
    pub const fn with_user_ids(mut self, ids: IdSet) -> Self {
        (self.uid, self.euid, self.suid) = (ids.real, ids.effective, ids.saved);
        self
    }

    /// Returns `self` with other group IDs.
    pub const fn with_group_ids(mut self, ids: IdSet) -> Self {
        (self.gid, self.egid, self.sgid) = (ids.real, ids.effective, ids.saved);
        self
    }
}

/// The real, effective and saved user IDs of a task, or its group IDs.
///
/// The methods follow the rules of the Linux calls that change them. `privileged` tells whether
/// the caller may take any ID, which here means an effective user ID of 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdSet {
    pub real: u32,
    pub effective: u32,
    pub saved: u32,
}

impl IdSet {
    /// In the calls that set several IDs, `-1` leaves an ID as it is.
    pub const KEEP: u32 = u32::MAX;

    /// `setuid` and `setgid`.
    pub fn set(self, id: u32, privileged: bool) -> Result<Self, Errno> {
        if id == Self::KEEP {
            Err(Errno::EINVAL)
        } else if privileged {
            Ok(Self {
                real: id,
                effective: id,
                saved: id,
            })
        } else if id == self.real || id == self.saved {
            Ok(Self {
                effective: id,
                ..self
            })
        } else {
            Err(Errno::EPERM)
        }
    }

    /// `setreuid` and `setregid`.
    pub fn set_real_effective(
        self,
        real: u32,
        effective: u32,
        privileged: bool,
    ) -> Result<Self, Errno> {
        let mut new = self;
        if real != Self::KEEP {
            if !privileged && real != self.real && real != self.effective {
                return Err(Errno::EPERM);
            }
            new.real = real;
        }
        if effective != Self::KEEP {
            if !privileged && !self.contains(effective) {
                return Err(Errno::EPERM);
            }
            new.effective = effective;
        }
        if real != Self::KEEP || (effective != Self::KEEP && effective != self.real) {
            new.saved = new.effective;
        }
        Ok(new)
    }

    /// `setresuid` and `setresgid`.
    pub fn set_all(
        self,
        real: u32,
        effective: u32,
        saved: u32,
        privileged: bool,
    ) -> Result<Self, Errno> {
        let pick = |new: u32, old: u32| {
            if new == Self::KEEP {
                Ok(old)
            } else if privileged || self.contains(new) {
                Ok(new)
            } else {
                Err(Errno::EPERM)
            }
        };
        Ok(Self {
            real: pick(real, self.real)?,
            effective: pick(effective, self.effective)?,
            saved: pick(saved, self.saved)?,
        })
    }

    const fn contains(self, id: u32) -> bool {
        id == self.real || id == self.effective || id == self.saved
    }
}

/// Slab identifier for a refcounted user address space (`asid` + [`VmMapSet`]).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddrSpaceId(usize);

impl AddrSpaceId {
    /// Returns the raw slab index.
    pub const fn get(self) -> usize {
        self.0
    }
}

/// Slab identifier for a refcounted file descriptor table (`FDTable<OfdKind>`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FdTableId(usize);

impl FdTableId {
    /// Returns the raw slab index.
    pub const fn get(self) -> usize {
        self.0
    }
}

/// Slab identifier for a refcounted signal-handler sharing group (`CLONE_SIGHAND`).
///
/// Exposed for `LX11-signals` so threads sharing `CLONE_SIGHAND` can share signal dispositions.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SighandId(usize);

impl SighandId {
    /// Returns the raw slab index.
    pub const fn get(self) -> usize {
        self.0
    }
}

/// Termination cause stored on a zombie thread group and returned by `wait4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExitStatus {
    /// Normal termination via `exit` or `exit_group` (masked to `0..=255`).
    Exited(i32),
    /// Termination caused by an unhandled/fatal signal (`1..=64`).
    Signaled { sig: u32, core_dump: bool },
}

impl ExitStatus {
    /// Encodes this exit status into the Linux `wait4` `wstatus` integer format.
    pub const fn to_wstatus(self) -> i32 {
        match self {
            Self::Exited(code) => w_exitcode(code),
            Self::Signaled { sig, core_dump } => w_termsig(sig, core_dump),
        }
    }
}

/// A change of a child that is still alive. `wait4` reports it once, if asked to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobEvent {
    /// The signal with this number stopped the child.
    Stopped(u32),
    /// `SIGCONT` continued the child.
    Continued,
}

impl JobEvent {
    /// Returns the `wait4` option that asks for this event.
    const fn wait_option(self) -> u32 {
        match self {
            Self::Stopped(_) => WUNTRACED,
            Self::Continued => WCONTINUED,
        }
    }

    /// Returns the `wstatus` of `wait4` for this event.
    pub const fn to_wstatus(self) -> i32 {
        match self {
            Self::Stopped(sig) => (sig as i32) << 8 | 0x7f,
            Self::Continued => 0xffff,
        }
    }
}

/// Per-task execution context and inherited metadata owned by [`ProcessTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessRecord {
    /// Core task state (`tid`, `tgid`, `asid`, `regs`, `state`, `clear_child_tid`).
    pub task: Task,
    /// Parent process TGID (`init` has `ppid == INIT_PID`).
    pub ppid: TaskId,
    /// Signal delivered to parent upon thread-group termination (`0` for non-leader threads).
    pub exit_signal: u32,
    /// Shared address-space handle (`CLONE_VM`).
    pub addr_space: AddrSpaceId,
    /// Shared file descriptor table handle (`CLONE_FILES`).
    pub fd_table: FdTableId,
    /// Shared signal-handler group handle (`CLONE_SIGHAND`).
    pub sighand: SighandId,
    /// Process credentials inherited from parent.
    pub creds: Credentials,
    /// Supplementary group IDs inherited from parent.
    pub groups: Arc<[u32]>,
    /// Per-thread blocked signal mask (`LX11-signals`).
    pub sigmask: u64,
    /// Per-thread pending signal bitmask (`LX11-signals`; cleared on `fork`/`clone3`).
    pub pending_signals: u64,
    /// A number that no other thread has had. The ID of the thread can go to another one after this
    /// has ended.
    pub serial: u64,
}

/// Thread-group (POSIX process) lifecycle tracking inside [`ProcessTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadGroup {
    /// Thread group identifier (matches leader's initial PID).
    pub tgid: TaskId,
    /// Current parent TGID (updated to `INIT_PID` on orphan reparenting).
    pub ppid: TaskId,
    /// Process group ID.
    pub pgid: TaskId,
    /// Session ID.
    pub sid: TaskId,
    /// Number of the controlling terminal in the [`PtyTable`](crate::pty::PtyTable).
    pub terminal: Option<u32>,
    /// The foreground process group of a session leader's terminal, if the terminal has gone
    /// away. It gets `SIGHUP` when the session leader exits.
    pub hung_up_group: Option<TaskId>,
    /// `true` once the process has run `execve`. Its parent can no longer move it to another
    /// process group then.
    pub has_execed: bool,
    /// Original thread-group leader TID.
    pub leader_tid: TaskId,
    /// Signal to notify `ppid` when this thread group becomes a zombie (`0` suppresses).
    pub exit_signal: u32,
    /// Live threads currently belonging to this thread group.
    pub threads: BTreeSet<TaskId>,
    /// Direct children (both live and unreaped zombies).
    pub children: BTreeSet<TaskId>,
    /// Recorded termination status once `exit_group`, signal death, or last-thread exit occurs.
    pub exit_status: Option<ExitStatus>,
    /// The last time that a signal stopped or continued the process, until `wait4` reports it.
    pub job_event: Option<JobEvent>,
    /// `true` once `exit_group` or fatal signal teardown has started.
    pub exiting: bool,
    /// `true` once all threads have exited and the group awaits `wait4` reaping.
    pub zombie: bool,
    /// [`ProcessRecord::serial`] of the first thread. No other process has had it.
    pub serial: u64,
    /// When the process started, in nanoseconds since the kernel did.
    pub start_ns: u64,
    /// What stays of the first thread, `leader_tid`, once that has ended.
    pub ended_leader: Option<EndedLeader>,
}

/// What `/proc` still shows of the first thread of a process after it has ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EndedLeader {
    /// Name of the thread, with NUL bytes at the end.
    pub comm: [u8; TASK_COMM_LEN],
    /// User and groups of the thread.
    pub creds: Credentials,
}

impl ThreadGroup {
    /// Takes a thread that has ended off the list.
    fn remove_thread(&mut self, thread: &ProcessRecord) {
        self.threads.remove(&thread.task.tid);
        if thread.task.tid == self.leader_tid {
            self.ended_leader = Some(EndedLeader {
                creds: thread.creds,
                ..EndedLeader::default()
            });
        }
    }
}

/// Summary returned by `exit`, `exit_group`, and `terminate_by_signal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitOutcome {
    /// Masked/normalized termination status recorded for the exiting thread/group.
    pub status: ExitStatus,
    /// All thread IDs terminated by this call.
    pub terminated_tids: Vec<TaskId>,
    /// `true` if this call transitioned the thread group into the zombie state.
    pub group_became_zombie: bool,
    /// `true` if the last reference to the task's address space dropped to `0`
    /// (torn down immediately in blocking mode, or queued in `pending_teardowns` in deferred mode).
    pub addr_space_released: bool,
    /// `true` if the last reference to the task's `FDTable` dropped to `0` and its OFDs were released.
    pub fd_table_released: bool,
    /// Non-zero `clear_child_tid` addresses cleared to `0` (with their ASID) for `LX12` futex wake.
    pub cleared_child_tids: Vec<(u16, u64)>,
    /// Number of child thread groups reparented to `init` (PID 1).
    pub reparented_children: usize,
    /// Waiters woken because a matching child became zombie or was reparented while zombie.
    pub woken_waiters: Vec<TaskId>,
    /// Process groups that this exit has left without a process that could continue them. If any
    /// of their processes is stopped, they get `SIGHUP` and `SIGCONT`.
    pub orphaned_groups: Vec<TaskId>,
    /// `(parent_tgid, exit_signal)` to notify via `LX11-signals` when the group became zombie.
    pub parent_notify_signal: Option<(TaskId, u32)>,
    /// Set to `Some(code)` when `init` (PID 1) terminated so `ConsoleRingWriter` can publish once.
    pub init_exit_code: Option<i32>,
    /// First non-fatal teardown/scrub error encountered while releasing address-space pages.
    pub teardown_err: Option<Errno>,
}

/// Result of a [`ProcessTable::wait4`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitResult {
    /// A matching zombie child was reaped and its PID slot released.
    Reaped {
        pid: TaskId,
        wstatus: i32,
        status: ExitStatus,
    },
    /// A matching child was stopped or continued. It is still a child.
    Changed { pid: TaskId, wstatus: i32 },
    /// Matching children exist, none are zombie, and [`WNOHANG`] was set.
    NoHang,
    /// Matching children exist, none are zombie, and the waiter has been registered to block.
    Blocked,
}

/// Result of advancing a deferred address-space teardown by one bounded `<= 64`-unit step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeardownStepOutcome {
    /// No deferred teardowns are currently queued.
    Idle,
    /// Performed one bounded step; more pages remain for this ASID.
    InProgress { asid: u16 },
    /// Finished tearing down `asid` and freed its ASID slot.
    Completed { asid: u16, asid_freed: bool },
}

/// Pending deferred teardown owning a `VmMapSet` whose ASID remains reserved until completion.
#[derive(Debug)]
struct PendingTeardown {
    asid: u16,
    vmas: VmMapSet,
    first_err: Option<Errno>,
}

#[derive(Debug)]
struct AddrSpaceEntry {
    asid: u16,
    vmas: VmMapSet,
    refcount: usize,
}

#[derive(Debug)]
struct FdTableEntry {
    fds: FDTable<OfdKind>,
    refcount: usize,
}

#[derive(Debug)]
struct SighandEntry {
    refcount: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WaiterEntry {
    waiter_tid: TaskId,
    waiter_tgid: TaskId,
    waiter_pgid: TaskId,
    target_pid: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WaitPeek {
    waiter_tgid: TaskId,
    waiter_pgid: TaskId,
    child: Option<(TaskId, ChildStatus)>,
}

/// What `wait4` reports about a child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChildStatus {
    Ended(ExitStatus),
    Changed(JobEvent),
}

impl ChildStatus {
    const fn to_wstatus(self) -> i32 {
        match self {
            Self::Ended(status) => status.to_wstatus(),
            Self::Changed(event) => event.to_wstatus(),
        }
    }
}

impl WaiterEntry {
    fn matches_child(self, parent_tgid: TaskId, child_tgid: TaskId, child_pgid: TaskId) -> bool {
        if self.waiter_tgid != parent_tgid {
            return false;
        }
        match self.target_pid {
            -1 => true,
            0 => child_pgid == self.waiter_pgid,
            p if p > 0 => child_tgid.get() == p as u32,
            p => child_pgid.get() == p.unsigned_abs(),
        }
    }
}

fn child_matches_pid(
    waiter_pgid: TaskId,
    target_pid: i32,
    child_tgid: TaskId,
    child_pgid: TaskId,
) -> bool {
    match target_pid {
        -1 => true,
        0 => child_pgid == waiter_pgid,
        p if p > 0 => child_tgid.get() == p as u32,
        p => child_pgid.get() == p.unsigned_abs(),
    }
}

/// Validates that `[addr, addr + len)` is within `USER_VA_LIMIT` and covered by writable VMAs.
fn validate_user_writable(vmas: &VmMapSet, addr: u64, len: usize) -> Result<(), Errno> {
    if len == 0 {
        return Ok(());
    }
    validate_user_range(addr, len)?;
    let last_byte = addr + (len as u64 - 1);
    let mut page_va = align_down_page(addr);
    let last_page = align_down_page(last_byte);
    while page_va <= last_page {
        let (prot, _, _) = vmas.page_slot(page_va).ok_or(Errno::EFAULT)?;
        if !prot.contains(hv_abi::ProtFlags::WRITE) {
            return Err(Errno::EFAULT);
        }
        if page_va == last_page {
            break;
        }
        page_va = page_va.checked_add(PAGE_SIZE).ok_or(Errno::EFAULT)?;
    }
    Ok(())
}

/// Validates `[addr, addr + len)` is writable and resolves any covered [`PageSlot::DemandZero`]
/// or CoW pages so subsequent [`VmSpaceOps::copy_to_user`] stores will not trap on page faults.
pub(crate) fn ensure_user_writable_with_cow<S: VmSpaceOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    asid: u16,
    addr: u64,
    len: usize,
) -> Result<(), Errno> {
    if len == 0 {
        return Ok(());
    }
    validate_user_writable(vmas, addr, len)?;

    let last_byte = addr + (len as u64 - 1);
    let mut page_va = align_down_page(addr);
    let last_page = align_down_page(last_byte);
    while page_va <= last_page {
        let (_, _, slot) = vmas.page_slot(page_va).ok_or(Errno::EFAULT)?;
        match slot {
            PageSlot::DemandZero => {
                resolve_page_fault(
                    space,
                    alloc,
                    vmas,
                    asid,
                    page_va,
                    PF_ERR_WRITE | PF_ERR_USER,
                )?;
            }
            PageSlot::Present { cow: true, .. } => {
                resolve_page_fault(
                    space,
                    alloc,
                    vmas,
                    asid,
                    page_va,
                    PF_ERR_PRESENT | PF_ERR_WRITE | PF_ERR_USER,
                )?;
            }
            PageSlot::Present { cow: false, .. } => {}
        }
        if page_va == last_page {
            break;
        }
        page_va = page_va.checked_add(PAGE_SIZE).ok_or(Errno::EFAULT)?;
    }

    Ok(())
}

/// Writes `bytes` to user memory in `asid`, triggering demand-zero or CoW fault resolution on any
/// covered page before calling [`VmSpaceOps::copy_to_user`].
pub(crate) fn write_user_bytes_with_cow<S: VmSpaceOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    asid: u16,
    addr: u64,
    bytes: &[u8],
) -> Result<(), Errno> {
    if bytes.is_empty() {
        return Ok(());
    }
    ensure_user_writable_with_cow(space, alloc, vmas, asid, addr, bytes.len())?;
    space.copy_to_user(asid, addr, bytes).map_err(Errno::from)
}

pub(crate) fn write_user_u32_with_cow<S: VmSpaceOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    asid: u16,
    addr: u64,
    val: u32,
) -> Result<(), Errno> {
    write_user_bytes_with_cow(space, alloc, vmas, asid, addr, &val.to_le_bytes())
}

/// Hook invoked when duplicating or releasing an [`FDTable`] across process boundaries (`fork` /
/// `exit`), allowing external subsystems (`PipeTable`, `EventFdTable`, future `EpollTable`) to
/// manage backing object reference counts without double mutable borrows.
pub trait OfdRefHook {
    /// Retains the external backing object referenced by `ofd` once per unique open file
    /// description during `fork` (when `CLONE_FILES` is clear).
    fn retain_ofd(&mut self, ofd: &OpenFileDesc) -> Result<(), Errno> {
        let _ = ofd;
        Ok(())
    }

    /// Releases the external backing object referenced by `ofd` during rollback or final
    /// `FDTable` teardown on exit.
    fn release_ofd(&mut self, ofd: &OpenFileDesc) {
        let _ = ofd;
    }
}

/// No-op [`OfdRefHook`] used by convenience helpers when no external IPC tables are attached.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoopOfdRefHook;

impl OfdRefHook for NoopOfdRefHook {}

/// Process and thread table managing `clone3`, `exit`/`exit_group`, bounded ASID tear-down,
/// orphan reparenting, `wait4`, and the 63-ASID hard cap.
#[derive(Debug, Default)]
pub struct ProcessTable {
    asids: AsidAllocator,
    pids: PidAllocator,
    addr_spaces: Vec<Option<AddrSpaceEntry>>,
    free_addr_spaces: Vec<usize>,
    /// What address spaces that are gone had noted. See [`Self::take_changed_file_pages`].
    changed_file_pages: Vec<FileCacheKey>,
    fd_tables: Vec<Option<FdTableEntry>>,
    free_fd_tables: Vec<usize>,
    sighands: Vec<Option<SighandEntry>>,
    free_sighands: Vec<usize>,
    tasks: BTreeMap<TaskId, ProcessRecord>,
    thread_groups: BTreeMap<TaskId, ThreadGroup>,
    /// The highest [`ThreadGroup::serial`] so far.
    last_serial: u64,
    waiters: BTreeMap<TaskId, WaiterEntry>,
    pending_teardowns: VecDeque<PendingTeardown>,
}

/// Outcome returned by [`ProcessTable::exec_de_thread`] after reaping sibling threads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecDeThreadOutcome {
    /// Sibling TIDs removed from `thread_groups` and `tasks` (non-leader IDs freed to `pids`).
    pub removed_tids: Vec<TaskId>,
    /// Original non-leader TID when `exec_de_thread` promoted the caller's task ID to `tgid`.
    pub promoted_from: Option<TaskId>,
    /// Surviving task ID after `de_thread` (always equals `tgid` when the group existed).
    pub surviving_tid: TaskId,
}

impl ProcessTable {
    /// Creates an empty [`ProcessTable`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the underlying [`AsidAllocator`].
    pub const fn asid_allocator(&self) -> &AsidAllocator {
        &self.asids
    }

    /// Returns the number of live user ASIDs (including any reserved by deferred teardowns).
    pub const fn live_asid_count(&self) -> usize {
        self.asids.live_count()
    }

    /// Returns the number of live tasks across all thread groups.
    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }

    /// Returns the number of live and unreaped zombie thread groups.
    pub fn thread_group_count(&self) -> usize {
        self.thread_groups.len()
    }

    /// Returns the number of live address-space entries (excluding deferred teardowns).
    pub fn addr_space_count(&self) -> usize {
        self.addr_spaces.iter().filter(|e| e.is_some()).count()
    }

    /// Returns the number of live refcounted [`FDTable`] entries.
    pub fn fd_table_count(&self) -> usize {
        self.fd_tables.iter().filter(|e| e.is_some()).count()
    }

    /// Returns the number of live refcounted signal-handler groups.
    pub fn sighand_count(&self) -> usize {
        self.sighands.iter().filter(|e| e.is_some()).count()
    }

    /// Returns the number of address spaces awaiting bounded deferred tear-down.
    pub fn pending_teardown_count(&self) -> usize {
        self.pending_teardowns.len()
    }

    /// Returns the number of tasks currently blocked in `wait4`.
    pub fn waiter_count(&self) -> usize {
        self.waiters.len()
    }

    /// Cancels any pending `wait4` registration for `tid` (e.g. on `EINTR`).
    pub fn cancel_waiter(&mut self, tid: TaskId) -> bool {
        self.waiters.remove(&tid).is_some()
    }

    /// Borrows a [`ProcessRecord`] by thread ID.
    pub fn process(&self, tid: TaskId) -> Option<&ProcessRecord> {
        self.tasks.get(&tid)
    }

    /// Mutably borrows a [`ProcessRecord`] by thread ID.
    pub fn process_mut(&mut self, tid: TaskId) -> Option<&mut ProcessRecord> {
        self.tasks.get_mut(&tid)
    }

    /// Borrows a [`Task`] by thread ID.
    pub fn task(&self, tid: TaskId) -> Option<&Task> {
        self.tasks.get(&tid).map(|rec| &rec.task)
    }

    /// Mutably borrows a [`Task`] by thread ID.
    pub fn task_mut(&mut self, tid: TaskId) -> Option<&mut Task> {
        self.tasks.get_mut(&tid).map(|rec| &mut rec.task)
    }

    /// Borrows a [`ThreadGroup`] by TGID.
    pub fn thread_group(&self, tgid: TaskId) -> Option<&ThreadGroup> {
        self.thread_groups.get(&tgid)
    }

    /// Returns a number that only this process or thread in `/proc` has ever had, unlike its ID.
    /// `/proc` shows the first thread of a process until that is gone.
    pub fn serial(&self, task: ProcTask) -> Option<u64> {
        let group = self.thread_group(task.tgid)?;
        match task.tid {
            Some(tid) if tid != group.leader_tid => {
                let thread = self.process(tid)?;
                (thread.task.tgid == task.tgid).then_some(thread.serial)
            }
            _ => Some(group.serial),
        }
    }

    /// Iterates over all live and unreaped zombie thread groups in TGID order.
    pub fn thread_groups(&self) -> impl Iterator<Item = (&TaskId, &ThreadGroup)> {
        self.thread_groups.iter()
    }

    /// Iterates over all thread groups to change them.
    pub(crate) fn thread_groups_mut(&mut self) -> impl Iterator<Item = &mut ThreadGroup> {
        self.thread_groups.values_mut()
    }

    /// Returns the process group of `tgid`, also when that is a zombie.
    pub fn pgid(&self, tgid: TaskId) -> Option<TaskId> {
        self.thread_groups.get(&tgid).map(|tg| tg.pgid)
    }

    /// Returns the session of `tgid`, also when that is a zombie.
    pub fn sid(&self, tgid: TaskId) -> Option<TaskId> {
        self.thread_groups.get(&tgid).map(|tg| tg.sid)
    }

    /// Mutably borrows a live or unreaped zombie thread group.
    pub(crate) fn thread_group_mut(&mut self, tgid: TaskId) -> Option<&mut ThreadGroup> {
        self.thread_groups.get_mut(&tgid)
    }

    /// Returns `(asid, &VmMapSet, refcount)` for `id`.
    pub fn addr_space(&self, id: AddrSpaceId) -> Option<(u16, &VmMapSet, usize)> {
        self.addr_spaces
            .get(id.0)
            .and_then(Option::as_ref)
            .map(|e| (e.asid, &e.vmas, e.refcount))
    }

    /// Returns `(asid, &mut VmMapSet, refcount)` for `id`.
    pub fn addr_space_mut(&mut self, id: AddrSpaceId) -> Option<(u16, &mut VmMapSet, usize)> {
        self.addr_spaces
            .get_mut(id.0)
            .and_then(Option::as_mut)
            .map(|e| (e.asid, &mut e.vmas, e.refcount))
    }

    /// Returns the ASID and the mappings of every address space that a process still uses.
    pub(crate) fn addr_spaces_mut(&mut self) -> impl Iterator<Item = (u16, &mut VmMapSet)> {
        let entries = self.addr_spaces.iter_mut().flatten();
        entries.map(|e| (e.asid, &mut e.vmas))
    }

    /// Returns the pages of files that the kernel has changed since the last call by writing to
    /// the memory of a process.
    pub(crate) fn take_changed_file_pages(&mut self) -> Vec<FileCacheKey> {
        let mut pages = core::mem::take(&mut self.changed_file_pages);
        for (_, vmas) in self.addr_spaces_mut() {
            pages.append(&mut vmas.take_changed_file_pages());
        }
        pages
    }

    /// If `tid` shares its address space (`refcount > 1`, e.g., `CLONE_VM | CLONE_VFORK`),
    /// detaches it onto a brand-new empty address space + ASID so `execve` never tears down
    /// the parent's mappings. Returns `Ok(Some((old_as_id, old_asid, new_as_id, new_asid)))`
    /// when detached, or `Ok(None)` when the address space is already exclusive.
    pub fn detach_shared_addr_space(
        &mut self,
        tid: TaskId,
    ) -> Result<Option<(AddrSpaceId, u16, AddrSpaceId, u16)>, Errno> {
        let (old_as_id, old_asid, refcount, heap) = {
            let rec = self.tasks.get(&tid).ok_or(Errno::ESRCH)?;
            let as_id = rec.addr_space;
            let entry = self
                .addr_spaces
                .get(as_id.0)
                .and_then(Option::as_ref)
                .ok_or(Errno::EINVAL)?;
            (as_id, entry.asid, entry.refcount, entry.vmas.heap())
        };
        if refcount <= 1 {
            return Ok(None);
        }
        let new_asid = self.asids.alloc()?;
        let mut new_vmas = VmMapSet::new();
        new_vmas.set_heap(heap);
        let new_as_id = self.insert_addr_space(new_asid, new_vmas);
        if let Some(old_entry) = self
            .addr_spaces
            .get_mut(old_as_id.0)
            .and_then(Option::as_mut)
        {
            old_entry.refcount = old_entry.refcount.saturating_sub(1);
        }
        if let Some(rec) = self.tasks.get_mut(&tid) {
            rec.addr_space = new_as_id;
            let _ = rec.task.set_asid(new_asid);
        }
        Ok(Some((old_as_id, old_asid, new_as_id, new_asid)))
    }

    /// Re-attaches `tid` back to `old_as_id` after a failed `execve` on a freshly detached
    /// address space so a `CLONE_VFORK` child can still report `errno` in shared memory.
    pub fn restore_shared_addr_space(
        &mut self,
        tid: TaskId,
        old_as_id: AddrSpaceId,
        old_asid: u16,
        new_as_id: AddrSpaceId,
        new_asid: u16,
    ) {
        if let Some(old_entry) = self
            .addr_spaces
            .get_mut(old_as_id.0)
            .and_then(Option::as_mut)
        {
            old_entry.refcount = old_entry.refcount.saturating_add(1);
        }
        if let Some(slot) = self.addr_spaces.get_mut(new_as_id.0) {
            *slot = None;
        }
        let _ = self.asids.free(new_asid);
        if let Some(rec) = self.tasks.get_mut(&tid) {
            rec.addr_space = old_as_id;
            let _ = rec.task.set_asid(old_asid);
        }
    }

    /// Returns the number of currently active (allocated) PIDs/TIDs in [`Self`].
    pub fn active_pid_count(&self) -> usize {
        self.pids.active.len()
    }

    /// Terminates and removes all sibling threads in `caller_tid`'s thread group during a
    /// successful multithreaded `execve`, releasing their `addr_space`, `fd_table`, and `sighand`
    /// references and returning non-leader TIDs to the PID allocator.
    ///
    /// If `caller_tid != tgid` (a non-leader thread invoked `execve`), the surviving task's ID is
    /// promoted to `tgid` so `gettid() == getpid() == tgid` in the new image, and `caller_tid` is
    /// returned to the PID allocator.
    pub fn exec_de_thread<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        caller_tid: TaskId,
        ofd_hook: &mut impl OfdRefHook,
    ) -> Result<ExecDeThreadOutcome, Errno> {
        let tgid = self.tasks.get(&caller_tid).ok_or(Errno::ESRCH)?.task.tgid;
        let siblings: Vec<TaskId> = match self.thread_groups.get(&tgid) {
            Some(tg) => tg
                .threads
                .iter()
                .copied()
                .filter(|&t| t != caller_tid)
                .collect(),
            None => {
                return Ok(ExecDeThreadOutcome {
                    removed_tids: Vec::new(),
                    promoted_from: None,
                    surviving_tid: caller_tid,
                })
            }
        };
        if siblings.is_empty() && caller_tid == tgid {
            return Ok(ExecDeThreadOutcome {
                removed_tids: Vec::new(),
                promoted_from: None,
                surviving_tid: tgid,
            });
        }
        self.stop_threads(space, &siblings);
        if let Some(tg) = self.thread_groups.get_mut(&tgid) {
            tg.threads.clear();
            tg.threads.insert(tgid);
        }
        for sib in &siblings {
            if let Some(rec) = self.tasks.remove(sib) {
                let _ = self.release_addr_space(space, alloc, rec.addr_space, false);
                let _ = self.release_fd_table(rec.fd_table, ofd_hook);
                self.release_sighand(rec.sighand);
            }
            if *sib != tgid {
                self.pids.free(*sib);
            }
        }
        let promoted_from = if caller_tid != tgid {
            if let Some(mut rec) = self.tasks.remove(&caller_tid) {
                rec.task.tid = tgid;
                self.tasks.insert(tgid, rec);
            }
            self.pids.free(caller_tid);
            Some(caller_tid)
        } else {
            None
        };
        Ok(ExecDeThreadOutcome {
            removed_tids: siblings,
            promoted_from,
            surviving_tid: tgid,
        })
    }

    /// Returns `(&FDTable, refcount)` for `id`.
    pub fn fd_table(&self, id: FdTableId) -> Option<(&FDTable<OfdKind>, usize)> {
        self.fd_tables
            .get(id.0)
            .and_then(Option::as_ref)
            .map(|e| (&e.fds, e.refcount))
    }

    /// Returns the handle of every file that a descriptor or a memory mapping of any process
    /// refers to, or that is its program. A handle can come more than once.
    pub fn files_in_use(&self) -> impl Iterator<Item = ObjHandle> + '_ {
        let open = self.fd_tables.iter().flatten();
        let open = open.flat_map(|e| e.fds.unique_ofds());
        let open = open.filter_map(|ofd| match ofd.kind {
            OfdKind::File(handle) => Some(handle),
            _ => None,
        });
        let spaces = self.addr_spaces.iter().flatten();
        let programs = spaces.clone().filter_map(|e| Some(e.vmas.program()?.file));
        let mapped = spaces.flat_map(|e| e.vmas.iter());
        let mapped = mapped.filter_map(|vma| Some(vma.file_backing.as_ref()?.handle));
        open.chain(programs).chain(mapped)
    }

    /// Returns the [`OpenFileDesc::lock_id`] of every open file that was open for writing when a
    /// process mapped it. An ID can come more than once.
    pub fn mapped_writers(&self) -> impl Iterator<Item = u64> + '_ {
        let mapped = self.addr_spaces.iter().flatten();
        let mapped = mapped.flat_map(|e| e.vmas.iter());
        mapped.filter_map(|vma| Some(vma.file_backing.as_ref()?.writer))
    }

    /// Makes open files and programs that `file` was found as `from` for know its new name `to`.
    pub fn follow_rename(&mut self, file: ObjHandle, from: &FilePlace, to: &FilePlace) {
        let open = self.fd_tables.iter().flatten();
        for ofd in open.flat_map(|entry| entry.fds.unique_ofds()) {
            if matches!(ofd.kind, OfdKind::File(handle) | OfdKind::Dir(handle) if handle == file) {
                ofd.follow_rename(from, to);
            }
        }
        for (_, vmas) in self.addr_spaces_mut() {
            vmas.follow_rename(file, from, to);
        }
    }

    /// Returns `(&mut FDTable, refcount)` for `id`.
    pub fn fd_table_mut(&mut self, id: FdTableId) -> Option<(&mut FDTable<OfdKind>, usize)> {
        self.fd_tables
            .get_mut(id.0)
            .and_then(Option::as_mut)
            .map(|e| (&mut e.fds, e.refcount))
    }

    /// Returns the reference count of a signal-handler sharing group (`CLONE_SIGHAND`).
    pub fn sighand_refcount(&self, id: SighandId) -> Option<usize> {
        self.sighands
            .get(id.0)
            .and_then(Option::as_ref)
            .map(|e| e.refcount)
    }

    /// Registers the initial `init` process (PID 1) with an explicit valid user ASID (`1..=63`).
    pub fn register_init(
        &mut self,
        asid: u16,
        vmas: VmMapSet,
        fds: FDTable<OfdKind>,
        regs: hv_abi::UserRegs,
    ) -> Result<TaskId, Errno> {
        let pid = init_pid();
        self.register_process(pid, pid, asid, vmas, fds, regs, Credentials::default())
    }

    /// Registers a root/standalone process with explicit `pid`, `ppid`, and `asid` (`1..=63`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_process(
        &mut self,
        pid: TaskId,
        ppid: TaskId,
        asid: u16,
        vmas: VmMapSet,
        fds: FDTable<OfdKind>,
        regs: hv_abi::UserRegs,
        creds: Credentials,
    ) -> Result<TaskId, Errno> {
        if self.tasks.contains_key(&pid) || self.thread_groups.contains_key(&pid) {
            return Err(Errno::EEXIST);
        }
        let task = Task::new(pid, pid, asid, regs)?;
        self.asids.reserve(asid)?;
        if let Err(err) = self.pids.reserve(pid) {
            let _ = self.asids.free(asid);
            return Err(err);
        }

        let addr_space = self.insert_addr_space(asid, vmas);
        let fd_table = self.insert_fd_table(fds);
        let sighand = self.insert_sighand();

        let serial = self.next_serial();
        let rec = ProcessRecord {
            task,
            ppid,
            exit_signal: SIGCHLD,
            addr_space,
            fd_table,
            sighand,
            creds,
            groups: Arc::default(),
            sigmask: 0,
            pending_signals: 0,
            serial,
        };
        self.tasks.insert(pid, rec);
        self.thread_groups.insert(
            pid,
            ThreadGroup {
                tgid: pid,
                ppid,
                pgid: pid,
                sid: pid,
                terminal: None,
                hung_up_group: None,
                has_execed: false,
                leader_tid: pid,
                exit_signal: SIGCHLD,
                threads: BTreeSet::from([pid]),
                children: BTreeSet::new(),
                exit_status: None,
                job_event: None,
                exiting: false,
                zombie: false,
                serial,
                start_ns: 0,
                ended_leader: None,
            },
        );
        if ppid != pid {
            if let Some(parent_tg) = self.thread_groups.get_mut(&ppid) {
                parent_tg.children.insert(pid);
            }
        }
        Ok(pid)
    }

    /// Resolves a demand-zero or copy-on-write page fault against `tid`'s own address space.
    pub fn resolve_page_fault<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        tid: TaskId,
        fault_addr: u64,
        error_code: u64,
    ) -> Result<PageFaultOutcome, Errno> {
        let as_id = self.tasks.get(&tid).ok_or(Errno::ESRCH)?.addr_space;
        let entry = self
            .addr_spaces
            .get_mut(as_id.0)
            .and_then(Option::as_mut)
            .ok_or(Errno::EINVAL)?;
        resolve_page_fault(
            space,
            alloc,
            &mut entry.vmas,
            entry.asid,
            fault_addr,
            error_code,
        )
    }

    /// Sets `clear_child_tid` (`SYS_SET_TID_ADDRESS`) for `tid` and returns `tid` (for `LX12`).
    pub fn set_tid_address(&mut self, tid: TaskId, addr: u64) -> Result<TaskId, Errno> {
        let rec = self.tasks.get_mut(&tid).ok_or(Errno::ESRCH)?;
        rec.task.clear_child_tid = addr;
        Ok(tid)
    }

    /// Returns the blocked signal mask for `tid` (`LX11`).
    pub fn sigmask(&self, tid: TaskId) -> Result<u64, Errno> {
        Ok(self.tasks.get(&tid).ok_or(Errno::ESRCH)?.sigmask)
    }

    /// Updates the blocked signal mask for `tid` (`LX11`).
    pub fn set_sigmask(&mut self, tid: TaskId, mask: u64) -> Result<(), Errno> {
        self.tasks.get_mut(&tid).ok_or(Errno::ESRCH)?.sigmask = mask;
        Ok(())
    }

    /// Sets pending signal bit `sig` (`1..=64`) on `tid` (`LX11`).
    pub fn add_pending_signal(&mut self, tid: TaskId, sig: u32) -> Result<(), Errno> {
        if sig == 0 || sig > MAX_SIGNAL {
            return Err(Errno::EINVAL);
        }
        let rec = self.tasks.get_mut(&tid).ok_or(Errno::ESRCH)?;
        rec.pending_signals |= 1u64 << (sig - 1);
        Ok(())
    }

    /// Returns the pending signal bitmask for `tid` (`LX11`).
    pub fn pending_signals(&self, tid: TaskId) -> Result<u64, Errno> {
        Ok(self.tasks.get(&tid).ok_or(Errno::ESRCH)?.pending_signals)
    }

    /// Takes and clears the pending signal bitmask for `tid` (`LX11`).
    pub fn take_pending_signals(&mut self, tid: TaskId) -> Result<u64, Errno> {
        let rec = self.tasks.get_mut(&tid).ok_or(Errno::ESRCH)?;
        let pending = rec.pending_signals;
        rec.pending_signals = 0;
        Ok(pending)
    }

    /// Convenience helper implementing Linux `fork()` via [`Self::clone3`].
    pub fn fork_process<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        parent_tid: TaskId,
    ) -> Result<TaskId, Errno> {
        self.clone3(space, alloc, parent_tid, &CloneArgs::fork())
    }

    /// Executes Linux `clone3` for process forks and threads with a no-op [`OfdRefHook`].
    pub fn clone3<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        parent_tid: TaskId,
        args: &CloneArgs,
    ) -> Result<TaskId, Errno> {
        let mut hook = NoopOfdRefHook;
        self.clone3_with_hooks(space, alloc, parent_tid, args, &mut hook)
    }

    /// Executes Linux `clone3` with an external [`OfdRefHook`] (for `PipeTable`, `EventFdTable`,
    /// and future `EpollTable`).
    ///
    /// - When `CLONE_VM` is clear (process fork): allocates a new ASID (`<= 63`) and shares the
    ///   parent's `VmMapSet` via [`VmMapSet::share_cow_into`] (one resumable batch per ASID).
    /// - When `CLONE_VM` is set: shares the parent's address space and ASID (incrementing refcount).
    /// - When `CLONE_FILES` is clear: clones the parent's `FDTable` and invokes
    ///   [`OfdRefHook::retain_ofd`] once per unique open file description (rolling back via
    ///   [`OfdRefHook::release_ofd`] on error).
    /// - Honors `CLONE_THREAD`, `CLONE_SIGHAND`, `CLONE_SETTLS`, `CLONE_PARENT_SETTID`,
    ///   `CLONE_CHILD_SETTID`, and `CLONE_CHILD_CLEARTID`.
    /// - On any failure, rolls back all ASID, PID, refcount, and OFD allocations cleanly.
    pub fn clone3_with_hooks<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        parent_tid: TaskId,
        args: &CloneArgs,
        ofd_hook: &mut impl OfdRefHook,
    ) -> Result<TaskId, Errno> {
        args.validate()?;

        let share_vm = (args.flags & CLONE_VM) != 0;
        let share_files = (args.flags & CLONE_FILES) != 0;
        let share_sighand = (args.flags & CLONE_SIGHAND) != 0;
        let is_thread = (args.flags & CLONE_THREAD) != 0;
        let set_tls = (args.flags & CLONE_SETTLS) != 0;
        let parent_settid = (args.flags & CLONE_PARENT_SETTID) != 0;
        let child_settid = (args.flags & CLONE_CHILD_SETTID) != 0;
        let child_cleartid = (args.flags & CLONE_CHILD_CLEARTID) != 0;

        let parent = self.tasks.get(&parent_tid).ok_or(Errno::ESRCH)?;
        let parent_tgid = parent.task.tgid;
        let parent_ppid = parent.ppid;
        let parent_as_id = parent.addr_space;
        let parent_fd_id = parent.fd_table;
        let parent_sh_id = parent.sighand;
        let parent_creds = parent.creds;
        let parent_groups = parent.groups.clone();
        let parent_sigmask = parent.sigmask;
        let mut child_regs = parent.task.regs;

        let parent_tg = self.thread_groups.get(&parent_tgid).ok_or(Errno::ESRCH)?;
        let (parent_pgid, parent_sid) = (parent_tg.pgid, parent_tg.sid);
        let parent_terminal = parent_tg.terminal;
        if parent_tg.exiting || parent_tg.zombie {
            return Err(Errno::EAGAIN);
        }

        // Pre-validate user TID pointers against parent VMAs before mutating any state.
        {
            let parent_as = self
                .addr_spaces
                .get(parent_as_id.0)
                .and_then(Option::as_ref)
                .ok_or(Errno::EINVAL)?;
            if parent_settid {
                validate_user_writable(&parent_as.vmas, args.parent_tid, 4)?;
            }
            if child_settid {
                validate_user_writable(&parent_as.vmas, args.child_tid, 4)?;
            }
        }

        // Allocate child TID first (rolled back if any subsequent step fails).
        let child_tid = self.pids.alloc()?;

        // Allocate child ASID up front on fork so hitting the 63-ASID cap fails fast before
        // retaining OFDs or touching page tables.
        let new_asid = if share_vm {
            None
        } else {
            match self.asids.alloc() {
                Ok(asid) => Some(asid),
                Err(err) => {
                    self.pids.free(child_tid);
                    return Err(err);
                }
            }
        };

        // Clone and retain external OFDs when `!CLONE_FILES`, rolling back on failure.
        let (child_fd_id, retained_ofds) = if share_files {
            if let Err(err) = self.retain_fd_table(parent_fd_id) {
                if let Some(asid) = new_asid {
                    let _ = self.asids.free(asid);
                }
                self.pids.free(child_tid);
                return Err(err);
            }
            (parent_fd_id, Vec::new())
        } else {
            let cloned_fds = match self.fd_tables.get(parent_fd_id.0).and_then(Option::as_ref) {
                Some(entry) => entry.fds.clone(),
                None => {
                    if let Some(asid) = new_asid {
                        let _ = self.asids.free(asid);
                    }
                    self.pids.free(child_tid);
                    return Err(Errno::EINVAL);
                }
            };
            let mut retained = Vec::new();
            let mut retain_err = None;
            for ofd in cloned_fds.unique_ofds() {
                match ofd_hook.retain_ofd(ofd) {
                    Ok(()) => retained.push(ofd.clone()),
                    Err(err) => {
                        retain_err = Some(err);
                        break;
                    }
                }
            }
            if let Some(err) = retain_err {
                for ofd in &retained {
                    ofd_hook.release_ofd(ofd);
                }
                if let Some(asid) = new_asid {
                    let _ = self.asids.free(asid);
                }
                self.pids.free(child_tid);
                return Err(err);
            }
            let id = self.insert_fd_table(cloned_fds);
            (id, retained)
        };

        // Share or allocate sighand group.
        let child_sh_id = if share_sighand {
            if let Err(err) = self.retain_sighand(parent_sh_id) {
                self.rollback_fd_table_alloc(child_fd_id, share_files, &retained_ofds, ofd_hook);
                if let Some(asid) = new_asid {
                    let _ = self.asids.free(asid);
                }
                self.pids.free(child_tid);
                return Err(err);
            }
            parent_sh_id
        } else {
            self.insert_sighand()
        };

        // Share address space (`CLONE_VM`) or CoW-fork via `VmMapSet::share_cow_into`.
        let (child_as_id, child_asid) = if let Some(dst_asid) = new_asid {
            let mut child_vmas = VmMapSet::new();
            let share_res = {
                let parent_as = self
                    .addr_spaces
                    .get_mut(parent_as_id.0)
                    .and_then(Option::as_mut);
                match parent_as {
                    Some(entry) => entry.vmas.share_cow_into(
                        space,
                        alloc,
                        entry.asid,
                        dst_asid,
                        &mut child_vmas,
                    ),
                    None => Err(Errno::EINVAL),
                }
            };
            if let Err(err) = share_res {
                self.rollback_sighand_alloc(child_sh_id, share_sighand);
                self.rollback_fd_table_alloc(child_fd_id, share_files, &retained_ofds, ofd_hook);
                let _ = self.asids.free(dst_asid);
                self.pids.free(child_tid);
                return Err(err);
            }
            (self.insert_addr_space(dst_asid, child_vmas), dst_asid)
        } else {
            let asid = match self.retain_addr_space(parent_as_id) {
                Ok(a) => a,
                Err(err) => {
                    self.rollback_sighand_alloc(child_sh_id, share_sighand);
                    self.rollback_fd_table_alloc(
                        child_fd_id,
                        share_files,
                        &retained_ofds,
                        ofd_hook,
                    );
                    self.pids.free(child_tid);
                    return Err(err);
                }
            };
            (parent_as_id, asid)
        };

        // Prepare child register frame (child returns 0 in RAX) and construct `Task` before
        // writing any user memory words so no later validation error can leave a stray TID.
        child_regs.rax = 0;
        if args.stack != 0 {
            child_regs.rsp = args.stack + args.stack_size;
        }
        if set_tls {
            child_regs.fs_base = args.tls;
        }

        let (child_tgid, child_ppid, child_exit_signal) = if is_thread {
            (parent_tgid, parent_ppid, 0)
        } else {
            (child_tid, parent_tgid, args.exit_signal as u32)
        };

        let mut child_task = match Task::new(child_tid, child_tgid, child_asid, child_regs) {
            Ok(t) => t,
            Err(err) => {
                self.rollback_addr_space_alloc(space, alloc, child_as_id, share_vm);
                self.rollback_sighand_alloc(child_sh_id, share_sighand);
                self.rollback_fd_table_alloc(child_fd_id, share_files, &retained_ofds, ofd_hook);
                self.pids.free(child_tid);
                return Err(err);
            }
        };
        if child_cleartid {
            child_task.clear_child_tid = args.child_tid;
        }

        // Phase 1: pre-resolve DemandZero/CoW pages for both TID pointers before modifying either.
        if parent_settid {
            let res = {
                let parent_as = self
                    .addr_spaces
                    .get_mut(parent_as_id.0)
                    .and_then(Option::as_mut);
                match parent_as {
                    Some(entry) => ensure_user_writable_with_cow(
                        space,
                        alloc,
                        &mut entry.vmas,
                        entry.asid,
                        args.parent_tid,
                        4,
                    ),
                    None => Err(Errno::EINVAL),
                }
            };
            if let Err(err) = res {
                self.rollback_addr_space_alloc(space, alloc, child_as_id, share_vm);
                self.rollback_sighand_alloc(child_sh_id, share_sighand);
                self.rollback_fd_table_alloc(child_fd_id, share_files, &retained_ofds, ofd_hook);
                self.pids.free(child_tid);
                return Err(err);
            }
        }
        if child_settid {
            let res = {
                let child_as = self
                    .addr_spaces
                    .get_mut(child_as_id.0)
                    .and_then(Option::as_mut);
                match child_as {
                    Some(entry) => ensure_user_writable_with_cow(
                        space,
                        alloc,
                        &mut entry.vmas,
                        entry.asid,
                        args.child_tid,
                        4,
                    ),
                    None => Err(Errno::EINVAL),
                }
            };
            if let Err(err) = res {
                self.rollback_addr_space_alloc(space, alloc, child_as_id, share_vm);
                self.rollback_sighand_alloc(child_sh_id, share_sighand);
                self.rollback_fd_table_alloc(child_fd_id, share_files, &retained_ofds, ofd_hook);
                self.pids.free(child_tid);
                return Err(err);
            }
        }

        // Phase 2: write CLONE_PARENT_SETTID (saving old bytes so a failed CLONE_CHILD_SETTID
        // store restores parent memory cleanly) and then CLONE_CHILD_SETTID.
        let parent_asid_for_tid = self
            .addr_spaces
            .get(parent_as_id.0)
            .and_then(Option::as_ref)
            .map(|e| e.asid);
        let mut saved_parent_tid: Option<(u16, [u8; 4])> = None;
        if parent_settid {
            let res = match parent_asid_for_tid {
                Some(p_asid) => {
                    let mut old = [0u8; 4];
                    match space.copy_from_user(p_asid, args.parent_tid, &mut old) {
                        Ok(()) => match space.copy_to_user(
                            p_asid,
                            args.parent_tid,
                            &child_tid.get().to_le_bytes(),
                        ) {
                            Ok(()) => {
                                saved_parent_tid = Some((p_asid, old));
                                Ok(())
                            }
                            Err(e) => Err(Errno::from(e)),
                        },
                        Err(e) => Err(Errno::from(e)),
                    }
                }
                None => Err(Errno::EINVAL),
            };
            if let Err(err) = res {
                self.rollback_addr_space_alloc(space, alloc, child_as_id, share_vm);
                self.rollback_sighand_alloc(child_sh_id, share_sighand);
                self.rollback_fd_table_alloc(child_fd_id, share_files, &retained_ofds, ofd_hook);
                self.pids.free(child_tid);
                return Err(err);
            }
        }
        if child_settid {
            let res = space
                .copy_to_user(child_asid, args.child_tid, &child_tid.get().to_le_bytes())
                .map_err(Errno::from);
            if let Err(err) = res {
                if let Some((p_asid, old)) = saved_parent_tid {
                    let _ = space.copy_to_user(p_asid, args.parent_tid, &old);
                }
                self.rollback_addr_space_alloc(space, alloc, child_as_id, share_vm);
                self.rollback_sighand_alloc(child_sh_id, share_sighand);
                self.rollback_fd_table_alloc(child_fd_id, share_files, &retained_ofds, ofd_hook);
                self.pids.free(child_tid);
                return Err(err);
            }
        }

        let serial = self.next_serial();
        let child_rec = ProcessRecord {
            task: child_task,
            ppid: child_ppid,
            exit_signal: child_exit_signal,
            addr_space: child_as_id,
            fd_table: child_fd_id,
            sighand: child_sh_id,
            creds: parent_creds,
            groups: parent_groups,
            sigmask: parent_sigmask,
            pending_signals: 0,
            serial,
        };
        self.tasks.insert(child_tid, child_rec);

        if is_thread {
            if let Some(tg) = self.thread_groups.get_mut(&parent_tgid) {
                tg.threads.insert(child_tid);
            }
        } else {
            self.thread_groups.insert(
                child_tgid,
                ThreadGroup {
                    tgid: child_tgid,
                    ppid: parent_tgid,
                    pgid: parent_pgid,
                    sid: parent_sid,
                    terminal: parent_terminal,
                    hung_up_group: None,
                    has_execed: false,
                    leader_tid: child_tid,
                    exit_signal: child_exit_signal,
                    threads: BTreeSet::from([child_tid]),
                    children: BTreeSet::new(),
                    exit_status: None,
                    job_event: None,
                    exiting: false,
                    zombie: false,
                    serial,
                    start_ns: 0,
                    ended_leader: None,
                },
            );
            if let Some(parent_tg) = self.thread_groups.get_mut(&parent_tgid) {
                parent_tg.children.insert(child_tgid);
            }
        }

        Ok(child_tid)
    }

    /// Terminates a single thread with `exit_code` (masked to `0..=255`), tearing down shared
    /// resources immediately (in bounded `<= 64`-unit steps) when their refcount hits `0`.
    pub fn exit<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        tid: TaskId,
        exit_code: i32,
    ) -> Result<ExitOutcome, Errno> {
        let mut hook = NoopOfdRefHook;
        self.exit_with_hooks(space, alloc, tid, exit_code, &mut hook)
    }

    /// Terminates a single thread with external OFD release hook.
    pub fn exit_with_hooks<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        tid: TaskId,
        exit_code: i32,
        ofd_hook: &mut impl OfdRefHook,
    ) -> Result<ExitOutcome, Errno> {
        let status = ExitStatus::Exited(mask_exit_status(exit_code));
        self.terminate_single_thread(space, alloc, tid, status, false, ofd_hook)
    }

    /// Terminates a single thread, queueing any final address-space tear-down for bounded
    /// incremental execution via [`Self::step_teardown`].
    pub fn exit_deferred<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        tid: TaskId,
        exit_code: i32,
        ofd_hook: &mut impl OfdRefHook,
    ) -> Result<ExitOutcome, Errno> {
        let status = ExitStatus::Exited(mask_exit_status(exit_code));
        self.terminate_single_thread(space, alloc, tid, status, true, ofd_hook)
    }

    /// Terminates all threads in `tid`'s thread group with `exit_code` (masked to `0..=255`),
    /// tearing down shared resources immediately (in bounded `<= 64`-unit steps) when their
    /// refcount hits `0`.
    pub fn exit_group<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        tid: TaskId,
        exit_code: i32,
    ) -> Result<ExitOutcome, Errno> {
        let mut hook = NoopOfdRefHook;
        self.exit_group_with_hooks(space, alloc, tid, exit_code, &mut hook)
    }

    /// Terminates all threads in `tid`'s thread group with external OFD release hook.
    pub fn exit_group_with_hooks<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        tid: TaskId,
        exit_code: i32,
        ofd_hook: &mut impl OfdRefHook,
    ) -> Result<ExitOutcome, Errno> {
        let status = ExitStatus::Exited(mask_exit_status(exit_code));
        let tgid = self.tasks.get(&tid).ok_or(Errno::ESRCH)?.task.tgid;
        self.terminate_group(space, alloc, tgid, status, false, ofd_hook)
    }

    /// Terminates all threads in `tid`'s thread group, queueing any final address-space tear-down
    /// for bounded incremental execution via [`Self::step_teardown`].
    pub fn exit_group_deferred<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        tid: TaskId,
        exit_code: i32,
        ofd_hook: &mut impl OfdRefHook,
    ) -> Result<ExitOutcome, Errno> {
        let status = ExitStatus::Exited(mask_exit_status(exit_code));
        let tgid = self.tasks.get(&tid).ok_or(Errno::ESRCH)?.task.tgid;
        self.terminate_group(space, alloc, tgid, status, true, ofd_hook)
    }

    /// Terminates `tid`'s thread group and, if `init` (PID 1) terminated, publishes its exit
    /// status once to `ConsoleRingHeader` (preserving `LX19`'s once-only rule).
    pub fn exit_group_with_init_publish<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        alloc: &mut FrameAllocator,
        writer: &ConsoleRingWriter,
        tid: TaskId,
        exit_code: i32,
        ofd_hook: &mut impl OfdRefHook,
    ) -> Result<ExitOutcome, Errno> {
        let outcome =
            self.exit_group_with_hooks(frame.user_space_mut(), alloc, tid, exit_code, ofd_hook)?;
        if let Some(code) = outcome.init_exit_code {
            writer
                .publish_exit_status_to_frame(frame, code)
                .map_err(Errno::from)?;
        }
        Ok(outcome)
    }

    /// Terminates an entire thread group due to a fatal signal (`LX11-signals`).
    pub fn terminate_by_signal<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        tgid: TaskId,
        sig: u32,
        core_dump: bool,
        ofd_hook: &mut impl OfdRefHook,
    ) -> Result<ExitOutcome, Errno> {
        if sig == 0 || sig > MAX_SIGNAL {
            return Err(Errno::EINVAL);
        }
        let status = ExitStatus::Signaled { sig, core_dump };
        self.terminate_group(space, alloc, tgid, status, false, ofd_hook)
    }

    /// Advances the oldest deferred address-space tear-down by at most one bounded step
    /// (`<= MMU_WORK_BUDGET` = 64 pages / work units).
    ///
    /// Keeps the ASID reserved until all pages are unmapped and scrubbed, freeing the ASID only
    /// when [`VmMapSet::teardown_step`] returns `Ok(true)`.
    pub fn step_teardown<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<TeardownStepOutcome, Errno> {
        let Some(front) = self.pending_teardowns.front_mut() else {
            return Ok(TeardownStepOutcome::Idle);
        };
        let asid = front.asid;
        match front.vmas.teardown_step(space, alloc, asid) {
            Ok(true) => {
                let _ = self.pending_teardowns.pop_front();
                let freed = self.asids.free(asid).is_ok();
                Ok(TeardownStepOutcome::Completed {
                    asid,
                    asid_freed: freed,
                })
            }
            Ok(false) => Ok(TeardownStepOutcome::InProgress { asid }),
            Err(err) => {
                if front.first_err.is_none() {
                    front.first_err = Some(err);
                }
                Err(err)
            }
        }
    }

    /// Runs [`Self::step_teardown`] until all deferred address-space teardowns complete.
    pub fn drain_teardowns<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<usize, Errno> {
        let mut steps = 0usize;
        loop {
            match self.step_teardown(space, alloc)? {
                TeardownStepOutcome::Idle => return Ok(steps),
                TeardownStepOutcome::InProgress { .. } | TeardownStepOutcome::Completed { .. } => {
                    steps += 1;
                }
            }
        }
    }

    /// Implements Linux `wait4(pid, options)` for `waiter_tid`.
    ///
    /// - `pid > 0`: wait for the specific child TGID `pid`.
    /// - `pid == -1`: wait for any child.
    /// - `pid == 0`: wait for any child in the waiter's process group.
    /// - `pid < -1`: wait for any child in process group `|pid|`.
    /// - Returns [`Errno::ECHILD`] when no matching child exists.
    /// - Returns [`WaitResult::NoHang`] when `WNOHANG` is set and matching children are still live.
    /// - Returns [`WaitResult::Blocked`] when blocking is required (registering `waiter_tid` so
    ///   subsequent child exits include it in [`ExitOutcome::woken_waiters`]).
    /// - On reaping, removes the zombie thread group and frees its PID slot.
    /// - With `WUNTRACED` or `WCONTINUED`, a child that was stopped or continued is reported once.
    pub fn wait4(
        &mut self,
        waiter_tid: TaskId,
        pid: i32,
        options: u32,
    ) -> Result<WaitResult, Errno> {
        let peek = self.peek_wait4(waiter_tid, pid, options)?;
        if let Some((pid, status)) = peek.child {
            self.commit_wait(waiter_tid, peek.waiter_tgid, pid, status);
            let wstatus = status.to_wstatus();
            return Ok(match status {
                ChildStatus::Ended(status) => WaitResult::Reaped {
                    pid,
                    wstatus,
                    status,
                },
                ChildStatus::Changed(_) => WaitResult::Changed { pid, wstatus },
            });
        }
        if (options & WNOHANG) != 0 {
            self.waiters.remove(&waiter_tid);
            return Ok(WaitResult::NoHang);
        }
        self.waiters.insert(
            waiter_tid,
            WaiterEntry {
                waiter_tid,
                waiter_tgid: peek.waiter_tgid,
                waiter_pgid: peek.waiter_pgid,
                target_pid: pid,
            },
        );
        Ok(WaitResult::Blocked)
    }

    /// Makes the next process or thread get the ID `next`, or the first free one after it.
    #[cfg(test)]
    pub(crate) fn set_next_id(&mut self, next: u32) {
        self.pids.next = next;
    }

    /// Returns a number that no process and no `execve` has got yet.
    pub(crate) fn next_serial(&mut self) -> u64 {
        self.last_serial += 1;
        self.last_serial
    }

    /// Returns the ID that the newest process or thread got.
    pub fn last_id(&self) -> u32 {
        self.pids.next.saturating_sub(1)
    }

    /// Syscall-level `wait4(pid, wstatus_ptr, options, rusage_ptr)` wrapper writing `wstatus`
    /// and zeroing `rusage` (if non-zero) in the caller's address space.
    ///
    /// Selection is separated from commit: all fallible fault-resolution and user-memory writes
    /// succeed strictly before the zombie is removed and its PID freed, so an `ENOMEM`/`EFAULT`
    /// never loses a child's exit status. If the `rusage` write fails after `wstatus` was written,
    /// the prior `wstatus` bytes are restored.
    #[allow(clippy::too_many_arguments)]
    pub fn sys_wait4<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        scheduler: &mut Scheduler,
        waiter_tid: TaskId,
        pid: i32,
        wstatus_ptr: u64,
        options: u32,
        rusage_ptr: u64,
    ) -> Result<SyscallOutcome, Errno> {
        if (options & !WAIT4_VALID_OPTIONS) != 0 {
            return Err(Errno::EINVAL);
        }
        // Pre-validate output user buffers before touching waiter state or reaping.
        let as_id = self.tasks.get(&waiter_tid).ok_or(Errno::ESRCH)?.addr_space;
        {
            let entry = self
                .addr_spaces
                .get(as_id.0)
                .and_then(Option::as_ref)
                .ok_or(Errno::EINVAL)?;
            if wstatus_ptr != 0 {
                validate_user_writable(&entry.vmas, wstatus_ptr, 4)?;
            }
            if rusage_ptr != 0 {
                validate_user_writable(&entry.vmas, rusage_ptr, RUSAGE_SIZE)?;
            }
        }

        let peek = self.peek_wait4(waiter_tid, pid, options)?;
        if let Some((child, status)) = peek.child {
            let wstatus = status.to_wstatus();
            // Phase 1: resolve DemandZero/CoW pages for both output buffers before writing either.
            let asid = {
                let entry = self
                    .addr_spaces
                    .get_mut(as_id.0)
                    .and_then(Option::as_mut)
                    .ok_or(Errno::EINVAL)?;
                if wstatus_ptr != 0 {
                    ensure_user_writable_with_cow(
                        space,
                        alloc,
                        &mut entry.vmas,
                        entry.asid,
                        wstatus_ptr,
                        4,
                    )?;
                }
                if rusage_ptr != 0 {
                    ensure_user_writable_with_cow(
                        space,
                        alloc,
                        &mut entry.vmas,
                        entry.asid,
                        rusage_ptr,
                        RUSAGE_SIZE,
                    )?;
                }
                entry.asid
            };

            // Phase 2: write `wstatus` (saving old bytes for rollback) and zero `rusage`.
            let mut saved_wstatus: Option<[u8; 4]> = None;
            if wstatus_ptr != 0 {
                let mut old = [0u8; 4];
                space
                    .copy_from_user(asid, wstatus_ptr, &mut old)
                    .map_err(Errno::from)?;
                space
                    .copy_to_user(asid, wstatus_ptr, &(wstatus as u32).to_le_bytes())
                    .map_err(Errno::from)?;
                saved_wstatus = Some(old);
            }
            if rusage_ptr != 0 {
                let zeros = [0u8; RUSAGE_SIZE];
                if let Err(err) = space.copy_to_user(asid, rusage_ptr, &zeros) {
                    if let Some(old) = saved_wstatus {
                        let _ = space.copy_to_user(asid, wstatus_ptr, &old);
                    }
                    return Err(Errno::from(err));
                }
            }

            // Phase 3: commit reap strictly after all fallible user writes succeed.
            self.commit_wait(waiter_tid, peek.waiter_tgid, child, status);
            return Ok(SyscallOutcome::Return(u64::from(child.get())));
        }

        if (options & WNOHANG) != 0 {
            self.waiters.remove(&waiter_tid);
            return Ok(SyscallOutcome::Return(0));
        }

        self.waiters.insert(
            waiter_tid,
            WaiterEntry {
                waiter_tid,
                waiter_tgid: peek.waiter_tgid,
                waiter_pgid: peek.waiter_pgid,
                target_pid: pid,
            },
        );
        if let Some(rec) = self.tasks.get_mut(&waiter_tid) {
            rec.task.state = TaskState::Blocked;
        }
        if scheduler.current_id() == Some(waiter_tid) {
            let _ = scheduler.block_current();
        } else if let Some(t) = scheduler.task_mut(waiter_tid) {
            t.state = TaskState::Blocked;
        }
        Ok(SyscallOutcome::Yield(0))
    }

    fn peek_wait4(
        &mut self,
        waiter_tid: TaskId,
        pid: i32,
        options: u32,
    ) -> Result<WaitPeek, Errno> {
        if (options & !WAIT4_VALID_OPTIONS) != 0 {
            return Err(Errno::EINVAL);
        }
        let waiter = self.tasks.get(&waiter_tid).ok_or(Errno::ESRCH)?;
        let waiter_tgid = waiter.task.tgid;
        let waiter_tg = self.thread_groups.get(&waiter_tgid).ok_or(Errno::ESRCH)?;
        let waiter_pgid = waiter_tg.pgid;
        let children: Vec<TaskId> = waiter_tg.children.iter().copied().collect();

        let mut matched_any = false;
        let mut child = None;
        for child_tgid in children {
            let Some(child_tg) = self.thread_groups.get(&child_tgid) else {
                continue;
            };
            if !child_matches_pid(waiter_pgid, pid, child_tgid, child_tg.pgid) {
                continue;
            }
            matched_any = true;
            if child_tg.zombie {
                let status = child_tg.exit_status.unwrap_or(ExitStatus::Exited(0));
                child = Some((child_tgid, ChildStatus::Ended(status)));
                break;
            }
            let event = child_tg.job_event;
            if let Some(event) = event.filter(|event| options & event.wait_option() != 0) {
                child = Some((child_tgid, ChildStatus::Changed(event)));
                break;
            }
        }

        if !matched_any {
            self.waiters.remove(&waiter_tid);
            return Err(Errno::ECHILD);
        }
        Ok(WaitPeek {
            waiter_tgid,
            waiter_pgid,
            child,
        })
    }

    /// Records that `wait4` has reported `status` of a child, which releases it if it has ended.
    fn commit_wait(
        &mut self,
        waiter_tid: TaskId,
        waiter_tgid: TaskId,
        child_tgid: TaskId,
        status: ChildStatus,
    ) {
        self.waiters.remove(&waiter_tid);
        if let ChildStatus::Changed(_) = status {
            if let Some(child_tg) = self.thread_groups.get_mut(&child_tgid) {
                child_tg.job_event = None;
            }
            return;
        }
        if let Some(parent_tg) = self.thread_groups.get_mut(&waiter_tgid) {
            parent_tg.children.remove(&child_tgid);
        }
        self.thread_groups.remove(&child_tgid);
        self.pids.free(child_tgid);
    }

    fn terminate_single_thread<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        tid: TaskId,
        status: ExitStatus,
        deferred: bool,
        ofd_hook: &mut impl OfdRefHook,
    ) -> Result<ExitOutcome, Errno> {
        let mut rec = self.tasks.remove(&tid).ok_or(Errno::ESRCH)?;
        let tgid = rec.task.tgid;
        let code = match status {
            ExitStatus::Exited(c) => mask_exit_status(c),
            ExitStatus::Signaled { sig, .. } => 128 + (sig as i32),
        };
        rec.task.state = TaskState::Exited(code);
        self.waiters.remove(&tid);

        let mut cleared_child_tids = Vec::new();
        if rec.task.clear_child_tid != 0 {
            if let Some(entry) = self
                .addr_spaces
                .get_mut(rec.addr_space.0)
                .and_then(Option::as_mut)
            {
                if write_user_u32_with_cow(
                    space,
                    alloc,
                    &mut entry.vmas,
                    entry.asid,
                    rec.task.clear_child_tid,
                    0,
                )
                .is_ok()
                {
                    cleared_child_tids.push((entry.asid, rec.task.clear_child_tid));
                }
            }
        }

        if let Some(tg) = self.thread_groups.get_mut(&tgid) {
            tg.remove_thread(&rec);
        }
        // Release non-leader TID immediately; keep TGID reserved until reaped by `wait4`.
        if tid != tgid {
            self.pids.free(tid);
        }

        let (addr_space_released, teardown_err) =
            self.release_addr_space(space, alloc, rec.addr_space, deferred);
        let fd_table_released = self.release_fd_table(rec.fd_table, ofd_hook);
        self.release_sighand(rec.sighand);

        let mut outcome = ExitOutcome {
            status,
            terminated_tids: alloc::vec![tid],
            group_became_zombie: false,
            addr_space_released,
            fd_table_released,
            cleared_child_tids,
            reparented_children: 0,
            woken_waiters: Vec::new(),
            orphaned_groups: Vec::new(),
            parent_notify_signal: None,
            init_exit_code: None,
            teardown_err,
        };

        let is_last = self
            .thread_groups
            .get(&tgid)
            .is_some_and(|tg| tg.threads.is_empty());
        if is_last {
            self.finalize_thread_group(tgid, status, &mut outcome);
        }

        Ok(outcome)
    }

    /// Waits until no thread of the group of `tid` runs user code. The caller must not let them go
    /// on before the group is gone.
    pub(crate) fn stop_thread_group<S: VmSpaceOps>(&self, space: &mut S, tid: TaskId) {
        let tgid = self.tasks.get(&tid).map_or(tid, |rec| rec.task.tgid);
        if let Some(group) = self.thread_groups.get(&tgid) {
            let tids: Vec<TaskId> = group.threads.iter().copied().collect();
            self.stop_threads(space, &tids);
        }
    }

    /// Waits until none of `tids` runs user code. Until they are gone, the caller must not let
    /// them go on.
    fn stop_threads<S: VmSpaceOps>(&self, space: &mut S, tids: &[TaskId]) {
        for rec in tids.iter().filter_map(|tid| self.tasks.get(tid)) {
            space.stop_user_code(rec.task.asid());
        }
    }

    fn terminate_group<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        tgid: TaskId,
        status: ExitStatus,
        deferred: bool,
        ofd_hook: &mut impl OfdRefHook,
    ) -> Result<ExitOutcome, Errno> {
        let tids: Vec<TaskId> = {
            let tg = self.thread_groups.get_mut(&tgid).ok_or(Errno::ESRCH)?;
            if tg.zombie {
                return Err(Errno::ESRCH);
            }
            tg.exiting = true;
            tg.exit_status = Some(status);
            tg.threads.iter().copied().collect()
        };

        self.stop_threads(space, &tids);

        // Pass 1: Clear all threads' `clear_child_tid` while address spaces are still mapped.
        let mut cleared_child_tids = Vec::new();
        for &tid in &tids {
            if let Some(rec) = self.tasks.get(&tid) {
                let clear_addr = rec.task.clear_child_tid;
                let as_id = rec.addr_space;
                if clear_addr != 0 {
                    if let Some(entry) = self.addr_spaces.get_mut(as_id.0).and_then(Option::as_mut)
                    {
                        if write_user_u32_with_cow(
                            space,
                            alloc,
                            &mut entry.vmas,
                            entry.asid,
                            clear_addr,
                            0,
                        )
                        .is_ok()
                        {
                            cleared_child_tids.push((entry.asid, clear_addr));
                        }
                    }
                }
            }
        }

        // Pass 2: Remove every thread and drop its shared resource references.
        let mut addr_space_released = false;
        let mut fd_table_released = false;
        let mut teardown_err: Option<Errno> = None;
        let mut terminated_tids = Vec::new();
        for tid in tids {
            self.waiters.remove(&tid);
            if let Some(rec) = self.tasks.remove(&tid) {
                terminated_tids.push(tid);
                if let Some(tg) = self.thread_groups.get_mut(&tgid) {
                    tg.remove_thread(&rec);
                }
                if tid != tgid {
                    self.pids.free(tid);
                }
                let (as_rel, err) = self.release_addr_space(space, alloc, rec.addr_space, deferred);
                if as_rel {
                    addr_space_released = true;
                }
                if teardown_err.is_none() {
                    teardown_err = err;
                }
                if self.release_fd_table(rec.fd_table, ofd_hook) {
                    fd_table_released = true;
                }
                self.release_sighand(rec.sighand);
            }
        }

        let mut outcome = ExitOutcome {
            status,
            terminated_tids,
            group_became_zombie: false,
            addr_space_released,
            fd_table_released,
            cleared_child_tids,
            reparented_children: 0,
            woken_waiters: Vec::new(),
            orphaned_groups: Vec::new(),
            parent_notify_signal: None,
            init_exit_code: None,
            teardown_err,
        };
        self.finalize_thread_group(tgid, status, &mut outcome);
        Ok(outcome)
    }

    fn finalize_thread_group(
        &mut self,
        tgid: TaskId,
        fallback_status: ExitStatus,
        outcome: &mut ExitOutcome,
    ) {
        let init = init_pid();
        // The groups that this process could continue until now, and its own, which its parent
        // could continue.
        let mut groups = BTreeSet::new();
        if let Some(tg) = self.thread_groups.get(&tgid) {
            let relatives = tg.children.iter().map(|child| (child, &tgid));
            for (child, parent) in relatives.chain([(&tgid, &tg.ppid)]) {
                let child = self.thread_groups.get(child);
                if let Some((child, parent)) = child.zip(self.thread_groups.get(parent)) {
                    if !child.zombie && child.sid == parent.sid && child.pgid != parent.pgid {
                        groups.insert(child.pgid);
                    }
                }
            }
        }
        let (ppid, pgid, exit_signal, children, final_status) = {
            let Some(tg) = self.thread_groups.get_mut(&tgid) else {
                return;
            };
            tg.zombie = true;
            tg.exiting = true;
            let final_status = tg.exit_status.unwrap_or(fallback_status);
            tg.exit_status = Some(final_status);
            let children: Vec<TaskId> = tg.children.iter().copied().collect();
            tg.children.clear();
            (tg.ppid, tg.pgid, tg.exit_signal, children, final_status)
        };

        outcome.status = final_status;
        outcome.group_became_zombie = true;
        if tgid == init {
            let code = match final_status {
                ExitStatus::Exited(c) => mask_exit_status(c),
                ExitStatus::Signaled { sig, .. } => mask_exit_status(128 + (sig as i32)),
            };
            outcome.init_exit_code = Some(code);
        }

        // Reparent any surviving or unreaped zombie children to `init` (PID 1).
        if tgid != init && !children.is_empty() && self.thread_groups.contains_key(&init) {
            for child_tgid in children {
                let mut child_info = None;
                if let Some(child_tg) = self.thread_groups.get_mut(&child_tgid) {
                    child_tg.ppid = init;
                    child_info = Some((child_tg.pgid, child_tg.zombie));
                }
                if let Some(init_tg) = self.thread_groups.get_mut(&init) {
                    init_tg.children.insert(child_tgid);
                }
                if let Some((child_pgid, is_zombie)) = child_info {
                    for (&wtid, rec) in &mut self.tasks {
                        if rec.task.tgid == child_tgid {
                            let _ = wtid;
                            rec.ppid = init;
                        }
                    }
                    outcome.reparented_children += 1;
                    if is_zombie {
                        self.wake_matching_waiters(
                            init,
                            child_tgid,
                            child_pgid,
                            &mut outcome.woken_waiters,
                        );
                    }
                }
            }
        }

        groups.retain(|&pgid| self.is_orphaned_group(pgid));
        outcome.orphaned_groups = groups.into_iter().collect();

        if ppid != tgid {
            if exit_signal != 0 {
                outcome.parent_notify_signal = Some((ppid, exit_signal));
            }
            self.wake_matching_waiters(ppid, tgid, pgid, &mut outcome.woken_waiters);
        }
    }

    /// Notes that a signal has stopped or continued `tgid`, for `wait4`. Returns the tasks that
    /// wait for that child and have to look again.
    pub fn set_job_event(&mut self, tgid: TaskId, event: JobEvent) -> Vec<TaskId> {
        let mut woken = Vec::new();
        if let Some(tg) = self.thread_groups.get_mut(&tgid) {
            tg.job_event = Some(event);
            let (ppid, pgid) = (tg.ppid, tg.pgid);
            self.wake_matching_waiters(ppid, tgid, pgid, &mut woken);
        }
        woken
    }

    /// Returns `true` if no process of the group `pgid` has a parent in another group of the same
    /// session. Then nobody can continue the group after a stop.
    pub fn is_orphaned_group(&self, pgid: TaskId) -> bool {
        !self.thread_groups.values().any(|tg| {
            let parent = self.thread_groups.get(&tg.ppid);
            tg.pgid == pgid
                && !tg.zombie
                && parent.is_some_and(|p| !p.zombie && p.pgid != pgid && p.sid == tg.sid)
        })
    }

    fn wake_matching_waiters(
        &mut self,
        parent_tgid: TaskId,
        child_tgid: TaskId,
        child_pgid: TaskId,
        out: &mut Vec<TaskId>,
    ) {
        let matched: Vec<TaskId> = self
            .waiters
            .iter()
            .filter(|(_, entry)| entry.matches_child(parent_tgid, child_tgid, child_pgid))
            .map(|(&tid, _)| tid)
            .collect();
        for tid in matched {
            self.waiters.remove(&tid);
            if !out.contains(&tid) {
                out.push(tid);
            }
        }
    }

    fn insert_addr_space(&mut self, asid: u16, vmas: VmMapSet) -> AddrSpaceId {
        let entry = AddrSpaceEntry {
            asid,
            vmas,
            refcount: 1,
        };
        if let Some(idx) = self.free_addr_spaces.pop() {
            self.addr_spaces[idx] = Some(entry);
            AddrSpaceId(idx)
        } else {
            let idx = self.addr_spaces.len();
            self.addr_spaces.push(Some(entry));
            AddrSpaceId(idx)
        }
    }

    fn retain_addr_space(&mut self, id: AddrSpaceId) -> Result<u16, Errno> {
        let entry = self
            .addr_spaces
            .get_mut(id.0)
            .and_then(Option::as_mut)
            .ok_or(Errno::EINVAL)?;
        entry.refcount = entry.refcount.checked_add(1).ok_or(Errno::EAGAIN)?;
        Ok(entry.asid)
    }

    fn release_addr_space<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        id: AddrSpaceId,
        deferred: bool,
    ) -> (bool, Option<Errno>) {
        let drop_now = match self.addr_spaces.get_mut(id.0).and_then(Option::as_mut) {
            Some(entry) => {
                entry.refcount -= 1;
                entry.refcount == 0
            }
            None => return (false, None),
        };
        if !drop_now {
            return (false, None);
        }
        let Some(mut entry) = self.addr_spaces[id.0].take() else {
            return (false, None);
        };
        space.stop_user_code(entry.asid);
        self.free_addr_spaces.push(id.0);
        self.changed_file_pages
            .append(&mut entry.vmas.take_changed_file_pages());

        if deferred {
            if entry.vmas.is_empty() {
                let _ = self.asids.free(entry.asid);
                return (true, None);
            }
            self.pending_teardowns.push_back(PendingTeardown {
                asid: entry.asid,
                vmas: entry.vmas,
                first_err: None,
            });
            return (true, None);
        }

        let mut first_err: Option<Errno> = None;
        loop {
            match entry.vmas.teardown_step(space, alloc, entry.asid) {
                Ok(true) => break,
                Ok(false) => {}
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                    break;
                }
            }
        }
        if entry.vmas.is_empty() && first_err.is_none() {
            let _ = self.asids.free(entry.asid);
        } else {
            // Fail-closed: keep ASID quarantined until remaining mappings/frames are safely cleared.
            self.pending_teardowns.push_back(PendingTeardown {
                asid: entry.asid,
                vmas: entry.vmas,
                first_err,
            });
        }
        (true, first_err)
    }

    fn rollback_addr_space_alloc<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        id: AddrSpaceId,
        _shared: bool,
    ) {
        let _ = self.release_addr_space(space, alloc, id, false);
    }

    fn insert_fd_table(&mut self, fds: FDTable<OfdKind>) -> FdTableId {
        let entry = FdTableEntry { fds, refcount: 1 };
        if let Some(idx) = self.free_fd_tables.pop() {
            self.fd_tables[idx] = Some(entry);
            FdTableId(idx)
        } else {
            let idx = self.fd_tables.len();
            self.fd_tables.push(Some(entry));
            FdTableId(idx)
        }
    }

    fn retain_fd_table(&mut self, id: FdTableId) -> Result<(), Errno> {
        let entry = self
            .fd_tables
            .get_mut(id.0)
            .and_then(Option::as_mut)
            .ok_or(Errno::EINVAL)?;
        entry.refcount = entry.refcount.checked_add(1).ok_or(Errno::EAGAIN)?;
        Ok(())
    }

    fn release_fd_table(&mut self, id: FdTableId, ofd_hook: &mut impl OfdRefHook) -> bool {
        let drop_now = match self.fd_tables.get_mut(id.0).and_then(Option::as_mut) {
            Some(entry) => {
                entry.refcount -= 1;
                entry.refcount == 0
            }
            None => return false,
        };
        if !drop_now {
            return false;
        }
        let Some(mut entry) = self.fd_tables[id.0].take() else {
            return false;
        };
        self.free_fd_tables.push(id.0);
        for ofd in entry.fds.close_all() {
            ofd_hook.release_ofd(&ofd);
        }
        true
    }

    fn rollback_fd_table_alloc(
        &mut self,
        id: FdTableId,
        shared: bool,
        retained_ofds: &[OpenFileDesc],
        ofd_hook: &mut impl OfdRefHook,
    ) {
        if shared {
            let mut noop = NoopOfdRefHook;
            let _ = self.release_fd_table(id, &mut noop);
        } else {
            if let Some(entry) = self.fd_tables[id.0].take() {
                drop(entry);
                self.free_fd_tables.push(id.0);
            }
            for ofd in retained_ofds {
                ofd_hook.release_ofd(ofd);
            }
        }
    }

    fn insert_sighand(&mut self) -> SighandId {
        let entry = SighandEntry { refcount: 1 };
        if let Some(idx) = self.free_sighands.pop() {
            self.sighands[idx] = Some(entry);
            SighandId(idx)
        } else {
            let idx = self.sighands.len();
            self.sighands.push(Some(entry));
            SighandId(idx)
        }
    }

    fn retain_sighand(&mut self, id: SighandId) -> Result<(), Errno> {
        let entry = self
            .sighands
            .get_mut(id.0)
            .and_then(Option::as_mut)
            .ok_or(Errno::EINVAL)?;
        entry.refcount = entry.refcount.checked_add(1).ok_or(Errno::EAGAIN)?;
        Ok(())
    }

    fn release_sighand(&mut self, id: SighandId) {
        let drop_now = match self.sighands.get_mut(id.0).and_then(Option::as_mut) {
            Some(entry) => {
                entry.refcount -= 1;
                entry.refcount == 0
            }
            None => return,
        };
        if drop_now {
            self.sighands[id.0] = None;
            self.free_sighands.push(id.0);
        }
    }

    fn rollback_sighand_alloc(&mut self, id: SighandId, _shared: bool) {
        self.release_sighand(id);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    use frame_api::{FrameError, UntypedSliceOps, VerifiedFrame};
    use frame_mock::{MockConfig, MockFrame, MockUserSpace};
    use hv_abi::{
        arena::ConsoleRingHeader, MmuOp, MmuProgress, ProtFlags, UserRegs, MMU_WORK_BUDGET,
        PAGE_SIZE,
    };

    use super::*;
    use crate::console::init_stdio_fds;
    use crate::pipe::PipeTable;
    use crate::vm_mappings::MmapFlags;

    /// Wrapper over `MockUserSpace` recording every `map_batch` and `unmap` call and optionally
    /// returning partial progress or injecting `Enomem`.
    struct SpyVmSpace<'a> {
        inner: &'a mut MockUserSpace,
        batch_calls: Vec<(u16, usize)>,
        unmap_calls: Vec<(u16, u64, u64)>,
        copy_to_user_calls: usize,
        max_batch_done: Option<u32>,
        max_unmap_pages: Option<u64>,
        fail_batch_for_asid: Option<(u16, usize)>,
        fail_copy_to_user_on_call: Option<usize>,
    }

    impl<'a> SpyVmSpace<'a> {
        fn new(frame: &'a mut MockFrame) -> Self {
            Self {
                inner: frame.user_space_mut(),
                batch_calls: Vec::new(),
                unmap_calls: Vec::new(),
                copy_to_user_calls: 0,
                max_batch_done: None,
                max_unmap_pages: None,
                fail_batch_for_asid: None,
                fail_copy_to_user_on_call: None,
            }
        }
    }

    impl VmSpaceOps for SpyVmSpace<'_> {
        fn untyped_ram_range(&self) -> (u64, u64) {
            self.inner.untyped_ram_range()
        }

        fn map_untyped(
            &mut self,
            asid: u16,
            vaddr: u64,
            gpa: u64,
            prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            self.inner.map_untyped(asid, vaddr, gpa, prot)
        }

        fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
            self.batch_calls.push((asid, ops.len()));
            assert!(ops.len() <= MMU_WORK_BUDGET as usize);
            if let Some((target_asid, fail_on_call)) = self.fail_batch_for_asid {
                let count_for_asid = self
                    .batch_calls
                    .iter()
                    .filter(|(a, _)| *a == target_asid)
                    .count();
                if asid == target_asid && count_for_asid == fail_on_call {
                    return Ok(MmuProgress {
                        done: 0,
                        status: hv_abi::HvStatus::Enomem.as_u32(),
                        resume_vaddr: 0,
                    });
                }
            }
            let slice = if let Some(cap) = self.max_batch_done {
                let n = (cap as usize).min(ops.len());
                &ops[..n]
            } else {
                ops
            };
            self.inner.map_batch(asid, slice)
        }

        fn unmap(&mut self, asid: u16, vaddr: u64, len: u64) -> Result<MmuProgress, FrameError> {
            self.unmap_calls.push((asid, vaddr, len));
            assert!(len <= (MMU_WORK_BUDGET as u64) * PAGE_SIZE);
            let effective_len = if let Some(cap_pages) = self.max_unmap_pages {
                len.min(cap_pages * PAGE_SIZE)
            } else {
                len
            };
            self.inner.unmap(asid, vaddr, effective_len)
        }

        fn protect(
            &mut self,
            asid: u16,
            vaddr: u64,
            gpa: u64,
            prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            self.inner.protect(asid, vaddr, gpa, prot)
        }

        fn run_user(
            &mut self,
            asid: u16,
            regs: &mut hv_abi::UserRegs,
        ) -> Result<hv_abi::UserExitInfo, FrameError> {
            self.inner.run_user(asid, regs)
        }

        fn copy_from_user(
            &self,
            asid: u16,
            user_vaddr: u64,
            dst: &mut [u8],
        ) -> Result<(), FrameError> {
            self.inner.copy_from_user(asid, user_vaddr, dst)
        }

        fn copy_to_user(
            &mut self,
            asid: u16,
            user_vaddr: u64,
            src: &[u8],
        ) -> Result<(), FrameError> {
            self.copy_to_user_calls += 1;
            if self.fail_copy_to_user_on_call == Some(self.copy_to_user_calls) {
                return Err(FrameError::Fault);
            }
            self.inner.copy_to_user(asid, user_vaddr, src)
        }

        fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
            self.inner.read_untyped(gpa, dst)
        }

        fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
            self.inner.write_untyped(gpa, src)
        }

        fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
            self.inner.zero_untyped_page(gpa)
        }

        fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError> {
            self.inner.copy_untyped_page(src_gpa, dst_gpa)
        }
    }

    fn setup_init(frame: &mut MockFrame) -> (FrameAllocator, ProcessTable, TaskId) {
        let mut alloc = FrameAllocator::from_vm_space(frame.user_space()).unwrap();
        let mut vmas = VmMapSet::new();
        let mut fds = FDTable::default();
        init_stdio_fds(&mut fds).unwrap();
        let rw = ProtFlags::READ.union(ProtFlags::WRITE);
        let flags = MmapFlags::PRIVATE | MmapFlags::ANONYMOUS;
        let _ = vmas
            .mmap(
                frame.user_space_mut(),
                &mut alloc,
                1,
                0x2000_0000,
                PAGE_SIZE,
                rw,
                flags | MmapFlags::FIXED,
            )
            .unwrap();
        let mut procs = ProcessTable::new();
        let init = procs
            .register_init(1, vmas, fds, UserRegs::default())
            .unwrap();
        (alloc, procs, init)
    }

    #[test]
    fn id_changes_follow_the_linux_rules() {
        const KEEP: u32 = IdSet::KEEP;
        let ids = |real, effective, saved| IdSet {
            real,
            effective,
            saved,
        };
        let eperm = Err(Errno::EPERM);

        // Root takes any ID, and `setuid` then drops all three for good.
        let root = ids(0, 0, 0);
        assert_eq!(root.set(7, true), Ok(ids(7, 7, 7)));
        assert_eq!(root.set(KEEP, true), Err(Errno::EINVAL));
        assert_eq!(root.set_all(1, 2, 3, true), Ok(ids(1, 2, 3)));
        assert_eq!(root.set_all(KEEP, 2, KEEP, true), Ok(ids(0, 2, 0)));
        assert_eq!(root.set_real_effective(KEEP, 5, true), Ok(ids(0, 5, 5)));
        assert_eq!(root.set_real_effective(KEEP, 0, true), Ok(root));

        // Others move between the IDs that they have.
        let user = ids(1, 2, 3);
        assert_eq!(user.set(1, false), Ok(ids(1, 1, 3)));
        assert_eq!(user.set(3, false), Ok(ids(1, 3, 3)));
        assert_eq!(user.set(2, false), eperm);
        assert_eq!(user.set_all(3, 1, 2, false), Ok(ids(3, 1, 2)));
        assert_eq!(user.set_all(KEEP, KEEP, 4, false), eperm);
        assert_eq!(user.set_real_effective(2, 3, false), Ok(ids(2, 3, 3)));
        assert_eq!(user.set_real_effective(3, KEEP, false), eperm);
        assert_eq!(user.set_real_effective(KEEP, 4, false), eperm);
        assert_eq!(user.set_real_effective(KEEP, 1, false), Ok(ids(1, 1, 3)));
        assert_eq!(user.set_real_effective(KEEP, KEEP, false), Ok(user));
    }

    #[test]
    fn asid_allocator_enforces_63_cap_and_never_allocates_zero() {
        let mut alloc = AsidAllocator::new();
        assert_eq!(alloc.live_count(), 0);
        assert_eq!(alloc.available_count(), 63);
        assert_eq!(alloc.free(0), Err(Errno::EINVAL));
        assert_eq!(alloc.reserve(0), Err(Errno::EINVAL));
        assert_eq!(alloc.reserve(64), Err(Errno::EINVAL));

        let mut allocated = Vec::new();
        for expected in 1..=63u16 {
            let asid = alloc.alloc().unwrap();
            assert_eq!(asid, expected);
            assert!(is_valid_user_asid(asid));
            allocated.push(asid);
        }
        assert_eq!(alloc.live_count(), 63);
        assert_eq!(alloc.available_count(), 0);
        assert_eq!(alloc.alloc(), Err(Errno::EAGAIN));

        // Free one slot and double-free check.
        alloc.free(17).unwrap();
        assert_eq!(alloc.free(17), Err(Errno::EINVAL));
        assert_eq!(alloc.available_count(), 1);
        assert_eq!(alloc.alloc().unwrap(), 17);
        assert_eq!(alloc.alloc(), Err(Errno::EAGAIN));

        for asid in allocated {
            alloc.free(asid).unwrap();
        }
        assert_eq!(alloc.live_count(), 0);
        assert_eq!(alloc.available_count(), 63);
    }

    #[test]
    fn clone_args_validation_and_round_trip() {
        let args = CloneArgs::thread(0x5000_0000, 0x10_000, 0x6000_0000);
        args.validate().unwrap();
        let encoded = args.to_le_bytes();
        assert_eq!(CloneArgs::from_le_bytes(&encoded).unwrap(), args);

        // VER0 (64 bytes) accepted; trailing nonzero beyond VER2 rejected.
        let v0 = CloneArgs::from_le_bytes(&encoded[..CLONE_ARGS_SIZE_VER0]).unwrap();
        assert_eq!(v0.flags, args.flags);
        assert_eq!(v0.set_tid, 0);
        assert_eq!(
            CloneArgs::from_le_bytes(&encoded[..CLONE_ARGS_SIZE_VER0 - 1]),
            Err(Errno::EINVAL)
        );
        let mut oversized = vec![0u8; CLONE_ARGS_SIZE_VER2 + 8];
        oversized[..CLONE_ARGS_SIZE_VER2].copy_from_slice(&encoded);
        assert!(CloneArgs::from_le_bytes(&oversized).is_ok());
        oversized[CLONE_ARGS_SIZE_VER2] = 1;
        assert_eq!(CloneArgs::from_le_bytes(&oversized), Err(Errno::EINVAL));

        // Unsupported / mis-coupled flags rejected with EINVAL.
        let mut bad = CloneArgs::fork();
        bad.flags = 0x11; // legacy CSIGNAL bits forbidden in clone3
        assert_eq!(bad.validate(), Err(Errno::EINVAL));

        bad = CloneArgs::fork();
        bad.flags = CLONE_THREAD; // requires CLONE_SIGHAND
        assert_eq!(bad.validate(), Err(Errno::EINVAL));

        bad = CloneArgs::fork();
        bad.flags = CLONE_SIGHAND; // requires CLONE_VM
        assert_eq!(bad.validate(), Err(Errno::EINVAL));

        bad = CloneArgs::thread(0x5000_0000, PAGE_SIZE, 0);
        bad.exit_signal = SIGCHLD as u64; // must be 0 with CLONE_THREAD
        assert_eq!(bad.validate(), Err(Errno::EINVAL));

        bad = CloneArgs::fork();
        bad.stack = 0x5000_0000; // stack_size == 0
        assert_eq!(bad.validate(), Err(Errno::EINVAL));

        bad = CloneArgs::fork();
        bad.exit_signal = 65;
        assert_eq!(bad.validate(), Err(Errno::EINVAL));

        bad = CloneArgs::fork();
        bad.cgroup = 3;
        assert_eq!(bad.validate(), Err(Errno::EINVAL));
    }

    #[test]
    fn fork_cow_write_isolation_and_full_frame_cleanup() {
        let mut frame = MockFrame::default();
        let (mut alloc, mut procs, init) = setup_init(&mut frame);
        let va = 0x2000_0000u64;

        // Parent writes initial byte before fork.
        frame.user_space_mut().copy_to_user(1, va, b"A").unwrap();

        let child = procs
            .fork_process(frame.user_space_mut(), &mut alloc, init)
            .unwrap();
        assert_ne!(child, init);
        let child_asid = procs.task(child).unwrap().asid();
        assert_eq!(child_asid, 2);
        assert_eq!(procs.task(child).unwrap().regs.rax, 0);
        assert_eq!(procs.live_asid_count(), 2);

        // Child write triggers CoW copy (old byte preserved for parent).
        procs
            .resolve_page_fault(
                frame.user_space_mut(),
                &mut alloc,
                child,
                va,
                PF_ERR_PRESENT | PF_ERR_WRITE | PF_ERR_USER,
            )
            .unwrap();
        frame
            .user_space_mut()
            .copy_to_user(child_asid, va, b"B")
            .unwrap();

        let mut p_byte = [0u8; 1];
        let mut c_byte = [0u8; 1];
        frame
            .user_space()
            .copy_from_user(1, va, &mut p_byte)
            .unwrap();
        frame
            .user_space()
            .copy_from_user(child_asid, va, &mut c_byte)
            .unwrap();
        assert_eq!(p_byte, *b"A");
        assert_eq!(c_byte, *b"B");

        // Exit child, reap via wait4, exit init -> all frames and ASIDs freed.
        let out = procs
            .exit_group(frame.user_space_mut(), &mut alloc, child, 42)
            .unwrap();
        assert!(out.group_became_zombie);
        assert!(out.addr_space_released);
        assert!(out.fd_table_released);
        assert_eq!(out.parent_notify_signal, Some((init, SIGCHLD)));
        assert_eq!(procs.live_asid_count(), 1);

        let reaped = procs.wait4(init, child.get() as i32, 0).unwrap();
        assert_eq!(
            reaped,
            WaitResult::Reaped {
                pid: child,
                wstatus: w_exitcode(42),
                status: ExitStatus::Exited(42),
            }
        );

        let init_out = procs
            .exit_group(frame.user_space_mut(), &mut alloc, init, 0)
            .unwrap();
        assert_eq!(init_out.init_exit_code, Some(0));
        assert_eq!(procs.live_asid_count(), 0);
        assert_eq!(alloc.free_pages(), alloc.total_pages());
    }

    #[test]
    fn multi_page_fork_batches_one_asid_at_a_time_with_resume() {
        let mut frame = MockFrame::default();
        let mut alloc = FrameAllocator::from_vm_space(frame.user_space()).unwrap();
        let mut vmas = VmMapSet::new();
        let mut fds = FDTable::default();
        init_stdio_fds(&mut fds).unwrap();
        let rw = ProtFlags::READ.union(ProtFlags::WRITE);
        let flags = MmapFlags::PRIVATE | MmapFlags::ANONYMOUS | MmapFlags::FIXED;
        let pages = 140u64;
        vmas.mmap(
            frame.user_space_mut(),
            &mut alloc,
            1,
            0x3000_0000,
            pages * PAGE_SIZE,
            rw,
            flags,
        )
        .unwrap();

        let mut procs = ProcessTable::new();
        let init = procs
            .register_init(1, vmas, fds, UserRegs::default())
            .unwrap();

        let mut spy = SpyVmSpace::new(&mut frame);
        spy.max_batch_done = Some(25); // force multiple MmuProgress resumes per ASID

        let child = procs.fork_process(&mut spy, &mut alloc, init).unwrap();
        let child_asid = procs.task(child).unwrap().asid();
        assert_eq!(child_asid, 2);

        // Verify all ASID 1 (parent protect) batches finish BEFORE any ASID 2 (child map) batch.
        let mut seen_child = false;
        let mut parent_batches = 0usize;
        let mut child_batches = 0usize;
        for &(asid, _) in &spy.batch_calls {
            if asid == 1 {
                assert!(
                    !seen_child,
                    "parent and child ASID batches must not interleave"
                );
                parent_batches += 1;
            } else if asid == child_asid {
                seen_child = true;
                child_batches += 1;
            } else {
                panic!("unexpected asid {asid}");
            }
        }
        assert!(parent_batches >= 6);
        assert!(child_batches >= 6);

        // Tear down both cleanly.
        procs.exit_group(&mut spy, &mut alloc, child, 0).unwrap();
        procs.exit_group(&mut spy, &mut alloc, init, 0).unwrap();
        assert_eq!(procs.live_asid_count(), 0);
        assert_eq!(alloc.free_pages(), alloc.total_pages());
    }

    #[test]
    fn hard_63_asid_cap_rejects_64th_and_frees_on_exit() {
        let mut frame = MockFrame::default();
        let (mut alloc, mut procs, init) = setup_init(&mut frame);

        let mut children = Vec::new();
        for _ in 0..62 {
            let child = procs
                .fork_process(frame.user_space_mut(), &mut alloc, init)
                .unwrap();
            children.push(child);
        }
        assert_eq!(procs.live_asid_count(), 63);

        // 64th live user process fails cleanly with EAGAIN without leaking PID or resources.
        assert_eq!(
            procs.fork_process(frame.user_space_mut(), &mut alloc, init),
            Err(Errno::EAGAIN)
        );
        assert_eq!(procs.live_asid_count(), 63);

        // Exiting one child frees its ASID slot so the next fork succeeds.
        let victim = children.pop().unwrap();
        procs
            .exit_group(frame.user_space_mut(), &mut alloc, victim, 5)
            .unwrap();
        assert_eq!(procs.live_asid_count(), 62);
        let replacement = procs
            .fork_process(frame.user_space_mut(), &mut alloc, init)
            .unwrap();
        assert_eq!(procs.live_asid_count(), 63);
        children.push(replacement);

        for c in children {
            procs
                .exit_group(frame.user_space_mut(), &mut alloc, c, 0)
                .unwrap();
        }
        procs
            .exit_group(frame.user_space_mut(), &mut alloc, init, 0)
            .unwrap();
        assert_eq!(procs.live_asid_count(), 0);
        assert_eq!(alloc.free_pages(), alloc.total_pages());
    }

    #[test]
    fn thread_clone3_shares_asid_fds_and_honors_tid_tls_flags() {
        let mut frame = MockFrame::default();
        let (mut alloc, mut procs, init) = setup_init(&mut frame);
        let parent_tid_va = 0x2000_0100u64;
        let child_tid_va = 0x2000_0200u64;
        let stack_base = 0x2000_0800u64;
        let stack_size = 0x0400u64;
        let tls_base = 0x2000_0c00u64;

        let args = CloneArgs {
            flags: CLONE_VM
                | CLONE_THREAD
                | CLONE_FILES
                | CLONE_SIGHAND
                | CLONE_SETTLS
                | CLONE_PARENT_SETTID
                | CLONE_CHILD_SETTID
                | CLONE_CHILD_CLEARTID,
            child_tid: child_tid_va,
            parent_tid: parent_tid_va,
            exit_signal: 0,
            stack: stack_base,
            stack_size,
            tls: tls_base,
            ..CloneArgs::default()
        };

        let t2 = procs
            .clone3(frame.user_space_mut(), &mut alloc, init, &args)
            .unwrap();
        assert_eq!(procs.live_asid_count(), 1);
        let t2_task = procs.task(t2).unwrap();
        assert_eq!(t2_task.tgid, init);
        assert_eq!(t2_task.asid(), 1);
        assert_eq!(t2_task.regs.rax, 0);
        assert_eq!(t2_task.regs.rsp, stack_base + stack_size);
        assert_eq!(t2_task.regs.fs_base, tls_base);
        assert_eq!(t2_task.clear_child_tid, child_tid_va);

        // Both PARENT_SETTID and CHILD_SETTID contain t2's TID.
        let mut buf = [0u8; 4];
        frame
            .user_space()
            .copy_from_user(1, parent_tid_va, &mut buf)
            .unwrap();
        assert_eq!(u32::from_le_bytes(buf), t2.get());
        frame
            .user_space()
            .copy_from_user(1, child_tid_va, &mut buf)
            .unwrap();
        assert_eq!(u32::from_le_bytes(buf), t2.get());

        // Exiting thread t2 clears CHILD_CLEARTID to 0 and keeps shared ASID alive!
        let t2_out = procs
            .exit(frame.user_space_mut(), &mut alloc, t2, 0)
            .unwrap();
        assert!(!t2_out.group_became_zombie);
        assert!(!t2_out.addr_space_released);
        assert!(!t2_out.fd_table_released);
        assert_eq!(t2_out.cleared_child_tids, vec![(1, child_tid_va)]);
        assert_eq!(procs.live_asid_count(), 1);
        frame
            .user_space()
            .copy_from_user(1, child_tid_va, &mut buf)
            .unwrap();
        assert_eq!(u32::from_le_bytes(buf), 0);

        // Spawn another thread and terminate the whole group with exit_group.
        let t3 = procs
            .clone3(frame.user_space_mut(), &mut alloc, init, &args)
            .unwrap();
        let grp_out = procs
            .exit_group(frame.user_space_mut(), &mut alloc, t3, 9)
            .unwrap();
        assert!(grp_out.group_became_zombie);
        assert!(grp_out.addr_space_released);
        assert!(grp_out.fd_table_released);
        assert_eq!(grp_out.init_exit_code, Some(9));
        assert_eq!(procs.live_asid_count(), 0);
        assert_eq!(procs.task_count(), 0);
        assert_eq!(alloc.free_pages(), alloc.total_pages());
    }

    #[test]
    fn bounded_deferred_teardown_steps_under_budget_and_keeps_asid_until_done() {
        let mut frame = MockFrame::default();
        let mut alloc = FrameAllocator::from_vm_space(frame.user_space()).unwrap();
        let mut vmas = VmMapSet::new();
        let mut fds = FDTable::default();
        init_stdio_fds(&mut fds).unwrap();
        let rw = ProtFlags::READ.union(ProtFlags::WRITE);
        let flags = MmapFlags::PRIVATE | MmapFlags::ANONYMOUS | MmapFlags::FIXED;
        let pages = 150u64;
        vmas.mmap(
            frame.user_space_mut(),
            &mut alloc,
            1,
            0x3000_0000,
            pages * PAGE_SIZE,
            rw,
            flags,
        )
        .unwrap();

        let mut procs = ProcessTable::new();
        let init = procs
            .register_init(1, vmas, fds, UserRegs::default())
            .unwrap();
        let mut spy = SpyVmSpace::new(&mut frame);
        let mut noop = NoopOfdRefHook;

        procs
            .exit_group_deferred(&mut spy, &mut alloc, init, 0, &mut noop)
            .unwrap();
        // ASID stays reserved while deferred tear-down is pending.
        assert_eq!(procs.live_asid_count(), 1);
        assert_eq!(procs.pending_teardown_count(), 1);

        let mut steps = 0usize;
        loop {
            match procs.step_teardown(&mut spy, &mut alloc).unwrap() {
                TeardownStepOutcome::InProgress { asid } => {
                    assert_eq!(asid, 1);
                    assert_eq!(procs.live_asid_count(), 1);
                    steps += 1;
                }
                TeardownStepOutcome::Completed { asid, asid_freed } => {
                    assert_eq!(asid, 1);
                    assert!(asid_freed);
                    steps += 1;
                    break;
                }
                TeardownStepOutcome::Idle => panic!("expected completion"),
            }
        }
        assert!(
            steps >= 3,
            "150 pages must take at least 3 bounded 64-unit steps"
        );
        assert_eq!(procs.live_asid_count(), 0);
        assert_eq!(procs.pending_teardown_count(), 0);
        assert_eq!(alloc.free_pages(), alloc.total_pages());
        assert!(spy
            .unmap_calls
            .iter()
            .all(|&(_, _, len)| len <= (MMU_WORK_BUDGET as u64) * PAGE_SIZE));
    }

    #[test]
    fn wait4_wnohang_specific_pid_echild_reap_and_orphan_reparenting() {
        let mut frame = MockFrame::default();
        let (mut alloc, mut procs, init) = setup_init(&mut frame);

        // No children yet -> ECHILD.
        assert_eq!(procs.wait4(init, -1, 0), Err(Errno::ECHILD));

        let c1 = procs
            .fork_process(frame.user_space_mut(), &mut alloc, init)
            .unwrap();
        let c2 = procs
            .fork_process(frame.user_space_mut(), &mut alloc, init)
            .unwrap();

        // Live children with WNOHANG -> NoHang.
        assert_eq!(procs.wait4(init, -1, WNOHANG), Ok(WaitResult::NoHang));
        // Blocking wait registers waiter.
        assert_eq!(
            procs.wait4(init, c1.get() as i32, 0),
            Ok(WaitResult::Blocked)
        );
        assert_eq!(procs.waiter_count(), 1);

        // Wrong child exits -> waiter for c1 is NOT woken.
        let c2_out = procs
            .exit_group(frame.user_space_mut(), &mut alloc, c2, 11)
            .unwrap();
        assert!(c2_out.woken_waiters.is_empty());

        // c1 spawns a grandchild, then exits -> grandchild is reparented to PID 1 (init)!
        let gc = procs
            .fork_process(frame.user_space_mut(), &mut alloc, c1)
            .unwrap();
        let c1_out = procs
            .exit_group(frame.user_space_mut(), &mut alloc, c1, 22)
            .unwrap();
        assert_eq!(c1_out.reparented_children, 1);
        assert_eq!(c1_out.woken_waiters, vec![init]);
        assert_eq!(procs.thread_group(gc).unwrap().ppid, init);
        assert_eq!(procs.process(gc).unwrap().ppid, init);

        // Reap c1 specifically and c2 via -1; gc is still live under init.
        assert_eq!(
            procs.wait4(init, c1.get() as i32, 0),
            Ok(WaitResult::Reaped {
                pid: c1,
                wstatus: w_exitcode(22),
                status: ExitStatus::Exited(22),
            })
        );
        assert_eq!(
            procs.wait4(init, -1, 0),
            Ok(WaitResult::Reaped {
                pid: c2,
                wstatus: w_exitcode(11),
                status: ExitStatus::Exited(11),
            })
        );

        // Grandchild killed by signal encodes WTERMSIG cleanly.
        let mut noop = NoopOfdRefHook;
        procs
            .terminate_by_signal(
                frame.user_space_mut(),
                &mut alloc,
                gc,
                SIGTERM,
                false,
                &mut noop,
            )
            .unwrap();
        assert_eq!(
            procs.wait4(init, 0, 0),
            Ok(WaitResult::Reaped {
                pid: gc,
                wstatus: w_termsig(SIGTERM, false),
                status: ExitStatus::Signaled {
                    sig: SIGTERM,
                    core_dump: false,
                },
            })
        );
        assert_eq!(procs.wait4(init, -1, 0), Err(Errno::ECHILD));

        procs
            .exit_group(frame.user_space_mut(), &mut alloc, init, 0)
            .unwrap();
        assert_eq!(alloc.free_pages(), alloc.total_pages());
    }

    #[test]
    fn fork_rolls_back_on_pt_quota_and_ofd_retain_errors() {
        let mut frame = MockFrame::new(MockConfig {
            pt_quota_frames: 6, // enough for init, tight enough to fail child fork
            ..MockConfig::default()
        });
        let (mut alloc, mut procs, init) = setup_init(&mut frame);
        let init_used = alloc.used_pages();

        let mut spy = SpyVmSpace::new(&mut frame);
        spy.fail_batch_for_asid = Some((2, 1));
        assert_eq!(
            procs.fork_process(&mut spy, &mut alloc, init),
            Err(Errno::ENOMEM)
        );
        assert_eq!(procs.live_asid_count(), 1);
        assert_eq!(procs.task_count(), 1);
        assert_eq!(procs.addr_space_count(), 1);
        assert_eq!(procs.fd_table_count(), 1);
        assert_eq!(procs.sighand_count(), 1);
        assert_eq!(alloc.used_pages(), init_used);

        // External OFD retain failure rolls back previously retained OFDs and ASID cleanly.
        let mut pipes = PipeTable::new();
        let mut sched = Scheduler::default();
        let fd_id = procs.process(init).unwrap().fd_table;
        let fds = &mut procs.fd_table_mut(fd_id).unwrap().0;
        let [rfd, wfd] = pipes.pipe2(fds, 0).unwrap();
        let _ = (rfd, wfd);

        struct PipeHook<'a> {
            pipes: &'a mut PipeTable,
            sched: &'a mut Scheduler,
            fail_on_call: Option<usize>,
            calls: usize,
            released: usize,
        }
        impl OfdRefHook for PipeHook<'_> {
            fn retain_ofd(&mut self, ofd: &OpenFileDesc) -> Result<(), Errno> {
                if matches!(ofd.kind, OfdKind::Pipe(_)) {
                    self.calls += 1;
                    if self.fail_on_call == Some(self.calls) {
                        return Err(Errno::EMFILE);
                    }
                    self.pipes.retain_ofd(ofd)
                } else {
                    Ok(())
                }
            }
            fn release_ofd(&mut self, ofd: &OpenFileDesc) {
                if matches!(ofd.kind, OfdKind::Pipe(_)) {
                    self.released += 1;
                    let _ = self.pipes.release_ofd(ofd, self.sched);
                }
            }
        }

        let mut hook = PipeHook {
            pipes: &mut pipes,
            sched: &mut sched,
            fail_on_call: Some(2),
            calls: 0,
            released: 0,
        };
        let res = procs.clone3_with_hooks(
            frame.user_space_mut(),
            &mut alloc,
            init,
            &CloneArgs::fork(),
            &mut hook,
        );
        assert_eq!(res, Err(Errno::EMFILE));
        assert_eq!(hook.calls, 2);
        assert_eq!(hook.released, 1);
        assert_eq!(procs.live_asid_count(), 1);
        assert_eq!(procs.addr_space_count(), 1);
        assert_eq!(procs.fd_table_count(), 1);

        // Exiting init cleans up pipes and frames cleanly.
        hook.fail_on_call = None;
        procs
            .exit_group_with_hooks(frame.user_space_mut(), &mut alloc, init, 0, &mut hook)
            .unwrap();
        assert_eq!(pipes.len(), 0);
        assert_eq!(procs.live_asid_count(), 0);
        assert_eq!(alloc.free_pages(), alloc.total_pages());
    }

    #[test]
    fn init_exit_publishes_once_to_console_ring_header() {
        let mut frame = MockFrame::default();
        let (mut alloc, mut procs, init) = setup_init(&mut frame);
        let writer = ConsoleRingWriter::new();
        let mut noop = NoopOfdRefHook;

        let out = procs
            .exit_group_with_init_publish(&mut frame, &mut alloc, &writer, init, 0x123, &mut noop)
            .unwrap();
        assert_eq!(out.init_exit_code, Some(0x23));

        let valid_off = hv_abi::arena::CONSOLE_RING.offset
            + core::mem::offset_of!(ConsoleRingHeader, exit_status_valid);
        let status_off = hv_abi::arena::CONSOLE_RING.offset
            + core::mem::offset_of!(ConsoleRingHeader, exit_status);
        assert_eq!(frame.dma_region().load_u32_acquire(valid_off).unwrap(), 1);
        assert_eq!(
            frame.dma_region().load_u32_acquire(status_off).unwrap(),
            0x23
        );
        // Second publish attempt is a no-op (LX19 once-only rule preserved).
        assert_eq!(
            writer.publish_exit_status(frame.dma_region(), 99),
            Ok(false)
        );
        assert_eq!(
            frame.dma_region().load_u32_acquire(status_off).unwrap(),
            0x23
        );
    }

    #[test]
    fn parent_settid_breaks_cow_without_polluting_child_on_fork() {
        let mut frame = MockFrame::default();
        let (mut alloc, mut procs, init) = setup_init(&mut frame);
        let tid_va = 0x2000_0100u64;
        frame
            .user_space_mut()
            .copy_to_user(1, tid_va, &0u32.to_le_bytes())
            .unwrap();

        let args = CloneArgs {
            flags: CLONE_PARENT_SETTID,
            parent_tid: tid_va,
            exit_signal: SIGCHLD as u64,
            ..CloneArgs::default()
        };
        let child = procs
            .clone3(frame.user_space_mut(), &mut alloc, init, &args)
            .unwrap();
        let child_asid = procs.task(child).unwrap().asid();

        let mut p_val = [0u8; 4];
        let mut c_val = [0u8; 4];
        frame
            .user_space()
            .copy_from_user(1, tid_va, &mut p_val)
            .unwrap();
        frame
            .user_space()
            .copy_from_user(child_asid, tid_va, &mut c_val)
            .unwrap();
        assert_eq!(u32::from_le_bytes(p_val), child.get());
        assert_eq!(u32::from_le_bytes(c_val), 0);

        procs
            .exit_group(frame.user_space_mut(), &mut alloc, child, 0)
            .unwrap();
        procs
            .exit_group(frame.user_space_mut(), &mut alloc, init, 0)
            .unwrap();
        assert_eq!(alloc.free_pages(), alloc.total_pages());
    }

    #[test]
    fn clone3_parent_settid_restores_parent_word_when_child_settid_fails() {
        let mut frame = MockFrame::default();
        let (mut alloc, mut procs, init) = setup_init(&mut frame);
        let parent_tid_va = 0x2000_0100u64;
        let child_tid_va = 0x2000_0200u64;
        let sentinel = 0xCAFE_BABEu32;
        frame
            .user_space_mut()
            .copy_to_user(1, parent_tid_va, &sentinel.to_le_bytes())
            .unwrap();

        let args = CloneArgs {
            flags: CLONE_PARENT_SETTID | CLONE_CHILD_SETTID,
            parent_tid: parent_tid_va,
            child_tid: child_tid_va,
            exit_signal: SIGCHLD as u64,
            ..CloneArgs::default()
        };

        // Fail the second copy_to_user (child_tid store after parent_tid store succeeded).
        let mut spy = SpyVmSpace::new(&mut frame);
        spy.fail_copy_to_user_on_call = Some(2);
        assert_eq!(
            procs.clone3(&mut spy, &mut alloc, init, &args),
            Err(Errno::EFAULT)
        );
        assert_eq!(spy.copy_to_user_calls, 3); // parent write, failing child write, parent restore
        assert_eq!(procs.live_asid_count(), 1);
        assert_eq!(procs.task_count(), 1);
        assert_eq!(procs.addr_space_count(), 1);
        assert_eq!(procs.fd_table_count(), 1);
        assert_eq!(procs.sighand_count(), 1);

        let mut p_val = [0u8; 4];
        frame
            .user_space()
            .copy_from_user(1, parent_tid_va, &mut p_val)
            .unwrap();
        assert_eq!(u32::from_le_bytes(p_val), sentinel);

        // Also test DemandZero ENOMEM on child_tid page before either store runs.
        let dz_va = 0x2000_4000u64;
        let rw = ProtFlags::READ.union(ProtFlags::WRITE);
        let flags = MmapFlags::PRIVATE | MmapFlags::ANONYMOUS | MmapFlags::FIXED;
        let as_id = procs.process(init).unwrap().addr_space;
        procs
            .addr_space_mut(as_id)
            .unwrap()
            .1
            .mmap_demand_zero(
                frame.user_space_mut(),
                &mut alloc,
                1,
                dz_va,
                PAGE_SIZE,
                rw,
                flags,
            )
            .unwrap();
        let mut drained = Vec::new();
        while let Ok(f) = alloc.alloc() {
            drained.push(f);
        }
        let dz_args = CloneArgs {
            flags: CLONE_PARENT_SETTID | CLONE_CHILD_SETTID,
            parent_tid: parent_tid_va,
            child_tid: dz_va,
            exit_signal: SIGCHLD as u64,
            ..CloneArgs::default()
        };
        assert_eq!(
            procs.clone3(frame.user_space_mut(), &mut alloc, init, &dz_args),
            Err(Errno::ENOMEM)
        );
        frame
            .user_space()
            .copy_from_user(1, parent_tid_va, &mut p_val)
            .unwrap();
        assert_eq!(u32::from_le_bytes(p_val), sentinel);
        assert_eq!(procs.live_asid_count(), 1);
        assert_eq!(procs.task_count(), 1);

        for f in drained {
            alloc.dec_ref(f.gpa()).unwrap();
        }
        procs
            .exit_group(frame.user_space_mut(), &mut alloc, init, 0)
            .unwrap();
        assert_eq!(alloc.free_pages(), alloc.total_pages());
    }

    #[test]
    fn wait4_reports_stopped_and_continued_children_once() {
        let mut frame = MockFrame::default();
        let (mut alloc, mut procs, init) = setup_init(&mut frame);
        let mut fork = |procs: &mut ProcessTable, parent| {
            let child = procs.fork_process(frame.user_space_mut(), &mut alloc, parent);
            child.unwrap()
        };
        let (a, b) = (fork(&mut procs, init), fork(&mut procs, init));
        let both = WNOHANG | WUNTRACED | WCONTINUED;

        assert_eq!(
            procs.wait4(init, a.get() as i32, 0),
            Ok(WaitResult::Blocked)
        );
        assert_eq!(procs.set_job_event(b, JobEvent::Stopped(20)), []);
        assert_eq!(procs.set_job_event(a, JobEvent::Stopped(19)), [init]);
        // Only those that ask hear about it.
        assert_eq!(procs.wait4(init, -1, WNOHANG), Ok(WaitResult::NoHang));
        let continued = WNOHANG | WCONTINUED;
        assert_eq!(procs.wait4(init, -1, continued), Ok(WaitResult::NoHang));
        let changed = |pid, wstatus| Ok(WaitResult::Changed { pid, wstatus });
        assert_eq!(procs.wait4(init, -1, WUNTRACED), changed(a, 0x137f));
        assert_eq!(procs.wait4(init, -1, both), changed(b, 0x147f));
        assert_eq!(procs.wait4(init, -1, both), Ok(WaitResult::NoHang));

        // The last change counts.
        assert_eq!(procs.set_job_event(a, JobEvent::Stopped(19)), []);
        assert_eq!(procs.set_job_event(a, JobEvent::Continued), []);
        let stopped = WNOHANG | WUNTRACED;
        assert_eq!(procs.wait4(init, -1, stopped), Ok(WaitResult::NoHang));
        assert_eq!(procs.wait4(init, -1, WCONTINUED), changed(a, 0xffff));

        // The end of the child comes first.
        procs.set_job_event(b, JobEvent::Stopped(19));
        procs
            .exit_group(frame.user_space_mut(), &mut alloc, b, 3)
            .unwrap();
        let status = ExitStatus::Exited(3);
        let reaped = WaitResult::Reaped {
            pid: b,
            wstatus: 0x300,
            status,
        };
        assert_eq!(procs.wait4(init, -1, both), Ok(reaped));
        assert_eq!(procs.wait4(init, -1, both), Ok(WaitResult::NoHang));
    }

    #[test]
    fn exits_report_the_process_groups_they_orphan() {
        let mut frame = MockFrame::default();
        let (mut alloc, mut procs, init) = setup_init(&mut frame);
        // `init` starts a shell in its own session. The shell has the job `a`, `b` in one group,
        // and the job `c` in another.
        let mut fork = |procs: &mut ProcessTable, parent, group: Option<TaskId>| {
            let child = procs.fork_process(frame.user_space_mut(), &mut alloc, parent);
            let child = child.unwrap();
            procs.thread_group_mut(child).unwrap().pgid = group.unwrap_or(child);
            child
        };
        let shell = fork(&mut procs, init, None);
        procs.thread_group_mut(shell).unwrap().sid = shell;
        let a = fork(&mut procs, shell, None);
        let b = fork(&mut procs, a, Some(a));
        let c = fork(&mut procs, shell, None);
        let d = fork(&mut procs, c, Some(shell));
        let orphaned = |procs: &ProcessTable| [shell, a, c].map(|g| procs.is_orphaned_group(g));
        // `d` is in the group of the shell, and its parent `c` is not.
        assert_eq!(orphaned(&procs), [false, false, false]);

        let mut exit = |procs: &mut ProcessTable, tid| {
            let exited = procs.exit_group(frame.user_space_mut(), &mut alloc, tid, 0);
            exited.unwrap().orphaned_groups
        };
        // `b` stays without a parent that could continue it.
        assert_eq!(exit(&mut procs, a), [a]);
        assert_eq!(orphaned(&procs), [false, true, false]);
        assert_eq!(exit(&mut procs, d), [shell]);
        assert_eq!(exit(&mut procs, shell), [c]);
        assert_eq!(orphaned(&procs), [true, true, true]);
        assert_eq!(exit(&mut procs, c), []);
        assert_eq!(exit(&mut procs, b), []);
    }

    #[test]
    fn sys_wait4_preserves_zombie_on_wstatus_and_rusage_write_failures() {
        let mut frame = MockFrame::default();
        let (mut alloc, mut procs, init) = setup_init(&mut frame);
        let mut sched = Scheduler::default();
        let wstatus_va = 0x2000_0100u64;
        let rusage_va = 0x2000_0200u64;
        let sentinel = 0x1122_3344u32;
        frame
            .user_space_mut()
            .copy_to_user(1, wstatus_va, &sentinel.to_le_bytes())
            .unwrap();
        frame
            .user_space_mut()
            .copy_to_user(1, rusage_va, &[0xAAu8; RUSAGE_SIZE])
            .unwrap();

        let child = procs
            .fork_process(frame.user_space_mut(), &mut alloc, init)
            .unwrap();
        procs
            .exit_group(frame.user_space_mut(), &mut alloc, child, 77)
            .unwrap();

        // 1. Fail wstatus copy_to_user (call 1) -> zombie stays intact, wstatus unchanged.
        {
            let mut spy = SpyVmSpace::new(&mut frame);
            spy.fail_copy_to_user_on_call = Some(1);
            assert_eq!(
                procs.sys_wait4(
                    &mut spy,
                    &mut alloc,
                    &mut sched,
                    init,
                    child.get() as i32,
                    wstatus_va,
                    0,
                    rusage_va,
                ),
                Err(Errno::EFAULT)
            );
        }
        assert!(procs.thread_group(child).unwrap().zombie);
        let mut w_buf = [0u8; 4];
        frame
            .user_space()
            .copy_from_user(1, wstatus_va, &mut w_buf)
            .unwrap();
        assert_eq!(u32::from_le_bytes(w_buf), sentinel);

        // 2. Fail rusage copy_to_user (call 2, after wstatus written) -> zombie stays intact and
        // wstatus is restored to sentinel.
        {
            let mut spy = SpyVmSpace::new(&mut frame);
            spy.fail_copy_to_user_on_call = Some(2);
            assert_eq!(
                procs.sys_wait4(
                    &mut spy,
                    &mut alloc,
                    &mut sched,
                    init,
                    child.get() as i32,
                    wstatus_va,
                    0,
                    rusage_va,
                ),
                Err(Errno::EFAULT)
            );
        }
        assert!(procs.thread_group(child).unwrap().zombie);
        frame
            .user_space()
            .copy_from_user(1, wstatus_va, &mut w_buf)
            .unwrap();
        assert_eq!(u32::from_le_bytes(w_buf), sentinel);

        // 3. Retry without fault injection -> reaps the exact same child cleanly!
        let outcome = procs
            .sys_wait4(
                frame.user_space_mut(),
                &mut alloc,
                &mut sched,
                init,
                child.get() as i32,
                wstatus_va,
                0,
                rusage_va,
            )
            .unwrap();
        assert_eq!(outcome, SyscallOutcome::Return(u64::from(child.get())));
        frame
            .user_space()
            .copy_from_user(1, wstatus_va, &mut w_buf)
            .unwrap();
        assert_eq!(u32::from_le_bytes(w_buf), w_exitcode(77) as u32);
        let mut r_buf = [0xFFu8; RUSAGE_SIZE];
        frame
            .user_space()
            .copy_from_user(1, rusage_va, &mut r_buf)
            .unwrap();
        assert_eq!(r_buf, [0u8; RUSAGE_SIZE]);
        assert!(procs.thread_group(child).is_none());
        assert_eq!(procs.wait4(init, -1, 0), Err(Errno::ECHILD));

        procs
            .exit_group(frame.user_space_mut(), &mut alloc, init, 0)
            .unwrap();
        assert_eq!(alloc.free_pages(), alloc.total_pages());
    }
}
