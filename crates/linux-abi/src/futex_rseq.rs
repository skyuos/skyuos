//! Synchronization and thread-runtime ABI primitives: `futex`, `set_tid_address`,
//! robust futex lists, `rseq`, and `arch_prctl` (design §4.2, §5).
//!
//! Strictly `#![no_std]` (with `alloc`) and `#![forbid(unsafe_code)]`, using sequential
//! `&self`/`&mut self` ownership over [`VerifiedFrame`], [`Scheduler`], and optional CoW-safe
//! page resolution via [`FrameAllocator`] / [`VmMapSet`].

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::mem::{offset_of, size_of};

use frame_api::{VerifiedFrame, VmSpaceOps};
use hv_abi::USER_VA_LIMIT;

use crate::errno::Errno;
use crate::frame_alloc::FrameAllocator;
use crate::process::{
    ensure_user_writable_with_cow, write_user_bytes_with_cow, write_user_u32_with_cow, ProcessTable,
};
use crate::scheduler::{Scheduler, SleepOutcome, TimeSpec, CLOCK_MONOTONIC, CLOCK_REALTIME};
use crate::syscall::SyscallOutcome;
use crate::task::{Task, TaskId, TaskState};
use crate::user_copy::validate_user_range;
use crate::vm_mappings::VmMapSet;

/// Linux x86-64 `set_robust_list` syscall number (`273`).
pub const SYS_SET_ROBUST_LIST: u64 = 273;
/// Linux x86-64 `get_robust_list` syscall number (`274`).
pub const SYS_GET_ROBUST_LIST: u64 = 274;

/// `futex` operation: sleep if `*uaddr == val`.
pub const FUTEX_WAIT: u32 = 0;
/// `futex` operation: wake up to `val` waiters.
pub const FUTEX_WAKE: u32 = 1;
/// `futex` operation: wake up to `val` waiters and requeue up to `val2` onto `uaddr2`.
pub const FUTEX_REQUEUE: u32 = 3;
/// `futex` operation: like [`FUTEX_REQUEUE`], requiring `*uaddr == val3`.
pub const FUTEX_CMP_REQUEUE: u32 = 4;
/// `futex` operation: sleep with an absolute timeout if `*uaddr == val` and bitset matches.
pub const FUTEX_WAIT_BITSET: u32 = 9;
/// `futex` operation: wake up to `val` waiters whose bitset intersects `val3`.
pub const FUTEX_WAKE_BITSET: u32 = 10;

/// Flag selecting a process-private futex key `(asid, uaddr)`.
pub const FUTEX_PRIVATE_FLAG: u32 = 128;
/// Flag selecting [`CLOCK_REALTIME`] for `futex` wait timeouts.
pub const FUTEX_CLOCK_REALTIME: u32 = 256;
/// Mask stripping option flags to extract the base `futex` command.
pub const FUTEX_CMD_MASK: u32 = !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);

/// Bitset matching any waiter in `FUTEX_WAIT_BITSET` / `FUTEX_WAKE_BITSET`.
pub const FUTEX_BITSET_MATCH_ANY: u32 = 0xffff_ffff;

/// Robust-futex bit indicating at least one waiter is sleeping on the lock.
pub const FUTEX_WAITERS: u32 = 0x8000_0000;
/// Robust-futex bit set by the kernel when the owning task dies while holding the lock.
pub const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
/// Mask extracting the owning thread's TID from a robust futex word.
pub const FUTEX_TID_MASK: u32 = 0x3fff_ffff;

/// Maximum number of entries traversed by [`walk_robust_list_on_exit`].
pub const ROBUST_LIST_LIMIT: usize = 2048;

/// Required size in bytes of Linux x86-64 `struct robust_list_head` (`24`).
pub const ROBUST_LIST_HEAD_SIZE: usize = size_of::<RobustListHead>();

/// ABI v0 size in bytes of Linux `struct rseq` (`32`).
pub const RSEQ_ABI_SIZE: u32 = 32;
/// Required byte alignment of Linux `struct rseq` and `struct rseq_cs` (`32`).
pub const RSEQ_ABI_ALIGN: u64 = 32;
/// `rseq` flag unregistering the current task's restartable sequence area.
pub const RSEQ_FLAG_UNREGISTER: u32 = 1;

/// `rseq_cs` flag disabling restart on preemption (rejected when nonzero per Linux ABI).
pub const RSEQ_CS_FLAG_NO_RESTART_ON_PREEMPT: u32 = 1 << 0;
/// `rseq_cs` flag disabling restart on signal delivery (rejected when nonzero per Linux ABI).
pub const RSEQ_CS_FLAG_NO_RESTART_ON_SIGNAL: u32 = 1 << 1;
/// `rseq_cs` flag disabling restart on CPU migration (rejected when nonzero per Linux ABI).
pub const RSEQ_CS_FLAG_NO_RESTART_ON_MIGRATE: u32 = 1 << 2;

/// `arch_prctl` subfunction: set `GS` segment base.
pub const ARCH_SET_GS: u32 = 0x1001;
/// `arch_prctl` subfunction: set `FS` segment base.
pub const ARCH_SET_FS: u32 = 0x1002;
/// `arch_prctl` subfunction: write `FS` segment base to user pointer.
pub const ARCH_GET_FS: u32 = 0x1003;
/// `arch_prctl` subfunction: write `GS` segment base to user pointer.
pub const ARCH_GET_GS: u32 = 0x1004;

/// Internal abstraction allowing raw `copy_to_user` callers and CoW-aware callers (which pass
/// `&mut FrameAllocator` + `&mut VmMapSet`) to share a single implementation.
enum UserWriter<'a, S: VmSpaceOps> {
    Raw(&'a mut S),
    Cow {
        space: &'a mut S,
        alloc: &'a mut FrameAllocator,
        vmas: &'a mut VmMapSet,
    },
}

impl<S: VmSpaceOps> UserWriter<'_, S> {
    fn read_u32(&self, asid: u16, uaddr: u64) -> Result<u32, Errno> {
        match self {
            Self::Raw(vm) => read_user_u32(*vm, asid, uaddr),
            Self::Cow { space, .. } => read_user_u32(*space, asid, uaddr),
        }
    }

    fn read_u64(&self, asid: u16, uaddr: u64) -> Result<u64, Errno> {
        match self {
            Self::Raw(vm) => read_user_u64(*vm, asid, uaddr),
            Self::Cow { space, .. } => read_user_u64(*space, asid, uaddr),
        }
    }

    fn read_bytes(&self, asid: u16, uaddr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        validate_user_range(uaddr, dst.len())?;
        let vm: &S = match self {
            Self::Raw(vm) => vm,
            Self::Cow { space, .. } => space,
        };
        vm.copy_from_user(asid, uaddr, dst).map_err(Errno::from)
    }

    fn write_u32(&mut self, asid: u16, uaddr: u64, val: u32) -> Result<(), Errno> {
        match self {
            Self::Raw(vm) => write_user_u32(*vm, asid, uaddr, val),
            Self::Cow { space, alloc, vmas } => {
                write_user_u32_with_cow(*space, alloc, vmas, asid, uaddr, val)
            }
        }
    }

    /// Stores `new` at `uaddr` if it is `current`, in one step for user code on other CPUs.
    /// Returns what was there before.
    fn compare_exchange_u32(
        &mut self,
        asid: u16,
        uaddr: u64,
        current: u32,
        new: u32,
    ) -> Result<u32, Errno> {
        let vm = match self {
            Self::Raw(vm) => &mut **vm,
            Self::Cow { space, alloc, vmas } => {
                ensure_user_writable_with_cow(*space, alloc, vmas, asid, uaddr, size_of::<u32>())?;
                &mut **space
            }
        };
        vm.compare_exchange_user(asid, uaddr, current, new)
            .map_err(Errno::from)
    }

    fn write_u64(&mut self, asid: u16, uaddr: u64, val: u64) -> Result<(), Errno> {
        match self {
            Self::Raw(vm) => write_user_u64(*vm, asid, uaddr, val),
            Self::Cow { space, alloc, vmas } => {
                write_user_bytes_with_cow(*space, alloc, vmas, asid, uaddr, &val.to_le_bytes())
            }
        }
    }
}

/// Linux x86-64 `struct robust_list` (`8` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RobustList {
    /// User pointer to the next `struct robust_list` node (bit 0 encodes PI flag in Linux).
    pub next: u64,
}

/// Linux x86-64 `struct robust_list_head` (`24` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RobustListHead {
    /// List head sentinel (an empty circular list points back to `&head.list`).
    pub list: RobustList,
    /// Signed byte offset from a `struct robust_list *` node to its `u32` futex word.
    pub futex_offset: i64,
    /// Optional pending lock entry being acquired or released during exit (`0` if none).
    pub list_op_pending: u64,
}

impl RobustListHead {
    /// Encodes `self` into 24 little-endian bytes matching the x86-64 Linux ABI layout.
    pub const fn to_le_bytes(self) -> [u8; 24] {
        let next = self.list.next.to_le_bytes();
        let off = self.futex_offset.to_le_bytes();
        let pend = self.list_op_pending.to_le_bytes();
        [
            next[0], next[1], next[2], next[3], next[4], next[5], next[6], next[7], off[0], off[1],
            off[2], off[3], off[4], off[5], off[6], off[7], pend[0], pend[1], pend[2], pend[3],
            pend[4], pend[5], pend[6], pend[7],
        ]
    }

    /// Decodes a [`RobustListHead`] from 24 little-endian bytes.
    pub const fn from_le_bytes(bytes: [u8; 24]) -> Self {
        let next = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let futex_offset = i64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let list_op_pending = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        Self {
            list: RobustList { next },
            futex_offset,
            list_op_pending,
        }
    }
}

/// Linux `struct rseq` ABI v0 (`32` bytes, 32-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RseqAbi {
    /// CPU ID updated on entry for fast-path sequence starts.
    pub cpu_id_start: u32,
    /// Current CPU ID.
    pub cpu_id: u32,
    /// User pointer to the active `struct rseq_cs`, or `0` if outside a critical section.
    pub rseq_cs: u64,
    /// Flags controlling restart behavior.
    pub flags: u32,
    /// Current NUMA node ID (always `0`, programs are told that it is not there).
    pub node_id: u32,
    /// Current mm concurrency ID (always `0`, programs are told that it is not there).
    pub mm_cid: u32,
    /// Trailing padding field to reach 32 bytes.
    pub end: u32,
}

/// Linux `struct rseq_cs` (`32` bytes, 32-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RseqCs {
    /// Descriptor ABI version (must be `0`).
    pub version: u32,
    /// Critical section flags (must be `0`).
    pub flags: u32,
    /// Inclusive instruction pointer starting the critical section.
    pub start_ip: u64,
    /// Byte length from `start_ip` to the exclusive post-commit instruction pointer.
    pub post_commit_offset: u64,
    /// Abort handler instruction pointer; the 4 bytes immediately before it hold `sig`.
    pub abort_ip: u64,
}

impl RseqCs {
    /// Encodes `self` into 32 little-endian bytes matching the Linux ABI layout.
    pub const fn to_le_bytes(self) -> [u8; 32] {
        let ver = self.version.to_le_bytes();
        let flg = self.flags.to_le_bytes();
        let sip = self.start_ip.to_le_bytes();
        let pco = self.post_commit_offset.to_le_bytes();
        let aip = self.abort_ip.to_le_bytes();
        [
            ver[0], ver[1], ver[2], ver[3], flg[0], flg[1], flg[2], flg[3], sip[0], sip[1], sip[2],
            sip[3], sip[4], sip[5], sip[6], sip[7], pco[0], pco[1], pco[2], pco[3], pco[4], pco[5],
            pco[6], pco[7], aip[0], aip[1], aip[2], aip[3], aip[4], aip[5], aip[6], aip[7],
        ]
    }

    /// Decodes an [`RseqCs`] from 32 little-endian bytes.
    pub const fn from_le_bytes(bytes: [u8; 32]) -> Self {
        let version = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let flags = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let start_ip = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let post_commit_offset = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let abort_ip = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        Self {
            version,
            flags,
            start_ip,
            post_commit_offset,
            abort_ip,
        }
    }
}

const _: () = {
    assert!(size_of::<RobustList>() == 8);
    assert!(size_of::<RobustListHead>() == 24);
    assert!(offset_of!(RobustListHead, list) == 0);
    assert!(offset_of!(RobustListHead, futex_offset) == 8);
    assert!(offset_of!(RobustListHead, list_op_pending) == 16);

    assert!(size_of::<RseqAbi>() == RSEQ_ABI_SIZE as usize);
    assert!(offset_of!(RseqAbi, cpu_id_start) == 0);
    assert!(offset_of!(RseqAbi, cpu_id) == 4);
    assert!(offset_of!(RseqAbi, rseq_cs) == 8);
    assert!(offset_of!(RseqAbi, flags) == 16);

    assert!(size_of::<RseqCs>() == 32);
    assert!(offset_of!(RseqCs, version) == 0);
    assert!(offset_of!(RseqCs, flags) == 4);
    assert!(offset_of!(RseqCs, start_ip) == 8);
    assert!(offset_of!(RseqCs, post_commit_offset) == 16);
    assert!(offset_of!(RseqCs, abort_ip) == 24);
};

/// Canonical key identifying a futex wait queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FutexKey {
    /// Process-private futex keyed by `(asid, uaddr)`.
    Private { asid: u16, uaddr: u64 },
    /// Shared futex keyed by canonical `(backing_id, offset)` (e.g. `(gpa_page, page_off)`).
    Shared { backing_id: u64, offset: u64 },
    /// Shared anonymous (`MAP_SHARED | MAP_ANONYMOUS`) futex keyed by `(backing_id, obj_offset)`.
    SharedAnon { backing_id: u64, obj_offset: u64 },
}

impl FutexKey {
    /// Constructs a process-private futex key.
    pub const fn private(asid: u16, uaddr: u64) -> Self {
        Self::Private { asid, uaddr }
    }

    /// Constructs a shared futex key.
    pub const fn shared(backing_id: u64, offset: u64) -> Self {
        Self::Shared { backing_id, offset }
    }

    /// Constructs a shared-anonymous futex key.
    pub const fn shared_anon(backing_id: u64, obj_offset: u64) -> Self {
        Self::SharedAnon {
            backing_id,
            obj_offset,
        }
    }

    /// Resolves a futex key from `(asid, uaddr, private)` using an optional shared backing lookup.
    ///
    /// Anonymous/private mappings have no shared backing object and therefore ALWAYS key as
    /// [`FutexKey::Private`] `(asid, uaddr)` regardless of `FUTEX_PRIVATE_FLAG` — matching Linux
    /// so mixed private/non-private calls (e.g., glibc `pthread_join`, musl `__thread_list_lock`)
    /// rendezvous cleanly and distinct ASIDs never collide. [`FutexKey::Shared`] is used only when
    /// `shared_backing` explicitly returns `Some((backing_id, offset))`.
    pub fn from_user(
        asid: u16,
        uaddr: u64,
        private: bool,
        shared_backing: Option<(u64, u64)>,
    ) -> Self {
        if !private {
            if let Some((backing_id, offset)) = shared_backing {
                return Self::Shared { backing_id, offset };
            }
        }
        Self::Private { asid, uaddr }
    }
}

/// Validates that `uaddr` is 4-byte aligned (`EINVAL`) and `[uaddr, uaddr + 4)` lies within
/// canonical user space (`EFAULT`).
pub fn validate_futex_addr(uaddr: u64) -> Result<(), Errno> {
    if (uaddr & 3) != 0 {
        return Err(Errno::EINVAL);
    }
    validate_user_range(uaddr, size_of::<u32>())?;
    Ok(())
}

/// Reads a little-endian `u32` from user memory via [`VmSpaceOps::copy_from_user`].
pub fn read_user_u32<V: VmSpaceOps>(vm: &V, asid: u16, uaddr: u64) -> Result<u32, Errno> {
    validate_user_range(uaddr, size_of::<u32>())?;
    let mut buf = [0u8; 4];
    vm.copy_from_user(asid, uaddr, &mut buf)
        .map_err(Errno::from)?;
    Ok(u32::from_le_bytes(buf))
}

/// Writes a little-endian `u32` to user memory via [`VmSpaceOps::copy_to_user`].
pub fn write_user_u32<V: VmSpaceOps>(
    vm: &mut V,
    asid: u16,
    uaddr: u64,
    val: u32,
) -> Result<(), Errno> {
    validate_user_range(uaddr, size_of::<u32>())?;
    vm.copy_to_user(asid, uaddr, &val.to_le_bytes())
        .map_err(Errno::from)
}

/// Reads a little-endian `u64` from user memory via [`VmSpaceOps::copy_from_user`].
pub fn read_user_u64<V: VmSpaceOps>(vm: &V, asid: u16, uaddr: u64) -> Result<u64, Errno> {
    validate_user_range(uaddr, size_of::<u64>())?;
    let mut buf = [0u8; 8];
    vm.copy_from_user(asid, uaddr, &mut buf)
        .map_err(Errno::from)?;
    Ok(u64::from_le_bytes(buf))
}

/// Writes a little-endian `u64` to user memory via [`VmSpaceOps::copy_to_user`].
pub fn write_user_u64<V: VmSpaceOps>(
    vm: &mut V,
    asid: u16,
    uaddr: u64,
    val: u64,
) -> Result<(), Errno> {
    validate_user_range(uaddr, size_of::<u64>())?;
    vm.copy_to_user(asid, uaddr, &val.to_le_bytes())
        .map_err(Errno::from)
}

/// Reads and validates a Linux `struct timespec` from user memory.
pub fn read_user_timespec<V: VmSpaceOps>(vm: &V, asid: u16, uaddr: u64) -> Result<TimeSpec, Errno> {
    validate_user_range(uaddr, 16)?;
    let mut buf = [0u8; 16];
    vm.copy_from_user(asid, uaddr, &mut buf)
        .map_err(Errno::from)?;
    let ts = TimeSpec::from_le_bytes(buf);
    ts.validate()?;
    Ok(ts)
}

/// Waiter entry parked on a [`FutexKey`] queue in FIFO arrival order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexWaiter {
    /// Sleeping thread identifier.
    pub tid: TaskId,
    /// Bitset mask matched by `FUTEX_WAKE_BITSET`.
    pub bitset: u32,
    /// Clock domain requested by the waiter ([`CLOCK_MONOTONIC`] or [`CLOCK_REALTIME`]).
    pub clock_id: i32,
    /// Monotonic deadline armed in [`Scheduler`], if timed.
    pub deadline_ns: Option<u64>,
    /// Original deadline in `clock_id` domain, if timed.
    pub abs_deadline_ns: Option<u64>,
    /// Generation token matching [`Scheduler::sleep_gen`] while this timed wait is still live.
    pub sleep_gen: Option<u64>,
}

/// Outcome of a `futex_wait` / `futex_wait_bitset` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FutexWaitOutcome {
    /// Waiter matched `val`, was parked in FIFO order, and was blocked in [`Scheduler`].
    Blocked {
        /// Monotonic sleep deadline armed in the scheduler (`None` for infinite wait).
        deadline_ns: Option<u64>,
    },
}

/// FIFO-ordered futex wait table (`#![no_std]`, sequential `&mut self`).
///
/// Naturally bounded by the number of live tasks (each task may wait on at most one key at a
/// time; note that [`Self::total_waiters`] and [`Self::waiter_count`] include unreaped stale
/// entries until swept by `wake`, `requeue`, `interrupt_waiter`, or `expire_timeouts`). Both
/// timed and untimed waits carry a monotonic generation token from [`Scheduler::sleep_timeout`]
/// or [`Scheduler::block_task`], so any external wake or timeout expiry causes the stale entry
/// to be discarded without overwriting `task.regs.rax` or stealing a wake slot. `task.regs.rax`
/// is the single authoritative result channel (`0` on wake, `-ETIMEDOUT` on timeout, `-EINTR` on
/// interrupt).
#[derive(Clone, Debug, Default)]
pub struct FutexTable {
    total_waiters: usize,
    queues: BTreeMap<FutexKey, VecDeque<FutexWaiter>>,
    tid_to_key: BTreeMap<TaskId, FutexKey>,
}

impl FutexTable {
    /// Creates an empty [`FutexTable`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the total number of waiters parked across all keys (including any not-yet-reaped
    /// stale entries).
    pub const fn total_waiters(&self) -> usize {
        self.total_waiters
    }

    /// Returns the number of waiters parked on `key` (including any not-yet-reaped stale entries).
    pub fn waiter_count(&self, key: FutexKey) -> usize {
        self.queues.get(&key).map_or(0, VecDeque::len)
    }

    /// Returns the number of active futex buckets.
    pub fn bucket_count(&self) -> usize {
        self.queues.len()
    }

    fn remove_waiter(&mut self, tid: TaskId) -> Option<FutexWaiter> {
        let key = self.tid_to_key.remove(&tid)?;
        let mut removed = None;
        let mut empty = false;
        if let Some(queue) = self.queues.get_mut(&key) {
            if let Some(pos) = queue.iter().position(|w| w.tid == tid) {
                removed = queue.remove(pos);
                self.total_waiters = self.total_waiters.saturating_sub(1);
            }
            empty = queue.is_empty();
        }
        if empty {
            self.queues.remove(&key);
        }
        removed
    }

    /// Removes `tid` from its wait queue in O(1).
    pub fn cancel_waiter(&mut self, tid: TaskId) -> bool {
        self.remove_waiter(tid).is_some()
    }

    /// Removes `tid` from its wait queue and cancels any pending scheduler sleep/block token.
    pub fn cancel_waiter_with_sched(&mut self, tid: TaskId, sched: &mut Scheduler) -> bool {
        sched.cancel_sleep(tid);
        self.cancel_waiter(tid)
    }

    /// Interrupts a live parked waiter for signal delivery (`LX11`), dequeuing it, canceling any
    /// pending sleep timer, marking it runnable, and writing `Errno::EINTR` directly to
    /// `task.regs.rax`.
    ///
    /// If the removed entry is already stale (its generation token changed or expired in
    /// `Scheduler`) or the task is no longer [`TaskState::Blocked`], discards the stale entry and
    /// returns `false` without modifying `task.regs.rax`.
    pub fn interrupt_waiter(&mut self, tid: TaskId, sched: &mut Scheduler) -> bool {
        let Some(waiter) = self.remove_waiter(tid) else {
            return false;
        };
        if Self::is_stale_waiter(&waiter, sched) {
            return false;
        }
        sched.cancel_sleep(tid);
        if sched.enqueue(tid).is_ok() {
            if let Some(task) = sched.task_mut(tid) {
                task.regs.rax = Errno::EINTR.to_linux_ret();
            }
            true
        } else {
            false
        }
    }

    fn is_stale_waiter(waiter: &FutexWaiter, sched: &Scheduler) -> bool {
        waiter
            .sleep_gen
            .is_none_or(|gen| sched.sleep_gen(waiter.tid) != Some(gen))
            || !sched
                .task(waiter.tid)
                .is_some_and(|task| task.state == TaskState::Blocked)
    }

    fn unlink_tid_for_key(&mut self, tid: TaskId, key: FutexKey) {
        if self.tid_to_key.get(&tid) == Some(&key) {
            self.tid_to_key.remove(&tid);
        }
    }

    /// Performs the compare-and-park half of `FUTEX_WAIT` / `FUTEX_WAIT_BITSET`.
    ///
    /// - When `absolute` is `false` (`FUTEX_WAIT`), `timeout` is interpreted as a relative
    ///   duration from the active clock.
    /// - When `absolute` is `true` (`FUTEX_WAIT_BITSET`), `timeout` is an absolute timestamp in
    ///   `clock_id` (`CLOCK_REALTIME` if `use_realtime`, otherwise `CLOCK_MONOTONIC`).
    #[allow(clippy::too_many_arguments)]
    pub fn wait<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        sched: &mut Scheduler,
        tid: TaskId,
        asid: u16,
        uaddr: u64,
        key: FutexKey,
        expected_val: u32,
        bitset: u32,
        timeout: Option<TimeSpec>,
        absolute: bool,
        use_realtime: bool,
    ) -> Result<FutexWaitOutcome, Errno> {
        validate_futex_addr(uaddr)?;
        if bitset == 0 {
            return Err(Errno::EINVAL);
        }
        if let Some(ts) = timeout {
            ts.validate()?;
        }

        // A thread on another CPU that changes the word after this has to enter the kernel to wake
        // somebody. This CPU is there until the caller waits.
        let current = read_user_u32(frame.user_space(), asid, uaddr)?;
        if current != expected_val {
            return Err(Errno::EAGAIN);
        }

        let mono_now = frame.monotonic_ns();
        let wall_now = frame.wall_clock_ns();
        let clock_id = if use_realtime {
            CLOCK_REALTIME
        } else {
            CLOCK_MONOTONIC
        };

        let (deadline_ns, abs_deadline_ns, sleep_dur_ns) = match timeout {
            None => (None, None, None),
            Some(ts) => {
                let ts_u128 = ts.to_ns_u128()?;
                if absolute {
                    let clock_now = if use_realtime { wall_now } else { mono_now };
                    if ts_u128 <= u128::from(clock_now) {
                        return Err(Errno::ETIMEDOUT);
                    }
                    let remaining =
                        u64::try_from(ts_u128 - u128::from(clock_now)).unwrap_or(u64::MAX);
                    let mono_dl = mono_now.saturating_add(remaining);
                    if mono_dl <= mono_now {
                        return Err(Errno::ETIMEDOUT);
                    }
                    let abs_dl = u64::try_from(ts_u128).unwrap_or(u64::MAX);
                    (Some(mono_dl), Some(abs_dl), Some(remaining))
                } else {
                    if ts_u128 == 0 {
                        return Err(Errno::ETIMEDOUT);
                    }
                    let remaining = u64::try_from(ts_u128).unwrap_or(u64::MAX);
                    let mono_dl = mono_now.saturating_add(remaining);
                    if mono_dl <= mono_now {
                        return Err(Errno::ETIMEDOUT);
                    }
                    let clock_now = if use_realtime { wall_now } else { mono_now };
                    let abs_dl = clock_now.saturating_add(remaining);
                    (Some(mono_dl), Some(abs_dl), Some(remaining))
                }
            }
        };

        // Ensure a re-waiting task never occupies two slots or retains stale wait results.
        let _ = self.cancel_waiter(tid);

        // Transition task state in the scheduler before publishing in the wait queue so errors
        // never leave a dangling waiter.
        let sleep_gen = if let Some(dur) = sleep_dur_ns {
            let (outcome, gen) =
                sched.sleep_timeout(frame, tid, TimeSpec::from_ns(dur), Errno::ETIMEDOUT)?;
            match outcome {
                SleepOutcome::Immediate => return Err(Errno::ETIMEDOUT),
                SleepOutcome::Sleeping { .. } => gen,
            }
        } else {
            Some(sched.block_task(tid)?)
        };

        self.tid_to_key.insert(tid, key);
        self.queues.entry(key).or_default().push_back(FutexWaiter {
            tid,
            bitset,
            clock_id,
            deadline_ns,
            abs_deadline_ns,
            sleep_gen,
        });
        self.total_waiters += 1;

        Ok(FutexWaitOutcome::Blocked { deadline_ns })
    }

    /// Wakes up to `max_wake` live waiters on `key` in FIFO order whose bitset intersects
    /// `bitset`.
    ///
    /// Stale/terminal waiters and waiters whose [`Scheduler`] generation token changed or expired
    /// are discarded without consuming a wake slot, overwriting `rax`, or enqueuing unrelated
    /// tasks. Writes `0` directly to each woken task's `regs.rax`.
    pub fn wake(
        &mut self,
        key: FutexKey,
        max_wake: usize,
        bitset: u32,
        sched: &mut Scheduler,
    ) -> Result<usize, Errno> {
        if bitset == 0 {
            return Err(Errno::EINVAL);
        }
        if max_wake == 0 {
            return Ok(0);
        }

        let mut woken = 0usize;
        let mut idx = 0usize;
        let mut unlinks = Vec::new();

        let Some(queue) = self.queues.get_mut(&key) else {
            return Ok(0);
        };
        while idx < queue.len() && woken < max_wake {
            if Self::is_stale_waiter(&queue[idx], sched) {
                let waiter = queue.remove(idx).expect("checked index");
                self.total_waiters = self.total_waiters.saturating_sub(1);
                unlinks.push(waiter.tid);
                continue;
            }
            if (queue[idx].bitset & bitset) != 0 {
                let waiter = queue.remove(idx).expect("checked index");
                self.total_waiters = self.total_waiters.saturating_sub(1);
                unlinks.push(waiter.tid);
                if sched.enqueue(waiter.tid).is_ok() {
                    if let Some(task) = sched.task_mut(waiter.tid) {
                        task.regs.rax = 0;
                    }
                    woken += 1;
                }
            } else {
                idx += 1;
            }
        }
        let queue_empty = queue.is_empty();
        if queue_empty {
            self.queues.remove(&key);
        }
        for tid in unlinks {
            self.unlink_tid_for_key(tid, key);
        }
        Ok(woken)
    }

    /// Implements `FUTEX_REQUEUE` (`cmp_val = None`) and `FUTEX_CMP_REQUEUE` (`cmp_val = Some(v)`).
    ///
    /// Wakes up to `max_wake` live waiters from `src_key` in FIFO order and moves up to
    /// `max_requeue` remaining live waiters to the back of `dst_key` (preserving FIFO order and
    /// `sleep_gen` for timed waiters). Returns `(woken, requeued)`.
    #[allow(clippy::too_many_arguments)]
    pub fn requeue<V: VmSpaceOps>(
        &mut self,
        vm: &V,
        asid: u16,
        uaddr: u64,
        src_key: FutexKey,
        dst_key: FutexKey,
        max_wake: usize,
        max_requeue: usize,
        cmp_val: Option<u32>,
        sched: &mut Scheduler,
    ) -> Result<(usize, usize), Errno> {
        validate_futex_addr(uaddr)?;
        if let Some(expected) = cmp_val {
            let current = read_user_u32(vm, asid, uaddr)?;
            if current != expected {
                return Err(Errno::EAGAIN);
            }
        }

        let woken = self.wake(src_key, max_wake, FUTEX_BITSET_MATCH_ANY, sched)?;
        if src_key == dst_key || max_requeue == 0 {
            return Ok((woken, 0));
        }

        let mut moved = Vec::new();
        let mut stale_tids = Vec::new();
        let mut src_empty = false;
        if let Some(src_queue) = self.queues.get_mut(&src_key) {
            while moved.len() < max_requeue {
                let Some(waiter) = src_queue.pop_front() else {
                    break;
                };
                if Self::is_stale_waiter(&waiter, sched) {
                    self.total_waiters = self.total_waiters.saturating_sub(1);
                    stale_tids.push(waiter.tid);
                    continue;
                }
                moved.push(waiter);
            }
            src_empty = src_queue.is_empty();
        }
        if src_empty {
            self.queues.remove(&src_key);
        }
        for tid in stale_tids {
            self.unlink_tid_for_key(tid, src_key);
        }

        let requeued = moved.len();
        if requeued > 0 {
            for waiter in &moved {
                self.tid_to_key.insert(waiter.tid, dst_key);
            }
            self.queues.entry(dst_key).or_default().extend(moved);
        }
        Ok((woken, requeued))
    }

    /// Drives [`Scheduler::wake_expired`] (which atomically transitions expired sleepers to
    /// `Runnable` and writes `Errno::ETIMEDOUT` to `task.regs.rax`) and reaps every stale waiter
    /// whose generation token is no longer active in `sched` without modifying `task.regs.rax`.
    pub fn expire_timeouts(&mut self, now_ns: u64, sched: &mut Scheduler) -> Vec<TaskId> {
        let _ = sched.wake_expired(now_ns);
        let mut reaped = Vec::new();
        let mut empty_keys = Vec::new();
        let mut unlinks = Vec::new();

        for (key, queue) in &mut self.queues {
            let mut idx = 0usize;
            while idx < queue.len() {
                if Self::is_stale_waiter(&queue[idx], sched) {
                    let waiter = queue.remove(idx).expect("checked index");
                    self.total_waiters = self.total_waiters.saturating_sub(1);
                    unlinks.push((waiter.tid, *key));
                    reaped.push(waiter.tid);
                } else {
                    idx += 1;
                }
            }
            if queue.is_empty() {
                empty_keys.push(*key);
            }
        }
        for key in empty_keys {
            self.queues.remove(&key);
        }
        for (tid, key) in unlinks {
            self.unlink_tid_for_key(tid, key);
        }
        reaped
    }
}

/// Dispatches Linux `SYS_FUTEX` (202), keying anonymous/private mappings by `(asid, uaddr)`
/// regardless of `FUTEX_PRIVATE_FLAG`.
#[allow(clippy::too_many_arguments)]
pub fn sys_futex<F: VerifiedFrame>(
    futexes: &mut FutexTable,
    frame: &mut F,
    sched: &mut Scheduler,
    tid: TaskId,
    asid: u16,
    uaddr: u64,
    op: u32,
    val: u32,
    timeout_or_val2: u64,
    uaddr2: u64,
    val3: u32,
) -> Result<SyscallOutcome, Errno> {
    sys_futex_with_resolver(
        futexes,
        frame,
        sched,
        tid,
        asid,
        uaddr,
        op,
        val,
        timeout_or_val2,
        uaddr2,
        val3,
        |_, _| None,
    )
}

/// Decodes Linux `nr_wake`: negative values wake `1` (matching `kernel/futex/waitwake.c`).
const fn decode_nr_wake(val: u32) -> usize {
    if (val as i32) < 0 {
        1
    } else {
        val as usize
    }
}

/// Dispatches Linux `SYS_FUTEX` (202) with a caller-supplied shared backing key resolver
/// returning `Some((backing_id, offset))` for genuinely shared mappings.
#[allow(clippy::too_many_arguments)]
pub fn sys_futex_with_resolver<F, R>(
    futexes: &mut FutexTable,
    frame: &mut F,
    sched: &mut Scheduler,
    tid: TaskId,
    asid: u16,
    uaddr: u64,
    op: u32,
    val: u32,
    timeout_or_val2: u64,
    uaddr2: u64,
    val3: u32,
    resolve_shared: R,
) -> Result<SyscallOutcome, Errno>
where
    F: VerifiedFrame,
    R: Fn(u16, u64) -> Option<(u64, u64)>,
{
    sys_futex_with_key_resolver(
        futexes,
        frame,
        sched,
        tid,
        asid,
        uaddr,
        op,
        val,
        timeout_or_val2,
        uaddr2,
        val3,
        |a, addr| resolve_shared(a, addr).map(|(b, o)| FutexKey::shared(b, o)),
    )
}

/// Dispatches Linux `SYS_FUTEX` (202) with a caller-supplied [`FutexKey`] resolver for non-private
/// mappings (e.g. [`FutexKey::SharedAnon`] for `MAP_SHARED | MAP_ANONYMOUS` VMAs).
#[allow(clippy::too_many_arguments)]
pub fn sys_futex_with_key_resolver<F, R>(
    futexes: &mut FutexTable,
    frame: &mut F,
    sched: &mut Scheduler,
    tid: TaskId,
    asid: u16,
    uaddr: u64,
    op: u32,
    val: u32,
    timeout_or_val2: u64,
    uaddr2: u64,
    val3: u32,
    resolve_key: R,
) -> Result<SyscallOutcome, Errno>
where
    F: VerifiedFrame,
    R: Fn(u16, u64) -> Option<FutexKey>,
{
    let cmd = op & FUTEX_CMD_MASK;
    let private = (op & FUTEX_PRIVATE_FLAG) != 0;
    let use_realtime = (op & FUTEX_CLOCK_REALTIME) != 0;

    let key_for = |addr: u64| {
        if !private {
            if let Some(k) = resolve_key(asid, addr) {
                return k;
            }
        }
        FutexKey::private(asid, addr)
    };

    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            validate_futex_addr(uaddr)?;
            let (bitset, absolute) = if cmd == FUTEX_WAIT {
                (FUTEX_BITSET_MATCH_ANY, false)
            } else {
                if val3 == 0 {
                    return Err(Errno::EINVAL);
                }
                (val3, true)
            };
            let timeout = if timeout_or_val2 == 0 {
                None
            } else {
                Some(read_user_timespec(
                    frame.user_space(),
                    asid,
                    timeout_or_val2,
                )?)
            };
            let key = key_for(uaddr);
            futexes.wait(
                frame,
                sched,
                tid,
                asid,
                uaddr,
                key,
                val,
                bitset,
                timeout,
                absolute,
                use_realtime,
            )?;
            // `FutexTable::wake`, `Scheduler::wake_expired`, and `FutexTable::interrupt_waiter`
            // all write the final resume value directly into `task.regs.rax`.
            Ok(SyscallOutcome::Yield(0))
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            if use_realtime {
                return Err(Errno::EINVAL);
            }
            validate_futex_addr(uaddr)?;
            let bitset = if cmd == FUTEX_WAKE {
                FUTEX_BITSET_MATCH_ANY
            } else {
                if val3 == 0 {
                    return Err(Errno::EINVAL);
                }
                val3
            };
            let max_wake = decode_nr_wake(val);
            let key = key_for(uaddr);
            let woken = futexes.wake(key, max_wake, bitset, sched)?;
            Ok(SyscallOutcome::Return(woken as u64))
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            if use_realtime {
                return Err(Errno::EINVAL);
            }
            validate_futex_addr(uaddr)?;
            validate_futex_addr(uaddr2)?;
            let nr_requeue_i32 = (timeout_or_val2 as u32) as i32;
            if nr_requeue_i32 < 0 {
                return Err(Errno::EINVAL);
            }
            let max_wake = decode_nr_wake(val);
            let max_requeue = nr_requeue_i32 as usize;
            let cmp_val = (cmd == FUTEX_CMP_REQUEUE).then_some(val3);
            let src_key = key_for(uaddr);
            let dst_key = key_for(uaddr2);
            let (woken, requeued) = futexes.requeue(
                frame.user_space(),
                asid,
                uaddr,
                src_key,
                dst_key,
                max_wake,
                max_requeue,
                cmp_val,
                sched,
            )?;
            Ok(SyscallOutcome::Return((woken + requeued) as u64))
        }
        _ => Err(Errno::ENOSYS),
    }
}

/// Implements Linux `SYS_SET_TID_ADDRESS` (218): saves `clear_child_tid` and returns caller TID.
///
/// Note: when using [`ProcessTable`] for task lifecycle, [`ProcessTable::set_tid_address`] is the
/// single authoritative owner; do not mirror `clear_child_tid` on a separate `Task` copy.
pub fn sys_set_tid_address(task: &mut Task, tidptr: u64) -> u64 {
    task.clear_child_tid = tidptr;
    u64::from(task.tid.get())
}

fn release_clear_child_tid_inner<S, R>(
    futexes: &mut FutexTable,
    writer: &mut UserWriter<'_, S>,
    sched: &mut Scheduler,
    task: &mut Task,
    resolve_shared: R,
) -> Result<usize, Errno>
where
    S: VmSpaceOps,
    R: Fn(u16, u64) -> Option<(u64, u64)>,
{
    let addr = task.clear_child_tid;
    if addr == 0 {
        return Ok(0);
    }
    task.clear_child_tid = 0;
    validate_futex_addr(addr)?;
    let asid = task.asid();
    writer.write_u32(asid, addr, 0)?;
    let key = FutexKey::from_user(asid, addr, false, resolve_shared(asid, addr));
    futexes.wake(key, 1, FUTEX_BITSET_MATCH_ANY, sched)
}

/// Exit helper: zeros `*task.clear_child_tid` (if non-zero) and performs `FUTEX_WAKE(1)`.
pub fn release_clear_child_tid<F: VerifiedFrame>(
    futexes: &mut FutexTable,
    frame: &mut F,
    sched: &mut Scheduler,
    task: &mut Task,
) -> Result<usize, Errno> {
    let mut writer = UserWriter::Raw(frame.user_space_mut());
    release_clear_child_tid_inner(futexes, &mut writer, sched, task, |_, _| None)
}

/// CoW-safe variant of [`release_clear_child_tid`] that resolves demand-zero / CoW pages before
/// clearing `*task.clear_child_tid`.
pub fn release_clear_child_tid_with_cow<S, R>(
    futexes: &mut FutexTable,
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    sched: &mut Scheduler,
    task: &mut Task,
    resolve_shared: R,
) -> Result<usize, Errno>
where
    S: VmSpaceOps,
    R: Fn(u16, u64) -> Option<(u64, u64)>,
{
    let mut writer = UserWriter::Cow { space, alloc, vmas };
    release_clear_child_tid_inner(futexes, &mut writer, sched, task, resolve_shared)
}

/// Wakes one waiter for each `(asid, uaddr)` returned in `LX09`'s
/// [`crate::process::ExitOutcome::cleared_child_tids`].
pub fn wake_cleared_child_tids(
    futexes: &mut FutexTable,
    cleared_child_tids: &[(u16, u64)],
    sched: &mut Scheduler,
) -> usize {
    wake_cleared_child_tids_with_resolver(futexes, cleared_child_tids, sched, |_, _| None)
}

/// Resolver-aware variant of [`wake_cleared_child_tids`] routing every wake through the same
/// [`FutexKey::from_user`] derivation as [`sys_futex_with_resolver`].
pub fn wake_cleared_child_tids_with_resolver<R>(
    futexes: &mut FutexTable,
    cleared_child_tids: &[(u16, u64)],
    sched: &mut Scheduler,
    resolve_shared: R,
) -> usize
where
    R: Fn(u16, u64) -> Option<(u64, u64)>,
{
    wake_cleared_child_tids_with_key_resolver(futexes, cleared_child_tids, sched, |asid, uaddr| {
        FutexKey::from_user(asid, uaddr, false, resolve_shared(asid, uaddr))
    })
}

/// Key-resolver variant of [`wake_cleared_child_tids`] preserving the exact [`FutexKey`]
/// (including [`FutexKey::SharedAnon`]) returned by `resolve_key`.
pub fn wake_cleared_child_tids_with_key_resolver<R>(
    futexes: &mut FutexTable,
    cleared_child_tids: &[(u16, u64)],
    sched: &mut Scheduler,
    resolve_key: R,
) -> usize
where
    R: Fn(u16, u64) -> FutexKey,
{
    let mut total = 0usize;
    for &(asid, uaddr) in cleared_child_tids {
        let key = resolve_key(asid, uaddr);
        if let Ok(n) = futexes.wake(key, 1, FUTEX_BITSET_MATCH_ANY, sched) {
            total += n;
        }
    }
    total
}

/// Implements Linux `SYS_SET_ROBUST_LIST` (273).
///
/// Validates `len == ROBUST_LIST_HEAD_SIZE` (`24`), returning [`Errno::EINVAL`] otherwise.
pub fn sys_set_robust_list(task: &mut Task, head: u64, len: usize) -> Result<u64, Errno> {
    if len != ROBUST_LIST_HEAD_SIZE {
        return Err(Errno::EINVAL);
    }
    task.robust_list_head = head;
    Ok(0)
}

fn sys_get_robust_list_inner<S: VmSpaceOps>(
    writer: &mut UserWriter<'_, S>,
    caller: &Task,
    target_task: Option<&Task>,
    pid: i32,
    head_ptr: u64,
    len_ptr: u64,
) -> Result<u64, Errno> {
    if pid < 0 {
        return Err(Errno::EINVAL);
    }
    let target = if pid == 0 || pid == caller.tid.get() as i32 {
        caller
    } else {
        let peer = target_task.ok_or(Errno::ESRCH)?;
        // Restrict cross-task queries to the same thread group until full ptrace checks exist.
        if peer.tgid != caller.tgid {
            return Err(Errno::EPERM);
        }
        peer
    };
    validate_user_range(len_ptr, size_of::<u64>())?;
    validate_user_range(head_ptr, size_of::<u64>())?;
    let head = target.robust_list_head;
    let len = ROBUST_LIST_HEAD_SIZE as u64;
    // Write `len` before `head` so a fault on `len_ptr` leaves zero partial output.
    writer.write_u64(caller.asid(), len_ptr, len)?;
    writer.write_u64(caller.asid(), head_ptr, head)?;
    Ok(0)
}

/// Implements Linux `SYS_GET_ROBUST_LIST` (274) for self (`pid == 0` or `pid == caller.tid`) or
/// a same-thread-group `target_task` (returning [`Errno::EPERM`] across thread groups).
pub fn sys_get_robust_list<V: VmSpaceOps>(
    vm: &mut V,
    caller: &Task,
    target_task: Option<&Task>,
    pid: i32,
    head_ptr: u64,
    len_ptr: u64,
) -> Result<u64, Errno> {
    let mut writer = UserWriter::Raw(vm);
    sys_get_robust_list_inner(&mut writer, caller, target_task, pid, head_ptr, len_ptr)
}

/// CoW-safe variant of [`sys_get_robust_list`].
#[allow(clippy::too_many_arguments)]
pub fn sys_get_robust_list_with_cow<S: VmSpaceOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    caller: &Task,
    target_task: Option<&Task>,
    pid: i32,
    head_ptr: u64,
    len_ptr: u64,
) -> Result<u64, Errno> {
    let mut writer = UserWriter::Cow { space, alloc, vmas };
    sys_get_robust_list_inner(&mut writer, caller, target_task, pid, head_ptr, len_ptr)
}

/// Convenience wrapper for [`sys_get_robust_list`] backed by [`ProcessTable`].
pub fn sys_get_robust_list_from_table<V: VmSpaceOps>(
    vm: &mut V,
    procs: &ProcessTable,
    caller_tid: TaskId,
    pid: i32,
    head_ptr: u64,
    len_ptr: u64,
) -> Result<u64, Errno> {
    let caller = procs.task(caller_tid).ok_or(Errno::ESRCH)?;
    let target = if pid > 0 && pid != caller_tid.get() as i32 {
        let tid = TaskId::new(pid as u32).ok_or(Errno::ESRCH)?;
        procs.task(tid)
    } else {
        None
    };
    sys_get_robust_list(vm, caller, target, pid, head_ptr, len_ptr)
}

/// Summary of an exit-time robust futex list walk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RobustWalkReport {
    /// Number of list nodes inspected (capped at [`ROBUST_LIST_LIMIT`]).
    pub entries_visited: usize,
    /// Number of owned futex words updated with [`FUTEX_OWNER_DIED`].
    pub marked_owner_died: usize,
    /// Number of waiting threads woken across dead-owned futexes (and pending unlock races).
    pub woken_waiters: usize,
    /// `true` if traversal stopped early due to a cycle, limit exhaustion, or bad user pointer.
    pub aborted: bool,
}

fn read_robust_list_head<S: VmSpaceOps>(
    writer: &UserWriter<'_, S>,
    asid: u16,
    head_addr: u64,
) -> Result<RobustListHead, Errno> {
    if (head_addr & 7) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut buf = [0u8; ROBUST_LIST_HEAD_SIZE];
    writer.read_bytes(asid, head_addr, &mut buf)?;
    Ok(RobustListHead::from_le_bytes(buf))
}

#[allow(clippy::too_many_arguments)]
fn handle_robust_futex_death<S, R>(
    futexes: &mut FutexTable,
    writer: &mut UserWriter<'_, S>,
    sched: &mut Scheduler,
    asid: u16,
    owner_tid: u32,
    entry_addr: u64,
    futex_offset: i64,
    pending: bool,
    resolve_shared: &R,
    report: &mut RobustWalkReport,
) -> bool
where
    S: VmSpaceOps,
    R: Fn(Option<&VmMapSet>, u16, u64) -> FutexKey,
{
    let Some(futex_i128) = (entry_addr as i128).checked_add(i128::from(futex_offset)) else {
        return false;
    };
    if futex_i128 < 0 || futex_i128 >= i128::from(USER_VA_LIMIT) {
        return false;
    }
    let futex_addr = futex_i128 as u64;
    if validate_futex_addr(futex_addr).is_err() {
        return false;
    }
    let Ok(mut cur) = writer.read_u32(asid, futex_addr) else {
        return false;
    };
    while (cur & FUTEX_TID_MASK) == owner_tid {
        // Clear the dead owner TID, preserve FUTEX_WAITERS, and mark FUTEX_OWNER_DIED.
        let new_val = (cur & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
        match writer.compare_exchange_u32(asid, futex_addr, cur, new_val) {
            Ok(old) if old == cur => break,
            // Another thread has just set FUTEX_WAITERS.
            Ok(old) => cur = old,
            Err(_) => return false,
        }
    }
    let vmas_ref = match writer {
        UserWriter::Cow { vmas, .. } => Some(&**vmas),
        UserWriter::Raw(_) => None,
    };
    let key = resolve_shared(vmas_ref, asid, futex_addr);
    if (cur & FUTEX_TID_MASK) == owner_tid {
        report.marked_owner_died += 1;
        if (cur & FUTEX_WAITERS) != 0 {
            let woken = futexes
                .wake(key, 1, FUTEX_BITSET_MATCH_ANY, sched)
                .unwrap_or(0);
            report.woken_waiters += woken;
        }
    } else if pending && cur == 0 {
        // Pending-unlock race: the dying task cleared the futex word before exiting without
        // completing its wake call.
        let woken = futexes
            .wake(key, 1, FUTEX_BITSET_MATCH_ANY, sched)
            .unwrap_or(0);
        report.woken_waiters += woken;
    }
    true
}

fn walk_robust_list_on_exit_inner<S, R>(
    futexes: &mut FutexTable,
    writer: &mut UserWriter<'_, S>,
    sched: &mut Scheduler,
    task: &mut Task,
    resolve_shared: R,
) -> RobustWalkReport
where
    S: VmSpaceOps,
    R: Fn(Option<&VmMapSet>, u16, u64) -> FutexKey,
{
    let mut report = RobustWalkReport::default();
    let head_addr = task.robust_list_head;
    if head_addr == 0 {
        return report;
    }
    task.robust_list_head = 0;

    let asid = task.asid();
    let owner_tid = task.tid.get() & FUTEX_TID_MASK;

    let Ok(head) = read_robust_list_head(writer, asid, head_addr) else {
        report.aborted = true;
        return report;
    };

    let pending_clean = head.list_op_pending & !1u64;
    let mut visited = BTreeSet::new();
    let mut entry = head.list.next;

    loop {
        let clean_entry = entry & !1u64;
        if clean_entry == 0 || clean_entry == head_addr {
            break;
        }
        if report.entries_visited >= ROBUST_LIST_LIMIT {
            report.aborted = true;
            break;
        }
        if (clean_entry & 7) != 0 || validate_user_range(clean_entry, size_of::<u64>()).is_err() {
            report.aborted = true;
            break;
        }
        if !visited.insert(clean_entry) {
            report.aborted = true;
            break;
        }
        let Ok(next) = writer.read_u64(asid, clean_entry) else {
            report.aborted = true;
            break;
        };
        report.entries_visited += 1;

        if clean_entry != pending_clean
            && !handle_robust_futex_death(
                futexes,
                writer,
                sched,
                asid,
                owner_tid,
                clean_entry,
                head.futex_offset,
                false,
                &resolve_shared,
                &mut report,
            )
        {
            report.aborted = true;
            break;
        }
        entry = next;
    }

    if pending_clean != 0
        && ((pending_clean & 7) != 0
            || validate_user_range(pending_clean, size_of::<u64>()).is_err()
            || !handle_robust_futex_death(
                futexes,
                writer,
                sched,
                asid,
                owner_tid,
                pending_clean,
                head.futex_offset,
                true,
                &resolve_shared,
                &mut report,
            ))
    {
        report.aborted = true;
    }

    report
}

/// Walks a dying task's registered robust futex list using unified [`FutexKey::from_user`] keys.
///
/// Bounded by [`ROBUST_LIST_LIMIT`] (`2048`), detects cycles, never panics on corrupt user
/// pointers, transitions held locks to `(cur & FUTEX_WAITERS) | FUTEX_OWNER_DIED`, wakes 1 waiter
/// when the prior [`FUTEX_WAITERS`] bit was set, and wakes 1 waiter for a `list_op_pending` entry
/// whose word is `0`.
pub fn walk_robust_list_on_exit<V: VmSpaceOps>(
    futexes: &mut FutexTable,
    vm: &mut V,
    sched: &mut Scheduler,
    task: &mut Task,
) -> RobustWalkReport {
    let mut writer = UserWriter::Raw(vm);
    walk_robust_list_on_exit_inner(futexes, &mut writer, sched, task, |_, asid, uaddr| {
        FutexKey::from_user(asid, uaddr, false, None)
    })
}

/// Walks a dying task's registered robust futex list with an optional shared backing key resolver.
pub fn walk_robust_list_on_exit_with_resolver<V, R>(
    futexes: &mut FutexTable,
    vm: &mut V,
    sched: &mut Scheduler,
    task: &mut Task,
    resolve_shared: R,
) -> RobustWalkReport
where
    V: VmSpaceOps,
    R: Fn(u16, u64) -> Option<(u64, u64)>,
{
    let mut writer = UserWriter::Raw(vm);
    walk_robust_list_on_exit_inner(futexes, &mut writer, sched, task, |_, asid, uaddr| {
        FutexKey::from_user(asid, uaddr, false, resolve_shared(asid, uaddr))
    })
}

/// CoW-safe variant of [`walk_robust_list_on_exit_with_resolver`] resolving demand-zero and CoW
/// pages before writing `FUTEX_OWNER_DIED`.
#[allow(clippy::too_many_arguments)]
pub fn walk_robust_list_on_exit_with_cow<S, R>(
    futexes: &mut FutexTable,
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    sched: &mut Scheduler,
    task: &mut Task,
    resolve_shared: R,
) -> RobustWalkReport
where
    S: VmSpaceOps,
    R: Fn(u16, u64) -> Option<(u64, u64)>,
{
    walk_robust_list_on_exit_with_cow_key_resolver(
        futexes,
        space,
        alloc,
        vmas,
        sched,
        task,
        |_, asid, uaddr| FutexKey::from_user(asid, uaddr, false, resolve_shared(asid, uaddr)),
    )
}

/// CoW-safe variant deriving the exact [`FutexKey`] (including [`FutexKey::SharedAnon`]) directly
/// from the dying task's live [`VmMapSet`] inside `UserWriter::Cow`.
#[allow(clippy::too_many_arguments)]
pub fn walk_robust_list_on_exit_with_cow_key_resolver<S, R>(
    futexes: &mut FutexTable,
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    sched: &mut Scheduler,
    task: &mut Task,
    resolve_key: R,
) -> RobustWalkReport
where
    S: VmSpaceOps,
    R: Fn(&VmMapSet, u16, u64) -> FutexKey,
{
    let mut writer = UserWriter::Cow { space, alloc, vmas };
    walk_robust_list_on_exit_inner(
        futexes,
        &mut writer,
        sched,
        task,
        |vmas_opt, asid, uaddr| {
            if let Some(v) = vmas_opt {
                resolve_key(v, asid, uaddr)
            } else {
                FutexKey::from_user(asid, uaddr, false, None)
            }
        },
    )
}

/// Active `rseq` registration metadata for a task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RseqRegistration {
    /// 32-byte-aligned user address of `struct rseq`.
    pub rseq_addr: u64,
    /// Registered ABI length ([`RSEQ_ABI_SIZE`] = `32`).
    pub rseq_len: u32,
    /// Expected `u32` signature stored at `abort_ip - 4`.
    pub sig: u32,
    /// The CPU that the area names.
    pub cpu: u32,
}

/// Per-task `rseq` registration table (`#![no_std]`, sequential `&mut self`).
#[derive(Clone, Debug, Default)]
pub struct RseqTable {
    entries: BTreeMap<TaskId, RseqRegistration>,
}

impl RseqTable {
    /// Creates an empty [`RseqTable`].
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Returns the active [`RseqRegistration`] for `tid`, if any.
    pub fn get(&self, tid: TaskId) -> Option<RseqRegistration> {
        self.entries.get(&tid).copied()
    }

    /// Returns the number of currently registered tasks.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no tasks are registered.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inherits `parent`'s `rseq` registration onto `child` (for `fork` without `CLONE_VM`).
    ///
    /// On `CLONE_VM` thread creation or `execve`, callers must clear the target task's entry via
    /// [`Self::remove_task`].
    pub fn inherit(&mut self, parent: TaskId, child: TaskId) -> Option<RseqRegistration> {
        let reg = self.entries.get(&parent).copied()?;
        self.entries.insert(child, reg);
        Some(reg)
    }

    /// Removes any registration belonging to `tid` (e.g., on task exit, `execve`, or `CLONE_VM`).
    pub fn remove_task(&mut self, tid: TaskId) -> Option<RseqRegistration> {
        self.entries.remove(&tid)
    }
}

fn sys_rseq_inner<S: VmSpaceOps>(
    rseqs: &mut RseqTable,
    writer: &mut UserWriter<'_, S>,
    task: &Task,
    rseq_addr: u64,
    rseq_len: u32,
    flags: u32,
    sig: u32,
) -> Result<u64, Errno> {
    if flags == RSEQ_FLAG_UNREGISTER {
        let Some(existing) = rseqs.entries.get(&task.tid).copied() else {
            return Err(Errno::EINVAL);
        };
        if existing.rseq_addr != rseq_addr || existing.rseq_len != rseq_len {
            return Err(Errno::EINVAL);
        }
        if existing.sig != sig {
            return Err(Errno::EPERM);
        }
        rseqs.entries.remove(&task.tid);
        return Ok(0);
    }
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    if let Some(existing) = rseqs.entries.get(&task.tid).copied() {
        return if existing.rseq_addr == rseq_addr && existing.rseq_len == rseq_len {
            if existing.sig != sig {
                Err(Errno::EPERM)
            } else {
                Err(Errno::EBUSY)
            }
        } else {
            Err(Errno::EINVAL)
        };
    }
    if rseq_len != RSEQ_ABI_SIZE {
        return Err(Errno::EINVAL);
    }
    if rseq_addr == 0 || (rseq_addr & (RSEQ_ABI_ALIGN - 1)) != 0 {
        return Err(Errno::EINVAL);
    }
    validate_user_range(rseq_addr, RSEQ_ABI_SIZE as usize)?;

    // `set_rseq_cpu_with_cow` corrects this before the thread goes on.
    write_rseq_cpu(writer, task.asid(), rseq_addr, 0)?;

    rseqs.entries.insert(
        task.tid,
        RseqRegistration {
            rseq_addr,
            rseq_len,
            sig,
            cpu: 0,
        },
    );
    Ok(0)
}

fn write_rseq_cpu<S: VmSpaceOps>(
    writer: &mut UserWriter<'_, S>,
    asid: u16,
    rseq_addr: u64,
    cpu: u32,
) -> Result<(), Errno> {
    writer.write_u32(
        asid,
        rseq_addr + offset_of!(RseqAbi, cpu_id_start) as u64,
        cpu,
    )?;
    writer.write_u32(asid, rseq_addr + offset_of!(RseqAbi, cpu_id) as u64, cpu)
}

/// Tells `task`, which doesn't run now, that it will run on `cpu`.
pub fn set_rseq_cpu_with_cow<S: VmSpaceOps>(
    rseqs: &mut RseqTable,
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    task: &Task,
    cpu: u32,
) -> Result<(), Errno> {
    let Some(registration) = rseqs.entries.get_mut(&task.tid) else {
        return Ok(());
    };
    let mut writer = UserWriter::Cow { space, alloc, vmas };
    write_rseq_cpu(&mut writer, task.asid(), registration.rseq_addr, cpu)?;
    registration.cpu = cpu;
    Ok(())
}

/// Implements Linux `SYS_RSEQ` (334): register or unregister (`RSEQ_FLAG_UNREGISTER`) a task's
/// `struct rseq` area.
///
/// Validates `rseq_len == 32`, 32-byte alignment (`EINVAL`), user bounds (`EFAULT`), matches Linux
/// re-register/unregister error codes (`EBUSY` / `EPERM` / `EINVAL`), and writes
/// `cpu_id_start = 0` / `cpu_id = 0`. [`set_rseq_cpu_with_cow`] is for other CPUs.
pub fn sys_rseq<V: VmSpaceOps>(
    rseqs: &mut RseqTable,
    vm: &mut V,
    task: &Task,
    rseq_addr: u64,
    rseq_len: u32,
    flags: u32,
    sig: u32,
) -> Result<u64, Errno> {
    let mut writer = UserWriter::Raw(vm);
    sys_rseq_inner(rseqs, &mut writer, task, rseq_addr, rseq_len, flags, sig)
}

/// CoW-safe variant of [`sys_rseq`] resolving demand-zero and CoW pages before writing CPU IDs.
#[allow(clippy::too_many_arguments)]
pub fn sys_rseq_with_cow<S: VmSpaceOps>(
    rseqs: &mut RseqTable,
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    task: &Task,
    rseq_addr: u64,
    rseq_len: u32,
    flags: u32,
    sig: u32,
) -> Result<u64, Errno> {
    let mut writer = UserWriter::Cow { space, alloc, vmas };
    sys_rseq_inner(rseqs, &mut writer, task, rseq_addr, rseq_len, flags, sig)
}

fn rseq_preempt_abort_if_in_cs_inner<S: VmSpaceOps>(
    rseqs: &RseqTable,
    writer: &mut UserWriter<'_, S>,
    task: &mut Task,
) -> Result<bool, Errno> {
    let Some(reg) = rseqs.get(task.tid) else {
        return Ok(false);
    };
    let asid = task.asid();
    let cs_field_addr = reg.rseq_addr + offset_of!(RseqAbi, rseq_cs) as u64;
    let rseq_cs_ptr = writer.read_u64(asid, cs_field_addr)?;
    if rseq_cs_ptr == 0 {
        return Ok(false);
    }
    if (rseq_cs_ptr & (RSEQ_ABI_ALIGN - 1)) != 0 {
        return Err(Errno::EFAULT);
    }
    let mut cs_buf = [0u8; size_of::<RseqCs>()];
    writer.read_bytes(asid, rseq_cs_ptr, &mut cs_buf)?;
    let cs = RseqCs::from_le_bytes(cs_buf);
    if cs.version != 0 || cs.flags != 0 {
        return Err(Errno::EINVAL);
    }

    let end_ip = cs
        .start_ip
        .checked_add(cs.post_commit_offset)
        .ok_or(Errno::EFAULT)?;
    if cs.start_ip >= USER_VA_LIMIT || end_ip > USER_VA_LIMIT || cs.abort_ip >= USER_VA_LIMIT {
        return Err(Errno::EFAULT);
    }
    // Reject self-looping abort handlers targeting inside the critical section.
    if cs.abort_ip >= cs.start_ip && cs.abort_ip < end_ip {
        return Err(Errno::EINVAL);
    }

    let rip = task.regs.rip;
    if rip < cs.start_ip || rip >= end_ip {
        // Lazily clear stale `rseq_cs` on preemption/signal even outside the critical section,
        // matching Linux `kernel/rseq.c: clear_rseq_cs`.
        writer.write_u64(asid, cs_field_addr, 0)?;
        return Ok(false);
    }

    let sig_addr = cs.abort_ip.checked_sub(4).ok_or(Errno::EFAULT)?;
    let found_sig = writer.read_u32(asid, sig_addr)?;
    if found_sig != reg.sig {
        return Err(Errno::EINVAL);
    }

    writer.write_u64(asid, cs_field_addr, 0)?;
    task.regs.rip = cs.abort_ip;
    Ok(true)
}

/// Checks `task`'s active `rseq_cs` on **both preemption and signal delivery**:
/// - Aborts `RIP` to `abort_ip` and clears `rseq_cs = 0` iff `start_ip <= rip < start_ip +
///   post_commit_offset` and `*(abort_ip - 4) == sig` (returning `Ok(true)`).
/// - Lazily clears `rseq_cs = 0` when `rip` is outside `[start_ip, end_ip)` (returning
///   `Ok(false)`), matching Linux `kernel/rseq.c: clear_rseq_cs`.
/// - Returns `Err(_)` on corrupt/unaligned descriptors, nonzero `version`/`flags`, out-of-range
///   IPs, `abort_ip` inside `[start_ip, end_ip)`, or signature mismatch; callers (`LX31a`) must
///   deliver `SIGSEGV` on error.
pub fn rseq_preempt_abort_if_in_cs<V: VmSpaceOps>(
    rseqs: &RseqTable,
    vm: &mut V,
    task: &mut Task,
) -> Result<bool, Errno> {
    let mut writer = UserWriter::Raw(vm);
    rseq_preempt_abort_if_in_cs_inner(rseqs, &mut writer, task)
}

/// CoW-safe variant of [`rseq_preempt_abort_if_in_cs`] resolving demand-zero and CoW pages before
/// clearing `rseq_cs`.
pub fn rseq_preempt_abort_if_in_cs_with_cow<S: VmSpaceOps>(
    rseqs: &RseqTable,
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    task: &mut Task,
) -> Result<bool, Errno> {
    let mut writer = UserWriter::Cow { space, alloc, vmas };
    rseq_preempt_abort_if_in_cs_inner(rseqs, &mut writer, task)
}

fn sys_arch_prctl_inner<S: VmSpaceOps>(
    writer: &mut UserWriter<'_, S>,
    task: &mut Task,
    code: u32,
    addr: u64,
) -> Result<u64, Errno> {
    match code {
        ARCH_SET_FS => {
            if addr >= USER_VA_LIMIT {
                return Err(Errno::EPERM);
            }
            task.regs.fs_base = addr;
            Ok(0)
        }
        ARCH_SET_GS => {
            if addr >= USER_VA_LIMIT {
                return Err(Errno::EPERM);
            }
            task.regs.gs_base = addr;
            Ok(0)
        }
        ARCH_GET_FS => {
            writer.write_u64(task.asid(), addr, task.regs.fs_base)?;
            Ok(0)
        }
        ARCH_GET_GS => {
            writer.write_u64(task.asid(), addr, task.regs.gs_base)?;
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}

/// Implements Linux `SYS_ARCH_PRCTL` (158): `ARCH_SET_FS`, `ARCH_GET_FS`, `ARCH_SET_GS`,
/// and `ARCH_GET_GS`.
///
/// Rejects non-canonical or kernel-range TLS bases (`>= USER_VA_LIMIT`) with [`Errno::EPERM`].
pub fn sys_arch_prctl<V: VmSpaceOps>(
    vm: &mut V,
    task: &mut Task,
    code: u32,
    addr: u64,
) -> Result<u64, Errno> {
    let mut writer = UserWriter::Raw(vm);
    sys_arch_prctl_inner(&mut writer, task, code, addr)
}

/// CoW-safe variant of [`sys_arch_prctl`] resolving demand-zero and CoW pages for `ARCH_GET_*`.
pub fn sys_arch_prctl_with_cow<S: VmSpaceOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    task: &mut Task,
    code: u32,
    addr: u64,
) -> Result<u64, Errno> {
    let mut writer = UserWriter::Cow { space, alloc, vmas };
    sys_arch_prctl_inner(&mut writer, task, code, addr)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec;

    use frame_api::{VerifiedFrame, VmSpaceOps};
    use frame_mock::{MockConfig, MockFrame};
    use hv_abi::{HvStatus, ProtFlags, UserRegs, PAGE_SIZE};

    use super::*;
    use crate::syscall::SyscallOutcome;
    use crate::vm_mappings::{MmapFlags, VmMapSet};

    const BASE_VA: u64 = 0x4000_0000;

    fn map_rw(frame: &mut MockFrame, asid: u16, va: u64, gpa_offset: u64) {
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let prot = ProtFlags::READ.union(ProtFlags::WRITE);
        let p = frame
            .user_space_mut()
            .map_untyped(asid, va, ram_base + gpa_offset, prot)
            .unwrap();
        assert_eq!(p.status_code(), Ok(HvStatus::Ok));
    }

    fn spawn_task(sched: &mut Scheduler, id: u32, asid: u16) -> TaskId {
        let tid = TaskId::new(id).unwrap();
        let task = Task::new(tid, tid, asid, UserRegs::default()).unwrap();
        sched.spawn(task).unwrap()
    }

    fn spawn_thread(sched: &mut Scheduler, id: u32, tgid: u32, asid: u16) -> TaskId {
        let tid = TaskId::new(id).unwrap();
        let tg = TaskId::new(tgid).unwrap();
        let task = Task::new(tid, tg, asid, UserRegs::default()).unwrap();
        sched.spawn(task).unwrap()
    }

    #[test]
    fn futex_wait_wake_match_mismatch_unaligned_and_timeout() {
        let mut frame = MockFrame::new(MockConfig {
            wall_offset_ns: 10_000_000_000,
            ..MockConfig::default()
        });
        map_rw(&mut frame, 1, BASE_VA, 0);
        let mut sched = Scheduler::default();
        let mut futexes = FutexTable::new();

        let t1 = spawn_task(&mut sched, 1, 1);
        let t2 = spawn_task(&mut sched, 2, 1);
        let t3 = spawn_task(&mut sched, 3, 1);
        assert_eq!(sched.pick_next(&mut frame), Some(t1));

        let word_va = BASE_VA + 0x10;
        let ts_va = BASE_VA + 0x40;
        write_user_u32(frame.user_space_mut(), 1, word_va, 7).unwrap();

        // Unaligned address -> EINVAL; EFAULT on unmapped address.
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t1,
                1,
                word_va + 2,
                FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
                7,
                0,
                0,
                0,
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t1,
                1,
                0x5000_0000,
                FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
                7,
                0,
                0,
                0,
            ),
            Err(Errno::EFAULT)
        );

        // Value mismatch -> EAGAIN without blocking.
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t1,
                1,
                word_va,
                FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
                99,
                0,
                0,
                0,
            ),
            Err(Errno::EAGAIN)
        );
        assert_eq!(futexes.total_waiters(), 0);

        // t1 waits (infinite), t2 waits (infinite) -> FIFO order.
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t1,
                1,
                word_va,
                FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
                7,
                0,
                0,
                0,
            ),
            Ok(SyscallOutcome::Yield(0))
        );
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Blocked);
        assert_eq!(sched.pick_next(&mut frame), Some(t2));
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t2,
                1,
                word_va,
                FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
                7,
                0,
                0,
                0,
            ),
            Ok(SyscallOutcome::Yield(0))
        );
        assert_eq!(futexes.total_waiters(), 2);

        // Wake 1 -> wakes t1 first (FIFO), writes rax=0 directly, leaving t2 blocked.
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t3,
                1,
                word_va,
                FUTEX_WAKE | FUTEX_PRIVATE_FLAG,
                1,
                0,
                0,
                0,
            ),
            Ok(SyscallOutcome::Return(1))
        );
        assert_eq!(sched.task(t1).unwrap().regs.rax, 0);
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Runnable);
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Blocked);

        // Relative timeout on t3 via FUTEX_WAIT -> expires with ETIMEDOUT and writes rax.
        let rel = TimeSpec::new(0, 5_000_000);
        frame
            .user_space_mut()
            .copy_to_user(1, ts_va, &rel.to_le_bytes())
            .unwrap();
        assert_eq!(sched.pick_next(&mut frame), Some(t3));
        frame.advance_ns(1_000_000);
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t3,
                1,
                word_va,
                FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
                7,
                ts_va,
                0,
                0,
            ),
            Ok(SyscallOutcome::Yield(0))
        );
        assert_eq!(futexes.expire_timeouts(5_999_999, &mut sched), vec![]);
        assert_eq!(futexes.expire_timeouts(6_000_000, &mut sched), vec![t3]);
        assert_eq!(
            sched.task(t3).unwrap().regs.rax,
            Errno::ETIMEDOUT.to_linux_ret()
        );
        assert_eq!(sched.task(t3).unwrap().state, TaskState::Runnable);

        // Absolute CLOCK_REALTIME timeout already in the past -> immediate ETIMEDOUT.
        assert!(frame.wall_clock_ns() >= 10_000_000_000);
        let past_rt = TimeSpec::new(9, 0);
        frame
            .user_space_mut()
            .copy_to_user(1, ts_va, &past_rt.to_le_bytes())
            .unwrap();
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t3,
                1,
                word_va,
                FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME,
                7,
                ts_va,
                0,
                0x1,
            ),
            Err(Errno::ETIMEDOUT)
        );
    }

    #[test]
    fn futex_pick_next_expiry_requeue_expiry_interrupt_and_tid_reuse() {
        let mut frame = MockFrame::default();
        map_rw(&mut frame, 1, BASE_VA, 0);
        let mut sched = Scheduler::default();
        let mut futexes = FutexTable::new();

        let t1 = spawn_task(&mut sched, 1, 1);
        let t2 = spawn_task(&mut sched, 2, 1);
        let t3 = spawn_task(&mut sched, 3, 1);

        let word_va = BASE_VA + 0x10;
        let dst_va = BASE_VA + 0x20;
        let ts_va = BASE_VA + 0x40;
        write_user_u32(frame.user_space_mut(), 1, word_va, 5).unwrap();
        let rel = TimeSpec::new(0, 10_000_000);
        frame
            .user_space_mut()
            .copy_to_user(1, ts_va, &rel.to_le_bytes())
            .unwrap();

        // t1 waits with a 10 ms deadline, then t2 waits infinitely behind it.
        assert_eq!(sched.pick_next(&mut frame), Some(t1));
        sys_futex(
            &mut futexes,
            &mut frame,
            &mut sched,
            t1,
            1,
            word_va,
            FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
            5,
            ts_va,
            0,
            0,
        )
        .unwrap();
        sys_futex(
            &mut futexes,
            &mut frame,
            &mut sched,
            t2,
            1,
            word_va,
            FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
            5,
            0,
            0,
            0,
        )
        .unwrap();

        // Advance clock past t1's deadline and drive `Scheduler::pick_next` directly (without
        // calling `expire_timeouts`). `t1` must wake with `rax = -ETIMEDOUT`, and the next
        // `FUTEX_WAKE(1)` must skip stale `t1` and wake `t2`!
        frame.advance_ns(15_000_000);
        assert_eq!(sched.pick_next(&mut frame), Some(t3));
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Runnable);
        assert_eq!(
            sched.task(t1).unwrap().regs.rax,
            Errno::ETIMEDOUT.to_linux_ret()
        );
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t3,
                1,
                word_va,
                FUTEX_WAKE | FUTEX_PRIVATE_FLAG,
                1,
                0,
                0,
                0,
            ),
            Ok(SyscallOutcome::Return(1))
        );
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Runnable);
        assert_eq!(futexes.total_waiters(), 0);

        // Timed waiter requeued onto `dst_va` still expires cleanly through `pick_next` + reap.
        sys_futex(
            &mut futexes,
            &mut frame,
            &mut sched,
            t1,
            1,
            word_va,
            FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
            5,
            ts_va,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t3,
                1,
                word_va,
                FUTEX_REQUEUE | FUTEX_PRIVATE_FLAG,
                0,
                1,
                dst_va,
                0,
            ),
            Ok(SyscallOutcome::Return(1))
        );
        frame.advance_ns(15_000_000);
        assert_eq!(
            futexes.expire_timeouts(frame.monotonic_ns(), &mut sched),
            vec![t1]
        );
        assert_eq!(
            sched.task(t1).unwrap().regs.rax,
            Errno::ETIMEDOUT.to_linux_ret()
        );
        assert_eq!(futexes.total_waiters(), 0);

        // `interrupt_waiter` wakes with EINTR and clears pending sleep timer.
        sys_futex(
            &mut futexes,
            &mut frame,
            &mut sched,
            t1,
            1,
            word_va,
            FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
            5,
            ts_va,
            0,
            0,
        )
        .unwrap();
        assert!(futexes.interrupt_waiter(t1, &mut sched));
        assert_eq!(sched.sleep_gen(t1), None);
        assert_eq!(
            sched.task(t1).unwrap().regs.rax,
            Errno::EINTR.to_linux_ret()
        );

        // N1: `interrupt_waiter` on a stale timed-out waiter (expired by `pick_next` and already
        // resumed with sentinel `rax = 0xdead_beef`) discards the stale entry, returns `false`,
        // and leaves `rax` untouched.
        sys_futex(
            &mut futexes,
            &mut frame,
            &mut sched,
            t1,
            1,
            word_va,
            FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
            5,
            ts_va,
            0,
            0,
        )
        .unwrap();
        frame.advance_ns(15_000_000);
        let _ = sched.pick_next(&mut frame);
        assert_eq!(
            sched.task(t1).unwrap().regs.rax,
            Errno::ETIMEDOUT.to_linux_ret()
        );
        sched.task_mut(t1).unwrap().regs.rax = 0xdead_beef;
        assert!(!futexes.interrupt_waiter(t1, &mut sched));
        assert_eq!(futexes.total_waiters(), 0);
        assert_eq!(sched.task(t1).unwrap().regs.rax, 0xdead_beef);

        // N2: Untimed waiter made runnable externally (`sched.enqueue(t1)`) is stale and must be
        // skipped by `FUTEX_WAKE(1)` without overwriting `t1.regs.rax` or stealing `t2`'s wake.
        sys_futex(
            &mut futexes,
            &mut frame,
            &mut sched,
            t1,
            1,
            word_va,
            FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
            5,
            0,
            0,
            0,
        )
        .unwrap();
        sys_futex(
            &mut futexes,
            &mut frame,
            &mut sched,
            t2,
            1,
            word_va,
            FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
            5,
            0,
            0,
            0,
        )
        .unwrap();
        sched.enqueue(t1).unwrap();
        sched.task_mut(t1).unwrap().regs.rax = 0xcafe_babe;
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t3,
                1,
                word_va,
                FUTEX_WAKE | FUTEX_PRIVATE_FLAG,
                1,
                0,
                0,
                0,
            ),
            Ok(SyscallOutcome::Return(1))
        );
        assert_eq!(sched.task(t1).unwrap().regs.rax, 0xcafe_babe);
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Runnable);
        assert_eq!(sched.task(t2).unwrap().regs.rax, 0);
        assert_eq!(futexes.total_waiters(), 0);

        // N3: After `pick_next` times out `t1` and `t1` resumes with `rax = 0xdead_beef`, a later
        // `expire_timeouts` reaps the stale queue entry without touching `t1.regs.rax`, and a
        // subsequent `expire_timeouts` returns empty.
        sys_futex(
            &mut futexes,
            &mut frame,
            &mut sched,
            t1,
            1,
            word_va,
            FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
            5,
            ts_va,
            0,
            0,
        )
        .unwrap();
        frame.advance_ns(15_000_000);
        let _ = sched.pick_next(&mut frame);
        assert_eq!(
            sched.task(t1).unwrap().regs.rax,
            Errno::ETIMEDOUT.to_linux_ret()
        );
        sched.task_mut(t1).unwrap().regs.rax = 0xdead_beef;
        assert_eq!(
            futexes.expire_timeouts(frame.monotonic_ns(), &mut sched),
            vec![t1]
        );
        assert_eq!(sched.task(t1).unwrap().regs.rax, 0xdead_beef);
        assert_eq!(futexes.total_waiters(), 0);
        assert_eq!(
            futexes.expire_timeouts(frame.monotonic_ns(), &mut sched),
            vec![]
        );
    }

    #[test]
    fn futex_mixed_private_nonprivate_keys_cross_asid_isolation_and_requeue() {
        let mut frame = MockFrame::default();
        map_rw(&mut frame, 1, BASE_VA, 0);
        map_rw(&mut frame, 2, BASE_VA, PAGE_SIZE);
        map_rw(&mut frame, 2, BASE_VA + PAGE_SIZE, 0); // shared backing GPA 0 with ASID 1 BASE_VA
        let mut sched = Scheduler::default();
        let mut futexes = FutexTable::new();

        let t1 = spawn_task(&mut sched, 1, 1);
        let t2 = spawn_task(&mut sched, 2, 2);
        let t3 = spawn_task(&mut sched, 3, 1);
        let t4 = spawn_task(&mut sched, 4, 1);

        let va1 = BASE_VA + 0x20;
        let va2 = BASE_VA + PAGE_SIZE + 0x20;
        let dst_va = BASE_VA + 0x80;
        write_user_u32(frame.user_space_mut(), 1, va1, 1).unwrap();
        write_user_u32(frame.user_space_mut(), 2, va1, 1).unwrap();
        write_user_u32(frame.user_space_mut(), 1, dst_va, 0).unwrap();

        // Non-private WAIT with no shared backing keys by `(asid, uaddr)` so:
        // (a) another ASID calling non-private WAKE on the same VA MUST NOT wake t1, and
        // (b) `wake_cleared_child_tids` and `FUTEX_WAKE | PRIVATE` in ASID 1 DO wake t1.
        sys_futex(
            &mut futexes,
            &mut frame,
            &mut sched,
            t1,
            1,
            va1,
            FUTEX_WAIT,
            1,
            0,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t2,
                2,
                va1,
                FUTEX_WAKE,
                1,
                0,
                0,
                0,
            ),
            Ok(SyscallOutcome::Return(0))
        );
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Blocked);
        assert_eq!(
            wake_cleared_child_tids(&mut futexes, &[(1, va1)], &mut sched),
            1
        );
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Runnable);

        // Non-private WAIT + PRIVATE WAKE on same `(asid, uaddr)` also rendezvous cleanly.
        sys_futex(
            &mut futexes,
            &mut frame,
            &mut sched,
            t1,
            1,
            va1,
            FUTEX_WAIT,
            1,
            0,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t3,
                1,
                va1,
                FUTEX_WAKE | FUTEX_PRIVATE_FLAG,
                1,
                0,
                0,
                0,
            ),
            Ok(SyscallOutcome::Return(1))
        );

        // Zero bitset rejected.
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t1,
                1,
                va1,
                FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG,
                1,
                0,
                0,
                0,
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_futex(
                &mut futexes,
                &mut frame,
                &mut sched,
                t1,
                1,
                va1,
                FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG,
                1,
                0,
                0,
                0,
            ),
            Err(Errno::EINVAL)
        );

        // Shared backing key lets ASID 1 and ASID 2 rendezvous on the same backing offset.
        let resolver = |asid: u16, addr: u64| {
            let page_off = addr & (PAGE_SIZE - 1);
            if (asid == 1 && (addr & !(PAGE_SIZE - 1)) == BASE_VA)
                || (asid == 2 && (addr & !(PAGE_SIZE - 1)) == BASE_VA + PAGE_SIZE)
            {
                Some((0x1000, page_off))
            } else {
                None
            }
        };
        sys_futex_with_resolver(
            &mut futexes,
            &mut frame,
            &mut sched,
            t1,
            1,
            va1,
            FUTEX_WAIT_BITSET,
            1,
            0,
            0,
            0b0010,
            resolver,
        )
        .unwrap();
        sys_futex_with_resolver(
            &mut futexes,
            &mut frame,
            &mut sched,
            t2,
            2,
            va2,
            FUTEX_WAIT_BITSET,
            1,
            0,
            0,
            0b0100,
            resolver,
        )
        .unwrap();
        sys_futex_with_resolver(
            &mut futexes,
            &mut frame,
            &mut sched,
            t3,
            1,
            va1,
            FUTEX_WAIT_BITSET,
            1,
            0,
            0,
            0b0110,
            resolver,
        )
        .unwrap();
        sys_futex_with_resolver(
            &mut futexes,
            &mut frame,
            &mut sched,
            t4,
            1,
            va1,
            FUTEX_WAIT_BITSET,
            1,
            0,
            0,
            0b1111,
            resolver,
        )
        .unwrap();
        assert_eq!(futexes.total_waiters(), 4);

        // Wake mask 0b0100 skips t1 (0b0010) and wakes t2 (0b0100) via shared key.
        assert_eq!(
            sys_futex_with_resolver(
                &mut futexes,
                &mut frame,
                &mut sched,
                t4,
                2,
                va2,
                FUTEX_WAKE_BITSET,
                1,
                0,
                0,
                0b0100,
                resolver,
            ),
            Ok(SyscallOutcome::Return(1))
        );
        assert_eq!(sched.task(t2).unwrap().regs.rax, 0);
        assert_eq!(futexes.total_waiters(), 3);

        // Negative nr_requeue returns EINVAL.
        assert_eq!(
            sys_futex_with_resolver(
                &mut futexes,
                &mut frame,
                &mut sched,
                t2,
                1,
                va1,
                FUTEX_REQUEUE,
                0,
                u64::from((-1i32) as u32),
                dst_va,
                0,
                resolver,
            ),
            Err(Errno::EINVAL)
        );

        // FUTEX_CMP_REQUEUE with wrong cmp value returns EAGAIN.
        assert_eq!(
            sys_futex_with_resolver(
                &mut futexes,
                &mut frame,
                &mut sched,
                t2,
                1,
                va1,
                FUTEX_CMP_REQUEUE,
                1,
                1,
                dst_va,
                999,
                resolver,
            ),
            Err(Errno::EAGAIN)
        );

        // FUTEX_CMP_REQUEUE wakes t1 and requeues t3 + t4 onto dst_va; returns 3.
        assert_eq!(
            sys_futex_with_resolver(
                &mut futexes,
                &mut frame,
                &mut sched,
                t2,
                1,
                va1,
                FUTEX_CMP_REQUEUE,
                1,
                4,
                dst_va,
                1,
                resolver,
            ),
            Ok(SyscallOutcome::Return(3))
        );
        assert_eq!(sched.task(t1).unwrap().regs.rax, 0);
        assert_eq!(futexes.waiter_count(FutexKey::shared(0x1000, 0x20)), 0);
        assert_eq!(futexes.waiter_count(FutexKey::shared(0x1000, 0x80)), 2);

        // Non-CMP FUTEX_REQUEUE with 0 wakes and 1 moved waiter returns woken + requeued = 1.
        assert_eq!(
            sys_futex_with_resolver(
                &mut futexes,
                &mut frame,
                &mut sched,
                t2,
                1,
                dst_va,
                FUTEX_REQUEUE,
                0,
                1,
                va1,
                0,
                resolver,
            ),
            Ok(SyscallOutcome::Return(1))
        );
        assert_eq!(futexes.waiter_count(FutexKey::shared(0x1000, 0x80)), 1);
        assert_eq!(futexes.waiter_count(FutexKey::shared(0x1000, 0x20)), 1);
        assert_eq!(sched.task(t3).unwrap().state, TaskState::Blocked);

        // Non-CMP FUTEX_REQUEUE wakes t3 from va1 and t4 from dst_va.
        assert_eq!(
            sys_futex_with_resolver(
                &mut futexes,
                &mut frame,
                &mut sched,
                t2,
                1,
                va1,
                FUTEX_REQUEUE,
                (-1i32) as u32, // negative nr_wake wakes 1
                0,
                dst_va,
                0,
                resolver,
            ),
            Ok(SyscallOutcome::Return(1))
        );
        assert_eq!(
            sys_futex_with_resolver(
                &mut futexes,
                &mut frame,
                &mut sched,
                t2,
                1,
                dst_va,
                FUTEX_REQUEUE,
                1,
                0,
                va1,
                0,
                resolver,
            ),
            Ok(SyscallOutcome::Return(1))
        );
        assert_eq!(sched.task(t3).unwrap().regs.rax, 0);
        assert_eq!(sched.task(t4).unwrap().regs.rax, 0);
        assert_eq!(futexes.total_waiters(), 0);
        assert_eq!(futexes.bucket_count(), 0);
    }

    #[test]
    fn set_tid_address_and_exit_wake() {
        let mut frame = MockFrame::default();
        map_rw(&mut frame, 1, BASE_VA, 0);
        let mut sched = Scheduler::default();
        let mut futexes = FutexTable::new();

        let t1 = spawn_task(&mut sched, 1, 1);
        let t2 = spawn_task(&mut sched, 2, 1);
        let tid_va = BASE_VA + 0x100;
        write_user_u32(frame.user_space_mut(), 1, tid_va, t1.get()).unwrap();

        let mut dying = sched.task(t1).unwrap().clone();
        assert_eq!(sys_set_tid_address(&mut dying, tid_va), u64::from(t1.get()));
        assert_eq!(dying.clear_child_tid, tid_va);

        // t2 waits with non-private FUTEX_WAIT on tid_va for t1 to exit.
        sys_futex(
            &mut futexes,
            &mut frame,
            &mut sched,
            t2,
            1,
            tid_va,
            FUTEX_WAIT,
            t1.get(),
            0,
            0,
            0,
        )
        .unwrap();

        let woken =
            release_clear_child_tid(&mut futexes, &mut frame, &mut sched, &mut dying).unwrap();
        assert_eq!(woken, 1);
        assert_eq!(dying.clear_child_tid, 0);
        assert_eq!(read_user_u32(frame.user_space(), 1, tid_va), Ok(0));
        assert_eq!(sched.task(t2).unwrap().regs.rax, 0);
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Runnable);
    }

    #[test]
    fn robust_list_get_set_exit_owner_died_and_cycle_guard() {
        let mut frame = MockFrame::default();
        map_rw(&mut frame, 1, BASE_VA, 0);
        let mut sched = Scheduler::default();
        let mut futexes = FutexTable::new();

        let t1 = spawn_thread(&mut sched, 1, 1, 1);
        let t2 = spawn_thread(&mut sched, 2, 1, 1); // same thread group
        let t3 = spawn_task(&mut sched, 3, 1); // different thread group

        let head_va = BASE_VA + 0x200;
        let node_va = BASE_VA + 0x240;
        let lock_va = BASE_VA + 0x248; // offset +8 from node
        let other_node_va = BASE_VA + 0x260;
        let other_lock_va = BASE_VA + 0x268;
        let out_head_va = BASE_VA + 0x300;
        let out_len_va = BASE_VA + 0x308;

        // Invalid length -> EINVAL.
        let mut task1 = sched.task(t1).unwrap().clone();
        assert_eq!(
            sys_set_robust_list(&mut task1, head_va, 16),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_set_robust_list(&mut task1, head_va, ROBUST_LIST_HEAD_SIZE),
            Ok(0)
        );

        // get_robust_list round-trip for same-TG peer; EPERM across TG; ESRCH for missing pid.
        let task2 = sched.task(t2).unwrap().clone();
        let task3 = sched.task(t3).unwrap().clone();
        assert_eq!(
            sys_get_robust_list(
                frame.user_space_mut(),
                &task2,
                Some(&task1),
                t1.get() as i32,
                out_head_va,
                out_len_va,
            ),
            Ok(0)
        );
        assert_eq!(
            read_user_u64(frame.user_space(), 1, out_head_va),
            Ok(head_va)
        );
        assert_eq!(
            read_user_u64(frame.user_space(), 1, out_len_va),
            Ok(ROBUST_LIST_HEAD_SIZE as u64)
        );
        assert_eq!(
            sys_get_robust_list(
                frame.user_space_mut(),
                &task3,
                Some(&task1),
                t1.get() as i32,
                out_head_va,
                out_len_va,
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            sys_get_robust_list(
                frame.user_space_mut(),
                &task2,
                None,
                999,
                out_head_va,
                out_len_va,
            ),
            Err(Errno::ESRCH)
        );
        write_user_u64(frame.user_space_mut(), 1, out_head_va, 0xAAAA).unwrap();
        assert_eq!(
            sys_get_robust_list(
                frame.user_space_mut(),
                &task2,
                Some(&task1),
                t1.get() as i32,
                out_head_va,
                0x5000_0000,
            ),
            Err(Errno::EFAULT)
        );
        // Faulting `len_ptr` leaves `out_head_va` unmodified.
        assert_eq!(
            read_user_u64(frame.user_space(), 1, out_head_va),
            Ok(0xAAAA)
        );

        // Build list: head -> node (held by t1 with FUTEX_WAITERS) -> other_node (held by t2) -> head.
        let head = RobustListHead {
            list: RobustList { next: node_va },
            futex_offset: 8,
            list_op_pending: 0,
        };
        frame
            .user_space_mut()
            .copy_to_user(1, head_va, &head.to_le_bytes())
            .unwrap();
        write_user_u64(frame.user_space_mut(), 1, node_va, other_node_va).unwrap();
        write_user_u32(frame.user_space_mut(), 1, lock_va, t1.get() | FUTEX_WAITERS).unwrap();
        write_user_u64(frame.user_space_mut(), 1, other_node_va, head_va).unwrap();
        write_user_u32(frame.user_space_mut(), 1, other_lock_va, t2.get()).unwrap();

        // t2 sleeps on t1's lock.
        futexes
            .wait(
                &mut frame,
                &mut sched,
                t2,
                1,
                lock_va,
                FutexKey::private(1, lock_va),
                t1.get() | FUTEX_WAITERS,
                FUTEX_BITSET_MATCH_ANY,
                None,
                false,
                false,
            )
            .unwrap();

        let report =
            walk_robust_list_on_exit(&mut futexes, frame.user_space_mut(), &mut sched, &mut task1);
        assert_eq!(
            report,
            RobustWalkReport {
                entries_visited: 2,
                marked_owner_died: 1,
                woken_waiters: 1,
                aborted: false,
            }
        );
        // Dead owner TID cleared, FUTEX_WAITERS preserved, and FUTEX_OWNER_DIED set; t2's lock untouched.
        assert_eq!(
            read_user_u32(frame.user_space(), 1, lock_va),
            Ok(FUTEX_OWNER_DIED | FUTEX_WAITERS)
        );
        assert_eq!(
            read_user_u32(frame.user_space(), 1, other_lock_va),
            Ok(t2.get())
        );
        assert_eq!(sched.task(t2).unwrap().regs.rax, 0);

        // Without FUTEX_WAITERS set, exit still sets FUTEX_OWNER_DIED (TID cleared) without waking.
        sys_set_robust_list(&mut task1, head_va, ROBUST_LIST_HEAD_SIZE).unwrap();
        write_user_u32(frame.user_space_mut(), 1, lock_va, t1.get()).unwrap();
        futexes
            .wait(
                &mut frame,
                &mut sched,
                t2,
                1,
                lock_va,
                FutexKey::private(1, lock_va),
                t1.get(),
                FUTEX_BITSET_MATCH_ANY,
                None,
                false,
                false,
            )
            .unwrap();
        let no_waiter_bit_report =
            walk_robust_list_on_exit(&mut futexes, frame.user_space_mut(), &mut sched, &mut task1);
        assert_eq!(no_waiter_bit_report.marked_owner_died, 1);
        assert_eq!(no_waiter_bit_report.woken_waiters, 0);
        assert_eq!(
            read_user_u32(frame.user_space(), 1, lock_va),
            Ok(FUTEX_OWNER_DIED)
        );
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Blocked);
        assert_eq!(
            futexes.wake(
                FutexKey::private(1, lock_va),
                1,
                FUTEX_BITSET_MATCH_ANY,
                &mut sched,
            ),
            Ok(1)
        );

        // Cycle protection: node_va points to itself -> terminates immediately with aborted=true.
        sys_set_robust_list(&mut task1, head_va, ROBUST_LIST_HEAD_SIZE).unwrap();
        write_user_u64(frame.user_space_mut(), 1, node_va, node_va).unwrap();
        let cycle_report =
            walk_robust_list_on_exit(&mut futexes, frame.user_space_mut(), &mut sched, &mut task1);
        assert!(cycle_report.aborted);
        assert_eq!(cycle_report.entries_visited, 1);

        // Corrupt user pointer -> aborted safely without panic.
        sys_set_robust_list(&mut task1, 0x5000_0000, ROBUST_LIST_HEAD_SIZE).unwrap();
        let bad_report =
            walk_robust_list_on_exit(&mut futexes, frame.user_space_mut(), &mut sched, &mut task1);
        assert!(bad_report.aborted);
        assert_eq!(bad_report.entries_visited, 0);
    }

    #[test]
    fn rseq_register_unregister_double_inherit_and_cs_abort() {
        let mut frame = MockFrame::default();
        map_rw(&mut frame, 1, BASE_VA, 0);
        let mut rseqs = RseqTable::new();
        let tid = TaskId::new(1).unwrap();
        let child_tid = TaskId::new(2).unwrap();
        let mut task = Task::new(tid, tid, 1, UserRegs::default()).unwrap();

        let rseq_va = BASE_VA + 0x400; // 32-byte aligned
        let cs_va = BASE_VA + 0x440; // 32-byte aligned
        let sig = 0x5305_3053u32;
        let start_ip = BASE_VA + 0x800;
        let post_commit_offset = 0x40u64;
        let abort_ip = BASE_VA + 0x904;

        // Invalid length and alignment rejected.
        assert_eq!(
            sys_rseq(
                &mut rseqs,
                frame.user_space_mut(),
                &task,
                rseq_va,
                16,
                0,
                sig
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_rseq(
                &mut rseqs,
                frame.user_space_mut(),
                &task,
                rseq_va + 8,
                RSEQ_ABI_SIZE,
                0,
                sig,
            ),
            Err(Errno::EINVAL)
        );

        // Successful registration zeroes cpu_id_start and cpu_id.
        write_user_u32(frame.user_space_mut(), 1, rseq_va, 77).unwrap();
        write_user_u32(frame.user_space_mut(), 1, rseq_va + 4, 88).unwrap();
        assert_eq!(
            sys_rseq(
                &mut rseqs,
                frame.user_space_mut(),
                &task,
                rseq_va,
                RSEQ_ABI_SIZE,
                0,
                sig,
            ),
            Ok(0)
        );
        assert_eq!(read_user_u32(frame.user_space(), 1, rseq_va), Ok(0));
        assert_eq!(read_user_u32(frame.user_space(), 1, rseq_va + 4), Ok(0));

        // Double-registration returns EBUSY (same addr/len/sig), EPERM (diff sig), EINVAL (diff addr).
        assert_eq!(
            sys_rseq(
                &mut rseqs,
                frame.user_space_mut(),
                &task,
                rseq_va,
                RSEQ_ABI_SIZE,
                0,
                sig,
            ),
            Err(Errno::EBUSY)
        );
        assert_eq!(
            sys_rseq(
                &mut rseqs,
                frame.user_space_mut(),
                &task,
                rseq_va,
                RSEQ_ABI_SIZE,
                0,
                sig + 1,
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            sys_rseq(
                &mut rseqs,
                frame.user_space_mut(),
                &task,
                rseq_va + 32,
                RSEQ_ABI_SIZE,
                0,
                sig,
            ),
            Err(Errno::EINVAL)
        );

        // `inherit` clones registration for forked child without CLONE_VM.
        assert_eq!(rseqs.inherit(tid, child_tid), rseqs.get(tid));
        assert_eq!(rseqs.remove_task(child_tid), rseqs.get(tid));

        // Reject nonzero `rseq_cs.flags` and `abort_ip` inside `[start_ip, end_ip)`.
        let bad_flags_cs = RseqCs {
            version: 0,
            flags: RSEQ_CS_FLAG_NO_RESTART_ON_PREEMPT,
            start_ip,
            post_commit_offset,
            abort_ip,
        };
        frame
            .user_space_mut()
            .copy_to_user(1, cs_va, &bad_flags_cs.to_le_bytes())
            .unwrap();
        write_user_u64(frame.user_space_mut(), 1, rseq_va + 8, cs_va).unwrap();
        assert_eq!(
            rseq_preempt_abort_if_in_cs(&rseqs, frame.user_space_mut(), &mut task),
            Err(Errno::EINVAL)
        );

        let self_loop_cs = RseqCs {
            version: 0,
            flags: 0,
            start_ip,
            post_commit_offset,
            abort_ip: start_ip + 8,
        };
        frame
            .user_space_mut()
            .copy_to_user(1, cs_va, &self_loop_cs.to_le_bytes())
            .unwrap();
        assert_eq!(
            rseq_preempt_abort_if_in_cs(&rseqs, frame.user_space_mut(), &mut task),
            Err(Errno::EINVAL)
        );

        // Install valid rseq_cs descriptor and signature at abort_ip - 4.
        let cs = RseqCs {
            version: 0,
            flags: 0,
            start_ip,
            post_commit_offset,
            abort_ip,
        };
        frame
            .user_space_mut()
            .copy_to_user(1, cs_va, &cs.to_le_bytes())
            .unwrap();
        write_user_u64(frame.user_space_mut(), 1, rseq_va + 8, cs_va).unwrap();
        write_user_u32(frame.user_space_mut(), 1, abort_ip - 4, sig ^ 0xFFFF).unwrap();

        // Outside CS -> Ok(false), RIP unchanged, and `rseq_cs` lazily cleared to 0!
        task.regs.rip = start_ip + post_commit_offset;
        assert_eq!(
            rseq_preempt_abort_if_in_cs(&rseqs, frame.user_space_mut(), &mut task),
            Ok(false)
        );
        assert_eq!(task.regs.rip, start_ip + post_commit_offset);
        assert_eq!(read_user_u64(frame.user_space(), 1, rseq_va + 8), Ok(0));

        // Re-arm descriptor; inside CS with wrong signature -> Err(EINVAL), RIP unchanged.
        write_user_u64(frame.user_space_mut(), 1, rseq_va + 8, cs_va).unwrap();
        task.regs.rip = start_ip + 0x10;
        assert_eq!(
            rseq_preempt_abort_if_in_cs(&rseqs, frame.user_space_mut(), &mut task),
            Err(Errno::EINVAL)
        );
        assert_eq!(task.regs.rip, start_ip + 0x10);
        assert_eq!(read_user_u64(frame.user_space(), 1, rseq_va + 8), Ok(cs_va));

        // Matching signature inside CS -> aborts RIP to abort_ip and clears rseq_cs to 0.
        write_user_u32(frame.user_space_mut(), 1, abort_ip - 4, sig).unwrap();
        assert_eq!(
            rseq_preempt_abort_if_in_cs(&rseqs, frame.user_space_mut(), &mut task),
            Ok(true)
        );
        assert_eq!(task.regs.rip, abort_ip);
        assert_eq!(read_user_u64(frame.user_space(), 1, rseq_va + 8), Ok(0));

        // Unregister rejects mismatched signature with EPERM, then succeeds on exact match.
        assert_eq!(
            sys_rseq(
                &mut rseqs,
                frame.user_space_mut(),
                &task,
                rseq_va,
                RSEQ_ABI_SIZE,
                RSEQ_FLAG_UNREGISTER,
                sig + 1,
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            sys_rseq(
                &mut rseqs,
                frame.user_space_mut(),
                &task,
                rseq_va,
                RSEQ_ABI_SIZE,
                RSEQ_FLAG_UNREGISTER,
                sig,
            ),
            Ok(0)
        );
        assert!(rseqs.is_empty());
    }

    #[test]
    fn arch_prctl_fs_gs_round_trip_and_non_canonical_rejection() {
        let mut frame = MockFrame::default();
        map_rw(&mut frame, 1, BASE_VA, 0);
        let tid = TaskId::new(1).unwrap();
        let mut task = Task::new(tid, tid, 1, UserRegs::default()).unwrap();

        let out_va = BASE_VA + 0x500;
        let fs_val = 0x7fff_0010_2030u64;
        let gs_val = 0x7fff_0040_5060u64;

        assert_eq!(
            sys_arch_prctl(frame.user_space_mut(), &mut task, ARCH_SET_FS, fs_val),
            Ok(0)
        );
        assert_eq!(
            sys_arch_prctl(frame.user_space_mut(), &mut task, ARCH_SET_GS, gs_val),
            Ok(0)
        );
        assert_eq!(task.regs.fs_base, fs_val);
        assert_eq!(task.regs.gs_base, gs_val);

        assert_eq!(
            sys_arch_prctl(frame.user_space_mut(), &mut task, ARCH_GET_FS, out_va),
            Ok(0)
        );
        assert_eq!(read_user_u64(frame.user_space(), 1, out_va), Ok(fs_val));
        assert_eq!(
            sys_arch_prctl(frame.user_space_mut(), &mut task, ARCH_GET_GS, out_va),
            Ok(0)
        );
        assert_eq!(read_user_u64(frame.user_space(), 1, out_va), Ok(gs_val));

        // Non-canonical and kernel-range addresses rejected with EPERM.
        for bad in [USER_VA_LIMIT, 0x0001_0000_0000_0000, 0xffff_8000_0000_0000] {
            assert_eq!(
                sys_arch_prctl(frame.user_space_mut(), &mut task, ARCH_SET_FS, bad),
                Err(Errno::EPERM)
            );
            assert_eq!(
                sys_arch_prctl(frame.user_space_mut(), &mut task, ARCH_SET_GS, bad),
                Err(Errno::EPERM)
            );
        }
        assert_eq!(task.regs.fs_base, fs_val);
        assert_eq!(task.regs.gs_base, gs_val);

        // Unmapped GET destination -> EFAULT; unknown subfunction -> EINVAL.
        assert_eq!(
            sys_arch_prctl(frame.user_space_mut(), &mut task, ARCH_GET_FS, 0x5000_0000),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            sys_arch_prctl(frame.user_space_mut(), &mut task, 0x9999, 0),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn robust_list_limit_pending_zero_word_negative_offset_and_cleared_tids() {
        let mut frame = MockFrame::default();
        for p in 0..6u64 {
            map_rw(&mut frame, 1, BASE_VA + p * PAGE_SIZE, p * PAGE_SIZE);
        }
        let mut sched = Scheduler::default();
        let mut futexes = FutexTable::new();
        let t1 = spawn_task(&mut sched, 1, 1);
        let t2 = spawn_task(&mut sched, 2, 1);

        // `list_op_pending` with negative `futex_offset` (-8) held by t1.
        let head_va = BASE_VA + 0x100;
        let pend_node_va = BASE_VA + 0x140;
        let pend_lock_va = pend_node_va - 8;
        let head = RobustListHead {
            list: RobustList { next: head_va },
            futex_offset: -8,
            list_op_pending: pend_node_va,
        };
        frame
            .user_space_mut()
            .copy_to_user(1, head_va, &head.to_le_bytes())
            .unwrap();
        write_user_u32(frame.user_space_mut(), 1, pend_lock_va, t1.get()).unwrap();
        let mut task1 = sched.task(t1).unwrap().clone();
        sys_set_robust_list(&mut task1, head_va, ROBUST_LIST_HEAD_SIZE).unwrap();
        let pend_report =
            walk_robust_list_on_exit(&mut futexes, frame.user_space_mut(), &mut sched, &mut task1);
        assert_eq!(pend_report.marked_owner_died, 1);
        assert!(!pend_report.aborted);
        assert_eq!(
            read_user_u32(frame.user_space(), 1, pend_lock_va),
            Ok(FUTEX_OWNER_DIED)
        );

        // `list_op_pending` race where dying task already stored 0 before exiting wakes 1 waiter.
        write_user_u32(frame.user_space_mut(), 1, pend_lock_va, 0).unwrap();
        futexes
            .wait(
                &mut frame,
                &mut sched,
                t2,
                1,
                pend_lock_va,
                FutexKey::private(1, pend_lock_va),
                0,
                FUTEX_BITSET_MATCH_ANY,
                None,
                false,
                false,
            )
            .unwrap();
        sys_set_robust_list(&mut task1, head_va, ROBUST_LIST_HEAD_SIZE).unwrap();
        let race_report =
            walk_robust_list_on_exit(&mut futexes, frame.user_space_mut(), &mut sched, &mut task1);
        assert_eq!(race_report.marked_owner_died, 0);
        assert_eq!(race_report.woken_waiters, 1);
        assert!(!race_report.aborted);
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Runnable);

        // Chain longer than ROBUST_LIST_LIMIT (2048) stops cleanly with `aborted = true`.
        let list_base = BASE_VA + PAGE_SIZE;
        let long_head = RobustListHead {
            list: RobustList { next: list_base },
            futex_offset: 8,
            list_op_pending: 0,
        };
        frame
            .user_space_mut()
            .copy_to_user(1, head_va, &long_head.to_le_bytes())
            .unwrap();
        for i in 0..=ROBUST_LIST_LIMIT {
            let cur = list_base + (i as u64) * 8;
            let next = if i == ROBUST_LIST_LIMIT {
                head_va
            } else {
                cur + 8
            };
            write_user_u64(frame.user_space_mut(), 1, cur, next).unwrap();
        }
        sys_set_robust_list(&mut task1, head_va, ROBUST_LIST_HEAD_SIZE).unwrap();
        let lim_report =
            walk_robust_list_on_exit(&mut futexes, frame.user_space_mut(), &mut sched, &mut task1);
        assert!(lim_report.aborted);
        assert_eq!(lim_report.entries_visited, ROBUST_LIST_LIMIT);

        // `wake_cleared_child_tids` wakes waiters registered for LX09 exit notifications.
        let ctid_va = BASE_VA + 0x200;
        write_user_u32(frame.user_space_mut(), 1, ctid_va, 0).unwrap();
        futexes
            .wait(
                &mut frame,
                &mut sched,
                t2,
                1,
                ctid_va,
                FutexKey::private(1, ctid_va),
                0,
                FUTEX_BITSET_MATCH_ANY,
                None,
                false,
                false,
            )
            .unwrap();
        assert_eq!(
            wake_cleared_child_tids(&mut futexes, &[(1, ctid_va)], &mut sched),
            1
        );
        assert_eq!(sched.task(t2).unwrap().regs.rax, 0);

        // Unregistered rseq task is a clean Ok(false) no-op.
        let rseqs = RseqTable::new();
        assert_eq!(
            rseq_preempt_abort_if_in_cs(&rseqs, frame.user_space_mut(), &mut task1),
            Ok(false)
        );
    }

    #[test]
    fn cow_safe_kernel_writes_break_cow_and_demand_zero_pages() {
        let mut frame = MockFrame::default();
        let (ram_base, ram_len) = frame.user_space().untyped_ram_range();
        let mut alloc = FrameAllocator::new(ram_base, ram_len).unwrap();
        let mut parent_vmas = VmMapSet::new();
        let mut child_vmas = VmMapSet::new();
        let rw = ProtFlags::READ.union(ProtFlags::WRITE);
        let flags = MmapFlags::PRIVATE.union(MmapFlags::ANONYMOUS);

        // Allocate a demand-zero page and fault it into ASID 1, then CoW-share into ASID 2.
        parent_vmas
            .mmap_demand_zero(
                frame.user_space_mut(),
                &mut alloc,
                1,
                BASE_VA,
                PAGE_SIZE,
                rw,
                flags,
            )
            .unwrap();
        let mut p_task = Task::new(
            TaskId::new(1).unwrap(),
            TaskId::new(1).unwrap(),
            1,
            UserRegs::default(),
        )
        .unwrap();
        // ARCH_GET_FS resolves the untouched demand-zero page cleanly.
        p_task.regs.fs_base = 0x7fff_1234_5678;
        let out_va = BASE_VA + 0x10;
        assert_eq!(
            sys_arch_prctl_with_cow(
                frame.user_space_mut(),
                &mut alloc,
                &mut parent_vmas,
                &mut p_task,
                ARCH_GET_FS,
                out_va,
            ),
            Ok(0)
        );
        assert_eq!(
            read_user_u64(frame.user_space(), 1, out_va),
            Ok(0x7fff_1234_5678)
        );

        // Now CoW-share ASID 1 -> ASID 2 and write rseq + robust list + clear_child_tid on CoW page.
        parent_vmas
            .share_cow_into(frame.user_space_mut(), &mut alloc, 1, 2, &mut child_vmas)
            .unwrap();
        let mut rseqs = RseqTable::new();
        let rseq_va = BASE_VA + 0x40;
        assert_eq!(
            sys_rseq_with_cow(
                &mut rseqs,
                frame.user_space_mut(),
                &mut alloc,
                &mut child_vmas,
                &Task::new(
                    TaskId::new(2).unwrap(),
                    TaskId::new(2).unwrap(),
                    2,
                    UserRegs::default(),
                )
                .unwrap(),
                rseq_va,
                RSEQ_ABI_SIZE,
                0,
                0xABCD,
            ),
            Ok(0)
        );
        assert_eq!(read_user_u32(frame.user_space(), 2, rseq_va), Ok(0));

        let mut sched = Scheduler::default();
        let mut futexes = FutexTable::new();
        let mut c_task = Task::new(
            TaskId::new(2).unwrap(),
            TaskId::new(2).unwrap(),
            2,
            UserRegs::default(),
        )
        .unwrap();
        sys_set_tid_address(&mut c_task, BASE_VA + 0x100);
        assert_eq!(
            release_clear_child_tid_with_cow(
                &mut futexes,
                frame.user_space_mut(),
                &mut alloc,
                &mut child_vmas,
                &mut sched,
                &mut c_task,
                |_, _| None,
            ),
            Ok(0)
        );
        assert_eq!(read_user_u32(frame.user_space(), 2, BASE_VA + 0x100), Ok(0));
    }
}
