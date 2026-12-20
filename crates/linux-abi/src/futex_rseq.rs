//! Synchronization and thread-runtime ABI primitives: `futex`, `set_tid_address`,
//! robust futex lists, `rseq`, and `arch_prctl` (design §4.2, §5).
//!
//! Strictly `#![no_std]` (with `alloc`) and `#![forbid(unsafe_code)]`, using bounded wait queues
//! and sequential `&self`/`&mut self` ownership over [`VerifiedFrame`] and [`Scheduler`].

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::mem::{offset_of, size_of};

use frame_api::{VerifiedFrame, VmSpaceOps};
use hv_abi::USER_VA_LIMIT;

use crate::errno::Errno;
use crate::process::ProcessTable;
use crate::scheduler::{Scheduler, TimeSpec, CLOCK_MONOTONIC, CLOCK_REALTIME};
use crate::syscall::SyscallOutcome;
use crate::task::{Task, TaskId, TaskState};
use crate::user_copy::validate_user_range;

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

/// Default hard cap on total concurrent waiters held by [`FutexTable`].
pub const DEFAULT_MAX_FUTEX_WAITERS: usize = 1024;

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

/// `rseq_cs` flag disabling restart on preemption (defined for ABI completeness).
pub const RSEQ_CS_FLAG_NO_RESTART_ON_PREEMPT: u32 = 1 << 0;
/// `rseq_cs` flag disabling restart on signal delivery (defined for ABI completeness).
pub const RSEQ_CS_FLAG_NO_RESTART_ON_SIGNAL: u32 = 1 << 1;
/// `rseq_cs` flag disabling restart on CPU migration (defined for ABI completeness).
pub const RSEQ_CS_FLAG_NO_RESTART_ON_MIGRATE: u32 = 1 << 2;

/// `arch_prctl` subfunction: set `GS` segment base.
pub const ARCH_SET_GS: u32 = 0x1001;
/// `arch_prctl` subfunction: set `FS` segment base.
pub const ARCH_SET_FS: u32 = 0x1002;
/// `arch_prctl` subfunction: write `FS` segment base to user pointer.
pub const ARCH_GET_FS: u32 = 0x1003;
/// `arch_prctl` subfunction: write `GS` segment base to user pointer.
pub const ARCH_GET_GS: u32 = 0x1004;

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
    /// CPU ID updated on entry for fast-path sequence starts (`0` on single-vCPU agent).
    pub cpu_id_start: u32,
    /// Current CPU ID (`0` on single-vCPU agent).
    pub cpu_id: u32,
    /// User pointer to the active `struct rseq_cs`, or `0` if outside a critical section.
    pub rseq_cs: u64,
    /// Flags controlling restart behavior.
    pub flags: u32,
    /// Current NUMA node ID (`0` on single-vCPU agent).
    pub node_id: u32,
    /// Current mm concurrency ID (`0` on single-vCPU agent).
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
    /// Critical section flags.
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

    /// Resolves a futex key from `(asid, uaddr, private)` using an optional shared backing lookup.
    pub fn from_user(
        asid: u16,
        uaddr: u64,
        private: bool,
        shared_backing: Option<(u64, u64)>,
    ) -> Self {
        if private {
            Self::Private { asid, uaddr }
        } else if let Some((backing_id, offset)) = shared_backing {
            Self::Shared { backing_id, offset }
        } else {
            Self::Shared {
                backing_id: 0,
                offset: uaddr,
            }
        }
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
    /// Monotonic deadline used to arm/expire against [`Scheduler`], if timed.
    pub deadline_ns: Option<u64>,
    /// Original deadline in `clock_id` domain, if timed.
    pub abs_deadline_ns: Option<u64>,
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

/// Bounded, FIFO-ordered futex wait table (`#![no_std]`, sequential `&mut self`).
#[derive(Clone, Debug)]
pub struct FutexTable {
    max_waiters: usize,
    total_waiters: usize,
    queues: BTreeMap<FutexKey, VecDeque<FutexWaiter>>,
    wait_results: BTreeMap<TaskId, Result<u64, Errno>>,
}

impl Default for FutexTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FutexTable {
    /// Creates a [`FutexTable`] bounded by [`DEFAULT_MAX_FUTEX_WAITERS`].
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_FUTEX_WAITERS)
    }

    /// Creates a [`FutexTable`] enforcing a hard cap of `max_waiters` concurrent waiters.
    pub fn with_capacity(max_waiters: usize) -> Self {
        Self {
            max_waiters,
            total_waiters: 0,
            queues: BTreeMap::new(),
            wait_results: BTreeMap::new(),
        }
    }

    /// Returns the configured maximum number of concurrent waiters.
    pub const fn max_waiters(&self) -> usize {
        self.max_waiters
    }

    /// Returns the total number of waiters parked across all keys.
    pub const fn total_waiters(&self) -> usize {
        self.total_waiters
    }

    /// Returns the number of waiters parked on `key`.
    pub fn waiter_count(&self, key: FutexKey) -> usize {
        self.queues.get(&key).map_or(0, VecDeque::len)
    }

    /// Returns the number of active futex buckets.
    pub fn bucket_count(&self) -> usize {
        self.queues.len()
    }

    /// Takes the completion result (`Ok(0)` on wake, `Err(ETIMEDOUT)` on timeout) for `tid`.
    pub fn take_wait_result(&mut self, tid: TaskId) -> Option<Result<u64, Errno>> {
        self.wait_results.remove(&tid)
    }

    /// Removes `tid` from whichever futex bucket it currently occupies.
    pub fn cancel_waiter(&mut self, tid: TaskId) -> bool {
        let mut removed = false;
        let mut empty_key = None;
        for (key, queue) in &mut self.queues {
            if let Some(pos) = queue.iter().position(|w| w.tid == tid) {
                queue.remove(pos);
                self.total_waiters = self.total_waiters.saturating_sub(1);
                removed = true;
                if queue.is_empty() {
                    empty_key = Some(*key);
                }
                break;
            }
        }
        if let Some(key) = empty_key {
            self.queues.remove(&key);
        }
        removed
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

        // Atomic compare on single-vCPU agent (events masked during syscall execution).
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

        // Ensure a re-waiting task never occupies two slots or double-counts capacity.
        let _ = self.cancel_waiter(tid);
        if self.total_waiters >= self.max_waiters {
            return Err(Errno::ENOMEM);
        }

        // Transition task state in the scheduler before publishing in the wait queue so errors
        // never leave a dangling waiter.
        if let Some(dur) = sleep_dur_ns {
            sched.nanosleep(frame, tid, TimeSpec::from_ns(dur))?;
        } else if sched.current_id() == Some(tid) {
            sched.block_current();
        } else {
            let Some(task) = sched.task_mut(tid) else {
                return Err(Errno::ESRCH);
            };
            if task.is_terminal() {
                return Err(Errno::EINVAL);
            }
            task.state = TaskState::Blocked;
        }

        self.wait_results.remove(&tid);
        self.queues.entry(key).or_default().push_back(FutexWaiter {
            tid,
            bitset,
            clock_id,
            deadline_ns,
            abs_deadline_ns,
        });
        self.total_waiters += 1;

        Ok(FutexWaitOutcome::Blocked { deadline_ns })
    }

    /// Wakes up to `max_wake` waiters on `key` in FIFO order whose bitset intersects `bitset`.
    ///
    /// Stale/terminal waiters encountered during waking are discarded without counting toward
    /// `max_wake`.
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
        let Some(queue) = self.queues.get_mut(&key) else {
            return Ok(0);
        };

        let mut woken = 0usize;
        let mut idx = 0usize;
        while idx < queue.len() && woken < max_wake {
            if (queue[idx].bitset & bitset) != 0 {
                let waiter = queue.remove(idx).expect("checked index");
                self.total_waiters = self.total_waiters.saturating_sub(1);
                if sched.enqueue(waiter.tid).is_ok() {
                    self.wait_results.insert(waiter.tid, Ok(0));
                    woken += 1;
                }
            } else {
                idx += 1;
            }
        }
        if queue.is_empty() {
            self.queues.remove(&key);
        }
        Ok(woken)
    }

    /// Implements `FUTEX_REQUEUE` (`cmp_val = None`) and `FUTEX_CMP_REQUEUE` (`cmp_val = Some(v)`).
    ///
    /// Wakes up to `max_wake` waiters from `src_key` in FIFO order and moves up to `max_requeue`
    /// remaining waiters to the back of `dst_key` (preserving FIFO order). Returns `(woken, requeued)`.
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
        if let Some(src_queue) = self.queues.get_mut(&src_key) {
            let count = max_requeue.min(src_queue.len());
            moved.reserve(count);
            for _ in 0..count {
                if let Some(waiter) = src_queue.pop_front() {
                    moved.push(waiter);
                }
            }
            if src_queue.is_empty() {
                self.queues.remove(&src_key);
            }
        }

        let requeued = moved.len();
        if requeued > 0 {
            self.queues.entry(dst_key).or_default().extend(moved);
        }
        Ok((woken, requeued))
    }

    /// Expires all parked waiters whose monotonic `deadline_ns <= now_ns`, re-enqueueing them in
    /// `sched` and recording `Err(Errno::ETIMEDOUT)` in `wait_results`.
    pub fn expire_timeouts(&mut self, now_ns: u64, sched: &mut Scheduler) -> Vec<TaskId> {
        let mut timed_out = Vec::new();
        let mut empty_keys = Vec::new();

        for (key, queue) in &mut self.queues {
            let mut idx = 0usize;
            while idx < queue.len() {
                let expired = queue[idx].deadline_ns.is_some_and(|dl| dl <= now_ns);
                if expired {
                    let waiter = queue.remove(idx).expect("checked index");
                    self.total_waiters = self.total_waiters.saturating_sub(1);
                    if sched.enqueue(waiter.tid).is_ok() {
                        self.wait_results.insert(waiter.tid, Err(Errno::ETIMEDOUT));
                        timed_out.push(waiter.tid);
                    }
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
        timed_out
    }
}

/// Dispatches Linux `SYS_FUTEX` (202) using process-private keys for `FUTEX_PRIVATE_FLAG` and
/// fallback address-keyed shared keys for non-private futexes.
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

/// Dispatches Linux `SYS_FUTEX` (202) with a caller-supplied shared backing key resolver
/// returning `Some((backing_id, offset))` for non-private futexes.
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
    let cmd = op & FUTEX_CMD_MASK;
    let private = (op & FUTEX_PRIVATE_FLAG) != 0;
    let use_realtime = (op & FUTEX_CLOCK_REALTIME) != 0;

    let key_for = |addr: u64| {
        let shared = if private {
            None
        } else {
            resolve_shared(asid, addr)
        };
        FutexKey::from_user(asid, addr, private, shared)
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
            // Caller resumes with `futexes.take_wait_result(tid)` once woken or timed out.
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
            let max_wake = (val as i32).max(0) as usize;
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
            let max_wake = (val as i32).max(0) as usize;
            let max_requeue = ((timeout_or_val2 as u32) as i32).max(0) as usize;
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
pub fn sys_set_tid_address(task: &mut Task, tidptr: u64) -> u64 {
    task.clear_child_tid = tidptr;
    u64::from(task.tid.get())
}

/// Exit helper: zeros `*task.clear_child_tid` (if non-zero) and performs `FUTEX_WAKE(1)`.
pub fn release_clear_child_tid<F: VerifiedFrame>(
    futexes: &mut FutexTable,
    frame: &mut F,
    sched: &mut Scheduler,
    task: &mut Task,
) -> Result<usize, Errno> {
    let addr = task.clear_child_tid;
    if addr == 0 {
        return Ok(0);
    }
    task.clear_child_tid = 0;
    validate_futex_addr(addr)?;
    let asid = task.asid();
    write_user_u32(frame.user_space_mut(), asid, addr, 0)?;
    futexes.wake(
        FutexKey::private(asid, addr),
        1,
        FUTEX_BITSET_MATCH_ANY,
        sched,
    )
}

/// Wakes one waiter for each `(asid, uaddr)` returned in `LX09`'s
/// [`crate::process::ExitOutcome::cleared_child_tids`].
pub fn wake_cleared_child_tids(
    futexes: &mut FutexTable,
    cleared_child_tids: &[(u16, u64)],
    sched: &mut Scheduler,
) -> usize {
    let mut total = 0usize;
    for &(asid, uaddr) in cleared_child_tids {
        if let Ok(n) = futexes.wake(
            FutexKey::private(asid, uaddr),
            1,
            FUTEX_BITSET_MATCH_ANY,
            sched,
        ) {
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

/// Implements Linux `SYS_GET_ROBUST_LIST` (274) for self (`pid == 0` or `pid == caller.tid`) or
/// an explicitly resolved `target_task`.
pub fn sys_get_robust_list<V: VmSpaceOps>(
    vm: &mut V,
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
        target_task.ok_or(Errno::ESRCH)?
    };
    let head = target.robust_list_head;
    let len = ROBUST_LIST_HEAD_SIZE as u64;
    write_user_u64(vm, caller.asid(), head_ptr, head)?;
    write_user_u64(vm, caller.asid(), len_ptr, len)?;
    Ok(0)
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
    /// Number of waiting threads woken across dead-owned futexes.
    pub woken_waiters: usize,
    /// `true` if traversal stopped early due to a cycle, limit exhaustion, or bad user pointer.
    pub aborted: bool,
}

fn read_robust_list_head<V: VmSpaceOps>(
    vm: &V,
    asid: u16,
    head_addr: u64,
) -> Result<RobustListHead, Errno> {
    if (head_addr & 7) != 0 {
        return Err(Errno::EINVAL);
    }
    validate_user_range(head_addr, ROBUST_LIST_HEAD_SIZE)?;
    let mut buf = [0u8; ROBUST_LIST_HEAD_SIZE];
    vm.copy_from_user(asid, head_addr, &mut buf)
        .map_err(Errno::from)?;
    Ok(RobustListHead::from_le_bytes(buf))
}

#[allow(clippy::too_many_arguments)]
fn handle_robust_futex_death<V, R>(
    futexes: &mut FutexTable,
    vm: &mut V,
    sched: &mut Scheduler,
    asid: u16,
    owner_tid: u32,
    entry_addr: u64,
    futex_offset: i64,
    resolve_shared: &R,
    report: &mut RobustWalkReport,
) -> bool
where
    V: VmSpaceOps,
    R: Fn(u16, u64) -> Option<(u64, u64)>,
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
    let Ok(cur) = read_user_u32(vm, asid, futex_addr) else {
        return false;
    };
    if (cur & FUTEX_TID_MASK) == owner_tid {
        // Atomically clear the dead owner TID, preserve FUTEX_WAITERS, and mark FUTEX_OWNER_DIED.
        let had_waiters = (cur & FUTEX_WAITERS) != 0;
        let new_val = (cur & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
        if write_user_u32(vm, asid, futex_addr, new_val).is_err() {
            return false;
        }
        report.marked_owner_died += 1;
        if had_waiters {
            let mut woken = futexes
                .wake(
                    FutexKey::private(asid, futex_addr),
                    1,
                    FUTEX_BITSET_MATCH_ANY,
                    sched,
                )
                .unwrap_or(0);
            if woken == 0 {
                if let Some((backing_id, offset)) = resolve_shared(asid, futex_addr) {
                    woken = futexes
                        .wake(
                            FutexKey::shared(backing_id, offset),
                            1,
                            FUTEX_BITSET_MATCH_ANY,
                            sched,
                        )
                        .unwrap_or(0);
                }
            }
            report.woken_waiters += woken;
        }
    }
    true
}

/// Walks a dying task's registered robust futex list using private futex keys.
///
/// Bounded by [`ROBUST_LIST_LIMIT`] (`2048`), detects cycles, never panics on corrupt user
/// pointers, transitions held locks to `(cur & FUTEX_WAITERS) | FUTEX_OWNER_DIED`, and wakes
/// 1 waiter when the prior [`FUTEX_WAITERS`] bit was set.
pub fn walk_robust_list_on_exit<V: VmSpaceOps>(
    futexes: &mut FutexTable,
    vm: &mut V,
    sched: &mut Scheduler,
    task: &mut Task,
) -> RobustWalkReport {
    walk_robust_list_on_exit_with_resolver(futexes, vm, sched, task, |_, _| None)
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
    let mut report = RobustWalkReport::default();
    let head_addr = task.robust_list_head;
    if head_addr == 0 {
        return report;
    }
    task.robust_list_head = 0;

    let asid = task.asid();
    let owner_tid = task.tid.get() & FUTEX_TID_MASK;

    let Ok(head) = read_robust_list_head(vm, asid, head_addr) else {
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
        let Ok(next) = read_user_u64(vm, asid, clean_entry) else {
            report.aborted = true;
            break;
        };
        report.entries_visited += 1;

        if clean_entry != pending_clean
            && !handle_robust_futex_death(
                futexes,
                vm,
                sched,
                asid,
                owner_tid,
                clean_entry,
                head.futex_offset,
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
                vm,
                sched,
                asid,
                owner_tid,
                pending_clean,
                head.futex_offset,
                &resolve_shared,
                &mut report,
            ))
    {
        report.aborted = true;
    }

    report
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

    /// Removes any registration belonging to `tid` (e.g., on task exit).
    pub fn remove_task(&mut self, tid: TaskId) -> Option<RseqRegistration> {
        self.entries.remove(&tid)
    }
}

/// Implements Linux `SYS_RSEQ` (334): register or unregister (`RSEQ_FLAG_UNREGISTER`) a task's
/// `struct rseq` area.
///
/// Validates `rseq_len == 32`, 32-byte alignment (`EINVAL`), user bounds (`EFAULT`), rejects
/// double-registration (`EBUSY`), and writes `cpu_id_start = 0` / `cpu_id = 0` for the
/// single-vCPU agent.
pub fn sys_rseq<V: VmSpaceOps>(
    rseqs: &mut RseqTable,
    vm: &mut V,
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
        if existing.rseq_addr != rseq_addr || existing.rseq_len != rseq_len || existing.sig != sig {
            return Err(Errno::EINVAL);
        }
        rseqs.entries.remove(&task.tid);
        return Ok(0);
    }
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    if rseqs.entries.contains_key(&task.tid) {
        return Err(Errno::EBUSY);
    }
    if rseq_len != RSEQ_ABI_SIZE {
        return Err(Errno::EINVAL);
    }
    if rseq_addr == 0 || (rseq_addr & (RSEQ_ABI_ALIGN - 1)) != 0 {
        return Err(Errno::EINVAL);
    }
    validate_user_range(rseq_addr, RSEQ_ABI_SIZE as usize)?;

    // Single-vCPU agent always reports CPU 0 in both `cpu_id_start` and `cpu_id`.
    write_user_u32(vm, task.asid(), rseq_addr, 0)?;
    write_user_u32(vm, task.asid(), rseq_addr + 4, 0)?;

    rseqs.entries.insert(
        task.tid,
        RseqRegistration {
            rseq_addr,
            rseq_len,
            sig,
        },
    );
    Ok(0)
}

/// Checks `task`'s active `rseq_cs` on preemption and aborts `RIP` to `abort_ip` iff
/// `start_ip <= rip < start_ip + post_commit_offset` and the signature at `abort_ip - 4` matches.
///
/// Clears `struct rseq.rseq_cs` to `0` on abort. Returns `Ok(true)` if aborted, `Ok(false)` if not
/// registered, `rseq_cs == 0`, or `rip` is outside the critical section.
pub fn rseq_preempt_abort_if_in_cs<V: VmSpaceOps>(
    rseqs: &RseqTable,
    vm: &mut V,
    task: &mut Task,
) -> Result<bool, Errno> {
    let Some(reg) = rseqs.get(task.tid) else {
        return Ok(false);
    };
    let asid = task.asid();
    let cs_field_addr = reg.rseq_addr + offset_of!(RseqAbi, rseq_cs) as u64;
    let rseq_cs_ptr = read_user_u64(vm, asid, cs_field_addr)?;
    if rseq_cs_ptr == 0 {
        return Ok(false);
    }
    if (rseq_cs_ptr & (RSEQ_ABI_ALIGN - 1)) != 0 {
        return Err(Errno::EFAULT);
    }
    validate_user_range(rseq_cs_ptr, size_of::<RseqCs>())?;
    let mut cs_buf = [0u8; size_of::<RseqCs>()];
    vm.copy_from_user(asid, rseq_cs_ptr, &mut cs_buf)
        .map_err(Errno::from)?;
    let cs = RseqCs::from_le_bytes(cs_buf);
    if cs.version != 0 {
        return Err(Errno::EINVAL);
    }

    let end_ip = cs
        .start_ip
        .checked_add(cs.post_commit_offset)
        .ok_or(Errno::EFAULT)?;
    let rip = task.regs.rip;
    if rip < cs.start_ip || rip >= end_ip {
        return Ok(false);
    }

    let sig_addr = cs.abort_ip.checked_sub(4).ok_or(Errno::EFAULT)?;
    if cs.abort_ip >= USER_VA_LIMIT {
        return Err(Errno::EFAULT);
    }
    let found_sig = read_user_u32(vm, asid, sig_addr)?;
    if found_sig != reg.sig {
        return Err(Errno::EINVAL);
    }

    write_user_u64(vm, asid, cs_field_addr, 0)?;
    task.regs.rip = cs.abort_ip;
    Ok(true)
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
            write_user_u64(vm, task.asid(), addr, task.regs.fs_base)?;
            Ok(0)
        }
        ARCH_GET_GS => {
            write_user_u64(vm, task.asid(), addr, task.regs.gs_base)?;
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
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

        // Wake 1 -> wakes t1 first (FIFO), leaving t2 blocked.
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
        assert_eq!(futexes.take_wait_result(t1), Some(Ok(0)));
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Runnable);
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Blocked);

        // Relative timeout on t3 via FUTEX_WAIT -> expires with ETIMEDOUT.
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
        assert_eq!(futexes.take_wait_result(t3), Some(Err(Errno::ETIMEDOUT)));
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
    fn futex_bitset_shared_key_bounded_cap_and_requeue() {
        let mut frame = MockFrame::default();
        map_rw(&mut frame, 1, BASE_VA, 0);
        map_rw(&mut frame, 2, BASE_VA + 0x1000, 0); // same backing GPA page!
        let mut sched = Scheduler::default();
        let mut futexes = FutexTable::with_capacity(3);

        let t1 = spawn_task(&mut sched, 1, 1);
        let t2 = spawn_task(&mut sched, 2, 2);
        let t3 = spawn_task(&mut sched, 3, 1);
        let t4 = spawn_task(&mut sched, 4, 1);

        let va1 = BASE_VA + 0x20;
        let va2 = BASE_VA + 0x1020;
        let dst_va = BASE_VA + 0x80;
        write_user_u32(frame.user_space_mut(), 1, va1, 1).unwrap();
        write_user_u32(frame.user_space_mut(), 1, dst_va, 0).unwrap();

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
                || (asid == 2 && (addr & !(PAGE_SIZE - 1)) == BASE_VA + 0x1000)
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

        // Bounded waiter cap rejects the 4th concurrent waiter.
        assert_eq!(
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
            ),
            Err(Errno::ENOMEM)
        );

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
        assert_eq!(futexes.take_wait_result(t2), Some(Ok(0)));
        assert_eq!(futexes.total_waiters(), 2);

        // FUTEX_CMP_REQUEUE with wrong cmp value returns EAGAIN.
        assert_eq!(
            sys_futex_with_resolver(
                &mut futexes,
                &mut frame,
                &mut sched,
                t4,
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

        // FUTEX_CMP_REQUEUE wakes t1 and requeues t3 onto dst_va; returns woken + requeued = 2.
        assert_eq!(
            sys_futex_with_resolver(
                &mut futexes,
                &mut frame,
                &mut sched,
                t4,
                1,
                va1,
                FUTEX_CMP_REQUEUE,
                1,
                4,
                dst_va,
                1,
                resolver,
            ),
            Ok(SyscallOutcome::Return(2))
        );
        assert_eq!(futexes.take_wait_result(t1), Some(Ok(0)));
        assert_eq!(futexes.waiter_count(FutexKey::shared(0x1000, 0x20)), 0);
        assert_eq!(futexes.waiter_count(FutexKey::shared(0x1000, 0x80)), 1);

        // Non-CMP FUTEX_REQUEUE with 0 wakes and 1 moved waiter returns woken + requeued = 1.
        assert_eq!(
            sys_futex_with_resolver(
                &mut futexes,
                &mut frame,
                &mut sched,
                t4,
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
        assert_eq!(futexes.waiter_count(FutexKey::shared(0x1000, 0x80)), 0);
        assert_eq!(futexes.waiter_count(FutexKey::shared(0x1000, 0x20)), 1);
        assert_eq!(sched.task(t3).unwrap().state, TaskState::Blocked);

        // Non-CMP FUTEX_REQUEUE wakes t3 from va1 and returns woken + requeued = 1.
        assert_eq!(
            sys_futex_with_resolver(
                &mut futexes,
                &mut frame,
                &mut sched,
                t4,
                1,
                va1,
                FUTEX_REQUEUE,
                1,
                0,
                dst_va,
                0,
                resolver,
            ),
            Ok(SyscallOutcome::Return(1))
        );
        assert_eq!(futexes.take_wait_result(t3), Some(Ok(0)));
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

        // t2 waits on tid_va for t1 to exit.
        futexes
            .wait(
                &mut frame,
                &mut sched,
                t2,
                1,
                tid_va,
                FutexKey::private(1, tid_va),
                t1.get(),
                FUTEX_BITSET_MATCH_ANY,
                None,
                false,
                false,
            )
            .unwrap();

        let woken =
            release_clear_child_tid(&mut futexes, &mut frame, &mut sched, &mut dying).unwrap();
        assert_eq!(woken, 1);
        assert_eq!(dying.clear_child_tid, 0);
        assert_eq!(read_user_u32(frame.user_space(), 1, tid_va), Ok(0));
        assert_eq!(futexes.take_wait_result(t2), Some(Ok(0)));
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Runnable);
    }

    #[test]
    fn robust_list_get_set_exit_owner_died_and_cycle_guard() {
        let mut frame = MockFrame::default();
        map_rw(&mut frame, 1, BASE_VA, 0);
        let mut sched = Scheduler::default();
        let mut futexes = FutexTable::new();

        let t1 = spawn_task(&mut sched, 1, 1);
        let t2 = spawn_task(&mut sched, 2, 1);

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

        // get_robust_list round-trip for self and peer; ESRCH for missing pid.
        let task2 = sched.task(t2).unwrap().clone();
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
                &task2,
                None,
                999,
                out_head_va,
                out_len_va,
            ),
            Err(Errno::ESRCH)
        );
        assert_eq!(
            sys_get_robust_list(
                frame.user_space_mut(),
                &task2,
                Some(&task1),
                t1.get() as i32,
                0x5000_0000,
                out_len_va,
            ),
            Err(Errno::EFAULT)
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
        assert_eq!(futexes.take_wait_result(t2), Some(Ok(0)));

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
        let _ = futexes.take_wait_result(t2);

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
    fn rseq_register_unregister_double_and_cs_abort() {
        let mut frame = MockFrame::default();
        map_rw(&mut frame, 1, BASE_VA, 0);
        let mut rseqs = RseqTable::new();
        let tid = TaskId::new(1).unwrap();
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

        // Double-registration returns EBUSY.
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

        // Install rseq_cs descriptor and signature at abort_ip - 4.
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

        // Outside CS -> Ok(false), RIP unchanged.
        task.regs.rip = start_ip + post_commit_offset;
        assert_eq!(
            rseq_preempt_abort_if_in_cs(&rseqs, frame.user_space_mut(), &mut task),
            Ok(false)
        );
        assert_eq!(task.regs.rip, start_ip + post_commit_offset);

        // Inside CS with wrong signature -> Err(EINVAL), RIP unchanged, rseq_cs preserved.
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

        // Unregister rejects mismatched signature, then succeeds on exact match.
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
            Err(Errno::EINVAL)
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
    fn robust_list_limit_pending_negative_offset_and_cleared_tids() {
        let mut frame = MockFrame::default();
        for p in 0..6u64 {
            map_rw(&mut frame, 1, BASE_VA + p * PAGE_SIZE, p * PAGE_SIZE);
        }
        let mut sched = Scheduler::default();
        let mut futexes = FutexTable::new();
        let t1 = spawn_task(&mut sched, 1, 1);
        let t2 = spawn_task(&mut sched, 2, 1);

        // `list_op_pending` with negative `futex_offset` (-8).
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
        assert_eq!(futexes.take_wait_result(t2), Some(Ok(0)));

        // Unregistered rseq task is a clean Ok(false) no-op.
        let rseqs = RseqTable::new();
        assert_eq!(
            rseq_preempt_abort_if_in_cs(&rseqs, frame.user_space_mut(), &mut task1),
            Ok(false)
        );
    }
}
