//! Shared-page event handling, paravirtual `RDTSC` clocks, timers, halt
//! transitions, and snapshot-commit acknowledgments (`ostd-hv`).
//!
//! # Seqlock Ordering Contract (`cvm-hv` writer ↔ guest reader)
//!
//! `VcpuSharedState::seq` protects the paravirtual time parameters
//! (`tsc_mult`, `tsc_shift`, `tsc_epoch_raw`, `monotonic_epoch_ns`,
//! `wall_offset_ns`):
//!
//! - **Writer (`cvm-hv`, single writer per vCPU):**
//!   1. `store(seq, odd, Ordering::Relaxed)`
//!   2. `fence(Ordering::Release)` (prevents payload writes from floating before the odd `seq`)
//!   3. Atomic `Relaxed` stores to all five time fields
//!   4. `store(seq, even, Ordering::Release)` (publishes the completed generation)
//! - **Reader (`ostd-hv`):**
//!   1. `seq1 = load(seq, Ordering::Acquire)` — retry if `seq1 & 1 != 0`
//!   2. Atomic `Relaxed` loads of all five time fields (`AtomicU64::from_ptr`
//!      on 64-bit-atomic targets; split `AtomicU32` fallback otherwise)
//!   3. **`fence(Ordering::Acquire)`** immediately before loading `seq2`
//!      (roach-motel rule: an `Acquire` load on `seq2` alone would NOT stop
//!      preceding `Relaxed` payload loads from sinking past `seq2`)
//!   4. `seq2 = load(seq, Ordering::Relaxed)` — retry if `seq1 != seq2`

use core::cell::UnsafeCell;
use core::mem::offset_of;
use core::sync::atomic::{fence, AtomicU32, Ordering};

use frame_api::{EventMask, FrameError, UntypedSliceOps};
use hv_abi::{HvStatus, SnapAck, VcpuSharedState};

use crate::dma::write_snap_ack;
use crate::hypercalls::{hv_dma_notify, hv_poll_or_halt, hv_set_timer, hv_snap_commit_ack};
use crate::layout::GpaSplit;

/// Coherent snapshot of [`VcpuSharedState`]'s paravirtual time parameters read
/// under its seqlock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeSnapshot {
    /// Fixed-point multiplier converting `RDTSC` deltas to nanoseconds.
    pub tsc_mult: u32,
    /// Right-shift exponent paired with `tsc_mult` (`< 64`).
    pub tsc_shift: u32,
    /// Raw `RDTSC` baseline corresponding to `monotonic_epoch_ns`.
    pub tsc_epoch_raw: u64,
    /// Monotonic timestamp (nanoseconds) at `tsc_epoch_raw`.
    pub monotonic_epoch_ns: u64,
    /// Signed offset (nanoseconds) added to monotonic time to obtain wall-clock time.
    pub wall_offset_ns: i64,
}

/// Safe, 64-byte-aligned backing storage for [`VcpuSharedState`] used by host
/// tests and harnesses without creating aliased `&`/`&mut` references.
#[repr(transparent)]
pub struct VcpuStateBacking {
    inner: UnsafeCell<VcpuSharedState>,
}

// SAFETY: All public accessors on `VcpuStateBacking` and `VcpuStateView`
// access `VcpuSharedState` fields exclusively through atomic operations.
unsafe impl Sync for VcpuStateBacking {}

impl Default for VcpuStateBacking {
    fn default() -> Self {
        Self::new()
    }
}

impl VcpuStateBacking {
    /// Creates a zero-initialized [`VcpuStateBacking`].
    pub const fn new() -> Self {
        Self {
            inner: UnsafeCell::new(VcpuSharedState::new()),
        }
    }

    /// Creates a [`VcpuStateBacking`] initialized with `state`.
    pub const fn from_state(state: VcpuSharedState) -> Self {
        Self {
            inner: UnsafeCell::new(state),
        }
    }

    /// Returns a raw pointer suitable for [`VcpuStateView::from_ptr`].
    pub const fn as_ptr(&self) -> *mut VcpuSharedState {
        self.inner.get()
    }

    /// Constructs a [`VcpuStateView`] borrowing this backing storage.
    pub fn view(&self) -> VcpuStateView {
        // SAFETY: `self.inner` is a live, 64-byte-aligned `VcpuSharedState`
        // whose fields are accessed exclusively through atomic operations.
        unsafe { VcpuStateView::from_ptr(self.inner.get()) }
            .expect("VcpuStateBacking is always non-null and 64-byte aligned")
    }

    /// Publishes `snap` using the `cvm-hv` seqlock writer protocol documented
    /// at the module level (single writer per vCPU).
    pub fn write_time_snapshot(&self, snap: &TimeSnapshot) {
        let base = self.inner.get().cast::<u8>();
        // SAFETY: `base` points to a valid, 64-byte-aligned `VcpuSharedState`;
        // all offsets come from `offset_of!` and are naturally aligned.
        unsafe {
            let seq_ptr = base.add(offset_of!(VcpuSharedState, seq)).cast::<u32>();
            let seq_atomic = AtomicU32::from_ptr(seq_ptr);
            let odd = seq_atomic.load(Ordering::Relaxed).wrapping_add(1) | 1;
            seq_atomic.store(odd, Ordering::Relaxed);
            // Prevent subsequent payload stores from floating before odd `seq`.
            fence(Ordering::Release);

            let mult_ptr = base
                .add(offset_of!(VcpuSharedState, tsc_mult))
                .cast::<u32>();
            let shift_ptr = base
                .add(offset_of!(VcpuSharedState, tsc_shift))
                .cast::<u32>();
            let epoch_raw_ptr = base
                .add(offset_of!(VcpuSharedState, tsc_epoch_raw))
                .cast::<u64>();
            let epoch_ns_ptr = base
                .add(offset_of!(VcpuSharedState, monotonic_epoch_ns))
                .cast::<u64>();
            let wall_off_ptr = base
                .add(offset_of!(VcpuSharedState, wall_offset_ns))
                .cast::<u64>();

            AtomicU32::from_ptr(mult_ptr).store(snap.tsc_mult, Ordering::Relaxed);
            AtomicU32::from_ptr(shift_ptr).store(snap.tsc_shift, Ordering::Relaxed);
            store_u64_relaxed(epoch_raw_ptr, snap.tsc_epoch_raw);
            store_u64_relaxed(epoch_ns_ptr, snap.monotonic_epoch_ns);
            store_u64_relaxed(wall_off_ptr, snap.wall_offset_ns as u64);

            // Publish the completed even generation.
            seq_atomic.store(odd.wrapping_add(1), Ordering::Release);
        }
    }

    /// Atomically ORs `mask` bits into `pending_events` (mirrors `cvm-hv` event injection).
    pub fn raise_events(&self, mask: EventMask) {
        let base = self.inner.get().cast::<u8>();
        // SAFETY: `pending_events` is at offset 0 of a valid 64-byte-aligned `VcpuSharedState`.
        let ptr = unsafe { base.add(offset_of!(VcpuSharedState, pending_events)) }.cast::<u32>();
        unsafe { AtomicU32::from_ptr(ptr) }.fetch_or(mask.bits(), Ordering::Release);
    }
}

/// Atomic raw-pointer view over a partition's [`VcpuSharedState`] page entry.
///
/// Avoids creating `&VcpuSharedState` or `&mut VcpuSharedState` references over
/// memory concurrently mutated by `cvm-hv`.
#[derive(Debug)]
pub struct VcpuStateView {
    base: *mut VcpuSharedState,
}

impl VcpuStateView {
    /// Constructs a [`VcpuStateView`] from a raw pointer to [`VcpuSharedState`].
    ///
    /// Returns [`FrameError::InvalidRange`] if `ptr` is null, or
    /// [`FrameError::Unaligned`] if `ptr` is not 64-byte aligned.
    ///
    /// # Safety
    ///
    /// `ptr` must remain valid, mapped, readable and writable for the lifetime
    /// of this [`VcpuStateView`], and all concurrent accesses must use compatible
    /// atomic operations without creating conflicting non-atomic references.
    pub unsafe fn from_ptr(ptr: *mut VcpuSharedState) -> Result<Self, FrameError> {
        if ptr.is_null() {
            return Err(FrameError::InvalidRange);
        }
        if !(ptr as usize).is_multiple_of(core::mem::align_of::<VcpuSharedState>()) {
            return Err(FrameError::Unaligned);
        }
        Ok(Self { base: ptr })
    }

    /// Constructs a [`VcpuStateView`] pointing to `split.vcpu_shared_state_gpa()`.
    ///
    /// # Safety
    ///
    /// Must be called inside the guest kernel ASID where
    /// `split.vcpu_shared_state_gpa()` is identity-mapped (`VA == GPA`) and
    /// remains valid for the lifetime of this [`VcpuStateView`], with `cvm-hv`
    /// accessing fields only via compatible atomic operations.
    pub unsafe fn from_gpa_split(split: &GpaSplit) -> Result<Self, FrameError> {
        let addr =
            usize::try_from(split.vcpu_shared_state_gpa()).map_err(|_| FrameError::InvalidRange)?;
        let ptr: *mut VcpuSharedState = core::ptr::with_exposed_provenance_mut(addr);
        // SAFETY: Caller guarantees the identity-mapped `VcpuSharedState` entry
        // satisfies all `from_ptr` preconditions.
        unsafe { Self::from_ptr(ptr) }
    }

    #[inline]
    fn field_ptr<T>(&self, offset: usize) -> *mut T {
        // SAFETY: `self.base` points to a valid `VcpuSharedState` and callers
        // only pass `offset_of!(VcpuSharedState, <field>)`.
        unsafe { self.base.cast::<u8>().add(offset) }.cast::<T>()
    }

    /// Atomically swaps `VcpuSharedState::pending_events` to `0` and returns the
    /// cleared bits truncated to [`EventMask::ALL_VALID`].
    pub fn take_pending_events(&self) -> EventMask {
        let ptr = self.field_ptr::<u32>(offset_of!(VcpuSharedState, pending_events));
        // SAFETY: `pending_events` is a valid, 4-byte-aligned `u32` field.
        let raw = unsafe { AtomicU32::from_ptr(ptr) }.swap(0, Ordering::AcqRel);
        EventMask::from_bits_truncate(raw)
    }

    /// Sets (`1`) or clears (`0`) `VcpuSharedState::evt_masked`.
    pub fn set_evt_masked(&self, masked: bool) {
        let ptr = self.field_ptr::<u32>(offset_of!(VcpuSharedState, evt_masked));
        // SAFETY: `evt_masked` is a valid, 4-byte-aligned `u32` field.
        unsafe { AtomicU32::from_ptr(ptr) }.store(u32::from(masked), Ordering::Release);
    }

    /// Returns `true` if `VcpuSharedState::evt_masked` is currently nonzero.
    pub fn evt_masked(&self) -> bool {
        let ptr = self.field_ptr::<u32>(offset_of!(VcpuSharedState, evt_masked));
        // SAFETY: `evt_masked` is a valid, 4-byte-aligned `u32` field.
        unsafe { AtomicU32::from_ptr(ptr) }.load(Ordering::Acquire) != 0
    }

    /// Reads a consistent [`TimeSnapshot`] from [`VcpuSharedState`] using the
    /// seqlock protocol documented at the module level.
    ///
    /// Spins while `seq` is odd or changes between the initial `Acquire` load
    /// and the post-`fence(Ordering::Acquire)` `Relaxed` load.
    pub fn read_time_snapshot(&self) -> TimeSnapshot {
        let seq_ptr = self.field_ptr::<u32>(offset_of!(VcpuSharedState, seq));
        let mult_ptr = self.field_ptr::<u32>(offset_of!(VcpuSharedState, tsc_mult));
        let shift_ptr = self.field_ptr::<u32>(offset_of!(VcpuSharedState, tsc_shift));
        let epoch_raw_ptr = self.field_ptr::<u64>(offset_of!(VcpuSharedState, tsc_epoch_raw));
        let epoch_ns_ptr = self.field_ptr::<u64>(offset_of!(VcpuSharedState, monotonic_epoch_ns));
        let wall_off_ptr = self.field_ptr::<u64>(offset_of!(VcpuSharedState, wall_offset_ns));

        loop {
            // SAFETY: All pointers reference naturally aligned fields inside
            // the live 64-byte-aligned `VcpuSharedState`.
            let seq1 = unsafe { AtomicU32::from_ptr(seq_ptr) }.load(Ordering::Acquire);
            if (seq1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }

            let tsc_mult = unsafe { AtomicU32::from_ptr(mult_ptr) }.load(Ordering::Relaxed);
            let tsc_shift = unsafe { AtomicU32::from_ptr(shift_ptr) }.load(Ordering::Relaxed);
            let tsc_epoch_raw = unsafe { load_u64_relaxed(epoch_raw_ptr) };
            let monotonic_epoch_ns = unsafe { load_u64_relaxed(epoch_ns_ptr) };
            let wall_offset_ns = unsafe { load_u64_relaxed(wall_off_ptr) } as i64;

            // Roach-motel guard: prevent the preceding `Relaxed` payload loads
            // from sinking past the `seq2` load.
            fence(Ordering::Acquire);
            let seq2 = unsafe { AtomicU32::from_ptr(seq_ptr) }.load(Ordering::Relaxed);
            if seq1 == seq2 {
                return TimeSnapshot {
                    tsc_mult,
                    tsc_shift,
                    tsc_epoch_raw,
                    monotonic_epoch_ns,
                    wall_offset_ns,
                };
            }
            core::hint::spin_loop();
        }
    }

    /// Reads a coherent [`TimeSnapshot`] and converts `tsc` to monotonic nanoseconds.
    pub fn monotonic_ns_at(&self, tsc: u64) -> u64 {
        let snap = self.read_time_snapshot();
        scale_tsc_to_ns(
            tsc,
            snap.tsc_epoch_raw,
            snap.monotonic_epoch_ns,
            snap.tsc_mult,
            snap.tsc_shift,
        )
    }

    /// Returns the current monotonic timestamp in nanoseconds using [`rdtsc`].
    pub fn monotonic_ns(&self) -> u64 {
        self.monotonic_ns_at(rdtsc())
    }

    /// Reads a single coherent [`TimeSnapshot`] and computes wall-clock
    /// nanoseconds at `tsc`, saturating negative results to `0`.
    pub fn wall_clock_ns_at(&self, tsc: u64) -> u64 {
        let snap = self.read_time_snapshot();
        let mono = scale_tsc_to_ns(
            tsc,
            snap.tsc_epoch_raw,
            snap.monotonic_epoch_ns,
            snap.tsc_mult,
            snap.tsc_shift,
        );
        apply_wall_offset(mono, snap.wall_offset_ns)
    }

    /// Returns the current wall-clock timestamp in nanoseconds using [`rdtsc`],
    /// saturating negative results to `0`.
    pub fn wall_clock_ns(&self) -> u64 {
        self.wall_clock_ns_at(rdtsc())
    }
}

#[cfg(target_has_atomic = "64")]
#[inline]
unsafe fn load_u64_relaxed(ptr: *mut u64) -> u64 {
    // SAFETY: Caller guarantees `ptr` is valid, 8-byte aligned, and accessed
    // concurrently only via atomics.
    unsafe { core::sync::atomic::AtomicU64::from_ptr(ptr) }.load(Ordering::Relaxed)
}

#[cfg(not(target_has_atomic = "64"))]
#[inline]
unsafe fn load_u64_relaxed(ptr: *mut u64) -> u64 {
    let lo_ptr = ptr.cast::<u32>();
    // SAFETY: Caller guarantees `ptr` is valid and 8-byte aligned, so both
    // 32-bit halves are valid and 4-byte aligned. Torn reads across halves are
    // caught by the enclosing seqlock retry.
    let (w0, w1) = unsafe {
        let lo = AtomicU32::from_ptr(lo_ptr).load(Ordering::Relaxed);
        let hi = AtomicU32::from_ptr(lo_ptr.add(1)).load(Ordering::Relaxed);
        (lo, hi)
    };
    #[cfg(target_endian = "little")]
    {
        u64::from(w0) | (u64::from(w1) << 32)
    }
    #[cfg(target_endian = "big")]
    {
        (u64::from(w0) << 32) | u64::from(w1)
    }
}

#[cfg(target_has_atomic = "64")]
#[inline]
unsafe fn store_u64_relaxed(ptr: *mut u64, val: u64) {
    // SAFETY: Caller guarantees `ptr` is valid, 8-byte aligned, and accessed
    // concurrently only via atomics.
    unsafe { core::sync::atomic::AtomicU64::from_ptr(ptr) }.store(val, Ordering::Relaxed);
}

#[cfg(not(target_has_atomic = "64"))]
#[inline]
unsafe fn store_u64_relaxed(ptr: *mut u64, val: u64) {
    let lo_ptr = ptr.cast::<u32>();
    #[cfg(target_endian = "little")]
    let (w0, w1) = (val as u32, (val >> 32) as u32);
    #[cfg(target_endian = "big")]
    let (w0, w1) = ((val >> 32) as u32, val as u32);
    // SAFETY: Caller guarantees `ptr` is valid and 8-byte aligned.
    unsafe {
        AtomicU32::from_ptr(lo_ptr).store(w0, Ordering::Relaxed);
        AtomicU32::from_ptr(lo_ptr.add(1)).store(w1, Ordering::Relaxed);
    }
}

/// Converts a raw `RDTSC` reading to monotonic nanoseconds using overflow-safe
/// `u128` fixed-point saturating math.
///
/// - If `tsc < epoch_raw` (e.g., slight cross-core TSC skew), the elapsed delta
///   saturates to `0` and `epoch_ns` is returned without underflow panic.
/// - If `shift >= 64` or `mult == 0`, returns `epoch_ns` without shifting.
/// - If the scaled delta or sum exceeds `u64::MAX`, saturates to `u64::MAX`.
pub const fn scale_tsc_to_ns(
    tsc: u64,
    epoch_raw: u64,
    epoch_ns: u64,
    mult: u32,
    shift: u32,
) -> u64 {
    if shift >= 64 || mult == 0 {
        return epoch_ns;
    }
    let delta = tsc.saturating_sub(epoch_raw) as u128;
    let scaled = (delta * (mult as u128)) >> shift;
    let scaled_u64 = if scaled > u64::MAX as u128 {
        u64::MAX
    } else {
        scaled as u64
    };
    epoch_ns.saturating_add(scaled_u64)
}

/// Adds signed `wall_offset_ns` to `monotonic_ns`, saturating negative results
/// to `0` and overflowing positive results to `u64::MAX`.
pub const fn apply_wall_offset(monotonic_ns: u64, wall_offset_ns: i64) -> u64 {
    let sum = (monotonic_ns as i128).saturating_add(wall_offset_ns as i128);
    if sum <= 0 {
        0
    } else if sum > u64::MAX as i128 {
        u64::MAX
    } else {
        sum as u64
    }
}

/// Reads the x86-64 time-stamp counter (`RDTSC`), serialized with a preceding
/// `LFENCE` so prior instructions retire before sampling the counter.
///
/// `nomem` is intentionally omitted so LLVM cannot hoist `RDTSC` before prior
/// seqlock memory loads.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: `LFENCE` and `RDTSC` are unprivileged x86-64 instructions that do
    // not touch stack memory or modify flags.
    unsafe {
        core::arch::asm!(
            "lfence",
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nostack, preserves_flags),
        );
    }
    u64::from(lo) | (u64::from(hi) << 32)
}

/// Host stub for [`rdtsc`]; returns `0` off `x86_64-unknown-none`.
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
#[inline]
pub fn rdtsc() -> u64 {
    0
}

/// Returns the current monotonic timestamp in nanoseconds for `state`.
pub fn monotonic_ns(state: &VcpuStateView) -> u64 {
    state.monotonic_ns()
}

/// Returns the current wall-clock timestamp in nanoseconds for `state`,
/// saturating negative results to `0`.
pub fn wall_clock_ns(state: &VcpuStateView) -> u64 {
    state.wall_clock_ns()
}

/// Rings the coalesced multi-queue Partition 0 doorbell via [`hv_dma_notify`].
pub fn dma_notify(dev_queue_mask: u32) -> Result<(), HvStatus> {
    hv_dma_notify(dev_queue_mask)
}

/// Arms this partition's monotonic guest timer via [`hv_set_timer`].
pub fn arm_timer(deadline_ns: u64) -> Result<(), HvStatus> {
    hv_set_timer(deadline_ns)
}

fn halt_until_event_with(
    state: &VcpuStateView,
    poll: impl FnOnce() -> Result<(), HvStatus>,
) -> Result<(), HvStatus> {
    let was_masked = state.evt_masked();
    if was_masked {
        state.set_evt_masked(false);
    }
    let res = poll();
    if was_masked {
        state.set_evt_masked(true);
    }
    res
}

/// Yields the vCPU until a pending event arrives or the armed timer expires
/// (`HvCall::PollOrHalt`).
///
/// Clears `VcpuSharedState::evt_masked` across the `PollOrHalt` hypercall if it
/// was set (matching design §4.2), then restores the previous mask state upon
/// return to L2 execution.
pub fn halt_until_event(state: &VcpuStateView) -> Result<(), HvStatus> {
    halt_until_event_with(state, hv_poll_or_halt)
}

fn ack_snapshot_commit_with<D: UntypedSliceOps + ?Sized>(
    dma: &D,
    ack: &SnapAck,
    notify: impl FnOnce(u32) -> Result<(), HvStatus>,
) -> Result<(), FrameError> {
    let ack_dma_off = write_snap_ack(dma, ack)?;
    notify(ack_dma_off).map_err(FrameError::from)
}

/// Encodes `ack` into [`hv_abi::arena::SNAP_CTRL_G2P_RING`] and notifies
/// Partition 0 via [`hv_snap_commit_ack`].
///
/// If `hv_snap_commit_ack` returns an error after [`write_snap_ack`] advances
/// `head`, `head` remains advanced because Partition 0 may already have
/// observed the published slot (matching `frame_api::VerifiedFrame`).
pub fn ack_snapshot_commit<D: UntypedSliceOps + ?Sized>(
    dma: &D,
    ack: &SnapAck,
) -> Result<(), FrameError> {
    ack_snapshot_commit_with(dma, ack, hv_snap_commit_ack)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::thread;

    use hv_abi::{snap_ctrl_g2p_slot_offset, EV_SNAP_DOORBELL, EV_TIMER, EV_VIRTIO_BLK};

    use crate::dma::{OstdDmaRegion, G2P_HEAD_OFF};

    use super::*;

    #[test]
    fn vcpu_state_view_rejects_null_and_misaligned_pointers() {
        assert_eq!(
            unsafe { VcpuStateView::from_ptr(core::ptr::null_mut()) }.unwrap_err(),
            FrameError::InvalidRange
        );
        let backing = VcpuStateBacking::new();
        let misaligned = unsafe { backing.as_ptr().cast::<u8>().add(8) }.cast::<VcpuSharedState>();
        assert_eq!(
            unsafe { VcpuStateView::from_ptr(misaligned) }.unwrap_err(),
            FrameError::Unaligned
        );
    }

    #[test]
    fn take_pending_events_swaps_atomically_and_truncates_unknown_bits() {
        let backing = VcpuStateBacking::new();
        let view = backing.view();

        assert_eq!(view.take_pending_events(), EventMask::EMPTY);

        // Set valid + unknown upper bits directly via atomic pointer.
        let pending_ptr = backing.as_ptr().cast::<u32>();
        unsafe { AtomicU32::from_ptr(pending_ptr) }.store(
            EV_TIMER | EV_VIRTIO_BLK | EV_SNAP_DOORBELL | 0xFFFF_0000,
            Ordering::Release,
        );

        let cleared = view.take_pending_events();
        assert_eq!(
            cleared,
            EventMask::TIMER | EventMask::VIRTIO_BLK | EventMask::SNAP_DOORBELL
        );
        assert_eq!(
            unsafe { AtomicU32::from_ptr(pending_ptr) }.load(Ordering::Acquire),
            0
        );
        assert_eq!(view.take_pending_events(), EventMask::EMPTY);

        backing.raise_events(EventMask::VIRTIO_NET);
        assert_eq!(view.take_pending_events(), EventMask::VIRTIO_NET);
    }

    #[test]
    fn evt_masked_get_set_and_halt_transition() {
        let backing = VcpuStateBacking::new();
        let view = backing.view();

        assert!(!view.evt_masked());
        view.set_evt_masked(true);
        assert!(view.evt_masked());

        // When masked on entry, halt_until_event unmasks during poll and restores after.
        let mut saw_masked_during_poll = true;
        let res = halt_until_event_with(&view, || {
            saw_masked_during_poll = view.evt_masked();
            Ok(())
        });
        assert_eq!(res, Ok(()));
        assert!(!saw_masked_during_poll);
        assert!(view.evt_masked());

        // When already unmasked, stays unmasked throughout.
        view.set_evt_masked(false);
        let res = halt_until_event_with(&view, || {
            assert!(!view.evt_masked());
            Err(HvStatus::Ebusy)
        });
        assert_eq!(res, Err(HvStatus::Ebusy));
        assert!(!view.evt_masked());

        // Restores masked even if poll returns an error.
        view.set_evt_masked(true);
        let res = halt_until_event_with(&view, || {
            assert!(!view.evt_masked());
            Err(HvStatus::Enosys)
        });
        assert_eq!(res, Err(HvStatus::Enosys));
        assert!(view.evt_masked());
    }

    #[test]
    fn read_time_snapshot_never_returns_torn_pair_under_concurrency() {
        let pair_a = TimeSnapshot {
            tsc_mult: 0x0010_0001,
            tsc_shift: 20,
            tsc_epoch_raw: 0x1111_2222_3333_4444,
            monotonic_epoch_ns: 0x0102_0304_0506_0708,
            wall_offset_ns: 1_700_000_000_000_000_000,
        };
        let pair_b = TimeSnapshot {
            tsc_mult: 0x0020_0002,
            tsc_shift: 21,
            tsc_epoch_raw: 0xAAAA_BBBB_CCCC_DDDD,
            monotonic_epoch_ns: 0x090A_0B0C_0D0E_0F10,
            wall_offset_ns: -42,
        };

        let backing = Arc::new(VcpuStateBacking::new());
        backing.write_time_snapshot(&pair_a);

        let done = Arc::new(AtomicBool::new(false));
        let writer_backing = Arc::clone(&backing);
        let writer_done = Arc::clone(&done);
        let writer = thread::spawn(move || {
            let mut use_b = false;
            while !writer_done.load(Ordering::Relaxed) {
                writer_backing.write_time_snapshot(if use_b { &pair_b } else { &pair_a });
                use_b = !use_b;
            }
        });

        let view = backing.view();
        for _ in 0..100_000 {
            let snap = view.read_time_snapshot();
            assert!(
                snap == pair_a || snap == pair_b,
                "observed torn TimeSnapshot: {snap:?}"
            );
        }
        done.store(true, Ordering::Relaxed);
        writer.join().expect("writer thread panicked");
    }

    #[test]
    fn scale_tsc_to_ns_fixed_point_skew_overflow_and_guards() {
        // 0.5 ns/cycle: mult = 1 << 31, shift = 32
        let mult = 1u32 << 31;
        let shift = 32;
        assert_eq!(scale_tsc_to_ns(1_000, 1_000, 5_000, mult, shift), 5_000);
        assert_eq!(scale_tsc_to_ns(1_200, 1_000, 5_000, mult, shift), 5_100);

        // tsc < epoch_raw saturates delta to 0 without underflow panic.
        assert_eq!(scale_tsc_to_ns(900, 1_000, 5_000, mult, shift), 5_000);

        // Large delta handled cleanly in u128 without intermediate u64 overflow.
        assert_eq!(
            scale_tsc_to_ns(1_000 + (1u64 << 40), 1_000, 5_000, mult, shift),
            5_000 + (1u64 << 39)
        );

        // Exact shift = 63 valid boundary.
        assert_eq!(
            scale_tsc_to_ns(1u64 << 63, 0, 10, 2, 63),
            12,
            "((2^63 * 2) >> 63) + 10 == 12"
        );

        // Guardrails: shift >= 64 or mult == 0 return epoch_ns without panicking.
        assert_eq!(scale_tsc_to_ns(2_000, 1_000, 5_000, mult, 64), 5_000);
        assert_eq!(scale_tsc_to_ns(2_000, 1_000, 5_000, mult, 100), 5_000);
        assert_eq!(scale_tsc_to_ns(2_000, 1_000, 5_000, 0, 20), 5_000);

        // Saturation to u64::MAX when scaled delta or sum overflows u64.
        assert_eq!(scale_tsc_to_ns(u64::MAX, 0, 0, 2, 0), u64::MAX);
        assert_eq!(scale_tsc_to_ns(10, 0, u64::MAX - 5, 1, 0), u64::MAX);

        // Matches hv_abi::VcpuSharedState::monotonic_ns_from_tsc for valid inputs.
        let mut s = VcpuSharedState::new();
        s.tsc_epoch_raw = 1_000;
        s.monotonic_epoch_ns = 5_000;
        s.tsc_mult = mult;
        s.tsc_shift = shift;
        assert_eq!(
            Some(scale_tsc_to_ns(1_234_567, 1_000, 5_000, mult, shift)),
            s.monotonic_ns_from_tsc(1_234_567)
        );
    }

    #[test]
    fn wall_clock_ns_saturates_negative_and_overflow() {
        assert_eq!(apply_wall_offset(1_000, 500), 1_500);
        assert_eq!(apply_wall_offset(1_000, -500), 500);
        assert_eq!(apply_wall_offset(1_000, -2_000), 0);
        assert_eq!(apply_wall_offset(0, i64::MIN), 0);
        assert_eq!(apply_wall_offset(u64::MAX, 100), u64::MAX);
        assert_eq!(
            apply_wall_offset(u64::MAX, i64::MIN),
            (u64::MAX as i128 + i64::MIN as i128) as u64
        );

        let backing = VcpuStateBacking::new();
        backing.write_time_snapshot(&TimeSnapshot {
            tsc_mult: 1,
            tsc_shift: 0,
            tsc_epoch_raw: 100,
            monotonic_epoch_ns: 1_000,
            wall_offset_ns: -1_500,
        });
        let view = backing.view();
        assert_eq!(view.monotonic_ns_at(150), 1_050);
        assert_eq!(view.wall_clock_ns_at(150), 0);
        assert_eq!(view.wall_clock_ns_at(700), 100);
        assert_eq!(monotonic_ns(&view), 1_000);
        assert_eq!(wall_clock_ns(&view), 0);
    }

    #[test]
    fn ack_snapshot_commit_writes_before_notifying_and_keeps_head_on_error() {
        #[repr(C, align(4))]
        struct Buf([core::sync::atomic::AtomicU8; 0x4000]);
        #[allow(clippy::declare_interior_mutable_const)]
        const ZERO: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
        let buf = std::boxed::Box::new(Buf([ZERO; 0x4000]));

        OstdDmaRegion::with_atomic_slice(&buf.0, |dma| {
            let ack = SnapAck::committed([0x22; 16], 7, 42, [0x33; 64]);
            let mut seen_off = None;
            let mut seen_head_during_notify = None;
            let res = ack_snapshot_commit_with(dma, &ack, |off| {
                seen_off = Some(off);
                seen_head_during_notify = dma.load_u32_acquire(G2P_HEAD_OFF).ok();
                Ok(())
            });
            assert_eq!(res, Ok(()));
            assert_eq!(seen_off, Some(snap_ctrl_g2p_slot_offset(0) as u32));
            assert_eq!(seen_head_during_notify, Some(1));

            // Error from hypercall keeps `head` advanced because P0 may already see it.
            let ack2 = SnapAck::committed([0x22; 16], 8, 43, [0x44; 64]);
            let res2 = ack_snapshot_commit_with(dma, &ack2, |_| Err(HvStatus::Ebusy));
            assert_eq!(res2, Err(FrameError::Hypercall(HvStatus::Ebusy)));
            assert_eq!(dma.load_u32_acquire(G2P_HEAD_OFF), Ok(2));

            // Host wrappers delegate to stub hypercalls returning Enosys.
            assert_eq!(dma_notify(1), Err(HvStatus::Enosys));
            assert_eq!(arm_timer(100), Err(HvStatus::Enosys));
            assert_eq!(
                ack_snapshot_commit(dma, &SnapAck::skipped([0; 16])),
                Err(FrameError::Hypercall(HvStatus::Enosys))
            );
            assert_eq!(dma.load_u32_acquire(G2P_HEAD_OFF), Ok(3));
        })
        .unwrap();
    }
}
