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
//!   2. Atomic `Relaxed` loads of all five time fields (`AtomicU64::from_ptr`)
//!   3. Sample `RDTSC` **inside** the retry loop so the timestamp and scaling
//!      parameters belong to the same seqlock generation
//!   4. **`fence(Ordering::Acquire)`** immediately before loading `seq2`
//!      (roach-motel rule: an `Acquire` load on `seq2` alone would NOT stop
//!      preceding `Relaxed` payload loads or `RDTSC` from sinking past `seq2`)
//!   5. `seq2 = load(seq, Ordering::Relaxed)` — retry if `seq1 != seq2`

#[cfg(not(target_has_atomic = "64"))]
compile_error!("ostd-hv requires 64-bit atomics");

#[cfg(not(target_endian = "little"))]
compile_error!("ostd-hv requires a little-endian target");

use core::fmt;
use core::marker::PhantomData;
use core::mem::offset_of;
use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

use frame_api::{EventMask, FrameError, UntypedSliceOps};
use hv_abi::{HvStatus, SnapAck, VcpuSharedState};

use crate::dma::write_snap_ack;
use crate::hypercalls::{hv_poll_or_halt, hv_snap_commit_ack};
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
///
/// Gated behind `#[cfg(any(test, feature = "test-util"))]` so the test-only
/// hypervisor-side writer mirror is omitted from production bare-metal builds.
#[cfg(any(test, feature = "test-util"))]
pub struct VcpuStateBacking {
    inner: core::cell::UnsafeCell<VcpuSharedState>,
    writer_lock: core::sync::atomic::AtomicBool,
}

// SAFETY: All public accessors on `VcpuStateBacking` and `VcpuStateView`
// access `VcpuSharedState` fields exclusively through same-width atomic ops,
// and `writer_lock` serializes concurrent `write_time_snapshot` callers.
#[cfg(any(test, feature = "test-util"))]
unsafe impl Sync for VcpuStateBacking {}

#[cfg(any(test, feature = "test-util"))]
struct WriterGuard<'a>(&'a core::sync::atomic::AtomicBool);

#[cfg(any(test, feature = "test-util"))]
impl Drop for WriterGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Default for VcpuStateBacking {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "test-util"))]
impl VcpuStateBacking {
    /// Creates a zero-initialized [`VcpuStateBacking`].
    pub const fn new() -> Self {
        Self {
            inner: core::cell::UnsafeCell::new(VcpuSharedState::new()),
            writer_lock: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Creates a [`VcpuStateBacking`] initialized with `state`.
    pub const fn from_state(state: VcpuSharedState) -> Self {
        Self {
            inner: core::cell::UnsafeCell::new(state),
            writer_lock: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Returns a raw pointer suitable for [`VcpuStateView::from_ptr`].
    pub const fn as_ptr(&self) -> *mut VcpuSharedState {
        self.inner.get()
    }

    /// Constructs a lifetime-bound [`VcpuStateView`] borrowing `self`.
    ///
    /// The returned view cannot outlive `self`:
    ///
    /// ```compile_fail
    /// use ostd_hv::{VcpuStateBacking, VcpuStateView};
    ///
    /// fn dangling() -> VcpuStateView<'static> {
    ///     let backing = Box::new(VcpuStateBacking::new());
    ///     backing.view()
    /// }
    /// ```
    pub fn view(&self) -> VcpuStateView<'_> {
        // SAFETY: `self.inner` is a live, 64-byte-aligned `VcpuSharedState`
        // valid for lifetime `'_` and accessed exclusively via atomic ops.
        unsafe { VcpuStateView::from_ptr_unchecked(self.inner.get()) }
    }

    /// Publishes `snap` using the `cvm-hv` seqlock writer protocol documented
    /// at the module level, serialized by an internal `AtomicBool` lock so
    /// concurrent calls on a shared [`VcpuStateBacking`] cannot race on `seq`.
    pub fn write_time_snapshot(&self, snap: &TimeSnapshot) {
        while self
            .writer_lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let _guard = WriterGuard(&self.writer_lock);

        let base = self.inner.get().cast::<u8>();
        // SAFETY: `base` points to a valid, 64-byte-aligned `VcpuSharedState`;
        // all offsets come from `offset_of!` and are naturally aligned.
        // `_guard` guarantees exclusive writer access to `seq` and payload fields.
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
            AtomicU64::from_ptr(epoch_raw_ptr).store(snap.tsc_epoch_raw, Ordering::Relaxed);
            AtomicU64::from_ptr(epoch_ns_ptr).store(snap.monotonic_epoch_ns, Ordering::Relaxed);
            AtomicU64::from_ptr(wall_off_ptr).store(snap.wall_offset_ns as u64, Ordering::Relaxed);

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

/// Lifetime-bound atomic raw-pointer view over a partition's [`VcpuSharedState`]
/// page entry.
///
/// Avoids creating `&VcpuSharedState` or `&mut VcpuSharedState` references over
/// memory concurrently mutated by `cvm-hv`.
#[derive(Debug)]
pub struct VcpuStateView<'a> {
    base: *mut VcpuSharedState,
    _marker: PhantomData<&'a VcpuSharedState>,
}

impl<'a> VcpuStateView<'a> {}

impl VcpuStateView<'static> {
    /// Constructs a [`VcpuStateView<'static>`] from a raw pointer to
    /// [`VcpuSharedState`].
    ///
    /// Returns [`FrameError::InvalidRange`] if `ptr` is null, or
    /// [`FrameError::Unaligned`] if `ptr` is not 64-byte aligned.
    ///
    /// # Safety
    ///
    /// `ptr` must remain valid, mapped, readable and writable for the rest of
    /// the program (or until the caller drops the view without exposing it to
    /// `'static` consumers), and all concurrent accesses must use compatible
    /// same-width atomic operations without creating conflicting non-atomic
    /// references.
    pub unsafe fn from_ptr(ptr: *mut VcpuSharedState) -> Result<Self, FrameError> {
        if ptr.is_null() {
            return Err(FrameError::InvalidRange);
        }
        if !(ptr as usize).is_multiple_of(core::mem::align_of::<VcpuSharedState>()) {
            return Err(FrameError::Unaligned);
        }
        // SAFETY: Null and alignment verified; caller upholds lifetime and aliasing.
        Ok(unsafe { Self::from_ptr_unchecked(ptr) })
    }

    /// Constructs a [`VcpuStateView<'static>`] pointing to
    /// `split.vcpu_shared_state_gpa()`.
    ///
    /// # Safety
    ///
    /// Must be called inside the guest kernel ASID where
    /// `split.vcpu_shared_state_gpa()` is identity-mapped (`VA == GPA`) and
    /// remains valid for the lifetime of this [`VcpuStateView`], with `cvm-hv`
    /// accessing fields only via compatible same-width atomic operations.
    pub unsafe fn from_gpa_split(split: &GpaSplit) -> Result<Self, FrameError> {
        let addr =
            usize::try_from(split.vcpu_shared_state_gpa()).map_err(|_| FrameError::InvalidRange)?;
        let ptr: *mut VcpuSharedState = core::ptr::with_exposed_provenance_mut(addr);
        // SAFETY: Caller guarantees the identity-mapped `VcpuSharedState` entry
        // satisfies all `from_ptr` preconditions.
        unsafe { Self::from_ptr(ptr) }
    }
}

impl<'a> VcpuStateView<'a> {
    /// # Safety
    ///
    /// Caller guarantees `ptr` is non-null, 64-byte aligned, valid for
    /// lifetime `'a`, and accessed concurrently only via same-width atomics.
    #[inline]
    pub(crate) unsafe fn from_ptr_unchecked(ptr: *mut VcpuSharedState) -> Self {
        Self {
            base: ptr,
            _marker: PhantomData,
        }
    }

    /// # Safety
    ///
    /// `offset` must equal `offset_of!(VcpuSharedState, <field>)` for a field
    /// compatible with `T` (naturally aligned and within 64 bytes).
    #[inline]
    unsafe fn field_ptr<T>(&self, offset: usize) -> *mut T {
        // SAFETY: Caller guarantees `offset` is a valid field offset for `T`.
        unsafe { self.base.cast::<u8>().add(offset) }.cast::<T>()
    }

    /// Atomically swaps `VcpuSharedState::pending_events` to `0` and returns the
    /// cleared bits truncated to [`EventMask::ALL_VALID`].
    pub fn take_pending_events(&self) -> EventMask {
        // SAFETY: `pending_events` is a valid, 4-byte-aligned `u32` field.
        let raw = unsafe {
            let ptr = self.field_ptr::<u32>(offset_of!(VcpuSharedState, pending_events));
            AtomicU32::from_ptr(ptr).swap(0, Ordering::AcqRel)
        };
        EventMask::from_bits_truncate(raw)
    }

    pub(crate) fn pending_events(&self) -> &AtomicU32 {
        // SAFETY: `pending_events` is a valid, 4-byte-aligned `u32` field.
        unsafe {
            let ptr = self.field_ptr::<u32>(offset_of!(VcpuSharedState, pending_events));
            AtomicU32::from_ptr(ptr)
        }
    }

    /// Atomically clears `events` in `VcpuSharedState::pending_events`, if any of them is there.
    pub fn drop_events(&self, events: EventMask) {
        let pending = self.pending_events();
        if pending.load(Ordering::Relaxed) & events.bits() != 0 {
            pending.fetch_and(!events.bits(), Ordering::AcqRel);
        }
    }

    /// Calls `wait` while of all events only `wanted` can be pending, so that no other one ends the
    /// wait before it begins. The others are pending again after it.
    pub(crate) fn wait_only_for(&self, wanted: EventMask, wait: impl FnOnce()) {
        let pending = self.pending_events();
        let others = pending.fetch_and(wanted.bits(), Ordering::AcqRel) & !wanted.bits();
        wait();
        if others != 0 {
            pending.fetch_or(others, Ordering::AcqRel);
        }
    }

    /// Returns `VcpuSharedState::device_event_vcpu`, which only counts in the state of vCPU 0.
    pub(crate) fn device_event_vcpu(&self) -> usize {
        // SAFETY: `device_event_vcpu` is a valid, 4-byte-aligned `u32` field.
        unsafe {
            let ptr = self.field_ptr::<u32>(offset_of!(VcpuSharedState, device_event_vcpu));
            AtomicU32::from_ptr(ptr).load(Ordering::Relaxed) as usize
        }
    }

    /// Sets `VcpuSharedState::device_event_vcpu`.
    pub(crate) fn set_device_event_vcpu(&self, vcpu: usize) {
        // SAFETY: `device_event_vcpu` is a valid, 4-byte-aligned `u32` field.
        unsafe {
            let ptr = self.field_ptr::<u32>(offset_of!(VcpuSharedState, device_event_vcpu));
            AtomicU32::from_ptr(ptr).store(vcpu as u32, Ordering::Release);
        }
    }

    /// Returns the pointer that this view was made from.
    pub(crate) const fn as_ptr(&self) -> *mut VcpuSharedState {
        self.base
    }

    /// Sets (`1`) or clears (`0`) `VcpuSharedState::evt_masked`.
    pub fn set_evt_masked(&self, masked: bool) {
        // SAFETY: `evt_masked` is a valid, 4-byte-aligned `u32` field.
        unsafe {
            let ptr = self.field_ptr::<u32>(offset_of!(VcpuSharedState, evt_masked));
            AtomicU32::from_ptr(ptr).store(u32::from(masked), Ordering::Release);
        }
    }

    /// Returns `true` if `VcpuSharedState::evt_masked` is currently nonzero.
    pub fn evt_masked(&self) -> bool {
        // SAFETY: `evt_masked` is a valid, 4-byte-aligned `u32` field.
        unsafe {
            let ptr = self.field_ptr::<u32>(offset_of!(VcpuSharedState, evt_masked));
            AtomicU32::from_ptr(ptr).load(Ordering::Acquire) != 0
        }
    }

    fn read_time_and_tsc_with(&self, mut sample_tsc: impl FnMut() -> u64) -> (TimeSnapshot, u64) {
        // SAFETY: All field offsets come from `offset_of!(VcpuSharedState, _)`
        // and are naturally aligned inside the 64-byte-aligned struct.
        let (seq_ptr, mult_ptr, shift_ptr, epoch_raw_ptr, epoch_ns_ptr, wall_off_ptr) = unsafe {
            (
                self.field_ptr::<u32>(offset_of!(VcpuSharedState, seq)),
                self.field_ptr::<u32>(offset_of!(VcpuSharedState, tsc_mult)),
                self.field_ptr::<u32>(offset_of!(VcpuSharedState, tsc_shift)),
                self.field_ptr::<u64>(offset_of!(VcpuSharedState, tsc_epoch_raw)),
                self.field_ptr::<u64>(offset_of!(VcpuSharedState, monotonic_epoch_ns)),
                self.field_ptr::<u64>(offset_of!(VcpuSharedState, wall_offset_ns)),
            )
        };

        loop {
            // SAFETY: Pointers reference live, naturally aligned fields
            // accessed concurrently only via same-width atomics.
            let seq1 = unsafe { AtomicU32::from_ptr(seq_ptr) }.load(Ordering::Acquire);
            if (seq1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }

            let tsc_mult = unsafe { AtomicU32::from_ptr(mult_ptr) }.load(Ordering::Relaxed);
            let tsc_shift = unsafe { AtomicU32::from_ptr(shift_ptr) }.load(Ordering::Relaxed);
            let tsc_epoch_raw =
                unsafe { AtomicU64::from_ptr(epoch_raw_ptr) }.load(Ordering::Relaxed);
            let monotonic_epoch_ns =
                unsafe { AtomicU64::from_ptr(epoch_ns_ptr) }.load(Ordering::Relaxed);
            let wall_offset_ns =
                unsafe { AtomicU64::from_ptr(wall_off_ptr) }.load(Ordering::Relaxed) as i64;
            let tsc = sample_tsc();

            // Roach-motel guard: prevent preceding `Relaxed` payload loads and
            // the `RDTSC` sample from sinking past the `seq2` load.
            fence(Ordering::Acquire);
            let seq2 = unsafe { AtomicU32::from_ptr(seq_ptr) }.load(Ordering::Relaxed);
            if seq1 == seq2 {
                return (
                    TimeSnapshot {
                        tsc_mult,
                        tsc_shift,
                        tsc_epoch_raw,
                        monotonic_epoch_ns,
                        wall_offset_ns,
                    },
                    tsc,
                );
            }
            core::hint::spin_loop();
        }
    }

    /// Reads a consistent [`TimeSnapshot`] from [`VcpuSharedState`] using the
    /// seqlock protocol documented at the module level.
    ///
    /// Spins while `seq` is odd or changes between the initial `Acquire` load
    /// and the post-`fence(Ordering::Acquire)` `Relaxed` load.
    pub fn read_time_snapshot(&self) -> TimeSnapshot {
        self.read_time_and_tsc_with(|| 0).0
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

    /// Samples [`rdtsc`] **inside** the seqlock retry loop and returns the
    /// current monotonic timestamp in nanoseconds.
    ///
    /// Note: on non-bare-metal host targets [`rdtsc`] returns `0`, so this
    /// returns `monotonic_epoch_ns`.
    pub fn monotonic_ns(&self) -> u64 {
        let (snap, tsc) = self.read_time_and_tsc_with(rdtsc);
        scale_tsc_to_ns(
            tsc,
            snap.tsc_epoch_raw,
            snap.monotonic_epoch_ns,
            snap.tsc_mult,
            snap.tsc_shift,
        )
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

    /// Samples [`rdtsc`] **inside** the seqlock retry loop and returns the
    /// current wall-clock timestamp in nanoseconds, saturating negative results
    /// to `0`.
    ///
    /// Note: on non-bare-metal host targets [`rdtsc`] returns `0`, so the
    /// monotonic baseline equals `monotonic_epoch_ns`.
    pub fn wall_clock_ns(&self) -> u64 {
        let (snap, tsc) = self.read_time_and_tsc_with(rdtsc);
        let mono = scale_tsc_to_ns(
            tsc,
            snap.tsc_epoch_raw,
            snap.monotonic_epoch_ns,
            snap.tsc_mult,
            snap.tsc_shift,
        );
        apply_wall_offset(mono, snap.wall_offset_ns)
    }
}

/// Converts a raw `RDTSC` reading to monotonic nanoseconds by delegating to
/// [`hv_abi::VcpuSharedState::monotonic_ns_from_tsc`].
///
/// Single documented fallback policy:
/// - `tsc < epoch_raw`: delta saturates to `0` and `epoch_ns` is returned
///   (handled by `VcpuSharedState::monotonic_ns_from_tsc`).
/// - `shift >= 64` or `mult == 0`: returns `epoch_ns` without panicking
///   (prevents shift overflow and avoids treating an uninitialized `mult == 0`
///   page as a zeroed clock jump).
/// - `u64` overflow (`monotonic_ns_from_tsc` returns `None` when `shift < 64`):
///   saturates to `u64::MAX`.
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
    let mut state = VcpuSharedState::new();
    state.tsc_epoch_raw = epoch_raw;
    state.monotonic_epoch_ns = epoch_ns;
    state.tsc_mult = mult;
    state.tsc_shift = shift;
    match state.monotonic_ns_from_tsc(tsc) {
        Some(ns) => ns,
        None => u64::MAX,
    }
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

/// Reads the x86-64 time-stamp counter (`RDTSC`), bracketed by `LFENCE` on both
/// sides (`lfence; rdtsc; lfence`).
///
/// The leading `LFENCE` retires prior instructions (including seqlock payload
/// loads) before sampling `RDTSC`. The trailing `LFENCE` ensures the subsequent
/// `seq2` load cannot execute before `RDTSC` on x86-64 TSO, since
/// `fence(Ordering::Acquire)` emits no hardware instruction on x86-64.
///
/// `nomem` is intentionally omitted so LLVM cannot hoist `RDTSC` before the
/// preceding seqlock payload loads or sink it past the trailing `Acquire` fence
/// and `seq2` load inside `read_time_and_tsc_with`.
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
            "lfence",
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

fn halt_until_event_with(
    state: &VcpuStateView<'_>,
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
/// return to L2 execution (including if `hv_poll_or_halt` returns an error).
pub fn halt_until_event(state: &VcpuStateView<'_>) -> Result<(), HvStatus> {
    halt_until_event_with(state, hv_poll_or_halt)
}

/// Error returned by [`ack_snapshot_commit`] and [`renotify_snapshot_commit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckCommitError {
    /// Encoding, ring-occupancy, or DMA write failed **before** `head` was
    /// advanced; callers may safely retry [`ack_snapshot_commit`].
    Publish(FrameError),
    /// [`write_snap_ack`] already published the slot at `ack_dma_off` and
    /// advanced `head`, but `HvCall::SnapCommitAck` returned `status`.
    ///
    /// Do **not** call [`ack_snapshot_commit`] again for the same record (that
    /// would append a duplicate slot); retry notification with
    /// [`renotify_snapshot_commit`] using `ack_dma_off`.
    Hypercall { status: HvStatus, ack_dma_off: u32 },
}

impl From<FrameError> for AckCommitError {
    fn from(err: FrameError) -> Self {
        Self::Publish(err)
    }
}

impl From<AckCommitError> for FrameError {
    fn from(err: AckCommitError) -> Self {
        match err {
            AckCommitError::Publish(frame_err) => frame_err,
            AckCommitError::Hypercall { status, .. } => Self::from(status),
        }
    }
}

impl fmt::Display for AckCommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Publish(err) => write!(f, "failed to publish SnapAck: {err}"),
            Self::Hypercall {
                status,
                ack_dma_off,
            } => write!(
                f,
                "SnapCommitAck failed ({status:?}) for already-published slot offset {ack_dma_off:#x}"
            ),
        }
    }
}

impl core::error::Error for AckCommitError {}

fn ack_snapshot_commit_with<D: UntypedSliceOps + ?Sized>(
    dma: &D,
    ack: &SnapAck,
    notify: impl FnOnce(u32) -> Result<(), HvStatus>,
) -> Result<u32, AckCommitError> {
    let ack_dma_off = write_snap_ack(dma, ack)?;
    notify(ack_dma_off).map_err(|status| AckCommitError::Hypercall {
        status,
        ack_dma_off,
    })?;
    Ok(ack_dma_off)
}

/// Encodes `ack` into [`hv_abi::arena::SNAP_CTRL_G2P_RING`] and notifies
/// Partition 0 via [`hv_snap_commit_ack`], returning the published slot's
/// `ack_dma_off` on success.
///
/// If `hv_snap_commit_ack` returns an error after [`write_snap_ack`] advances
/// `head`, `head` remains advanced because Partition 0 may already have
/// observed the published slot (matching `frame_api::VerifiedFrame`), and the
/// error returns [`AckCommitError::Hypercall`] carrying `ack_dma_off` so the
/// caller can retry via [`renotify_snapshot_commit`] without double-publishing.
pub fn ack_snapshot_commit<D: UntypedSliceOps + ?Sized>(
    dma: &D,
    ack: &SnapAck,
) -> Result<u32, AckCommitError> {
    ack_snapshot_commit_with(dma, ack, hv_snap_commit_ack)
}

/// Retries `HvCall::SnapCommitAck` for a `SnapAck` slot already published at
/// `ack_dma_off` without advancing `head` or duplicating the ring record.
pub fn renotify_snapshot_commit(ack_dma_off: u32) -> Result<(), AckCommitError> {
    hv_snap_commit_ack(ack_dma_off).map_err(|status| AckCommitError::Hypercall {
        status,
        ack_dma_off,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::thread;

    use hv_abi::{snap_ctrl_g2p_slot_offset, EV_SNAP_DOORBELL, EV_TIMER, EV_VIRTIO_BLK};

    use crate::dma::test_util::AlignedBuf;
    use crate::dma::{OstdDmaRegion, G2P_HEAD_OFF};
    use crate::layout::test_helpers::valid_boot_info;

    use super::*;

    #[test]
    fn vcpu_state_view_validates_pointers_and_gpa_split() {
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

        let split = GpaSplit::from_boot_info(&valid_boot_info()).unwrap();
        let from_split = unsafe { VcpuStateView::from_gpa_split(&split) }.unwrap();
        assert_eq!(from_split.base as u64, split.vcpu_shared_state_gpa());
    }

    #[test]
    fn take_pending_events_swaps_atomically_and_truncates_unknown_bits() {
        let backing = VcpuStateBacking::new();
        let view = backing.view();

        assert_eq!(view.take_pending_events(), EventMask::EMPTY);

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
    fn concurrent_raise_and_take_events_never_lose_bits() {
        let backing = Arc::new(VcpuStateBacking::new());
        let done = Arc::new(AtomicBool::new(false));
        let bits = [
            EventMask::TIMER,
            EventMask::VIRTIO_BLK,
            EventMask::VIRTIO_NET,
            EventMask::SNAP_DOORBELL,
            EventMask::VCPU,
        ];

        let mut writers = std::vec::Vec::new();
        for bit in bits {
            let b = Arc::clone(&backing);
            writers.push(thread::spawn(move || {
                for _ in 0..25_000 {
                    b.raise_events(bit);
                }
            }));
        }

        let reader_backing = Arc::clone(&backing);
        let reader_done = Arc::clone(&done);
        let reader = thread::spawn(move || {
            let view = reader_backing.view();
            let mut seen = EventMask::EMPTY;
            while !reader_done.load(Ordering::Acquire) {
                seen |= view.take_pending_events();
            }
            seen |= view.take_pending_events();
            seen
        });

        for w in writers {
            w.join().expect("writer panicked");
        }
        done.store(true, Ordering::Release);
        let seen = reader.join().expect("reader panicked");
        assert_eq!(seen, EventMask::ALL_VALID);
        assert_eq!(backing.view().take_pending_events(), EventMask::EMPTY);
    }

    #[test]
    fn evt_masked_get_set_and_halt_transition() {
        let backing = VcpuStateBacking::new();
        let view = backing.view();

        assert!(!view.evt_masked());
        view.set_evt_masked(true);
        assert!(view.evt_masked());

        let mut saw_masked_during_poll = true;
        let res = halt_until_event_with(&view, || {
            saw_masked_during_poll = view.evt_masked();
            Ok(())
        });
        assert_eq!(res, Ok(()));
        assert!(!saw_masked_during_poll);
        assert!(view.evt_masked());

        view.set_evt_masked(false);
        let res = halt_until_event_with(&view, || {
            assert!(!view.evt_masked());
            Err(HvStatus::Ebusy)
        });
        assert_eq!(res, Err(HvStatus::Ebusy));
        assert!(!view.evt_masked());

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
        let mut bad = None;
        for _ in 0..100_000 {
            let snap = view.read_time_snapshot();
            if snap != pair_a && snap != pair_b {
                bad = Some(snap);
                break;
            }
        }
        done.store(true, Ordering::Relaxed);
        writer.join().expect("writer thread panicked");
        assert_eq!(bad, None, "observed torn TimeSnapshot");
    }

    #[test]
    fn read_time_and_tsc_resamples_tsc_on_retry() {
        let backing = VcpuStateBacking::new();
        let pair1 = TimeSnapshot {
            tsc_mult: 1,
            tsc_shift: 0,
            tsc_epoch_raw: 100,
            monotonic_epoch_ns: 1_000,
            wall_offset_ns: 0,
        };
        let pair2 = TimeSnapshot {
            tsc_mult: 2,
            tsc_shift: 0,
            tsc_epoch_raw: 200,
            monotonic_epoch_ns: 2_000,
            wall_offset_ns: 0,
        };
        backing.write_time_snapshot(&pair1);

        let view = backing.view();
        let mut calls = 0u64;
        let (snap, tsc) = view.read_time_and_tsc_with(|| {
            calls += 1;
            if calls == 1 {
                backing.write_time_snapshot(&pair2);
                111
            } else {
                222
            }
        });
        assert_eq!(calls, 2);
        assert_eq!(snap, pair2);
        assert_eq!(tsc, 222);
    }

    #[test]
    fn scale_tsc_to_ns_fixed_point_skew_overflow_and_guards() {
        let mult = 1u32 << 31;
        let shift = 32;
        assert_eq!(scale_tsc_to_ns(1_000, 1_000, 5_000, mult, shift), 5_000);
        assert_eq!(scale_tsc_to_ns(1_200, 1_000, 5_000, mult, shift), 5_100);
        assert_eq!(scale_tsc_to_ns(900, 1_000, 5_000, mult, shift), 5_000);
        assert_eq!(
            scale_tsc_to_ns(1_000 + (1u64 << 40), 1_000, 5_000, mult, shift),
            5_000 + (1u64 << 39)
        );
        assert_eq!(scale_tsc_to_ns(1u64 << 63, 0, 10, 2, 63), 12);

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
        assert_eq!(view.monotonic_ns(), 1_000);
        assert_eq!(view.wall_clock_ns(), 0);
    }

    #[test]
    fn ack_snapshot_commit_returns_offset_on_hypercall_error_for_renotify() {
        let mut buf = AlignedBuf::<0x4000>::zeroed();
        OstdDmaRegion::with_atomic_slice(buf.as_mut_slice(), |dma| {
            let ack = SnapAck::committed([0x22; 16], 7, 42, [0x33; 64]);
            let mut seen_off = None;
            let mut seen_head_during_notify = None;
            let res = ack_snapshot_commit_with(dma, &ack, |off| {
                seen_off = Some(off);
                seen_head_during_notify = dma.load_u32_acquire(G2P_HEAD_OFF).ok();
                Ok(())
            });
            let expected_slot0 = snap_ctrl_g2p_slot_offset(0) as u32;
            assert_eq!(res, Ok(expected_slot0));
            assert_eq!(seen_off, Some(expected_slot0));
            assert_eq!(seen_head_during_notify, Some(1));

            // Error from hypercall keeps `head` advanced and returns `ack_dma_off`.
            let ack2 = SnapAck::committed([0x22; 16], 8, 43, [0x44; 64]);
            let expected_slot1 = snap_ctrl_g2p_slot_offset(1) as u32;
            let res2 = ack_snapshot_commit_with(dma, &ack2, |_| Err(HvStatus::Ebusy));
            assert_eq!(
                res2,
                Err(AckCommitError::Hypercall {
                    status: HvStatus::Ebusy,
                    ack_dma_off: expected_slot1,
                })
            );
            assert_eq!(
                FrameError::from(res2.unwrap_err()),
                FrameError::Hypercall(HvStatus::Ebusy)
            );
            assert_eq!(dma.load_u32_acquire(G2P_HEAD_OFF), Ok(2));

            // Retrying via `renotify_snapshot_commit` does NOT advance `head`.
            assert_eq!(
                renotify_snapshot_commit(expected_slot1),
                Err(AckCommitError::Hypercall {
                    status: HvStatus::Enosys,
                    ack_dma_off: expected_slot1,
                })
            );
            assert_eq!(dma.load_u32_acquire(G2P_HEAD_OFF), Ok(2));

            // Publish failure returns `AckCommitError::Publish` without advancing `head`.
            let mut bad_skipped = SnapAck::skipped([0; 16]);
            bad_skipped.txg = 1;
            assert_eq!(
                ack_snapshot_commit(dma, &bad_skipped),
                Err(AckCommitError::Publish(FrameError::InvalidRecord))
            );
            assert_eq!(dma.load_u32_acquire(G2P_HEAD_OFF), Ok(2));

            // Host wrapper delegates to stub hypercall returning Enosys + slot offset.
            let expected_slot2 = snap_ctrl_g2p_slot_offset(2) as u32;
            assert_eq!(
                ack_snapshot_commit(dma, &SnapAck::skipped([0; 16])),
                Err(AckCommitError::Hypercall {
                    status: HvStatus::Enosys,
                    ack_dma_off: expected_slot2,
                })
            );
            assert_eq!(dma.load_u32_acquire(G2P_HEAD_OFF), Ok(3));
        })
        .unwrap();
    }
}
