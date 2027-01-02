//! Guest frame initialization, [`VerifiedFrame`] wiring, and bare-metal entry
//! glue (`ostd-hv`).
//!
//! Downstream guest kernel binaries (such as `LX18`) define their own
//! `#[no_mangle] pub extern "C" fn _start(boot_info_ptr: *const BootInfo) -> !`
//! and pass their Rust entry callback directly to `boot_with_entry`. Keeping
//! both `_start` and `#[panic_handler]` out of this library crate avoids symbol
//! conflicts across tests and guest binaries, and avoids any global mutable
//! entry-hook state or function-pointer transmutation.
//!
//! # Infallible [`VerifiedFrame`] Method Error Policy
//!
//! Several [`VerifiedFrame`] methods return `()` while their underlying
//! hypercalls return `Result<_, HvStatus>`:
//! - [`VerifiedFrame::dma_notify`]: invokes [`hv_dma_notify`]; `DmaNotify` is a
//!   coalesced best-effort doorbell hint, so hypercall errors (including
//!   `HvStatus::Enosys` on host builds) are ignored rather than panicking.
//! - [`VerifiedFrame::arm_timer`]: invokes [`hv_set_timer`]; hypercall errors
//!   (including `HvStatus::Enosys` on host builds) are ignored rather than
//!   panicking.
//! - [`VerifiedFrame::halt_until_event`][]: invokes
//!   [`crate::events_time::halt_until_event`], which clears `evt_masked` across
//!   `hv_poll_or_halt` and restores the entry mask state on return (including on
//!   error); any hypercall error is ignored after restoration.
//! - [`VerifiedFrame::ack_snapshot_commit`][]: delegates to
//!   [`crate::events_time::ack_snapshot_commit`]. Publish/encode/ring-full
//!   errors fail before advancing `head`; post-publish hypercall errors leave
//!   `head` advanced (matching [`VerifiedFrame`]) and map via
//!   `From<AckCommitError> for FrameError`. Callers needing `ack_dma_off` to
//!   retry notification without double-publishing call
//!   [`crate::events_time::ack_snapshot_commit`] and
//!   [`crate::events_time::renotify_snapshot_commit`] directly.

use frame_api::{EventMask, FrameError, VerifiedFrame};
use hv_abi::{BootInfo, SnapAck};

use crate::dma::{OstdBlkDmaRegion, OstdDmaRegion, OstdNetDmaRegion, OstdUserDmaRegion};
use crate::events_time::{ack_snapshot_commit, halt_until_event, VcpuStateView};
use crate::hypercalls::{hv_dma_notify, hv_set_timer};
use crate::layout::{FrameBootError, GpaSplit};
use crate::userspace::OstdUserSpace;
use crate::vcpus::VcpuStates;

/// Initialized trusted guest frame joining the validated [`BootInfo`] page,
/// [`GpaSplit`], [`OstdUserSpace`], [`OstdDmaRegion`], and [`VcpuStateView`].
///
/// Intentionally neither `Copy` nor `Clone` so ownership of `MMU_BATCH_STAGING`
/// and the backing shared-memory handles cannot be duplicated.
#[derive(Debug)]
pub struct OstdFrame {
    boot_info: BootInfo,
    gpa_split: GpaSplit,
    user_space: OstdUserSpace<'static>,
    dma_region: OstdDmaRegion,
    vcpus: VcpuStates<'static>,
}

impl OstdFrame {
    /// Constructs an [`OstdFrame`] from validated [`BootInfo`] and pre-built
    /// component handles.
    ///
    /// Calls [`validate_boot_info`] so `boot_info` and `gpa_split` cannot
    /// diverge.
    ///
    /// # Safety
    ///
    /// `user_space`, `dma_region`, and `vcpu_state` must refer to live, valid,
    /// properly aligned memory corresponding to `boot_info`'s static GPA
    /// partition and obeying same-width atomic access rules.
    pub unsafe fn from_parts(
        boot_info: &BootInfo,
        user_space: OstdUserSpace<'static>,
        dma_region: OstdDmaRegion,
        vcpu_state: VcpuStateView<'static>,
    ) -> Result<Self, FrameBootError> {
        let gpa_split = validate_boot_info(boot_info)?;
        Ok(Self {
            boot_info: *boot_info,
            gpa_split,
            user_space,
            dma_region,
            // SAFETY: Caller guarantees that `vcpu_state` refers to valid memory.
            vcpus: unsafe { VcpuStates::from_ptr(vcpu_state.as_ptr(), 1) },
        })
    }

    /// Returns the validated [`BootInfo`] page copied during initialization.
    pub const fn boot_info(&self) -> &BootInfo {
        &self.boot_info
    }

    /// Returns the validated three-way static [`GpaSplit`].
    pub const fn gpa_split(&self) -> &GpaSplit {
        &self.gpa_split
    }

    /// Consumes this [`OstdFrame`] and splits `[STATIC_DMA_ARENA]` into
    /// byte-disjoint, non-`Copy`, non-`Clone` handles:
    /// - [`OstdUserFrame`]: implements [`VerifiedFrame`] over
    ///   [`OstdUserDmaRegion`] (rejecting `VIRTIO_BLK_RING`/`VIRTIO_BLK_DATA`).
    /// - [`OstdBlkDmaRegion`]: permits ONLY `VIRTIO_BLK_RING` and `VIRTIO_BLK_DATA`.
    /// - [`OstdBlkTransport`]: rings `hv_dma_notify` and waits via
    ///   [`crate::events_time::halt_until_event`] (preserving `evt_masked`).
    pub fn into_blk_split(self) -> (OstdUserFrame, OstdBlkDmaRegion, OstdBlkTransport) {
        let (user_dma, blk_dma) = self.dma_region.into_blk_split();
        let user_frame = OstdUserFrame {
            boot_info: self.boot_info,
            gpa_split: self.gpa_split,
            user_space: self.user_space,
            dma_region: user_dma,
            vcpus: self.vcpus,
        };
        let transport = OstdBlkTransport { vcpus: self.vcpus };
        (user_frame, blk_dma, transport)
    }

    /// Consumes this [`OstdFrame`] and splits `[STATIC_DMA_ARENA]` into
    /// byte-disjoint handles for user/control DMA, `virtio-blk`, and `virtio-net`.
    pub fn into_blk_net_split(
        self,
    ) -> (
        OstdUserFrame,
        OstdBlkDmaRegion,
        OstdBlkTransport,
        OstdNetDmaRegion,
    ) {
        let (user_dma, blk_dma, net_dma) = self.dma_region.into_blk_net_split();
        let user_frame = OstdUserFrame {
            boot_info: self.boot_info,
            gpa_split: self.gpa_split,
            user_space: self.user_space,
            dma_region: user_dma,
            vcpus: self.vcpus,
        };
        let transport = OstdBlkTransport { vcpus: self.vcpus };
        (user_frame, blk_dma, transport, net_dma)
    }
}

/// Guest frame handle produced by [`OstdFrame::into_blk_split`] whose DMA
/// region ([`OstdUserDmaRegion`]) is strictly byte-disjoint from
/// `VIRTIO_BLK_RING` and `VIRTIO_BLK_DATA`.
#[derive(Debug)]
pub struct OstdUserFrame {
    boot_info: BootInfo,
    gpa_split: GpaSplit,
    user_space: OstdUserSpace<'static>,
    dma_region: OstdUserDmaRegion,
    vcpus: VcpuStates<'static>,
}

impl OstdUserFrame {
    /// Returns the validated [`BootInfo`] page copied during initialization.
    pub const fn boot_info(&self) -> &BootInfo {
        &self.boot_info
    }

    /// Returns the validated three-way static [`GpaSplit`].
    pub const fn gpa_split(&self) -> &GpaSplit {
        &self.gpa_split
    }

    /// Consumes `self` into its disjoint components so `agent-kernel` can wrap
    /// [`OstdUserSpace`] with a heap-backed shadow translation map exceeding
    /// [`crate::USER_SHADOW_MAP_CAPACITY`] (`256` pages).
    pub fn into_parts(
        self,
    ) -> (
        BootInfo,
        OstdUserSpace<'static>,
        OstdUserDmaRegion,
        VcpuStates<'static>,
    ) {
        (self.boot_info, self.user_space, self.dma_region, self.vcpus)
    }
}

impl VerifiedFrame for OstdUserFrame {
    type UserSpace = OstdUserSpace<'static>;
    type DmaRegion = OstdUserDmaRegion;

    fn boot_info(&self) -> &BootInfo {
        &self.boot_info
    }

    fn user_space(&self) -> &Self::UserSpace {
        &self.user_space
    }

    fn user_space_mut(&mut self) -> &mut Self::UserSpace {
        &mut self.user_space
    }

    fn dma_region(&self) -> &Self::DmaRegion {
        &self.dma_region
    }

    fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
        &mut self.dma_region
    }

    fn take_pending_events(&mut self) -> EventMask {
        self.vcpus.current().take_pending_events()
    }

    fn set_events_masked(&mut self, masked: bool) {
        self.vcpus.current().set_evt_masked(masked);
    }

    fn dma_notify(&mut self, dev_queue_mask: u32) {
        let _ = hv_dma_notify(dev_queue_mask);
    }

    fn arm_timer(&mut self, deadline_ns: u64) {
        let _ = hv_set_timer(deadline_ns);
    }

    fn monotonic_ns(&self) -> u64 {
        self.vcpus.current().monotonic_ns()
    }

    fn wall_clock_ns(&self) -> u64 {
        self.vcpus.current().wall_clock_ns()
    }

    fn halt_until_event(&mut self) {
        let _ = halt_until_event(&self.vcpus.current());
    }

    fn ack_snapshot_commit(&mut self, ack: &SnapAck) -> Result<(), FrameError> {
        ack_snapshot_commit(&self.dma_region, ack)
            .map(|_| ())
            .map_err(FrameError::from)
    }
}

/// `virtio-blk` doorbell and lost-wakeup-free halt transport produced by
/// [`OstdFrame::into_blk_split`].
///
/// Uses [`crate::events_time::halt_until_event`] rather than bare
/// `hv_poll_or_halt` so `evt_masked` is cleared across the wait and restored
/// on return (including on error).
#[derive(Debug)]
pub struct OstdBlkTransport {
    vcpus: VcpuStates<'static>,
}

impl OstdBlkTransport {
    /// Rings the coalesced doorbell hypercall (`HvCall::DmaNotify`).
    pub fn notify_queue(&mut self, dev_queue_mask: u32) {
        let _ = hv_dma_notify(dev_queue_mask);
    }

    /// Forgets that a request has been completed.
    pub fn clear_event(&mut self) {
        self.vcpus.current().drop_events(EventMask::VIRTIO_BLK);
    }

    /// Waits until a request is completed, or has been since [`Self::clear_event`]. Can end
    /// earlier.
    pub fn wait_for_event(&mut self) {
        let state = self.vcpus.current();
        state.wait_only_for(EventMask::VIRTIO_BLK, || {
            let _ = halt_until_event(&state);
        });
    }
}

#[cfg(feature = "agent-kernel")]
impl virtio_guest::BlkTransport for OstdBlkTransport {
    fn notify(&mut self, dev_queue_mask: u32) {
        self.notify_queue(dev_queue_mask);
    }

    fn clear_event(&mut self) {
        OstdBlkTransport::clear_event(self);
    }

    fn wait(&mut self) {
        self.wait_for_event();
    }
}

impl VerifiedFrame for OstdFrame {
    type UserSpace = OstdUserSpace<'static>;
    type DmaRegion = OstdDmaRegion;

    fn boot_info(&self) -> &BootInfo {
        &self.boot_info
    }

    fn user_space(&self) -> &Self::UserSpace {
        &self.user_space
    }

    fn user_space_mut(&mut self) -> &mut Self::UserSpace {
        &mut self.user_space
    }

    fn dma_region(&self) -> &Self::DmaRegion {
        &self.dma_region
    }

    fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
        &mut self.dma_region
    }

    fn take_pending_events(&mut self) -> EventMask {
        self.vcpus.current().take_pending_events()
    }

    fn set_events_masked(&mut self, masked: bool) {
        self.vcpus.current().set_evt_masked(masked);
    }

    fn dma_notify(&mut self, dev_queue_mask: u32) {
        // See module docs: coalesced doorbell errors are ignored (infallible trait method).
        let _ = hv_dma_notify(dev_queue_mask);
    }

    fn arm_timer(&mut self, deadline_ns: u64) {
        // See module docs: timer hypercall errors are ignored (infallible trait method).
        let _ = hv_set_timer(deadline_ns);
    }

    fn monotonic_ns(&self) -> u64 {
        self.vcpus.current().monotonic_ns()
    }

    fn wall_clock_ns(&self) -> u64 {
        self.vcpus.current().wall_clock_ns()
    }

    fn halt_until_event(&mut self) {
        // See module docs: clears `evt_masked` across `hv_poll_or_halt` and restores
        // it on return (including errors); errors are ignored after restoration.
        let _ = halt_until_event(&self.vcpus.current());
    }

    fn ack_snapshot_commit(&mut self, ack: &SnapAck) -> Result<(), FrameError> {
        // See module docs: leaves `head` advanced on post-publish hypercall error;
        // callers needing `ack_dma_off` for `renotify_snapshot_commit` call
        // `events_time::ack_snapshot_commit` directly.
        ack_snapshot_commit(&self.dma_region, ack)
            .map(|_| ())
            .map_err(FrameError::from)
    }
}

/// Validates `boot_info` and returns its derived [`GpaSplit`] without binding
/// any raw pointers.
///
/// This helper is pure safe Rust and testable on the host.
pub fn validate_boot_info(boot_info: &BootInfo) -> Result<GpaSplit, FrameBootError> {
    GpaSplit::from_boot_info(boot_info)
}

/// Validates `boot_info` and constructs an [`OstdFrame`] bound to its
/// identity-mapped (`VA == GPA`) static segments.
///
/// # Safety
///
/// Must be called inside the guest kernel ASID where `boot_info`'s
/// `dma_arena`, `user_untyped`, and `vcpu_shared_state_gpa` are identity-mapped
/// (`VA == GPA`), remain valid for the lifetime of the program, and obey the
/// same-width atomic access requirements of [`OstdDmaRegion`],
/// [`OstdUserSpace`], and [`VcpuStateView`].
pub unsafe fn init_from_boot_info(boot_info: &BootInfo) -> Result<OstdFrame, FrameBootError> {
    let gpa_split = validate_boot_info(boot_info)?;
    // SAFETY: Caller guarantees the identity-mapped segments remain valid for
    // `'static` and follow same-width atomic access rules.
    let dma_region = unsafe { OstdDmaRegion::from_gpa_split(&gpa_split) }
        .map_err(|_| FrameBootError::InvalidLayout)?;
    let vcpus = unsafe { VcpuStates::from_boot_info(boot_info, &gpa_split) }
        .map_err(|_| FrameBootError::InvalidLayout)?;
    let us_vcpu_state = unsafe { VcpuStateView::from_gpa_split(&gpa_split) }
        .map_err(|_| FrameBootError::InvalidLayout)?;
    let user_space = unsafe { OstdUserSpace::from_gpa_split(&gpa_split, us_vcpu_state) }
        .map_err(|_| FrameBootError::InvalidLayout)?;

    Ok(OstdFrame {
        boot_info: *boot_info,
        gpa_split,
        user_space,
        dma_region,
        vcpus,
    })
}

/// Validates `boot_info`, initializes [`OstdFrame`], and invokes `entry`.
///
/// If `boot_info` fails validation, returns the [`FrameBootError`] without
/// invoking `entry`.
///
/// # Safety
///
/// Same identity-mapped segment preconditions as [`init_from_boot_info`].
pub unsafe fn boot_from_ref(
    boot_info: &BootInfo,
    entry: fn(&mut OstdFrame) -> Result<(), FrameBootError>,
) -> Result<(), FrameBootError> {
    // SAFETY: Caller upholds `init_from_boot_info` preconditions.
    let mut frame = unsafe { init_from_boot_info(boot_info) }?;
    entry(&mut frame)
}

/// Function pointer type invoked by `boot_with_entry` once [`BootInfo`]
/// validation succeeds on bare metal.
pub type GuestEntryFn = fn(OstdFrame) -> !;

/// Bare-metal guest boot helper invoked from a binary's own
/// `#[no_mangle] pub extern "C" fn _start(boot_info_ptr: *const BootInfo) -> !`.
///
/// Validates alignment and non-nullness of `boot_info_ptr`, initializes
/// [`OstdFrame`] via [`init_from_boot_info`], and transfers control directly to
/// `entry`. If `boot_info_ptr` is null, misaligned, or fails validation, yields
/// indefinitely via [`crate::hypercalls::hv_poll_or_halt`].
///
/// # Safety
///
/// - If non-null and properly aligned, `boot_info_ptr` must point to a valid,
///   initialized, readable [`BootInfo`] page for the duration of the initial read.
/// - If `boot_info` passes validation, its `dma_arena`, `user_untyped`, and
///   `vcpu_shared_state_gpa` must be identity-mapped (`VA == GPA`) in `asid = 0`
///   and satisfy [`init_from_boot_info`]'s lifetime and same-width atomic contract.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub unsafe fn boot_with_entry(boot_info_ptr: *const BootInfo, entry: GuestEntryFn) -> ! {
    if !boot_info_ptr.is_null() && boot_info_ptr.is_aligned() {
        // SAFETY: Caller guarantees a non-null, aligned `boot_info_ptr` references
        // a live, initialized, readable `BootInfo` page, and that its validated
        // segments satisfy `init_from_boot_info`.
        let boot_info = unsafe { &*boot_info_ptr };
        if let Ok(frame) = unsafe { init_from_boot_info(boot_info) } {
            entry(frame);
        }
    }
    idle_halt_loop()
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn idle_halt_loop() -> ! {
    loop {
        let _ = crate::hypercalls::hv_poll_or_halt();
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    use frame_api::{UntypedSliceOps, VmSpaceOps};
    use hv_abi::{
        snap_ctrl_g2p_slot_offset, BootInfoError, HvStatus, MMU_BATCH_STAGING,
        MMU_BATCH_STAGING_CAPACITY, PAGE_SIZE, SNAP_ACK_LEN,
    };

    use crate::dma::G2P_HEAD_OFF;
    use crate::events_time::{TimeSnapshot, VcpuStateBacking};
    use crate::layout::test_helpers::valid_boot_info;

    use super::*;

    static ENTRY_CALLED: AtomicBool = AtomicBool::new(false);

    #[repr(C, align(4096))]
    struct PageAlignedBuf<const N: usize>([AtomicU8; N]);

    impl<const N: usize> PageAlignedBuf<N> {
        fn zeroed() -> std::boxed::Box<Self> {
            #[allow(clippy::declare_interior_mutable_const)]
            const ZERO: AtomicU8 = AtomicU8::new(0);
            std::boxed::Box::new(Self([ZERO; N]))
        }

        fn as_mut_ptr(&mut self) -> *mut u8 {
            self.0.as_mut_ptr().cast::<u8>()
        }
    }

    fn record_entry(frame: &mut OstdFrame) -> Result<(), FrameBootError> {
        ENTRY_CALLED.store(true, Ordering::SeqCst);
        assert_eq!(frame.gpa_split().dma_arena().1, 16 * 1024 * 1024);
        Ok(())
    }

    fn forbid_entry(_frame: &mut OstdFrame) -> Result<(), FrameBootError> {
        panic!("entry callback must not run on invalid BootInfo");
    }

    #[test]
    fn validate_boot_info_accepts_valid_and_rejects_invalid() {
        let bi = valid_boot_info();
        let split = validate_boot_info(&bi).expect("valid boot info");
        assert_eq!(split.dma_arena().1, 16 * 1024 * 1024);

        let mut bad = valid_boot_info();
        bad.version = 99;
        assert_eq!(
            validate_boot_info(&bad),
            Err(FrameBootError::BootInfo(BootInfoError::BadVersion))
        );
    }

    #[test]
    fn init_from_boot_info_succeeds_for_valid_page() {
        let bi = valid_boot_info();
        // Inspect metadata only; do not dereference simulated GPAs on the host.
        let frame = unsafe { init_from_boot_info(&bi) }.expect("valid boot info");
        assert_eq!(frame.boot_info(), &bi);
        assert_eq!(
            frame.gpa_split().kernel_typed(),
            (bi.kernel_typed_base, bi.kernel_typed_len)
        );
        assert_eq!(
            frame.gpa_split().dma_arena(),
            (bi.dma_arena_base, bi.dma_arena_len)
        );
        assert_eq!(
            frame.gpa_split().user_untyped(),
            (bi.user_untyped_base, bi.user_untyped_len)
        );
        assert_eq!(
            frame.gpa_split().vcpu_shared_state_gpa(),
            bi.vcpu_shared_state_gpa
        );
        assert_eq!(
            frame.user_space().untyped_ram_range(),
            (bi.user_untyped_base, bi.user_untyped_len)
        );
        assert_eq!(frame.dma_region().len(), bi.dma_arena_len as usize);
    }

    #[test]
    fn init_from_boot_info_propagates_validation_error() {
        let mut bi = valid_boot_info();
        bi.version = 99;
        assert_eq!(
            unsafe { init_from_boot_info(&bi) }.unwrap_err(),
            FrameBootError::BootInfo(BootInfoError::BadVersion)
        );
    }

    #[test]
    fn boot_from_ref_invokes_entry_only_for_valid_boot_info() {
        ENTRY_CALLED.store(false, Ordering::SeqCst);
        let valid = valid_boot_info();
        assert_eq!(unsafe { boot_from_ref(&valid, record_entry) }, Ok(()));
        assert!(ENTRY_CALLED.load(Ordering::SeqCst));

        let mut invalid = valid_boot_info();
        invalid.magic = 0;
        assert_eq!(
            unsafe { boot_from_ref(&invalid, forbid_entry) },
            Err(FrameBootError::BootInfo(BootInfoError::BadMagic))
        );
    }

    #[test]
    fn verified_frame_trait_methods_work_on_live_host_backed_frame() {
        let bi = valid_boot_info();
        let mut dma_buf = PageAlignedBuf::<0x4000>::zeroed();
        let mut untyped_buf = PageAlignedBuf::<{ 2 * PAGE_SIZE as usize }>::zeroed();
        let backing = std::boxed::Box::new(VcpuStateBacking::new());
        let backing_ptr = backing.as_ptr();

        let dma_region =
            unsafe { OstdDmaRegion::from_raw_parts(dma_buf.as_mut_ptr(), 0x4000) }.unwrap();
        let staging_ptr = dma_buf.as_mut_ptr();
        let frame_view = unsafe { VcpuStateView::from_ptr(backing_ptr) }.unwrap();
        let us_view = unsafe { VcpuStateView::from_ptr(backing_ptr) }.unwrap();
        let user_space = unsafe {
            OstdUserSpace::from_raw_parts(
                bi.user_untyped_base,
                untyped_buf.as_mut_ptr(),
                2 * PAGE_SIZE as usize,
                staging_ptr,
                MMU_BATCH_STAGING.offset as u32,
                MMU_BATCH_STAGING_CAPACITY,
                us_view,
            )
        }
        .unwrap();

        let mut frame =
            unsafe { OstdFrame::from_parts(&bi, user_space, dma_region, frame_view) }.unwrap();

        // Exercise through a generic `VerifiedFrame` bound (simulating a safe crate).
        fn exercise<F: VerifiedFrame>(f: &mut F, backing: &VcpuStateBacking, bi: &BootInfo) {
            assert_eq!(f.boot_info(), bi);

            // Events & mask
            backing.raise_events(EventMask::TIMER | EventMask::VIRTIO_BLK);
            assert_eq!(
                f.take_pending_events(),
                EventMask::TIMER | EventMask::VIRTIO_BLK
            );
            assert_eq!(f.take_pending_events(), EventMask::EMPTY);

            f.set_events_masked(true);
            assert!(backing.view().evt_masked());
            // Host stub returns Enosys; infallible halt must still restore evt_masked.
            f.halt_until_event();
            assert!(backing.view().evt_masked());
            f.set_events_masked(false);
            assert!(!backing.view().evt_masked());

            // Infallible hypercall wrappers ignore host Enosys without panicking.
            f.dma_notify(0x3);
            f.arm_timer(123_456);

            // Clocks
            backing.write_time_snapshot(&TimeSnapshot {
                tsc_mult: 1,
                tsc_shift: 0,
                tsc_epoch_raw: 0,
                monotonic_epoch_ns: 9_000,
                wall_offset_ns: 1_000,
            });
            assert_eq!(f.monotonic_ns(), 9_000);
            assert_eq!(f.wall_clock_ns(), 10_000);

            // User space untyped accessor through trait
            let base = f.user_space().untyped_ram_range().0;
            f.user_space_mut().zero_untyped_page(base).unwrap();
            f.user_space_mut()
                .write_untyped(base + 8, &[1, 2, 3, 4])
                .unwrap();
            let mut out = [0u8; 4];
            f.user_space().read_untyped(base + 8, &mut out).unwrap();
            assert_eq!(out, [1, 2, 3, 4]);

            // DMA region through trait
            f.dma_region_mut()
                .store_u32_release(0x3000, 0xCAFE_BABE)
                .unwrap();
            assert_eq!(f.dma_region().load_u32_acquire(0x3000), Ok(0xCAFE_BABE));

            // SnapAck publishes slot and advances head even though host stub returns Enosys.
            let ack = SnapAck::committed([0x44; 16], 1, 2, [0x55; 64]);
            assert_eq!(
                f.ack_snapshot_commit(&ack),
                Err(FrameError::Hypercall(HvStatus::Enosys))
            );
            assert_eq!(f.dma_region().load_u32_acquire(G2P_HEAD_OFF), Ok(1));
            let mut raw = [0u8; SNAP_ACK_LEN];
            f.dma_region()
                .read_bytes(snap_ctrl_g2p_slot_offset(0), &mut raw)
                .unwrap();
            assert_eq!(SnapAck::decode(&raw), Ok(ack));
        }

        exercise(&mut frame, &backing, &bi);
    }
}
