//! Virtio 1.2 `EVENT_IDX` notification suppression and halt re-check protocol.
//!
//! Implements the wrapping threshold test (Virtio 1.2 §2.7.7 / §2.7.10) and the
//! symmetric guest-side memory-ordering protocol from `docs/skyuos-design.md` §7.1:
//!
//! - **Guest → Partition 0 (publish):** write `avail.idx` with `Release` ordering,
//!   execute `UntypedSliceOps::fence_seq_cst`, then `Acquire`-load `used.avail_event`
//!   and evaluate [`need_event`]`(avail_event, new_idx, old_idx)` to decide whether
//!   to ring `HvCall::DmaNotify`.
//! - **Partition 0 → Guest (halt re-check):** write `avail.used_event = last_used_idx`
//!   with `Release` ordering, execute `UntypedSliceOps::fence_seq_cst`, then
//!   `Acquire`-load `used.idx` and return [`HaltCheck::WorkPending`] if new used
//!   entries arrived so the guest never misses a wakeup before calling `PollOrHalt`.

/// Returns `true` if advancing a Virtio 1.2 split-ring index from `old_idx` to `new_idx`
/// crosses the peer's `event_idx` notification threshold (Virtio 1.2 §2.7.7 / §2.7.10).
///
/// Uses 16-bit wrapping subtraction so wrap-around across `u16::MAX -> 0` behaves
/// identically to every other ring position. When `old_idx == new_idx`, always returns
/// `false`.
#[inline]
pub const fn need_event(event_idx: u16, new_idx: u16, old_idx: u16) -> bool {
    new_idx.wrapping_sub(event_idx).wrapping_sub(1) < new_idx.wrapping_sub(old_idx)
}

/// Result of arming `avail.used_event` and re-checking `used.idx` before halting
/// (design §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HaltCheck {
    /// No new used entries were observed after the `SeqCst` barrier; safe to call
    /// `PollOrHalt`.
    SafeToHalt,
    /// At least one new used entry arrived; do **not** halt and drain the used ring.
    WorkPending {
        /// Raw `used.idx` observed after the `SeqCst` barrier.
        observed_used_idx: u16,
    },
}

impl HaltCheck {
    /// Returns `true` when it is safe to proceed to `PollOrHalt`.
    #[inline]
    pub const fn should_halt(self) -> bool {
        matches!(self, Self::SafeToHalt)
    }

    /// Returns `true` when new used entries arrived and the caller must not halt.
    #[inline]
    pub const fn is_work_pending(self) -> bool {
        matches!(self, Self::WorkPending { .. })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::cell::{Cell, RefCell};
    use std::vec::Vec;

    use frame_api::{FrameError, UntypedSliceOps};
    use frame_mock::MockDmaRegion;
    use hv_abi::{
        VIRTIO_BLK_RING, VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_RING_OFFSET,
        VRING_AVAIL_USED_EVENT_OFFSET, VRING_USED_AVAIL_EVENT_OFFSET, VRING_USED_ELEM_SIZE,
        VRING_USED_IDX_OFFSET, VRING_USED_RING_OFFSET,
    };

    use super::*;
    use crate::split_ring::{Desc, SplitRing, VirtioError, RING_MASK};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum DmaOp {
        LoadU16Acquire(usize),
        StoreU16Release(usize, u16),
        FenceSeqCst,
    }

    /// Spy wrapper around [`MockDmaRegion`] that records atomic ring operations and can
    /// inject a simulated device write strictly inside `fence_seq_cst` (modeling the
    /// critical store-load race window).
    struct SpyDma<F: Fn() = fn()> {
        inner: MockDmaRegion,
        ops: RefCell<Vec<DmaOp>>,
        on_fence: RefCell<Option<F>>,
        fail_load_at_off: Cell<Option<usize>>,
        fail_store_at_off: Cell<Option<usize>>,
    }

    impl SpyDma<fn()> {
        fn new() -> Self {
            Self {
                inner: MockDmaRegion::default(),
                ops: RefCell::new(Vec::new()),
                on_fence: RefCell::new(None),
                fail_load_at_off: Cell::new(None),
                fail_store_at_off: Cell::new(None),
            }
        }
    }

    impl<F: Fn()> SpyDma<F> {
        fn with_inner(inner: MockDmaRegion) -> Self {
            Self {
                inner,
                ops: RefCell::new(Vec::new()),
                on_fence: RefCell::new(None),
                fail_load_at_off: Cell::new(None),
                fail_store_at_off: Cell::new(None),
            }
        }

        fn clear_ops(&self) {
            self.ops.borrow_mut().clear();
        }

        fn take_ops(&self) -> Vec<DmaOp> {
            core::mem::take(&mut *self.ops.borrow_mut())
        }

        fn set_on_fence(&self, hook: F) {
            *self.on_fence.borrow_mut() = Some(hook);
        }
    }

    impl<F: Fn()> UntypedSliceOps for SpyDma<F> {
        fn len(&self) -> usize {
            self.inner.len()
        }

        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
            self.inner.read_bytes(off, dst)
        }

        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
            self.inner.write_bytes(off, src)
        }

        fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
            self.ops.borrow_mut().push(DmaOp::LoadU16Acquire(off));
            if self.fail_load_at_off.get() == Some(off) {
                return Err(FrameError::OutOfBounds);
            }
            self.inner.load_u16_acquire(off)
        }

        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
            self.ops.borrow_mut().push(DmaOp::StoreU16Release(off, val));
            if self.fail_store_at_off.get() == Some(off) {
                return Err(FrameError::OutOfBounds);
            }
            self.inner.store_u16_release(off, val)
        }

        fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
            self.inner.load_u32_acquire(off)
        }

        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
            self.inner.store_u32_release(off, val)
        }

        fn fence_seq_cst(&self) {
            self.ops.borrow_mut().push(DmaOp::FenceSeqCst);
            self.inner.fence_seq_cst();
            if let Some(hook) = self.on_fence.borrow_mut().take() {
                hook();
            }
        }
    }

    fn push_one(ring: &mut SplitRing, dma: &impl UntypedSliceOps) -> u16 {
        let head = ring.alloc_desc().unwrap();
        ring.write_desc(
            dma,
            head,
            Desc {
                addr: 0x2_0000,
                len: 512,
                flags: 0,
                next: 0,
            },
        )
        .unwrap();
        ring.push_avail(dma, head).unwrap();
        head
    }

    fn device_push_used(dma: &MockDmaRegion, base: usize, idx: u16, id: u32, len: u32) {
        let slot = usize::from(idx & RING_MASK);
        let elem_off = base + VRING_USED_RING_OFFSET + slot * VRING_USED_ELEM_SIZE;
        dma.store_u32_release(elem_off, id).unwrap();
        dma.store_u32_release(elem_off + 4, len).unwrap();
        dma.fence_seq_cst();
        dma.store_u16_release(base + VRING_USED_IDX_OFFSET, idx.wrapping_add(1))
            .unwrap();
    }

    #[test]
    fn need_event_truth_table_and_wraparound() {
        // old == new: never notify regardless of event_idx.
        for &idx in &[0u16, 1, 127, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF] {
            assert!(!need_event(idx, idx, idx));
            assert!(!need_event(idx.wrapping_sub(1), idx, idx));
            assert!(!need_event(idx.wrapping_add(1), idx, idx));
            assert!(!need_event(idx.wrapping_add(0x8000), idx, idx));
        }

        // Single-entry advance (new - old == 1): fires strictly when event_idx == old.
        for &old in &[0u16, 1, 42, 255, 0x7FFF, 0xFFFE, 0xFFFF] {
            let new = old.wrapping_add(1);
            assert!(need_event(old, new, old));
            assert!(!need_event(new, new, old));
            assert!(!need_event(old.wrapping_sub(1), new, old));
            assert!(!need_event(new.wrapping_add(1), new, old));
        }

        // Multi-entry batch jump [10, 14): fires for event_idx in {10, 11, 12, 13}.
        assert!(!need_event(9, 14, 10));
        assert!(need_event(10, 14, 10)); // event_idx == old
        assert!(need_event(11, 14, 10));
        assert!(need_event(12, 14, 10));
        assert!(need_event(13, 14, 10)); // event_idx == new - 1
        assert!(!need_event(14, 14, 10)); // event_idx == new
        assert!(!need_event(15, 14, 10));

        // Wrap-around across 0xFFFF -> 0x0000: [0xFFFE, 0x0002).
        let old = 0xFFFEu16;
        let new = 0x0002u16;
        assert!(!need_event(0xFFFD, new, old));
        assert!(need_event(0xFFFE, new, old)); // event_idx == old
        assert!(need_event(0xFFFF, new, old));
        assert!(need_event(0x0000, new, old));
        assert!(need_event(0x0001, new, old)); // event_idx == new - 1
        assert!(!need_event(0x0002, new, old)); // event_idx == new
        assert!(!need_event(0x0003, new, old));

        // Full half-ring boundary cases.
        assert!(need_event(0xFFFF, 0x0001, 0xFFFF));
        assert!(need_event(0x0000, 0x0001, 0xFFFF));
        assert!(!need_event(0xFFFE, 0x0001, 0xFFFF));
        assert!(!need_event(0x0001, 0x0001, 0xFFFF));

        // Maximum wrapping span (new - old == 0xFFFF): true for every event_idx except new.
        assert!(need_event(0, 0xFFFF, 0));
        assert!(need_event(0xFFFE, 0xFFFF, 0));
        assert!(!need_event(0xFFFF, 0xFFFF, 0));
    }

    #[test]
    fn publish_avail_barrier_order_and_notification_suppression() {
        let base = VIRTIO_BLK_RING.offset;
        let dma = SpyDma::new();
        let mut ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &dma).unwrap();
        assert_eq!(ring.last_avail_notified(), 0);

        // No pending unnotified entries -> returns false with zero DMA traffic.
        dma.clear_ops();
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(false));
        assert!(dma.take_ops().is_empty());

        // Device is hot-polling (avail_event = 2): entries 0 and 1 suppress kicks.
        dma.inner
            .store_u16_release(base + VRING_USED_AVAIL_EVENT_OFFSET, 2)
            .unwrap();

        let _h0 = push_one(&mut ring, &dma);
        dma.clear_ops();
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(false));
        assert_eq!(ring.last_avail_notified(), 1);
        assert_eq!(
            dma.take_ops(),
            [
                DmaOp::StoreU16Release(base + VRING_AVAIL_IDX_OFFSET, 1),
                DmaOp::FenceSeqCst,
                DmaOp::LoadU16Acquire(base + VRING_USED_AVAIL_EVENT_OFFSET),
            ]
        );

        // Second identical call is a no-op because last_avail_notified == avail_idx == 1.
        dma.clear_ops();
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(false));
        assert!(dma.take_ops().is_empty());

        // Pushing index 1 (avail.idx = 2) still hasn't crossed avail_event = 2.
        let _h1 = push_one(&mut ring, &dma);
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(false));
        assert_eq!(ring.last_avail_notified(), 2);

        // Pushing index 2 (avail.idx = 3) crosses avail_event = 2 -> notify!
        dma.clear_ops();
        let h2 = ring.alloc_desc().unwrap();
        ring.write_desc(
            &dma,
            h2,
            Desc {
                addr: 0x2_0000,
                len: 512,
                flags: 0,
                next: 0,
            },
        )
        .unwrap();
        dma.clear_ops();
        assert_eq!(ring.push_avail_and_should_notify(&dma, h2), Ok(true));
        assert_eq!(ring.last_avail_notified(), 3);
        assert_eq!(
            dma.take_ops(),
            [
                DmaOp::StoreU16Release(base + VRING_AVAIL_RING_OFFSET + 2 * 2, h2),
                DmaOp::FenceSeqCst,
                DmaOp::StoreU16Release(base + VRING_AVAIL_IDX_OFFSET, 3),
                DmaOp::FenceSeqCst,
                DmaOp::LoadU16Acquire(base + VRING_USED_AVAIL_EVENT_OFFSET),
            ]
        );

        // Stale avail_event behind last_avail_notified (e.g. 2) does not re-fire on new batch.
        let _h3 = push_one(&mut ring, &dma);
        let _h4 = push_one(&mut ring, &dma);
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(false));
        assert_eq!(ring.last_avail_notified(), 5);

        // Batch crossing a newly raised avail_event (6) inside [5, 7) fires once.
        dma.inner
            .store_u16_release(base + VRING_USED_AVAIL_EVENT_OFFSET, 6)
            .unwrap();
        let _h5 = push_one(&mut ring, &dma);
        let _h6 = push_one(&mut ring, &dma);
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(true));
        assert_eq!(ring.last_avail_notified(), 7);
    }

    #[test]
    fn publish_avail_race_with_device_sleep_and_wraparound() {
        let base = VIRTIO_BLK_RING.offset;
        let inner = MockDmaRegion::default();
        let device_view = inner.clone();
        let dma = SpyDma::with_inner(inner);
        let mut ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &dma).unwrap();

        // Prime cursors right before wrap-around (0xFFFF -> 0x0000).
        ring.set_cursors_for_test(0xFFFF, 0xFFFF, 0xFFFF);
        dma.inner
            .store_u16_release(base + VRING_AVAIL_IDX_OFFSET, 0xFFFF)
            .unwrap();
        dma.inner
            .store_u16_release(base + VRING_USED_IDX_OFFSET, 0xFFFF)
            .unwrap();
        // Device starts polling (avail_event ahead at 0x0004).
        dma.inner
            .store_u16_release(base + VRING_USED_AVAIL_EVENT_OFFSET, 0x0004)
            .unwrap();

        // Strictly between avail.idx Release store and avail_event Acquire load,
        // the device transitions to sleep and writes avail_event = 0xFFFF.
        dma.set_on_fence(move || {
            device_view
                .store_u16_release(base + VRING_USED_AVAIL_EVENT_OFFSET, 0xFFFF)
                .unwrap();
        });

        let _h = push_one(&mut ring, &dma);
        assert_eq!(ring.avail_idx(), 0);
        // Because of the barrier + re-read, guest sees avail_event = 0xFFFF and kicks!
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(true));
        assert_eq!(ring.last_avail_notified(), 0);

        // Next wrap-around batch: avail_event = 0x0001, push 0x0000 (suppress) then 0x0001 (fire).
        dma.inner
            .store_u16_release(base + VRING_USED_AVAIL_EVENT_OFFSET, 0x0001)
            .unwrap();
        let _h2 = push_one(&mut ring, &dma);
        assert_eq!(ring.avail_idx(), 1);
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(false));
        assert_eq!(ring.last_avail_notified(), 1);

        let _h3 = push_one(&mut ring, &dma);
        assert_eq!(ring.avail_idx(), 2);
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(true));
        assert_eq!(ring.last_avail_notified(), 2);
    }

    #[test]
    fn publish_avail_dma_errors_do_not_advance_last_avail_notified() {
        let base = VIRTIO_BLK_RING.offset;
        let dma = SpyDma::new();
        let mut ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &dma).unwrap();
        let _h0 = push_one(&mut ring, &dma);

        // Store error on avail.idx leaves watermark untouched.
        dma.fail_store_at_off
            .set(Some(base + VRING_AVAIL_IDX_OFFSET));
        assert_eq!(
            ring.publish_avail_and_should_notify(&dma),
            Err(VirtioError::Frame(FrameError::OutOfBounds))
        );
        assert_eq!(ring.last_avail_notified(), 0);
        dma.fail_store_at_off.set(None);

        // Load error on used.avail_event leaves watermark untouched so caller can retry.
        dma.fail_load_at_off
            .set(Some(base + VRING_USED_AVAIL_EVENT_OFFSET));
        assert_eq!(
            ring.publish_avail_and_should_notify(&dma),
            Err(VirtioError::Frame(FrameError::OutOfBounds))
        );
        assert_eq!(ring.last_avail_notified(), 0);
        dma.fail_load_at_off.set(None);

        // Retry succeeds and fires the notification.
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(true));
        assert_eq!(ring.last_avail_notified(), 1);
    }

    #[test]
    fn recheck_used_event_before_halt_catches_race_and_handles_quiet_ring() {
        let base = VIRTIO_BLK_RING.offset;
        let inner = MockDmaRegion::default();
        let device_view = inner.clone();
        let dma = SpyDma::with_inner(inner);
        let mut ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &dma).unwrap();

        // Quiet empty ring: safe to halt, exact write -> SeqCst -> read sequence.
        dma.clear_ops();
        let check = ring.recheck_used_event_before_halt(&dma).unwrap();
        assert_eq!(check, HaltCheck::SafeToHalt);
        assert!(check.should_halt());
        assert!(!check.is_work_pending());
        assert_eq!(
            dma.take_ops(),
            [
                DmaOp::StoreU16Release(base + VRING_AVAIL_USED_EVENT_OFFSET, 0),
                DmaOp::FenceSeqCst,
                DmaOp::LoadU16Acquire(base + VRING_USED_IDX_OFFSET),
            ]
        );

        // Push one request in flight; still quiet -> safe to halt.
        let h0 = push_one(&mut ring, &dma);
        assert_eq!(
            ring.recheck_used_event_before_halt(&dma),
            Ok(HaltCheck::SafeToHalt)
        );

        // Device publishes completion strictly between writing used_event and re-reading used.idx.
        dma.clear_ops();
        dma.set_on_fence(move || {
            device_push_used(&device_view, base, 0, u32::from(h0), 512);
        });
        let check = ring.recheck_used_event_before_halt(&dma).unwrap();
        assert_eq!(
            check,
            HaltCheck::WorkPending {
                observed_used_idx: 1,
            }
        );
        assert!(!check.should_halt());
        assert!(check.is_work_pending());
        assert_eq!(
            dma.take_ops(),
            [
                DmaOp::StoreU16Release(base + VRING_AVAIL_USED_EVENT_OFFSET, 0),
                DmaOp::FenceSeqCst,
                DmaOp::LoadU16Acquire(base + VRING_USED_IDX_OFFSET),
            ]
        );

        // Drain the completion; next re-check arms used_event = 1 and is safe to halt.
        assert!(ring.pop_used(&dma).unwrap().is_some());
        dma.clear_ops();
        assert_eq!(
            ring.recheck_used_event_before_halt(&dma),
            Ok(HaltCheck::SafeToHalt)
        );
        assert_eq!(
            dma.take_ops(),
            [
                DmaOp::StoreU16Release(base + VRING_AVAIL_USED_EVENT_OFFSET, 1),
                DmaOp::FenceSeqCst,
                DmaOp::LoadU16Acquire(base + VRING_USED_IDX_OFFSET),
            ]
        );
    }

    #[test]
    fn recheck_used_event_wraparound_and_invalid_used_idx() {
        let base = VIRTIO_BLK_RING.offset;
        let inner = MockDmaRegion::default();
        let device_view = inner.clone();
        let dma = SpyDma::with_inner(inner);
        let mut ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &dma).unwrap();

        ring.set_cursors_for_test(0xFFFF, 0xFFFF, 0xFFFF);
        dma.inner
            .store_u16_release(base + VRING_AVAIL_IDX_OFFSET, 0xFFFF)
            .unwrap();
        dma.inner
            .store_u16_release(base + VRING_USED_IDX_OFFSET, 0xFFFF)
            .unwrap();

        let h0 = push_one(&mut ring, &dma);
        assert_eq!(ring.avail_idx(), 0);
        assert_eq!(ring.num_in_flight(), 1);

        // Device completes across 0xFFFF -> 0x0000 strictly between used_event write and used.idx read.
        dma.set_on_fence(move || {
            device_push_used(&device_view, base, 0xFFFF, u32::from(h0), 128);
        });
        assert_eq!(
            ring.recheck_used_event_before_halt(&dma),
            Ok(HaltCheck::WorkPending {
                observed_used_idx: 0,
            })
        );

        // Hostile forward jump beyond num_in_flight (used.idx = 1 when max = 0).
        dma.inner
            .store_u16_release(base + VRING_USED_IDX_OFFSET, 1)
            .unwrap();
        assert_eq!(
            ring.recheck_used_event_before_halt(&dma),
            Err(VirtioError::InvalidUsedIndex {
                expected_max: 0,
                observed: 1,
            })
        );

        // Hostile backwards used.idx (0xFFFE < 0xFFFF).
        dma.inner
            .store_u16_release(base + VRING_USED_IDX_OFFSET, 0xFFFE)
            .unwrap();
        assert_eq!(
            ring.recheck_used_event_before_halt(&dma),
            Err(VirtioError::InvalidUsedIndex {
                expected_max: 0,
                observed: 0xFFFE,
            })
        );

        // Clean completion restores SafeToHalt.
        dma.inner
            .store_u16_release(base + VRING_USED_IDX_OFFSET, 0)
            .unwrap();
        assert!(ring.pop_used(&dma).unwrap().is_some());
        assert_eq!(
            ring.recheck_used_event_before_halt(&dma),
            Ok(HaltCheck::SafeToHalt)
        );
    }

    #[test]
    fn reset_clears_last_avail_notified_and_rearms_event_idx() {
        let dma = SpyDma::new();
        let mut ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &dma).unwrap();

        let _h = push_one(&mut ring, &dma);
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(true));
        assert_eq!(ring.last_avail_notified(), 1);

        // Reset with short DMA must not clear last_avail_notified.
        let short = MockDmaRegion::new(64);
        assert_eq!(
            ring.reset(&short),
            Err(VirtioError::Frame(FrameError::OutOfBounds))
        );
        assert_eq!(ring.last_avail_notified(), 1);

        // Full reset zeroes DMA and resets last_avail_notified to 0.
        ring.reset(&dma).unwrap();
        assert_eq!(ring.avail_idx(), 0);
        assert_eq!(ring.last_avail_notified(), 0);
        assert_eq!(ring.last_used_idx(), 0);
        assert_eq!(
            dma.inner
                .load_u16_acquire(VIRTIO_BLK_RING.offset + VRING_AVAIL_USED_EVENT_OFFSET),
            Ok(0)
        );
        assert_eq!(
            dma.inner
                .load_u16_acquire(VIRTIO_BLK_RING.offset + VRING_USED_AVAIL_EVENT_OFFSET),
            Ok(0)
        );

        // Fresh publish after reset fires against zeroed avail_event = 0.
        let _fresh = push_one(&mut ring, &dma);
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(true));
        assert_eq!(ring.last_avail_notified(), 1);

        // Reset also clears unchecked_avail_pushes so an immediate check is a no-op.
        let _stale = push_one(&mut ring, &dma);
        ring.reset(&dma).unwrap();
        dma.clear_ops();
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(false));
        assert!(dma.take_ops().is_empty());
    }

    fn recycle_descriptors(ring: &mut SplitRing, dma: &MockDmaRegion, base: usize, count: usize) {
        for i in 0..count {
            let head = ring.alloc_desc().unwrap();
            ring.write_desc(
                dma,
                head,
                Desc {
                    addr: 0x2_0000,
                    len: 512,
                    flags: 0,
                    next: 0,
                },
            )
            .unwrap();
            let used_idx = i as u16;
            ring.push_avail(dma, head).unwrap();
            device_push_used(dma, base, used_idx, u32::from(head), 512);
            assert!(ring.pop_used(dma).unwrap().is_some());
            ring.free_desc(head).unwrap();
        }
    }

    #[test]
    fn full_u16_wrap_between_notify_checks_forces_notification() {
        let base = VIRTIO_BLK_RING.offset;
        let dma = SpyDma::new();
        let mut ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &dma).unwrap();

        // Push, complete, and reclaim 65,535 descriptors without checking notify.
        recycle_descriptors(&mut ring, &dma.inner, base, usize::from(u16::MAX));
        assert_eq!(ring.avail_idx(), u16::MAX);
        assert_eq!(ring.last_avail_notified(), 0);

        // Device arms avail_event = 65,535; pushing the 65,536th wraps avail.idx back to 0.
        dma.inner
            .store_u16_release(base + VRING_USED_AVAIL_EVENT_OFFSET, u16::MAX)
            .unwrap();
        let h_final = push_one(&mut ring, &dma);
        assert_eq!(ring.avail_idx(), 0);
        assert_eq!(ring.avail_idx(), ring.last_avail_notified());

        // Even though avail.idx == last_avail_notified, publish_avail_and_should_notify
        // must still store avail.idx, fence SeqCst, read avail_event, and return Ok(true).
        dma.clear_ops();
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(true));
        assert_eq!(ring.last_avail_notified(), 0);
        assert_eq!(
            dma.take_ops(),
            [
                DmaOp::StoreU16Release(base + VRING_AVAIL_IDX_OFFSET, 0),
                DmaOp::FenceSeqCst,
                DmaOp::LoadU16Acquire(base + VRING_USED_AVAIL_EVENT_OFFSET),
            ]
        );

        // Follow-up check with no new pushes returns Ok(false) with zero DMA traffic.
        dma.clear_ops();
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(false));
        assert!(dma.take_ops().is_empty());

        // Complete the final descriptor so the ring is empty for the push_avail_and_should_notify check.
        device_push_used(&dma.inner, base, u16::MAX, u32::from(h_final), 512);
        assert!(ring.pop_used(&dma.inner).unwrap().is_some());
        ring.free_desc(h_final).unwrap();

        // Repeat for push_avail_and_should_notify across another 65,535-descriptor cycle,
        // also confirming a load error keeps the wrap counter saturated for retry.
        recycle_descriptors(&mut ring, &dma.inner, base, usize::from(u16::MAX));
        assert_eq!(ring.avail_idx(), u16::MAX);
        assert_eq!(ring.last_avail_notified(), 0);
        dma.inner
            .store_u16_release(base + VRING_USED_AVAIL_EVENT_OFFSET, u16::MAX)
            .unwrap();
        let h_final2 = ring.alloc_desc().unwrap();
        ring.write_desc(
            &dma,
            h_final2,
            Desc {
                addr: 0x2_0000,
                len: 512,
                flags: 0,
                next: 0,
            },
        )
        .unwrap();

        dma.fail_load_at_off
            .set(Some(base + VRING_USED_AVAIL_EVENT_OFFSET));
        assert_eq!(
            ring.push_avail_and_should_notify(&dma, h_final2),
            Err(VirtioError::Frame(FrameError::OutOfBounds))
        );
        dma.fail_load_at_off.set(None);
        assert_eq!(ring.avail_idx(), 0);
        // Retry via publish_avail_and_should_notify must still force Ok(true).
        assert_eq!(ring.publish_avail_and_should_notify(&dma), Ok(true));

        // Clean push_avail_and_should_notify after another 65,535-descriptor cycle returns Ok(true).
        device_push_used(&dma.inner, base, u16::MAX, u32::from(h_final2), 512);
        assert!(ring.pop_used(&dma.inner).unwrap().is_some());
        ring.free_desc(h_final2).unwrap();
        recycle_descriptors(&mut ring, &dma.inner, base, usize::from(u16::MAX));
        dma.inner
            .store_u16_release(base + VRING_USED_AVAIL_EVENT_OFFSET, u16::MAX)
            .unwrap();
        let h_final3 = ring.alloc_desc().unwrap();
        ring.write_desc(
            &dma,
            h_final3,
            Desc {
                addr: 0x2_0000,
                len: 512,
                flags: 0,
                next: 0,
            },
        )
        .unwrap();
        assert_eq!(ring.push_avail_and_should_notify(&dma, h_final3), Ok(true));
    }
}
