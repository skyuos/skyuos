//! Host mock implementation of the guest framekernel contract and `#![no_std]` generic
//! contract suite over [`frame_api::VerifiedFrame`].

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

pub mod contract;

#[cfg(feature = "std")]
pub mod mock;
#[cfg(feature = "std")]
pub mod p0_mock;

#[cfg(feature = "std")]
pub use mock::*;
#[cfg(feature = "std")]
pub use p0_mock::*;

#[cfg(all(test, feature = "std"))]
mod tests {
    use std::mem::offset_of;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    use frame_api::{EventMask, FrameError, UntypedSliceOps, VerifiedFrame, VmSpaceOps};
    use hv_abi::{
        snap_ctrl_g2p_slot_offset, HvStatus, MmuOp, ProtFlags, SnapAck, SnapCtrlRingHeader,
        UserExitInfo, UserExitReason, UserRegs, LARGE_PAGE_SIZE, MAX_USER_ASIDS, PAGE_SIZE,
        SNAP_CTRL_G2P_RING, SNAP_CTRL_G2P_SLOTS,
    };

    use crate::contract::{self, ContractConfig, ContractFailure};
    use crate::{MockConfig, MockDmaRegion, MockFrame};

    const G2P_HEAD_OFF: usize = SNAP_CTRL_G2P_RING.offset + offset_of!(SnapCtrlRingHeader, head);
    const G2P_TAIL_OFF: usize = SNAP_CTRL_G2P_RING.offset + offset_of!(SnapCtrlRingHeader, tail);

    #[test]
    fn contract_suite_passes_with_full_default_quota() {
        let mut frame = MockFrame::default();
        assert_eq!(frame.boot_info().validate(), Ok(()));
        let cfg = ContractConfig::default();
        assert_eq!(contract::run_all(&mut frame, cfg), Ok(()));
        assert_eq!(frame.user_space().pt_frames_used(), 0);
        let acks = frame.capture_snap_acks().unwrap();
        assert_eq!(acks.len(), 1);
    }

    #[test]
    fn contract_suite_passes_with_small_quota() {
        let mut frame = MockFrame::with_pt_quota(64);
        let cfg = ContractConfig {
            expected_pt_quota_frames: 64,
            ..ContractConfig::default()
        };
        assert_eq!(contract::run_all(&mut frame, cfg), Ok(()));
        assert_eq!(frame.user_space().pt_frames_used(), 0);
        assert_eq!(frame.recorded_snap_ack_offsets().len(), 1);
    }

    #[test]
    fn contract_failure_display_is_descriptive() {
        let err = ContractFailure::StatusMismatch {
            check: "map_batch(test)",
            expected: HvStatus::Enomem,
            actual: HvStatus::Einval.as_u32(),
        };
        let msg = err.to_string();
        assert!(msg.contains("map_batch(test)"));
        assert!(msg.contains("Enomem"));
        assert!(msg.contains("22"));

        let quota = ContractFailure::QuotaNotExhausted {
            mapped_pages: 64,
            expected_pt_quota_frames: 64,
        };
        assert!(quota.to_string().contains("64"));
    }

    #[test]
    fn run_user_preempts_on_unmasked_event_and_runs_when_masked() {
        let mut frame = MockFrame::default();
        let called = Arc::new(AtomicUsize::new(0));
        let called_cb = Arc::clone(&called);
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                called_cb.fetch_add(1, Ordering::Relaxed);
                regs.rax = u64::from(asid) + 100;
                UserExitInfo {
                    reason: UserExitReason::Syscall as u32,
                    vector: 0,
                    fault_addr: 0,
                    error_code: 0,
                }
            })));

        // Unmasked pending event returns PendingEvent immediately without invoking callback.
        frame.inject_events(EventMask::TIMER);
        let mut regs = UserRegs {
            rax: 7,
            ..UserRegs::default()
        };
        let exit = frame.user_space_mut().run_user(1, &mut regs).unwrap();
        assert_eq!(exit.exit_reason(), Ok(UserExitReason::PendingEvent));
        assert_eq!(regs.rax, 7);
        assert_eq!(called.load(Ordering::Relaxed), 0);

        // Masking events allows the callback to run even while TIMER remains pending.
        frame.set_events_masked(true);
        assert!(frame.events_masked());
        let exit = frame.user_space_mut().run_user(1, &mut regs).unwrap();
        assert_eq!(exit.exit_reason(), Ok(UserExitReason::Syscall));
        assert_eq!(regs.rax, 101);
        assert_eq!(called.load(Ordering::Relaxed), 1);

        // ASID > MAX_USER_ASIDS is rejected leaving regs untouched.
        let mut regs2 = UserRegs {
            rax: 42,
            ..UserRegs::default()
        };
        assert_eq!(
            frame
                .user_space_mut()
                .run_user(MAX_USER_ASIDS + 1, &mut regs2),
            Err(FrameError::InvalidAsid)
        );
        assert_eq!(regs2.rax, 42);
    }

    #[test]
    fn mock_dma_region_clone_shares_release_acquire_and_preserves_sibling_bytes() {
        let dma = MockDmaRegion::new(4096);
        let dma_worker = dma.clone();
        let ready = Arc::new(AtomicBool::new(false));
        let ready_worker = Arc::clone(&ready);

        // Release-store payload + flags from another thread; observe via Acquire-load.
        let handle = thread::spawn(move || {
            dma_worker.write_bytes(64, b"loopback!").unwrap();
            dma_worker.store_u16_release(2, 0xABCD).unwrap();
            dma_worker.store_u32_release(0x80, 0xDEAD_BEEF).unwrap();
            ready_worker.store(true, Ordering::Release);
        });

        while !ready.load(Ordering::Acquire) {
            thread::yield_now();
        }
        handle.join().unwrap();

        assert_eq!(dma.load_u32_acquire(0x80), Ok(0xDEAD_BEEF));
        assert_eq!(dma.load_u16_acquire(2), Ok(0xABCD));
        let mut buf = [0u8; 9];
        dma.read_bytes(64, &mut buf).unwrap();
        assert_eq!(&buf, b"loopback!");

        // Concurrent byte writes into distinct lanes of the same u32 word never lose updates.
        let mut handles = Vec::new();
        for lane in 0..4usize {
            let shared = dma.clone();
            handles.push(thread::spawn(move || {
                let val = 0x10u8 + lane as u8;
                for _ in 0..500 {
                    shared.write_bytes(0x100 + lane, &[val]).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let mut word_bytes = [0u8; 4];
        dma.read_bytes(0x100, &mut word_bytes).unwrap();
        assert_eq!(word_bytes, [0x10, 0x11, 0x12, 0x13]);
    }

    #[test]
    fn ack_snapshot_commit_rejects_full_ring_and_wraps_cleanly() {
        let mut frame = MockFrame::default();
        let start_head = u32::MAX - 1;
        frame
            .dma_region()
            .store_u32_release(G2P_HEAD_OFF, start_head)
            .unwrap();
        frame
            .dma_region()
            .store_u32_release(G2P_TAIL_OFF, start_head)
            .unwrap();

        // Fill all 32 slots across u32::MAX -> 0 wrap boundary.
        for i in 0..SNAP_CTRL_G2P_SLOTS {
            let ack = SnapAck::committed([i as u8; 16], i as u64 + 1, i as u64 + 100, [0x5A; 64]);
            frame.ack_snapshot_commit(&ack).unwrap();
        }
        assert_eq!(
            frame.dma_region().load_u32_acquire(G2P_HEAD_OFF),
            Ok(start_head.wrapping_add(SNAP_CTRL_G2P_SLOTS as u32))
        );

        // Save slot 0 (which will be overwritten if full check fails).
        let first_slot_off = snap_ctrl_g2p_slot_offset(start_head);
        let mut saved_slot0 = [0u8; hv_abi::SNAP_ACK_LEN];
        frame
            .dma_region()
            .read_bytes(first_slot_off, &mut saved_slot0)
            .unwrap();

        let overflow_ack = SnapAck::committed([0xFF; 16], 999, 999, [0xFF; 64]);
        assert_eq!(
            frame.ack_snapshot_commit(&overflow_ack),
            Err(FrameError::InvalidState)
        );
        assert_eq!(
            frame.dma_region().load_u32_acquire(G2P_HEAD_OFF),
            Ok(start_head.wrapping_add(SNAP_CTRL_G2P_SLOTS as u32))
        );
        let mut after_slot0 = [0u8; hv_abi::SNAP_ACK_LEN];
        frame
            .dma_region()
            .read_bytes(first_slot_off, &mut after_slot0)
            .unwrap();
        assert_eq!(after_slot0, saved_slot0);

        // Drain all 32 acks and confirm exact order.
        let drained = frame.capture_snap_acks().unwrap();
        assert_eq!(drained.len(), SNAP_CTRL_G2P_SLOTS);
        for (i, ack) in drained.iter().enumerate() {
            assert_eq!(ack.txg, i as u64 + 1);
            assert_eq!(ack.hold_id, i as u64 + 100);
        }
        assert_eq!(frame.pop_snap_ack(), Ok(None));
    }

    #[test]
    fn ack_snapshot_commit_rejects_invalid_ring_distance() {
        let mut frame = MockFrame::default();
        for i in 0..SNAP_CTRL_G2P_SLOTS {
            let ack = SnapAck::committed([i as u8; 16], i as u64 + 1, i as u64 + 10, [0x3C; 64]);
            frame.ack_snapshot_commit(&ack).unwrap();
        }
        assert_eq!(
            frame.dma_region().load_u32_acquire(G2P_HEAD_OFF),
            Ok(SNAP_CTRL_G2P_SLOTS as u32)
        );
        assert_eq!(frame.dma_region().load_u32_acquire(G2P_TAIL_OFF), Ok(0));

        // Corrupt head past capacity (head = 33, tail = 0 => occupancy 33 > 32).
        frame
            .dma_region()
            .store_u32_release(G2P_HEAD_OFF, (SNAP_CTRL_G2P_SLOTS + 1) as u32)
            .unwrap();
        assert_eq!(frame.pop_snap_ack(), Err(FrameError::InvalidState));
        assert_eq!(frame.capture_snap_acks(), Err(FrameError::InvalidState));
        // tail must remain untouched so slot 0 (TXG 1) is never consumed or duplicated.
        assert_eq!(frame.dma_region().load_u32_acquire(G2P_TAIL_OFF), Ok(0));

        // Restoring valid occupancy (head = 32) allows draining exact TXGs 1..=32.
        frame
            .dma_region()
            .store_u32_release(G2P_HEAD_OFF, SNAP_CTRL_G2P_SLOTS as u32)
            .unwrap();
        let drained = frame.capture_snap_acks().unwrap();
        assert_eq!(drained.len(), SNAP_CTRL_G2P_SLOTS);
        for (i, ack) in drained.iter().enumerate() {
            assert_eq!(ack.txg, i as u64 + 1);
            assert_eq!(ack.hold_id, i as u64 + 10);
        }
        assert_eq!(frame.pop_snap_ack(), Ok(None));
    }

    #[test]
    fn timer_clock_wall_saturation_and_dma_notify() {
        let mut frame = MockFrame::new(MockConfig {
            wall_offset_ns: -50,
            ..MockConfig::default()
        });
        assert_eq!(frame.monotonic_ns(), 0);
        assert_eq!(frame.wall_clock_ns(), 0);

        frame.advance_ns(120);
        assert_eq!(frame.monotonic_ns(), 120);
        assert_eq!(frame.wall_clock_ns(), 70);

        frame.arm_timer(500);
        assert_eq!(frame.armed_timer_ns(), Some(500));
        assert!(!frame.check_timer());
        assert!(frame.take_pending_events().is_empty());

        frame.halt_until_event();
        assert_eq!(frame.halt_count(), 1);
        assert_eq!(frame.monotonic_ns(), 500);
        assert_eq!(frame.armed_timer_ns(), None);
        assert_eq!(frame.take_pending_events(), EventMask::TIMER);

        frame.dma_notify(0x01);
        frame.dma_notify(0x06);
        assert_eq!(frame.recorded_dma_notifies(), &[0x01, 0x06]);
        frame.clear_dma_notifies();
        assert!(frame.recorded_dma_notifies().is_empty());
    }

    #[test]
    fn sparse_unmap_skips_absent_upper_tables_and_batch_enomem_is_clean() {
        let mut frame = MockFrame::with_pt_quota(5);
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let vm = frame.user_space_mut();

        // Sparse unmap over a huge empty range completes in a single call.
        let p = vm.unmap(1, 0, 1024 * LARGE_PAGE_SIZE).unwrap();
        assert_eq!(p.status_code(), Ok(HvStatus::Ok));
        assert_eq!(p.resume_vaddr, 1024 * LARGE_PAGE_SIZE);

        // Batch of 3 sparse maps with quota=5:
        // op 0 allocates PML4+PDPT+PD+PT (4 frames) -> succeeds
        // op 1 allocates PT (1 frame, total 5) -> succeeds
        // op 2 needs PT (total 6 > 5) -> stops with done=2, Enomem, no leaked frames.
        let base = 0x4000_0000u64;
        let ops = [
            MmuOp::map(base, ram_base, ProtFlags::READ),
            MmuOp::map(base + LARGE_PAGE_SIZE, ram_base, ProtFlags::READ),
            MmuOp::map(base + 2 * LARGE_PAGE_SIZE, ram_base, ProtFlags::READ),
        ];
        let bp = vm.map_batch(1, &ops).unwrap();
        assert_eq!(bp.done, 2);
        assert_eq!(bp.status_code(), Ok(HvStatus::Enomem));
        assert_eq!(vm.pt_frames_used(), 5);

        // Unmapping op 0 frees 1 PT (4 left); unmapping op 1 frees PT+PD+PDPT+PML4 (0 left).
        vm.unmap(1, base, PAGE_SIZE).unwrap();
        assert_eq!(vm.pt_frames_used(), 4);
        vm.unmap(1, base + LARGE_PAGE_SIZE, PAGE_SIZE).unwrap();
        assert_eq!(vm.pt_frames_used(), 0);
    }

    #[test]
    fn cross_page_copy_validates_all_pages_before_mutating() {
        let mut frame = MockFrame::default();
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let vm = frame.user_space_mut();
        let va = 0x4000_0000u64;

        vm.map_untyped(1, va, ram_base, ProtFlags::READ.union(ProtFlags::WRITE))
            .unwrap();
        vm.write_untyped(ram_base + PAGE_SIZE - 4, &[1, 2, 3, 4])
            .unwrap();

        // Second page is unmapped: copy_to_user must fault without modifying page 0.
        assert_eq!(
            vm.copy_to_user(1, va + PAGE_SIZE - 4, &[9, 9, 9, 9, 9, 9, 9, 9]),
            Err(FrameError::Fault)
        );
        let mut check = [0u8; 4];
        vm.read_untyped(ram_base + PAGE_SIZE - 4, &mut check)
            .unwrap();
        assert_eq!(check, [1, 2, 3, 4]);

        // copy_from_user must also fault without modifying dst.
        let mut dst = [0xEEu8; 8];
        assert_eq!(
            vm.copy_from_user(1, va + PAGE_SIZE - 4, &mut dst),
            Err(FrameError::Fault)
        );
        assert_eq!(dst, [0xEEu8; 8]);
    }
}
