//! Partition 0 low-level frame, DMA arena, and privileged hypercall boundary.
//!
//! Isolates Partition 0's `SYSCALL` shim (`bare_metal` on `x86_64-unknown-none`)
//! and raw pointer-backed DMA arena view ([`RawArenaView`]) behind the safe
//! [`P0Frame`] trait so `partition0-io` remains `#![forbid(unsafe_code)]`.
//!
//! Under the `mock` feature, `mock::MockP0Frame` and `mock::MockArenaView`
//! provide a pure-safe host test double.

#![cfg_attr(not(feature = "std"), no_std)]

pub mod arena;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod bare_metal;

#[cfg(feature = "mock")]
pub mod mock;

pub use arena::{RawArenaView, RawBounceStagingView};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use bare_metal::{invoke_p0_call, p0_syscall, BareMetalP0Frame, SyscallResult};

pub use frame_api::{
    find_agent_arena, find_agent_arena_index, validate_agent_arena_slots, AgentArenaSlot,
    BounceStagingRange, P0Frame,
};

use core::ptr::addr_of_mut;
#[cfg(target_has_atomic = "64")]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{fence, AtomicU32, Ordering};

use hv_abi::VcpuSharedState;

/// Reads a coherent `(tsc_mult, tsc_shift, tsc_epoch_raw, monotonic_epoch_ns)`
/// snapshot from `shared_state` using its even/odd seqlock (`seq`).
///
/// # Writer Ordering Contract
///
/// The writer (`cvm-hv`) must update the time fields as follows:
/// 1. Atomically store an odd `seq` value.
/// 2. Execute `fence(Ordering::Release)` (or equivalent store-store barrier) so
///    payload writes cannot be reordered ahead of the odd `seq` store.
/// 3. Update `tsc_mult`, `tsc_shift`, `tsc_epoch_raw`, and `monotonic_epoch_ns`
///    atomically (or with single-copy atomicity matching the reader).
/// 4. Store the incremented even `seq` value with `Ordering::Release`, ordering
///    all payload writes strictly before the even `seq` becomes visible.
///
/// # Reader Ordering
///
/// Loads `seq1` with `Ordering::Acquire`, reads the payload fields with relaxed
/// atomic loads, emits `fence(Ordering::Acquire)` strictly before loading `seq2`
/// with `Ordering::Relaxed` (preventing payload loads from sinking past `seq2`),
/// and retries unless `seq1` is even and `seq1 == seq2`.
///
/// # Safety
///
/// `shared_state` must be non-null, properly aligned for [`VcpuSharedState`]
/// (64 bytes), mapped, and never accessed through conflicting non-atomic Rust
/// references while concurrent updates occur.
pub unsafe fn read_time_snapshot(shared_state: *mut VcpuSharedState) -> (u32, u32, u64, u64) {
    loop {
        // SAFETY: Caller guarantees valid, 64-byte-aligned `shared_state` accessed
        // solely via atomic operations.
        unsafe {
            let seq_ptr = addr_of_mut!((*shared_state).seq);
            let seq1 = AtomicU32::from_ptr(seq_ptr).load(Ordering::Acquire);
            if seq1 & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let tsc_mult =
                AtomicU32::from_ptr(addr_of_mut!((*shared_state).tsc_mult)).load(Ordering::Relaxed);
            let tsc_shift = AtomicU32::from_ptr(addr_of_mut!((*shared_state).tsc_shift))
                .load(Ordering::Relaxed);
            let tsc_epoch_raw = read_u64_relaxed(addr_of_mut!((*shared_state).tsc_epoch_raw));
            let monotonic_epoch_ns =
                read_u64_relaxed(addr_of_mut!((*shared_state).monotonic_epoch_ns));
            // Acquire fence orders all preceding payload loads strictly before `seq2`.
            fence(Ordering::Acquire);
            let seq2 = AtomicU32::from_ptr(seq_ptr).load(Ordering::Relaxed);
            if seq1 == seq2 {
                return (tsc_mult, tsc_shift, tsc_epoch_raw, monotonic_epoch_ns);
            }
        }
    }
}

#[cfg(target_has_atomic = "64")]
unsafe fn read_u64_relaxed(ptr: *mut u64) -> u64 {
    // SAFETY: `VcpuSharedState` is 64-byte-aligned and both time fields are at
    // 8-byte-aligned offsets (24 and 32).
    unsafe { AtomicU64::from_ptr(ptr).load(Ordering::Relaxed) }
}

#[cfg(not(target_has_atomic = "64"))]
unsafe fn read_u64_relaxed(ptr: *mut u64) -> u64 {
    // SAFETY: Caller guarantees 8-byte-aligned mapped `u64`; seqlock rejects torn reads.
    unsafe {
        let lo = AtomicU32::from_ptr(ptr.cast::<u32>()).load(Ordering::Relaxed);
        let hi = AtomicU32::from_ptr(ptr.cast::<u32>().add(1)).load(Ordering::Relaxed);
        (u64::from(hi) << 32) | u64::from(lo)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use frame_api::{FrameError, UntypedSliceOps};
    #[cfg(feature = "mock")]
    use hv_abi::{
        AttestationReq, BounceIoComp, PartitionLoadSpec, PartitionOp, SnapCommitAckNotice,
    };
    use hv_abi::{BounceIoDesc, BounceIoOp, HvStatus, STATIC_DMA_ARENA_SIZE};

    #[test]
    fn raw_arena_view_bounds_alignment_and_atomics() {
        let mut backing = [0u32; 16];
        let byte_len = backing.len() * 4;
        // SAFETY: `backing` is 4-byte aligned, live, and exclusively accessed
        // through `view` inside this test.
        let view = unsafe { RawArenaView::new(backing.as_mut_ptr().cast::<u8>(), byte_len) }
            .expect("aligned buffer succeeds");

        assert_eq!(view.len(), byte_len);
        assert!(!view.is_empty());

        view.write_bytes(2, &[0x11, 0x22, 0x33, 0x44]).unwrap();
        let mut out = [0u8; 4];
        view.read_bytes(2, &mut out).unwrap();
        assert_eq!(out, [0x11, 0x22, 0x33, 0x44]);

        view.store_u16_release(6, 0xBEEF).unwrap();
        assert_eq!(view.load_u16_acquire(6).unwrap(), 0xBEEF);
        assert_eq!(view.load_u16_acquire(5), Err(FrameError::Unaligned));
        assert_eq!(view.store_u16_release(5, 1), Err(FrameError::Unaligned));

        view.store_u32_release(8, 0xDEAD_C0DE).unwrap();
        assert_eq!(view.load_u32_acquire(8).unwrap(), 0xDEAD_C0DE);
        assert_eq!(view.load_u32_acquire(10), Err(FrameError::Unaligned));
        assert_eq!(view.store_u32_release(10, 1), Err(FrameError::Unaligned));

        assert_eq!(
            view.read_bytes(byte_len - 1, &mut [0u8; 2]),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            view.write_bytes(usize::MAX, &[1]),
            Err(FrameError::OutOfBounds)
        );
        view.fence_seq_cst();

        // Reject null, unaligned, and oversized arena pointers.
        unsafe {
            assert_eq!(
                RawArenaView::new(core::ptr::null_mut(), 64).err(),
                Some(FrameError::InvalidRange)
            );
            assert_eq!(
                RawArenaView::new(backing.as_mut_ptr().cast::<u8>().add(1), 4).err(),
                Some(FrameError::Unaligned)
            );
            assert_eq!(
                RawArenaView::new(backing.as_mut_ptr().cast::<u8>(), STATIC_DMA_ARENA_SIZE + 1)
                    .err(),
                Some(FrameError::InvalidRange)
            );
        }
    }

    #[test]
    fn agent_arena_slot_validation_and_sparse_lookup() {
        let valid = [AgentArenaSlot::new(1, "a"), AgentArenaSlot::new(3, "c")];
        assert_eq!(validate_agent_arena_slots(&valid), Ok(()));
        assert_eq!(find_agent_arena(&valid, 0), None);
        assert_eq!(find_agent_arena(&valid, 1), Some(&"a"));
        assert_eq!(find_agent_arena(&valid, 2), None);
        assert_eq!(find_agent_arena(&valid, 3), Some(&"c"));
        assert_eq!(find_agent_arena(&valid, 4), None);

        let zero_id = [AgentArenaSlot::new(0, "z")];
        assert_eq!(
            validate_agent_arena_slots(&zero_id),
            Err(FrameError::InvalidRange)
        );
        let dup_id = [AgentArenaSlot::new(2, "a"), AgentArenaSlot::new(2, "b")];
        assert_eq!(
            validate_agent_arena_slots(&dup_id),
            Err(FrameError::InvalidRange)
        );
        let unsorted = [AgentArenaSlot::new(3, "c"), AgentArenaSlot::new(1, "a")];
        assert_eq!(
            validate_agent_arena_slots(&unsorted),
            Err(FrameError::InvalidRange)
        );
    }

    #[test]
    fn bounce_staging_range_validates_bounds_overflow_and_flush() {
        assert_eq!(
            BounceStagingRange::new(0x1000, 0),
            Err(FrameError::InvalidRange)
        );
        assert_eq!(
            BounceStagingRange::new(u64::MAX - 4, 8),
            Err(FrameError::InvalidRange)
        );

        let staging = BounceStagingRange::new(0x10_0000, 0x4000).unwrap();
        let flush = BounceIoDesc {
            op: BounceIoOp::Flush.as_u16(),
            ..Default::default()
        };
        assert_eq!(staging.validate_desc(&flush), Ok(()));

        let read_ok = BounceIoDesc {
            req_id: 1,
            buf_gpa: 0x10_0000,
            lba: 0,
            op: BounceIoOp::Read.as_u16(),
            device_id: 0,
            len: 0x4000,
            flags: 0,
            reserved: 0,
        };
        assert_eq!(staging.validate_desc(&read_ok), Ok(()));

        let mut below = read_ok;
        below.buf_gpa = 0x0F_F000;
        assert_eq!(
            staging.validate_desc(&below),
            Err(FrameError::from(HvStatus::Einval))
        );

        let mut past_end = read_ok;
        past_end.buf_gpa = 0x10_3000;
        past_end.len = 0x2000;
        assert_eq!(
            staging.validate_desc(&past_end),
            Err(FrameError::from(HvStatus::Einval))
        );

        let mut overflow = read_ok;
        overflow.buf_gpa = u64::MAX - 16;
        overflow.len = 64;
        assert_eq!(
            staging.validate_desc(&overflow),
            Err(FrameError::from(HvStatus::Einval))
        );

        let mut bad_flush = flush;
        bad_flush.buf_gpa = 0x10_0000;
        assert_eq!(
            staging.validate_desc(&bad_flush),
            Err(FrameError::from(HvStatus::Einval))
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn seqlock_time_snapshot_never_returns_torn_pair() {
        use core::sync::atomic::AtomicBool;
        use std::boxed::Box;

        const PAIR_A: (u32, u32, u64, u64) = (1_000_001, 20, 0x1111_2222_3333_4444, 1_000_000);
        const PAIR_B: (u32, u32, u64, u64) = (2_000_002, 21, 0xAAAA_BBBB_CCCC_DDDD, 9_999_999);

        let mut state = Box::new(VcpuSharedState {
            tsc_mult: PAIR_A.0,
            tsc_shift: PAIR_A.1,
            tsc_epoch_raw: PAIR_A.2,
            monotonic_epoch_ns: PAIR_A.3,
            ..VcpuSharedState::new()
        });
        let ptr = (&mut *state as *mut VcpuSharedState) as usize;
        let stop = AtomicBool::new(false);

        std::thread::scope(|s| {
            let stop_ref = &stop;
            let writer = s.spawn(move || {
                let ptr = ptr as *mut VcpuSharedState;
                let mut seq = 0u32;
                let mut use_b = true;
                while !stop_ref.load(Ordering::Relaxed) {
                    let pair = if use_b { PAIR_B } else { PAIR_A };
                    use_b = !use_b;
                    seq = seq.wrapping_add(1); // odd
                    unsafe {
                        AtomicU32::from_ptr(addr_of_mut!((*ptr).seq)).store(seq, Ordering::Relaxed);
                        fence(Ordering::Release);
                        AtomicU32::from_ptr(addr_of_mut!((*ptr).tsc_mult))
                            .store(pair.0, Ordering::Relaxed);
                        AtomicU32::from_ptr(addr_of_mut!((*ptr).tsc_shift))
                            .store(pair.1, Ordering::Relaxed);
                        #[cfg(target_has_atomic = "64")]
                        {
                            AtomicU64::from_ptr(addr_of_mut!((*ptr).tsc_epoch_raw))
                                .store(pair.2, Ordering::Relaxed);
                            AtomicU64::from_ptr(addr_of_mut!((*ptr).monotonic_epoch_ns))
                                .store(pair.3, Ordering::Relaxed);
                        }
                        #[cfg(not(target_has_atomic = "64"))]
                        {
                            AtomicU32::from_ptr(addr_of_mut!((*ptr).tsc_epoch_raw).cast::<u32>())
                                .store(pair.2 as u32, Ordering::Relaxed);
                            AtomicU32::from_ptr(
                                addr_of_mut!((*ptr).tsc_epoch_raw).cast::<u32>().add(1),
                            )
                            .store((pair.2 >> 32) as u32, Ordering::Relaxed);
                            AtomicU32::from_ptr(
                                addr_of_mut!((*ptr).monotonic_epoch_ns).cast::<u32>(),
                            )
                            .store(pair.3 as u32, Ordering::Relaxed);
                            AtomicU32::from_ptr(
                                addr_of_mut!((*ptr).monotonic_epoch_ns).cast::<u32>().add(1),
                            )
                            .store((pair.3 >> 32) as u32, Ordering::Relaxed);
                        }
                        seq = seq.wrapping_add(1); // even
                        AtomicU32::from_ptr(addr_of_mut!((*ptr).seq)).store(seq, Ordering::Release);
                    }
                }
            });

            const MIN_ITERS: usize = 100_000;
            const MAX_ITERS: usize = 5_000_000;
            let mut saw_a = false;
            let mut saw_b = false;
            let mut bad = None;
            for i in 0..MAX_ITERS {
                // SAFETY: `state` stays alive for the scope and is accessed solely via atomics.
                let snap = unsafe { read_time_snapshot(ptr as *mut VcpuSharedState) };
                if snap == PAIR_A {
                    saw_a = true;
                } else if snap == PAIR_B {
                    saw_b = true;
                } else {
                    bad = Some(snap);
                    break;
                }
                if i + 1 >= MIN_ITERS && saw_a && saw_b {
                    break;
                }
            }
            stop.store(true, Ordering::Release);
            writer.join().unwrap();
            assert_eq!(bad, None, "observed torn seqlock snapshot: {bad:?}");
            assert!(
                saw_a && saw_b,
                "expected both pairs observed (saw_a={saw_a}, saw_b={saw_b})"
            );
        });
    }

    #[test]
    fn raw_bounce_staging_view_bounds_and_atomics() {
        let mut backing = [0u32; 8];
        let byte_len = backing.len() * 4;
        // SAFETY: `backing` is 4-byte aligned, live, and exclusively accessed
        // through `view` inside this test.
        let view =
            unsafe { RawBounceStagingView::new(backing.as_mut_ptr().cast::<u8>(), byte_len) }
                .unwrap();
        assert_eq!(view.len(), byte_len);
        view.write_bytes(4, b"bounce").unwrap();
        let mut out = [0u8; 6];
        view.read_bytes(4, &mut out).unwrap();
        assert_eq!(&out, b"bounce");
        assert_eq!(
            view.read_bytes(byte_len, &mut [0u8; 1]),
            Err(FrameError::OutOfBounds)
        );
        unsafe {
            assert_eq!(
                RawBounceStagingView::new(backing.as_mut_ptr().cast::<u8>(), 0).err(),
                Some(FrameError::InvalidRange)
            );
        }
    }

    #[cfg(feature = "mock")]
    mod mock_tests {
        use super::*;
        use hv_abi::{
            AttestationProtocolTag, BounceIoOp, HvStatus, PartitionState, EV_VIRTIO_BLK,
            P0_EV_AGENT_DOORBELL, P0_EV_TIMER,
        };

        fn valid_bounce_desc(req_id: u64) -> BounceIoDesc {
            BounceIoDesc {
                req_id,
                buf_gpa: 0x2000,
                lba: 8,
                op: BounceIoOp::Write.as_u16(),
                device_id: 0,
                len: 4096,
                flags: 0,
                reserved: 0,
            }
        }

        fn valid_attestation_req() -> AttestationReq {
            let mut req = AttestationReq {
                protocol_tag: AttestationProtocolTag::P0KmsV1.as_u32(),
                hpke_pubkey_len: 32,
                signing_pubkey_len: 32,
                ..Default::default()
            };
            req.hpke_pubkey[0] = 0xAA;
            req.signing_pubkey[0] = 0xBB;
            req.nonce[0] = 0x11;
            req.tls_exporter[0] = 0x22;
            req
        }

        #[test]
        fn mock_arena_shared_atomic_round_trip() {
            let a = mock::MockArenaView::with_len(128).unwrap();
            let b = a.clone();

            a.write_bytes(1, &[0xDE, 0xAD, 0xBE, 0xEF, 0x55]).unwrap();
            let mut buf = [0u8; 5];
            b.read_bytes(1, &mut buf).unwrap();
            assert_eq!(buf, [0xDE, 0xAD, 0xBE, 0xEF, 0x55]);

            a.store_u16_release(2, 0x1234).unwrap();
            assert_eq!(b.load_u16_acquire(2).unwrap(), 0x1234);
            assert_eq!(b.load_u16_acquire(3), Err(FrameError::Unaligned));

            // Neighboring bytes around a partial u16 store remain intact.
            assert_eq!(b.load_u16_acquire(0).unwrap() & 0xFF00, 0xDE00);
            let mut tail = [0u8; 1];
            b.read_bytes(4, &mut tail).unwrap();
            assert_eq!(tail[0], 0xEF);

            a.store_u32_release(8, 0xCAFE_BABE).unwrap();
            assert_eq!(b.load_u32_acquire(8).unwrap(), 0xCAFE_BABE);
            assert_eq!(b.load_u32_acquire(10), Err(FrameError::Unaligned));
            assert_eq!(
                b.read_bytes(127, &mut [0u8; 2]),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(
                b.write_bytes(usize::MAX, &[0]),
                Err(FrameError::OutOfBounds)
            );
            b.fence_seq_cst();
        }

        #[test]
        fn mock_staging_len_rejects_isize_max_without_panicking() {
            assert_eq!(
                mock::MockArenaView::with_staging_len(isize::MAX as usize).err(),
                Some(FrameError::InvalidRange)
            );
            assert_eq!(
                mock::MockArenaView::with_staging_len(0).err(),
                Some(FrameError::InvalidRange)
            );
        }

        #[test]
        fn mock_p0_frame_supports_sparse_partition_ids() {
            let mut frame = mock::MockP0Frame::with_partition_ids(0, &[1, 3], 4096).unwrap();
            assert_eq!(frame.agent_count(), 2);
            assert_eq!(frame.agent_ids(), &[1, 3]);
            assert!(frame.agent_arena(0).is_none());
            assert!(frame.agent_arena(2).is_none());

            frame
                .agent_arena(1)
                .unwrap()
                .write_bytes(0, b"agent-one")
                .unwrap();
            frame
                .agent_arena(3)
                .unwrap()
                .write_bytes(0, b"agent-three")
                .unwrap();

            let mut buf1 = [0u8; 9];
            frame
                .agent_arena(1)
                .unwrap()
                .read_bytes(0, &mut buf1)
                .unwrap();
            assert_eq!(&buf1, b"agent-one");

            let mut buf3 = [0u8; 11];
            frame
                .agent_arena(3)
                .unwrap()
                .read_bytes(0, &mut buf3)
                .unwrap();
            assert_eq!(&buf3, b"agent-three");

            frame.inject_agent_event(3, EV_VIRTIO_BLK).unwrap();
            assert_eq!(
                frame.inject_agent_event(2, EV_VIRTIO_BLK),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                frame.partition_control(2, PartitionOp::QueryState, None),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(frame.partition_control(3, PartitionOp::Start, None), Ok(0));
            assert_eq!(
                frame.partition_control(3, PartitionOp::QueryState, None),
                Ok(PartitionState::Running.as_u32() as u64)
            );
            assert_eq!(
                frame.partition_control(1, PartitionOp::QueryState, None),
                Ok(PartitionState::Empty.as_u32() as u64)
            );

            assert_eq!(
                mock::MockP0Frame::with_partition_ids(0, &[3, 1], 4096).err(),
                Some(FrameError::InvalidRange)
            );
            assert_eq!(
                mock::MockP0Frame::with_partition_ids(0, &[1, 1], 4096).err(),
                Some(FrameError::InvalidRange)
            );
            assert_eq!(
                mock::MockP0Frame::with_partition_ids(0, &[0, 2], 4096).err(),
                Some(FrameError::InvalidRange)
            );
        }

        #[test]
        fn mock_p0_frame_records_calls_and_enforces_contracts() {
            let mut frame = mock::MockP0Frame::with_arena_size(1, 2, 4096).unwrap();
            assert_eq!(frame.worker_id(), 1);
            assert_eq!(frame.agent_count(), 2);
            assert_eq!(frame.agent_ids(), &[1, 2]);
            assert!(frame.agent_arena(0).is_none());
            assert!(frame.agent_arena(1).is_some());
            assert!(frame.agent_arena(2).is_some());
            assert!(frame.agent_arena(3).is_none());

            // Default mandatory bounce staging view matches its range.
            assert_eq!(
                frame.bounce_staging_view().len() as u64,
                frame.bounce_staging_range().len
            );
            frame
                .bounce_staging_view()
                .write_bytes(0, b"staged-io")
                .unwrap();
            let mut staged = [0u8; 9];
            frame
                .clone_staging_view()
                .read_bytes(0, &mut staged)
                .unwrap();
            assert_eq!(&staged, b"staged-io");

            // Events, poll_active, timer, halt, monotonic clock.
            frame.pending_events = P0_EV_TIMER | P0_EV_AGENT_DOORBELL;
            assert_eq!(
                frame.take_pending_events(),
                P0_EV_TIMER | P0_EV_AGENT_DOORBELL
            );
            assert_eq!(frame.take_pending_events(), 0);
            frame.set_poll_active(true);
            assert!(frame.poll_active);
            frame.arm_timer(50_000);
            assert_eq!(frame.armed_timer_ns, Some(50_000));
            frame.poll_or_halt();
            assert_eq!(frame.poll_or_halt_calls, 1);
            frame.monotonic_ns = 123_456;
            assert_eq!(frame.monotonic_ns(), 123_456);

            // Event injection validation.
            frame.inject_agent_event(1, EV_VIRTIO_BLK).unwrap();
            assert_eq!(frame.injected_events, std::vec![(1, EV_VIRTIO_BLK)]);
            assert_eq!(
                frame.inject_agent_event(0, EV_VIRTIO_BLK),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                frame.inject_agent_event(3, EV_VIRTIO_BLK),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                frame.inject_agent_event(1, 1 << 31),
                Err(FrameError::InvalidRange)
            );

            // Bounce I/O validation, mandatory staging-range enforcement, and partial prefix acceptance (WS06).
            frame
                .set_bounce_staging(BounceStagingRange::new(0x2000, 0x2000).unwrap())
                .unwrap();
            assert_eq!(frame.bounce_staging_view().len(), 0x2000);
            let mut outside_staging = valid_bounce_desc(98);
            outside_staging.buf_gpa = 0x5000;
            assert_eq!(
                frame.submit_bounce_io(&[valid_bounce_desc(1), outside_staging]),
                Err(FrameError::InvalidRange)
            );
            assert!(frame.submitted_bounce_io.is_empty());

            frame.bounce_ring_cap = 2;
            let mut invalid = valid_bounce_desc(99);
            invalid.flags = 1;
            assert_eq!(
                frame.submit_bounce_io(&[valid_bounce_desc(1), invalid]),
                Err(FrameError::InvalidRange)
            );
            assert!(frame.submitted_bounce_io.is_empty());

            let accepted = frame
                .submit_bounce_io(&[
                    valid_bounce_desc(1),
                    valid_bounce_desc(2),
                    valid_bounce_desc(3),
                ])
                .unwrap();
            assert_eq!(accepted, 2);
            assert_eq!(frame.submit_bounce_io(&[valid_bounce_desc(3)]).unwrap(), 0);

            frame.bounce_completions.push_back(BounceIoComp {
                req_id: 1,
                status: HvStatus::Ok.as_u32(),
                bytes_done: 4096,
            });
            let mut comps = [BounceIoComp::default(); 2];
            assert_eq!(frame.poll_bounce_io(&mut comps).unwrap(), 1);
            assert_eq!(comps[0].req_id, 1);

            // SnapCommitAck notices.
            frame.snap_commit_acks.push_back(SnapCommitAckNotice {
                partition_id: 2,
                reserved: 0,
                ack_dma_off: 0x2000,
            });
            let mut notices = [SnapCommitAckNotice::default(); 4];
            assert_eq!(frame.poll_snap_commit_acks(&mut notices).unwrap(), 1);
            assert_eq!(notices[0].partition_id, 2);
            assert_eq!(notices[0].ack_dma_off, 0x2000);

            // Attestation request/response.
            frame.attestation_response = std::vec![0x5A; 84];
            let req = valid_attestation_req();
            let mut small = [0u8; 80];
            assert_eq!(
                frame.request_attestation(&req, &mut small),
                Err(FrameError::OutOfBounds)
            );
            let mut resp = [0u8; 128];
            let n = frame.request_attestation(&req, &mut resp).unwrap();
            assert_eq!(n, 84);
            assert_eq!(&resp[..84], &[0x5A; 84]);
            assert_eq!(frame.attestation_requests.len(), 1);

            // Partition lifecycle control.
            assert_eq!(
                frame.partition_control(1, PartitionOp::QueryState, None),
                Ok(PartitionState::Empty.as_u32() as u64)
            );
            assert_eq!(
                frame.partition_control(1, PartitionOp::LoadElf, None),
                Err(FrameError::InvalidRange)
            );
            let spec = PartitionLoadSpec {
                elf_gpa: 0x10_0000,
                elf_len: 0x4000,
                boot_info_gpa: 0x20_0000,
                ram_len: 64 * 1024 * 1024,
            };
            assert_eq!(
                frame.partition_control(1, PartitionOp::Stop, Some(&spec)),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                frame.partition_control(1, PartitionOp::LoadElf, Some(&spec)),
                Ok(0)
            );
            assert_eq!(frame.partition_control(1, PartitionOp::Start, None), Ok(0));
            assert_eq!(
                frame.partition_control(1, PartitionOp::QueryState, None),
                Ok(PartitionState::Running.as_u32() as u64)
            );
            assert_eq!(frame.partition_control(1, PartitionOp::Stop, None), Ok(0));
            assert_eq!(frame.partition_control(1, PartitionOp::Scrub, None), Ok(0));
            assert_eq!(
                frame.partition_control(1, PartitionOp::QueryState, None),
                Ok(PartitionState::Empty.as_u32() as u64)
            );
        }

        #[cfg(feature = "test-console")]
        #[test]
        fn mock_p0_frame_records_test_console_writes() {
            let mut frame = mock::MockP0Frame::with_arena_size(0, 2, 4096).unwrap();
            frame.console_write(2, b"hello agent 2\n").unwrap();
            assert_eq!(
                frame.console_writes,
                std::vec![(2, b"hello agent 2\n".to_vec())]
            );
            assert_eq!(
                frame.console_write(0, b"nope"),
                Err(FrameError::InvalidRange)
            );
        }

        #[test]
        fn validate_ckpt_init_mode_rejects_unprovisioned_and_allows_supported() {
            assert_eq!(
                validate_ckpt_init_mode(0, 0, 0, false, false, false),
                Ok(CkptInitMode::Disabled)
            );
            assert_eq!(
                validate_ckpt_init_mode(0, 19443, 19444, true, false, false),
                Ok(CkptInitMode::Disabled)
            );
            assert_eq!(
                validate_ckpt_init_mode(1, 0, 0, false, false, true),
                Ok(CkptInitMode::OfflineMock)
            );
            assert!(validate_ckpt_init_mode(1, 0, 0, false, false, false).is_err());
            assert!(validate_ckpt_init_mode(1, 19443, 0, true, true, true).is_err());
            assert!(validate_ckpt_init_mode(1, 0, 19444, true, true, true).is_err());
            assert!(validate_ckpt_init_mode(1, 19443, 19444, false, true, true).is_err());
            // Critical regression check: enabled with nonzero endpoints and NO CA roots MUST fail closed.
            assert!(validate_ckpt_init_mode(1, 19443, 19444, true, false, true).is_err());
            assert!(validate_ckpt_init_mode(1, 19443, 19444, true, false, false).is_err());
            assert!(validate_ckpt_init_mode(1, 19443, 19444, true, true, false).is_err());
            assert_eq!(
                validate_ckpt_init_mode(1, 19443, 19444, true, true, true),
                Ok(CkptInitMode::LiveVirtioNetTestCa)
            );
        }

        #[test]
        fn scoped_owner_pumps_block_read_with_pending_net_completion_without_aliasing() {
            use core::cell::RefCell;
            use std::collections::VecDeque;
            use std::rc::Rc;

            struct Owner {
                blk_ready: VecDeque<u64>,
                net_ready: VecDeque<u64>,
                blk_seen: std::vec::Vec<u64>,
                net_seen: std::vec::Vec<u64>,
            }
            impl Owner {
                fn pump_net(&mut self) {
                    while let Some(c) = self.net_ready.pop_front() {
                        self.net_seen.push(c);
                    }
                }
                fn poll_blk(&mut self) -> Option<u64> {
                    let item = self.blk_ready.pop_front();
                    if let Some(id) = item {
                        self.blk_seen.push(id);
                    }
                    item
                }
            }

            let owner = Rc::new(RefCell::new(Owner {
                blk_ready: VecDeque::from([101, 102]),
                net_ready: VecDeque::from([201, 202]),
                blk_seen: std::vec::Vec::new(),
                net_seen: std::vec::Vec::new(),
            }));

            // Each borrow is strictly scoped and dropped before any peer callback runs —
            // zero raw pointers, zero aliased `&mut` references.
            let handle_blk = Rc::clone(&owner);
            let handle_net = Rc::clone(&owner);
            let first = handle_blk.try_borrow_mut().expect("no alias").poll_blk();
            assert_eq!(first, Some(101));
            handle_net.try_borrow_mut().expect("no alias").pump_net();
            let second = handle_blk.try_borrow_mut().expect("no alias").poll_blk();
            assert_eq!(second, Some(102));

            let done = owner.borrow();
            assert_eq!(done.blk_seen, std::vec![101, 102]);
            assert_eq!(done.net_seen, std::vec![201, 202]);
        }
    }
}

/// Validated startup mode for Partition 0's checkpoint service.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CkptInitMode {
    /// Checkpointing is disabled (`ckpt_enabled == 0`).
    Disabled,
    /// Offline mock store/coordinator strictly for `test-console` bring-up (`IT02`)
    /// when both network endpoint ports are zero.
    OfflineMock,
    /// Live `S3ObjectStore` + `CoordinatorClient` (`CK13`) over `virtio-net-pci`
    /// using an ephemeral test root CA strictly under `test-console` + `it06b_has_test_ca`.
    LiveVirtioNetTestCa,
}

/// Validates `P0BootInfo` checkpoint settings fail-closed BEFORE entering the
/// worker loop so unsupported endpoint/CA combinations never install
/// `coord_session = None` or silently skip checkpoints.
pub const fn validate_ckpt_init_mode(
    ckpt_enabled: u8,
    s3_port: u16,
    coord_port: u16,
    has_net: bool,
    has_test_ca: bool,
    is_test_console: bool,
) -> Result<CkptInitMode, &'static str> {
    if ckpt_enabled == 0 {
        return Ok(CkptInitMode::Disabled);
    }
    if s3_port == 0 && coord_port == 0 {
        if is_test_console {
            return Ok(CkptInitMode::OfflineMock);
        }
        return Err("mock checkpoint mode forbidden in confidential build");
    }
    if s3_port == 0 || coord_port == 0 {
        return Err("incomplete networked checkpoint endpoints");
    }
    if !has_net {
        return Err("networked checkpointing requires virtio-net");
    }
    if is_test_console && has_test_ca {
        return Ok(CkptInitMode::LiveVirtioNetTestCa);
    }
    Err("networked checkpointing requires provisioned TLS root CA and attestation session support (deferred to IT07b/IT08b)")
}
