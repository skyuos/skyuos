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

pub use arena::RawArenaView;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use bare_metal::{invoke_p0_call, p0_syscall, BareMetalP0Frame, SyscallResult};

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{
    AttestationReq, BounceIoComp, BounceIoDesc, PartitionLoadSpec, PartitionOp, SnapCommitAckNotice,
};

/// Safe interface over Partition 0's privileged `cvm-hv` hypercalls and mapped
/// agent DMA arenas (design §3.2, §4.3, §7.1).
///
/// Implemented by `BareMetalP0Frame` on `x86_64-unknown-none` and by
/// `mock::MockP0Frame` in host tests (`mock` feature).
pub trait P0Frame {
    /// Bounds-checked handle to an agent partition's `[STATIC_DMA_ARENA]`.
    type ArenaView: UntypedSliceOps;

    /// Returns this Partition 0 worker's static worker identifier.
    fn worker_id(&self) -> u16;

    /// Returns the number of configured agent partitions.
    fn agent_count(&self) -> u16;

    /// Returns the shared DMA arena view for `partition_id` (`1..=agent_count()`),
    /// or `None` if `partition_id` is `0` or out of range.
    fn agent_arena(&self, partition_id: u16) -> Option<&Self::ArenaView>;

    /// Atomically swaps this worker's `VcpuSharedState.pending_events` with `0`
    /// and returns the cleared `P0_EV_*` bitmask.
    fn take_pending_events(&mut self) -> u32;

    /// Sets or clears this worker's `VcpuSharedState.poll_active` flag so `cvm-hv`
    /// elides doorbell IPIs while the worker is hot-polling (design §7.1).
    fn set_poll_active(&mut self, active: bool);

    /// Injects `event_mask` bits into `target_partition`'s `VcpuSharedState.pending_events`
    /// (`P0Call::InjectAgentEvent`).
    fn inject_agent_event(
        &mut self,
        target_partition: u16,
        event_mask: u32,
    ) -> Result<(), FrameError>;

    /// Submits bounce I/O descriptors to `cvm-hv`'s `L0_SWIOTLB` ring
    /// (`P0Call::BounceIoSubmit`).
    ///
    /// Validates all descriptors before accepting any: returns `Err` with zero
    /// accepted descriptors if any entry is invalid, or `Ok(n)` indicating that
    /// the prefix `[0, n)` was queued and the caller must retry `&descs[n..]`
    /// (`n == 0` when the ring is full).
    fn submit_bounce_io(&mut self, descs: &[BounceIoDesc]) -> Result<u16, FrameError>;

    /// Polls up to `out.len()` completed bounce I/O entries (`P0Call::BounceIoPoll`).
    fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError>;

    /// Drains up to `out.len()` queued [`SnapCommitAckNotice`] records
    /// (`P0Call::PollSnapCommitAcks`).
    fn poll_snap_commit_acks(&mut self, out: &mut [SnapCommitAckNotice])
        -> Result<u16, FrameError>;

    /// Requests a hardware-bound attestation report (`P0Call::GetAttestationReport`),
    /// returning the number of bytes written into `resp_buf`.
    fn request_attestation(
        &mut self,
        req: &AttestationReq,
        resp_buf: &mut [u8],
    ) -> Result<usize, FrameError>;

    /// Performs lifecycle operation `op` on `target_partition`
    /// (`P0Call::PartitionControl`).
    ///
    /// `arg` must be `Some` iff `op == PartitionOp::LoadElf`. Returns `RDX`
    /// (`PartitionState` zero-extended for `QueryState`, `0` otherwise).
    fn partition_control(
        &mut self,
        target_partition: u16,
        op: PartitionOp,
        arg: Option<&PartitionLoadSpec>,
    ) -> Result<u64, FrameError>;

    /// Forwards console bytes tagged with `agent_partition` to the host test
    /// console (`P0Call::ConsoleWrite`, `test-console` feature only).
    #[cfg(feature = "test-console")]
    fn console_write(&mut self, agent_partition: u16, bytes: &[u8]) -> Result<(), FrameError>;

    /// Arms this worker's monotonic timer (`HvCall::SetTimer`).
    fn arm_timer(&mut self, deadline_ns: u64);

    /// Yields this worker vCPU until a pending `P0_EV_*` bit arrives or the
    /// armed timer expires (`HvCall::PollOrHalt`).
    fn poll_or_halt(&mut self);

    /// Returns the current monotonic timestamp in nanoseconds.
    fn monotonic_ns(&self) -> u64;
}

#[cfg(test)]
mod tests {
    use super::*;
    use hv_abi::STATIC_DMA_ARENA_SIZE;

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
        fn mock_p0_frame_records_calls_and_enforces_contracts() {
            let mut frame = mock::MockP0Frame::with_arena_size(1, 2, 4096).unwrap();
            assert_eq!(frame.worker_id(), 1);
            assert_eq!(frame.agent_count(), 2);
            assert!(frame.agent_arena(0).is_none());
            assert!(frame.agent_arena(1).is_some());
            assert!(frame.agent_arena(2).is_some());
            assert!(frame.agent_arena(3).is_none());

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

            // Bounce I/O validation and partial prefix acceptance (WS06).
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
    }
}
