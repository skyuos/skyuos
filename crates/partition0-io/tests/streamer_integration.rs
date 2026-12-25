//! Integration tests for `CK05-streamer` (`partition0_io::streamer`).
//!
//! Exercises the public crate API end-to-end across multiple tenants/agents,
//! real `snapfs-core` volumes (`SnapFs` + `CheckpointStep`), `CK04` encrypted
//! packfiles and sealed indices, `SnapRelease` ring delivery +
//! `EV_SNAP_DOORBELL` injection, `SnapRevoke` cancellation, rollback fallback,
//! and guest restart recovery.

use std::collections::BTreeMap;

use ckpt_types::ManifestId;
use frame_api::P0Frame;
use frame_api::UntypedSliceOps;
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, snap_ctrl_p2g_slot_offset, SnapAck, SnapCommitAckNotice,
    SnapRelease, SnapReleaseOutcome, SnapRevoke, SnapRevokeReason, EV_SNAP_DOORBELL,
    SNAP_CTRL_G2P_RING, SNAP_CTRL_G2P_SLOT_SIZE, SNAP_CTRL_P2G_DATA, SNAP_CTRL_P2G_RING,
    SNAP_RELEASE_LEN,
};
use partition0_io::{
    AgentId, AgentStreamConfig, BlockIoReader, CancelSignal, CheckpointStreamer, EntropySource,
    FallbackReason, IdentityError, P0FrameEventInjector, PackIndex, PackfileReader, SendMode,
    StagedCheckpoint, StreamerError, TenantId, PACKFILE_DEK_LEN,
};
use snapfs_core::{
    encode_g2p_revoke_slot, recv_bytes_with_base, validate_block_range, AgentBaseState, BlockId,
    BlockIo, BlockIoError, CheckpointAck, CheckpointStep, CreateAttrs, FsOps, Pool, PoolLayout,
    SnapFs, BLOCK_SIZE, DEFAULT_LOG_BLOCKS,
};

struct TestRng(u64);

impl EntropySource for TestRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IdentityError> {
        for chunk in out.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

#[derive(Clone)]
struct MemIo {
    blocks: Vec<[u8; BLOCK_SIZE]>,
}

impl MemIo {
    fn new(num_blocks: u64) -> Self {
        Self {
            blocks: vec![[0u8; BLOCK_SIZE]; num_blocks as usize],
        }
    }
}

impl BlockIo for MemIo {
    fn num_blocks(&self) -> u64 {
        self.blocks.len() as u64
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
        for i in 0..count {
            buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]
                .copy_from_slice(&self.blocks[start.get() as usize + i]);
        }
        Ok(())
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
        for i in 0..count {
            self.blocks[start.get() as usize + i]
                .copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

fn test_layout(data_blocks: u64) -> PoolLayout {
    let total = 32 + DEFAULT_LOG_BLOCKS + data_blocks + 32;
    PoolLayout::new(total, DEFAULT_LOG_BLOCKS).expect("valid layout")
}

fn write_g2p_ack(arena: &MockArenaView, slot_idx: u32, ack: &SnapAck) -> u32 {
    let off = snap_ctrl_g2p_slot_offset(slot_idx);
    arena.write_bytes(off, &ack.encode().unwrap()).unwrap();
    off as u32
}

fn read_p2g_release(arena: &MockArenaView, slot_idx: u32) -> SnapRelease {
    let off = snap_ctrl_p2g_slot_offset(slot_idx);
    let mut raw = [0u8; SNAP_RELEASE_LEN];
    arena.read_bytes(off, &mut raw).unwrap();
    SnapRelease::decode(&raw).unwrap()
}

fn reassemble_verified_stream(staged: &StagedCheckpoint, dek: &[u8; PACKFILE_DEK_LEN]) -> Vec<u8> {
    let index = PackIndex::decode_verified(
        &staged.index_bytes,
        dek,
        &staged.tenant_id,
        &staged.index_ref,
    )
    .expect("index decrypts and verifies");

    let mut readers = BTreeMap::new();
    for pack in &staged.packs {
        let reader =
            PackfileReader::open_verified(&pack.bytes, &staged.tenant_id, dek, &pack.object_ref)
                .expect("packfile decrypts and verifies");
        let idx_pack = index.get_pack(&pack.pack_id).expect("pack in index");
        reader
            .verify_against_index_pack(idx_pack)
            .expect("pack matches index");
        readers.insert(pack.pack_id, reader);
    }

    let mut out = Vec::new();
    for entry in index.entries().values() {
        let reader = readers.get(&entry.pack_id).expect("pack reader");
        out.extend_from_slice(&reader.read_extent(entry).expect("read verified extent"));
    }
    assert_eq!(out.len() as u64, staged.stream_byte_len);
    out
}

#[test]
fn multi_tenant_multi_extent_isolation_and_full_incremental_rollback_cycle() {
    let layout = test_layout(256);
    let lin1 = [0x11; 16];
    let lin2 = [0x22; 16];
    let dek1 = [0xA1; PACKFILE_DEK_LEN];
    let dek2 = [0xB2; PACKFILE_DEK_LEN];
    let mut rng = TestRng(0xDEAD_BEEF);

    let mut streamer = CheckpointStreamer::new();
    let mut cfg1 = AgentStreamConfig::new(
        AgentId(1),
        TenantId::new("alpha").unwrap(),
        lin1,
        layout,
        "alpha/a1",
    )
    .unwrap();
    cfg1.extent_target_bytes = 4096; // Force multiple extents inside the packfile.
    streamer.register_agent(cfg1).unwrap();

    let cfg2 = AgentStreamConfig::new(
        AgentId(2),
        TenantId::new("beta").unwrap(),
        lin2,
        layout,
        "beta/a2",
    )
    .unwrap();
    streamer.register_agent(cfg2).unwrap();

    // Populate agent 1 with a multi-block file (> 12 KiB).
    let mut fs1 = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0x11; 32],
        64,
        1,
        false,
    )
    .unwrap();
    let mut step1 = CheckpointStep::for_pool(lin1, fs1.pool_mut(), false);
    let root1 = fs1.root();
    let file1 = fs1
        .create(
            root1,
            b"multi.bin",
            CreateAttrs {
                mode: 0o100_644,
                uid: 1,
                gid: 1,
                now_ns: 10,
            },
        )
        .unwrap();
    let payload1: Vec<u8> = (0..(12 * 1024)).map(|i| ((i % 251) as u8).max(1)).collect();
    fs1.write(file1, 0, &payload1, 11).unwrap();

    // Populate agent 2 independently.
    let mut fs2 = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0x22; 32],
        64,
        1,
        false,
    )
    .unwrap();
    let mut step2 = CheckpointStep::for_pool(lin2, fs2.pool_mut(), false);
    let root2 = fs2.root();
    let file2 = fs2
        .create(
            root2,
            b"secret.txt",
            CreateAttrs {
                mode: 0o100_600,
                uid: 2,
                gid: 2,
                now_ns: 20,
            },
        )
        .unwrap();
    fs2.write(file2, 0, b"tenant beta private data", 21)
        .unwrap();

    let mut frame = MockP0Frame::with_arena_size(0, 3, 0x6000).unwrap();

    // Checkpoint agent 1 (full send, multiple extents).
    let CheckpointAck::Committed { ack: a1_ack1, .. } = fs1
        .checkpoint_for_send_with_step(&mut step1, 100, true)
        .unwrap()
    else {
        panic!("expected committed ack for agent 1");
    };
    let a1_off1 = write_g2p_ack(frame.agent_arena(1).unwrap(), 0, &a1_ack1);
    let a1_s1 = {
        let arena = frame.agent_arena(1).unwrap().clone();
        let mut inj = P0FrameEventInjector(&mut frame);
        streamer
            .stream_checkpoint_from_notice(
                AgentId(1),
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: a1_off1,
                },
                &arena,
                BlockIoReader(fs1.io_mut()),
                &dek1,
                &mut rng,
                &mut inj,
            )
            .unwrap()
            .unwrap()
    };
    assert_eq!(a1_s1.mode, SendMode::Full);
    assert!(a1_s1.packs[0].extent_count >= 3);

    // Checkpoint agent 2 (full send).
    let CheckpointAck::Committed { ack: a2_ack1, .. } = fs2
        .checkpoint_for_send_with_step(&mut step2, 100, true)
        .unwrap()
    else {
        panic!("expected committed ack for agent 2");
    };
    let a2_off1 = write_g2p_ack(frame.agent_arena(2).unwrap(), 0, &a2_ack1);
    let a2_s1 = {
        let arena = frame.agent_arena(2).unwrap().clone();
        let mut inj = P0FrameEventInjector(&mut frame);
        streamer
            .stream_checkpoint_from_notice(
                AgentId(2),
                &SnapCommitAckNotice {
                    partition_id: 2,
                    reserved: 0,
                    ack_dma_off: a2_off1,
                },
                &arena,
                BlockIoReader(fs2.io_mut()),
                &dek2,
                &mut rng,
                &mut inj,
            )
            .unwrap()
            .unwrap()
    };

    // Strict cross-tenant isolation: neither DEK nor TenantId can open the other.
    assert!(PackIndex::decode_verified(
        &a1_s1.index_bytes,
        &dek2,
        &a1_s1.tenant_id,
        &a1_s1.index_ref
    )
    .is_err());
    assert!(PackIndex::decode_verified(
        &a1_s1.index_bytes,
        &dek1,
        &a2_s1.tenant_id,
        &a1_s1.index_ref
    )
    .is_err());

    // Drain P2G release for agent 1 back through SnapFs::handle_snap_doorbell.
    let mut p2g_copy = vec![0u8; SNAP_CTRL_P2G_DATA.len];
    frame
        .agent_arena(1)
        .unwrap()
        .read_bytes(SNAP_CTRL_P2G_DATA.offset, &mut p2g_copy)
        .unwrap();
    let p2g_head = frame
        .agent_arena(1)
        .unwrap()
        .load_u32_acquire(SNAP_CTRL_P2G_RING.offset)
        .unwrap();
    let mut p2g_tail = 0u32;
    let rel = read_p2g_release(frame.agent_arena(1).unwrap(), 0);
    assert_eq!(rel.outcome, SnapReleaseOutcome::Staged);
    let mut unused_io = MemIo::new(layout.total_blocks());
    let doorbell = step1
        .handle_doorbell(
            fs1.pool_mut(),
            &mut unused_io,
            &p2g_copy,
            p2g_head,
            &mut p2g_tail,
            false,
            101,
            false,
        )
        .unwrap();
    assert_eq!(doorbell.releases.len(), 1);
    assert_eq!(p2g_tail, 1);
    assert_eq!(step1.holds().active_hold_count(), 0);

    // Replay agent 1 full checkpoint onto receiver pool.
    let mut dst_io = MemIo::new(layout.total_blocks());
    let mut dst_pool = Pool::new_empty(layout, [0x99; 32], 64).unwrap();
    let mut dst_base = AgentBaseState::new();
    let m1 = ManifestId::from_bytes([0x01; 32]);
    let stream1 = reassemble_verified_stream(&a1_s1, &dek1);
    let r1 = recv_bytes_with_base(
        &mut dst_pool,
        &mut dst_io,
        &mut dst_base,
        m1,
        &stream1,
        Some(a1_s1.send_summary.root_dir_id),
        false,
        150,
    )
    .unwrap();
    assert_eq!(r1.root_logical_blake3, a1_s1.root_logical_blake3);
    streamer.confirm_staged_pin(&a1_s1, m1).unwrap();

    // Update agent 1 -> incremental send -> replay onto receiver pool.
    fs1.write(file1, 0, b"PATCHED-HEAD", 200).unwrap();
    let CheckpointAck::Committed { ack: a1_ack2, .. } = fs1
        .checkpoint_for_send_with_step(&mut step1, 200, true)
        .unwrap()
    else {
        panic!("expected committed ack 2");
    };
    let a1_off2 = write_g2p_ack(frame.agent_arena(1).unwrap(), 1, &a1_ack2);
    let a1_s2 = {
        let arena = frame.agent_arena(1).unwrap().clone();
        let mut inj = P0FrameEventInjector(&mut frame);
        streamer
            .stream_checkpoint_from_notice(
                AgentId(1),
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: a1_off2,
                },
                &arena,
                BlockIoReader(fs1.io_mut()),
                &dek1,
                &mut rng,
                &mut inj,
            )
            .unwrap()
            .unwrap()
    };
    assert_eq!(
        a1_s2.mode,
        SendMode::Incremental {
            base_manifest_id: m1,
            base_txg: a1_s1.local_txg
        }
    );
    assert_ne!(a1_s1.index_ref.key, a1_s2.index_ref.key);
    assert_ne!(a1_s1.packs[0].object_ref.key, a1_s2.packs[0].object_ref.key);

    let m2 = ManifestId::from_bytes([0x02; 32]);
    let stream2 = reassemble_verified_stream(&a1_s2, &dek1);
    let r2 = recv_bytes_with_base(
        &mut dst_pool,
        &mut dst_io,
        &mut dst_base,
        m2,
        &stream2,
        Some(a1_s2.send_summary.root_dir_id),
        false,
        250,
    )
    .unwrap();
    assert_eq!(r2.root_logical_blake3, a1_s2.root_logical_blake3);
    streamer.confirm_staged_pin(&a1_s2, m2).unwrap();

    // Rollback forces fallback to full send, even on the same lineage!
    streamer.clear_base_on_rollback(AgentId(1)).unwrap();
    let CheckpointAck::Committed { ack: a1_ack3, .. } = fs1
        .checkpoint_for_send_with_step(&mut step1, 300, true)
        .unwrap()
    else {
        panic!("expected committed ack 3");
    };
    let a1_off3 = write_g2p_ack(frame.agent_arena(1).unwrap(), 2, &a1_ack3);
    let a1_s3 = {
        let arena = frame.agent_arena(1).unwrap().clone();
        let mut inj = P0FrameEventInjector(&mut frame);
        streamer
            .stream_checkpoint_from_notice(
                AgentId(1),
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: a1_off3,
                },
                &arena,
                BlockIoReader(fs1.io_mut()),
                &dek1,
                &mut rng,
                &mut inj,
            )
            .unwrap()
            .unwrap()
    };
    assert_eq!(a1_s3.mode, SendMode::Full);
    assert_eq!(a1_s3.fallback_reason, Some(FallbackReason::NoBaseRecord));
    assert_eq!(a1_s3.root_logical_blake3, a1_s2.root_logical_blake3);

    // Every completed checkpoint injected EV_SNAP_DOORBELL.
    assert_eq!(
        frame
            .injected_events
            .iter()
            .filter(|&&(id, mask)| id == 1 && mask == EV_SNAP_DOORBELL)
            .count(),
        3
    );
    assert_eq!(
        frame
            .injected_events
            .iter()
            .filter(|&&(id, mask)| id == 2 && mask == EV_SNAP_DOORBELL)
            .count(),
        1
    );

    // Sanity check agent 2 stream also decodes cleanly with dek2.
    let _ = reassemble_verified_stream(&a2_s1, &dek2);
}

#[test]
fn revoke_and_restart_leave_no_partial_state_and_allow_clean_recovery() {
    let layout = test_layout(128);
    let lineage = [0x55; 16];
    let agent = AgentId(1);
    let dek = [0x77; PACKFILE_DEK_LEN];
    let mut rng = TestRng(42);

    let mut fs = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0x33; 32],
        64,
        1,
        false,
    )
    .unwrap();
    let mut step = CheckpointStep::for_pool_with_nonce(lineage, fs.pool_mut(), 7, false);
    let root = fs.root();
    let file = fs
        .create(
            root,
            b"data.txt",
            CreateAttrs {
                mode: 0o100_644,
                uid: 0,
                gid: 0,
                now_ns: 10,
            },
        )
        .unwrap();
    fs.write(file, 0, b"durable before restart", 11).unwrap();

    let mut streamer = CheckpointStreamer::new();
    streamer
        .register_agent(
            AgentStreamConfig::new(
                agent,
                TenantId::new("gamma").unwrap(),
                lineage,
                layout,
                "gamma/a1",
            )
            .unwrap(),
        )
        .unwrap();

    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
    let arena = frame.agent_arena(1).unwrap().clone();

    let CheckpointAck::Committed { ack, hold_id, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 50, true)
        .unwrap()
    else {
        panic!("expected committed ack");
    };

    let ack_off = write_g2p_ack(&arena, 0, &ack);
    let validated_ack = streamer
        .consume_snap_ack_notice(
            agent,
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: ack_off,
            },
            &arena,
        )
        .unwrap();

    // Abort mid-stream via live SnapRevoke slot in G2P ring.
    let mut slot = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
    encode_g2p_revoke_slot(
        &SnapRevoke {
            reason: SnapRevokeReason::ReserveExceeded,
            hold_id,
        },
        &mut slot,
    );
    arena
        .write_bytes(snap_ctrl_g2p_slot_offset(0), &slot)
        .unwrap();
    arena
        .store_u32_release(SNAP_CTRL_G2P_RING.offset, 1)
        .unwrap();

    let mut inj = P0FrameEventInjector(&mut frame);
    let res = streamer.stream_committed_ack(
        agent,
        &validated_ack,
        &arena,
        BlockIoReader(fs.io_mut()),
        &dek,
        &mut rng,
        &mut inj,
        || None,
    );
    assert_eq!(
        res,
        Err(StreamerError::Revoked {
            hold_id,
            reason: SnapRevokeReason::ReserveExceeded
        })
    );
    assert!(!streamer.has_in_flight(agent).unwrap());
    assert_eq!(
        read_p2g_release(&arena, 0),
        SnapRelease {
            outcome: SnapReleaseOutcome::Cancelled,
            hold_id
        }
    );

    // Mid-stream restart drops ephemeral state and advances epoch.
    let ack2 = SnapAck::committed(
        lineage,
        validated_ack.txg().unwrap().get(),
        hold_id + 1,
        validated_ack.root_bp().unwrap().to_bytes().unwrap(),
    );
    let ack2_off = write_g2p_ack(&arena, 1, &ack2);
    let validated_ack2 = streamer
        .consume_snap_ack_notice(
            agent,
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: ack2_off,
            },
            &arena,
        )
        .unwrap();
    let res2 = streamer.stream_committed_ack(
        agent,
        &validated_ack2,
        &arena,
        BlockIoReader(fs.io_mut()),
        &dek,
        &mut rng,
        &mut inj,
        || Some(CancelSignal::Restart),
    );
    assert_eq!(
        res2,
        Err(StreamerError::Restarted {
            agent_id: agent,
            hold_id: hold_id + 1
        })
    );
    assert_eq!(streamer.agent_epoch(agent).unwrap(), 1);
    assert_eq!(streamer.pending_release_count(agent).unwrap(), 0);

    // Guest reboots with a fresh CheckpointStep nonce and resumes cleanly.
    let _ = ack;
    let mut step_reboot = CheckpointStep::for_pool_with_nonce(lineage, fs.pool_mut(), 99, false);
    let CheckpointAck::Committed {
        ack: ack_reboot, ..
    } = fs
        .checkpoint_for_send_with_step(&mut step_reboot, 60, true)
        .unwrap()
    else {
        panic!("expected committed ack after reboot");
    };
    let off = write_g2p_ack(&arena, 0, &ack_reboot);
    let staged = streamer
        .stream_checkpoint_from_notice(
            agent,
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: off,
            },
            &arena,
            BlockIoReader(fs.io_mut()),
            &dek,
            &mut rng,
            &mut inj,
        )
        .unwrap()
        .unwrap();
    assert_eq!(staged.epoch, 1);
    assert_eq!(staged.mode, SendMode::Full);
    let _ = reassemble_verified_stream(&staged, &dek);
}
