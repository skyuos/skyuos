//! End-to-end checkpoint pin protocol, writer-epoch fencing, tenant isolation,
//! crypto-shredding, read-only history open, and fork/resume integration tests
//! (`CK30-pin-protocol-tests`, `docs/skyuos-design.md` §6.5 & §9).
//!
//! Exercises the real public APIs of `SnapFs`, `VolumeCrypto` /
//! `FixedKeyTestProvider` / `VolumeKeyTable`, `CheckpointStreamer`,
//! `CheckpointPublisher`, `PinBatcher`, `MockObjectStore`, `MockCoordinator`,
//! `CK08` (`prepare_*`, `execute_signed_*`, `acquire_writer_on_resume`,
//! `fork_from_checkpoint`, `open_readonly`, `rebind_for_fork`), and `CK09`
//! (`restore_checkpoint`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use ckpt_types::ManifestId;
use frame_api::P0Frame;
use frame_api::UntypedSliceOps;
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, SnapAck, SnapCommitAckNotice, SNAP_CTRL_P2G_DATA, SNAP_CTRL_P2G_RING,
};
use partition0_io::{
    acquire_writer_on_resume, execute_signed_acquire_writer, execute_signed_fork,
    fork_from_checkpoint, manifest_object_key, open_readonly, prepare_acquire_writer, prepare_fork,
    rebind_for_fork, restore_checkpoint, session_from_identity, AgentId, AgentStreamConfig,
    BlockIoReader, BootIdentity, CheckpointPublisher, CheckpointStreamer, Coordinator,
    CoordinatorError, CoordinatorFault, EntropySource, ExtentKey, FixedKeyTestProvider,
    IdentityError, InstanceKey, LeaseOrigin, LineageId, MockCoordinator, MockObjectStore,
    ObjectStore, ObjectStoreError, P0FrameEventInjector, PackIndex, PackfileError, PackfileReader,
    PendingAgentCheckpoint, PinBatcher, PinBatcherConfig, PinRetryReason, PinRootEntry,
    PinRootOutcome, PinTerminalReason, PublishMetadata, PublishPhase, PublisherConfig,
    PublisherError, RestoreConfig, RestoreError, SendMode, SignedCoordinatorRequest,
    StagedCheckpoint, TenantId, VolumeCrypto, VolumeCryptoError, VolumeDek, VolumeKeyTable,
    WriterEpochError, PACKFILE_DEK_LEN, XTS_DATA_UNIT_SIZE,
};
use snapfs_core::{
    validate_block_range, BlockCache, BlockId, BlockIo, BlockIoError, CheckpointAck,
    CheckpointStep, CreateAttrs, EncodedStreamSink, FsError, FsOps, ObjHandle, PoolLayout,
    SendSummary, SnapFs, BLOCK_SIZE, DEFAULT_LOG_BLOCKS,
};
use zeroize::Zeroize;

/// Deterministic SplitMix64 entropy double for tests.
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

/// Simple in-memory 4 KiB block device implementing `snapfs_core::BlockIo`.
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

/// Per-volume revocable `VolumeKeyTable` supporting destroying a single
/// tenant's DEK without halting other tenants.
struct RevocableKeyTable {
    keys: BTreeMap<u64, VolumeDek>,
    destroyed: BTreeSet<u64>,
    halted: bool,
}

impl RevocableKeyTable {
    fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
            destroyed: BTreeSet::new(),
            halted: false,
        }
    }

    fn insert(&mut self, volume_id: u64, dek: [u8; PACKFILE_DEK_LEN]) {
        self.destroyed.remove(&volume_id);
        self.keys.insert(volume_id, VolumeDek::new(dek));
    }

    fn destroy_volume(&mut self, volume_id: u64) {
        if let Some(mut dek) = self.keys.remove(&volume_id) {
            dek.zeroize();
        }
        self.destroyed.insert(volume_id);
    }
}

impl VolumeKeyTable for RevocableKeyTable {
    fn get_volume_dek(&self, volume_id: u64) -> Result<VolumeDek, VolumeCryptoError> {
        if self.halted {
            return Err(VolumeCryptoError::CryptoHalted);
        }
        if self.destroyed.contains(&volume_id) {
            return Err(VolumeCryptoError::KeyUnavailable { volume_id });
        }
        let dek = self
            .keys
            .get(&volume_id)
            .ok_or(VolumeCryptoError::UnknownVolume { volume_id })?;
        Ok(VolumeDek::new(*dek.as_bytes()))
    }

    fn halt_and_zeroize(&mut self) {
        self.halted = true;
        for dek in self.keys.values_mut() {
            dek.zeroize();
        }
        self.keys.clear();
    }

    fn is_halted(&self) -> bool {
        self.halted
    }
}

fn test_layout(data_blocks: u64) -> PoolLayout {
    PoolLayout::new(
        32 + DEFAULT_LOG_BLOCKS + data_blocks + 32,
        DEFAULT_LOG_BLOCKS,
    )
    .expect("valid layout")
}

fn file_attrs(now_ns: u64) -> CreateAttrs {
    CreateAttrs {
        mode: 0o100_644,
        uid: 1,
        gid: 1,
        now_ns,
    }
}

fn write_file(fs: &mut SnapFs<MemIo>, name: &[u8], data: &[u8], now_ns: u64) -> ObjHandle {
    let root = fs.root();
    let handle = match fs.lookup_at(root, name) {
        Ok(existing) => {
            fs.truncate(existing.handle, 0, now_ns)
                .expect("truncate existing");
            existing.handle
        }
        Err(FsError::NotFound) => fs
            .create(root, name, file_attrs(now_ns))
            .expect("create file"),
        Err(err) => panic!("unexpected lookup error: {err}"),
    };
    if !data.is_empty() {
        fs.write(handle, 0, data, now_ns + 1).expect("write file");
    }
    handle
}

fn read_file_by_name(fs: &mut SnapFs<MemIo>, name: &[u8]) -> Option<Vec<u8>> {
    let root = fs.root();
    let handle = match fs.lookup_at(root, name) {
        Ok(entry) => entry.handle,
        Err(FsError::NotFound) => return None,
        Err(err) => panic!("unexpected lookup error: {err}"),
    };
    let st = fs.getattr(handle).expect("getattr");
    let mut out = vec![0u8; st.size as usize];
    if !out.is_empty() {
        let n = fs.read(handle, 0, &mut out).expect("read file");
        assert_eq!(n, out.len());
    }
    Some(out)
}

fn write_g2p_ack(arena: &MockArenaView, slot_idx: u32, ack: &SnapAck) -> u32 {
    let off = snap_ctrl_g2p_slot_offset(slot_idx);
    arena.write_bytes(off, &ack.encode().unwrap()).unwrap();
    off as u32
}

/// Streams a committed checkpoint for `agent_id` and drains its `SnapRelease`
/// back into `step` so the 2-hold cap is never hit.
#[allow(clippy::too_many_arguments)]
fn stage_checkpoint(
    agent_id: AgentId,
    fs: &mut SnapFs<MemIo>,
    step: &mut CheckpointStep,
    frame: &mut MockP0Frame,
    g2p_slot: u32,
    p2g_tail: &mut u32,
    streamer: &mut CheckpointStreamer,
    dek: &[u8; PACKFILE_DEK_LEN],
    rng: &mut TestRng,
    now_ns: u64,
) -> StagedCheckpoint {
    let CheckpointAck::Committed { ack, .. } = fs
        .checkpoint_for_send_with_step(step, now_ns, true)
        .expect("checkpoint commit")
    else {
        panic!("expected committed checkpoint ack");
    };
    let part_id = agent_id.0;
    let arena = frame.agent_arena(part_id).expect("agent arena").clone();
    let off = write_g2p_ack(&arena, g2p_slot, &ack);
    let mut inj = P0FrameEventInjector(frame);
    let staged = streamer
        .stream_checkpoint_from_notice(
            agent_id,
            &SnapCommitAckNotice {
                partition_id: part_id,
                reserved: 0,
                ack_dma_off: off,
            },
            &arena,
            BlockIoReader(fs.io_mut()),
            dek,
            rng,
            &mut inj,
        )
        .expect("stream checkpoint")
        .expect("staged checkpoint");

    // Drain SnapRelease back to the guest step so holds never saturate.
    let mut p2g_copy = vec![0u8; SNAP_CTRL_P2G_DATA.len];
    arena
        .read_bytes(SNAP_CTRL_P2G_DATA.offset, &mut p2g_copy)
        .expect("read p2g data");
    let p2g_head = arena
        .load_u32_acquire(SNAP_CTRL_P2G_RING.offset)
        .expect("read p2g head");
    let mut unused_io = MemIo::new(fs.pool().layout().total_blocks());
    let _ = step
        .handle_doorbell(
            fs.pool_mut(),
            &mut unused_io,
            &p2g_copy,
            p2g_head,
            p2g_tail,
            false,
            now_ns + 1,
            false,
        )
        .expect("drain snap release");

    staged
}

fn send_full_stream(
    fs: &mut SnapFs<MemIo>,
    layout: PoolLayout,
    lineage: LineageId,
) -> (Vec<u8>, SendSummary) {
    let root_bp = fs.pool().last_uberblock().unwrap().root_bp;
    let mut cache = BlockCache::new(64).unwrap();
    let mut bytes = Vec::new();
    let mut sink = EncodedStreamSink::new(|chunk: &[u8]| {
        bytes.extend_from_slice(chunk);
        Ok::<(), core::convert::Infallible>(())
    });
    let summary = snapfs_core::send_full(
        fs.io_mut(),
        &mut cache,
        &layout,
        &root_bp,
        lineage,
        &mut sink,
    )
    .expect("send_full");
    (bytes, summary)
}

#[allow(clippy::too_many_arguments)]
fn restore_and_open(
    store: &mut MockObjectStore,
    manifest_prefix: &str,
    manifest_id: ManifestId,
    tenant_id: &TenantId,
    lineage_id: LineageId,
    dek: &[u8; PACKFILE_DEK_LEN],
    layout: PoolLayout,
    log_key: [u8; 32],
) -> (
    SnapFs<MemIo>,
    partition0_io::RestoreResult,
    snapfs_core::BlkPtr,
) {
    let mut dst_io = MemIo::new(layout.total_blocks());
    let cfg = RestoreConfig::new(tenant_id.clone(), lineage_id, layout, log_key);
    let result = restore_checkpoint(store, manifest_prefix, manifest_id, dek, &cfg, &mut dst_io)
        .expect("restore_checkpoint");
    let restored_root_bp = result
        .pool
        .last_uberblock()
        .expect("restored uberblock")
        .root_bp;
    let fs = SnapFs::open(dst_io, layout, None, 64, false)
        .expect("open restored SnapFs")
        .expect("restored volume exists");
    (fs, result, restored_root_bp)
}

fn new_fs(layout: PoolLayout, log_key: [u8; 32]) -> SnapFs<MemIo> {
    SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        log_key,
        64,
        1,
        false,
    )
    .expect("format SnapFs")
}

// ============================================================================
// Acceptance Criterion 1: Partial upload leaves old head active
// ============================================================================

#[test]
fn partial_upload_leaves_old_head_and_clean_retry_advances() {
    let layout = test_layout(256);
    let lineage: LineageId = [0x10; 16];
    let tenant = TenantId::new("tenant-alpha").unwrap();
    let dek = [0xA1; PACKFILE_DEK_LEN];
    let agent = AgentId(1);
    let prefix = "tenant-alpha/a1";
    let mut rng = TestRng(0xC030_0001);

    let id_a = BootIdentity::generate(&mut rng).unwrap();
    let session_a = session_from_identity(&id_a).unwrap();

    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    let mut streamer = CheckpointStreamer::new();
    streamer
        .register_agent(
            AgentStreamConfig::new(agent, tenant.clone(), lineage, layout, prefix).unwrap(),
        )
        .unwrap();
    let mut publisher = CheckpointPublisher::new();
    let mut batcher = PinBatcher::with_config(PinBatcherConfig::default()).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();

    let lease = acquire_writer_on_resume(
        &mut coordinator,
        id_a.signing_key(),
        lineage,
        None,
        [0x01; 32],
    )
    .unwrap()
    .lease;
    assert_eq!(lease.writer_epoch(), 1);

    let mut fs = new_fs(layout, [0x11; 32]);
    let mut step = CheckpointStep::for_pool(lineage, fs.pool_mut(), false);
    let mut p2g_tail = 0u32;

    // Publish and pin seq 0 (m0).
    let payload_v0 = b"checkpoint-seq-0-original-bytes".to_vec();
    write_file(&mut fs, b"alpha-v0.txt", &payload_v0, 10);
    let staged0 = stage_checkpoint(
        agent,
        &mut fs,
        &mut step,
        &mut frame,
        0,
        &mut p2g_tail,
        &mut streamer,
        &dek,
        &mut rng,
        100,
    );
    let meta0 = PublishMetadata::new(0, lease.writer_epoch(), prefix).unwrap();
    let pub0 = publisher
        .publish_staged(&mut store, &staged0, &meta0)
        .unwrap();
    let m0 = pub0.manifest_id;
    batcher.enqueue(&pub0).unwrap();
    let report0 = batcher.tick(&mut coordinator, &session_a, 0);
    assert_eq!(report0.confirmed.len(), 1);
    assert_eq!(report0.confirmed[0].identity.manifest_id, m0);
    PinBatcher::apply_confirmed_to_streamer(&mut streamer, &report0.confirmed[0]).unwrap();

    // Advance filesystem for seq 1.
    let payload_v0_updated = b"checkpoint-seq-1-overwritten".to_vec();
    let payload_v1 = b"checkpoint-seq-1-new-file-content".to_vec();
    write_file(&mut fs, b"alpha-v0.txt", &payload_v0_updated, 200);
    write_file(&mut fs, b"alpha-v1.txt", &payload_v1, 210);
    let staged1 = stage_checkpoint(
        agent,
        &mut fs,
        &mut step,
        &mut frame,
        1,
        &mut p2g_tail,
        &mut streamer,
        &dek,
        &mut rng,
        300,
    );
    assert!(matches!(
        staged1.mode,
        SendMode::Incremental {
            base_manifest_id,
            ..
        } if base_manifest_id == m0
    ));
    let meta1 = PublishMetadata::new(1, lease.writer_epoch(), prefix).unwrap();

    // (a) Partial upload on packfile: no packfile, index, or manifest committed.
    let pack1_key = staged1.packs[0].object_ref.key.clone();
    store.inject_partial_upload(&pack1_key);
    let err = publisher
        .publish_staged(&mut store, &staged1, &meta1)
        .expect_err("packfile partial upload must fail");
    assert_eq!(
        err,
        PublisherError::ObjectStore {
            phase: PublishPhase::Packfile,
            err: ObjectStoreError::PartialUpload,
        }
    );
    assert!(!store.contains_key(&pack1_key));
    assert!(!store.contains_key(&staged1.index_ref.key));
    let snap = coordinator.get_lineage(lineage).unwrap();
    assert_eq!(snap.head, Some(m0));
    assert_eq!(snap.pinned_history, vec![m0]);

    // (b) Partial upload on index: packfile uploaded, index & manifest absent, head unchanged.
    store.inject_partial_upload(&staged1.index_ref.key);
    let err = publisher
        .publish_staged(&mut store, &staged1, &meta1)
        .expect_err("index partial upload must fail");
    assert_eq!(
        err,
        PublisherError::ObjectStore {
            phase: PublishPhase::Index,
            err: ObjectStoreError::PartialUpload,
        }
    );
    assert!(store.contains_key(&pack1_key));
    assert!(!store.contains_key(&staged1.index_ref.key));
    let snap = coordinator.get_lineage(lineage).unwrap();
    assert_eq!(snap.head, Some(m0));
    assert_eq!(snap.pinned_history, vec![m0]);

    // (c) Compute expected manifest key and inject partial upload on manifest.
    let m1_expected = ckpt_types::CheckpointManifest {
        lineage_id: staged1.lineage_id,
        seq: 1,
        writer_epoch: lease.writer_epoch(),
        sender_txg: staged1.local_txg.get(),
        root_phys_blake3: staged1.root_phys_blake3,
        root_logical_blake3: staged1.root_logical_blake3,
        base: staged1.base,
        index: staged1.index_ref.clone(),
        packs: staged1.packs.iter().map(|p| p.object_ref.clone()).collect(),
    }
    .encode_with_id()
    .unwrap()
    .1;
    let m1_key = manifest_object_key(prefix, &m1_expected).unwrap();
    store.inject_partial_upload(&m1_key);
    let err = publisher
        .publish_staged(&mut store, &staged1, &meta1)
        .expect_err("manifest partial upload must fail");
    assert_eq!(
        err,
        PublisherError::ObjectStore {
            phase: PublishPhase::Manifest,
            err: ObjectStoreError::PartialUpload,
        }
    );
    assert!(store.contains_key(&pack1_key));
    assert!(store.contains_key(&staged1.index_ref.key));
    assert!(!store.contains_key(&m1_key));
    let snap = coordinator.get_lineage(lineage).unwrap();
    assert_eq!(snap.head, Some(m0));
    assert_eq!(snap.pinned_history, vec![m0]);

    // Restore from the coordinator's still-active head (m0): exact byte-for-byte recovery.
    let (mut restored_m0, _, _) = restore_and_open(
        &mut store, prefix, m0, &tenant, lineage, &dek, layout, [0x91; 32],
    );
    assert_eq!(
        read_file_by_name(&mut restored_m0, b"alpha-v0.txt"),
        Some(payload_v0)
    );
    assert_eq!(read_file_by_name(&mut restored_m0, b"alpha-v1.txt"), None);

    // Clean retry re-uploads the exact same staged checkpoint and advances head to m1.
    let pub1 = publisher
        .publish_staged(&mut store, &staged1, &meta1)
        .expect("clean retry publish must succeed");
    assert_eq!(pub1.manifest_id, m1_expected);
    assert_eq!(pub1.seq, 1);
    batcher.enqueue(&pub1).unwrap();
    let report1 = batcher.tick(&mut coordinator, &session_a, 50);
    assert_eq!(report1.confirmed.len(), 1);
    assert_eq!(report1.confirmed[0].identity.manifest_id, pub1.manifest_id);
    PinBatcher::apply_confirmed_to_streamer(&mut streamer, &report1.confirmed[0]).unwrap();

    let snap = coordinator.get_lineage(lineage).unwrap();
    assert_eq!(snap.head, Some(pub1.manifest_id));
    assert_eq!(snap.pinned_history, vec![m0, pub1.manifest_id]);

    let (mut restored_m1, _, _) = restore_and_open(
        &mut store,
        prefix,
        pub1.manifest_id,
        &tenant,
        lineage,
        &dek,
        layout,
        [0x92; 32],
    );
    assert_eq!(
        read_file_by_name(&mut restored_m1, b"alpha-v0.txt"),
        Some(payload_v0_updated)
    );
    assert_eq!(
        read_file_by_name(&mut restored_m1, b"alpha-v1.txt"),
        Some(payload_v1)
    );
}

// ============================================================================
// Acceptance Criterion 2: Lost pin reply retries idempotently to same head
// ============================================================================

#[test]
fn lost_pin_reply_retries_idempotently_to_same_head() {
    let layout = test_layout(256);
    let lineage: LineageId = [0x20; 16];
    let tenant = TenantId::new("tenant-retry").unwrap();
    let dek = [0xB2; PACKFILE_DEK_LEN];
    let agent = AgentId(1);
    let prefix = "tenant-retry/a1";
    let mut rng = TestRng(0xC030_0002);

    let id_a = BootIdentity::generate(&mut rng).unwrap();
    let session_a = session_from_identity(&id_a).unwrap();

    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    let mut streamer = CheckpointStreamer::new();
    streamer
        .register_agent(
            AgentStreamConfig::new(agent, tenant.clone(), lineage, layout, prefix).unwrap(),
        )
        .unwrap();
    let mut publisher = CheckpointPublisher::new();
    let batcher_cfg = PinBatcherConfig {
        tick_interval_ms: 25,
        initial_retry_backoff_ms: 60,
        max_retry_backoff_ms: 200,
        ..PinBatcherConfig::default()
    };
    let mut batcher = PinBatcher::with_config(batcher_cfg).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();

    let lease = acquire_writer_on_resume(
        &mut coordinator,
        id_a.signing_key(),
        lineage,
        None,
        [0x02; 32],
    )
    .unwrap()
    .lease;

    let mut fs = new_fs(layout, [0x21; 32]);
    let mut step = CheckpointStep::for_pool(lineage, fs.pool_mut(), false);
    let mut p2g_tail = 0u32;

    // Publish seq 0 and drop its PinRoots reply after server commit.
    let v0 = b"retry-seq-0-exact-data".to_vec();
    write_file(&mut fs, b"doc.txt", &v0, 10);
    let staged0 = stage_checkpoint(
        agent,
        &mut fs,
        &mut step,
        &mut frame,
        0,
        &mut p2g_tail,
        &mut streamer,
        &dek,
        &mut rng,
        100,
    );
    let pub0 = publisher
        .publish_staged(
            &mut store,
            &staged0,
            &PublishMetadata::new(0, lease.writer_epoch(), prefix).unwrap(),
        )
        .unwrap();
    let m0 = pub0.manifest_id;
    let manifests_before_retry: Vec<String> = store
        .keys()
        .into_iter()
        .filter(|k| k.contains("/manifest-"))
        .collect();
    assert_eq!(manifests_before_retry.len(), 1);

    batcher.enqueue(&pub0).unwrap();
    coordinator.inject_fault(CoordinatorFault::DropReplyAfterCommit {
        lineage_id: lineage,
    });

    // First tick: coordinator committed m0, reply dropped.
    let r_drop = batcher.tick(&mut coordinator, &session_a, 1_000);
    assert!(r_drop.rpc_issued);
    assert_eq!(r_drop.rpc_error, Some(CoordinatorError::ReplyDropped));
    assert!(r_drop.confirmed.is_empty());
    assert_eq!(r_drop.retried.len(), 1);
    assert_eq!(r_drop.retried[0].reason, PinRetryReason::ReplyDropped);
    assert_eq!(r_drop.retried[0].identity.manifest_id, m0);
    assert_eq!(r_drop.retried[0].identity.seq, 0);

    // Server already committed m0.
    let snap_mid = coordinator.get_lineage(lineage).unwrap();
    assert_eq!(snap_mid.head, Some(m0));
    assert_eq!(snap_mid.pinned_history, vec![m0]);

    // Backoff (60 ms) exceeds tick interval (25 ms), so ticking at
    // next_retry_at_ms - 1 specifically exercises the backoff gate.
    let retry_at = r_drop.retried[0].next_retry_at_ms;
    assert_eq!(retry_at, 1_000 + batcher_cfg.initial_retry_backoff_ms);
    assert!(
        !batcher
            .tick(&mut coordinator, &session_a, retry_at.saturating_sub(1))
            .rpc_issued
    );

    // Retry tick confirms idempotently to the exact same (m0, seq 0) with zero duplication.
    let r_ok = batcher.tick(&mut coordinator, &session_a, retry_at);
    assert!(r_ok.rpc_issued);
    assert!(r_ok.rpc_error.is_none());
    assert_eq!(r_ok.confirmed.len(), 1);
    assert!(r_ok.confirmed[0].idempotent_retry);
    assert_eq!(r_ok.confirmed[0].identity.manifest_id, m0);
    assert_eq!(r_ok.confirmed[0].identity.seq, 0);
    assert!(r_ok.confirmed[0].base_record_updated);

    let snap_after = coordinator.get_lineage(lineage).unwrap();
    assert_eq!(snap_after.head, Some(m0));
    assert_eq!(snap_after.pinned_history, vec![m0]);
    let manifests_after_retry: Vec<String> = store
        .keys()
        .into_iter()
        .filter(|k| k.contains("/manifest-"))
        .collect();
    assert_eq!(manifests_after_retry, manifests_before_retry);

    // (a) Non-idempotent retry: same new_head = m0 with mismatched expected_head
    // (`Some(m0)` != recorded `None`) is rejected as `AlreadyPinned` because
    // `expected_head == new_head`.
    let bad_expected = coordinator
        .pin_roots(
            &session_a,
            &[PinRootEntry {
                lineage_id: lineage,
                writer_epoch: lease.writer_epoch(),
                expected_head: Some(m0),
                new_head: m0,
            }],
        )
        .unwrap();
    assert_eq!(
        bad_expected,
        vec![PinRootOutcome::AlreadyPinned { current_head: m0 }]
    );
    assert_eq!(coordinator.get_lineage(lineage).unwrap(), snap_after);

    PinBatcher::apply_confirmed_to_streamer(&mut streamer, &r_ok.confirmed[0]).unwrap();

    // Advance to seq 1 with DropNextPinReply to verify chaining + incremental send after retry.
    let v1 = b"retry-seq-1-chained-after-idempotent-confirm".to_vec();
    write_file(&mut fs, b"doc.txt", &v1, 200);
    let staged1 = stage_checkpoint(
        agent,
        &mut fs,
        &mut step,
        &mut frame,
        1,
        &mut p2g_tail,
        &mut streamer,
        &dek,
        &mut rng,
        300,
    );
    assert!(matches!(
        staged1.mode,
        SendMode::Incremental {
            base_manifest_id,
            ..
        } if base_manifest_id == m0
    ));
    let pub1 = publisher
        .publish_staged(
            &mut store,
            &staged1,
            &PublishMetadata::new(1, lease.writer_epoch(), prefix).unwrap(),
        )
        .unwrap();
    let m1 = pub1.manifest_id;

    batcher.enqueue(&pub1).unwrap();
    coordinator.inject_fault(CoordinatorFault::DropNextPinReply);
    let r1_tick_ms = retry_at + batcher_cfg.tick_interval_ms;
    // Tick before `last_tick_ms + tick_interval_ms` is gated even with no backoff active.
    assert!(
        !batcher
            .tick(&mut coordinator, &session_a, r1_tick_ms.saturating_sub(1))
            .rpc_issued
    );
    let r1_drop = batcher.tick(&mut coordinator, &session_a, r1_tick_ms);
    assert_eq!(r1_drop.rpc_error, Some(CoordinatorError::ReplyDropped));
    let r1_retry_ms = r1_drop.retried[0].next_retry_at_ms;
    assert_eq!(
        r1_retry_ms,
        r1_tick_ms + batcher_cfg.initial_retry_backoff_ms
    );
    assert!(
        !batcher
            .tick(&mut coordinator, &session_a, r1_retry_ms.saturating_sub(1))
            .rpc_issued
    );
    let r1_ok = batcher.tick(&mut coordinator, &session_a, r1_retry_ms);
    assert_eq!(r1_ok.confirmed.len(), 1);
    assert!(r1_ok.confirmed[0].idempotent_retry);
    assert_eq!(r1_ok.confirmed[0].identity.manifest_id, m1);
    assert_eq!(r1_ok.confirmed[0].identity.seq, 1);
    PinBatcher::apply_confirmed_to_streamer(&mut streamer, &r1_ok.confirmed[0]).unwrap();

    let snap_final = coordinator.get_lineage(lineage).unwrap();
    assert_eq!(snap_final.head, Some(m1));
    assert_eq!(snap_final.pinned_history, vec![m0, m1]);

    // (b) Stale expected_head pin returns HeadMismatch without mutating coordinator.
    let stale_cas = coordinator
        .pin_roots(
            &session_a,
            &[PinRootEntry {
                lineage_id: lineage,
                writer_epoch: lease.writer_epoch(),
                expected_head: Some(m0),
                new_head: ManifestId::from_bytes([0xDD; 32]),
            }],
        )
        .unwrap();
    assert_eq!(
        stale_cas,
        vec![PinRootOutcome::HeadMismatch {
            current_head: Some(m1),
        }]
    );
    assert_eq!(coordinator.get_lineage(lineage).unwrap(), snap_final);

    // (c) Re-pinning m0 after m1 returns AlreadyPinned without mutating coordinator.
    let rollback_pin = coordinator
        .pin_roots(
            &session_a,
            &[PinRootEntry {
                lineage_id: lineage,
                writer_epoch: lease.writer_epoch(),
                expected_head: Some(m1),
                new_head: m0,
            }],
        )
        .unwrap();
    assert_eq!(
        rollback_pin,
        vec![PinRootOutcome::AlreadyPinned { current_head: m1 }]
    );
    assert_eq!(coordinator.get_lineage(lineage).unwrap(), snap_final);

    let (mut restored, _, _) = restore_and_open(
        &mut store, prefix, m1, &tenant, lineage, &dek, layout, [0x93; 32],
    );
    assert_eq!(read_file_by_name(&mut restored, b"doc.txt"), Some(v1));
}

// ============================================================================
// Acceptance Criterion 3: Fenced epoch, wrong key & tampered signed requests
// ============================================================================

#[test]
fn fenced_epoch_wrong_key_and_tampered_signed_requests_rejected() {
    let layout = test_layout(256);
    let lineage: LineageId = [0x30; 16];
    let child_lineage: LineageId = [0x31; 16];
    let tenant = TenantId::new("tenant-fence").unwrap();
    let dek = [0xC3; PACKFILE_DEK_LEN];
    let agent = AgentId(1);
    let prefix = "tenant-fence/a1";
    let mut rng = TestRng(0xC030_0003);

    let id_a = BootIdentity::generate(&mut rng).unwrap();
    let id_b = BootIdentity::generate(&mut rng).unwrap();
    let key_a = InstanceKey::new(id_a.signing_key().public_key()).unwrap();
    let key_b = InstanceKey::new(id_b.signing_key().public_key()).unwrap();
    assert_ne!(key_a, key_b);
    let session_a = session_from_identity(&id_a).unwrap();
    let session_b = session_from_identity(&id_b).unwrap();

    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    let mut streamer = CheckpointStreamer::new();
    streamer
        .register_agent(
            AgentStreamConfig::new(agent, tenant.clone(), lineage, layout, prefix).unwrap(),
        )
        .unwrap();
    let mut publisher = CheckpointPublisher::new();
    let mut batcher_a = PinBatcher::with_config(PinBatcherConfig::default()).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();

    // A acquires epoch 1 and pins m0.
    let lease_a = acquire_writer_on_resume(
        &mut coordinator,
        id_a.signing_key(),
        lineage,
        None,
        [0x10; 32],
    )
    .unwrap()
    .lease;
    assert_eq!(lease_a.writer_epoch(), 1);

    let mut fs = new_fs(layout, [0x31; 32]);
    let mut step = CheckpointStep::for_pool(lineage, fs.pool_mut(), false);
    let mut p2g_tail = 0u32;

    write_file(&mut fs, b"state.txt", b"epoch-1-head", 10);
    let staged0 = stage_checkpoint(
        agent,
        &mut fs,
        &mut step,
        &mut frame,
        0,
        &mut p2g_tail,
        &mut streamer,
        &dek,
        &mut rng,
        100,
    );
    let pub0 = publisher
        .publish_staged(
            &mut store,
            &staged0,
            &PublishMetadata::new(0, lease_a.writer_epoch(), prefix).unwrap(),
        )
        .unwrap();
    let m0 = pub0.manifest_id;
    batcher_a.enqueue(&pub0).unwrap();
    let r0 = batcher_a.tick(&mut coordinator, &session_a, 0);
    assert_eq!(r0.confirmed.len(), 1);
    PinBatcher::apply_confirmed_to_streamer(&mut streamer, &r0.confirmed[0]).unwrap();

    // B acquires writer at m0, advancing epoch to 2 bound to B's key.
    let lease_b = acquire_writer_on_resume(
        &mut coordinator,
        id_b.signing_key(),
        lineage,
        Some(&pub0.manifest),
        [0x20; 32],
    )
    .unwrap()
    .lease;
    assert_eq!(lease_b.writer_epoch(), 2);

    let snap_before = coordinator.get_lineage(lineage).unwrap();
    assert_eq!(snap_before.head, Some(m0));
    assert_eq!(snap_before.writer_epoch, 2);
    assert_eq!(snap_before.bound_key, key_b);

    // Stage seq 1 bytes.
    write_file(&mut fs, b"state.txt", b"epoch-2-candidate", 200);
    let staged1 = stage_checkpoint(
        agent,
        &mut fs,
        &mut step,
        &mut frame,
        1,
        &mut p2g_tail,
        &mut streamer,
        &dek,
        &mut rng,
        300,
    );

    // (a) A's stale-epoch PinRoots (epoch 1) is rejected as FencedEpoch { current_epoch: 2 }.
    let pub1_stale_epoch = publisher
        .publish_staged(
            &mut store,
            &staged1,
            &PublishMetadata::new(1, lease_a.writer_epoch(), prefix).unwrap(),
        )
        .unwrap();
    batcher_a.enqueue(&pub1_stale_epoch).unwrap();
    let r_fenced = batcher_a.tick(&mut coordinator, &session_a, 50);
    assert_eq!(r_fenced.failed.len(), 1);
    assert_eq!(
        r_fenced.failed[0].reason,
        PinTerminalReason::FencedEpoch { current_epoch: 2 }
    );
    assert_eq!(coordinator.get_lineage(lineage).unwrap(), snap_before);

    // (b) PinRoots carrying B's new epoch (2) over A's session (wrong key) is rejected.
    let pub1_b = publisher
        .publish_staged(
            &mut store,
            &staged1,
            &PublishMetadata::new(1, lease_b.writer_epoch(), prefix).unwrap(),
        )
        .unwrap();
    let mut batcher_wrong_key = PinBatcher::with_config(PinBatcherConfig::default()).unwrap();
    batcher_wrong_key.seed_lineage_head(lineage, m0, 0);
    batcher_wrong_key.enqueue(&pub1_b).unwrap();
    let r_unauth = batcher_wrong_key.tick(&mut coordinator, &session_a, 100);
    assert_eq!(r_unauth.failed.len(), 1);
    assert_eq!(
        r_unauth.failed[0].reason,
        PinTerminalReason::UnauthorizedKey
    );
    assert_eq!(coordinator.get_lineage(lineage).unwrap(), snap_before);

    // Also verify direct Coordinator::pin_roots enforces key binding even with matching epoch.
    let direct_outcomes = coordinator
        .pin_roots(
            &session_a,
            &[PinRootEntry {
                lineage_id: lineage,
                writer_epoch: 2,
                expected_head: Some(m0),
                new_head: pub1_b.manifest_id,
            }],
        )
        .unwrap();
    assert_eq!(direct_outcomes, vec![PinRootOutcome::UnauthorizedKey]);
    assert_eq!(coordinator.get_lineage(lineage).unwrap(), snap_before);

    // (c) Tampered / wrong-key / stale-nonce / cross-op SignedCoordinatorRequest rejected before mutation.
    let nonce_fresh = [0xAA; 32];
    let nonce_stale = [0xBB; 32];
    let prepared_acq = prepare_acquire_writer(
        &mut coordinator,
        id_a.signing_key(),
        lineage,
        Some(&pub0.manifest),
        nonce_fresh,
    )
    .unwrap();
    let mut wire = prepared_acq.signed_request.encode();
    let last_idx = wire.len() - 1;
    wire[last_idx] ^= 0x01; // Tamper one bit of signature.
    let tampered = SignedCoordinatorRequest::decode(&wire).unwrap();
    assert_eq!(
        execute_signed_acquire_writer(
            &mut coordinator,
            &tampered,
            &key_a,
            &nonce_fresh,
            prepared_acq.head_seq(),
            prepared_acq.origin(),
        ),
        Err(WriterEpochError::InvalidSignature)
    );
    assert_eq!(coordinator.get_lineage(lineage).unwrap(), snap_before);

    // Validly signed by A, verified against expected signer B.
    assert_eq!(
        execute_signed_acquire_writer(
            &mut coordinator,
            &prepared_acq.signed_request,
            &key_b,
            &nonce_fresh,
            prepared_acq.head_seq(),
            prepared_acq.origin(),
        ),
        Err(WriterEpochError::SignerKeyMismatch)
    );
    assert_eq!(coordinator.get_lineage(lineage).unwrap(), snap_before);

    // Validly signed with nonce_fresh, presented against stale nonce_stale.
    assert_eq!(
        execute_signed_acquire_writer(
            &mut coordinator,
            &prepared_acq.signed_request,
            &key_a,
            &nonce_stale,
            prepared_acq.head_seq(),
            prepared_acq.origin(),
        ),
        Err(WriterEpochError::NonceMismatch)
    );
    assert_eq!(coordinator.get_lineage(lineage).unwrap(), snap_before);

    // Cross-op: a validly signed Fork envelope (op_tag == COORD_OP_FORK) passes
    // signature/domain/nonce/signer checks, then is rejected with OpTagMismatch
    // by execute_signed_acquire_writer before any coordinator mutation.
    let prepared_fork = prepare_fork(
        id_a.signing_key(),
        lineage,
        &pub0.manifest,
        child_lineage,
        nonce_fresh,
    )
    .unwrap();
    assert_eq!(
        execute_signed_acquire_writer(
            &mut coordinator,
            &prepared_fork.signed_request,
            &key_a,
            &nonce_fresh,
            Some(prepared_fork.forked_seq()),
            LeaseOrigin::Resume,
        ),
        Err(WriterEpochError::OpTagMismatch)
    );
    assert_eq!(coordinator.get_lineage(lineage).unwrap(), snap_before);
    assert!(coordinator.get_lineage(child_lineage).is_none());

    // Tampered Fork request rejected before creating child lineage.
    let mut fork_wire = prepared_fork.signed_request.encode();
    let fork_last = fork_wire.len() - 1;
    fork_wire[fork_last] ^= 0x80;
    let tampered_fork = SignedCoordinatorRequest::decode(&fork_wire).unwrap();
    assert_eq!(
        execute_signed_fork(
            &mut coordinator,
            &tampered_fork,
            &key_a,
            &nonce_fresh,
            prepared_fork.forked_seq(),
        ),
        Err(WriterEpochError::InvalidSignature)
    );
    assert!(coordinator.get_lineage(child_lineage).is_none());
    assert_eq!(coordinator.get_lineage(lineage).unwrap(), snap_before);

    // Positive control: B's valid epoch-2 pin over session_b advances the lineage cleanly.
    let mut batcher_b = PinBatcher::with_config(PinBatcherConfig::default()).unwrap();
    batcher_b.seed_lineage_head(lineage, m0, 0);
    batcher_b.enqueue(&pub1_b).unwrap();
    let r_b = batcher_b.tick(&mut coordinator, &session_b, 150);
    assert_eq!(r_b.confirmed.len(), 1);
    assert_eq!(r_b.confirmed[0].identity.manifest_id, pub1_b.manifest_id);
    assert_eq!(
        coordinator.get_lineage(lineage).unwrap().head,
        Some(pub1_b.manifest_id)
    );
}

// ============================================================================
// Acceptance Criterion 4: No packfile mixes tenants
// ============================================================================

#[test]
fn no_packfile_mixes_tenants_under_interleaved_publishing() {
    let layout = test_layout(256);
    let tenant_a = TenantId::new("tenant-a").unwrap();
    let tenant_b = TenantId::new("tenant-b").unwrap();
    let dek_a = [0x1A; PACKFILE_DEK_LEN];
    let dek_b = [0x2B; PACKFILE_DEK_LEN];
    let prefix_a = "tenant-a";
    let prefix_b = "tenant-b";
    let lin_a1: LineageId = [0xA1; 16];
    let lin_a2: LineageId = [0xA2; 16];
    let lin_b1: LineageId = [0xB1; 16];
    let mut rng = TestRng(0xC030_0004);

    // Format 3 real SnapFs volumes (two agents under tenant A, one under tenant B).
    let mut fs_a1 = new_fs(layout, [0x41; 32]);
    let data_a1: Vec<u8> = (0..(18 * 1024))
        .map(|i| ((i * 7 + 3) % 251) as u8)
        .collect();
    write_file(&mut fs_a1, b"a1.bin", &data_a1, 10);
    let mut step_a1 = CheckpointStep::for_pool(lin_a1, fs_a1.pool_mut(), false);
    assert!(matches!(
        fs_a1
            .checkpoint_for_send_with_step(&mut step_a1, 15, true)
            .unwrap(),
        CheckpointAck::Committed { .. }
    ));
    let (stream_a1, sum_a1) = send_full_stream(&mut fs_a1, layout, lin_a1);
    let bp_a1 = fs_a1.pool().last_uberblock().unwrap().root_bp;

    let mut fs_a2 = new_fs(layout, [0x42; 32]);
    let data_a2: Vec<u8> = (0..(16 * 1024))
        .map(|i| ((i * 11 + 5) % 241) as u8)
        .collect();
    write_file(&mut fs_a2, b"a2.bin", &data_a2, 20);
    let mut step_a2 = CheckpointStep::for_pool(lin_a2, fs_a2.pool_mut(), false);
    assert!(matches!(
        fs_a2
            .checkpoint_for_send_with_step(&mut step_a2, 25, true)
            .unwrap(),
        CheckpointAck::Committed { .. }
    ));
    let (stream_a2, sum_a2) = send_full_stream(&mut fs_a2, layout, lin_a2);
    let bp_a2 = fs_a2.pool().last_uberblock().unwrap().root_bp;

    let mut fs_b1 = new_fs(layout, [0x43; 32]);
    let data_b1: Vec<u8> = (0..(14 * 1024))
        .map(|i| ((i * 13 + 7) % 239) as u8)
        .collect();
    write_file(&mut fs_b1, b"b1.bin", &data_b1, 30);
    let mut step_b1 = CheckpointStep::for_pool(lin_b1, fs_b1.pool_mut(), false);
    assert!(matches!(
        fs_b1
            .checkpoint_for_send_with_step(&mut step_b1, 35, true)
            .unwrap(),
        CheckpointAck::Committed { .. }
    ));
    let (stream_b1, sum_b1) = send_full_stream(&mut fs_b1, layout, lin_b1);
    let bp_b1 = fs_b1.pool().last_uberblock().unwrap().root_bp;

    // Small packfile cap forces multiple packfiles for tenant A while interleaving tenant B.
    let mut publisher = CheckpointPublisher::with_config(PublisherConfig {
        verify_read_after_write: true,
        max_packfile_bytes: 16 * 1024,
    })
    .unwrap();
    publisher
        .register_tenant(tenant_a.clone(), prefix_a, dek_a)
        .unwrap();
    publisher
        .register_tenant(tenant_b.clone(), prefix_b, dek_b)
        .unwrap();

    // Split streams into 4 KiB chunks and interleave appends across A1, B1, A2.
    let chunks_a1: Vec<&[u8]> = stream_a1.chunks(4096).collect();
    let chunks_a2: Vec<&[u8]> = stream_a2.chunks(4096).collect();
    let chunks_b1: Vec<&[u8]> = stream_b1.chunks(4096).collect();
    let max_rounds = chunks_a1.len().max(chunks_a2.len()).max(chunks_b1.len());
    for i in 0..max_rounds {
        if let Some(chunk) = chunks_a1.get(i) {
            let key = ExtentKey::new(format!("tenant-a/a1/ext-{i:08}")).unwrap();
            publisher
                .append_tenant_extent(&tenant_a, AgentId(1), key, chunk, false, &mut rng)
                .unwrap();
        }
        if let Some(chunk) = chunks_b1.get(i) {
            let key = ExtentKey::new(format!("tenant-b/b1/ext-{i:08}")).unwrap();
            publisher
                .append_tenant_extent(&tenant_b, AgentId(3), key, chunk, false, &mut rng)
                .unwrap();
        }
        if let Some(chunk) = chunks_a2.get(i) {
            let key = ExtentKey::new(format!("tenant-a/a2/ext-{i:08}")).unwrap();
            publisher
                .append_tenant_extent(&tenant_a, AgentId(2), key, chunk, false, &mut rng)
                .unwrap();
        }
    }

    publisher
        .queue_agent_checkpoint(
            &tenant_a,
            PendingAgentCheckpoint {
                agent_id: AgentId(1),
                lineage_id: lin_a1,
                seq: 0,
                writer_epoch: 1,
                local_txg: fs_a1.pool().last_uberblock().unwrap().txg,
                root_bp: bp_a1,
                root_phys_blake3: sum_a1.header.target_root_phys,
                root_logical_blake3: sum_a1.header.target_root_logical,
                base: None,
                index_prefix: "tenant-a/a1".into(),
                manifest_prefix: "tenant-a/a1".into(),
                epoch: 0,
                base_gen: 0,
                hold_id: 1,
                release_posted: true,
            },
        )
        .unwrap();
    publisher
        .queue_agent_checkpoint(
            &tenant_a,
            PendingAgentCheckpoint {
                agent_id: AgentId(2),
                lineage_id: lin_a2,
                seq: 0,
                writer_epoch: 1,
                local_txg: fs_a2.pool().last_uberblock().unwrap().txg,
                root_bp: bp_a2,
                root_phys_blake3: sum_a2.header.target_root_phys,
                root_logical_blake3: sum_a2.header.target_root_logical,
                base: None,
                index_prefix: "tenant-a/a2".into(),
                manifest_prefix: "tenant-a/a2".into(),
                epoch: 0,
                base_gen: 0,
                hold_id: 1,
                release_posted: true,
            },
        )
        .unwrap();
    publisher
        .queue_agent_checkpoint(
            &tenant_b,
            PendingAgentCheckpoint {
                agent_id: AgentId(3),
                lineage_id: lin_b1,
                seq: 0,
                writer_epoch: 1,
                local_txg: fs_b1.pool().last_uberblock().unwrap().txg,
                root_bp: bp_b1,
                root_phys_blake3: sum_b1.header.target_root_phys,
                root_logical_blake3: sum_b1.header.target_root_logical,
                base: None,
                index_prefix: "tenant-b/b1".into(),
                manifest_prefix: "tenant-b/b1".into(),
                epoch: 0,
                base_gen: 0,
                hold_id: 1,
                release_posted: true,
            },
        )
        .unwrap();

    let mut store = MockObjectStore::new();
    let tick_report = publisher.flush_tick(&mut store, &mut rng);
    assert!(tick_report.all_succeeded());
    let published = tick_report.published();
    assert_eq!(published.len(), 3);

    // Inspect EVERY stored packfile in the shared MockObjectStore.
    let mut pack_owner: BTreeMap<String, TenantId> = BTreeMap::new();
    let mut pack_count_a = 0usize;
    let mut pack_count_b = 0usize;

    for key in store.keys() {
        if !key.contains("/pack-") {
            continue;
        }
        let bytes = store.get_object(&key).unwrap();
        let (expected_tenant, expected_dek, wrong_tenant, wrong_dek) =
            if key.starts_with("tenant-a/") {
                pack_count_a += 1;
                (&tenant_a, &dek_a, &tenant_b, &dek_b)
            } else if key.starts_with("tenant-b/") {
                pack_count_b += 1;
                (&tenant_b, &dek_b, &tenant_a, &dek_a)
            } else {
                panic!("unexpected packfile prefix: {key}");
            };

        let reader = PackfileReader::open_unverified(&bytes, expected_tenant, expected_dek)
            .expect("packfile opens under owning tenant and DEK");
        assert_eq!(reader.tenant_id(), expected_tenant);
        reader.verify_all_chunks().expect("all chunks authenticate");
        let extents = reader
            .read_all_extents()
            .expect("all stored extents decode");
        assert!(!extents.is_empty());

        // Cross-tenant decryption MUST fail closed with exact error variants.
        assert_eq!(
            PackfileReader::open_unverified(&bytes, wrong_tenant, wrong_dek).unwrap_err(),
            PackfileError::TenantMismatch
        );
        assert_eq!(
            PackfileReader::open_unverified(&bytes, expected_tenant, wrong_dek).unwrap_err(),
            PackfileError::AuthFailed
        );
        assert_eq!(
            PackfileReader::open_unverified(&bytes, wrong_tenant, expected_dek).unwrap_err(),
            PackfileError::TenantMismatch
        );

        pack_owner.insert(key, expected_tenant.clone());
    }
    assert!(
        pack_count_a >= 2,
        "expected multiple tenant-a packfiles, got {pack_count_a}"
    );
    assert!(
        pack_count_b >= 1,
        "expected at least one tenant-b packfile, got {pack_count_b}"
    );

    // Inspect EVERY published manifest's sealed PackIndex and verify every extent
    // maps exclusively to packfiles owned by that single tenant.
    for pub_ckpt in &published {
        let (dek, expected_prefix) = if pub_ckpt.tenant_id == tenant_a {
            (&dek_a, "tenant-a/")
        } else {
            (&dek_b, "tenant-b/")
        };
        let idx_bytes = store.get_object(&pub_ckpt.index_ref.key).unwrap();
        let idx =
            PackIndex::decode_verified(&idx_bytes, dek, &pub_ckpt.tenant_id, &pub_ckpt.index_ref)
                .expect("index decrypts under owning tenant");
        assert_eq!(idx.tenant_id(), &pub_ckpt.tenant_id);
        assert!(!idx.entries().is_empty());

        for (ext_key, entry) in idx.entries() {
            assert!(
                ext_key.as_str().starts_with(expected_prefix),
                "extent {ext_key:?} leaked into tenant {:?}",
                pub_ckpt.tenant_id
            );
            let pack_meta = idx.get_pack(&entry.pack_id).expect("pack in index");
            let owner = pack_owner
                .get(&pack_meta.object_ref.key)
                .expect("packfile inspected in store");
            assert_eq!(owner, &pub_ckpt.tenant_id);
        }

        // Cross-tenant index decryption fails closed with exact error variants.
        let (wrong_tenant, wrong_dek) = if pub_ckpt.tenant_id == tenant_a {
            (&tenant_b, &dek_b)
        } else {
            (&tenant_a, &dek_a)
        };
        assert_eq!(
            PackIndex::decode_verified(&idx_bytes, wrong_dek, wrong_tenant, &pub_ckpt.index_ref)
                .unwrap_err(),
            PackfileError::TenantMismatch
        );
        assert_eq!(
            PackIndex::decode_verified(
                &idx_bytes,
                wrong_dek,
                &pub_ckpt.tenant_id,
                &pub_ckpt.index_ref
            )
            .unwrap_err(),
            PackfileError::AuthFailed
        );
        assert_eq!(
            PackIndex::decode_verified(&idx_bytes, dek, wrong_tenant, &pub_ckpt.index_ref)
                .unwrap_err(),
            PackfileError::TenantMismatch
        );
    }

    // End-to-end restore check for all 3 interleaved checkpoints.
    let pub_a1 = published.iter().find(|p| p.lineage_id == lin_a1).unwrap();
    let pub_a2 = published.iter().find(|p| p.lineage_id == lin_a2).unwrap();
    let pub_b1 = published.iter().find(|p| p.lineage_id == lin_b1).unwrap();

    let (mut ra1, _, _) = restore_and_open(
        &mut store,
        "tenant-a/a1",
        pub_a1.manifest_id,
        &tenant_a,
        lin_a1,
        &dek_a,
        layout,
        [0x51; 32],
    );
    assert_eq!(read_file_by_name(&mut ra1, b"a1.bin"), Some(data_a1));

    let (mut ra2, _, _) = restore_and_open(
        &mut store,
        "tenant-a/a2",
        pub_a2.manifest_id,
        &tenant_a,
        lin_a2,
        &dek_a,
        layout,
        [0x52; 32],
    );
    assert_eq!(read_file_by_name(&mut ra2, b"a2.bin"), Some(data_a2));

    let (mut rb1, _, _) = restore_and_open(
        &mut store,
        "tenant-b/b1",
        pub_b1.manifest_id,
        &tenant_b,
        lin_b1,
        &dek_b,
        layout,
        [0x53; 32],
    );
    assert_eq!(read_file_by_name(&mut rb1, b"b1.bin"), Some(data_b1));
}

// ============================================================================
// Acceptance Criterion 5: Destroying one DEK leaves other tenants restorable
// ============================================================================

#[test]
fn destroying_one_dek_leaves_other_tenants_restorable() {
    let layout = test_layout(256);
    let tenant_a = TenantId::new("shred-a").unwrap();
    let tenant_b = TenantId::new("keep-b").unwrap();
    let lin_a: LineageId = [0x5A; 16];
    let lin_b: LineageId = [0x5B; 16];
    let vol_a = 100u64;
    let vol_b = 200u64;
    let mut dek_a = [0xD1; PACKFILE_DEK_LEN];
    let dek_b = [0xD2; PACKFILE_DEK_LEN];
    let mut rng = TestRng(0xC030_0005);

    // 1. Baseline check using FixedKeyTestProvider with distinct per-volume DEKs.
    let mut fixed = FixedKeyTestProvider::empty();
    fixed.insert_volume(vol_a, dek_a).unwrap();
    fixed.insert_volume(vol_b, dek_b).unwrap();
    let mut fixed_crypto = VolumeCrypto::new(fixed);
    let plain_a = vec![0x41u8; XTS_DATA_UNIT_SIZE];
    let plain_b = vec![0x42u8; XTS_DATA_UNIT_SIZE];
    let mut buf_a = plain_a.clone();
    let mut buf_b = plain_b.clone();
    fixed_crypto.encrypt_blocks(vol_a, 0, &mut buf_a).unwrap();
    fixed_crypto.encrypt_blocks(vol_b, 0, &mut buf_b).unwrap();
    assert_ne!(buf_a, plain_a);
    assert_ne!(buf_b, plain_b);
    fixed_crypto.decrypt_blocks(vol_a, 0, &mut buf_a).unwrap();
    fixed_crypto.decrypt_blocks(vol_b, 0, &mut buf_b).unwrap();
    assert_eq!(buf_a, plain_a);
    assert_eq!(buf_b, plain_b);

    // 2. Encrypt volumes with per-volume RevocableKeyTable.
    let mut revocable = RevocableKeyTable::new();
    revocable.insert(vol_a, dek_a);
    revocable.insert(vol_b, dek_b);
    let mut crypto = VolumeCrypto::new(revocable);
    let mut ct_a = plain_a.clone();
    let mut ct_b = plain_b.clone();
    crypto.encrypt_blocks(vol_a, 0, &mut ct_a).unwrap();
    crypto.encrypt_blocks(vol_b, 0, &mut ct_b).unwrap();

    // 3. Publish checkpoints for both tenants into a shared MockObjectStore.
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    let id = BootIdentity::generate(&mut rng).unwrap();
    let session = session_from_identity(&id).unwrap();
    let mut streamer = CheckpointStreamer::new();
    streamer
        .register_agent(
            AgentStreamConfig::new(AgentId(1), tenant_a.clone(), lin_a, layout, "shred-a/a1")
                .unwrap(),
        )
        .unwrap();
    streamer
        .register_agent(
            AgentStreamConfig::new(AgentId(2), tenant_b.clone(), lin_b, layout, "keep-b/b1")
                .unwrap(),
        )
        .unwrap();
    let mut publisher = CheckpointPublisher::new();
    let mut batcher = PinBatcher::with_config(PinBatcherConfig::default()).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 3, 0x6000).unwrap();

    let lease_a =
        acquire_writer_on_resume(&mut coordinator, id.signing_key(), lin_a, None, [1; 32])
            .unwrap()
            .lease;
    let lease_b =
        acquire_writer_on_resume(&mut coordinator, id.signing_key(), lin_b, None, [2; 32])
            .unwrap()
            .lease;

    let mut fs_a = new_fs(layout, [0x61; 32]);
    let mut step_a = CheckpointStep::for_pool(lin_a, fs_a.pool_mut(), false);
    let mut tail_a = 0u32;
    let secret_a = b"tenant-a-shredded-secret".to_vec();
    write_file(&mut fs_a, b"secret-a.txt", &secret_a, 10);
    let staged_a = stage_checkpoint(
        AgentId(1),
        &mut fs_a,
        &mut step_a,
        &mut frame,
        0,
        &mut tail_a,
        &mut streamer,
        &dek_a,
        &mut rng,
        100,
    );
    let pub_a = publisher
        .publish_staged(
            &mut store,
            &staged_a,
            &PublishMetadata::new(0, lease_a.writer_epoch(), "shred-a/a1").unwrap(),
        )
        .unwrap();

    let mut fs_b = new_fs(layout, [0x62; 32]);
    let mut step_b = CheckpointStep::for_pool(lin_b, fs_b.pool_mut(), false);
    let mut tail_b = 0u32;
    let data_b = b"tenant-b-survives-crypto-shred".to_vec();
    write_file(&mut fs_b, b"data-b.txt", &data_b, 20);
    let staged_b = stage_checkpoint(
        AgentId(2),
        &mut fs_b,
        &mut step_b,
        &mut frame,
        0,
        &mut tail_b,
        &mut streamer,
        &dek_b,
        &mut rng,
        200,
    );
    let pub_b = publisher
        .publish_staged(
            &mut store,
            &staged_b,
            &PublishMetadata::new(0, lease_b.writer_epoch(), "keep-b/b1").unwrap(),
        )
        .unwrap();

    batcher.enqueue(&pub_a).unwrap();
    batcher.enqueue(&pub_b).unwrap();
    let pin_report = batcher.tick(&mut coordinator, &session, 0);
    assert_eq!(pin_report.confirmed.len(), 2);

    // 4. Save an out-of-band backup copy solely to prove failure is strictly
    // due to key loss, then destroy tenant A's live DEK (modelled via
    // `RevocableKeyTable` because `FixedKeyTestProvider` has no delete API).
    let saved_dek_a = zeroize::Zeroizing::new(dek_a);
    crypto.key_table_mut().destroy_volume(vol_a);
    dek_a.zeroize();

    // Tenant A's encrypted objects remain intact in the object store.
    assert!(store.contains_key(&pub_a.manifest_ref.key));
    assert!(store.contains_key(&pub_a.index_ref.key));
    for pack_ref in &pub_a.pack_refs {
        assert!(store.contains_key(&pack_ref.key));
    }

    // Tenant A volume decrypt fails closed.
    let mut attempt_a = ct_a.clone();
    assert_eq!(
        crypto.decrypt_blocks(vol_a, 0, &mut attempt_a),
        Err(VolumeCryptoError::KeyUnavailable { volume_id: vol_a })
    );

    // Tenant A checkpoint restore fails closed (zeroed DEK -> DegenerateKey, wrong DEK -> AuthFailed).
    let mut dst_a_zero = MemIo::new(layout.total_blocks());
    let cfg_a = RestoreConfig::new(tenant_a.clone(), lin_a, layout, [0x71; 32]);
    assert!(matches!(
        restore_checkpoint(
            &mut store,
            "shred-a/a1",
            pub_a.manifest_id,
            &dek_a,
            &cfg_a,
            &mut dst_a_zero,
        ),
        Err(RestoreError::Packfile(PackfileError::DegenerateKey))
    ));
    let mut dst_a_wrong = MemIo::new(layout.total_blocks());
    assert!(matches!(
        restore_checkpoint(
            &mut store,
            "shred-a/a1",
            pub_a.manifest_id,
            &[0xFF; PACKFILE_DEK_LEN],
            &cfg_a,
            &mut dst_a_wrong,
        ),
        Err(RestoreError::Packfile(PackfileError::AuthFailed))
    ));

    // With the saved original key, tenant A's objects decrypt and restore cleanly,
    // proving failure above was strictly caused by destroying tenant A's DEK.
    let (mut restored_a_backup, _, _) = restore_and_open(
        &mut store,
        "shred-a/a1",
        pub_a.manifest_id,
        &tenant_a,
        lin_a,
        &saved_dek_a,
        layout,
        [0x73; 32],
    );
    assert_eq!(
        read_file_by_name(&mut restored_a_backup, b"secret-a.txt"),
        Some(secret_a)
    );

    // Tenant B volume decrypt and checkpoint restore both succeed byte-for-byte.
    crypto.decrypt_blocks(vol_b, 0, &mut ct_b).unwrap();
    assert_eq!(ct_b, plain_b);

    let (mut restored_b, _, _) = restore_and_open(
        &mut store,
        "keep-b/b1",
        pub_b.manifest_id,
        &tenant_b,
        lin_b,
        &dek_b,
        layout,
        [0x72; 32],
    );
    assert_eq!(
        read_file_by_name(&mut restored_b, b"data-b.txt"),
        Some(data_b)
    );
}

// ============================================================================
// Acceptance Criterion 6: Fork + ForkRootResume + read-only non-head open
// ============================================================================

#[test]
fn fork_resume_and_readonly_non_head_open_end_to_end() {
    let layout = test_layout(256);
    let tenant = TenantId::new("tenant-fork").unwrap();
    let dek = [0xF1; PACKFILE_DEK_LEN];
    let parent_lineage: LineageId = [0x70; 16];
    let child_lineage: LineageId = [0x71; 16];
    // CK09 walks fork chains under a single shared manifest_prefix.
    let shared_prefix = "tenant-fork/shared";
    let parent_agent = AgentId(1);
    let child_agent = AgentId(2);
    let mut rng = TestRng(0xC030_0006);

    let id_a = BootIdentity::generate(&mut rng).unwrap();
    let id_b = BootIdentity::generate(&mut rng).unwrap();
    let id_c = BootIdentity::generate(&mut rng).unwrap();
    let session_a = session_from_identity(&id_a).unwrap();
    let session_b = session_from_identity(&id_b).unwrap();
    let session_c = session_from_identity(&id_c).unwrap();

    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    let mut streamer = CheckpointStreamer::new();
    streamer
        .register_agent(
            AgentStreamConfig::new(
                parent_agent,
                tenant.clone(),
                parent_lineage,
                layout,
                "tenant-fork/p1",
            )
            .unwrap(),
        )
        .unwrap();
    streamer
        .register_agent(
            AgentStreamConfig::new(
                child_agent,
                tenant.clone(),
                child_lineage,
                layout,
                "tenant-fork/c2",
            )
            .unwrap(),
        )
        .unwrap();
    let mut publisher = CheckpointPublisher::new();
    let mut parent_batcher = PinBatcher::with_config(PinBatcherConfig::default()).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 3, 0x6000).unwrap();

    let parent_lease = acquire_writer_on_resume(
        &mut coordinator,
        id_a.signing_key(),
        parent_lineage,
        None,
        [0x11; 32],
    )
    .unwrap()
    .lease;

    let mut parent_fs = new_fs(layout, [0x81; 32]);
    let mut parent_step = CheckpointStep::for_pool(parent_lineage, parent_fs.pool_mut(), false);
    let mut parent_tail = 0u32;

    // seq 0
    write_file(&mut parent_fs, b"common.txt", b"v0-common", 10);
    write_file(&mut parent_fs, b"stage.txt", b"stage-0", 12);
    let s0 = stage_checkpoint(
        parent_agent,
        &mut parent_fs,
        &mut parent_step,
        &mut frame,
        0,
        &mut parent_tail,
        &mut streamer,
        &dek,
        &mut rng,
        100,
    );
    let pub0 = publisher
        .publish_staged(
            &mut store,
            &s0,
            &PublishMetadata::new(0, parent_lease.writer_epoch(), shared_prefix).unwrap(),
        )
        .unwrap();
    let m0 = pub0.manifest_id;
    parent_batcher.enqueue(&pub0).unwrap();
    let r0 = parent_batcher.tick(&mut coordinator, &session_a, 0);
    PinBatcher::apply_confirmed_to_streamer(&mut streamer, &r0.confirmed[0]).unwrap();

    // seq 1 (fork point)
    write_file(&mut parent_fs, b"stage.txt", b"stage-1", 200);
    write_file(
        &mut parent_fs,
        b"only_from_1.txt",
        b"branched-at-seq-1",
        210,
    );
    let s1 = stage_checkpoint(
        parent_agent,
        &mut parent_fs,
        &mut parent_step,
        &mut frame,
        1,
        &mut parent_tail,
        &mut streamer,
        &dek,
        &mut rng,
        300,
    );
    let pub1 = publisher
        .publish_staged(
            &mut store,
            &s1,
            &PublishMetadata::new(1, parent_lease.writer_epoch(), shared_prefix).unwrap(),
        )
        .unwrap();
    let m1 = pub1.manifest_id;
    parent_batcher.enqueue(&pub1).unwrap();
    let r1 = parent_batcher.tick(&mut coordinator, &session_a, 50);
    PinBatcher::apply_confirmed_to_streamer(&mut streamer, &r1.confirmed[0]).unwrap();

    // seq 2 (parent head)
    write_file(&mut parent_fs, b"stage.txt", b"stage-2", 400);
    write_file(&mut parent_fs, b"parent_only.txt", b"parent-seq-2", 410);
    let s2 = stage_checkpoint(
        parent_agent,
        &mut parent_fs,
        &mut parent_step,
        &mut frame,
        2,
        &mut parent_tail,
        &mut streamer,
        &dek,
        &mut rng,
        500,
    );
    let pub2 = publisher
        .publish_staged(
            &mut store,
            &s2,
            &PublishMetadata::new(2, parent_lease.writer_epoch(), shared_prefix).unwrap(),
        )
        .unwrap();
    let m2 = pub2.manifest_id;
    parent_batcher.enqueue(&pub2).unwrap();
    let r2 = parent_batcher.tick(&mut coordinator, &session_a, 100);
    PinBatcher::apply_confirmed_to_streamer(&mut streamer, &r2.confirmed[0]).unwrap();

    let parent_snap_before = coordinator.get_lineage(parent_lineage).unwrap();
    assert_eq!(parent_snap_before.head, Some(m2));
    assert_eq!(parent_snap_before.writer_epoch, 1);
    assert_eq!(parent_snap_before.pinned_history, vec![m0, m1, m2]);

    // 1. Read-only open of non-head seq 1 (m1), head seq 2 (m2), and unknown ID.
    let ro = open_readonly(&mut coordinator, parent_lineage, m1).unwrap();
    assert!(!ro.is_head());
    assert_eq!(ro.manifest_id(), m1);
    assert_eq!(ro.observed_head(), Some(m2));
    assert_eq!(ro.observed_epoch(), 1);
    let ro_head = open_readonly(&mut coordinator, parent_lineage, m2).unwrap();
    assert!(ro_head.is_head());
    assert_eq!(ro_head.manifest_id(), m2);
    assert_eq!(
        open_readonly(
            &mut coordinator,
            parent_lineage,
            ManifestId::from_bytes([0xAB; 32])
        ),
        Err(WriterEpochError::Coordinator(
            CoordinatorError::ManifestNotInHistory
        ))
    );
    assert_eq!(
        coordinator.get_lineage(parent_lineage).unwrap(),
        parent_snap_before
    );

    let (mut ro_fs, ro_restore, child_root_bp) = restore_and_open(
        &mut store,
        shared_prefix,
        ro.manifest_id(),
        &tenant,
        parent_lineage,
        &dek,
        layout,
        [0x82; 32],
    );
    assert_eq!(
        read_file_by_name(&mut ro_fs, b"stage.txt"),
        Some(b"stage-1".to_vec())
    );
    assert_eq!(
        read_file_by_name(&mut ro_fs, b"only_from_1.txt"),
        Some(b"branched-at-seq-1".to_vec())
    );
    assert_eq!(read_file_by_name(&mut ro_fs, b"parent_only.txt"), None);

    // Negative fork: unpinned manifest on parent_lineage is rejected.
    let mut unpinned_manifest = pub1.manifest.clone();
    unpinned_manifest.seq = 99;
    let unused_fork_lineage: LineageId = [0x79; 16];
    assert_eq!(
        fork_from_checkpoint(
            &mut coordinator,
            id_b.signing_key(),
            parent_lineage,
            &unpinned_manifest,
            unused_fork_lineage,
            [0x21; 32],
        ),
        Err(WriterEpochError::Coordinator(
            CoordinatorError::ManifestNotInHistory
        ))
    );
    assert!(coordinator.get_lineage(unused_fork_lineage).is_none());

    // 2. Fork from seq 1 into child_lineage under instance B.
    let key_b = InstanceKey::new(id_b.signing_key().public_key()).unwrap();
    let fork_lease = fork_from_checkpoint(
        &mut coordinator,
        id_b.signing_key(),
        parent_lineage,
        &pub1.manifest,
        child_lineage,
        [0x22; 32],
    )
    .unwrap()
    .lease;
    assert_eq!(fork_lease.origin(), LeaseOrigin::Fork);
    assert_eq!(fork_lease.writer_epoch(), 1);
    assert_eq!(fork_lease.head(), Some(m1));
    assert_eq!(fork_lease.head_seq(), Some(1));
    // Verify child lineage key binding and history on the coordinator.
    let child_snap = coordinator.get_lineage(child_lineage).unwrap();
    assert_eq!(child_snap.bound_key, key_b);
    assert_eq!(child_snap.writer_epoch, 1);
    assert_eq!(child_snap.pinned_history, vec![m1]);
    // Wrong key (session_a) presenting child's epoch 1 is rejected as UnauthorizedKey.
    assert_eq!(
        coordinator
            .pin_roots(
                &session_a,
                &[PinRootEntry {
                    lineage_id: child_lineage,
                    writer_epoch: 1,
                    expected_head: Some(m1),
                    new_head: ManifestId::from_bytes([0xEF; 32]),
                }],
            )
            .unwrap(),
        vec![PinRootOutcome::UnauthorizedKey]
    );
    assert_eq!(coordinator.get_lineage(child_lineage).unwrap(), child_snap);
    // Same-key idempotent fork retry returns epoch 1 without mutating child_lineage.
    let retry_fork_lease = fork_from_checkpoint(
        &mut coordinator,
        id_b.signing_key(),
        parent_lineage,
        &pub1.manifest,
        child_lineage,
        [0x24; 32],
    )
    .unwrap()
    .lease;
    assert_eq!(retry_fork_lease.writer_epoch(), 1);
    assert_eq!(retry_fork_lease.head(), Some(m1));
    assert_eq!(coordinator.get_lineage(child_lineage).unwrap(), child_snap);
    // Positive pin by session_b at epoch 1 on a separate forked lineage (keeps
    // `child_lineage` un-advanced for the `ForkRootResume` check below).
    let child_b_only: LineageId = [0x78; 16];
    let _child_b_lease = fork_from_checkpoint(
        &mut coordinator,
        id_b.signing_key(),
        parent_lineage,
        &pub1.manifest,
        child_b_only,
        [0x25; 32],
    )
    .unwrap()
    .lease;
    let b_only_head = ManifestId::from_bytes([0xE1; 32]);
    assert_eq!(
        coordinator
            .pin_roots(
                &session_b,
                &[PinRootEntry {
                    lineage_id: child_b_only,
                    writer_epoch: 1,
                    expected_head: Some(m1),
                    new_head: b_only_head,
                }],
            )
            .unwrap(),
        vec![PinRootOutcome::Pinned {
            head: b_only_head,
            writer_epoch: 1,
        }]
    );
    // Forking the same child_lineage again under a different key fails with DuplicateLineage.
    assert_eq!(
        fork_from_checkpoint(
            &mut coordinator,
            id_a.signing_key(),
            parent_lineage,
            &pub1.manifest,
            child_lineage,
            [0x23; 32],
        ),
        Err(WriterEpochError::Coordinator(
            CoordinatorError::DuplicateLineage
        ))
    );
    // Parent lineage must remain completely untouched.
    assert_eq!(
        coordinator.get_lineage(parent_lineage).unwrap(),
        parent_snap_before
    );

    // Rebind base_state, batcher, and streamer atomically to the forked lineage.
    let mut child_base_state = ro_restore.base_state;
    let mut child_batcher = PinBatcher::with_config(PinBatcherConfig::default()).unwrap();
    // Negative rebind: Resume lease rejected.
    assert_eq!(
        rebind_for_fork(
            &parent_lease,
            child_agent,
            &mut child_base_state,
            &mut child_batcher,
            &mut streamer,
            child_root_bp,
        ),
        Err(WriterEpochError::NotAForkLease)
    );
    // Negative rebind: wrong base manifest rejected.
    let mut wrong_base_state = snapfs_core::AgentBaseState::new();
    wrong_base_state
        .set_from_pin(
            m0,
            child_base_state.current().unwrap().base_logical_digest,
            child_base_state.current().unwrap().local_txg,
            parent_lineage,
        )
        .unwrap();
    assert_eq!(
        rebind_for_fork(
            &fork_lease,
            child_agent,
            &mut wrong_base_state,
            &mut child_batcher,
            &mut streamer,
            child_root_bp,
        ),
        Err(WriterEpochError::ForkBaseMismatch)
    );
    // Negative rebind: hole root_bp, non-hole wrong digest, and too-new birth_txg rejected.
    assert_eq!(
        rebind_for_fork(
            &fork_lease,
            child_agent,
            &mut child_base_state,
            &mut child_batcher,
            &mut streamer,
            snapfs_core::BlkPtr::hole(),
        ),
        Err(WriterEpochError::ForkRootBpMismatch)
    );
    let mut bad_digest_bp = child_root_bp;
    bad_digest_bp.logical_blake3[0] ^= 0xFF;
    assert_eq!(
        rebind_for_fork(
            &fork_lease,
            child_agent,
            &mut child_base_state,
            &mut child_batcher,
            &mut streamer,
            bad_digest_bp,
        ),
        Err(WriterEpochError::ForkRootBpMismatch)
    );
    let mut future_txg_bp = child_root_bp;
    future_txg_bp.birth_txg =
        snapfs_core::Txg(child_base_state.current().unwrap().local_txg.get() + 1);
    assert_eq!(
        rebind_for_fork(
            &fork_lease,
            child_agent,
            &mut child_base_state,
            &mut child_batcher,
            &mut streamer,
            future_txg_bp,
        ),
        Err(WriterEpochError::ForkRootBpMismatch)
    );
    let purged = rebind_for_fork(
        &fork_lease,
        child_agent,
        &mut child_base_state,
        &mut child_batcher,
        &mut streamer,
        child_root_bp,
    )
    .unwrap();
    // Fresh child_batcher has no queued stale pins for child_agent.
    assert_eq!(purged, 0);
    // Idempotent second call returns Ok(0).
    assert_eq!(
        rebind_for_fork(
            &fork_lease,
            child_agent,
            &mut child_base_state,
            &mut child_batcher,
            &mut streamer,
            child_root_bp,
        )
        .unwrap(),
        0
    );

    // 3. Also exercise ForkRootResume: instance C acquires epoch 2 on the un-advanced fork root.
    let prepared_resume = prepare_acquire_writer(
        &mut coordinator,
        id_c.signing_key(),
        child_lineage,
        Some(&pub1.manifest),
        [0x33; 32],
    )
    .unwrap();
    assert_eq!(prepared_resume.origin(), LeaseOrigin::ForkRootResume);
    let key_c = InstanceKey::new(id_c.signing_key().public_key()).unwrap();
    let resume_lease = execute_signed_acquire_writer(
        &mut coordinator,
        &prepared_resume.signed_request,
        &key_c,
        &[0x33; 32],
        prepared_resume.head_seq(),
        prepared_resume.origin(),
    )
    .unwrap();
    assert_eq!(resume_lease.origin(), LeaseOrigin::ForkRootResume);
    assert_eq!(resume_lease.writer_epoch(), 2);
    assert_eq!(resume_lease.head(), Some(m1));
    assert_eq!(resume_lease.head_seq(), Some(1));
    // rebind_for_fork accepts LeaseOrigin::ForkRootResume cleanly.
    assert_eq!(
        rebind_for_fork(
            &resume_lease,
            child_agent,
            &mut child_base_state,
            &mut child_batcher,
            &mut streamer,
            child_root_bp,
        )
        .unwrap(),
        0
    );
    // Original fork_lease (epoch 1) is now fenced on child_lineage.
    let fenced_check = coordinator
        .pin_roots(
            &session_b,
            &[PinRootEntry {
                lineage_id: child_lineage,
                writer_epoch: fork_lease.writer_epoch(),
                expected_head: Some(m1),
                new_head: ManifestId::from_bytes([0xEE; 32]),
            }],
        )
        .unwrap();
    assert_eq!(
        fenced_check,
        vec![PinRootOutcome::FencedEpoch { current_epoch: 2 }]
    );

    // 4. Advance child lineage with new files (seq 2', incremental from m1!).
    let mut child_fs = ro_fs;
    let mut child_step = CheckpointStep::for_pool(child_lineage, child_fs.pool_mut(), false);
    let mut child_tail = 0u32;
    write_file(&mut child_fs, b"stage.txt", b"child-stage-2-prime", 600);
    write_file(&mut child_fs, b"child_only.txt", b"child-seq-2-prime", 610);
    let s2_child = stage_checkpoint(
        child_agent,
        &mut child_fs,
        &mut child_step,
        &mut frame,
        0,
        &mut child_tail,
        &mut streamer,
        &dek,
        &mut rng,
        700,
    );
    assert!(matches!(
        s2_child.mode,
        SendMode::Incremental {
            base_manifest_id,
            ..
        } if base_manifest_id == m1
    ));
    let pub2_child = publisher
        .publish_staged(
            &mut store,
            &s2_child,
            &PublishMetadata::new(2, resume_lease.writer_epoch(), shared_prefix).unwrap(),
        )
        .unwrap();
    let m2_child = pub2_child.manifest_id;
    child_batcher.enqueue(&pub2_child).unwrap();
    let r2_child = child_batcher.tick(&mut coordinator, &session_c, 0);
    assert_eq!(r2_child.confirmed.len(), 1);
    assert_eq!(r2_child.confirmed[0].identity.manifest_id, m2_child);
    PinBatcher::apply_confirmed_to_streamer(&mut streamer, &r2_child.confirmed[0]).unwrap();

    assert_eq!(
        coordinator.get_lineage(parent_lineage).unwrap().head,
        Some(m2)
    );
    assert_eq!(
        coordinator.get_lineage(child_lineage).unwrap().head,
        Some(m2_child)
    );
    assert_ne!(m2, m2_child);

    // 5. Restore both parent (seq 2) and child (seq 2') independently and verify exact states.
    let (mut restored_parent, _, _) = restore_and_open(
        &mut store,
        shared_prefix,
        m2,
        &tenant,
        parent_lineage,
        &dek,
        layout,
        [0x83; 32],
    );
    assert_eq!(
        read_file_by_name(&mut restored_parent, b"common.txt"),
        Some(b"v0-common".to_vec())
    );
    assert_eq!(
        read_file_by_name(&mut restored_parent, b"stage.txt"),
        Some(b"stage-2".to_vec())
    );
    assert_eq!(
        read_file_by_name(&mut restored_parent, b"only_from_1.txt"),
        Some(b"branched-at-seq-1".to_vec())
    );
    assert_eq!(
        read_file_by_name(&mut restored_parent, b"parent_only.txt"),
        Some(b"parent-seq-2".to_vec())
    );
    assert_eq!(
        read_file_by_name(&mut restored_parent, b"child_only.txt"),
        None
    );

    let (mut restored_child, _, _) = restore_and_open(
        &mut store,
        shared_prefix,
        m2_child,
        &tenant,
        child_lineage,
        &dek,
        layout,
        [0x84; 32],
    );
    assert_eq!(
        read_file_by_name(&mut restored_child, b"common.txt"),
        Some(b"v0-common".to_vec())
    );
    assert_eq!(
        read_file_by_name(&mut restored_child, b"stage.txt"),
        Some(b"child-stage-2-prime".to_vec())
    );
    assert_eq!(
        read_file_by_name(&mut restored_child, b"only_from_1.txt"),
        Some(b"branched-at-seq-1".to_vec())
    );
    assert_eq!(
        read_file_by_name(&mut restored_child, b"child_only.txt"),
        Some(b"child-seq-2-prime".to_vec())
    );
    assert_eq!(
        read_file_by_name(&mut restored_child, b"parent_only.txt"),
        None
    );
}
