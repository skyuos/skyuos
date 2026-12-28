//! Integration tests for `CK09-restore` (`partition0_io::restore`).
//!
//! Exercises the public crate API end-to-end with real `SnapFs` volumes,
//! `CheckpointStreamer` (`CK05`), `CheckpointPublisher` (`CK06`), and
//! `MockObjectStore` (`CK02`).

use ckpt_types::{CheckpointManifest, ManifestError, ManifestId, ObjectRef, DIGEST_128_LEN};
use frame_api::P0Frame;
use frame_api::UntypedSliceOps;
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, SnapAck, SnapCommitAckNotice, SNAP_CTRL_P2G_DATA, SNAP_CTRL_P2G_RING,
};
use partition0_io::{
    fetch_and_verify_chain, manifest_object_key, pack_object_key, restore_checkpoint,
    restore_checkpoint_from_ref, AgentId, AgentStreamConfig, BlockIoReader, CheckpointPublisher,
    CheckpointStreamer, EntropySource, ExtentKey, IdentityError, MockObjectStore, ObjectStore,
    ObjectStoreError, P0FrameEventInjector, PackIndex, PackfileError, PackfileWriter,
    PublishMetadata, PublishedCheckpoint, PublisherConfig, RestoreConfig, RestoreError, SendMode,
    StagedCheckpoint, TenantId, MAX_MANIFEST_BYTES, MAX_PACK_INDEX_BYTES, PACKFILE_DEK_LEN,
    PACKFILE_MAX_BYTES,
};
use snapfs_core::{
    encode_stream, validate_block_range, BlockCache, BlockId, BlockIo, BlockIoError, CheckpointAck,
    CheckpointStep, CreateAttrs, EncodedStreamSink, FsOps, ObjHandle, Pool, PoolLayout, RecvError,
    SendSummary, SnapFs, StreamBase, StreamHeader, StreamRecord, Txg, BLOCK_SIZE,
    DEFAULT_LOG_BLOCKS, UBERBLOCK_RING_SLOTS,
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

/// Fault-injecting `BlockIo` for Phase 2 write/scrub atomicity tests.
struct FaultIo {
    inner: MemIo,
    total_writes: usize,
    total_flushes: usize,
    fail_after_writes: Option<usize>,
    fail_once_on_write: Option<usize>,
    fail_once_on_flush: Option<usize>,
    fail_ub_writes: bool,
    fail_flush: bool,
    ub_end: u64,
    mirror_start: u64,
}

impl FaultIo {
    fn new(layout: PoolLayout) -> Self {
        Self {
            inner: MemIo::new(layout.total_blocks()),
            total_writes: 0,
            total_flushes: 0,
            fail_after_writes: None,
            fail_once_on_write: None,
            fail_once_on_flush: None,
            fail_ub_writes: false,
            fail_flush: false,
            ub_end: UBERBLOCK_RING_SLOTS,
            mirror_start: layout.mirror_ub_start().get(),
        }
    }

    fn is_ub_block(&self, start: BlockId) -> bool {
        let b = start.get();
        b < self.ub_end || b >= self.mirror_start
    }
}

impl BlockIo for FaultIo {
    fn num_blocks(&self) -> u64 {
        self.inner.num_blocks()
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        self.inner.read_blocks(start, buf)
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        if self.fail_ub_writes && self.is_ub_block(start) {
            return Err(BlockIoError::IoError);
        }
        if let Some(target) = self.fail_once_on_write {
            if self.total_writes == target {
                self.fail_once_on_write = None;
                return Err(BlockIoError::IoError);
            }
        }
        if let Some(limit) = self.fail_after_writes {
            if self.total_writes >= limit {
                return Err(BlockIoError::IoError);
            }
        }
        self.total_writes += 1;
        self.inner.write_blocks(start, buf)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        if let Some(target) = self.fail_once_on_flush {
            if self.total_flushes == target {
                self.fail_once_on_flush = None;
                return Err(BlockIoError::IoError);
            }
        }
        if self.fail_flush {
            return Err(BlockIoError::IoError);
        }
        self.total_flushes += 1;
        self.inner.flush()
    }
}

fn test_layout(data_blocks: u64) -> PoolLayout {
    PoolLayout::new(
        32 + DEFAULT_LOG_BLOCKS + data_blocks + 32,
        DEFAULT_LOG_BLOCKS,
    )
    .expect("valid layout")
}

fn write_g2p_ack(arena: &MockArenaView, slot_idx: u32, ack: &SnapAck) -> u32 {
    let off = snap_ctrl_g2p_slot_offset(slot_idx);
    arena.write_bytes(off, &ack.encode().unwrap()).unwrap();
    off as u32
}

fn file_attrs(now_ns: u64) -> CreateAttrs {
    CreateAttrs {
        mode: 0o100_644,
        uid: 1,
        gid: 1,
        now_ns,
    }
}

fn dir_attrs(now_ns: u64) -> CreateAttrs {
    CreateAttrs {
        mode: 0o040_755,
        uid: 1,
        gid: 1,
        now_ns,
    }
}

fn read_all_file(fs: &mut SnapFs<MemIo>, handle: ObjHandle) -> Vec<u8> {
    let st = fs.getattr(handle).expect("getattr file");
    let mut out = vec![0u8; st.size as usize];
    if !out.is_empty() {
        let n = fs.read(handle, 0, &mut out).expect("read file");
        assert_eq!(n, out.len());
    }
    out
}

fn send_full_bytes(
    fs: &mut SnapFs<MemIo>,
    layout: PoolLayout,
    lineage: [u8; 16],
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
    .unwrap();
    (bytes, summary)
}

#[allow(clippy::too_many_arguments)]
fn send_inc_bytes(
    fs: &mut SnapFs<MemIo>,
    layout: PoolLayout,
    base_bp: &snapfs_core::BlkPtr,
    base_id: ManifestId,
    base_txg: Txg,
    lineage: [u8; 16],
) -> (Vec<u8>, SendSummary) {
    let target_bp = fs.pool().last_uberblock().unwrap().root_bp;
    let mut cache = BlockCache::new(64).unwrap();
    let mut bytes = Vec::new();
    let mut sink = EncodedStreamSink::new(|chunk: &[u8]| {
        bytes.extend_from_slice(chunk);
        Ok::<(), core::convert::Infallible>(())
    });
    let summary = snapfs_core::send_incremental(
        fs.io_mut(),
        &mut cache,
        &layout,
        base_bp,
        base_id,
        base_txg,
        &target_bp,
        lineage,
        &mut sink,
    )
    .unwrap();
    (bytes, summary)
}

#[allow(clippy::too_many_arguments)]
fn stage_and_publish(
    fs: &mut SnapFs<MemIo>,
    step: &mut CheckpointStep,
    frame: &mut MockP0Frame,
    slot_idx: u32,
    streamer: &mut CheckpointStreamer,
    publisher: &mut CheckpointPublisher,
    store: &mut MockObjectStore,
    dek: &[u8; PACKFILE_DEK_LEN],
    rng: &mut TestRng,
    seq: u64,
    writer_epoch: u64,
    manifest_prefix: &str,
    now_ns: u64,
) -> (StagedCheckpoint, PublishedCheckpoint) {
    let CheckpointAck::Committed { ack, .. } = fs
        .checkpoint_for_send_with_step(step, now_ns, true)
        .expect("checkpoint commit")
    else {
        panic!("expected committed checkpoint ack");
    };
    let off = write_g2p_ack(frame.agent_arena(1).unwrap(), slot_idx, &ack);
    let arena = frame.agent_arena(1).unwrap().clone();
    let mut inj = P0FrameEventInjector(frame);
    let staged = streamer
        .stream_checkpoint_from_notice(
            AgentId(1),
            &SnapCommitAckNotice {
                partition_id: 1,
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

    let meta = PublishMetadata::new(seq, writer_epoch, manifest_prefix).expect("publish meta");
    let published = publisher
        .publish_staged(store, &staged, &meta)
        .expect("publish staged");
    streamer
        .confirm_staged_pin(&staged, published.manifest_id)
        .expect("confirm pin");

    // Drain SnapRelease so subsequent checkpoints never hit the 2-hold cap.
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
    let mut p2g_tail = slot_idx;
    let mut unused_io = MemIo::new(fs.pool().layout().total_blocks());
    let _ = step
        .handle_doorbell(
            fs.pool_mut(),
            &mut unused_io,
            &p2g_copy,
            p2g_head,
            &mut p2g_tail,
            false,
            now_ns + 1,
            false,
        )
        .expect("drain snap release");

    (staged, published)
}

#[allow(clippy::type_complexity)]
fn setup_env() -> (
    PoolLayout,
    [u8; 16],
    TenantId,
    [u8; PACKFILE_DEK_LEN],
    TestRng,
    CheckpointStreamer,
    CheckpointPublisher,
    MockObjectStore,
    MockP0Frame,
    SnapFs<MemIo>,
    CheckpointStep,
) {
    let layout = test_layout(256);
    let lineage = [0x42; 16];
    let tenant = TenantId::new("tenant-alpha").unwrap();
    let dek = [0x7A; PACKFILE_DEK_LEN];
    let rng = TestRng(0xCAFE_BABE_1234_5678);

    let mut streamer = CheckpointStreamer::new();
    let mut cfg =
        AgentStreamConfig::new(AgentId(1), tenant.clone(), lineage, layout, "alpha/a1").unwrap();
    cfg.extent_target_bytes = 4096;
    streamer.register_agent(cfg).unwrap();

    let publisher = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    let store = MockObjectStore::new();
    let frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();

    let mut fs = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0x11; 32],
        64,
        1,
        false,
    )
    .unwrap();
    let step = CheckpointStep::for_pool(lineage, fs.pool_mut(), false);
    let _ = fs.root();
    (
        layout, lineage, tenant, dek, rng, streamer, publisher, store, frame, fs, step,
    )
}

#[allow(clippy::too_many_arguments)]
fn pack_raw_stream_and_publish(
    store: &mut MockObjectStore,
    tenant: &TenantId,
    dek: &[u8; PACKFILE_DEK_LEN],
    rng: &mut TestRng,
    prefix: &str,
    lineage: [u8; 16],
    seq: u64,
    writer_epoch: u64,
    sender_txg: u64,
    root_phys: [u8; DIGEST_128_LEN],
    root_logical: [u8; DIGEST_128_LEN],
    base: Option<ManifestId>,
    raw_stream: &[u8],
    try_lz4: bool,
) -> (ManifestId, ObjectRef, CheckpointManifest) {
    let mut writer = PackfileWriter::new(tenant.clone(), dek, rng).unwrap();
    let written = writer
        .append_extent_with_compression(raw_stream, try_lz4)
        .unwrap();
    let sealed = writer.finish().unwrap();
    let pack_key = pack_object_key(prefix, &sealed.pack_id).unwrap();
    let idx_pack = sealed.index_pack(pack_key.clone()).unwrap();
    let pack_ref = store.put_object(&pack_key, &sealed.bytes).unwrap();

    let mut index = PackIndex::new(tenant.clone());
    index.add_pack(idx_pack).unwrap();
    index
        .add_written_extent(
            ExtentKey::new(format!("{prefix}/ext-00000000")).unwrap(),
            &written,
        )
        .unwrap();
    let (idx_bytes, index_id) = index.encode_sealed(dek, rng).unwrap();
    let idx_key = format!(
        "{prefix}/index-{:032x}",
        u128::from_be_bytes(*index_id.as_bytes())
    );
    let idx_ref = store.put_object(&idx_key, &idx_bytes).unwrap();

    let manifest = CheckpointManifest {
        lineage_id: lineage,
        seq,
        writer_epoch,
        sender_txg,
        root_phys_blake3: root_phys,
        root_logical_blake3: root_logical,
        base,
        index: idx_ref,
        packs: vec![pack_ref],
    };
    let (m_bytes, m_id) = manifest.encode_with_id().unwrap();
    let m_key = manifest_object_key(prefix, &m_id).unwrap();
    let m_ref = store.put_object(&m_key, &m_bytes).unwrap();
    (m_id, m_ref, manifest)
}

#[allow(clippy::type_complexity)]
fn publish_single_file_cp() -> (
    PoolLayout,
    [u8; 16],
    TenantId,
    [u8; PACKFILE_DEK_LEN],
    TestRng,
    MockObjectStore,
    PublishedCheckpoint,
    Vec<u8>,
) {
    let (
        layout,
        lineage,
        tenant,
        dek,
        mut rng,
        mut streamer,
        mut publisher,
        mut store,
        mut frame,
        mut fs,
        mut step,
    ) = setup_env();

    let root = fs.root();
    let f = fs.create(root, b"secret.bin", file_attrs(10)).unwrap();
    let data = b"integrity protected data".to_vec();
    fs.write(f, 0, &data, 11).unwrap();
    let (_staged, pub_cp) = stage_and_publish(
        &mut fs,
        &mut step,
        &mut frame,
        0,
        &mut streamer,
        &mut publisher,
        &mut store,
        &dek,
        &mut rng,
        0,
        1,
        "alpha/a1",
        20,
    );
    (layout, lineage, tenant, dek, rng, store, pub_cp, data)
}

fn clone_store_mutating<F: FnOnce(&str, &mut Vec<u8>)>(
    src: &mut MockObjectStore,
    target_key: &str,
    mutate: F,
) -> MockObjectStore {
    let mut mutate = Some(mutate);
    let mut dst = MockObjectStore::new();
    for key in src.keys() {
        let mut bytes = src.get_object(&key).unwrap();
        if key == target_key {
            if let Some(m) = mutate.take() {
                m(&key, &mut bytes);
            }
        }
        dst.put_object(&key, &bytes).unwrap();
    }
    dst
}

fn build_four_manifest_chain(
    store: &mut MockObjectStore,
    tenant: &TenantId,
    dek: &[u8; PACKFILE_DEK_LEN],
    rng: &mut TestRng,
    lineage: [u8; 16],
) -> (ManifestId, ManifestId, ManifestId, ManifestId) {
    let (m0, _, _) = pack_raw_stream_and_publish(
        store, tenant, dek, rng, "c", lineage, 0, 1, 1, [1; 16], [1; 16], None, b"0", false,
    );
    let (m1, _, _) = pack_raw_stream_and_publish(
        store,
        tenant,
        dek,
        rng,
        "c",
        lineage,
        1,
        1,
        2,
        [2; 16],
        [2; 16],
        Some(m0),
        b"1",
        false,
    );
    let (m2, _, _) = pack_raw_stream_and_publish(
        store,
        tenant,
        dek,
        rng,
        "c",
        lineage,
        2,
        2,
        3,
        [3; 16],
        [3; 16],
        Some(m1),
        b"2",
        false,
    );
    let (m3, _, _) = pack_raw_stream_and_publish(
        store,
        tenant,
        dek,
        rng,
        "c",
        lineage,
        3,
        2,
        4,
        [4; 16],
        [4; 16],
        Some(m2),
        b"3",
        false,
    );
    (m0, m1, m2, m3)
}

#[test]
fn single_full_checkpoint_publish_and_restore_uses_local_commit_txg() {
    let (
        layout,
        lineage,
        tenant,
        dek,
        mut rng,
        mut streamer,
        mut publisher,
        mut store,
        mut frame,
        mut fs,
        mut step,
    ) = setup_env();

    let root = fs.root();
    let dir = fs.mkdir(root, b"sub", dir_attrs(10)).unwrap();
    let f1 = fs.create(root, b"hello.bin", file_attrs(11)).unwrap();
    let payload: Vec<u8> = (0..(10 * 1024))
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    fs.write(f1, 0, &payload, 12).unwrap();
    fs.fsync(f1, 13).unwrap();
    let f2 = fs.create(dir, b"note.txt", file_attrs(14)).unwrap();
    fs.write(f2, 0, b"nested file contents", 15).unwrap();
    for t in [16, 17, 18] {
        fs.pool_mut().mark_metadata_dirty();
        fs.sync(t).unwrap();
    }

    let (staged, pub_cp) = stage_and_publish(
        &mut fs,
        &mut step,
        &mut frame,
        0,
        &mut streamer,
        &mut publisher,
        &mut store,
        &dek,
        &mut rng,
        0,
        1,
        "alpha/a1",
        20,
    );
    assert_eq!(staged.mode, SendMode::Full);
    assert!(pub_cp.manifest.sender_txg > 1);

    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x99; 32]);
    let mut dst_io = MemIo::new(layout.total_blocks());
    let res = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut dst_io,
    )
    .expect("restore succeeds");

    assert_eq!(res.chain_ids, vec![pub_cp.manifest_id]);
    assert_eq!(res.local_commit_txg, Txg::new(1));
    assert_ne!(res.local_commit_txg.get(), pub_cp.manifest.sender_txg);
    assert_eq!(res.base_record.local_txg, Txg::new(1));
    assert_eq!(res.base_record.manifest_id, pub_cp.manifest_id);
    assert_eq!(res.base_record.lineage_id, lineage);
    assert!(res.base_record.next_generation.is_some());
    assert_eq!(
        res.base_record.base_logical_digest,
        pub_cp.root_logical_blake3
    );
    assert_eq!(res.root_logical_blake3, pub_cp.root_logical_blake3);
    assert_eq!(res.metrics.manifests_fetched, 1);
    assert_eq!(res.metrics.steps_applied, 1);
    assert!(res.metrics.extents_read >= 1);
    drop(res);

    let mut restored_fs = SnapFs::open(dst_io, layout, None, 64, false)
        .unwrap()
        .expect("reopen restored fs");
    let r_root = restored_fs.root();
    let r_f1 = restored_fs.lookup_at(r_root, b"hello.bin").unwrap().handle;
    assert_eq!(read_all_file(&mut restored_fs, r_f1), payload);
    let r_dir = restored_fs.lookup_at(r_root, b"sub").unwrap().handle;
    let r_f2 = restored_fs.lookup_at(r_dir, b"note.txt").unwrap().handle;
    assert_eq!(
        read_all_file(&mut restored_fs, r_f2),
        b"nested file contents"
    );
}

#[test]
fn restore_from_ref_succeeds_and_rejects_bad_len_digest_and_wrong_key() {
    let (layout, lineage, tenant, dek, _rng, mut store, pub_cp, _data) = publish_single_file_cp();
    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x99; 32]);

    // Valid ref succeeds (and even works if stored under a custom target key).
    let mut dst_io = MemIo::new(layout.total_blocks());
    let res = restore_checkpoint_from_ref(
        &mut store,
        "alpha/a1",
        &pub_cp.manifest_ref,
        &dek,
        &cfg,
        &mut dst_io,
    )
    .expect("valid ref restore");
    assert_eq!(res.local_commit_txg, Txg::new(1));

    // Wrong key on target_ref must actually be used (returns NotFound, not silently rewritten).
    let mut wrong_key_ref = pub_cp.manifest_ref.clone();
    wrong_key_ref.key = String::from("alpha/a1/nonexistent-manifest-key");
    let err = restore_checkpoint_from_ref(
        &mut store,
        "alpha/a1",
        &wrong_key_ref,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::ObjectStore(ObjectStoreError::NotFound)
    ));

    // Wrong len on target_ref rejected.
    let mut wrong_len_ref = pub_cp.manifest_ref.clone();
    wrong_len_ref.len += 1;
    let err = restore_checkpoint_from_ref(
        &mut store,
        "alpha/a1",
        &wrong_len_ref,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::ManifestLengthMismatch { .. }));

    // Wrong digest on target_ref rejected.
    let mut wrong_digest_ref = pub_cp.manifest_ref.clone();
    wrong_digest_ref.blake3_256[0] ^= 0xFF;
    let err = restore_checkpoint_from_ref(
        &mut store,
        "alpha/a1",
        &wrong_digest_ref,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::ManifestDigestMismatch { .. }));
}

#[test]
fn multi_hop_incremental_chain_restore_base_to_inc3() {
    let (
        layout,
        lineage,
        tenant,
        dek,
        mut rng,
        mut streamer,
        mut publisher,
        mut store,
        mut frame,
        mut fs,
        mut step,
    ) = setup_env();

    let root = fs.root();
    let f_main = fs.create(root, b"data.bin", file_attrs(10)).unwrap();
    let f_drop = fs.create(root, b"ephemeral.txt", file_attrs(10)).unwrap();
    let initial: Vec<u8> = (0..(12 * 1024)).map(|i| ((i % 200) + 1) as u8).collect();
    fs.write(f_main, 0, &initial, 11).unwrap();
    fs.write(f_drop, 0, b"will be deleted", 11).unwrap();
    fs.pool_mut().mark_metadata_dirty();
    fs.sync(12).unwrap();

    let (s0, p0) = stage_and_publish(
        &mut fs,
        &mut step,
        &mut frame,
        0,
        &mut streamer,
        &mut publisher,
        &mut store,
        &dek,
        &mut rng,
        0,
        1,
        "alpha/a1",
        100,
    );
    assert_eq!(s0.mode, SendMode::Full);

    fs.write(f_main, 0, b"HOP1-HEADER!", 110).unwrap();
    let f_new = fs.create(root, b"added.txt", file_attrs(111)).unwrap();
    fs.write(f_new, 0, b"added in hop 1", 112).unwrap();
    let (s1, p1) = stage_and_publish(
        &mut fs,
        &mut step,
        &mut frame,
        1,
        &mut streamer,
        &mut publisher,
        &mut store,
        &dek,
        &mut rng,
        1,
        1,
        "alpha/a1",
        120,
    );
    assert_eq!(
        s1.mode,
        SendMode::Incremental {
            base_manifest_id: p0.manifest_id,
            base_txg: s0.local_txg,
        }
    );

    fs.unlink(root, b"ephemeral.txt", 130).unwrap();
    let (s2, p2) = stage_and_publish(
        &mut fs,
        &mut step,
        &mut frame,
        2,
        &mut streamer,
        &mut publisher,
        &mut store,
        &dek,
        &mut rng,
        2,
        2,
        "alpha/a1",
        140,
    );
    assert_eq!(
        s2.mode,
        SendMode::Incremental {
            base_manifest_id: p1.manifest_id,
            base_txg: s1.local_txg,
        }
    );

    fs.truncate(f_main, 5000, 150).unwrap();
    fs.write(f_new, 0, b"updated in hop 3!", 151).unwrap();
    let (s3, p3) = stage_and_publish(
        &mut fs,
        &mut step,
        &mut frame,
        3,
        &mut streamer,
        &mut publisher,
        &mut store,
        &dek,
        &mut rng,
        3,
        2,
        "alpha/a1",
        160,
    );
    assert_eq!(
        s3.mode,
        SendMode::Incremental {
            base_manifest_id: p2.manifest_id,
            base_txg: s2.local_txg,
        }
    );

    let mut expected_data = initial[..5000].to_vec();
    expected_data[..b"HOP1-HEADER!".len()].copy_from_slice(b"HOP1-HEADER!");

    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x77; 32]);
    let mut dst_io = MemIo::new(layout.total_blocks());
    let res = restore_checkpoint(
        &mut store,
        "alpha/a1",
        p3.manifest_id,
        &dek,
        &cfg,
        &mut dst_io,
    )
    .expect("4-hop chain restore succeeds");

    assert_eq!(
        res.chain_ids,
        vec![
            p0.manifest_id,
            p1.manifest_id,
            p2.manifest_id,
            p3.manifest_id
        ]
    );
    assert_eq!(res.metrics.manifests_fetched, 4);
    assert_eq!(res.metrics.indices_fetched, 4);
    assert_eq!(res.metrics.steps_applied, 4);
    assert_eq!(res.local_commit_txg, Txg::new(4));
    assert_ne!(res.local_commit_txg.get(), p3.manifest.sender_txg);
    assert_eq!(res.base_record.local_txg, Txg::new(4));
    assert_eq!(res.base_record.manifest_id, p3.manifest_id);
    assert_eq!(res.root_logical_blake3, p3.root_logical_blake3);
    assert_eq!(res.base_state.current(), Some(&res.base_record));
    drop(res);

    let mut restored_fs = SnapFs::open(dst_io, layout, None, 64, false)
        .unwrap()
        .expect("reopen restored fs");
    let r_root = restored_fs.root();
    let r_main = restored_fs.lookup_at(r_root, b"data.bin").unwrap().handle;
    assert_eq!(read_all_file(&mut restored_fs, r_main), expected_data);
    let r_added = restored_fs.lookup_at(r_root, b"added.txt").unwrap().handle;
    assert_eq!(
        read_all_file(&mut restored_fs, r_added),
        b"updated in hop 3!"
    );
    assert!(restored_fs.lookup_at(r_root, b"ephemeral.txt").is_err());
}

#[test]
fn phase1_failure_on_step2_leaves_target_unwritten_and_retry_succeeds() {
    let (
        layout,
        lineage,
        tenant,
        dek,
        mut rng,
        mut streamer,
        mut publisher,
        mut store,
        mut frame,
        mut fs,
        mut step,
    ) = setup_env();

    let root = fs.root();
    let f = fs.create(root, b"f.txt", file_attrs(10)).unwrap();
    fs.write(f, 0, b"v1", 11).unwrap();
    let (_s0, _p0) = stage_and_publish(
        &mut fs,
        &mut step,
        &mut frame,
        0,
        &mut streamer,
        &mut publisher,
        &mut store,
        &dek,
        &mut rng,
        0,
        1,
        "alpha/a1",
        20,
    );
    fs.write(f, 0, b"v2-updated", 25).unwrap();
    let (_s1, p1) = stage_and_publish(
        &mut fs,
        &mut step,
        &mut frame,
        1,
        &mut streamer,
        &mut publisher,
        &mut store,
        &dek,
        &mut rng,
        1,
        1,
        "alpha/a1",
        30,
    );

    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x55; 32]);
    let mut target = FaultIo::new(layout);

    // One-shot NotFound on step-2 packfile fails in Phase 1 with ZERO target writes.
    store.inject_get_error(&p1.pack_refs[0].key, ObjectStoreError::NotFound);
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        p1.manifest_id,
        &dek,
        &cfg,
        &mut target,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::ObjectStore(ObjectStoreError::NotFound)
    ));
    assert_eq!(target.total_writes, 0);
    assert!(Pool::open(&mut target, layout, None, 16).unwrap().is_none());

    // Retry on the exact same target succeeds cleanly!
    let res = restore_checkpoint(
        &mut store,
        "alpha/a1",
        p1.manifest_id,
        &dek,
        &cfg,
        &mut target,
    )
    .expect("retry succeeds on untouched target");
    assert_eq!(res.local_commit_txg, Txg::new(2));
}

#[test]
fn phase2_io_failure_after_step1_scrubs_uberblock_rings_and_retry_succeeds() {
    let (
        layout,
        lineage,
        tenant,
        dek,
        mut rng,
        mut streamer,
        mut publisher,
        mut store,
        mut frame,
        mut fs,
        mut step,
    ) = setup_env();

    let root = fs.root();
    let f = fs.create(root, b"f.txt", file_attrs(10)).unwrap();
    fs.write(f, 0, &vec![0xAB; 8192], 11).unwrap();
    let (_s0, _p0) = stage_and_publish(
        &mut fs,
        &mut step,
        &mut frame,
        0,
        &mut streamer,
        &mut publisher,
        &mut store,
        &dek,
        &mut rng,
        0,
        1,
        "alpha/a1",
        20,
    );
    fs.write(f, 0, &vec![0xCD; 8192], 25).unwrap();
    let (_s1, p1) = stage_and_publish(
        &mut fs,
        &mut step,
        &mut frame,
        1,
        &mut streamer,
        &mut publisher,
        &mut store,
        &dek,
        &mut rng,
        1,
        1,
        "alpha/a1",
        30,
    );

    // First learn how many writes step 0 alone takes on a clean volume.
    let mut probe = FaultIo::new(layout);
    let mut probe_cfg = RestoreConfig::new(tenant.clone(), lineage, layout, [0x55; 32]);
    let _ = restore_checkpoint(
        &mut store,
        "alpha/a1",
        p1.manifest_id,
        &dek,
        &probe_cfg,
        &mut probe,
    )
    .unwrap();
    let full_writes = probe.total_writes;
    assert!(full_writes > 2);

    // Force persistent write failure midway through step 1 (so step 1 fails AND
    // the subsequent scrub write also fails -> RollbackCleanupFailed).
    let mut target = FaultIo::new(layout);
    target.fail_after_writes = Some(full_writes - 1);
    probe_cfg.max_stream_bytes = 64 * 1024;
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        p1.manifest_id,
        &dek,
        &probe_cfg,
        &mut target,
    );
    assert!(matches!(
        err,
        Err(RestoreError::RollbackCleanupFailed { .. })
    ));

    // Now test the recoverable case: transient store error on Phase 2 reload
    // (triggered by keeping per-step size <= cap < combined size).
    let mut target2 = FaultIo::new(layout);
    // Use a store wrapper that fails the 2nd fetch of p1's pack (Phase 2 reload).
    let mut cfg2 = RestoreConfig::new(tenant, lineage, layout, [0x55; 32]);
    // Set max_pack_cache_bytes = 0 and max_stream_bytes just enough for 1 step,
    // forcing Phase 1 to drop buffers and Phase 2 to reload p1's pack.
    cfg2.max_pack_cache_bytes = 0;
    cfg2.max_stream_bytes = 16 * 1024;
    struct FailNthGetStore {
        inner: MockObjectStore,
        target_key: String,
        fail_on_hit: usize,
        hits: usize,
    }
    impl ObjectStore for FailNthGetStore {
        fn put_object(&mut self, key: &str, data: &[u8]) -> Result<ObjectRef, ObjectStoreError> {
            self.inner.put_object(key, data)
        }
        fn get_object(&mut self, key: &str) -> Result<Vec<u8>, ObjectStoreError> {
            if key == self.target_key {
                self.hits += 1;
                if self.hits == self.fail_on_hit {
                    return Err(ObjectStoreError::IoError);
                }
            }
            self.inner.get_object(key)
        }
        fn head_object(&mut self, key: &str) -> Result<ObjectRef, ObjectStoreError> {
            self.inner.head_object(key)
        }
        fn delete_object(&mut self, key: &str) -> Result<(), ObjectStoreError> {
            self.inner.delete_object(key)
        }
    }
    let mut flaky = FailNthGetStore {
        inner: store,
        target_key: p1.pack_refs[0].key.clone(),
        fail_on_hit: 2, // succeed in Phase 1, fail in Phase 2 after step 0 committed!
        hits: 0,
    };
    let err = restore_checkpoint(
        &mut flaky,
        "alpha/a1",
        p1.manifest_id,
        &dek,
        &cfg2,
        &mut target2,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::ObjectStore(ObjectStoreError::IoError)
    ));
    // Verify scrub actually flushed the zeroed uberblock rings (step 0 commit uses 2 flushes;
    // scrub adds a 3rd flush).
    assert!(
        target2.total_flushes >= 3,
        "expected scrub flush, got {} flushes",
        target2.total_flushes
    );
    // Both uberblock rings were scrubbed so target is unopenable AND retryable!
    assert!(Pool::open(&mut target2, layout, None, 16)
        .unwrap()
        .is_none());
    let res = restore_checkpoint(
        &mut flaky,
        "alpha/a1",
        p1.manifest_id,
        &dek,
        &cfg2,
        &mut target2,
    )
    .expect("retry after Phase 2 scrub succeeds");
    assert_eq!(res.local_commit_txg, Txg::new(2));
}

#[test]
fn fork_lineage_chain_restores_across_epoch_reset_and_sets_child_base() {
    let layout = test_layout(256);
    let l_parent = [0x10; 16];
    let l_child = [0x20; 16];
    let tenant = TenantId::new("fork-tenant").unwrap();
    let dek = [0x44; PACKFILE_DEK_LEN];
    let mut rng = TestRng(0xF024_0001);
    let mut store = MockObjectStore::new();

    let mut fs = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0x01; 32],
        64,
        1,
        false,
    )
    .unwrap();
    let root = fs.root();
    let f = fs.create(root, b"doc.txt", file_attrs(10)).unwrap();
    fs.write(f, 0, b"m0-base", 11).unwrap();
    fs.sync(12).unwrap();
    let bp0 = fs.pool().last_uberblock().unwrap().root_bp;
    let txg0 = fs.pool().committed_txg();
    let (b0, s0) = send_full_bytes(&mut fs, layout, l_parent);
    let (m0, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "fork",
        l_parent,
        0,
        1,
        txg0.get(),
        s0.header.target_root_phys,
        s0.header.target_root_logical,
        None,
        &b0,
        false,
    );

    fs.write(f, 0, b"m1-parent-ep5", 20).unwrap();
    fs.sync(21).unwrap();
    let bp1 = fs.pool().last_uberblock().unwrap().root_bp;
    let txg1 = fs.pool().committed_txg();
    let (b1, s1) = send_inc_bytes(&mut fs, layout, &bp0, m0, txg0, l_parent);
    let (m1, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "fork",
        l_parent,
        1,
        5, // high parent epoch
        txg1.get(),
        s1.header.target_root_phys,
        s1.header.target_root_logical,
        Some(m0),
        &b1,
        false,
    );

    // Fork into L_child at seq=2, writer_epoch=1 (epoch resets per §6.5!).
    fs.write(f, 0, b"m2-child-ep1", 30).unwrap();
    fs.sync(31).unwrap();
    let bp2 = fs.pool().last_uberblock().unwrap().root_bp;
    let txg2 = fs.pool().committed_txg();
    let (b2, s2) = send_inc_bytes(&mut fs, layout, &bp1, m1, txg1, l_child);
    let (m2, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "fork",
        l_child,
        2,
        1,
        txg2.get(),
        s2.header.target_root_phys,
        s2.header.target_root_logical,
        Some(m1),
        &b2,
        false,
    );

    fs.write(f, 0, b"m3-child-ep2", 40).unwrap();
    fs.sync(41).unwrap();
    let txg3 = fs.pool().committed_txg();
    let (b3, s3) = send_inc_bytes(&mut fs, layout, &bp2, m2, txg2, l_child);
    let (m3, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "fork",
        l_child,
        3,
        2,
        txg3.get(),
        s3.header.target_root_phys,
        s3.header.target_root_logical,
        Some(m2),
        &b3,
        false,
    );

    let cfg = RestoreConfig::new(tenant, l_child, layout, [0x77; 32]);
    let mut dst_io = MemIo::new(layout.total_blocks());
    let res = restore_checkpoint(&mut store, "fork", m3, &dek, &cfg, &mut dst_io)
        .expect("§6.5 fork chain restore must succeed");
    assert_eq!(res.chain_ids, vec![m0, m1, m2, m3]);
    assert_eq!(res.base_record.lineage_id, l_child);
    assert_eq!(res.base_record.manifest_id, m3);
    assert_eq!(res.local_commit_txg, Txg::new(4));
    assert_eq!(res.root_logical_blake3, s3.header.target_root_logical);
    drop(res);

    let mut restored_fs = SnapFs::open(dst_io, layout, None, 64, false)
        .unwrap()
        .expect("reopen forked volume");
    let r_root = restored_fs.root();
    let r_f = restored_fs.lookup_at(r_root, b"doc.txt").unwrap().handle;
    assert_eq!(read_all_file(&mut restored_fs, r_f), b"m3-child-ep25");
}

#[test]
fn fork_lineage_ping_pong_is_rejected() {
    let l_a = [0xAA; 16];
    let l_b = [0xBB; 16];
    let tenant = TenantId::new("t").unwrap();
    let dek = [0x55; PACKFILE_DEK_LEN];
    let mut rng = TestRng(0xDEAD_BEEF);
    let mut store = MockObjectStore::new();

    let (m0, _, _) = pack_raw_stream_and_publish(
        &mut store, &tenant, &dek, &mut rng, "p", l_a, 0, 1, 1, [1; 16], [1; 16], None, b"0", false,
    );
    let (m1, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "p",
        l_b,
        1,
        1,
        2,
        [2; 16],
        [2; 16],
        Some(m0),
        b"1",
        false,
    );
    let (m2, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "p",
        l_a,
        2,
        1,
        3,
        [3; 16],
        [3; 16],
        Some(m1),
        b"2",
        false,
    );
    let err = fetch_and_verify_chain(&mut store, "p", m2, None, l_a, 8).unwrap_err();
    assert!(matches!(err, RestoreError::LineageMismatch { .. }));
}

#[test]
fn shared_packfile_across_chain_hits_bounded_cache() {
    let layout = test_layout(128);
    let lineage = [0x55; 16];
    let tenant = TenantId::new("shared-tenant").unwrap();
    let dek = [0x33; PACKFILE_DEK_LEN];
    let mut rng = TestRng(0x1122_3344);
    let mut store = MockObjectStore::new();

    let mut src_fs = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0x01; 32],
        64,
        1,
        false,
    )
    .unwrap();
    let r0 = src_fs.root();
    let file = src_fs.create(r0, b"a.txt", file_attrs(2)).unwrap();
    src_fs.write(file, 0, b"v1", 3).unwrap();
    src_fs.sync(4).unwrap();
    let (s0_bytes, sum0) = send_full_bytes(&mut src_fs, layout, lineage);

    let mut w0 = PackfileWriter::new(tenant.clone(), &dek, &mut rng).unwrap();
    let ext0 = w0.append_extent_with_compression(&s0_bytes, false).unwrap();
    let sealed0 = w0.finish().unwrap();
    let p0_key = pack_object_key("shared", &sealed0.pack_id).unwrap();
    let p0_idx = sealed0.index_pack(p0_key.clone()).unwrap();
    let p0_ref = store.put_object(&p0_key, &sealed0.bytes).unwrap();

    let mut idx0 = PackIndex::new(tenant.clone());
    idx0.add_pack(p0_idx.clone()).unwrap();
    idx0.add_written_extent(ExtentKey::new("shared/ext-0").unwrap(), &ext0)
        .unwrap();
    let (idx0_b, idx0_id) = idx0.encode_sealed(&dek, &mut rng).unwrap();
    let idx0_ref = store
        .put_object(
            &format!(
                "shared/index-{:032x}",
                u128::from_be_bytes(*idx0_id.as_bytes())
            ),
            &idx0_b,
        )
        .unwrap();
    let m0 = CheckpointManifest {
        lineage_id: lineage,
        seq: 0,
        writer_epoch: 1,
        sender_txg: 10,
        root_phys_blake3: sum0.header.target_root_phys,
        root_logical_blake3: sum0.header.target_root_logical,
        base: None,
        index: idx0_ref,
        packs: vec![p0_ref.clone()],
    };
    let (m0_b, m0_id) = m0.encode_with_id().unwrap();
    store
        .put_object(&manifest_object_key("shared", &m0_id).unwrap(), &m0_b)
        .unwrap();

    let s1_bytes = encode_stream(
        &StreamHeader {
            lineage_id: lineage,
            target_root_phys: sum0.header.target_root_phys,
            target_root_logical: sum0.header.target_root_logical,
            base: Some(StreamBase {
                manifest_id: m0_id,
                root_logical: sum0.header.target_root_logical,
            }),
        },
        &[],
    )
    .unwrap();
    let mut w1 = PackfileWriter::new(tenant.clone(), &dek, &mut rng).unwrap();
    let ext1 = w1.append_extent_with_compression(&s1_bytes, false).unwrap();
    let sealed1 = w1.finish().unwrap();
    let p1_key = pack_object_key("shared", &sealed1.pack_id).unwrap();
    let p1_idx = sealed1.index_pack(p1_key.clone()).unwrap();
    let p1_ref = store.put_object(&p1_key, &sealed1.bytes).unwrap();

    let mut idx1 = PackIndex::new(tenant.clone());
    idx1.add_pack(p0_idx).unwrap();
    idx1.add_pack(p1_idx).unwrap();
    idx1.add_written_extent(ExtentKey::new("shared/ext-1").unwrap(), &ext1)
        .unwrap();
    let (idx1_b, idx1_id) = idx1.encode_sealed(&dek, &mut rng).unwrap();
    let idx1_ref = store
        .put_object(
            &format!(
                "shared/index-{:032x}",
                u128::from_be_bytes(*idx1_id.as_bytes())
            ),
            &idx1_b,
        )
        .unwrap();
    let m1 = CheckpointManifest {
        lineage_id: lineage,
        seq: 1,
        writer_epoch: 1,
        sender_txg: 11,
        root_phys_blake3: sum0.header.target_root_phys,
        root_logical_blake3: sum0.header.target_root_logical,
        base: Some(m0_id),
        index: idx1_ref,
        packs: vec![p0_ref, p1_ref],
    };
    let (m1_b, m1_id) = m1.encode_with_id().unwrap();
    store
        .put_object(&manifest_object_key("shared", &m1_id).unwrap(), &m1_b)
        .unwrap();

    let mut cfg = RestoreConfig::new(tenant, lineage, layout, [0x44; 32]);
    cfg.max_pack_cache_bytes = PACKFILE_MAX_BYTES;
    let mut dst_io = MemIo::new(layout.total_blocks());
    let res = restore_checkpoint(&mut store, "shared", m1_id, &dek, &cfg, &mut dst_io)
        .expect("2-hop shared-pack restore succeeds");
    assert_eq!(res.metrics.packs_fetched, 2);
    assert_eq!(res.metrics.pack_cache_hits, 1);
    assert_eq!(res.local_commit_txg, Txg::new(1));
}

#[test]
fn compressible_stream_round_trip_with_lz4_and_stream_too_large() {
    let layout = test_layout(256);
    let lineage = [0x88; 16];
    let tenant = TenantId::new("lz4-tenant").unwrap();
    let dek = [0x29; PACKFILE_DEK_LEN];
    let mut rng = TestRng(0x9988_7766);
    let mut store = MockObjectStore::new();

    let mut src_fs = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0x03; 32],
        64,
        1,
        true,
    )
    .unwrap();
    let root = src_fs.root();
    let f = src_fs.create(root, b"zeros.bin", file_attrs(5)).unwrap();
    let payload = vec![0x41u8; 64 * 1024]; // highly compressible under LZ4
    src_fs.write(f, 0, &payload, 6).unwrap();
    src_fs.sync(7).unwrap();
    let (stream_bytes, sum) = send_full_bytes(&mut src_fs, layout, lineage);
    let (m_id, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "lz4",
        lineage,
        0,
        1,
        7,
        sum.header.target_root_phys,
        sum.header.target_root_logical,
        None,
        &stream_bytes,
        true,
    );

    let mut cfg = RestoreConfig::new(tenant, lineage, layout, [0x44; 32]);
    cfg.try_lz4 = true;

    // Raw stream cap below uncompressed length rejects cleanly before writing target.
    cfg.max_stream_bytes = stream_bytes.len() - 1;
    let mut dst_io = MemIo::new(layout.total_blocks());
    let err = restore_checkpoint(&mut store, "lz4", m_id, &dek, &cfg, &mut dst_io).unwrap_err();
    assert!(matches!(err, RestoreError::StreamTooLarge { .. }));
    assert!(Pool::open(&mut dst_io, layout, None, 16).unwrap().is_none());

    // Exact uncompressed length succeeds.
    cfg.max_stream_bytes = stream_bytes.len();
    let res = restore_checkpoint(&mut store, "lz4", m_id, &dek, &cfg, &mut dst_io)
        .expect("lz4 restore succeeds");
    assert_eq!(res.root_logical_blake3, sum.header.target_root_logical);
}

#[test]
fn corrupt_bit_flipped_manifest_rejected() {
    let (layout, lineage, tenant, dek, _rng, mut store, pub_cp, _data) = publish_single_file_cp();
    let mut bad_store = clone_store_mutating(&mut store, &pub_cp.manifest_ref.key, |_, b| {
        b[0] ^= 0xFF;
    });
    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x11; 32]);
    let err = restore_checkpoint(
        &mut bad_store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::ManifestDigestMismatch { .. }));
}

#[test]
fn corrupt_manifest_magic_rejected() {
    let (layout, lineage, tenant, dek, _rng, mut store, _pub_cp, _data) = publish_single_file_cp();
    let garbage = b"NOT-A-VALID-MANIFEST".to_vec();
    let garbage_id = ManifestId::from_bytes(*blake3::hash(&garbage).as_bytes());
    store
        .put_object(
            &manifest_object_key("alpha/a1", &garbage_id).unwrap(),
            &garbage,
        )
        .unwrap();
    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x11; 32]);
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        garbage_id,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::Manifest(ManifestError::InvalidMagic)
    ));
}

#[test]
fn manifest_exceeding_max_manifest_bytes_rejected() {
    let lineage = [0x11; 16];
    let mut store = MockObjectStore::new();
    let oversized = vec![0u8; MAX_MANIFEST_BYTES + 1];
    let id = ManifestId::from_bytes(*blake3::hash(&oversized).as_bytes());
    store
        .put_object(&manifest_object_key("big", &id).unwrap(), &oversized)
        .unwrap();
    let err = fetch_and_verify_chain(&mut store, "big", id, None, lineage, 4).unwrap_err();
    assert!(matches!(err, RestoreError::ManifestTooLarge { .. }));
}

#[test]
fn corrupt_pack_index_rejected() {
    let (layout, lineage, tenant, dek, _rng, mut store, pub_cp, _data) = publish_single_file_cp();
    let mut bad_store = clone_store_mutating(&mut store, &pub_cp.index_ref.key, |_, b| {
        b[10] ^= 0x01;
    });
    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x11; 32]);
    let err = restore_checkpoint(
        &mut bad_store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::Packfile(PackfileError::ChecksumMismatch)
    ));
}

#[test]
fn pack_index_exceeding_max_bytes_rejected() {
    let layout = test_layout(128);
    let lineage = [0x11; 16];
    let tenant = TenantId::new("t").unwrap();
    let dek = [0x11; PACKFILE_DEK_LEN];
    let mut store = MockObjectStore::new();
    let big_idx = vec![0u8; MAX_PACK_INDEX_BYTES + 1];
    let idx_ref = store.put_object("bi/idx", &big_idx).unwrap();
    let m = CheckpointManifest {
        lineage_id: lineage,
        seq: 0,
        writer_epoch: 1,
        sender_txg: 1,
        root_phys_blake3: [1; 16],
        root_logical_blake3: [2; 16],
        base: None,
        index: idx_ref,
        packs: vec![],
    };
    let (mb, mid) = m.encode_with_id().unwrap();
    store
        .put_object(&manifest_object_key("bi", &mid).unwrap(), &mb)
        .unwrap();
    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x11; 32]);
    let err = restore_checkpoint(
        &mut store,
        "bi",
        mid,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::Packfile(PackfileError::IndexTooLarge)
    ));
}

#[test]
fn corrupt_and_truncated_packfile_rejected() {
    let (layout, lineage, tenant, dek, _rng, mut store, pub_cp, _data) = publish_single_file_cp();
    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x11; 32]);

    let mut bad_store = clone_store_mutating(&mut store, &pub_cp.pack_refs[0].key, |_, b| {
        let last = b.len() - 1;
        b[last] ^= 0x5A;
    });
    let err = restore_checkpoint(
        &mut bad_store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::Packfile(PackfileError::ChecksumMismatch)
    ));

    let mut trunc_store = clone_store_mutating(&mut store, &pub_cp.pack_refs[0].key, |_, b| {
        b.truncate(b.len() - 8);
    });
    let err = restore_checkpoint(
        &mut trunc_store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::Packfile(PackfileError::ObjectLengthMismatch { .. })
    ));
}

#[test]
fn mismatched_extent_mac_rejected() {
    let layout = test_layout(128);
    let lineage = [0x42; 16];
    let tenant = TenantId::new("t").unwrap();
    let dek = [0x7A; PACKFILE_DEK_LEN];
    let mut rng = TestRng(123);
    let mut store = MockObjectStore::new();

    let mut writer = PackfileWriter::new(tenant.clone(), &dek, &mut rng).unwrap();
    let written = writer
        .append_extent_with_compression(b"fake stream payload", false)
        .unwrap();
    let sealed = writer.finish().unwrap();
    let p_key = pack_object_key("mac", &sealed.pack_id).unwrap();
    let idx_pack = sealed.index_pack(p_key.clone()).unwrap();
    let p_ref = store.put_object(&p_key, &sealed.bytes).unwrap();
    let mut bad_entry = written.to_index_entry();
    bad_entry.mac_blake3_256[0] ^= 0xFF;
    let mut bad_idx = PackIndex::new(tenant.clone());
    bad_idx.add_pack(idx_pack).unwrap();
    bad_idx
        .insert_entry(ExtentKey::new("mac/ext-0").unwrap(), bad_entry)
        .unwrap();
    let (bi_bytes, bi_id) = bad_idx.encode_sealed(&dek, &mut rng).unwrap();
    let bi_ref = store
        .put_object(
            &format!("mac/index-{:032x}", u128::from_be_bytes(*bi_id.as_bytes())),
            &bi_bytes,
        )
        .unwrap();
    let m = CheckpointManifest {
        lineage_id: lineage,
        seq: 0,
        writer_epoch: 1,
        sender_txg: 1,
        root_phys_blake3: [0x11; 16],
        root_logical_blake3: [0x22; 16],
        base: None,
        index: bi_ref,
        packs: vec![p_ref],
    };
    let (mb, mid) = m.encode_with_id().unwrap();
    store
        .put_object(&manifest_object_key("mac", &mid).unwrap(), &mb)
        .unwrap();
    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x11; 32]);
    let err = restore_checkpoint(
        &mut store,
        "mac",
        mid,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::Packfile(PackfileError::ExtentMacMismatch)
    ));
}

#[test]
fn unreferenced_corrupt_pack_rejected_and_empty_stream_rejected() {
    let layout = test_layout(128);
    let lineage = [0x42; 16];
    let tenant = TenantId::new("t").unwrap();
    let dek = [0x7A; PACKFILE_DEK_LEN];
    let mut rng = TestRng(456);
    let mut store = MockObjectStore::new();

    // 1. Unreferenced pack whose PackIndexPack.stream_len disagrees with the
    //    actual packfile (catches verify_against_index_pack even with zero extents).
    let mut probe_writer = PackfileWriter::new(tenant.clone(), &dek, &mut rng).unwrap();
    let _ = probe_writer
        .append_extent_with_compression(b"corrupt me", false)
        .unwrap();
    let sealed = probe_writer.finish().unwrap();
    let p_key = pack_object_key("unref", &sealed.pack_id).unwrap();
    let mut bad_idx_pack = sealed.index_pack(p_key.clone()).unwrap();
    bad_idx_pack.stream_len += 1;
    let p_ref = store.put_object(&p_key, &sealed.bytes).unwrap();
    let mut idx = PackIndex::new(tenant.clone());
    idx.add_pack(bad_idx_pack).unwrap();
    let (ib, iid) = idx.encode_sealed(&dek, &mut rng).unwrap();
    let iref = store
        .put_object(
            &format!("unref/index-{:032x}", u128::from_be_bytes(*iid.as_bytes())),
            &ib,
        )
        .unwrap();
    let m = CheckpointManifest {
        lineage_id: lineage,
        seq: 0,
        writer_epoch: 1,
        sender_txg: 1,
        root_phys_blake3: [0x11; 16],
        root_logical_blake3: [0x22; 16],
        base: None,
        index: iref,
        packs: vec![p_ref],
    };
    let (mb, mid) = m.encode_with_id().unwrap();
    store
        .put_object(&manifest_object_key("unref", &mid).unwrap(), &mb)
        .unwrap();
    let cfg = RestoreConfig::new(tenant.clone(), lineage, layout, [0x11; 32]);
    let err = restore_checkpoint(
        &mut store,
        "unref",
        mid,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::Packfile(PackfileError::InvalidChunkLayout)
    ));

    // 2. Empty stream (valid empty index, zero extents, zero packs).
    let empty_idx = PackIndex::new(tenant.clone());
    let (eib, eiid) = empty_idx.encode_sealed(&dek, &mut rng).unwrap();
    let eiref = store
        .put_object(
            &format!("empty/index-{:032x}", u128::from_be_bytes(*eiid.as_bytes())),
            &eib,
        )
        .unwrap();
    let em = CheckpointManifest {
        lineage_id: lineage,
        seq: 0,
        writer_epoch: 1,
        sender_txg: 1,
        root_phys_blake3: [0x11; 16],
        root_logical_blake3: [0x22; 16],
        base: None,
        index: eiref,
        packs: vec![],
    };
    let (emb, emid) = em.encode_with_id().unwrap();
    store
        .put_object(&manifest_object_key("empty", &emid).unwrap(), &emb)
        .unwrap();
    let err = restore_checkpoint(
        &mut store,
        "empty",
        emid,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::EmptyStream { .. }));
}

#[test]
fn manifest_pack_list_mismatch_and_duplicate_pack_ref_rejected() {
    let (layout, lineage, tenant, dek, _rng, mut store, pub_cp, _data) = publish_single_file_cp();
    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x11; 32]);

    let mut plist = pub_cp.manifest.clone();
    plist.packs.push(ObjectRef {
        key: String::from("alpha/a1/pack-extra"),
        len: 10,
        blake3_256: [0xEE; 32],
    });
    let (plb, plid) = plist.encode_with_id().unwrap();
    store
        .put_object(&manifest_object_key("alpha/a1", &plid).unwrap(), &plb)
        .unwrap();
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        plid,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::PackListMismatch { .. }));

    let mut dup = pub_cp.manifest.clone();
    dup.packs.push(pub_cp.pack_refs[0].clone());
    let (db, did) = dup.encode_with_id().unwrap();
    store
        .put_object(&manifest_object_key("alpha/a1", &did).unwrap(), &db)
        .unwrap();
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        did,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::DuplicatePackRef { .. }));
}

#[test]
fn chain_depth_missing_parent_cycle_lineage_seq_and_epoch_rejected() {
    let lineage_a = [0xAA; 16];
    let lineage_b = [0xBB; 16];
    let tenant = TenantId::new("t").unwrap();
    let dek = [0x55; PACKFILE_DEK_LEN];
    let mut rng = TestRng(0xDEAD_0001);
    let mut store = MockObjectStore::new();
    let (m0, _m1, m2, m3) =
        build_four_manifest_chain(&mut store, &tenant, &dek, &mut rng, lineage_a);

    // Depth limit
    let err = fetch_and_verify_chain(&mut store, "c", m3, None, lineage_a, 3).unwrap_err();
    assert!(matches!(
        err,
        RestoreError::ChainTooLong { max_chain_len: 3 }
    ));
    let (chain, count) = fetch_and_verify_chain(&mut store, "c", m3, None, lineage_a, 4).unwrap();
    assert_eq!(count, 4);
    assert_eq!(chain[0].manifest_id, m0);
    assert_eq!(chain[3].manifest_id, m3);

    // Missing parent
    let mut missing = MockObjectStore::new();
    let m0_key = manifest_object_key("c", &m0).unwrap();
    for k in store.keys() {
        if k != m0_key {
            missing
                .put_object(&k, &store.get_object(&k).unwrap())
                .unwrap();
        }
    }
    let err = fetch_and_verify_chain(&mut missing, "c", m3, None, lineage_a, 8).unwrap_err();
    assert!(matches!(
        err,
        RestoreError::ObjectStore(ObjectStoreError::NotFound)
    ));

    // Forged cyclic parent pointer fails closed on content-addressed digest mismatch.
    let cyc = CheckpointManifest {
        lineage_id: lineage_a,
        seq: 1,
        writer_epoch: 1,
        sender_txg: 9,
        root_phys_blake3: [9; 16],
        root_logical_blake3: [9; 16],
        base: Some(m3),
        index: ObjectRef {
            key: String::from("c/idx-cyc"),
            len: 1,
            blake3_256: [0; 32],
        },
        packs: vec![],
    };
    let mut cyc_store = clone_store_mutating(&mut store, &m0_key, |_, b| {
        *b = cyc.encode().unwrap();
    });
    let err = fetch_and_verify_chain(&mut cyc_store, "c", m3, None, lineage_a, 8).unwrap_err();
    assert!(matches!(err, RestoreError::ManifestDigestMismatch { .. }));

    // Wrong target lineage
    let err = fetch_and_verify_chain(&mut store, "c", m3, None, lineage_b, 8).unwrap_err();
    assert!(matches!(err, RestoreError::LineageMismatch { .. }));

    // Sequence gap (0 -> 2)
    let (gap, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "c",
        lineage_a,
        2,
        1,
        5,
        [5; 16],
        [5; 16],
        Some(m0),
        b"g",
        false,
    );
    let err = fetch_and_verify_chain(&mut store, "c", gap, None, lineage_a, 8).unwrap_err();
    assert!(matches!(
        err,
        RestoreError::SequenceMismatch {
            parent_seq: 0,
            child_seq: 2,
            ..
        }
    ));

    // Same-lineage writer_epoch regression (2 -> 1)
    let (reg, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "c",
        lineage_a,
        3,
        1,
        6,
        [6; 16],
        [6; 16],
        Some(m2),
        b"r",
        false,
    );
    let err = fetch_and_verify_chain(&mut store, "c", reg, None, lineage_a, 8).unwrap_err();
    assert!(matches!(
        err,
        RestoreError::WriterEpochRegression {
            parent_epoch: 2,
            child_epoch: 1,
            ..
        }
    ));

    // Invalid writer_epoch == 0
    let (zero_ep, _, _) = pack_raw_stream_and_publish(
        &mut store, &tenant, &dek, &mut rng, "c", lineage_a, 0, 0, 1, [1; 16], [1; 16], None, b"z",
        false,
    );
    let err = fetch_and_verify_chain(&mut store, "c", zero_ep, None, lineage_a, 8).unwrap_err();
    assert!(matches!(err, RestoreError::InvalidWriterEpoch { .. }));
}

#[test]
fn wrong_tenant_and_wrong_dek_return_exact_errors() {
    let (layout, lineage, tenant, dek, _rng, mut store, pub_cp, _data) = publish_single_file_cp();

    let wrong_tenant_cfg = RestoreConfig::new(
        TenantId::new("tenant-evil").unwrap(),
        lineage,
        layout,
        [0x11; 32],
    );
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &wrong_tenant_cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::Packfile(PackfileError::TenantMismatch)
    ));

    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x11; 32]);
    let wrong_dek = [0xEE; PACKFILE_DEK_LEN];
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &wrong_dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::Packfile(PackfileError::AuthFailed)
    ));
}

#[test]
fn non_empty_and_undersized_target_volume_rejected() {
    let (layout, lineage, tenant, dek, _rng, mut store, pub_cp, _data) = publish_single_file_cp();
    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x11; 32]);

    // Formatted volume
    let mut existing_fs = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0xAA; 32],
        64,
        1,
        false,
    )
    .unwrap();
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        existing_fs.io_mut(),
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::TargetVolumeNotEmpty));

    // Dirty primary uberblock ring
    let mut dirty_primary = MemIo::new(layout.total_blocks());
    dirty_primary.blocks[5][100] = 1;
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut dirty_primary,
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::TargetVolumeNotEmpty));

    // Dirty mirror uberblock ring
    let mut dirty_mirror = MemIo::new(layout.total_blocks());
    let mirror_idx = layout.mirror_ub_start().get() as usize;
    dirty_mirror.blocks[mirror_idx][0] = 0x80;
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut dirty_mirror,
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::TargetVolumeNotEmpty));

    // Undersized volume
    let mut too_small = MemIo::new(layout.total_blocks() - 1);
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut too_small,
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::TargetVolumeTooSmall { .. }));
}

#[test]
fn stream_header_mismatch_and_final_logical_digest_mismatch() {
    let layout = test_layout(128);
    let lineage = [0x91; 16];
    let tenant = TenantId::new("digest-tenant").unwrap();
    let dek = [0x61; PACKFILE_DEK_LEN];
    let mut rng = TestRng(0xFEED_FACE);
    let mut store = MockObjectStore::new();

    // 1. Stream header disagrees with manifest's root_logical_blake3.
    let hdr_bytes = encode_stream(
        &StreamHeader {
            lineage_id: lineage,
            target_root_phys: [0x11; 16],
            target_root_logical: [0x22; 16],
            base: None,
        },
        &[],
    )
    .unwrap();
    let (hm_id, _, _) = pack_raw_stream_and_publish(
        &mut store, &tenant, &dek, &mut rng, "hdr", lineage, 0, 1, 1, [0x11; 16], [0x33; 16], None,
        &hdr_bytes, false,
    );
    let cfg = RestoreConfig::new(tenant.clone(), lineage, layout, [0x22; 32]);
    let err = restore_checkpoint(
        &mut store,
        "hdr",
        hm_id,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::StreamHeaderMismatch {
            field: "target_root_logical",
            ..
        }
    ));

    // 2. Both manifest AND stream header claim a forged logical digest [0xFF; 16].
    let forged_logical = [0xFF; 16];
    let forged_records: Vec<StreamRecord> = vec![];
    let forged_stream = encode_stream(
        &StreamHeader {
            lineage_id: lineage,
            target_root_phys: [0xAA; 16],
            target_root_logical: forged_logical,
            base: None,
        },
        &forged_records,
    )
    .unwrap();
    let (fm_id, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "forged",
        lineage,
        0,
        1,
        1,
        [0xAA; 16],
        forged_logical,
        None,
        &forged_stream,
        false,
    );
    let mut forged_cfg = cfg;
    forged_cfg.root_dir_id = None;
    let mut dst_io2 = MemIo::new(layout.total_blocks());
    let err = restore_checkpoint(&mut store, "forged", fm_id, &dek, &forged_cfg, &mut dst_io2)
        .expect_err("digest mismatch must fail without returning a BaseRecord");
    assert!(matches!(
        err,
        RestoreError::Recv(RecvError::TargetDigestMismatch { .. })
    ));
    assert!(Pool::open(&mut dst_io2, layout, None, 16)
        .unwrap()
        .is_none());
}

#[test]
fn step0_mirror_uberblock_failure_scrubs_and_retries_cleanly() {
    let (layout, lineage, tenant, dek, _rng, mut store, pub_cp, data) = publish_single_file_cp();
    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x11; 32]);

    // Measure exact write count on a clean restore; the final write is the mirror uberblock.
    let mut probe = FaultIo::new(layout);
    let _ = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut probe,
    )
    .expect("probe restore");
    let total_writes = probe.total_writes;
    assert!(total_writes >= 2);

    // Fail once on the mirror uberblock write (after primary uberblock was written on step 0).
    let mut target = FaultIo::new(layout);
    target.fail_once_on_write = Some(total_writes - 1);
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut target,
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::Recv(_)));
    assert!(Pool::open(&mut target, layout, None, 16).unwrap().is_none());

    // Retrying on the exact same target succeeds cleanly without TargetVolumeNotEmpty!
    let res = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut target,
    )
    .expect("retry after step-0 mirror uberblock scrub succeeds");
    assert_eq!(res.local_commit_txg, Txg::new(1));
    drop(res);

    let mut reopened = SnapFs::open(target.inner, layout, None, 64, false)
        .unwrap()
        .expect("reopen retried volume");
    let root = reopened.root();
    let h = reopened.lookup_at(root, b"secret.bin").unwrap().handle;
    assert_eq!(read_all_file(&mut reopened, h), data);
}

#[test]
fn step0_final_barrier_flush_failure_scrubs_and_retries_cleanly() {
    let (layout, lineage, tenant, dek, _rng, mut store, pub_cp, _data) = publish_single_file_cp();
    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x11; 32]);

    let mut probe = FaultIo::new(layout);
    let _ = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut probe,
    )
    .expect("probe restore");
    let total_flushes = probe.total_flushes;
    assert!(total_flushes >= 1);

    // One-shot failure on the final durability flush barrier after both uberblocks were written.
    let mut target = FaultIo::new(layout);
    target.fail_once_on_flush = Some(total_flushes - 1);
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut target,
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::Recv(_)));
    assert!(Pool::open(&mut target, layout, None, 16).unwrap().is_none());

    // Retrying on the exact same target succeeds cleanly!
    let res = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut target,
    )
    .expect("retry after step-0 final barrier scrub succeeds");
    assert_eq!(res.local_commit_txg, Txg::new(1));
}

#[test]
fn multi_extent_single_pack_opens_reader_once_per_run() {
    let (
        layout,
        lineage,
        tenant,
        dek,
        mut rng,
        mut streamer,
        mut publisher,
        mut store,
        mut frame,
        mut fs,
        mut step,
    ) = setup_env();

    let root = fs.root();
    let f = fs.create(root, b"many.bin", file_attrs(10)).unwrap();
    // 24 KiB with extent_target_bytes = 4096 produces >= 6 consecutive extents in 1 packfile.
    let payload: Vec<u8> = (0..(24 * 1024))
        .map(|i| ((i * 13 + 3) % 251) as u8)
        .collect();
    fs.write(f, 0, &payload, 11).unwrap();
    let (_staged, pub_cp) = stage_and_publish(
        &mut fs,
        &mut step,
        &mut frame,
        0,
        &mut streamer,
        &mut publisher,
        &mut store,
        &dek,
        &mut rng,
        0,
        1,
        "alpha/a1",
        20,
    );
    assert_eq!(pub_cp.pack_refs.len(), 1);

    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x22; 32]);
    let mut dst_io = MemIo::new(layout.total_blocks());
    let res = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pub_cp.manifest_id,
        &dek,
        &cfg,
        &mut dst_io,
    )
    .expect("multi-extent single-pack restore succeeds");
    assert!(
        res.metrics.extents_read >= 6,
        "expected >= 6 extents, got {}",
        res.metrics.extents_read
    );
    assert_eq!(res.metrics.packs_fetched, 1);
    assert_eq!(res.metrics.pack_readers_opened, 1);
}

#[test]
fn interleaved_multi_pack_extents_restore_in_order_and_count_runs() {
    let layout = test_layout(256);
    let lineage = [0x66; 16];
    let tenant = TenantId::new("interleave-tenant").unwrap();
    let dek = [0x39; PACKFILE_DEK_LEN];
    let mut rng = TestRng(0x55AA_1234);
    let mut store = MockObjectStore::new();

    let mut src_fs = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0x05; 32],
        64,
        1,
        false,
    )
    .unwrap();
    let root = src_fs.root();
    let f = src_fs
        .create(root, b"interleave.bin", file_attrs(5))
        .unwrap();
    let payload: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 19 + 11) % 251) as u8)
        .collect();
    src_fs.write(f, 0, &payload, 6).unwrap();
    src_fs.sync(7).unwrap();
    let (stream_bytes, sum) = send_full_bytes(&mut src_fs, layout, lineage);
    assert!(stream_bytes.len() >= 30);

    // Split stream into 3 contiguous slices stored across 2 packs in A, B, A order.
    let s1 = stream_bytes.len() / 3;
    let s2 = (stream_bytes.len() * 2) / 3;
    let mut w_a = PackfileWriter::new(tenant.clone(), &dek, &mut rng).unwrap();
    let ea0 = w_a
        .append_extent_with_compression(&stream_bytes[..s1], false)
        .unwrap();
    let ea2 = w_a
        .append_extent_with_compression(&stream_bytes[s2..], false)
        .unwrap();
    let sealed_a = w_a.finish().unwrap();
    let key_a = pack_object_key("ilv", &sealed_a.pack_id).unwrap();
    let idx_a = sealed_a.index_pack(key_a.clone()).unwrap();
    let ref_a = store.put_object(&key_a, &sealed_a.bytes).unwrap();

    let mut w_b = PackfileWriter::new(tenant.clone(), &dek, &mut rng).unwrap();
    let eb1 = w_b
        .append_extent_with_compression(&stream_bytes[s1..s2], false)
        .unwrap();
    let sealed_b = w_b.finish().unwrap();
    let key_b = pack_object_key("ilv", &sealed_b.pack_id).unwrap();
    let idx_b = sealed_b.index_pack(key_b.clone()).unwrap();
    let ref_b = store.put_object(&key_b, &sealed_b.bytes).unwrap();

    let mut index = PackIndex::new(tenant.clone());
    index.add_pack(idx_a).unwrap();
    index.add_pack(idx_b).unwrap();
    index
        .add_written_extent(ExtentKey::new("ilv/ext-00000000").unwrap(), &ea0)
        .unwrap();
    index
        .add_written_extent(ExtentKey::new("ilv/ext-00000001").unwrap(), &eb1)
        .unwrap();
    index
        .add_written_extent(ExtentKey::new("ilv/ext-00000002").unwrap(), &ea2)
        .unwrap();
    let (ib, iid) = index.encode_sealed(&dek, &mut rng).unwrap();
    let iref = store
        .put_object(
            &format!("ilv/index-{:032x}", u128::from_be_bytes(*iid.as_bytes())),
            &ib,
        )
        .unwrap();
    let m = CheckpointManifest {
        lineage_id: lineage,
        seq: 0,
        writer_epoch: 1,
        sender_txg: 7,
        root_phys_blake3: sum.header.target_root_phys,
        root_logical_blake3: sum.header.target_root_logical,
        base: None,
        index: iref,
        packs: vec![ref_a, ref_b],
    };
    let (mb, mid) = m.encode_with_id().unwrap();
    store
        .put_object(&manifest_object_key("ilv", &mid).unwrap(), &mb)
        .unwrap();

    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x44; 32]);
    let mut dst_io = MemIo::new(layout.total_blocks());
    let res = restore_checkpoint(&mut store, "ilv", mid, &dek, &cfg, &mut dst_io)
        .expect("interleaved multi-pack restore succeeds");
    assert_eq!(res.metrics.extents_read, 3);
    assert_eq!(res.metrics.packs_fetched, 2);
    assert_eq!(res.metrics.pack_cache_hits, 1);
    assert_eq!(res.metrics.pack_readers_opened, 3);
    assert_eq!(res.root_logical_blake3, sum.header.target_root_logical);
    drop(res);

    let mut reopened = SnapFs::open(dst_io, layout, None, 64, false)
        .unwrap()
        .expect("reopen interleaved volume");
    let r_root = reopened.root();
    let h = reopened
        .lookup_at(r_root, b"interleave.bin")
        .unwrap()
        .handle;
    assert_eq!(read_all_file(&mut reopened, h), payload);
}

#[test]
fn referenced_pack_verify_against_index_pack_mismatch_rejected() {
    let layout = test_layout(128);
    let lineage = [0x42; 16];
    let tenant = TenantId::new("t").unwrap();
    let dek = [0x7A; PACKFILE_DEK_LEN];
    let mut rng = TestRng(789);
    let mut store = MockObjectStore::new();

    let mut w = PackfileWriter::new(tenant.clone(), &dek, &mut rng).unwrap();
    let written = w
        .append_extent_with_compression(b"referenced pack payload", false)
        .unwrap();
    let sealed = w.finish().unwrap();
    let p_key = pack_object_key("refmm", &sealed.pack_id).unwrap();
    let mut bad_idx_pack = sealed.index_pack(p_key.clone()).unwrap();
    bad_idx_pack.stream_len += 1;
    let p_ref = store.put_object(&p_key, &sealed.bytes).unwrap();

    let mut idx = PackIndex::new(tenant.clone());
    idx.add_pack(bad_idx_pack).unwrap();
    idx.add_written_extent(ExtentKey::new("refmm/ext-00000000").unwrap(), &written)
        .unwrap();
    let (ib, iid) = idx.encode_sealed(&dek, &mut rng).unwrap();
    let iref = store
        .put_object(
            &format!("refmm/index-{:032x}", u128::from_be_bytes(*iid.as_bytes())),
            &ib,
        )
        .unwrap();
    let m = CheckpointManifest {
        lineage_id: lineage,
        seq: 0,
        writer_epoch: 1,
        sender_txg: 1,
        root_phys_blake3: [0x11; 16],
        root_logical_blake3: [0x22; 16],
        base: None,
        index: iref,
        packs: vec![p_ref],
    };
    let (mb, mid) = m.encode_with_id().unwrap();
    store
        .put_object(&manifest_object_key("refmm", &mid).unwrap(), &mb)
        .unwrap();

    let cfg = RestoreConfig::new(tenant, lineage, layout, [0x11; 32]);
    let err = restore_checkpoint(
        &mut store,
        "refmm",
        mid,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::Packfile(PackfileError::InvalidChunkLayout)
    ));
}
