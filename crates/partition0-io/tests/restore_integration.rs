//! Integration tests for `CK09-restore` (`partition0_io::restore`).
//!
//! Exercises the public crate API end-to-end with real `SnapFs` volumes,
//! `CheckpointStreamer` (`CK05`), `CheckpointPublisher` (`CK06`), and
//! `MockObjectStore` (`CK02`).

use ckpt_types::{CheckpointManifest, ManifestError, ManifestId, ObjectRef, DIGEST_128_LEN};
use frame_api::UntypedSliceOps;
use hv_abi::{
    snap_ctrl_g2p_slot_offset, SnapAck, SnapCommitAckNotice, SNAP_CTRL_P2G_DATA, SNAP_CTRL_P2G_RING,
};
use p0_frame::mock::{MockArenaView, MockP0Frame};
use p0_frame::P0Frame;
use partition0_io::{
    fetch_and_verify_chain, manifest_object_key, pack_object_key, restore_checkpoint,
    restore_checkpoint_from_ref, AgentId, AgentStreamConfig, BlockIoReader, CheckpointPublisher,
    CheckpointStreamer, EntropySource, ExtentKey, IdentityError, MockObjectStore, ObjectStore,
    ObjectStoreError, P0FrameEventInjector, PackIndex, PackfileError, PackfileWriter,
    PublishMetadata, PublishedCheckpoint, PublisherConfig, RestoreConfig, RestoreError, SendMode,
    StagedCheckpoint, TenantId, PACKFILE_DEK_LEN, PACKFILE_MAX_BYTES,
};
use snapfs_core::{
    encode_stream, validate_block_range, BaseRecvError, BlockId, BlockIo, BlockIoError,
    CheckpointAck, CheckpointStep, CreateAttrs, FsOps, ObjHandle, Pool, PoolLayout, RecvError,
    SendSummary, SnapFs, StreamBase, StreamHeader, StreamRecord, Txg, BLOCK_SIZE,
    DEFAULT_LOG_BLOCKS,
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

    // Ensure root exists cleanly.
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
) -> (ManifestId, ObjectRef, CheckpointManifest) {
    let mut writer = PackfileWriter::new(tenant.clone(), dek, rng).unwrap();
    let written = writer
        .append_extent_with_compression(raw_stream, false)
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

    // Advance sender TXG well past 1 so local_commit_txg (1) != sender_txg.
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
    fs.pool_mut().mark_metadata_dirty();
    fs.sync(16).unwrap();
    fs.pool_mut().mark_metadata_dirty();
    fs.sync(17).unwrap();
    fs.pool_mut().mark_metadata_dirty();
    fs.sync(18).unwrap();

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

    let cfg = RestoreConfig::new(tenant.clone(), lineage, layout, [0x99; 32]);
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
    assert_eq!(
        res.base_record.base_logical_digest,
        pub_cp.root_logical_blake3
    );
    assert_eq!(res.root_logical_blake3, pub_cp.root_logical_blake3);
    assert_eq!(res.metrics.manifests_fetched, 1);
    assert_eq!(res.metrics.steps_applied, 1);
    assert!(res.metrics.extents_read >= 1);
    drop(res);

    // Reopen restored volume with SnapFs and verify byte-exact file contents.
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

    // Also verify restore_checkpoint_from_ref succeeds into another fresh volume.
    let mut dst_io2 = MemIo::new(layout.total_blocks());
    let res2 = restore_checkpoint_from_ref(
        &mut store,
        "alpha/a1",
        &pub_cp.manifest_ref,
        &dek,
        &cfg,
        &mut dst_io2,
    )
    .expect("restore_checkpoint_from_ref succeeds");
    assert_eq!(res2.local_commit_txg, Txg::new(1));
    assert_eq!(res2.root_logical_blake3, pub_cp.root_logical_blake3);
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
    // Bump sender TXG so it diverges from local restore TXG.
    fs.pool_mut().mark_metadata_dirty();
    fs.sync(12).unwrap();

    // Base (seq 0, epoch 1).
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

    // Hop 1: overwrite head + create new file (seq 1, epoch 1).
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

    // Hop 2: unlink ephemeral file + bump writer epoch to 2 (seq 2, epoch 2).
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

    // Hop 3: truncate data.bin + update added.txt (seq 3, epoch 2).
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
fn shared_packfile_across_chain_hits_bounded_cache() {
    let layout = test_layout(128);
    let lineage = [0x55; 16];
    let tenant = TenantId::new("shared-tenant").unwrap();
    let dek = [0x33; PACKFILE_DEK_LEN];
    let mut rng = TestRng(0x1122_3344);
    let mut store = MockObjectStore::new();

    // Build a real full send stream from SnapFs.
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

    let mut s0_bytes = Vec::new();
    let sum0: SendSummary = {
        let root_bp = src_fs.pool().last_uberblock().unwrap().root_bp;
        let mut cache = snapfs_core::BlockCache::new(64).unwrap();
        let mut sink0 = snapfs_core::EncodedStreamSink::new(|chunk: &[u8]| {
            s0_bytes.extend_from_slice(chunk);
            Ok::<(), core::convert::Infallible>(())
        });
        snapfs_core::send_full(
            src_fs.io_mut(),
            &mut cache,
            &layout,
            &root_bp,
            lineage,
            &mut sink0,
        )
        .unwrap()
    };

    // Publish pack0 containing s0_bytes and manifest m0.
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

    // Publish m1 referencing both a fresh delta pack AND the shared p0_ref
    // (verifying cross-manifest pack caching avoids re-fetching p0_ref, and
    // unreferenced packs still have every chunk authenticated).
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
fn negative_corrupt_manifest_index_packfile_and_extent_mac() {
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
    fs.write(f, 0, b"integrity protected data", 11).unwrap();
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
    let cfg = RestoreConfig::new(tenant.clone(), lineage, layout, [0x11; 32]);

    // 1. Corrupt/bit-flipped manifest bytes.
    let mut bad_store = MockObjectStore::new();
    for key in store.keys() {
        let mut bytes = store.get_object(&key).unwrap();
        if key == pub_cp.manifest_ref.key {
            bytes[0] ^= 0xFF;
        }
        bad_store.put_object(&key, &bytes).unwrap();
    }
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

    // 2. Corrupt manifest header (valid BLAKE3 ID pointing at bad magic).
    let garbage = b"NOT-A-VALID-MANIFEST".to_vec();
    let garbage_id = ManifestId::from_bytes(*blake3::hash(&garbage).as_bytes());
    store
        .put_object(
            &manifest_object_key("alpha/a1", &garbage_id).unwrap(),
            &garbage,
        )
        .unwrap();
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

    // 3. Corrupt pack index ciphertext.
    let mut bad_idx_store = MockObjectStore::new();
    for key in store.keys() {
        let mut bytes = store.get_object(&key).unwrap();
        if key == pub_cp.index_ref.key {
            bytes[10] ^= 0x01;
        }
        bad_idx_store.put_object(&key, &bytes).unwrap();
    }
    let err = restore_checkpoint(
        &mut bad_idx_store,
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

    // 4. Corrupt packfile ciphertext.
    let mut bad_pack_store = MockObjectStore::new();
    for key in store.keys() {
        let mut bytes = store.get_object(&key).unwrap();
        if key == pub_cp.pack_refs[0].key {
            let last = bytes.len() - 1;
            bytes[last] ^= 0x5A;
        }
        bad_pack_store.put_object(&key, &bytes).unwrap();
    }
    let err = restore_checkpoint(
        &mut bad_pack_store,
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

    // 5. Truncated packfile.
    let mut trunc_pack_store = MockObjectStore::new();
    for key in store.keys() {
        let mut bytes = store.get_object(&key).unwrap();
        if key == pub_cp.pack_refs[0].key {
            bytes.truncate(bytes.len() - 8);
        }
        trunc_pack_store.put_object(&key, &bytes).unwrap();
    }
    let err = restore_checkpoint(
        &mut trunc_pack_store,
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

    // 6. Mismatched extent MAC inside a validly re-sealed PackIndex + Manifest.
    let mut mac_store = MockObjectStore::new();
    let mut writer = PackfileWriter::new(tenant.clone(), &dek, &mut rng).unwrap();
    let written = writer
        .append_extent_with_compression(b"fake stream payload", false)
        .unwrap();
    let sealed = writer.finish().unwrap();
    let p_key = pack_object_key("mac", &sealed.pack_id).unwrap();
    let idx_pack = sealed.index_pack(p_key.clone()).unwrap();
    let p_ref = mac_store.put_object(&p_key, &sealed.bytes).unwrap();
    let mut bad_entry = written.to_index_entry();
    bad_entry.mac_blake3_256[0] ^= 0xFF;
    let mut bad_idx = PackIndex::new(tenant.clone());
    bad_idx.add_pack(idx_pack).unwrap();
    bad_idx
        .insert_entry(ExtentKey::new("mac/ext-0").unwrap(), bad_entry)
        .unwrap();
    let (bi_bytes, bi_id) = bad_idx.encode_sealed(&dek, &mut rng).unwrap();
    let bi_ref = mac_store
        .put_object(
            &format!("mac/index-{:032x}", u128::from_be_bytes(*bi_id.as_bytes())),
            &bi_bytes,
        )
        .unwrap();
    let mac_manifest = CheckpointManifest {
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
    let (mm_bytes, mm_id) = mac_manifest.encode_with_id().unwrap();
    mac_store
        .put_object(&manifest_object_key("mac", &mm_id).unwrap(), &mm_bytes)
        .unwrap();
    let err = restore_checkpoint(
        &mut mac_store,
        "mac",
        mm_id,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RestoreError::Packfile(PackfileError::ExtentMacMismatch)
    ));

    // 7. Wrong manifest pack list (extra pack ref missing from index).
    let mut plist_manifest = pub_cp.manifest.clone();
    let extra_pack_ref = ObjectRef {
        key: String::from("alpha/a1/pack-extra"),
        len: 10,
        blake3_256: [0xEE; 32],
    };
    plist_manifest.packs.push(extra_pack_ref);
    let (pl_bytes, pl_id) = plist_manifest.encode_with_id().unwrap();
    store
        .put_object(&manifest_object_key("alpha/a1", &pl_id).unwrap(), &pl_bytes)
        .unwrap();
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        pl_id,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::PackListMismatch { .. }));

    // 8. Duplicate pack ref in manifest.
    let mut dup_manifest = pub_cp.manifest.clone();
    dup_manifest.packs.push(pub_cp.pack_refs[0].clone());
    let (dm_bytes, dm_id) = dup_manifest.encode_with_id().unwrap();
    store
        .put_object(&manifest_object_key("alpha/a1", &dm_id).unwrap(), &dm_bytes)
        .unwrap();
    let err = restore_checkpoint(
        &mut store,
        "alpha/a1",
        dm_id,
        &dek,
        &cfg,
        &mut MemIo::new(layout.total_blocks()),
    )
    .unwrap_err();
    assert!(matches!(err, RestoreError::DuplicatePackRef { .. }));
}

#[test]
fn negative_chain_errors_missing_parent_cycle_depth_lineage_seq_and_epoch() {
    let layout = test_layout(128);
    let lineage_a = [0xAA; 16];
    let lineage_b = [0xBB; 16];
    let tenant = TenantId::new("t").unwrap();
    let dek = [0x55; PACKFILE_DEK_LEN];
    let mut rng = TestRng(0xDEAD_0001);
    let mut store = MockObjectStore::new();

    // Build a valid 4-manifest chain: m0 -> m1 -> m2 -> m3.
    let (m0, _, _) = pack_raw_stream_and_publish(
        &mut store, &tenant, &dek, &mut rng, "c", lineage_a, 0, 1, 1, [1; 16], [1; 16], None, b"0",
    );
    let (m1, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "c",
        lineage_a,
        1,
        1,
        2,
        [2; 16],
        [2; 16],
        Some(m0),
        b"1",
    );
    let (m2, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "c",
        lineage_a,
        2,
        2,
        3,
        [3; 16],
        [3; 16],
        Some(m1),
        b"2",
    );
    let (m3, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "c",
        lineage_a,
        3,
        2,
        4,
        [4; 16],
        [4; 16],
        Some(m2),
        b"3",
    );

    // 1. Chain exceeding max_chain_len.
    let err = fetch_and_verify_chain(&mut store, "c", m3, None, lineage_a, 3).unwrap_err();
    assert!(matches!(
        err,
        RestoreError::ChainTooLong { max_chain_len: 3 }
    ));
    let (chain, count) = fetch_and_verify_chain(&mut store, "c", m3, None, lineage_a, 4).unwrap();
    assert_eq!(count, 4);
    assert_eq!(chain.len(), 4);
    assert_eq!(chain[0].manifest_id, m0);
    assert_eq!(chain[3].manifest_id, m3);

    // 2. Missing parent manifest.
    let mut missing_store = MockObjectStore::new();
    for k in store.keys() {
        if k != manifest_object_key("c", &m0).unwrap() {
            missing_store
                .put_object(&k, &store.get_object(&k).unwrap())
                .unwrap();
        }
    }
    let err = fetch_and_verify_chain(&mut missing_store, "c", m3, None, lineage_a, 8).unwrap_err();
    assert!(matches!(
        err,
        RestoreError::ObjectStore(ObjectStoreError::NotFound)
    ));

    // 3. Forged cyclic parent pointer fails closed without looping.
    let mut cyc_store = MockObjectStore::new();
    for k in store.keys() {
        cyc_store
            .put_object(&k, &store.get_object(&k).unwrap())
            .unwrap();
    }
    let cyc_manifest = CheckpointManifest {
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
    cyc_store
        .put_object(
            &manifest_object_key("c", &m0).unwrap(),
            &cyc_manifest.encode().unwrap(),
        )
        .unwrap();
    let err = fetch_and_verify_chain(&mut cyc_store, "c", m3, None, lineage_a, 8).unwrap_err();
    assert!(matches!(
        err,
        RestoreError::ManifestDigestMismatch { .. } | RestoreError::ManifestCycle { .. }
    ));

    // 4. Wrong expected lineage_id.
    let err = fetch_and_verify_chain(&mut store, "c", m3, None, lineage_b, 8).unwrap_err();
    assert!(matches!(err, RestoreError::LineageMismatch { .. }));

    // 5. Cross-lineage parent splice (child on lineage_a, parent on lineage_b).
    let (pb, _, _) = pack_raw_stream_and_publish(
        &mut store, &tenant, &dek, &mut rng, "c", lineage_b, 0, 1, 1, [1; 16], [1; 16], None, b"b",
    );
    let (ca, _, _) = pack_raw_stream_and_publish(
        &mut store,
        &tenant,
        &dek,
        &mut rng,
        "c",
        lineage_a,
        1,
        1,
        2,
        [2; 16],
        [2; 16],
        Some(pb),
        b"a",
    );
    let err = fetch_and_verify_chain(&mut store, "c", ca, None, lineage_a, 8).unwrap_err();
    assert!(matches!(err, RestoreError::LineageMismatch { .. }));

    // 6. Non-monotonic sequence gap (0 -> 2).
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

    // 7. Writer epoch regression (2 -> 1).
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

    let _ = layout;
}

#[test]
fn negative_wrong_tenant_wrong_dek_and_non_empty_target_volume() {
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
    let f = fs.create(root, b"x.txt", file_attrs(10)).unwrap();
    fs.write(f, 0, b"payload", 11).unwrap();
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

    // 1. Wrong TenantId.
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

    // 2. Wrong DEK.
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
    assert!(matches!(err, RestoreError::Packfile(_)));

    // 3. Formatted (non-empty) target volume rejected.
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

    // 4. Dirty byte in primary uberblock ring rejected.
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

    // 5. Dirty byte in mirror uberblock ring rejected.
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

    // 6. Undersized target volume rejected.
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
fn negative_stream_header_mismatch_and_final_logical_digest_mismatch() {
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
        &mut store, &tenant, &dek, &mut rng, "hdr", lineage, 0, 1, 1, [0x11; 16],
        [0x33; 16], // disagrees with header's [0x22; 16]
        None, &hdr_bytes,
    );
    let cfg = RestoreConfig::new(tenant.clone(), lineage, layout, [0x22; 32]);
    let mut dst_io = MemIo::new(layout.total_blocks());
    let err = restore_checkpoint(&mut store, "hdr", hm_id, &dek, &cfg, &mut dst_io).unwrap_err();
    assert!(matches!(
        err,
        RestoreError::StreamHeaderMismatch {
            field: "target_root_logical",
            ..
        }
    ));

    // 2. Both manifest AND stream header claim a forged logical digest [0xFF; 16]
    //    that does not match the actual dataset produced by recv.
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
    );
    let mut forged_cfg = cfg.clone();
    forged_cfg.root_dir_id = None;
    let mut dst_io2 = MemIo::new(layout.total_blocks());
    let err = restore_checkpoint(&mut store, "forged", fm_id, &dek, &forged_cfg, &mut dst_io2)
        .expect_err("digest mismatch must fail without returning a BaseRecord");
    assert!(matches!(
        err,
        RestoreError::Recv(BaseRecvError::Recv(RecvError::TargetDigestMismatch { .. }))
            | RestoreError::FinalLogicalDigestMismatch { .. }
    ));

    // Target volume must remain uncommitted (no valid uberblock written).
    let reopened = Pool::open(&mut dst_io2, layout, None, 16).unwrap();
    assert!(reopened.is_none());
}
