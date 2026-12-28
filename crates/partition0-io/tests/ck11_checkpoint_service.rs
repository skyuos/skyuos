//! End-to-end integration tests for `CK11-checkpoint-service`.
//!
//! Proves (`docs/skyuos-design.md` §6.3, §6.5, §8.1):
//! 1. Full worker tick via `WorkerContext::run_tick_hook` + `CheckpointServiceHook`
//!    sharing `VolumeCrypto<TenantDekTable>`: KMS HPKE release -> `EV_SNAP_DOORBELL`
//!    -> guest commit & FIFO G2P `SnapAck` -> encrypted block reads ->
//!    `CheckpointStreamer` -> `CheckpointPublisher` -> `PinBatcher` ->
//!    attested `Coordinator` -> `SnapRelease` -> `CK09` `restore_checkpoint`
//!    byte-for-byte (both `seq = 0` full and `seq = 1` incremental, zero
//!    spurious `DuplicateOrRevokedHoldId`).
//! 2. Mandatory key binding: Coordinator (`P0CoordV1`) binds the exact same
//!    `BootIdentity` signing key (`instance_key`) as KMS (`P0KmsV1`), under
//!    distinct domain tags; cross-protocol replay and wrong identities fail closed.
//! 3. Evict vs destroy isolation (and `remove_tenant_dek` purges `pending_publish`).
//! 4. `SnapAck::Skipped`, two-hold cap on real `SnapFs`, and `SnapRevoke`.
//! 5. Multi-tenant packfile isolation and `PartialUpload` retry.
//! 6. `halt_and_zeroize` halts volume reads, doorbells, KMS installs, and ticks.
//! 7. Pin-queue saturation (both `max_pending_per_agent = 1` and global
//!    `max_pending_pins = 1`, across BOTH `worker_tick` and `process_ack_with_arena`)
//!    retains `PublishedCheckpoint` in `pending_enqueue` without dropping,
//!    re-uploading, or reusing `seq` (Astra blocker).
//! 8. Missed pin + overwritten base block clears base in both streamer and
//!    `PinBatcher` and recovers automatically via `SendMode::Full` (Fable P1-1).
//! 9. Out-of-order wake notices at G2P ring wrap (`31 -> 0`) drain strictly FIFO
//!    with zero leaked holds and zero `DuplicateOrRevokedHoldId` (Fable P1-2, P2-6).
//! 10. DEK rotation clears bases & pending publishes/enqueues so v2 sends full and
//!     restores under v2 alone (Fable P1-3, P2-3).
//! 11. Guest restart after dropped/ambiguous pin reply preserves ambiguous pin,
//!     retries by manifest ID, and advances the lineage cleanly (Fable P1-4).
//! 12. Full P2G ring release retry, doorbell retry without duplicating P2G slot,
//!     `FencedEpoch` fencing, and epoch-0 / lower / equal rejection (Fable P2-1, P2-2, P2-8).
//! 13. Publish retry backoff, `max_publish_retries` exhaustion, terminal error
//!     classification, and bounded `CheckpointPublisher` pruning (Fable P2-4, P2-5).
//! 14. Shared `BlockHarvester<TenantDekTable>` + real `HarvesterVolumeReader`
//!     bounce-I/O end-to-end (`harvest_sweep_with_checkpoints`) + shared
//!     `halt_and_zeroize` / `remove_tenant_dek` propagation (Fable P2-7 + Scope).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ckpt_types::ManifestId;
use frame_api::{BounceStagingRange, FrameError, P0Frame, UntypedSliceOps};
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, snap_ctrl_p2g_slot_offset, AttestationReq, BounceIoComp,
    BounceIoDesc, HvStatus, PartitionLoadSpec, PartitionOp, SnapAck, SnapCommitAckNotice,
    SnapRelease, SnapReleaseOutcome, SnapRevoke, SnapRevokeReason, EV_SNAP_DOORBELL, EV_VIRTIO_BLK,
    SNAP_CTRL_G2P_RING, SNAP_CTRL_G2P_SLOT_SIZE, SNAP_CTRL_P2G_RING, SNAP_CTRL_P2G_SLOTS,
    SNAP_REVOKE_LEN, VIRTIO_BLK_DATA, VIRTIO_BLK_RING,
};
use partition0_io::{
    build_coord_attest_request, execute_signed_acquire_writer, prepare_acquire_writer,
    prepare_coord_attestation_req, restore_checkpoint, verify_coordinator_session_binding, AgentId,
    AttestationProtocolTag, BlkBackend, BlockHarvester, BlockIoReader, BootIdentity,
    CheckpointService, CheckpointServiceConfig, CheckpointServiceError, CheckpointServiceHook,
    Coordinator, CoordinatorFault, CoordinatorGrantSigner, CoordinatorSession, DeviceSplitRing,
    EncryptedVolumeReader, EntropySource, EvidencePolicy, HarvesterConfig, IdentityError,
    KmsClient, KmsClientError, KmsError, LaunchDigest, LineageId, MockCoordAttestationVerifier,
    MockCoordinator, MockKms, MockObjectStore, ObjectStore, ObjectStoreError, PackfileError,
    PackfileReader, PublisherError, RestoreConfig, ServiceAgentConfig, TenantDekTable, TenantId,
    TestEvidenceSigner, TestEvidenceVerifier, UpstreamBlkConfig, UpstreamBlkDriver,
    VerificationError, VolumeBlockReader, VolumeCrypto, VolumeCryptoError, VolumeExtent,
    VolumeTable, WorkerContext, COORD_POP_TRANSCRIPT_DOMAIN, DEFAULT_HARVESTER_READ_MAX_POLLS,
    PACKFILE_DEK_LEN, VIRTIO_BLK_F_CONFIG_WCE, VIRTIO_BLK_F_FLUSH,
};
use snapfs_core::{
    validate_block_range, BlockId, BlockIo, BlockIoError, CheckpointAck, CheckpointStep,
    CreateAttrs, FsError, FsOps, ObjHandle, PoolLayout, SnapFs, Txg, BLOCK_SIZE,
    DEFAULT_LOG_BLOCKS,
};

const G2P_HEAD_OFF: usize = SNAP_CTRL_G2P_RING.offset;
const P2G_HEAD_OFF: usize = SNAP_CTRL_P2G_RING.offset;
const P2G_TAIL_OFF: usize = SNAP_CTRL_P2G_RING.offset + 4;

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

    fn encrypt_snapshot_with(
        &self,
        crypto: &mut VolumeCrypto<TenantDekTable>,
        vol_id: u64,
    ) -> Self {
        let mut enc = self.clone();
        for (lba, blk) in enc.blocks.iter_mut().enumerate() {
            crypto
                .encrypt_blocks(vol_id, lba as u64, blk)
                .expect("encrypt backing block");
        }
        enc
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

impl VolumeBlockReader for MemIo {
    fn num_blocks(&self) -> u64 {
        self.blocks.len() as u64
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        BlockIo::read_blocks(self, start, buf)
    }
}

/// Fault-injecting wrapper around `MockP0Frame` for testing doorbell retry
/// without duplicating `SnapRelease` ring slots.
struct FaultingFrame {
    inner: MockP0Frame,
    fail_next_inject: usize,
    event_order: Vec<(u16, u32)>,
}

impl FaultingFrame {
    fn new(inner: MockP0Frame) -> Self {
        Self {
            inner,
            fail_next_inject: 0,
            event_order: Vec::new(),
        }
    }
}

impl P0Frame for FaultingFrame {
    type ArenaView = MockArenaView;
    type StagingView = MockArenaView;

    fn worker_id(&self) -> u16 {
        self.inner.worker_id()
    }
    fn agent_count(&self) -> u16 {
        self.inner.agent_count()
    }
    fn agent_ids(&self) -> &[u16] {
        self.inner.agent_ids()
    }
    fn agent_arena(&self, partition_id: u16) -> Option<&Self::ArenaView> {
        self.inner.agent_arena(partition_id)
    }
    fn bounce_staging_range(&self) -> BounceStagingRange {
        self.inner.bounce_staging_range()
    }
    fn bounce_staging_view(&self) -> &Self::StagingView {
        self.inner.bounce_staging_view()
    }
    fn take_pending_events(&mut self) -> u32 {
        self.inner.take_pending_events()
    }
    fn set_poll_active(&mut self, active: bool) {
        self.inner.set_poll_active(active);
    }
    fn inject_agent_event(
        &mut self,
        target_partition: u16,
        event_mask: u32,
    ) -> Result<(), FrameError> {
        if self.fail_next_inject > 0 {
            self.fail_next_inject -= 1;
            return Err(FrameError::InvalidState);
        }
        self.event_order.push((target_partition, event_mask));
        self.inner.inject_agent_event(target_partition, event_mask)
    }
    fn submit_bounce_io(&mut self, descs: &[BounceIoDesc]) -> Result<u16, FrameError> {
        self.inner.submit_bounce_io(descs)
    }
    fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError> {
        self.inner.poll_bounce_io(out)
    }
    fn poll_snap_commit_acks(
        &mut self,
        out: &mut [SnapCommitAckNotice],
    ) -> Result<u16, FrameError> {
        self.inner.poll_snap_commit_acks(out)
    }
    fn request_attestation(
        &mut self,
        req: &AttestationReq,
        resp_buf: &mut [u8],
    ) -> Result<usize, FrameError> {
        self.inner.request_attestation(req, resp_buf)
    }
    fn partition_control(
        &mut self,
        target_partition: u16,
        op: PartitionOp,
        arg: Option<&PartitionLoadSpec>,
    ) -> Result<u64, FrameError> {
        self.inner.partition_control(target_partition, op, arg)
    }
    fn arm_timer(&mut self, deadline_ns: u64) {
        self.inner.arm_timer(deadline_ns);
    }
    fn poll_or_halt(&mut self) {
        self.inner.poll_or_halt();
    }
    fn monotonic_ns(&self) -> u64 {
        self.inner.monotonic_ns()
    }
}

/// Object store wrapper recording the exact `P2G.head` observed at `put_object`
/// time to verify `SnapRelease` is published strictly before upload.
struct OrderingStore {
    inner: MockObjectStore,
    arena: MockArenaView,
    p2g_head_at_first_put: Option<u32>,
}

impl ObjectStore for OrderingStore {
    fn put_object(
        &mut self,
        key: &str,
        bytes: &[u8],
    ) -> Result<ckpt_types::ObjectRef, ObjectStoreError> {
        if self.p2g_head_at_first_put.is_none() {
            self.p2g_head_at_first_put = Some(self.arena.load_u32_acquire(P2G_HEAD_OFF).unwrap());
        }
        self.inner.put_object(key, bytes)
    }
    fn get_object(&mut self, key: &str) -> Result<Vec<u8>, ObjectStoreError> {
        self.inner.get_object(key)
    }
    fn head_object(&mut self, key: &str) -> Result<ckpt_types::ObjectRef, ObjectStoreError> {
        self.inner.head_object(key)
    }
    fn delete_object(&mut self, key: &str) -> Result<(), ObjectStoreError> {
        self.inner.delete_object(key)
    }
}

fn test_layout(data_blocks: u64) -> PoolLayout {
    PoolLayout::new(
        32 + DEFAULT_LOG_BLOCKS + data_blocks + 32,
        DEFAULT_LOG_BLOCKS,
    )
    .expect("valid layout")
}

fn format_fs(layout: PoolLayout, log_key: [u8; 32]) -> SnapFs<MemIo> {
    SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        log_key,
        64,
        1_000,
        false,
    )
    .expect("format SnapFs")
}

fn new_step(lineage: LineageId, durable_txg: Txg) -> CheckpointStep {
    CheckpointStep::new(lineage, None, durable_txg, false)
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

fn read_file(fs: &mut SnapFs<MemIo>, name: &[u8]) -> Option<Vec<u8>> {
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

/// Writes `ack` into slot `slot_idx` and advances `G2P.head` to `slot_idx + 1`
/// (matching real guest FIFO ring behavior).
fn push_g2p_ack(arena: &MockArenaView, slot_idx: u32, ack: &SnapAck) -> u32 {
    let off = snap_ctrl_g2p_slot_offset(slot_idx);
    arena.write_bytes(off, &ack.encode().unwrap()).unwrap();
    arena
        .store_u32_release(G2P_HEAD_OFF, slot_idx.wrapping_add(1))
        .unwrap();
    off as u32
}

fn push_g2p_revoke(arena: &MockArenaView, slot_idx: u32, revoke: &SnapRevoke) {
    let off = snap_ctrl_g2p_slot_offset(slot_idx);
    let mut padded = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
    padded[..SNAP_REVOKE_LEN].copy_from_slice(&revoke.encode());
    arena.write_bytes(off, &padded).unwrap();
    arena
        .store_u32_release(G2P_HEAD_OFF, slot_idx.wrapping_add(1))
        .unwrap();
}

fn drain_p2g_releases(arena: &MockArenaView, tail: &mut u32) -> Vec<SnapRelease> {
    let head = arena.load_u32_acquire(P2G_HEAD_OFF).unwrap();
    let mut out = Vec::new();
    while *tail != head {
        let off = snap_ctrl_p2g_slot_offset(*tail);
        let mut raw = [0u8; 32];
        arena.read_bytes(off, &mut raw).unwrap();
        out.push(SnapRelease::decode(&raw).expect("valid SnapRelease"));
        *tail = tail.wrapping_add(1);
    }
    arena.store_u32_release(P2G_TAIL_OFF, *tail).unwrap();
    out
}

struct AttestEnv {
    evidence_signer: TestEvidenceSigner,
    launch_digest: LaunchDigest,
    grant_signer: CoordinatorGrantSigner,
    kms: MockKms,
    coord_verifier: MockCoordAttestationVerifier,
}

impl AttestEnv {
    fn new(rng: &mut TestRng) -> Self {
        let evidence_signer = TestEvidenceSigner::generate(rng).expect("evidence signer");
        let launch_digest = [0x42u8; 48];
        let grant_signer = CoordinatorGrantSigner::generate(rng).expect("grant signer");
        let kms = MockKms::new(
            TestEvidenceVerifier::new(
                *evidence_signer.public_key(),
                EvidencePolicy {
                    expected_domain_tag: AttestationProtocolTag::P0KmsV1,
                    expected_launch_digest: launch_digest,
                    min_tcb_version: 2,
                },
            )
            .unwrap(),
            *grant_signer.public_key(),
        )
        .expect("mock kms");
        let coord_verifier = MockCoordAttestationVerifier::new(
            TestEvidenceVerifier::new(
                *evidence_signer.public_key(),
                EvidencePolicy {
                    expected_domain_tag: AttestationProtocolTag::P0CoordV1,
                    expected_launch_digest: launch_digest,
                    min_tcb_version: 2,
                },
            )
            .unwrap(),
        )
        .expect("mock coord verifier");
        Self {
            evidence_signer,
            launch_digest,
            grant_signer,
            kms,
            coord_verifier,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn release_deks_into(
        &mut self,
        identity: &BootIdentity,
        service: &mut CheckpointService,
        crypto: &mut VolumeCrypto<TenantDekTable>,
        tenants: &[&str],
        rotate: bool,
        rng: &mut TestRng,
        exporter: [u8; 32],
        now_ns: u64,
    ) {
        let issued = self
            .kms
            .issue_nonce(rng, now_ns, 60_000_000_000)
            .expect("kms nonce");
        let mut kms_session = KmsClient::new(identity).start_session(issued.nonce, exporter);
        let report_data = kms_session.report_data().expect("kms report_data");
        let evidence = self
            .evidence_signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                self.launch_digest,
                2,
                false,
                false,
                report_data,
            )
            .expect("kms evidence");
        let tenant_vec: Vec<String> = tenants.iter().map(|s| (*s).to_string()).collect();
        let grant = self
            .grant_signer
            .sign_grant(
                [0x19u8; 16],
                tenant_vec.clone(),
                vec![],
                *identity.hpke_recipient().public_key(),
                *identity.signing_key().public_key(),
                now_ns,
                now_ns + 60_000_000_000,
            )
            .expect("grant");
        let rel_req = kms_session
            .build_release_request(evidence, tenant_vec, Some(grant))
            .expect("release req");
        let envelopes = self
            .kms
            .release_deks_hpke(&rel_req, &exporter, now_ns, rng)
            .expect("release deks hpke");
        service
            .install_kms_deks(crypto, &mut kms_session, &envelopes, rotate)
            .expect("install kms deks");
    }

    fn open_coord_session(
        &mut self,
        identity: &BootIdentity,
        rng: &mut TestRng,
        exporter: [u8; 32],
        now_ns: u64,
    ) -> CoordinatorSession {
        let issued = self
            .coord_verifier
            .issue_nonce(rng, now_ns, 60_000_000_000)
            .expect("coord nonce");
        let att_req =
            prepare_coord_attestation_req(identity, issued.nonce, exporter).expect("coord att req");
        let report_data = identity
            .report_data(
                AttestationProtocolTag::P0CoordV1,
                &att_req.nonce,
                &att_req.tls_exporter,
            )
            .expect("coord report_data");
        let evidence = self
            .evidence_signer
            .sign_evidence(
                AttestationProtocolTag::P0CoordV1,
                self.launch_digest,
                2,
                false,
                false,
                report_data,
            )
            .expect("coord evidence");
        let req =
            build_coord_attest_request(identity, issued.nonce, &exporter, evidence).expect("req");
        self.coord_verifier
            .verify_and_open_session(&req, &exporter, now_ns)
            .expect("open coord session")
    }
}

fn acquire_epoch_for(
    coordinator: &mut MockCoordinator,
    identity: &BootIdentity,
    session: &CoordinatorSession,
    lineage_id: LineageId,
    rng: &mut TestRng,
) -> u64 {
    let mut nonce = [0u8; 32];
    rng.fill_bytes(&mut nonce).unwrap();
    let prepared =
        prepare_acquire_writer(coordinator, identity.signing_key(), lineage_id, None, nonce)
            .unwrap();
    execute_signed_acquire_writer(
        coordinator,
        &prepared.signed_request,
        session.instance_key(),
        &nonce,
        prepared.head_seq(),
        prepared.origin(),
    )
    .unwrap()
    .writer_epoch()
}

#[allow(clippy::too_many_arguments)]
fn restore_and_read(
    store: &mut MockObjectStore,
    manifest_prefix: &str,
    manifest_id: ManifestId,
    tenant_id: &str,
    dek: &[u8; PACKFILE_DEK_LEN],
    lineage_id: LineageId,
    layout: PoolLayout,
    filename: &[u8],
) -> Vec<u8> {
    let mut target = MemIo::new(layout.total_blocks());
    let cfg = RestoreConfig::new(
        TenantId::new(tenant_id).unwrap(),
        lineage_id,
        layout,
        [0x77u8; 32],
    );
    let res = restore_checkpoint(store, manifest_prefix, manifest_id, dek, &cfg, &mut target)
        .expect("restore checkpoint");
    assert_eq!(res.target_manifest_id, manifest_id);
    let mut fs = SnapFs::open(target, layout, None, 64, false)
        .expect("open restored SnapFs")
        .expect("restored volume exists");
    read_file(&mut fs, filename).expect("restored file exists")
}

#[test]
fn end_to_end_worker_tick_kms_to_restore_byte_for_byte() {
    let mut rng = TestRng(0xC110_0001);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek_a = [0xA1u8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek_a).unwrap();

    let cfg = CheckpointServiceConfig::with_tick_interval_ms(25).unwrap();
    let mut service = CheckpointService::from_identity(cfg, &identity).unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0x55u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x66u8; 32], 2_000);
    verify_coordinator_session_binding(&identity, &coord_session).unwrap();

    let lineage = [0x11u8; 16];
    let epoch = acquire_epoch_for(
        &mut coordinator,
        &identity,
        &coord_session,
        lineage,
        &mut rng,
    );
    let layout = test_layout(256);
    let agent_id = AgentId(1);
    let manifest_prefix = "tenants/a/manifests";
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                agent_id,
                TenantId::new("tenant-a").unwrap(),
                lineage,
                101,
                layout,
                "tenants/a/agent-1",
                manifest_prefix,
                epoch,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x33u8; 32]);
    let payload_v1 = b"CK11 end-to-end encrypted checkpoint v1 payload!".repeat(64);
    write_file(&mut fs, b"hello.bin", &payload_v1, 10_000);
    let mut step = new_step(lineage, fs.pool().curr_txg());
    let mut p2g_tail = 0u32;
    let arena = frame.clone_agent_arena(1).unwrap();

    let mut backing_opt: Option<MemIo> = None;
    {
        let mut hook = CheckpointServiceHook {
            service: &mut service,
            frame: &mut frame,
            crypto: &mut crypto,
            open_backing: |_| Ok(backing_opt.clone().expect("backing")),
            store: &mut store,
            coordinator: &mut coordinator,
            coord_session: &coord_session,
            rng: &mut rng,
            last_result: None,
        };
        ctx.run_tick_hook(&mut hook, 1_000);
        let rep = hook.last_result.take().unwrap().unwrap();
        assert!(rep.doorbell_tick_fired);
        assert_eq!(rep.doorbells_sent, vec![agent_id]);
    }
    assert_eq!(ctx.checkpoint_ticks(), 1);
    assert_eq!(frame.injected_events, vec![(1, EV_SNAP_DOORBELL)]);

    // Guest commits TXG, writes slot 0 + advances G2P.head, and sends wake notice.
    let CheckpointAck::Committed { ack: ack1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20_000, true)
        .unwrap()
    else {
        panic!("expected ack1");
    };
    let enc_v1 = fs.io().encrypt_snapshot_with(&mut crypto, 101);
    assert_ne!(enc_v1.blocks[0], fs.io().blocks[0]);
    backing_opt = Some(enc_v1);
    let off1 = push_g2p_ack(&arena, 0, &ack1);
    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: off1,
    });

    // Release-ordering check: P2G.head must already be advanced before put_object!
    let mut ord_store = OrderingStore {
        inner: store,
        arena: arena.clone(),
        p2g_head_at_first_put: None,
    };
    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(backing_opt.clone().unwrap()),
            &mut ord_store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_005,
        )
        .unwrap();
    store = ord_store.inner;
    assert_eq!(ord_store.p2g_head_at_first_put, Some(1));
    assert!(!rep1.doorbell_tick_fired);
    assert!(rep1.agent_errors.is_empty(), "{:?}", rep1.agent_errors);
    assert_eq!(rep1.published.len(), 1);
    let m0 = rep1.published[0].manifest_id;
    assert_eq!(rep1.confirmed_pins[0].identity.manifest_id, m0);

    let rel1 = drain_p2g_releases(&arena, &mut p2g_tail);
    assert_eq!(rel1.len(), 1);
    assert_eq!(rel1[0].outcome, SnapReleaseOutcome::Staged);
    step.apply_snap_release(rel1[0], fs.pool_mut()).unwrap();
    assert_eq!(
        restore_and_read(
            &mut store,
            manifest_prefix,
            m0,
            "tenant-a",
            &dek_a,
            lineage,
            layout,
            b"hello.bin",
        ),
        payload_v1
    );

    // Second incremental checkpoint at t=1030ms.
    let payload_v2 = b"CK11 incremental checkpoint v2 update!".repeat(40);
    write_file(&mut fs, b"hello.bin", &payload_v2, 30_000);
    let CheckpointAck::Committed { ack: ack2, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 40_000, true)
        .unwrap()
    else {
        panic!("expected ack2");
    };
    let enc_v2 = fs.io().encrypt_snapshot_with(&mut crypto, 101);
    let off2 = push_g2p_ack(&arena, 1, &ack2);
    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: off2,
    });
    let rep2 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc_v2.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_030,
        )
        .unwrap();
    assert!(rep2.doorbell_tick_fired);
    assert!(rep2.agent_errors.is_empty(), "{:?}", rep2.agent_errors);
    let m1 = rep2.published[0].manifest_id;
    assert_eq!(rep2.published[0].manifest.base, Some(m0));
    assert_eq!(rep2.published[0].manifest.seq, 1);
    assert_eq!(service.streamer().metrics().incremental_sends, 1);
    let rel2 = drain_p2g_releases(&arena, &mut p2g_tail);
    step.apply_snap_release(rel2[0], fs.pool_mut()).unwrap();
    assert_eq!(
        restore_and_read(
            &mut store,
            manifest_prefix,
            m1,
            "tenant-a",
            &dek_a,
            lineage,
            layout,
            b"hello.bin",
        ),
        payload_v2
    );
}

#[test]
fn mandatory_key_binding_and_cross_protocol_replay_rejected() {
    let mut rng = TestRng(0xC110_0002);
    let identity_a = BootIdentity::generate(&mut rng).unwrap();
    let identity_b = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    env.kms
        .seed_dek("tenant-a", "dek-v1", [0x11u8; PACKFILE_DEK_LEN])
        .unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(20).unwrap(),
        &identity_a,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());

    assert_ne!(
        AttestationProtocolTag::P0KmsV1.domain_tag(),
        AttestationProtocolTag::P0CoordV1.domain_tag()
    );
    assert_ne!(
        COORD_POP_TRANSCRIPT_DOMAIN,
        b"skyuos/p0-kms-pop/v1".as_slice()
    );

    let kms_exporter = [0x21u8; 32];
    let coord_exporter = [0x22u8; 32];
    let kms_nonce = env.kms.issue_nonce(&mut rng, 100, 10_000).unwrap();
    let mut kms_session = KmsClient::new(&identity_a).start_session(kms_nonce.nonce, kms_exporter);
    let kms_evidence = env
        .evidence_signer
        .sign_evidence(
            AttestationProtocolTag::P0KmsV1,
            env.launch_digest,
            2,
            false,
            false,
            kms_session.report_data().unwrap(),
        )
        .unwrap();

    let coord_nonce = env
        .coord_verifier
        .issue_nonce(&mut rng, 100, 10_000)
        .unwrap();
    let coord_att_req =
        prepare_coord_attestation_req(&identity_a, coord_nonce.nonce, coord_exporter).unwrap();
    let coord_evidence = env
        .evidence_signer
        .sign_evidence(
            AttestationProtocolTag::P0CoordV1,
            env.launch_digest,
            2,
            false,
            false,
            identity_a
                .report_data(
                    AttestationProtocolTag::P0CoordV1,
                    &coord_att_req.nonce,
                    &coord_att_req.tls_exporter,
                )
                .unwrap(),
        )
        .unwrap();

    let replayed_coord = build_coord_attest_request(
        &identity_a,
        coord_nonce.nonce,
        &coord_exporter,
        kms_evidence.clone(),
    )
    .unwrap();
    assert_eq!(
        env.coord_verifier
            .verify_and_open_session(&replayed_coord, &coord_exporter, 100),
        Err(partition0_io::CoordAttestError::EvidenceRejected(
            VerificationError::DomainTagMismatch {
                expected: AttestationProtocolTag::P0CoordV1,
                actual: AttestationProtocolTag::P0KmsV1,
            }
        ))
    );

    let grant = env
        .grant_signer
        .sign_grant(
            [0x31u8; 16],
            vec!["tenant-a".to_string()],
            vec![],
            *identity_a.hpke_recipient().public_key(),
            *identity_a.signing_key().public_key(),
            100,
            10_000,
        )
        .unwrap();
    let fake_kms_req = partition0_io::ReleaseDeksRequest {
        evidence: coord_evidence.clone(),
        hpke_pubkey: *identity_a.hpke_recipient().public_key(),
        signing_pubkey: *identity_a.signing_key().public_key(),
        nonce: kms_nonce.nonce,
        requested_tenant_ids: vec!["tenant-a".to_string()],
        pop_signature: [0u8; 64],
        placement_grant: Some(grant.clone()),
    };
    assert_eq!(
        env.kms
            .release_deks_hpke(&fake_kms_req, &kms_exporter, 100, &mut rng),
        Err(KmsError::EvidenceRejected(
            VerificationError::DomainTagMismatch {
                expected: AttestationProtocolTag::P0KmsV1,
                actual: AttestationProtocolTag::P0CoordV1,
            }
        ))
    );

    let rel_req = kms_session
        .build_release_request(kms_evidence, vec!["tenant-a".to_string()], Some(grant))
        .unwrap();
    let envelopes = env
        .kms
        .release_deks_hpke(&rel_req, &kms_exporter, 100, &mut rng)
        .unwrap();
    let coord_req = build_coord_attest_request(
        &identity_a,
        coord_nonce.nonce,
        &coord_exporter,
        coord_evidence,
    )
    .unwrap();
    let coord_session_a = env
        .coord_verifier
        .verify_and_open_session(&coord_req, &coord_exporter, 100)
        .unwrap();

    assert_eq!(
        kms_session.signing_pubkey(),
        coord_session_a.instance_key().as_bytes()
    );
    service
        .verify_key_binding(&kms_session, &coord_session_a)
        .unwrap();
    assert_eq!(
        service.install_kms_deks(&mut crypto, &mut kms_session, &envelopes, false),
        Ok(1)
    );

    let coord_session_b = env.open_coord_session(&identity_b, &mut rng, [0x77u8; 32], 200);
    assert_eq!(
        service.verify_key_binding(&kms_session, &coord_session_b),
        Err(CheckpointServiceError::InstanceKeyMismatch)
    );
    let mut kms_session_b = KmsClient::new(&identity_b).start_session([0x99u8; 32], [0x88u8; 32]);
    assert_eq!(
        service.install_kms_deks(&mut crypto, &mut kms_session_b, &envelopes, false),
        Err(CheckpointServiceError::InstanceKeyMismatch)
    );

    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    assert_eq!(
        service.worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(MemIo::new(32)),
            &mut store,
            &mut coordinator,
            &coord_session_b,
            &mut rng,
            1_000,
        ),
        Err(CheckpointServiceError::InstanceKeyMismatch)
    );
}

#[test]
fn evict_vs_destroy_dek_isolation_and_other_tenants_unaffected() {
    let mut rng = TestRng(0xC110_0003);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek_a = [0xAAu8; PACKFILE_DEK_LEN];
    let dek_b = [0xBBu8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-a-v1", dek_a).unwrap();
    env.kms.seed_dek("tenant-b", "dek-b-v1", dek_b).unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(20).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a", "tenant-b"],
        false,
        &mut rng,
        [0x12u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x13u8; 32], 1_000);
    let lin_a = [0x0Au8; 16];
    let lin_b = [0x0Bu8; 16];
    let ep_a = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin_a, &mut rng);
    let ep_b = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin_b, &mut rng);
    let layout = test_layout(256);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin_a,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep_a,
            )
            .unwrap(),
        )
        .unwrap();
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(2),
                TenantId::new("tenant-b").unwrap(),
                lin_b,
                2,
                layout,
                "tenants/b/agent-2",
                "tenants/b/manifests",
                ep_b,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs_a = format_fs(layout, [0x31u8; 32]);
    let mut fs_b = format_fs(layout, [0x32u8; 32]);
    let data_a = b"tenant A data".repeat(20);
    let data_b = b"tenant B data".repeat(20);
    write_file(&mut fs_a, b"a.txt", &data_a, 1_000);
    write_file(&mut fs_b, b"b.txt", &data_b, 1_000);
    let mut step_a = new_step(lin_a, fs_a.pool().curr_txg());
    let mut step_b = new_step(lin_b, fs_b.pool().curr_txg());
    let arena_a = frame.clone_agent_arena(1).unwrap();
    let arena_b = frame.clone_agent_arena(2).unwrap();
    let mut tail_a = 0u32;
    let mut tail_b = 0u32;

    assert!(service.evict_tenant_dek(&mut crypto, "tenant-a"));
    let CheckpointAck::Committed { ack: ack_a1, .. } = fs_a
        .checkpoint_for_send_with_step(&mut step_a, 2_000, true)
        .unwrap()
    else {
        panic!("expected ack_a1");
    };
    let CheckpointAck::Committed { ack: ack_b1, .. } = fs_b
        .checkpoint_for_send_with_step(&mut step_b, 2_000, true)
        .unwrap()
    else {
        panic!("expected ack_b1");
    };
    let enc_b = fs_b.io().encrypt_snapshot_with(&mut crypto, 2);
    push_g2p_ack(&arena_a, 0, &ack_a1);
    push_g2p_ack(&arena_b, 0, &ack_b1);

    let rep = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |id| match id.0 {
                2 => Ok(enc_b.clone()),
                _ => panic!("must not open evicted tenant volume"),
            },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            2_000,
        )
        .unwrap();
    assert_eq!(rep.doorbells_sent, vec![AgentId(2)]);
    assert_eq!(rep.agent_errors.len(), 1);
    assert!(matches!(
        rep.agent_errors[0].1,
        CheckpointServiceError::Kms(KmsClientError::UnknownTenant)
    ));
    let rel_a1 = drain_p2g_releases(&arena_a, &mut tail_a);
    assert_eq!(rel_a1[0].outcome, SnapReleaseOutcome::Error);
    step_a
        .apply_snap_release(rel_a1[0], fs_a.pool_mut())
        .unwrap();
    assert_eq!(rep.published.len(), 1);
    assert_eq!(rep.published[0].agent_id, AgentId(2));
    let rel_b1 = drain_p2g_releases(&arena_b, &mut tail_b);
    step_b
        .apply_snap_release(rel_b1[0], fs_b.pool_mut())
        .unwrap();
    assert_eq!(
        restore_and_read(
            &mut store,
            "tenants/b/manifests",
            rep.published[0].manifest_id,
            "tenant-b",
            &dek_b,
            lin_b,
            layout,
            b"b.txt",
        ),
        data_b
    );

    // Re-release evicted key -> succeeds.
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0x14u8; 32],
        3_000,
    );
    let enc_a = fs_a.io().encrypt_snapshot_with(&mut crypto, 1);
    let CheckpointAck::Committed { ack: ack_a2, .. } = fs_a
        .checkpoint_for_send_with_step(&mut step_a, 4_000, true)
        .unwrap()
    else {
        panic!("expected ack_a2");
    };
    push_g2p_ack(&arena_a, 1, &ack_a2);
    // Inject PartialUpload so tenant A has a live pending_publish, then destroy DEK (P2-3).
    store.fail_next_put(ObjectStoreError::PartialUpload);
    let _ = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc_a.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            2_030,
        )
        .unwrap();
    assert!(service.has_pending_publish(AgentId(1)));
    assert!(service.remove_tenant_dek(&mut crypto, "tenant-a"));
    // P2-3: pending_publish MUST be purged immediately on destroy and never uploaded!
    assert!(!service.has_pending_publish(AgentId(1)));
    let rep_after_destroy = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("destroyed tenant must not read") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            2_060,
        )
        .unwrap();
    assert!(rep_after_destroy.published.is_empty());
    assert_eq!(coordinator.get_lineage(lin_a).unwrap().head, None);

    // Reinstalling destroyed key fails with DekRollbackRejected.
    let issued = env
        .kms
        .issue_nonce(&mut rng, 5_000, 60_000_000_000)
        .unwrap();
    let mut sess = KmsClient::new(&identity).start_session(issued.nonce, [0x15u8; 32]);
    let evidence = env
        .evidence_signer
        .sign_evidence(
            AttestationProtocolTag::P0KmsV1,
            env.launch_digest,
            2,
            false,
            false,
            sess.report_data().unwrap(),
        )
        .unwrap();
    let grant = env
        .grant_signer
        .sign_grant(
            [0x16u8; 16],
            vec!["tenant-a".to_string()],
            vec![],
            *identity.hpke_recipient().public_key(),
            *identity.signing_key().public_key(),
            5_000,
            65_000_000_000,
        )
        .unwrap();
    let req = sess
        .build_release_request(evidence, vec!["tenant-a".to_string()], Some(grant))
        .unwrap();
    let envs = env
        .kms
        .release_deks_hpke(&req, &[0x15u8; 32], 5_000, &mut rng)
        .unwrap();
    assert_eq!(
        service.install_kms_deks(&mut crypto, &mut sess, &envs, false),
        Err(CheckpointServiceError::Kms(
            KmsClientError::DekRollbackRejected
        ))
    );
    let mut buf = [0u8; BLOCK_SIZE];
    assert_eq!(
        crypto.decrypt_blocks(1, 0, &mut buf),
        Err(VolumeCryptoError::KeyUnavailable { volume_id: 1 })
    );
    assert!(crypto.decrypt_blocks(2, 0, &mut buf).is_ok());
    let _ = data_a;
}

#[test]
fn revoke_skipped_ack_and_two_hold_cap_handled_cleanly() {
    let mut rng = TestRng(0xC110_0004);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    env.kms
        .seed_dek("tenant-a", "dek-v1", [0x5Au8; PACKFILE_DEK_LEN])
        .unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0x41u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x42u8; 32], 1_000);
    let lineage = [0x44u8; 16];
    let epoch = acquire_epoch_for(
        &mut coordinator,
        &identity,
        &coord_session,
        lineage,
        &mut rng,
    );
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lineage,
                7,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                epoch,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x33u8; 32]);
    let mut step = new_step(lineage, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    write_file(&mut fs, b"f1", b"one", 10);
    let CheckpointAck::Committed { ack: a1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 10, true)
        .unwrap()
    else {
        panic!("expected a1");
    };
    write_file(&mut fs, b"f2", b"two", 20);
    let CheckpointAck::Committed { ack: a2, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!("expected a2");
    };
    let CheckpointAck::Skipped {
        ack: skipped_ack, ..
    } = fs
        .checkpoint_for_send_with_step(&mut step, 30, true)
        .unwrap()
    else {
        panic!("expected Skipped");
    };

    push_g2p_ack(&arena, 0, &skipped_ack);
    let rep_skip = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("skipped ack must not read") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    assert!(rep_skip.agent_errors.is_empty());
    assert_eq!(rep_skip.skipped_acks, vec![AgentId(1)]);

    push_g2p_revoke(
        &arena,
        1,
        &SnapRevoke {
            reason: SnapRevokeReason::ReserveExceeded,
            hold_id: a1.hold_id,
        },
    );
    let rep_rev = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("revoke must not read") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_005,
        )
        .unwrap();
    assert!(rep_rev.agent_errors.is_empty());
    assert_eq!(rep_rev.revokes_handled, vec![(AgentId(1), a1.hold_id)]);
    let rels = drain_p2g_releases(&arena, &mut tail);
    assert_eq!(rels[0].outcome, SnapReleaseOutcome::Cancelled);
    step.apply_snap_release(rels[0], fs.pool_mut()).unwrap();

    push_g2p_ack(&arena, 2, &a1);
    let rep_stale = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("revoked ack must not read") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_010,
        )
        .unwrap();
    assert_eq!(rep_stale.agent_errors.len(), 1);
    assert!(rep_stale.published.is_empty());

    let CheckpointAck::Committed { ack: a3, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 40, true)
        .unwrap()
    else {
        panic!("expected a3");
    };
    assert_ne!(a3.hold_id, a2.hold_id);
}

#[test]
fn multi_tenant_packfile_isolation_and_partial_upload_retry() {
    let mut rng = TestRng(0xC110_0005);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek_a = [0x1Au8; PACKFILE_DEK_LEN];
    let dek_b = [0x2Bu8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-a-v1", dek_a).unwrap();
    env.kms.seed_dek("tenant-b", "dek-b-v1", dek_b).unwrap();

    let mut cfg = CheckpointServiceConfig::with_tick_interval_ms(20).unwrap();
    cfg.publish_initial_backoff_ms = 20;
    let mut service = CheckpointService::from_identity(cfg, &identity).unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a", "tenant-b"],
        false,
        &mut rng,
        [0x81u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x82u8; 32], 1_000);
    let lin_a = [0x51u8; 16];
    let lin_b = [0x52u8; 16];
    let ep_a = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin_a, &mut rng);
    let ep_b = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin_b, &mut rng);
    let layout = test_layout(256);
    let tenant_a = TenantId::new("tenant-a").unwrap();
    let tenant_b = TenantId::new("tenant-b").unwrap();
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                tenant_a.clone(),
                lin_a,
                10,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep_a,
            )
            .unwrap(),
        )
        .unwrap();
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(2),
                tenant_b.clone(),
                lin_b,
                20,
                layout,
                "tenants/b/agent-2",
                "tenants/b/manifests",
                ep_b,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs_a = format_fs(layout, [0x61u8; 32]);
    let mut fs_b = format_fs(layout, [0x62u8; 32]);
    let data_a = b"secret A".repeat(512);
    let data_b = b"secret B".repeat(512);
    write_file(&mut fs_a, b"doc", &data_a, 100);
    write_file(&mut fs_b, b"doc", &data_b, 100);
    let mut step_a = new_step(lin_a, fs_a.pool().curr_txg());
    let mut step_b = new_step(lin_b, fs_b.pool().curr_txg());
    let CheckpointAck::Committed { ack: ack_a, .. } = fs_a
        .checkpoint_for_send_with_step(&mut step_a, 200, true)
        .unwrap()
    else {
        panic!("expected ack_a");
    };
    let CheckpointAck::Committed { ack: ack_b, .. } = fs_b
        .checkpoint_for_send_with_step(&mut step_b, 200, true)
        .unwrap()
    else {
        panic!("expected ack_b");
    };
    let enc_a = fs_a.io().encrypt_snapshot_with(&mut crypto, 10);
    let enc_b = fs_b.io().encrypt_snapshot_with(&mut crypto, 20);
    store.fail_next_put(ObjectStoreError::PartialUpload);

    push_g2p_ack(&frame.clone_agent_arena(1).unwrap(), 0, &ack_a);
    push_g2p_ack(&frame.clone_agent_arena(2).unwrap(), 0, &ack_b);

    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |id| {
                if id.0 == 1 {
                    Ok(enc_a.clone())
                } else {
                    Ok(enc_b.clone())
                }
            },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    assert!(service.has_pending_publish(AgentId(1)));
    assert!(!service.has_pending_publish(AgentId(2)));
    assert_eq!(coordinator.get_lineage(lin_a).unwrap().head, None);
    assert!(coordinator.get_lineage(lin_b).unwrap().head.is_some());
    assert_eq!(rep1.published.len(), 1);

    // Before backoff elapses (1010 < 1020), no retry fires.
    let rep_early = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("must not re-read volume") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_010,
        )
        .unwrap();
    assert!(service.has_pending_publish(AgentId(1)));
    assert!(rep_early.published.is_empty());

    // After backoff elapses (1025 >= 1020), exact staged ciphertext retries cleanly.
    let rep2 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("must not re-read volume") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_025,
        )
        .unwrap();
    assert!(!service.has_pending_publish(AgentId(1)));
    assert_eq!(rep2.published.len(), 1);
    assert_eq!(
        coordinator.get_lineage(lin_a).unwrap().head,
        Some(rep2.published[0].manifest_id)
    );

    let mut seen_tenants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for key in store.keys() {
        if !key.contains("/pack-") {
            continue;
        }
        let bytes = store.get_object(&key).unwrap();
        if key.starts_with("tenants/a/") {
            PackfileReader::open_unverified(&bytes, &tenant_a, &dek_a)
                .unwrap()
                .read_all_extents()
                .unwrap();
            assert!(matches!(
                PackfileReader::open_unverified(&bytes, &tenant_b, &dek_b),
                Err(PackfileError::TenantMismatch | PackfileError::AuthFailed)
            ));
            seen_tenants
                .entry(key)
                .or_default()
                .insert("tenant-a".to_string());
        } else {
            PackfileReader::open_unverified(&bytes, &tenant_b, &dek_b)
                .unwrap()
                .read_all_extents()
                .unwrap();
            assert!(matches!(
                PackfileReader::open_unverified(&bytes, &tenant_a, &dek_a),
                Err(PackfileError::TenantMismatch | PackfileError::AuthFailed)
            ));
            seen_tenants
                .entry(key)
                .or_default()
                .insert("tenant-b".to_string());
        }
    }
    assert!(seen_tenants.values().all(|t| t.len() == 1));
    assert_eq!(
        restore_and_read(
            &mut store,
            "tenants/a/manifests",
            rep2.published[0].manifest_id,
            "tenant-a",
            &dek_a,
            lin_a,
            layout,
            b"doc",
        ),
        data_a
    );
    assert_eq!(
        restore_and_read(
            &mut store,
            "tenants/b/manifests",
            rep1.published[0].manifest_id,
            "tenant-b",
            &dek_b,
            lin_b,
            layout,
            b"doc",
        ),
        data_b
    );
}

#[test]
fn halt_and_zeroize_halts_volume_reads_and_service_ticks() {
    let mut rng = TestRng(0xC110_0006);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    env.kms
        .seed_dek("tenant-a", "dek-v1", [0x99u8; PACKFILE_DEK_LEN])
        .unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0x51u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x52u8; 32], 1_000);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                [0x61u8; 16],
                42,
                test_layout(64),
                "tenants/a/agent-1",
                "tenants/a/manifests",
                1,
            )
            .unwrap(),
        )
        .unwrap();

    let mut backing = MemIo::new(4);
    backing.blocks[0].fill(0xEE);
    service.halt_and_zeroize(&mut crypto);
    assert!(crypto.is_halted());

    let mut out = [0xFFu8; BLOCK_SIZE];
    {
        let mut reader = EncryptedVolumeReader::new(BlockIoReader(&mut backing), &crypto, 42);
        assert_eq!(
            reader.read_blocks(BlockId::new(0), &mut out),
            Err(BlockIoError::IoError)
        );
        assert_eq!(reader.last_error(), Some(VolumeCryptoError::CryptoHalted));
    }
    assert!(out.iter().all(|&b| b == 0));

    assert_eq!(
        service.inject_doorbells(&mut ctx, &mut frame, &crypto),
        Err(CheckpointServiceError::Crypto(
            VolumeCryptoError::CryptoHalted
        ))
    );
    assert_eq!(
        service.worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(MemIo::new(4)),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            2_000,
        ),
        Err(CheckpointServiceError::Crypto(
            VolumeCryptoError::CryptoHalted
        ))
    );
    let mut kms_session = KmsClient::new(&identity).start_session([0x11u8; 32], [0x22u8; 32]);
    assert_eq!(
        service.install_kms_deks(&mut crypto, &mut kms_session, &[], false),
        Err(CheckpointServiceError::TableHalted)
    );
}

/// Astra blocker regression: both `max_pending_per_agent = 1` AND global
/// `max_pending_pins = 1` across BOTH `worker_tick` AND `process_ack_with_arena`
/// must retain `PublishedCheckpoint` in `pending_enqueue` without dropping,
/// re-uploading, or reusing `seq`.
#[test]
fn pin_queue_saturation_retains_published_checkpoint_worker_and_direct_arena() {
    let mut rng = TestRng(0xC110_0007);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek_a = [0x3Au8; PACKFILE_DEK_LEN];
    let dek_b = [0x3Bu8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-a-v1", dek_a).unwrap();
    env.kms.seed_dek("tenant-b", "dek-b-v1", dek_b).unwrap();

    // Case A: global max_pending_pins = 1 + worker_tick saturation across agents 1 & 2.
    let mut cfg = CheckpointServiceConfig::with_tick_interval_ms(25).unwrap();
    cfg.pin_batcher.max_pending_pins = 1;
    cfg.pin_batcher.max_pending_per_agent = 1;
    cfg.pin_batcher.max_batch_entries = 1;
    let mut service = CheckpointService::from_identity(cfg, &identity).unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a", "tenant-b"],
        false,
        &mut rng,
        [0x71u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x72u8; 32], 1_000);
    let lin_a = [0xA1u8; 16];
    let lin_b = [0xB1u8; 16];
    let ep_a = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin_a, &mut rng);
    let ep_b = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin_b, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin_a,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep_a,
            )
            .unwrap(),
        )
        .unwrap();
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(2),
                TenantId::new("tenant-b").unwrap(),
                lin_b,
                2,
                layout,
                "tenants/b/agent-2",
                "tenants/b/manifests",
                ep_b,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs_a = format_fs(layout, [0x11u8; 32]);
    let mut fs_b = format_fs(layout, [0x22u8; 32]);
    write_file(&mut fs_a, b"f", b"data-a-0", 10);
    write_file(&mut fs_b, b"f", b"data-b-0", 10);
    let mut step_a = new_step(lin_a, fs_a.pool().curr_txg());
    let mut step_b = new_step(lin_b, fs_b.pool().curr_txg());
    let CheckpointAck::Committed { ack: a0, .. } = fs_a
        .checkpoint_for_send_with_step(&mut step_a, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let CheckpointAck::Committed { ack: b0, .. } = fs_b
        .checkpoint_for_send_with_step(&mut step_b, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc_a0 = fs_a.io().encrypt_snapshot_with(&mut crypto, 1);
    let enc_b0 = fs_b.io().encrypt_snapshot_with(&mut crypto, 2);

    let arena_a = frame.clone_agent_arena(1).unwrap();
    let arena_b = frame.clone_agent_arena(2).unwrap();
    push_g2p_ack(&arena_a, 0, &a0);
    push_g2p_ack(&arena_b, 0, &b0);

    // Worker tick at t=1000: agent 1 enqueues into the single global slot,
    // agent 2 hits QueueFull and MUST retain pending_enqueue. Agent 1 pins at t=1000,
    // freeing the global slot!
    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |id| {
                if id.0 == 1 {
                    Ok(enc_a0.clone())
                } else {
                    Ok(enc_b0.clone())
                }
            },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    assert!(service.has_pending_enqueue(AgentId(2)));
    assert_eq!(service.metrics().enqueue_retries_deferred, 1);
    assert_eq!(rep1.confirmed_pins.len(), 1);
    assert_eq!(rep1.confirmed_pins[0].identity.agent_id, AgentId(1));
    let uploads_before = service.publisher().metrics().manifests_uploaded;

    // Next tick retries enqueue WITHOUT re-uploading and pins agent 2 cleanly!
    let rep2 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("must not re-read volume") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_025,
        )
        .unwrap();
    assert!(!service.has_pending_enqueue(AgentId(2)));
    assert_eq!(
        service.publisher().metrics().manifests_uploaded,
        uploads_before
    );
    assert_eq!(rep2.confirmed_pins.len(), 1);
    assert_eq!(rep2.confirmed_pins[0].identity.agent_id, AgentId(2));

    // Case B: per-agent max_pending_per_agent = 1 via direct process_ack_with_arena.
    let mut tail_a = 0u32;
    for r in drain_p2g_releases(&arena_a, &mut tail_a) {
        step_a.apply_snap_release(r, fs_a.pool_mut()).unwrap();
    }
    write_file(&mut fs_a, b"f", b"data-a-1", 40);
    let CheckpointAck::Committed { ack: a1, .. } = fs_a
        .checkpoint_for_send_with_step(&mut step_a, 40, true)
        .unwrap()
    else {
        panic!();
    };
    let enc_a1 = fs_a.io().encrypt_snapshot_with(&mut crypto, 1);
    let notice1 = SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: push_g2p_ack(&arena_a, 1, &a1),
    };
    let v_a1 = service
        .streamer_mut()
        .consume_snap_ack_notice(AgentId(1), &notice1, &arena_a)
        .unwrap();
    let mut inj = partition0_io::P0FrameEventInjector(&mut frame);
    let p_a1 = service
        .process_ack_with_arena(
            AgentId(1),
            &v_a1,
            &arena_a,
            &crypto,
            enc_a1,
            &mut store,
            &mut rng,
            &mut inj,
            1_030,
        )
        .unwrap()
        .unwrap();
    assert_eq!(p_a1.manifest.seq, 1);
    for r in drain_p2g_releases(&arena_a, &mut tail_a) {
        step_a.apply_snap_release(r, fs_a.pool_mut()).unwrap();
    }

    // Second direct-arena checkpoint while a1 still occupies the 1-slot queue:
    // if a0's unheld base block was overwritten, a2 fails incremental and
    // clears only the streamer base (preserving a1!), so a3 sends FULL and
    // hits QueueFull / AgentQueueFull directly on process_ack_with_arena.
    write_file(&mut fs_a, b"f", b"data-a-2", 60);
    let CheckpointAck::Committed { ack: a2, .. } = fs_a
        .checkpoint_for_send_with_step(&mut step_a, 60, true)
        .unwrap()
    else {
        panic!();
    };
    let enc_a2 = fs_a.io().encrypt_snapshot_with(&mut crypto, 1);
    let notice2 = SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: push_g2p_ack(&arena_a, 2, &a2),
    };
    let v_a2 = service
        .streamer_mut()
        .consume_snap_ack_notice(AgentId(1), &notice2, &arena_a)
        .unwrap();
    let mut inj = partition0_io::P0FrameEventInjector(&mut frame);
    let err2 = service
        .process_ack_with_arena(
            AgentId(1),
            &v_a2,
            &arena_a,
            &crypto,
            enc_a2,
            &mut store,
            &mut rng,
            &mut inj,
            1_035,
        )
        .unwrap_err();
    if matches!(err2, CheckpointServiceError::Streamer(_)) {
        // Confirm a1 was NOT cancelled by clear_stale_incremental_base!
        assert_eq!(service.pin_batcher().pending_for_agent(AgentId(1)), 1);
        for r in drain_p2g_releases(&arena_a, &mut tail_a) {
            step_a.apply_snap_release(r, fs_a.pool_mut()).unwrap();
        }
        let CheckpointAck::Committed { ack: a3, .. } = fs_a
            .checkpoint_for_send_with_step(&mut step_a, 70, true)
            .unwrap()
        else {
            panic!();
        };
        let enc_a3 = fs_a.io().encrypt_snapshot_with(&mut crypto, 1);
        let notice3 = SnapCommitAckNotice {
            partition_id: 1,
            reserved: 0,
            ack_dma_off: push_g2p_ack(&arena_a, 3, &a3),
        };
        let v_a3 = service
            .streamer_mut()
            .consume_snap_ack_notice(AgentId(1), &notice3, &arena_a)
            .unwrap();
        let mut inj = partition0_io::P0FrameEventInjector(&mut frame);
        let err3 = service
            .process_ack_with_arena(
                AgentId(1),
                &v_a3,
                &arena_a,
                &crypto,
                enc_a3,
                &mut store,
                &mut rng,
                &mut inj,
                1_040,
            )
            .unwrap_err();
        assert!(
            matches!(err3, CheckpointServiceError::PinBatcher(_)),
            "got: {err3:?}"
        );
    } else {
        assert!(
            matches!(err2, CheckpointServiceError::PinBatcher(_)),
            "got: {err2:?}"
        );
    }
    assert!(service.has_pending_enqueue(AgentId(1)));

    // Tick pins a1 first (t=1050).
    let _ = service
        .tick_pins(&mut ctx, &mut coordinator, &coord_session, 1_050)
        .unwrap();

    // Reversible DEK eviction must PAUSE (not drop!) pending_enqueue; re-install resumes it.
    assert!(service.evict_tenant_dek(&mut crypto, "tenant-a"));
    let rep_paused = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("must not re-read volume") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_060,
        )
        .unwrap();
    assert!(rep_paused.confirmed_pins.is_empty());
    assert!(service.has_pending_enqueue(AgentId(1)));
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0x73u8; 32],
        2_000,
    );

    // Next tick retries enqueue of a3 (seq=2) and pins it!
    let rep_a2 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("must not re-read volume") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_075,
        )
        .unwrap();
    assert!(!service.has_pending_enqueue(AgentId(1)));
    assert_eq!(rep_a2.confirmed_pins.len(), 1);
    assert_eq!(rep_a2.confirmed_pins[0].identity.seq, 2);
    assert_eq!(
        restore_and_read(
            &mut store,
            "tenants/a/manifests",
            rep_a2.confirmed_pins[0].identity.manifest_id,
            "tenant-a",
            &dek_a,
            lin_a,
            layout,
            b"f",
        ),
        b"data-a-2"
    );
}

/// Fable P1-1: missed pin + overwritten/corrupted base block clears base in BOTH
/// streamer and PinBatcher so next checkpoint falls back to full send automatically.
#[test]
fn missed_pin_overwritten_base_falls_back_to_full_and_recovers() {
    let mut rng = TestRng(0xC110_0008);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0x4Du8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0x81u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x82u8; 32], 1_000);
    let lin = [0x88u8; 16];
    let ep = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x44u8; 32]);
    write_file(&mut fs, b"file", b"v1-base", 10);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 0, &a0);
    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    let m0 = rep0.published[0].manifest_id;
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // Overwrite data & corrupt the OLD base root block inside enc1 to simulate
    // an evicted/reused unheld base block during incremental send!
    write_file(&mut fs, b"file", b"v2-recovered", 40);
    let CheckpointAck::Committed { ack: a1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 50, true)
        .unwrap()
    else {
        panic!();
    };
    let base_bp_offset = service
        .streamer()
        .base_root_bp(AgentId(1))
        .unwrap()
        .unwrap()
        .offset_blocks
        .get() as usize;
    let mut corrupted_enc = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    corrupted_enc.blocks[base_bp_offset][0] ^= 0xFF;

    let fallbacks_before = service.streamer().metrics().fallbacks_to_full;
    push_g2p_ack(&arena, 1, &a1);
    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(corrupted_enc.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_025,
        )
        .unwrap();
    // Target-only incremental send (§6.3) reads zero blocks of the old base tree,
    // so corrupting/overwriting the unheld base root block still streams
    // incrementally from m0 with zero fallbacks and zero lost checkpoints.
    assert!(rep1.agent_errors.is_empty(), "{:?}", rep1.agent_errors);
    assert_eq!(rep1.published.len(), 1);
    assert_eq!(rep1.published[0].manifest.base, Some(m0));
    assert_eq!(rep1.published[0].manifest.seq, 1);
    assert_eq!(service.metrics().base_fallbacks_cleared, 0);
    assert_eq!(
        service.streamer().metrics().fallbacks_to_full,
        fallbacks_before
    );
    assert_eq!(rep1.confirmed_pins[0].expected_head, Some(m0));
    for r in drain_p2g_releases(&arena, &mut tail) {
        assert_eq!(r.outcome, SnapReleaseOutcome::Staged);
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }
    assert_eq!(
        restore_and_read(
            &mut store,
            "tenants/a/manifests",
            rep1.published[0].manifest_id,
            "tenant-a",
            &dek,
            lin,
            layout,
            b"file",
        ),
        b"v2-recovered"
    );

    // Target-root corruption MUST still fail closed with SendFailed + SnapReleaseOutcome::Error.
    write_file(&mut fs, b"file", b"v3-corrupt-target", 50);
    let CheckpointAck::Committed { ack: a2, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 60, true)
        .unwrap()
    else {
        panic!();
    };
    let target_bp_offset = snapfs_core::BlkPtr::decode(&a2.root_blkptr)
        .unwrap()
        .offset_blocks
        .get() as usize;
    let mut bad_target_enc = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    bad_target_enc.blocks[target_bp_offset][0] ^= 0xFF;
    push_g2p_ack(&arena, 2, &a2);
    let rep2 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(bad_target_enc.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert_eq!(rep2.agent_errors.len(), 1);
    assert!(matches!(
        rep2.agent_errors[0].1,
        CheckpointServiceError::Streamer(partition0_io::StreamerError::SendFailed)
    ));
    assert!(rep2.published.is_empty());
    for r in drain_p2g_releases(&arena, &mut tail) {
        assert_eq!(r.outcome, SnapReleaseOutcome::Error);
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }
}

/// Fable P1-2 + P2-6: out-of-order wake notices at G2P ring wrap (31 -> 0) must
/// drain strictly in FIFO order with zero leaked holds and zero DuplicateOrRevokedHoldId.
#[test]
fn out_of_order_notices_at_ring_wrap_drain_fifo_without_leaking_holds() {
    let mut rng = TestRng(0xC110_0009);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0x5Eu8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0x91u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x92u8; 32], 1_000);
    let lin = [0x99u8; 16];
    let ep = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x55u8; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    // Advance G2P ring cleanly to slot 31 using skipped acks (exercises wrap!).
    for idx in 0..31u32 {
        let skipped = SnapAck::skipped(lin);
        push_g2p_ack(&arena, idx, &skipped);
    }
    let _ = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("skipped must not read") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();

    // Commit two real checkpoints at slot 31 (older) and slot 0 (newer, wrapped!).
    write_file(&mut fs, b"wrap", b"older-31", 10);
    let CheckpointAck::Committed { ack: ack_31, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    write_file(&mut fs, b"wrap", b"newer-0", 30);
    let CheckpointAck::Committed { ack: ack_0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 40, true)
        .unwrap()
    else {
        panic!();
    };
    let enc = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    let off_31 = push_g2p_ack(&arena, 31, &ack_31);
    let off_0 = push_g2p_ack(&arena, 32, &ack_0); // wraps to slot 0!
    assert_eq!(off_0, snap_ctrl_g2p_slot_offset(0) as u32);

    // Push hypervisor notices in REVERSE order: [slot 0, slot 31]!
    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: off_0,
    });
    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: off_31,
    });

    let rep = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_025,
        )
        .unwrap();
    // Both holds MUST be released in FIFO order with ZERO DuplicateOrRevokedHoldId!
    let rels = drain_p2g_releases(&arena, &mut tail);
    assert_eq!(rels.len(), 2);
    assert_eq!(rels[0].hold_id, ack_31.hold_id);
    assert_eq!(rels[1].hold_id, ack_0.hold_id);
    for r in rels {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }
    assert!(rep.agent_errors.is_empty(), "{:?}", rep.agent_errors);
    assert_eq!(rep.published.len(), 2);
}

/// Fable P1-3: DEK rotation clears base & pending_publish so v2 sends full and
/// restores cleanly under v2 alone.
#[test]
fn dek_rotation_clears_base_and_pending_so_v2_is_full_and_restorable() {
    let mut rng = TestRng(0xC110_000A);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek_v1 = [0x11u8; PACKFILE_DEK_LEN];
    let dek_v2 = [0x22u8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek_v1).unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0xA1u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0xA2u8; 32], 1_000);
    let lin = [0xAAu8; 16];
    let ep = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x66u8; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    write_file(&mut fs, b"k", b"under-v1", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc_v1 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 0, &a0);
    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc_v1.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    let m0 = rep0.published[0].manifest_id;
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // Queue a pending_publish under v1, then rotate to v2.
    write_file(&mut fs, b"k", b"stale-v1", 30);
    let CheckpointAck::Committed { ack: a_stale, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 35, true)
        .unwrap()
    else {
        panic!();
    };
    let enc_stale = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    store.fail_next_put(ObjectStoreError::PartialUpload);
    push_g2p_ack(&arena, 1, &a_stale);
    let _ = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc_stale.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_025,
        )
        .unwrap();
    assert!(service.has_pending_publish(AgentId(1)));
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // Evict v1, perform an unrelated tenant-B-only non-rotating release, and
    // verify A retains pending_publish and base_record before AND after reloading v1!
    assert!(service.evict_tenant_dek(&mut crypto, "tenant-a"));
    env.kms
        .seed_dek("tenant-b", "dek-b-v1", [0xB1u8; PACKFILE_DEK_LEN])
        .unwrap();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-b"],
        false,
        &mut rng,
        [0xA5u8; 32],
        1_250,
    );
    assert!(service.has_pending_publish(AgentId(1)));
    assert!(service
        .streamer()
        .base_record(AgentId(1))
        .unwrap()
        .is_some());

    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0xA4u8; 32],
        1_500,
    );
    assert!(service.has_pending_publish(AgentId(1)));
    assert!(service
        .streamer()
        .base_record(AgentId(1))
        .unwrap()
        .is_some());

    // Evict v1 AGAIN, then seed & ROTATE to v2 (rotate = true): MUST detect
    // rotation against evicted_records, clearing pending_publish and base_record!
    assert!(service.evict_tenant_dek(&mut crypto, "tenant-a"));
    env.kms.seed_dek("tenant-a", "dek-v2", dek_v2).unwrap();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        true,
        &mut rng,
        [0xA3u8; 32],
        2_000,
    );
    assert!(!service.has_pending_publish(AgentId(1)));
    assert!(service
        .streamer()
        .base_record(AgentId(1))
        .unwrap()
        .is_none());

    // Next checkpoint under v2 MUST be FULL (base = None, seq = 1, expected_head = Some(m0))
    // and restorable under v2 ALONE!
    write_file(&mut fs, b"k", b"under-v2", 50);
    let CheckpointAck::Committed { ack: a_v2, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 60, true)
        .unwrap()
    else {
        panic!();
    };
    let enc_v2 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 2, &a_v2);
    let rep_v2 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc_v2.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert!(rep_v2.agent_errors.is_empty(), "{:?}", rep_v2.agent_errors);
    assert_eq!(rep_v2.published[0].manifest.base, None);
    assert_eq!(rep_v2.published[0].manifest.seq, 1);
    assert_eq!(rep_v2.confirmed_pins[0].expected_head, Some(m0));
    assert_eq!(
        restore_and_read(
            &mut store,
            "tenants/a/manifests",
            rep_v2.published[0].manifest_id,
            "tenant-a",
            &dek_v2,
            lin,
            layout,
            b"k",
        ),
        b"under-v2"
    );
}

/// Fable P1-4: guest restart after dropped/ambiguous pin reply preserves the
/// ambiguous pin, retries by manifest ID, and allows subsequent checkpoints to pin.
#[test]
fn guest_restart_after_ambiguous_pin_retries_and_continues_lineage() {
    let mut rng = TestRng(0xC110_000B);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0x6Bu8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let mut cfg = CheckpointServiceConfig::with_tick_interval_ms(25).unwrap();
    cfg.pin_batcher.initial_retry_backoff_ms = 20;
    let mut service = CheckpointService::from_identity(cfg, &identity).unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0xB1u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0xB2u8; 32], 1_000);
    let lin = [0xBBu8; 16];
    let ep = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x77u8; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail;

    write_file(&mut fs, b"r", b"before-restart", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    coordinator.inject_fault(CoordinatorFault::DropReplyAfterCommit { lineage_id: lin });
    push_g2p_ack(&arena, 0, &a0);

    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    let m0 = rep0.published[0].manifest_id;
    assert_eq!(coordinator.get_lineage(lin).unwrap().head, Some(m0));
    assert_eq!(rep0.retried_pins.len(), 1);
    assert!(service.pin_batcher().has_ambiguous_pending(AgentId(1)));

    // Guest restarts right while the pin outcome is ambiguous!
    let _ = service.handle_guest_restart(AgentId(1), true).unwrap();
    assert!(service.pin_batcher().has_ambiguous_pending(AgentId(1)));
    // Reset test ring cursors matching fresh guest boot.
    arena.store_u32_release(G2P_HEAD_OFF, 0).unwrap();
    arena.store_u32_release(P2G_HEAD_OFF, 0).unwrap();
    arena.store_u32_release(P2G_TAIL_OFF, 0).unwrap();
    tail = 0;
    let mut step2 = new_step(lin, fs.pool().curr_txg());

    // Ambiguous pin retries idempotently and advances confirmed_heads to (m0, 0).
    let rep_retry = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("must not read") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_025,
        )
        .unwrap();
    assert_eq!(rep_retry.confirmed_pins.len(), 1);
    assert!(rep_retry.confirmed_pins[0].idempotent_retry);
    assert_eq!(service.pin_batcher().lineage_head(lin), Some((m0, 0)));

    // Post-restart checkpoint (seq=1) pins cleanly without HeadMismatch!
    write_file(&mut fs, b"r", b"after-restart", 40);
    let CheckpointAck::Committed { ack: a1, .. } = fs
        .checkpoint_for_send_with_step(&mut step2, 50, true)
        .unwrap()
    else {
        panic!();
    };
    let enc1 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 0, &a1);
    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc1.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert!(rep1.agent_errors.is_empty(), "{:?}", rep1.agent_errors);
    assert_eq!(rep1.published[0].manifest.seq, 1);
    assert_eq!(rep1.confirmed_pins[0].expected_head, Some(m0));
    let _ = drain_p2g_releases(&arena, &mut tail);
    assert_eq!(
        restore_and_read(
            &mut store,
            "tenants/a/manifests",
            rep1.published[0].manifest_id,
            "tenant-a",
            &dek,
            lin,
            layout,
            b"r",
        ),
        b"after-restart"
    );
}

/// Fable P2-1, P2-2, P2-8: full P2G ring release retry, doorbell retry without
/// duplicating P2G slots, FencedEpoch fencing, and epoch-0 / lower / equal rejection.
#[test]
fn full_p2g_ring_release_retry_doorbell_retry_and_fencing() {
    let mut rng = TestRng(0xC110_000C);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0x7Cu8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = FaultingFrame::new(MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap());
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0xC1u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0xC2u8; 32], 1_000);
    let lin = [0xCCu8; 16];
    let ep1 = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep1,
            )
            .unwrap(),
        )
        .unwrap();

    let arena = frame.inner.clone_agent_arena(1).unwrap();

    // 1. P2-1: Simulate full P2G ring (128 slots occupied), push SnapRevoke -> queued.
    arena
        .store_u32_release(P2G_HEAD_OFF, SNAP_CTRL_P2G_SLOTS as u32)
        .unwrap();
    arena.store_u32_release(P2G_TAIL_OFF, 0).unwrap();
    service.handle_guest_restart(AgentId(1), false).unwrap();
    // Manually mirror p2g_head = 128 in streamer by writing directly? Simpler:
    // keep tail=0, push 128 releases? Even simpler: fill with 128 revokes via ring wrap!
    arena.store_u32_release(P2G_HEAD_OFF, 0).unwrap();
    // Feed 128 revokes in 4 batches of 32 (G2P ring capacity) to fill the 128-slot P2G ring.
    let mut tail = 0u32;
    for batch in 0..4u32 {
        let base = batch * 32;
        for i in base..base + 32 {
            push_g2p_revoke(
                &arena,
                i,
                &SnapRevoke {
                    reason: SnapRevokeReason::ReserveExceeded,
                    hold_id: (i + 1) as u64,
                },
            );
        }
        let _ = service
            .worker_tick(
                &mut ctx,
                &mut frame,
                &mut crypto,
                |_| -> Result<MemIo, BlockIoError> { panic!() },
                &mut store,
                &mut coordinator,
                &coord_session,
                &mut rng,
                1_000 + (batch as u64) * 5,
            )
            .unwrap();
    }
    assert_eq!(arena.load_u32_acquire(P2G_HEAD_OFF).unwrap(), 128);
    push_g2p_revoke(
        &arena,
        128,
        &SnapRevoke {
            reason: SnapRevokeReason::ReserveExceeded,
            hold_id: 999,
        },
    );
    let _ = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!() },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_010,
        )
        .unwrap();
    assert_eq!(
        service
            .streamer()
            .pending_release_count(AgentId(1))
            .unwrap(),
        1
    );
    // Guest drains P2G ring -> next tick MUST flush hold 999 automatically!
    let first_batch = drain_p2g_releases(&arena, &mut tail);
    assert_eq!(first_batch.len(), 128);
    let _ = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!() },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_015,
        )
        .unwrap();
    assert_eq!(
        service
            .streamer()
            .pending_release_count(AgentId(1))
            .unwrap(),
        0
    );
    let flushed = drain_p2g_releases(&arena, &mut tail);
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0].hold_id, 999);
    assert_eq!(flushed[0].outcome, SnapReleaseOutcome::Cancelled);

    // 2. P2-8: Doorbell retry fails once -> holds publish -> next tick retries ONLY doorbell.
    let mut fs = format_fs(layout, [0x88u8; 32]);
    write_file(&mut fs, b"d", b"doorbell-retry", 10);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let CheckpointAck::Committed { ack: ack_d, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc_d = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 129, &ack_d);
    frame.fail_next_inject = 1;
    let p2g_before = arena.load_u32_acquire(P2G_HEAD_OFF).unwrap();
    let _ = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc_d.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_020,
        )
        .unwrap();
    assert!(service.has_pending_publish(AgentId(1)));
    assert_eq!(
        arena.load_u32_acquire(P2G_HEAD_OFF).unwrap(),
        p2g_before + 1
    );

    // Next tick retries doorbell without adding another P2G slot, then publishes!
    let rep_d2 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!() },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_060,
        )
        .unwrap();
    assert!(!service.has_pending_publish(AgentId(1)));
    assert_eq!(
        arena.load_u32_acquire(P2G_HEAD_OFF).unwrap(),
        p2g_before + 1
    );
    assert_eq!(rep_d2.published.len(), 1);
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // 3. P2-2: FencedEpoch fences agent; epoch 0 / lower / equal rejected; higher clears!
    assert_eq!(
        service.set_writer_epoch(AgentId(1), 0),
        Err(CheckpointServiceError::NoWriterEpoch(AgentId(1)))
    );
    assert_eq!(
        service.set_writer_epoch(AgentId(1), ep1),
        Err(CheckpointServiceError::StaleWriterEpoch {
            agent_id: AgentId(1),
            current: ep1,
            requested: ep1,
        })
    );
    // Advance coordinator epoch externally to ep2 so our ep1 pin hits FencedEpoch.
    let mut nonce2 = [0u8; 32];
    rng.fill_bytes(&mut nonce2).unwrap();
    let prep2 = partition0_io::prepare_acquire_writer(
        &mut coordinator,
        identity.signing_key(),
        lin,
        Some(&rep_d2.published[0].manifest),
        nonce2,
    )
    .unwrap();
    let ep2 = execute_signed_acquire_writer(
        &mut coordinator,
        &prep2.signed_request,
        coord_session.instance_key(),
        &nonce2,
        prep2.head_seq(),
        prep2.origin(),
    )
    .unwrap()
    .writer_epoch();
    assert!(ep2 > ep1);
    write_file(&mut fs, b"d", b"fenced-write", 40);
    let CheckpointAck::Committed { ack: ack_f, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 50, true)
        .unwrap()
    else {
        panic!();
    };
    let enc_f = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 130, &ack_f);
    let rep_f = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc_f.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_090,
        )
        .unwrap();
    assert!(service.is_fenced(AgentId(1)));
    assert_eq!(rep_f.failed_pins.len(), 1);
    // While fenced, doorbells are suppressed.
    assert!(service
        .inject_doorbells(&mut ctx, &mut frame, &crypto)
        .unwrap()
        .is_empty());
    // Reject non-advancing epoch while fenced, accept strictly higher ep2.
    assert!(matches!(
        service.set_writer_epoch(AgentId(1), ep1),
        Err(CheckpointServiceError::StaleWriterEpoch { .. })
    ));
    service.set_writer_epoch(AgentId(1), ep2).unwrap();
    assert!(!service.is_fenced(AgentId(1)));
}

/// Fable P2-4 & P2-5: publish retry backoff, max_publish_retries exhaustion,
/// terminal error drop, and bounded CheckpointPublisher pruning.
#[test]
fn publish_backoff_max_retries_terminal_error_and_publisher_pruning() {
    let mut rng = TestRng(0xC110_000D);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0x8Du8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let mut cfg = CheckpointServiceConfig::with_tick_interval_ms(25).unwrap();
    cfg.publish_initial_backoff_ms = 20;
    cfg.publish_max_backoff_ms = 40;
    cfg.max_publish_retries = 2;
    cfg.max_tracked_publisher_keys = 3;
    let mut service = CheckpointService::from_identity(cfg, &identity).unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0xD1u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0xD2u8; 32], 1_000);
    let lin = [0xDDu8; 16];
    let ep = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x99u8; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    // 1. Exhaust max_publish_retries = 2 -> pending_publish dropped with PublishRetryExhausted.
    write_file(&mut fs, b"p", b"retry-exhaust", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc_ex = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    store.fail_next_put(ObjectStoreError::IoError);
    push_g2p_ack(&arena, 0, &a0);
    let _ = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc_ex.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    assert!(service.has_pending_publish(AgentId(1)));
    store.fail_next_put(ObjectStoreError::IoError);
    let rep_ex = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!() },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_025,
        )
        .unwrap();
    assert!(!service.has_pending_publish(AgentId(1)));
    assert!(matches!(
        rep_ex.agent_errors[0].1,
        CheckpointServiceError::PublishRetryExhausted { attempts: 2, .. }
    ));
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // 2. Terminal error (ChecksumMismatch) drops pending_publish immediately without retry!
    write_file(&mut fs, b"p", b"terminal", 30);
    let CheckpointAck::Committed { ack: a_term, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 35, true)
        .unwrap()
    else {
        panic!();
    };
    let enc_term = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    store.fail_next_put(ObjectStoreError::ChecksumMismatch);
    push_g2p_ack(&arena, 1, &a_term);
    let rep_term = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc_term.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert!(!service.has_pending_publish(AgentId(1)));
    assert!(matches!(
        rep_term.agent_errors[0].1,
        CheckpointServiceError::Publisher(PublisherError::ObjectStore {
            err: ObjectStoreError::ChecksumMismatch,
            ..
        })
    ));
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // 3. Publish & pin 3 healthy checkpoints -> publisher keys stay pruned <= 3!
    for i in 0..3u32 {
        write_file(&mut fs, b"p", format!("ok-{i}").as_bytes(), 50 + i as u64);
        let CheckpointAck::Committed { ack, .. } = fs
            .checkpoint_for_send_with_step(&mut step, 60 + i as u64, true)
            .unwrap()
        else {
            panic!();
        };
        let enc_i = fs.io().encrypt_snapshot_with(&mut crypto, 1);
        push_g2p_ack(&arena, 2 + i, &ack);
        let rep = service
            .worker_tick(
                &mut ctx,
                &mut frame,
                &mut crypto,
                |_| Ok(enc_i.clone()),
                &mut store,
                &mut coordinator,
                &coord_session,
                &mut rng,
                1_100 + (i as u64) * 30,
            )
            .unwrap();
        assert!(rep.agent_errors.is_empty(), "{:?}", rep.agent_errors);
        for r in drain_p2g_releases(&arena, &mut tail) {
            step.apply_snap_release(r, fs.pool_mut()).unwrap();
        }
    }
    assert!(service.publisher().confirmed_key_count() <= 3);
    assert!(service.publisher().seen_key_count() <= 3);
    assert!(service.metrics().publisher_keys_pruned > 0);
}

/// Fable P2-7 + Scope: ONE shared `BlockHarvester<TenantDekTable>` drives both
/// guest block I/O and `CK11` `HarvesterVolumeReader` bounce-I/O reads via
/// `harvest_sweep_with_checkpoints`, propagating `halt_and_zeroize` immediately.
#[test]
fn shared_harvester_bounce_io_end_to_end_and_halt_propagation() {
    let mut rng = TestRng(0xC110_000E);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0xE1u8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let layout = test_layout(64);
    let vol_sectors = layout.total_blocks() * 8;
    let extent = VolumeExtent::new(0, 0, vol_sectors).unwrap();
    let volume_table = VolumeTable::new(vec![(1, extent)]).unwrap();
    let mut harvester = BlockHarvester::new(
        volume_table,
        VolumeCrypto::new(TenantDekTable::new()),
        HarvesterConfig::default(),
    )
    .unwrap();
    let up_cfg =
        UpstreamBlkConfig::new(0, VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_CONFIG_WCE, vol_sectors);
    harvester
        .add_device(UpstreamBlkDriver::attach(up_cfg).unwrap())
        .unwrap();
    harvester.bind_volume(1, 101).unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_0000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    // Install DEK directly into BlockHarvester's SHARED VolumeCrypto<TenantDekTable>!
    env.release_deks_into(
        &identity,
        &mut service,
        harvester.crypto_mut(),
        &["tenant-a"],
        false,
        &mut rng,
        [0xE2u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0xE3u8; 32], 1_000);
    let lin = [0xEEu8; 16];
    let ep = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    service
        .register_agent(
            &ctx,
            harvester.crypto_mut(),
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                101,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep,
            )
            .unwrap(),
        )
        .unwrap();

    let ring =
        DeviceSplitRing::new(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING.offset, VIRTIO_BLK_DATA).unwrap();
    let mut backends = vec![BlkBackend::new(ring, extent).unwrap()];

    // Guest formats SnapFs, commits, and populates encrypted upstream bounce disk.
    let mut fs = format_fs(layout, [0x55u8; 32]);
    let payload = b"shared harvester bounce IO checkpoint!".repeat(32);
    write_file(&mut fs, b"h.txt", &payload, 100);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let CheckpointAck::Committed { ack, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 200, true)
        .unwrap()
    else {
        panic!();
    };
    let enc = fs.io().encrypt_snapshot_with(harvester.crypto_mut(), 101);
    let mut upstream_disk = vec![0u8; (vol_sectors as usize) * 512];
    for (lba, blk) in enc.blocks.iter().enumerate() {
        upstream_disk[lba * BLOCK_SIZE..(lba + 1) * BLOCK_SIZE].copy_from_slice(blk);
    }

    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;
    push_g2p_ack(&arena, 0, &ack);

    let mut bounce_reads = 0usize;
    let (_sweep_rep, ckpt_rep) = harvester
        .harvest_sweep_with_checkpoints(
            &mut ctx,
            &mut frame,
            &mut backends,
            &mut service,
            |f, id| f.clone_agent_arena(id),
            |f| {
                let base = f.bounce_staging_range().base;
                let staging = f.clone_staging_view();
                let descs = core::mem::take(&mut f.submitted_bounce_io);
                for desc in descs {
                    bounce_reads += 1;
                    let off = (desc.buf_gpa - base) as usize;
                    let len = desc.len as usize;
                    let boff = (desc.lba as usize) * 512;
                    staging
                        .write_bytes(off, &upstream_disk[boff..boff + len])
                        .unwrap();
                    f.bounce_completions.push_back(BounceIoComp {
                        req_id: desc.req_id,
                        status: HvStatus::Ok as u32,
                        bytes_done: desc.len,
                    });
                }
            },
            DEFAULT_HARVESTER_READ_MAX_POLLS,
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();

    assert!(bounce_reads > 0, "must have read through bounce I/O");
    assert!(
        ckpt_rep.agent_errors.is_empty(),
        "{:?}",
        ckpt_rep.agent_errors
    );
    assert_eq!(ckpt_rep.published.len(), 1);
    assert_eq!(ckpt_rep.confirmed_pins.len(), 1);
    let rels = drain_p2g_releases(&arena, &mut tail);
    step.apply_snap_release(rels[0], fs.pool_mut()).unwrap();
    assert_eq!(
        restore_and_read(
            &mut store,
            "tenants/a/manifests",
            ckpt_rep.published[0].manifest_id,
            "tenant-a",
            &dek,
            lin,
            layout,
            b"h.txt",
        ),
        payload
    );

    // Halt via CheckpointService propagates immediately to BlockHarvester!
    service.halt_harvester_and_zeroize(&mut harvester);
    assert!(harvester.is_halted());
    assert!(matches!(
        harvester.harvest_sweep(&mut ctx, &mut frame, &mut backends),
        Err(partition0_io::HarvesterError::Crypto(
            VolumeCryptoError::CryptoHalted
        ))
    ));
    assert!(matches!(
        service.worker_tick_with_harvester(
            &mut ctx,
            &mut frame,
            &mut harvester,
            |f, id| f.clone_agent_arena(id),
            |_| {},
            DEFAULT_HARVESTER_READ_MAX_POLLS,
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_025,
        ),
        Err(CheckpointServiceError::Crypto(
            VolumeCryptoError::CryptoHalted
        ))
    ));
    let _ = VecDeque::<()>::new();
}

/// Fable P1-A: permanent `PinBatcher::enqueue` errors (e.g., `ChainMismatch`)
/// MUST drop `pending_enqueue`, clear the stale incremental base, and unblock
/// doorbells so the next checkpoint recovers cleanly instead of wedging forever.
#[test]
fn permanent_enqueue_error_drops_pending_enqueue_and_falls_back_to_full() {
    let mut rng = TestRng(0xC110_000F);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0xF1u8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0xF2u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0xF3u8; 32], 1_000);
    let lin = [0xF0u8; 16];
    let ep = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x41u8; 32]);
    write_file(&mut fs, b"m", b"seq0", 10);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 0, &a0);
    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    let m0 = rep0.published[0].manifest_id;
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // Externally advance PinBatcher's confirmed head to a different manifest ID
    // (simulating a desync where next incremental enqueue fails with ChainMismatch).
    let fake_head = ManifestId::from_bytes([0x99u8; 32]);
    service
        .pin_batcher_mut()
        .seed_lineage_head(lin, fake_head, 0);

    write_file(&mut fs, b"m", b"bad-chain", 30);
    let CheckpointAck::Committed { ack: a1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 40, true)
        .unwrap()
    else {
        panic!();
    };
    let enc1 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 1, &a1);
    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc1.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_025,
        )
        .unwrap();
    // MUST NOT wedge on pending_enqueue!
    assert!(!service.has_pending_enqueue(AgentId(1)));
    assert!(rep1
        .agent_errors
        .iter()
        .any(|(_, e)| matches!(e, CheckpointServiceError::PinBatcher(_))));
    assert!(service
        .streamer()
        .base_record(AgentId(1))
        .unwrap()
        .is_none());
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // Align PinBatcher head back to real coordinator head (m0, 0); doorbells
    // flow again and the next checkpoint recovers via SendMode::Full!
    service.seed_lineage_head(lin, m0, 0);
    assert_eq!(
        service
            .inject_doorbells(&mut ctx, &mut frame, &crypto)
            .unwrap(),
        vec![AgentId(1)]
    );
    write_file(&mut fs, b"m", b"recovered-full", 50);
    let CheckpointAck::Committed { ack: a2, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 60, true)
        .unwrap()
    else {
        panic!();
    };
    let enc2 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 2, &a2);
    let rep2 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc2.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert!(rep2.agent_errors.is_empty(), "{:?}", rep2.agent_errors);
    assert_eq!(rep2.published[0].manifest.base, None);
    assert_eq!(rep2.published[0].manifest.seq, 1);
    assert_eq!(
        restore_and_read(
            &mut store,
            "tenants/a/manifests",
            rep2.published[0].manifest_id,
            "tenant-a",
            &dek,
            lin,
            layout,
            b"m",
        ),
        b"recovered-full"
    );
}

/// Fable P1-D: DEK rotation while an earlier pin outcome is ambiguous MUST
/// preserve the ambiguous pin so it retries idempotently and the subsequent
/// full v2 checkpoint pins cleanly without `HeadMismatch`.
#[test]
fn dek_rotation_during_ambiguous_pin_preserves_pin_and_continues_v2() {
    let mut rng = TestRng(0xC110_0010);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek_v1 = [0x11u8; PACKFILE_DEK_LEN];
    let dek_v2 = [0x22u8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek_v1).unwrap();

    let mut cfg = CheckpointServiceConfig::with_tick_interval_ms(25).unwrap();
    cfg.pin_batcher.initial_retry_backoff_ms = 20;
    let mut service = CheckpointService::from_identity(cfg, &identity).unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0x21u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x22u8; 32], 1_000);
    let lin = [0x23u8; 16];
    let ep = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x33u8; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    write_file(&mut fs, b"x", b"v1-ambig", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    coordinator.inject_fault(CoordinatorFault::DropReplyAfterCommit { lineage_id: lin });
    push_g2p_ack(&arena, 0, &a0);
    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    let m0 = rep0.published[0].manifest_id;
    assert!(service.pin_batcher().has_ambiguous_pending(AgentId(1)));
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // Rotate v1 -> v2 RIGHT while m0's pin is ambiguous!
    env.kms.seed_dek("tenant-a", "dek-v2", dek_v2).unwrap();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        true,
        &mut rng,
        [0x24u8; 32],
        1_500,
    );
    assert!(service.pin_batcher().has_ambiguous_pending(AgentId(1)));
    assert!(service
        .streamer()
        .base_record(AgentId(1))
        .unwrap()
        .is_none());

    // Retry confirms m0 idempotently and advances confirmed_heads without populating base_record!
    let rep_retry = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("must not read") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_025,
        )
        .unwrap();
    assert_eq!(rep_retry.confirmed_pins.len(), 1);
    assert!(rep_retry.confirmed_pins[0].idempotent_retry);
    assert_eq!(service.pin_batcher().lineage_head(lin), Some((m0, 0)));
    assert!(service
        .streamer()
        .base_record(AgentId(1))
        .unwrap()
        .is_none());

    // Post-rotation v2 checkpoint sends FULL (base=None, seq=1) and pins cleanly!
    write_file(&mut fs, b"x", b"v2-after-ambig", 40);
    let CheckpointAck::Committed { ack: a1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 50, true)
        .unwrap()
    else {
        panic!();
    };
    let enc1 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 1, &a1);
    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc1.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert!(rep1.agent_errors.is_empty(), "{:?}", rep1.agent_errors);
    assert_eq!(rep1.published[0].manifest.base, None);
    assert_eq!(rep1.published[0].manifest.seq, 1);
    assert_eq!(rep1.confirmed_pins[0].expected_head, Some(m0));
    assert_eq!(
        restore_and_read(
            &mut store,
            "tenants/a/manifests",
            rep1.published[0].manifest_id,
            "tenant-a",
            &dek_v2,
            lin,
            layout,
            b"x",
        ),
        b"v2-after-ambig"
    );
}

/// Fable P1-E: a leftover old-epoch pin returning `FencedEpoch { current_epoch: 2 }`
/// MUST NOT re-fence the agent after `set_writer_epoch(agent, 2)` already moved on.
#[test]
fn old_epoch_fenced_pin_does_not_refence_after_set_writer_epoch() {
    let mut rng = TestRng(0xC110_0011);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0x61u8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let mut cfg = CheckpointServiceConfig::with_tick_interval_ms(25).unwrap();
    cfg.pin_batcher.initial_retry_backoff_ms = 20;
    let mut service = CheckpointService::from_identity(cfg, &identity).unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0x62u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x63u8; 32], 1_000);
    let lin = [0x64u8; 16];
    let ep1 = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep1,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x77u8; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    write_file(&mut fs, b"e", b"old-epoch", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    coordinator.inject_fault(CoordinatorFault::DropNextPinReply);
    push_g2p_ack(&arena, 0, &a0);
    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    assert_eq!(rep0.retried_pins.len(), 1);
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // Advance coordinator to ep2 AND advance service to ep2 while ep1 pin is still queued!
    let mut nonce2 = [0u8; 32];
    rng.fill_bytes(&mut nonce2).unwrap();
    let prep2 = partition0_io::prepare_acquire_writer(
        &mut coordinator,
        identity.signing_key(),
        lin,
        Some(&rep0.published[0].manifest),
        nonce2,
    )
    .unwrap();
    let ep2 = execute_signed_acquire_writer(
        &mut coordinator,
        &prep2.signed_request,
        coord_session.instance_key(),
        &nonce2,
        prep2.head_seq(),
        prep2.origin(),
    )
    .unwrap()
    .writer_epoch();
    assert_eq!(ep2, ep1 + 1);
    service.set_writer_epoch(AgentId(1), ep2).unwrap();

    // Tick retries leftover ep1 pin -> gets FencedEpoch { current_epoch: 2 } -> MUST NOT re-fence!
    let rep_old = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| -> Result<MemIo, BlockIoError> { panic!("must not read") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_025,
        )
        .unwrap();
    assert_eq!(rep_old.failed_pins.len(), 1);
    assert!(!service.is_fenced(AgentId(1)));
    assert_eq!(
        service
            .inject_doorbells(&mut ctx, &mut frame, &crypto)
            .unwrap(),
        vec![AgentId(1)]
    );
    let _ = service
        .reconcile_lineage(AgentId(1), &mut coordinator, &mut store)
        .unwrap();

    // Fresh ep2 checkpoint pins cleanly!
    write_file(&mut fs, b"e", b"new-epoch", 40);
    let CheckpointAck::Committed { ack: a1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 50, true)
        .unwrap()
    else {
        panic!();
    };
    let enc1 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 1, &a1);
    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc1.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert!(rep1.agent_errors.is_empty(), "{:?}", rep1.agent_errors);
    assert_eq!(rep1.confirmed_pins.len(), 1);
    assert_eq!(rep1.confirmed_pins[0].writer_epoch, ep2);
}

/// Fable P2-2: `reconcile_lineage` decodes the head manifest from `ObjectStore`
/// so forked lineages get exact `manifest.seq` rather than `pinned_history.len() - 1`.
#[test]
fn reconcile_lineage_reads_manifest_seq_on_forked_lineage() {
    let mut rng = TestRng(0xC110_0012);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0x71u8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0x72u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x73u8; 32], 1_000);
    let parent_lin = [0x74u8; 16];
    let child_lin = [0x75u8; 16];
    let ep_p = acquire_epoch_for(
        &mut coordinator,
        &identity,
        &coord_session,
        parent_lin,
        &mut rng,
    );
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                parent_lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep_p,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x76u8; 32]);
    let mut step = new_step(parent_lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;
    let mut heads = Vec::new();
    for i in 0..3u32 {
        write_file(&mut fs, b"f", format!("v{i}").as_bytes(), 10 + i as u64);
        let CheckpointAck::Committed { ack, .. } = fs
            .checkpoint_for_send_with_step(&mut step, 20 + i as u64, true)
            .unwrap()
        else {
            panic!();
        };
        let enc = fs.io().encrypt_snapshot_with(&mut crypto, 1);
        push_g2p_ack(&arena, i, &ack);
        let rep = service
            .worker_tick(
                &mut ctx,
                &mut frame,
                &mut crypto,
                |_| Ok(enc.clone()),
                &mut store,
                &mut coordinator,
                &coord_session,
                &mut rng,
                1_000 + (i as u64) * 25,
            )
            .unwrap();
        assert!(rep.agent_errors.is_empty());
        heads.push(rep.published[0].manifest_id);
        for r in drain_p2g_releases(&arena, &mut tail) {
            step.apply_snap_release(r, fs.pool_mut()).unwrap();
        }
    }
    let m0 = heads[0];
    let m2 = heads[2];

    // Fork parent at m2 (seq = 2) -> child has pinned_history.len() == 1!
    coordinator
        .fork(&coord_session, parent_lin, m2, child_lin)
        .unwrap();
    assert_eq!(
        coordinator
            .get_lineage(child_lin)
            .unwrap()
            .pinned_history
            .len(),
        1
    );

    // Register a fresh service on child_lin with a prior seeded head (prior, 7).
    let mut child_service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    child_service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                child_lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                1,
            )
            .unwrap(),
        )
        .unwrap();
    let prior_head = ManifestId::from_bytes([0x55u8; 32]);
    child_service.seed_lineage_head(child_lin, prior_head, 7);

    // Serve a different VALID manifest (m0) under m2's key: MUST fail with
    // LocalDigestMismatch and leave prior batcher head & agent seq untouched!
    let m0_key = partition0_io::manifest_object_key("tenants/a/manifests", &m0).unwrap();
    let m2_key = partition0_io::manifest_object_key("tenants/a/manifests", &m2).unwrap();
    let m0_bytes = store.get_object(&m0_key).unwrap();
    let m2_bytes = store.get_object(&m2_key).unwrap();
    store.delete_object(&m2_key).unwrap();
    store.put_object(&m2_key, &m0_bytes).unwrap();
    let err = child_service
        .reconcile_lineage(AgentId(1), &mut coordinator, &mut store)
        .unwrap_err();
    assert!(matches!(
        err,
        CheckpointServiceError::Publisher(PublisherError::LocalDigestMismatch {
            phase: partition0_io::PublishPhase::Manifest
        })
    ));
    assert_eq!(
        child_service.pin_batcher().lineage_head(child_lin),
        Some((prior_head, 7))
    );
    assert_eq!(
        child_service
            .pin_batcher()
            .last_known_seq_for_lineage(child_lin),
        Some(7)
    );

    // Restore the real m2 bytes: reconcile MUST now succeed with exact (m2, 2)!
    store.delete_object(&m2_key).unwrap();
    store.put_object(&m2_key, &m2_bytes).unwrap();
    let reconciled = child_service
        .reconcile_lineage(AgentId(1), &mut coordinator, &mut store)
        .unwrap();
    assert_eq!(reconciled, Some((m2, 2)));
}

#[test]
fn rebind_for_fork_preserves_fenced_at_equal_epoch_and_clears_at_higher_epoch() {
    let mut rng = TestRng(0x1706_F001);
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0xD1; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();
    let layout = PoolLayout::new(4096, DEFAULT_LOG_BLOCKS).unwrap();
    let parent_lin = [0x51; 16];
    let fork_lin = [0x52; 16];

    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    let id_a = BootIdentity::generate(&mut rng).unwrap();
    let id_b = BootIdentity::generate(&mut rng).unwrap();
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_partition_ids(0, &[1], 0x10_000).unwrap();
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &id_a,
    )
    .unwrap();
    env.release_deks_into(
        &id_a,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [1; 32],
        1_000,
    );
    let sess_a = env.open_coord_session(&id_a, &mut rng, [2; 32], 1_000);
    let sess_b = env.open_coord_session(&id_b, &mut rng, [3; 32], 1_000);
    let ep_p = acquire_epoch_for(&mut coordinator, &id_a, &sess_a, parent_lin, &mut rng);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                parent_lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep_p,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x22; 32]);
    let mut step = new_step(parent_lin, fs.pool().curr_txg());
    let mut tail = 0u32;
    write_file(&mut fs, b"f", b"v0", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 0, &a0);
    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &sess_a,
            &mut rng,
            1_000,
        )
        .unwrap();
    let m0 = rep0.published[0].manifest_id;
    let m0_man = rep0.published[0].manifest.clone();
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    let mut restore_vol = MemIo::new(layout.total_blocks());
    let res = partition0_io::restore_checkpoint(
        &mut store,
        "tenants/a/manifests",
        m0,
        &dek,
        &RestoreConfig::new(
            TenantId::new("tenant-a").unwrap(),
            parent_lin,
            layout,
            [0x77; 32],
        ),
        &mut restore_vol,
    )
    .unwrap();
    let _ = res;
    let mut base_state = *service.streamer().base_state(AgentId(1)).unwrap();
    let root_bp = service
        .streamer()
        .base_root_bp(AgentId(1))
        .unwrap()
        .unwrap();

    let mut fn_a = [0u8; 32];
    rng.fill_bytes(&mut fn_a).unwrap();
    let fork_lease = partition0_io::fork_from_checkpoint(
        &mut coordinator,
        id_a.signing_key(),
        parent_lin,
        &m0_man,
        fork_lin,
        fn_a,
    )
    .unwrap();
    service
        .rebind_for_fork(&fork_lease.lease, AgentId(1), &mut base_state, root_bp)
        .unwrap();

    // Advance coordinator epoch on fork_lin using id_b so id_a gets FencedEpoch and latches fenced=true.
    let mut rn_b = [0u8; 32];
    rng.fill_bytes(&mut rn_b).unwrap();
    let prep_b = partition0_io::prepare_acquire_writer(
        &mut coordinator,
        id_b.signing_key(),
        fork_lin,
        Some(&m0_man),
        rn_b,
    )
    .unwrap();
    let _ = partition0_io::execute_signed_acquire_writer(
        &mut coordinator,
        &prep_b.signed_request,
        sess_b.instance_key(),
        &rn_b,
        prep_b.head_seq(),
        prep_b.origin(),
    )
    .unwrap();

    let mut fork_step = new_step(fork_lin, fs.pool().curr_txg());
    write_file(&mut fs, b"f", b"stale", 30);
    let CheckpointAck::Committed { ack: af, .. } = fs
        .checkpoint_for_send_with_step(&mut fork_step, 40, true)
        .unwrap()
    else {
        panic!();
    };
    let enc_f = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 1, &af);
    let rep_f = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc_f.clone()),
            &mut store,
            &mut coordinator,
            &sess_a,
            &mut rng,
            1_050,
        )
        .unwrap();
    for r in drain_p2g_releases(&arena, &mut tail) {
        let _ = fork_step.apply_snap_release(r, fs.pool_mut());
    }
    assert!(service.is_fenced(AgentId(1)), "rep_f={rep_f:?}");

    // Equal-epoch retry MUST preserve fenced == true.
    assert_eq!(
        service
            .rebind_for_fork(&fork_lease.lease, AgentId(1), &mut base_state, root_bp)
            .unwrap(),
        0
    );
    assert!(
        service.is_fenced(AgentId(1)),
        "equal-epoch rebind_for_fork must preserve fenced state"
    );

    // Higher-epoch rebind_for_fork MUST clear fenced == false.
    let mut rn_a3 = [0u8; 32];
    rng.fill_bytes(&mut rn_a3).unwrap();
    let prep_a3 = partition0_io::prepare_acquire_writer(
        &mut coordinator,
        id_a.signing_key(),
        fork_lin,
        Some(&m0_man),
        rn_a3,
    )
    .unwrap();
    let lease_a3 = partition0_io::execute_signed_acquire_writer(
        &mut coordinator,
        &prep_a3.signed_request,
        sess_a.instance_key(),
        &rn_a3,
        prep_a3.head_seq(),
        prep_a3.origin(),
    )
    .unwrap();
    assert_eq!(lease_a3.writer_epoch(), 3);
    assert_eq!(
        service
            .rebind_for_fork(&lease_a3, AgentId(1), &mut base_state, root_bp)
            .unwrap(),
        0
    );
    assert!(
        !service.is_fenced(AgentId(1)),
        "higher-epoch rebind_for_fork must clear fenced state"
    );
}

#[test]
fn seed_base_from_restore_rejects_active_pending_work_without_mutating_state() {
    let mut rng = TestRng(0x1706_F002);
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0xD2; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();
    let layout = PoolLayout::new(4096, DEFAULT_LOG_BLOCKS).unwrap();
    let lin = [0x53; 16];

    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    let id = BootIdentity::generate(&mut rng).unwrap();
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_partition_ids(0, &[1], 0x10_000).unwrap();
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &id,
    )
    .unwrap();
    env.release_deks_into(
        &id,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [4; 32],
        1_000,
    );
    let sess = env.open_coord_session(&id, &mut rng, [5; 32], 1_000);
    let ep = acquire_epoch_for(&mut coordinator, &id, &sess, lin, &mut rng);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x22; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let mut tail = 0u32;
    write_file(&mut fs, b"f", b"v0", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 0, &a0);
    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &sess,
            &mut rng,
            1_000,
        )
        .unwrap();
    let m0 = rep0.published[0].manifest_id;
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    let mut restore_vol = MemIo::new(layout.total_blocks());
    let res = partition0_io::restore_checkpoint(
        &mut store,
        "tenants/a/manifests",
        m0,
        &dek,
        &RestoreConfig::new(TenantId::new("tenant-a").unwrap(), lin, layout, [0x77; 32]),
        &mut restore_vol,
    )
    .unwrap();

    // Create a fresh service reconciled to m0 with an active pending_publish.
    let mut fresh = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &id,
    )
    .unwrap();
    env.release_deks_into(
        &id,
        &mut fresh,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [6; 32],
        1_010,
    );
    fresh
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        fresh
            .reconcile_lineage(AgentId(1), &mut coordinator, &mut store)
            .unwrap(),
        Some((m0, 0))
    );

    let mut fresh_frame = MockP0Frame::with_partition_ids(0, &[1], 0x10_000).unwrap();
    let fresh_arena = fresh_frame.clone_agent_arena(1).unwrap();
    write_file(&mut fs, b"f", b"v1-pending", 30);
    let CheckpointAck::Committed { ack: a1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 40, true)
        .unwrap()
    else {
        panic!();
    };
    let enc1 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&fresh_arena, 0, &a1);
    store.fail_next_put(ObjectStoreError::IoError);
    let _ = fresh
        .worker_tick(
            &mut ctx,
            &mut fresh_frame,
            &mut crypto,
            |_| Ok(enc1.clone()),
            &mut store,
            &mut coordinator,
            &sess,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert!(fresh.has_pending_publish(AgentId(1)));
    assert!(fresh.streamer().base_record(AgentId(1)).unwrap().is_none());

    let err = fresh.seed_base_from_restore(AgentId(1), &res).unwrap_err();
    assert!(matches!(err, CheckpointServiceError::InvalidConfig(_)));
    assert!(fresh.streamer().base_record(AgentId(1)).unwrap().is_none());
    assert!(fresh.has_pending_publish(AgentId(1)));
}

#[test]
fn live_snap_revoke_during_same_hold_send_full_retry_cancels_cleanly() {
    struct RevokeOnRetryReader {
        inner: MemIo,
        arena: MockArenaView,
        revoke_slot: u32,
        hold_id: u64,
        trigger_lba: u64,
        trigger_hits: usize,
    }
    impl partition0_io::VolumeBlockReader for RevokeOnRetryReader {
        fn num_blocks(&self) -> u64 {
            partition0_io::VolumeBlockReader::num_blocks(&self.inner)
        }
        fn read_blocks(
            &mut self,
            start: snapfs_core::BlockId,
            buf: &mut [u8],
        ) -> Result<(), BlockIoError> {
            if start.0 == self.trigger_lba {
                self.trigger_hits += 1;
                if self.trigger_hits == 1 {
                    push_g2p_revoke(
                        &self.arena,
                        self.revoke_slot,
                        &SnapRevoke {
                            reason: SnapRevokeReason::ReserveExceeded,
                            hold_id: self.hold_id,
                        },
                    );
                }
            }
            partition0_io::VolumeBlockReader::read_blocks(&mut self.inner, start, buf)
        }
    }

    let mut rng = TestRng(0x1706_F003);
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0xD3; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();
    let layout = PoolLayout::new(4096, DEFAULT_LOG_BLOCKS).unwrap();
    let lin = [0x54; 16];

    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    let id = BootIdentity::generate(&mut rng).unwrap();
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_partition_ids(0, &[1], 0x10_000).unwrap();
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &id,
    )
    .unwrap();
    env.release_deks_into(
        &id,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [7; 32],
        1_000,
    );
    let sess = env.open_coord_session(&id, &mut rng, [8; 32], 1_000);
    let ep = acquire_epoch_for(&mut coordinator, &id, &sess, lin, &mut rng);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x22; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let mut tail = 0u32;
    write_file(&mut fs, b"f", b"v0", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 0, &a0);
    let _ = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &sess,
            &mut rng,
            1_000,
        )
        .unwrap();
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    write_file(&mut fs, b"f", b"v1-revoke-during-retry", 30);
    let CheckpointAck::Committed { ack: a1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 40, true)
        .unwrap()
    else {
        panic!();
    };
    let target_bp_offset = snapfs_core::BlkPtr::decode(&a1.root_blkptr)
        .unwrap()
        .offset_blocks
        .get() as usize;
    let enc1 = fs.io().encrypt_snapshot_with(&mut crypto, 1);

    push_g2p_ack(&arena, 1, &a1);
    let rep = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| {
                Ok(RevokeOnRetryReader {
                    inner: enc1.clone(),
                    arena: arena.clone(),
                    revoke_slot: 2,
                    hold_id: a1.hold_id,
                    trigger_lba: target_bp_offset as u64,
                    trigger_hits: 0,
                })
            },
            &mut store,
            &mut coordinator,
            &sess,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert_eq!(rep.agent_errors.len(), 1);
    assert!(matches!(
        rep.agent_errors[0].1,
        CheckpointServiceError::Streamer(partition0_io::StreamerError::Revoked { hold_id, .. })
            if hold_id == a1.hold_id
    ));
    assert!(rep.published.is_empty());
    let rels = drain_p2g_releases(&arena, &mut tail);
    assert_eq!(rels.len(), 1);
    assert_eq!(rels[0].outcome, SnapReleaseOutcome::Cancelled);
    step.apply_snap_release(rels[0], fs.pool_mut()).unwrap();
}

#[test]
fn remove_tenant_dek_purges_already_submitted_pins() {
    let mut rng = TestRng(0xC110_00F1);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0x6Au8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0x91u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x92u8; 32], 1_000);
    let lin = [0x93u8; 16];
    let ep = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x51u8; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    write_file(&mut fs, b"secret", b"destroy-me", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);

    // Inject transient pin failure so the pin is submitted (attempts > 0) and
    // remains ambiguous in PinBatcher.
    coordinator.inject_fault(partition0_io::CoordinatorFault::FailNextPin(
        partition0_io::CoordinatorError::TransportError,
    ));
    push_g2p_ack(&arena, 0, &a0);
    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    assert_eq!(rep0.published.len(), 1);
    assert!(service.pin_batcher().has_ambiguous_pending(AgentId(1)));
    assert_eq!(coordinator.get_lineage(lin).unwrap().head, None);
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // Destroying the tenant DEK MUST purge even already-submitted ambiguous pins.
    assert!(service.remove_tenant_dek(&mut crypto, "tenant-a"));
    assert!(!service.pin_batcher().has_ambiguous_pending(AgentId(1)));
    assert_eq!(service.pin_batcher().pending_for_agent(AgentId(1)), 0);

    // Subsequent ticks must NOT advance the coordinator head.
    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            2_000,
        )
        .unwrap();
    assert!(rep1.confirmed_pins.is_empty());
    assert_eq!(coordinator.get_lineage(lin).unwrap().head, None);
}

#[test]
fn head_mismatch_auto_reconciles_and_continues_cleanly() {
    let mut rng = TestRng(0xC110_00F2);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0x7Bu8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0xA1u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0xA2u8; 32], 1_000);
    let lin = [0xA3u8; 16];
    let ep1 = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep1,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x61u8; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    // 1. Publish m0 and advance coordinator head directly (simulating another
    //    writer or lost reply where coordinator head moved ahead of our local view).
    write_file(&mut fs, b"doc", b"v0", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 0, &a0);
    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    let m0 = rep0.published[0].manifest_id;
    assert_eq!(coordinator.get_lineage(lin).unwrap().head, Some(m0));
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // Acquire a higher writer epoch and publish an external m1 straight to the
    // coordinator (without updating service's local PinBatcher head).
    let mut nonce2 = [0u8; 32];
    rng.fill_bytes(&mut nonce2).unwrap();
    let prep2 = prepare_acquire_writer(
        &mut coordinator,
        identity.signing_key(),
        lin,
        Some(&rep0.published[0].manifest),
        nonce2,
    )
    .unwrap();
    let ep2 = execute_signed_acquire_writer(
        &mut coordinator,
        &prep2.signed_request,
        coord_session.instance_key(),
        &nonce2,
        prep2.head_seq(),
        prep2.origin(),
    )
    .unwrap()
    .writer_epoch();
    assert!(ep2 > ep1);
    let mut ext_manifest = rep0.published[0].manifest.clone();
    ext_manifest.seq = 1;
    ext_manifest.base = Some(m0);
    let ext_bytes = ext_manifest.encode().unwrap();
    let m1 = ManifestId::from_bytes(*blake3::hash(&ext_bytes).as_bytes());
    let m1_key = partition0_io::manifest_object_key("tenants/a/manifests", &m1).unwrap();
    store.put_object(&m1_key, &ext_bytes).unwrap();
    coordinator
        .pin_roots(
            &coord_session,
            &[partition0_io::PinRootEntry {
                lineage_id: lin,
                writer_epoch: ep2,
                expected_head: Some(m0),
                new_head: m1,
            }],
        )
        .unwrap();
    assert_eq!(coordinator.get_lineage(lin).unwrap().head, Some(m1));

    // Update service to ep2 (keeping stale head m0 in PinBatcher by seeding m0).
    service.set_writer_epoch(AgentId(1), ep2).unwrap();
    service.pin_batcher_mut().seed_lineage_head(lin, m0, 0);

    // 2. Next checkpoint triggers HeadMismatch against m0; run_pin_phase must
    //    auto-reconcile to m1 (seq 1) and clear stale incremental base.
    write_file(&mut fs, b"doc", b"v1-after-mismatch", 40);
    let CheckpointAck::Committed { ack: a1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 50, true)
        .unwrap()
    else {
        panic!();
    };
    let enc1 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 1, &a1);
    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc1.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert!(rep1.agent_errors.is_empty(), "{:?}", rep1.agent_errors);
    assert_eq!(rep1.failed_pins.len(), 1);
    assert!(matches!(
        rep1.failed_pins[0].reason,
        partition0_io::PinTerminalReason::HeadMismatch { .. }
    ));
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // 3. Subsequent checkpoint must now pin cleanly on top of m1 (seq 2, Full).
    write_file(&mut fs, b"doc", b"v2-reconciled", 60);
    let CheckpointAck::Committed { ack: a2, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 70, true)
        .unwrap()
    else {
        panic!();
    };
    let enc2 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 2, &a2);
    let rep2 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc2.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_100,
        )
        .unwrap();
    assert!(rep2.agent_errors.is_empty(), "{:?}", rep2.agent_errors);
    assert_eq!(rep2.published.len(), 1);
    assert_eq!(rep2.published[0].manifest.seq, 2);
    assert_eq!(rep2.published[0].manifest.base, None);
    assert_eq!(rep2.confirmed_pins.len(), 1);
    assert_eq!(rep2.confirmed_pins[0].expected_head, Some(m1));
    assert_eq!(
        coordinator.get_lineage(lin).unwrap().head,
        Some(rep2.published[0].manifest_id)
    );
}

#[test]
fn head_mismatch_higher_coord_epoch_fences_and_fenced_agent_skips_reconcile() {
    use partition0_io::{
        Coordinator, CoordinatorError, LineageSnapshot, PinRootEntry, PinRootOutcome,
    };

    struct TakeoverRaceCoordinator<'a> {
        inner: &'a mut MockCoordinator,
        force_head_mismatch_to: Option<ManifestId>,
        advertised_epoch: Option<u64>,
    }

    impl Coordinator for TakeoverRaceCoordinator<'_> {
        fn pin_roots(
            &mut self,
            session: &CoordinatorSession,
            entries: &[PinRootEntry],
        ) -> Result<Vec<PinRootOutcome>, CoordinatorError> {
            if let Some(head) = self.force_head_mismatch_to.take() {
                return Ok(entries
                    .iter()
                    .map(|_| PinRootOutcome::HeadMismatch {
                        current_head: Some(head),
                    })
                    .collect());
            }
            self.inner.pin_roots(session, entries)
        }
        fn acquire_writer(
            &mut self,
            session: &CoordinatorSession,
            lineage_id: LineageId,
            expected_head: Option<ManifestId>,
        ) -> Result<u64, CoordinatorError> {
            self.inner
                .acquire_writer(session, lineage_id, expected_head)
        }
        fn fork(
            &mut self,
            session: &CoordinatorSession,
            source_lineage: LineageId,
            forked_manifest: ManifestId,
            new_lineage_id: LineageId,
        ) -> Result<u64, CoordinatorError> {
            self.inner
                .fork(session, source_lineage, forked_manifest, new_lineage_id)
        }
        fn get_lineage(&self, lineage_id: LineageId) -> Option<LineageSnapshot> {
            let mut snap = self.inner.get_lineage(lineage_id)?;
            if let Some(ep) = self.advertised_epoch {
                snap.writer_epoch = ep;
            }
            Some(snap)
        }
        fn fetch_lineage(
            &mut self,
            lineage_id: LineageId,
        ) -> Result<Option<LineageSnapshot>, CoordinatorError> {
            Ok(self.get_lineage(lineage_id))
        }
    }

    let mut rng = TestRng(0x16B0_0001);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0x44u8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0xB1u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0xB2u8; 32], 1_000);
    let lin = [0x6Bu8; 16];
    let ep1 = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep1,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x61u8; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    // 1. Pin m0 at ep1.
    write_file(&mut fs, b"doc", b"v0", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 0, &a0);
    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    let m0 = rep0.published[0].manifest_id;
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // 2. HeadMismatch while coordinator advertises ep1 + 1 must fence instead of reconciling!
    write_file(&mut fs, b"doc", b"v1", 30);
    let CheckpointAck::Committed { ack: a1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 40, true)
        .unwrap()
    else {
        panic!();
    };
    let enc1 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 1, &a1);
    let mut race_coord = TakeoverRaceCoordinator {
        inner: &mut coordinator,
        force_head_mismatch_to: Some(ManifestId::from_bytes([0xEE; 32])),
        advertised_epoch: Some(ep1 + 1),
    };
    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc1.clone()),
            &mut store,
            &mut race_coord,
            &coord_session,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert!(
        service.is_fenced(AgentId(1)),
        "HeadMismatch under higher coordinator epoch must fence the agent"
    );
    assert_eq!(service.metrics().lineages_fenced, 1);
    assert_eq!(
        service.pin_batcher().lineage_head(lin),
        Some((m0, 0)),
        "must NOT reconcile head when coordinator epoch > local epoch"
    );
    assert_eq!(rep1.failed_pins.len(), 1);
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // 3. A fenced agent must never auto-reconcile even on subsequent equal-epoch HeadMismatch.
    let mut fenced_coord = TakeoverRaceCoordinator {
        inner: &mut coordinator,
        force_head_mismatch_to: Some(ManifestId::from_bytes([0xDD; 32])),
        advertised_epoch: Some(ep1),
    };
    service.pin_batcher_mut().seed_lineage_head(lin, m0, 0);
    let rep_fenced = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc1.clone()),
            &mut store,
            &mut fenced_coord,
            &coord_session,
            &mut rng,
            1_100,
        )
        .unwrap();
    assert!(service.is_fenced(AgentId(1)));
    assert_eq!(service.pin_batcher().lineage_head(lin), Some((m0, 0)));
    assert!(rep_fenced.agent_errors.is_empty());
}

#[test]
fn head_mismatch_uses_fetch_lineage_when_get_lineage_returns_none() {
    use partition0_io::{
        Coordinator, CoordinatorError, LineageSnapshot, PinRootEntry, PinRootOutcome,
    };

    /// Simulates `TlsCoordinatorClient` after a `HeadMismatch` when the local
    /// `get_lineage` cache is cold (`None`) while live `fetch_lineage` succeeds.
    struct ColdCacheCoordinator<'a> {
        inner: &'a mut MockCoordinator,
        force_mismatch: Option<ManifestId>,
    }

    impl Coordinator for ColdCacheCoordinator<'_> {
        fn pin_roots(
            &mut self,
            session: &CoordinatorSession,
            entries: &[PinRootEntry],
        ) -> Result<Vec<PinRootOutcome>, CoordinatorError> {
            if let Some(head) = self.force_mismatch.take() {
                return Ok(entries
                    .iter()
                    .map(|_| PinRootOutcome::HeadMismatch {
                        current_head: Some(head),
                    })
                    .collect());
            }
            self.inner.pin_roots(session, entries)
        }
        fn acquire_writer(
            &mut self,
            session: &CoordinatorSession,
            lineage_id: LineageId,
            expected_head: Option<ManifestId>,
        ) -> Result<u64, CoordinatorError> {
            self.inner
                .acquire_writer(session, lineage_id, expected_head)
        }
        fn fork(
            &mut self,
            session: &CoordinatorSession,
            source_lineage: LineageId,
            forked_manifest: ManifestId,
            new_lineage_id: LineageId,
        ) -> Result<u64, CoordinatorError> {
            self.inner
                .fork(session, source_lineage, forked_manifest, new_lineage_id)
        }
        fn get_lineage(&self, _lineage_id: LineageId) -> Option<LineageSnapshot> {
            None // Cold cache!
        }
        fn fetch_lineage(
            &mut self,
            lineage_id: LineageId,
        ) -> Result<Option<LineageSnapshot>, CoordinatorError> {
            self.inner.fetch_lineage(lineage_id)
        }
    }

    let mut rng = TestRng(0x16B0_00F3);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0x55u8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0xC1u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0xC2u8; 32], 1_000);
    let lin = [0xC3u8; 16];
    let ep1 = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep1,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x61u8; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    write_file(&mut fs, b"doc", b"v0", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 0, &a0);
    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    let m0 = rep0.published[0].manifest_id;
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    // Trigger HeadMismatch while coordinator reports higher epoch ONLY via fetch_lineage
    // (get_lineage returns None). Must fence — proving fetch_lineage was actually used!
    write_file(&mut fs, b"doc", b"v1", 30);
    let CheckpointAck::Committed { ack: a1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 40, true)
        .unwrap()
    else {
        panic!();
    };
    let enc1 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 1, &a1);
    let mut nonce2 = [0u8; 32];
    rng.fill_bytes(&mut nonce2).unwrap();
    let prep2 = prepare_acquire_writer(
        &mut coordinator,
        identity.signing_key(),
        lin,
        Some(&rep0.published[0].manifest),
        nonce2,
    )
    .unwrap();
    let _ep2 = execute_signed_acquire_writer(
        &mut coordinator,
        &prep2.signed_request,
        coord_session.instance_key(),
        &nonce2,
        prep2.head_seq(),
        prep2.origin(),
    )
    .unwrap();
    let mut cold = ColdCacheCoordinator {
        inner: &mut coordinator,
        force_mismatch: Some(m0),
    };
    let _ = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc1.clone()),
            &mut store,
            &mut cold,
            &coord_session,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert!(
        service.is_fenced(AgentId(1)),
        "must consult fetch_lineage even when get_lineage returns None"
    );
}

#[test]
fn fatal_crypto_halted_surfaces_from_harvest_sweep_with_checkpoints() {
    let mut rng = TestRng(0x16B0_00F4);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    env.kms
        .seed_dek("tenant-a", "dek-v1", [0x33u8; PACKFILE_DEK_LEN])
        .unwrap();
    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0xD1u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0xD2u8; 32], 1_000);
    let lin = [0xD3u8; 16];
    let ep1 = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    let extent = VolumeExtent::new(0, 0, 2048).unwrap();
    let mut harvester = BlockHarvester::new(
        VolumeTable::new(vec![(1u16, extent)]).unwrap(),
        crypto,
        HarvesterConfig::default(),
    )
    .unwrap();
    harvester
        .add_device(
            UpstreamBlkDriver::attach(UpstreamBlkConfig::new(
                0,
                partition0_io::REQUIRED_UPSTREAM_BLK_FEATURES,
                2048,
            ))
            .unwrap(),
        )
        .unwrap();
    harvester.bind_volume(1, 1).unwrap();
    let ring = DeviceSplitRing::new(
        1,
        EV_VIRTIO_BLK,
        hv_abi::VIRTIO_BLK_RING.offset,
        hv_abi::VIRTIO_BLK_DATA,
    )
    .unwrap();
    let mut backends = [BlkBackend::new(ring, extent).unwrap()];
    service
        .register_agent(
            &ctx,
            harvester.crypto_mut(),
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                test_layout(128),
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep1,
            )
            .unwrap(),
        )
        .unwrap();

    // Latch CryptoHalted on the shared harvester.
    harvester.halt_and_zeroize();
    assert!(harvester.is_halted());

    // Repeat twice: MUST surface fatal error every iteration without swallowing.
    for now_ms in [1_000u64, 1_050u64] {
        let err = harvester
            .harvest_sweep_with_checkpoints(
                &mut ctx,
                &mut frame,
                &mut backends,
                &mut service,
                |f, id| f.clone_agent_arena(id),
                |_| {},
                8,
                &mut store,
                &mut coordinator,
                &coord_session,
                &mut rng,
                now_ms,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                CheckpointServiceError::Harvester(_)
                    | CheckpointServiceError::Crypto(VolumeCryptoError::CryptoHalted)
            ),
            "expected fatal Harvester/CryptoHalted error, got {err:?}"
        );
    }
}

#[test]
fn head_mismatch_uses_single_fetch_lineage_snapshot_even_on_concurrent_epoch_bump() {
    use core::cell::Cell;
    use partition0_io::{
        Coordinator, CoordinatorError, LineageSnapshot, PinRootEntry, PinRootOutcome,
    };

    struct RacingEpochCoordinator<'a> {
        inner: &'a mut MockCoordinator,
        force_mismatch: Option<ManifestId>,
        fetch_calls: Cell<usize>,
        stale_head: ManifestId,
    }

    impl Coordinator for RacingEpochCoordinator<'_> {
        fn pin_roots(
            &mut self,
            session: &CoordinatorSession,
            entries: &[PinRootEntry],
        ) -> Result<Vec<PinRootOutcome>, CoordinatorError> {
            if let Some(head) = self.force_mismatch.take() {
                return Ok(entries
                    .iter()
                    .map(|_| PinRootOutcome::HeadMismatch {
                        current_head: Some(head),
                    })
                    .collect());
            }
            self.inner.pin_roots(session, entries)
        }
        fn acquire_writer(
            &mut self,
            session: &CoordinatorSession,
            lineage_id: LineageId,
            expected_head: Option<ManifestId>,
        ) -> Result<u64, CoordinatorError> {
            self.inner
                .acquire_writer(session, lineage_id, expected_head)
        }
        fn fork(
            &mut self,
            session: &CoordinatorSession,
            source_lineage: LineageId,
            forked_manifest: ManifestId,
            new_lineage_id: LineageId,
        ) -> Result<u64, CoordinatorError> {
            self.inner
                .fork(session, source_lineage, forked_manifest, new_lineage_id)
        }
        fn get_lineage(&self, _lineage_id: LineageId) -> Option<LineageSnapshot> {
            None
        }
        fn fetch_lineage(
            &mut self,
            lineage_id: LineageId,
        ) -> Result<Option<LineageSnapshot>, CoordinatorError> {
            let n = self.fetch_calls.get() + 1;
            self.fetch_calls.set(n);
            let mut snap = self
                .inner
                .fetch_lineage(lineage_id)?
                .expect("lineage exists");
            snap.head = Some(self.stale_head);
            // Call 1 returns epoch 1; any second call would return bumped epoch 2!
            snap.writer_epoch = if n == 1 { 1 } else { 2 };
            Ok(Some(snap))
        }
    }

    let mut rng = TestRng(0x16B0_00F5);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let mut env = AttestEnv::new(&mut rng);
    env.kms
        .seed_dek("tenant-a", "dek-v1", [0x57u8; PACKFILE_DEK_LEN])
        .unwrap();

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
        &identity,
    )
    .unwrap();
    let mut crypto = VolumeCrypto::new(TenantDekTable::new());
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    env.release_deks_into(
        &identity,
        &mut service,
        &mut crypto,
        &["tenant-a"],
        false,
        &mut rng,
        [0xE1u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0xE2u8; 32], 1_000);
    let lin = [0xE3u8; 16];
    let ep1 = acquire_epoch_for(&mut coordinator, &identity, &coord_session, lin, &mut rng);
    assert_eq!(ep1, 1);
    let layout = test_layout(128);
    service
        .register_agent(
            &ctx,
            &mut crypto,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                lin,
                1,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                ep1,
            )
            .unwrap(),
        )
        .unwrap();

    let mut fs = format_fs(layout, [0x63u8; 32]);
    let mut step = new_step(lin, fs.pool().curr_txg());
    let arena = frame.clone_agent_arena(1).unwrap();
    let mut tail = 0u32;

    write_file(&mut fs, b"doc", b"v0", 10);
    let CheckpointAck::Committed { ack: a0, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20, true)
        .unwrap()
    else {
        panic!();
    };
    let enc0 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 0, &a0);
    let rep0 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc0.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    let m0 = rep0.published[0].manifest_id;
    for r in drain_p2g_releases(&arena, &mut tail) {
        step.apply_snap_release(r, fs.pool_mut()).unwrap();
    }

    write_file(&mut fs, b"doc", b"v1", 30);
    let CheckpointAck::Committed { ack: a1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 40, true)
        .unwrap()
    else {
        panic!();
    };
    let enc1 = fs.io().encrypt_snapshot_with(&mut crypto, 1);
    push_g2p_ack(&arena, 1, &a1);
    let mut racing = RacingEpochCoordinator {
        inner: &mut coordinator,
        force_mismatch: Some(m0),
        fetch_calls: Cell::new(0),
        stale_head: m0,
    };
    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            &mut crypto,
            |_| Ok(enc1.clone()),
            &mut store,
            &mut racing,
            &coord_session,
            &mut rng,
            1_050,
        )
        .unwrap();
    assert_eq!(
        racing.fetch_calls.get(),
        1,
        "HeadMismatch recovery must issue strictly 1 fetch_lineage RPC and reuse that snapshot"
    );
    assert!(rep1.agent_errors.is_empty());
}

#[test]
fn failing_entropy_prevents_boot_identity() {
    struct FailingEntropy;
    impl EntropySource for FailingEntropy {
        fn fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), partition0_io::IdentityError> {
            Err(partition0_io::IdentityError::EntropyFailed)
        }
    }

    let mut rng = FailingEntropy;
    let err = BootIdentity::generate(&mut rng).expect_err("must fail closed when entropy fails");
    assert_eq!(err, partition0_io::IdentityError::EntropyFailed);
}
