//! End-to-end integration tests for `CK11-checkpoint-service`.
//!
//! Proves (`docs/skyuos-design.md` §6.3, §6.5, §8.1):
//! 1. Full Partition 0 worker tick via `WorkerContext::run_tick_hook` +
//!    `CheckpointServiceHook`: KMS HPKE DEK release -> `TenantDekTable` ->
//!    `EV_SNAP_DOORBELL` -> guest commit & `SnapAck` -> encrypted block reads
//!    through `VolumeCrypto<TenantDekTable>` -> `CheckpointStreamer` ->
//!    `CheckpointPublisher` -> `PinBatcher` -> attested `Coordinator` ->
//!    `SnapRelease` -> `CK09` `restore_checkpoint` byte-for-byte match
//!    (including a second incremental checkpoint).
//! 2. Mandatory key binding: Coordinator (`P0CoordV1`) binds the exact same
//!    `BootIdentity` signing public key (`instance_key`) that KMS (`P0KmsV1`)
//!    attested, under distinct domain tags, and cross-protocol evidence replay
//!    plus wrong-identity sessions fail closed.
//! 3. Evict vs destroy isolation: `evict_tenant_dek` skips/releases cleanly
//!    without retiring `key_id` or poisoning other tenants (and recovers on
//!    re-release); `remove_tenant_dek` permanently retires `key_id` in memory
//!    (`DekRollbackRejected`) while other tenants remain unaffected.
//! 4. `SnapAck::Skipped`, two-hold cap on real `SnapFs` + `CheckpointStep`,
//!    and `SnapRevoke` draining to `SnapRelease(Cancelled)`.
//! 5. Multi-tenant packfile isolation (zero mixing across tenants) and safe
//!    `PartialUpload` retry using the exact same sealed ciphertext.
//! 6. `halt_and_zeroize` halts volume reads (zeroizing caller buffers),
//!    doorbells, KMS installs, and service ticks.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use ckpt_types::ManifestId;
use frame_api::UntypedSliceOps;
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, snap_ctrl_p2g_slot_offset, SnapAck, SnapCommitAckNotice,
    SnapRelease, SnapReleaseOutcome, SnapRevoke, SnapRevokeReason, EV_SNAP_DOORBELL,
    SNAP_CTRL_G2P_RING, SNAP_CTRL_G2P_SLOT_SIZE, SNAP_CTRL_P2G_RING, SNAP_REVOKE_LEN,
};
use partition0_io::{
    build_coord_attest_request, execute_signed_acquire_writer, prepare_acquire_writer,
    prepare_coord_attestation_req, restore_checkpoint, verify_coordinator_session_binding, AgentId,
    AttestationProtocolTag, BlockIoReader, BootIdentity, CheckpointService,
    CheckpointServiceConfig, CheckpointServiceError, CheckpointServiceHook, Coordinator,
    CoordinatorGrantSigner, CoordinatorSession, EncryptedVolumeReader, EntropySource,
    EvidencePolicy, IdentityError, KmsClient, KmsClientError, KmsError, LaunchDigest, LineageId,
    MockCoordAttestationVerifier, MockCoordinator, MockKms, MockObjectStore, ObjectStore,
    ObjectStoreError, PackfileError, PackfileReader, RestoreConfig, ServiceAgentConfig,
    TenantDekTable, TenantId, TestEvidenceSigner, TestEvidenceVerifier, VerificationError,
    VolumeBlockReader, VolumeCrypto, VolumeCryptoError, WorkerContext, COORD_POP_TRANSCRIPT_DOMAIN,
    PACKFILE_DEK_LEN,
};
use snapfs_core::{
    validate_block_range, BlockId, BlockIo, BlockIoError, CheckpointAck, CheckpointStep,
    CreateAttrs, FsError, FsOps, ObjHandle, PoolLayout, SnapFs, Txg, BLOCK_SIZE,
    DEFAULT_LOG_BLOCKS,
};

const G2P_HEAD_OFF: usize = SNAP_CTRL_G2P_RING.offset;
const P2G_HEAD_OFF: usize = SNAP_CTRL_P2G_RING.offset;
const P2G_TAIL_OFF: usize = SNAP_CTRL_P2G_RING.offset + 4;

/// Deterministic SplitMix64 entropy source for tests only.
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

/// Simple in-memory 4 KiB block device implementing `snapfs_core::BlockIo` and
/// `partition0_io::VolumeBlockReader`.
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

fn write_g2p_ack(arena: &MockArenaView, slot_idx: u32, ack: &SnapAck) -> u32 {
    let off = snap_ctrl_g2p_slot_offset(slot_idx);
    arena.write_bytes(off, &ack.encode().unwrap()).unwrap();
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

/// Shared attestation fixture mirroring real separate KMS (`P0KmsV1`) and
/// Coordinator (`P0CoordV1`) verifiers anchored to one `TestEvidenceSigner`.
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

        let kms_policy = EvidencePolicy {
            expected_domain_tag: AttestationProtocolTag::P0KmsV1,
            expected_launch_digest: launch_digest,
            min_tcb_version: 2,
        };
        let coord_policy = EvidencePolicy {
            expected_domain_tag: AttestationProtocolTag::P0CoordV1,
            expected_launch_digest: launch_digest,
            min_tcb_version: 2,
        };
        let kms = MockKms::new(
            TestEvidenceVerifier::new(*evidence_signer.public_key(), kms_policy).unwrap(),
            *grant_signer.public_key(),
        )
        .expect("mock kms");
        let coord_verifier = MockCoordAttestationVerifier::new(
            TestEvidenceVerifier::new(*evidence_signer.public_key(), coord_policy).unwrap(),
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
    fn release_deks_into_service(
        &mut self,
        identity: &BootIdentity,
        service: &mut CheckpointService,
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
        let kms_client = KmsClient::new(identity);
        let mut kms_session = kms_client.start_session(issued.nonce, exporter);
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
            .install_kms_deks(&mut kms_session, &envelopes, rotate)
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
    let lease = execute_signed_acquire_writer(
        coordinator,
        &prepared.signed_request,
        session.instance_key(),
        &nonce,
        prepared.head_seq(),
        prepared.origin(),
    )
    .unwrap();
    lease.writer_epoch()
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
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    // 1. KMS release -> TenantDekTable, and Coordinator attested session.
    env.release_deks_into_service(
        &identity,
        &mut service,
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
    assert_eq!(epoch, 1);

    let layout = test_layout(256);
    let agent_id = AgentId(1);
    let tenant_id = TenantId::new("tenant-a").unwrap();
    let volume_id = 101u64;
    let manifest_prefix = "tenants/a/manifests";
    service
        .register_agent(
            &ctx,
            ServiceAgentConfig::new(
                agent_id,
                tenant_id,
                lineage,
                volume_id,
                layout,
                "tenants/a/agent-1",
                manifest_prefix,
                epoch,
            )
            .unwrap(),
        )
        .unwrap();

    // 2. Guest creates SnapFs volume and writes v1 payload.
    let mut fs = format_fs(layout, [0x33u8; 32]);
    let payload_v1 = b"CK11 end-to-end encrypted checkpoint v1 payload!".repeat(64);
    write_file(&mut fs, b"hello.bin", &payload_v1, 10_000);
    let mut step = new_step(lineage, fs.pool().curr_txg());
    let mut p2g_tail = 0u32;
    let arena = frame.clone_agent_arena(1).unwrap();

    // 3. First tick at t=1000ms injects EV_SNAP_DOORBELL via WorkerTickHook.
    let mut backing_opt: Option<MemIo> = None;
    {
        let mut hook = CheckpointServiceHook {
            service: &mut service,
            frame: &mut frame,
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

    // 4. Guest commits TXG and posts SnapAck + SnapCommitAckNotice.
    let CheckpointAck::Committed { ack: ack1, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 20_000, true)
        .unwrap()
    else {
        panic!("expected Committed ack1");
    };
    let enc_v1 = fs
        .io()
        .encrypt_snapshot_with(service.volume_crypto_mut(), volume_id);
    // Confirm ciphertext actually differs from plaintext.
    assert_ne!(enc_v1.blocks[0], fs.io().blocks[0]);
    backing_opt = Some(enc_v1);

    let off1 = write_g2p_ack(&arena, 0, &ack1);
    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: off1,
    });

    // 5. Next tick at t=1005ms (within 25ms interval: doorbell gated!) streams,
    //    releases hold, publishes, pins, and updates streamer BaseRecord.
    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            |_| Ok(backing_opt.clone().unwrap()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_005,
        )
        .unwrap();
    assert!(!rep1.doorbell_tick_fired);
    assert!(rep1.agent_errors.is_empty(), "{:?}", rep1.agent_errors);
    assert_eq!(rep1.published.len(), 1);
    let m0 = rep1.published[0].manifest_id;
    assert_eq!(rep1.confirmed_pins.len(), 1);
    assert_eq!(rep1.confirmed_pins[0].identity.manifest_id, m0);
    assert_eq!(rep1.confirmed_pins[0].identity.seq, 0);

    // Confirm SnapRelease(Staged) reached the guest and cleared its hold.
    let releases1 = drain_p2g_releases(&arena, &mut p2g_tail);
    assert_eq!(releases1.len(), 1);
    assert_eq!(releases1[0].outcome, SnapReleaseOutcome::Staged);
    assert_eq!(releases1[0].hold_id, ack1.hold_id);
    step.apply_snap_release(releases1[0], fs.pool_mut())
        .unwrap();
    assert_eq!(
        service
            .streamer()
            .base_record(agent_id)
            .unwrap()
            .unwrap()
            .manifest_id,
        m0
    );

    // 6. CK09 restore of seq 0 matches byte-for-byte.
    let restored_v1 = restore_and_read(
        &mut store,
        manifest_prefix,
        m0,
        "tenant-a",
        &dek_a,
        lineage,
        layout,
        b"hello.bin",
    );
    assert_eq!(restored_v1, payload_v1);

    // 7. Second checkpoint at t=1030ms (doorbell interval elapsed) runs INCREMENTAL!
    let payload_v2 = b"CK11 incremental checkpoint v2 update!".repeat(40);
    write_file(&mut fs, b"hello.bin", &payload_v2, 30_000);
    let CheckpointAck::Committed { ack: ack2, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 40_000, true)
        .unwrap()
    else {
        panic!("expected Committed ack2");
    };
    let enc_v2 = fs
        .io()
        .encrypt_snapshot_with(service.volume_crypto_mut(), volume_id);
    let off2 = write_g2p_ack(&arena, 1, &ack2);
    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: off2,
    });

    let rep2 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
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
    assert_eq!(rep2.published.len(), 1);
    let m1 = rep2.published[0].manifest_id;
    assert_eq!(rep2.published[0].manifest.base, Some(m0));
    assert_eq!(rep2.published[0].manifest.seq, 1);
    assert_eq!(service.streamer().metrics().incremental_sends, 1);
    assert_eq!(rep2.confirmed_pins.len(), 1);
    assert_eq!(rep2.confirmed_pins[0].identity.manifest_id, m1);

    let releases2 = drain_p2g_releases(&arena, &mut p2g_tail);
    assert_eq!(releases2.len(), 1);
    assert_eq!(releases2[0].outcome, SnapReleaseOutcome::Staged);
    step.apply_snap_release(releases2[0], fs.pool_mut())
        .unwrap();

    let restored_v2 = restore_and_read(
        &mut store,
        manifest_prefix,
        m1,
        "tenant-a",
        &dek_a,
        lineage,
        layout,
        b"hello.bin",
    );
    assert_eq!(restored_v2, payload_v2);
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

    // Distinct domain tags enforced.
    assert_ne!(
        AttestationProtocolTag::P0KmsV1.domain_tag(),
        AttestationProtocolTag::P0CoordV1.domain_tag()
    );
    assert_ne!(
        COORD_POP_TRANSCRIPT_DOMAIN,
        b"skyuos/p0-kms-pop/v1".as_slice()
    );

    // Mint valid KMS evidence (P0KmsV1) and valid Coord evidence (P0CoordV1).
    let kms_exporter = [0x21u8; 32];
    let coord_exporter = [0x22u8; 32];
    let kms_nonce = env.kms.issue_nonce(&mut rng, 100, 10_000).unwrap();
    let kms_client = KmsClient::new(&identity_a);
    let mut kms_session = kms_client.start_session(kms_nonce.nonce, kms_exporter);
    let kms_report_data = kms_session.report_data().unwrap();
    let kms_evidence = env
        .evidence_signer
        .sign_evidence(
            AttestationProtocolTag::P0KmsV1,
            env.launch_digest,
            2,
            false,
            false,
            kms_report_data,
        )
        .unwrap();

    let coord_nonce = env
        .coord_verifier
        .issue_nonce(&mut rng, 100, 10_000)
        .unwrap();
    let coord_att_req =
        prepare_coord_attestation_req(&identity_a, coord_nonce.nonce, coord_exporter).unwrap();
    let coord_report_data = identity_a
        .report_data(
            AttestationProtocolTag::P0CoordV1,
            &coord_att_req.nonce,
            &coord_att_req.tls_exporter,
        )
        .unwrap();
    let coord_evidence = env
        .evidence_signer
        .sign_evidence(
            AttestationProtocolTag::P0CoordV1,
            env.launch_digest,
            2,
            false,
            false,
            coord_report_data,
        )
        .unwrap();

    // 1. Replay KMS evidence (P0KmsV1) into Coordinator verifier -> REJECTED.
    let replayed_coord_req = build_coord_attest_request(
        &identity_a,
        coord_nonce.nonce,
        &coord_exporter,
        kms_evidence.clone(),
    )
    .unwrap();
    assert_eq!(
        env.coord_verifier
            .verify_and_open_session(&replayed_coord_req, &coord_exporter, 100),
        Err(partition0_io::CoordAttestError::EvidenceRejected(
            VerificationError::DomainTagMismatch {
                expected: AttestationProtocolTag::P0CoordV1,
                actual: AttestationProtocolTag::P0KmsV1,
            }
        ))
    );

    // 2. Replay Coord evidence (P0CoordV1) into KMS -> REJECTED.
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

    // 3. Valid KMS + Coord sessions bind the EXACT SAME BootIdentity signing key.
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
        service.install_kms_deks(&mut kms_session, &envelopes, false),
        Ok(1)
    );

    // 4. Different BootIdentity rejected by verify_key_binding, install_kms_deks, and worker_tick.
    let coord_session_b = env.open_coord_session(&identity_b, &mut rng, [0x77u8; 32], 200);
    assert_eq!(
        service.verify_key_binding(&kms_session, &coord_session_b),
        Err(CheckpointServiceError::InstanceKeyMismatch)
    );
    let kms_client_b = KmsClient::new(&identity_b);
    let mut kms_session_b = kms_client_b.start_session([0x99u8; 32], [0x88u8; 32]);
    assert_eq!(
        service.install_kms_deks(&mut kms_session_b, &envelopes, false),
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
    let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    env.release_deks_into_service(
        &identity,
        &mut service,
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

    // Evict tenant A's DEK (idle unload, NOT permanent retirement).
    assert!(service.evict_tenant_dek("tenant-a"));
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
    let enc_b = fs_b
        .io()
        .encrypt_snapshot_with(service.volume_crypto_mut(), 2);

    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: write_g2p_ack(&arena_a, 0, &ack_a1),
    });
    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 2,
        reserved: 0,
        ack_dma_off: write_g2p_ack(&arena_b, 0, &ack_b1),
    });

    let rep = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            |id| match id.0 {
                2 => Ok(enc_b.clone()),
                _ => panic!("should not open evicted tenant volume"),
            },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            2_000,
        )
        .unwrap();

    // Doorbell only injected for live tenant B.
    assert_eq!(rep.doorbells_sent, vec![AgentId(2)]);
    // Tenant A fails closed with UnknownTenant and receives SnapRelease(Error).
    assert_eq!(rep.agent_errors.len(), 1);
    assert_eq!(rep.agent_errors[0].0, AgentId(1));
    assert!(matches!(
        rep.agent_errors[0].1,
        CheckpointServiceError::Kms(KmsClientError::UnknownTenant)
    ));
    let rel_a1 = drain_p2g_releases(&arena_a, &mut tail_a);
    assert_eq!(rel_a1.len(), 1);
    assert_eq!(rel_a1[0].outcome, SnapReleaseOutcome::Error);
    step_a
        .apply_snap_release(rel_a1[0], fs_a.pool_mut())
        .unwrap();

    // Tenant B succeeded unaffected and restores byte-for-byte!
    assert_eq!(rep.published.len(), 1);
    assert_eq!(rep.published[0].agent_id, AgentId(2));
    assert_eq!(rep.confirmed_pins.len(), 1);
    let rel_b1 = drain_p2g_releases(&arena_b, &mut tail_b);
    assert_eq!(rel_b1[0].outcome, SnapReleaseOutcome::Staged);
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

    // Re-releasing tenant A's evicted (dek-a-v1, same bytes) SUCCEEDS.
    env.release_deks_into_service(
        &identity,
        &mut service,
        &["tenant-a"],
        false,
        &mut rng,
        [0x14u8; 32],
        3_000,
    );
    let enc_a = fs_a
        .io()
        .encrypt_snapshot_with(service.volume_crypto_mut(), 1);
    let CheckpointAck::Committed { ack: ack_a2, .. } = fs_a
        .checkpoint_for_send_with_step(&mut step_a, 4_000, true)
        .unwrap()
    else {
        panic!("expected ack_a2");
    };
    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: write_g2p_ack(&arena_a, 1, &ack_a2),
    });
    let rep2 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            |_| Ok(enc_a.clone()),
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            2_030,
        )
        .unwrap();
    assert!(rep2.agent_errors.is_empty());
    assert_eq!(rep2.published.len(), 1);
    assert_eq!(
        restore_and_read(
            &mut store,
            "tenants/a/manifests",
            rep2.published[0].manifest_id,
            "tenant-a",
            &dek_a,
            lin_a,
            layout,
            b"a.txt",
        ),
        data_a
    );
    let rel_a2 = drain_p2g_releases(&arena_a, &mut tail_a);
    step_a
        .apply_snap_release(rel_a2[0], fs_a.pool_mut())
        .unwrap();

    // Now DESTROY tenant A's DEK via remove_tenant_dek (permanently retires dek-a-v1 in memory).
    assert!(service.remove_tenant_dek("tenant-a"));
    // Attempting to reinstall dek-a-v1 must fail with DekRollbackRejected.
    let issued = env
        .kms
        .issue_nonce(&mut rng, 5_000, 60_000_000_000)
        .unwrap();
    let kms_client = KmsClient::new(&identity);
    let mut sess = kms_client.start_session(issued.nonce, [0x15u8; 32]);
    let report_data = sess.report_data().unwrap();
    let evidence = env
        .evidence_signer
        .sign_evidence(
            AttestationProtocolTag::P0KmsV1,
            env.launch_digest,
            2,
            false,
            false,
            report_data,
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
        service.install_kms_deks(&mut sess, &envs, false),
        Err(CheckpointServiceError::Kms(
            KmsClientError::DekRollbackRejected
        ))
    );
    // Tenant A volume decrypt fails closed while tenant B remains intact.
    let mut buf = [0u8; BLOCK_SIZE];
    assert_eq!(
        service.volume_crypto().decrypt_blocks(1, 0, &mut buf),
        Err(VolumeCryptoError::KeyUnavailable { volume_id: 1 })
    );
    assert!(service
        .volume_crypto()
        .decrypt_blocks(2, 0, &mut buf)
        .is_ok());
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
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    env.release_deks_into_service(
        &identity,
        &mut service,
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

    // 1. Real two-hold cap on SnapFs: 1st & 2nd commit succeed, 3rd returns Skipped!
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
        panic!("expected Skipped at two-hold cap");
    };

    // Deliver Skipped notice through worker_tick -> handled cleanly with zero errors.
    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: write_g2p_ack(&arena, 0, &skipped_ack),
    });
    let rep_skip = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            |_| -> Result<MemIo, BlockIoError> { panic!("skipped ack must not read volume") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_000,
        )
        .unwrap();
    assert!(rep_skip.agent_errors.is_empty());
    assert_eq!(rep_skip.skipped_acks, vec![AgentId(1)]);
    assert_eq!(service.metrics().acks_skipped, 1);

    // 2. Push SnapRevoke for a1 onto SNAP_CTRL_G2P_RING.
    push_g2p_revoke(
        &arena,
        0,
        &SnapRevoke {
            reason: SnapRevokeReason::ReserveExceeded,
            hold_id: a1.hold_id,
        },
    );
    let rep_rev = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            |_| -> Result<MemIo, BlockIoError> { panic!("revoke must not read volume") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_005,
        )
        .unwrap();
    assert!(
        rep_rev.agent_errors.is_empty(),
        "{:?}",
        rep_rev.agent_errors
    );
    assert_eq!(rep_rev.revokes_handled, vec![(AgentId(1), a1.hold_id)]);

    let rels = drain_p2g_releases(&arena, &mut tail);
    assert_eq!(rels.len(), 1);
    assert_eq!(rels[0].outcome, SnapReleaseOutcome::Cancelled);
    assert_eq!(rels[0].hold_id, a1.hold_id);
    step.apply_snap_release(rels[0], fs.pool_mut()).unwrap();

    // 3. Stale ack for revoked hold_id is rejected cleanly.
    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: write_g2p_ack(&arena, 1, &a1),
    });
    let rep_stale = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            |_| -> Result<MemIo, BlockIoError> { panic!("revoked hold ack must not read volume") },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_010,
        )
        .unwrap();
    assert_eq!(rep_stale.agent_errors.len(), 1);
    assert_eq!(rep_stale.published.len(), 0);

    // 4. With hold a1 released, a2 still sits under the cap; committing a3 now succeeds!
    let CheckpointAck::Committed { ack: a3, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 40, true)
        .unwrap()
    else {
        panic!("expected a3 after releasing revoked hold a1");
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

    let mut service = CheckpointService::from_identity(
        CheckpointServiceConfig::with_tick_interval_ms(20).unwrap(),
        &identity,
    )
    .unwrap();
    let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    env.release_deks_into_service(
        &identity,
        &mut service,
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
    let enc_a = fs_a
        .io()
        .encrypt_snapshot_with(service.volume_crypto_mut(), 10);
    let enc_b = fs_b
        .io()
        .encrypt_snapshot_with(service.volume_crypto_mut(), 20);

    // Inject one-shot PartialUpload on the first put_object (tenant A's packfile).
    store.fail_next_put(ObjectStoreError::PartialUpload);

    let arena_a = frame.clone_agent_arena(1).unwrap();
    let arena_b = frame.clone_agent_arena(2).unwrap();
    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 1,
        reserved: 0,
        ack_dma_off: write_g2p_ack(&arena_a, 0, &ack_a),
    });
    frame.snap_commit_acks.push_back(SnapCommitAckNotice {
        partition_id: 2,
        reserved: 0,
        ack_dma_off: write_g2p_ack(&arena_b, 0, &ack_b),
    });

    let rep1 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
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

    // Agent 1 hit PartialUpload and kept exact staged ciphertext for retry;
    // agent 2 succeeded immediately.
    assert!(service.has_pending_publish(AgentId(1)));
    assert!(!service.has_pending_publish(AgentId(2)));
    assert_eq!(coordinator.get_lineage(lin_a).unwrap().head, None);
    assert!(coordinator.get_lineage(lin_b).unwrap().head.is_some());
    assert_eq!(rep1.published.len(), 1);
    assert_eq!(rep1.published[0].agent_id, AgentId(2));

    // Next tick retries agent 1's exact staged ciphertext and pins it cleanly.
    let rep2 = service
        .worker_tick(
            &mut ctx,
            &mut frame,
            |_| -> Result<MemIo, BlockIoError> {
                panic!("retry must reuse staged ciphertext without re-reading volume")
            },
            &mut store,
            &mut coordinator,
            &coord_session,
            &mut rng,
            1_025,
        )
        .unwrap();
    assert!(!service.has_pending_publish(AgentId(1)));
    assert_eq!(rep2.published.len(), 1);
    assert_eq!(rep2.published[0].agent_id, AgentId(1));
    assert_eq!(
        coordinator.get_lineage(lin_a).unwrap().head,
        Some(rep2.published[0].manifest_id)
    );

    // Inspect EVERY packfile in MockObjectStore: strict single-tenant isolation!
    let mut pack_count_a = 0usize;
    let mut pack_count_b = 0usize;
    let mut seen_tenants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for key in store.keys() {
        if !key.contains("/pack-") {
            continue;
        }
        let bytes = store.get_object(&key).unwrap();
        if key.starts_with("tenants/a/") {
            let reader = PackfileReader::open_unverified(&bytes, &tenant_a, &dek_a).unwrap();
            let _ = reader.read_all_extents().unwrap();
            assert!(matches!(
                PackfileReader::open_unverified(&bytes, &tenant_b, &dek_b),
                Err(PackfileError::TenantMismatch | PackfileError::AuthFailed)
            ));
            seen_tenants
                .entry(key)
                .or_default()
                .insert("tenant-a".to_string());
            pack_count_a += 1;
        } else if key.starts_with("tenants/b/") {
            let reader = PackfileReader::open_unverified(&bytes, &tenant_b, &dek_b).unwrap();
            let _ = reader.read_all_extents().unwrap();
            assert!(matches!(
                PackfileReader::open_unverified(&bytes, &tenant_a, &dek_a),
                Err(PackfileError::TenantMismatch | PackfileError::AuthFailed)
            ));
            seen_tenants
                .entry(key)
                .or_default()
                .insert("tenant-b".to_string());
            pack_count_b += 1;
        } else {
            panic!("unexpected pack key: {key}");
        }
    }
    assert!(pack_count_a >= 1 && pack_count_b >= 1);
    for (key, tenants) in seen_tenants {
        assert_eq!(tenants.len(), 1, "packfile {key} mixed tenants");
    }

    // Both restore byte-for-byte.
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
    let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
    let mut frame = MockP0Frame::with_arena_size(0, 1, 0x10_000).unwrap();
    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    env.release_deks_into_service(
        &identity,
        &mut service,
        &["tenant-a"],
        false,
        &mut rng,
        [0x51u8; 32],
        1_000,
    );
    let coord_session = env.open_coord_session(&identity, &mut rng, [0x52u8; 32], 1_000);
    let layout = test_layout(64);
    service
        .register_agent(
            &ctx,
            ServiceAgentConfig::new(
                AgentId(1),
                TenantId::new("tenant-a").unwrap(),
                [0x61u8; 16],
                42,
                layout,
                "tenants/a/agent-1",
                "tenants/a/manifests",
                1,
            )
            .unwrap(),
        )
        .unwrap();

    let mut backing = MemIo::new(4);
    backing.blocks[0].fill(0xEE);

    // Halt and zeroize everything.
    service.halt_and_zeroize();
    assert!(service.is_halted());

    // EncryptedVolumeReader fails closed AND zeroizes caller buffer.
    let mut out = [0xFFu8; BLOCK_SIZE];
    {
        let mut reader =
            EncryptedVolumeReader::new(BlockIoReader(&mut backing), service.volume_crypto(), 42);
        assert_eq!(
            reader.read_blocks(BlockId::new(0), &mut out),
            Err(BlockIoError::IoError)
        );
        assert_eq!(reader.last_error(), Some(VolumeCryptoError::CryptoHalted));
    }
    assert!(out.iter().all(|&b| b == 0));

    // Doorbells and ticks fail closed with CryptoHalted.
    assert_eq!(
        service.inject_doorbells(&mut ctx, &mut frame),
        Err(CheckpointServiceError::Crypto(
            VolumeCryptoError::CryptoHalted
        ))
    );
    assert_eq!(
        service.worker_tick(
            &mut ctx,
            &mut frame,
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

    // Post-halt KMS installs and registrations fail closed with TableHalted.
    let mut kms_session = KmsClient::new(&identity).start_session([0x11u8; 32], [0x22u8; 32]);
    assert_eq!(
        service.install_kms_deks(&mut kms_session, &[], false),
        Err(CheckpointServiceError::TableHalted)
    );
}
