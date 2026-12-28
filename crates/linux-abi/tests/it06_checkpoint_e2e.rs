//! `IT06-checkpoint-e2e` end-to-end integration tests joining:
//! `AgentKernel` (`LX17`) <-> shared DMA `SNAP_CTRL_G2P_RING`/`SNAP_CTRL_P2G_RING`
//! <-> `BlockHarvester<TenantDekTable>` <-> `CheckpointService` (`CK11`)
//! <-> `HarvesterVolumeReader` (real `P0Frame` bounce I/O over encrypted disk)
//! <-> `CK09` `restore_checkpoint` <-> `MockObjectStore` <-> `MockCoordinator`.
//!
//! Covers:
//! 1. Full (`seq = 0`) + incremental (`seq = 1`) checkpoint -> restore into fresh
//!    volume + fresh `AgentKernel` -> `AcquireWriter` resume (`epoch 1 -> 2`) ->
//!    stale-writer `FencedEpoch` rejection -> `open_readonly` + read-only
//!    `AgentKernel` denying writes and emitting `SnapAckStatus::Skipped`.
//! 2. `Fork` across two independent instances (`instance_a`, `instance_b`) with
//!    distinct `BootIdentity` keys, divergent mutations on each, independent
//!    checkpoints, and isolated restores (parent intact, zero cross-lineage leaks).
//! 3. Adversarial fail-closed cases:
//!    - tampered packfile ciphertext fails closed (clean target uberblock rings)
//!    - tampered manifest fails closed (clean target uberblock rings)
//!    - unpinned uploaded checkpoint objects are ignored on restore
//!    - `SnapRevoke` (`ReserveExceeded`) from real `AgentKernel` (`hold_reserve_blocks = 1`)
//!      releases revoked hold, blocks delayed replay, and allows subsequent
//!      checkpoints to succeed; plus explicit base-clear recovery while an
//!      ambiguous (`attempts > 0`) pin is in flight preserves retry safety and
//!      falls back cleanly to a full checkpoint.
//!
//! Test 3 (live `CK13` TLS 1.3 `CoordinatorClient` <-> `CoordServerDispatcher`)
//! lives in `crates/partition0-io/tests/it06_coord_tls_e2e.rs` so `Cargo.toml`
//! and `crates/partition0-io/src/*` remain untouched.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use frame_api::{EventMask, FrameError, P0Frame, UntypedSliceOps, VerifiedFrame};
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use frame_mock::{MockConfig, MockFrame};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, BootInfo, BounceIoComp, HvStatus, SnapAck, SnapAckStatus,
    SnapCommitAckNotice, SnapCtrlRingHeader, SnapRevokeReason, EV_VIRTIO_BLK, INIT_CMDLINE_MAX,
    SNAP_CTRL_G2P_RING, SNAP_CTRL_G2P_SLOT_SIZE, VIRTIO_BLK_DATA, VIRTIO_BLK_RING,
};
use linux_abi::agent_kernel::{AgentKernel, AgentKernelConfig};
use linux_abi::misc_syscalls::{EntropyError, EntropyMode, EntropySource as LinuxEntropySource};
use partition0_io::{
    build_coord_attest_request, execute_signed_acquire_writer, fetch_and_verify_chain,
    fork_from_checkpoint, open_readonly, prepare_acquire_writer, prepare_coord_attestation_req,
    restore_checkpoint, AgentId, AttestationProtocolTag, BlkBackend, BlockHarvester, BootIdentity,
    CheckpointService, CheckpointServiceConfig, CheckpointTickReport, Coordinator,
    CoordinatorError, CoordinatorFault, CoordinatorGrantSigner, CoordinatorSession,
    DeviceSplitRing, EntropySource, EvidencePolicy, FixedKeyTestProvider, HarvesterConfig,
    IdentityError, KmsClient, LaunchDigest, LineageId, MockCoordAttestationVerifier,
    MockCoordinator, MockKms, MockObjectStore, ObjectStore, PinRootEntry, PinRootOutcome,
    PinTerminalReason, RestoreConfig, RestoreError, ServiceAgentConfig, TenantDekTable, TenantId,
    TestEvidenceSigner, TestEvidenceVerifier, UpstreamBlkConfig, UpstreamBlkDriver, VolumeCrypto,
    VolumeExtent, VolumeTable, DEFAULT_HARVESTER_READ_MAX_POLLS, PACKFILE_DEK_LEN,
    VIRTIO_BLK_F_CONFIG_WCE, VIRTIO_BLK_F_FLUSH,
};
use snapfs_core::{
    decode_g2p_slot, BlockId, BlockIo, BlockIoError, CreateAttrs, FsError, FsOps, G2pRecord,
    PoolLayout, SnapFs, BLOCK_SIZE, SECTORS_PER_BLOCK, SECTOR_SIZE,
};

const TOTAL_BLOCKS: u64 = 512;
const LOG_BLOCKS: u64 = 16;
const ARENA_SIZE: usize = 0x10_0000;
const G2P_HEAD_OFF: usize =
    SNAP_CTRL_G2P_RING.offset + core::mem::offset_of!(SnapCtrlRingHeader, head);
const G2P_TAIL_OFF: usize =
    SNAP_CTRL_G2P_RING.offset + core::mem::offset_of!(SnapCtrlRingHeader, tail);
const SNAP_CTRL_G2P_SLOTS: u32 = hv_abi::SNAP_CTRL_G2P_SLOTS as u32;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

// ============================================================================
// Deterministic RNG and minimal static ELF64 builder
// ============================================================================

struct TestRng(u64);

impl TestRng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = if x == 0 { 0x9E37_79B9_7F4A_7C15 } else { x };
        self.0
    }
}

impl EntropySource for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

struct LinuxTestEntropy(u64);

impl LinuxEntropySource for LinuxTestEntropy {
    fn fill_bytes(&mut self, out: &mut [u8], _mode: EntropyMode) -> Result<(), EntropyError> {
        for b in out.iter_mut() {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = ((self.0 >> 32) as u8).max(1);
        }
        Ok(())
    }

    fn reseed(&mut self, seed: [u8; 32]) -> Result<(), linux_abi::Errno> {
        self.0 ^= u64::from_le_bytes(seed[..8].try_into().unwrap());
        Ok(())
    }
}

fn make_static_elf64() -> Vec<u8> {
    let mut elf = vec![0u8; 0x3000];
    let entry = 0x40_1000u64;
    elf[0..4].copy_from_slice(&ELF_MAGIC);
    elf[4] = ELFCLASS64;
    elf[5] = ELFDATA2LSB;
    elf[6] = EV_CURRENT;
    elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&entry.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());

    let p0 = 64usize;
    elf[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    elf[p0 + 4..p0 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    elf[p0 + 8..p0 + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[p0 + 16..p0 + 24].copy_from_slice(&entry.to_le_bytes());
    elf[p0 + 24..p0 + 32].copy_from_slice(&entry.to_le_bytes());
    elf[p0 + 32..p0 + 40].copy_from_slice(&16u64.to_le_bytes());
    elf[p0 + 40..p0 + 48].copy_from_slice(&16u64.to_le_bytes());
    elf[p0 + 48..p0 + 56].copy_from_slice(&4096u64.to_le_bytes());

    let p1 = 64 + 56;
    elf[p1..p1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    elf[p1 + 4..p1 + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
    elf[p1 + 8..p1 + 16].copy_from_slice(&0x2000u64.to_le_bytes());
    elf[p1 + 16..p1 + 24].copy_from_slice(&0x40_2000u64.to_le_bytes());
    elf[p1 + 24..p1 + 32].copy_from_slice(&0x40_2000u64.to_le_bytes());
    elf[p1 + 32..p1 + 40].copy_from_slice(&16u64.to_le_bytes());
    elf[p1 + 40..p1 + 48].copy_from_slice(&16u64.to_le_bytes());
    elf[p1 + 48..p1 + 56].copy_from_slice(&4096u64.to_le_bytes());

    elf[0x1000..0x1010].fill(0x90);
    elf
}

// ============================================================================
// Block devices: MemIo (plaintext restore target) and EncryptedSharedDisk
// ============================================================================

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
        snapfs_core::validate_block_range(self.num_blocks(), start, buf.len())?;
        let count = buf.len() / BLOCK_SIZE;
        for i in 0..count {
            buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]
                .copy_from_slice(&self.blocks[start.0 as usize + i]);
        }
        Ok(())
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        snapfs_core::validate_block_range(self.num_blocks(), start, buf.len())?;
        let count = buf.len() / BLOCK_SIZE;
        for i in 0..count {
            self.blocks[start.0 as usize + i]
                .copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

/// Guest block device that transparently XTS-encrypts/decrypts every 4 KiB block
/// into a shared upstream ciphertext buffer read by `BlockHarvester` bounce I/O.
struct EncryptedSharedDisk {
    upstream: Arc<Mutex<Vec<u8>>>,
    volume_id: u64,
    dek: [u8; PACKFILE_DEK_LEN],
    num_blocks: u64,
    read_only: bool,
}

impl EncryptedSharedDisk {
    fn new(
        upstream: Arc<Mutex<Vec<u8>>>,
        volume_id: u64,
        dek: [u8; PACKFILE_DEK_LEN],
        num_blocks: u64,
        read_only: bool,
    ) -> Self {
        Self {
            upstream,
            volume_id,
            dek,
            num_blocks,
            read_only,
        }
    }

    fn crypto(&self) -> VolumeCrypto<FixedKeyTestProvider> {
        let table = FixedKeyTestProvider::new(self.dek).expect("test DEK provider");
        VolumeCrypto::new(table)
    }

    fn seed_from_plaintext(&mut self, plain: &MemIo) {
        assert_eq!(plain.num_blocks(), self.num_blocks);
        let mut disk = self.upstream.lock().unwrap();
        let mut crypto = self.crypto();
        let mut guard = crypto.open_volume(self.volume_id).unwrap();
        for (i, blk) in plain.blocks.iter().enumerate() {
            let mut enc = *blk;
            guard.encrypt_blocks(i as u64, &mut enc).unwrap();
            let off = i * BLOCK_SIZE;
            disk[off..off + BLOCK_SIZE].copy_from_slice(&enc);
        }
    }
}

impl BlockIo for EncryptedSharedDisk {
    fn num_blocks(&self) -> u64 {
        self.num_blocks
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        snapfs_core::validate_block_range(self.num_blocks, start, buf.len())?;
        let off = (start.0 as usize) * BLOCK_SIZE;
        let len = buf.len();
        {
            let disk = self.upstream.lock().unwrap();
            buf.copy_from_slice(&disk[off..off + len]);
        }
        let mut crypto = self.crypto();
        let mut guard = crypto
            .open_volume(self.volume_id)
            .map_err(|_| BlockIoError::IoError)?;
        guard
            .decrypt_blocks(start.0, buf)
            .map_err(|_| BlockIoError::IoError)
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        if self.read_only {
            return Err(BlockIoError::NotSupported);
        }
        snapfs_core::validate_block_range(self.num_blocks, start, buf.len())?;
        let mut enc = buf.to_vec();
        let mut crypto = self.crypto();
        let mut guard = crypto
            .open_volume(self.volume_id)
            .map_err(|_| BlockIoError::IoError)?;
        guard
            .encrypt_blocks(start.0, &mut enc)
            .map_err(|_| BlockIoError::IoError)?;
        let off = (start.0 as usize) * BLOCK_SIZE;
        let mut disk = self.upstream.lock().unwrap();
        disk[off..off + enc.len()].copy_from_slice(&enc);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

// ============================================================================
// Guest VerifiedFrame sharing the exact MockArenaView owned by MockP0Frame
// ============================================================================

struct SharedAgentFrame {
    inner: MockFrame,
    arena: MockArenaView,
    boot_info: BootInfo,
    agent_id: u16,
    notices: Arc<Mutex<VecDeque<SnapCommitAckNotice>>>,
}

impl SharedAgentFrame {
    fn new(
        agent_id: u16,
        arena: MockArenaView,
        notices: Arc<Mutex<VecDeque<SnapCommitAckNotice>>>,
        total_blocks: u64,
        hold_reserve_blocks: u64,
    ) -> Self {
        let cfg = MockConfig {
            partition_id: u32::from(agent_id),
            kernel_typed_len: 16 * 1024 * 1024,
            user_untyped_len: 16 * 1024 * 1024,
            ..MockConfig::default()
        };
        let inner = MockFrame::new(cfg);
        let mut bi = *inner.boot_info();
        bi.blk_capacity_sectors = total_blocks * (SECTORS_PER_BLOCK as u64);
        bi.hold_reserve_blocks = hold_reserve_blocks;
        bi.init_cmdline = [0u8; INIT_CMDLINE_MAX];
        let cmd = b"/bin/init";
        bi.init_cmdline_len = cmd.len() as u32;
        bi.init_cmdline[..cmd.len()].copy_from_slice(cmd);
        Self {
            inner,
            arena,
            boot_info: bi,
            agent_id,
            notices,
        }
    }
}

impl VerifiedFrame for SharedAgentFrame {
    type UserSpace = <MockFrame as VerifiedFrame>::UserSpace;
    type DmaRegion = MockArenaView;

    fn boot_info(&self) -> &BootInfo {
        &self.boot_info
    }

    fn user_space(&self) -> &Self::UserSpace {
        self.inner.user_space()
    }

    fn user_space_mut(&mut self) -> &mut Self::UserSpace {
        self.inner.user_space_mut()
    }

    fn dma_region(&self) -> &Self::DmaRegion {
        &self.arena
    }

    fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
        &mut self.arena
    }

    fn take_pending_events(&mut self) -> EventMask {
        self.inner.take_pending_events()
    }

    fn set_events_masked(&mut self, masked: bool) {
        self.inner.set_events_masked(masked);
    }

    fn dma_notify(&mut self, dev_queue_mask: u32) {
        self.inner.dma_notify(dev_queue_mask);
    }

    fn arm_timer(&mut self, deadline_ns: u64) {
        self.inner.arm_timer(deadline_ns);
    }

    fn monotonic_ns(&self) -> u64 {
        self.inner.monotonic_ns()
    }

    fn wall_clock_ns(&self) -> u64 {
        self.inner.wall_clock_ns()
    }

    fn halt_until_event(&mut self) {
        self.inner.halt_until_event();
    }

    fn ack_snapshot_commit(&mut self, ack: &SnapAck) -> Result<(), FrameError> {
        let encoded = ack.encode()?;
        let tail = self.arena.load_u32_acquire(G2P_TAIL_OFF)?;
        let head = self.arena.load_u32_acquire(G2P_HEAD_OFF)?;
        if head.wrapping_sub(tail) >= SNAP_CTRL_G2P_SLOTS {
            return Err(FrameError::InvalidState);
        }
        let off = snap_ctrl_g2p_slot_offset(head);
        self.arena.write_bytes(off, &encoded)?;
        self.arena
            .store_u32_release(G2P_HEAD_OFF, head.wrapping_add(1))?;
        self.notices.lock().unwrap().push_back(SnapCommitAckNotice {
            partition_id: self.agent_id,
            reserved: 0,
            ack_dma_off: off as u32,
        });
        Ok(())
    }
}

// ============================================================================
// Helper to clone a MockObjectStore with a single tampered byte
// ============================================================================

fn clone_store_with_tamper(
    src: &mut MockObjectStore,
    corrupt_key: &str,
    offset: usize,
) -> MockObjectStore {
    let mut dst = MockObjectStore::new();
    for key in src.keys() {
        let mut bytes = src.get_object(&key).expect("read object");
        if key == corrupt_key && !bytes.is_empty() {
            let idx = offset.min(bytes.len() - 1);
            bytes[idx] ^= 0x5A;
        }
        dst.put_object(&key, &bytes).expect("put cloned object");
    }
    dst
}

// ============================================================================
// Attestation & live instance stack helpers
// ============================================================================

struct AttestEnv {
    evidence_signer: TestEvidenceSigner,
    launch_digest: LaunchDigest,
    grant_signer: CoordinatorGrantSigner,
    kms: MockKms,
    coord_verifier: MockCoordAttestationVerifier,
}

impl AttestEnv {
    fn new(rng: &mut TestRng) -> Self {
        let evidence_signer = TestEvidenceSigner::generate(rng).unwrap();
        let launch_digest = [0x66u8; 48];
        let grant_signer = CoordinatorGrantSigner::generate(rng).unwrap();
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
        .unwrap();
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
        .unwrap();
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
        rng: &mut TestRng,
        exporter: [u8; 32],
        now_ns: u64,
    ) {
        let issued = self.kms.issue_nonce(rng, now_ns, 60_000_000_000).unwrap();
        let mut kms_session = KmsClient::new(identity).start_session(issued.nonce, exporter);
        let rd = kms_session.report_data().unwrap();
        let ev = self
            .evidence_signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                self.launch_digest,
                2,
                false,
                false,
                rd,
            )
            .unwrap();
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
            .unwrap();
        let req = kms_session
            .build_release_request(ev, tenant_vec, Some(grant))
            .unwrap();
        let envelopes = self
            .kms
            .release_deks_hpke(&req, &exporter, now_ns, rng)
            .unwrap();
        service
            .install_kms_deks(crypto, &mut kms_session, &envelopes, false)
            .unwrap();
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
            .unwrap();
        let att_req = prepare_coord_attestation_req(identity, issued.nonce, exporter).unwrap();
        let rd = identity
            .report_data(
                AttestationProtocolTag::P0CoordV1,
                &att_req.nonce,
                &att_req.tls_exporter,
            )
            .unwrap();
        let ev = self
            .evidence_signer
            .sign_evidence(
                AttestationProtocolTag::P0CoordV1,
                self.launch_digest,
                2,
                false,
                false,
                rd,
            )
            .unwrap();
        let req = build_coord_attest_request(identity, issued.nonce, &exporter, ev).unwrap();
        self.coord_verifier
            .verify_and_open_session(&req, &exporter, now_ns)
            .unwrap()
    }
}

fn acquire_initial_epoch(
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

fn format_base_volume(layout: PoolLayout) -> MemIo {
    let io = MemIo::new(layout.total_blocks());
    let mut fs = SnapFs::format(io, layout, [0x22u8; 32], 32, 1_000, false).unwrap();
    let root = fs.root();
    let bin = fs
        .mkdir(root, b"bin", CreateAttrs::new(0o755, 0, 0, 1_000))
        .unwrap();
    let init = fs
        .create(bin, b"init", CreateAttrs::new(0o755, 0, 0, 1_000))
        .unwrap();
    let elf = make_static_elf64();
    fs.write(init, 0, &elf, 1_000).unwrap();
    fs.sync(1_000).unwrap();
    let (_, io) = fs.into_parts();
    io
}

fn write_guest_file(
    kernel: &mut AgentKernel<SharedAgentFrame, EncryptedSharedDisk, LinuxTestEntropy>,
    name: &[u8],
    data: &[u8],
    now_ns: u64,
) {
    let root = kernel.fs_mut().root();
    let fh = match kernel.fs_mut().lookup_at(root, name) {
        Ok(existing) => existing.handle,
        Err(_) => kernel
            .fs_mut()
            .create(root, name, CreateAttrs::new(0o644, 0, 0, now_ns))
            .unwrap(),
    };
    kernel.fs_mut().write(fh, 0, data, now_ns).unwrap();
}

fn read_guest_file(
    kernel: &mut AgentKernel<SharedAgentFrame, EncryptedSharedDisk, LinuxTestEntropy>,
    name: &[u8],
) -> Option<Vec<u8>> {
    let root = kernel.fs_mut().root();
    let entry = kernel.fs_mut().lookup_at(root, name).ok()?;
    let size = kernel.fs_mut().getattr(entry.handle).ok()?.size as usize;
    let mut out = vec![0u8; size];
    if !out.is_empty() {
        let n = kernel.fs_mut().read(entry.handle, 0, &mut out).unwrap();
        out.truncate(n);
    }
    Some(out)
}

fn read_snapfs_file(fs: &mut SnapFs<MemIo>, name: &[u8]) -> Option<Vec<u8>> {
    let root = fs.root();
    let entry = fs.lookup_at(root, name).ok()?;
    let size = fs.getattr(entry.handle).ok()?.size as usize;
    let mut out = vec![0u8; size];
    if !out.is_empty() {
        let n = fs.read(entry.handle, 0, &mut out).unwrap();
        out.truncate(n);
    }
    Some(out)
}

fn assert_file_not_found(fs: &mut SnapFs<MemIo>, name: &[u8]) {
    let root = fs.root();
    assert!(
        matches!(fs.lookup_at(root, name), Err(FsError::NotFound)),
        "expected Err(FsError::NotFound) for {:?}",
        core::str::from_utf8(name)
    );
}

fn peek_g2p_records(arena: &MockArenaView) -> Vec<G2pRecord> {
    let tail = arena.load_u32_acquire(G2P_TAIL_OFF).unwrap();
    let head = arena.load_u32_acquire(G2P_HEAD_OFF).unwrap();
    let count = head.wrapping_sub(tail);
    assert!(
        count <= SNAP_CTRL_G2P_SLOTS,
        "G2P ring occupancy {count} exceeds {SNAP_CTRL_G2P_SLOTS}"
    );
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        let off = snap_ctrl_g2p_slot_offset(tail.wrapping_add(i));
        let mut raw = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
        arena.read_bytes(off, &mut raw).unwrap();
        out.push(decode_g2p_slot(&raw).expect("valid queued G2P record"));
    }
    out
}

/// Complete Partition 0 host stack coupled to a live `AgentKernel` via shared
/// DMA rings and shared XTS-encrypted upstream disk.
struct LiveInstance {
    agent_id: u16,
    identity: BootIdentity,
    coord_session: CoordinatorSession,
    layout: PoolLayout,
    volume_id: u64,
    dek: [u8; PACKFILE_DEK_LEN],
    upstream_disk: Arc<Mutex<Vec<u8>>>,
    notices: Arc<Mutex<VecDeque<SnapCommitAckNotice>>>,
    p0_frame: MockP0Frame,
    ctx: partition0_io::WorkerContext,
    harvester: BlockHarvester<TenantDekTable>,
    backends: Vec<BlkBackend>,
    service: CheckpointService,
    bounce_reads: usize,
}

impl LiveInstance {
    #[allow(clippy::too_many_arguments)]
    fn new(
        agent_id: u16,
        volume_id: u64,
        tenant: &str,
        lineage_id: LineageId,
        volume_prefix: &str,
        manifest_prefix: &str,
        dek: [u8; PACKFILE_DEK_LEN],
        layout: PoolLayout,
        env: &mut AttestEnv,
        coordinator: &mut MockCoordinator,
        rng: &mut TestRng,
        exporter_tag: u8,
        initial_epoch: Option<u64>,
    ) -> Self {
        let identity = BootIdentity::generate(rng).unwrap();
        let vol_sectors = layout.total_blocks() * (SECTORS_PER_BLOCK as u64);
        let extent = VolumeExtent::new(0, 0, vol_sectors).unwrap();
        let volume_table = VolumeTable::new(vec![(agent_id, extent)]).unwrap();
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
        harvester.bind_volume(agent_id, volume_id).unwrap();

        let mut service = CheckpointService::from_identity(
            CheckpointServiceConfig::with_tick_interval_ms(25).unwrap(),
            &identity,
        )
        .unwrap();
        let ctx = partition0_io::WorkerContext::new(0, vec![agent_id]).unwrap();
        let p0_frame = MockP0Frame::with_partition_ids(0, &[agent_id], ARENA_SIZE).unwrap();

        env.release_deks_into(
            &identity,
            &mut service,
            harvester.crypto_mut(),
            &[tenant],
            rng,
            [exporter_tag; 32],
            1_000,
        );
        let coord_session =
            env.open_coord_session(&identity, rng, [exporter_tag.wrapping_add(1); 32], 1_000);
        let epoch = match initial_epoch {
            Some(ep) => ep,
            None => acquire_initial_epoch(coordinator, &identity, &coord_session, lineage_id, rng),
        };
        service
            .register_agent(
                &ctx,
                harvester.crypto_mut(),
                ServiceAgentConfig::new(
                    AgentId(agent_id),
                    TenantId::new(tenant).unwrap(),
                    lineage_id,
                    volume_id,
                    layout,
                    volume_prefix,
                    manifest_prefix,
                    epoch,
                )
                .unwrap(),
            )
            .unwrap();

        let ring = DeviceSplitRing::new(
            agent_id,
            EV_VIRTIO_BLK,
            VIRTIO_BLK_RING.offset,
            VIRTIO_BLK_DATA,
        )
        .unwrap();
        let backends = vec![BlkBackend::new(ring, extent).unwrap()];
        let upstream_disk = Arc::new(Mutex::new(vec![0u8; (vol_sectors as usize) * SECTOR_SIZE]));

        Self {
            agent_id,
            identity,
            coord_session,
            layout,
            volume_id,
            dek,
            upstream_disk,
            notices: Arc::new(Mutex::new(VecDeque::new())),
            p0_frame,
            ctx,
            harvester,
            backends,
            service,
            bounce_reads: 0,
        }
    }

    fn boot_kernel(
        &self,
        plain_volume: &MemIo,
        lineage_id: LineageId,
        read_only: bool,
        hold_reserve_blocks: u64,
        entropy_seed: u64,
    ) -> AgentKernel<SharedAgentFrame, EncryptedSharedDisk, LinuxTestEntropy> {
        let mut disk = EncryptedSharedDisk::new(
            Arc::clone(&self.upstream_disk),
            self.volume_id,
            self.dek,
            self.layout.total_blocks(),
            read_only,
        );
        if !read_only {
            disk.seed_from_plaintext(plain_volume);
        } else {
            // Seed read-only volume contents directly into upstream disk before locking writes.
            let mut writer = EncryptedSharedDisk::new(
                Arc::clone(&self.upstream_disk),
                self.volume_id,
                self.dek,
                self.layout.total_blocks(),
                false,
            );
            writer.seed_from_plaintext(plain_volume);
        }
        let arena = self.p0_frame.clone_agent_arena(self.agent_id).unwrap();
        let frame = SharedAgentFrame::new(
            self.agent_id,
            arena,
            Arc::clone(&self.notices),
            self.layout.total_blocks(),
            hold_reserve_blocks,
        );
        let cfg = AgentKernelConfig {
            log_blocks: LOG_BLOCKS,
            read_only,
            lineage_id,
            snap_boot_nonce: Some(0x1706_0000 ^ (entropy_seed as u32)),
            ..AgentKernelConfig::default()
        };
        AgentKernel::boot(frame, disk, cfg, LinuxTestEntropy(entropy_seed))
            .expect("AgentKernel::boot")
    }

    fn sweep_checkpoints(
        &mut self,
        store: &mut dyn ObjectStore,
        coordinator: &mut dyn Coordinator,
        rng: &mut TestRng,
        now_ms: u64,
    ) -> CheckpointTickReport {
        while let Some(notice) = self.notices.lock().unwrap().pop_front() {
            self.p0_frame.snap_commit_acks.push_back(notice);
        }
        let disk = Arc::clone(&self.upstream_disk);
        let reads = &mut self.bounce_reads;
        let (_sweep, ckpt) = self
            .harvester
            .harvest_sweep_with_checkpoints(
                &mut self.ctx,
                &mut self.p0_frame,
                &mut self.backends,
                &mut self.service,
                |f, id| f.clone_agent_arena(id),
                |f| {
                    let base = f.bounce_staging_range().base;
                    let staging = f.clone_staging_view();
                    let descs = core::mem::take(&mut f.submitted_bounce_io);
                    let src = disk.lock().unwrap();
                    for desc in descs {
                        *reads += 1;
                        let off = (desc.buf_gpa - base) as usize;
                        let len = desc.len as usize;
                        let boff = (desc.lba as usize) * SECTOR_SIZE;
                        staging
                            .write_bytes(off, &src[boff..boff + len])
                            .expect("staging write");
                        f.bounce_completions.push_back(BounceIoComp {
                            req_id: desc.req_id,
                            status: HvStatus::Ok as u32,
                            bytes_done: desc.len,
                        });
                    }
                },
                DEFAULT_HARVESTER_READ_MAX_POLLS,
                store,
                coordinator,
                &self.coord_session,
                rng,
                now_ms,
            )
            .expect("harvest_sweep_with_checkpoints");
        ckpt
    }
}

// ============================================================================
// Test 1: Full + incremental -> restore -> resume (AcquireWriter) + fence + RO
// ============================================================================

#[test]
fn full_and_incremental_checkpoint_restore_resume_fence_and_readonly() {
    let mut rng = TestRng(0x1706_0001);
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0xA1u8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-a", "dek-v1", dek).unwrap();
    let layout = PoolLayout::new(TOTAL_BLOCKS, LOG_BLOCKS).unwrap();
    let lin = [0x11u8; 16];
    let manifest_prefix = "tenants/a/manifests";

    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    let mut inst = LiveInstance::new(
        1,
        101,
        "tenant-a",
        lin,
        "tenants/a/agent-1",
        manifest_prefix,
        dek,
        layout,
        &mut env,
        &mut coordinator,
        &mut rng,
        0x10,
        None,
    );
    let base_vol = format_base_volume(layout);
    let mut kernel = inst.boot_kernel(&base_vol, lin, false, 0, 1);

    // 1. Write v1 data via real AgentKernel -> doorbell -> full checkpoint (seq = 0).
    let alpha_v1 = b"alpha-v1: full checkpoint from live AgentKernel!".repeat(8);
    write_guest_file(&mut kernel, b"alpha.txt", &alpha_v1, 2_000);
    let r0 = kernel.service_snap_doorbell();
    assert_eq!(r0.ack_status, Some(SnapAckStatus::Committed));

    let rep0 = inst.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_000);
    assert!(rep0.agent_errors.is_empty(), "{:?}", rep0.agent_errors);
    assert_eq!(rep0.published.len(), 1);
    assert_eq!(rep0.confirmed_pins.len(), 1);
    assert_eq!(rep0.published[0].manifest.seq, 0);
    assert!(rep0.published[0].manifest.base.is_none());
    let m0_id = rep0.published[0].manifest_id;
    assert!(
        inst.bounce_reads > 0,
        "must read through P0Frame bounce I/O"
    );

    // Guest drains real SnapRelease from shared SNAP_CTRL_P2G_RING.
    let rel0 = kernel.service_snap_doorbell();
    assert_eq!(rel0.releases_applied, 1);

    // 2. Mutate & add second file -> incremental checkpoint (seq = 1, base = Some(m0)).
    let alpha_v2 = b"alpha-v2: updated in incremental checkpoint!".repeat(10);
    let beta_v1 = b"beta-v1: second file in incremental checkpoint!".repeat(6);
    write_guest_file(&mut kernel, b"alpha.txt", &alpha_v2, 3_000);
    write_guest_file(&mut kernel, b"beta.txt", &beta_v1, 3_100);
    let r1 = kernel.service_snap_doorbell();
    assert_eq!(r1.ack_status, Some(SnapAckStatus::Committed));

    let rep1 = inst.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_025);
    assert!(rep1.agent_errors.is_empty(), "{:?}", rep1.agent_errors);
    assert_eq!(rep1.published.len(), 1);
    assert_eq!(rep1.confirmed_pins.len(), 1);
    assert_eq!(rep1.published[0].manifest.seq, 1);
    assert_eq!(rep1.published[0].manifest.base, Some(m0_id));
    let m1_id = rep1.published[0].manifest_id;
    let m1_manifest = rep1.published[0].manifest.clone();

    let rel1 = kernel.service_snap_doorbell();
    assert_eq!(rel1.releases_applied, 1);

    // 3. Restore into fresh volume via CK09 and verify exact bytes through a fresh AgentKernel.
    let mut restored_vol = MemIo::new(layout.total_blocks());
    let restore_cfg = RestoreConfig::new(
        TenantId::new("tenant-a").unwrap(),
        lin,
        layout,
        [0x77u8; 32],
    );
    let res = restore_checkpoint(
        &mut store,
        manifest_prefix,
        m1_id,
        &dek,
        &restore_cfg,
        &mut restored_vol,
    )
    .expect("restore m1");
    assert_eq!(res.chain_ids, vec![m0_id, m1_id]);
    assert_eq!(res.target_manifest_id, m1_id);

    // 4. AcquireWriter resume (epoch 1 -> 2) on a second LiveInstance; boot restored_kernel
    //    on inst2 so old `inst.upstream_disk` stays untouched for the live stale-writer fence check.
    let mut inst2 = LiveInstance::new(
        2,
        102,
        "tenant-a",
        lin,
        "tenants/a/agent-2",
        manifest_prefix,
        dek,
        layout,
        &mut env,
        &mut coordinator,
        &mut rng,
        0x22,
        Some(1),
    );
    let mut restored_kernel = inst2.boot_kernel(&restored_vol, lin, false, 0, 2);
    assert_eq!(
        read_guest_file(&mut restored_kernel, b"alpha.txt"),
        Some(alpha_v2.clone())
    );
    assert_eq!(
        read_guest_file(&mut restored_kernel, b"beta.txt"),
        Some(beta_v1.clone())
    );
    let mut nonce = [0u8; 32];
    rng.fill_bytes(&mut nonce).unwrap();
    let prepared = prepare_acquire_writer(
        &mut coordinator,
        inst2.identity.signing_key(),
        lin,
        Some(&m1_manifest),
        nonce,
    )
    .unwrap();
    let lease2 = execute_signed_acquire_writer(
        &mut coordinator,
        &prepared.signed_request,
        inst2.coord_session.instance_key(),
        &nonce,
        prepared.head_seq(),
        prepared.origin(),
    )
    .unwrap();
    assert_eq!(lease2.writer_epoch(), 2);

    inst2
        .service
        .set_writer_epoch(AgentId(2), lease2.writer_epoch())
        .expect("set resumed writer epoch 2");
    let unreconciled_err = inst2
        .service
        .seed_base_from_restore(AgentId(2), &res)
        .expect_err("seed_base_from_restore must fail when lineage head is unknown");
    assert!(
        matches!(
            unreconciled_err,
            partition0_io::CheckpointServiceError::PinBatcher(
                partition0_io::PinBatcherError::ChainMismatch {
                    expected_base: None,
                    expected_seq: None,
                    ..
                }
            )
        ),
        "expected ChainMismatch with unknown head, got {unreconciled_err:?}"
    );
    assert!(
        inst2
            .service
            .streamer()
            .base_record(AgentId(2))
            .unwrap()
            .is_none(),
        "rejected seed_base_from_restore must leave base unchanged"
    );
    assert_eq!(
        inst2
            .service
            .reconcile_lineage(AgentId(2), &mut coordinator, &mut store)
            .expect("reconcile resumed lineage"),
        Some((m1_id, 1))
    );
    assert!(
        res.base_record.next_generation.is_some(),
        "restore must populate base_record.next_generation for target-only incremental send"
    );
    inst2
        .service
        .seed_base_from_restore(AgentId(2), &res)
        .expect("seed resumed writer base from restore");

    // Stale writer (epoch 1) MUST be rejected on direct coordinator call AND on live publish.
    let fenced = coordinator
        .pin_roots(
            &inst.coord_session,
            &[PinRootEntry {
                lineage_id: lin,
                expected_head: Some(m1_id),
                writer_epoch: 1,
                new_head: m1_id,
            }],
        )
        .unwrap();
    assert_eq!(
        fenced,
        vec![PinRootOutcome::FencedEpoch { current_epoch: 2 }]
    );

    write_guest_file(&mut kernel, b"stale_write.txt", b"must-be-fenced", 4_200);
    let r_stale = kernel.service_snap_doorbell();
    assert_eq!(r_stale.ack_status, Some(SnapAckStatus::Committed));
    let rep_stale = inst.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_500);
    assert!(
        rep_stale.failed_pins.iter().any(|f| matches!(
            f.reason,
            PinTerminalReason::FencedEpoch { current_epoch: 2 }
        )),
        "expected FencedEpoch {{ current_epoch: 2 }} in failed_pins: failed={:?}, errors={:?}, published={}, skipped={:?}",
        rep_stale.failed_pins,
        rep_stale.agent_errors,
        rep_stale.published.len(),
        rep_stale.skipped_acks
    );
    assert!(inst.service.is_fenced(AgentId(1)));
    assert!(inst.service.metrics().lineages_fenced >= 1);
    assert_eq!(coordinator.get_lineage(lin).unwrap().head, Some(m1_id));

    // CheckpointService must refuse non-advancing epoch 1.
    assert!(inst.service.set_writer_epoch(AgentId(1), 1).is_err());

    // 5. Read-only open + read-only AgentKernel denies writes and emits SnapAckStatus::Skipped.
    let ro = open_readonly(&mut coordinator, lin, m1_id).unwrap();
    assert!(ro.is_head());
    assert_eq!(ro.observed_epoch(), 2);

    let mut ro_kernel = inst.boot_kernel(&restored_vol, lin, true, 0, 3);
    assert_eq!(
        read_guest_file(&mut ro_kernel, b"alpha.txt"),
        Some(alpha_v2.clone())
    );
    assert_eq!(
        read_guest_file(&mut ro_kernel, b"beta.txt"),
        Some(beta_v1.clone())
    );
    let root = ro_kernel.fs_mut().root();
    let err = ro_kernel
        .fs_mut()
        .create(root, b"forbidden.txt", CreateAttrs::new(0o644, 0, 0, 4_000))
        .expect_err("read-only restore must deny writes");
    assert_eq!(err, FsError::Io(BlockIoError::NotSupported));
    let ro_rep = ro_kernel.service_snap_doorbell();
    assert_eq!(ro_rep.ack_status, Some(SnapAckStatus::Skipped));

    // 6. Boot the resumed writer instance from restored_vol, mutate, publish, pin incrementally
    //    at (seq = 2, epoch = 2, base = Some(m1_id)), and restore from the coordinator head.
    let mut resumed_kernel = restored_kernel;
    let resumed_marker = b"resumed-at-epoch-2-marker!".repeat(4);
    write_guest_file(&mut resumed_kernel, b"resumed.txt", &resumed_marker, 5_000);
    let r2 = resumed_kernel.service_snap_doorbell();
    assert_eq!(r2.ack_status, Some(SnapAckStatus::Committed));

    let rep2 = inst2.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 2_000);
    assert!(rep2.agent_errors.is_empty(), "{:?}", rep2.agent_errors);
    assert_eq!(rep2.published.len(), 1);
    assert_eq!(rep2.confirmed_pins.len(), 1);
    assert_eq!(rep2.published[0].manifest.base, Some(m1_id));
    assert_eq!(rep2.published[0].manifest.seq, 2);
    assert_eq!(rep2.published[0].manifest.writer_epoch, 2);
    let m2_id = rep2.published[0].manifest_id;
    assert_eq!(coordinator.get_lineage(lin).unwrap().head, Some(m2_id));

    let mut final_vol = MemIo::new(layout.total_blocks());
    let res2 = restore_checkpoint(
        &mut store,
        manifest_prefix,
        coordinator.get_lineage(lin).unwrap().head.unwrap(),
        &dek,
        &restore_cfg,
        &mut final_vol,
    )
    .expect("restore resumed m2");
    let mut fs_final = SnapFs::open(final_vol.clone(), layout, None, 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(
        read_snapfs_file(&mut fs_final, b"alpha.txt"),
        Some(alpha_v2)
    );
    assert_eq!(read_snapfs_file(&mut fs_final, b"beta.txt"), Some(beta_v1));
    assert_eq!(
        read_snapfs_file(&mut fs_final, b"resumed.txt"),
        Some(resumed_marker)
    );

    // 7. Reconcile a fresh instance to m2; stale m1 restore seed must fail closed
    //    without mutating state, while matching m2 restore seeds incremental seq = 3.
    let mut inst3 = LiveInstance::new(
        3,
        103,
        "tenant-a",
        lin,
        "tenants/a/agent-3",
        manifest_prefix,
        dek,
        layout,
        &mut env,
        &mut coordinator,
        &mut rng,
        0x24,
        Some(2),
    );
    assert_eq!(
        inst3
            .service
            .reconcile_lineage(AgentId(3), &mut coordinator, &mut store)
            .expect("reconcile inst3 to m2"),
        Some((m2_id, 2))
    );
    let stale_seed_err = inst3
        .service
        .seed_base_from_restore(AgentId(3), &res)
        .expect_err("stale m1 restore seed must fail when lineage head is m2");
    assert!(
        matches!(
            stale_seed_err,
            partition0_io::CheckpointServiceError::PinBatcher(
                partition0_io::PinBatcherError::ChainMismatch { .. }
            )
        ),
        "expected ChainMismatch for stale seed, got {stale_seed_err:?}"
    );
    assert!(
        inst3
            .service
            .streamer()
            .base_record(AgentId(3))
            .unwrap()
            .is_none(),
        "stale seed must leave streamer base unchanged"
    );

    let mut nonce3 = [0u8; 32];
    rng.fill_bytes(&mut nonce3).unwrap();
    let prep3 = prepare_acquire_writer(
        &mut coordinator,
        inst3.identity.signing_key(),
        lin,
        Some(&res2.target_manifest),
        nonce3,
    )
    .unwrap();
    let lease3 = execute_signed_acquire_writer(
        &mut coordinator,
        &prep3.signed_request,
        inst3.coord_session.instance_key(),
        &nonce3,
        prep3.head_seq(),
        prep3.origin(),
    )
    .unwrap();
    assert_eq!(lease3.writer_epoch(), 3);
    inst3
        .service
        .set_writer_epoch(AgentId(3), lease3.writer_epoch())
        .expect("set inst3 writer epoch 3");
    inst3
        .service
        .seed_base_from_restore(AgentId(3), &res2)
        .expect("matching m2 restore seed succeeds");
    let mut inst3_kernel = inst3.boot_kernel(&final_vol, lin, false, 0, 5);
    write_guest_file(
        &mut inst3_kernel,
        b"after_m2.txt",
        b"seq-3-incremental",
        6_000,
    );
    assert_eq!(
        inst3_kernel.service_snap_doorbell().ack_status,
        Some(SnapAckStatus::Committed)
    );
    let rep3 = inst3.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 2_100);
    assert!(rep3.agent_errors.is_empty(), "{:?}", rep3.agent_errors);
    assert_eq!(rep3.published.len(), 1);
    assert_eq!(rep3.confirmed_pins.len(), 1);
    assert_eq!(rep3.published[0].manifest.base, Some(m2_id));
    assert_eq!(rep3.published[0].manifest.seq, 3);
    assert_eq!(rep3.published[0].manifest.writer_epoch, 3);
}

// ============================================================================
// Test 2: Fork across two instances with divergent mutations & isolated restores
// ============================================================================

#[test]
fn fork_across_two_instances_divergent_mutations_and_isolated_restores() {
    let mut rng = TestRng(0x1706_0002);
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0xB2u8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-f", "dek-f1", dek).unwrap();
    let layout = PoolLayout::new(TOTAL_BLOCKS, LOG_BLOCKS).unwrap();
    let l_parent = [0x20u8; 16];
    let l_fork_a = [0x2Au8; 16];
    let l_fork_b = [0x2Bu8; 16];
    let manifest_prefix = "tenants/f/manifests";

    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();

    // Parent instance publishes m0 (seq 0) -> m1 (seq 1).
    let mut parent = LiveInstance::new(
        1,
        201,
        "tenant-f",
        l_parent,
        "tenants/f/parent",
        manifest_prefix,
        dek,
        layout,
        &mut env,
        &mut coordinator,
        &mut rng,
        0x30,
        None,
    );
    let base_vol = format_base_volume(layout);
    let mut parent_kernel = parent.boot_kernel(&base_vol, l_parent, false, 0, 10);
    let shared_base = b"shared-base-content".repeat(6);
    write_guest_file(&mut parent_kernel, b"shared.txt", &shared_base, 1_000);
    parent_kernel.service_snap_doorbell();
    let p_rep0 = parent.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_000);
    assert!(p_rep0.agent_errors.is_empty());
    let m0_id = p_rep0.published[0].manifest_id;
    parent_kernel.service_snap_doorbell();

    let parent_v1 = b"parent-v1-before-fork".repeat(5);
    write_guest_file(&mut parent_kernel, b"parent_only.txt", &parent_v1, 2_000);
    parent_kernel.service_snap_doorbell();
    let p_rep1 = parent.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_025);
    assert!(p_rep1.agent_errors.is_empty());
    let m1_id = p_rep1.published[0].manifest_id;
    let m1_manifest = p_rep1.published[0].manifest.clone();
    parent_kernel.service_snap_doorbell();

    // Restore m1 into two fresh target volumes for two independent forked instances.
    let mut vol_a = MemIo::new(layout.total_blocks());
    let res_a = restore_checkpoint(
        &mut store,
        manifest_prefix,
        m1_id,
        &dek,
        &RestoreConfig::new(
            TenantId::new("tenant-f").unwrap(),
            l_parent,
            layout,
            [0x71u8; 32],
        ),
        &mut vol_a,
    )
    .unwrap();
    let mut vol_b = MemIo::new(layout.total_blocks());
    let res_b = restore_checkpoint(
        &mut store,
        manifest_prefix,
        m1_id,
        &dek,
        &RestoreConfig::new(
            TenantId::new("tenant-f").unwrap(),
            l_parent,
            layout,
            [0x72u8; 32],
        ),
        &mut vol_b,
    )
    .unwrap();

    // Fork m1 into L_fork_a (instance A) and L_fork_b (instance B), registering
    // both live services initially on l_parent and rebinding in place via
    // `CheckpointService::rebind_for_fork` (§6.5 incremental fork chain).
    let mut inst_a = LiveInstance::new(
        2,
        202,
        "tenant-f",
        l_parent,
        "tenants/f/fork-a",
        manifest_prefix,
        dek,
        layout,
        &mut env,
        &mut coordinator,
        &mut rng,
        0x40,
        Some(1),
    );
    let mut nonce_a = [0u8; 32];
    rng.fill_bytes(&mut nonce_a).unwrap();
    let fork_a = fork_from_checkpoint(
        &mut coordinator,
        inst_a.identity.signing_key(),
        l_parent,
        &m1_manifest,
        l_fork_a,
        nonce_a,
    )
    .unwrap();
    assert_eq!(fork_a.lease.writer_epoch(), 1);
    let mut base_a = res_a.base_state;
    let pool_a = res_a.pool;
    let real_bp_a = pool_a.last_uberblock().unwrap().root_bp;
    inst_a
        .service
        .rebind_for_fork(&fork_a.lease, AgentId(2), &mut base_a, real_bp_a)
        .expect("rebind inst_a live CheckpointService for fork");
    assert_eq!(
        inst_a
            .service
            .rebind_for_fork(&fork_a.lease, AgentId(2), &mut base_a, real_bp_a)
            .expect("idempotent rebind inst_a"),
        0
    );

    let mut inst_b = LiveInstance::new(
        3,
        203,
        "tenant-f",
        l_parent,
        "tenants/f/fork-b",
        manifest_prefix,
        dek,
        layout,
        &mut env,
        &mut coordinator,
        &mut rng,
        0x50,
        Some(1),
    );
    let mut nonce_b = [0u8; 32];
    rng.fill_bytes(&mut nonce_b).unwrap();
    let fork_b = fork_from_checkpoint(
        &mut coordinator,
        inst_b.identity.signing_key(),
        l_parent,
        &m1_manifest,
        l_fork_b,
        nonce_b,
    )
    .unwrap();
    assert_eq!(fork_b.lease.writer_epoch(), 1);
    let mut base_b = res_b.base_state;
    let pool_b = res_b.pool;
    let real_bp_b = pool_b.last_uberblock().unwrap().root_bp;
    inst_b
        .service
        .rebind_for_fork(&fork_b.lease, AgentId(3), &mut base_b, real_bp_b)
        .expect("rebind inst_b live CheckpointService for fork");
    assert_eq!(
        inst_b
            .service
            .rebind_for_fork(&fork_b.lease, AgentId(3), &mut base_b, real_bp_b)
            .expect("idempotent rebind inst_b"),
        0
    );

    // Apply divergent mutations on each forked instance and checkpoint both incrementally off m1.
    // Inject a transient upload failure on fork A and verify an identical rebind retry
    // preserves `pending_publish` and pins the original checkpoint exactly once.
    let mut kernel_a = inst_a.boot_kernel(&vol_a, l_fork_a, false, 0, 20);
    let shared_a = b"shared-mutated-by-FORK-A".repeat(6);
    let only_a = b"exclusive-to-fork-a".repeat(4);
    write_guest_file(&mut kernel_a, b"shared.txt", &shared_a, 3_000);
    write_guest_file(&mut kernel_a, b"only_a.txt", &only_a, 3_100);
    kernel_a.service_snap_doorbell();
    store.fail_next_put(partition0_io::ObjectStoreError::IoError);
    let rep_a_fail = inst_a.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_100);
    assert!(rep_a_fail.published.is_empty());
    assert!(inst_a.service.has_pending_publish(AgentId(2)));
    assert_eq!(coordinator.get_lineage(l_fork_a).unwrap().head, Some(m1_id));
    assert_eq!(
        inst_a
            .service
            .rebind_for_fork(&fork_a.lease, AgentId(2), &mut base_a, real_bp_a)
            .expect("idempotent retry while pending_publish exists"),
        0
    );
    assert!(
        inst_a.service.has_pending_publish(AgentId(2)),
        "idempotent rebind_for_fork retry MUST preserve pending_publish"
    );
    let rep_a = inst_a.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_300);
    assert!(rep_a.agent_errors.is_empty(), "{:?}", rep_a.agent_errors);
    assert_eq!(rep_a.published.len(), 1);
    assert_eq!(rep_a.confirmed_pins.len(), 1);
    assert!(!inst_a.service.has_pending_publish(AgentId(2)));
    let m_a_id = rep_a.published[0].manifest_id;
    assert_eq!(rep_a.published[0].manifest.lineage_id, l_fork_a);
    assert_eq!(rep_a.published[0].manifest.base, Some(m1_id));
    assert_eq!(rep_a.published[0].manifest.seq, m1_manifest.seq + 1);
    assert_eq!(rep_a.published[0].manifest.writer_epoch, 1);
    assert_eq!(
        coordinator.get_lineage(l_fork_a).unwrap().pinned_history,
        vec![m1_id, m_a_id]
    );
    let (chain_a, _) = fetch_and_verify_chain(
        &mut store,
        manifest_prefix,
        m_a_id,
        None,
        l_fork_a,
        partition0_io::DEFAULT_MAX_CHAIN_LEN,
    )
    .expect("verify fork A chain");
    assert_eq!(
        chain_a.iter().map(|m| m.manifest_id).collect::<Vec<_>>(),
        vec![m0_id, m1_id, m_a_id]
    );

    // Replaying the original epoch-1 fork lease after advancing fork A's service
    // to epoch 2 MUST fail with StaleWriterEpoch without lowering the local guard.
    inst_a.service.set_writer_epoch(AgentId(2), 2).unwrap();
    assert!(matches!(
        inst_a.service.set_writer_epoch(AgentId(2), 2),
        Err(partition0_io::CheckpointServiceError::StaleWriterEpoch {
            agent_id: AgentId(2),
            current: 2,
            requested: 2
        })
    ));
    assert!(matches!(
        inst_a
            .service
            .rebind_for_fork(&fork_a.lease, AgentId(2), &mut base_a, real_bp_a),
        Err(partition0_io::CheckpointServiceError::StaleWriterEpoch {
            agent_id: AgentId(2),
            current: 2,
            requested: 1
        })
    ));
    assert!(matches!(
        inst_a.service.set_writer_epoch(AgentId(2), 2),
        Err(partition0_io::CheckpointServiceError::StaleWriterEpoch {
            agent_id: AgentId(2),
            current: 2,
            requested: 2
        })
    ));

    let mut kernel_b = inst_b.boot_kernel(&vol_b, l_fork_b, false, 0, 30);
    let shared_b = b"shared-mutated-by-FORK-B".repeat(6);
    let only_b = b"exclusive-to-fork-b".repeat(4);
    write_guest_file(&mut kernel_b, b"shared.txt", &shared_b, 3_000);
    write_guest_file(&mut kernel_b, b"only_b.txt", &only_b, 3_100);
    kernel_b.service_snap_doorbell();
    store.fail_next_put(partition0_io::ObjectStoreError::IoError);
    let rep_b_fail = inst_b.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_125);
    assert!(rep_b_fail.published.is_empty());
    assert!(inst_b.service.has_pending_publish(AgentId(3)));
    let mut nonce_b2 = [0u8; 32];
    rng.fill_bytes(&mut nonce_b2).unwrap();
    let resume_b2 = partition0_io::acquire_writer_on_resume(
        &mut coordinator,
        inst_b.identity.signing_key(),
        l_fork_b,
        Some(&m1_manifest),
        nonce_b2,
    )
    .expect("ForkRootResume epoch 2 on fork B");
    assert_eq!(resume_b2.lease.writer_epoch(), 2);
    assert_eq!(
        inst_b
            .service
            .rebind_for_fork(&resume_b2.lease, AgentId(3), &mut base_b, real_bp_b)
            .expect("rebind_for_fork at higher epoch 2"),
        0
    );
    assert!(
        !inst_b.service.has_pending_publish(AgentId(3)),
        "higher-epoch rebind_for_fork MUST clear stale epoch-1 pending_publish"
    );
    let rep_b_noop = inst_b.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_300);
    assert!(rep_b_noop.published.is_empty());
    assert!(rep_b_noop.failed_pins.is_empty());
    assert_eq!(coordinator.get_lineage(l_fork_b).unwrap().head, Some(m1_id));

    // Next committed checkpoint on fork B publishes and pins cleanly at epoch 2.
    kernel_b.service_snap_doorbell();
    write_guest_file(&mut kernel_b, b"only_b.txt", &only_b, 3_200);
    kernel_b.service_snap_doorbell();
    let rep_b = inst_b.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_325);
    assert!(rep_b.agent_errors.is_empty(), "{:?}", rep_b.agent_errors);
    assert_eq!(rep_b.published.len(), 1);
    assert_eq!(rep_b.confirmed_pins.len(), 1);
    let m_b_id = rep_b.published[0].manifest_id;
    assert_eq!(rep_b.published[0].manifest.lineage_id, l_fork_b);
    // `rep_b_fail` released its hold and the subsequent write reclaimed `m1`'s unheld
    // root block, so P2-1 cleanly falls back to a full send at `(seq = 2, epoch = 2)`.
    assert!(rep_b.published[0].manifest.base.is_none());
    assert_eq!(rep_b.published[0].manifest.seq, m1_manifest.seq + 1);
    assert_eq!(rep_b.published[0].manifest.writer_epoch, 2);
    let (chain_b, _) = fetch_and_verify_chain(
        &mut store,
        manifest_prefix,
        m_b_id,
        None,
        l_fork_b,
        partition0_io::DEFAULT_MAX_CHAIN_LEN,
    )
    .expect("verify fork B chain");
    assert_eq!(
        chain_b.iter().map(|m| m.manifest_id).collect::<Vec<_>>(),
        vec![m_b_id]
    );

    // Restore parent, fork A, and fork B independently and assert zero cross-contamination.
    let mut check_parent = MemIo::new(layout.total_blocks());
    let rp = restore_checkpoint(
        &mut store,
        manifest_prefix,
        m1_id,
        &dek,
        &RestoreConfig::new(
            TenantId::new("tenant-f").unwrap(),
            l_parent,
            layout,
            [0x77u8; 32],
        ),
        &mut check_parent,
    )
    .unwrap();
    assert_eq!(rp.chain_ids, vec![m0_id, m1_id]);
    let mut fs_p = SnapFs::open(check_parent, layout, None, 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(
        read_snapfs_file(&mut fs_p, b"shared.txt"),
        Some(shared_base)
    );
    assert_eq!(
        read_snapfs_file(&mut fs_p, b"parent_only.txt"),
        Some(parent_v1.clone())
    );
    assert_file_not_found(&mut fs_p, b"only_a.txt");
    assert_file_not_found(&mut fs_p, b"only_b.txt");

    let mut check_a = MemIo::new(layout.total_blocks());
    restore_checkpoint(
        &mut store,
        manifest_prefix,
        m_a_id,
        &dek,
        &RestoreConfig::new(
            TenantId::new("tenant-f").unwrap(),
            l_fork_a,
            layout,
            [0x78u8; 32],
        ),
        &mut check_a,
    )
    .unwrap();
    let mut fs_a = SnapFs::open(check_a, layout, None, 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(read_snapfs_file(&mut fs_a, b"shared.txt"), Some(shared_a));
    assert_eq!(
        read_snapfs_file(&mut fs_a, b"parent_only.txt"),
        Some(parent_v1.clone())
    );
    assert_eq!(read_snapfs_file(&mut fs_a, b"only_a.txt"), Some(only_a));
    assert_file_not_found(&mut fs_a, b"only_b.txt");

    let mut check_b = MemIo::new(layout.total_blocks());
    restore_checkpoint(
        &mut store,
        manifest_prefix,
        m_b_id,
        &dek,
        &RestoreConfig::new(
            TenantId::new("tenant-f").unwrap(),
            l_fork_b,
            layout,
            [0x79u8; 32],
        ),
        &mut check_b,
    )
    .unwrap();
    let mut fs_b = SnapFs::open(check_b, layout, None, 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(read_snapfs_file(&mut fs_b, b"shared.txt"), Some(shared_b));
    assert_eq!(
        read_snapfs_file(&mut fs_b, b"parent_only.txt"),
        Some(parent_v1)
    );
    assert_eq!(read_snapfs_file(&mut fs_b, b"only_b.txt"), Some(only_b));
    assert_file_not_found(&mut fs_b, b"only_a.txt");

    let _ = (pool_a.curr_txg(), pool_b.curr_txg());
}

// ============================================================================
// Test 3: Adversarial fail-closed cases (tamper, unpinned, SnapRevoke recovery)
// ============================================================================

#[test]
fn adversarial_tamper_unpinned_and_snap_revoke_recovery() {
    let mut rng = TestRng(0x1706_0003);
    let mut env = AttestEnv::new(&mut rng);
    let dek = [0xC3u8; PACKFILE_DEK_LEN];
    env.kms.seed_dek("tenant-s", "dek-s1", dek).unwrap();
    let layout = PoolLayout::new(TOTAL_BLOCKS, LOG_BLOCKS).unwrap();
    let lin = [0x33u8; 16];
    let manifest_prefix = "tenants/s/manifests";

    let mut store = MockObjectStore::new();
    let mut coordinator = MockCoordinator::new();
    let mut inst = LiveInstance::new(
        1,
        301,
        "tenant-s",
        lin,
        "tenants/s/agent-1",
        manifest_prefix,
        dek,
        layout,
        &mut env,
        &mut coordinator,
        &mut rng,
        0x60,
        None,
    );
    let base_vol = format_base_volume(layout);
    // Tight hold reserve (1 block) so overwriting 3 blocks triggers SnapRevoke(ReserveExceeded).
    let mut kernel = inst.boot_kernel(&base_vol, lin, false, 1, 40);

    let initial_data = vec![0xAAu8; BLOCK_SIZE * 3];
    write_guest_file(&mut kernel, b"big.bin", &initial_data, 1_000);
    let r0 = kernel.service_snap_doorbell();
    assert_eq!(r0.ack_status, Some(SnapAckStatus::Committed));

    let rep0 = inst.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_000);
    assert!(rep0.agent_errors.is_empty(), "{:?}", rep0.agent_errors);
    let m0_id = rep0.published[0].manifest_id;
    let pack_key = rep0.published[0].pack_refs[0].key.clone();
    let index_key = rep0.published[0].index_ref.key.clone();
    let manifest_key = rep0.published[0].manifest_ref.key.clone();
    // Keep h0 held across the overwrite so hold_reserve_blocks = 1 triggers SnapRevoke(ReserveExceeded).

    // (a) Tampered packfile ciphertext, tampered index, tampered manifest,
    //     ManifestDigestMismatch, and LineageMismatch all fail closed with clean target rings.
    let mut tampered_pack = clone_store_with_tamper(&mut store, &pack_key, 128);
    let mut tgt_pack = MemIo::new(layout.total_blocks());
    let cfg = RestoreConfig::new(
        TenantId::new("tenant-s").unwrap(),
        lin,
        layout,
        [0x77u8; 32],
    );
    assert!(
        restore_checkpoint(
            &mut tampered_pack,
            manifest_prefix,
            m0_id,
            &dek,
            &cfg,
            &mut tgt_pack
        )
        .is_err(),
        "tampered packfile ciphertext must fail closed"
    );
    assert!(
        SnapFs::open(tgt_pack, layout, None, 64, false)
            .unwrap()
            .is_none(),
        "failed packfile restore must leave target volume empty"
    );

    let mut tampered_idx = clone_store_with_tamper(&mut store, &index_key, 16);
    let mut tgt_idx = MemIo::new(layout.total_blocks());
    assert!(
        restore_checkpoint(
            &mut tampered_idx,
            manifest_prefix,
            m0_id,
            &dek,
            &cfg,
            &mut tgt_idx
        )
        .is_err(),
        "tampered index object must fail closed"
    );
    assert!(
        SnapFs::open(tgt_idx, layout, None, 64, false)
            .unwrap()
            .is_none(),
        "failed index restore must leave target volume empty"
    );

    let mut tampered_man = clone_store_with_tamper(&mut store, &manifest_key, 8);
    let mut digest_err_tgt = MemIo::new(layout.total_blocks());
    let digest_err = restore_checkpoint(
        &mut tampered_man,
        manifest_prefix,
        m0_id,
        &dek,
        &cfg,
        &mut digest_err_tgt,
    )
    .expect_err("digest mismatch must fail closed");
    assert!(
        matches!(digest_err, RestoreError::ManifestDigestMismatch { .. }),
        "expected ManifestDigestMismatch, got {digest_err:?}"
    );
    assert!(
        SnapFs::open(digest_err_tgt, layout, None, 64, false)
            .unwrap()
            .is_none(),
        "ManifestDigestMismatch must leave target volume empty"
    );

    // Cross-lineage mismatch: requesting m0 under the wrong expected lineage must fail closed.
    let wrong_lin_cfg = RestoreConfig::new(
        TenantId::new("tenant-s").unwrap(),
        [0x99u8; 16],
        layout,
        [0x77u8; 32],
    );
    let mut wrong_lin_tgt = MemIo::new(layout.total_blocks());
    let lin_err = restore_checkpoint(
        &mut store,
        manifest_prefix,
        m0_id,
        &dek,
        &wrong_lin_cfg,
        &mut wrong_lin_tgt,
    )
    .expect_err("cross-lineage restore must fail closed");
    assert!(
        matches!(lin_err, RestoreError::LineageMismatch { .. }),
        "expected LineageMismatch, got {lin_err:?}"
    );
    assert!(
        SnapFs::open(wrong_lin_tgt, layout, None, 64, false)
            .unwrap()
            .is_none(),
        "LineageMismatch must leave target volume empty"
    );

    // (b) Release h0, take hold h1, then overwrite 3 blocks BEFORE Partition 0 releases h1:
    //     real AgentKernel emits SnapRevoke(ReserveExceeded) on h1 strictly before ack h2!
    let rel0 = kernel.service_snap_doorbell();
    assert_eq!(rel0.releases_applied, 1);
    let g2p_arena = inst.p0_frame.clone_agent_arena(inst.agent_id).unwrap();
    let g2p_before_hold = peek_g2p_records(&g2p_arena).len();
    let held_data = vec![0xDDu8; BLOCK_SIZE * 3];
    write_guest_file(&mut kernel, b"big.bin", &held_data, 1_500);
    let r_hold = kernel.service_snap_doorbell();
    assert_eq!(r_hold.ack_status, Some(SnapAckStatus::Committed));

    let queued_after_hold = peek_g2p_records(&g2p_arena);
    assert_eq!(queued_after_hold.len(), g2p_before_hold + 1);
    let h1 = match queued_after_hold[g2p_before_hold] {
        G2pRecord::Ack(ack) => {
            assert_eq!(ack.status, SnapAckStatus::Committed);
            ack.hold_id
        }
        other => panic!("expected queued Ack for h1, got {other:?}"),
    };

    let overwritten = vec![0xBBu8; BLOCK_SIZE * 3];
    write_guest_file(&mut kernel, b"big.bin", &overwritten, 2_000);
    let r1 = kernel.service_snap_doorbell();
    assert_eq!(r1.ack_status, Some(SnapAckStatus::Committed));
    assert!(
        r1.revokes_published >= 1,
        "overwriting 3 blocks with hold_reserve_blocks=1 while h1 is held must emit SnapRevoke(ReserveExceeded)"
    );
    let queued_after_overwrite = peek_g2p_records(&g2p_arena);
    assert_eq!(queued_after_overwrite.len(), g2p_before_hold + 3);
    match queued_after_overwrite[g2p_before_hold + 1] {
        G2pRecord::Revoke(rev) => {
            assert_eq!(rev.reason, SnapRevokeReason::ReserveExceeded);
            assert_eq!(rev.hold_id, h1);
        }
        other => panic!("expected SnapRevoke(ReserveExceeded) before ack h2, got {other:?}"),
    }
    match queued_after_overwrite[g2p_before_hold + 2] {
        G2pRecord::Ack(ack) => assert_eq!(ack.status, SnapAckStatus::Committed),
        other => panic!("expected committed Ack h2 after SnapRevoke, got {other:?}"),
    }

    // Cooperative cancellation rejects revoked hold h1 while P2-1 preserves the
    // committed post-revoke checkpoint h2 cleanly (zero lost checkpoints).
    let rep1 = inst.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_025);
    assert!(
        rep1.revokes_handled.contains(&(AgentId(1), h1)),
        "CheckpointService must observe SnapRevoke(ReserveExceeded) for h1: {:?}",
        rep1.revokes_handled
    );
    assert!(
        rep1.agent_errors.iter().all(|(_, e)| matches!(
            e,
            partition0_io::CheckpointServiceError::Streamer(
                partition0_io::StreamerError::Revoked { hold_id, .. }
                    | partition0_io::StreamerError::DuplicateOrRevokedHoldId(hold_id)
            ) if *hold_id == h1
        )),
        "unexpected non-Revoked agent error during cooperative cancel: {:?}",
        rep1.agent_errors
    );
    assert_eq!(
        rep1.published.len(),
        1,
        "committed post-revoke hold h2 must publish cleanly without loss"
    );
    assert_eq!(rep1.confirmed_pins.len(), 1);
    let m1_pinned_id = rep1.published[0].manifest_id;
    assert_ne!(m1_pinned_id, m0_id);
    assert_eq!(
        coordinator.get_lineage(lin).unwrap().head,
        Some(m1_pinned_id)
    );

    // Drain any queued P2G releases and commit a fresh post-revoke checkpoint
    // whose pin hits FailNextPin(TransportError) so it stays uploaded-but-unpinned
    // and ambiguous (attempts > 0) while coordinator head stays strictly at m1_pinned_id.
    let _ = inst.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_050);
    kernel.service_snap_doorbell();
    let post_rev = vec![0xBBu8; BLOCK_SIZE * 3];
    write_guest_file(&mut kernel, b"big.bin", &post_rev, 2_500);
    let r_unpin = kernel.service_snap_doorbell();
    assert_eq!(r_unpin.ack_status, Some(SnapAckStatus::Committed));

    coordinator.inject_fault(CoordinatorFault::FailNextPin(
        CoordinatorError::TransportError,
    ));
    let rep_unpin = inst.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_075);
    assert!(
        rep_unpin.agent_errors.is_empty(),
        "{:?}",
        rep_unpin.agent_errors
    );
    assert_eq!(rep_unpin.published.len(), 1);
    let m2_unpinned_id = rep_unpin.published[0].manifest_id;
    assert_ne!(m2_unpinned_id, m1_pinned_id);

    // Coordinator authoritative head MUST still be m1_pinned_id; m2_unpinned is ignored on restore.
    let auth_head = coordinator.get_lineage(lin).unwrap().head.unwrap();
    assert_eq!(auth_head, m1_pinned_id);
    assert!(open_readonly(&mut coordinator, lin, m2_unpinned_id).is_err());
    let mut auth_vol = MemIo::new(layout.total_blocks());
    restore_checkpoint(
        &mut store,
        manifest_prefix,
        auth_head,
        &dek,
        &cfg,
        &mut auth_vol,
    )
    .unwrap();
    let mut fs_auth = SnapFs::open(auth_vol, layout, None, 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(
        read_snapfs_file(&mut fs_auth, b"big.bin"),
        Some(overwritten.clone())
    );
    let _ = initial_data;
    let m1_unpinned_id = m2_unpinned_id;

    // (c) Clear base keeping ambiguous/in-flight pin intact, verify ambiguous pin retries
    //     and advances coordinator head cleanly, and subsequent checkpoint falls back to Full.
    assert!(inst
        .service
        .pin_batcher_mut()
        .has_ambiguous_pending(AgentId(1)));
    let _ = inst
        .service
        .streamer_mut()
        .clear_base_on_rollback(AgentId(1));
    let _ = inst
        .service
        .pin_batcher_mut()
        .clear_base_keeping_ambiguous(AgentId(1));
    assert!(inst
        .service
        .pin_batcher_mut()
        .has_ambiguous_pending(AgentId(1)));

    // Retry pin after backoff -> m1 pins cleanly at coordinator head!
    let pin_rep = inst
        .service
        .tick_pins(&mut inst.ctx, &mut coordinator, &inst.coord_session, 1_500)
        .unwrap();
    assert_eq!(pin_rep.confirmed.len(), 1);
    assert_eq!(
        coordinator.get_lineage(lin).unwrap().head,
        Some(m1_unpinned_id)
    );

    // Subsequent checkpoint after base-clear falls back to SendMode::Full and succeeds.
    kernel.service_snap_doorbell();
    let final_data = vec![0xCCu8; BLOCK_SIZE * 2];
    write_guest_file(&mut kernel, b"after_revoke.bin", &final_data, 3_000);
    let r2 = kernel.service_snap_doorbell();
    assert_eq!(r2.ack_status, Some(SnapAckStatus::Committed));
    let rep2 = inst.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_525);
    assert!(rep2.agent_errors.is_empty(), "{:?}", rep2.agent_errors);
    assert_eq!(rep2.published.len(), 1);
    assert_eq!(rep2.confirmed_pins.len(), 1);
    assert!(
        rep2.published[0].manifest.base.is_none(),
        "post base-clear send must fall back to Full"
    );
    let m2_id = rep2.published[0].manifest_id;

    // Real extra durable guest commit between ticks: drain m2's release, write and
    // sync an uncheckpointed TXG commit (`extra_mid.txt`) before the next checkpoint
    // doorbell, then verify consecutive ticks stream incrementally (target-only §6.3
    // send reads zero blocks of the old base tree) with zero fallbacks and zero loss.
    let _ = kernel.service_snap_doorbell();
    let extra_mid_data = b"extra-commit-between-ticks".repeat(4);
    write_guest_file(&mut kernel, b"extra_mid.txt", &extra_mid_data, 3_050);
    kernel.fs_mut().sync(3_060).expect("extra durable TXG sync");

    let fallbacks_before = inst.service.streamer().metrics().fallbacks_to_full;
    let base_clears_before = inst.service.metrics().base_fallbacks_cleared;

    let tick_a_data = b"tick-a-consecutive".repeat(4);
    write_guest_file(&mut kernel, b"tick_a.txt", &tick_a_data, 3_100);
    assert_eq!(
        kernel.service_snap_doorbell().ack_status,
        Some(SnapAckStatus::Committed)
    );
    let rep_a = inst.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_550);
    assert!(rep_a.agent_errors.is_empty(), "{:?}", rep_a.agent_errors);
    assert_eq!(rep_a.published.len(), 1);
    assert_eq!(rep_a.confirmed_pins.len(), 1);
    assert_eq!(
        rep_a.published[0].manifest.seq,
        rep2.published[0].manifest.seq + 1
    );
    let tick_a_manifest = rep_a.published[0].manifest_id;
    let _ = m2_id;

    let _ = kernel.service_snap_doorbell();
    let tick_b_data = b"tick-b-consecutive".repeat(4);
    write_guest_file(&mut kernel, b"tick_b.txt", &tick_b_data, 3_200);
    assert_eq!(
        kernel.service_snap_doorbell().ack_status,
        Some(SnapAckStatus::Committed)
    );
    let rep_b = inst.sweep_checkpoints(&mut store, &mut coordinator, &mut rng, 1_575);
    assert!(rep_b.agent_errors.is_empty(), "{:?}", rep_b.agent_errors);
    assert_eq!(rep_b.published.len(), 1);
    assert_eq!(rep_b.confirmed_pins.len(), 1);
    assert_eq!(
        rep_b.published[0].manifest.base,
        Some(tick_a_manifest),
        "tick_b must stream incrementally from tick_a without reading unheld base blocks"
    );
    assert_eq!(
        inst.service.streamer().metrics().fallbacks_to_full,
        fallbacks_before,
        "target-only incremental send must not fall back to full"
    );
    assert_eq!(
        inst.service.metrics().base_fallbacks_cleared,
        base_clears_before,
        "target-only incremental send must not clear base"
    );
    let m_final_id = rep_b.published[0].manifest_id;

    let mut final_vol = MemIo::new(layout.total_blocks());
    restore_checkpoint(
        &mut store,
        manifest_prefix,
        m_final_id,
        &dek,
        &cfg,
        &mut final_vol,
    )
    .unwrap();
    let mut fs_final = SnapFs::open(final_vol, layout, None, 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(
        read_snapfs_file(&mut fs_final, b"big.bin"),
        Some(overwritten)
    );
    assert_eq!(
        read_snapfs_file(&mut fs_final, b"after_revoke.bin"),
        Some(final_data)
    );
    assert_eq!(
        read_snapfs_file(&mut fs_final, b"extra_mid.txt"),
        Some(extra_mid_data)
    );
    assert_eq!(
        read_snapfs_file(&mut fs_final, b"tick_a.txt"),
        Some(tick_a_data)
    );
    assert_eq!(
        read_snapfs_file(&mut fs_final, b"tick_b.txt"),
        Some(tick_b_data)
    );
}
