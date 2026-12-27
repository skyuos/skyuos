//! `IT08a-tdx-bringup-sim` joined end-to-end simulation test suite
//! (silicon follow-up deferred to `IT08b-tdx-bringup-hw`).
//!
//! Exercises the real joined Intel TDX confidential boot & attestation stack
//! with `test-console` OFF and zero external crates added to
//! `crates/linux-abi/Cargo.toml`:
//!
//! 1. `HV22` TDX boot initialization (`tdx_boot_init`), `L0_SWIOTLB` shared-GPA
//!    confinement (`map_swiotlb_to_shared`), and private page-table tree
//!    validation (`validate_private_page_table_tree`).
//! 2. `HV24` measured Partition 0 image gating (`load_elf_image` /
//!    `stage_elf_into_ram` reject `partition_id == 0`, SHA-256 constant-time
//!    digest check, `MeasuredRegion` bounds).
//! 3. `HV17` / `HV23` Partition 0 call gate (`dispatch_p0_call`):
//!    - `P0Call::ConsoleWrite` (`0x0106`) returns `HvStatus::Enosys` to Partition 0
//!      and `HvStatus::Eperm` to agents when `test-console` is disabled.
//!    - `P0Call::GetAttestationReport` (`0x0100`) returns `HvStatus::Eperm` to agents.
//! 4. `HV23` `TdxReportExtHandler` (`0x0100` -> `TDG.MR.REPORT` ->
//!    `TDG.VP.VMCALL<GetQuote>` -> `TestTdxQeSigner` Quote v4 -> `L0_SWIOTLB` and
//!    private staging scrub) wired into
//!    `KmsTransportClient::fetch_and_install_deks_wire` over real
//!    `P0NetEndpoint` TLS 1.3 loopback with live RFC 8446 §7.5 exporter binding
//!    to `TdxKmsLoopback` (`KmsServerDispatcher::new_with_wire_verifier` +
//!    `MockKms::new_for_wire_verifier` + `TdxEvidenceVerifier`).
//! 5. **Deny matrix (10 cases):** wrong `MRTD`, wrong `MRSEAM`, `DEBUG == 1`,
//!    `SEPT_VE_DISABLE == 0`, `MIGRATABLE == 1`, masked byte `tee_tcb_svn`
//!    downgrade, bad QE signature, cross-TEE `SevSnpReport` downgrade,
//!    `TestEd25519` downgrade, and missing placement grant -> zero DEKs released
//!    AND encrypted SnapFS mount fails closed with `Err(BlockIoError::IoError)`.
//! 6. **Separate nonce-replay test:** verifies `KmsServerErrorCode::ReplayedNonce`
//!    explicitly against `KmsServerDispatcher::new_with_wire_verifier`.
//! 7. **Allow path:** releases `KMS_RELEASED_DEK` (`!= IT02_FIXTURE_DEK`), mounts
//!    the encrypted SnapFS root via `VirtioBlk` -> `BlkBackend` ->
//!    `BlockHarvester<TenantDekTable>` -> `VolumeCrypto`, boots `AgentKernel`
//!    reading the secret marker from `/marker.txt`, verifies `SYS_WRITE(1)`
//!    returns exact `marker_len`, verifies the marker was written into real
//!    `AgentFrame` DMA `CONSOLE_RING` drained by non-`test-console`
//!    `ConsoleDrainer` with `data_reads == 0`, and asserts the remote TCP
//!    collector received the exact marker.

#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use cvm_hv::bounce_io::BounceMem;
use cvm_hv::elf_loader::{
    load_elf_image, stage_elf_into_ram, validate_elf64, ElfError, PartitionRam,
};
use cvm_hv::events_timer::AtomicVcpuSharedState;
use cvm_hv::measured_p0::{ct_eq_digest, sha256_digest, MeasuredP0Error, MeasuredRegion};
use cvm_hv::p0_gate::{
    dispatch_p0_call, ActiveUserTracker, EventIpiSender, NoP0Extension, P0GateError, P0MemIo,
    SnapAckQueueTable,
};
use cvm_hv::page_table::{FrameId, PageTableMemory, PTE_PRESENT, PTE_WRITABLE};
use cvm_hv::partition_map::{HpaRange, StaticPartitionMap};
use cvm_hv::syscall::HypercallRegs;
use cvm_hv::tdx::{
    map_swiotlb_to_shared, tdx_boot_init, validate_private_page_table_tree, TdcallArgs,
    TdcallBackend, TdxError, TDG_MEM_PAGE_ACCEPT, TDG_MR_REPORT, TDG_VP_INFO, TDG_VP_VMCALL,
    TDVMCALL_GET_QUOTE, TDVMCALL_MAP_GPA, TDVMCALL_STATUS_SUCCESS, TDX_GPAW_48, TDX_SUCCESS,
};
use cvm_hv::tdx_report::{
    GetQuoteHeader, PrivateTdcallMem, QuoteBounceState, TdxReportConfig, TdxReportExtHandler,
    ATTESTATION_REQ_LEN, ATTESTATION_RESP_HEADER_LEN, GET_QUOTE_HEADER_LEN,
    GET_QUOTE_HEADER_VERSION, GET_QUOTE_SUCCESS, REPORT_DATA_SIZE, TDREPORT_REPORT_DATA_OFFSET,
    TDREPORT_SIZE,
};
use frame_api::{EventMask, FrameError, P0Frame, UntypedSliceOps, VerifiedFrame, VmSpaceOps};
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use frame_mock::{MockConfig, MockDmaRegion, MockFrame, MockUserSpace};
use hv_abi::{
    AttestationReq, BootInfo, BounceIoComp, BounceIoOp, HvStatus, MmuProgress, P0CallNumber,
    ProtFlags, UserExitInfo, UserExitReason, UserRegs, CONSOLE_RING_DATA, CONSOLE_RING_DATA_LEN,
    EV_VIRTIO_BLK, INIT_CMDLINE_MAX, PAGE_SIZE, STATIC_DMA_ARENA_SIZE, VIRTIO_BLK_DATA,
    VIRTIO_BLK_RING, VIRTIO_NET_RX_DATA, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA,
    VIRTIO_NET_TX_RING,
};
use linux_abi::{
    agent_socket_table_config, AgentKernel, AgentKernelConfig, EntropyError, EntropyMode,
    EntropySource as LinuxEntropySource, Errno, SockAddrIn, SYS_CLOSE, SYS_CONNECT, SYS_EXIT_GROUP,
    SYS_OPENAT, SYS_READ, SYS_SENDTO, SYS_SOCKET, SYS_WRITE,
};
use net_core::{
    instant_from_nanos, L3Config, L3Interface, NetDevice, SocketAddrV4, SocketStack,
    VirtioNetAdapter, AF_INET, SOCK_NONBLOCK, SOCK_STREAM,
};
use partition0_io::{
    decode_kms_response_frame, derive_volume_xts_key, encode_kms_request_frame,
    AttestationProtocolTag, BlkBackend, BlockHarvester, BootIdentity, ConsoleDrainer,
    CoordinatorGrantSigner, DeviceSplitRing, EgressPolicy, EntropySource, ForwarderConfig,
    GroConfig, GroTable, HarvesterConfig, IdentityError, InboundOutcome, KmsClient, KmsClientError,
    KmsClock, KmsDispatchOutcome, KmsRpcRequest, KmsRpcResponse, KmsServerDispatcher,
    KmsServerErrorCode, KmsTransportClient, KmsTransportError, KmsWireEvidence,
    KmsWireEvidenceProvider, L3Forwarder, LaunchDigest, MockKms, OutboundArpOutcome,
    RxDeliverResult, SnpReportParams, TdxEvidencePolicy, TdxEvidenceVerifier, TdxKmsLoopback,
    TdxQuoteParams, TdxQuoteV4, TenantDekTable, TestEvidenceSigner, TestTdxQeSigner,
    TestVcekSigner, TxPollResult, UpstreamBlkConfig, UpstreamBlkDriver, UpstreamNetConfig,
    UpstreamNetDriver, VirtioNetBackend, VirtioNetHdr as P0NetHdr, VolumeCrypto, VolumeExtent,
    VolumeTable, WireReleaseDeksRequest, WorkerContext, XtsAes256, CONSOLE_RING_HEAD_OFFSET,
    CONSOLE_RING_TAIL_OFFSET, DEK_LEN, ETH_ADDR_LEN, ETH_HDR_LEN, GRANT_ID_LEN, GUEST_IPV4_ADDR,
    IP_PROTO_TCP, LAUNCH_DIGEST_LEN, REQUIRED_UPSTREAM_BLK_FEATURES, TCP_FLAG_ACK, TCP_FLAG_FIN,
    TCP_FLAG_SYN, TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN, TDX_MR_LEN, TDX_QE_CERT_DATA_TYPE_QE_REPORT,
    TDX_QUOTE_V4_MIN_LEN, TDX_TCB_SVN_LEN, TDX_TD_ATTR_DEBUG_BIT, TDX_TD_ATTR_DEFAULT_VALID,
    TDX_TD_ATTR_MIGRATABLE_BIT, TLS_EXPORTER_LEN, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_GUEST_CSUM,
    VIRTIO_NET_F_GUEST_TSO4, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_HDR_GSO_NONE,
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN,
};
use snapfs_core::{
    BlockId, BlockIo, BlockIoError, CreateAttrs, FsOps, PoolLayout, SnapFs, BLOCK_SIZE,
};
use virtio_guest::blk::{BlkTransport, VirtioBlk, REQUIRED_BLK_FEATURES};
use virtio_guest::net::{VirtioNetDevice, REQUIRED_NET_FEATURES};

/// Public test-only IT02 fixture DEK (`scripts/run-qemu-it02.sh` / `snapfs-tools::fixture`).
const IT02_FIXTURE_DEK: [u8; DEK_LEN] = [
    0x49, 0x54, 0x30, 0x32, 0x5f, 0x46, 0x49, 0x58, 0x54, 0x55, 0x52, 0x45, 0x5f, 0x44, 0x45, 0x4b,
    0x91, 0x73, 0x55, 0x37, 0x19, 0xfb, 0xdd, 0xbf, 0x20, 0x42, 0x64, 0x86, 0xa8, 0xca, 0xec, 0x0e,
];

/// Distinct KMS-released tenant DEK (strictly `!= IT02_FIXTURE_DEK`).
const KMS_RELEASED_DEK: [u8; DEK_LEN] = [0x8D; DEK_LEN];

const ALLOWED_MRTD: LaunchDigest = [0xD7; LAUNCH_DIGEST_LEN];
const ALLOWED_MRSEAM: [u8; TDX_MR_LEN] = [0xE3; TDX_MR_LEN];
const MIN_TEE_TCB_SVN: [u8; TDX_TCB_SVN_LEN] = [5, 2, 1, 3, 2, 1, 1, 1, 0, 0, 0, 0, 0, 0, 8, 12];
const TENANT_ID: &str = "tenant-tdx";
const BLK_VOLUME_ID: u64 = 0x5444_5838;
const SECRET_MARKER: &[u8] = b"IT08A_CONFIDENTIAL_MARKER_7C2E\n";

const MAP_BASE_HPA: u64 = 0x0020_0000;
const SHARED_GPA_BIT_48: u64 = 1u64 << 47;
const QUOTE_SWIOTLB_OFFSET: usize = 0;
const QUOTE_SWIOTLB_LEN: usize = 4096;

const AGENT_ID: u16 = 1;
const EXT_MTU: u16 = 1500;
const EXT_MSS: u16 = EXT_MTU - 40;
const P0_EXT_IP: [u8; 4] = [203, 0, 113, 10];
const GATEWAY_IP: [u8; 4] = [203, 0, 113, 1];
const GUEST_GW_IP: [u8; 4] = [10, 0, 2, 1];
const COLLECTOR_IP: [u8; 4] = [93, 184, 216, 34];
const COLLECTOR_PORT: u16 = 9443;
const P0_MAC: [u8; ETH_ADDR_LEN] = [0x02, 0x00, 0x53, 0x4B, 0x59, 0x02];
const GW_MAC: [u8; ETH_ADDR_LEN] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
const FEATURES_NET_TSO_ON: u64 =
    VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_HOST_TSO4 | VIRTIO_NET_F_GUEST_TSO4;
const UPSTREAM_TX_STAGING: usize = 0;
const UPSTREAM_RX_STAGING: usize = 128 * 1024;
const BLK_TOTAL_BLOCKS: u64 = 256;
const BLK_LOG_BLOCKS: u64 = 8;
const BLK_CAPACITY_SECTORS: u64 = BLK_TOTAL_BLOCKS * 8;

// ============================================================================
// Deterministic RNG & clocks
// ============================================================================

struct SplitMixRng(u64);
impl SplitMixRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_byte(&mut self) -> u8 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        (z & 0xFF) as u8
    }
}
impl EntropySource for SplitMixRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
        for b in dest {
            *b = self.next_byte();
        }
        Ok(())
    }
}

struct TestLinuxEntropy(u8);
impl LinuxEntropySource for TestLinuxEntropy {
    fn fill_bytes(&mut self, dst: &mut [u8], _mode: EntropyMode) -> Result<(), EntropyError> {
        for b in dst {
            self.0 = self.0.wrapping_add(41);
            *b = self.0;
        }
        Ok(())
    }
    fn reseed(&mut self, seed: [u8; 32]) -> Result<(), Errno> {
        self.0 = seed[0];
        Ok(())
    }
}

struct TestKmsClock {
    now_ns: u64,
    unix_secs: u64,
}
impl TestKmsClock {
    fn new() -> Self {
        Self {
            now_ns: 1_000_000_000,
            unix_secs: TdxKmsLoopback::VALID_UNIX_SECS,
        }
    }
}
impl KmsClock for TestKmsClock {
    fn now_ns(&mut self) -> u64 {
        self.now_ns
    }
    fn now_unix_secs(&mut self) -> u64 {
        self.unix_secs
    }
    fn wait_ns(&mut self, delay_ns: u64) {
        self.now_ns = self.now_ns.saturating_add(delay_ns.min(1_000_000));
    }
}

// ============================================================================
// Simulated HV22/HV23 Intel TDX platform backends
// ============================================================================

fn encode_attestation_req_le(req: &AttestationReq, out: &mut [u8; ATTESTATION_REQ_LEN]) {
    out[0..4].copy_from_slice(&req.protocol_tag.to_le_bytes());
    out[4..8].copy_from_slice(&req.hpke_pubkey_len.to_le_bytes());
    out[8..12].copy_from_slice(&req.signing_pubkey_len.to_le_bytes());
    out[12..16].copy_from_slice(&req.reserved0.to_le_bytes());
    out[16..81].copy_from_slice(&req.hpke_pubkey);
    out[81..146].copy_from_slice(&req.signing_pubkey);
    out[146..152].copy_from_slice(&req.reserved1);
    out[152..184].copy_from_slice(&req.nonce);
    out[184..216].copy_from_slice(&req.tls_exporter);
}

struct SimP0Mem {
    base_gpa: u64,
    bytes: Vec<u8>,
}
impl SimP0Mem {
    fn new(base_gpa: u64, len: usize) -> Self {
        Self {
            base_gpa,
            bytes: vec![0u8; len],
        }
    }
    fn slice_mut(&mut self, gpa: u64, len: usize) -> Result<&mut [u8], HvStatus> {
        let off = usize::try_from(gpa.checked_sub(self.base_gpa).ok_or(HvStatus::Efault)?)
            .map_err(|_| HvStatus::Efault)?;
        let end = off.checked_add(len).ok_or(HvStatus::Efault)?;
        self.bytes.get_mut(off..end).ok_or(HvStatus::Efault)
    }
}
impl P0MemIo for SimP0Mem {
    fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
        let off = usize::try_from(gpa.checked_sub(self.base_gpa).ok_or(HvStatus::Efault)?)
            .map_err(|_| HvStatus::Efault)?;
        let end = off.checked_add(dst.len()).ok_or(HvStatus::Efault)?;
        let src = self.bytes.get(off..end).ok_or(HvStatus::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }
    fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
        let dst = self.slice_mut(gpa, src.len())?;
        dst.copy_from_slice(src);
        Ok(())
    }
}

struct SimPrivateMem {
    base_gpa: u64,
    bytes: Vec<u8>,
}
impl SimPrivateMem {
    fn new(base_gpa: u64, len: usize) -> Self {
        Self {
            base_gpa,
            bytes: vec![0u8; len],
        }
    }
    fn is_scrubbed(&self, gpa: u64, len: usize) -> bool {
        let off = (gpa - self.base_gpa) as usize;
        self.bytes[off..off + len].iter().all(|&b| b == 0)
    }
}
impl PrivateTdcallMem for SimPrivateMem {
    fn write_private_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
        let off = usize::try_from(gpa.checked_sub(self.base_gpa).ok_or(HvStatus::Efault)?)
            .map_err(|_| HvStatus::Efault)?;
        let end = off.checked_add(src.len()).ok_or(HvStatus::Efault)?;
        let dst = self.bytes.get_mut(off..end).ok_or(HvStatus::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }
    fn read_private_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
        let off = usize::try_from(gpa.checked_sub(self.base_gpa).ok_or(HvStatus::Efault)?)
            .map_err(|_| HvStatus::Efault)?;
        let end = off.checked_add(dst.len()).ok_or(HvStatus::Efault)?;
        let src = self.bytes.get(off..end).ok_or(HvStatus::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }
    fn zero_private_bytes(&mut self, gpa: u64, len: usize) -> Result<(), HvStatus> {
        let off = usize::try_from(gpa.checked_sub(self.base_gpa).ok_or(HvStatus::Efault)?)
            .map_err(|_| HvStatus::Efault)?;
        let end = off.checked_add(len).ok_or(HvStatus::Efault)?;
        let dst = self.bytes.get_mut(off..end).ok_or(HvStatus::Efault)?;
        dst.fill(0);
        Ok(())
    }
}

struct SimBounceMem {
    bytes: Vec<u8>,
}
impl SimBounceMem {
    fn new(len: usize) -> Self {
        Self {
            bytes: vec![0u8; len],
        }
    }
    fn is_scrubbed(&self, offset: usize, len: usize) -> bool {
        self.bytes[offset..offset + len].iter().all(|&b| b == 0)
    }
}
impl BounceMem for SimBounceMem {
    fn read_swiotlb(&self, swiotlb_offset: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
        let end = swiotlb_offset
            .checked_add(dst.len())
            .ok_or(HvStatus::Efault)?;
        let src = self
            .bytes
            .get(swiotlb_offset..end)
            .ok_or(HvStatus::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }
    fn write_swiotlb(&mut self, swiotlb_offset: usize, src: &[u8]) -> Result<(), HvStatus> {
        let end = swiotlb_offset
            .checked_add(src.len())
            .ok_or(HvStatus::Efault)?;
        let dst = self
            .bytes
            .get_mut(swiotlb_offset..end)
            .ok_or(HvStatus::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }
    fn zero_swiotlb(&mut self, swiotlb_offset: usize, len: usize) -> Result<(), HvStatus> {
        let end = swiotlb_offset.checked_add(len).ok_or(HvStatus::Efault)?;
        let dst = self
            .bytes
            .get_mut(swiotlb_offset..end)
            .ok_or(HvStatus::Efault)?;
        dst.fill(0);
        Ok(())
    }
}

struct NoopEventIpi;
impl EventIpiSender for NoopEventIpi {
    fn send_event_ipi(&mut self, _target_core_id: u16) -> Result<(), P0GateError> {
        Ok(())
    }
}

struct SimTdxState {
    signer: Arc<TestTdxQeSigner>,
    mrtd: LaunchDigest,
    mrseam: [u8; TDX_MR_LEN],
    tee_tcb_svn: [u8; TDX_TCB_SVN_LEN],
    tdattributes: u64,
    accepted_pages: Vec<u64>,
    mapped_shared: Vec<(u64, u64)>,
    priv_mem: SimPrivateMem,
    bounce_mem: SimBounceMem,
    swiotlb_base: u64,
    qe_auth_data: Vec<u8>,
    nested_cert_data: Vec<u8>,
}

struct SharedTdcallBackend(Rc<RefCell<SimTdxState>>);
impl TdcallBackend for SharedTdcallBackend {
    fn tdcall(&mut self, leaf: u64, args: &mut TdcallArgs) -> u64 {
        let mut st = self.0.borrow_mut();
        match leaf {
            TDG_VP_INFO => {
                args.rcx = u64::from(TDX_GPAW_48);
                args.rdx = st.tdattributes;
                args.r8 = (1u64 << 32) | 1u64;
                args.r9 = 0;
                TDX_SUCCESS
            }
            TDG_MEM_PAGE_ACCEPT => {
                let gpa = args.rcx & !0xFFF;
                st.accepted_pages.push(gpa);
                TDX_SUCCESS
            }
            TDG_MR_REPORT => {
                let tdreport_gpa = args.rcx;
                let rdata_gpa = args.rdx;
                let mut rdata = [0u8; REPORT_DATA_SIZE];
                st.priv_mem
                    .read_private_bytes(rdata_gpa, &mut rdata)
                    .expect("read REPORTDATA");
                let mut tdreport = [0u8; TDREPORT_SIZE];
                tdreport
                    [TDREPORT_REPORT_DATA_OFFSET..TDREPORT_REPORT_DATA_OFFSET + REPORT_DATA_SIZE]
                    .copy_from_slice(&rdata);
                st.priv_mem
                    .write_private_bytes(tdreport_gpa, &tdreport)
                    .expect("write TDREPORT");
                TDX_SUCCESS
            }
            TDG_VP_VMCALL => match args.r11 {
                TDVMCALL_MAP_GPA => {
                    st.mapped_shared.push((args.r12, args.r13));
                    args.r10 = TDVMCALL_STATUS_SUCCESS;
                    args.r11 = 0;
                    TDX_SUCCESS
                }
                TDVMCALL_GET_QUOTE => {
                    let shared_gpa = args.r12;
                    let buf_len = args.r13 as usize;
                    let priv_gpa = shared_gpa & !SHARED_GPA_BIT_48;
                    let off = (priv_gpa - st.swiotlb_base) as usize;
                    let mut tdreport = [0u8; TDREPORT_SIZE];
                    st.bounce_mem
                        .read_swiotlb(off + GET_QUOTE_HEADER_LEN, &mut tdreport)
                        .expect("read TDREPORT from SWIOTLB");
                    let mut rdata = [0u8; REPORT_DATA_SIZE];
                    rdata.copy_from_slice(
                        &tdreport[TDREPORT_REPORT_DATA_OFFSET
                            ..TDREPORT_REPORT_DATA_OFFSET + REPORT_DATA_SIZE],
                    );
                    let mut params = TdxQuoteParams::new(st.mrtd, st.mrseam, st.tee_tcb_svn, rdata);
                    params.tdattributes = st.tdattributes;
                    let quote = st
                        .signer
                        .sign_quote_with_tail(
                            &params,
                            &st.qe_auth_data,
                            TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN,
                            &st.nested_cert_data,
                        )
                        .expect("sign TDX Quote v4");
                    assert!(GET_QUOTE_HEADER_LEN + quote.len() <= buf_len);
                    let rsp_hdr = GetQuoteHeader {
                        version: GET_QUOTE_HEADER_VERSION,
                        status: GET_QUOTE_SUCCESS,
                        in_len: TDREPORT_SIZE as u32,
                        out_len: quote.len() as u32,
                    };
                    st.bounce_mem
                        .write_swiotlb(off, &rsp_hdr.encode_le())
                        .expect("write GetQuote header");
                    st.bounce_mem
                        .write_swiotlb(off + GET_QUOTE_HEADER_LEN, &quote)
                        .expect("write Quote v4 to SWIOTLB");
                    args.r10 = TDVMCALL_STATUS_SUCCESS;
                    TDX_SUCCESS
                }
                _ => {
                    args.r10 = 0x8000_0000_0000_0003;
                    TDX_SUCCESS
                }
            },
            _ => 0xC000_0100_0000_0000,
        }
    }
}

struct SharedPrivMem(Rc<RefCell<SimTdxState>>);
impl PrivateTdcallMem for SharedPrivMem {
    fn write_private_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
        self.0.borrow_mut().priv_mem.write_private_bytes(gpa, src)
    }
    fn read_private_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
        self.0.borrow().priv_mem.read_private_bytes(gpa, dst)
    }
    fn zero_private_bytes(&mut self, gpa: u64, len: usize) -> Result<(), HvStatus> {
        self.0.borrow_mut().priv_mem.zero_private_bytes(gpa, len)
    }
}

struct SharedBounceMem(Rc<RefCell<SimTdxState>>);
impl BounceMem for SharedBounceMem {
    fn read_swiotlb(&self, swiotlb_offset: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
        self.0.borrow().bounce_mem.read_swiotlb(swiotlb_offset, dst)
    }
    fn write_swiotlb(&mut self, swiotlb_offset: usize, src: &[u8]) -> Result<(), HvStatus> {
        self.0
            .borrow_mut()
            .bounce_mem
            .write_swiotlb(swiotlb_offset, src)
    }
    fn zero_swiotlb(&mut self, swiotlb_offset: usize, len: usize) -> Result<(), HvStatus> {
        self.0
            .borrow_mut()
            .bounce_mem
            .zero_swiotlb(swiotlb_offset, len)
    }
}

enum OverrideEvidenceMode {
    SevSnp(Arc<TestVcekSigner>),
    TestEd25519(Arc<TestEvidenceSigner>),
}

/// Bridges `KmsWireEvidenceProvider` straight into `cvm_hv::p0_gate::dispatch_p0_call`
/// -> `cvm_hv::tdx_report::TdxReportExtHandler` (`0x0100`).
struct HvTdxEvidenceProvider {
    map: StaticPartitionMap,
    tdx_state: Rc<RefCell<SimTdxState>>,
    bounce_state: QuoteBounceState,
    p0_mem: SimP0Mem,
    swiotlb_scrub_verified: usize,
    private_scrub_verified: usize,
    override_mode: Option<OverrideEvidenceMode>,
}

impl HvTdxEvidenceProvider {
    fn new(signer: Arc<TestTdxQeSigner>) -> Self {
        let map = StaticPartitionMap::reference_64_agent_layout(MAP_BASE_HPA);
        let priv_base = map.hv_reserved.base;
        let priv_len = map.hv_reserved.len as usize;
        let tdx_state = Rc::new(RefCell::new(SimTdxState {
            signer,
            mrtd: ALLOWED_MRTD,
            mrseam: ALLOWED_MRSEAM,
            tee_tcb_svn: MIN_TEE_TCB_SVN,
            tdattributes: TDX_TD_ATTR_DEFAULT_VALID,
            accepted_pages: Vec::new(),
            mapped_shared: Vec::new(),
            priv_mem: SimPrivateMem::new(priv_base, priv_len),
            bounce_mem: SimBounceMem::new(map.swiotlb.len as usize),
            swiotlb_base: map.swiotlb.base,
            qe_auth_data: Vec::new(),
            nested_cert_data: Vec::new(),
        }));
        Self {
            map,
            tdx_state,
            bounce_state: QuoteBounceState::Idle,
            p0_mem: SimP0Mem::new(0, 64 * 1024),
            swiotlb_scrub_verified: 0,
            private_scrub_verified: 0,
            override_mode: None,
        }
    }
}

impl KmsWireEvidenceProvider for HvTdxEvidenceProvider {
    fn attest_wire(&mut self, req: &AttestationReq) -> Result<KmsWireEvidence, KmsClientError> {
        if let Some(mode) = self.override_mode.take() {
            let rd = cvm_hv::tdx_report::report_data_for_req(req)
                .expect("compute live REPORT_DATA for downgrade fixture");
            return match mode {
                OverrideEvidenceMode::SevSnp(vcek) => {
                    let report = vcek
                        .sign_report(&SnpReportParams::new(ALLOWED_MRTD, 1, rd))
                        .unwrap();
                    Ok(KmsWireEvidence::SevSnpReport(report))
                }
                OverrideEvidenceMode::TestEd25519(ev_signer) => {
                    let ev = ev_signer
                        .sign_evidence(
                            AttestationProtocolTag::P0KmsV1,
                            ALLOWED_MRTD,
                            10,
                            false,
                            false,
                            rd,
                        )
                        .unwrap();
                    Ok(KmsWireEvidence::TestEd25519(ev))
                }
            };
        }

        let req_gpa = 0x1000u64;
        let resp_gpa = 0x2000u64;
        let p0_rodata_end = 0x1000u64;
        let mut req_wire = [0u8; ATTESTATION_REQ_LEN];
        encode_attestation_req_le(req, &mut req_wire);
        self.p0_mem
            .write_p0_bytes(req_gpa, &req_wire)
            .expect("write AttestationReq");

        let tdreport_gpa = self.map.hv_reserved.base;
        let report_data_gpa = self.map.hv_reserved.base + 0x1000;
        let cfg = TdxReportConfig {
            shared_gpa_bit: SHARED_GPA_BIT_48,
            tdreport_gpa,
            report_data_gpa,
            swiotlb_offset: QUOTE_SWIOTLB_OFFSET,
            swiotlb_buf_len: QUOTE_SWIOTLB_LEN,
            p0_rodata_end,
        };

        let max_quote_len = cfg.swiotlb_buf_len - GET_QUOTE_HEADER_LEN;
        let resp_cap = ATTESTATION_RESP_HEADER_LEN + max_quote_len;
        assert!(
            resp_gpa + (resp_cap as u64) <= self.p0_mem.bytes.len() as u64,
            "P0 response buffer must hold ATTESTATION_RESP_HEADER_LEN + max quote payload"
        );

        let mut backend = SharedTdcallBackend(Rc::clone(&self.tdx_state));
        let mut priv_mem = SharedPrivMem(Rc::clone(&self.tdx_state));
        let mut bounce_mem = SharedBounceMem(Rc::clone(&self.tdx_state));
        let mut inner = NoP0Extension;
        let mut tdx_ext = TdxReportExtHandler::new(
            &self.map,
            cfg,
            &mut self.bounce_state,
            &mut self.p0_mem,
            &mut backend,
            &mut priv_mem,
            &mut bounce_mem,
            |_| {},
            &mut inner,
        );
        let active = ActiveUserTracker::new();
        let ack_queues = SnapAckQueueTable::new();
        let mut ipi = NoopEventIpi;
        let regs = HypercallRegs {
            rax: P0CallNumber::GetAttestationReport.as_u64(),
            rdi: req_gpa,
            rsi: resp_gpa,
            rdx: resp_cap as u64,
            r10: 0,
            r8: 0,
            r9: 0,
            rcx: 0,
            r11: 0,
        };
        let mut dummy_p0_mem = SimP0Mem::new(0, 4096);
        let res = dispatch_p0_call::<AtomicVcpuSharedState, _, _, _>(
            &self.map,
            0,
            0,
            0,
            p0_rodata_end,
            &regs,
            &[],
            None,
            &active,
            &ack_queues,
            &mut dummy_p0_mem,
            &mut ipi,
            &mut tdx_ext,
        );
        assert_eq!(res.rax, HvStatus::Ok as u64, "HV23 0x0100 failed");
        let total_len = res.rdx as usize;
        assert!(total_len > ATTESTATION_RESP_HEADER_LEN);

        // Verify both L0_SWIOTLB and private TDG.MR.REPORT staging buffers were scrubbed.
        {
            let st = self.tdx_state.borrow();
            assert!(
                st.bounce_mem
                    .is_scrubbed(QUOTE_SWIOTLB_OFFSET, QUOTE_SWIOTLB_LEN),
                "L0_SWIOTLB bounce buffer was not scrubbed after 0x0100"
            );
            assert!(
                st.priv_mem.is_scrubbed(tdreport_gpa, TDREPORT_SIZE),
                "private TDREPORT staging buffer was not scrubbed"
            );
            assert!(
                st.priv_mem.is_scrubbed(report_data_gpa, REPORT_DATA_SIZE),
                "private REPORTDATA staging buffer was not scrubbed"
            );
        }
        self.swiotlb_scrub_verified += 1;
        self.private_scrub_verified += 1;

        let quote_len = total_len - ATTESTATION_RESP_HEADER_LEN;
        let mut quote = vec![0u8; quote_len];
        self.p0_mem
            .read_p0_bytes(resp_gpa + ATTESTATION_RESP_HEADER_LEN as u64, &mut quote)
            .expect("read TDX quote");
        Ok(KmsWireEvidence::TdxQuote(quote))
    }
}

// ============================================================================
// Encrypted SnapFS backing disk + BlockHarvester<TenantDekTable> bridge
// ============================================================================

#[derive(Clone)]
struct MemBlk(Arc<Mutex<Vec<u8>>>);
impl MemBlk {
    fn new(blocks: u64) -> Self {
        Self(Arc::new(Mutex::new(vec![
            0u8;
            (blocks as usize) * BLOCK_SIZE
        ])))
    }
}
impl BlockIo for MemBlk {
    fn num_blocks(&self) -> u64 {
        (self.0.lock().unwrap().len() / BLOCK_SIZE) as u64
    }
    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        let g = self.0.lock().unwrap();
        let off = (start.0 as usize) * BLOCK_SIZE;
        buf.copy_from_slice(&g[off..off + buf.len()]);
        Ok(())
    }
    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        let mut g = self.0.lock().unwrap();
        let off = (start.0 as usize) * BLOCK_SIZE;
        g[off..off + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

fn minimal_elf(entry: u64) -> Vec<u8> {
    let mut e = vec![0u8; 4096];
    e[0..4].copy_from_slice(b"\x7fELF");
    e[4] = 2;
    e[5] = 1;
    e[6] = 1;
    e[16..18].copy_from_slice(&2u16.to_le_bytes());
    e[18..20].copy_from_slice(&62u16.to_le_bytes());
    e[20..24].copy_from_slice(&1u32.to_le_bytes());
    e[24..32].copy_from_slice(&entry.to_le_bytes());
    e[32..40].copy_from_slice(&64u64.to_le_bytes());
    e[52..54].copy_from_slice(&64u16.to_le_bytes());
    e[54..56].copy_from_slice(&56u16.to_le_bytes());
    e[56..58].copy_from_slice(&1u16.to_le_bytes());
    let p = 64;
    e[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    e[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    e[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes());
    e[p + 16..p + 24].copy_from_slice(&entry.to_le_bytes());
    e[p + 24..p + 32].copy_from_slice(&entry.to_le_bytes());
    e[p + 32..p + 40].copy_from_slice(&4096u64.to_le_bytes());
    e[p + 40..p + 48].copy_from_slice(&4096u64.to_le_bytes());
    e[p + 48..p + 56].copy_from_slice(&4096u64.to_le_bytes());
    e
}

fn build_encrypted_snapfs_ciphertext(dek_bytes: &[u8; DEK_LEN], marker: &[u8]) -> Vec<u8> {
    let layout = PoolLayout::new(BLK_TOTAL_BLOCKS, BLK_LOG_BLOCKS).unwrap();
    let plain_blk = MemBlk::new(BLK_TOTAL_BLOCKS);
    let plain_handle = plain_blk.clone();
    let mut fs = SnapFs::format(plain_blk, layout, [0x77; 32], 16, 1000, false).unwrap();
    let root = fs.root();
    let init_h = fs
        .create(root, b"init", CreateAttrs::new(0o755, 0, 0, 1000))
        .unwrap();
    fs.write(init_h, 0, &minimal_elf(0x40_0000), 1000).unwrap();
    let marker_h = fs
        .create(root, b"marker.txt", CreateAttrs::new(0o644, 0, 0, 1000))
        .unwrap();
    fs.write(marker_h, 0, marker, 1000).unwrap();
    fs.sync(1000).unwrap();
    drop(fs);

    let mut disk = plain_handle.0.lock().unwrap().clone();
    let xts_key = derive_volume_xts_key(dek_bytes, BLK_VOLUME_ID).unwrap();
    let mut cipher = XtsAes256::from_volume_key(&xts_key);
    cipher.encrypt_blocks(0, &mut disk).unwrap();
    disk
}

struct BlkHarvesterRig {
    p0_frame: MockP0Frame,
    arena: MockArenaView,
    backends: [BlkBackend; 1],
    harvester: BlockHarvester<TenantDekTable>,
    ctx: WorkerContext,
    backing_disk: Arc<Mutex<Vec<u8>>>,
}

impl BlkHarvesterRig {
    fn new(table: TenantDekTable, backing_disk: Vec<u8>) -> Self {
        let p0_frame = MockP0Frame::new(0, AGENT_ID);
        let arena = p0_frame.clone_agent_arena(AGENT_ID).unwrap();
        let crypto = VolumeCrypto::new(table);
        let extent = VolumeExtent::new(0, 0, BLK_CAPACITY_SECTORS).unwrap();
        let vol_table = VolumeTable::new(vec![(AGENT_ID, extent)]).unwrap();
        let mut harvester =
            BlockHarvester::new(vol_table, crypto, HarvesterConfig::default()).unwrap();
        let drv = UpstreamBlkDriver::attach(UpstreamBlkConfig::new(
            0,
            REQUIRED_UPSTREAM_BLK_FEATURES,
            BLK_CAPACITY_SECTORS,
        ))
        .unwrap();
        harvester.add_device(drv).unwrap();
        harvester.bind_volume(AGENT_ID, BLK_VOLUME_ID).unwrap();

        let ring = DeviceSplitRing::new(
            AGENT_ID,
            EV_VIRTIO_BLK,
            VIRTIO_BLK_RING.offset,
            VIRTIO_BLK_DATA,
        )
        .unwrap();
        let backend = BlkBackend::new(ring, extent).unwrap();
        let ctx = WorkerContext::new(0, vec![AGENT_ID]).unwrap();
        Self {
            p0_frame,
            arena,
            backends: [backend],
            harvester,
            ctx,
            backing_disk: Arc::new(Mutex::new(backing_disk)),
        }
    }

    fn pump_once(&mut self) {
        self.harvester
            .harvest_sweep(&mut self.ctx, &mut self.p0_frame, &mut self.backends)
            .expect("harvest_sweep");
        let ops = std::mem::take(&mut self.p0_frame.submitted_bounce_io);
        let staging_base = self.p0_frame.bounce_staging_range().base;
        let staging = self.p0_frame.clone_staging_view();
        let mut disk = self.backing_disk.lock().unwrap();
        for op in ops {
            let off = (op.lba as usize) * 512;
            let len = op.len as usize;
            let status = match BounceIoOp::try_from(op.op) {
                Ok(BounceIoOp::Read) => {
                    if off + len <= disk.len() {
                        staging
                            .write_bytes(
                                (op.buf_gpa - staging_base) as usize,
                                &disk[off..off + len],
                            )
                            .unwrap();
                        HvStatus::Ok as u32
                    } else {
                        HvStatus::Eio as u32
                    }
                }
                Ok(BounceIoOp::Write) => {
                    if off + len <= disk.len() {
                        let mut tmp = vec![0u8; len];
                        staging
                            .read_bytes((op.buf_gpa - staging_base) as usize, &mut tmp)
                            .unwrap();
                        disk[off..off + len].copy_from_slice(&tmp);
                        HvStatus::Ok as u32
                    } else {
                        HvStatus::Eio as u32
                    }
                }
                Ok(BounceIoOp::Flush) => HvStatus::Ok as u32,
                _ => HvStatus::Einval as u32,
            };
            self.p0_frame.bounce_completions.push_back(BounceIoComp {
                req_id: op.req_id,
                status,
                bytes_done: len as u32,
            });
        }
        drop(disk);
        self.harvester
            .harvest_sweep(&mut self.ctx, &mut self.p0_frame, &mut self.backends)
            .expect("harvest_sweep completions");
    }

    fn attempt_raw_block_read(&mut self, block_idx: u64) -> Result<Vec<u8>, BlockIoError> {
        let rig = Rc::new(RefCell::new(self));
        struct PumpTransport<'a>(Rc<RefCell<&'a mut BlkHarvesterRig>>);
        impl std::fmt::Debug for PumpTransport<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("PumpTransport")
            }
        }
        impl BlkTransport for PumpTransport<'_> {
            fn notify(&mut self, _queue_mask: u32) {
                self.0.borrow_mut().pump_once();
            }
            fn wait(&mut self) {
                self.0.borrow_mut().pump_once();
            }
        }
        let arena = rig.borrow().arena.clone();
        let mut blk = VirtioBlk::new(
            arena,
            PumpTransport(Rc::clone(&rig)),
            REQUIRED_BLK_FEATURES,
            BLK_CAPACITY_SECTORS,
        )
        .unwrap();
        let mut buf = vec![0u8; BLOCK_SIZE];
        blk.read_blocks(BlockId(block_idx), &mut buf).map(|()| buf)
    }
}

struct SharedHarvesterBlockIo {
    rig: Rc<RefCell<BlkHarvesterRig>>,
    blk: VirtioBlk<MockArenaView, HarvesterTransport>,
}

struct HarvesterTransport(Rc<RefCell<BlkHarvesterRig>>);
impl std::fmt::Debug for HarvesterTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HarvesterTransport")
    }
}
impl BlkTransport for HarvesterTransport {
    fn notify(&mut self, _queue_mask: u32) {
        self.0.borrow_mut().pump_once();
    }
    fn wait(&mut self) {
        self.0.borrow_mut().pump_once();
    }
}

impl SharedHarvesterBlockIo {
    fn new(rig: Rc<RefCell<BlkHarvesterRig>>) -> Self {
        let arena = rig.borrow().arena.clone();
        let blk = VirtioBlk::new(
            arena,
            HarvesterTransport(Rc::clone(&rig)),
            REQUIRED_BLK_FEATURES,
            BLK_CAPACITY_SECTORS,
        )
        .unwrap();
        Self { rig, blk }
    }
}

impl BlockIo for SharedHarvesterBlockIo {
    fn num_blocks(&self) -> u64 {
        let _ = &self.rig;
        BLK_TOTAL_BLOCKS
    }
    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        self.blk.read_blocks(start, buf)
    }
    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        self.blk.write_blocks(start, buf)
    }
    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.blk.flush()
    }
}

// ============================================================================
// Network L3/TCP collector bridge
// ============================================================================

fn rfc1071_checksum(initial: u32, data: &[u8]) -> u16 {
    let mut sum = initial;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let [last] = rem {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_sum(src: [u8; 4], dst: [u8; 4], proto: u8, l4_len: usize) -> u32 {
    u32::from(u16::from_be_bytes([src[0], src[1]]))
        + u32::from(u16::from_be_bytes([src[2], src[3]]))
        + u32::from(u16::from_be_bytes([dst[0], dst[1]]))
        + u32::from(u16::from_be_bytes([dst[2], dst[3]]))
        + u32::from(proto)
        + l4_len as u32
}

fn build_eth_ipv4(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    id: u16,
    l4: &[u8],
) -> Vec<u8> {
    let total_len = 20 + l4.len();
    let mut frame = Vec::with_capacity(ETH_HDR_LEN + total_len);
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&id.to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let csum = rfc1071_checksum(0, &ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(l4);
    frame
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_l4(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    opts: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let hlen = 20 + opts.len();
    let mut l4 = Vec::with_capacity(hlen + payload.len());
    l4.extend_from_slice(&sport.to_be_bytes());
    l4.extend_from_slice(&dport.to_be_bytes());
    l4.extend_from_slice(&seq.to_be_bytes());
    l4.extend_from_slice(&ack.to_be_bytes());
    l4.push(((hlen / 4) as u8) << 4);
    l4.push(flags);
    l4.extend_from_slice(&65535u16.to_be_bytes());
    l4.extend_from_slice(&[0, 0, 0, 0]);
    l4.extend_from_slice(opts);
    l4.extend_from_slice(payload);
    let csum = rfc1071_checksum(pseudo_sum(src, dst, IP_PROTO_TCP, l4.len()), &l4);
    l4[16..18].copy_from_slice(&csum.to_be_bytes());
    l4
}

const fn plain_p0_hdr() -> P0NetHdr {
    P0NetHdr {
        flags: 0,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 0,
        csum_offset: 0,
        num_buffers: 0,
    }
}

struct P0NetBridge {
    p0_frame: MockP0Frame,
    arena: MockArenaView,
    backend: VirtioNetBackend,
    fwd: L3Forwarder,
    arp: partition0_io::ArpCache,
    driver: UpstreamNetDriver,
    gro: GroTable,
    now_ns: u64,
}

impl P0NetBridge {
    fn new() -> (Self, MockArenaView) {
        let p0_frame = MockP0Frame::new(0, AGENT_ID);
        let arena = p0_frame.clone_agent_arena(AGENT_ID).unwrap();
        let backend = VirtioNetBackend::from_regions(
            AGENT_ID,
            VIRTIO_NET_TX_RING,
            VIRTIO_NET_TX_DATA,
            VIRTIO_NET_RX_RING,
            VIRTIO_NET_RX_DATA,
            EXT_MSS,
        )
        .unwrap();
        let mut fwd = L3Forwarder::new(ForwarderConfig::napt(P0_EXT_IP)).unwrap();
        fwd.register_agent(
            partition0_io::AgentId(AGENT_ID),
            EgressPolicy::public_internet_only(),
        )
        .unwrap();
        let mut arp = partition0_io::ArpCache::new(partition0_io::ArpConfig::new(
            P0_EXT_IP, P0_MAC, GATEWAY_IP,
        ))
        .unwrap();
        arp.insert_static(GATEWAY_IP, GW_MAC, 0).unwrap();
        let drv_cfg = UpstreamNetConfig::new(0, FEATURES_NET_TSO_ON, EXT_MSS, P0_MAC, GW_MAC)
            .with_ext_mtu(EXT_MTU);
        let driver = UpstreamNetDriver::attach(drv_cfg).unwrap();
        let gro = GroTable::new(GroConfig::new(EXT_MSS).with_ext_mtu(EXT_MTU)).unwrap();
        let guest_arena = arena.clone();
        (
            Self {
                p0_frame,
                arena,
                backend,
                fwd,
                arp,
                driver,
                gro,
                now_ns: 1_000_000,
            },
            guest_arena,
        )
    }

    fn pump_tx_to_wire(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let staging_base = self.p0_frame.bounce_staging_range().base;
        let staging = self.p0_frame.clone_staging_view();
        loop {
            self.now_ns += 10_000;
            let mut captured = None;
            let res = self
                .backend
                .poll_tx_with_frame(&self.arena, &mut self.p0_frame, |hdr, l3| {
                    captured = Some((hdr, l3.to_vec()));
                })
                .unwrap();
            match res {
                TxPollResult::Empty => break,
                TxPollResult::Dropped(_) => {}
                TxPollResult::Forwarded(_) => {
                    let (hdr, l3) = captured.unwrap();
                    if let OutboundArpOutcome::Send {
                        eth_src,
                        eth_dst,
                        hdr,
                        l3_payload,
                    } = self.fwd.forward_outbound_with_arp(
                        partition0_io::AgentId(AGENT_ID),
                        hdr,
                        &l3,
                        self.now_ns,
                        &mut self.arp,
                    ) {
                        assert_ne!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
                        self.driver
                            .submit_tx_frame_with_macs(
                                &mut self.p0_frame,
                                UPSTREAM_TX_STAGING,
                                eth_dst,
                                eth_src,
                                hdr,
                                &l3_payload,
                            )
                            .unwrap();
                        let ops = std::mem::take(&mut self.p0_frame.submitted_bounce_io);
                        for op in ops {
                            let mut raw = vec![0u8; op.len as usize];
                            staging
                                .read_bytes((op.buf_gpa - staging_base) as usize, &mut raw)
                                .unwrap();
                            out.push(raw[VIRTIO_NET_HDR_LEN..].to_vec());
                            self.p0_frame.bounce_completions.push_back(BounceIoComp {
                                req_id: op.req_id,
                                status: HvStatus::Ok as u32,
                                bytes_done: op.len,
                            });
                        }
                        let _ = self.driver.poll_completions(&mut self.p0_frame, 16);
                    }
                }
            }
        }
        out
    }

    fn inject_wire_rx(&mut self, eth_frame: &[u8]) {
        self.now_ns += 50_000;
        let mut raw = Vec::with_capacity(VIRTIO_NET_HDR_LEN + eth_frame.len());
        raw.extend_from_slice(&plain_p0_hdr().encode());
        raw.extend_from_slice(eth_frame);
        let staging = self.p0_frame.clone_staging_view();
        staging.write_bytes(UPSTREAM_RX_STAGING, &raw).unwrap();
        let _ = self
            .driver
            .submit_rx(&mut self.p0_frame, UPSTREAM_RX_STAGING, raw.len() as u32)
            .unwrap();
        let ops = std::mem::take(&mut self.p0_frame.submitted_bounce_io);
        for op in ops {
            self.p0_frame.bounce_completions.push_back(BounceIoComp {
                req_id: op.req_id,
                status: HvStatus::Ok as u32,
                bytes_done: raw.len() as u32,
            });
        }
        let polled = self.driver.poll_completions(&mut self.p0_frame, 4).unwrap();
        let mut l3_buf = vec![0u8; 2048];
        let (dec_hdr, _eth, dec_len) = self
            .driver
            .read_rx_completion_into(&self.p0_frame, &polled.completed[0], &mut l3_buf)
            .unwrap();
        if let InboundOutcome::Deliver {
            hdr, l3_payload, ..
        } = self
            .fwd
            .forward_inbound(dec_hdr, &l3_buf[..dec_len], self.now_ns)
        {
            let mut pkts = self.gro.ingest(AGENT_ID, hdr, &l3_payload, self.now_ns);
            pkts.extend(self.gro.flush_all());
            for pkt in pkts {
                let res = self
                    .backend
                    .deliver_rx_with_frame(&self.arena, &mut self.p0_frame, pkt.hdr, &pkt.payload)
                    .unwrap();
                assert!(
                    matches!(res, RxDeliverResult::Delivered(_)),
                    "unexpected rx result: {res:?}"
                );
            }
        }
    }
}

type RunUserCb = Box<dyn FnMut(&mut MockUserSpace, &mut UserRegs) -> UserExitInfo>;

struct ScriptedUserSpace {
    inner: MockUserSpace,
    cb: RunUserCb,
}
impl VmSpaceOps for ScriptedUserSpace {
    fn untyped_ram_range(&self) -> (u64, u64) {
        self.inner.untyped_ram_range()
    }
    fn map_untyped(
        &mut self,
        asid: u16,
        va: u64,
        gpa: u64,
        prot: ProtFlags,
    ) -> Result<MmuProgress, FrameError> {
        self.inner.map_untyped(asid, va, gpa, prot)
    }
    fn map_batch(&mut self, asid: u16, ops: &[hv_abi::MmuOp]) -> Result<MmuProgress, FrameError> {
        self.inner.map_batch(asid, ops)
    }
    fn unmap(&mut self, asid: u16, va: u64, len: u64) -> Result<MmuProgress, FrameError> {
        self.inner.unmap(asid, va, len)
    }
    fn protect(
        &mut self,
        asid: u16,
        va: u64,
        len: u64,
        prot: ProtFlags,
    ) -> Result<MmuProgress, FrameError> {
        self.inner.protect(asid, va, len, prot)
    }
    fn run_user(&mut self, _asid: u16, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
        Ok((self.cb)(&mut self.inner, regs))
    }
    fn copy_from_user(&self, asid: u16, va: u64, dst: &mut [u8]) -> Result<(), FrameError> {
        self.inner.copy_from_user(asid, va, dst)
    }
    fn copy_to_user(&mut self, asid: u16, va: u64, src: &[u8]) -> Result<(), FrameError> {
        self.inner.copy_to_user(asid, va, src)
    }
    fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
        self.inner.read_untyped(gpa, dst)
    }
    fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
        self.inner.write_untyped(gpa, src)
    }
    fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
        self.inner.zero_untyped_page(gpa)
    }
    fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError> {
        self.inner.copy_untyped_page(src_gpa, dst_gpa)
    }
}

struct AgentFrame {
    us: ScriptedUserSpace,
    dma: MockDmaRegion,
    boot_info: BootInfo,
    step: usize,
    pending_events: EventMask,
    net: P0NetBridge,
    collector: Arc<Mutex<CollectorState>>,
}

#[derive(Default)]
struct CollectorState {
    connected: bool,
    nat_src_port: u16,
    peer_seq: u32,
    expected_seq: u32,
    ip_id: u16,
    received_bytes: Vec<u8>,
}

impl AgentFrame {
    fn pump_net(&mut self) -> bool {
        let frames = self.net.pump_tx_to_wire();
        let mut st = self.collector.lock().unwrap();
        let mut rx_any = false;
        for eth in frames {
            if eth.len() < ETH_HDR_LEN + 40 {
                continue;
            }
            let l3 = &eth[ETH_HDR_LEN..];
            if l3[9] != IP_PROTO_TCP {
                continue;
            }
            let ihl = usize::from(l3[0] & 0x0F) * 4;
            let l4 = &l3[ihl..];
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let doff = usize::from(l4[12] >> 4) * 4;
            let flags = l4[13];
            let body = &l4[doff..];
            if (flags & TCP_FLAG_SYN) != 0 && !st.connected {
                st.connected = true;
                st.nat_src_port = sport;
                st.expected_seq = seq.wrapping_add(1);
                st.peer_seq = 50_000;
                let sa = build_tcp_l4(
                    COLLECTOR_IP,
                    P0_EXT_IP,
                    COLLECTOR_PORT,
                    sport,
                    st.peer_seq,
                    st.expected_seq,
                    TCP_FLAG_SYN | TCP_FLAG_ACK,
                    &[2, 4, (EXT_MSS >> 8) as u8, EXT_MSS as u8],
                    &[],
                );
                let sa_eth = build_eth_ipv4(
                    GW_MAC,
                    P0_MAC,
                    COLLECTOR_IP,
                    P0_EXT_IP,
                    IP_PROTO_TCP,
                    st.ip_id,
                    &sa,
                );
                st.ip_id = st.ip_id.wrapping_add(1);
                st.peer_seq = st.peer_seq.wrapping_add(1);
                self.net.inject_wire_rx(&sa_eth);
                rx_any = true;
            } else if st.connected && !body.is_empty() {
                if seq == st.expected_seq {
                    st.received_bytes.extend_from_slice(body);
                    st.expected_seq = st.expected_seq.wrapping_add(body.len() as u32);
                }
                let ack = build_tcp_l4(
                    COLLECTOR_IP,
                    P0_EXT_IP,
                    COLLECTOR_PORT,
                    st.nat_src_port,
                    st.peer_seq,
                    st.expected_seq,
                    TCP_FLAG_ACK,
                    &[],
                    b"OK",
                );
                st.peer_seq = st.peer_seq.wrapping_add(2);
                let ack_eth = build_eth_ipv4(
                    GW_MAC,
                    P0_MAC,
                    COLLECTOR_IP,
                    P0_EXT_IP,
                    IP_PROTO_TCP,
                    st.ip_id,
                    &ack,
                );
                st.ip_id = st.ip_id.wrapping_add(1);
                self.net.inject_wire_rx(&ack_eth);
                rx_any = true;
            } else if st.connected && (flags & TCP_FLAG_FIN) != 0 {
                st.expected_seq = st.expected_seq.wrapping_add(1);
                let fa = build_tcp_l4(
                    COLLECTOR_IP,
                    P0_EXT_IP,
                    COLLECTOR_PORT,
                    st.nat_src_port,
                    st.peer_seq,
                    st.expected_seq,
                    TCP_FLAG_ACK | TCP_FLAG_FIN,
                    &[],
                    &[],
                );
                let fa_eth = build_eth_ipv4(
                    GW_MAC,
                    P0_MAC,
                    COLLECTOR_IP,
                    P0_EXT_IP,
                    IP_PROTO_TCP,
                    st.ip_id,
                    &fa,
                );
                st.ip_id = st.ip_id.wrapping_add(1);
                self.net.inject_wire_rx(&fa_eth);
                rx_any = true;
            }
        }
        rx_any
    }
}

impl VerifiedFrame for AgentFrame {
    type UserSpace = ScriptedUserSpace;
    type DmaRegion = MockDmaRegion;
    fn boot_info(&self) -> &BootInfo {
        &self.boot_info
    }
    fn user_space(&self) -> &Self::UserSpace {
        &self.us
    }
    fn user_space_mut(&mut self) -> &mut Self::UserSpace {
        &mut self.us
    }
    fn dma_region(&self) -> &Self::DmaRegion {
        &self.dma
    }
    fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
        &mut self.dma
    }
    fn take_pending_events(&mut self) -> EventMask {
        let e = self.pending_events;
        self.pending_events = EventMask::EMPTY;
        e
    }
    fn set_events_masked(&mut self, _masked: bool) {}
    fn dma_notify(&mut self, _dev_queue_mask: u32) {
        if self.pump_net() {
            self.pending_events = self.pending_events.union(EventMask::VIRTIO_NET);
        }
    }
    fn arm_timer(&mut self, _deadline_ns: u64) {}
    fn monotonic_ns(&self) -> u64 {
        (self.step as u64) * 1_000_000
    }
    fn wall_clock_ns(&self) -> u64 {
        1_781_481_600_000_000_000
    }
    fn halt_until_event(&mut self) {
        self.step += 1;
        if self.pump_net() {
            self.pending_events = self.pending_events.union(EventMask::VIRTIO_NET);
        }
    }
    fn ack_snapshot_commit(&mut self, _ack: &hv_abi::SnapAck) -> Result<(), FrameError> {
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn syscall_exit(
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    regs: &mut UserRegs,
) -> UserExitInfo {
    regs.rax = nr;
    regs.rdi = a0;
    regs.rsi = a1;
    regs.rdx = a2;
    regs.r10 = a3;
    regs.r8 = a4;
    regs.r9 = a5;
    UserExitInfo {
        reason: UserExitReason::Syscall as u32,
        vector: 0,
        fault_addr: 0,
        error_code: 0,
    }
}

fn make_tdx_kms_loopback(
    qe_signer: &TestTdxQeSigner,
    coord_signer: &CoordinatorGrantSigner,
    seed_tag: u8,
) -> TdxKmsLoopback {
    let policy = TdxEvidencePolicy {
        allowed_mrtd: ALLOWED_MRTD,
        allowed_mrseam: ALLOWED_MRSEAM,
        min_tee_tcb_svn: MIN_TEE_TCB_SVN,
        qe_public_key_sec1: qe_signer.public_key_sec1().to_vec(),
    };
    let verifier = TdxEvidenceVerifier::new(policy).expect("TdxEvidenceVerifier");
    let mut kms = MockKms::new_for_wire_verifier(*coord_signer.public_key()).expect("MockKms");
    kms.seed_dek(TENANT_ID, "dek-tdx-v1", KMS_RELEASED_DEK)
        .expect("seed_dek");
    let dispatcher = KmsServerDispatcher::new_with_wire_verifier(kms, Box::new(verifier));
    TdxKmsLoopback::new(dispatcher, seed_tag)
}

fn sign_grant(
    coord_signer: &CoordinatorGrantSigner,
    identity: &BootIdentity,
) -> partition0_io::PlacementGrant {
    coord_signer
        .sign_grant(
            [0x44; GRANT_ID_LEN],
            vec![TENANT_ID.to_string()],
            vec!["agent-1".to_string()],
            *identity.hpke_recipient().public_key(),
            *identity.signing_key().public_key(),
            100,
            10_000_000_000,
        )
        .expect("sign_grant")
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn hv22_tdx_boot_init_map_swiotlb_and_private_pt_tree() {
    let map = StaticPartitionMap::reference_64_agent_layout(MAP_BASE_HPA);
    let signer = Arc::new(TestTdxQeSigner::generate().unwrap());
    let prov = HvTdxEvidenceProvider::new(signer);
    let mut backend = SharedTdcallBackend(Rc::clone(&prov.tdx_state));

    let (info, stats) = tdx_boot_init(&mut backend, &map).expect("tdx_boot_init");
    assert_eq!(info.gpaw, TDX_GPAW_48);
    assert_eq!(info.shared_gpa_bit, SHARED_GPA_BIT_48);
    assert!(info.has_sept_ve_disable());
    assert!(!info.is_debug_td());
    assert!(stats.accepted_4k > 0 || stats.accepted_2m > 0);

    // L0_SWIOTLB must NEVER be accepted as private during tdx_boot_init.
    assert!(!prov
        .tdx_state
        .borrow()
        .accepted_pages
        .iter()
        .any(|gpa| map.swiotlb.contains_range(&HpaRange::new(*gpa, PAGE_SIZE))));

    // Boot init rejects DEBUG == 1 and SEPT_VE_DISABLE == 0.
    prov.tdx_state.borrow_mut().tdattributes = TDX_TD_ATTR_DEFAULT_VALID | TDX_TD_ATTR_DEBUG_BIT;
    assert_eq!(
        tdx_boot_init(&mut backend, &map),
        Err(TdxError::DebugTdRejected)
    );
    prov.tdx_state.borrow_mut().tdattributes = 0;
    assert_eq!(
        tdx_boot_init(&mut backend, &map),
        Err(TdxError::MissingSeptVeDisable)
    );
    prov.tdx_state.borrow_mut().tdattributes = TDX_TD_ATTR_DEFAULT_VALID;

    // map_swiotlb_to_shared allows L0_SWIOTLB and rejects private slices.
    assert!(map_swiotlb_to_shared(
        &mut backend,
        &map,
        SHARED_GPA_BIT_48,
        map.p0_slice().unwrap().hpa.base,
        PAGE_SIZE,
    )
    .is_err());
    map_swiotlb_to_shared(
        &mut backend,
        &map,
        SHARED_GPA_BIT_48,
        map.swiotlb.base,
        PAGE_SIZE,
    )
    .expect("map_swiotlb_to_shared");
    assert_eq!(
        prov.tdx_state.borrow().mapped_shared,
        vec![(map.swiotlb.base | SHARED_GPA_BIT_48, PAGE_SIZE)]
    );

    // validate_private_page_table_tree accepts clean tree and rejects shared bit in private leaf.
    struct MapPt(BTreeMap<FrameId, [u64; 512]>);
    impl PageTableMemory for MapPt {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            Ok(0)
        }
        fn free_frame(&mut self, _frame_hpa: FrameId) {}
        fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
            self.0.get(&table_hpa).map(|t| t[index]).unwrap_or(0)
        }
        fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
            self.0.entry(table_hpa).or_insert([0u64; 512])[index] = entry;
        }
        fn live_count(&self, _table_hpa: FrameId) -> u16 {
            0
        }
        fn set_live_count(&mut self, _table_hpa: FrameId, _count: u16) {}
    }

    let mut pt = MapPt(BTreeMap::new());
    let pml4 = 0x1000u64;
    let pdpt = 0x2000u64;
    let pd = 0x3000u64;
    let l1 = 0x4000u64;
    pt.write_entry(pml4, 0, pdpt | PTE_PRESENT | PTE_WRITABLE);
    pt.write_entry(pdpt, 0, pd | PTE_PRESENT | PTE_WRITABLE);
    pt.write_entry(pd, 0, l1 | PTE_PRESENT | PTE_WRITABLE);
    pt.write_entry(l1, 0, 0x5000 | PTE_PRESENT | PTE_WRITABLE);
    assert_eq!(
        validate_private_page_table_tree(&pt, pml4, SHARED_GPA_BIT_48, 1024).unwrap(),
        4
    );

    pt.write_entry(
        l1,
        1,
        (0x6000 | SHARED_GPA_BIT_48) | PTE_PRESENT | PTE_WRITABLE,
    );
    assert!(matches!(
        validate_private_page_table_tree(&pt, pml4, SHARED_GPA_BIT_48, 1024),
        Err(TdxError::SharedBitInPrivatePte { .. })
    ));
}

#[test]
fn hv24_measured_p0_image_gates_unmeasured_and_tampered_p0() {
    struct DummyRam(Vec<u8>);
    impl PartitionRam for DummyRam {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn write_bytes(
            &mut self,
            gpa: u64,
            src: &[u8],
        ) -> Result<(), cvm_hv::elf_loader::ElfError> {
            let off = gpa as usize;
            self.0[off..off + src.len()].copy_from_slice(src);
            Ok(())
        }
        fn zero_range(&mut self, gpa: u64, len: u64) -> Result<(), cvm_hv::elf_loader::ElfError> {
            let off = gpa as usize;
            self.0[off..off + len as usize].fill(0);
            Ok(())
        }
    }
    struct DummyPt;
    impl PageTableMemory for DummyPt {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            Ok(0)
        }
        fn free_frame(&mut self, _frame_hpa: FrameId) {}
        fn read_entry(&self, _table_hpa: FrameId, _index: usize) -> u64 {
            0
        }
        fn write_entry(&mut self, _table_hpa: FrameId, _index: usize, _entry: u64) {}
        fn live_count(&self, _table_hpa: FrameId) -> u16 {
            0
        }
        fn set_live_count(&mut self, _table_hpa: FrameId, _count: u16) {}
    }

    let p0_elf = minimal_elf(0x40_0000);
    let validated = validate_elf64(&p0_elf).unwrap();
    let mut bi = *MockFrame::new(MockConfig::default()).boot_info();
    bi.partition_id = 0;
    bi.ram_len = 16 * 1024 * 1024;
    let mut ram = DummyRam(vec![0u8; 64 * 1024]);
    let mut pt = DummyPt;

    assert_eq!(
        stage_elf_into_ram(&validated, &bi, 0x2000, 0x8000, &mut ram),
        Err(ElfError::Partition0RequiresMeasuredImage)
    );
    assert_eq!(
        load_elf_image(&validated, &bi, 0x2000, 0x8000, &mut pt, &mut ram, 0x1000, 0),
        Err(ElfError::Partition0RequiresMeasuredImage)
    );

    let expected = sha256_digest(&p0_elf);
    assert!(ct_eq_digest(&sha256_digest(&p0_elf), &expected));
    let mut tampered = p0_elf.clone();
    tampered[64] ^= 0x01;
    assert!(!ct_eq_digest(&sha256_digest(&tampered), &expected));

    let measured_buf = vec![0u8; 8192];
    let external_buf = vec![0u8; 4096];
    let region = MeasuredRegion::from_slice(&measured_buf).unwrap();
    assert!(region.classify_slice(&measured_buf[..4096]).is_ok());
    assert_eq!(
        region.classify_slice(&external_buf),
        Err(MeasuredP0Error::UnmeasuredSource)
    );
    let full = MeasuredRegion::new(region.start(), region.start() + 4096).unwrap();
    assert_eq!(
        full.classify_slice(&measured_buf),
        Err(MeasuredP0Error::OutOfMeasuredBounds)
    );
}

#[test]
fn p0_gate_rejects_console_write_and_non_p0_attestation() {
    const CONSOLE_WRITE_NUM: u64 = 0x0106;
    let signer = Arc::new(TestTdxQeSigner::generate().unwrap());
    let map = StaticPartitionMap::reference_64_agent_layout(MAP_BASE_HPA);
    let p0_base = map.p0_slice().unwrap().hpa.base;
    let mut p0_mem = SimP0Mem::new(p0_base, 32 * 1024);
    let active = ActiveUserTracker::new();
    let ack_queues = SnapAckQueueTable::new();
    let mut ipi = NoopEventIpi;
    let mut ext = NoP0Extension;

    let console_regs = HypercallRegs {
        rax: CONSOLE_WRITE_NUM,
        rdi: 1,
        rsi: p0_base,
        rdx: 4,
        r10: 0,
        r8: 0,
        r9: 0,
        rcx: 0,
        r11: 0,
    };
    assert_eq!(
        dispatch_p0_call::<AtomicVcpuSharedState, _, _, _>(
            &map,
            0,
            0,
            0,
            p0_base,
            &console_regs,
            &[],
            None,
            &active,
            &ack_queues,
            &mut p0_mem,
            &mut ipi,
            &mut ext,
        )
        .rax,
        HvStatus::Enosys as u64
    );
    assert_eq!(
        dispatch_p0_call::<AtomicVcpuSharedState, _, _, _>(
            &map,
            1,
            2,
            0,
            p0_base,
            &console_regs,
            &[],
            None,
            &active,
            &ack_queues,
            &mut p0_mem,
            &mut ipi,
            &mut ext,
        )
        .rax,
        HvStatus::Eperm as u64
    );

    let attest_regs = HypercallRegs {
        rax: P0CallNumber::GetAttestationReport.as_u64(),
        rdi: p0_base + 0x1000,
        rsi: p0_base + 0x2000,
        rdx: (ATTESTATION_RESP_HEADER_LEN + (QUOTE_SWIOTLB_LEN - GET_QUOTE_HEADER_LEN)) as u64,
        r10: 0,
        r8: 0,
        r9: 0,
        rcx: 0,
        r11: 0,
    };
    assert_eq!(
        dispatch_p0_call::<AtomicVcpuSharedState, _, _, _>(
            &map,
            1,
            2,
            0,
            p0_base,
            &attest_regs,
            &[],
            None,
            &active,
            &ack_queues,
            &mut p0_mem,
            &mut ipi,
            &mut ext,
        )
        .rax,
        HvStatus::Eperm as u64
    );

    // Valid P0 0x0100 through TdxReportExtHandler produces Quote v4 and scrubs SWIOTLB + private buffers.
    let mut prov = HvTdxEvidenceProvider::new(signer);
    let mut rng = SplitMixRng::new(0x2222);
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let req = identity
        .build_attestation_req(AttestationProtocolTag::P0KmsV1, [0x22; 32], [0x33; 32])
        .unwrap();
    let KmsWireEvidence::TdxQuote(quote) = prov.attest_wire(&req).unwrap() else {
        panic!("expected TdxQuote");
    };
    assert_eq!(quote.len(), TDX_QUOTE_V4_MIN_LEN);
    assert_eq!(prov.swiotlb_scrub_verified, 1);
    assert_eq!(prov.private_scrub_verified, 1);
    let parsed = TdxQuoteV4::parse(&quote).unwrap();
    assert_eq!(parsed.tee_type, 0x81);
    assert_eq!(parsed.qe_cert_data_type, TDX_QE_CERT_DATA_TYPE_QE_REPORT);
    assert_eq!(parsed.qe_auth_data_len, 0);
    assert_eq!(parsed.nested_cert_data_len, 0);
}

#[test]
fn tdx_e2e_deny_matrix_releases_zero_deks_and_blocks_encrypted_mount() {
    assert_ne!(KMS_RELEASED_DEK, IT02_FIXTURE_DEK);
    let disk = build_encrypted_snapfs_ciphertext(&KMS_RELEASED_DEK, SECRET_MARKER);

    let qe_signer = Arc::new(TestTdxQeSigner::generate().unwrap());
    let wrong_qe = Arc::new(TestTdxQeSigner::generate().unwrap());
    let vcek = Arc::new(TestVcekSigner::generate().unwrap());
    let mut rng = SplitMixRng::new(0xD00E);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let coord_signer = CoordinatorGrantSigner::generate(&mut rng).unwrap();
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let server = make_tdx_kms_loopback(&qe_signer, &coord_signer, 0x31);

    enum DenyCase {
        WrongMrTd,
        WrongMrSeam,
        DebugEnabled,
        SeptVeDisableClear,
        MigratableEnabled,
        MaskedLowTcbSvn,
        BadQeSignature,
        CrossTeeSevSnpDowngrade,
        TestEd25519Downgrade,
        MissingGrant,
    }
    let cases = [
        (DenyCase::WrongMrTd, KmsServerErrorCode::EvidenceRejected),
        (DenyCase::WrongMrSeam, KmsServerErrorCode::EvidenceRejected),
        (DenyCase::DebugEnabled, KmsServerErrorCode::EvidenceRejected),
        (
            DenyCase::SeptVeDisableClear,
            KmsServerErrorCode::EvidenceRejected,
        ),
        (
            DenyCase::MigratableEnabled,
            KmsServerErrorCode::EvidenceRejected,
        ),
        (
            DenyCase::MaskedLowTcbSvn,
            KmsServerErrorCode::EvidenceRejected,
        ),
        (
            DenyCase::BadQeSignature,
            KmsServerErrorCode::EvidenceRejected,
        ),
        (
            DenyCase::CrossTeeSevSnpDowngrade,
            KmsServerErrorCode::EvidenceRejected,
        ),
        (
            DenyCase::TestEd25519Downgrade,
            KmsServerErrorCode::EvidenceRejected,
        ),
        (
            DenyCase::MissingGrant,
            KmsServerErrorCode::MissingPlacementGrant,
        ),
    ];

    for (case, expected_code) in cases {
        server.reset_listener();
        let signer_for_tdx = if matches!(case, DenyCase::BadQeSignature) {
            Arc::clone(&wrong_qe)
        } else {
            Arc::clone(&qe_signer)
        };
        let mut prov = HvTdxEvidenceProvider::new(signer_for_tdx);
        match case {
            DenyCase::WrongMrTd => prov.tdx_state.borrow_mut().mrtd[0] ^= 0xFF,
            DenyCase::WrongMrSeam => prov.tdx_state.borrow_mut().mrseam[0] ^= 0xFF,
            DenyCase::DebugEnabled => {
                prov.tdx_state.borrow_mut().tdattributes |= TDX_TD_ATTR_DEBUG_BIT;
            }
            DenyCase::SeptVeDisableClear => {
                prov.tdx_state.borrow_mut().tdattributes = 0;
            }
            DenyCase::MigratableEnabled => {
                prov.tdx_state.borrow_mut().tdattributes |= TDX_TD_ATTR_MIGRATABLE_BIT;
            }
            DenyCase::MaskedLowTcbSvn => {
                // Max out all 15 other bytes while dropping byte 0 below floor.
                let mut svn = [255u8; TDX_TCB_SVN_LEN];
                svn[0] = MIN_TEE_TCB_SVN[0] - 1;
                prov.tdx_state.borrow_mut().tee_tcb_svn = svn;
            }
            DenyCase::CrossTeeSevSnpDowngrade => {
                prov.override_mode = Some(OverrideEvidenceMode::SevSnp(Arc::clone(&vcek)));
            }
            DenyCase::TestEd25519Downgrade => {
                prov.override_mode =
                    Some(OverrideEvidenceMode::TestEd25519(Arc::clone(&ev_signer)));
            }
            DenyCase::BadQeSignature | DenyCase::MissingGrant => {}
        }
        let grant = if matches!(case, DenyCase::MissingGrant) {
            None
        } else {
            Some(sign_grant(&coord_signer, &identity))
        };

        let mut table = TenantDekTable::new();
        table.bind_volume(BLK_VOLUME_ID, TENANT_ID).unwrap();
        let mut client = KmsTransportClient::new(
            server.transport_config(),
            server.new_client_endpoint(),
            server.client_tls_config(),
            TestKmsClock::new(),
        )
        .unwrap();
        let err = client
            .fetch_and_install_deks_wire(
                &identity,
                &mut prov,
                vec![TENANT_ID.to_string()],
                grant,
                &mut table,
            )
            .expect_err("deny case must fail closed");
        assert_eq!(err, KmsTransportError::ServerError(expected_code));
        assert!(!table.has_live_keys());
        assert_eq!(table.tenant_count(), 0);
        assert_eq!(server.deks_released(), 0);

        let mut rig = BlkHarvesterRig::new(table, disk.clone());
        let read_err = rig.attempt_raw_block_read(0);
        assert_eq!(read_err, Err(BlockIoError::IoError));
    }
}

#[test]
fn tdx_e2e_replayed_nonce_rejected_explicitly() {
    let qe_signer = Arc::new(TestTdxQeSigner::generate().unwrap());
    let mut rng = SplitMixRng::new(0xE91A);
    let coord_signer = CoordinatorGrantSigner::generate(&mut rng).unwrap();
    let identity = BootIdentity::generate(&mut rng).unwrap();

    let policy = TdxEvidencePolicy {
        allowed_mrtd: ALLOWED_MRTD,
        allowed_mrseam: ALLOWED_MRSEAM,
        min_tee_tcb_svn: MIN_TEE_TCB_SVN,
        qe_public_key_sec1: qe_signer.public_key_sec1().to_vec(),
    };
    let verifier = TdxEvidenceVerifier::new(policy).unwrap();
    let mut kms = MockKms::new_for_wire_verifier(*coord_signer.public_key()).unwrap();
    kms.seed_dek(TENANT_ID, "dek-tdx-v1", KMS_RELEASED_DEK)
        .unwrap();
    let mut dispatcher = KmsServerDispatcher::new_with_wire_verifier(kms, Box::new(verifier));
    let mut conn = dispatcher.new_conn_state();
    let exp = [0x42u8; TLS_EXPORTER_LEN];

    let get_n = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
    let KmsDispatchOutcome::Reply(n_bytes) =
        dispatcher.handle_frame(&mut conn, &get_n, &exp, &mut rng, 1000)
    else {
        panic!("expected NonceIssued");
    };
    let (_, KmsRpcResponse::NonceIssued(issued)) = decode_kms_response_frame(&n_bytes).unwrap()
    else {
        panic!("expected NonceIssued");
    };
    let mut session = KmsClient::new(&identity).start_session(issued.nonce, exp);
    let rd = session.report_data().unwrap();
    let quote = qe_signer
        .sign_quote(&TdxQuoteParams::new(
            ALLOWED_MRTD,
            ALLOWED_MRSEAM,
            MIN_TEE_TCB_SVN,
            rd,
        ))
        .unwrap();
    let (hpke_pk, sign_pk, pop_sig) = session
        .sign_release_for_report_data(&rd, vec![TENANT_ID.to_string()])
        .unwrap();
    let req = KmsRpcRequest::ReleaseDeksWire(Box::new(WireReleaseDeksRequest {
        evidence: KmsWireEvidence::TdxQuote(quote),
        hpke_pubkey: hpke_pk,
        signing_pubkey: sign_pk,
        nonce: issued.nonce,
        requested_tenant_ids: vec![TENANT_ID.to_string()],
        pop_signature: pop_sig,
        placement_grant: Some(sign_grant(&coord_signer, &identity)),
    }));
    let ok_frame = encode_kms_request_frame(2, &req).unwrap();
    assert!(matches!(
        dispatcher.handle_frame(&mut conn, &ok_frame, &exp, &mut rng, 1001),
        KmsDispatchOutcome::Reply(_)
    ));

    // Replay the exact same nonce with a strictly higher request_id -> ReplayedNonce.
    let replay_frame = encode_kms_request_frame(3, &req).unwrap();
    match dispatcher.handle_frame(&mut conn, &replay_frame, &exp, &mut rng, 1002) {
        KmsDispatchOutcome::CloseWithReply(bytes) => {
            let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
            assert_eq!(
                resp,
                KmsRpcResponse::Error {
                    code: KmsServerErrorCode::ReplayedNonce
                }
            );
        }
        other => panic!("expected ReplayedNonce, got {other:?}"),
    }
}

#[test]
fn tdx_e2e_allow_mounts_snapfs_and_reports_marker_over_network_only() {
    assert_ne!(KMS_RELEASED_DEK, IT02_FIXTURE_DEK);
    let encrypted_disk = build_encrypted_snapfs_ciphertext(&KMS_RELEASED_DEK, SECRET_MARKER);

    // 1. Live attested Intel TDX DEK release over P0NetEndpoint TLS 1.3 loopback.
    let qe_signer = Arc::new(TestTdxQeSigner::generate().unwrap());
    let mut rng = SplitMixRng::new(0xA118);
    let coord_signer = CoordinatorGrantSigner::generate(&mut rng).unwrap();
    let identity = BootIdentity::generate(&mut rng).unwrap();
    let server = make_tdx_kms_loopback(&qe_signer, &coord_signer, 0x88);
    let mut prov = HvTdxEvidenceProvider::new(Arc::clone(&qe_signer));
    // Exercise nonempty variable-length type-6 tail (1226 + 32 + 256 = 1514 bytes > old 1024-byte budget).
    {
        let mut st = prov.tdx_state.borrow_mut();
        st.qe_auth_data = vec![0xA5u8; 32];
        st.nested_cert_data = vec![0x5Cu8; 256];
    }

    let mut table = TenantDekTable::new();
    table.bind_volume(BLK_VOLUME_ID, TENANT_ID).unwrap();
    let mut client = KmsTransportClient::new(
        server.transport_config(),
        server.new_client_endpoint(),
        server.client_tls_config(),
        TestKmsClock::new(),
    )
    .unwrap();
    let installed = client
        .fetch_and_install_deks_wire(
            &identity,
            &mut prov,
            vec![TENANT_ID.to_string()],
            Some(sign_grant(&coord_signer, &identity)),
            &mut table,
        )
        .expect("allow path KMS release");
    assert_eq!(installed, 1);
    assert_eq!(server.deks_released(), 1);
    assert_eq!(prov.swiotlb_scrub_verified, 1);
    assert_eq!(prov.private_scrub_verified, 1);
    let mut emitted_quote = vec![0u8; TDX_QUOTE_V4_MIN_LEN + 32 + 256];
    prov.p0_mem
        .read_p0_bytes(
            0x2000 + ATTESTATION_RESP_HEADER_LEN as u64,
            &mut emitted_quote,
        )
        .expect("read emitted quote with nonempty tail");
    let parsed_allow = TdxQuoteV4::parse(&emitted_quote).expect("parse allow-path Quote v4");
    assert_eq!(
        parsed_allow.qe_cert_data_type,
        TDX_QE_CERT_DATA_TYPE_QE_REPORT
    );
    assert_eq!(parsed_allow.qe_auth_data_len, 32);
    assert_eq!(
        parsed_allow.nested_cert_data_type,
        TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN
    );
    assert_eq!(parsed_allow.nested_cert_data_len, 256);
    let live_exp = server.last_live_exporter().expect("live exporter");
    assert_ne!(live_exp, [0u8; TLS_EXPORTER_LEN]);
    assert_eq!(
        table.get_tenant_dek(TENANT_ID).unwrap().as_bytes(),
        &KMS_RELEASED_DEK
    );
    assert_ne!(
        table.get_tenant_dek(TENANT_ID).unwrap().as_bytes(),
        &IT02_FIXTURE_DEK
    );

    // 2. Mount encrypted SnapFS root via VirtioBlk -> BlkBackend -> BlockHarvester<TenantDekTable> -> VolumeCrypto.
    let rig = Rc::new(RefCell::new(BlkHarvesterRig::new(table, encrypted_disk)));
    let blk_io = SharedHarvesterBlockIo::new(Rc::clone(&rig));

    // 3. Wire AgentKernel networking over VirtioNetBackend <-> L3Forwarder <-> UpstreamNetDriver <-> collector.
    let (net_bridge, guest_net_arena) = P0NetBridge::new();
    let net_dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &guest_net_arena).unwrap();
    let adapter = VirtioNetAdapter::new(net_dev, guest_net_arena);
    let l3_cfg = L3Config::new(
        GUEST_IPV4_ADDR,
        30,
        GUEST_GW_IP,
        EXT_MTU,
        EXT_MSS,
        0x1808_A001,
    )
    .unwrap();
    let mut device = NetDevice::try_new(adapter, EXT_MTU, EXT_MSS).unwrap();
    let iface = L3Interface::new(l3_cfg, &mut device, instant_from_nanos(0)).unwrap();
    let mut tbl_cfg = agent_socket_table_config(&l3_cfg);
    tbl_cfg.max_sockets = 4;
    tbl_cfg.tcp_rx_buf_bytes = 16 * 1024;
    tbl_cfg.tcp_tx_buf_bytes = 16 * 1024;
    let stack = SocketStack::new(iface, device, tbl_cfg).unwrap();

    // 4. Boot AgentKernel: reads /marker.txt from encrypted SnapFS, writes it to fd 1 (stdout),
    //    and reports it over TCP to the remote collector. Host console MUST see zero payload reads.
    let mut bi = *MockFrame::new(MockConfig::default()).boot_info();
    bi.blk_capacity_sectors = BLK_CAPACITY_SECTORS;
    bi.ipv4_addr = GUEST_IPV4_ADDR;
    bi.ipv4_prefix_len = 30;
    bi.ipv4_gateway = GUEST_GW_IP;
    bi.ext_mtu = EXT_MTU;
    bi.ext_mss = EXT_MSS;
    bi.init_cmdline = [0u8; INIT_CMDLINE_MAX];
    let cmd = b"/init\0";
    bi.init_cmdline_len = cmd.len() as u32;
    bi.init_cmdline[..cmd.len()].copy_from_slice(cmd);

    let collector_state = Arc::new(Mutex::new(CollectorState::default()));
    let collector_check = Arc::clone(&collector_state);

    let mut phase = 0u32;
    let mut mapped = false;
    let mut marker_fd = -1i64;
    let mut sock_fd = -1i64;
    let mut epfd = -1i64;
    let mut marker_len = 0usize;
    let path_va = 0x50_0000u64;
    let buf_va = 0x50_1000u64;
    let sa_va = 0x50_2000u64;
    let ep_va = 0x50_2100u64;
    let mut stdout_attempts = 0usize;

    let frame = AgentFrame {
        us: ScriptedUserSpace {
            inner: MockUserSpace::new(0x10_0000, 32 * 1024 * 1024, 256),
            cb: Box::new(move |us, regs| {
                if !mapped {
                    mapped = true;
                    return syscall_exit(9, path_va, 0x4000, 3, 0x32, u64::MAX, 0, regs);
                }
                match phase {
                    0 => {
                        let p = b"/marker.txt\0";
                        us.copy_to_user(1, path_va, p).unwrap();
                        phase = 1;
                        syscall_exit(SYS_OPENAT, (-100i64) as u64, path_va, 0, 0, 0, 0, regs)
                    }
                    1 => {
                        marker_fd = regs.rax as i64;
                        assert!(marker_fd >= 0);
                        phase = 2;
                        syscall_exit(SYS_READ, marker_fd as u64, buf_va, 256, 0, 0, 0, regs)
                    }
                    2 => {
                        marker_len = regs.rax as usize;
                        assert_eq!(marker_len, SECRET_MARKER.len());
                        phase = 3;
                        syscall_exit(SYS_CLOSE, marker_fd as u64, 0, 0, 0, 0, 0, regs)
                    }
                    3 => {
                        stdout_attempts += 1;
                        assert_eq!(stdout_attempts, 1);
                        phase = 4;
                        syscall_exit(SYS_WRITE, 1, buf_va, marker_len as u64, 0, 0, 0, regs)
                    }
                    4 => {
                        assert_eq!(
                            regs.rax as usize, marker_len,
                            "SYS_WRITE(1) must return exact marker_len"
                        );
                        phase = 5;
                        syscall_exit(
                            SYS_SOCKET,
                            AF_INET as u64,
                            (SOCK_STREAM | SOCK_NONBLOCK) as u64,
                            0,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    5 => {
                        sock_fd = regs.rax as i64;
                        assert!(sock_fd >= 0);
                        phase = 51;
                        syscall_exit(291, 0, 0, 0, 0, 0, 0, regs)
                    }
                    51 => {
                        epfd = regs.rax as i64;
                        assert!(epfd >= 0);
                        let mut ev = [0u8; 12];
                        ev[0..4].copy_from_slice(&4u32.to_le_bytes());
                        ev[4..12].copy_from_slice(&(sock_fd as u64).to_le_bytes());
                        us.copy_to_user(1, ep_va, &ev).unwrap();
                        phase = 52;
                        syscall_exit(233, epfd as u64, 1, sock_fd as u64, ep_va, 0, 0, regs)
                    }
                    52 => {
                        assert_eq!(regs.rax, 0);
                        let sa =
                            SockAddrIn::from_v4(SocketAddrV4::new(COLLECTOR_IP, COLLECTOR_PORT))
                                .to_bytes();
                        us.copy_to_user(1, sa_va, &sa).unwrap();
                        phase = 6;
                        syscall_exit(SYS_CONNECT, sock_fd as u64, sa_va, 16, 0, 0, 0, regs)
                    }
                    6 => {
                        phase = 61;
                        syscall_exit(232, epfd as u64, ep_va + 64, 4, u64::MAX, 0, 0, regs)
                    }
                    61 => {
                        phase = 7;
                        syscall_exit(
                            SYS_SENDTO,
                            sock_fd as u64,
                            buf_va,
                            marker_len as u64,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    7 => {
                        let ret = regs.rax as i64;
                        if ret == -(Errno::EAGAIN.as_i32() as i64)
                            || ret == -(Errno::ENOTCONN.as_i32() as i64)
                        {
                            phase = 61;
                            return syscall_exit(
                                232,
                                epfd as u64,
                                ep_va + 64,
                                4,
                                u64::MAX,
                                0,
                                0,
                                regs,
                            );
                        }
                        assert_eq!(ret as usize, marker_len);
                        let mut ev = [0u8; 12];
                        ev[0..4].copy_from_slice(&1u32.to_le_bytes());
                        ev[4..12].copy_from_slice(&(sock_fd as u64).to_le_bytes());
                        us.copy_to_user(1, ep_va, &ev).unwrap();
                        phase = 71;
                        syscall_exit(233, epfd as u64, 3, sock_fd as u64, ep_va, 0, 0, regs)
                    }
                    71 => {
                        assert_eq!(regs.rax, 0);
                        phase = 72;
                        syscall_exit(232, epfd as u64, ep_va + 64, 4, u64::MAX, 0, 0, regs)
                    }
                    72 => {
                        phase = 73;
                        syscall_exit(45, sock_fd as u64, buf_va + 256, 16, 0, 0, 0, regs)
                    }
                    73 => {
                        let ret = regs.rax as i64;
                        if ret == -(Errno::EAGAIN.as_i32() as i64) {
                            phase = 72;
                            return syscall_exit(
                                232,
                                epfd as u64,
                                ep_va + 64,
                                4,
                                u64::MAX,
                                0,
                                0,
                                regs,
                            );
                        }
                        assert_eq!(ret, 2);
                        let mut ok_buf = [0u8; 2];
                        us.copy_from_user(1, buf_va + 256, &mut ok_buf).unwrap();
                        assert_eq!(&ok_buf, b"OK");
                        phase = 8;
                        syscall_exit(SYS_CLOSE, sock_fd as u64, 0, 0, 0, 0, 0, regs)
                    }
                    _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
                }
            }),
        },
        dma: MockDmaRegion::new(STATIC_DMA_ARENA_SIZE),
        boot_info: bi,
        step: 0,
        pending_events: EventMask::EMPTY,
        net: net_bridge,
        collector: collector_state,
    };

    let cfg = AgentKernelConfig {
        log_blocks: BLK_LOG_BLOCKS,
        max_steps: Some(40_000),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_io, cfg, TestLinuxEntropy(0x55))
        .expect("AgentKernel::boot over encrypted SnapFS");
    kernel.attach_net(stack);
    let exit_code = kernel.run().expect("AgentKernel::run");
    assert_eq!(exit_code, 0);

    // Remote collector received the EXACT secret marker read from encrypted SnapFS.
    let received = collector_check.lock().unwrap().received_bytes.clone();
    assert_eq!(received, SECRET_MARKER);

    // Verify marker is in actual AgentFrame DMA CONSOLE_RING, then drain with non-test-console ConsoleDrainer.
    struct CountingReadArena<'a> {
        inner: &'a MockDmaRegion,
        data_reads: Cell<usize>,
    }
    impl UntypedSliceOps for CountingReadArena<'_> {
        fn len(&self) -> usize {
            self.inner.len()
        }
        fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), FrameError> {
            let end = offset.saturating_add(dst.len());
            if offset < CONSOLE_RING_DATA.end() && end > CONSOLE_RING_DATA.offset {
                self.data_reads.set(self.data_reads.get() + 1);
            }
            self.inner.read_bytes(offset, dst)
        }
        fn write_bytes(&self, offset: usize, src: &[u8]) -> Result<(), FrameError> {
            self.inner.write_bytes(offset, src)
        }
        fn load_u32_acquire(&self, offset: usize) -> Result<u32, FrameError> {
            self.inner.load_u32_acquire(offset)
        }
        fn store_u32_release(&self, offset: usize, val: u32) -> Result<(), FrameError> {
            self.inner.store_u32_release(offset, val)
        }
        fn load_u16_acquire(&self, offset: usize) -> Result<u16, FrameError> {
            self.inner.load_u16_acquire(offset)
        }
        fn store_u16_release(&self, offset: usize, val: u16) -> Result<(), FrameError> {
            self.inner.store_u16_release(offset, val)
        }
        fn fence_seq_cst(&self) {
            self.inner.fence_seq_cst();
        }
    }

    let frame = kernel.into_frame();
    let head = frame
        .dma
        .load_u32_acquire(CONSOLE_RING_HEAD_OFFSET)
        .unwrap();
    let tail = frame
        .dma
        .load_u32_acquire(CONSOLE_RING_TAIL_OFFSET)
        .unwrap();
    let avail = head.wrapping_sub(tail) as usize;
    assert!(avail >= SECRET_MARKER.len() && avail <= CONSOLE_RING_DATA_LEN);
    let mut ring_bytes = vec![0u8; avail];
    let start = (tail as usize) & (CONSOLE_RING_DATA_LEN - 1);
    let first = avail.min(CONSOLE_RING_DATA_LEN - start);
    frame
        .dma
        .read_bytes(CONSOLE_RING_DATA.offset + start, &mut ring_bytes[..first])
        .unwrap();
    if first < avail {
        frame
            .dma
            .read_bytes(CONSOLE_RING_DATA.offset, &mut ring_bytes[first..])
            .unwrap();
    }
    assert!(
        ring_bytes
            .windows(SECRET_MARKER.len())
            .any(|w| w == SECRET_MARKER),
        "secret marker must have been written to AgentFrame DMA CONSOLE_RING by SYS_WRITE(1)"
    );

    let counting = CountingReadArena {
        inner: &frame.dma,
        data_reads: Cell::new(0),
    };
    let mut drainer = ConsoleDrainer::with_budget(1024).unwrap();
    let drained = drainer.drain_agent(AGENT_ID, &counting).unwrap();
    assert_eq!(drained, avail);
    assert_eq!(
        counting.data_reads.get(),
        0,
        "non-test-console ConsoleDrainer must discard CONSOLE_RING bytes without reading payload"
    );
    let head_after = frame
        .dma
        .load_u32_acquire(CONSOLE_RING_HEAD_OFFSET)
        .unwrap();
    let tail_after = frame
        .dma
        .load_u32_acquire(CONSOLE_RING_TAIL_OFFSET)
        .unwrap();
    assert_eq!(head_after, head);
    assert_eq!(tail_after, head);

    // Independent gate check: `P0Call::ConsoleWrite` (`0x0106`) returns `HvStatus::Enosys`.
    const CONSOLE_WRITE_NUM: u64 = 0x0106;
    let map = StaticPartitionMap::reference_64_agent_layout(MAP_BASE_HPA);
    let p0_base = map.p0_slice().unwrap().hpa.base;
    let mut p0_mem = SimP0Mem::new(p0_base, 8192);
    p0_mem.write_p0_bytes(p0_base, SECRET_MARKER).unwrap();
    let active = ActiveUserTracker::new();
    let ack_queues = SnapAckQueueTable::new();
    let mut ipi = NoopEventIpi;
    let mut ext = NoP0Extension;
    let cw = dispatch_p0_call::<AtomicVcpuSharedState, _, _, _>(
        &map,
        0,
        0,
        0,
        p0_base,
        &HypercallRegs {
            rax: CONSOLE_WRITE_NUM,
            rdi: 1,
            rsi: p0_base,
            rdx: SECRET_MARKER.len() as u64,
            r10: 0,
            r8: 0,
            r9: 0,
            rcx: 0,
            r11: 0,
        },
        &[],
        None,
        &active,
        &ack_queues,
        &mut p0_mem,
        &mut ipi,
        &mut ext,
    );
    assert_eq!(cw.rax, HvStatus::Enosys as u64);
}
