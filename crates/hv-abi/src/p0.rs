//! Privileged Partition 0 interface ABI (`0x0100..=0x0106`).
//!
//! Settled in `WS06-hv-abi-p0-interface` (design §3.2, §8, §8.1).
//!
//! Partition 0 shares the x86-64 `SYSCALL` register calling convention defined
//! in [`crate::hypercall`], using call numbers starting at [`P0_CALL_BASE`]
//! (`0x0100`), which are strictly disjoint from the agent hypercall range
//! (`0..=9`). `cvm-hv` enforces strict caller separation:
//! - Partition 0 may invoke `0x0100..=0x0106` (when enabled) plus
//!   [`crate::hypercall::HvCallNumber::SetTimer`] (`5`) and
//!   [`crate::hypercall::HvCallNumber::PollOrHalt`] (`6`); agent-only calls
//!   (`0..=4`, `7..=9`) are rejected with [`HvStatus::Eperm`] when called by
//!   Partition 0.
//! - Any agent call with `RAX >= P0_CALL_BASE` (`0x0100`) is rejected
//!   uniformly with [`HvStatus::Eperm`] **before** feature-gated decoding of
//!   `0x0106`, so an agent cannot probe whether `test-console` is enabled.
//!
//! Call number `0x0106` (`ConsoleWrite`) is compiled in only under the
//! default-off `test-console` Cargo feature. When `test-console` is disabled,
//! `0x0106` is rejected with [`HvStatus::Enosys`]. Confidential launch profiles
//! must never enable `test-console`, because the host is untrusted (§8).

use crate::hypercall::{HvStatus, PAGE_SIZE, USER_VA_LIMIT};
use crate::shared::MIN_EXT_MTU;

/// Base call number for the privileged Partition 0 interface.
///
/// Disjoint from agent hypercalls `0..=9`.
pub const P0_CALL_BASE: u64 = 0x0100;

/// Partition 0 `VcpuSharedState.pending_events` bit: monotonic timer expired.
pub const P0_EV_TIMER: u32 = 1 << 0;

/// Partition 0 `VcpuSharedState.pending_events` bit: one or more agents rang `DmaNotify`.
pub const P0_EV_AGENT_DOORBELL: u32 = 1 << 1;

/// Partition 0 `VcpuSharedState.pending_events` bit: `L0_SWIOTLB` bounce I/O completion ready.
pub const P0_EV_BOUNCE_COMP: u32 = 1 << 2;

/// Partition 0 `VcpuSharedState.pending_events` bit: one or more agent `SnapCommitAck` notices ready.
pub const P0_EV_SNAP_ACK: u32 = 1 << 3;

/// Mask of all valid Partition 0 event bits.
pub const P0_EV_ALL_VALID: u32 =
    P0_EV_TIMER | P0_EV_AGENT_DOORBELL | P0_EV_BOUNCE_COMP | P0_EV_SNAP_ACK;

/// Maximum byte length of an HPKE or signing public key in [`AttestationReq`].
///
/// Sized for uncompressed SEC1 P-256 keys (65 bytes) and smaller formats such
/// as X25519 / Ed25519 (32 bytes).
pub const ATTESTATION_MAX_PUBKEY_LEN: usize = 65;

/// Numeric identifiers for the privileged Partition 0 interface passed in `RAX`.
///
/// Call number `0x0106` is reserved exclusively for `ConsoleWrite` under the
/// default-off `test-console` feature; builds without `test-console` reject
/// `0x0106` with [`HvStatus::Enosys`].
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum P0CallNumber {
    /// Request a hardware-bound attestation report over Partition 0 session keys (§8.1).
    GetAttestationReport = P0_CALL_BASE,
    /// Inject event bits into an agent partition's `VcpuSharedState.pending_events`.
    InjectAgentEvent = P0_CALL_BASE + 1,
    /// Submit `L0_SWIOTLB` bounce I/O descriptors to `cvm-hv`.
    BounceIoSubmit = P0_CALL_BASE + 2,
    /// Poll completed `L0_SWIOTLB` bounce I/O entries.
    BounceIoPoll = P0_CALL_BASE + 3,
    /// Drain queued [`SnapCommitAckNotice`] records posted by agent `SnapCommitAck` calls.
    PollSnapCommitAcks = P0_CALL_BASE + 4,
    /// Manage an agent partition slot's lifecycle (`Stop`, `Scrub`, `LoadElf`, `Start`, `QueryState`).
    PartitionControl = P0_CALL_BASE + 5,
    /// Forward agent console bytes to the host test console (`test-console` feature only).
    #[cfg(feature = "test-console")]
    ConsoleWrite = P0_CALL_BASE + 6,
}

impl P0CallNumber {
    /// Returns the raw `u64` call number.
    pub const fn as_u64(self) -> u64 {
        self as u64
    }
}

impl TryFrom<u64> for P0CallNumber {
    type Error = u64;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0x0100 => Ok(Self::GetAttestationReport),
            0x0101 => Ok(Self::InjectAgentEvent),
            0x0102 => Ok(Self::BounceIoSubmit),
            0x0103 => Ok(Self::BounceIoPoll),
            0x0104 => Ok(Self::PollSnapCommitAcks),
            0x0105 => Ok(Self::PartitionControl),
            #[cfg(feature = "test-console")]
            0x0106 => Ok(Self::ConsoleWrite),
            other => Err(other),
        }
    }
}

/// Domain-separation protocol tag bound into attestation `REPORT_DATA` (§8.1).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttestationProtocolTag {
    /// KMS DEK-release session attestation (`b"skyuos/p0-kms/v1"`).
    P0KmsV1 = 0,
    /// Coordinator registration/lease attestation (`b"skyuos/p0-coord/v1"`).
    P0CoordV1 = 1,
}

impl AttestationProtocolTag {
    /// Returns the raw `u32` tag discriminant.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Returns the domain-separation byte string hashed into `REPORT_DATA`.
    pub const fn domain_tag(&self) -> &'static [u8] {
        match self {
            Self::P0KmsV1 => b"skyuos/p0-kms/v1",
            Self::P0CoordV1 => b"skyuos/p0-coord/v1",
        }
    }
}

impl TryFrom<u32> for AttestationProtocolTag {
    type Error = u32;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::P0KmsV1),
            1 => Ok(Self::P0CoordV1),
            other => Err(other),
        }
    }
}

/// Request payload copied from `req_gpa` by `cvm-hv` for `GetAttestationReport` (216 bytes).
///
/// `cvm-hv` computes:
/// `REPORT_DATA = SHA-512(domain_tag || u32_le(hpke_pubkey_len) || hpke_pubkey[..hpke_pubkey_len] || u32_le(signing_pubkey_len) || signing_pubkey[..signing_pubkey_len] || nonce || tls_exporter)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttestationReq {
    /// Raw [`AttestationProtocolTag`] (`0` = KMS, `1` = Coordinator).
    pub protocol_tag: u32,
    /// Active byte length of [`Self::hpke_pubkey`] (`1..=ATTESTATION_MAX_PUBKEY_LEN`).
    pub hpke_pubkey_len: u32,
    /// Active byte length of [`Self::signing_pubkey`] (`1..=ATTESTATION_MAX_PUBKEY_LEN`).
    pub signing_pubkey_len: u32,
    /// Reserved; must be `0`.
    pub reserved0: u32,
    /// Partition 0 ephemeral HPKE recipient public key (trailing bytes must be `0`).
    pub hpke_pubkey: [u8; ATTESTATION_MAX_PUBKEY_LEN],
    /// Partition 0 ephemeral signing public key (trailing bytes must be `0`).
    pub signing_pubkey: [u8; ATTESTATION_MAX_PUBKEY_LEN],
    /// Explicit alignment padding; must be all `0`.
    pub reserved1: [u8; 6],
    /// Fresh verifier-supplied challenge nonce.
    pub nonce: [u8; 32],
    /// Session TLS exporter value binding the report to the active TLS connection.
    pub tls_exporter: [u8; 32],
}

impl Default for AttestationReq {
    fn default() -> Self {
        Self {
            protocol_tag: 0,
            hpke_pubkey_len: 0,
            signing_pubkey_len: 0,
            reserved0: 0,
            hpke_pubkey: [0; ATTESTATION_MAX_PUBKEY_LEN],
            signing_pubkey: [0; ATTESTATION_MAX_PUBKEY_LEN],
            reserved1: [0; 6],
            nonce: [0; 32],
            tls_exporter: [0; 32],
        }
    }
}

impl AttestationReq {
    /// Validates and returns the typed [`AttestationProtocolTag`].
    pub fn protocol(&self) -> Result<AttestationProtocolTag, u32> {
        AttestationProtocolTag::try_from(self.protocol_tag)
    }

    /// Validates all ABI-level invariants of this attestation request.
    ///
    /// Rejects unknown protocol tags, nonzero reserved fields, out-of-range
    /// public key lengths (`0` or `> ATTESTATION_MAX_PUBKEY_LEN`), and nonzero
    /// trailing bytes past the declared key lengths.
    pub fn validate(&self) -> Result<(), HvStatus> {
        self.protocol().map_err(|_| HvStatus::Einval)?;
        if self.reserved0 != 0 || self.reserved1 != [0; 6] {
            return Err(HvStatus::Einval);
        }
        let hpke_len = self.hpke_pubkey_len as usize;
        let sign_len = self.signing_pubkey_len as usize;
        if hpke_len == 0
            || hpke_len > ATTESTATION_MAX_PUBKEY_LEN
            || sign_len == 0
            || sign_len > ATTESTATION_MAX_PUBKEY_LEN
        {
            return Err(HvStatus::Einval);
        }
        if self.hpke_pubkey[hpke_len..].iter().any(|&b| b != 0)
            || self.signing_pubkey[sign_len..].iter().any(|&b| b != 0)
        {
            return Err(HvStatus::Einval);
        }
        Ok(())
    }
}

/// Confidential-computing TEE platform kind reported in [`AttestationRespHeader`].
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TeeKind {
    /// No hardware TEE (non-confidential development/CI environment).
    None = 0,
    /// AMD SEV-SNP.
    SevSnp = 1,
    /// Intel TDX.
    Tdx = 2,
}

impl TeeKind {
    /// Returns the raw `u32` TEE kind discriminant.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

impl TryFrom<u32> for TeeKind {
    type Error = u32;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::None),
            1 => Ok(Self::SevSnp),
            2 => Ok(Self::Tdx),
            other => Err(other),
        }
    }
}

/// Header written at `resp_gpa` by `GetAttestationReport`, followed by `evidence_len` bytes of
/// platform-specific evidence (80 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttestationRespHeader {
    /// Raw [`TeeKind`] discriminant.
    pub tee_kind: u32,
    /// Raw [`AttestationProtocolTag`] echoed from the request.
    pub protocol_tag: u32,
    /// Byte length of the opaque hardware evidence immediately following this header.
    pub evidence_len: u32,
    /// Reserved; must be `0`.
    pub reserved: u32,
    /// Computed SHA-512 `REPORT_DATA` bound into the hardware evidence.
    pub report_data: [u8; 64],
}

impl Default for AttestationRespHeader {
    fn default() -> Self {
        Self {
            tee_kind: 0,
            protocol_tag: 0,
            evidence_len: 0,
            reserved: 0,
            report_data: [0; 64],
        }
    }
}

impl AttestationRespHeader {
    /// Validates and returns the typed [`TeeKind`].
    pub fn tee(&self) -> Result<TeeKind, u32> {
        TeeKind::try_from(self.tee_kind)
    }

    /// Validates and returns the typed [`AttestationProtocolTag`].
    pub fn protocol(&self) -> Result<AttestationProtocolTag, u32> {
        AttestationProtocolTag::try_from(self.protocol_tag)
    }

    /// Validates header discriminants and reserved fields.
    pub fn validate(&self) -> Result<(), HvStatus> {
        self.tee().map_err(|_| HvStatus::Einval)?;
        self.protocol().map_err(|_| HvStatus::Einval)?;
        if self.reserved != 0 {
            return Err(HvStatus::Einval);
        }
        Ok(())
    }
}

/// Operation kind for an `L0_SWIOTLB` bounce I/O descriptor ([`BounceIoDesc`]).
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BounceIoOp {
    /// Upstream block read into `L0_SWIOTLB`.
    Read = 1,
    /// Upstream block write from `L0_SWIOTLB`.
    Write = 2,
    /// Upstream block cache flush barrier.
    Flush = 3,
    /// Transmit packet from `L0_SWIOTLB` via upstream NIC.
    NetTx = 4,
    /// Receive packet into `L0_SWIOTLB` via upstream NIC.
    NetRx = 5,
}

impl BounceIoOp {
    /// Returns the raw `u16` opcode.
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

impl TryFrom<u16> for BounceIoOp {
    type Error = u16;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Read),
            2 => Ok(Self::Write),
            3 => Ok(Self::Flush),
            4 => Ok(Self::NetTx),
            5 => Ok(Self::NetRx),
            other => Err(other),
        }
    }
}

/// Descriptor submitted by Partition 0 via `BounceIoSubmit` (40 bytes).
///
/// `buf_gpa` addresses a buffer in Partition 0 GPA space; `cvm-hv` owns
/// `L0_SWIOTLB` slot allocation and bounce copies so Partition 0 never maps
/// host-mutable shared-RMP pages (design §3.3 Invariant 4).
///
/// **Buffer ownership & reuse:** Partition 0 must keep the buffer referenced by
/// `buf_gpa` (`[buf_gpa, buf_gpa + len)`) allocated and stable (unmodified for
/// `Write`/`NetTx`, unread/unreused for `Read`/`NetRx`) until the matching
/// [`BounceIoComp`] for `req_id` is polled from `BounceIoPoll`. For `Read` and
/// `NetRx`, received bytes are guaranteed visible in `buf_gpa` only after the
/// completion is polled.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BounceIoDesc {
    /// Caller-assigned correlation ID echoed in [`BounceIoComp::req_id`].
    pub req_id: u64,
    /// Buffer guest physical address in Partition 0 GPA space (`0` for `Flush`).
    pub buf_gpa: u64,
    /// Logical block address in **512-byte sectors** (matching `virtio-blk` and
    /// `BootInfo::blk_capacity_sectors`) for `Read`/`Write`; must be `0` for
    /// `Flush`/`NetTx`/`NetRx`.
    pub lba: u64,
    /// Raw [`BounceIoOp`] opcode (`1..=5`).
    pub op: u16,
    /// Upstream device selector managed by `cvm-hv`.
    pub device_id: u16,
    /// Transfer length in bytes (`0` for `Flush`, nonzero otherwise).
    pub len: u32,
    /// Reserved flags; must be `0`.
    pub flags: u32,
    /// Explicit alignment padding; must be `0`.
    pub reserved: u32,
}

impl BounceIoDesc {
    /// Validates and returns the typed [`BounceIoOp`].
    pub fn op_kind(&self) -> Result<BounceIoOp, u16> {
        BounceIoOp::try_from(self.op)
    }

    /// Validates all ABI-level invariants of this bounce I/O descriptor.
    ///
    /// Hypervisors still verify `device_id`, sector alignment, and that
    /// `[buf_gpa, buf_gpa + len)` lies within Partition 0's private RAM.
    pub fn validate(&self) -> Result<(), HvStatus> {
        let op = self.op_kind().map_err(|_| HvStatus::Einval)?;
        if self.flags != 0 || self.reserved != 0 {
            return Err(HvStatus::Einval);
        }
        if self.buf_gpa.checked_add(u64::from(self.len)).is_none() {
            return Err(HvStatus::Einval);
        }
        match op {
            BounceIoOp::Flush => {
                if self.lba != 0 || self.buf_gpa != 0 || self.len != 0 {
                    return Err(HvStatus::Einval);
                }
            }
            BounceIoOp::NetTx | BounceIoOp::NetRx => {
                if self.lba != 0 || self.len == 0 {
                    return Err(HvStatus::Einval);
                }
            }
            BounceIoOp::Read | BounceIoOp::Write => {
                if self.len == 0 {
                    return Err(HvStatus::Einval);
                }
            }
        }
        Ok(())
    }
}

/// Completion entry returned by `BounceIoPoll` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BounceIoComp {
    /// Correlation ID copied from [`BounceIoDesc::req_id`].
    pub req_id: u64,
    /// Raw [`HvStatus`] code for the completed operation.
    pub status: u32,
    /// Number of bytes transferred (`0` for `Flush` or failed ops).
    pub bytes_done: u32,
}

impl BounceIoComp {
    /// Validates and returns the typed [`HvStatus`].
    pub fn status_code(&self) -> Result<HvStatus, u32> {
        HvStatus::try_from(self.status)
    }
}

/// Notice drained by Partition 0 via `PollSnapCommitAcks` when an agent invokes
/// `SnapCommitAck` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapCommitAckNotice {
    /// Originating agent partition ID (`>= 1`).
    pub partition_id: u16,
    /// Reserved; must be `0`.
    pub reserved: u16,
    /// Offset of the `SnapAck` record inside that agent's `[STATIC_DMA_ARENA]`.
    pub ack_dma_off: u32,
}

impl SnapCommitAckNotice {
    /// Validates ABI-level invariants (nonzero agent `partition_id`, zero reserved field).
    pub fn validate(&self) -> Result<(), HvStatus> {
        if self.reserved != 0 || self.partition_id == 0 {
            return Err(HvStatus::Einval);
        }
        Ok(())
    }
}

/// Lifecycle operation passed to `PartitionControl`.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PartitionOp {
    /// Halt the target partition's vCPU(s) and transition it to `Stopped`.
    Stop = 1,
    /// Zero the target partition's RAM and scrub its registers, page tables, and ASIDs.
    Scrub = 2,
    /// Load a guest kernel ELF and boot-info page described by [`PartitionLoadSpec`].
    LoadElf = 3,
    /// Start or resume a `Ready` or `Stopped` partition.
    Start = 4,
    /// Return the target partition's current [`PartitionState`] in `RDX`.
    QueryState = 5,
}

impl PartitionOp {
    /// Returns the raw `u16` lifecycle operation code.
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

impl TryFrom<u16> for PartitionOp {
    type Error = u16;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Stop),
            2 => Ok(Self::Scrub),
            3 => Ok(Self::LoadElf),
            4 => Ok(Self::Start),
            5 => Ok(Self::QueryState),
            other => Err(other),
        }
    }
}

/// Lifecycle state of an agent partition slot, returned in `RDX` by `PartitionOp::QueryState`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PartitionState {
    /// Slot is uninitialized or scrubbed and holds no guest image.
    Empty = 0,
    /// Slot holds an image whose vCPU(s) are stopped.
    Stopped = 1,
    /// Slot image and boot-info are loaded and validated, ready to run.
    Ready = 2,
    /// Slot is actively scheduled / runnable.
    Running = 3,
    /// Slot terminated due to a fatal guest fault and must be stopped/scrubbed.
    Faulted = 4,
}

impl PartitionState {
    /// Returns the raw `u32` partition state code.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

impl TryFrom<u32> for PartitionState {
    type Error = u32;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Empty),
            1 => Ok(Self::Stopped),
            2 => Ok(Self::Ready),
            3 => Ok(Self::Running),
            4 => Ok(Self::Faulted),
            other => Err(other),
        }
    }
}

/// Argument structure pointed to by `arg_gpa` for [`PartitionOp::LoadElf`] (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PartitionLoadSpec {
    /// Guest physical address (in Partition 0 memory) of the agent kernel ELF image.
    pub elf_gpa: u64,
    /// Length in bytes of the ELF image.
    pub elf_len: u64,
    /// 4 KiB-aligned guest physical address (in Partition 0 memory) of the initial boot-info page.
    pub boot_info_gpa: u64,
    /// Requested agent RAM size in bytes (must be 4 KiB-aligned; hypervisor enforces slot cap and 2 MiB slice alignment).
    pub ram_len: u64,
}

impl PartitionLoadSpec {
    /// Validates basic ABI-level invariants of the load specification.
    pub fn validate(&self) -> Result<(), HvStatus> {
        if self.elf_len == 0 || self.elf_gpa.checked_add(self.elf_len).is_none() {
            return Err(HvStatus::Einval);
        }
        if (self.boot_info_gpa & (PAGE_SIZE - 1)) != 0
            || self.boot_info_gpa.checked_add(PAGE_SIZE).is_none()
        {
            return Err(HvStatus::Einval);
        }
        if self.ram_len == 0
            || (self.ram_len & (PAGE_SIZE - 1)) != 0
            || self.ram_len > USER_VA_LIMIT
        {
            return Err(HvStatus::Einval);
        }
        Ok(())
    }
}

/// Privileged Partition 0 hypercalls (design §3.2, §8, §8.1).
///
/// # x86-64 `SYSCALL` Register Convention
///
/// Inputs (identical to [`crate::hypercall::HvCall`]; never uses `RCX` or `R11`):
/// - `RAX`: call number ([`P0CallNumber`], `0x0100..=0x0106`)
/// - `RDI`: `arg0`
/// - `RSI`: `arg1`
/// - `RDX`: `arg2`
/// - `R10`: `arg3` (currently unused / `0` for all Partition 0 calls)
///
/// Narrow arguments (`u16`/`u32`) are zero-extended; nonzero upper bits and
/// nonzero unused registers are rejected with [`HvStatus::Einval`]. Unknown
/// call numbers (including `0x0106` when `test-console` is disabled) return
/// [`HvStatus::Enosys`].
///
/// Outputs:
/// - `RAX`: [`HvStatus`] zero-extended to `u64` (upper 32 bits are `0`).
/// - On `HvStatus::Ok`:
///   - `GetAttestationReport`: `RDX` = total bytes written (`size_of::<AttestationRespHeader>() + evidence_len`).
///   - `BounceIoSubmit`: `RDX` = accepted prefix count `n` in `[0, count]` (`[0, n)` queued; caller retries `[n, count)`; `n = 0` if the bounce ring is full).
///   - `BounceIoPoll`: `RDX` = count of [`BounceIoComp`] entries written.
///   - `PollSnapCommitAcks`: `RDX` = count of [`SnapCommitAckNotice`] entries written.
///   - `PartitionControl`: for [`PartitionOp::QueryState`], `RDX` = [`PartitionState`] zero-extended to `u64`; `0` otherwise.
///   - `InjectAgentEvent`, `ConsoleWrite`: `RDX = 0`.
/// - On error (`RAX != HvStatus::Ok`), `RDX = RSI = RDI = 0` (for `BounceIoSubmit`, zero descriptors are accepted).
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P0Call {
    /// Request a hardware attestation report for [`AttestationReq`] at `req_gpa`,
    /// writing [`AttestationRespHeader`] + platform evidence into `[resp_gpa, resp_gpa + resp_cap)`.
    GetAttestationReport {
        req_gpa: u64,
        resp_gpa: u64,
        resp_cap: u32,
    } = 0x0100,

    /// Set `event_mask` bits in `target_partition`'s `VcpuSharedState.pending_events`.
    InjectAgentEvent {
        target_partition: u16,
        event_mask: u32,
    } = 0x0101,

    /// Submit `count` [`BounceIoDesc`] entries starting at `desc_gpa`.
    ///
    /// `cvm-hv` copies and validates all `count` descriptors before accepting
    /// any: if any descriptor is invalid it returns [`HvStatus::Einval`] with
    /// `RDX = 0`; on any error (`RAX != HvStatus::Ok`), zero descriptors are
    /// accepted (`RDX = 0`). When all descriptors are valid, `cvm-hv` accepts
    /// the longest prefix `[0, n)` that fits in the bounce ring and returns
    /// [`HvStatus::Ok`] with `RDX = n` (the caller retries `[n, count)`;
    /// `n = 0` when the ring is full).
    BounceIoSubmit { desc_gpa: u64, count: u16 } = 0x0102,

    /// Poll up to `cap` [`BounceIoComp`] entries into `comp_gpa`.
    BounceIoPoll { comp_gpa: u64, cap: u16 } = 0x0103,

    /// Drain up to `cap` [`SnapCommitAckNotice`] records into `out_gpa`.
    PollSnapCommitAcks { out_gpa: u64, cap: u16 } = 0x0104,

    /// Perform lifecycle operation `op` on `target_partition`.
    /// `arg_gpa` points to [`PartitionLoadSpec`] for [`PartitionOp::LoadElf`] and must be `0` otherwise.
    PartitionControl {
        target_partition: u16,
        op: PartitionOp,
        arg_gpa: u64,
    } = 0x0105,

    /// Write `len` bytes from `buf_gpa` tagged with `agent_partition` to the host test console.
    /// Compiled only when the default-off `test-console` feature is enabled.
    #[cfg(feature = "test-console")]
    ConsoleWrite {
        agent_partition: u16,
        buf_gpa: u64,
        len: u32,
    } = 0x0106,
}

impl P0Call {
    /// Returns the numeric call identifier for this call.
    pub const fn number(&self) -> P0CallNumber {
        match self {
            Self::GetAttestationReport { .. } => P0CallNumber::GetAttestationReport,
            Self::InjectAgentEvent { .. } => P0CallNumber::InjectAgentEvent,
            Self::BounceIoSubmit { .. } => P0CallNumber::BounceIoSubmit,
            Self::BounceIoPoll { .. } => P0CallNumber::BounceIoPoll,
            Self::PollSnapCommitAcks { .. } => P0CallNumber::PollSnapCommitAcks,
            Self::PartitionControl { .. } => P0CallNumber::PartitionControl,
            #[cfg(feature = "test-console")]
            Self::ConsoleWrite { .. } => P0CallNumber::ConsoleWrite,
        }
    }

    /// Encodes this Partition 0 call into `[rax, rdi, rsi, rdx, r10]`.
    pub const fn to_raw_regs(&self) -> [u64; 5] {
        match *self {
            Self::GetAttestationReport {
                req_gpa,
                resp_gpa,
                resp_cap,
            } => [
                P0CallNumber::GetAttestationReport as u64,
                req_gpa,
                resp_gpa,
                resp_cap as u64,
                0,
            ],
            Self::InjectAgentEvent {
                target_partition,
                event_mask,
            } => [
                P0CallNumber::InjectAgentEvent as u64,
                target_partition as u64,
                event_mask as u64,
                0,
                0,
            ],
            Self::BounceIoSubmit { desc_gpa, count } => [
                P0CallNumber::BounceIoSubmit as u64,
                desc_gpa,
                count as u64,
                0,
                0,
            ],
            Self::BounceIoPoll { comp_gpa, cap } => [
                P0CallNumber::BounceIoPoll as u64,
                comp_gpa,
                cap as u64,
                0,
                0,
            ],
            Self::PollSnapCommitAcks { out_gpa, cap } => [
                P0CallNumber::PollSnapCommitAcks as u64,
                out_gpa,
                cap as u64,
                0,
                0,
            ],
            Self::PartitionControl {
                target_partition,
                op,
                arg_gpa,
            } => [
                P0CallNumber::PartitionControl as u64,
                target_partition as u64,
                op as u64,
                arg_gpa,
                0,
            ],
            #[cfg(feature = "test-console")]
            Self::ConsoleWrite {
                agent_partition,
                buf_gpa,
                len,
            } => [
                P0CallNumber::ConsoleWrite as u64,
                agent_partition as u64,
                buf_gpa,
                len as u64,
                0,
            ],
        }
    }

    /// Decodes `[rax, rdi, rsi, rdx, r10]` into a [`P0Call`].
    ///
    /// Performs ABI framing checks only:
    /// - Unknown call numbers (including `0x0106` when `test-console` is disabled)
    ///   return [`HvStatus::Enosys`].
    /// - Nonzero upper bits in `u16`/`u32` arguments return [`HvStatus::Einval`].
    /// - Nonzero unused argument registers return [`HvStatus::Einval`].
    /// - Invalid [`PartitionOp`] discriminants return [`HvStatus::Einval`].
    /// - Nonzero `arg_gpa` (`RDX`) for [`PartitionOp`] variants other than
    ///   [`PartitionOp::LoadElf`] returns [`HvStatus::Einval`].
    ///
    /// Semantic checks (caller is Partition 0, `target_partition` range, valid
    /// agent `event_mask` bits, and GPA bounds) are performed by the hypervisor
    /// dispatcher.
    pub fn from_raw_regs(regs: [u64; 5]) -> Result<Self, HvStatus> {
        let [rax, rdi, rsi, rdx, r10] = regs;
        let nr = P0CallNumber::try_from(rax).map_err(|_| HvStatus::Enosys)?;
        match nr {
            P0CallNumber::GetAttestationReport => {
                let resp_cap = narrow_u32(rdx)?;
                expect_zero(r10)?;
                Ok(Self::GetAttestationReport {
                    req_gpa: rdi,
                    resp_gpa: rsi,
                    resp_cap,
                })
            }
            P0CallNumber::InjectAgentEvent => {
                let target_partition = narrow_u16(rdi)?;
                let event_mask = narrow_u32(rsi)?;
                expect_zero(rdx)?;
                expect_zero(r10)?;
                Ok(Self::InjectAgentEvent {
                    target_partition,
                    event_mask,
                })
            }
            P0CallNumber::BounceIoSubmit => {
                let count = narrow_u16(rsi)?;
                expect_zero(rdx)?;
                expect_zero(r10)?;
                Ok(Self::BounceIoSubmit {
                    desc_gpa: rdi,
                    count,
                })
            }
            P0CallNumber::BounceIoPoll => {
                let cap = narrow_u16(rsi)?;
                expect_zero(rdx)?;
                expect_zero(r10)?;
                Ok(Self::BounceIoPoll { comp_gpa: rdi, cap })
            }
            P0CallNumber::PollSnapCommitAcks => {
                let cap = narrow_u16(rsi)?;
                expect_zero(rdx)?;
                expect_zero(r10)?;
                Ok(Self::PollSnapCommitAcks { out_gpa: rdi, cap })
            }
            P0CallNumber::PartitionControl => {
                let target_partition = narrow_u16(rdi)?;
                let raw_op = narrow_u16(rsi)?;
                let op = PartitionOp::try_from(raw_op).map_err(|_| HvStatus::Einval)?;
                if op != PartitionOp::LoadElf {
                    expect_zero(rdx)?;
                }
                expect_zero(r10)?;
                Ok(Self::PartitionControl {
                    target_partition,
                    op,
                    arg_gpa: rdx,
                })
            }
            #[cfg(feature = "test-console")]
            P0CallNumber::ConsoleWrite => {
                let agent_partition = narrow_u16(rdi)?;
                let len = narrow_u32(rdx)?;
                expect_zero(r10)?;
                Ok(Self::ConsoleWrite {
                    agent_partition,
                    buf_gpa: rsi,
                    len,
                })
            }
        }
    }
}

fn narrow_u16(val: u64) -> Result<u16, HvStatus> {
    u16::try_from(val).map_err(|_| HvStatus::Einval)
}

fn narrow_u32(val: u64) -> Result<u32, HvStatus> {
    u32::try_from(val).map_err(|_| HvStatus::Einval)
}

fn expect_zero(val: u64) -> Result<(), HvStatus> {
    if val == 0 {
        Ok(())
    } else {
        Err(HvStatus::Einval)
    }
}

/// Magic value identifying a [`P0BootInfo`] page (`"SKYUP0BI"` little-endian).
pub const P0_BOOT_INFO_MAGIC: u64 = u64::from_le_bytes(*b"SKYUP0BI");

/// Schema version for [`P0BootInfo`].
pub const P0_BOOT_INFO_VERSION: u32 = 1;

/// Boot parameter structure passed to Partition 0 (`p0-kernel`) in `RDI`.
///
/// Used for `IT02`/`IT03`/`IT05`/`IT06` first-boot bring-up. Production and TEE
/// deployments (`IT07`/`IT08`) leave `fixture_dek` zeroed and obtain volume DEKs
/// exclusively via KMS attestation.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P0BootInfo {
    /// Format magic ([`P0_BOOT_INFO_MAGIC`]).
    pub magic: u64,
    /// Schema version ([`P0_BOOT_INFO_VERSION`]).
    pub version: u32,
    /// Static Partition 0 worker identifier (`0` for single-worker bring-up).
    pub worker_id: u16,
    /// Number of configured agent partitions (`1` for `IT02`).
    pub agent_count: u16,
    /// GPA of this worker's 64-byte [`VcpuSharedState`](crate::VcpuSharedState).
    pub shared_state_gpa: u64,
    /// Base GPA of Partition 0's dedicated untyped bounce-staging region.
    pub staging_base_gpa: u64,
    /// Byte length of Partition 0's dedicated untyped bounce-staging region.
    pub staging_len: u64,
    /// Virtual address where agent 1's `[STATIC_DMA_ARENA]` is mapped in P0.
    pub agent1_arena_va: u64,
    /// Length of agent 1's `[STATIC_DMA_ARENA]` (`STATIC_DMA_ARENA_SIZE`).
    pub agent1_arena_len: u64,
    /// Upstream `virtio-blk` capacity in 512-byte sectors.
    pub blk_capacity_sectors: u64,
    /// Volume ID bound to agent 1 (`1` for `IT02`).
    pub blk_volume_id: u64,
    /// Test-only fixed DEK for `IT02`/`IT03`/`IT05`/`IT06` (`[0; 32]` in production/TEE).
    pub fixture_dek: [u8; 32],
    /// Upstream `virtio-net` device selector in `BounceIoService` (`1` when enabled, `0` otherwise).
    pub net_device_id: u16,
    /// `0` = upstream networking disabled, `1` = enabled.
    pub net_enabled: u8,
    /// IPv4 prefix length for [`Self::net_ipv4`] (e.g., `24`).
    pub net_prefix_len: u8,
    /// External path MTU in bytes (e.g., `1500`; must be `>= MIN_EXT_MTU` when enabled).
    pub net_ext_mtu: u16,
    /// Upstream `virtio-net-pci` MAC address read from `device_cfg[0..6]`.
    pub net_mac: [u8; 6],
    /// Partition 0 external IPv4 address for NAPT (e.g., `[192, 168, 76, 15]`).
    pub net_ipv4: [u8; 4],
    /// Upstream gateway IPv4 address (e.g., `[192, 168, 76, 2]`).
    pub net_gateway_ipv4: [u8; 4],
    /// Explicit alignment padding; must be `0`.
    pub net_reserved: u32,
    /// Negotiated upstream `virtio-net` features from `BounceIoService`.
    pub net_features: u64,
    /// `0` = live Partition 0 checkpoint runtime disabled, `1` = enabled.
    pub ckpt_enabled: u8,
    /// Explicit alignment padding; must be `0`.
    pub ckpt_pad: [u8; 3],
    /// TCP port for the object store (S3/GCS) TLS endpoint when `ckpt_enabled != 0`.
    pub ckpt_s3_port: u16,
    /// TCP port for the checkpoint coordinator TLS endpoint when `ckpt_enabled != 0`.
    pub ckpt_coord_port: u16,
    /// TCP port for the KMS attestation/DEK-release TLS endpoint when `ckpt_enabled != 0`.
    pub ckpt_kms_port: u16,
    /// Explicit alignment padding; must be `0`.
    pub ckpt_pad2: u16,
    /// IPv4 address of the checkpoint backend endpoint (S3/coordinator/KMS) when `ckpt_enabled != 0`.
    pub ckpt_server_ipv4: [u8; 4],
    /// Active 16-byte lineage identifier for agent 1 when `ckpt_enabled != 0`.
    pub ckpt_lineage_id: [u8; 16],
}

impl P0BootInfo {
    /// Returns a zero-initialized [`P0BootInfo`].
    pub const fn zeroed() -> Self {
        Self {
            magic: 0,
            version: 0,
            worker_id: 0,
            agent_count: 0,
            shared_state_gpa: 0,
            staging_base_gpa: 0,
            staging_len: 0,
            agent1_arena_va: 0,
            agent1_arena_len: 0,
            blk_capacity_sectors: 0,
            blk_volume_id: 0,
            fixture_dek: [0; 32],
            net_device_id: 0,
            net_enabled: 0,
            net_prefix_len: 0,
            net_ext_mtu: 0,
            net_mac: [0; 6],
            net_ipv4: [0; 4],
            net_gateway_ipv4: [0; 4],
            net_reserved: 0,
            net_features: 0,
            ckpt_enabled: 0,
            ckpt_pad: [0; 3],
            ckpt_s3_port: 0,
            ckpt_coord_port: 0,
            ckpt_kms_port: 0,
            ckpt_pad2: 0,
            ckpt_server_ipv4: [0; 4],
            ckpt_lineage_id: [0; 16],
        }
    }

    /// Validates magic, version, required nonzero geometry fields, optional
    /// upstream `virtio-net` configuration when `net_enabled != 0`, and optional
    /// checkpoint endpoint configuration when `ckpt_enabled != 0`.
    pub fn validate(&self) -> Result<(), HvStatus> {
        if self.magic != P0_BOOT_INFO_MAGIC || self.version != P0_BOOT_INFO_VERSION {
            return Err(HvStatus::Einval);
        }
        if self.agent_count == 0
            || self.shared_state_gpa == 0
            || self.staging_len == 0
            || self
                .staging_base_gpa
                .checked_add(self.staging_len)
                .is_none()
            || self.agent1_arena_va == 0
            || self.agent1_arena_len == 0
            || self.blk_capacity_sectors == 0
            || self.blk_volume_id == 0
        {
            return Err(HvStatus::Einval);
        }
        if self.net_reserved != 0 || self.net_enabled > 1 {
            return Err(HvStatus::Einval);
        }
        if self.net_enabled != 0
            && (self.net_ext_mtu < MIN_EXT_MTU
                || self.net_prefix_len == 0
                || self.net_prefix_len > 32
                || self.net_ipv4 == [0; 4]
                || self.net_gateway_ipv4 == [0; 4])
        {
            return Err(HvStatus::Einval);
        }
        if self.ckpt_enabled > 1 || self.ckpt_pad != [0; 3] || self.ckpt_pad2 != 0 {
            return Err(HvStatus::Einval);
        }
        if self.ckpt_enabled != 0 {
            if self.ckpt_lineage_id == [0; 16] {
                return Err(HvStatus::Einval);
            }
            let all_endpoints_zero = self.ckpt_s3_port == 0
                && self.ckpt_coord_port == 0
                && self.ckpt_kms_port == 0
                && self.ckpt_server_ipv4 == [0; 4];
            let allow_mock_bringup = cfg!(feature = "test-console") && all_endpoints_zero;
            if !allow_mock_bringup
                && (self.net_enabled == 0
                    || self.ckpt_s3_port == 0
                    || self.ckpt_coord_port == 0
                    || self.ckpt_kms_port == 0
                    || self.ckpt_server_ipv4 == [0; 4])
            {
                return Err(HvStatus::Einval);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;

    #[test]
    fn p0_constants_and_events_match_spec() {
        assert_eq!(P0_CALL_BASE, 0x0100);
        assert!(P0_CALL_BASE > crate::hypercall::HvCallNumber::SnapCommitAck.as_u64());
        assert_eq!(P0_EV_TIMER, 1 << 0);
        assert_eq!(P0_EV_AGENT_DOORBELL, 1 << 1);
        assert_eq!(P0_EV_BOUNCE_COMP, 1 << 2);
        assert_eq!(P0_EV_SNAP_ACK, 1 << 3);
        assert_eq!(P0_EV_ALL_VALID, 0x0F);
        assert_eq!(ATTESTATION_MAX_PUBKEY_LEN, 65);
    }

    #[test]
    fn layout_attestation_req() {
        assert_eq!(size_of::<AttestationReq>(), 216);
        assert_eq!(align_of::<AttestationReq>(), 4);
        assert_eq!(offset_of!(AttestationReq, protocol_tag), 0);
        assert_eq!(offset_of!(AttestationReq, hpke_pubkey_len), 4);
        assert_eq!(offset_of!(AttestationReq, signing_pubkey_len), 8);
        assert_eq!(offset_of!(AttestationReq, reserved0), 12);
        assert_eq!(offset_of!(AttestationReq, hpke_pubkey), 16);
        assert_eq!(offset_of!(AttestationReq, signing_pubkey), 81);
        assert_eq!(offset_of!(AttestationReq, reserved1), 146);
        assert_eq!(offset_of!(AttestationReq, nonce), 152);
        assert_eq!(offset_of!(AttestationReq, tls_exporter), 184);
    }

    #[test]
    fn layout_attestation_resp_header() {
        assert_eq!(size_of::<AttestationRespHeader>(), 80);
        assert_eq!(align_of::<AttestationRespHeader>(), 4);
        assert_eq!(offset_of!(AttestationRespHeader, tee_kind), 0);
        assert_eq!(offset_of!(AttestationRespHeader, protocol_tag), 4);
        assert_eq!(offset_of!(AttestationRespHeader, evidence_len), 8);
        assert_eq!(offset_of!(AttestationRespHeader, reserved), 12);
        assert_eq!(offset_of!(AttestationRespHeader, report_data), 16);
    }

    #[test]
    fn layout_bounce_io() {
        assert_eq!(size_of::<BounceIoDesc>(), 40);
        assert_eq!(align_of::<BounceIoDesc>(), 8);
        assert_eq!(offset_of!(BounceIoDesc, req_id), 0);
        assert_eq!(offset_of!(BounceIoDesc, buf_gpa), 8);
        assert_eq!(offset_of!(BounceIoDesc, lba), 16);
        assert_eq!(offset_of!(BounceIoDesc, op), 24);
        assert_eq!(offset_of!(BounceIoDesc, device_id), 26);
        assert_eq!(offset_of!(BounceIoDesc, len), 28);
        assert_eq!(offset_of!(BounceIoDesc, flags), 32);
        assert_eq!(offset_of!(BounceIoDesc, reserved), 36);

        assert_eq!(size_of::<BounceIoComp>(), 16);
        assert_eq!(align_of::<BounceIoComp>(), 8);
        assert_eq!(offset_of!(BounceIoComp, req_id), 0);
        assert_eq!(offset_of!(BounceIoComp, status), 8);
        assert_eq!(offset_of!(BounceIoComp, bytes_done), 12);
    }

    #[test]
    fn layout_snap_ack_and_partition_load_spec() {
        assert_eq!(size_of::<SnapCommitAckNotice>(), 8);
        assert_eq!(align_of::<SnapCommitAckNotice>(), 4);
        assert_eq!(offset_of!(SnapCommitAckNotice, partition_id), 0);
        assert_eq!(offset_of!(SnapCommitAckNotice, reserved), 2);
        assert_eq!(offset_of!(SnapCommitAckNotice, ack_dma_off), 4);

        assert_eq!(size_of::<PartitionLoadSpec>(), 32);
        assert_eq!(align_of::<PartitionLoadSpec>(), 8);
        assert_eq!(offset_of!(PartitionLoadSpec, elf_gpa), 0);
        assert_eq!(offset_of!(PartitionLoadSpec, elf_len), 8);
        assert_eq!(offset_of!(PartitionLoadSpec, boot_info_gpa), 16);
        assert_eq!(offset_of!(PartitionLoadSpec, ram_len), 24);
    }

    #[test]
    fn attestation_protocol_tag_and_tee_kind() {
        assert_eq!(
            AttestationProtocolTag::P0KmsV1.domain_tag(),
            b"skyuos/p0-kms/v1"
        );
        assert_eq!(
            AttestationProtocolTag::P0CoordV1.domain_tag(),
            b"skyuos/p0-coord/v1"
        );
        assert_eq!(
            AttestationProtocolTag::try_from(0),
            Ok(AttestationProtocolTag::P0KmsV1)
        );
        assert_eq!(
            AttestationProtocolTag::try_from(1),
            Ok(AttestationProtocolTag::P0CoordV1)
        );
        assert_eq!(AttestationProtocolTag::try_from(2), Err(2));

        for (kind, raw) in [(TeeKind::None, 0), (TeeKind::SevSnp, 1), (TeeKind::Tdx, 2)] {
            assert_eq!(kind.as_u32(), raw);
            assert_eq!(TeeKind::try_from(raw), Ok(kind));
        }
        assert_eq!(TeeKind::try_from(3), Err(3));
    }

    #[test]
    fn attestation_req_and_resp_validation() {
        let mut req = AttestationReq {
            protocol_tag: AttestationProtocolTag::P0KmsV1.as_u32(),
            hpke_pubkey_len: 32,
            signing_pubkey_len: 65,
            ..AttestationReq::default()
        };
        req.hpke_pubkey[..32].fill(0xAA);
        req.signing_pubkey[..65].fill(0x55);
        assert_eq!(req.validate(), Ok(()));
        assert_eq!(req.protocol(), Ok(AttestationProtocolTag::P0KmsV1));

        let mut bad_tag = req;
        bad_tag.protocol_tag = 9;
        assert_eq!(bad_tag.validate(), Err(HvStatus::Einval));

        let mut bad_res0 = req;
        bad_res0.reserved0 = 1;
        assert_eq!(bad_res0.validate(), Err(HvStatus::Einval));

        let mut bad_res1 = req;
        bad_res1.reserved1[5] = 0xFF;
        assert_eq!(bad_res1.validate(), Err(HvStatus::Einval));

        let mut bad_len0 = req;
        bad_len0.hpke_pubkey_len = 0;
        assert_eq!(bad_len0.validate(), Err(HvStatus::Einval));

        let mut bad_len_max = req;
        bad_len_max.signing_pubkey_len = (ATTESTATION_MAX_PUBKEY_LEN as u32) + 1;
        assert_eq!(bad_len_max.validate(), Err(HvStatus::Einval));

        let mut bad_tail_hpke = req;
        bad_tail_hpke.hpke_pubkey[32] = 1;
        assert_eq!(bad_tail_hpke.validate(), Err(HvStatus::Einval));

        let mut bad_tail_sign = req;
        bad_tail_sign.signing_pubkey_len = 32;
        assert_eq!(bad_tail_sign.validate(), Err(HvStatus::Einval));

        let resp = AttestationRespHeader {
            tee_kind: TeeKind::SevSnp.as_u32(),
            protocol_tag: AttestationProtocolTag::P0CoordV1.as_u32(),
            evidence_len: 1184,
            reserved: 0,
            report_data: [0x11; 64],
        };
        assert_eq!(resp.validate(), Ok(()));
        assert_eq!(resp.tee(), Ok(TeeKind::SevSnp));
        assert_eq!(resp.protocol(), Ok(AttestationProtocolTag::P0CoordV1));

        let mut bad_resp = resp;
        bad_resp.reserved = 1;
        assert_eq!(bad_resp.validate(), Err(HvStatus::Einval));
    }

    #[test]
    fn bounce_io_and_snap_ack_validation() {
        for (op, raw) in [
            (BounceIoOp::Read, 1),
            (BounceIoOp::Write, 2),
            (BounceIoOp::Flush, 3),
            (BounceIoOp::NetTx, 4),
            (BounceIoOp::NetRx, 5),
        ] {
            assert_eq!(op.as_u16(), raw);
            assert_eq!(BounceIoOp::try_from(raw), Ok(op));
        }
        assert_eq!(BounceIoOp::try_from(0), Err(0));
        assert_eq!(BounceIoOp::try_from(6), Err(6));

        let read_ok = BounceIoDesc {
            req_id: 42,
            buf_gpa: 0x10_0000,
            lba: 128,
            op: BounceIoOp::Read.as_u16(),
            device_id: 0,
            len: 8192,
            flags: 0,
            reserved: 0,
        };
        assert_eq!(read_ok.validate(), Ok(()));

        let mut bad_flags = read_ok;
        bad_flags.flags = 1;
        assert_eq!(bad_flags.validate(), Err(HvStatus::Einval));

        let mut bad_reserved = read_ok;
        bad_reserved.reserved = 1;
        assert_eq!(bad_reserved.validate(), Err(HvStatus::Einval));

        let mut bad_overflow = read_ok;
        bad_overflow.buf_gpa = u64::MAX - 4;
        bad_overflow.len = 8;
        assert_eq!(bad_overflow.validate(), Err(HvStatus::Einval));

        let flush_ok = BounceIoDesc {
            req_id: 43,
            buf_gpa: 0,
            lba: 0,
            op: BounceIoOp::Flush.as_u16(),
            device_id: 0,
            len: 0,
            flags: 0,
            reserved: 0,
        };
        assert_eq!(flush_ok.validate(), Ok(()));
        let mut flush_bad = flush_ok;
        flush_bad.len = 512;
        assert_eq!(flush_bad.validate(), Err(HvStatus::Einval));
        let mut flush_bad_buf = flush_ok;
        flush_bad_buf.buf_gpa = 4096;
        assert_eq!(flush_bad_buf.validate(), Err(HvStatus::Einval));

        let net_ok = BounceIoDesc {
            req_id: 44,
            buf_gpa: 0x20_0000,
            lba: 0,
            op: BounceIoOp::NetTx.as_u16(),
            device_id: 1,
            len: 1514,
            flags: 0,
            reserved: 0,
        };
        assert_eq!(net_ok.validate(), Ok(()));
        let mut net_bad = net_ok;
        net_bad.lba = 1;
        assert_eq!(net_bad.validate(), Err(HvStatus::Einval));

        let comp = BounceIoComp {
            req_id: 42,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 8192,
        };
        assert_eq!(comp.status_code(), Ok(HvStatus::Ok));

        let ack_ok = SnapCommitAckNotice {
            partition_id: 1,
            reserved: 0,
            ack_dma_off: 0x2000,
        };
        assert_eq!(ack_ok.validate(), Ok(()));
        assert_eq!(
            SnapCommitAckNotice {
                partition_id: 0,
                reserved: 0,
                ack_dma_off: 0x2000,
            }
            .validate(),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            SnapCommitAckNotice {
                partition_id: 1,
                reserved: 1,
                ack_dma_off: 0x2000,
            }
            .validate(),
            Err(HvStatus::Einval)
        );
    }

    #[test]
    fn partition_enums_and_load_spec() {
        for (op, raw) in [
            (PartitionOp::Stop, 1),
            (PartitionOp::Scrub, 2),
            (PartitionOp::LoadElf, 3),
            (PartitionOp::Start, 4),
            (PartitionOp::QueryState, 5),
        ] {
            assert_eq!(op.as_u16(), raw);
            assert_eq!(PartitionOp::try_from(raw), Ok(op));
        }
        assert_eq!(PartitionOp::try_from(0), Err(0));
        assert_eq!(PartitionOp::try_from(6), Err(6));

        for (state, raw) in [
            (PartitionState::Empty, 0),
            (PartitionState::Stopped, 1),
            (PartitionState::Ready, 2),
            (PartitionState::Running, 3),
            (PartitionState::Faulted, 4),
        ] {
            assert_eq!(state.as_u32(), raw);
            assert_eq!(PartitionState::try_from(raw), Ok(state));
        }
        assert_eq!(PartitionState::try_from(5), Err(5));

        let spec = PartitionLoadSpec {
            elf_gpa: 0x10_0000,
            elf_len: 0x4_0000,
            boot_info_gpa: 0x20_0000,
            ram_len: 16 * 1024 * 1024,
        };
        assert_eq!(spec.validate(), Ok(()));

        let mut bad_spec = spec;
        bad_spec.boot_info_gpa += 8;
        assert_eq!(bad_spec.validate(), Err(HvStatus::Einval));

        let mut bad_elf = spec;
        bad_elf.elf_len = 0;
        assert_eq!(bad_elf.validate(), Err(HvStatus::Einval));

        let mut bad_ram = spec;
        bad_ram.ram_len = 4097;
        assert_eq!(bad_ram.validate(), Err(HvStatus::Einval));

        let mut bad_boot_info_overflow = spec;
        bad_boot_info_overflow.boot_info_gpa = u64::MAX - PAGE_SIZE + 1;
        assert_eq!(bad_boot_info_overflow.validate(), Err(HvStatus::Einval));

        let mut bad_ram_limit = spec;
        bad_ram_limit.ram_len = USER_VA_LIMIT + PAGE_SIZE;
        assert_eq!(bad_ram_limit.validate(), Err(HvStatus::Einval));
    }

    #[test]
    fn p0_call_number_and_raw_regs_round_trip() {
        let calls = [
            P0Call::GetAttestationReport {
                req_gpa: 0x10_0000,
                resp_gpa: 0x10_1000,
                resp_cap: 4096,
            },
            P0Call::InjectAgentEvent {
                target_partition: 3,
                event_mask: 0x05,
            },
            P0Call::BounceIoSubmit {
                desc_gpa: 0x20_0000,
                count: 16,
            },
            P0Call::BounceIoPoll {
                comp_gpa: 0x20_1000,
                cap: 32,
            },
            P0Call::PollSnapCommitAcks {
                out_gpa: 0x20_2000,
                cap: 64,
            },
            P0Call::PartitionControl {
                target_partition: 2,
                op: PartitionOp::LoadElf,
                arg_gpa: 0x30_0000,
            },
            #[cfg(feature = "test-console")]
            P0Call::ConsoleWrite {
                agent_partition: 4,
                buf_gpa: 0x40_0000,
                len: 128,
            },
        ];

        for call in calls {
            let regs = call.to_raw_regs();
            assert_eq!(regs[0], call.number().as_u64());
            assert_eq!(P0CallNumber::try_from(regs[0]), Ok(call.number()));
            assert_eq!(P0Call::from_raw_regs(regs), Ok(call));
        }

        // Exact register slot check for GetAttestationReport and PartitionControl.
        assert_eq!(
            P0Call::GetAttestationReport {
                req_gpa: 0x1000,
                resp_gpa: 0x2000,
                resp_cap: 2048,
            }
            .to_raw_regs(),
            [0x0100, 0x1000, 0x2000, 2048, 0]
        );
        assert_eq!(
            P0Call::PartitionControl {
                target_partition: 5,
                op: PartitionOp::QueryState,
                arg_gpa: 0,
            }
            .to_raw_regs(),
            [0x0105, 5, 5, 0, 0]
        );
    }

    #[cfg(not(feature = "test-console"))]
    #[test]
    fn console_write_rejected_without_test_console_feature() {
        assert_eq!(P0CallNumber::try_from(0x0106), Err(0x0106));
        assert_eq!(
            P0Call::from_raw_regs([0x0106, 1, 0x1000, 16, 0]),
            Err(HvStatus::Enosys)
        );
    }

    #[cfg(feature = "test-console")]
    #[test]
    fn console_write_round_trips_with_test_console_feature() {
        let call = P0Call::ConsoleWrite {
            agent_partition: 7,
            buf_gpa: 0x50_0000,
            len: 256,
        };
        let regs = call.to_raw_regs();
        assert_eq!(regs, [0x0106, 7, 0x50_0000, 256, 0]);
        assert_eq!(
            P0CallNumber::try_from(0x0106),
            Ok(P0CallNumber::ConsoleWrite)
        );
        assert_eq!(P0Call::from_raw_regs(regs), Ok(call));

        // Reject nonzero upper bits and nonzero unused r10.
        assert_eq!(
            P0Call::from_raw_regs([0x0106, 1 << 16, 0x50_0000, 256, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0106, 7, 0x50_0000, 1 << 32, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0106, 7, 0x50_0000, 256, 1]),
            Err(HvStatus::Einval)
        );
    }

    #[test]
    fn p0_call_rejects_invalid_raw_regs() {
        // Agent hypercall range and unknown P0 numbers return Enosys.
        assert_eq!(
            P0Call::from_raw_regs([0, 0, 0, 0, 0]),
            Err(HvStatus::Enosys)
        );
        assert_eq!(
            P0Call::from_raw_regs([7, 0, 0, 0, 0]),
            Err(HvStatus::Enosys)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x00FF, 0, 0, 0, 0]),
            Err(HvStatus::Enosys)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0107, 0, 0, 0, 0]),
            Err(HvStatus::Enosys)
        );

        // Nonzero upper bits in narrow arguments.
        assert_eq!(
            P0Call::from_raw_regs([0x0100, 0x1000, 0x2000, 1 << 32, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0101, 1 << 16, 1, 0, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0101, 1, 1 << 32, 0, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0102, 0x1000, 1 << 16, 0, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0103, 0x1000, 1 << 16, 0, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0104, 0x1000, 1 << 16, 0, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0105, 1 << 16, 1, 0, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0105, 1, 1 << 16, 0, 0]),
            Err(HvStatus::Einval)
        );

        // Invalid PartitionOp discriminant.
        assert_eq!(
            P0Call::from_raw_regs([0x0105, 1, 0, 0, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0105, 1, 6, 0, 0]),
            Err(HvStatus::Einval)
        );

        // Nonzero unused registers.
        assert_eq!(
            P0Call::from_raw_regs([0x0100, 0x1000, 0x2000, 64, 1]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0101, 1, 1, 1, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0101, 1, 1, 0, 1]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0102, 0x1000, 1, 1, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0102, 0x1000, 1, 0, 1]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0103, 0x1000, 1, 1, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0104, 0x1000, 1, 1, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            P0Call::from_raw_regs([0x0105, 1, 1, 0, 1]),
            Err(HvStatus::Einval)
        );

        // Nonzero arg_gpa rejected for PartitionOp variants other than LoadElf.
        for op in [
            PartitionOp::Stop,
            PartitionOp::Scrub,
            PartitionOp::Start,
            PartitionOp::QueryState,
        ] {
            assert_eq!(
                P0Call::from_raw_regs([0x0105, 1, op as u64, 0x1000, 0]),
                Err(HvStatus::Einval)
            );
        }
    }

    #[test]
    fn bounce_io_submit_framing_bounds() {
        for count in [0u16, 1, 64, u16::MAX] {
            let call = P0Call::BounceIoSubmit {
                desc_gpa: 0x20_0000,
                count,
            };
            let regs = call.to_raw_regs();
            assert_eq!(regs, [0x0102, 0x20_0000, u64::from(count), 0, 0]);
            assert_eq!(P0Call::from_raw_regs(regs), Ok(call));
        }
    }

    #[test]
    fn p0_boot_info_layout_and_validation() {
        assert_eq!(size_of::<P0BootInfo>(), 168);
        assert_eq!(align_of::<P0BootInfo>(), 8);
        assert_eq!(offset_of!(P0BootInfo, magic), 0);
        assert_eq!(offset_of!(P0BootInfo, version), 8);
        assert_eq!(offset_of!(P0BootInfo, worker_id), 12);
        assert_eq!(offset_of!(P0BootInfo, agent_count), 14);
        assert_eq!(offset_of!(P0BootInfo, shared_state_gpa), 16);
        assert_eq!(offset_of!(P0BootInfo, staging_base_gpa), 24);
        assert_eq!(offset_of!(P0BootInfo, staging_len), 32);
        assert_eq!(offset_of!(P0BootInfo, agent1_arena_va), 40);
        assert_eq!(offset_of!(P0BootInfo, agent1_arena_len), 48);
        assert_eq!(offset_of!(P0BootInfo, blk_capacity_sectors), 56);
        assert_eq!(offset_of!(P0BootInfo, blk_volume_id), 64);
        assert_eq!(offset_of!(P0BootInfo, fixture_dek), 72);
        assert_eq!(offset_of!(P0BootInfo, net_device_id), 104);
        assert_eq!(offset_of!(P0BootInfo, net_enabled), 106);
        assert_eq!(offset_of!(P0BootInfo, net_prefix_len), 107);
        assert_eq!(offset_of!(P0BootInfo, net_ext_mtu), 108);
        assert_eq!(offset_of!(P0BootInfo, net_mac), 110);
        assert_eq!(offset_of!(P0BootInfo, net_ipv4), 116);
        assert_eq!(offset_of!(P0BootInfo, net_gateway_ipv4), 120);
        assert_eq!(offset_of!(P0BootInfo, net_reserved), 124);
        assert_eq!(offset_of!(P0BootInfo, net_features), 128);
        assert_eq!(offset_of!(P0BootInfo, ckpt_enabled), 136);
        assert_eq!(offset_of!(P0BootInfo, ckpt_pad), 137);
        assert_eq!(offset_of!(P0BootInfo, ckpt_s3_port), 140);
        assert_eq!(offset_of!(P0BootInfo, ckpt_coord_port), 142);
        assert_eq!(offset_of!(P0BootInfo, ckpt_kms_port), 144);
        assert_eq!(offset_of!(P0BootInfo, ckpt_pad2), 146);
        assert_eq!(offset_of!(P0BootInfo, ckpt_server_ipv4), 148);
        assert_eq!(offset_of!(P0BootInfo, ckpt_lineage_id), 152);
        assert_eq!(size_of::<P0BootInfo>(), 168);

        let valid = P0BootInfo {
            magic: P0_BOOT_INFO_MAGIC,
            version: P0_BOOT_INFO_VERSION,
            worker_id: 0,
            agent_count: 1,
            shared_state_gpa: 0x0118_1000,
            staging_base_gpa: 0x0100_0000,
            staging_len: 0x0010_0000,
            agent1_arena_va: 0x0200_0000,
            agent1_arena_len: 0x0100_0000,
            blk_capacity_sectors: 32768,
            blk_volume_id: 1,
            fixture_dek: [0; 32],
            net_device_id: 0,
            net_enabled: 0,
            net_prefix_len: 0,
            net_ext_mtu: 0,
            net_mac: [0; 6],
            net_ipv4: [0; 4],
            net_gateway_ipv4: [0; 4],
            net_reserved: 0,
            net_features: 0,
            ckpt_enabled: 0,
            ckpt_pad: [0; 3],
            ckpt_s3_port: 0,
            ckpt_coord_port: 0,
            ckpt_kms_port: 0,
            ckpt_pad2: 0,
            ckpt_server_ipv4: [0; 4],
            ckpt_lineage_id: [0; 16],
        };
        assert_eq!(valid.validate(), Ok(()));

        assert_eq!(P0BootInfo::zeroed().validate(), Err(HvStatus::Einval));
        let mut bad = valid;
        bad.version = P0_BOOT_INFO_VERSION + 1;
        assert_eq!(bad.validate(), Err(HvStatus::Einval));
        let mut overflow = valid;
        overflow.staging_base_gpa = u64::MAX - 8;
        overflow.staging_len = 16;
        assert_eq!(overflow.validate(), Err(HvStatus::Einval));
        let mut zero_vol = valid;
        zero_vol.blk_volume_id = 0;
        assert_eq!(zero_vol.validate(), Err(HvStatus::Einval));

        let mut bad_res = valid;
        bad_res.net_reserved = 1;
        assert_eq!(bad_res.validate(), Err(HvStatus::Einval));
        let mut bad_en = valid;
        bad_en.net_enabled = 2;
        assert_eq!(bad_en.validate(), Err(HvStatus::Einval));

        let net_ok = P0BootInfo {
            net_device_id: 1,
            net_enabled: 1,
            net_prefix_len: 24,
            net_ext_mtu: 1500,
            net_mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            net_ipv4: [192, 168, 76, 15],
            net_gateway_ipv4: [192, 168, 76, 2],
            net_reserved: 0,
            net_features: 1 << 32,
            ..valid
        };
        assert_eq!(net_ok.validate(), Ok(()));

        let ckpt_ok = P0BootInfo {
            ckpt_enabled: 1,
            ckpt_s3_port: 443,
            ckpt_coord_port: 8443,
            ckpt_kms_port: 9443,
            ckpt_server_ipv4: [192, 168, 76, 2],
            ckpt_lineage_id: [0x22; 16],
            ..net_ok
        };
        assert_eq!(ckpt_ok.validate(), Ok(()));

        let mut ckpt_no_net = ckpt_ok;
        ckpt_no_net.net_enabled = 0;
        assert_eq!(ckpt_no_net.validate(), Err(HvStatus::Einval));
        let mut ckpt_bad_pad = ckpt_ok;
        ckpt_bad_pad.ckpt_pad = [1, 0, 0];
        assert_eq!(ckpt_bad_pad.validate(), Err(HvStatus::Einval));
        let mut ckpt_bad_port = ckpt_ok;
        ckpt_bad_port.ckpt_s3_port = 0;
        assert_eq!(ckpt_bad_port.validate(), Err(HvStatus::Einval));
        let mut ckpt_bad_lin = ckpt_ok;
        ckpt_bad_lin.ckpt_lineage_id = [0; 16];
        assert_eq!(ckpt_bad_lin.validate(), Err(HvStatus::Einval));

        let mut bad_mtu = net_ok;
        bad_mtu.net_ext_mtu = MIN_EXT_MTU - 1;
        assert_eq!(bad_mtu.validate(), Err(HvStatus::Einval));
        let mut bad_prefix0 = net_ok;
        bad_prefix0.net_prefix_len = 0;
        assert_eq!(bad_prefix0.validate(), Err(HvStatus::Einval));
        let mut bad_prefix33 = net_ok;
        bad_prefix33.net_prefix_len = 33;
        assert_eq!(bad_prefix33.validate(), Err(HvStatus::Einval));
        let mut bad_ip = net_ok;
        bad_ip.net_ipv4 = [0; 4];
        assert_eq!(bad_ip.validate(), Err(HvStatus::Einval));
        let mut bad_gw = net_ok;
        bad_gw.net_gateway_ipv4 = [0; 4];
        assert_eq!(bad_gw.validate(), Err(HvStatus::Einval));
    }
}
