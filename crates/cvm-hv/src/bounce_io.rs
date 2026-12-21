//! `L0_SWIOTLB` bounce arena, Partition 0 bounce I/O submission/completion, and
//! upstream `virtio-pci` / `virtio-mmio` discovery and split-virtqueue transport
//! (`HV18-bounce-io`, design §3.2, §3.3, §7.1).
//!
//! # Security Invariants
//!
//! 1. **Sole shared-RMP / DMA-eligible region (§3.3 Invariant 4):**
//!    [`BounceArena`] manages `StaticPartitionMap::swiotlb` exclusively and
//!    verifies pairwise disjointness from `hv_reserved`, `pt_pool`, and all
//!    partition slices `R_0..=R_N`. [`is_hpa_range_in_swiotlb`] and
//!    [`swiotlb_contains_pfn`] expose checked predicates for `HV20` (SEV-SNP),
//!    `HV22` (TDX), and `HV26` (bare-metal IOMMU).
//! 2. **Zeroize-on-free & quarantine-until-quiesce:** Freed bounce extents are
//!    zeroized **before** their bitmap frames are released; if zeroization fails
//!    the extent stays allocated so tenant ciphertext/metadata cannot leak. On
//!    reset or timeout, in-flight extents transition to
//!    [`BounceSlotState::Quarantined`] and cannot be reused until upstream DMA
//!    quiesce is confirmed via [`BounceIoService::mark_device_quiesced`].
//! 3. **Strict Partition 0 caller & buffer confinement (§3.2):** Only
//!    `caller_partition_id == 0` may submit or poll bounce I/O (agents receive
//!    `HvStatus::Eperm`). Descriptor buffers are checked for overflow,
//!    containment within Partition 0's private RAM (and `>= p0_rodata_end` for
//!    `FromDevice` / `Bidirectional` writes), and disjointness from
//!    `hv_reserved`, `swiotlb`, `pt_pool`, and every agent slice.
//! 4. **Single-copy isolation (no double fetch):** `ToDevice` payloads are
//!    copied once from Partition 0 memory into `L0_SWIOTLB` before being exposed
//!    to L0. `FromDevice` payloads and `used` ring fields are read once with
//!    strict bounds validation before copying into Partition 0 memory.
//! 5. **Confined upstream virtio transport:** `virtio-pci` capability walking
//!    enforces alignment, bounds, cycle detection, BAR size/overlap checks, and
//!    mandatory `COMMON`/`NOTIFY`/`ISR`/`DEVICE` capabilities; `virtio-blk`
//!    refuses devices lacking `VIRTIO_BLK_F_FLUSH`. Split virtqueues allocate
//!    rings strictly inside `L0_SWIOTLB` and reject descriptors targeting any
//!    address outside `L0_SWIOTLB`.

use core::fmt;
use core::mem::{align_of, size_of};
use core::sync::atomic::{fence, Ordering};

use hv_abi::{BounceIoComp, BounceIoDesc, BounceIoOp, HvStatus, P0Call, PAGE_SIZE};

use crate::p0_gate::{P0ExtensionHandler, P0MemIo};
use crate::partition_map::{HpaRange, PartitionMapError, StaticPartitionMap};
use crate::syscall::HypercallResult;

/// Granularity of `L0_SWIOTLB` allocation frames (4 KiB).
pub const SWIOTLB_FRAME_SIZE: u64 = PAGE_SIZE;

/// Maximum number of 4 KiB frames tracked by [`BounceArena`] (`64 MiB`).
pub const SWIOTLB_MAX_FRAMES: usize = 16_384;

/// Number of `u64` words in [`BounceArena`]'s allocation bitmap.
pub const SWIOTLB_BITMAP_WORDS: usize = SWIOTLB_MAX_FRAMES / 64;

/// Maximum number of concurrent tracked bounce extents (allocated, in-flight,
/// or quarantined) inside [`BounceArena`].
pub const MAX_BOUNCE_EXTENTS: usize = 256;

/// Maximum number of registered upstream devices in [`BounceIoService`].
pub const MAX_BOUNCE_DEVICES: usize = 16;

/// Maximum number of concurrently in-flight bounce I/O requests.
pub const MAX_IN_FLIGHT_BOUNCE: usize = 64;

/// Capacity of the bounded completion ring drained by `BounceIoPoll`.
pub const MAX_BOUNCE_COMPLETIONS: usize = 128;

/// Maximum number of [`BounceIoDesc`] entries accepted per `BounceIoSubmit`
/// call (matching `IO05`'s `DEFAULT_MAX_BATCH_DESCS = 64`).
pub const MAX_BOUNCE_SUBMIT_BATCH: usize = 64;

/// Maximum byte length of a single bounce I/O transfer (`1 MiB`).
pub const MAX_BOUNCE_TRANSFER_LEN: usize = 1024 * 1024;

/// Logical sector size for upstream `virtio-blk` transfers (512 bytes).
pub const VIRTIO_BLK_SECTOR_SIZE: u64 = 512;

/// Encoded wire size of [`BounceIoDesc`] (`40` bytes).
pub const BOUNCE_DESC_WIRE_LEN: usize = size_of::<BounceIoDesc>();

/// Encoded wire size of [`BounceIoComp`] (`16` bytes).
pub const BOUNCE_COMP_WIRE_LEN: usize = size_of::<BounceIoComp>();

/// Maximum split-virtqueue descriptor count supported by [`SplitVirtqueue`].
pub const MAX_VIRTQ_SIZE: u16 = 256;

/// Maximum PCI vendor-specific capabilities walked per function (cycle guard).
pub const MAX_PCI_CAPS_WALKED: usize = 48;

/// Standard PCI vendor ID for Virtio devices (Virtio 1.2 §4.1.2).
pub const VIRTIO_PCI_VENDOR_ID: u16 = 0x1AF4;

/// Modern Virtio-PCI device ID base (`0x1040 + virtio_device_id`).
pub const VIRTIO_PCI_DEV_MODERN_BASE: u16 = 0x1040;

/// Modern Virtio-PCI network device ID (`0x1041`).
pub const VIRTIO_PCI_DEV_NET_MODERN: u16 = VIRTIO_PCI_DEV_MODERN_BASE + VIRTIO_DEVICE_ID_NET;

/// Modern Virtio-PCI block device ID (`0x1042`).
pub const VIRTIO_PCI_DEV_BLK_MODERN: u16 = VIRTIO_PCI_DEV_MODERN_BASE + VIRTIO_DEVICE_ID_BLK;

/// Virtio device ID for `virtio-net` (Virtio 1.2 §5.1).
pub const VIRTIO_DEVICE_ID_NET: u16 = 1;

/// Virtio device ID for `virtio-blk` (Virtio 1.2 §5.2).
pub const VIRTIO_DEVICE_ID_BLK: u16 = 2;

/// PCI status register bit indicating a capability list pointer at `0x34`.
pub const PCI_STATUS_CAP_LIST: u16 = 1 << 4;

/// PCI capability ID for vendor-specific capabilities (used by modern Virtio).
pub const PCI_CAP_ID_VENDOR_SPECIFIC: u8 = 0x09;

/// Minimum offset of a PCI capability structure (after standard 64-byte header).
pub const PCI_CAP_MIN_OFFSET: u8 = 0x40;

/// Virtio-PCI common configuration capability type (Virtio 1.2 §4.1.4.3).
pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
/// Virtio-PCI notification capability type (Virtio 1.2 §4.1.4.4).
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
/// Virtio-PCI ISR status capability type (Virtio 1.2 §4.1.4.5).
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
/// Virtio-PCI device-specific configuration capability type (Virtio 1.2 §4.1.4.6).
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

/// Minimum byte length of `virtio_pci_common_cfg` (Virtio 1.2 §4.1.4.3).
pub const VIRTIO_PCI_COMMON_CFG_MIN_LEN: u32 = 56;

/// Virtio-MMIO magic value `"virt"` in little-endian (Virtio 1.2 §4.2.2).
pub const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976;

/// Virtio-MMIO modern specification version (`2`).
pub const VIRTIO_MMIO_VERSION_MODERN: u32 = 2;

/// Minimum MMIO register window size required to probe a Virtio-MMIO device.
pub const VIRTIO_MMIO_MIN_WINDOW: u64 = 0x100;

/// Virtio-MMIO register offset: magic value (`u32`).
pub const VIRTIO_MMIO_REG_MAGIC: u64 = 0x000;
/// Virtio-MMIO register offset: version (`u32`).
pub const VIRTIO_MMIO_REG_VERSION: u64 = 0x004;
/// Virtio-MMIO register offset: device ID (`u32`).
pub const VIRTIO_MMIO_REG_DEVICE_ID: u64 = 0x008;
/// Virtio-MMIO register offset: vendor ID (`u32`).
pub const VIRTIO_MMIO_REG_VENDOR_ID: u64 = 0x00C;
/// Virtio-MMIO register offset: device status (`u32`).
pub const VIRTIO_MMIO_REG_STATUS: u64 = 0x070;

/// Virtio generic feature bit: Virtio 1.0+ modern compliant device.
pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;

/// `virtio-blk` feature bit: cache flush command supported (mandatory, §7.1).
pub const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;

/// `virtio-blk` feature bit: writeback/writethrough config (explicitly NOT negotiated).
pub const VIRTIO_BLK_F_CONFIG_WCE: u64 = 1 << 11;

/// `virtio-net` feature bit: device handles packets with partial checksum.
pub const VIRTIO_NET_F_CSUM: u64 = 1 << 0;

/// `virtio-net` feature bit: host TSOv4 segmentation offload (§7.1 Hop 2).
pub const VIRTIO_NET_F_HOST_TSO4: u64 = 1 << 11;

/// `virtio-blk` request type: read sectors from device.
pub const VIRTIO_BLK_T_IN: u32 = 0;
/// `virtio-blk` request type: write sectors to device.
pub const VIRTIO_BLK_T_OUT: u32 = 1;
/// `virtio-blk` request type: flush volatile write cache.
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;

/// `virtio-blk` encoded request header byte length (`type: u32, reserved: u32, sector: u64`).
pub const VIRTIO_BLK_REQ_HDR_LEN: usize = 16;

/// Split-virtqueue descriptor flag: buffer continues via `next` field.
pub const VRING_DESC_F_NEXT: u16 = 1;
/// Split-virtqueue descriptor flag: buffer is device-writable (`FromDevice`).
pub const VRING_DESC_F_WRITE: u16 = 2;

/// Encoded byte length of one split-virtqueue descriptor (`VirtqDesc`).
pub const VIRTQ_DESC_LEN: usize = 16;
/// Encoded byte length of one split-virtqueue used ring element (`VirtqUsedElem`).
pub const VIRTQ_USED_ELEM_LEN: usize = 8;

/// Chunk size used for single-pass copy-in / copy-out staging buffers.
const COPY_CHUNK_LEN: usize = 256;

const _: () = {
    assert!(SWIOTLB_FRAME_SIZE == 4096);
    assert!(SWIOTLB_MAX_FRAMES * (SWIOTLB_FRAME_SIZE as usize) == 64 * 1024 * 1024);
    assert!(SWIOTLB_MAX_FRAMES.is_multiple_of(64));
    assert!(BOUNCE_DESC_WIRE_LEN == 40);
    assert!(BOUNCE_COMP_WIRE_LEN == 16);
    assert!(MAX_VIRTQ_SIZE.is_power_of_two());
    assert!(VIRTIO_BLK_REQ_HDR_LEN == 16);
    assert!(VIRTQ_DESC_LEN == 16);
    assert!(VIRTQ_USED_ELEM_LEN == 8);
};

/// Direction of a bounce I/O transfer between Partition 0 private RAM and `L0_SWIOTLB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BounceDirection {
    /// Copy private Partition 0 bytes into `L0_SWIOTLB` before exposing to L0.
    ToDevice,
    /// Expose zeroed `L0_SWIOTLB` slot to L0; single bounded copy-out on completion.
    FromDevice,
    /// Copy-in on submit and single bounded copy-out on completion.
    Bidirectional,
}

impl BounceDirection {
    /// Returns the canonical [`BounceDirection`] for a [`BounceIoOp`].
    #[must_use]
    pub const fn for_op(op: BounceIoOp) -> Self {
        match op {
            BounceIoOp::Read | BounceIoOp::NetRx => Self::FromDevice,
            BounceIoOp::Write | BounceIoOp::Flush | BounceIoOp::NetTx => Self::ToDevice,
        }
    }

    /// Returns `true` if this direction copies bytes from Partition 0 into `L0_SWIOTLB`.
    #[must_use]
    pub const fn copies_in(self) -> bool {
        matches!(self, Self::ToDevice | Self::Bidirectional)
    }

    /// Returns `true` if this direction copies bytes from `L0_SWIOTLB` into Partition 0.
    #[must_use]
    pub const fn copies_out(self) -> bool {
        matches!(self, Self::FromDevice | Self::Bidirectional)
    }
}

/// Lifecycle state of a tracked extent inside [`BounceArena`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BounceSlotState {
    /// Unused table entry.
    Free,
    /// Owned exclusively by `cvm-hv` (safe to write/zeroize/free).
    Allocated,
    /// Exposed to L0 / upstream DMA (must NOT be freed or reused).
    InFlight,
    /// Reset/timed out before upstream DMA quiesce was confirmed (must NOT be reused).
    Quarantined,
}

/// Handle to a contiguous page-aligned extent allocated inside [`BounceArena`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BounceExtent {
    /// Index into [`BounceArena`]'s fixed extent table.
    pub index: u16,
    /// Monotonic generation token preventing stale/ABA double-free.
    pub generation: u32,
    /// Starting 4 KiB frame index relative to `swiotlb.base`.
    pub start_frame: u32,
    /// Number of contiguous 4 KiB frames reserved.
    pub frame_count: u32,
    /// Host physical address of the first frame inside `L0_SWIOTLB`.
    pub hpa: u64,
    /// Requested length in bytes (`<= frame_count * SWIOTLB_FRAME_SIZE`).
    pub byte_len: usize,
}

impl BounceExtent {
    /// Byte offset of this extent relative to `swiotlb.base`.
    #[must_use]
    pub const fn swiotlb_offset(&self) -> usize {
        (self.start_frame as usize) * (SWIOTLB_FRAME_SIZE as usize)
    }

    /// Total reserved span in bytes (multiple of [`SWIOTLB_FRAME_SIZE`]).
    #[must_use]
    pub const fn reserved_bytes(&self) -> usize {
        (self.frame_count as usize) * (SWIOTLB_FRAME_SIZE as usize)
    }
}

/// Kind of upstream virtio device registered with [`BounceIoService`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamDeviceKind {
    /// `virtio-blk` device (`Read`, `Write`, `Flush`).
    Blk,
    /// `virtio-net` device (`NetTx`, `NetRx`).
    Net,
}

/// Registered upstream device metadata enforced on every bounce submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpstreamDeviceEntry {
    /// Logical device selector matching [`BounceIoDesc::device_id`].
    pub device_id: u16,
    /// Device kind (`Blk` or `Net`).
    pub kind: UpstreamDeviceKind,
    /// Block capacity in 512-byte sectors (nonzero for `Blk`, `0` for `Net`).
    pub capacity_sectors: u64,
    /// Negotiated Virtio feature bits (must include `VIRTIO_BLK_F_FLUSH` for `Blk`).
    pub negotiated_features: u64,
    /// Whether the device is currently online and accepting submissions.
    pub online: bool,
}

/// Explicit bounce submission referencing a caller-allocated [`BounceExtent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BounceSubmission {
    /// Correlation ID echoed in [`BounceIoComp::req_id`].
    pub req_id: u64,
    /// Registered upstream device selector.
    pub device_id: u16,
    /// Transfer direction.
    pub direction: BounceDirection,
    /// Pre-allocated extent inside [`BounceArena`] (must be in `Allocated` state).
    pub bounce_extent: BounceExtent,
    /// Source/destination buffer GPA inside Partition 0's private RAM.
    pub p0_buf_gpa: u64,
    /// Transfer length in bytes.
    pub len: usize,
    /// Logical block address (in 512-byte sectors) for block ops, else `0`.
    pub lba: u64,
}

/// Errors returned by `HV18` bounce arena, submission/completion, and virtio transport APIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BounceIoError {
    /// Underlying [`StaticPartitionMap`] failed validation.
    InvalidPartitionMap(PartitionMapError),
    /// Configured `L0_SWIOTLB` exceeds [`SWIOTLB_MAX_FRAMES`].
    ArenaTooLarge { frames: u64 },
    /// `L0_SWIOTLB` overlaps `hv_reserved`, `pt_pool`, or a partition slice.
    SwiotlbOverlap,
    /// Requested allocation length is zero or overflows frame rounding.
    InvalidAllocationLength { len: usize },
    /// No contiguous free frames or extent slots remain in `L0_SWIOTLB`.
    OutOfBounceSpace,
    /// Handle does not match a live extent entry or generation token.
    InvalidExtentHandle,
    /// Extent cannot be freed or reused in its current lifecycle state.
    InvalidExtentState { state: BounceSlotState },
    /// Operation attempted by a non-Partition-0 caller (`Eperm`).
    NotPartition0 { caller_partition_id: u16 },
    /// `BounceIoSubmit` batch count exceeds [`MAX_BOUNCE_SUBMIT_BATCH`].
    BatchTooLarge { count: u16 },
    /// Descriptor failed ABI validation or transfer bounds checks.
    InvalidDescriptor { index: usize },
    /// Partition 0 buffer GPA is misaligned, overflows, exits `R_0`, targets
    /// read-only memory, or overlaps a non-P0 region.
    InvalidP0Buffer { gpa: u64, len: usize },
    /// Upstream `device_id` is unknown, duplicate, offline, or wrong kind.
    InvalidDevice { device_id: u16 },
    /// Upstream `virtio-blk` device does not offer `VIRTIO_BLK_F_FLUSH`.
    MissingFlushFeature,
    /// Upstream device lacks `VIRTIO_F_VERSION_1` modern compliance.
    MissingVersion1Feature,
    /// Sector range overflows or exceeds device capacity.
    SectorOutOfRange { lba: u64, sectors: u64 },
    /// Duplicate active correlation ID `req_id`.
    DuplicateReqId { req_id: u64 },
    /// Completion requested for unknown `req_id`.
    UnknownReqId { req_id: u64 },
    /// Completion ring is full; caller must poll before completing more requests.
    CompletionQueueFull,
    /// In-flight table is full.
    InFlightFull,
    /// Memory read/write/zeroize failure on `P0MemIo` or `BounceMem`.
    MemIo(HvStatus),
    /// Address lies outside `L0_SWIOTLB`.
    AddressOutsideSwiotlb { addr: u64, len: u64 },
    /// Malformed or hostile PCI capability list.
    MalformedPciCapability,
    /// PCI capability BAR index or offset/length escapes its BAR window.
    InvalidPciBar { bar: u8 },
    /// Discovered MMIO/BAR window overlaps private hypervisor or partition memory.
    BarOverlapsPrivateMemory { base: u64, len: u64 },
    /// Virtio-PCI device is missing one or more required modern capabilities.
    MissingRequiredCapabilities,
    /// Virtio-MMIO window failed magic/version/alignment/device-ID checks.
    InvalidMmioDevice,
    /// Split-virtqueue size is zero, not power-of-two, or exceeds [`MAX_VIRTQ_SIZE`].
    InvalidQueueSize { queue_size: u16 },
    /// Descriptor chain is empty or exceeds free descriptors.
    QueueFull,
    /// Hostile or malformed `used.idx` jump exceeding in-flight chains.
    InvalidUsedIdx { used_idx: u16, expected_max: u16 },
    /// Hostile or duplicate `used.ring[i].id`.
    InvalidUsedDescId { id: u32 },
    /// Device claimed more written bytes than the chain's writable buffers allow.
    UsedLenExceedsBuffer { written: u32, max_writable: u32 },
}

impl fmt::Display for BounceIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for BounceIoError {}

impl From<PartitionMapError> for BounceIoError {
    fn from(err: PartitionMapError) -> Self {
        Self::InvalidPartitionMap(err)
    }
}

impl From<HvStatus> for BounceIoError {
    fn from(status: HvStatus) -> Self {
        Self::MemIo(status)
    }
}

impl From<BounceIoError> for HvStatus {
    fn from(err: BounceIoError) -> Self {
        match err {
            BounceIoError::NotPartition0 { .. } => Self::Eperm,
            BounceIoError::OutOfBounceSpace => Self::Enomem,
            BounceIoError::CompletionQueueFull | BounceIoError::InFlightFull => Self::Ebusy,
            BounceIoError::MemIo(status) => status,
            BounceIoError::InvalidUsedIdx { .. }
            | BounceIoError::InvalidUsedDescId { .. }
            | BounceIoError::UsedLenExceedsBuffer { .. } => Self::Eio,
            _ => Self::Einval,
        }
    }
}

/// Abstract memory access seam for `L0_SWIOTLB` backing bytes.
///
/// Host unit tests implement this over a plain byte buffer; bare metal uses
/// volatile accesses inside `arch::VolatileBounceMem`.
pub trait BounceMem {
    /// Copies `dst.len()` bytes starting at `swiotlb_offset` into `dst`.
    fn read_swiotlb(&self, swiotlb_offset: usize, dst: &mut [u8]) -> Result<(), HvStatus>;
    /// Copies `src` into `L0_SWIOTLB` starting at `swiotlb_offset`.
    fn write_swiotlb(&mut self, swiotlb_offset: usize, src: &[u8]) -> Result<(), HvStatus>;
    /// Zeroizes `len` bytes starting at `swiotlb_offset`.
    fn zero_swiotlb(&mut self, swiotlb_offset: usize, len: usize) -> Result<(), HvStatus>;
}

/// Returns `true` iff `[addr, addr + len)` is non-empty, does not overflow, and
/// lies strictly within `swiotlb`.
///
/// Exported for `HV20` (SEV-SNP RMP), `HV22` (TDX shared-GPA), and `HV26`
/// (bare-metal IOMMU) confinement enforcement.
#[must_use]
pub const fn is_hpa_range_in_swiotlb(swiotlb: HpaRange, addr: u64, len: u64) -> bool {
    if len == 0 || swiotlb.is_empty() {
        return false;
    }
    let inner = HpaRange::new(addr, len);
    swiotlb.contains_range(&inner)
}

/// Returns `true` iff the entire 4 KiB frame identified by `pfn` lies strictly
/// within `swiotlb` without arithmetic overflow.
///
/// Exported for `HV20` (SEV-SNP RMP), `HV22` (TDX shared-GPA), and `HV26`
/// (bare-metal IOMMU) confinement enforcement.
#[must_use]
pub const fn swiotlb_contains_pfn(swiotlb: HpaRange, pfn: u64) -> bool {
    let Some(base) = pfn.checked_mul(SWIOTLB_FRAME_SIZE) else {
        return false;
    };
    is_hpa_range_in_swiotlb(swiotlb, base, SWIOTLB_FRAME_SIZE)
}

/// Returns `true` iff `range` is non-empty, non-overflowing, and disjoint from
/// `hv_reserved`, `pt_pool`, and every active partition slice in `map`.
#[must_use]
pub fn is_range_disjoint_from_private_regions(map: &StaticPartitionMap, range: HpaRange) -> bool {
    if range.is_empty() || range.end().is_none() {
        return false;
    }
    if range.overlaps(&map.hv_reserved) || range.overlaps(&map.pt_pool.hpa) {
        return false;
    }
    let limit = map.partition_count.min(map.partitions.len());
    for part in map.partitions[..limit].iter().flatten() {
        if range.overlaps(&part.hpa) {
            return false;
        }
    }
    true
}

/// Validates `map` and confirms `map.swiotlb` is non-empty, page-aligned, and
/// pairwise disjoint from all hypervisor and partition private regions.
pub fn verify_swiotlb_disjoint(map: &StaticPartitionMap) -> Result<HpaRange, BounceIoError> {
    map.validate()?;
    if !is_range_disjoint_from_private_regions(map, map.swiotlb) {
        return Err(BounceIoError::SwiotlbOverlap);
    }
    Ok(map.swiotlb)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExtentEntry {
    state: BounceSlotState,
    generation: u32,
    start_frame: u32,
    frame_count: u32,
    byte_len: usize,
    owner_device: Option<u16>,
}

impl ExtentEntry {
    const EMPTY: Self = Self {
        state: BounceSlotState::Free,
        generation: 0,
        start_frame: 0,
        frame_count: 0,
        byte_len: 0,
        owner_device: None,
    };
}

/// Bounded, zero-heap allocator and confinement guard for `L0_SWIOTLB`.
pub struct BounceArena {
    swiotlb: HpaRange,
    total_frames: usize,
    used_frames: usize,
    next_generation: u32,
    /// `1` = frame reserved (allocated, in-flight, or quarantined), `0` = free.
    bitmap: [u64; SWIOTLB_BITMAP_WORDS],
    extents: [ExtentEntry; MAX_BOUNCE_EXTENTS],
}

impl BounceArena {
    /// Returns an empty, unconfigured [`BounceArena`] suitable for static `.bss`.
    ///
    /// Call [`Self::init_from_partition_map`] before allocating any extents.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            swiotlb: HpaRange::new(0, 0),
            total_frames: 0,
            used_frames: 0,
            next_generation: 1,
            bitmap: [0u64; SWIOTLB_BITMAP_WORDS],
            extents: [ExtentEntry::EMPTY; MAX_BOUNCE_EXTENTS],
        }
    }

    /// Initializes `self` in place over `map.swiotlb` without placing the arena
    /// on the caller's stack.
    pub fn init_from_partition_map(
        &mut self,
        map: &StaticPartitionMap,
    ) -> Result<(), BounceIoError> {
        let swiotlb = verify_swiotlb_disjoint(map)?;
        let frames = swiotlb.len / SWIOTLB_FRAME_SIZE;
        if frames == 0 || frames > SWIOTLB_MAX_FRAMES as u64 {
            return Err(BounceIoError::ArenaTooLarge { frames });
        }
        self.swiotlb = swiotlb;
        self.total_frames = frames as usize;
        self.used_frames = 0;
        self.next_generation = 1;
        self.bitmap.fill(0);
        self.extents.fill(ExtentEntry::EMPTY);
        Ok(())
    }

    /// Constructs a validated [`BounceArena`] over `map.swiotlb` after checking
    /// all [`StaticPartitionMap`] disjointness invariants.
    pub fn from_partition_map(map: &StaticPartitionMap) -> Result<Self, BounceIoError> {
        let mut arena = Self::empty();
        arena.init_from_partition_map(map)?;
        Ok(arena)
    }

    /// Returns the exclusive `L0_SWIOTLB` [`HpaRange`].
    #[must_use]
    pub const fn swiotlb_range(&self) -> HpaRange {
        self.swiotlb
    }

    /// Returns `true` iff `[addr, addr + len)` lies strictly inside `L0_SWIOTLB`.
    #[must_use]
    pub const fn is_swiotlb_range(&self, addr: u64, len: u64) -> bool {
        is_hpa_range_in_swiotlb(self.swiotlb, addr, len)
    }

    /// Returns `true` iff the 4 KiB frame `pfn` lies strictly inside `L0_SWIOTLB`.
    #[must_use]
    pub const fn contains_frame(&self, pfn: u64) -> bool {
        swiotlb_contains_pfn(self.swiotlb, pfn)
    }

    /// Returns the number of currently free 4 KiB frames.
    #[must_use]
    pub const fn free_frames(&self) -> usize {
        self.total_frames - self.used_frames
    }

    /// Returns the number of currently reserved 4 KiB frames.
    #[must_use]
    pub const fn used_frames(&self) -> usize {
        self.used_frames
    }

    /// Returns the number of live (non-`Free`) extent entries.
    #[must_use]
    pub fn active_extent_count(&self) -> usize {
        self.extents
            .iter()
            .filter(|e| e.state != BounceSlotState::Free)
            .count()
    }

    /// Returns the number of currently quarantined extent entries.
    #[must_use]
    pub fn quarantined_extent_count(&self) -> usize {
        self.extents
            .iter()
            .filter(|e| e.state == BounceSlotState::Quarantined)
            .count()
    }

    /// Returns the current lifecycle state of `extent` if its handle is valid.
    #[must_use]
    pub fn extent_state(&self, extent: BounceExtent) -> Option<BounceSlotState> {
        let entry = self.extents.get(usize::from(extent.index))?;
        if entry.state == BounceSlotState::Free || entry.generation != extent.generation {
            return None;
        }
        if entry.start_frame != extent.start_frame
            || entry.frame_count != extent.frame_count
            || entry.byte_len != extent.byte_len
        {
            return None;
        }
        Some(entry.state)
    }

    /// Allocates a contiguous, zeroized, page-aligned extent covering `byte_len`
    /// bytes inside `L0_SWIOTLB`.
    pub fn alloc_extent<B: BounceMem + ?Sized>(
        &mut self,
        byte_len: usize,
        mem: &mut B,
    ) -> Result<BounceExtent, BounceIoError> {
        if byte_len == 0 {
            return Err(BounceIoError::InvalidAllocationLength { len: 0 });
        }
        let frame_size = SWIOTLB_FRAME_SIZE as usize;
        let frames_needed = byte_len
            .checked_add(frame_size - 1)
            .map(|v| v / frame_size)
            .ok_or(BounceIoError::InvalidAllocationLength { len: byte_len })?;
        if frames_needed == 0 || frames_needed > self.total_frames {
            return Err(BounceIoError::OutOfBounceSpace);
        }
        let slot_idx = self
            .extents
            .iter()
            .position(|e| e.state == BounceSlotState::Free)
            .ok_or(BounceIoError::OutOfBounceSpace)?;

        let start_frame = self
            .find_contiguous_free(frames_needed)
            .ok_or(BounceIoError::OutOfBounceSpace)?;
        let offset = start_frame * frame_size;
        let reserved_bytes = frames_needed * frame_size;

        // Zeroize before handing out so stale boot RAM never leaks to L0.
        mem.zero_swiotlb(offset, reserved_bytes)?;

        self.set_bitmap_range(start_frame, frames_needed, true);
        self.used_frames += frames_needed;

        let gen = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);

        self.extents[slot_idx] = ExtentEntry {
            state: BounceSlotState::Allocated,
            generation: gen,
            start_frame: start_frame as u32,
            frame_count: frames_needed as u32,
            byte_len,
            owner_device: None,
        };

        let hpa = self
            .swiotlb
            .base
            .checked_add(offset as u64)
            .ok_or(BounceIoError::OutOfBounceSpace)?;
        debug_assert!(self.is_swiotlb_range(hpa, reserved_bytes as u64));

        Ok(BounceExtent {
            index: slot_idx as u16,
            generation: gen,
            start_frame: start_frame as u32,
            frame_count: frames_needed as u32,
            hpa,
            byte_len,
        })
    }

    /// Marks an `Allocated` extent as `InFlight` (exposed to L0 DMA).
    pub fn mark_in_flight(&mut self, extent: BounceExtent) -> Result<(), BounceIoError> {
        self.transition(
            extent,
            BounceSlotState::Allocated,
            BounceSlotState::InFlight,
        )
    }

    /// Marks an `InFlight` extent as `Allocated` after L0 completion.
    pub fn mark_completed(&mut self, extent: BounceExtent) -> Result<(), BounceIoError> {
        self.transition(
            extent,
            BounceSlotState::InFlight,
            BounceSlotState::Allocated,
        )
    }

    /// Quarantines an `InFlight` extent after reset/timeout so it cannot be
    /// reused until upstream DMA quiesce is confirmed.
    pub fn quarantine(&mut self, extent: BounceExtent) -> Result<(), BounceIoError> {
        self.transition(
            extent,
            BounceSlotState::InFlight,
            BounceSlotState::Quarantined,
        )
    }

    /// Quarantines an `InFlight` extent tagged with `device_id` so
    /// [`BounceIoService::mark_device_quiesced`] only releases extents owned by
    /// the quiesced device.
    pub fn quarantine_for_device(
        &mut self,
        extent: BounceExtent,
        device_id: u16,
    ) -> Result<(), BounceIoError> {
        self.quarantine(extent)?;
        self.extents[usize::from(extent.index)].owner_device = Some(device_id);
        Ok(())
    }

    /// Zeroizes and releases a `Quarantined` extent **after** upstream DMA
    /// quiesce has been confirmed.
    pub fn release_quarantined<B: BounceMem + ?Sized>(
        &mut self,
        extent: BounceExtent,
        mem: &mut B,
    ) -> Result<(), BounceIoError> {
        self.transition(
            extent,
            BounceSlotState::Quarantined,
            BounceSlotState::Allocated,
        )?;
        self.free_extent(extent, mem)
    }

    /// Mandatory zeroize-on-free: wipes every byte of an `Allocated` extent
    /// before releasing its frames back to the free bitmap.
    ///
    /// Rejects `InFlight`, `Quarantined`, already-freed, or stale-generation
    /// handles. If `mem.zero_swiotlb` fails, the extent stays allocated so no
    /// dirty tenant bytes can be reallocated.
    pub fn free_extent<B: BounceMem + ?Sized>(
        &mut self,
        extent: BounceExtent,
        mem: &mut B,
    ) -> Result<(), BounceIoError> {
        let entry = self.entry_checked(extent)?;
        if entry.state != BounceSlotState::Allocated {
            return Err(BounceIoError::InvalidExtentState { state: entry.state });
        }
        let offset = (entry.start_frame as usize) * (SWIOTLB_FRAME_SIZE as usize);
        let reserved_bytes = (entry.frame_count as usize) * (SWIOTLB_FRAME_SIZE as usize);

        // Mandatory wipe BEFORE bitmap release.
        mem.zero_swiotlb(offset, reserved_bytes)?;

        self.set_bitmap_range(
            entry.start_frame as usize,
            entry.frame_count as usize,
            false,
        );
        self.used_frames -= entry.frame_count as usize;
        self.extents[usize::from(extent.index)] = ExtentEntry::EMPTY;
        Ok(())
    }

    fn entry_checked(&self, extent: BounceExtent) -> Result<ExtentEntry, BounceIoError> {
        let entry = self
            .extents
            .get(usize::from(extent.index))
            .copied()
            .ok_or(BounceIoError::InvalidExtentHandle)?;
        if entry.state == BounceSlotState::Free
            || entry.generation != extent.generation
            || entry.start_frame != extent.start_frame
            || entry.frame_count != extent.frame_count
            || entry.byte_len != extent.byte_len
        {
            return Err(BounceIoError::InvalidExtentHandle);
        }
        let expected_hpa = self
            .swiotlb
            .base
            .checked_add((entry.start_frame as u64) * SWIOTLB_FRAME_SIZE)
            .ok_or(BounceIoError::InvalidExtentHandle)?;
        if extent.hpa != expected_hpa {
            return Err(BounceIoError::InvalidExtentHandle);
        }
        Ok(entry)
    }

    fn transition(
        &mut self,
        extent: BounceExtent,
        expected: BounceSlotState,
        next: BounceSlotState,
    ) -> Result<(), BounceIoError> {
        let entry = self.entry_checked(extent)?;
        if entry.state != expected {
            return Err(BounceIoError::InvalidExtentState { state: entry.state });
        }
        self.extents[usize::from(extent.index)].state = next;
        Ok(())
    }

    fn find_contiguous_free(&self, needed: usize) -> Option<usize> {
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        for frame in 0..self.total_frames {
            let word = frame / 64;
            let bit = frame % 64;
            if (self.bitmap[word] & (1u64 << bit)) == 0 {
                if run_len == 0 {
                    run_start = frame;
                }
                run_len += 1;
                if run_len == needed {
                    return Some(run_start);
                }
            } else {
                run_len = 0;
            }
        }
        None
    }

    fn set_bitmap_range(&mut self, start: usize, count: usize, occupied: bool) {
        for frame in start..(start + count) {
            let word = frame / 64;
            let bit = frame % 64;
            let mask = 1u64 << bit;
            if occupied {
                self.bitmap[word] |= mask;
            } else {
                self.bitmap[word] &= !mask;
            }
        }
    }
}

/// Validates a Partition 0 buffer range against `map`, `min_gpa` (e.g.,
/// `p0_rodata_end` for hypervisor writes), optional `staging_range`, and
/// disjointness from all non-P0 physical regions.
pub fn validate_p0_bounce_buffer(
    map: &StaticPartitionMap,
    p0_rodata_end: u64,
    staging_range: Option<(u64, u64)>,
    buf_gpa: u64,
    byte_len: usize,
    align: usize,
    direction: BounceDirection,
) -> Result<HpaRange, BounceIoError> {
    let p0 = map.p0_slice().ok_or(BounceIoError::InvalidP0Buffer {
        gpa: buf_gpa,
        len: byte_len,
    })?;
    let min_gpa = if direction.copies_out() {
        p0_rodata_end
    } else {
        0
    };
    if buf_gpa < min_gpa {
        return Err(BounceIoError::InvalidP0Buffer {
            gpa: buf_gpa,
            len: byte_len,
        });
    }
    if align > 1 && !(buf_gpa as usize).is_multiple_of(align) {
        return Err(BounceIoError::InvalidP0Buffer {
            gpa: buf_gpa,
            len: byte_len,
        });
    }
    let len_u64 = u64::try_from(byte_len).map_err(|_| BounceIoError::InvalidP0Buffer {
        gpa: buf_gpa,
        len: byte_len,
    })?;
    let gpa_end = buf_gpa
        .checked_add(len_u64)
        .ok_or(BounceIoError::InvalidP0Buffer {
            gpa: buf_gpa,
            len: byte_len,
        })?;
    if gpa_end > p0.hpa.len {
        return Err(BounceIoError::InvalidP0Buffer {
            gpa: buf_gpa,
            len: byte_len,
        });
    }
    if let Some((st_base, st_len)) = staging_range {
        let st_end = st_base
            .checked_add(st_len)
            .ok_or(BounceIoError::InvalidP0Buffer {
                gpa: buf_gpa,
                len: byte_len,
            })?;
        if buf_gpa < st_base || gpa_end > st_end {
            return Err(BounceIoError::InvalidP0Buffer {
                gpa: buf_gpa,
                len: byte_len,
            });
        }
    }
    let hpa_base = p0
        .hpa
        .base
        .checked_add(buf_gpa)
        .ok_or(BounceIoError::InvalidP0Buffer {
            gpa: buf_gpa,
            len: byte_len,
        })?;
    let hpa = HpaRange::new(hpa_base, len_u64);
    if len_u64 > 0 && !p0.hpa.contains_range(&hpa) {
        return Err(BounceIoError::InvalidP0Buffer {
            gpa: buf_gpa,
            len: byte_len,
        });
    }
    // Belt-and-suspenders check against hv_reserved, swiotlb, pt_pool, and all agents.
    if len_u64 > 0
        && (hpa.overlaps(&map.hv_reserved)
            || hpa.overlaps(&map.swiotlb)
            || hpa.overlaps(&map.pt_pool.hpa))
    {
        return Err(BounceIoError::InvalidP0Buffer {
            gpa: buf_gpa,
            len: byte_len,
        });
    }
    if len_u64 > 0 {
        let limit = map.partition_count.min(map.partitions.len());
        for agent in map.partitions[1..limit].iter().flatten() {
            if hpa.overlaps(&agent.hpa) {
                return Err(BounceIoError::InvalidP0Buffer {
                    gpa: buf_gpa,
                    len: byte_len,
                });
            }
        }
    }
    Ok(hpa)
}

/// Decodes a 40-byte little-endian [`BounceIoDesc`] without unaligned casts.
#[must_use]
pub fn decode_bounce_desc_le(raw: &[u8; BOUNCE_DESC_WIRE_LEN]) -> BounceIoDesc {
    BounceIoDesc {
        req_id: u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]),
        buf_gpa: u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]),
        lba: u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]),
        op: u16::from_le_bytes([raw[24], raw[25]]),
        device_id: u16::from_le_bytes([raw[26], raw[27]]),
        len: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        flags: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
        reserved: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
    }
}

/// Encodes a [`BounceIoDesc`] into its 40-byte little-endian wire form.
#[must_use]
pub fn encode_bounce_desc_le(desc: BounceIoDesc) -> [u8; BOUNCE_DESC_WIRE_LEN] {
    let mut out = [0u8; BOUNCE_DESC_WIRE_LEN];
    out[0..8].copy_from_slice(&desc.req_id.to_le_bytes());
    out[8..16].copy_from_slice(&desc.buf_gpa.to_le_bytes());
    out[16..24].copy_from_slice(&desc.lba.to_le_bytes());
    out[24..26].copy_from_slice(&desc.op.to_le_bytes());
    out[26..28].copy_from_slice(&desc.device_id.to_le_bytes());
    out[28..32].copy_from_slice(&desc.len.to_le_bytes());
    out[32..36].copy_from_slice(&desc.flags.to_le_bytes());
    out[36..40].copy_from_slice(&desc.reserved.to_le_bytes());
    out
}

/// Encodes a [`BounceIoComp`] into its 16-byte little-endian wire form.
#[must_use]
pub fn encode_bounce_comp_le(comp: BounceIoComp) -> [u8; BOUNCE_COMP_WIRE_LEN] {
    let mut out = [0u8; BOUNCE_COMP_WIRE_LEN];
    out[0..8].copy_from_slice(&comp.req_id.to_le_bytes());
    out[8..12].copy_from_slice(&comp.status.to_le_bytes());
    out[12..16].copy_from_slice(&comp.bytes_done.to_le_bytes());
    out
}

/// Active in-flight bounce I/O request tracked by [`BounceIoService`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InFlightBounceEntry {
    /// Correlation ID.
    pub req_id: u64,
    /// Upstream device selector.
    pub device_id: u16,
    /// Operation kind.
    pub op: BounceIoOp,
    /// Transfer direction.
    pub direction: BounceDirection,
    /// Partition 0 private source/destination GPA (`0` for `Flush`).
    pub p0_buf_gpa: u64,
    /// Requested transfer length in bytes (`0` for `Flush`).
    pub len: usize,
    /// Logical block address (in 512-byte sectors) for block ops.
    pub lba: u64,
    /// Allocated `L0_SWIOTLB` extent (`None` for `Flush`).
    pub extent: Option<BounceExtent>,
}

/// Partition 0 bounce I/O submission, completion, and quarantine service.
pub struct BounceIoService {
    arena: BounceArena,
    p0_rodata_end: u64,
    p0_staging_range: Option<(u64, u64)>,
    devices: [Option<UpstreamDeviceEntry>; MAX_BOUNCE_DEVICES],
    in_flight: [Option<InFlightBounceEntry>; MAX_IN_FLIGHT_BOUNCE],
    comp_ring: [BounceIoComp; MAX_BOUNCE_COMPLETIONS],
    comp_head: usize,
    comp_count: usize,
    /// Count of bounce extents that failed zeroization during free.
    pub wipe_failures: u64,
}

impl BounceIoService {
    /// Returns an empty, unconfigured [`BounceIoService`] suitable for static `.bss`.
    ///
    /// Call [`Self::init_from_partition_map`] before registering devices or submitting I/O.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            arena: BounceArena::empty(),
            p0_rodata_end: 0,
            p0_staging_range: None,
            devices: [None; MAX_BOUNCE_DEVICES],
            in_flight: [None; MAX_IN_FLIGHT_BOUNCE],
            comp_ring: [BounceIoComp {
                req_id: 0,
                status: 0,
                bytes_done: 0,
            }; MAX_BOUNCE_COMPLETIONS],
            comp_head: 0,
            comp_count: 0,
            wipe_failures: 0,
        }
    }

    /// Initializes `self` in place over `map.swiotlb` without placing the service
    /// on the caller's stack.
    pub fn init_from_partition_map(
        &mut self,
        map: &StaticPartitionMap,
        p0_rodata_end: u64,
    ) -> Result<(), BounceIoError> {
        self.arena.init_from_partition_map(map)?;
        self.p0_rodata_end = p0_rodata_end;
        self.p0_staging_range = None;
        self.devices.fill(None);
        self.in_flight.fill(None);
        self.comp_ring.fill(BounceIoComp {
            req_id: 0,
            status: 0,
            bytes_done: 0,
        });
        self.comp_head = 0;
        self.comp_count = 0;
        self.wipe_failures = 0;
        Ok(())
    }

    /// Constructs a new [`BounceIoService`] over `map.swiotlb`.
    pub fn new(map: &StaticPartitionMap, p0_rodata_end: u64) -> Result<Self, BounceIoError> {
        let mut svc = Self::empty();
        svc.init_from_partition_map(map, p0_rodata_end)?;
        Ok(svc)
    }

    /// Restricts `BounceIoDesc::buf_gpa` transfers to `[base_gpa, base_gpa + len)`
    /// inside Partition 0's GPA space.
    pub fn set_p0_staging_range(&mut self, base_gpa: u64, len: u64) -> Result<(), BounceIoError> {
        if len == 0 || base_gpa.checked_add(len).is_none() {
            return Err(BounceIoError::InvalidP0Buffer {
                gpa: base_gpa,
                len: len as usize,
            });
        }
        self.p0_staging_range = Some((base_gpa, len));
        Ok(())
    }

    /// Borrows the underlying [`BounceArena`].
    #[must_use]
    pub const fn arena(&self) -> &BounceArena {
        &self.arena
    }

    /// Mutably borrows the underlying [`BounceArena`].
    pub fn arena_mut(&mut self) -> &mut BounceArena {
        &mut self.arena
    }

    /// Registers an upstream `virtio-blk` or `virtio-net` device.
    ///
    /// Refuses any `virtio-blk` device lacking `VIRTIO_BLK_F_FLUSH` (design §7.1)
    /// or `VIRTIO_F_VERSION_1`.
    pub fn register_device(&mut self, entry: UpstreamDeviceEntry) -> Result<(), BounceIoError> {
        if (entry.negotiated_features & VIRTIO_F_VERSION_1) == 0 {
            return Err(BounceIoError::MissingVersion1Feature);
        }
        match entry.kind {
            UpstreamDeviceKind::Blk => {
                if (entry.negotiated_features & VIRTIO_BLK_F_FLUSH) == 0 {
                    return Err(BounceIoError::MissingFlushFeature);
                }
                if entry.capacity_sectors == 0 {
                    return Err(BounceIoError::InvalidDevice {
                        device_id: entry.device_id,
                    });
                }
            }
            UpstreamDeviceKind::Net => {
                if entry.capacity_sectors != 0 {
                    return Err(BounceIoError::InvalidDevice {
                        device_id: entry.device_id,
                    });
                }
            }
        }
        if self
            .devices
            .iter()
            .flatten()
            .any(|d| d.device_id == entry.device_id)
        {
            return Err(BounceIoError::InvalidDevice {
                device_id: entry.device_id,
            });
        }
        let slot =
            self.devices
                .iter_mut()
                .find(|s| s.is_none())
                .ok_or(BounceIoError::InvalidDevice {
                    device_id: entry.device_id,
                })?;
        *slot = Some(entry);
        Ok(())
    }

    /// Returns the number of active in-flight requests.
    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.iter().filter(|e| e.is_some()).count()
    }

    /// Returns the number of completed entries awaiting `BounceIoPoll`.
    #[must_use]
    pub const fn pending_completions(&self) -> usize {
        self.comp_count
    }

    /// Looks up an active in-flight entry by correlation ID.
    #[must_use]
    pub fn in_flight_entry(&self, req_id: u64) -> Option<&InFlightBounceEntry> {
        self.in_flight.iter().flatten().find(|e| e.req_id == req_id)
    }

    /// Submits a single descriptor referencing a pre-allocated [`BounceExtent`].
    ///
    /// Enforces `caller_partition_id == 0`, strict buffer confinement,
    /// `Allocated` bounce extent ownership inside `L0_SWIOTLB`, and single copy-in
    /// for `ToDevice` / `Bidirectional`.
    pub fn submit_explicit<P, B>(
        &mut self,
        map: &StaticPartitionMap,
        caller_partition_id: u16,
        sub: BounceSubmission,
        p0_mem: &P,
        bounce_mem: &mut B,
    ) -> Result<(), BounceIoError>
    where
        P: P0MemIo + ?Sized,
        B: BounceMem + ?Sized,
    {
        if caller_partition_id != 0 {
            return Err(BounceIoError::NotPartition0 {
                caller_partition_id,
            });
        }
        let dev = self.lookup_online_device(sub.device_id)?;
        if sub.len == 0 || sub.len > MAX_BOUNCE_TRANSFER_LEN {
            return Err(BounceIoError::InvalidDescriptor { index: 0 });
        }
        if self.in_flight_entry(sub.req_id).is_some() {
            return Err(BounceIoError::DuplicateReqId { req_id: sub.req_id });
        }
        let op = match (dev.kind, sub.direction) {
            (UpstreamDeviceKind::Blk, BounceDirection::ToDevice) => BounceIoOp::Write,
            (UpstreamDeviceKind::Blk, BounceDirection::FromDevice) => BounceIoOp::Read,
            (UpstreamDeviceKind::Blk, BounceDirection::Bidirectional) => BounceIoOp::Read,
            (UpstreamDeviceKind::Net, BounceDirection::ToDevice) => BounceIoOp::NetTx,
            (UpstreamDeviceKind::Net, BounceDirection::FromDevice) => BounceIoOp::NetRx,
            (UpstreamDeviceKind::Net, BounceDirection::Bidirectional) => BounceIoOp::NetRx,
        };
        if dev.kind == UpstreamDeviceKind::Blk {
            validate_blk_lba_and_len(dev.capacity_sectors, sub.lba, sub.len)?;
        } else if sub.lba != 0 {
            return Err(BounceIoError::InvalidDescriptor { index: 0 });
        }
        validate_p0_bounce_buffer(
            map,
            self.p0_rodata_end,
            self.p0_staging_range,
            sub.p0_buf_gpa,
            sub.len,
            1,
            sub.direction,
        )?;
        match self.arena.extent_state(sub.bounce_extent) {
            Some(BounceSlotState::Allocated) => {}
            Some(state) => return Err(BounceIoError::InvalidExtentState { state }),
            None => return Err(BounceIoError::InvalidExtentHandle),
        }
        if !self
            .arena
            .is_swiotlb_range(sub.bounce_extent.hpa, sub.len as u64)
            || sub.len > sub.bounce_extent.reserved_bytes()
        {
            return Err(BounceIoError::AddressOutsideSwiotlb {
                addr: sub.bounce_extent.hpa,
                len: sub.len as u64,
            });
        }
        let slot_idx = self
            .in_flight
            .iter()
            .position(|s| s.is_none())
            .ok_or(BounceIoError::InFlightFull)?;

        if sub.direction.copies_in() {
            copy_p0_to_bounce(
                p0_mem,
                bounce_mem,
                sub.p0_buf_gpa,
                &sub.bounce_extent,
                sub.len,
            )?;
        }
        self.arena.mark_in_flight(sub.bounce_extent)?;
        self.in_flight[slot_idx] = Some(InFlightBounceEntry {
            req_id: sub.req_id,
            device_id: sub.device_id,
            op,
            direction: sub.direction,
            p0_buf_gpa: sub.p0_buf_gpa,
            len: sub.len,
            lba: sub.lba,
            extent: Some(sub.bounce_extent),
        });
        Ok(())
    }

    /// Handles `P0Call::BounceIoSubmit { desc_gpa, count }` (design §3.2).
    ///
    /// Copies and validates **all** `count` descriptors before accepting any:
    /// if any descriptor is invalid, returns `Err` (zero accepted). Otherwise
    /// accepts the longest prefix `[0, n)` fitting in `in_flight` slots and
    /// `L0_SWIOTLB` extents.
    pub fn handle_bounce_io_submit<P, B>(
        &mut self,
        map: &StaticPartitionMap,
        caller_partition_id: u16,
        desc_gpa: u64,
        count: u16,
        p0_mem: &P,
        bounce_mem: &mut B,
    ) -> Result<usize, BounceIoError>
    where
        P: P0MemIo + ?Sized,
        B: BounceMem + ?Sized,
    {
        if caller_partition_id != 0 {
            return Err(BounceIoError::NotPartition0 {
                caller_partition_id,
            });
        }
        if count == 0 {
            return Ok(0);
        }
        let count_usize = usize::from(count);
        if count_usize > MAX_BOUNCE_SUBMIT_BATCH {
            return Err(BounceIoError::BatchTooLarge { count });
        }
        let byte_len = count_usize * BOUNCE_DESC_WIRE_LEN;
        validate_p0_bounce_buffer(
            map,
            self.p0_rodata_end,
            None,
            desc_gpa,
            byte_len,
            align_of::<BounceIoDesc>(),
            BounceDirection::ToDevice,
        )?;

        // Phase 1: Single-pass copy into private stack buffer before validation.
        let mut descs = [BounceIoDesc::default(); MAX_BOUNCE_SUBMIT_BATCH];
        let mut raw = [0u8; BOUNCE_DESC_WIRE_LEN];
        for (i, slot) in descs.iter_mut().enumerate().take(count_usize) {
            let gpa = desc_gpa + (i * BOUNCE_DESC_WIRE_LEN) as u64;
            p0_mem.read_p0_bytes(gpa, &mut raw)?;
            *slot = decode_bounce_desc_le(&raw);
        }

        // Phase 2: Validate ALL descriptors before accepting ANY (all-or-nothing validation).
        for (i, desc) in descs.iter().enumerate().take(count_usize) {
            desc.validate()
                .map_err(|_| BounceIoError::InvalidDescriptor { index: i })?;
            let op = desc
                .op_kind()
                .map_err(|_| BounceIoError::InvalidDescriptor { index: i })?;
            let dev = self.lookup_online_device(desc.device_id)?;
            match (dev.kind, op) {
                (UpstreamDeviceKind::Blk, BounceIoOp::Read | BounceIoOp::Write) => {
                    validate_blk_lba_and_len(dev.capacity_sectors, desc.lba, desc.len as usize)?;
                }
                (UpstreamDeviceKind::Blk, BounceIoOp::Flush) => {}
                (UpstreamDeviceKind::Net, BounceIoOp::NetTx | BounceIoOp::NetRx) => {
                    if (desc.len as usize) > MAX_BOUNCE_TRANSFER_LEN {
                        return Err(BounceIoError::InvalidDescriptor { index: i });
                    }
                }
                _ => {
                    return Err(BounceIoError::InvalidDevice {
                        device_id: desc.device_id,
                    })
                }
            }
            if op != BounceIoOp::Flush {
                let len = desc.len as usize;
                if len > MAX_BOUNCE_TRANSFER_LEN {
                    return Err(BounceIoError::InvalidDescriptor { index: i });
                }
                validate_p0_bounce_buffer(
                    map,
                    self.p0_rodata_end,
                    self.p0_staging_range,
                    desc.buf_gpa,
                    len,
                    1,
                    BounceDirection::for_op(op),
                )?;
            }
            if self.in_flight_entry(desc.req_id).is_some()
                || descs[..i].iter().any(|prev| prev.req_id == desc.req_id)
            {
                return Err(BounceIoError::DuplicateReqId {
                    req_id: desc.req_id,
                });
            }
        }

        // Phase 3: Accept the longest prefix `[0, accepted)` that fits.
        let mut accepted = 0usize;
        for desc in descs.iter().take(count_usize) {
            let Some(slot_idx) = self.in_flight.iter().position(|s| s.is_none()) else {
                break;
            };
            let op = desc.op_kind().expect("validated above");
            let direction = BounceDirection::for_op(op);
            let len = desc.len as usize;
            let extent = if op == BounceIoOp::Flush {
                None
            } else {
                let ext = match self.arena.alloc_extent(len, bounce_mem) {
                    Ok(ext) => ext,
                    Err(BounceIoError::OutOfBounceSpace) => break,
                    Err(err) => {
                        if accepted == 0 {
                            return Err(err);
                        }
                        break;
                    }
                };
                if direction.copies_in() {
                    if let Err(err) = copy_p0_to_bounce(p0_mem, bounce_mem, desc.buf_gpa, &ext, len)
                    {
                        self.free_or_count_wipe_err(ext, bounce_mem);
                        if accepted == 0 {
                            return Err(err);
                        }
                        break;
                    }
                }
                self.arena.mark_in_flight(ext)?;
                Some(ext)
            };
            self.in_flight[slot_idx] = Some(InFlightBounceEntry {
                req_id: desc.req_id,
                device_id: desc.device_id,
                op,
                direction,
                p0_buf_gpa: desc.buf_gpa,
                len,
                lba: desc.lba,
                extent,
            });
            accepted += 1;
        }
        Ok(accepted)
    }

    /// Completes an in-flight bounce request.
    ///
    /// Performs a single bounded copy-out for `FromDevice` / `Bidirectional`
    /// (rejecting any hostile `bytes_done > entry.len` as `HvStatus::Eio`),
    /// then transitions the bounce extent back to `Allocated`, zeroizes it, and
    /// releases it. Returns `Err(CompletionQueueFull)` before consuming the
    /// in-flight entry if the completion ring is full.
    pub fn complete_in_flight<P, B>(
        &mut self,
        req_id: u64,
        status: HvStatus,
        bytes_done: u32,
        p0_mem: &mut P,
        bounce_mem: &mut B,
    ) -> Result<BounceIoComp, BounceIoError>
    where
        P: P0MemIo + ?Sized,
        B: BounceMem + ?Sized,
    {
        if self.comp_count == MAX_BOUNCE_COMPLETIONS {
            return Err(BounceIoError::CompletionQueueFull);
        }
        let slot_idx = self
            .in_flight
            .iter()
            .position(|e| e.is_some_and(|x| x.req_id == req_id))
            .ok_or(BounceIoError::UnknownReqId { req_id })?;
        let entry = self.in_flight[slot_idx].take().expect("checked present");

        let (final_status, final_bytes) = if status == HvStatus::Ok {
            let done_usize = bytes_done as usize;
            if entry.op == BounceIoOp::Flush {
                if done_usize == 0 {
                    (HvStatus::Ok, 0)
                } else {
                    (HvStatus::Eio, 0)
                }
            } else if done_usize > entry.len {
                // Hostile device reported more bytes than the bounce buffer offered.
                (HvStatus::Eio, 0)
            } else if entry.direction.copies_out() {
                if let Some(ext) = entry.extent {
                    match copy_bounce_to_p0(bounce_mem, p0_mem, &ext, entry.p0_buf_gpa, done_usize)
                    {
                        Ok(()) => (HvStatus::Ok, bytes_done),
                        Err(_) => (HvStatus::Eio, 0),
                    }
                } else {
                    (HvStatus::Eio, 0)
                }
            } else {
                (HvStatus::Ok, bytes_done)
            }
        } else {
            (status, 0)
        };

        if let Some(ext) = entry.extent {
            let _ = self.arena.mark_completed(ext);
            self.free_or_count_wipe_err(ext, bounce_mem);
        }

        let comp = BounceIoComp {
            req_id,
            status: final_status as u32,
            bytes_done: final_bytes,
        };
        self.push_completion(comp)?;
        Ok(comp)
    }

    /// Handles `P0Call::BounceIoPoll { comp_gpa, cap }` for Partition 0.
    ///
    /// Enforces `comp_gpa >= p0_rodata_end`, writes 16-byte LE [`BounceIoComp`]
    /// records, and advances the ring head **strictly after**
    /// `p0_mem.write_p0_bytes` succeeds so write faults never drop completions.
    pub fn handle_bounce_io_poll<P: P0MemIo + ?Sized>(
        &mut self,
        map: &StaticPartitionMap,
        caller_partition_id: u16,
        comp_gpa: u64,
        cap: u16,
        p0_mem: &mut P,
    ) -> Result<usize, BounceIoError> {
        if caller_partition_id != 0 {
            return Err(BounceIoError::NotPartition0 {
                caller_partition_id,
            });
        }
        if cap == 0 {
            return Ok(0);
        }
        let byte_len = usize::from(cap).checked_mul(BOUNCE_COMP_WIRE_LEN).ok_or(
            BounceIoError::InvalidP0Buffer {
                gpa: comp_gpa,
                len: usize::MAX,
            },
        )?;
        validate_p0_bounce_buffer(
            map,
            self.p0_rodata_end,
            None,
            comp_gpa,
            byte_len,
            align_of::<BounceIoComp>(),
            BounceDirection::FromDevice,
        )?;

        let want = usize::from(cap).min(self.comp_count);
        let mut written = 0usize;
        while written < want {
            let idx = (self.comp_head + written) % MAX_BOUNCE_COMPLETIONS;
            let wire = encode_bounce_comp_le(self.comp_ring[idx]);
            let dst = comp_gpa + (written * BOUNCE_COMP_WIRE_LEN) as u64;
            if let Err(status) = p0_mem.write_p0_bytes(dst, &wire) {
                self.advance_completions(written);
                if written > 0 {
                    return Ok(written);
                }
                return Err(status.into());
            }
            written += 1;
        }
        self.advance_completions(written);
        Ok(written)
    }

    /// Aborts all in-flight requests on `device_id` (reset/timeout), moving
    /// their bounce extents to [`BounceSlotState::Quarantined`] so they can
    /// **never** be reused until [`Self::mark_device_quiesced`] confirms DMA stop.
    pub fn abort_device(&mut self, device_id: u16) -> usize {
        let mut aborted = 0usize;
        let mut pending = [None; MAX_IN_FLIGHT_BOUNCE];
        for (i, slot) in self.in_flight.iter_mut().enumerate() {
            if let Some(entry) = slot {
                if entry.device_id == device_id {
                    pending[i] = *slot;
                    *slot = None;
                }
            }
        }
        for entry in pending.into_iter().flatten() {
            if let Some(ext) = entry.extent {
                let _ = self.arena.quarantine_for_device(ext, device_id);
            }
            let comp = BounceIoComp {
                req_id: entry.req_id,
                status: HvStatus::Eio as u32,
                bytes_done: 0,
            };
            let _ = self.push_completion(comp);
            aborted += 1;
        }
        aborted
    }

    /// Releases quarantined bounce extents belonging to `device_id` after
    /// upstream DMA quiesce is confirmed, zeroizing every byte before returning
    /// frames to the free pool. Quarantined extents owned by other devices
    /// remain quarantined.
    pub fn mark_device_quiesced<B: BounceMem + ?Sized>(
        &mut self,
        device_id: u16,
        bounce_mem: &mut B,
    ) -> usize {
        let mut released = 0usize;
        let mut to_release = [None; MAX_BOUNCE_EXTENTS];
        let mut count = 0usize;
        for (i, entry) in self.arena.extents.iter().enumerate() {
            if entry.state == BounceSlotState::Quarantined && entry.owner_device == Some(device_id)
            {
                let hpa = self.arena.swiotlb.base + (entry.start_frame as u64) * SWIOTLB_FRAME_SIZE;
                to_release[count] = Some(BounceExtent {
                    index: i as u16,
                    generation: entry.generation,
                    start_frame: entry.start_frame,
                    frame_count: entry.frame_count,
                    hpa,
                    byte_len: entry.byte_len,
                });
                count += 1;
            }
        }
        for ext in to_release[..count].iter().flatten().copied() {
            if self.arena.release_quarantined(ext, bounce_mem).is_ok() {
                released += 1;
            } else {
                self.wipe_failures = self.wipe_failures.saturating_add(1);
            }
        }
        released
    }

    fn lookup_online_device(&self, device_id: u16) -> Result<UpstreamDeviceEntry, BounceIoError> {
        self.devices
            .iter()
            .flatten()
            .copied()
            .find(|d| d.device_id == device_id && d.online)
            .ok_or(BounceIoError::InvalidDevice { device_id })
    }

    fn free_or_count_wipe_err<B: BounceMem + ?Sized>(
        &mut self,
        extent: BounceExtent,
        bounce_mem: &mut B,
    ) {
        if self.arena.free_extent(extent, bounce_mem).is_err() {
            self.wipe_failures = self.wipe_failures.saturating_add(1);
        }
    }

    fn push_completion(&mut self, comp: BounceIoComp) -> Result<(), BounceIoError> {
        if self.comp_count == MAX_BOUNCE_COMPLETIONS {
            return Err(BounceIoError::CompletionQueueFull);
        }
        let tail = (self.comp_head + self.comp_count) % MAX_BOUNCE_COMPLETIONS;
        self.comp_ring[tail] = comp;
        self.comp_count += 1;
        Ok(())
    }

    fn advance_completions(&mut self, count: usize) {
        self.comp_head = (self.comp_head + count) % MAX_BOUNCE_COMPLETIONS;
        self.comp_count -= count;
    }
}

/// [`P0ExtensionHandler`] adapter wiring `P0Call::BounceIoSubmit` (`0x0102`)
/// and `P0Call::BounceIoPoll` (`0x0103`) into `p0_gate::dispatch_p0_call`.
pub struct BounceIoExtHandler<'a, P: P0MemIo + ?Sized, B: BounceMem + ?Sized> {
    service: &'a mut BounceIoService,
    map: &'a StaticPartitionMap,
    p0_mem: &'a mut P,
    bounce_mem: &'a mut B,
}

impl<'a, P: P0MemIo + ?Sized, B: BounceMem + ?Sized> BounceIoExtHandler<'a, P, B> {
    /// Creates an extension handler serving Partition 0 bounce I/O calls.
    pub fn new(
        service: &'a mut BounceIoService,
        map: &'a StaticPartitionMap,
        p0_mem: &'a mut P,
        bounce_mem: &'a mut B,
    ) -> Self {
        Self {
            service,
            map,
            p0_mem,
            bounce_mem,
        }
    }
}

impl<P: P0MemIo + ?Sized, B: BounceMem + ?Sized> P0ExtensionHandler
    for BounceIoExtHandler<'_, P, B>
{
    fn handle_extension(&mut self, _worker_id: u16, call: P0Call) -> Option<HypercallResult> {
        match call {
            P0Call::BounceIoSubmit { desc_gpa, count } => {
                match self.service.handle_bounce_io_submit(
                    self.map,
                    0, // caller_partition_id already verified == 0 by dispatch_p0_call
                    desc_gpa,
                    count,
                    self.p0_mem,
                    self.bounce_mem,
                ) {
                    Ok(n) => Some(HypercallResult::with_outputs(HvStatus::Ok, n as u64, 0, 0)),
                    Err(err) => Some(HypercallResult::status(err.into())),
                }
            }
            P0Call::BounceIoPoll { comp_gpa, cap } => {
                match self.service.handle_bounce_io_poll(
                    self.map,
                    0, // caller_partition_id already verified == 0 by dispatch_p0_call
                    comp_gpa,
                    cap,
                    self.p0_mem,
                ) {
                    Ok(n) => Some(HypercallResult::with_outputs(HvStatus::Ok, n as u64, 0, 0)),
                    Err(err) => Some(HypercallResult::status(err.into())),
                }
            }
            _ => None,
        }
    }
}

fn validate_blk_lba_and_len(
    capacity_sectors: u64,
    lba: u64,
    len: usize,
) -> Result<(), BounceIoError> {
    if len == 0
        || len > MAX_BOUNCE_TRANSFER_LEN
        || !(len as u64).is_multiple_of(VIRTIO_BLK_SECTOR_SIZE)
    {
        return Err(BounceIoError::InvalidDescriptor { index: 0 });
    }
    let sectors = (len as u64) / VIRTIO_BLK_SECTOR_SIZE;
    let end = lba
        .checked_add(sectors)
        .ok_or(BounceIoError::SectorOutOfRange { lba, sectors })?;
    if end > capacity_sectors {
        return Err(BounceIoError::SectorOutOfRange { lba, sectors });
    }
    Ok(())
}

fn copy_p0_to_bounce<P: P0MemIo + ?Sized, B: BounceMem + ?Sized>(
    p0_mem: &P,
    bounce_mem: &mut B,
    src_gpa: u64,
    extent: &BounceExtent,
    len: usize,
) -> Result<(), BounceIoError> {
    let mut chunk = [0u8; COPY_CHUNK_LEN];
    let dst_base = extent.swiotlb_offset();
    let mut copied = 0usize;
    while copied < len {
        let take = (len - copied).min(COPY_CHUNK_LEN);
        let src = src_gpa + copied as u64;
        p0_mem.read_p0_bytes(src, &mut chunk[..take])?;
        bounce_mem.write_swiotlb(dst_base + copied, &chunk[..take])?;
        copied += take;
    }
    chunk.fill(0);
    Ok(())
}

fn copy_bounce_to_p0<B: BounceMem + ?Sized, P: P0MemIo + ?Sized>(
    bounce_mem: &B,
    p0_mem: &mut P,
    extent: &BounceExtent,
    dst_gpa: u64,
    len: usize,
) -> Result<(), BounceIoError> {
    let mut chunk = [0u8; COPY_CHUNK_LEN];
    let src_base = extent.swiotlb_offset();
    let mut copied = 0usize;
    while copied < len {
        let take = (len - copied).min(COPY_CHUNK_LEN);
        // Single bounded read from L0-writable bounce memory into private stack chunk.
        bounce_mem.read_swiotlb(src_base + copied, &mut chunk[..take])?;
        p0_mem.write_p0_bytes(dst_gpa + copied as u64, &chunk[..take])?;
        copied += take;
    }
    chunk.fill(0);
    Ok(())
}

// ============================================================================
// Upstream Virtio Discovery & Transport (Virtio 1.2 §2.7, §4.1, §4.2)
// ============================================================================

/// Negotiates required upstream `virtio-blk` features.
///
/// Refuses any device missing `VIRTIO_F_VERSION_1` or `VIRTIO_BLK_F_FLUSH`
/// (§7.1) and never negotiates `VIRTIO_BLK_F_CONFIG_WCE`.
pub const fn negotiate_upstream_blk_features(offered: u64) -> Result<u64, BounceIoError> {
    if (offered & VIRTIO_F_VERSION_1) == 0 {
        return Err(BounceIoError::MissingVersion1Feature);
    }
    if (offered & VIRTIO_BLK_F_FLUSH) == 0 {
        return Err(BounceIoError::MissingFlushFeature);
    }
    Ok(VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH)
}

/// Negotiates upstream `virtio-net` features (requiring `VIRTIO_F_VERSION_1`
/// and optionally retaining `VIRTIO_NET_F_CSUM` and `VIRTIO_NET_F_HOST_TSO4`).
pub const fn negotiate_upstream_net_features(offered: u64) -> Result<u64, BounceIoError> {
    if (offered & VIRTIO_F_VERSION_1) == 0 {
        return Err(BounceIoError::MissingVersion1Feature);
    }
    Ok((offered & (VIRTIO_NET_F_CSUM | VIRTIO_NET_F_HOST_TSO4)) | VIRTIO_F_VERSION_1)
}

/// Encodes a 16-byte little-endian `virtio_blk_req` header.
#[must_use]
pub const fn encode_blk_req_header_le(req_type: u32, sector: u64) -> [u8; VIRTIO_BLK_REQ_HDR_LEN] {
    let t = req_type.to_le_bytes();
    let s = sector.to_le_bytes();
    [
        t[0], t[1], t[2], t[3], 0, 0, 0, 0, s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]
}

/// Abstract PCI configuration-space reader for host-testable discovery.
pub trait PciConfigSpace {
    /// Reads an 8-bit configuration register at `offset` for `(bus, dev, func)`.
    fn read_u8(&self, bdf: PciBdf, offset: u16) -> Option<u8>;
    /// Reads a 16-bit little-endian configuration register.
    fn read_u16(&self, bdf: PciBdf, offset: u16) -> Option<u16>;
    /// Reads a 32-bit little-endian configuration register.
    fn read_u32(&self, bdf: PciBdf, offset: u16) -> Option<u32>;
}

/// Abstract MMIO register bus for host-testable `virtio-mmio` probing and doorbells.
pub trait MmioBus {
    /// Reads a 32-bit register at physical address `addr`.
    fn read_u32(&self, addr: u64) -> Option<u32>;
    /// Writes a 32-bit register at physical address `addr`.
    fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), HvStatus>;
}

/// PCI Bus/Device/Function address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciBdf {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

/// Decoded MMIO BAR window for a PCI function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciBarWindow {
    /// Base physical address (must be nonzero and 4 KiB-aligned or naturally aligned).
    pub base: u64,
    /// Window length in bytes.
    pub len: u64,
    /// `true` iff this BAR is an I/O port BAR (rejected for modern MMIO caps).
    pub is_io: bool,
}

/// Parsed modern Virtio-PCI capability region pointing inside a validated BAR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioPciCapRegion {
    /// BAR index (`0..6`).
    pub bar: u8,
    /// Byte offset inside the BAR.
    pub offset: u32,
    /// Byte length inside the BAR.
    pub length: u32,
    /// Resolved physical address (`bar.base + offset`).
    pub phys_addr: u64,
}

/// Transport-specific discovery descriptor for an upstream Virtio device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveredVirtioTransport {
    /// Modern Virtio-PCI (Virtio 1.2 §4.1.4).
    PciModern {
        bdf: PciBdf,
        common_cfg: VirtioPciCapRegion,
        notify_cfg: VirtioPciCapRegion,
        notify_off_multiplier: u32,
        isr_cfg: VirtioPciCapRegion,
        device_cfg: VirtioPciCapRegion,
    },
    /// Modern Virtio-MMIO v2 (Virtio 1.2 §4.2.2).
    MmioV2 {
        base_addr: u64,
        window_len: u64,
        vendor_id: u32,
    },
}

/// Discovered upstream `virtio-blk` or `virtio-net` device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveredVirtioDevice {
    /// Device kind (`Blk` or `Net`).
    pub kind: UpstreamDeviceKind,
    /// Validated transport coordinates.
    pub transport: DiscoveredVirtioTransport,
}

fn check_bar_window_disjoint(
    base: u64,
    len: u64,
    forbidden: &[HpaRange],
) -> Result<(), BounceIoError> {
    let range = HpaRange::new(base, len);
    if len == 0 || range.end().is_none() {
        return Err(BounceIoError::BarOverlapsPrivateMemory { base, len });
    }
    for priv_r in forbidden {
        if range.overlaps(priv_r) {
            return Err(BounceIoError::BarOverlapsPrivateMemory { base, len });
        }
    }
    Ok(())
}

/// Probes one PCI function for a modern `virtio-blk` or `virtio-net` device,
/// validating capability alignment, cycles, BAR bounds, and disjointness from
/// `forbidden_ranges` (hypervisor, `L0_SWIOTLB`, `pt_pool`, and partition RAM).
pub fn discover_virtio_pci_device<C: PciConfigSpace + ?Sized>(
    cfg: &C,
    bdf: PciBdf,
    bars: &[Option<PciBarWindow>; 6],
    forbidden_ranges: &[HpaRange],
) -> Result<Option<DiscoveredVirtioDevice>, BounceIoError> {
    let Some(vendor_id) = cfg.read_u16(bdf, 0x00) else {
        return Ok(None);
    };
    if vendor_id != VIRTIO_PCI_VENDOR_ID {
        return Ok(None);
    }
    let Some(device_id) = cfg.read_u16(bdf, 0x02) else {
        return Ok(None);
    };
    let kind = match device_id {
        VIRTIO_PCI_DEV_NET_MODERN => UpstreamDeviceKind::Net,
        VIRTIO_PCI_DEV_BLK_MODERN => UpstreamDeviceKind::Blk,
        _ => return Ok(None),
    };
    let status = cfg.read_u16(bdf, 0x06).unwrap_or(0);
    if (status & PCI_STATUS_CAP_LIST) == 0 {
        return Err(BounceIoError::MissingRequiredCapabilities);
    }
    let mut cap_ptr = cfg
        .read_u8(bdf, 0x34)
        .ok_or(BounceIoError::MalformedPciCapability)?;
    let mut visited = [0u64; 4]; // 256 possible byte offsets
    let mut walked = 0usize;

    let mut common_cfg: Option<VirtioPciCapRegion> = None;
    let mut notify_cfg: Option<(VirtioPciCapRegion, u32)> = None;
    let mut isr_cfg: Option<VirtioPciCapRegion> = None;
    let mut device_cfg: Option<VirtioPciCapRegion> = None;

    while cap_ptr != 0 {
        if walked >= MAX_PCI_CAPS_WALKED {
            return Err(BounceIoError::MalformedPciCapability);
        }
        walked += 1;

        if cap_ptr < PCI_CAP_MIN_OFFSET || !cap_ptr.is_multiple_of(4) {
            return Err(BounceIoError::MalformedPciCapability);
        }
        // Standard virtio_pci_cap header is 16 bytes; must fit inside 256-byte config space.
        if (cap_ptr as usize) + 16 > 256 {
            return Err(BounceIoError::MalformedPciCapability);
        }
        let word = (cap_ptr as usize) / 64;
        let bit = (cap_ptr as usize) % 64;
        if (visited[word] & (1u64 << bit)) != 0 {
            return Err(BounceIoError::MalformedPciCapability);
        }
        visited[word] |= 1u64 << bit;

        let off = u16::from(cap_ptr);
        let cap_id = cfg
            .read_u8(bdf, off)
            .ok_or(BounceIoError::MalformedPciCapability)?;
        let next_ptr = cfg
            .read_u8(bdf, off + 1)
            .ok_or(BounceIoError::MalformedPciCapability)?;

        if cap_id == PCI_CAP_ID_VENDOR_SPECIFIC {
            let cap_len = cfg
                .read_u8(bdf, off + 2)
                .ok_or(BounceIoError::MalformedPciCapability)?;
            let cfg_type = cfg
                .read_u8(bdf, off + 3)
                .ok_or(BounceIoError::MalformedPciCapability)?;
            let bar = cfg
                .read_u8(bdf, off + 4)
                .ok_or(BounceIoError::MalformedPciCapability)?;
            if cap_len < 16 || (off as usize) + (cap_len as usize) > 256 {
                return Err(BounceIoError::MalformedPciCapability);
            }
            if matches!(
                cfg_type,
                VIRTIO_PCI_CAP_COMMON_CFG
                    | VIRTIO_PCI_CAP_NOTIFY_CFG
                    | VIRTIO_PCI_CAP_ISR_CFG
                    | VIRTIO_PCI_CAP_DEVICE_CFG
            ) {
                let cap_offset = cfg
                    .read_u32(bdf, off + 8)
                    .ok_or(BounceIoError::MalformedPciCapability)?;
                let cap_length = cfg
                    .read_u32(bdf, off + 12)
                    .ok_or(BounceIoError::MalformedPciCapability)?;
                let region = resolve_and_validate_pci_bar_region(
                    bars,
                    bar,
                    cap_offset,
                    cap_length,
                    forbidden_ranges,
                )?;
                match cfg_type {
                    VIRTIO_PCI_CAP_COMMON_CFG => {
                        if !cap_offset.is_multiple_of(4)
                            || cap_length < VIRTIO_PCI_COMMON_CFG_MIN_LEN
                        {
                            return Err(BounceIoError::MalformedPciCapability);
                        }
                        common_cfg = Some(region);
                    }
                    VIRTIO_PCI_CAP_NOTIFY_CFG => {
                        if cap_len < 20 || (off as usize) + 20 > 256 {
                            return Err(BounceIoError::MalformedPciCapability);
                        }
                        let multiplier = cfg
                            .read_u32(bdf, off + 16)
                            .ok_or(BounceIoError::MalformedPciCapability)?;
                        notify_cfg = Some((region, multiplier));
                    }
                    VIRTIO_PCI_CAP_ISR_CFG => {
                        isr_cfg = Some(region);
                    }
                    VIRTIO_PCI_CAP_DEVICE_CFG => {
                        device_cfg = Some(region);
                    }
                    _ => {}
                }
            }
        }

        cap_ptr = next_ptr;
    }

    let (
        Some(common_cfg),
        Some((notify_cfg, notify_off_multiplier)),
        Some(isr_cfg),
        Some(device_cfg),
    ) = (common_cfg, notify_cfg, isr_cfg, device_cfg)
    else {
        return Err(BounceIoError::MissingRequiredCapabilities);
    };

    Ok(Some(DiscoveredVirtioDevice {
        kind,
        transport: DiscoveredVirtioTransport::PciModern {
            bdf,
            common_cfg,
            notify_cfg,
            notify_off_multiplier,
            isr_cfg,
            device_cfg,
        },
    }))
}

fn resolve_and_validate_pci_bar_region(
    bars: &[Option<PciBarWindow>; 6],
    bar: u8,
    offset: u32,
    length: u32,
    forbidden_ranges: &[HpaRange],
) -> Result<VirtioPciCapRegion, BounceIoError> {
    if bar >= 6 || length == 0 {
        return Err(BounceIoError::InvalidPciBar { bar });
    }
    let Some(win) = bars[usize::from(bar)] else {
        return Err(BounceIoError::InvalidPciBar { bar });
    };
    if win.is_io || win.base == 0 || win.len == 0 {
        return Err(BounceIoError::InvalidPciBar { bar });
    }
    let end_off = u64::from(offset)
        .checked_add(u64::from(length))
        .ok_or(BounceIoError::InvalidPciBar { bar })?;
    if end_off > win.len {
        return Err(BounceIoError::InvalidPciBar { bar });
    }
    let phys_addr = win
        .base
        .checked_add(u64::from(offset))
        .ok_or(BounceIoError::InvalidPciBar { bar })?;
    check_bar_window_disjoint(phys_addr, u64::from(length), forbidden_ranges)?;
    Ok(VirtioPciCapRegion {
        bar,
        offset,
        length,
        phys_addr,
    })
}

/// Probes a `virtio-mmio` v2 register window for a `virtio-blk` or `virtio-net`
/// device, checking alignment, window size, magic, version, and disjointness.
pub fn probe_virtio_mmio_device<B: MmioBus + ?Sized>(
    bus: &B,
    base_addr: u64,
    window_len: u64,
    forbidden_ranges: &[HpaRange],
) -> Result<DiscoveredVirtioDevice, BounceIoError> {
    if base_addr == 0 || !base_addr.is_multiple_of(4) || window_len < VIRTIO_MMIO_MIN_WINDOW {
        return Err(BounceIoError::InvalidMmioDevice);
    }
    check_bar_window_disjoint(base_addr, window_len, forbidden_ranges)?;
    let magic = bus
        .read_u32(base_addr + VIRTIO_MMIO_REG_MAGIC)
        .ok_or(BounceIoError::InvalidMmioDevice)?;
    if magic != VIRTIO_MMIO_MAGIC {
        return Err(BounceIoError::InvalidMmioDevice);
    }
    let version = bus
        .read_u32(base_addr + VIRTIO_MMIO_REG_VERSION)
        .ok_or(BounceIoError::InvalidMmioDevice)?;
    if version != VIRTIO_MMIO_VERSION_MODERN {
        return Err(BounceIoError::InvalidMmioDevice);
    }
    let device_id = bus
        .read_u32(base_addr + VIRTIO_MMIO_REG_DEVICE_ID)
        .ok_or(BounceIoError::InvalidMmioDevice)?;
    let kind = match device_id {
        x if x == u32::from(VIRTIO_DEVICE_ID_NET) => UpstreamDeviceKind::Net,
        x if x == u32::from(VIRTIO_DEVICE_ID_BLK) => UpstreamDeviceKind::Blk,
        _ => return Err(BounceIoError::InvalidMmioDevice),
    };
    let vendor_id = bus
        .read_u32(base_addr + VIRTIO_MMIO_REG_VENDOR_ID)
        .ok_or(BounceIoError::InvalidMmioDevice)?;
    Ok(DiscoveredVirtioDevice {
        kind,
        transport: DiscoveredVirtioTransport::MmioV2 {
            base_addr,
            window_len,
            vendor_id,
        },
    })
}

/// Computed offsets and total size for a split-virtqueue inside `L0_SWIOTLB`.
///
/// `used` ring is placed on a separate 4 KiB page boundary so driver-writable
/// (`desc` + `avail`) and device-writable (`used`) pages remain cleanly split.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitVirtqueueLayout {
    pub queue_size: u16,
    pub desc_offset: usize,
    pub avail_offset: usize,
    pub used_offset: usize,
    pub total_bytes: usize,
}

impl SplitVirtqueueLayout {
    /// Computes a validated [`SplitVirtqueueLayout`] for `queue_size`.
    pub const fn compute(queue_size: u16) -> Result<Self, BounceIoError> {
        if queue_size == 0 || !queue_size.is_power_of_two() || queue_size > MAX_VIRTQ_SIZE {
            return Err(BounceIoError::InvalidQueueSize { queue_size });
        }
        let q = queue_size as usize;
        let desc_bytes = q * VIRTQ_DESC_LEN;
        let avail_bytes = 6 + 2 * q;
        let used_bytes = 6 + VIRTQ_USED_ELEM_LEN * q;
        let avail_offset = desc_bytes;
        let page = SWIOTLB_FRAME_SIZE as usize;
        let used_offset = (avail_offset + avail_bytes + (page - 1)) & !(page - 1);
        let total_bytes = (used_offset + used_bytes + (page - 1)) & !(page - 1);
        Ok(Self {
            queue_size,
            desc_offset: 0,
            avail_offset,
            used_offset,
            total_bytes,
        })
    }
}

/// One segment in a split-virtqueue descriptor chain (`hpa` must lie in `L0_SWIOTLB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtqSegment {
    /// Physical address inside `L0_SWIOTLB`.
    pub hpa: u64,
    /// Segment length in bytes.
    pub len: u32,
    /// `true` if device-writable (`VRING_DESC_F_WRITE`).
    pub device_writable: bool,
}

/// Completed descriptor chain popped from a split-virtqueue `used` ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsedCompletion {
    /// Descriptor chain head index.
    pub head_desc: u16,
    /// Bytes written by the device (bounded by the chain's writable segments).
    pub bytes_written: u32,
}

#[derive(Clone, Copy, Debug)]
struct InFlightChain {
    active: bool,
    desc_count: u16,
    max_writable: u32,
}

impl InFlightChain {
    const EMPTY: Self = Self {
        active: false,
        desc_count: 0,
        max_writable: 0,
    };
}

/// Split-virtqueue whose descriptor, avail, and used rings live strictly inside
/// `L0_SWIOTLB` (Virtio 1.2 §2.7).
pub struct SplitVirtqueue {
    layout: SplitVirtqueueLayout,
    ring_extent: BounceExtent,
    avail_idx: u16,
    last_used_idx: u16,
    free_head: u16,
    free_count: u16,
    in_flight_count: u16,
    next_desc: [u16; MAX_VIRTQ_SIZE as usize],
    chains: [InFlightChain; MAX_VIRTQ_SIZE as usize],
}

impl SplitVirtqueue {
    /// Allocates and initializes a split-virtqueue strictly inside `arena`.
    pub fn init_in_swiotlb<B: BounceMem + ?Sized>(
        arena: &mut BounceArena,
        queue_size: u16,
        mem: &mut B,
    ) -> Result<Self, BounceIoError> {
        let layout = SplitVirtqueueLayout::compute(queue_size)?;
        let ring_extent = arena.alloc_extent(layout.total_bytes, mem)?;
        arena.mark_in_flight(ring_extent)?;
        let mut next_desc = [0u16; MAX_VIRTQ_SIZE as usize];
        for (i, slot) in next_desc
            .iter_mut()
            .enumerate()
            .take(usize::from(queue_size))
        {
            *slot = if i + 1 < usize::from(queue_size) {
                (i + 1) as u16
            } else {
                u16::MAX
            };
        }
        Ok(Self {
            layout,
            ring_extent,
            avail_idx: 0,
            last_used_idx: 0,
            free_head: 0,
            free_count: queue_size,
            in_flight_count: 0,
            next_desc,
            chains: [InFlightChain::EMPTY; MAX_VIRTQ_SIZE as usize],
        })
    }

    /// Physical address of the descriptor table (inside `L0_SWIOTLB`).
    #[must_use]
    pub const fn desc_hpa(&self) -> u64 {
        self.ring_extent.hpa + self.layout.desc_offset as u64
    }

    /// Physical address of the driver-writable `avail` ring (inside `L0_SWIOTLB`).
    #[must_use]
    pub const fn avail_hpa(&self) -> u64 {
        self.ring_extent.hpa + self.layout.avail_offset as u64
    }

    /// Physical address of the device-writable `used` ring (inside `L0_SWIOTLB`).
    #[must_use]
    pub const fn used_hpa(&self) -> u64 {
        self.ring_extent.hpa + self.layout.used_offset as u64
    }

    /// Backing [`BounceExtent`] inside `L0_SWIOTLB`.
    #[must_use]
    pub const fn ring_extent(&self) -> BounceExtent {
        self.ring_extent
    }

    /// Number of free descriptors remaining.
    #[must_use]
    pub const fn free_count(&self) -> u16 {
        self.free_count
    }

    /// Number of in-flight descriptor chains awaiting completion.
    #[must_use]
    pub const fn in_flight_count(&self) -> u16 {
        self.in_flight_count
    }

    /// Returns the shadow `avail.idx` value.
    #[must_use]
    pub const fn avail_idx(&self) -> u16 {
        self.avail_idx
    }

    /// Returns the shadow `last_used_idx` value.
    #[must_use]
    pub const fn last_used_idx(&self) -> u16 {
        self.last_used_idx
    }

    /// Pushes a descriptor chain after verifying **every** segment targets
    /// strictly inside `arena`'s `L0_SWIOTLB` range.
    pub fn push_chain<B: BounceMem + ?Sized>(
        &mut self,
        arena: &BounceArena,
        segs: &[VirtqSegment],
        mem: &mut B,
    ) -> Result<u16, BounceIoError> {
        if segs.is_empty() || segs.len() > usize::from(self.free_count) {
            return Err(BounceIoError::QueueFull);
        }
        let mut max_writable = 0u32;
        for seg in segs {
            if seg.len == 0 || !arena.is_swiotlb_range(seg.hpa, u64::from(seg.len)) {
                return Err(BounceIoError::AddressOutsideSwiotlb {
                    addr: seg.hpa,
                    len: u64::from(seg.len),
                });
            }
            if seg.device_writable {
                max_writable = max_writable.checked_add(seg.len).ok_or(
                    BounceIoError::AddressOutsideSwiotlb {
                        addr: seg.hpa,
                        len: u64::from(seg.len),
                    },
                )?;
            }
        }

        let base = self.ring_extent.swiotlb_offset();
        let mut ids = [0u16; MAX_VIRTQ_SIZE as usize];
        for (i, id_slot) in ids.iter_mut().enumerate().take(segs.len()) {
            let id = self.free_head;
            self.free_head = self.next_desc[usize::from(id)];
            self.free_count -= 1;
            *id_slot = id;
            let _ = i;
        }
        let head = ids[0];
        for (i, seg) in segs.iter().enumerate() {
            let mut flags = 0u16;
            let next = if i + 1 < segs.len() {
                flags |= VRING_DESC_F_NEXT;
                ids[i + 1]
            } else {
                0
            };
            if seg.device_writable {
                flags |= VRING_DESC_F_WRITE;
            }
            let mut desc = [0u8; VIRTQ_DESC_LEN];
            desc[0..8].copy_from_slice(&seg.hpa.to_le_bytes());
            desc[8..12].copy_from_slice(&seg.len.to_le_bytes());
            desc[12..14].copy_from_slice(&flags.to_le_bytes());
            desc[14..16].copy_from_slice(&next.to_le_bytes());
            let off = base + self.layout.desc_offset + usize::from(ids[i]) * VIRTQ_DESC_LEN;
            mem.write_swiotlb(off, &desc)?;
            if i + 1 < segs.len() {
                self.next_desc[usize::from(ids[i])] = ids[i + 1];
            }
        }

        let qmask = self.layout.queue_size - 1;
        let avail_slot = usize::from(self.avail_idx & qmask);
        let avail_ring_off = base + self.layout.avail_offset + 4 + avail_slot * 2;
        mem.write_swiotlb(avail_ring_off, &head.to_le_bytes())?;

        // Ensure descriptor and avail.ring writes are visible before publishing avail.idx.
        fence(Ordering::Release);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        let avail_idx_off = base + self.layout.avail_offset + 2;
        mem.write_swiotlb(avail_idx_off, &self.avail_idx.to_le_bytes())?;

        self.chains[usize::from(head)] = InFlightChain {
            active: true,
            desc_count: segs.len() as u16,
            max_writable,
        };
        self.in_flight_count += 1;
        Ok(head)
    }

    /// Pops one completed chain from `used.ring`, strictly validating `used.idx`,
    /// descriptor ID uniqueness/bounds, and `len <= max_writable` from single reads.
    pub fn pop_used<B: BounceMem + ?Sized>(
        &mut self,
        mem: &B,
    ) -> Result<Option<UsedCompletion>, BounceIoError> {
        let base = self.ring_extent.swiotlb_offset();
        let mut idx_bytes = [0u8; 2];
        mem.read_swiotlb(base + self.layout.used_offset + 2, &mut idx_bytes)?;
        let used_idx = u16::from_le_bytes(idx_bytes);
        let delta = used_idx.wrapping_sub(self.last_used_idx);
        if delta == 0 {
            return Ok(None);
        }
        // Pair with the device's release of used.idx before reading used.ring[slot].
        fence(Ordering::Acquire);
        if delta > self.in_flight_count {
            return Err(BounceIoError::InvalidUsedIdx {
                used_idx,
                expected_max: self.last_used_idx.wrapping_add(self.in_flight_count),
            });
        }

        let qmask = self.layout.queue_size - 1;
        let used_slot = usize::from(self.last_used_idx & qmask);
        let elem_off = base + self.layout.used_offset + 4 + used_slot * VIRTQ_USED_ELEM_LEN;
        let mut elem = [0u8; VIRTQ_USED_ELEM_LEN];
        mem.read_swiotlb(elem_off, &mut elem)?;
        let id = u32::from_le_bytes([elem[0], elem[1], elem[2], elem[3]]);
        let len = u32::from_le_bytes([elem[4], elem[5], elem[6], elem[7]]);

        if id >= u32::from(self.layout.queue_size) {
            return Err(BounceIoError::InvalidUsedDescId { id });
        }
        let head = id as usize;
        let chain = self.chains[head];
        if !chain.active {
            return Err(BounceIoError::InvalidUsedDescId { id });
        }
        if len > chain.max_writable {
            return Err(BounceIoError::UsedLenExceedsBuffer {
                written: len,
                max_writable: chain.max_writable,
            });
        }

        // Reclaim chain descriptors back to the free list.
        let mut cur = head as u16;
        for i in 0..chain.desc_count {
            let nxt = self.next_desc[usize::from(cur)];
            self.next_desc[usize::from(cur)] = self.free_head;
            self.free_head = cur;
            self.free_count += 1;
            if i + 1 < chain.desc_count {
                cur = nxt;
            }
        }
        self.chains[head] = InFlightChain::EMPTY;
        self.in_flight_count -= 1;
        self.last_used_idx = self.last_used_idx.wrapping_add(1);

        Ok(Some(UsedCompletion {
            head_desc: head as u16,
            bytes_written: len,
        }))
    }

    /// Quarantines the queue's ring backing extent (call on reset before quiesce).
    pub fn quarantine_ring(&mut self, arena: &mut BounceArena) -> Result<(), BounceIoError> {
        arena.quarantine(self.ring_extent)
    }

    /// Releases and zeroizes the queue's ring backing extent **after** device
    /// DMA quiesce has been confirmed.
    pub fn release_ring<B: BounceMem + ?Sized>(
        self,
        arena: &mut BounceArena,
        mem: &mut B,
    ) -> Result<(), BounceIoError> {
        let _ = arena.mark_completed(self.ring_extent);
        match arena.extent_state(self.ring_extent) {
            Some(BounceSlotState::Quarantined) => arena.release_quarantined(self.ring_extent, mem),
            _ => arena.free_extent(self.ring_extent, mem),
        }
    }
}

/// Bare-metal volatile `L0_SWIOTLB` and MMIO backends.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod arch {
    use core::ptr::{read_volatile, write_volatile};

    use hv_abi::HvStatus;

    use super::{BounceMem, MmioBus};

    /// Volatile byte-by-byte [`BounceMem`] over an identity-mapped `L0_SWIOTLB` region.
    pub struct VolatileBounceMem {
        base_va: *mut u8,
        len: usize,
    }

    impl VolatileBounceMem {
        /// Wraps an identity-mapped `L0_SWIOTLB` slice.
        ///
        /// # Safety
        ///
        /// `base_va` must be valid for volatile reads and writes across
        /// `[base_va, base_va + len)` for the lifetime of `self`, and must map
        /// exclusively to the validated `L0_SWIOTLB` physical range.
        pub const unsafe fn new(base_va: *mut u8, len: usize) -> Self {
            Self { base_va, len }
        }
    }

    impl BounceMem for VolatileBounceMem {
        fn read_swiotlb(&self, swiotlb_offset: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
            let end = swiotlb_offset
                .checked_add(dst.len())
                .ok_or(HvStatus::Einval)?;
            if end > self.len {
                return Err(HvStatus::Einval);
            }
            for (i, byte) in dst.iter_mut().enumerate() {
                // Safety: bounds checked above against `[base_va, base_va + len)`.
                *byte = unsafe { read_volatile(self.base_va.add(swiotlb_offset + i)) };
            }
            Ok(())
        }

        fn write_swiotlb(&mut self, swiotlb_offset: usize, src: &[u8]) -> Result<(), HvStatus> {
            let end = swiotlb_offset
                .checked_add(src.len())
                .ok_or(HvStatus::Einval)?;
            if end > self.len {
                return Err(HvStatus::Einval);
            }
            for (i, &byte) in src.iter().enumerate() {
                // Safety: bounds checked above against `[base_va, base_va + len)`.
                unsafe { write_volatile(self.base_va.add(swiotlb_offset + i), byte) };
            }
            Ok(())
        }

        fn zero_swiotlb(&mut self, swiotlb_offset: usize, len: usize) -> Result<(), HvStatus> {
            let end = swiotlb_offset.checked_add(len).ok_or(HvStatus::Einval)?;
            if end > self.len {
                return Err(HvStatus::Einval);
            }
            for i in 0..len {
                // Safety: bounds checked above against `[base_va, base_va + len)`.
                unsafe { write_volatile(self.base_va.add(swiotlb_offset + i), 0) };
            }
            Ok(())
        }
    }

    /// Volatile 32-bit [`MmioBus`] over a pre-validated, identity-mapped MMIO window.
    pub struct VolatileMmioBus {
        base_addr: u64,
        window_len: u64,
    }

    impl VolatileMmioBus {
        /// Creates a bounds-checked volatile MMIO accessor.
        ///
        /// # Safety
        ///
        /// `[base_addr, base_addr + window_len)` must be mapped as uncacheable
        /// device MMIO and disjoint from RAM.
        pub const unsafe fn new(base_addr: u64, window_len: u64) -> Self {
            Self {
                base_addr,
                window_len,
            }
        }
    }

    impl MmioBus for VolatileMmioBus {
        fn read_u32(&self, addr: u64) -> Option<u32> {
            if !addr.is_multiple_of(4) {
                return None;
            }
            let off = addr.checked_sub(self.base_addr)?;
            if off.checked_add(4)? > self.window_len {
                return None;
            }
            // Safety: aligned and bounds-checked inside the caller-validated MMIO window.
            Some(unsafe { read_volatile(addr as *const u32) })
        }

        fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), HvStatus> {
            if !addr.is_multiple_of(4) {
                return Err(HvStatus::Einval);
            }
            let off = addr.checked_sub(self.base_addr).ok_or(HvStatus::Einval)?;
            if off.checked_add(4).ok_or(HvStatus::Einval)? > self.window_len {
                return Err(HvStatus::Einval);
            }
            // Safety: aligned and bounds-checked inside the caller-validated MMIO window.
            unsafe { write_volatile(addr as *mut u32, val) };
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition_map::{
        PartitionKind, PartitionSlice, PtFramePool, AGENT_FIXED_KERNEL_MEM, MAX_P0_WORKERS,
        MAX_PARTITIONS,
    };

    const HV_BASE: u64 = 0x0020_0000;
    const HV_LEN: u64 = 2 * 1024 * 1024;
    const SWIOTLB_BASE: u64 = 0x0040_0000;
    const SWIOTLB_LEN: u64 = 2 * 1024 * 1024; // 512 frames
    const PT_POOL_BASE: u64 = 0x0060_0000;
    const PT_POOL_LEN: u64 = 2 * 1024 * 1024;
    const P0_BASE: u64 = 0x0080_0000;
    const P0_LEN: u64 = 4 * 1024 * 1024;
    const P0_RODATA_END: u64 = 0x10_0000;
    const AGENT_BASE: u64 = 0x00C0_0000;
    const AGENT_LEN: u64 = 64 * 1024 * 1024;

    fn test_map() -> StaticPartitionMap {
        let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;
        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(P0_BASE, P0_LEN),
            dma_offset: 0,
            kernel_typed_len: 0,
            core_id: 0,
            p0_worker_id: 0,
            pt_quota_frames: 128,
        });
        partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(AGENT_BASE, AGENT_LEN),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 1,
            p0_worker_id: 0,
            pt_quota_frames: 128,
        });
        StaticPartitionMap {
            hv_reserved: HpaRange::new(HV_BASE, HV_LEN),
            swiotlb: HpaRange::new(SWIOTLB_BASE, SWIOTLB_LEN),
            pt_pool: PtFramePool::new(HpaRange::new(PT_POOL_BASE, PT_POOL_LEN)),
            p0_worker_cores,
            p0_worker_count: 1,
            total_cores: 2,
            partitions,
            partition_count: 2,
        }
    }

    struct MemBuf {
        data: [u8; 64 * 1024],
        fail_zero: bool,
    }

    impl MemBuf {
        fn new(fill: u8) -> Self {
            Self {
                data: [fill; 64 * 1024],
                fail_zero: false,
            }
        }
    }

    impl BounceMem for MemBuf {
        fn read_swiotlb(&self, off: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
            let end = off.checked_add(dst.len()).ok_or(HvStatus::Einval)?;
            if end > self.data.len() {
                return Err(HvStatus::Einval);
            }
            dst.copy_from_slice(&self.data[off..end]);
            Ok(())
        }
        fn write_swiotlb(&mut self, off: usize, src: &[u8]) -> Result<(), HvStatus> {
            let end = off.checked_add(src.len()).ok_or(HvStatus::Einval)?;
            if end > self.data.len() {
                return Err(HvStatus::Einval);
            }
            self.data[off..end].copy_from_slice(src);
            Ok(())
        }
        fn zero_swiotlb(&mut self, off: usize, len: usize) -> Result<(), HvStatus> {
            if self.fail_zero {
                return Err(HvStatus::Eio);
            }
            let end = off.checked_add(len).ok_or(HvStatus::Einval)?;
            if end > self.data.len() {
                return Err(HvStatus::Einval);
            }
            self.data[off..end].fill(0);
            Ok(())
        }
    }

    struct MockP0Mem {
        data: [u8; 8192],
        base_gpa: u64,
        fail_write: bool,
    }

    impl MockP0Mem {
        fn new(base_gpa: u64) -> Self {
            Self {
                data: [0; 8192],
                base_gpa,
                fail_write: false,
            }
        }
    }

    impl P0MemIo for MockP0Mem {
        fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
            let off = gpa.checked_sub(self.base_gpa).ok_or(HvStatus::Efault)? as usize;
            let end = off.checked_add(dst.len()).ok_or(HvStatus::Efault)?;
            if end > self.data.len() {
                return Err(HvStatus::Efault);
            }
            dst.copy_from_slice(&self.data[off..end]);
            Ok(())
        }
        fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
            if self.fail_write {
                return Err(HvStatus::Efault);
            }
            let off = gpa.checked_sub(self.base_gpa).ok_or(HvStatus::Efault)? as usize;
            let end = off.checked_add(src.len()).ok_or(HvStatus::Efault)?;
            if end > self.data.len() {
                return Err(HvStatus::Efault);
            }
            self.data[off..end].copy_from_slice(src);
            Ok(())
        }
    }

    struct MockPci {
        regs: [u8; 256],
    }

    impl MockPci {
        fn new_modern_blk() -> Self {
            let mut regs = [0u8; 256];
            regs[0x00..0x02].copy_from_slice(&VIRTIO_PCI_VENDOR_ID.to_le_bytes());
            regs[0x02..0x04].copy_from_slice(&VIRTIO_PCI_DEV_BLK_MODERN.to_le_bytes());
            regs[0x06..0x08].copy_from_slice(&PCI_STATUS_CAP_LIST.to_le_bytes());
            regs[0x34] = 0x40;

            let write_cap = |buf: &mut [u8; 256],
                             off: usize,
                             next: u8,
                             len: u8,
                             cfg_type: u8,
                             bar: u8,
                             bar_off: u32,
                             bar_len: u32| {
                buf[off] = PCI_CAP_ID_VENDOR_SPECIFIC;
                buf[off + 1] = next;
                buf[off + 2] = len;
                buf[off + 3] = cfg_type;
                buf[off + 4] = bar;
                buf[off + 8..off + 12].copy_from_slice(&bar_off.to_le_bytes());
                buf[off + 12..off + 16].copy_from_slice(&bar_len.to_le_bytes());
            };
            write_cap(
                &mut regs,
                0x40,
                0x50,
                16,
                VIRTIO_PCI_CAP_COMMON_CFG,
                0,
                0x0000,
                0x100,
            );
            write_cap(
                &mut regs,
                0x50,
                0x64,
                20,
                VIRTIO_PCI_CAP_NOTIFY_CFG,
                0,
                0x1000,
                0x100,
            );
            regs[0x50 + 16..0x50 + 20].copy_from_slice(&4u32.to_le_bytes());
            write_cap(
                &mut regs,
                0x64,
                0x74,
                16,
                VIRTIO_PCI_CAP_ISR_CFG,
                0,
                0x2000,
                0x10,
            );
            write_cap(
                &mut regs,
                0x74,
                0x00,
                16,
                VIRTIO_PCI_CAP_DEVICE_CFG,
                0,
                0x3000,
                0x100,
            );
            Self { regs }
        }
    }

    impl PciConfigSpace for MockPci {
        fn read_u8(&self, _bdf: PciBdf, offset: u16) -> Option<u8> {
            self.regs.get(usize::from(offset)).copied()
        }
        fn read_u16(&self, _bdf: PciBdf, offset: u16) -> Option<u16> {
            let i = usize::from(offset);
            let b = self.regs.get(i..i + 2)?;
            Some(u16::from_le_bytes([b[0], b[1]]))
        }
        fn read_u32(&self, _bdf: PciBdf, offset: u16) -> Option<u32> {
            let i = usize::from(offset);
            let b = self.regs.get(i..i + 4)?;
            Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }
    }

    struct MockMmio {
        magic: u32,
        version: u32,
        device_id: u32,
        vendor_id: u32,
    }

    impl MmioBus for MockMmio {
        fn read_u32(&self, addr: u64) -> Option<u32> {
            match addr & 0xFF {
                0x00 => Some(self.magic),
                0x04 => Some(self.version),
                0x08 => Some(self.device_id),
                0x0C => Some(self.vendor_id),
                _ => None,
            }
        }
        fn write_u32(&mut self, _addr: u64, _val: u32) -> Result<(), HvStatus> {
            Ok(())
        }
    }

    fn blk_dev(device_id: u16) -> UpstreamDeviceEntry {
        UpstreamDeviceEntry {
            device_id,
            kind: UpstreamDeviceKind::Blk,
            capacity_sectors: 1024,
            negotiated_features: VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH,
            online: true,
        }
    }

    #[test]
    fn arena_confinement_zeroize_on_free_and_quarantine() {
        let map = test_map();
        let mut arena = BounceArena::from_partition_map(&map).expect("valid arena");
        assert!(arena.is_swiotlb_range(SWIOTLB_BASE, 4096));
        assert!(arena.is_swiotlb_range(SWIOTLB_BASE + SWIOTLB_LEN - 4096, 4096));
        assert!(!arena.is_swiotlb_range(SWIOTLB_BASE, 0));
        assert!(!arena.is_swiotlb_range(HV_BASE, 4096));
        assert!(!arena.is_swiotlb_range(PT_POOL_BASE, 4096));
        assert!(!arena.is_swiotlb_range(P0_BASE, 4096));
        assert!(!arena.is_swiotlb_range(AGENT_BASE, 4096));
        assert!(!arena.is_swiotlb_range(u64::MAX - 10, 20));
        assert!(arena.contains_frame(SWIOTLB_BASE / PAGE_SIZE));
        assert!(!arena.contains_frame(AGENT_BASE / PAGE_SIZE));
        assert!(!arena.contains_frame(u64::MAX));

        let mut mem = MemBuf::new(0xAA);
        let ext = arena.alloc_extent(5000, &mut mem).expect("alloc 2 frames");
        assert_eq!(ext.frame_count, 2);
        assert!(mem.data[..8192].iter().all(|&b| b == 0));

        // Write tenant secret bytes, mark in-flight, verify free is rejected.
        mem.data[..8192].fill(0x5A);
        arena.mark_in_flight(ext).unwrap();
        assert_eq!(
            arena.free_extent(ext, &mut mem),
            Err(BounceIoError::InvalidExtentState {
                state: BounceSlotState::InFlight
            })
        );

        // Quarantine prevents reuse and free until quiesce confirmed.
        arena.quarantine(ext).unwrap();
        assert_eq!(arena.quarantined_extent_count(), 1);
        assert_eq!(
            arena.free_extent(ext, &mut mem),
            Err(BounceIoError::InvalidExtentState {
                state: BounceSlotState::Quarantined
            })
        );

        // Failed zeroize on release keeps slot allocated so ciphertext cannot leak.
        mem.fail_zero = true;
        assert_eq!(
            arena.release_quarantined(ext, &mut mem),
            Err(BounceIoError::MemIo(HvStatus::Eio))
        );
        assert_eq!(arena.extent_state(ext), Some(BounceSlotState::Allocated));
        assert_eq!(arena.used_frames(), 2);

        // Successful zeroize clears every byte and releases frames; double-free rejected.
        mem.fail_zero = false;
        arena.free_extent(ext, &mut mem).unwrap();
        assert!(mem.data[..8192].iter().all(|&b| b == 0));
        assert_eq!(arena.used_frames(), 0);
        assert_eq!(
            arena.free_extent(ext, &mut mem),
            Err(BounceIoError::InvalidExtentHandle)
        );
    }

    #[test]
    fn bounce_io_submit_poll_isolation_and_non_p0_rejection() {
        let map = test_map();
        let mut svc = BounceIoService::new(&map, P0_RODATA_END).unwrap();
        assert_eq!(
            svc.register_device(UpstreamDeviceEntry {
                device_id: 9,
                kind: UpstreamDeviceKind::Blk,
                capacity_sectors: 100,
                negotiated_features: VIRTIO_F_VERSION_1, // missing VIRTIO_BLK_F_FLUSH
                online: true,
            }),
            Err(BounceIoError::MissingFlushFeature)
        );
        svc.register_device(blk_dev(1)).unwrap();

        let mut p0_mem = MockP0Mem::new(P0_RODATA_END);
        let mut bounce_mem = MemBuf::new(0);

        // Non-P0 caller strictly rejected on both submit and poll.
        assert_eq!(
            svc.handle_bounce_io_submit(&map, 1, P0_RODATA_END, 1, &p0_mem, &mut bounce_mem),
            Err(BounceIoError::NotPartition0 {
                caller_partition_id: 1
            })
        );
        assert_eq!(
            svc.handle_bounce_io_poll(&map, 2, P0_RODATA_END, 1, &mut p0_mem),
            Err(BounceIoError::NotPartition0 {
                caller_partition_id: 2
            })
        );

        // Write descriptor referencing P0 payload at P0_RODATA_END + 0x100.
        let desc_gpa = P0_RODATA_END;
        let payload_gpa = P0_RODATA_END + 0x100;
        let comp_gpa = P0_RODATA_END + 0x400;
        p0_mem.data[0x100..0x300].fill(0x3C);
        let write_desc = BounceIoDesc {
            req_id: 42,
            buf_gpa: payload_gpa,
            lba: 8,
            op: BounceIoOp::Write.as_u16(),
            device_id: 1,
            len: 512,
            flags: 0,
            reserved: 0,
        };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(write_desc));

        assert_eq!(
            svc.handle_bounce_io_submit(&map, 0, desc_gpa, 1, &p0_mem, &mut bounce_mem),
            Ok(1)
        );
        // Copy-in isolation: mutating P0 buffer after submit does not change L0 bounce slot.
        p0_mem.data[0x100..0x300].fill(0xEE);
        assert!(bounce_mem.data[..512].iter().all(|&b| b == 0x3C));

        let comp = svc
            .complete_in_flight(42, HvStatus::Ok, 512, &mut p0_mem, &mut bounce_mem)
            .unwrap();
        assert_eq!(comp.req_id, 42);
        assert_eq!(comp.status, HvStatus::Ok as u32);
        // Bounce slot zeroized on completion.
        assert!(bounce_mem.data[..512].iter().all(|&b| b == 0));

        // Read back with a hostile oversized `bytes_done` -> rejected as Eio.
        let read_desc = BounceIoDesc {
            req_id: 43,
            buf_gpa: payload_gpa,
            lba: 8,
            op: BounceIoOp::Read.as_u16(),
            device_id: 1,
            len: 512,
            flags: 0,
            reserved: 0,
        };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(read_desc));
        assert_eq!(
            svc.handle_bounce_io_submit(&map, 0, desc_gpa, 1, &p0_mem, &mut bounce_mem),
            Ok(1)
        );
        bounce_mem.data[..512].fill(0x77);
        let bad = svc
            .complete_in_flight(43, HvStatus::Ok, 1024, &mut p0_mem, &mut bounce_mem)
            .unwrap();
        assert_eq!(bad.status, HvStatus::Eio as u32);
        assert_eq!(bad.bytes_done, 0);
        assert!(p0_mem.data[0x100..0x300].iter().all(|&b| b == 0xEE));

        // Poll fails without dropping entries if P0 write faults.
        p0_mem.fail_write = true;
        assert_eq!(
            svc.handle_bounce_io_poll(&map, 0, comp_gpa, 2, &mut p0_mem),
            Err(BounceIoError::MemIo(HvStatus::Efault))
        );
        assert_eq!(svc.pending_completions(), 2);

        p0_mem.fail_write = false;
        assert_eq!(
            svc.handle_bounce_io_poll(&map, 0, comp_gpa, 4, &mut p0_mem),
            Ok(2)
        );
        assert_eq!(svc.pending_completions(), 0);
    }

    #[test]
    fn bounce_io_rejects_rodata_and_agent_overlap_and_quarantines_on_abort() {
        let map = test_map();
        let mut svc = BounceIoService::new(&map, P0_RODATA_END).unwrap();
        svc.register_device(blk_dev(1)).unwrap();
        let mut p0_mem = MockP0Mem::new(P0_RODATA_END);
        let mut bounce_mem = MemBuf::new(0);

        // FromDevice targeting P0 .rodata rejected.
        assert_eq!(
            validate_p0_bounce_buffer(
                &map,
                P0_RODATA_END,
                None,
                0x1000,
                512,
                1,
                BounceDirection::FromDevice
            ),
            Err(BounceIoError::InvalidP0Buffer {
                gpa: 0x1000,
                len: 512
            })
        );
        // Range extending past P0 RAM into agent slice rejected.
        assert_eq!(
            validate_p0_bounce_buffer(
                &map,
                P0_RODATA_END,
                None,
                P0_LEN - 256,
                512,
                1,
                BounceDirection::ToDevice
            ),
            Err(BounceIoError::InvalidP0Buffer {
                gpa: P0_LEN - 256,
                len: 512
            })
        );

        // Submit, abort device -> slot quarantined, NOT freed until quiesced.
        let desc = BounceIoDesc {
            req_id: 99,
            buf_gpa: P0_RODATA_END + 0x100,
            lba: 0,
            op: BounceIoOp::Read.as_u16(),
            device_id: 1,
            len: 512,
            flags: 0,
            reserved: 0,
        };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(desc));
        assert_eq!(
            svc.handle_bounce_io_submit(&map, 0, P0_RODATA_END, 1, &p0_mem, &mut bounce_mem),
            Ok(1)
        );
        assert_eq!(svc.abort_device(1), 1);
        assert_eq!(svc.arena().quarantined_extent_count(), 1);
        assert_eq!(svc.arena().used_frames(), 1);
        // Quiescing an unrelated device must NOT release device 1's quarantined extent.
        assert_eq!(svc.mark_device_quiesced(2, &mut bounce_mem), 0);
        assert_eq!(svc.arena().quarantined_extent_count(), 1);
        assert_eq!(svc.mark_device_quiesced(1, &mut bounce_mem), 1);
        assert_eq!(svc.arena().quarantined_extent_count(), 0);
        assert_eq!(svc.arena().used_frames(), 0);
    }

    #[test]
    fn virtio_pci_discovery_handles_valid_and_hostile_capabilities() {
        let forbidden = [
            HpaRange::new(HV_BASE, HV_LEN),
            HpaRange::new(SWIOTLB_BASE, SWIOTLB_LEN),
            HpaRange::new(P0_BASE, P0_LEN),
        ];
        let mut bars = [None; 6];
        bars[0] = Some(PciBarWindow {
            base: 0xFE00_0000,
            len: 0x4000,
            is_io: false,
        });
        let bdf = PciBdf {
            bus: 0,
            dev: 3,
            func: 0,
        };
        let pci = MockPci::new_modern_blk();
        let dev = discover_virtio_pci_device(&pci, bdf, &bars, &forbidden)
            .unwrap()
            .expect("discovered virtio-blk");
        assert_eq!(dev.kind, UpstreamDeviceKind::Blk);

        // Cycle in capability list rejected.
        let mut cyclic = MockPci::new_modern_blk();
        cyclic.regs[0x74 + 1] = 0x40;
        assert_eq!(
            discover_virtio_pci_device(&cyclic, bdf, &bars, &forbidden),
            Err(BounceIoError::MalformedPciCapability)
        );

        // BAR overlapping L0_SWIOTLB rejected.
        let mut bad_bars = bars;
        bad_bars[0] = Some(PciBarWindow {
            base: SWIOTLB_BASE,
            len: 0x4000,
            is_io: false,
        });
        assert!(matches!(
            discover_virtio_pci_device(&pci, bdf, &bad_bars, &forbidden),
            Err(BounceIoError::BarOverlapsPrivateMemory { .. })
        ));

        // BAR offset exceeding window rejected.
        let mut oob_pci = MockPci::new_modern_blk();
        oob_pci.regs[0x74 + 8..0x74 + 12].copy_from_slice(&0x3F80u32.to_le_bytes());
        assert_eq!(
            discover_virtio_pci_device(&oob_pci, bdf, &bars, &forbidden),
            Err(BounceIoError::InvalidPciBar { bar: 0 })
        );

        // MMIO v2 probe accepts valid device and rejects bad magic.
        let mmio = MockMmio {
            magic: VIRTIO_MMIO_MAGIC,
            version: VIRTIO_MMIO_VERSION_MODERN,
            device_id: u32::from(VIRTIO_DEVICE_ID_NET),
            vendor_id: u32::from(VIRTIO_PCI_VENDOR_ID),
        };
        let mdev = probe_virtio_mmio_device(&mmio, 0xFE10_0000, 0x1000, &forbidden).unwrap();
        assert_eq!(mdev.kind, UpstreamDeviceKind::Net);
        let bad_mmio = MockMmio {
            magic: 0xDEAD,
            ..mmio
        };
        assert_eq!(
            probe_virtio_mmio_device(&bad_mmio, 0xFE10_0000, 0x1000, &forbidden),
            Err(BounceIoError::InvalidMmioDevice)
        );
    }

    #[test]
    fn split_virtqueue_confinement_hostile_used_idx_and_wraparound() {
        let map = test_map();
        let mut arena = BounceArena::from_partition_map(&map).unwrap();
        let mut mem = MemBuf::new(0);
        let mut vq = SplitVirtqueue::init_in_swiotlb(&mut arena, 4, &mut mem).unwrap();
        assert!(arena.is_swiotlb_range(vq.desc_hpa(), 64));
        assert!(arena.is_swiotlb_range(vq.used_hpa(), 38));

        // Out-of-SWIOTLB segment strictly rejected.
        assert!(matches!(
            vq.push_chain(
                &arena,
                &[VirtqSegment {
                    hpa: P0_BASE,
                    len: 512,
                    device_writable: false
                }],
                &mut mem
            ),
            Err(BounceIoError::AddressOutsideSwiotlb { .. })
        ));

        let data = arena.alloc_extent(512, &mut mem).unwrap();
        // Exercise wrap-around past 4 slots (and test hostile used.idx + dup id + len overflow).
        for iter in 0..6u16 {
            let head = vq
                .push_chain(
                    &arena,
                    &[VirtqSegment {
                        hpa: data.hpa,
                        len: 512,
                        device_writable: true,
                    }],
                    &mut mem,
                )
                .unwrap();

            let used_base = vq.ring_extent().swiotlb_offset() + vq.layout.used_offset;
            if iter == 0 {
                // Hostile used.idx jump (delta = 2 while only 1 in-flight).
                mem.data[used_base + 2..used_base + 4].copy_from_slice(&2u16.to_le_bytes());
                assert!(matches!(
                    vq.pop_used(&mem),
                    Err(BounceIoError::InvalidUsedIdx { .. })
                ));
                // Hostile descriptor ID (not in-flight).
                mem.data[used_base + 2..used_base + 4].copy_from_slice(&1u16.to_le_bytes());
                let elem_off = used_base + 4;
                mem.data[elem_off..elem_off + 4].copy_from_slice(&3u32.to_le_bytes());
                mem.data[elem_off + 4..elem_off + 8].copy_from_slice(&512u32.to_le_bytes());
                assert!(matches!(
                    vq.pop_used(&mem),
                    Err(BounceIoError::InvalidUsedDescId { id: 3 })
                ));
                // Hostile written length exceeding offered buffer.
                mem.data[elem_off..elem_off + 4].copy_from_slice(&u32::from(head).to_le_bytes());
                mem.data[elem_off + 4..elem_off + 8].copy_from_slice(&1024u32.to_le_bytes());
                assert!(matches!(
                    vq.pop_used(&mem),
                    Err(BounceIoError::UsedLenExceedsBuffer { .. })
                ));
            }

            let slot = usize::from(iter & 3);
            let elem_off = used_base + 4 + slot * VIRTQ_USED_ELEM_LEN;
            mem.data[elem_off..elem_off + 4].copy_from_slice(&u32::from(head).to_le_bytes());
            mem.data[elem_off + 4..elem_off + 8].copy_from_slice(&512u32.to_le_bytes());
            mem.data[used_base + 2..used_base + 4]
                .copy_from_slice(&iter.wrapping_add(1).to_le_bytes());

            let popped = vq.pop_used(&mem).unwrap().expect("used entry");
            assert_eq!(popped.head_desc, head);
            assert_eq!(popped.bytes_written, 512);
        }
        assert_eq!(vq.free_count(), 4);
        assert_eq!(vq.in_flight_count(), 0);
        arena.free_extent(data, &mut mem).unwrap();
        vq.release_ring(&mut arena, &mut mem).unwrap();
        assert_eq!(arena.used_frames(), 0);
    }

    #[test]
    fn ext_handler_routes_bounce_io_via_p0_call_enum() {
        let map = test_map();
        let mut svc = BounceIoService::new(&map, P0_RODATA_END).unwrap();
        svc.register_device(blk_dev(0)).unwrap();
        let mut p0_mem = MockP0Mem::new(P0_RODATA_END);
        let mut bounce_mem = MemBuf::new(0);

        let flush = BounceIoDesc {
            req_id: 7,
            buf_gpa: 0,
            lba: 0,
            op: BounceIoOp::Flush.as_u16(),
            device_id: 0,
            len: 0,
            flags: 0,
            reserved: 0,
        };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(flush));

        {
            let mut ext = BounceIoExtHandler::new(&mut svc, &map, &mut p0_mem, &mut bounce_mem);
            let res = ext
                .handle_extension(
                    0,
                    P0Call::BounceIoSubmit {
                        desc_gpa: P0_RODATA_END,
                        count: 1,
                    },
                )
                .expect("handled");
            assert_eq!(res, HypercallResult::with_outputs(HvStatus::Ok, 1, 0, 0));
        }

        svc.complete_in_flight(7, HvStatus::Ok, 0, &mut p0_mem, &mut bounce_mem)
            .unwrap();

        let mut ext = BounceIoExtHandler::new(&mut svc, &map, &mut p0_mem, &mut bounce_mem);
        let res = ext
            .handle_extension(
                0,
                P0Call::BounceIoPoll {
                    comp_gpa: P0_RODATA_END + 0x200,
                    cap: 4,
                },
            )
            .expect("handled");
        assert_eq!(res, HypercallResult::with_outputs(HvStatus::Ok, 1, 0, 0));
        assert!(ext
            .handle_extension(
                0,
                P0Call::InjectAgentEvent {
                    target_partition: 1,
                    event_mask: 1
                }
            )
            .is_none());
    }
}
