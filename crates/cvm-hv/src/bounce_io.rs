//! `L0_SWIOTLB` bounce arena, Partition 0 bounce I/O submission/completion, and
//! upstream `virtio-pci` / `virtio-mmio` discovery, initialization, and
//! split-virtqueue transport (`HV18-bounce-io`, design §3.2, §3.3, §7.1).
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
//!    reset or timeout, [`BounceIoService::abort_device`] takes the device
//!    offline and transitions its in-flight data, header, status, and ring
//!    extents to [`BounceSlotState::Quarantined`] tagged by `device_id`. None
//!    can be reused until [`BounceIoService::mark_device_quiesced`] confirms
//!    upstream DMA stop for that device.
//! 3. **Strict Partition 0 caller & buffer confinement (§3.2):** Only
//!    `caller_partition_id == 0` may submit or poll bounce I/O (agents receive
//!    `HvStatus::Eperm`). Descriptor buffers are checked for overflow,
//!    containment within Partition 0's private RAM (and `>= p0_rodata_end` for
//!    `FromDevice` / `Bidirectional` writes), optional staging-range bounds,
//!    and disjointness from `hv_reserved`, `swiotlb`, `pt_pool`, and every
//!    agent slice. Completion capacity is reserved at submit time
//!    (`in_flight_count + comp_count <= MAX_BOUNCE_COMPLETIONS`) so
//!    `abort_device` never drops completions.
//! 4. **Single-copy isolation (no double fetch):** `ToDevice` payloads are
//!    copied once from Partition 0 memory into `L0_SWIOTLB` before being exposed
//!    to L0. `FromDevice` payloads, `virtio-blk` status bytes, and `used` ring
//!    fields are read once with strict bounds validation before copying into
//!    Partition 0 memory. Temporary stack copy chunks are wiped via volatile
//!    writes on drop (including error paths).
//! 5. **End-to-end confined upstream virtio transport:** Modern `virtio-pci`
//!    and `virtio-mmio` v2 discovery enforce alignment, bounds, cycle guards,
//!    first-wins duplicate caps, BAR size/overlap checks, and mandatory
//!    `COMMON`/`NOTIFY`/`ISR`/`DEVICE` capabilities. Device initialization
//!    verifies `VIRTIO_F_VERSION_1` (and `VIRTIO_BLK_F_FLUSH` for `virtio-blk`),
//!    re-reads `FEATURES_OK`, programs `L0_SWIOTLB` queue HPAs, and enables
//!    `DRIVER_OK`. Split virtqueues allocate rings strictly inside `L0_SWIOTLB`,
//!    enforce readable-before-writable segment order, commit free-list state
//!    only after fallible writes succeed, and validate single-read `used` rings.

use core::fmt;
use core::mem::{align_of, size_of};
use core::ptr::write_volatile;
use core::sync::atomic::{fence, Ordering};

use hv_abi::{BounceIoComp, BounceIoDesc, BounceIoOp, HvStatus, P0Call, PAGE_SIZE};

use crate::p0_gate::{P0ExtensionHandler, P0MemIo};
use crate::partition_map::{HpaRange, PartitionMapError, StaticPartitionMap, MAX_PARTITIONS};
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

/// Per-device cap on concurrently in-flight requests so one stalled device
/// cannot starve other devices or exhaust all slots.
pub const MAX_IN_FLIGHT_PER_DEVICE: usize = 32;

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
/// Minimum byte length of a `notify_cfg` window (16-bit queue notify register).
pub const VIRTIO_PCI_NOTIFY_CFG_MIN_LEN: u32 = 2;
/// Minimum byte length of an `isr_cfg` window (8-bit ISR status register).
pub const VIRTIO_PCI_ISR_CFG_MIN_LEN: u32 = 1;

/// Virtio-PCI `common_cfg` register offsets (Virtio 1.2 §4.1.4.3).
pub const VIRTIO_PCI_COMMON_DFSELECT: u64 = 0x00;
pub const VIRTIO_PCI_COMMON_DF: u64 = 0x04;
pub const VIRTIO_PCI_COMMON_GFSELECT: u64 = 0x08;
pub const VIRTIO_PCI_COMMON_GF: u64 = 0x0C;
pub const VIRTIO_PCI_COMMON_STATUS: u64 = 0x14;
pub const VIRTIO_PCI_COMMON_Q_SELECT: u64 = 0x16;
pub const VIRTIO_PCI_COMMON_Q_SIZE: u64 = 0x18;
pub const VIRTIO_PCI_COMMON_Q_ENABLE: u64 = 0x1C;
pub const VIRTIO_PCI_COMMON_Q_NOFF: u64 = 0x1E;
pub const VIRTIO_PCI_COMMON_Q_DESCLO: u64 = 0x20;
pub const VIRTIO_PCI_COMMON_Q_DESCHI: u64 = 0x24;
pub const VIRTIO_PCI_COMMON_Q_AVAILLO: u64 = 0x28;
pub const VIRTIO_PCI_COMMON_Q_AVAILHI: u64 = 0x2C;
pub const VIRTIO_PCI_COMMON_Q_USEDLO: u64 = 0x30;
pub const VIRTIO_PCI_COMMON_Q_USEDHI: u64 = 0x34;

/// Virtio-MMIO magic value `"virt"` in little-endian (Virtio 1.2 §4.2.2).
pub const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976;

/// Virtio-MMIO modern specification version (`2`).
pub const VIRTIO_MMIO_VERSION_MODERN: u32 = 2;

/// Minimum MMIO register window size required to probe a Virtio-MMIO device.
pub const VIRTIO_MMIO_MIN_WINDOW: u64 = 0x100;

/// Virtio-MMIO v2 register offsets (Virtio 1.2 §4.2.2).
pub const VIRTIO_MMIO_REG_MAGIC: u64 = 0x000;
pub const VIRTIO_MMIO_REG_VERSION: u64 = 0x004;
pub const VIRTIO_MMIO_REG_DEVICE_ID: u64 = 0x008;
pub const VIRTIO_MMIO_REG_VENDOR_ID: u64 = 0x00C;
pub const VIRTIO_MMIO_REG_DEV_FEATURES: u64 = 0x010;
pub const VIRTIO_MMIO_REG_DEV_FEATURES_SEL: u64 = 0x014;
pub const VIRTIO_MMIO_REG_DRV_FEATURES: u64 = 0x020;
pub const VIRTIO_MMIO_REG_DRV_FEATURES_SEL: u64 = 0x024;
pub const VIRTIO_MMIO_REG_QUEUE_SEL: u64 = 0x030;
pub const VIRTIO_MMIO_REG_QUEUE_NUM_MAX: u64 = 0x034;
pub const VIRTIO_MMIO_REG_QUEUE_NUM: u64 = 0x038;
pub const VIRTIO_MMIO_REG_QUEUE_READY: u64 = 0x044;
pub const VIRTIO_MMIO_REG_QUEUE_NOTIFY: u64 = 0x050;
pub const VIRTIO_MMIO_REG_INTERRUPT_STATUS: u64 = 0x060;
pub const VIRTIO_MMIO_REG_INTERRUPT_ACK: u64 = 0x064;
pub const VIRTIO_MMIO_REG_STATUS: u64 = 0x070;
pub const VIRTIO_MMIO_REG_QUEUE_DESC_LOW: u64 = 0x080;
pub const VIRTIO_MMIO_REG_QUEUE_DESC_HIGH: u64 = 0x084;
pub const VIRTIO_MMIO_REG_QUEUE_AVAIL_LOW: u64 = 0x090;
pub const VIRTIO_MMIO_REG_QUEUE_AVAIL_HIGH: u64 = 0x094;
pub const VIRTIO_MMIO_REG_QUEUE_USED_LOW: u64 = 0x0A0;
pub const VIRTIO_MMIO_REG_QUEUE_USED_HIGH: u64 = 0x0A4;

/// Virtio device status register bits (Virtio 1.2 §2.1).
pub const VIRTIO_STATUS_RESET: u8 = 0;
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1 << 0;
pub const VIRTIO_STATUS_DRIVER: u8 = 1 << 1;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 1 << 2;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 1 << 3;
pub const VIRTIO_STATUS_DEVICE_NEEDS_RESET: u8 = 1 << 6;
pub const VIRTIO_STATUS_FAILED: u8 = 1 << 7;

/// Virtio generic feature bit: Virtio 1.0+ modern compliant device.
pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;

/// Virtio generic feature bit: platform DMA/IOMMU translation (`iommu_platform=on`
/// under SEV-SNP/TDX). Not negotiated by `HV18`; see `docs/skyuos-m3-notes.md`
/// (`IT02` / `HV20` handoff).
pub const VIRTIO_F_ACCESS_PLATFORM: u64 = 1 << 33;

/// `virtio-blk` feature bit: cache flush command supported (mandatory, §7.1).
pub const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;

/// `virtio-blk` feature bit: writeback/writethrough config (explicitly NOT negotiated).
pub const VIRTIO_BLK_F_CONFIG_WCE: u64 = 1 << 11;

/// `virtio-net` feature bit: device handles packets with partial checksum.
pub const VIRTIO_NET_F_CSUM: u64 = 1 << 0;

/// `virtio-net` feature bit: host TSOv4 segmentation offload (§7.1 Hop 2).
pub const VIRTIO_NET_F_HOST_TSO4: u64 = 1 << 11;

/// `virtio-net` receive virtqueue index (Virtio 1.2 §5.1.2).
pub const VIRTIO_NET_RX_QUEUE: u16 = 0;
/// `virtio-net` transmit virtqueue index (Virtio 1.2 §5.1.2).
pub const VIRTIO_NET_TX_QUEUE: u16 = 1;

/// `virtio-blk` request types (Virtio 1.2 §5.2.6).
pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;

/// `virtio-blk` status bytes (Virtio 1.2 §5.2.6).
pub const VIRTIO_BLK_S_OK: u8 = 0;
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;
/// Sentinel written into the status byte before exposing the chain to L0.
pub const VIRTIO_BLK_S_UNINIT: u8 = 0xFF;

/// `virtio-blk` encoded request header byte length (`type: u32, reserved: u32, sector: u64`).
pub const VIRTIO_BLK_REQ_HDR_LEN: usize = 16;

/// Split-virtqueue descriptor flag: buffer continues via `next` field.
pub const VRING_DESC_F_NEXT: u16 = 1;
/// Split-virtqueue descriptor flag: buffer is device-writable (`FromDevice`).
pub const VRING_DESC_F_WRITE: u16 = 2;
/// Split-virtqueue `avail.flags` bit suppressing device-to-driver interrupts (Virtio 1.2 §2.7.6).
pub const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;

/// Encoded byte length of one split-virtqueue descriptor (`VirtqDesc`).
pub const VIRTQ_DESC_LEN: usize = 16;
/// Encoded byte length of one split-virtqueue used ring element (`VirtqUsedElem`).
pub const VIRTQ_USED_ELEM_LEN: usize = 8;

/// Chunk size used for single-pass copy-in / copy-out staging buffers.
const COPY_CHUNK_LEN: usize = 256;

const ZERO_COMP: BounceIoComp = BounceIoComp {
    req_id: 0,
    status: 0,
    bytes_done: 0,
};

const ZERO_DESC: BounceIoDesc = BounceIoDesc {
    req_id: 0,
    buf_gpa: 0,
    lba: 0,
    op: 0,
    device_id: 0,
    len: 0,
    flags: 0,
    reserved: 0,
};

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
    assert!(MAX_IN_FLIGHT_BOUNCE <= MAX_BOUNCE_COMPLETIONS);
    assert!(MAX_IN_FLIGHT_PER_DEVICE <= MAX_IN_FLIGHT_BOUNCE);
};

/// Stack chunk buffer unconditionally scrubbed via volatile writes on drop so
/// partial/error returns never leave plaintext in stack memory.
struct ZeroizingChunk([u8; COPY_CHUNK_LEN]);

impl ZeroizingChunk {
    const fn new() -> Self {
        Self([0u8; COPY_CHUNK_LEN])
    }
}

impl Drop for ZeroizingChunk {
    fn drop(&mut self) {
        for b in &mut self.0 {
            // Safety: valid writable stack slot owned exclusively by `self`.
            unsafe {
                write_volatile(b, 0);
            }
        }
    }
}

fn zeroize_desc_slice(descs: &mut [BounceIoDesc]) {
    for d in descs {
        // Safety: valid writable slot owned exclusively by caller.
        unsafe {
            write_volatile(d, ZERO_DESC);
        }
    }
}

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
    /// Configured `L0_SWIOTLB` range is empty (`0` frames).
    InvalidRange,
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
    /// Device failed Virtio `FEATURES_OK` verification or reset check.
    DeviceInitFailed,
    /// Sector range overflows or exceeds device capacity.
    SectorOutOfRange { lba: u64, sectors: u64 },
    /// Duplicate active or unpolled correlation ID `req_id`.
    DuplicateReqId { req_id: u64 },
    /// Completion requested for unknown `req_id`.
    UnknownReqId { req_id: u64 },
    /// Completion ring is full; caller must poll before completing more requests.
    CompletionQueueFull,
    /// In-flight table is full.
    InFlightFull,
    /// Device still has quarantined extents and cannot be brought back online.
    DeviceHasQuarantinedExtents { device_id: u16 },
    /// Device requires a re-attached upstream transport before going online.
    MissingTransport { device_id: u16 },
    /// Transport-attached device submitted without an `MmioBus` doorbell handle.
    MissingTransportBus { device_id: u16 },
    /// Memory read/write/zeroize failure on `P0MemIo` or `BounceMem`.
    MemIo(HvStatus),
    /// Address lies outside `L0_SWIOTLB`.
    AddressOutsideSwiotlb { addr: u64, len: u64 },
    /// Descriptor chain placed a device-readable segment after a writable one.
    InvalidSegmentOrder,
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
            BounceIoError::CompletionQueueFull
            | BounceIoError::InFlightFull
            | BounceIoError::DeviceHasQuarantinedExtents { .. } => Self::Ebusy,
            BounceIoError::MemIo(status) => status,
            BounceIoError::InvalidUsedIdx { .. }
            | BounceIoError::InvalidUsedDescId { .. }
            | BounceIoError::UsedLenExceedsBuffer { .. }
            | BounceIoError::DeviceInitFailed
            | BounceIoError::MissingTransport { .. }
            | BounceIoError::MissingTransportBus { .. } => Self::Eio,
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

    /// Reads a 2-byte-aligned little-endian `u16` with `Acquire` ordering.
    ///
    /// Bare-metal `arch::VolatileBounceMem` overrides this with a single
    /// `AtomicU16::load(Ordering::Acquire)` so concurrent device updates on
    /// multi-threaded KVM never tear across byte boundaries.
    fn load_u16_acquire(&self, swiotlb_offset: usize) -> Result<u16, HvStatus> {
        if !swiotlb_offset.is_multiple_of(align_of::<u16>()) {
            return Err(HvStatus::Einval);
        }
        let mut buf = [0u8; 2];
        self.read_swiotlb(swiotlb_offset, &mut buf)?;
        fence(Ordering::Acquire);
        Ok(u16::from_le_bytes(buf))
    }

    /// Writes a 2-byte-aligned little-endian `u16` with `Release` ordering.
    ///
    /// Bare-metal `arch::VolatileBounceMem` overrides this with a single
    /// `AtomicU16::store(val, Ordering::Release)`.
    fn store_u16_release(&mut self, swiotlb_offset: usize, val: u16) -> Result<(), HvStatus> {
        if !swiotlb_offset.is_multiple_of(align_of::<u16>()) {
            return Err(HvStatus::Einval);
        }
        fence(Ordering::Release);
        self.write_swiotlb(swiotlb_offset, &val.to_le_bytes())
    }

    /// Reads a 4-byte-aligned little-endian `u32` with `Acquire` ordering.
    ///
    /// Bare-metal `arch::VolatileBounceMem` overrides this with a single
    /// `AtomicU32::load(Ordering::Acquire)`.
    fn load_u32_acquire(&self, swiotlb_offset: usize) -> Result<u32, HvStatus> {
        if !swiotlb_offset.is_multiple_of(align_of::<u32>()) {
            return Err(HvStatus::Einval);
        }
        let mut buf = [0u8; 4];
        self.read_swiotlb(swiotlb_offset, &mut buf)?;
        fence(Ordering::Acquire);
        Ok(u32::from_le_bytes(buf))
    }

    /// Writes a 4-byte-aligned little-endian `u32` with `Release` ordering.
    ///
    /// Bare-metal `arch::VolatileBounceMem` overrides this with a single
    /// `AtomicU32::store(val, Ordering::Release)`.
    fn store_u32_release(&mut self, swiotlb_offset: usize, val: u32) -> Result<(), HvStatus> {
        if !swiotlb_offset.is_multiple_of(align_of::<u32>()) {
            return Err(HvStatus::Einval);
        }
        fence(Ordering::Release);
        self.write_swiotlb(swiotlb_offset, &val.to_le_bytes())
    }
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
    let mut i = 0usize;
    while i < limit {
        if let Some(ref part) = map.partitions[i] {
            if range.overlaps(&part.hpa) {
                return false;
            }
        }
        i += 1;
    }
    true
}

/// Collects all non-`L0_SWIOTLB` private ranges from `map` (`hv_reserved`,
/// `swiotlb`, `pt_pool`, and all active partition slices) into `out`, returning
/// the count written.
pub fn collect_forbidden_mmio_ranges(
    map: &StaticPartitionMap,
    out: &mut [HpaRange; 3 + MAX_PARTITIONS],
) -> usize {
    out[0] = map.hv_reserved;
    out[1] = map.swiotlb;
    out[2] = map.pt_pool.hpa;
    let mut count = 3usize;
    let limit = map.partition_count.min(map.partitions.len());
    for part in map.partitions[..limit].iter().flatten() {
        out[count] = part.hpa;
        count += 1;
    }
    count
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

/// Computes the page-aligned frame count required for `byte_len`, rejecting
/// zero, overflow, and requests exceeding `total_frames`.
pub(crate) const fn bounce_extent_frames_needed(
    byte_len: usize,
    total_frames: usize,
) -> Result<usize, BounceIoError> {
    if byte_len == 0 {
        return Err(BounceIoError::InvalidAllocationLength { len: 0 });
    }
    let frame_size = SWIOTLB_FRAME_SIZE as usize;
    let Some(rounded) = byte_len.checked_add(frame_size - 1) else {
        return Err(BounceIoError::InvalidAllocationLength { len: byte_len });
    };
    let frames_needed = rounded / frame_size;
    if frames_needed == 0 || frames_needed > total_frames {
        return Err(BounceIoError::InvalidAllocationLength { len: byte_len });
    }
    Ok(frames_needed)
}

/// Computes `(offset, reserved_bytes, hpa)` for an extent inside `swiotlb`,
/// failing closed on integer overflow or out-of-SWIOTLB bounds.
pub(crate) const fn bounce_extent_byte_bounds(
    swiotlb: HpaRange,
    start_frame: usize,
    frames_needed: usize,
) -> Result<(usize, usize, u64), BounceIoError> {
    let frame_size = SWIOTLB_FRAME_SIZE as usize;
    let Some(offset) = start_frame.checked_mul(frame_size) else {
        return Err(BounceIoError::InvalidRange);
    };
    let Some(reserved_bytes) = frames_needed.checked_mul(frame_size) else {
        return Err(BounceIoError::InvalidRange);
    };
    let Some(hpa) = swiotlb.base.checked_add(offset as u64) else {
        return Err(BounceIoError::InvalidRange);
    };
    if !is_hpa_range_in_swiotlb(swiotlb, hpa, reserved_bytes as u64) {
        return Err(BounceIoError::AddressOutsideSwiotlb {
            addr: hpa,
            len: reserved_bytes as u64,
        });
    }
    Ok((offset, reserved_bytes, hpa))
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
        if frames == 0 {
            return Err(BounceIoError::InvalidRange);
        }
        if frames > SWIOTLB_MAX_FRAMES as u64 {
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

    /// Constructs a validated [`BounceArena`] by value (test-only to avoid
    /// large stack frames in `cvm-hv`'s 16 KiB entry stacks).
    #[cfg(test)]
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

    /// Returns total 4 KiB frame capacity of this arena.
    #[must_use]
    pub const fn total_frames(&self) -> usize {
        self.total_frames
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

    /// Returns `true` if any quarantined extent is owned by `device_id`.
    #[must_use]
    pub fn has_quarantined_for_device(&self, device_id: u16) -> bool {
        self.extents
            .iter()
            .any(|e| e.state == BounceSlotState::Quarantined && e.owner_device == Some(device_id))
    }

    /// Returns `true` if any `InFlight` or `Quarantined` extent is owned by `device_id`.
    #[must_use]
    pub fn has_in_flight_or_quarantined_for_device(&self, device_id: u16) -> bool {
        self.extents.iter().any(|e| {
            matches!(
                e.state,
                BounceSlotState::InFlight | BounceSlotState::Quarantined
            ) && e.owner_device == Some(device_id)
        })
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
    ///
    /// Returns [`BounceIoError::InvalidAllocationLength`] if `byte_len` is zero,
    /// overflows, or exceeds the entire arena capacity.
    pub fn alloc_extent<B: BounceMem + ?Sized>(
        &mut self,
        byte_len: usize,
        mem: &mut B,
    ) -> Result<BounceExtent, BounceIoError> {
        let frames_needed = bounce_extent_frames_needed(byte_len, self.total_frames)?;
        let slot_idx = self
            .extents
            .iter()
            .position(|e| e.state == BounceSlotState::Free)
            .ok_or(BounceIoError::OutOfBounceSpace)?;

        let start_frame = self
            .find_contiguous_free(frames_needed)
            .ok_or(BounceIoError::OutOfBounceSpace)?;
        let (offset, reserved_bytes, hpa) =
            bounce_extent_byte_bounds(self.swiotlb, start_frame, frames_needed)?;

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

    /// Assigns `owner_device` to a live extent.
    pub fn set_owner_device(
        &mut self,
        extent: BounceExtent,
        device_id: u16,
    ) -> Result<(), BounceIoError> {
        let _ = self.entry_checked(extent)?;
        self.extents[usize::from(extent.index)].owner_device = Some(device_id);
        Ok(())
    }

    /// Zeroizes and releases a `Quarantined` extent **after** upstream DMA
    /// quiesce has been confirmed.
    ///
    /// If `mem.zero_swiotlb` fails, the extent stays strictly `Quarantined`
    /// (with `owner_device` intact) so `has_quarantined_for_device` and
    /// `BounceIoService::reonline_device` continue blocking reuse.
    pub fn release_quarantined<B: BounceMem + ?Sized>(
        &mut self,
        extent: BounceExtent,
        mem: &mut B,
    ) -> Result<(), BounceIoError> {
        let entry = self.entry_checked(extent)?;
        if entry.state != BounceSlotState::Quarantined {
            return Err(BounceIoError::InvalidExtentState { state: entry.state });
        }
        let offset = (entry.start_frame as usize) * (SWIOTLB_FRAME_SIZE as usize);
        let reserved_bytes = (entry.frame_count as usize) * (SWIOTLB_FRAME_SIZE as usize);

        // Mandatory wipe BEFORE clearing bitmap or leaving Quarantined state.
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
    /// Allocated data `L0_SWIOTLB` extent (`None` for `Flush`).
    pub extent: Option<BounceExtent>,
    /// Optional `virtio-blk` 16-byte request header extent in `L0_SWIOTLB`.
    pub hdr_extent: Option<BounceExtent>,
    /// Optional `virtio-blk` 1-byte status extent in `L0_SWIOTLB`.
    pub status_extent: Option<BounceExtent>,
    /// Virtqueue index (`0` for `virtio-blk` / `virtio-net` RX, `1` for `virtio-net` TX).
    pub vq_index: Option<u16>,
    /// Virtqueue head descriptor index when submitted over an attached transport.
    pub vq_head: Option<u16>,
}

/// Register write width for an upstream Virtio doorbell notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtioNotifyWidth {
    /// 16-bit little-endian doorbell write (Virtio-PCI modern §4.1.4.4).
    U16,
    /// 32-bit little-endian doorbell write (Virtio-MMIO v2 §4.2.2 `QueueNotify`).
    U32,
}

/// Attached upstream virtio queue(s) + doorbell coordinates for a registered device.
///
/// For `virtio-blk`, `queue` is requestq `0` and `tx_queue` is `None`.
/// For `virtio-net` (Virtio 1.2 §5.1.2), `queue` is receiveq `0` and `tx_queue`
/// is transmitq `1`.
pub struct VirtioDeviceTransport {
    /// Device kind (`Blk` or `Net`).
    pub kind: UpstreamDeviceKind,
    /// Queue `0` (`virtio-blk` requestq or `virtio-net` receiveq) inside `L0_SWIOTLB`.
    pub queue: SplitVirtqueue,
    /// Queue `1` (`virtio-net` transmitq) inside `L0_SWIOTLB`, `None` for `virtio-blk`.
    pub tx_queue: Option<SplitVirtqueue>,
    /// Validated physical doorbell register address for queue `0`.
    pub notify_addr: u64,
    /// Validated physical doorbell register address for queue `1` (`Net` only).
    pub tx_notify_addr: Option<u64>,
    /// Register access width for `notify_addr` and `tx_notify_addr`.
    pub notify_width: VirtioNotifyWidth,
    /// Validated physical device status register address.
    pub status_addr: u64,
}

/// Partition 0 bounce I/O submission, completion, upstream virtio transport,
/// and quarantine service.
pub struct BounceIoService {
    arena: BounceArena,
    p0_rodata_end: u64,
    p0_staging_range: Option<(u64, u64)>,
    devices: [Option<UpstreamDeviceEntry>; MAX_BOUNCE_DEVICES],
    transports: [Option<VirtioDeviceTransport>; MAX_BOUNCE_DEVICES],
    had_transport: [bool; MAX_BOUNCE_DEVICES],
    in_flight: [Option<InFlightBounceEntry>; MAX_IN_FLIGHT_BOUNCE],
    comp_ring: [BounceIoComp; MAX_BOUNCE_COMPLETIONS],
    comp_head: usize,
    comp_count: usize,
    /// Service-owned scratch array keeping `handle_bounce_io_submit` off entry stacks.
    scratch_descs: [BounceIoDesc; MAX_BOUNCE_SUBMIT_BATCH],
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
            transports: [const { None }; MAX_BOUNCE_DEVICES],
            had_transport: [false; MAX_BOUNCE_DEVICES],
            in_flight: [None; MAX_IN_FLIGHT_BOUNCE],
            comp_ring: [ZERO_COMP; MAX_BOUNCE_COMPLETIONS],
            comp_head: 0,
            comp_count: 0,
            scratch_descs: [ZERO_DESC; MAX_BOUNCE_SUBMIT_BATCH],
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
        for t in &mut self.transports {
            *t = None;
        }
        self.had_transport.fill(false);
        self.in_flight.fill(None);
        self.comp_ring.fill(ZERO_COMP);
        self.comp_head = 0;
        self.comp_count = 0;
        self.scratch_descs.fill(ZERO_DESC);
        self.wipe_failures = 0;
        Ok(())
    }

    /// Constructs a new [`BounceIoService`] by value (test-only to avoid
    /// large stack frames in `cvm-hv`'s 16 KiB entry stacks).
    #[cfg(test)]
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

    /// Borrows the underlying [`BounceArena`] read-only.
    #[must_use]
    pub const fn arena(&self) -> &BounceArena {
        &self.arena
    }

    /// Mutably borrows the underlying [`BounceArena`] (test-only so production
    /// callers cannot bypass quarantine or ownership invariants).
    #[cfg(test)]
    pub fn arena_mut(&mut self) -> &mut BounceArena {
        &mut self.arena
    }

    /// Allocates a bounce extent directly from the service's arena.
    pub fn alloc_extent<B: BounceMem + ?Sized>(
        &mut self,
        byte_len: usize,
        mem: &mut B,
    ) -> Result<BounceExtent, BounceIoError> {
        self.arena.alloc_extent(byte_len, mem)
    }

    /// Frees and zeroizes an `Allocated` bounce extent.
    pub fn free_extent<B: BounceMem + ?Sized>(
        &mut self,
        extent: BounceExtent,
        mem: &mut B,
    ) -> Result<(), BounceIoError> {
        self.arena.free_extent(extent, mem)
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

    fn precheck_device_slot(&self, device_id: u16) -> Result<(), BounceIoError> {
        if let Some(slot_idx) = self.device_slot(device_id) {
            let dev = self.devices[slot_idx].expect("slot matched");
            if dev.online
                || self.transports[slot_idx].is_some()
                || self.device_in_flight_count(device_id) > 0
                || self.arena.has_quarantined_for_device(device_id)
            {
                return Err(BounceIoError::InvalidDevice { device_id });
            }
            return Ok(());
        }
        if !self.devices.iter().any(|s| s.is_none()) {
            return Err(BounceIoError::InvalidDevice { device_id });
        }
        Ok(())
    }

    fn finish_attach<M, B>(
        &mut self,
        device_id: u16,
        capacity_sectors: u64,
        dev: InitializedVirtioDevice,
        bus: &mut M,
        bounce_mem: &mut B,
    ) -> Result<(), BounceIoError>
    where
        M: MmioBus + ?Sized,
        B: BounceMem + ?Sized,
    {
        let entry = UpstreamDeviceEntry {
            device_id,
            kind: dev.kind,
            capacity_sectors: if dev.kind == UpstreamDeviceKind::Blk {
                capacity_sectors
            } else {
                0
            },
            negotiated_features: dev.negotiated_features,
            online: true,
        };
        // Reject invalid capacity_sectors / features before touching device table.
        if (entry.negotiated_features & VIRTIO_F_VERSION_1) == 0
            || (entry.kind == UpstreamDeviceKind::Blk
                && ((entry.negotiated_features & VIRTIO_BLK_F_FLUSH) == 0
                    || entry.capacity_sectors == 0))
            || (entry.kind == UpstreamDeviceKind::Net && entry.capacity_sectors != 0)
        {
            let err = if (entry.negotiated_features & VIRTIO_F_VERSION_1) == 0 {
                BounceIoError::MissingVersion1Feature
            } else if entry.kind == UpstreamDeviceKind::Blk
                && (entry.negotiated_features & VIRTIO_BLK_F_FLUSH) == 0
            {
                BounceIoError::MissingFlushFeature
            } else {
                BounceIoError::InvalidDevice { device_id }
            };
            cleanup_failed_virtio_transport(
                &mut self.arena,
                bounce_mem,
                bus,
                dev.transport.status_addr,
                dev.transport.notify_width,
                dev.transport.queue,
                dev.transport.tx_queue,
                Some(device_id),
            );
            return Err(err);
        }

        let slot_idx = if let Some(existing) = self.device_slot(device_id) {
            existing
        } else if let Some(free) = self.devices.iter().position(|s| s.is_none()) {
            free
        } else {
            cleanup_failed_virtio_transport(
                &mut self.arena,
                bounce_mem,
                bus,
                dev.transport.status_addr,
                dev.transport.notify_width,
                dev.transport.queue,
                dev.transport.tx_queue,
                Some(device_id),
            );
            return Err(BounceIoError::InvalidDevice { device_id });
        };

        let tx_ring = dev.transport.tx_queue.as_ref().map(|q| q.ring_extent());
        if let Err(err) = self
            .arena
            .set_owner_device(dev.transport.queue.ring_extent(), device_id)
            .and_then(|()| {
                if let Some(tx_ext) = tx_ring {
                    self.arena.set_owner_device(tx_ext, device_id)
                } else {
                    Ok(())
                }
            })
        {
            cleanup_failed_virtio_transport(
                &mut self.arena,
                bounce_mem,
                bus,
                dev.transport.status_addr,
                dev.transport.notify_width,
                dev.transport.queue,
                dev.transport.tx_queue,
                Some(device_id),
            );
            return Err(err);
        }
        self.devices[slot_idx] = Some(entry);
        self.transports[slot_idx] = Some(dev.transport);
        self.had_transport[slot_idx] = true;
        Ok(())
    }

    /// Initializes and attaches a `virtio-mmio` v2 device (reset -> features ->
    /// `FEATURES_OK` -> `L0_SWIOTLB` split virtqueue(s) -> `DRIVER_OK`).
    #[allow(clippy::too_many_arguments)]
    pub fn attach_virtio_mmio_device<M, B>(
        &mut self,
        device_id: u16,
        capacity_sectors: u64,
        queue_size: u16,
        base_addr: u64,
        window_len: u64,
        map: &StaticPartitionMap,
        bus: &mut M,
        bounce_mem: &mut B,
    ) -> Result<(), BounceIoError>
    where
        M: MmioBus + ?Sized,
        B: BounceMem + ?Sized,
    {
        self.precheck_device_slot(device_id)?;
        let mut forbidden = [HpaRange::new(0, 0); 3 + MAX_PARTITIONS];
        let n = collect_forbidden_mmio_ranges(map, &mut forbidden);
        let dev = init_virtio_mmio_device(
            bus,
            &mut self.arena,
            bounce_mem,
            base_addr,
            window_len,
            queue_size,
            &forbidden[..n],
        )?;
        self.finish_attach(device_id, capacity_sectors, dev, bus, bounce_mem)
    }

    /// Initializes and attaches a modern `virtio-pci` device.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_virtio_pci_device<C, M, B>(
        &mut self,
        device_id: u16,
        capacity_sectors: u64,
        queue_size: u16,
        cfg: &C,
        bdf: PciBdf,
        bars: &[Option<PciBarWindow>; 6],
        map: &StaticPartitionMap,
        bus: &mut M,
        bounce_mem: &mut B,
    ) -> Result<(), BounceIoError>
    where
        C: PciConfigSpace + ?Sized,
        M: MmioBus + ?Sized,
        B: BounceMem + ?Sized,
    {
        self.precheck_device_slot(device_id)?;
        let mut forbidden = [HpaRange::new(0, 0); 3 + MAX_PARTITIONS];
        let n = collect_forbidden_mmio_ranges(map, &mut forbidden);
        let dev = init_virtio_pci_device(
            cfg,
            bdf,
            bars,
            bus,
            &mut self.arena,
            bounce_mem,
            queue_size,
            &forbidden[..n],
        )
        .map_err(|err| match err {
            BounceIoError::InvalidDevice { device_id: 0 } => {
                BounceIoError::InvalidDevice { device_id }
            }
            other => other,
        })?;
        self.finish_attach(device_id, capacity_sectors, dev, bus, bounce_mem)
    }

    /// Brings a previously aborted device back online strictly **after** all of
    /// its quarantined extents have been released via [`Self::mark_device_quiesced`].
    ///
    /// Refuses transport-backed devices whose transport was detached by
    /// [`Self::abort_device`] (callers must re-attach via `attach_virtio_*` so
    /// submissions can never enter a transport-less black hole).
    pub fn reonline_device(&mut self, device_id: u16) -> Result<(), BounceIoError> {
        if self.arena.has_quarantined_for_device(device_id) {
            return Err(BounceIoError::DeviceHasQuarantinedExtents { device_id });
        }
        let slot_idx = self
            .device_slot(device_id)
            .ok_or(BounceIoError::InvalidDevice { device_id })?;
        if self.had_transport[slot_idx] && self.transports[slot_idx].is_none() {
            return Err(BounceIoError::MissingTransport { device_id });
        }
        if let Some(dev) = self.devices[slot_idx].as_mut() {
            dev.online = true;
            return Ok(());
        }
        Err(BounceIoError::InvalidDevice { device_id })
    }

    /// Returns whether `device_id` is registered and currently online.
    #[must_use]
    pub fn is_device_online(&self, device_id: u16) -> bool {
        self.devices
            .iter()
            .flatten()
            .any(|d| d.device_id == device_id && d.online)
    }

    /// Returns the negotiated Virtio feature bitmask for `device_id`, if registered.
    #[must_use]
    pub fn device_negotiated_features(&self, device_id: u16) -> Option<u64> {
        self.devices
            .iter()
            .flatten()
            .find(|d| d.device_id == device_id)
            .map(|d| d.negotiated_features)
    }

    /// Returns the number of active in-flight requests.
    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.iter().filter(|e| e.is_some()).count()
    }

    /// Returns the number of active in-flight requests on `device_id`.
    #[must_use]
    pub fn device_in_flight_count(&self, device_id: u16) -> usize {
        self.in_flight
            .iter()
            .flatten()
            .filter(|e| e.device_id == device_id)
            .count()
    }

    /// Returns `true` if any quarantined `L0_SWIOTLB` extent is owned by `device_id`.
    #[must_use]
    pub fn has_quarantined_for_device(&self, device_id: u16) -> bool {
        self.arena.has_quarantined_for_device(device_id)
    }

    /// Returns `true` if any `L0_SWIOTLB` extent across all devices is quarantined.
    #[must_use]
    pub fn has_any_quarantined(&self) -> bool {
        self.arena.quarantined_extent_count() > 0
    }

    /// Returns `true` iff `device_id` has no in-flight bounce requests and no
    /// `InFlight` or `Quarantined` `L0_SWIOTLB` extents.
    #[must_use]
    pub fn is_device_quiesced(&self, device_id: u16) -> bool {
        self.device_in_flight_count(device_id) == 0
            && !self
                .arena
                .has_in_flight_or_quarantined_for_device(device_id)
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

    /// Returns `true` if `req_id` is currently in-flight OR sitting unpolled in
    /// the completion ring.
    fn is_req_id_live(&self, req_id: u64) -> bool {
        if self.in_flight_entry(req_id).is_some() {
            return true;
        }
        for i in 0..self.comp_count {
            let idx = (self.comp_head + i) % MAX_BOUNCE_COMPLETIONS;
            if self.comp_ring[idx].req_id == req_id {
                return true;
            }
        }
        false
    }

    /// Submits a single descriptor referencing a pre-allocated [`BounceExtent`].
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
        if let Some(dev_slot) = self.device_slot(sub.device_id) {
            if self.transports[dev_slot].is_some() {
                return Err(BounceIoError::MissingTransportBus {
                    device_id: sub.device_id,
                });
            }
        }
        if self.device_in_flight_count(sub.device_id) >= MAX_IN_FLIGHT_PER_DEVICE {
            return Err(BounceIoError::InFlightFull);
        }
        if self.in_flight_count() + self.comp_count >= MAX_BOUNCE_COMPLETIONS {
            return Err(BounceIoError::CompletionQueueFull);
        }
        if sub.len == 0 || sub.len > MAX_BOUNCE_TRANSFER_LEN {
            return Err(BounceIoError::InvalidDescriptor { index: 0 });
        }
        if self.is_req_id_live(sub.req_id) {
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
            validate_blk_lba_and_len(dev.capacity_sectors, sub.lba, sub.len, 0)?;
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
        self.arena
            .set_owner_device(sub.bounce_extent, sub.device_id)?;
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
            hdr_extent: None,
            status_extent: None,
            vq_index: None,
            vq_head: None,
        });
        Ok(())
    }

    /// Handles `P0Call::BounceIoSubmit { desc_gpa, count }` without an MMIO bus
    /// (stages validated bounce extents for manual/loopback completion).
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
        self.submit_inner::<P, B, NoopMmioBus>(
            map,
            caller_partition_id,
            desc_gpa,
            count,
            p0_mem,
            bounce_mem,
            None,
        )
    }

    /// Handles `P0Call::BounceIoSubmit { desc_gpa, count }` end-to-end: frames
    /// `virtio-blk` / `virtio-net` descriptor chains in `L0_SWIOTLB`, pushes
    /// them to the device's [`SplitVirtqueue`], and rings the MMIO doorbell
    /// (`write_u16` for Virtio-PCI, `write_u32` for Virtio-MMIO).
    ///
    /// **Doorbell-failure semantics:** If the doorbell write returns an error,
    /// the descriptor chain has already been published to `avail.ring` and
    /// remains tracked in `in_flight` (with its bounce extents kept `InFlight`
    /// so no DMA UAF or leak can occur). Callers should poll or call
    /// [`Self::abort_device`] before reusing `req_id` or the buffer.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_bounce_io_submit_with_bus<P, B, M>(
        &mut self,
        map: &StaticPartitionMap,
        caller_partition_id: u16,
        desc_gpa: u64,
        count: u16,
        p0_mem: &P,
        bounce_mem: &mut B,
        bus: &mut M,
    ) -> Result<usize, BounceIoError>
    where
        P: P0MemIo + ?Sized,
        B: BounceMem + ?Sized,
        M: MmioBus + ?Sized,
    {
        self.submit_inner(
            map,
            caller_partition_id,
            desc_gpa,
            count,
            p0_mem,
            bounce_mem,
            Some(bus),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_inner<P, B, M>(
        &mut self,
        map: &StaticPartitionMap,
        caller_partition_id: u16,
        desc_gpa: u64,
        count: u16,
        p0_mem: &P,
        bounce_mem: &mut B,
        mut bus: Option<&mut M>,
    ) -> Result<usize, BounceIoError>
    where
        P: P0MemIo + ?Sized,
        B: BounceMem + ?Sized,
        M: MmioBus + ?Sized,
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

        // Phase 1: Single-pass copy into service-owned scratch array via
        // volatile-zeroizing chunk buffer (scrubbed even on error returns).
        let mut raw = ZeroizingChunk::new();
        for i in 0..count_usize {
            let gpa = desc_gpa + (i * BOUNCE_DESC_WIRE_LEN) as u64;
            if let Err(err) = p0_mem.read_p0_bytes(gpa, &mut raw.0[..BOUNCE_DESC_WIRE_LEN]) {
                zeroize_desc_slice(&mut self.scratch_descs[..count_usize]);
                return Err(err.into());
            }
            let raw_desc: &[u8; BOUNCE_DESC_WIRE_LEN] = raw.0[..BOUNCE_DESC_WIRE_LEN]
                .try_into()
                .expect("exact wire length");
            self.scratch_descs[i] = decode_bounce_desc_le(raw_desc);
        }

        // Phase 2: Validate ALL descriptors before accepting ANY (all-or-nothing validation).
        let res = (|| -> Result<usize, BounceIoError> {
            for i in 0..count_usize {
                let desc = self.scratch_descs[i];
                desc.validate()
                    .map_err(|_| BounceIoError::InvalidDescriptor { index: i })?;
                let op = desc
                    .op_kind()
                    .map_err(|_| BounceIoError::InvalidDescriptor { index: i })?;
                let dev = self.lookup_online_device(desc.device_id).map_err(|_| {
                    BounceIoError::InvalidDevice {
                        device_id: desc.device_id,
                    }
                })?;
                if bus.is_none() {
                    if let Some(dev_slot) = self.device_slot(desc.device_id) {
                        if self.transports[dev_slot].is_some() {
                            return Err(BounceIoError::MissingTransportBus {
                                device_id: desc.device_id,
                            });
                        }
                    }
                }
                match (dev.kind, op) {
                    (UpstreamDeviceKind::Blk, BounceIoOp::Read | BounceIoOp::Write) => {
                        validate_blk_lba_and_len(
                            dev.capacity_sectors,
                            desc.lba,
                            desc.len as usize,
                            i,
                        )?;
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
                        });
                    }
                }
                if op != BounceIoOp::Flush {
                    let len = desc.len as usize;
                    if len > MAX_BOUNCE_TRANSFER_LEN {
                        return Err(BounceIoError::InvalidDescriptor { index: i });
                    }
                    let frame_size = SWIOTLB_FRAME_SIZE as usize;
                    let frames_needed = len
                        .checked_add(frame_size - 1)
                        .map(|v| v / frame_size)
                        .ok_or(BounceIoError::InvalidDescriptor { index: i })?;
                    if frames_needed > self.arena.total_frames() {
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
                if self.is_req_id_live(desc.req_id)
                    || self.scratch_descs[..i]
                        .iter()
                        .any(|prev| prev.req_id == desc.req_id)
                {
                    return Err(BounceIoError::DuplicateReqId {
                        req_id: desc.req_id,
                    });
                }
            }

            // Phase 3: Accept the longest prefix `[0, accepted)` fitting in slots,
            // reserved completion capacity, per-device cap, arena, and virtqueue.
            let mut accepted = 0usize;
            for i in 0..count_usize {
                let desc = self.scratch_descs[i];
                if self.in_flight_count() + self.comp_count >= MAX_BOUNCE_COMPLETIONS {
                    break;
                }
                if self.device_in_flight_count(desc.device_id) >= MAX_IN_FLIGHT_PER_DEVICE {
                    break;
                }
                let Some(slot_idx) = self.in_flight.iter().position(|s| s.is_none()) else {
                    break;
                };
                let dev_slot = match self.device_slot(desc.device_id) {
                    Some(s) => s,
                    None => break,
                };
                let op = desc.op_kind().expect("validated above");
                let direction = BounceDirection::for_op(op);
                let len = desc.len as usize;
                let has_transport = self.transports[dev_slot].is_some();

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
                        if let Err(err) =
                            copy_p0_to_bounce(p0_mem, bounce_mem, desc.buf_gpa, &ext, len)
                        {
                            self.free_or_count_wipe_err(ext, bounce_mem);
                            if accepted == 0 {
                                return Err(err);
                            }
                            break;
                        }
                    }
                    let _ = self.arena.set_owner_device(ext, desc.device_id);
                    Some(ext)
                };

                // If a virtio transport is attached, frame & push the chain and ring doorbell.
                let mut hdr_extent = None;
                let mut status_extent = None;
                let mut vq_head = None;

                if has_transport {
                    let dev_kind = self.transports[dev_slot].as_ref().unwrap().kind;
                    let mut segs = [VirtqSegment {
                        hpa: 0,
                        len: 0,
                        device_writable: false,
                    }; 3];
                    let seg_count = match (dev_kind, op) {
                        (
                            UpstreamDeviceKind::Blk,
                            BounceIoOp::Read | BounceIoOp::Write | BounceIoOp::Flush,
                        ) => {
                            let hdr =
                                match self.arena.alloc_extent(VIRTIO_BLK_REQ_HDR_LEN, bounce_mem) {
                                    Ok(h) => h,
                                    Err(BounceIoError::OutOfBounceSpace) => {
                                        if let Some(ext) = extent {
                                            self.free_or_count_wipe_err(ext, bounce_mem);
                                        }
                                        break;
                                    }
                                    Err(err) => {
                                        if let Some(ext) = extent {
                                            self.free_or_count_wipe_err(ext, bounce_mem);
                                        }
                                        if accepted == 0 {
                                            return Err(err);
                                        }
                                        break;
                                    }
                                };
                            let st = match self.arena.alloc_extent(1, bounce_mem) {
                                Ok(s) => s,
                                Err(BounceIoError::OutOfBounceSpace) => {
                                    self.free_or_count_wipe_err(hdr, bounce_mem);
                                    if let Some(ext) = extent {
                                        self.free_or_count_wipe_err(ext, bounce_mem);
                                    }
                                    break;
                                }
                                Err(err) => {
                                    self.free_or_count_wipe_err(hdr, bounce_mem);
                                    if let Some(ext) = extent {
                                        self.free_or_count_wipe_err(ext, bounce_mem);
                                    }
                                    if accepted == 0 {
                                        return Err(err);
                                    }
                                    break;
                                }
                            };
                            let req_type = match op {
                                BounceIoOp::Read => VIRTIO_BLK_T_IN,
                                BounceIoOp::Write => VIRTIO_BLK_T_OUT,
                                BounceIoOp::Flush => VIRTIO_BLK_T_FLUSH,
                                _ => unreachable!(),
                            };
                            let hdr_bytes = encode_blk_req_header_le(req_type, desc.lba);
                            if bounce_mem
                                .write_swiotlb(hdr.swiotlb_offset(), &hdr_bytes)
                                .is_err()
                                || bounce_mem
                                    .write_swiotlb(st.swiotlb_offset(), &[VIRTIO_BLK_S_UNINIT])
                                    .is_err()
                            {
                                self.free_or_count_wipe_err(st, bounce_mem);
                                self.free_or_count_wipe_err(hdr, bounce_mem);
                                if let Some(ext) = extent {
                                    self.free_or_count_wipe_err(ext, bounce_mem);
                                }
                                if accepted == 0 {
                                    return Err(BounceIoError::MemIo(HvStatus::Eio));
                                }
                                break;
                            }
                            let _ = self.arena.set_owner_device(hdr, desc.device_id);
                            let _ = self.arena.set_owner_device(st, desc.device_id);
                            hdr_extent = Some(hdr);
                            status_extent = Some(st);

                            // Strict readable-before-writable order (Virtio 1.2 §2.6.4).
                            segs[0] = VirtqSegment {
                                hpa: hdr.hpa,
                                len: VIRTIO_BLK_REQ_HDR_LEN as u32,
                                device_writable: false,
                            };
                            if let Some(ext) = extent {
                                segs[1] = VirtqSegment {
                                    hpa: ext.hpa,
                                    len: len as u32,
                                    device_writable: op == BounceIoOp::Read,
                                };
                                segs[2] = VirtqSegment {
                                    hpa: st.hpa,
                                    len: 1,
                                    device_writable: true,
                                };
                                3
                            } else {
                                segs[1] = VirtqSegment {
                                    hpa: st.hpa,
                                    len: 1,
                                    device_writable: true,
                                };
                                2
                            }
                        }
                        (UpstreamDeviceKind::Net, BounceIoOp::NetTx | BounceIoOp::NetRx) => {
                            let ext = extent.expect("net op always has data extent");
                            segs[0] = VirtqSegment {
                                hpa: ext.hpa,
                                len: len as u32,
                                device_writable: op == BounceIoOp::NetRx,
                            };
                            1
                        }
                        _ => unreachable!(),
                    };

                    let q_idx: u16 = if op == BounceIoOp::NetTx {
                        VIRTIO_NET_TX_QUEUE
                    } else {
                        VIRTIO_NET_RX_QUEUE
                    };
                    let push_res = {
                        let tr = self.transports[dev_slot].as_mut().unwrap();
                        if q_idx == VIRTIO_NET_TX_QUEUE {
                            match tr.tx_queue.as_mut() {
                                Some(q) => {
                                    q.push_chain(&self.arena, &segs[..seg_count], bounce_mem)
                                }
                                None => Err(BounceIoError::MissingTransport {
                                    device_id: desc.device_id,
                                }),
                            }
                        } else {
                            tr.queue
                                .push_chain(&self.arena, &segs[..seg_count], bounce_mem)
                        }
                    };
                    let head = match push_res {
                        Ok(h) => h,
                        Err(BounceIoError::QueueFull) => {
                            if let Some(st) = status_extent {
                                self.free_or_count_wipe_err(st, bounce_mem);
                            }
                            if let Some(hdr) = hdr_extent {
                                self.free_or_count_wipe_err(hdr, bounce_mem);
                            }
                            if let Some(ext) = extent {
                                self.free_or_count_wipe_err(ext, bounce_mem);
                            }
                            break;
                        }
                        Err(err) => {
                            if let Some(st) = status_extent {
                                self.free_or_count_wipe_err(st, bounce_mem);
                            }
                            if let Some(hdr) = hdr_extent {
                                self.free_or_count_wipe_err(hdr, bounce_mem);
                            }
                            if let Some(ext) = extent {
                                self.free_or_count_wipe_err(ext, bounce_mem);
                            }
                            if accepted == 0 {
                                return Err(err);
                            }
                            break;
                        }
                    };
                    vq_head = Some(head);
                    let notify_res = if let Some(b) = bus.as_deref_mut() {
                        let tr = self.transports[dev_slot].as_ref().unwrap();
                        let notify_addr = if q_idx == VIRTIO_NET_TX_QUEUE {
                            tr.tx_notify_addr.unwrap_or(tr.notify_addr)
                        } else {
                            tr.notify_addr
                        };
                        match tr.notify_width {
                            VirtioNotifyWidth::U16 => b.write_u16(notify_addr, q_idx),
                            VirtioNotifyWidth::U32 => b.write_u32(notify_addr, u32::from(q_idx)),
                        }
                    } else {
                        Ok(())
                    };
                    // Transition all owned extents to InFlight and record the entry
                    // BEFORE propagating any doorbell error: `avail.idx` is already
                    // published, so a polling device may execute this chain even if
                    // the notify write failed. Keeping it tracked prevents UAF/leaks.
                    if let Some(hdr) = hdr_extent {
                        let _ = self.arena.mark_in_flight(hdr);
                    }
                    if let Some(st) = status_extent {
                        let _ = self.arena.mark_in_flight(st);
                    }
                    if let Some(ext) = extent {
                        let _ = self.arena.mark_in_flight(ext);
                    }
                    self.in_flight[slot_idx] = Some(InFlightBounceEntry {
                        req_id: desc.req_id,
                        device_id: desc.device_id,
                        op,
                        direction,
                        p0_buf_gpa: desc.buf_gpa,
                        len,
                        lba: desc.lba,
                        extent,
                        hdr_extent,
                        status_extent,
                        vq_index: Some(q_idx),
                        vq_head,
                    });
                    if let Err(err) = notify_res {
                        return Err(BounceIoError::MemIo(err));
                    }
                    accepted += 1;
                    continue;
                }

                // Transport-less path: transition owned extents to InFlight and record.
                if let Some(hdr) = hdr_extent {
                    let _ = self.arena.mark_in_flight(hdr);
                }
                if let Some(st) = status_extent {
                    let _ = self.arena.mark_in_flight(st);
                }
                if let Some(ext) = extent {
                    let _ = self.arena.mark_in_flight(ext);
                }

                self.in_flight[slot_idx] = Some(InFlightBounceEntry {
                    req_id: desc.req_id,
                    device_id: desc.device_id,
                    op,
                    direction,
                    p0_buf_gpa: desc.buf_gpa,
                    len,
                    lba: desc.lba,
                    extent,
                    hdr_extent,
                    status_extent,
                    vq_index: None,
                    vq_head,
                });
                accepted += 1;
            }
            Ok(accepted)
        })();

        zeroize_desc_slice(&mut self.scratch_descs[..count_usize]);
        res
    }

    /// Polls up to `max_comps` completed chains from `device_id`'s attached
    /// virtqueue(s) (queue `0` for `virtio-blk`; queue `0` RX and queue `1` TX
    /// for `virtio-net`), validates status/length, performs single bounded
    /// copy-out into Partition 0 RAM for `FromDevice` ops, zeroizes and frees
    /// header/data/status bounce extents, and enqueues [`BounceIoComp`].
    ///
    /// **Fail-closed:** On any virtqueue protocol violation (`InvalidUsedIdx`,
    /// `InvalidUsedDescId`, `UsedLenExceedsBuffer`, or mismatched
    /// `(queue_idx, head_desc)`), immediately calls [`Self::abort_device`]
    /// (offline + quarantine all extents and rings + fail pending requests with
    /// `Eio`) and returns the error.
    pub fn poll_upstream_completions<P, B>(
        &mut self,
        device_id: u16,
        max_comps: usize,
        p0_mem: &mut P,
        bounce_mem: &mut B,
    ) -> Result<usize, BounceIoError>
    where
        P: P0MemIo + ?Sized,
        B: BounceMem + ?Sized,
    {
        let dev_slot = self
            .device_slot(device_id)
            .ok_or(BounceIoError::InvalidDevice { device_id })?;
        let mut polled = 0usize;
        while polled < max_comps {
            let Some(transport) = self.transports[dev_slot].as_mut() else {
                break;
            };
            let dev_kind = transport.kind;
            let q0_res = transport.queue.pop_used(bounce_mem);
            let popped = match q0_res {
                Ok(Some(used)) => Some((VIRTIO_NET_RX_QUEUE, used)),
                Ok(None) => {
                    if let Some(tx_q) = transport.tx_queue.as_mut() {
                        match tx_q.pop_used(bounce_mem) {
                            Ok(Some(used)) => Some((VIRTIO_NET_TX_QUEUE, used)),
                            Ok(None) => None,
                            Err(err) => {
                                self.abort_device(device_id);
                                return Err(err);
                            }
                        }
                    } else {
                        None
                    }
                }
                Err(err) => {
                    self.abort_device(device_id);
                    return Err(err);
                }
            };
            let Some((q_idx, used)) = popped else {
                break;
            };

            let Some(slot_idx) = self.in_flight.iter().position(|e| {
                e.is_some_and(|x| {
                    x.device_id == device_id
                        && x.vq_index == Some(q_idx)
                        && x.vq_head == Some(used.head_desc)
                })
            }) else {
                self.abort_device(device_id);
                return Err(BounceIoError::InvalidUsedDescId {
                    id: u32::from(used.head_desc),
                });
            };
            let entry = self.in_flight[slot_idx].take().expect("checked present");

            let (final_status, final_bytes) = match dev_kind {
                UpstreamDeviceKind::Blk => {
                    let mut st_byte = [VIRTIO_BLK_S_UNINIT];
                    let st_ok = entry.status_extent.is_some_and(|st| {
                        bounce_mem
                            .read_swiotlb(st.swiotlb_offset(), &mut st_byte)
                            .is_ok()
                    });
                    if !st_ok || used.bytes_written == 0 {
                        (HvStatus::Eio, 0)
                    } else {
                        match st_byte[0] {
                            VIRTIO_BLK_S_OK => match entry.op {
                                BounceIoOp::Read => {
                                    // Strict short-read check (Virtio 1.2 §5.2.6):
                                    // must have written all `entry.len` payload bytes plus 1 B status.
                                    if used.bytes_written < (entry.len as u32) + 1 {
                                        (HvStatus::Eio, 0)
                                    } else if let Some(ext) = entry.extent {
                                        match copy_bounce_to_p0(
                                            bounce_mem,
                                            p0_mem,
                                            &ext,
                                            entry.p0_buf_gpa,
                                            entry.len,
                                        ) {
                                            Ok(()) => (HvStatus::Ok, entry.len as u32),
                                            Err(_) => (HvStatus::Eio, 0),
                                        }
                                    } else {
                                        (HvStatus::Eio, 0)
                                    }
                                }
                                BounceIoOp::Write => (HvStatus::Ok, entry.len as u32),
                                BounceIoOp::Flush => (HvStatus::Ok, 0),
                                _ => (HvStatus::Eio, 0),
                            },
                            VIRTIO_BLK_S_UNSUPP => (HvStatus::Enosys, 0),
                            _ => (HvStatus::Eio, 0),
                        }
                    }
                }
                UpstreamDeviceKind::Net => match entry.op {
                    BounceIoOp::NetTx => (HvStatus::Ok, entry.len as u32),
                    BounceIoOp::NetRx => {
                        let rx_len = used.bytes_written as usize;
                        if rx_len > entry.len {
                            (HvStatus::Eio, 0)
                        } else if let Some(ext) = entry.extent {
                            match copy_bounce_to_p0(
                                bounce_mem,
                                p0_mem,
                                &ext,
                                entry.p0_buf_gpa,
                                rx_len,
                            ) {
                                Ok(()) => (HvStatus::Ok, rx_len as u32),
                                Err(_) => (HvStatus::Eio, 0),
                            }
                        } else {
                            (HvStatus::Eio, 0)
                        }
                    }
                    _ => (HvStatus::Eio, 0),
                },
            };

            if let Some(ext) = entry.extent {
                let _ = self.arena.mark_completed(ext);
                self.free_or_count_wipe_err(ext, bounce_mem);
            }
            if let Some(hdr) = entry.hdr_extent {
                let _ = self.arena.mark_completed(hdr);
                self.free_or_count_wipe_err(hdr, bounce_mem);
            }
            if let Some(st) = entry.status_extent {
                let _ = self.arena.mark_completed(st);
                self.free_or_count_wipe_err(st, bounce_mem);
            }

            self.push_completion(BounceIoComp {
                req_id: entry.req_id,
                status: final_status as u32,
                bytes_done: final_bytes,
            })?;
            polled += 1;
        }
        Ok(polled)
    }

    /// Completes an in-flight bounce request directly (for transport-less or
    /// unit-test loopback completion).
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
        if let Some(hdr) = entry.hdr_extent {
            let _ = self.arena.mark_completed(hdr);
            self.free_or_count_wipe_err(hdr, bounce_mem);
        }
        if let Some(st) = entry.status_extent {
            let _ = self.arena.mark_completed(st);
            self.free_or_count_wipe_err(st, bounce_mem);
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

    /// Aborts all in-flight requests on `device_id` (reset/timeout):
    /// - Takes `device_id` **offline** so no new submissions are accepted until
    ///   re-attach via `attach_virtio_*` (or [`Self::reonline_device`] for
    ///   transport-less devices) after quiesce.
    /// - Quarantines every in-flight data/header/status extent and attached
    ///   RX/TX virtqueue ring extents tagged with `owner_device = Some(device_id)`.
    /// - Enqueues `HvStatus::Eio` completions (guaranteed to fit because
    ///   completion capacity was reserved at submit time).
    ///
    /// Prefer [`Self::abort_device_with_bus`] when an `MmioBus` is available so
    /// hardware reset (`status = 0`) is written and verified immediately.
    pub fn abort_device(&mut self, device_id: u16) -> usize {
        if let Some(dev_slot) = self.device_slot(device_id) {
            if let Some(dev) = self.devices[dev_slot].as_mut() {
                dev.online = false;
            }
            if let Some(transport) = self.transports[dev_slot].as_mut() {
                let _ = transport.queue.quarantine_ring(&mut self.arena, device_id);
                if let Some(tx_q) = transport.tx_queue.as_mut() {
                    let _ = tx_q.quarantine_ring(&mut self.arena, device_id);
                }
            }
            self.transports[dev_slot] = None;
        }
        let mut aborted = 0usize;
        for i in 0..MAX_IN_FLIGHT_BOUNCE {
            let Some(entry) = self.in_flight[i] else {
                continue;
            };
            if entry.device_id != device_id {
                continue;
            }
            self.in_flight[i] = None;
            if let Some(ext) = entry.extent {
                let _ = self.arena.quarantine_for_device(ext, device_id);
            }
            if let Some(hdr) = entry.hdr_extent {
                let _ = self.arena.quarantine_for_device(hdr, device_id);
            }
            if let Some(st) = entry.status_extent {
                let _ = self.arena.quarantine_for_device(st, device_id);
            }
            let _ = self.push_completion(BounceIoComp {
                req_id: entry.req_id,
                status: HvStatus::Eio as u32,
                bytes_done: 0,
            });
            aborted += 1;
        }
        aborted
    }

    /// Writes `VIRTIO_STATUS_RESET` (`0`) to `device_id`'s status register,
    /// verifies read-back == `0`, and invokes [`Self::abort_device`].
    ///
    /// Returns `(aborted_in_flight_count, reset_confirmed)`. Callers may call
    /// [`Self::mark_device_quiesced`] once `reset_confirmed` is `true` (or
    /// after out-of-band DMA quiesce confirmation), then re-attach with
    /// `attach_virtio_*`.
    pub fn abort_device_with_bus<M: MmioBus + ?Sized>(
        &mut self,
        device_id: u16,
        bus: &mut M,
    ) -> (usize, bool) {
        let reset_confirmed = if let Some(dev_slot) = self.device_slot(device_id) {
            if let Some(tr) = self.transports[dev_slot].as_ref() {
                match tr.notify_width {
                    VirtioNotifyWidth::U16 => {
                        bus.write_u8(tr.status_addr, VIRTIO_STATUS_RESET).is_ok()
                            && bus.read_u8(tr.status_addr) == Some(0)
                    }
                    VirtioNotifyWidth::U32 => {
                        bus.write_u32(tr.status_addr, u32::from(VIRTIO_STATUS_RESET))
                            .is_ok()
                            && bus.read_u32(tr.status_addr) == Some(0)
                    }
                }
            } else {
                false
            }
        } else {
            false
        };
        let aborted = self.abort_device(device_id);
        (aborted, reset_confirmed)
    }

    /// Releases quarantined bounce extents belonging to `device_id` after
    /// upstream DMA quiesce is confirmed, zeroizing every byte before returning
    /// frames to the free pool. Iterates strictly in place with O(1) stack usage.
    pub fn mark_device_quiesced<B: BounceMem + ?Sized>(
        &mut self,
        device_id: u16,
        bounce_mem: &mut B,
    ) -> usize {
        let mut released = 0usize;
        for i in 0..MAX_BOUNCE_EXTENTS {
            let entry = self.arena.extents[i];
            if entry.state == BounceSlotState::Quarantined && entry.owner_device == Some(device_id)
            {
                let hpa = self.arena.swiotlb.base + (entry.start_frame as u64) * SWIOTLB_FRAME_SIZE;
                let ext = BounceExtent {
                    index: i as u16,
                    generation: entry.generation,
                    start_frame: entry.start_frame,
                    frame_count: entry.frame_count,
                    hpa,
                    byte_len: entry.byte_len,
                };
                if self.arena.release_quarantined(ext, bounce_mem).is_ok() {
                    released += 1;
                } else {
                    self.wipe_failures = self.wipe_failures.saturating_add(1);
                }
            }
        }
        released
    }

    fn device_slot(&self, device_id: u16) -> Option<usize> {
        self.devices
            .iter()
            .position(|s| s.is_some_and(|d| d.device_id == device_id))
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

/// [`P0ExtensionHandler`] adapter carrying an [`MmioBus`] so
/// `P0Call::BounceIoSubmit` pushes descriptor chains + rings doorbells and
/// `P0Call::BounceIoPoll` harvests upstream completions across all attached
/// devices before draining completions to Partition 0.
pub struct BounceIoBusExtHandler<
    'a,
    P: P0MemIo + ?Sized,
    B: BounceMem + ?Sized,
    M: MmioBus + ?Sized,
> {
    service: &'a mut BounceIoService,
    map: &'a StaticPartitionMap,
    p0_mem: &'a mut P,
    bounce_mem: &'a mut B,
    bus: &'a mut M,
}

impl<'a, P: P0MemIo + ?Sized, B: BounceMem + ?Sized, M: MmioBus + ?Sized>
    BounceIoBusExtHandler<'a, P, B, M>
{
    /// Creates a bus-backed extension handler driving upstream virtio queues.
    pub fn new(
        service: &'a mut BounceIoService,
        map: &'a StaticPartitionMap,
        p0_mem: &'a mut P,
        bounce_mem: &'a mut B,
        bus: &'a mut M,
    ) -> Self {
        Self {
            service,
            map,
            p0_mem,
            bounce_mem,
            bus,
        }
    }
}

impl<P: P0MemIo + ?Sized, B: BounceMem + ?Sized, M: MmioBus + ?Sized> P0ExtensionHandler
    for BounceIoBusExtHandler<'_, P, B, M>
{
    fn handle_extension(&mut self, _worker_id: u16, call: P0Call) -> Option<HypercallResult> {
        match call {
            P0Call::BounceIoSubmit { desc_gpa, count } => {
                match self.service.handle_bounce_io_submit_with_bus(
                    self.map,
                    0, // caller_partition_id already verified == 0 by dispatch_p0_call
                    desc_gpa,
                    count,
                    self.p0_mem,
                    self.bounce_mem,
                    self.bus,
                ) {
                    Ok(n) => Some(HypercallResult::with_outputs(HvStatus::Ok, n as u64, 0, 0)),
                    Err(err) => Some(HypercallResult::status(err.into())),
                }
            }
            P0Call::BounceIoPoll { comp_gpa, cap } => {
                // Harvest pending upstream completions across attached devices before draining.
                for slot in 0..MAX_BOUNCE_DEVICES {
                    let Some(dev) = self.service.devices[slot] else {
                        continue;
                    };
                    if self.service.transports[slot].is_some() {
                        let _ = self.service.poll_upstream_completions(
                            dev.device_id,
                            usize::from(cap).max(1),
                            self.p0_mem,
                            self.bounce_mem,
                        );
                    }
                }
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
    index: usize,
) -> Result<(), BounceIoError> {
    if len == 0
        || len > MAX_BOUNCE_TRANSFER_LEN
        || !(len as u64).is_multiple_of(VIRTIO_BLK_SECTOR_SIZE)
    {
        return Err(BounceIoError::InvalidDescriptor { index });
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
    let mut chunk = ZeroizingChunk::new();
    let dst_base = extent.swiotlb_offset();
    let mut copied = 0usize;
    while copied < len {
        let take = (len - copied).min(COPY_CHUNK_LEN);
        p0_mem.read_p0_bytes(src_gpa + copied as u64, &mut chunk.0[..take])?;
        bounce_mem.write_swiotlb(dst_base + copied, &chunk.0[..take])?;
        copied += take;
    }
    Ok(())
}

fn copy_bounce_to_p0<B: BounceMem + ?Sized, P: P0MemIo + ?Sized>(
    bounce_mem: &B,
    p0_mem: &mut P,
    extent: &BounceExtent,
    dst_gpa: u64,
    len: usize,
) -> Result<(), BounceIoError> {
    let mut chunk = ZeroizingChunk::new();
    let src_base = extent.swiotlb_offset();
    let mut copied = 0usize;
    while copied < len {
        let take = (len - copied).min(COPY_CHUNK_LEN);
        // Single bounded read from L0-writable bounce memory into private stack chunk.
        bounce_mem.read_swiotlb(src_base + copied, &mut chunk.0[..take])?;
        p0_mem.write_p0_bytes(dst_gpa + copied as u64, &chunk.0[..take])?;
        copied += take;
    }
    Ok(())
}

// ============================================================================
// Upstream Virtio Discovery, Init & Transport (Virtio 1.2 §2.7, §3.1, §4.1, §4.2)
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

/// Negotiates upstream `virtio-net` features (requiring `VIRTIO_F_VERSION_1`,
/// retaining `VIRTIO_NET_F_CSUM` when offered, and gating
/// `VIRTIO_NET_F_HOST_TSO4` on `VIRTIO_NET_F_CSUM` per Virtio 1.2 §5.1.3.1).
pub const fn negotiate_upstream_net_features(offered: u64) -> Result<u64, BounceIoError> {
    if (offered & VIRTIO_F_VERSION_1) == 0 {
        return Err(BounceIoError::MissingVersion1Feature);
    }
    let mut features = VIRTIO_F_VERSION_1;
    if (offered & VIRTIO_NET_F_CSUM) != 0 {
        features |= VIRTIO_NET_F_CSUM;
        if (offered & VIRTIO_NET_F_HOST_TSO4) != 0 {
            features |= VIRTIO_NET_F_HOST_TSO4;
        }
    }
    Ok(features)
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

/// Abstract MMIO register bus for host-testable `virtio-mmio` / `virtio-pci`
/// probing, initialization, and doorbells.
pub trait MmioBus {
    /// Reads an 8-bit register at physical address `addr`.
    fn read_u8(&self, addr: u64) -> Option<u8> {
        let aligned = addr & !3;
        let shift = ((addr & 3) * 8) as u32;
        Some((self.read_u32(aligned)? >> shift) as u8)
    }
    /// Writes an 8-bit register at physical address `addr`.
    fn write_u8(&mut self, addr: u64, val: u8) -> Result<(), HvStatus> {
        let aligned = addr & !3;
        let shift = ((addr & 3) * 8) as u32;
        let cur = self.read_u32(aligned).ok_or(HvStatus::Eio)?;
        let next = (cur & !(0xFFu32 << shift)) | (u32::from(val) << shift);
        self.write_u32(aligned, next)
    }
    /// Reads a 16-bit little-endian register at physical address `addr`.
    fn read_u16(&self, addr: u64) -> Option<u16> {
        let aligned = addr & !3;
        let shift = ((addr & 2) * 8) as u32;
        Some((self.read_u32(aligned)? >> shift) as u16)
    }
    /// Writes a 16-bit little-endian register at physical address `addr`.
    fn write_u16(&mut self, addr: u64, val: u16) -> Result<(), HvStatus> {
        let aligned = addr & !3;
        let shift = ((addr & 2) * 8) as u32;
        let cur = self.read_u32(aligned).ok_or(HvStatus::Eio)?;
        let next = (cur & !(0xFFFFu32 << shift)) | (u32::from(val) << shift);
        self.write_u32(aligned, next)
    }
    /// Reads a 32-bit register at physical address `addr`.
    fn read_u32(&self, addr: u64) -> Option<u32>;
    /// Writes a 32-bit register at physical address `addr`.
    fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), HvStatus>;
}

struct NoopMmioBus;
impl MmioBus for NoopMmioBus {
    fn read_u32(&self, _addr: u64) -> Option<u32> {
        None
    }
    fn write_u32(&mut self, _addr: u64, _val: u32) -> Result<(), HvStatus> {
        Err(HvStatus::Enosys)
    }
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
    /// Base physical address (must be nonzero).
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

/// Initialized upstream virtio device ready to attach to [`BounceIoService`].
pub struct InitializedVirtioDevice {
    /// Device kind (`Blk` or `Net`).
    pub kind: UpstreamDeviceKind,
    /// Negotiated Virtio feature bits.
    pub negotiated_features: u64,
    /// Queue + doorbell coordinates.
    pub transport: VirtioDeviceTransport,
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

/// Probes one PCI function deriving `forbidden_ranges` directly from `map`.
pub fn discover_virtio_pci_device_for_map<C: PciConfigSpace + ?Sized>(
    cfg: &C,
    bdf: PciBdf,
    bars: &[Option<PciBarWindow>; 6],
    map: &StaticPartitionMap,
) -> Result<Option<DiscoveredVirtioDevice>, BounceIoError> {
    let mut forbidden = [HpaRange::new(0, 0); 3 + MAX_PARTITIONS];
    let n = collect_forbidden_mmio_ranges(map, &mut forbidden);
    discover_virtio_pci_device(cfg, bdf, bars, &forbidden[..n])
}

/// Probes one PCI function for a modern `virtio-blk` or `virtio-net` device,
/// validating capability alignment, cycles, first-wins duplicate handling, BAR
/// bounds, and disjointness from `forbidden_ranges`.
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
        // Standard PCI capability header is 2 bytes (cap_id, next_ptr).
        if (cap_ptr as usize) + 2 > 256 {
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
            if (off as usize) + 5 > 256 {
                return Err(BounceIoError::MalformedPciCapability);
            }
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
                // Virtio 1.2 §4.1.4: when multiple capabilities share a cfg_type, use the first.
                match cfg_type {
                    VIRTIO_PCI_CAP_COMMON_CFG if common_cfg.is_none() => {
                        if !cap_offset.is_multiple_of(4)
                            || cap_length < VIRTIO_PCI_COMMON_CFG_MIN_LEN
                        {
                            return Err(BounceIoError::MalformedPciCapability);
                        }
                        common_cfg = Some(region);
                    }
                    VIRTIO_PCI_CAP_NOTIFY_CFG if notify_cfg.is_none() => {
                        if cap_len < 20
                            || (off as usize) + 20 > 256
                            || cap_length < VIRTIO_PCI_NOTIFY_CFG_MIN_LEN
                        {
                            return Err(BounceIoError::MalformedPciCapability);
                        }
                        let multiplier = cfg
                            .read_u32(bdf, off + 16)
                            .ok_or(BounceIoError::MalformedPciCapability)?;
                        notify_cfg = Some((region, multiplier));
                    }
                    VIRTIO_PCI_CAP_ISR_CFG if isr_cfg.is_none() => {
                        if cap_length < VIRTIO_PCI_ISR_CFG_MIN_LEN {
                            return Err(BounceIoError::MalformedPciCapability);
                        }
                        isr_cfg = Some(region);
                    }
                    VIRTIO_PCI_CAP_DEVICE_CFG if device_cfg.is_none() => {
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

#[allow(clippy::too_many_arguments)]
fn cleanup_failed_virtio_transport<M, B>(
    arena: &mut BounceArena,
    bounce_mem: &mut B,
    bus: &mut M,
    status_addr: u64,
    notify_width: VirtioNotifyWidth,
    mut queue: SplitVirtqueue,
    mut tx_queue: Option<SplitVirtqueue>,
    owner_device: Option<u16>,
) where
    M: MmioBus + ?Sized,
    B: BounceMem + ?Sized,
{
    let reset_confirmed = match notify_width {
        VirtioNotifyWidth::U16 => {
            bus.write_u8(status_addr, VIRTIO_STATUS_RESET).is_ok()
                && bus.read_u8(status_addr) == Some(0)
        }
        VirtioNotifyWidth::U32 => {
            bus.write_u32(status_addr, u32::from(VIRTIO_STATUS_RESET))
                .is_ok()
                && bus.read_u32(status_addr) == Some(0)
        }
    };
    let rx_ring = queue.ring_extent();
    let rx_quar = if let Some(dev_id) = owner_device {
        queue.quarantine_ring(arena, dev_id).is_ok()
    } else {
        arena.quarantine(rx_ring).is_ok()
    };
    if reset_confirmed && rx_quar {
        let _ = queue.release_ring(arena, bounce_mem);
    }
    if let Some(mut tx_q) = tx_queue.take() {
        let tx_ring = tx_q.ring_extent();
        let tx_quar = if let Some(dev_id) = owner_device {
            tx_q.quarantine_ring(arena, dev_id).is_ok()
        } else {
            arena.quarantine(tx_ring).is_ok()
        };
        if reset_confirmed && tx_quar {
            let _ = tx_q.release_ring(arena, bounce_mem);
        }
    }
}

fn program_mmio_queue<M: MmioBus + ?Sized>(
    bus: &mut M,
    base_addr: u64,
    q_idx: u16,
    queue_size: u16,
    queue: &SplitVirtqueue,
) -> Result<(), BounceIoError> {
    let desc = queue.desc_hpa();
    let avail = queue.avail_hpa();
    let used = queue.used_hpa();
    bus.write_u32(base_addr + VIRTIO_MMIO_REG_QUEUE_SEL, u32::from(q_idx))?;
    bus.write_u32(base_addr + VIRTIO_MMIO_REG_QUEUE_NUM, u32::from(queue_size))?;
    bus.write_u32(base_addr + VIRTIO_MMIO_REG_QUEUE_DESC_LOW, desc as u32)?;
    bus.write_u32(
        base_addr + VIRTIO_MMIO_REG_QUEUE_DESC_HIGH,
        (desc >> 32) as u32,
    )?;
    bus.write_u32(base_addr + VIRTIO_MMIO_REG_QUEUE_AVAIL_LOW, avail as u32)?;
    bus.write_u32(
        base_addr + VIRTIO_MMIO_REG_QUEUE_AVAIL_HIGH,
        (avail >> 32) as u32,
    )?;
    bus.write_u32(base_addr + VIRTIO_MMIO_REG_QUEUE_USED_LOW, used as u32)?;
    bus.write_u32(
        base_addr + VIRTIO_MMIO_REG_QUEUE_USED_HIGH,
        (used >> 32) as u32,
    )?;
    bus.write_u32(base_addr + VIRTIO_MMIO_REG_QUEUE_READY, 1)?;
    Ok(())
}

/// Performs the full Virtio 1.2 §3.1.1 initialization sequence for a
/// `virtio-mmio` v2 device and binds queue `0` (and queue `1` TX for
/// `virtio-net` per Virtio 1.2 §5.1.2) strictly inside `L0_SWIOTLB`.
pub fn init_virtio_mmio_device<M, B>(
    bus: &mut M,
    arena: &mut BounceArena,
    bounce_mem: &mut B,
    base_addr: u64,
    window_len: u64,
    queue_size: u16,
    forbidden_ranges: &[HpaRange],
) -> Result<InitializedVirtioDevice, BounceIoError>
where
    M: MmioBus + ?Sized,
    B: BounceMem + ?Sized,
{
    let discovered = probe_virtio_mmio_device(bus, base_addr, window_len, forbidden_ranges)?;
    let status_addr = base_addr + VIRTIO_MMIO_REG_STATUS;
    // 1. Reset and verify reset readback == 0.
    bus.write_u32(status_addr, u32::from(VIRTIO_STATUS_RESET))?;
    if bus.read_u32(status_addr).unwrap_or(1) != 0 {
        return Err(BounceIoError::DeviceInitFailed);
    }
    // 2. ACKNOWLEDGE | DRIVER.
    let mut status = u32::from(VIRTIO_STATUS_ACKNOWLEDGE);
    bus.write_u32(status_addr, status)?;
    status |= u32::from(VIRTIO_STATUS_DRIVER);
    bus.write_u32(status_addr, status)?;

    // 3. Feature negotiation.
    bus.write_u32(base_addr + VIRTIO_MMIO_REG_DEV_FEATURES_SEL, 0)?;
    let feat_lo = bus
        .read_u32(base_addr + VIRTIO_MMIO_REG_DEV_FEATURES)
        .ok_or(BounceIoError::DeviceInitFailed)?;
    bus.write_u32(base_addr + VIRTIO_MMIO_REG_DEV_FEATURES_SEL, 1)?;
    let feat_hi = bus
        .read_u32(base_addr + VIRTIO_MMIO_REG_DEV_FEATURES)
        .ok_or(BounceIoError::DeviceInitFailed)?;
    let offered = u64::from(feat_lo) | (u64::from(feat_hi) << 32);
    let negotiated = match discovered.kind {
        UpstreamDeviceKind::Blk => negotiate_upstream_blk_features(offered),
        UpstreamDeviceKind::Net => negotiate_upstream_net_features(offered),
    };
    let negotiated = match negotiated {
        Ok(f) => f,
        Err(err) => {
            let _ = bus.write_u32(status_addr, u32::from(VIRTIO_STATUS_FAILED));
            return Err(err);
        }
    };
    bus.write_u32(base_addr + VIRTIO_MMIO_REG_DRV_FEATURES_SEL, 0)?;
    bus.write_u32(base_addr + VIRTIO_MMIO_REG_DRV_FEATURES, negotiated as u32)?;
    bus.write_u32(base_addr + VIRTIO_MMIO_REG_DRV_FEATURES_SEL, 1)?;
    bus.write_u32(
        base_addr + VIRTIO_MMIO_REG_DRV_FEATURES,
        (negotiated >> 32) as u32,
    )?;

    // 4. FEATURES_OK + re-read verification (also fail on FAILED / DEVICE_NEEDS_RESET).
    status |= u32::from(VIRTIO_STATUS_FEATURES_OK);
    bus.write_u32(status_addr, status)?;
    let confirmed = bus.read_u32(status_addr).unwrap_or(0);
    if (confirmed & u32::from(VIRTIO_STATUS_FEATURES_OK)) == 0
        || (confirmed & u32::from(VIRTIO_STATUS_FAILED | VIRTIO_STATUS_DEVICE_NEEDS_RESET)) != 0
    {
        let _ = bus.write_u32(status_addr, u32::from(VIRTIO_STATUS_FAILED));
        return Err(BounceIoError::DeviceInitFailed);
    }

    // 5. Validate queue size(s) before allocating rings.
    bus.write_u32(base_addr + VIRTIO_MMIO_REG_QUEUE_SEL, 0)?;
    let q0_max = bus
        .read_u32(base_addr + VIRTIO_MMIO_REG_QUEUE_NUM_MAX)
        .ok_or(BounceIoError::DeviceInitFailed)?;
    if queue_size == 0 || u32::from(queue_size) > q0_max || queue_size > MAX_VIRTQ_SIZE {
        let _ = bus.write_u32(status_addr, u32::from(VIRTIO_STATUS_FAILED));
        return Err(BounceIoError::InvalidQueueSize { queue_size });
    }
    if discovered.kind == UpstreamDeviceKind::Net {
        bus.write_u32(
            base_addr + VIRTIO_MMIO_REG_QUEUE_SEL,
            u32::from(VIRTIO_NET_TX_QUEUE),
        )?;
        let q1_max = bus
            .read_u32(base_addr + VIRTIO_MMIO_REG_QUEUE_NUM_MAX)
            .ok_or(BounceIoError::DeviceInitFailed)?;
        if u32::from(queue_size) > q1_max {
            let _ = bus.write_u32(status_addr, u32::from(VIRTIO_STATUS_FAILED));
            return Err(BounceIoError::InvalidQueueSize { queue_size });
        }
    }

    let rx_queue = SplitVirtqueue::init_in_swiotlb(arena, queue_size, bounce_mem)?;
    let tx_queue = if discovered.kind == UpstreamDeviceKind::Net {
        match SplitVirtqueue::init_in_swiotlb(arena, queue_size, bounce_mem) {
            Ok(q) => Some(q),
            Err(err) => {
                cleanup_failed_virtio_transport(
                    arena,
                    bounce_mem,
                    bus,
                    status_addr,
                    VirtioNotifyWidth::U32,
                    rx_queue,
                    None,
                    None,
                );
                return Err(err);
            }
        }
    } else {
        None
    };

    let prog_res = (|| -> Result<(), BounceIoError> {
        program_mmio_queue(bus, base_addr, 0, queue_size, &rx_queue)?;
        if let Some(ref tx_q) = tx_queue {
            program_mmio_queue(bus, base_addr, VIRTIO_NET_TX_QUEUE, queue_size, tx_q)?;
        }
        // 6. DRIVER_OK.
        status |= u32::from(VIRTIO_STATUS_DRIVER_OK);
        bus.write_u32(status_addr, status)?;
        Ok(())
    })();
    if let Err(err) = prog_res {
        cleanup_failed_virtio_transport(
            arena,
            bounce_mem,
            bus,
            status_addr,
            VirtioNotifyWidth::U32,
            rx_queue,
            tx_queue,
            None,
        );
        return Err(err);
    }

    let notify_addr = base_addr + VIRTIO_MMIO_REG_QUEUE_NOTIFY;
    let tx_notify_addr = tx_queue.as_ref().map(|_| notify_addr);
    Ok(InitializedVirtioDevice {
        kind: discovered.kind,
        negotiated_features: negotiated,
        transport: VirtioDeviceTransport {
            kind: discovered.kind,
            queue: rx_queue,
            tx_queue,
            notify_addr,
            tx_notify_addr,
            notify_width: VirtioNotifyWidth::U32,
            status_addr,
        },
    })
}

fn resolve_pci_queue_notify_addr<M: MmioBus + ?Sized>(
    bus: &mut M,
    cc: u64,
    notify_cfg: VirtioPciCapRegion,
    notify_off_multiplier: u32,
    q_idx: u16,
    queue_size: u16,
) -> Result<u64, BounceIoError> {
    bus.write_u16(cc + VIRTIO_PCI_COMMON_Q_SELECT, q_idx)?;
    let q_max = bus
        .read_u16(cc + VIRTIO_PCI_COMMON_Q_SIZE)
        .ok_or(BounceIoError::DeviceInitFailed)?;
    if queue_size == 0 || queue_size > q_max || queue_size > MAX_VIRTQ_SIZE {
        return Err(BounceIoError::InvalidQueueSize { queue_size });
    }
    let notify_off = bus
        .read_u16(cc + VIRTIO_PCI_COMMON_Q_NOFF)
        .ok_or(BounceIoError::DeviceInitFailed)?;
    let notify_byte_off = u64::from(notify_off)
        .checked_mul(u64::from(notify_off_multiplier))
        .ok_or(BounceIoError::InvalidPciBar {
            bar: notify_cfg.bar,
        })?;
    if notify_byte_off
        .checked_add(u64::from(VIRTIO_PCI_NOTIFY_CFG_MIN_LEN))
        .is_none_or(|end| end > u64::from(notify_cfg.length))
    {
        return Err(BounceIoError::InvalidPciBar {
            bar: notify_cfg.bar,
        });
    }
    let notify_addr =
        notify_cfg
            .phys_addr
            .checked_add(notify_byte_off)
            .ok_or(BounceIoError::InvalidPciBar {
                bar: notify_cfg.bar,
            })?;
    if !notify_addr.is_multiple_of(2) {
        return Err(BounceIoError::InvalidPciBar {
            bar: notify_cfg.bar,
        });
    }
    Ok(notify_addr)
}

fn program_pci_queue<M: MmioBus + ?Sized>(
    bus: &mut M,
    cc: u64,
    q_idx: u16,
    queue_size: u16,
    queue: &SplitVirtqueue,
) -> Result<(), BounceIoError> {
    let desc = queue.desc_hpa();
    let avail = queue.avail_hpa();
    let used = queue.used_hpa();
    bus.write_u16(cc + VIRTIO_PCI_COMMON_Q_SELECT, q_idx)?;
    bus.write_u16(cc + VIRTIO_PCI_COMMON_Q_SIZE, queue_size)?;
    bus.write_u32(cc + VIRTIO_PCI_COMMON_Q_DESCLO, desc as u32)?;
    bus.write_u32(cc + VIRTIO_PCI_COMMON_Q_DESCHI, (desc >> 32) as u32)?;
    bus.write_u32(cc + VIRTIO_PCI_COMMON_Q_AVAILLO, avail as u32)?;
    bus.write_u32(cc + VIRTIO_PCI_COMMON_Q_AVAILHI, (avail >> 32) as u32)?;
    bus.write_u32(cc + VIRTIO_PCI_COMMON_Q_USEDLO, used as u32)?;
    bus.write_u32(cc + VIRTIO_PCI_COMMON_Q_USEDHI, (used >> 32) as u32)?;
    bus.write_u16(cc + VIRTIO_PCI_COMMON_Q_ENABLE, 1)?;
    Ok(())
}

/// Performs the full Virtio 1.2 §3.1.1 / §4.1.4 initialization sequence for a
/// modern `virtio-pci` device and binds queue `0` (and queue `1` TX for
/// `virtio-net` per Virtio 1.2 §5.1.2) strictly inside `L0_SWIOTLB`.
#[allow(clippy::too_many_arguments)]
pub fn init_virtio_pci_device<C, M, B>(
    cfg: &C,
    bdf: PciBdf,
    bars: &[Option<PciBarWindow>; 6],
    bus: &mut M,
    arena: &mut BounceArena,
    bounce_mem: &mut B,
    queue_size: u16,
    forbidden_ranges: &[HpaRange],
) -> Result<InitializedVirtioDevice, BounceIoError>
where
    C: PciConfigSpace + ?Sized,
    M: MmioBus + ?Sized,
    B: BounceMem + ?Sized,
{
    let discovered = discover_virtio_pci_device(cfg, bdf, bars, forbidden_ranges)?
        .ok_or(BounceIoError::InvalidDevice { device_id: 0 })?;
    let DiscoveredVirtioTransport::PciModern {
        common_cfg,
        notify_cfg,
        notify_off_multiplier,
        ..
    } = discovered.transport
    else {
        return Err(BounceIoError::DeviceInitFailed);
    };
    let cc = common_cfg.phys_addr;
    let status_addr = cc + VIRTIO_PCI_COMMON_STATUS;

    // 1. Reset and verify reset readback == 0.
    bus.write_u8(status_addr, VIRTIO_STATUS_RESET)?;
    if bus.read_u8(status_addr).unwrap_or(1) != 0 {
        return Err(BounceIoError::DeviceInitFailed);
    }
    // 2. ACKNOWLEDGE | DRIVER.
    let mut status = VIRTIO_STATUS_ACKNOWLEDGE;
    bus.write_u8(status_addr, status)?;
    status |= VIRTIO_STATUS_DRIVER;
    bus.write_u8(status_addr, status)?;

    // 3. Negotiate 64-bit features.
    bus.write_u32(cc + VIRTIO_PCI_COMMON_DFSELECT, 0)?;
    let feat_lo = bus
        .read_u32(cc + VIRTIO_PCI_COMMON_DF)
        .ok_or(BounceIoError::DeviceInitFailed)?;
    bus.write_u32(cc + VIRTIO_PCI_COMMON_DFSELECT, 1)?;
    let feat_hi = bus
        .read_u32(cc + VIRTIO_PCI_COMMON_DF)
        .ok_or(BounceIoError::DeviceInitFailed)?;
    let offered = u64::from(feat_lo) | (u64::from(feat_hi) << 32);
    let negotiated = match discovered.kind {
        UpstreamDeviceKind::Blk => negotiate_upstream_blk_features(offered),
        UpstreamDeviceKind::Net => negotiate_upstream_net_features(offered),
    };
    let negotiated = match negotiated {
        Ok(f) => f,
        Err(err) => {
            let _ = bus.write_u8(status_addr, VIRTIO_STATUS_FAILED);
            return Err(err);
        }
    };
    bus.write_u32(cc + VIRTIO_PCI_COMMON_GFSELECT, 0)?;
    bus.write_u32(cc + VIRTIO_PCI_COMMON_GF, negotiated as u32)?;
    bus.write_u32(cc + VIRTIO_PCI_COMMON_GFSELECT, 1)?;
    bus.write_u32(cc + VIRTIO_PCI_COMMON_GF, (negotiated >> 32) as u32)?;

    // 4. FEATURES_OK + verify (also fail on FAILED / DEVICE_NEEDS_RESET).
    status |= VIRTIO_STATUS_FEATURES_OK;
    bus.write_u8(status_addr, status)?;
    let confirmed = bus.read_u8(status_addr).unwrap_or(0);
    if (confirmed & VIRTIO_STATUS_FEATURES_OK) == 0
        || (confirmed & (VIRTIO_STATUS_FAILED | VIRTIO_STATUS_DEVICE_NEEDS_RESET)) != 0
    {
        let _ = bus.write_u8(status_addr, VIRTIO_STATUS_FAILED);
        return Err(BounceIoError::DeviceInitFailed);
    }

    // 5. Validate queue size(s) and notify address(es) before allocating rings.
    let notify_addr = match resolve_pci_queue_notify_addr(
        bus,
        cc,
        notify_cfg,
        notify_off_multiplier,
        0,
        queue_size,
    ) {
        Ok(a) => a,
        Err(err) => {
            let _ = bus.write_u8(status_addr, VIRTIO_STATUS_FAILED);
            return Err(err);
        }
    };
    let tx_notify_addr = if discovered.kind == UpstreamDeviceKind::Net {
        match resolve_pci_queue_notify_addr(
            bus,
            cc,
            notify_cfg,
            notify_off_multiplier,
            VIRTIO_NET_TX_QUEUE,
            queue_size,
        ) {
            Ok(a) => Some(a),
            Err(err) => {
                let _ = bus.write_u8(status_addr, VIRTIO_STATUS_FAILED);
                return Err(err);
            }
        }
    } else {
        None
    };

    let rx_queue = SplitVirtqueue::init_in_swiotlb(arena, queue_size, bounce_mem)?;
    let tx_queue = if discovered.kind == UpstreamDeviceKind::Net {
        match SplitVirtqueue::init_in_swiotlb(arena, queue_size, bounce_mem) {
            Ok(q) => Some(q),
            Err(err) => {
                cleanup_failed_virtio_transport(
                    arena,
                    bounce_mem,
                    bus,
                    status_addr,
                    VirtioNotifyWidth::U16,
                    rx_queue,
                    None,
                    None,
                );
                return Err(err);
            }
        }
    } else {
        None
    };

    let prog_res = (|| -> Result<(), BounceIoError> {
        program_pci_queue(bus, cc, 0, queue_size, &rx_queue)?;
        if let Some(ref tx_q) = tx_queue {
            program_pci_queue(bus, cc, VIRTIO_NET_TX_QUEUE, queue_size, tx_q)?;
        }
        // 6. DRIVER_OK.
        status |= VIRTIO_STATUS_DRIVER_OK;
        bus.write_u8(status_addr, status)?;
        Ok(())
    })();
    if let Err(err) = prog_res {
        cleanup_failed_virtio_transport(
            arena,
            bounce_mem,
            bus,
            status_addr,
            VirtioNotifyWidth::U16,
            rx_queue,
            tx_queue,
            None,
        );
        return Err(err);
    }

    Ok(InitializedVirtioDevice {
        kind: discovered.kind,
        negotiated_features: negotiated,
        transport: VirtioDeviceTransport {
            kind: discovered.kind,
            queue: rx_queue,
            tx_queue,
            notify_addr,
            tx_notify_addr,
            notify_width: VirtioNotifyWidth::U16,
            status_addr,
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
        if let Err(err) = mem.store_u16_release(
            ring_extent.swiotlb_offset() + layout.avail_offset,
            VRING_AVAIL_F_NO_INTERRUPT,
        ) {
            let _ = arena.free_extent(ring_extent, mem);
            return Err(err.into());
        }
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

    /// Computed ring layout offsets and total size.
    #[must_use]
    pub const fn layout(&self) -> SplitVirtqueueLayout {
        self.layout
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
    /// strictly inside `arena`'s `L0_SWIOTLB` range and obeys Virtio 1.2 §2.6.4
    /// readable-before-writable order.
    ///
    /// Commits free-list pointers, `avail_idx`, and `in_flight_count` strictly
    /// **after** all fallible `write_swiotlb` calls succeed, so errors never
    /// leak descriptors.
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
        let mut seen_writable = false;
        for seg in segs {
            if seg.len == 0 || !arena.is_swiotlb_range(seg.hpa, u64::from(seg.len)) {
                return Err(BounceIoError::AddressOutsideSwiotlb {
                    addr: seg.hpa,
                    len: u64::from(seg.len),
                });
            }
            if seg.device_writable {
                seen_writable = true;
                max_writable = max_writable.checked_add(seg.len).ok_or(
                    BounceIoError::AddressOutsideSwiotlb {
                        addr: seg.hpa,
                        len: u64::from(seg.len),
                    },
                )?;
            } else if seen_writable {
                return Err(BounceIoError::InvalidSegmentOrder);
            }
        }

        // Peek descriptor IDs without mutating `free_head` or `free_count` yet.
        let mut ids = [0u16; MAX_VIRTQ_SIZE as usize];
        let mut cursor = self.free_head;
        for id_slot in ids.iter_mut().take(segs.len()) {
            *id_slot = cursor;
            cursor = self.next_desc[usize::from(cursor)];
        }
        let new_free_head = cursor;
        let head = ids[0];
        let base = self.ring_extent.swiotlb_offset();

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
        }

        let qmask = self.layout.queue_size - 1;
        let avail_slot = usize::from(self.avail_idx & qmask);
        let avail_ring_off = base + self.layout.avail_offset + 4 + avail_slot * 2;
        mem.store_u16_release(avail_ring_off, head)?;

        // Publish `avail.idx` with a single aligned Release store followed by a
        // full SeqCst barrier so descriptor/ring writes and the updated index are
        // globally visible before the subsequent MMIO doorbell write (Virtio 1.2 §2.7.13.1).
        let next_avail_idx = self.avail_idx.wrapping_add(1);
        let avail_idx_off = base + self.layout.avail_offset + 2;
        mem.store_u16_release(avail_idx_off, next_avail_idx)?;
        fence(Ordering::SeqCst);

        // Commit state strictly after all writes succeeded.
        for i in 0..(segs.len() - 1) {
            self.next_desc[usize::from(ids[i])] = ids[i + 1];
        }
        self.free_head = new_free_head;
        self.free_count -= segs.len() as u16;
        self.avail_idx = next_avail_idx;
        self.chains[usize::from(head)] = InFlightChain {
            active: true,
            desc_count: segs.len() as u16,
            max_writable,
        };
        self.in_flight_count += 1;
        Ok(head)
    }

    /// Pops one completed chain from `used.ring`, strictly validating `used.idx`,
    /// descriptor ID uniqueness/bounds, and `len <= max_writable` from single
    /// aligned atomic reads.
    pub fn pop_used<B: BounceMem + ?Sized>(
        &mut self,
        mem: &B,
    ) -> Result<Option<UsedCompletion>, BounceIoError> {
        let base = self.ring_extent.swiotlb_offset();
        let used_idx = mem.load_u16_acquire(base + self.layout.used_offset + 2)?;
        let delta = used_idx.wrapping_sub(self.last_used_idx);
        if delta == 0 {
            return Ok(None);
        }
        if delta > self.in_flight_count {
            return Err(BounceIoError::InvalidUsedIdx {
                used_idx,
                expected_max: self.last_used_idx.wrapping_add(self.in_flight_count),
            });
        }

        let qmask = self.layout.queue_size - 1;
        let used_slot = usize::from(self.last_used_idx & qmask);
        let elem_off = base + self.layout.used_offset + 4 + used_slot * VIRTQ_USED_ELEM_LEN;
        let id = mem.load_u32_acquire(elem_off)?;
        let len = mem.load_u32_acquire(elem_off + 4)?;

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

    /// Quarantines the queue's ring backing extent tagged with `device_id`.
    pub fn quarantine_ring(
        &mut self,
        arena: &mut BounceArena,
        device_id: u16,
    ) -> Result<(), BounceIoError> {
        arena.quarantine_for_device(self.ring_extent, device_id)
    }

    /// Releases and zeroizes the queue's ring backing extent **strictly** if it
    /// is `Quarantined` (post-quiesce) or never exposed (`Allocated`). Rejects
    /// `InFlight` rings so callers cannot free a live DMA ring.
    pub fn release_ring<B: BounceMem + ?Sized>(
        self,
        arena: &mut BounceArena,
        mem: &mut B,
    ) -> Result<(), BounceIoError> {
        match arena.extent_state(self.ring_extent) {
            Some(BounceSlotState::Quarantined) => arena.release_quarantined(self.ring_extent, mem),
            Some(BounceSlotState::Allocated) => arena.free_extent(self.ring_extent, mem),
            Some(state) => Err(BounceIoError::InvalidExtentState { state }),
            None => Err(BounceIoError::InvalidExtentHandle),
        }
    }
}

/// Bare-metal volatile `L0_SWIOTLB` and MMIO backends.
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
pub mod arch {
    use core::mem::align_of;
    use core::ptr::{read_volatile, write_volatile};
    use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};

    use hv_abi::HvStatus;

    use super::{BounceMem, MmioBus};

    /// Volatile byte-by-byte [`BounceMem`] over an identity-mapped `L0_SWIOTLB`
    /// region, with single-instruction same-width atomic `u16`/`u32` ring
    /// accessors so concurrent device updates on multi-threaded KVM never tear.
    pub struct VolatileBounceMem {
        base_va: *mut u8,
        len: usize,
    }

    impl VolatileBounceMem {
        /// Wraps an identity-mapped `L0_SWIOTLB` slice.
        ///
        /// # Safety
        ///
        /// - `base_va` must be valid for volatile reads and writes across
        ///   `[base_va, base_va + len)` for the lifetime of `self`, and must map
        ///   exclusively to the validated `L0_SWIOTLB` physical range.
        /// - Concurrent accesses from upstream devices or other CPUs to
        ///   virtqueue indices/elements must use same-width aligned accesses
        ///   (matching `AtomicU16`/`AtomicU32`).
        pub const unsafe fn new(base_va: *mut u8, len: usize) -> Self {
            Self { base_va, len }
        }

        fn checked_aligned_ptr(
            &self,
            swiotlb_offset: usize,
            width: usize,
        ) -> Result<*mut u8, HvStatus> {
            let end = swiotlb_offset.checked_add(width).ok_or(HvStatus::Einval)?;
            if end > self.len {
                return Err(HvStatus::Einval);
            }
            let addr = (self.base_va as usize)
                .checked_add(swiotlb_offset)
                .ok_or(HvStatus::Einval)?;
            if !addr.is_multiple_of(width) {
                return Err(HvStatus::Einval);
            }
            // Safety: `end <= self.len` guarantees the offset lies within `[base_va, base_va + len)`.
            Ok(unsafe { self.base_va.add(swiotlb_offset) })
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

        fn load_u16_acquire(&self, swiotlb_offset: usize) -> Result<u16, HvStatus> {
            let ptr = self.checked_aligned_ptr(swiotlb_offset, align_of::<u16>())?;
            // Safety: `ptr` is in bounds and 2-byte aligned inside `L0_SWIOTLB`.
            Ok(u16::from_le(unsafe {
                AtomicU16::from_ptr(ptr.cast::<u16>()).load(Ordering::Acquire)
            }))
        }

        fn store_u16_release(&mut self, swiotlb_offset: usize, val: u16) -> Result<(), HvStatus> {
            let ptr = self.checked_aligned_ptr(swiotlb_offset, align_of::<u16>())?;
            // Safety: `ptr` is in bounds and 2-byte aligned inside `L0_SWIOTLB`.
            unsafe { AtomicU16::from_ptr(ptr.cast::<u16>()).store(val.to_le(), Ordering::Release) };
            Ok(())
        }

        fn load_u32_acquire(&self, swiotlb_offset: usize) -> Result<u32, HvStatus> {
            let ptr = self.checked_aligned_ptr(swiotlb_offset, align_of::<u32>())?;
            // Safety: `ptr` is in bounds and 4-byte aligned inside `L0_SWIOTLB`.
            Ok(u32::from_le(unsafe {
                AtomicU32::from_ptr(ptr.cast::<u32>()).load(Ordering::Acquire)
            }))
        }

        fn store_u32_release(&mut self, swiotlb_offset: usize, val: u32) -> Result<(), HvStatus> {
            let ptr = self.checked_aligned_ptr(swiotlb_offset, align_of::<u32>())?;
            // Safety: `ptr` is in bounds and 4-byte aligned inside `L0_SWIOTLB`.
            unsafe { AtomicU32::from_ptr(ptr.cast::<u32>()).store(val.to_le(), Ordering::Release) };
            Ok(())
        }
    }

    /// Volatile [`MmioBus`] over a pre-validated, identity-mapped MMIO window.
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

        fn check(&self, addr: u64, width: u64) -> Option<()> {
            if !addr.is_multiple_of(width) {
                return None;
            }
            let off = addr.checked_sub(self.base_addr)?;
            if off.checked_add(width)? > self.window_len {
                return None;
            }
            Some(())
        }
    }

    impl MmioBus for VolatileMmioBus {
        fn read_u8(&self, addr: u64) -> Option<u8> {
            self.check(addr, 1)?;
            // Safety: bounds checked inside caller-validated MMIO window.
            Some(unsafe { read_volatile(addr as *const u8) })
        }

        fn write_u8(&mut self, addr: u64, val: u8) -> Result<(), HvStatus> {
            self.check(addr, 1).ok_or(HvStatus::Einval)?;
            // Safety: bounds checked inside caller-validated MMIO window.
            unsafe { write_volatile(addr as *mut u8, val) };
            Ok(())
        }

        fn read_u16(&self, addr: u64) -> Option<u16> {
            self.check(addr, 2)?;
            // Safety: aligned and bounds checked inside caller-validated MMIO window.
            Some(unsafe { read_volatile(addr as *const u16) })
        }

        fn write_u16(&mut self, addr: u64, val: u16) -> Result<(), HvStatus> {
            self.check(addr, 2).ok_or(HvStatus::Einval)?;
            // Safety: aligned and bounds checked inside caller-validated MMIO window.
            unsafe { write_volatile(addr as *mut u16, val) };
            Ok(())
        }

        fn read_u32(&self, addr: u64) -> Option<u32> {
            self.check(addr, 4)?;
            // Safety: aligned and bounds checked inside caller-validated MMIO window.
            Some(unsafe { read_volatile(addr as *const u32) })
        }

        fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), HvStatus> {
            self.check(addr, 4).ok_or(HvStatus::Einval)?;
            // Safety: aligned and bounds checked inside caller-validated MMIO window.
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
        fail_write_at: Option<usize>,
        write_count: usize,
    }

    impl MemBuf {
        fn new(fill: u8) -> Self {
            Self {
                data: [fill; 64 * 1024],
                fail_zero: false,
                fail_write_at: None,
                write_count: 0,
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
            if self.fail_write_at == Some(self.write_count) {
                self.write_count += 1;
                return Err(HvStatus::Eio);
            }
            self.write_count += 1;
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
        fn new_modern(device_id: u16) -> Self {
            let mut regs = [0u8; 256];
            regs[0x00..0x02].copy_from_slice(&VIRTIO_PCI_VENDOR_ID.to_le_bytes());
            regs[0x02..0x04].copy_from_slice(&device_id.to_le_bytes());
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

    struct MockVirtioMmio {
        base: u64,
        device_id: u32,
        offered_features: u64,
        dev_feat_sel: u32,
        drv_feat_sel: u32,
        drv_features: u64,
        status: u32,
        q_max: u32,
        q_num: u32,
        q_ready: u32,
        desc: u64,
        avail: u64,
        used: u64,
        notifies: u32,
    }

    impl MockVirtioMmio {
        fn new(base: u64, device_id: u32, offered_features: u64) -> Self {
            Self {
                base,
                device_id,
                offered_features,
                dev_feat_sel: 0,
                drv_feat_sel: 0,
                drv_features: 0,
                status: 0,
                q_max: 16,
                q_num: 0,
                q_ready: 0,
                desc: 0,
                avail: 0,
                used: 0,
                notifies: 0,
            }
        }
    }

    impl MmioBus for MockVirtioMmio {
        fn read_u32(&self, addr: u64) -> Option<u32> {
            let off = addr.checked_sub(self.base)?;
            match off {
                VIRTIO_MMIO_REG_MAGIC => Some(VIRTIO_MMIO_MAGIC),
                VIRTIO_MMIO_REG_VERSION => Some(VIRTIO_MMIO_VERSION_MODERN),
                VIRTIO_MMIO_REG_DEVICE_ID => Some(self.device_id),
                VIRTIO_MMIO_REG_VENDOR_ID => Some(u32::from(VIRTIO_PCI_VENDOR_ID)),
                VIRTIO_MMIO_REG_DEV_FEATURES => Some(if self.dev_feat_sel == 0 {
                    self.offered_features as u32
                } else {
                    (self.offered_features >> 32) as u32
                }),
                VIRTIO_MMIO_REG_QUEUE_NUM_MAX => Some(self.q_max),
                VIRTIO_MMIO_REG_STATUS => Some(self.status),
                _ => None,
            }
        }
        fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), HvStatus> {
            let off = addr.checked_sub(self.base).ok_or(HvStatus::Einval)?;
            match off {
                VIRTIO_MMIO_REG_DEV_FEATURES_SEL => self.dev_feat_sel = val,
                VIRTIO_MMIO_REG_DRV_FEATURES_SEL => self.drv_feat_sel = val,
                VIRTIO_MMIO_REG_DRV_FEATURES => {
                    if self.drv_feat_sel == 0 {
                        self.drv_features = (self.drv_features & !0xFFFF_FFFF) | u64::from(val);
                    } else {
                        self.drv_features =
                            (self.drv_features & 0xFFFF_FFFF) | (u64::from(val) << 32);
                    }
                }
                VIRTIO_MMIO_REG_QUEUE_SEL => {}
                VIRTIO_MMIO_REG_QUEUE_NUM => self.q_num = val,
                VIRTIO_MMIO_REG_QUEUE_READY => self.q_ready = val,
                VIRTIO_MMIO_REG_QUEUE_NOTIFY => self.notifies += 1,
                VIRTIO_MMIO_REG_STATUS => self.status = val,
                VIRTIO_MMIO_REG_QUEUE_DESC_LOW => {
                    self.desc = (self.desc & !0xFFFF_FFFF) | u64::from(val)
                }
                VIRTIO_MMIO_REG_QUEUE_DESC_HIGH => {
                    self.desc = (self.desc & 0xFFFF_FFFF) | (u64::from(val) << 32)
                }
                VIRTIO_MMIO_REG_QUEUE_AVAIL_LOW => {
                    self.avail = (self.avail & !0xFFFF_FFFF) | u64::from(val)
                }
                VIRTIO_MMIO_REG_QUEUE_AVAIL_HIGH => {
                    self.avail = (self.avail & 0xFFFF_FFFF) | (u64::from(val) << 32)
                }
                VIRTIO_MMIO_REG_QUEUE_USED_LOW => {
                    self.used = (self.used & !0xFFFF_FFFF) | u64::from(val)
                }
                VIRTIO_MMIO_REG_QUEUE_USED_HIGH => {
                    self.used = (self.used & 0xFFFF_FFFF) | (u64::from(val) << 32)
                }
                _ => return Err(HvStatus::Einval),
            }
            Ok(())
        }
    }

    struct MockVirtioPciBus {
        common_base: u64,
        notify_base: u64,
        notify_len: u64,
        offered: u64,
        dfsel: u32,
        gfsel: u32,
        status: u8,
        q_size: u16,
        q_enable: u16,
        q_noff: u16,
        last_notify_addr: Option<u64>,
        fail_notify: bool,
    }

    impl MmioBus for MockVirtioPciBus {
        fn read_u8(&self, addr: u64) -> Option<u8> {
            (addr == self.common_base + VIRTIO_PCI_COMMON_STATUS).then_some(self.status)
        }
        fn write_u8(&mut self, addr: u64, val: u8) -> Result<(), HvStatus> {
            if addr == self.common_base + VIRTIO_PCI_COMMON_STATUS {
                self.status = val;
                Ok(())
            } else {
                Err(HvStatus::Einval)
            }
        }
        fn read_u16(&self, addr: u64) -> Option<u16> {
            match addr.checked_sub(self.common_base)? {
                VIRTIO_PCI_COMMON_Q_SIZE => Some(self.q_size),
                VIRTIO_PCI_COMMON_Q_NOFF => Some(self.q_noff),
                _ => None,
            }
        }
        fn write_u16(&mut self, addr: u64, val: u16) -> Result<(), HvStatus> {
            if addr >= self.notify_base && addr + 2 <= self.notify_base + self.notify_len {
                if self.fail_notify {
                    return Err(HvStatus::Eio);
                }
                self.last_notify_addr = Some(addr);
                return Ok(());
            }
            match addr.checked_sub(self.common_base).ok_or(HvStatus::Einval)? {
                VIRTIO_PCI_COMMON_Q_SELECT => Ok(()),
                VIRTIO_PCI_COMMON_Q_SIZE => {
                    self.q_size = val;
                    Ok(())
                }
                VIRTIO_PCI_COMMON_Q_ENABLE => {
                    self.q_enable = val;
                    Ok(())
                }
                _ => Err(HvStatus::Einval),
            }
        }
        fn read_u32(&self, addr: u64) -> Option<u32> {
            match addr.checked_sub(self.common_base)? {
                VIRTIO_PCI_COMMON_DF => Some(if self.dfsel == 0 {
                    self.offered as u32
                } else {
                    (self.offered >> 32) as u32
                }),
                _ => None,
            }
        }
        fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), HvStatus> {
            match addr.checked_sub(self.common_base).ok_or(HvStatus::Einval)? {
                VIRTIO_PCI_COMMON_DFSELECT => self.dfsel = val,
                VIRTIO_PCI_COMMON_GFSELECT => self.gfsel = val,
                VIRTIO_PCI_COMMON_GF | VIRTIO_PCI_COMMON_Q_DESCLO..=VIRTIO_PCI_COMMON_Q_USEDHI => {}
                _ => return Err(HvStatus::Einval),
            }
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

    /// Simulates an upstream `virtio-blk` / `virtio-net` device completing the
    /// next entry from `queue_idx`'s `avail.ring`, checking `NO_INTERRUPT`,
    /// optional `virtio-blk` request header `(req_type, sector)`, status
    /// sentinel `0xFF`, and data segment `VRING_DESC_F_WRITE` polarity.
    #[allow(clippy::too_many_arguments)]
    fn mock_device_complete_queue(
        svc: &BounceIoService,
        device_id: u16,
        queue_idx: u16,
        bounce_mem: &mut MemBuf,
        status_byte: u8,
        fill_read: Option<u8>,
        expected_blk: Option<(u32, u64)>,
        override_written: Option<u32>,
    ) -> u16 {
        let slot = svc.device_slot(device_id).unwrap();
        let tr = svc.transports[slot].as_ref().unwrap();
        let q = if queue_idx == VIRTIO_NET_TX_QUEUE {
            tr.tx_queue.as_ref().expect("tx queue present")
        } else {
            &tr.queue
        };
        let base = q.ring_extent().swiotlb_offset();
        let lay = q.layout();
        let avail_flags = u16::from_le_bytes(
            bounce_mem.data[base + lay.avail_offset..base + lay.avail_offset + 2]
                .try_into()
                .unwrap(),
        );
        assert_eq!(avail_flags, VRING_AVAIL_F_NO_INTERRUPT);
        let avail_idx = u16::from_le_bytes(
            bounce_mem.data[base + lay.avail_offset + 2..base + lay.avail_offset + 4]
                .try_into()
                .unwrap(),
        );
        let used_idx = u16::from_le_bytes(
            bounce_mem.data[base + lay.used_offset + 2..base + lay.used_offset + 4]
                .try_into()
                .unwrap(),
        );
        assert!(avail_idx != used_idx, "no pending chain in avail ring");
        let qmask = lay.queue_size - 1;
        let head_off = base + lay.avail_offset + 4 + usize::from(used_idx & qmask) * 2;
        let head = u16::from_le_bytes(bounce_mem.data[head_off..head_off + 2].try_into().unwrap());

        let mut cur = head;
        let mut seg_i = 0usize;
        let mut written = 0u32;
        loop {
            let d_off = base + lay.desc_offset + usize::from(cur) * VIRTQ_DESC_LEN;
            let addr = u64::from_le_bytes(bounce_mem.data[d_off..d_off + 8].try_into().unwrap());
            let len =
                u32::from_le_bytes(bounce_mem.data[d_off + 8..d_off + 12].try_into().unwrap());
            let flags =
                u16::from_le_bytes(bounce_mem.data[d_off + 12..d_off + 14].try_into().unwrap());
            let next =
                u16::from_le_bytes(bounce_mem.data[d_off + 14..d_off + 16].try_into().unwrap());
            let sw_off = (addr - SWIOTLB_BASE) as usize;
            if let Some((exp_type, exp_sector)) = expected_blk {
                if seg_i == 0 {
                    assert_eq!(flags & VRING_DESC_F_WRITE, 0, "blk hdr must be RO");
                    assert_eq!(len as usize, VIRTIO_BLK_REQ_HDR_LEN);
                    let got_type =
                        u32::from_le_bytes(bounce_mem.data[sw_off..sw_off + 4].try_into().unwrap());
                    let got_res = u32::from_le_bytes(
                        bounce_mem.data[sw_off + 4..sw_off + 8].try_into().unwrap(),
                    );
                    let got_sec = u64::from_le_bytes(
                        bounce_mem.data[sw_off + 8..sw_off + 16].try_into().unwrap(),
                    );
                    assert_eq!(got_type, exp_type);
                    assert_eq!(got_res, 0);
                    assert_eq!(got_sec, exp_sector);
                } else if len > 1 {
                    let expect_wo = exp_type == VIRTIO_BLK_T_IN;
                    assert_eq!((flags & VRING_DESC_F_WRITE) != 0, expect_wo);
                }
            }
            if (flags & VRING_DESC_F_WRITE) != 0 {
                if tr.kind == UpstreamDeviceKind::Blk && len == 1 {
                    assert_eq!(
                        bounce_mem.data[sw_off], VIRTIO_BLK_S_UNINIT,
                        "status sentinel must be pre-initialized to 0xFF"
                    );
                    bounce_mem.data[sw_off] = status_byte;
                } else if let Some(b) = fill_read {
                    bounce_mem.data[sw_off..sw_off + len as usize].fill(b);
                }
                written += len;
            }
            seg_i += 1;
            if (flags & VRING_DESC_F_NEXT) == 0 {
                break;
            }
            cur = next;
        }
        let report_written = override_written.unwrap_or(written);
        let u_slot = usize::from(used_idx & qmask);
        let elem_off = base + lay.used_offset + 4 + u_slot * VIRTQ_USED_ELEM_LEN;
        bounce_mem.data[elem_off..elem_off + 4].copy_from_slice(&u32::from(head).to_le_bytes());
        bounce_mem.data[elem_off + 4..elem_off + 8].copy_from_slice(&report_written.to_le_bytes());
        bounce_mem.data[base + lay.used_offset + 2..base + lay.used_offset + 4]
            .copy_from_slice(&used_idx.wrapping_add(1).to_le_bytes());
        head
    }

    #[test]
    fn end_to_end_virtio_mmio_blk_init_write_read_flush_and_status_mapping() {
        let map = test_map();
        let mut svc = BounceIoService::new(&map, P0_RODATA_END).unwrap();
        let mut p0_mem = MockP0Mem::new(P0_RODATA_END);
        let mut bounce_mem = MemBuf::new(0xCC);
        let mut mmio = MockVirtioMmio::new(
            0xFE10_0000,
            u32::from(VIRTIO_DEVICE_ID_BLK),
            VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_CONFIG_WCE,
        );
        svc.attach_virtio_mmio_device(
            0,
            1024,
            16,
            0xFE10_0000,
            0x1000,
            &map,
            &mut mmio,
            &mut bounce_mem,
        )
        .unwrap();
        assert_eq!(mmio.drv_features, VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH);
        assert_eq!(
            mmio.status,
            u32::from(
                VIRTIO_STATUS_ACKNOWLEDGE
                    | VIRTIO_STATUS_DRIVER
                    | VIRTIO_STATUS_FEATURES_OK
                    | VIRTIO_STATUS_DRIVER_OK
            )
        );
        assert_eq!(mmio.q_ready, 1);

        // Submit Write (10), Read (11), Flush (12), Read-UNSUPP (13), and Read-IOERR (14).
        let payload_gpa = P0_RODATA_END + 0x200;
        let read_gpa = P0_RODATA_END + 0x600;
        p0_mem.data[0x200..0x400].fill(0x42);
        // Pre-fill P0 Read destination with 0xAA to verify Read does NOT copy-in like ToDevice.
        p0_mem.data[0x600..0x800].fill(0xAA);
        let descs = [
            BounceIoDesc {
                req_id: 10,
                buf_gpa: payload_gpa,
                lba: 4,
                op: BounceIoOp::Write.as_u16(),
                device_id: 0,
                len: 512,
                flags: 0,
                reserved: 0,
            },
            BounceIoDesc {
                req_id: 11,
                buf_gpa: read_gpa,
                lba: 4,
                op: BounceIoOp::Read.as_u16(),
                device_id: 0,
                len: 512,
                flags: 0,
                reserved: 0,
            },
            BounceIoDesc {
                req_id: 12,
                buf_gpa: 0,
                lba: 0,
                op: BounceIoOp::Flush.as_u16(),
                device_id: 0,
                len: 0,
                flags: 0,
                reserved: 0,
            },
            BounceIoDesc {
                req_id: 13,
                buf_gpa: read_gpa,
                lba: 5,
                op: BounceIoOp::Read.as_u16(),
                device_id: 0,
                len: 512,
                flags: 0,
                reserved: 0,
            },
            BounceIoDesc {
                req_id: 14,
                buf_gpa: read_gpa,
                lba: 6,
                op: BounceIoOp::Read.as_u16(),
                device_id: 0,
                len: 512,
                flags: 0,
                reserved: 0,
            },
        ];
        for (i, &d) in descs.iter().enumerate() {
            let off = i * BOUNCE_DESC_WIRE_LEN;
            p0_mem.data[off..off + BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(d));
        }

        assert_eq!(
            svc.handle_bounce_io_submit_with_bus(
                &map,
                0,
                P0_RODATA_END,
                5,
                &p0_mem,
                &mut bounce_mem,
                &mut mmio
            ),
            Ok(5)
        );
        assert_eq!(mmio.notifies, 5);

        // Verify Read's data extent was NOT populated from P0's 0xAA buffer (must remain 0x00).
        let read_entry = svc.in_flight_entry(11).unwrap();
        let read_sw_off = read_entry.extent.unwrap().swiotlb_offset();
        assert!(bounce_mem.data[read_sw_off..read_sw_off + 512]
            .iter()
            .all(|&b| b == 0));

        // Verify Write copied 0x42 into its bounce extent.
        let write_entry = svc.in_flight_entry(10).unwrap();
        let write_sw_off = write_entry.extent.unwrap().swiotlb_offset();
        assert!(bounce_mem.data[write_sw_off..write_sw_off + 512]
            .iter()
            .all(|&b| b == 0x42));

        mock_device_complete_queue(
            &svc,
            0,
            0,
            &mut bounce_mem,
            VIRTIO_BLK_S_OK,
            None,
            Some((VIRTIO_BLK_T_OUT, 4)),
            None,
        );
        mock_device_complete_queue(
            &svc,
            0,
            0,
            &mut bounce_mem,
            VIRTIO_BLK_S_OK,
            Some(0x9B),
            Some((VIRTIO_BLK_T_IN, 4)),
            None,
        );
        mock_device_complete_queue(
            &svc,
            0,
            0,
            &mut bounce_mem,
            VIRTIO_BLK_S_OK,
            None,
            Some((VIRTIO_BLK_T_FLUSH, 0)),
            None,
        );
        mock_device_complete_queue(
            &svc,
            0,
            0,
            &mut bounce_mem,
            VIRTIO_BLK_S_UNSUPP,
            Some(0xFF),
            Some((VIRTIO_BLK_T_IN, 5)),
            None,
        );
        mock_device_complete_queue(
            &svc,
            0,
            0,
            &mut bounce_mem,
            VIRTIO_BLK_S_IOERR,
            Some(0xEE),
            Some((VIRTIO_BLK_T_IN, 6)),
            None,
        );

        assert_eq!(
            svc.poll_upstream_completions(0, 8, &mut p0_mem, &mut bounce_mem),
            Ok(5)
        );
        // Verify exact FromDevice copy-out landed in P0 RAM (and failed IOERR/UNSUPP did not overwrite).
        assert!(p0_mem.data[0x600..0x800].iter().all(|&b| b == 0x9B));

        let comp_gpa = P0_RODATA_END + 0x1000;
        assert_eq!(
            svc.handle_bounce_io_poll(&map, 0, comp_gpa, 5, &mut p0_mem),
            Ok(5)
        );
        let status_at = |idx: usize| -> u32 {
            let o = 0x1000 + idx * BOUNCE_COMP_WIRE_LEN + 8;
            u32::from_le_bytes(p0_mem.data[o..o + 4].try_into().unwrap())
        };
        assert_eq!(status_at(0), HvStatus::Ok as u32);
        assert_eq!(status_at(1), HvStatus::Ok as u32);
        assert_eq!(status_at(2), HvStatus::Ok as u32);
        assert_eq!(status_at(3), HvStatus::Enosys as u32);
        assert_eq!(status_at(4), HvStatus::Eio as u32);

        // Full abort-with-bus -> reset confirmed -> quiesce -> reonline refused (no black hole!) -> reattach.
        assert_eq!(svc.arena().used_frames(), 2);
        assert_eq!(svc.abort_device_with_bus(0, &mut mmio), (0, true));
        assert_eq!(mmio.status, 0);
        assert_eq!(svc.mark_device_quiesced(0, &mut bounce_mem), 1);
        assert_eq!(svc.arena().used_frames(), 0);
        assert_eq!(
            svc.reonline_device(0),
            Err(BounceIoError::MissingTransport { device_id: 0 })
        );
        svc.attach_virtio_mmio_device(
            0,
            1024,
            16,
            0xFE10_0000,
            0x1000,
            &map,
            &mut mmio,
            &mut bounce_mem,
        )
        .unwrap();
        assert!(svc.is_device_online(0));
    }

    #[test]
    fn end_to_end_virtio_pci_net_init_tx_rx_and_notify_multiplier() {
        let map = test_map();
        let mut svc = BounceIoService::new(&map, P0_RODATA_END).unwrap();
        let mut p0_mem = MockP0Mem::new(P0_RODATA_END);
        let mut bounce_mem = MemBuf::new(0);
        let pci = MockPci::new_modern(VIRTIO_PCI_DEV_NET_MODERN);
        let mut bars = [None; 6];
        bars[0] = Some(PciBarWindow {
            base: 0xFE00_0000,
            len: 0x4000,
            is_io: false,
        });
        let bdf = PciBdf {
            bus: 0,
            dev: 4,
            func: 0,
        };
        let mut bus = MockVirtioPciBus {
            common_base: 0xFE00_0000,
            notify_base: 0xFE00_1000,
            notify_len: 0x100,
            offered: VIRTIO_F_VERSION_1 | VIRTIO_NET_F_CSUM | VIRTIO_NET_F_HOST_TSO4,
            dfsel: 0,
            gfsel: 0,
            status: 0,
            q_size: 16,
            q_enable: 0,
            q_noff: 3,
            last_notify_addr: None,
            fail_notify: false,
        };
        svc.attach_virtio_pci_device(2, 0, 8, &pci, bdf, &bars, &map, &mut bus, &mut bounce_mem)
            .unwrap();
        assert_eq!(bus.q_enable, 1);

        p0_mem.data[0x300..0x380].fill(0x7E);
        p0_mem.data[0x200..0x280].fill(0x11);
        let rx_desc = BounceIoDesc {
            req_id: 200,
            buf_gpa: P0_RODATA_END + 0x200,
            lba: 0,
            op: BounceIoOp::NetRx.as_u16(),
            device_id: 2,
            len: 128,
            flags: 0,
            reserved: 0,
        };
        let tx_desc = BounceIoDesc {
            req_id: 201,
            buf_gpa: P0_RODATA_END + 0x300,
            lba: 0,
            op: BounceIoOp::NetTx.as_u16(),
            device_id: 2,
            len: 128,
            flags: 0,
            reserved: 0,
        };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(rx_desc));
        p0_mem.data[BOUNCE_DESC_WIRE_LEN..2 * BOUNCE_DESC_WIRE_LEN]
            .copy_from_slice(&encode_bounce_desc_le(tx_desc));
        assert_eq!(
            svc.handle_bounce_io_submit_with_bus(
                &map,
                0,
                P0_RODATA_END,
                2,
                &p0_mem,
                &mut bounce_mem,
                &mut bus
            ),
            Ok(2)
        );
        // Doorbell address used notify_off (3) * multiplier (4) = +12.
        assert_eq!(bus.last_notify_addr, Some(0xFE00_1000 + 12));
        // RX landed on queue 0, TX landed on queue 1!
        assert_eq!(svc.in_flight_entry(200).unwrap().vq_index, Some(0));
        assert_eq!(svc.in_flight_entry(201).unwrap().vq_index, Some(1));

        // Partial RX (64 of 128 bytes offered) copies exact 64 bytes and leaves tail untouched.
        mock_device_complete_queue(
            &svc,
            2,
            VIRTIO_NET_RX_QUEUE,
            &mut bounce_mem,
            VIRTIO_BLK_S_OK,
            Some(0x55),
            None,
            Some(64),
        );
        mock_device_complete_queue(
            &svc,
            2,
            VIRTIO_NET_TX_QUEUE,
            &mut bounce_mem,
            VIRTIO_BLK_S_OK,
            None,
            None,
            Some(0),
        );
        assert_eq!(
            svc.poll_upstream_completions(2, 4, &mut p0_mem, &mut bounce_mem),
            Ok(2)
        );
        assert!(p0_mem.data[0x200..0x240].iter().all(|&b| b == 0x55));
        assert!(p0_mem.data[0x240..0x280].iter().all(|&b| b == 0x11));

        // Abort quarantines BOTH RX and TX ring extents (2 rings * 2 frames = 4 frames).
        assert_eq!(svc.abort_device_with_bus(2, &mut bus), (0, true));
        assert_eq!(svc.arena().quarantined_extent_count(), 2);
        assert_eq!(svc.mark_device_quiesced(2, &mut bounce_mem), 2);
        assert_eq!(svc.arena().used_frames(), 0);
    }

    #[test]
    fn arena_confinement_zeroize_on_free_stale_generation_and_zero_frame_error() {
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
        assert_eq!(verify_swiotlb_disjoint(&map), Ok(map.swiotlb));

        // Request larger than entire arena returns InvalidAllocationLength (not Ok(0)).
        let mut mem = MemBuf::new(0xAA);
        assert_eq!(
            arena.alloc_extent((SWIOTLB_LEN as usize) + 4096, &mut mem),
            Err(BounceIoError::InvalidAllocationLength {
                len: (SWIOTLB_LEN as usize) + 4096
            })
        );

        let ext = arena.alloc_extent(5000, &mut mem).expect("alloc 2 frames");
        assert_eq!(ext.frame_count, 2);
        assert!(mem.data[..8192].iter().all(|&b| b == 0));

        // Dirty tail byte, mark in-flight, verify free rejected.
        mem.data[8191] = 0x5A;
        arena.mark_in_flight(ext).unwrap();
        assert!(matches!(
            arena.free_extent(ext, &mut mem),
            Err(BounceIoError::InvalidExtentState {
                state: BounceSlotState::InFlight
            })
        ));
        arena.quarantine_for_device(ext, 7).unwrap();
        assert_eq!(arena.quarantined_extent_count(), 1);
        mem.fail_zero = true;
        assert_eq!(
            arena.release_quarantined(ext, &mut mem),
            Err(BounceIoError::MemIo(HvStatus::Eio))
        );
        // Failed wipe MUST keep extent Quarantined (with owner_device intact).
        assert_eq!(arena.extent_state(ext), Some(BounceSlotState::Quarantined));
        assert!(arena.has_quarantined_for_device(7));
        assert_eq!(arena.used_frames(), 2);

        mem.fail_zero = false;
        arena.release_quarantined(ext, &mut mem).unwrap();
        assert!(!arena.has_quarantined_for_device(7));
        assert!(mem.data[..8192].iter().all(|&b| b == 0));

        // Stale-handle generation check: reallocating same slot rejects old handle.
        let ext2 = arena.alloc_extent(5000, &mut mem).unwrap();
        assert_eq!(ext2.index, ext.index);
        assert_ne!(ext2.generation, ext.generation);
        assert_eq!(
            arena.free_extent(ext, &mut mem),
            Err(BounceIoError::InvalidExtentHandle)
        );
        arena.free_extent(ext2, &mut mem).unwrap();

        // Zero-frame arena rejected as InvalidRange.
        let mut empty_arena = BounceArena::empty();
        assert_eq!(
            empty_arena.alloc_extent(512, &mut mem),
            Err(BounceIoError::InvalidAllocationLength { len: 512 })
        );
    }

    #[test]
    fn validation_bounds_batch_limit_duplicate_req_id_and_abort_reservation() {
        let map = test_map();
        let mut svc = BounceIoService::new(&map, P0_RODATA_END).unwrap();
        svc.register_device(blk_dev(1)).unwrap();
        svc.set_p0_staging_range(P0_RODATA_END, 0x1000).unwrap();
        let mut p0_mem = MockP0Mem::new(P0_RODATA_END);
        let mut bounce_mem = MemBuf::new(0);

        // Non-P0 caller rejected.
        assert_eq!(
            svc.handle_bounce_io_submit(&map, 1, P0_RODATA_END, 1, &p0_mem, &mut bounce_mem),
            Err(BounceIoError::NotPartition0 {
                caller_partition_id: 1
            })
        );
        // Batch > MAX_BOUNCE_SUBMIT_BATCH rejected.
        assert_eq!(
            svc.handle_bounce_io_submit(
                &map,
                0,
                P0_RODATA_END,
                (MAX_BOUNCE_SUBMIT_BATCH as u16) + 1,
                &p0_mem,
                &mut bounce_mem
            ),
            Err(BounceIoError::BatchTooLarge {
                count: (MAX_BOUNCE_SUBMIT_BATCH as u16) + 1
            })
        );
        // Sector alignment, capacity exact-fit & off-by-one, gpa_end == p0.len.
        assert!(validate_blk_lba_and_len(1024, 1023, 512, 0).is_ok());
        assert_eq!(
            validate_blk_lba_and_len(1024, 1024, 512, 2),
            Err(BounceIoError::SectorOutOfRange {
                lba: 1024,
                sectors: 1
            })
        );
        assert_eq!(
            validate_blk_lba_and_len(1024, 0, 500, 3),
            Err(BounceIoError::InvalidDescriptor { index: 3 })
        );
        assert!(validate_p0_bounce_buffer(
            &map,
            P0_RODATA_END,
            None,
            P0_LEN - 512,
            512,
            1,
            BounceDirection::ToDevice
        )
        .is_ok());
        assert!(validate_p0_bounce_buffer(
            &map,
            P0_RODATA_END,
            None,
            P0_LEN - 256,
            512,
            1,
            BounceDirection::ToDevice
        )
        .is_err());

        // Staging range enforcement rejects buffer outside [P0_RODATA_END, +0x1000).
        let bad_stage = BounceIoDesc {
            req_id: 1,
            buf_gpa: P0_RODATA_END + 0x1000,
            lba: 0,
            op: BounceIoOp::Read.as_u16(),
            device_id: 1,
            len: 512,
            flags: 0,
            reserved: 0,
        };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(bad_stage));
        assert!(matches!(
            svc.handle_bounce_io_submit(&map, 0, P0_RODATA_END, 1, &p0_mem, &mut bounce_mem),
            Err(BounceIoError::InvalidP0Buffer { .. })
        ));

        // Duplicate req_id rejected both while in-flight AND while unpolled in comp_ring.
        let ok_desc = BounceIoDesc {
            req_id: 55,
            buf_gpa: P0_RODATA_END + 0x100,
            lba: 0,
            op: BounceIoOp::Write.as_u16(),
            device_id: 1,
            len: 512,
            flags: 0,
            reserved: 0,
        };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(ok_desc));
        assert_eq!(
            svc.handle_bounce_io_submit(&map, 0, P0_RODATA_END, 1, &p0_mem, &mut bounce_mem),
            Ok(1)
        );
        assert_eq!(
            svc.handle_bounce_io_submit(&map, 0, P0_RODATA_END, 1, &p0_mem, &mut bounce_mem),
            Err(BounceIoError::DuplicateReqId { req_id: 55 })
        );
        svc.complete_in_flight(55, HvStatus::Ok, 512, &mut p0_mem, &mut bounce_mem)
            .unwrap();
        assert_eq!(
            svc.handle_bounce_io_submit(&map, 0, P0_RODATA_END, 1, &p0_mem, &mut bounce_mem),
            Err(BounceIoError::DuplicateReqId { req_id: 55 })
        );
        assert_eq!(
            svc.handle_bounce_io_poll(&map, 0, P0_RODATA_END + 0x400, 4, &mut p0_mem),
            Ok(1)
        );

        // Fill completion ring to MAX_BOUNCE_COMPLETIONS - 1, verify only 1 more submit fits
        // and abort_device delivers it without dropping any completion.
        for k in 0..(MAX_BOUNCE_COMPLETIONS - 1) {
            svc.push_completion(BounceIoComp {
                req_id: 1000 + k as u64,
                status: 0,
                bytes_done: 0,
            })
            .unwrap();
        }
        let d1 = BounceIoDesc {
            req_id: 9001,
            buf_gpa: P0_RODATA_END + 0x100,
            lba: 0,
            op: BounceIoOp::Read.as_u16(),
            device_id: 1,
            len: 512,
            flags: 0,
            reserved: 0,
        };
        let d2 = BounceIoDesc {
            req_id: 9002,
            buf_gpa: P0_RODATA_END + 0x100,
            lba: 1,
            op: BounceIoOp::Read.as_u16(),
            device_id: 1,
            len: 512,
            flags: 0,
            reserved: 0,
        };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(d1));
        p0_mem.data[BOUNCE_DESC_WIRE_LEN..2 * BOUNCE_DESC_WIRE_LEN]
            .copy_from_slice(&encode_bounce_desc_le(d2));
        assert_eq!(
            svc.handle_bounce_io_submit(&map, 0, P0_RODATA_END, 2, &p0_mem, &mut bounce_mem),
            Ok(1)
        );
        assert_eq!(svc.abort_device(1), 1);
        assert_eq!(svc.pending_completions(), MAX_BOUNCE_COMPLETIONS);
        assert!(!svc.is_device_online(1));
        assert_eq!(
            svc.reonline_device(1),
            Err(BounceIoError::DeviceHasQuarantinedExtents { device_id: 1 })
        );
        // Unrelated device quiesce must not release device 1's extents.
        assert_eq!(svc.mark_device_quiesced(2, &mut bounce_mem), 0);
        assert_eq!(svc.mark_device_quiesced(1, &mut bounce_mem), 1);
        svc.reonline_device(1).unwrap();
        assert!(svc.is_device_online(1));
    }

    #[test]
    fn virtio_pci_discovery_handles_duplicate_first_wins_alignment_and_hostile_caps() {
        let map = test_map();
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
        let pci = MockPci::new_modern(VIRTIO_PCI_DEV_BLK_MODERN);
        let dev = discover_virtio_pci_device_for_map(&pci, bdf, &bars, &map)
            .unwrap()
            .expect("discovered virtio-blk");
        assert_eq!(dev.kind, UpstreamDeviceKind::Blk);

        // Unaligned or below-0x40 cap pointer rejected.
        let mut bad_ptr = MockPci::new_modern(VIRTIO_PCI_DEV_BLK_MODERN);
        bad_ptr.regs[0x34] = 0x3C;
        assert_eq!(
            discover_virtio_pci_device_for_map(&bad_ptr, bdf, &bars, &map),
            Err(BounceIoError::MalformedPciCapability)
        );
        bad_ptr.regs[0x34] = 0x42;
        assert_eq!(
            discover_virtio_pci_device_for_map(&bad_ptr, bdf, &bars, &map),
            Err(BounceIoError::MalformedPciCapability)
        );

        // Cycle rejected.
        let mut cyclic = MockPci::new_modern(VIRTIO_PCI_DEV_BLK_MODERN);
        cyclic.regs[0x74 + 1] = 0x40;
        assert_eq!(
            discover_virtio_pci_device_for_map(&cyclic, bdf, &bars, &map),
            Err(BounceIoError::MalformedPciCapability)
        );

        // Duplicate COMMON_CFG: first-wins!
        let mut dup = MockPci::new_modern(VIRTIO_PCI_DEV_BLK_MODERN);
        dup.regs[0x74 + 1] = 0x84;
        dup.regs[0x84] = PCI_CAP_ID_VENDOR_SPECIFIC;
        dup.regs[0x84 + 1] = 0x00;
        dup.regs[0x84 + 2] = 16;
        dup.regs[0x84 + 3] = VIRTIO_PCI_CAP_COMMON_CFG;
        dup.regs[0x84 + 4] = 0;
        dup.regs[0x84 + 8..0x84 + 12].copy_from_slice(&0x0800u32.to_le_bytes());
        dup.regs[0x84 + 12..0x84 + 16].copy_from_slice(&0x100u32.to_le_bytes());
        let dup_dev = discover_virtio_pci_device_for_map(&dup, bdf, &bars, &map)
            .unwrap()
            .unwrap();
        if let DiscoveredVirtioTransport::PciModern { common_cfg, .. } = dup_dev.transport {
            assert_eq!(common_cfg.offset, 0x0000);
        } else {
            panic!("expected PciModern");
        }

        // Notify length < 2 rejected.
        let mut short_notify = MockPci::new_modern(VIRTIO_PCI_DEV_BLK_MODERN);
        short_notify.regs[0x50 + 12..0x50 + 16].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            discover_virtio_pci_device_for_map(&short_notify, bdf, &bars, &map),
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
            discover_virtio_pci_device_for_map(&pci, bdf, &bad_bars, &map),
            Err(BounceIoError::BarOverlapsPrivateMemory { .. })
        ));
    }

    #[test]
    fn split_virtqueue_error_rollback_ro_before_wo_and_hostile_used_checks() {
        let map = test_map();
        let mut arena = BounceArena::from_partition_map(&map).unwrap();
        let mut mem = MemBuf::new(0);
        let mut vq = SplitVirtqueue::init_in_swiotlb(&mut arena, 4, &mut mem).unwrap();
        let data = arena.alloc_extent(512, &mut mem).unwrap();

        // Readable segment after writable rejected without leaking descriptors.
        assert_eq!(
            vq.push_chain(
                &arena,
                &[
                    VirtqSegment {
                        hpa: data.hpa,
                        len: 256,
                        device_writable: true
                    },
                    VirtqSegment {
                        hpa: data.hpa + 256,
                        len: 256,
                        device_writable: false
                    },
                ],
                &mut mem
            ),
            Err(BounceIoError::InvalidSegmentOrder)
        );
        assert_eq!(vq.free_count(), 4);

        // Fallible write_swiotlb mid-push must NOT leak descriptors!
        mem.fail_write_at = Some(1);
        assert_eq!(
            vq.push_chain(
                &arena,
                &[
                    VirtqSegment {
                        hpa: data.hpa,
                        len: 256,
                        device_writable: false
                    },
                    VirtqSegment {
                        hpa: data.hpa + 256,
                        len: 256,
                        device_writable: true
                    },
                ],
                &mut mem
            ),
            Err(BounceIoError::MemIo(HvStatus::Eio))
        );
        mem.fail_write_at = None;
        assert_eq!(vq.free_count(), 4);
        assert_eq!(vq.in_flight_count(), 0);

        // Release ring rejected while InFlight!
        let mut head = vq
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
        let used_base = vq.ring_extent().swiotlb_offset() + vq.layout().used_offset;
        // Hostile id >= queue_size rejected.
        mem.data[used_base + 2..used_base + 4].copy_from_slice(&1u16.to_le_bytes());
        mem.data[used_base + 4..used_base + 8].copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(
            vq.pop_used(&mem),
            Err(BounceIoError::InvalidUsedDescId { id: 9 })
        );
        // Valid pop then wrap-around.
        for iter in 0..6u16 {
            if iter > 0 {
                head = vq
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
            }
            let slot = usize::from(iter & 3);
            let elem_off = used_base + 4 + slot * VIRTQ_USED_ELEM_LEN;
            mem.data[elem_off..elem_off + 4].copy_from_slice(&u32::from(head).to_le_bytes());
            mem.data[elem_off + 4..elem_off + 8].copy_from_slice(&512u32.to_le_bytes());
            mem.data[used_base + 2..used_base + 4]
                .copy_from_slice(&iter.wrapping_add(1).to_le_bytes());
            assert_eq!(vq.pop_used(&mem).unwrap().unwrap().head_desc, head);
        }
        arena.free_extent(data, &mut mem).unwrap();
        vq.quarantine_ring(&mut arena, 0).unwrap();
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
    }

    #[test]
    fn init_and_attach_error_cleanup_releases_or_quarantines_ring() {
        let map = test_map();
        let mut svc = BounceIoService::new(&map, P0_RODATA_END).unwrap();
        let mut bounce_mem = MemBuf::new(0);

        struct FailingMmio {
            inner: MockVirtioMmio,
            fail_ready: bool,
            fail_reset_after_ready: bool,
            saw_ready_fail: bool,
        }
        impl MmioBus for FailingMmio {
            fn read_u32(&self, addr: u64) -> Option<u32> {
                if self.fail_reset_after_ready
                    && self.saw_ready_fail
                    && addr == self.inner.base + VIRTIO_MMIO_REG_STATUS
                {
                    return Some(1); // refuse to confirm reset
                }
                self.inner.read_u32(addr)
            }
            fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), HvStatus> {
                if self.fail_ready && addr == self.inner.base + VIRTIO_MMIO_REG_QUEUE_READY {
                    self.saw_ready_fail = true;
                    return Err(HvStatus::Eio);
                }
                self.inner.write_u32(addr, val)
            }
        }

        // Case 1: QUEUE_READY fails, reset confirmed -> ring zeroized & freed.
        let mut mmio_ok_reset = FailingMmio {
            inner: MockVirtioMmio::new(
                0xFE10_0000,
                u32::from(VIRTIO_DEVICE_ID_BLK),
                VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH,
            ),
            fail_ready: true,
            fail_reset_after_ready: false,
            saw_ready_fail: false,
        };
        let mut forbidden = [HpaRange::new(0, 0); 3 + MAX_PARTITIONS];
        let n = collect_forbidden_mmio_ranges(&map, &mut forbidden);
        assert_eq!(
            init_virtio_mmio_device(
                &mut mmio_ok_reset,
                svc.arena_mut(),
                &mut bounce_mem,
                0xFE10_0000,
                0x1000,
                8,
                &forbidden[..n],
            )
            .err(),
            Some(BounceIoError::MemIo(HvStatus::Eio))
        );
        assert_eq!(mmio_ok_reset.inner.status, 0);
        assert_eq!(svc.arena().used_frames(), 0);

        // Case 2: QUEUE_READY fails, reset NOT confirmed -> ring stays Quarantined.
        let mut mmio_bad_reset = FailingMmio {
            inner: MockVirtioMmio::new(
                0xFE10_0000,
                u32::from(VIRTIO_DEVICE_ID_BLK),
                VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH,
            ),
            fail_ready: true,
            fail_reset_after_ready: true,
            saw_ready_fail: false,
        };
        assert_eq!(
            init_virtio_mmio_device(
                &mut mmio_bad_reset,
                svc.arena_mut(),
                &mut bounce_mem,
                0xFE10_0000,
                0x1000,
                8,
                &forbidden[..n],
            )
            .err(),
            Some(BounceIoError::MemIo(HvStatus::Eio))
        );
        assert_eq!(svc.arena().quarantined_extent_count(), 1);
        assert_eq!(svc.arena().used_frames(), 2);

        // Case 3: attach_virtio_mmio_device with capacity_sectors == 0 fails register_device
        //         and resets + releases ring cleanly.
        let mut mmio_clean = MockVirtioMmio::new(
            0xFE10_0000,
            u32::from(VIRTIO_DEVICE_ID_BLK),
            VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH,
        );
        assert_eq!(
            svc.attach_virtio_mmio_device(
                5,
                0, // invalid capacity for Blk
                8,
                0xFE10_0000,
                0x1000,
                &map,
                &mut mmio_clean,
                &mut bounce_mem,
            ),
            Err(BounceIoError::InvalidDevice { device_id: 5 })
        );
        assert_eq!(mmio_clean.status, 0);
        assert_eq!(svc.arena().used_frames(), 2); // only case 2's quarantined ring remains
    }

    #[test]
    fn virtio_pci_two_byte_notify_and_error_keeps_in_flight() {
        let map = test_map();
        let mut svc = BounceIoService::new(&map, P0_RODATA_END).unwrap();
        let mut p0_mem = MockP0Mem::new(P0_RODATA_END);
        let mut bounce_mem = MemBuf::new(0);
        let mut pci = MockPci::new_modern(VIRTIO_PCI_DEV_NET_MODERN);
        // Shrink NOTIFY_CFG to exact 2-byte window at offset 0x1000 with multiplier 2.
        pci.regs[0x50 + 12..0x50 + 16].copy_from_slice(&2u32.to_le_bytes());
        pci.regs[0x50 + 16..0x50 + 20].copy_from_slice(&2u32.to_le_bytes());
        let mut bars = [None; 6];
        bars[0] = Some(PciBarWindow {
            base: 0xFE00_0000,
            len: 0x4000,
            is_io: false,
        });
        let bdf = PciBdf {
            bus: 0,
            dev: 5,
            func: 0,
        };
        let mut bus = MockVirtioPciBus {
            common_base: 0xFE00_0000,
            notify_base: 0xFE00_1000,
            notify_len: 2,
            offered: VIRTIO_F_VERSION_1 | VIRTIO_NET_F_CSUM,
            dfsel: 0,
            gfsel: 0,
            status: 0,
            q_size: 8,
            q_enable: 0,
            q_noff: 0,
            last_notify_addr: None,
            fail_notify: false,
        };
        svc.attach_virtio_pci_device(3, 0, 8, &pci, bdf, &bars, &map, &mut bus, &mut bounce_mem)
            .unwrap();

        let d1 = BounceIoDesc {
            req_id: 301,
            buf_gpa: P0_RODATA_END + 0x200,
            lba: 0,
            op: BounceIoOp::NetRx.as_u16(),
            device_id: 3,
            len: 64,
            flags: 0,
            reserved: 0,
        };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(d1));
        assert_eq!(
            svc.handle_bounce_io_submit_with_bus(
                &map,
                0,
                P0_RODATA_END,
                1,
                &p0_mem,
                &mut bounce_mem,
                &mut bus
            ),
            Ok(1)
        );
        assert_eq!(bus.last_notify_addr, Some(0xFE00_1000));

        // Notify error returns Err(MemIo(Eio)) AND keeps chain tracked InFlight.
        bus.fail_notify = true;
        let d2 = BounceIoDesc { req_id: 302, ..d1 };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(d2));
        assert_eq!(
            svc.handle_bounce_io_submit_with_bus(
                &map,
                0,
                P0_RODATA_END,
                1,
                &p0_mem,
                &mut bounce_mem,
                &mut bus
            ),
            Err(BounceIoError::MemIo(HvStatus::Eio))
        );
        assert!(svc.in_flight_entry(302).is_some());
        assert_eq!(svc.in_flight_count(), 2);
    }

    #[test]
    fn negotiate_net_features_gates_tso4_on_csum_and_pci_accepts_short_trailing_cap() {
        assert_eq!(
            negotiate_upstream_net_features(VIRTIO_F_VERSION_1 | VIRTIO_NET_F_HOST_TSO4),
            Ok(VIRTIO_F_VERSION_1)
        );
        assert_eq!(
            negotiate_upstream_net_features(
                VIRTIO_F_VERSION_1 | VIRTIO_NET_F_CSUM | VIRTIO_NET_F_HOST_TSO4
            ),
            Ok(VIRTIO_F_VERSION_1 | VIRTIO_NET_F_CSUM | VIRTIO_NET_F_HOST_TSO4)
        );

        // Trailing non-Virtio PCI capability (e.g., PM/MSI-X) at offset 0xF8 (8 bytes) must pass.
        let map = test_map();
        let mut pci = MockPci::new_modern(VIRTIO_PCI_DEV_BLK_MODERN);
        pci.regs[0x74 + 1] = 0xF8;
        pci.regs[0xF8] = 0x01; // PM cap ID (non-vendor-specific)
        pci.regs[0xF9] = 0x00;
        let mut bars = [None; 6];
        bars[0] = Some(PciBarWindow {
            base: 0xFE00_0000,
            len: 0x4000,
            is_io: false,
        });
        let bdf = PciBdf {
            bus: 0,
            dev: 6,
            func: 0,
        };
        assert!(discover_virtio_pci_device_for_map(&pci, bdf, &bars, &map)
            .unwrap()
            .is_some());

        // Vendor-specific cap at 0xFC (truncated < 5 bytes) is still rejected.
        pci.regs[0x74 + 1] = 0xFC;
        pci.regs[0xFC] = PCI_CAP_ID_VENDOR_SPECIFIC;
        pci.regs[0xFD] = 0x00;
        assert_eq!(
            discover_virtio_pci_device_for_map(&pci, bdf, &bars, &map),
            Err(BounceIoError::MalformedPciCapability)
        );
    }

    #[test]
    fn blk_short_read_eio_fail_closed_hostile_used_idx_and_bus_ext_handler() {
        let map = test_map();
        let mut svc = BounceIoService::new(&map, P0_RODATA_END).unwrap();
        let mut p0_mem = MockP0Mem::new(P0_RODATA_END);
        let mut bounce_mem = MemBuf::new(0);
        let mut mmio = MockVirtioMmio::new(
            0xFE10_0000,
            u32::from(VIRTIO_DEVICE_ID_BLK),
            VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH,
        );
        svc.attach_virtio_mmio_device(
            0,
            1024,
            16,
            0xFE10_0000,
            0x1000,
            &map,
            &mut mmio,
            &mut bounce_mem,
        )
        .unwrap();

        // Bus-less BounceIoExtHandler MUST refuse transport-attached devices (no silent queue).
        let rd = BounceIoDesc {
            req_id: 500,
            buf_gpa: P0_RODATA_END + 0x200,
            lba: 0,
            op: BounceIoOp::Read.as_u16(),
            device_id: 0,
            len: 512,
            flags: 0,
            reserved: 0,
        };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(rd));
        p0_mem.data[0x200..0x400].fill(0xDE);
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
                .unwrap();
            assert_eq!(res, HypercallResult::status(HvStatus::Eio));
        }

        // BounceIoBusExtHandler drives submit + doorbell + completion harvest end-to-end.
        {
            let mut bext =
                BounceIoBusExtHandler::new(&mut svc, &map, &mut p0_mem, &mut bounce_mem, &mut mmio);
            let res = bext
                .handle_extension(
                    0,
                    P0Call::BounceIoSubmit {
                        desc_gpa: P0_RODATA_END,
                        count: 1,
                    },
                )
                .unwrap();
            assert_eq!(res, HypercallResult::with_outputs(HvStatus::Ok, 1, 0, 0));
        }
        assert_eq!(mmio.notifies, 1);

        // Short read (used.bytes_written == 1 with status OK) MUST return Eio and leave P0 untouched.
        mock_device_complete_queue(
            &svc,
            0,
            0,
            &mut bounce_mem,
            VIRTIO_BLK_S_OK,
            Some(0x33),
            Some((VIRTIO_BLK_T_IN, 0)),
            Some(1),
        );
        {
            let mut bext =
                BounceIoBusExtHandler::new(&mut svc, &map, &mut p0_mem, &mut bounce_mem, &mut mmio);
            let res = bext
                .handle_extension(
                    0,
                    P0Call::BounceIoPoll {
                        comp_gpa: P0_RODATA_END + 0x500,
                        cap: 2,
                    },
                )
                .unwrap();
            assert_eq!(res, HypercallResult::with_outputs(HvStatus::Ok, 1, 0, 0));
        }
        let st = u32::from_le_bytes(p0_mem.data[0x508..0x50C].try_into().unwrap());
        assert_eq!(st, HvStatus::Eio as u32);
        assert!(p0_mem.data[0x200..0x400].iter().all(|&b| b == 0xDE));

        // Hostile used.idx jump MUST fail closed: abort device offline, quarantine extents + ring,
        // and enqueue Eio for pending request!
        let rd2 = BounceIoDesc { req_id: 501, ..rd };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(rd2));
        assert_eq!(
            svc.handle_bounce_io_submit_with_bus(
                &map,
                0,
                P0_RODATA_END,
                1,
                &p0_mem,
                &mut bounce_mem,
                &mut mmio
            ),
            Ok(1)
        );
        let slot = svc.device_slot(0).unwrap();
        let tr = svc.transports[slot].as_ref().unwrap();
        let used_idx_off =
            tr.queue.ring_extent().swiotlb_offset() + tr.queue.layout().used_offset + 2;
        bounce_mem.data[used_idx_off..used_idx_off + 2].copy_from_slice(&99u16.to_le_bytes());
        assert!(matches!(
            svc.poll_upstream_completions(0, 4, &mut p0_mem, &mut bounce_mem),
            Err(BounceIoError::InvalidUsedIdx { .. })
        ));
        assert!(!svc.is_device_online(0));
        assert_eq!(svc.in_flight_count(), 0);
        assert_eq!(svc.pending_completions(), 1);
        assert!(svc.arena().has_quarantined_for_device(0));
    }

    #[test]
    fn mutation_guards_dup_in_batch_rodata_non_p0_poll_oversized_comp_and_features_failed() {
        let map = test_map();
        let mut svc = BounceIoService::new(&map, P0_RODATA_END).unwrap();
        svc.register_device(blk_dev(1)).unwrap();
        let mut p0_mem = MockP0Mem::new(P0_RODATA_END);
        let mut bounce_mem = MemBuf::new(0);

        // Non-P0 poll rejected.
        assert_eq!(
            svc.handle_bounce_io_poll(&map, 1, P0_RODATA_END, 1, &mut p0_mem),
            Err(BounceIoError::NotPartition0 {
                caller_partition_id: 1
            })
        );
        // Rodata destination on Read rejected.
        assert!(validate_p0_bounce_buffer(
            &map,
            P0_RODATA_END,
            None,
            0x2000,
            512,
            1,
            BounceDirection::FromDevice
        )
        .is_err());

        // Duplicate req_id within a single batch rejected atomically (0 accepted).
        let d = BounceIoDesc {
            req_id: 777,
            buf_gpa: P0_RODATA_END + 0x100,
            lba: 0,
            op: BounceIoOp::Read.as_u16(),
            device_id: 1,
            len: 512,
            flags: 0,
            reserved: 0,
        };
        p0_mem.data[0..BOUNCE_DESC_WIRE_LEN].copy_from_slice(&encode_bounce_desc_le(d));
        p0_mem.data[BOUNCE_DESC_WIRE_LEN..2 * BOUNCE_DESC_WIRE_LEN]
            .copy_from_slice(&encode_bounce_desc_le(d));
        assert_eq!(
            svc.handle_bounce_io_submit(&map, 0, P0_RODATA_END, 2, &p0_mem, &mut bounce_mem),
            Err(BounceIoError::DuplicateReqId { req_id: 777 })
        );
        assert_eq!(svc.in_flight_count(), 0);

        // Oversized bytes_done in complete_in_flight rejected as Eio.
        assert_eq!(
            svc.handle_bounce_io_submit(&map, 0, P0_RODATA_END, 1, &p0_mem, &mut bounce_mem),
            Ok(1)
        );
        let c = svc
            .complete_in_flight(777, HvStatus::Ok, 1024, &mut p0_mem, &mut bounce_mem)
            .unwrap();
        assert_eq!(c.status, HvStatus::Eio as u32);
        assert_eq!(c.bytes_done, 0);

        // release_ring MUST fail while ring is still InFlight.
        let vq = SplitVirtqueue::init_in_swiotlb(svc.arena_mut(), 4, &mut bounce_mem).unwrap();
        assert!(matches!(
            vq.release_ring(svc.arena_mut(), &mut bounce_mem),
            Err(BounceIoError::InvalidExtentState {
                state: BounceSlotState::InFlight
            })
        ));

        // FEATURES_OK re-read with DEVICE_NEEDS_RESET must fail init.
        struct NeedsResetMmio(MockVirtioMmio);
        impl MmioBus for NeedsResetMmio {
            fn read_u32(&self, addr: u64) -> Option<u32> {
                let val = self.0.read_u32(addr)?;
                if addr == self.0.base + VIRTIO_MMIO_REG_STATUS
                    && (val & u32::from(VIRTIO_STATUS_FEATURES_OK)) != 0
                {
                    return Some(val | u32::from(VIRTIO_STATUS_DEVICE_NEEDS_RESET));
                }
                Some(val)
            }
            fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), HvStatus> {
                self.0.write_u32(addr, val)
            }
        }
        let mut nr = NeedsResetMmio(MockVirtioMmio::new(
            0xFE10_0000,
            u32::from(VIRTIO_DEVICE_ID_BLK),
            VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH,
        ));
        let mut forbidden = [HpaRange::new(0, 0); 3 + MAX_PARTITIONS];
        let n = collect_forbidden_mmio_ranges(&map, &mut forbidden);
        assert!(matches!(
            init_virtio_mmio_device(
                &mut nr,
                svc.arena_mut(),
                &mut bounce_mem,
                0xFE10_0000,
                0x1000,
                8,
                &forbidden[..n],
            ),
            Err(BounceIoError::DeviceInitFailed)
        ));
    }

    #[test]
    fn split_virtqueue_uses_atomic_u16_and_u32_ring_ops() {
        extern crate std;
        use std::vec;
        use std::vec::Vec;

        struct RefSpyBounceMem {
            inner: MemBuf,
            u16_loads: core::cell::RefCell<Vec<usize>>,
            u16_stores: Vec<(usize, u16)>,
            u32_loads: core::cell::RefCell<Vec<usize>>,
            raw_reads: core::cell::RefCell<Vec<(usize, usize)>>,
            raw_writes: Vec<(usize, usize)>,
        }

        impl RefSpyBounceMem {
            fn new() -> Self {
                Self {
                    inner: MemBuf::new(0),
                    u16_loads: core::cell::RefCell::new(Vec::new()),
                    u16_stores: Vec::new(),
                    u32_loads: core::cell::RefCell::new(Vec::new()),
                    raw_reads: core::cell::RefCell::new(Vec::new()),
                    raw_writes: Vec::new(),
                }
            }

            fn clear_logs(&mut self) {
                self.u16_loads.borrow_mut().clear();
                self.u16_stores.clear();
                self.u32_loads.borrow_mut().clear();
                self.raw_reads.borrow_mut().clear();
                self.raw_writes.clear();
            }
        }

        impl BounceMem for RefSpyBounceMem {
            fn read_swiotlb(&self, swiotlb_offset: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
                self.raw_reads
                    .borrow_mut()
                    .push((swiotlb_offset, dst.len()));
                self.inner.read_swiotlb(swiotlb_offset, dst)
            }
            fn write_swiotlb(&mut self, swiotlb_offset: usize, src: &[u8]) -> Result<(), HvStatus> {
                self.raw_writes.push((swiotlb_offset, src.len()));
                self.inner.write_swiotlb(swiotlb_offset, src)
            }
            fn zero_swiotlb(&mut self, swiotlb_offset: usize, len: usize) -> Result<(), HvStatus> {
                self.inner.zero_swiotlb(swiotlb_offset, len)
            }
            fn load_u16_acquire(&self, swiotlb_offset: usize) -> Result<u16, HvStatus> {
                self.u16_loads.borrow_mut().push(swiotlb_offset);
                self.inner.load_u16_acquire(swiotlb_offset)
            }
            fn store_u16_release(
                &mut self,
                swiotlb_offset: usize,
                val: u16,
            ) -> Result<(), HvStatus> {
                self.u16_stores.push((swiotlb_offset, val));
                self.inner.store_u16_release(swiotlb_offset, val)
            }
            fn load_u32_acquire(&self, swiotlb_offset: usize) -> Result<u32, HvStatus> {
                self.u32_loads.borrow_mut().push(swiotlb_offset);
                self.inner.load_u32_acquire(swiotlb_offset)
            }
        }

        let map = test_map();
        let mut arena = BounceArena::from_partition_map(&map).unwrap();
        let mut spy = RefSpyBounceMem::new();
        let mut vq = SplitVirtqueue::init_in_swiotlb(&mut arena, 8, &mut spy).unwrap();
        let base = vq.ring_extent().swiotlb_offset();
        let layout = vq.layout();
        assert_eq!(
            spy.u16_stores,
            vec![(base + layout.avail_offset, VRING_AVAIL_F_NO_INTERRUPT)]
        );
        assert!(spy.raw_writes.is_empty());

        spy.clear_logs();
        let data_ext = arena.alloc_extent(512, &mut spy).unwrap();
        let segs = [VirtqSegment {
            hpa: data_ext.hpa,
            len: 512,
            device_writable: true,
        }];
        let head = vq.push_chain(&arena, &segs, &mut spy).unwrap();
        let avail_ring_off = base + layout.avail_offset + 4;
        let avail_idx_off = base + layout.avail_offset + 2;
        assert_eq!(
            spy.u16_stores,
            vec![(avail_ring_off, head), (avail_idx_off, 1)]
        );
        assert!(
            spy.raw_writes
                .iter()
                .all(|&(off, _)| off != avail_ring_off && off != avail_idx_off),
            "push_chain must not write avail ring/idx via raw write_swiotlb: {:?}",
            spy.raw_writes
        );

        let used_idx_off = base + layout.used_offset + 2;
        let used_elem_off = base + layout.used_offset + 4;
        spy.inner.data[used_elem_off..used_elem_off + 4]
            .copy_from_slice(&u32::from(head).to_le_bytes());
        spy.inner.data[used_elem_off + 4..used_elem_off + 8].copy_from_slice(&512u32.to_le_bytes());
        spy.inner.data[used_idx_off..used_idx_off + 2].copy_from_slice(&1u16.to_le_bytes());

        spy.clear_logs();
        let comp = vq.pop_used(&spy).unwrap().expect("one completion");
        assert_eq!(
            comp,
            UsedCompletion {
                head_desc: head,
                bytes_written: 512,
            }
        );
        assert_eq!(*spy.u16_loads.borrow(), vec![used_idx_off]);
        assert_eq!(
            *spy.u32_loads.borrow(),
            vec![used_elem_off, used_elem_off + 4]
        );
        assert!(
            spy.raw_reads.borrow().is_empty(),
            "pop_used must not use raw read_swiotlb: {:?}",
            *spy.raw_reads.borrow()
        );
    }

    #[test]
    fn volatile_bounce_mem_atomic_u16_no_tear_across_byte_carry() {
        extern crate std;
        use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
        use std::sync::Arc;
        use std::thread;

        #[repr(align(16))]
        struct AtomicWords([AtomicU32; 16]);

        #[repr(align(16))]
        struct AtomicHalfwords([AtomicU16; 32]);

        // Misalignment, OOB, and u32 round-trip validation on VolatileBounceMem atomic helpers.
        {
            let words = AtomicWords([const { AtomicU32::new(0) }; 16]);
            // SAFETY: `words.0` is 16-byte aligned, 64 bytes long, and exclusively accessed here.
            let mut vmem = unsafe {
                arch::VolatileBounceMem::new(words.0.as_ptr().cast::<u8>().cast_mut(), 64)
            };
            assert_eq!(vmem.load_u16_acquire(1), Err(HvStatus::Einval));
            assert_eq!(vmem.store_u16_release(1, 0x1234), Err(HvStatus::Einval));
            assert_eq!(vmem.load_u16_acquire(63), Err(HvStatus::Einval));
            assert_eq!(vmem.store_u16_release(64, 0), Err(HvStatus::Einval));
            assert_eq!(vmem.load_u32_acquire(2), Err(HvStatus::Einval));
            assert_eq!(
                vmem.store_u32_release(2, 0x1234_5678),
                Err(HvStatus::Einval)
            );
            assert_eq!(vmem.load_u32_acquire(61), Err(HvStatus::Einval));
            assert_eq!(vmem.store_u32_release(64, 0), Err(HvStatus::Einval));
            assert_eq!(vmem.store_u32_release(8, 0xDEAD_BEEF), Ok(()));
            assert_eq!(vmem.load_u32_acquire(8), Ok(0xDEAD_BEEF));
        }

        let buf = Arc::new(AtomicHalfwords(
            [const { AtomicU16::new(0x00FFu16.to_le()) }; 32],
        ));
        let writer_buf = Arc::clone(&buf);
        let done = Arc::new(AtomicBool::new(false));
        let done_writer = Arc::clone(&done);

        let writer = thread::spawn(move || {
            for step in 0u32..50_000 {
                // Every pair flips BOTH bytes across a carry boundary:
                // even high byte always has low byte 0xFF; odd high byte always has low byte 0x00.
                let hi = (step & 0xFF) as u16;
                let lo = if (hi & 1) == 0 { 0x00FF } else { 0x0000 };
                let val = (hi << 8) | lo;
                writer_buf.0[0].store(val.to_le(), Ordering::Release);
            }
            done_writer.store(true, Ordering::Release);
        });

        // SAFETY: `buf` stays allocated inside `Arc` until `writer.join()`, and both sides
        // access slot 0 as an aligned `AtomicU16`.
        let vmem =
            unsafe { arch::VolatileBounceMem::new(buf.0.as_ptr().cast::<u8>().cast_mut(), 64) };
        let mut reads = 0usize;
        while !done.load(Ordering::Acquire) || reads < 1_000 {
            let val = vmem.load_u16_acquire(0).expect("aligned u16 load");
            let hi = (val >> 8) & 0xFF;
            let lo = val & 0xFF;
            let expected_lo = if (hi & 1) == 0 { 0xFF } else { 0x00 };
            assert_eq!(
                lo, expected_lo,
                "observed torn u16 value {val:#06x} (hi={hi:#04x}, lo={lo:#04x})"
            );
            reads += 1;
        }
        writer.join().expect("writer thread panicked");
        assert!(reads >= 1_000);
    }
}
