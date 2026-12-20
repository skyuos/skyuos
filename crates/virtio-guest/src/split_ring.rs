//! 256-slot Virtio 1.2 split-ring core over [`UntypedSliceOps`].
//!
//! Implements the pinned Virtio 1.2 profile specified in `docs/skyuos-design.md` §5:
//! - Hardcoded [`QUEUE_SIZE`] = `256` with modular `idx & 0xFF` ([`RING_MASK`]) indexing.
//! - Shared intra-slot layout constants imported from `hv_abi` inside each 12 KiB
//!   `VIRTIO_QUEUE_META` slot (`desc` at `+0x0000`, `avail` at `+0x1000`, `used` at `+0x2000`).
//! - Strict pinned feature negotiation with **no fallback**.
//! - Descriptor free list with in-use bitmap, private shadow `chain_next` links, and
//!   in-flight `published` tracking so `free_chain`, `push_avail`, and `pop_used` never
//!   trust device-mutable DMA fields.
//! - `EVENT_IDX` notification suppression and halt re-check protocol
//!   (`publish_avail_and_should_notify`, `push_avail_and_should_notify`,
//!   `arm_used_event`, `recheck_used_event_before_halt`) over `hv_abi::VRING_*`
//!   offsets (design §7.1).

use core::fmt;

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::ArenaRegion;

use crate::event_idx::{need_event, HaltCheck};

pub use hv_abi::{
    VRING_AVAIL_FLAGS_OFFSET, VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_OFFSET, VRING_AVAIL_RING_OFFSET,
    VRING_AVAIL_SIZE, VRING_AVAIL_USED_EVENT_OFFSET, VRING_BASE_ALIGN, VRING_DESC_OFFSET,
    VRING_DESC_SIZE, VRING_DESC_TABLE_SIZE, VRING_QUEUE_META_SIZE, VRING_QUEUE_SIZE,
    VRING_RING_MASK, VRING_USED_AVAIL_EVENT_OFFSET, VRING_USED_ELEM_SIZE, VRING_USED_FLAGS_OFFSET,
    VRING_USED_IDX_OFFSET, VRING_USED_OFFSET, VRING_USED_RING_OFFSET, VRING_USED_SIZE,
};

/// Pinned Virtio 1.2 split-ring depth (design §5).
pub const QUEUE_SIZE: usize = VRING_QUEUE_SIZE;

/// Bitmask for modular ring indexing (`idx & RING_MASK`).
pub const RING_MASK: u16 = VRING_RING_MASK;

/// Virtio 1.2 §6: `VIRTIO_RING_F_EVENT_IDX` (bit 29).
pub const VIRTIO_RING_F_EVENT_IDX: u64 = 1u64 << 29;

/// Virtio 1.2 §6: `VIRTIO_F_VERSION_1` (bit 32).
pub const VIRTIO_F_VERSION_1: u64 = 1u64 << 32;

/// Virtio 1.2 §5.2.3: `VIRTIO_BLK_F_FLUSH` (bit 9).
pub const VIRTIO_BLK_F_FLUSH: u64 = 1u64 << 9;

/// Virtio 1.2 §5.1.3: `VIRTIO_NET_F_CSUM` (bit 0).
pub const VIRTIO_NET_F_CSUM: u64 = 1u64 << 0;

/// Virtio 1.2 §5.1.3: `VIRTIO_NET_F_GUEST_CSUM` (bit 1).
pub const VIRTIO_NET_F_GUEST_CSUM: u64 = 1u64 << 1;

/// Virtio 1.2 §5.1.3: `VIRTIO_NET_F_GUEST_TSO4` (bit 7).
pub const VIRTIO_NET_F_GUEST_TSO4: u64 = 1u64 << 7;

/// Virtio 1.2 §5.1.3: `VIRTIO_NET_F_HOST_TSO4` (bit 11).
pub const VIRTIO_NET_F_HOST_TSO4: u64 = 1u64 << 11;

/// Common pinned feature bits required on every Virtio device.
pub const REQUIRED_COMMON_FEATURES: u64 = VIRTIO_F_VERSION_1 | VIRTIO_RING_F_EVENT_IDX;

/// Exact pinned feature bitset negotiated with `virtio-blk` (no fallback).
pub const REQUIRED_BLK_FEATURES: u64 = REQUIRED_COMMON_FEATURES | VIRTIO_BLK_F_FLUSH;

/// Exact pinned feature bitset negotiated with `virtio-net` (no fallback).
pub const REQUIRED_NET_FEATURES: u64 = REQUIRED_COMMON_FEATURES
    | VIRTIO_NET_F_CSUM
    | VIRTIO_NET_F_GUEST_CSUM
    | VIRTIO_NET_F_HOST_TSO4
    | VIRTIO_NET_F_GUEST_TSO4;

/// Virtio 1.2 §2.7.5: buffer continues via the `next` descriptor field.
pub const VRING_DESC_F_NEXT: u16 = 1;

/// Virtio 1.2 §2.7.5: buffer is device-writable (otherwise device-readable).
pub const VRING_DESC_F_WRITE: u16 = 2;

/// Size in bytes of one descriptor entry (`struct virtq_desc`).
pub const DESC_SIZE: usize = VRING_DESC_SIZE;

/// Size in bytes of one used-ring element (`struct virtq_used_elem`).
pub const USED_ELEM_SIZE: usize = VRING_USED_ELEM_SIZE;

/// Required alignment (bytes) for the queue base offset inside the DMA arena.
pub const QUEUE_BASE_ALIGN: usize = VRING_BASE_ALIGN;

/// Byte offset of the descriptor table within a 12 KiB `VIRTIO_QUEUE_META` slot.
pub const DESC_TABLE_OFFSET: usize = VRING_DESC_OFFSET;

/// Byte size of the 256-entry descriptor table (`256 * 16 = 4096` bytes).
pub const DESC_TABLE_SIZE: usize = VRING_DESC_TABLE_SIZE;

/// Byte offset of the available ring within a 12 KiB `VIRTIO_QUEUE_META` slot.
pub const AVAIL_OFFSET: usize = VRING_AVAIL_OFFSET;

/// Relative offset of `avail.flags` (`u16`) within the queue slot.
pub const AVAIL_FLAGS_OFFSET: usize = VRING_AVAIL_FLAGS_OFFSET;

/// Relative offset of `avail.idx` (`u16`) within the queue slot.
pub const AVAIL_IDX_OFFSET: usize = VRING_AVAIL_IDX_OFFSET;

/// Relative offset of `avail.ring[0]` (`[u16; 256]`) within the queue slot.
pub const AVAIL_RING_OFFSET: usize = VRING_AVAIL_RING_OFFSET;

/// Relative offset of `avail.used_event` (`u16`) within the queue slot.
pub const AVAIL_USED_EVENT_OFFSET: usize = VRING_AVAIL_USED_EVENT_OFFSET;

/// Unpadded byte size of `struct virtq_avail` (`2 + 2 + 512 + 2 = 518` bytes).
pub const AVAIL_SIZE: usize = VRING_AVAIL_SIZE;

/// Byte offset of the used ring within a 12 KiB `VIRTIO_QUEUE_META` slot.
pub const USED_OFFSET: usize = VRING_USED_OFFSET;

/// Relative offset of `used.flags` (`u16`) within the queue slot.
pub const USED_FLAGS_OFFSET: usize = VRING_USED_FLAGS_OFFSET;

/// Relative offset of `used.idx` (`u16`) within the queue slot.
pub const USED_IDX_OFFSET: usize = VRING_USED_IDX_OFFSET;

/// Relative offset of `used.ring[0]` (`[UsedElem; 256]`) within the queue slot.
pub const USED_RING_OFFSET: usize = VRING_USED_RING_OFFSET;

/// Relative offset of `used.avail_event` (`u16`) within the queue slot.
pub const USED_AVAIL_EVENT_OFFSET: usize = VRING_USED_AVAIL_EVENT_OFFSET;

/// Unpadded byte size of `struct virtq_used` (`2 + 2 + 2048 + 2 = 2054` bytes).
pub const USED_SIZE: usize = VRING_USED_SIZE;

/// Total size in bytes of each queue metadata slot (12 KiB = 3 × 4 KiB pages).
pub const QUEUE_META_SIZE: usize = VRING_QUEUE_META_SIZE;

/// Sentinel marking the end of the intrusive descriptor free list or shadow chain.
const CHAIN_END: u16 = u16::MAX;

/// Number of pushes that constitutes a full `u16` index wrap-around (`65_536`).
const FULL_IDX_WRAP: u32 = (u16::MAX as u32) + 1;

const _: () = {
    assert!(QUEUE_SIZE < CHAIN_END as usize);
    assert!(FULL_IDX_WRAP == 65_536);
};

/// Errors returned by [`SplitRing`] operations and pinned feature negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VirtioError {
    /// Underlying DMA access returned a [`FrameError`].
    Frame(FrameError),
    /// Device did not offer all required pinned Virtio 1.2 feature bits.
    MissingFeatures {
        /// Full required feature bitmask for the device.
        required: u64,
        /// Subset of `required` that was absent from the offered bitmask.
        missing: u64,
    },
    /// Queue base offset is unaligned, smaller than [`QUEUE_META_SIZE`], or overflows `usize`.
    InvalidQueueLayout,
    /// Descriptor free list or in-flight budget is exhausted.
    QueueFull,
    /// Descriptor index is outside `0..QUEUE_SIZE`.
    InvalidDescriptorIndex(u16),
    /// Attempted to write or publish a descriptor that is not currently allocated.
    DescriptorNotInUse(u16),
    /// Attempted to modify, re-publish, or free a descriptor head that is currently in flight.
    DescriptorInFlight(u16),
    /// Attempted to free a descriptor that is not currently allocated.
    DoubleFree(u16),
    /// Descriptor chain contains a cycle or exceeds [`QUEUE_SIZE`] entries.
    DescriptorCycle(u16),
    /// Requested descriptor chain length is `0` or exceeds [`QUEUE_SIZE`].
    InvalidChainLength(usize),
    /// Device-published `used.idx` jumped ahead by more than `num_in_flight` or moved backwards.
    InvalidUsedIndex {
        /// Highest wrapping `u16` `used.idx` consistent with `num_in_flight`.
        expected_max: u16,
        /// Raw `used.idx` read from DMA.
        observed: u16,
    },
    /// Device-published `used_elem.id` is outside `0..QUEUE_SIZE`.
    InvalidUsedDescriptorId(u32),
    /// Device-published `used_elem.id` does not correspond to a currently published chain head.
    UnpublishedUsedDescriptor(u16),
}

impl From<FrameError> for VirtioError {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

impl fmt::Display for VirtioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(err) => write!(f, "virtio DMA frame error: {err}"),
            Self::MissingFeatures { required, missing } => {
                write!(
                    f,
                    "device missing required virtio features: missing={missing:#x}, required={required:#x}"
                )
            }
            Self::InvalidQueueLayout => {
                f.write_str("invalid virtio split-ring queue offset or region size")
            }
            Self::QueueFull => f.write_str("virtio descriptor table or in-flight budget exhausted"),
            Self::InvalidDescriptorIndex(idx) => {
                write!(f, "virtio descriptor index out of range: {idx}")
            }
            Self::DescriptorNotInUse(idx) => {
                write!(f, "virtio descriptor is not allocated: {idx}")
            }
            Self::DescriptorInFlight(idx) => {
                write!(f, "virtio descriptor head is currently in flight: {idx}")
            }
            Self::DoubleFree(idx) => {
                write!(f, "virtio descriptor double-free: {idx}")
            }
            Self::DescriptorCycle(idx) => {
                write!(f, "virtio descriptor chain cycle detected at index {idx}")
            }
            Self::InvalidChainLength(len) => {
                write!(f, "invalid virtio descriptor chain length: {len}")
            }
            Self::InvalidUsedIndex {
                expected_max,
                observed,
            } => write!(
                f,
                "invalid virtio used.idx: observed={observed}, expected_max={expected_max}"
            ),
            Self::InvalidUsedDescriptorId(id) => {
                write!(f, "virtio used element descriptor id out of range: {id}")
            }
            Self::UnpublishedUsedDescriptor(id) => {
                write!(f, "virtio used element id is not published: {id}")
            }
        }
    }
}

impl core::error::Error for VirtioError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Frame(err) => Some(err),
            _ => None,
        }
    }
}

/// Negotiates the pinned `virtio-blk` feature bitset with no fallback.
///
/// Fails with [`VirtioError::MissingFeatures`] if any bit in [`REQUIRED_BLK_FEATURES`]
/// is missing from `offered`. Extra unrequested bits are ignored; on success, returns
/// strictly [`REQUIRED_BLK_FEATURES`].
pub const fn negotiate_blk_features(offered: u64) -> Result<u64, VirtioError> {
    negotiate_exact_features(offered, REQUIRED_BLK_FEATURES)
}

/// Negotiates the pinned `virtio-net` feature bitset with no fallback.
///
/// Fails with [`VirtioError::MissingFeatures`] if any bit in [`REQUIRED_NET_FEATURES`]
/// is missing from `offered`. Extra unrequested bits are ignored; on success, returns
/// strictly [`REQUIRED_NET_FEATURES`].
pub const fn negotiate_net_features(offered: u64) -> Result<u64, VirtioError> {
    negotiate_exact_features(offered, REQUIRED_NET_FEATURES)
}

const fn negotiate_exact_features(offered: u64, required: u64) -> Result<u64, VirtioError> {
    let missing = required & !offered;
    if missing != 0 {
        Err(VirtioError::MissingFeatures { required, missing })
    } else {
        Ok(required)
    }
}

/// A single 16-byte Virtio 1.2 split-ring descriptor (`struct virtq_desc`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Desc {
    /// Buffer address or DMA arena offset (little-endian in ring memory).
    pub addr: u64,
    /// Buffer length in bytes (little-endian in ring memory).
    pub len: u32,
    /// Descriptor flags ([`VRING_DESC_F_NEXT`], [`VRING_DESC_F_WRITE`]).
    pub flags: u16,
    /// Next descriptor index when [`VRING_DESC_F_NEXT`] is set.
    pub next: u16,
}

impl Desc {
    /// Encodes this descriptor into its 16-byte little-endian wire representation.
    pub const fn to_le_bytes(self) -> [u8; DESC_SIZE] {
        let addr = self.addr.to_le_bytes();
        let len = self.len.to_le_bytes();
        let flags = self.flags.to_le_bytes();
        let next = self.next.to_le_bytes();
        [
            addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], addr[6], addr[7], len[0], len[1],
            len[2], len[3], flags[0], flags[1], next[0], next[1],
        ]
    }

    /// Decodes a 16-byte little-endian descriptor wire representation.
    pub const fn from_le_bytes(raw: [u8; DESC_SIZE]) -> Self {
        let addr = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let flags = u16::from_le_bytes([raw[12], raw[13]]);
        let next = u16::from_le_bytes([raw[14], raw[15]]);
        Self {
            addr,
            len,
            flags,
            next,
        }
    }
}

/// A single validated Virtio 1.2 split-ring used element (`struct virtq_used_elem`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsedElem {
    /// Validated descriptor chain head index (`0..QUEUE_SIZE`).
    pub id: u16,
    /// Total bytes written by the device into writable descriptor buffer(s).
    pub len: u32,
}

/// Guest-side state for a 256-slot Virtio 1.2 split ring in `[STATIC_DMA_ARENA]`.
///
/// Intentionally not `Clone` so two handles cannot alias the same queue slot's
/// descriptor free list, shadow chain table, or `avail.idx`/`last_used_idx` cursors.
#[derive(Debug)]
pub struct SplitRing {
    base_offset: usize,
    free_list: [u16; QUEUE_SIZE],
    chain_next: [u16; QUEUE_SIZE],
    in_use: [bool; QUEUE_SIZE],
    in_flight: [bool; QUEUE_SIZE],
    published: [bool; QUEUE_SIZE],
    free_head: u16,
    free_count: usize,
    num_in_flight: u16,
    avail_idx: u16,
    last_avail_notified: u16,
    unchecked_avail_pushes: u32,
    last_used_idx: u16,
}

impl SplitRing {
    /// Creates a new [`SplitRing`] anchored at `base_offset` within a DMA region,
    /// assuming the 12 KiB slot is already zero-initialized.
    ///
    /// Prefer [`Self::init_in_dma`] or [`Self::init_from_region`] when attaching to a
    /// DMA region that may contain stale bytes.
    ///
    /// Returns [`VirtioError::InvalidQueueLayout`] if `base_offset` is not 16-byte aligned
    /// or `base_offset + QUEUE_META_SIZE` overflows `usize`.
    pub fn new(base_offset: usize) -> Result<Self, VirtioError> {
        validate_base_offset(base_offset)?;

        let mut free_list = [CHAIN_END; QUEUE_SIZE];
        let mut i = 0;
        while i + 1 < QUEUE_SIZE {
            free_list[i] = (i + 1) as u16;
            i += 1;
        }

        Ok(Self {
            base_offset,
            free_list,
            chain_next: [CHAIN_END; QUEUE_SIZE],
            in_use: [false; QUEUE_SIZE],
            in_flight: [false; QUEUE_SIZE],
            published: [false; QUEUE_SIZE],
            free_head: 0,
            free_count: QUEUE_SIZE,
            num_in_flight: 0,
            avail_idx: 0,
            last_avail_notified: 0,
            unchecked_avail_pushes: 0,
            last_used_idx: 0,
        })
    }

    /// Creates a new [`SplitRing`] from a `VIRTIO_QUEUE_META` [`ArenaRegion`],
    /// assuming the 12 KiB slot is already zero-initialized.
    pub fn from_region(region: ArenaRegion) -> Result<Self, VirtioError> {
        if region.len < QUEUE_META_SIZE {
            return Err(VirtioError::InvalidQueueLayout);
        }
        Self::new(region.offset)
    }

    /// Zero-initializes the 12 KiB metadata slot at `base_offset` in `dma` and returns
    /// a fresh [`SplitRing`] whose guest cursors and free list match the zeroed ring.
    pub fn init_in_dma<D: UntypedSliceOps>(
        base_offset: usize,
        dma: &D,
    ) -> Result<Self, VirtioError> {
        let ring = Self::new(base_offset)?;
        zero_queue_slot(base_offset, dma)?;
        Ok(ring)
    }

    /// Zero-initializes `region` in `dma` and returns a fresh [`SplitRing`] anchored
    /// at `region.offset`.
    pub fn init_from_region<D: UntypedSliceOps>(
        region: ArenaRegion,
        dma: &D,
    ) -> Result<Self, VirtioError> {
        if region.len < QUEUE_META_SIZE {
            return Err(VirtioError::InvalidQueueLayout);
        }
        Self::init_in_dma(region.offset, dma)
    }

    /// Resets a quiesced queue by zeroing its 12 KiB DMA metadata slot and then
    /// rebuilding `avail_idx`, `last_avail_notified`, `unchecked_avail_pushes`,
    /// `last_used_idx`, `num_in_flight`, `in_flight`, `published`, `chain_next`,
    /// `in_use`, and the free list to their fresh-ring state.
    ///
    /// Callers must ensure the device is no longer accessing this queue before calling
    /// `reset`. If zeroing fails bounds validation or returns an error, in-memory state
    /// is left unchanged and the caller should re-initialize the slot before resuming
    /// traffic.
    pub fn reset<D: UntypedSliceOps>(&mut self, dma: &D) -> Result<(), VirtioError> {
        zero_queue_slot(self.base_offset, dma)?;

        let mut i = 0;
        while i + 1 < QUEUE_SIZE {
            self.free_list[i] = (i + 1) as u16;
            i += 1;
        }
        self.free_list[QUEUE_SIZE - 1] = CHAIN_END;
        self.chain_next.fill(CHAIN_END);
        self.in_use.fill(false);
        self.in_flight.fill(false);
        self.published.fill(false);
        self.free_head = 0;
        self.free_count = QUEUE_SIZE;
        self.num_in_flight = 0;
        self.avail_idx = 0;
        self.last_avail_notified = 0;
        self.unchecked_avail_pushes = 0;
        self.last_used_idx = 0;
        Ok(())
    }

    /// Returns the base byte offset of this queue slot within the DMA region.
    pub const fn base_offset(&self) -> usize {
        self.base_offset
    }

    /// Returns the number of currently available free descriptors (`0..=QUEUE_SIZE`).
    pub const fn free_count(&self) -> usize {
        self.free_count
    }

    /// Returns the number of published descriptor chains currently in flight (`0..=QUEUE_SIZE`).
    pub const fn num_in_flight(&self) -> u16 {
        self.num_in_flight
    }

    /// Returns `true` if descriptor `idx` is in range and currently allocated.
    pub const fn is_in_use(&self, idx: u16) -> bool {
        let i = idx as usize;
        i < QUEUE_SIZE && self.in_use[i]
    }

    /// Returns `true` if descriptor `idx` is in range and belongs to a chain currently in flight.
    pub const fn is_in_flight(&self, idx: u16) -> bool {
        let i = idx as usize;
        i < QUEUE_SIZE && self.in_flight[i]
    }

    /// Returns `true` if descriptor `idx` is in range and currently published as an in-flight head.
    pub const fn is_published(&self, idx: u16) -> bool {
        let i = idx as usize;
        i < QUEUE_SIZE && self.published[i]
    }

    /// Returns the cached guest producer index (`avail.idx`).
    pub const fn avail_idx(&self) -> u16 {
        self.avail_idx
    }

    /// Returns the `avail.idx` watermark at the last `EVENT_IDX` notify check.
    pub const fn last_avail_notified(&self) -> u16 {
        self.last_avail_notified
    }

    /// Returns the cached guest consumer index (`last_used_idx`).
    pub const fn last_used_idx(&self) -> u16 {
        self.last_used_idx
    }

    /// Allocates a single descriptor index from the free list.
    pub fn alloc_desc(&mut self) -> Result<u16, VirtioError> {
        if self.free_count == 0 || self.free_head == CHAIN_END {
            return Err(VirtioError::QueueFull);
        }
        let idx = self.free_head;
        let i = idx as usize;
        debug_assert!(
            i < QUEUE_SIZE && !self.in_use[i] && !self.in_flight[i] && !self.published[i]
        );
        self.free_head = self.free_list[i];
        self.free_list[i] = CHAIN_END;
        self.chain_next[i] = CHAIN_END;
        self.in_use[i] = true;
        self.free_count -= 1;
        Ok(idx)
    }

    /// Returns a previously allocated, non-in-flight descriptor index to the free list (LIFO).
    ///
    /// Rejects out-of-range indices, double-frees, and any descriptor belonging to an
    /// in-flight chain (head or non-head) without modifying ring state.
    pub fn free_desc(&mut self, idx: u16) -> Result<(), VirtioError> {
        let i = idx as usize;
        if i >= QUEUE_SIZE {
            return Err(VirtioError::InvalidDescriptorIndex(idx));
        }
        if !self.in_use[i] || self.free_count >= QUEUE_SIZE {
            return Err(VirtioError::DoubleFree(idx));
        }
        if self.in_flight[i] {
            return Err(VirtioError::DescriptorInFlight(idx));
        }
        self.in_use[i] = false;
        self.chain_next[i] = CHAIN_END;
        self.free_list[i] = self.free_head;
        self.free_head = idx;
        self.free_count += 1;
        Ok(())
    }

    /// Allocates `out.len()` descriptors atomically, links their private shadow
    /// `chain_next` entries (`out[0] -> out[1] -> ...`), and writes their indices into `out`.
    ///
    /// Returns the chain head (`out[0]`). On failure (empty `out`, `out.len() > QUEUE_SIZE`,
    /// or insufficient free descriptors), neither `self` nor `out` is modified.
    pub fn alloc_chain(&mut self, out: &mut [u16]) -> Result<u16, VirtioError> {
        if out.is_empty() || out.len() > QUEUE_SIZE {
            return Err(VirtioError::InvalidChainLength(out.len()));
        }
        if out.len() > self.free_count {
            return Err(VirtioError::QueueFull);
        }
        for slot in out.iter_mut() {
            *slot = self.alloc_desc()?;
        }
        for pair in out.windows(2) {
            self.chain_next[pair[0] as usize] = pair[1];
        }
        if let Some(&last) = out.last() {
            self.chain_next[last as usize] = CHAIN_END;
        }
        Ok(out[0])
    }

    /// Walks and frees a descriptor chain starting at `head` using only private shadow
    /// `chain_next` state (never reading device-mutable DMA memory).
    ///
    /// Performs a bounded (`<= QUEUE_SIZE`) validation walk first so any out-of-range
    /// index, cycle, double-free, or in-flight descriptor leaves the free list completely
    /// unchanged. Returns the number of descriptors freed.
    pub fn free_chain(&mut self, head: u16) -> Result<usize, VirtioError> {
        let mut chain = [0u16; QUEUE_SIZE];
        let chain_len = self.walk_private_chain(head, &mut chain, VirtioError::DoubleFree)?;

        // Free in reverse order so `head` ends up at the top of the LIFO free list.
        for &idx in chain[..chain_len].iter().rev() {
            self.free_desc(idx)?;
        }
        Ok(chain_len)
    }

    /// Writes `desc` into descriptor table slot `idx` in little-endian byte order and
    /// updates the private shadow `chain_next[idx]` entry.
    ///
    /// Rejects out-of-range `idx`, unallocated descriptors, any descriptor belonging to an
    /// in-flight chain (head or non-head), and out-of-range `desc.next` when
    /// [`VRING_DESC_F_NEXT`] is set. Shadow state is updated only after the DMA write
    /// succeeds.
    pub fn write_desc<D: UntypedSliceOps>(
        &mut self,
        dma: &D,
        idx: u16,
        desc: Desc,
    ) -> Result<(), VirtioError> {
        let off = self.desc_offset(idx)?;
        let i = idx as usize;
        if !self.in_use[i] {
            return Err(VirtioError::DescriptorNotInUse(idx));
        }
        if self.in_flight[i] {
            return Err(VirtioError::DescriptorInFlight(idx));
        }
        let next_link = if (desc.flags & VRING_DESC_F_NEXT) != 0 {
            if (desc.next as usize) >= QUEUE_SIZE {
                return Err(VirtioError::InvalidDescriptorIndex(desc.next));
            }
            desc.next
        } else {
            CHAIN_END
        };
        dma.write_bytes(off, &desc.to_le_bytes())?;
        self.chain_next[i] = next_link;
        Ok(())
    }

    /// Reads descriptor table slot `idx` in little-endian byte order.
    pub fn read_desc<D: UntypedSliceOps>(&self, dma: &D, idx: u16) -> Result<Desc, VirtioError> {
        let off = self.desc_offset(idx)?;
        let mut raw = [0u8; DESC_SIZE];
        dma.read_bytes(off, &mut raw)?;
        Ok(Desc::from_le_bytes(raw))
    }

    /// Publishes descriptor chain head `head` onto `avail.ring`.
    ///
    /// Walks the entire private `chain_next` chain starting at `head` (bounded
    /// `<= QUEUE_SIZE`), rejecting out-of-range indices, cycles, unallocated descriptors,
    /// and any descriptor already in flight. On DMA success, marks every descriptor in the
    /// chain `in_flight`, marks `head` `published`, updates `avail_idx`, and increments
    /// `num_in_flight`. Returns the newly published `avail.idx`.
    /// Call [`Self::publish_avail_and_should_notify`] (or use
    /// [`Self::push_avail_and_should_notify`]) to execute the `EVENT_IDX` fence and
    /// `used.avail_event` check.
    pub fn push_avail<D: UntypedSliceOps>(
        &mut self,
        dma: &D,
        head: u16,
    ) -> Result<u16, VirtioError> {
        if (head as usize) >= QUEUE_SIZE {
            return Err(VirtioError::InvalidDescriptorIndex(head));
        }
        if usize::from(self.num_in_flight) >= QUEUE_SIZE {
            return Err(VirtioError::QueueFull);
        }
        let mut chain = [0u16; QUEUE_SIZE];
        let chain_len =
            self.walk_private_chain(head, &mut chain, VirtioError::DescriptorNotInUse)?;

        let slot = usize::from(self.avail_idx & RING_MASK);
        let ring_off = self.base_offset + AVAIL_RING_OFFSET + slot * 2;
        dma.store_u16_release(ring_off, head)?;
        dma.fence_seq_cst();
        let new_idx = self.avail_idx.wrapping_add(1);
        dma.store_u16_release(self.base_offset + AVAIL_IDX_OFFSET, new_idx)?;

        for &idx in &chain[..chain_len] {
            self.in_flight[idx as usize] = true;
        }
        self.published[head as usize] = true;
        self.avail_idx = new_idx;
        self.unchecked_avail_pushes = self
            .unchecked_avail_pushes
            .saturating_add(1)
            .min(FULL_IDX_WRAP);
        self.num_in_flight += 1;
        Ok(new_idx)
    }

    /// Pops one completed entry from `used.ring` if `used.idx` has advanced past `last_used_idx`.
    ///
    /// Validates `used.idx.wrapping_sub(last_used_idx) <= num_in_flight` (rejecting both
    /// forward jumps beyond in-flight count and backwards movement), issues
    /// `dma.fence_seq_cst()`, reads `used.ring[last_used_idx & 0xFF]`, verifies
    /// `id < QUEUE_SIZE && published[id]`, and only then clears `in_flight` along the
    /// private `chain_next` chain, clears `published[id]`, decrements `num_in_flight`,
    /// and advances `last_used_idx`.
    pub fn pop_used<D: UntypedSliceOps>(
        &mut self,
        dma: &D,
    ) -> Result<Option<UsedElem>, VirtioError> {
        let used_idx = self.read_used_idx(dma)?;
        let pending = used_idx.wrapping_sub(self.last_used_idx);
        if pending == 0 {
            return Ok(None);
        }
        if pending > self.num_in_flight {
            return Err(VirtioError::InvalidUsedIndex {
                expected_max: self.last_used_idx.wrapping_add(self.num_in_flight),
                observed: used_idx,
            });
        }
        dma.fence_seq_cst();
        let slot = usize::from(self.last_used_idx & RING_MASK);
        let elem_off = self.base_offset + USED_RING_OFFSET + slot * USED_ELEM_SIZE;
        let raw_id = dma.load_u32_acquire(elem_off)?;
        let len = dma.load_u32_acquire(elem_off + 4)?;
        if raw_id >= QUEUE_SIZE as u32 {
            return Err(VirtioError::InvalidUsedDescriptorId(raw_id));
        }
        let id = raw_id as u16;
        if !self.published[id as usize] {
            return Err(VirtioError::UnpublishedUsedDescriptor(id));
        }

        let mut cur = id;
        for _ in 0..=QUEUE_SIZE {
            let i = cur as usize;
            if i >= QUEUE_SIZE || !self.in_flight[i] {
                break;
            }
            self.in_flight[i] = false;
            let next = self.chain_next[i];
            if next == CHAIN_END {
                break;
            }
            cur = next;
        }
        self.published[id as usize] = false;
        self.num_in_flight -= 1;
        self.last_used_idx = self.last_used_idx.wrapping_add(1);
        Ok(Some(UsedElem { id, len }))
    }

    /// Reads `avail.idx` from DMA with `Acquire` ordering.
    pub fn read_avail_idx<D: UntypedSliceOps>(&self, dma: &D) -> Result<u16, VirtioError> {
        Ok(dma.load_u16_acquire(self.base_offset + AVAIL_IDX_OFFSET)?)
    }

    /// Reads `used.idx` from DMA with `Acquire` ordering.
    pub fn read_used_idx<D: UntypedSliceOps>(&self, dma: &D) -> Result<u16, VirtioError> {
        Ok(dma.load_u16_acquire(self.base_offset + USED_IDX_OFFSET)?)
    }

    /// Reads the device-published `used.avail_event` threshold with `Acquire` ordering.
    pub fn read_avail_event<D: UntypedSliceOps>(&self, dma: &D) -> Result<u16, VirtioError> {
        Ok(dma.load_u16_acquire(self.base_offset + USED_AVAIL_EVENT_OFFSET)?)
    }

    /// Writes the guest's `avail.used_event` threshold with `Release` ordering.
    pub fn write_used_event<D: UntypedSliceOps>(
        &self,
        dma: &D,
        event: u16,
    ) -> Result<(), VirtioError> {
        dma.store_u16_release(self.base_offset + AVAIL_USED_EVENT_OFFSET, event)?;
        Ok(())
    }

    /// Reads `avail.ring[idx & 0xFF]` from DMA with `Acquire` ordering.
    pub fn read_avail_ring_entry<D: UntypedSliceOps>(
        &self,
        dma: &D,
        idx: u16,
    ) -> Result<u16, VirtioError> {
        let slot = usize::from(idx & RING_MASK);
        Ok(dma.load_u16_acquire(self.base_offset + AVAIL_RING_OFFSET + slot * 2)?)
    }

    /// Publishes the cached `avail.idx` with `Release` ordering, issues a full `SeqCst`
    /// store-load barrier, reads `used.avail_event`, and returns whether the guest must
    /// notify the device (design §7.1, Virtio 1.2 §2.7.10).
    ///
    /// If no new entries were pushed since the last successful notify check
    /// (`unchecked_avail_pushes == 0`), returns `Ok(false)` without issuing any DMA
    /// operations. If `65_536` or more pushes occurred since the last check (so
    /// `avail.idx` may have wrapped back to `last_avail_notified`), this still
    /// executes the `Release` store, `SeqCst` barrier, and `avail_event` load and
    /// returns `Ok(true)` so a notification is never dropped.
    ///
    /// `last_avail_notified` and `unchecked_avail_pushes` are updated only after both
    /// the `avail.idx` store and `used.avail_event` load succeed so a transient DMA
    /// error never drops a pending notification.
    pub fn publish_avail_and_should_notify<D: UntypedSliceOps>(
        &mut self,
        dma: &D,
    ) -> Result<bool, VirtioError> {
        if self.unchecked_avail_pushes == 0 {
            return Ok(false);
        }
        let old_idx = self.last_avail_notified;
        let new_idx = self.avail_idx;
        dma.store_u16_release(self.base_offset + VRING_AVAIL_IDX_OFFSET, new_idx)?;
        self.check_avail_event_and_advance(dma, old_idx, new_idx)
    }

    /// Pushes descriptor chain head `head` via [`Self::push_avail`], then executes the
    /// `SeqCst` store-load barrier and `used.avail_event` check without a redundant
    /// `avail.idx` store.
    ///
    /// Returns `Ok(true)` if the caller should ring `HvCall::DmaNotify` (including when
    /// `65_536` or more unchecked pushes have saturated the wrap counter), or `Ok(false)`
    /// if the notification is suppressed by `EVENT_IDX`.
    pub fn push_avail_and_should_notify<D: UntypedSliceOps>(
        &mut self,
        dma: &D,
        head: u16,
    ) -> Result<bool, VirtioError> {
        let old_idx = self.last_avail_notified;
        let new_idx = self.push_avail(dma, head)?;
        self.check_avail_event_and_advance(dma, old_idx, new_idx)
    }

    /// Writes `avail.used_event = self.last_used_idx` with `Release` ordering to arm
    /// completion notifications for the next entry the device publishes (design §7.1).
    pub fn arm_used_event<D: UntypedSliceOps>(&self, dma: &D) -> Result<(), VirtioError> {
        dma.store_u16_release(
            self.base_offset + VRING_AVAIL_USED_EVENT_OFFSET,
            self.last_used_idx,
        )?;
        Ok(())
    }

    /// Arms `avail.used_event = self.last_used_idx`, executes a full `SeqCst` store-load
    /// barrier, and re-reads `used.idx` before calling `PollOrHalt` (design §7.1).
    ///
    /// Matches the agent-side mirror of Linux's `virtqueue_enable_cb_prepare` +
    /// double-check pattern so a completion published concurrently with the halt
    /// transition is never lost. Rejects hostile `used.idx` jumps beyond `num_in_flight`
    /// or backwards movement with [`VirtioError::InvalidUsedIndex`].
    pub fn recheck_used_event_before_halt<D: UntypedSliceOps>(
        &self,
        dma: &D,
    ) -> Result<HaltCheck, VirtioError> {
        self.arm_used_event(dma)?;
        dma.fence_seq_cst();
        let used_idx = dma.load_u16_acquire(self.base_offset + VRING_USED_IDX_OFFSET)?;
        let pending = used_idx.wrapping_sub(self.last_used_idx);
        if pending == 0 {
            return Ok(HaltCheck::SafeToHalt);
        }
        if pending > self.num_in_flight {
            return Err(VirtioError::InvalidUsedIndex {
                expected_max: self.last_used_idx.wrapping_add(self.num_in_flight),
                observed: used_idx,
            });
        }
        Ok(HaltCheck::WorkPending {
            observed_used_idx: used_idx,
        })
    }

    fn check_avail_event_and_advance<D: UntypedSliceOps>(
        &mut self,
        dma: &D,
        old_idx: u16,
        new_idx: u16,
    ) -> Result<bool, VirtioError> {
        let saturated = self.unchecked_avail_pushes >= FULL_IDX_WRAP;
        // Store-load barrier ensures the avail_event load cannot be hoisted before avail.idx.
        dma.fence_seq_cst();
        let avail_event = dma.load_u16_acquire(self.base_offset + VRING_USED_AVAIL_EVENT_OFFSET)?;
        self.last_avail_notified = new_idx;
        self.unchecked_avail_pushes = 0;
        Ok(saturated || need_event(avail_event, new_idx, old_idx))
    }

    #[cfg(test)]
    pub(crate) fn set_cursors_for_test(
        &mut self,
        avail_idx: u16,
        last_avail_notified: u16,
        last_used_idx: u16,
    ) {
        self.avail_idx = avail_idx;
        self.last_avail_notified = last_avail_notified;
        self.unchecked_avail_pushes = 0;
        self.last_used_idx = last_used_idx;
    }

    fn walk_private_chain(
        &self,
        head: u16,
        out: &mut [u16; QUEUE_SIZE],
        not_in_use_err: fn(u16) -> VirtioError,
    ) -> Result<usize, VirtioError> {
        let mut seen = [false; QUEUE_SIZE];
        let mut chain_len = 0usize;
        let mut cur = head;

        for _ in 0..=QUEUE_SIZE {
            let i = cur as usize;
            if i >= QUEUE_SIZE {
                return Err(VirtioError::InvalidDescriptorIndex(cur));
            }
            if seen[i] {
                return Err(VirtioError::DescriptorCycle(cur));
            }
            if !self.in_use[i] {
                return Err(not_in_use_err(cur));
            }
            if self.in_flight[i] {
                return Err(VirtioError::DescriptorInFlight(cur));
            }
            seen[i] = true;
            out[chain_len] = cur;
            chain_len += 1;

            let next = self.chain_next[i];
            if next == CHAIN_END {
                break;
            }
            cur = next;
        }

        Ok(chain_len)
    }

    const fn desc_offset(&self, idx: u16) -> Result<usize, VirtioError> {
        let i = idx as usize;
        if i >= QUEUE_SIZE {
            return Err(VirtioError::InvalidDescriptorIndex(idx));
        }
        Ok(self.base_offset + DESC_TABLE_OFFSET + i * DESC_SIZE)
    }
}

const fn validate_base_offset(base_offset: usize) -> Result<(), VirtioError> {
    if !base_offset.is_multiple_of(QUEUE_BASE_ALIGN)
        || base_offset.checked_add(QUEUE_META_SIZE).is_none()
    {
        return Err(VirtioError::InvalidQueueLayout);
    }
    Ok(())
}

fn zero_queue_slot<D: UntypedSliceOps>(base_offset: usize, dma: &D) -> Result<(), VirtioError> {
    if !base_offset
        .checked_add(QUEUE_META_SIZE)
        .is_some_and(|end| end <= dma.len())
    {
        return Err(VirtioError::Frame(FrameError::OutOfBounds));
    }
    let zeros = [0u8; 256];
    let mut off = 0usize;
    while off < QUEUE_META_SIZE {
        let chunk = zeros.len().min(QUEUE_META_SIZE - off);
        dma.write_bytes(base_offset + off, &zeros[..chunk])?;
        off += chunk;
    }
    Ok(())
}

#[cfg(kani)]
#[path = "kani_harnesses.rs"]
mod kani_proofs;

#[cfg(test)]
mod tests {
    extern crate std;
    use std::error::Error;
    use std::string::ToString;

    use frame_mock::MockDmaRegion;
    use hv_abi::{VIRTIO_BLK_RING, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_RING, VIRTIO_QUEUE_META};

    use super::*;

    fn device_push_used(dma: &MockDmaRegion, base: usize, idx: u16, id: u32, len: u32) {
        let slot = usize::from(idx & RING_MASK);
        let elem_off = base + USED_RING_OFFSET + slot * USED_ELEM_SIZE;
        dma.store_u32_release(elem_off, id).unwrap();
        dma.store_u32_release(elem_off + 4, len).unwrap();
        dma.fence_seq_cst();
        dma.store_u16_release(base + USED_IDX_OFFSET, idx.wrapping_add(1))
            .unwrap();
    }

    #[test]
    fn layout_non_overlap_across_all_three_queues() {
        let queues = [VIRTIO_BLK_RING, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_RING];
        for (i, region) in queues.iter().enumerate() {
            assert_eq!(region.len, QUEUE_META_SIZE);
            assert!(VIRTIO_QUEUE_META.contains_range(region.offset, QUEUE_META_SIZE));
            assert_eq!(region.offset % QUEUE_BASE_ALIGN, 0);

            let desc_end = region.offset + DESC_TABLE_OFFSET + DESC_TABLE_SIZE;
            let avail_start = region.offset + AVAIL_OFFSET;
            let avail_end = avail_start + AVAIL_SIZE;
            let used_start = region.offset + USED_OFFSET;
            let used_end = used_start + USED_SIZE;

            assert_eq!(DESC_TABLE_SIZE, 256 * 16);
            assert_eq!(AVAIL_SIZE, 518);
            assert_eq!(USED_SIZE, 2054);
            assert!(desc_end <= avail_start);
            assert!(avail_end <= used_start);
            assert!(used_end <= region.end());

            for (j, other) in queues.iter().enumerate() {
                if i != j {
                    assert!(region.end() <= other.offset || other.end() <= region.offset);
                }
            }

            let ring = SplitRing::from_region(*region).unwrap();
            assert_eq!(ring.base_offset(), region.offset);
        }

        assert_eq!(
            SplitRing::new(1).unwrap_err(),
            VirtioError::InvalidQueueLayout
        );
        assert_eq!(
            SplitRing::new(usize::MAX - 15).unwrap_err(),
            VirtioError::InvalidQueueLayout
        );
        assert_eq!(
            SplitRing::from_region(ArenaRegion::new(0, QUEUE_META_SIZE - 1)).unwrap_err(),
            VirtioError::InvalidQueueLayout
        );
    }

    #[test]
    fn feature_negotiation_is_strict_with_no_fallback() {
        assert_eq!(REQUIRED_COMMON_FEATURES, (1 << 32) | (1 << 29));
        assert_eq!(REQUIRED_BLK_FEATURES, (1 << 32) | (1 << 29) | (1 << 9));
        assert_eq!(
            REQUIRED_NET_FEATURES,
            (1 << 32) | (1 << 29) | (1 << 0) | (1 << 1) | (1 << 7) | (1 << 11)
        );

        assert_eq!(
            negotiate_blk_features(REQUIRED_BLK_FEATURES),
            Ok(REQUIRED_BLK_FEATURES)
        );
        assert_eq!(
            negotiate_net_features(REQUIRED_NET_FEATURES),
            Ok(REQUIRED_NET_FEATURES)
        );

        let extra = (1u64 << 5) | (1u64 << 11) | (1u64 << 28) | (1u64 << 40);
        assert_eq!(
            negotiate_blk_features(REQUIRED_BLK_FEATURES | extra),
            Ok(REQUIRED_BLK_FEATURES)
        );
        assert_eq!(
            negotiate_net_features(REQUIRED_NET_FEATURES | extra),
            Ok(REQUIRED_NET_FEATURES)
        );

        for bit in 0..64u32 {
            let mask = 1u64 << bit;
            if (REQUIRED_BLK_FEATURES & mask) != 0 {
                assert_eq!(
                    negotiate_blk_features(REQUIRED_BLK_FEATURES & !mask),
                    Err(VirtioError::MissingFeatures {
                        required: REQUIRED_BLK_FEATURES,
                        missing: mask,
                    })
                );
            }
            if (REQUIRED_NET_FEATURES & mask) != 0 {
                assert_eq!(
                    negotiate_net_features(REQUIRED_NET_FEATURES & !mask),
                    Err(VirtioError::MissingFeatures {
                        required: REQUIRED_NET_FEATURES,
                        missing: mask,
                    })
                );
            }
        }
    }

    #[test]
    fn free_list_exhaustion_lifo_double_free_and_bounds() {
        let mut ring = SplitRing::from_region(VIRTIO_BLK_RING).unwrap();
        assert_eq!(ring.free_count(), QUEUE_SIZE);

        for expected in 0..QUEUE_SIZE as u16 {
            let idx = ring.alloc_desc().unwrap();
            assert_eq!(idx, expected);
            assert!(ring.is_in_use(idx));
        }
        assert_eq!(ring.free_count(), 0);
        assert_eq!(ring.alloc_desc(), Err(VirtioError::QueueFull));

        // LIFO reuse.
        ring.free_desc(42).unwrap();
        ring.free_desc(7).unwrap();
        assert_eq!(ring.free_count(), 2);
        assert!(!ring.is_in_use(42));
        assert!(!ring.is_in_use(7));
        assert_eq!(ring.alloc_desc(), Ok(7));
        assert_eq!(ring.alloc_desc(), Ok(42));
        assert_eq!(ring.free_count(), 0);

        // Double-free rejection.
        ring.free_desc(100).unwrap();
        assert_eq!(ring.free_desc(100), Err(VirtioError::DoubleFree(100)));
        assert_eq!(ring.free_count(), 1);

        // Out-of-range rejection.
        assert_eq!(
            ring.free_desc(QUEUE_SIZE as u16),
            Err(VirtioError::InvalidDescriptorIndex(QUEUE_SIZE as u16))
        );
        assert_eq!(
            ring.free_desc(u16::MAX),
            Err(VirtioError::InvalidDescriptorIndex(u16::MAX))
        );
        assert!(!ring.is_in_use(QUEUE_SIZE as u16));
    }

    #[test]
    fn alloc_chain_and_free_chain_use_private_shadow_links() {
        let dma = MockDmaRegion::default();
        let mut ring = SplitRing::init_from_region(VIRTIO_NET_RX_RING, &dma).unwrap();

        let mut empty = [];
        assert_eq!(
            ring.alloc_chain(&mut empty),
            Err(VirtioError::InvalidChainLength(0))
        );
        let mut too_big = [0u16; QUEUE_SIZE + 1];
        assert_eq!(
            ring.alloc_chain(&mut too_big),
            Err(VirtioError::InvalidChainLength(QUEUE_SIZE + 1))
        );

        // Valid 3-descriptor chain.
        let mut ids = [0u16; 3];
        let head = ring.alloc_chain(&mut ids).unwrap();
        assert_eq!(head, ids[0]);
        assert_eq!(ring.free_count(), QUEUE_SIZE - 3);

        ring.write_desc(
            &dma,
            ids[0],
            Desc {
                addr: 0x2_0000,
                len: 16,
                flags: VRING_DESC_F_NEXT,
                next: ids[1],
            },
        )
        .unwrap();
        ring.write_desc(
            &dma,
            ids[1],
            Desc {
                addr: 0x2_1000,
                len: 4096,
                flags: VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
                next: ids[2],
            },
        )
        .unwrap();
        ring.write_desc(
            &dma,
            ids[2],
            Desc {
                addr: 0x2_2000,
                len: 1,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        )
        .unwrap();

        assert_eq!(ring.free_chain(head), Ok(3));
        assert_eq!(ring.free_count(), QUEUE_SIZE);
        // Reverse-free keeps head at the top of the LIFO free list.
        assert_eq!(ring.alloc_desc(), Ok(head));
        ring.free_desc(head).unwrap();

        // Hostile DMA mutation of `desc.next` (out-of-range, cyclic, or cross-chain splice)
        // must not affect `free_chain`, which reads only private shadow links.
        let mut chain_a = [0u16; 2];
        let head_a = ring.alloc_chain(&mut chain_a).unwrap();
        let mut chain_b = [0u16; 2];
        let head_b = ring.alloc_chain(&mut chain_b).unwrap();
        ring.write_desc(
            &dma,
            chain_a[0],
            Desc {
                addr: 0,
                len: 8,
                flags: VRING_DESC_F_NEXT,
                next: chain_a[1],
            },
        )
        .unwrap();
        ring.write_desc(
            &dma,
            chain_a[1],
            Desc {
                addr: 0,
                len: 8,
                flags: 0,
                next: 0,
            },
        )
        .unwrap();

        // Corrupt chain_a[0] in DMA to splice into chain_b[0], and chain_a[1] to go out of range.
        let spliced = Desc {
            addr: 0,
            len: 8,
            flags: VRING_DESC_F_NEXT,
            next: head_b,
        };
        dma.write_bytes(
            VIRTIO_NET_RX_RING.offset + (chain_a[0] as usize) * DESC_SIZE,
            &spliced.to_le_bytes(),
        )
        .unwrap();
        let oob = Desc {
            addr: 0,
            len: 8,
            flags: VRING_DESC_F_NEXT,
            next: 999,
        };
        dma.write_bytes(
            VIRTIO_NET_RX_RING.offset + (chain_a[1] as usize) * DESC_SIZE,
            &oob.to_le_bytes(),
        )
        .unwrap();

        assert_eq!(ring.free_chain(head_a), Ok(2));
        assert!(ring.is_in_use(chain_b[0]));
        assert!(ring.is_in_use(chain_b[1]));
        assert_eq!(ring.free_chain(head_b), Ok(2));
        assert_eq!(ring.free_count(), QUEUE_SIZE);

        // Guest-side cycle in shadow chain_next is rejected without mutating free_count.
        let mut cyc = [0u16; 2];
        let cyc_head = ring.alloc_chain(&mut cyc).unwrap();
        ring.write_desc(
            &dma,
            cyc[0],
            Desc {
                addr: 0,
                len: 8,
                flags: VRING_DESC_F_NEXT,
                next: cyc[1],
            },
        )
        .unwrap();
        ring.write_desc(
            &dma,
            cyc[1],
            Desc {
                addr: 0,
                len: 8,
                flags: VRING_DESC_F_NEXT,
                next: cyc[0],
            },
        )
        .unwrap();
        assert_eq!(
            ring.free_chain(cyc_head),
            Err(VirtioError::DescriptorCycle(cyc[0]))
        );
        assert_eq!(ring.free_count(), QUEUE_SIZE - 2);

        // Chain pointing into an already-free descriptor is rejected cleanly.
        let unalloc = 200u16;
        ring.write_desc(
            &dma,
            cyc[1],
            Desc {
                addr: 0,
                len: 8,
                flags: VRING_DESC_F_NEXT,
                next: unalloc,
            },
        )
        .unwrap();
        assert_eq!(
            ring.free_chain(cyc_head),
            Err(VirtioError::DoubleFree(unalloc))
        );
        assert_eq!(ring.free_count(), QUEUE_SIZE - 2);

        // Fix terminator and verify full reclamation.
        ring.write_desc(
            &dma,
            cyc[1],
            Desc {
                addr: 0,
                len: 8,
                flags: 0,
                next: 0,
            },
        )
        .unwrap();
        assert_eq!(ring.free_chain(cyc_head), Ok(2));
        assert_eq!(ring.free_count(), QUEUE_SIZE);

        // Atomic QueueFull failure leaves `out` and free_count untouched.
        let mut all = [0u16; QUEUE_SIZE];
        ring.alloc_chain(&mut all).unwrap();
        ring.free_desc(all[0]).unwrap();
        let mut probe = [0xBEEFu16; 2];
        assert_eq!(ring.alloc_chain(&mut probe), Err(VirtioError::QueueFull));
        assert_eq!(probe, [0xBEEFu16; 2]);
        assert_eq!(ring.free_count(), 1);
    }

    #[test]
    fn desc_read_write_round_trip_and_bounds() {
        let dma = MockDmaRegion::default();
        let mut ring = SplitRing::init_from_region(VIRTIO_NET_TX_RING, &dma).unwrap();

        let desc = Desc {
            addr: 0x0123_4567_89AB_CDEF,
            len: 0xDEAD_BEEF,
            flags: VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            next: 123,
        };

        // Unallocated descriptor cannot be written.
        assert_eq!(
            ring.write_desc(&dma, 0, desc),
            Err(VirtioError::DescriptorNotInUse(0))
        );

        let mut slots = [0u16; QUEUE_SIZE];
        ring.alloc_chain(&mut slots).unwrap();
        ring.write_desc(&dma, 255, desc).unwrap();
        assert_eq!(ring.read_desc(&dma, 255), Ok(desc));

        // Out-of-range `next` when VRING_DESC_F_NEXT is set is rejected without mutating shadow.
        assert_eq!(
            ring.write_desc(
                &dma,
                255,
                Desc {
                    flags: VRING_DESC_F_NEXT,
                    next: QUEUE_SIZE as u16,
                    ..desc
                },
            ),
            Err(VirtioError::InvalidDescriptorIndex(QUEUE_SIZE as u16))
        );
        assert_eq!(ring.chain_next[255], 123);

        let mut raw = [0u8; DESC_SIZE];
        dma.read_bytes(VIRTIO_NET_TX_RING.offset + 255 * DESC_SIZE, &mut raw)
            .unwrap();
        assert_eq!(&raw[0..8], &0x0123_4567_89AB_CDEFu64.to_le_bytes());
        assert_eq!(&raw[8..12], &0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(
            &raw[12..14],
            &(VRING_DESC_F_NEXT | VRING_DESC_F_WRITE).to_le_bytes()
        );
        assert_eq!(&raw[14..16], &123u16.to_le_bytes());

        assert_eq!(
            ring.write_desc(&dma, 256, desc),
            Err(VirtioError::InvalidDescriptorIndex(256))
        );
        assert_eq!(
            ring.read_desc(&dma, 256),
            Err(VirtioError::InvalidDescriptorIndex(256))
        );

        let tiny = MockDmaRegion::new(16);
        assert_eq!(
            ring.read_desc(&tiny, 0),
            Err(VirtioError::Frame(FrameError::OutOfBounds))
        );
    }

    #[test]
    fn push_avail_and_pop_used_validate_in_flight_state() {
        let dma = MockDmaRegion::default();
        let mut ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &dma).unwrap();

        // Pushing out-of-range or unallocated heads fails.
        assert_eq!(
            ring.push_avail(&dma, QUEUE_SIZE as u16),
            Err(VirtioError::InvalidDescriptorIndex(QUEUE_SIZE as u16))
        );
        assert_eq!(
            ring.push_avail(&dma, 0),
            Err(VirtioError::DescriptorNotInUse(0))
        );

        // Allocate two descriptors; publish only `h0`.
        let h0 = ring.alloc_desc().unwrap();
        let h1 = ring.alloc_desc().unwrap();
        ring.write_desc(
            &dma,
            h0,
            Desc {
                addr: 0x2_0000,
                len: 512,
                flags: 0,
                next: 0,
            },
        )
        .unwrap();
        assert_eq!(ring.push_avail(&dma, h0), Ok(1));
        assert_eq!(ring.num_in_flight(), 1);
        assert!(ring.is_published(h0));

        // Duplicate push, in-flight write, and in-flight free are all rejected.
        assert_eq!(
            ring.push_avail(&dma, h0),
            Err(VirtioError::DescriptorInFlight(h0))
        );
        assert_eq!(
            ring.write_desc(&dma, h0, Desc::default()),
            Err(VirtioError::DescriptorInFlight(h0))
        );
        assert_eq!(ring.free_desc(h0), Err(VirtioError::DescriptorInFlight(h0)));
        assert_eq!(
            ring.free_chain(h0),
            Err(VirtioError::DescriptorInFlight(h0))
        );

        // Hostile forward `used.idx` jump (`> num_in_flight`).
        dma.store_u16_release(VIRTIO_BLK_RING.offset + USED_IDX_OFFSET, 2)
            .unwrap();
        assert_eq!(
            ring.pop_used(&dma),
            Err(VirtioError::InvalidUsedIndex {
                expected_max: 1,
                observed: 2,
            })
        );
        assert_eq!(ring.last_used_idx(), 0);
        assert_eq!(ring.num_in_flight(), 1);

        // Hostile backwards `used.idx`.
        dma.store_u16_release(VIRTIO_BLK_RING.offset + USED_IDX_OFFSET, u16::MAX)
            .unwrap();
        assert_eq!(
            ring.pop_used(&dma),
            Err(VirtioError::InvalidUsedIndex {
                expected_max: 1,
                observed: u16::MAX,
            })
        );

        // Hostile `id >= 256`.
        device_push_used(&dma, VIRTIO_BLK_RING.offset, 0, QUEUE_SIZE as u32, 512);
        assert_eq!(
            ring.pop_used(&dma),
            Err(VirtioError::InvalidUsedDescriptorId(QUEUE_SIZE as u32))
        );
        assert_eq!(ring.last_used_idx(), 0);
        assert!(ring.is_published(h0));

        // Hostile unpublished `id` (allocated `h1`, not pushed).
        device_push_used(&dma, VIRTIO_BLK_RING.offset, 0, u32::from(h1), 512);
        assert_eq!(
            ring.pop_used(&dma),
            Err(VirtioError::UnpublishedUsedDescriptor(h1))
        );
        assert_eq!(ring.last_used_idx(), 0);
        assert_eq!(ring.num_in_flight(), 1);

        // Hostile unpublished free `id`.
        device_push_used(&dma, VIRTIO_BLK_RING.offset, 0, 200, 512);
        assert_eq!(
            ring.pop_used(&dma),
            Err(VirtioError::UnpublishedUsedDescriptor(200))
        );

        // Valid completion succeeds and clears published / num_in_flight.
        device_push_used(&dma, VIRTIO_BLK_RING.offset, 0, u32::from(h0), 512);
        assert_eq!(ring.pop_used(&dma), Ok(Some(UsedElem { id: h0, len: 512 })));
        assert_eq!(ring.last_used_idx(), 1);
        assert_eq!(ring.num_in_flight(), 0);
        assert!(!ring.is_published(h0));

        // Duplicate completion fails with InvalidUsedIndex because num_in_flight == 0.
        device_push_used(&dma, VIRTIO_BLK_RING.offset, 1, u32::from(h0), 512);
        assert_eq!(
            ring.pop_used(&dma),
            Err(VirtioError::InvalidUsedIndex {
                expected_max: 1,
                observed: 2,
            })
        );

        ring.free_desc(h0).unwrap();
        ring.free_desc(h1).unwrap();
        assert_eq!(ring.free_count(), QUEUE_SIZE);
    }

    #[test]
    fn reset_rebuilds_cursors_and_zeroes_dma_cleanly() {
        let dma = MockDmaRegion::default();
        let mut ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &dma).unwrap();

        // Complete one request so cursors advance to 1 and DMA holds nonzero ring data.
        let h = ring.alloc_desc().unwrap();
        ring.write_desc(
            &dma,
            h,
            Desc {
                addr: 0x2_0000,
                len: 512,
                flags: 0,
                next: 0,
            },
        )
        .unwrap();
        assert_eq!(ring.push_avail(&dma, h), Ok(1));
        device_push_used(&dma, VIRTIO_BLK_RING.offset, 0, u32::from(h), 512);
        assert_eq!(ring.pop_used(&dma), Ok(Some(UsedElem { id: h, len: 512 })));
        ring.free_desc(h).unwrap();

        // Leave a stale non-zero event marker as well.
        ring.write_used_event(&dma, 0xABCD).unwrap();

        // Reset zeroes DMA and rebuilds all in-memory cursors/bitmaps/free list.
        ring.reset(&dma).unwrap();
        assert_eq!(ring.avail_idx(), 0);
        assert_eq!(ring.last_used_idx(), 0);
        assert_eq!(ring.num_in_flight(), 0);
        assert_eq!(ring.free_count(), QUEUE_SIZE);
        assert_eq!(ring.read_avail_idx(&dma), Ok(0));
        assert_eq!(ring.read_used_idx(&dma), Ok(0));
        assert_eq!(ring.read_avail_event(&dma), Ok(0));
        assert_eq!(ring.pop_used(&dma), Ok(None));

        // Fresh slot-0 publish works cleanly after reset.
        let fresh = ring.alloc_desc().unwrap();
        assert_eq!(fresh, 0);
        ring.write_desc(
            &dma,
            fresh,
            Desc {
                addr: 0x2_1000,
                len: 512,
                flags: 0,
                next: 0,
            },
        )
        .unwrap();
        assert_eq!(ring.push_avail(&dma, fresh), Ok(1));
        assert_eq!(ring.read_avail_ring_entry(&dma, 0), Ok(fresh));
        assert_eq!(ring.num_in_flight(), 1);
    }

    #[test]
    fn avail_used_u16_wraparound_with_allocated_heads_and_event_idx() {
        let dma = MockDmaRegion::default();
        let mut ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &dma).unwrap();

        // Prime both cursors near u16::MAX to verify 65535 -> 0 wraparound with `idx & 0xFF`.
        let start = u16::MAX - 1; // 65534 (slot 254)
        ring.avail_idx = start;
        ring.last_used_idx = start;
        dma.store_u16_release(VIRTIO_BLK_RING.offset + AVAIL_IDX_OFFSET, start)
            .unwrap();
        dma.store_u16_release(VIRTIO_BLK_RING.offset + USED_IDX_OFFSET, start)
            .unwrap();

        assert_eq!(ring.pop_used(&dma), Ok(None));

        let expected_slots = [254u16, 255, 0, 1];
        let expected_idxs = [65535u16, 0, 1, 2];

        for i in 0..expected_idxs.len() {
            let head = ring.alloc_desc().unwrap();
            ring.write_desc(
                &dma,
                head,
                Desc {
                    addr: 0x2_0000 + (i as u64) * 512,
                    len: 512,
                    flags: 0,
                    next: 0,
                },
            )
            .unwrap();

            let published = ring.push_avail(&dma, head).unwrap();
            assert_eq!(published, expected_idxs[i]);
            assert_eq!(ring.avail_idx(), expected_idxs[i]);
            assert_eq!(ring.read_avail_idx(&dma), Ok(expected_idxs[i]));
            assert_eq!(
                ring.read_avail_ring_entry(&dma, expected_slots[i]),
                Ok(head)
            );

            let len = 512 * (i as u32 + 1);
            let cur_used = start.wrapping_add(i as u16);
            device_push_used(&dma, VIRTIO_BLK_RING.offset, cur_used, u32::from(head), len);
            assert_eq!(ring.read_used_idx(&dma), Ok(expected_idxs[i]));
            assert_eq!(ring.pop_used(&dma), Ok(Some(UsedElem { id: head, len })));
            assert_eq!(ring.last_used_idx(), expected_idxs[i]);
            assert_eq!(ring.num_in_flight(), 0);
            assert_eq!(ring.pop_used(&dma), Ok(None));

            ring.free_desc(head).unwrap();
        }

        // Verify VG02 helper accessors target exact event fields without overlap.
        ring.write_used_event(&dma, 0xABCD).unwrap();
        assert_eq!(
            dma.load_u16_acquire(VIRTIO_BLK_RING.offset + AVAIL_USED_EVENT_OFFSET),
            Ok(0xABCD)
        );
        dma.store_u16_release(VIRTIO_BLK_RING.offset + USED_AVAIL_EVENT_OFFSET, 0x1234)
            .unwrap();
        assert_eq!(ring.read_avail_event(&dma), Ok(0x1234));
    }

    #[test]
    fn error_display_and_source() {
        let frame_err = VirtioError::Frame(FrameError::OutOfBounds);
        assert!(frame_err.source().is_some());
        assert!(!frame_err.to_string().is_empty());

        let others = [
            VirtioError::MissingFeatures {
                required: REQUIRED_BLK_FEATURES,
                missing: VIRTIO_BLK_F_FLUSH,
            },
            VirtioError::InvalidQueueLayout,
            VirtioError::QueueFull,
            VirtioError::InvalidDescriptorIndex(300),
            VirtioError::DescriptorNotInUse(4),
            VirtioError::DescriptorInFlight(6),
            VirtioError::DoubleFree(5),
            VirtioError::DescriptorCycle(9),
            VirtioError::InvalidChainLength(0),
            VirtioError::InvalidUsedIndex {
                expected_max: 1,
                observed: 5,
            },
            VirtioError::InvalidUsedDescriptorId(300),
            VirtioError::UnpublishedUsedDescriptor(2),
        ];
        for err in others {
            assert!(err.source().is_none());
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn zero_queue_slot_rejects_short_dma_without_clobbering_sentinels() {
        let len = QUEUE_META_SIZE - 1;
        let short_dma = MockDmaRegion::new(len);
        let sentinel = [0xA5u8; QUEUE_META_SIZE - 1];
        short_dma.write_bytes(0, &sentinel).unwrap();

        assert_eq!(
            SplitRing::init_in_dma(0, &short_dma).unwrap_err(),
            VirtioError::Frame(FrameError::OutOfBounds)
        );
        let mut observed = [0u8; QUEUE_META_SIZE - 1];
        short_dma.read_bytes(0, &mut observed).unwrap();
        assert_eq!(observed, sentinel);

        let mut ring = SplitRing::new(0).unwrap();
        let h = ring.alloc_desc().unwrap();
        assert_eq!(
            ring.reset(&short_dma),
            Err(VirtioError::Frame(FrameError::OutOfBounds))
        );
        assert!(ring.is_in_use(h));
        short_dma.read_bytes(0, &mut observed).unwrap();
        assert_eq!(observed, sentinel);
    }

    #[test]
    fn multi_descriptor_chain_tracks_in_flight_for_all_members() {
        let dma = MockDmaRegion::default();
        let mut ring = SplitRing::init_from_region(VIRTIO_BLK_RING, &dma).unwrap();

        let mut ids = [0u16; 3];
        let head = ring.alloc_chain(&mut ids).unwrap();
        let mid = ids[1];
        let tail = ids[2];

        ring.write_desc(
            &dma,
            head,
            Desc {
                addr: 0x2_0000,
                len: 16,
                flags: VRING_DESC_F_NEXT,
                next: mid,
            },
        )
        .unwrap();
        ring.write_desc(
            &dma,
            mid,
            Desc {
                addr: 0x2_1000,
                len: 512,
                flags: VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
                next: tail,
            },
        )
        .unwrap();
        ring.write_desc(
            &dma,
            tail,
            Desc {
                addr: 0x2_2000,
                len: 1,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        )
        .unwrap();

        assert_eq!(ring.push_avail(&dma, head), Ok(1));
        assert_eq!(ring.num_in_flight(), 1);
        assert!(ring.is_published(head));
        assert!(!ring.is_published(mid));
        assert!(!ring.is_published(tail));

        for &idx in &ids {
            assert!(ring.is_in_flight(idx));
            assert_eq!(
                ring.write_desc(&dma, idx, Desc::default()),
                Err(VirtioError::DescriptorInFlight(idx))
            );
            assert_eq!(
                ring.free_desc(idx),
                Err(VirtioError::DescriptorInFlight(idx))
            );
            assert_eq!(
                ring.free_chain(idx),
                Err(VirtioError::DescriptorInFlight(idx))
            );
            assert_eq!(
                ring.push_avail(&dma, idx),
                Err(VirtioError::DescriptorInFlight(idx))
            );
        }

        // Complete the chain and verify all three descriptors are cleared and reusable.
        device_push_used(&dma, VIRTIO_BLK_RING.offset, 0, u32::from(head), 513);
        assert_eq!(
            ring.pop_used(&dma),
            Ok(Some(UsedElem { id: head, len: 513 }))
        );
        assert_eq!(ring.num_in_flight(), 0);
        assert!(!ring.is_published(head));
        for &idx in &ids {
            assert!(!ring.is_in_flight(idx));
        }

        // Rewrite non-head descriptor and reclaim full chain cleanly.
        ring.write_desc(
            &dma,
            mid,
            Desc {
                addr: 0x2_3000,
                len: 512,
                flags: VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
                next: tail,
            },
        )
        .unwrap();
        assert_eq!(ring.free_chain(head), Ok(3));
        assert_eq!(ring.free_count(), QUEUE_SIZE);

        // Reject push_avail when a chain contains a cycle.
        let mut cyc = [0u16; 2];
        let cyc_head = ring.alloc_chain(&mut cyc).unwrap();
        ring.write_desc(
            &dma,
            cyc[0],
            Desc {
                addr: 0,
                len: 8,
                flags: VRING_DESC_F_NEXT,
                next: cyc[1],
            },
        )
        .unwrap();
        ring.write_desc(
            &dma,
            cyc[1],
            Desc {
                addr: 0,
                len: 8,
                flags: VRING_DESC_F_NEXT,
                next: cyc[0],
            },
        )
        .unwrap();
        assert_eq!(
            ring.push_avail(&dma, cyc_head),
            Err(VirtioError::DescriptorCycle(cyc[0]))
        );
        assert_eq!(ring.num_in_flight(), 0);
        assert!(!ring.is_in_flight(cyc[0]));
        assert!(!ring.is_in_flight(cyc[1]));
    }
}
