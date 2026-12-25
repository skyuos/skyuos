//! Device-side 256-slot Virtio 1.2 split ring over an untrusted agent arena.
//!
//! Enforces the SkyuOS §3.2 and §7.1 contracts for Partition 0:
//! - Reuses `hv_abi::VRING_*` constants for the 12 KiB `VIRTIO_QUEUE_META` slot
//!   layout shared with `virtio-guest` (`desc` at `+0x0000`, `avail` at `+0x1000`,
//!   `used` at `+0x2000`).
//! - **Copy-then-validate** on every untrusted descriptor: copies all 16 bytes
//!   into private Partition 0 stack memory once via [`copy_then_validate`] before
//!   decoding or checking flags, length, cycle freedom, or arena bounds (no double
//!   fetch / TOCTOU).
//! - Rejects `VRING_DESC_F_INDIRECT` and any flag bit outside
//!   `VRING_DESC_F_NEXT | VRING_DESC_F_WRITE`, rejects zero-length descriptors,
//!   enforces chain length `<= VRING_QUEUE_SIZE` (256), detects cycles and
//!   already-in-flight descriptor aliasing via 256-bit bitmaps, and keeps private
//!   shadow `chain_next` links so completion never re-reads guest-mutable DMA.
//! - **Completion publishing & `EVENT_IDX` notification**: writes
//!   `used.ring[slot]`, emits `fence(Ordering::Release)`, publishes wrapping
//!   `used.idx` with `Release` ordering, emits `arena.fence_seq_cst()` (matching
//!   Virtio 1.2 §2.7.10 and design §7.1), reads `avail.used_event`, evaluates
//!   [`need_event`], and injects the partition's event bit when due.

use core::fmt;
use core::sync::atomic::{fence, Ordering};

use frame_api::P0Frame;
use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{
    ArenaRegion, EV_ALL_VALID, STATIC_DMA_ARENA_SIZE, VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_OFFSET,
    VRING_AVAIL_RING_OFFSET, VRING_AVAIL_USED_EVENT_OFFSET, VRING_BASE_ALIGN, VRING_DESC_OFFSET,
    VRING_DESC_SIZE, VRING_DESC_TABLE_SIZE, VRING_QUEUE_META_SIZE, VRING_QUEUE_SIZE,
    VRING_RING_MASK, VRING_USED_AVAIL_EVENT_OFFSET, VRING_USED_ELEM_SIZE, VRING_USED_IDX_OFFSET,
    VRING_USED_OFFSET, VRING_USED_RING_OFFSET, VRING_USED_SIZE,
};

use crate::runtime::copy_then_validate;

/// Virtio 1.2 §2.7.5: buffer continues via the `next` descriptor field.
pub const VRING_DESC_F_NEXT: u16 = 1;

/// Virtio 1.2 §2.7.5: buffer is device-writable (otherwise device-readable).
pub const VRING_DESC_F_WRITE: u16 = 2;

/// Virtio 1.2 §2.7.5: indirect descriptor table (forbidden by SkyuOS §5).
pub const VRING_DESC_F_INDIRECT: u16 = 4;

/// Bitmask of descriptor flag bits accepted by the pinned SkyuOS profile.
pub const VRING_DESC_F_ALLOWED: u16 = VRING_DESC_F_NEXT | VRING_DESC_F_WRITE;

/// Sentinel marking the end of a private shadow descriptor chain.
const CHAIN_END: u16 = u16::MAX;

/// Full `u16` index wrap count; saturating `unchecked_used_publications` at
/// this value prevents silently dropping a wakeup when `used.idx` wraps back
/// to `last_used_notified`.
const FULL_IDX_WRAP: u32 = u16::MAX as u32 + 1;

const _: () = {
    assert!(VRING_QUEUE_SIZE < CHAIN_END as usize);
    assert!(VRING_QUEUE_SIZE.is_multiple_of(64));
    assert!(VRING_DESC_SIZE == 16);
    assert!(VRING_DESC_OFFSET + VRING_DESC_TABLE_SIZE <= VRING_AVAIL_OFFSET);
    assert!(VRING_AVAIL_OFFSET < VRING_USED_OFFSET);
    assert!(VRING_USED_OFFSET + VRING_USED_SIZE <= VRING_QUEUE_META_SIZE);
    assert!(VRING_AVAIL_USED_EVENT_OFFSET + 2 <= VRING_USED_OFFSET);
    assert!(VRING_USED_AVAIL_EVENT_OFFSET + 2 <= VRING_QUEUE_META_SIZE);
};

/// Returns `true` if a Virtio 1.2 `EVENT_IDX` notification is due after advancing
/// a ring index from `old_idx` to `new_idx` with peer threshold `event_idx`.
///
/// Implements the standard wrapping `u16` comparison from Virtio 1.2 §2.7.10:
/// `(new_idx.wrapping_sub(event_idx).wrapping_sub(1)) < (new_idx.wrapping_sub(old_idx))`.
#[inline]
pub const fn need_event(new_idx: u16, old_idx: u16, event_idx: u16) -> bool {
    new_idx.wrapping_sub(event_idx).wrapping_sub(1) < new_idx.wrapping_sub(old_idx)
}

/// Sink for injecting completion event bits into an agent partition.
pub trait EventInjector {
    /// Injects `event_mask` into `target_partition`'s `pending_events`.
    fn inject_event(&mut self, target_partition: u16, event_mask: u32) -> Result<(), FrameError>;
}

/// Adapter forwarding [`EventInjector::inject_event`] to [`P0Frame::inject_agent_event`].
pub struct P0FrameEventInjector<'a, F: P0Frame>(pub &'a mut F);

impl<F: P0Frame> EventInjector for P0FrameEventInjector<'_, F> {
    fn inject_event(&mut self, target_partition: u16, event_mask: u32) -> Result<(), FrameError> {
        self.0.inject_agent_event(target_partition, event_mask)
    }
}

/// Validation failure reason for an untrusted descriptor or descriptor chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChainError {
    /// Descriptor index (`head` or `next`) is outside `0..VRING_QUEUE_SIZE`.
    InvalidDescriptorIndex(u16),
    /// Chain revisits a descriptor already present in the current walk.
    Cycle(u16),
    /// Chain exceeded [`VRING_QUEUE_SIZE`] entries.
    ChainTooLong,
    /// Descriptor index already belongs to an active in-flight chain.
    DescriptorAlreadyInFlight(u16),
    /// Descriptor carried `VRING_DESC_F_INDIRECT`, which is rejected by design §5.
    IndirectUnsupported,
    /// Descriptor carried unsupported flag bits outside [`VRING_DESC_F_ALLOWED`].
    InvalidFlags(u16),
    /// Descriptor buffer length is zero.
    ZeroLength,
    /// `addr` or `addr + len` overflowed `u64` or `usize`.
    AddressOverflow,
    /// Descriptor `[addr, addr + len)` lies outside the permitted arena data region
    /// or mapped arena view.
    OutOfBounds,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDescriptorIndex(idx) => {
                write!(f, "descriptor index out of range: {idx}")
            }
            Self::Cycle(idx) => write!(f, "descriptor chain cycle at index {idx}"),
            Self::ChainTooLong => {
                write!(f, "descriptor chain exceeded queue size {VRING_QUEUE_SIZE}")
            }
            Self::DescriptorAlreadyInFlight(idx) => {
                write!(f, "descriptor already in flight: {idx}")
            }
            Self::IndirectUnsupported => f.write_str("indirect descriptors are not supported"),
            Self::InvalidFlags(flags) => write!(f, "unsupported descriptor flags: {flags:#x}"),
            Self::ZeroLength => f.write_str("zero-length descriptor is not permitted"),
            Self::AddressOverflow => f.write_str("descriptor address + length overflow"),
            Self::OutOfBounds => f.write_str("descriptor buffer lies outside allowed data region"),
        }
    }
}

impl core::error::Error for ChainError {}

/// Errors returned by [`DeviceSplitRing`] construction, popping, and completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeviceRingError {
    /// Partition ID `0` belongs to Partition 0 itself and is not a valid agent.
    InvalidPartitionId(u16),
    /// Completion event mask was `0` or set bits outside [`EV_ALL_VALID`].
    InvalidEventMask(u32),
    /// Queue metadata offset is unaligned or exceeds [`STATIC_DMA_ARENA_SIZE`].
    InvalidQueueLayout,
    /// Allowed data region is empty, overflows, exceeds [`STATIC_DMA_ARENA_SIZE`],
    /// or overlaps the queue metadata slot.
    InvalidDataRegion,
    /// Underlying arena read/write or bounds check failed.
    Arena(FrameError),
    /// Guest-published `avail.idx` moved backwards or exceeded available queue capacity.
    InvalidAvailIndex {
        /// Highest wrapping `u16` `avail.idx` consistent with queue depth and in-flight count.
        expected_max: u16,
        /// Raw `avail.idx` observed in the agent arena.
        observed: u16,
    },
    /// Consumed `avail.ring` slot referenced a malformed descriptor chain.
    ///
    /// `last_avail_idx` has already been advanced past the poisoned entry so the
    /// worker cannot livelock on it, and no descriptor from the chain was marked
    /// in flight.
    MalformedChain {
        /// Raw `avail.ring` head index fetched from the slot.
        head: u16,
        /// Specific validation error detected on the private copied snapshot.
        error: ChainError,
    },
    /// Attempted to complete a descriptor head that is not currently in flight.
    NotInFlight(u16),
    /// Event injection failed **after** `used.idx` was already published.
    EventInject(FrameError),
}

impl fmt::Display for DeviceRingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPartitionId(id) => write!(f, "invalid agent partition id: {id}"),
            Self::InvalidEventMask(mask) => {
                write!(f, "invalid completion event mask: {mask:#x}")
            }
            Self::InvalidQueueLayout => {
                f.write_str("invalid virtio device ring offset or metadata size")
            }
            Self::InvalidDataRegion => {
                f.write_str("invalid virtio data region (empty, overflow, OOB, or overlaps ring)")
            }
            Self::Arena(err) => write!(f, "arena access failed: {err}"),
            Self::InvalidAvailIndex {
                expected_max,
                observed,
            } => write!(
                f,
                "invalid avail.idx: observed={observed}, expected_max={expected_max}"
            ),
            Self::MalformedChain { head, error } => {
                write!(f, "malformed descriptor chain at head {head}: {error}")
            }
            Self::NotInFlight(head) => {
                write!(f, "descriptor head is not in flight: {head}")
            }
            Self::EventInject(err) => {
                write!(f, "completion event injection failed: {err}")
            }
        }
    }
}

impl core::error::Error for DeviceRingError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Arena(err) | Self::EventInject(err) => Some(err),
            Self::MalformedChain { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Decoded 16-byte Virtio 1.2 split-ring descriptor (`struct virtq_desc`) copied
/// into private Partition 0 memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawDesc {
    /// Raw buffer address / arena offset (little-endian in ring memory).
    pub addr: u64,
    /// Raw buffer length in bytes.
    pub len: u32,
    /// Raw descriptor flags.
    pub flags: u16,
    /// Raw next descriptor index (meaningful only when [`VRING_DESC_F_NEXT`] is set).
    pub next: u16,
}

impl RawDesc {
    /// Decodes a 16-byte little-endian descriptor from a private snapshot buffer.
    pub const fn decode(raw: &[u8; VRING_DESC_SIZE]) -> Self {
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

    /// Validates this privately copied descriptor against `data_region` and
    /// `arena_len`, enforcing allowed flags, non-zero length, checked arithmetic,
    /// and valid `next` index when [`VRING_DESC_F_NEXT`] is set.
    pub fn validate(
        self,
        idx: u16,
        data_region: ArenaRegion,
        arena_len: usize,
    ) -> Result<(ValidatedDesc, Option<u16>), ChainError> {
        if (self.flags & !VRING_DESC_F_ALLOWED) != 0 {
            if (self.flags & VRING_DESC_F_INDIRECT) != 0 {
                return Err(ChainError::IndirectUnsupported);
            }
            return Err(ChainError::InvalidFlags(self.flags));
        }
        if self.len == 0 {
            return Err(ChainError::ZeroLength);
        }

        let Some(data_end) = data_region.offset.checked_add(data_region.len) else {
            return Err(ChainError::AddressOverflow);
        };
        let end_u64 = self
            .addr
            .checked_add(u64::from(self.len))
            .ok_or(ChainError::AddressOverflow)?;
        let offset = usize::try_from(self.addr).map_err(|_| ChainError::AddressOverflow)?;
        let end = usize::try_from(end_u64).map_err(|_| ChainError::AddressOverflow)?;

        if offset < data_region.offset
            || end > data_end
            || end > arena_len
            || end > STATIC_DMA_ARENA_SIZE
        {
            return Err(ChainError::OutOfBounds);
        }

        let next = if (self.flags & VRING_DESC_F_NEXT) != 0 {
            if usize::from(self.next) >= VRING_QUEUE_SIZE {
                return Err(ChainError::InvalidDescriptorIndex(self.next));
            }
            Some(self.next)
        } else {
            None
        };

        Ok((
            ValidatedDesc {
                offset,
                len: self.len,
                idx,
                flags: self.flags,
            },
            next,
        ))
    }
}

/// A validated descriptor copied into private Partition 0 memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidatedDesc {
    /// Validated byte offset within `[STATIC_DMA_ARENA]`.
    pub offset: usize,
    /// Validated non-zero byte length.
    pub len: u32,
    /// Descriptor table index (`0..VRING_QUEUE_SIZE`).
    pub idx: u16,
    /// Validated flag bits (subset of [`VRING_DESC_F_ALLOWED`]).
    pub flags: u16,
}

impl ValidatedDesc {
    /// Returns `true` if this descriptor is marked device-writable ([`VRING_DESC_F_WRITE`]).
    pub const fn is_writable(&self) -> bool {
        (self.flags & VRING_DESC_F_WRITE) != 0
    }

    /// Returns `true` if this descriptor is device-readable.
    pub const fn is_readable(&self) -> bool {
        !self.is_writable()
    }
}

/// Private Partition 0 snapshot of a validated descriptor chain.
///
/// Reused across polls via [`DeviceSplitRing::pop_avail_into`] to keep the
/// device hot path zero-allocation. On any empty or malformed poll, active slots
/// are zeroed before returning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DescriptorChain {
    head: u16,
    len: usize,
    descs: [ValidatedDesc; VRING_QUEUE_SIZE],
}

impl Default for DescriptorChain {
    fn default() -> Self {
        Self::new()
    }
}

impl DescriptorChain {
    /// Creates an empty, zero-initialized [`DescriptorChain`].
    pub const fn new() -> Self {
        Self {
            head: 0,
            len: 0,
            descs: [ValidatedDesc {
                offset: 0,
                len: 0,
                idx: 0,
                flags: 0,
            }; VRING_QUEUE_SIZE],
        }
    }

    /// Zeroes all active entries and resets `head` and `len` to `0`.
    pub fn clear(&mut self) {
        if self.len > 0 {
            self.descs[..self.len].fill(ValidatedDesc::default());
            self.len = 0;
        }
        self.head = 0;
    }

    /// Returns the validated descriptor chain head index (or `0` when empty).
    pub const fn head(&self) -> u16 {
        self.head
    }

    /// Returns the number of validated descriptors in this chain.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if this chain contains no descriptors.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the validated descriptor slice.
    pub fn as_slice(&self) -> &[ValidatedDesc] {
        &self.descs[..self.len]
    }

    /// Returns descriptor `index` within this chain, if present.
    pub fn get(&self, index: usize) -> Option<&ValidatedDesc> {
        self.as_slice().get(index)
    }

    /// Returns the total byte length across all descriptors in this chain.
    pub fn total_bytes(&self) -> u64 {
        let mut total = 0u64;
        for desc in self.as_slice() {
            total += u64::from(desc.len);
        }
        total
    }

    fn zero_prefix(&mut self, count: usize) {
        let n = count.min(VRING_QUEUE_SIZE);
        if n > 0 {
            self.descs[..n].fill(ValidatedDesc::default());
        }
        self.head = 0;
        self.len = 0;
    }
}

/// Compact 256-bit descriptor index bitmap (`32` bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DescBitmap {
    words: [u64; 4],
}

impl DescBitmap {
    const fn new() -> Self {
        Self { words: [0; 4] }
    }

    const fn contains(&self, idx: u16) -> bool {
        let i = idx as usize;
        if i >= VRING_QUEUE_SIZE {
            return false;
        }
        (self.words[i / 64] & (1u64 << (i % 64))) != 0
    }

    fn insert(&mut self, idx: u16) {
        let i = idx as usize;
        debug_assert!(i < VRING_QUEUE_SIZE);
        self.words[i / 64] |= 1u64 << (i % 64);
    }

    fn remove(&mut self, idx: u16) {
        let i = idx as usize;
        debug_assert!(i < VRING_QUEUE_SIZE);
        self.words[i / 64] &= !(1u64 << (i % 64));
    }

    fn clear(&mut self) {
        self.words = [0; 4];
    }
}

/// Device-side state for one 256-slot Virtio 1.2 split ring in an agent's
/// `[STATIC_DMA_ARENA]`.
///
/// Intentionally not `Clone` so two handles cannot alias the same queue slot's
/// `last_avail_idx`/`used_idx` cursors or private in-flight shadow state.
#[derive(Debug)]
pub struct DeviceSplitRing {
    partition_id: u16,
    event_mask: u32,
    base_offset: usize,
    data_region: ArenaRegion,
    last_avail_idx: u16,
    used_idx: u16,
    last_used_notified: u16,
    unchecked_used_publications: u32,
    num_in_flight: u16,
    chain_next: [u16; VRING_QUEUE_SIZE],
    in_flight_desc: DescBitmap,
    in_flight_head: DescBitmap,
    dropped_chains: u64,
}

impl DeviceSplitRing {
    /// Creates a new [`DeviceSplitRing`] serving `partition_id` over the 12 KiB
    /// metadata slot at `base_offset`, restricting descriptor buffers strictly
    /// to `data_region`.
    ///
    /// Rejects `partition_id == 0`, empty or invalid `event_mask` bits outside
    /// [`EV_ALL_VALID`], unaligned or out-of-arena `base_offset`, and any
    /// `data_region` that is empty, overflows, exceeds [`STATIC_DMA_ARENA_SIZE`],
    /// or overlaps `[base_offset, base_offset + VRING_QUEUE_META_SIZE)`.
    pub fn new(
        partition_id: u16,
        event_mask: u32,
        base_offset: usize,
        data_region: ArenaRegion,
    ) -> Result<Self, DeviceRingError> {
        if partition_id == 0 {
            return Err(DeviceRingError::InvalidPartitionId(partition_id));
        }
        if event_mask == 0 || (event_mask & !EV_ALL_VALID) != 0 {
            return Err(DeviceRingError::InvalidEventMask(event_mask));
        }
        if !base_offset.is_multiple_of(VRING_BASE_ALIGN) {
            return Err(DeviceRingError::InvalidQueueLayout);
        }
        let meta_end = base_offset
            .checked_add(VRING_QUEUE_META_SIZE)
            .ok_or(DeviceRingError::InvalidQueueLayout)?;
        if meta_end > STATIC_DMA_ARENA_SIZE {
            return Err(DeviceRingError::InvalidQueueLayout);
        }
        if data_region.len == 0 {
            return Err(DeviceRingError::InvalidDataRegion);
        }
        let data_end = data_region
            .offset
            .checked_add(data_region.len)
            .ok_or(DeviceRingError::InvalidDataRegion)?;
        if data_end > STATIC_DMA_ARENA_SIZE {
            return Err(DeviceRingError::InvalidDataRegion);
        }
        if ranges_overlap(base_offset, meta_end, data_region.offset, data_end) {
            return Err(DeviceRingError::InvalidDataRegion);
        }

        Ok(Self {
            partition_id,
            event_mask,
            base_offset,
            data_region,
            last_avail_idx: 0,
            used_idx: 0,
            last_used_notified: 0,
            unchecked_used_publications: 0,
            num_in_flight: 0,
            chain_next: [CHAIN_END; VRING_QUEUE_SIZE],
            in_flight_desc: DescBitmap::new(),
            in_flight_head: DescBitmap::new(),
            dropped_chains: 0,
        })
    }

    /// Creates a new [`DeviceSplitRing`] from explicit `hv_abi` metadata and
    /// data [`ArenaRegion`]s.
    pub fn from_regions(
        partition_id: u16,
        event_mask: u32,
        ring_region: ArenaRegion,
        data_region: ArenaRegion,
    ) -> Result<Self, DeviceRingError> {
        let ring_end = ring_region
            .offset
            .checked_add(ring_region.len)
            .ok_or(DeviceRingError::InvalidQueueLayout)?;
        if ring_region.len < VRING_QUEUE_META_SIZE || ring_end > STATIC_DMA_ARENA_SIZE {
            return Err(DeviceRingError::InvalidQueueLayout);
        }
        Self::new(partition_id, event_mask, ring_region.offset, data_region)
    }

    /// Resets device-side cursors, counters, and private in-flight shadow state
    /// for a quiesced queue.
    pub fn reset(&mut self) {
        self.last_avail_idx = 0;
        self.used_idx = 0;
        self.last_used_notified = 0;
        self.unchecked_used_publications = 0;
        self.num_in_flight = 0;
        self.chain_next.fill(CHAIN_END);
        self.in_flight_desc.clear();
        self.in_flight_head.clear();
        self.dropped_chains = 0;
    }

    /// Returns the agent partition ID owning this ring.
    pub const fn partition_id(&self) -> u16 {
        self.partition_id
    }

    /// Returns the event bitmask injected when `used_event` requires notification.
    pub const fn event_mask(&self) -> u32 {
        self.event_mask
    }

    /// Returns the base byte offset of the 12 KiB metadata slot.
    pub const fn base_offset(&self) -> usize {
        self.base_offset
    }

    /// Returns the permitted descriptor data region inside `[STATIC_DMA_ARENA]`.
    pub const fn data_region(&self) -> ArenaRegion {
        self.data_region
    }

    /// Returns the next `avail.idx` cursor to be consumed.
    pub const fn last_avail_idx(&self) -> u16 {
        self.last_avail_idx
    }

    /// Returns the next `used.idx` cursor to be published.
    pub const fn used_idx(&self) -> u16 {
        self.used_idx
    }

    /// Returns the `used.idx` cursor as of the last successful `used_event` check.
    pub const fn last_used_notified(&self) -> u16 {
        self.last_used_notified
    }

    /// Returns the number of `used` publications made since the last successful
    /// `used_event` check, saturating at `65_536` (`u16::MAX + 1`).
    pub const fn unchecked_used_publications(&self) -> u32 {
        self.unchecked_used_publications
    }

    /// Returns the number of validated descriptor chains currently in flight.
    pub const fn num_in_flight(&self) -> u16 {
        self.num_in_flight
    }

    /// Returns the number of malformed chains dropped since creation or reset.
    pub const fn dropped_chains(&self) -> u64 {
        self.dropped_chains
    }

    /// Returns `true` if descriptor `idx` belongs to an active in-flight chain.
    pub const fn is_desc_in_flight(&self, idx: u16) -> bool {
        self.in_flight_desc.contains(idx)
    }

    /// Returns `true` if `head` is currently tracked as an in-flight chain head.
    pub const fn is_head_in_flight(&self, head: u16) -> bool {
        self.in_flight_head.contains(head)
    }

    /// Reads the guest's `avail.idx` with `Acquire` ordering.
    pub fn read_avail_idx(&self, arena: &impl UntypedSliceOps) -> Result<u16, FrameError> {
        arena.load_u16_acquire(self.base_offset + VRING_AVAIL_IDX_OFFSET)
    }

    /// Reads the guest's `avail.used_event` threshold with `Acquire` ordering.
    pub fn read_used_event(&self, arena: &impl UntypedSliceOps) -> Result<u16, FrameError> {
        arena.load_u16_acquire(self.base_offset + VRING_AVAIL_USED_EVENT_OFFSET)
    }

    /// Writes `used.avail_event` with `Release` ordering (for doorbell suppression).
    pub fn write_avail_event(
        &self,
        arena: &impl UntypedSliceOps,
        event: u16,
    ) -> Result<(), FrameError> {
        arena.store_u16_release(self.base_offset + VRING_USED_AVAIL_EVENT_OFFSET, event)
    }

    /// Arms `used.avail_event` to [`Self::last_avail_idx`] (step 2 of the §7.1
    /// poll-to-sleep transition).
    pub fn arm_avail_event(&self, arena: &impl UntypedSliceOps) -> Result<(), FrameError> {
        self.write_avail_event(arena, self.last_avail_idx)
    }

    /// Returns `true` if `avail.idx` has advanced past [`Self::last_avail_idx`].
    pub fn has_pending_avail(&self, arena: &impl UntypedSliceOps) -> Result<bool, FrameError> {
        Ok(self.read_avail_idx(arena)? != self.last_avail_idx)
    }

    /// Pops and validates the next available descriptor chain into `out`,
    /// returning `Ok(true)` when a valid chain was copied into `out`, `Ok(false)`
    /// when the ring is empty, or `Err(_)` on arena/index/chain errors.
    ///
    /// Every descriptor is fetched **once** into private stack memory via
    /// [`copy_then_validate`] before decoding or checking flags, length, bounds,
    /// cycles, or in-flight aliasing. On `Ok(false)` or any `Err(_)`, `out` is
    /// cleared/zeroed and no descriptor from the rejected chain is marked in flight.
    /// On [`DeviceRingError::MalformedChain`], `last_avail_idx` advances past the
    /// poisoned entry and `dropped_chains` increments so workers do not livelock.
    pub fn pop_avail_into(
        &mut self,
        arena: &impl UntypedSliceOps,
        out: &mut DescriptorChain,
    ) -> Result<bool, DeviceRingError> {
        out.clear();
        self.check_arena_meta_bounds(arena)?;

        let avail_idx = self.read_avail_idx(arena).map_err(DeviceRingError::Arena)?;
        let pending = avail_idx.wrapping_sub(self.last_avail_idx);
        if pending == 0 {
            return Ok(false);
        }
        let max_pending = VRING_QUEUE_SIZE - usize::from(self.num_in_flight);
        if usize::from(pending) > max_pending {
            return Err(DeviceRingError::InvalidAvailIndex {
                expected_max: self.last_avail_idx.wrapping_add(max_pending as u16),
                observed: avail_idx,
            });
        }

        let slot = usize::from(self.last_avail_idx & VRING_RING_MASK);
        let ring_off = self.base_offset + VRING_AVAIL_RING_OFFSET + slot * 2;
        let head = arena
            .load_u16_acquire(ring_off)
            .map_err(DeviceRingError::Arena)?;

        if usize::from(head) >= VRING_QUEUE_SIZE {
            return Err(self.reject_malformed(
                out,
                0,
                head,
                ChainError::InvalidDescriptorIndex(head),
            ));
        }

        let arena_len = arena.len();
        let mut visited = DescBitmap::new();
        let mut chain_len = 0usize;
        let mut cur = head;

        loop {
            if usize::from(cur) >= VRING_QUEUE_SIZE {
                return Err(self.reject_malformed(
                    out,
                    chain_len,
                    head,
                    ChainError::InvalidDescriptorIndex(cur),
                ));
            }
            if visited.contains(cur) {
                return Err(self.reject_malformed(out, chain_len, head, ChainError::Cycle(cur)));
            }
            if self.in_flight_desc.contains(cur) {
                return Err(self.reject_malformed(
                    out,
                    chain_len,
                    head,
                    ChainError::DescriptorAlreadyInFlight(cur),
                ));
            }
            if chain_len >= VRING_QUEUE_SIZE {
                return Err(self.reject_malformed(out, chain_len, head, ChainError::ChainTooLong));
            }

            let desc_off =
                self.base_offset + VRING_DESC_OFFSET + usize::from(cur) * VRING_DESC_SIZE;
            let validated =
                match copy_then_validate::<VRING_DESC_SIZE, _, _>(arena, desc_off, |raw| {
                    RawDesc::decode(raw).validate(cur, self.data_region, arena_len)
                }) {
                    Ok(pair) => pair,
                    Err(crate::runtime::CopyValidateError::Arena(err)) => {
                        out.zero_prefix(chain_len);
                        return Err(DeviceRingError::Arena(err));
                    }
                    Err(crate::runtime::CopyValidateError::Validation(err)) => {
                        return Err(self.reject_malformed(out, chain_len, head, err));
                    }
                    Err(crate::runtime::CopyValidateError::InvalidOffset) => {
                        return Err(self.reject_malformed(
                            out,
                            chain_len,
                            head,
                            ChainError::OutOfBounds,
                        ));
                    }
                    Err(crate::runtime::CopyValidateError::Unaligned) => {
                        out.zero_prefix(chain_len);
                        return Err(DeviceRingError::Arena(FrameError::Unaligned));
                    }
                };

            visited.insert(cur);
            out.descs[chain_len] = validated.0;
            chain_len += 1;

            match validated.1 {
                Some(next) => {
                    if chain_len >= VRING_QUEUE_SIZE {
                        return Err(self.reject_malformed(
                            out,
                            chain_len,
                            head,
                            ChainError::ChainTooLong,
                        ));
                    }
                    cur = next;
                }
                None => break,
            }
        }

        // Commit private shadow links and in-flight bitmaps only after the
        // entire descriptor chain passes validation.
        for pair in out.descs[..chain_len].windows(2) {
            self.chain_next[usize::from(pair[0].idx)] = pair[1].idx;
        }
        let last_idx = out.descs[chain_len - 1].idx;
        self.chain_next[usize::from(last_idx)] = CHAIN_END;
        for desc in &out.descs[..chain_len] {
            self.in_flight_desc.insert(desc.idx);
        }
        self.in_flight_head.insert(head);
        self.num_in_flight += 1;
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);

        out.head = head;
        out.len = chain_len;
        Ok(true)
    }

    /// Convenience wrapper around [`Self::pop_avail_into`] returning an owned
    /// [`DescriptorChain`].
    pub fn pop_avail(
        &mut self,
        arena: &impl UntypedSliceOps,
    ) -> Result<Option<DescriptorChain>, DeviceRingError> {
        let mut chain = DescriptorChain::new();
        if self.pop_avail_into(arena, &mut chain)? {
            Ok(Some(chain))
        } else {
            Ok(None)
        }
    }

    /// Writes `used.ring[slot]` (`id = head`, `len = written_len`), issues
    /// `fence(Ordering::Release)`, publishes the incremented wrapping `used.idx`
    /// with `Release` ordering, releases the private in-flight shadow chain, and
    /// returns the new `used.idx` **without** fencing or reading `used_event`.
    ///
    /// Increments [`Self::unchecked_used_publications`] (saturating at
    /// `65_536`). Use together with [`Self::flush_used_notifications`],
    /// [`Self::should_notify_pending_used`], or [`Self::notify_used_if_due`] to
    /// coalesce event checks across a batch of completions without losing a
    /// wakeup across a full `u16` index wrap.
    pub fn complete_used_deferred(
        &mut self,
        arena: &impl UntypedSliceOps,
        head: u16,
        written_len: u32,
    ) -> Result<u16, DeviceRingError> {
        self.check_arena_meta_bounds(arena)?;
        if usize::from(head) >= VRING_QUEUE_SIZE || !self.in_flight_head.contains(head) {
            return Err(DeviceRingError::NotInFlight(head));
        }

        let old_idx = self.used_idx;
        let slot = usize::from(old_idx & VRING_RING_MASK);
        let elem_off = self.base_offset + VRING_USED_RING_OFFSET + slot * VRING_USED_ELEM_SIZE;
        arena
            .store_u32_release(elem_off, u32::from(head))
            .map_err(DeviceRingError::Arena)?;
        arena
            .store_u32_release(elem_off + 4, written_len)
            .map_err(DeviceRingError::Arena)?;

        // Order all preceding payload and used.ring writes before publishing used.idx.
        fence(Ordering::Release);
        let new_idx = old_idx.wrapping_add(1);
        arena
            .store_u16_release(self.base_offset + VRING_USED_IDX_OFFSET, new_idx)
            .map_err(DeviceRingError::Arena)?;

        self.release_in_flight_chain(head);
        self.used_idx = new_idx;
        self.unchecked_used_publications = self
            .unchecked_used_publications
            .saturating_add(1)
            .min(FULL_IDX_WRAP);
        Ok(new_idx)
    }

    /// Emits `arena.fence_seq_cst()`, reads `avail.used_event`, and returns
    /// `true` if `unchecked_used_publications >= 65_536` or
    /// `need_event(new_used_idx, old_used_idx, used_event)`.
    ///
    /// Does not modify `last_used_notified` or `unchecked_used_publications`.
    pub fn should_notify_used(
        &self,
        arena: &impl UntypedSliceOps,
        old_used_idx: u16,
        new_used_idx: u16,
    ) -> Result<bool, DeviceRingError> {
        self.check_arena_meta_bounds(arena)?;
        // Store-load barrier matching Virtio 1.2 §2.7.10 and design §7.1:
        // orders our used.idx store strictly before reading avail.used_event.
        arena.fence_seq_cst();
        let used_event = self
            .read_used_event(arena)
            .map_err(DeviceRingError::Arena)?;
        let forced = self.unchecked_used_publications >= FULL_IDX_WRAP;
        Ok(forced || need_event(new_used_idx, old_used_idx, used_event))
    }

    /// Checks whether a guest completion event is due for all `used`
    /// publications accumulated since the last successful check.
    ///
    /// Short-circuits with `Ok(false)` (no fence or DMA read) when
    /// `unchecked_used_publications == 0`. Otherwise emits
    /// `arena.fence_seq_cst()`, reads `avail.used_event`, forces `Ok(true)` if
    /// `unchecked_used_publications >= 65_536`, and updates
    /// `last_used_notified` / clears `unchecked_used_publications` **only**
    /// after `read_used_event` succeeds (preserving saturation for retries on
    /// DMA error).
    pub fn should_notify_pending_used(
        &mut self,
        arena: &impl UntypedSliceOps,
    ) -> Result<bool, DeviceRingError> {
        if self.unchecked_used_publications == 0 {
            return Ok(false);
        }
        let notify = self.should_notify_used(arena, self.last_used_notified, self.used_idx)?;
        self.last_used_notified = self.used_idx;
        self.unchecked_used_publications = 0;
        Ok(notify)
    }

    /// Flushes pending `used` completion notifications since the last
    /// successful check, injecting this ring's `event_mask` via `injector` when
    /// due.
    ///
    /// Short-circuits with `Ok(false)` (no fence, DMA read, or injection) when
    /// `unchecked_used_publications == 0`. When saturated (`>= 65_536`), still
    /// executes `arena.fence_seq_cst()` and reads `avail.used_event`, then
    /// forces injection. Updates `last_used_notified` and clears
    /// `unchecked_used_publications` **only** after both `read_used_event` and
    /// any required `injector.inject_event` succeed.
    pub fn flush_used_notifications(
        &mut self,
        arena: &impl UntypedSliceOps,
        injector: &mut impl EventInjector,
    ) -> Result<bool, DeviceRingError> {
        if self.unchecked_used_publications == 0 {
            return Ok(false);
        }
        let should = self.should_notify_used(arena, self.last_used_notified, self.used_idx)?;
        if should {
            injector
                .inject_event(self.partition_id, self.event_mask)
                .map_err(DeviceRingError::EventInject)?;
        }
        self.last_used_notified = self.used_idx;
        self.unchecked_used_publications = 0;
        Ok(should)
    }

    /// Convenience wrapper around [`Self::flush_used_notifications`] that
    /// injects completion events through a [`P0Frame`].
    pub fn flush_used_notifications_with_frame(
        &mut self,
        arena: &impl UntypedSliceOps,
        frame: &mut impl P0Frame,
    ) -> Result<bool, DeviceRingError> {
        let mut injector = P0FrameEventInjector(frame);
        self.flush_used_notifications(arena, &mut injector)
    }

    /// Checks whether a guest completion event is due for the published range
    /// `[old_used_idx, new_used_idx)` (or forced by `65_536`-wrap saturation)
    /// and injects this ring's `event_mask` via `injector` if so.
    ///
    /// Short-circuits with `Ok(false)` when `unchecked_used_publications == 0`
    /// and `old_used_idx == new_used_idx`. Updates `last_used_notified` and
    /// clears `unchecked_used_publications` **only** after both
    /// `read_used_event` and any required `injector.inject_event` succeed.
    pub fn notify_used_if_due(
        &mut self,
        arena: &impl UntypedSliceOps,
        old_used_idx: u16,
        new_used_idx: u16,
        injector: &mut impl EventInjector,
    ) -> Result<bool, DeviceRingError> {
        if self.unchecked_used_publications == 0 && old_used_idx == new_used_idx {
            return Ok(false);
        }
        let should = self.should_notify_used(arena, old_used_idx, new_used_idx)?;
        if should {
            injector
                .inject_event(self.partition_id, self.event_mask)
                .map_err(DeviceRingError::EventInject)?;
        }
        self.last_used_notified = self.used_idx;
        self.unchecked_used_publications = 0;
        Ok(should)
    }

    /// Publishes one completed descriptor chain on `used.ring`, issues the
    /// required `Release` and `SeqCst` barriers, reads `avail.used_event`, and
    /// returns whether the guest requires an event injection.
    ///
    /// If reading `avail.used_event` fails after `used.idx` was published,
    /// `used_idx` remains advanced and the chain remains released while
    /// `unchecked_used_publications` remains incremented so a later retry
    /// preserves wrap-saturation safety.
    pub fn complete_used(
        &mut self,
        arena: &impl UntypedSliceOps,
        head: u16,
        written_len: u32,
    ) -> Result<bool, DeviceRingError> {
        self.complete_used_deferred(arena, head, written_len)?;
        self.should_notify_pending_used(arena)
    }

    /// Publishes one completed descriptor chain on `used.ring`, fences, checks
    /// `avail.used_event`, and injects this ring's event bit via `injector` when
    /// due (including when forced by `65_536`-wrap saturation).
    ///
    /// If `avail.used_event` reading or `injector.inject_event` fails after
    /// `used.idx` was published, `used_idx` remains advanced and the chain
    /// remains released while `unchecked_used_publications` remains incremented
    /// so a later retry preserves wrap-saturation safety.
    pub fn complete_used_and_notify(
        &mut self,
        arena: &impl UntypedSliceOps,
        head: u16,
        written_len: u32,
        injector: &mut impl EventInjector,
    ) -> Result<bool, DeviceRingError> {
        self.complete_used_deferred(arena, head, written_len)?;
        self.flush_used_notifications(arena, injector)
    }

    /// Convenience wrapper around [`Self::complete_used_and_notify`] that
    /// injects completion events through a [`P0Frame`].
    pub fn complete_used_with_frame(
        &mut self,
        arena: &impl UntypedSliceOps,
        head: u16,
        written_len: u32,
        frame: &mut impl P0Frame,
    ) -> Result<bool, DeviceRingError> {
        let mut injector = P0FrameEventInjector(frame);
        self.complete_used_and_notify(arena, head, written_len, &mut injector)
    }

    #[cfg(test)]
    pub(crate) fn set_cursors_for_test(&mut self, last_avail_idx: u16, used_idx: u16) {
        self.last_avail_idx = last_avail_idx;
        self.used_idx = used_idx;
        self.last_used_notified = used_idx;
        self.unchecked_used_publications = 0;
    }

    fn check_arena_meta_bounds(&self, arena: &impl UntypedSliceOps) -> Result<(), DeviceRingError> {
        let meta_end = self
            .base_offset
            .checked_add(VRING_QUEUE_META_SIZE)
            .ok_or(DeviceRingError::Arena(FrameError::OutOfBounds))?;
        if meta_end > arena.len() {
            return Err(DeviceRingError::Arena(FrameError::OutOfBounds));
        }
        Ok(())
    }

    fn reject_malformed(
        &mut self,
        out: &mut DescriptorChain,
        written: usize,
        head: u16,
        error: ChainError,
    ) -> DeviceRingError {
        out.zero_prefix(written);
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
        self.dropped_chains = self.dropped_chains.saturating_add(1);
        DeviceRingError::MalformedChain { head, error }
    }

    /// Releases every descriptor belonging to `head` using only private shadow
    /// `chain_next` links (never re-reading guest-mutable DMA memory).
    fn release_in_flight_chain(&mut self, head: u16) {
        let mut cur = head;
        for _ in 0..VRING_QUEUE_SIZE {
            let i = usize::from(cur);
            if i >= VRING_QUEUE_SIZE {
                break;
            }
            self.in_flight_desc.remove(cur);
            let next = self.chain_next[i];
            self.chain_next[i] = CHAIN_END;
            if next == CHAIN_END {
                break;
            }
            cur = next;
        }
        self.in_flight_head.remove(head);
        self.num_in_flight = self.num_in_flight.saturating_sub(1);
    }
}

const fn ranges_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    a_start < b_end && b_start < a_end
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::cell::Cell;

    use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
    use hv_abi::{
        EV_VIRTIO_BLK, EV_VIRTIO_NET, VIRTIO_BLK_DATA, VIRTIO_BLK_RING, VIRTIO_NET_RX_DATA,
        VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA, VIRTIO_NET_TX_RING,
    };

    use super::*;

    /// Encodes a Virtio 1.2 descriptor into its 16-byte LE wire form.
    fn encode_desc(addr: u64, len: u32, flags: u16, next: u16) -> [u8; VRING_DESC_SIZE] {
        let a = addr.to_le_bytes();
        let l = len.to_le_bytes();
        let f = flags.to_le_bytes();
        let n = next.to_le_bytes();
        [
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], l[0], l[1], l[2], l[3], f[0], f[1],
            n[0], n[1],
        ]
    }

    /// Minimal mock guest driver writing `desc`, `avail`, and reading `used`
    /// directly via `hv_abi::VRING_*` constants.
    struct MockGuestRing {
        base_offset: usize,
        avail_idx: u16,
        last_used_idx: u16,
    }

    impl MockGuestRing {
        fn new(region: ArenaRegion) -> Self {
            Self {
                base_offset: region.offset,
                avail_idx: 0,
                last_used_idx: 0,
            }
        }

        fn write_desc(&self, arena: &impl UntypedSliceOps, idx: u16, raw: [u8; VRING_DESC_SIZE]) {
            let off = self.base_offset + VRING_DESC_OFFSET + usize::from(idx) * VRING_DESC_SIZE;
            arena.write_bytes(off, &raw).unwrap();
        }

        fn push_avail(&mut self, arena: &impl UntypedSliceOps, head: u16) -> u16 {
            let slot = usize::from(self.avail_idx & VRING_RING_MASK);
            arena
                .store_u16_release(self.base_offset + VRING_AVAIL_RING_OFFSET + slot * 2, head)
                .unwrap();
            arena.fence_seq_cst();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            arena
                .store_u16_release(self.base_offset + VRING_AVAIL_IDX_OFFSET, self.avail_idx)
                .unwrap();
            self.avail_idx
        }

        fn set_used_event(&self, arena: &impl UntypedSliceOps, event: u16) {
            arena
                .store_u16_release(self.base_offset + VRING_AVAIL_USED_EVENT_OFFSET, event)
                .unwrap();
        }

        fn read_avail_event(&self, arena: &impl UntypedSliceOps) -> u16 {
            arena
                .load_u16_acquire(self.base_offset + VRING_USED_AVAIL_EVENT_OFFSET)
                .unwrap()
        }

        fn pop_used(&mut self, arena: &impl UntypedSliceOps) -> Option<(u32, u32)> {
            let used_idx = arena
                .load_u16_acquire(self.base_offset + VRING_USED_IDX_OFFSET)
                .unwrap();
            if used_idx == self.last_used_idx {
                return None;
            }
            let slot = usize::from(self.last_used_idx & VRING_RING_MASK);
            let off = self.base_offset + VRING_USED_RING_OFFSET + slot * VRING_USED_ELEM_SIZE;
            let id = arena.load_u32_acquire(off).unwrap();
            let len = arena.load_u32_acquire(off + 4).unwrap();
            self.last_used_idx = self.last_used_idx.wrapping_add(1);
            Some((id, len))
        }
    }

    /// Arena test wrapper that counts descriptor reads, fences, and mutates the
    /// descriptor immediately after its single read to catch double-fetch/TOCTOU.
    struct TearingCountingArena<'a> {
        inner: &'a MockArenaView,
        desc_reads: Cell<usize>,
        fences: Cell<usize>,
        mutate_on_read: Cell<bool>,
        last_event: Cell<Option<(&'static str, u16)>>,
        saw_fence_before_used_event: Cell<bool>,
    }

    impl<'a> TearingCountingArena<'a> {
        fn new(inner: &'a MockArenaView, mutate_on_read: bool) -> Self {
            Self {
                inner,
                desc_reads: Cell::new(0),
                fences: Cell::new(0),
                mutate_on_read: Cell::new(mutate_on_read),
                last_event: Cell::new(None),
                saw_fence_before_used_event: Cell::new(false),
            }
        }
    }

    impl UntypedSliceOps for TearingCountingArena<'_> {
        fn len(&self) -> usize {
            self.inner.len()
        }

        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
            self.inner.read_bytes(off, dst)?;
            if dst.len() == VRING_DESC_SIZE {
                self.desc_reads.set(self.desc_reads.get() + 1);
                if self.mutate_on_read.get() {
                    // Corrupt the live shared descriptor to an overflowing,
                    // indirect, cyclic entry right after the single snapshot copy.
                    let poisoned =
                        encode_desc(u64::MAX - 4, u32::MAX, VRING_DESC_F_INDIRECT | 0x80, 0);
                    self.inner.write_bytes(off, &poisoned)?;
                }
            }
            Ok(())
        }

        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
            self.inner.write_bytes(off, src)
        }

        fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
            let val = self.inner.load_u16_acquire(off)?;
            if off.ends_with_used_event_offset() {
                if self.last_event.get() == Some(("fence", 0)) {
                    self.saw_fence_before_used_event.set(true);
                }
                self.last_event.set(Some(("used_event", val)));
            }
            Ok(val)
        }

        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
            self.inner.store_u16_release(off, val)?;
            if off == VIRTIO_BLK_RING.offset + VRING_USED_IDX_OFFSET {
                self.last_event.set(Some(("used_idx", val)));
            }
            Ok(())
        }

        fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
            self.inner.load_u32_acquire(off)
        }

        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
            self.inner.store_u32_release(off, val)
        }

        fn fence_seq_cst(&self) {
            self.fences.set(self.fences.get() + 1);
            if matches!(self.last_event.get(), Some(("used_idx", _))) {
                self.last_event.set(Some(("fence", 0)));
            }
            self.inner.fence_seq_cst();
        }
    }

    trait UsedEventOffsetCheck {
        fn ends_with_used_event_offset(self) -> bool;
    }

    impl UsedEventOffsetCheck for usize {
        fn ends_with_used_event_offset(self) -> bool {
            self == VIRTIO_BLK_RING.offset + VRING_AVAIL_USED_EVENT_OFFSET
        }
    }

    struct RecordingInjector {
        events: Vec<(u16, u32)>,
        fail_with: Option<FrameError>,
    }

    impl RecordingInjector {
        fn new() -> Self {
            Self {
                events: Vec::new(),
                fail_with: None,
            }
        }
    }

    impl EventInjector for RecordingInjector {
        fn inject_event(
            &mut self,
            target_partition: u16,
            event_mask: u32,
        ) -> Result<(), FrameError> {
            if let Some(err) = self.fail_with {
                return Err(err);
            }
            self.events.push((target_partition, event_mask));
            Ok(())
        }
    }

    #[test]
    fn layout_matches_hv_abi_and_constructor_rejects_bad_regions() {
        // Confirm all three queue slots and their data regions are valid and disjoint.
        let blk = DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, VIRTIO_BLK_DATA)
            .unwrap();
        let rx =
            DeviceSplitRing::from_regions(1, EV_VIRTIO_NET, VIRTIO_NET_RX_RING, VIRTIO_NET_RX_DATA)
                .unwrap();
        let tx =
            DeviceSplitRing::from_regions(1, EV_VIRTIO_NET, VIRTIO_NET_TX_RING, VIRTIO_NET_TX_DATA)
                .unwrap();
        assert_eq!(blk.base_offset(), VIRTIO_BLK_RING.offset);
        assert_eq!(rx.base_offset(), VIRTIO_NET_RX_RING.offset);
        assert_eq!(tx.base_offset(), VIRTIO_NET_TX_RING.offset);
        assert_eq!(blk.data_region(), VIRTIO_BLK_DATA);

        // Invalid partition ID 0.
        assert_eq!(
            DeviceSplitRing::from_regions(0, EV_VIRTIO_BLK, VIRTIO_BLK_RING, VIRTIO_BLK_DATA)
                .unwrap_err(),
            DeviceRingError::InvalidPartitionId(0)
        );
        // Invalid event masks.
        assert_eq!(
            DeviceSplitRing::from_regions(1, 0, VIRTIO_BLK_RING, VIRTIO_BLK_DATA).unwrap_err(),
            DeviceRingError::InvalidEventMask(0)
        );
        assert_eq!(
            DeviceSplitRing::from_regions(1, 1 << 31, VIRTIO_BLK_RING, VIRTIO_BLK_DATA)
                .unwrap_err(),
            DeviceRingError::InvalidEventMask(1 << 31)
        );
        // Unaligned / undersized / out-of-arena ring metadata.
        assert_eq!(
            DeviceSplitRing::new(
                1,
                EV_VIRTIO_BLK,
                VIRTIO_BLK_RING.offset + 2,
                VIRTIO_BLK_DATA
            )
            .unwrap_err(),
            DeviceRingError::InvalidQueueLayout
        );
        assert_eq!(
            DeviceSplitRing::from_regions(
                1,
                EV_VIRTIO_BLK,
                ArenaRegion::new(VIRTIO_BLK_RING.offset, VRING_QUEUE_META_SIZE - 1),
                VIRTIO_BLK_DATA,
            )
            .unwrap_err(),
            DeviceRingError::InvalidQueueLayout
        );
        assert_eq!(
            DeviceSplitRing::new(
                1,
                EV_VIRTIO_BLK,
                STATIC_DMA_ARENA_SIZE - 0x1000,
                VIRTIO_BLK_DATA
            )
            .unwrap_err(),
            DeviceRingError::InvalidQueueLayout
        );
        // Data region overlapping the queue metadata slot, empty, overflowing, or OOB.
        assert_eq!(
            DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, VIRTIO_BLK_RING)
                .unwrap_err(),
            DeviceRingError::InvalidDataRegion
        );
        assert_eq!(
            DeviceSplitRing::from_regions(
                1,
                EV_VIRTIO_BLK,
                VIRTIO_BLK_RING,
                ArenaRegion::new(VIRTIO_BLK_RING.offset + 0x2000, 0x2000),
            )
            .unwrap_err(),
            DeviceRingError::InvalidDataRegion
        );
        assert_eq!(
            DeviceSplitRing::from_regions(
                1,
                EV_VIRTIO_BLK,
                VIRTIO_BLK_RING,
                ArenaRegion::new(VIRTIO_BLK_DATA.offset, 0),
            )
            .unwrap_err(),
            DeviceRingError::InvalidDataRegion
        );
        assert_eq!(
            DeviceSplitRing::from_regions(
                1,
                EV_VIRTIO_BLK,
                VIRTIO_BLK_RING,
                ArenaRegion::new(usize::MAX - 8, 16),
            )
            .unwrap_err(),
            DeviceRingError::InvalidDataRegion
        );
        assert_eq!(
            DeviceSplitRing::from_regions(
                1,
                EV_VIRTIO_BLK,
                VIRTIO_BLK_RING,
                ArenaRegion::new(STATIC_DMA_ARENA_SIZE - 0x1000, 0x2000),
            )
            .unwrap_err(),
            DeviceRingError::InvalidDataRegion
        );
    }

    #[test]
    fn round_trip_chain_publish_and_event_injection_with_mock_p0_frame() {
        let mut frame =
            MockP0Frame::with_arena_size(0, 2, VIRTIO_BLK_DATA.offset + 0x4000).unwrap();
        let arena = frame.agent_arena(1).unwrap().clone();
        let data_region = ArenaRegion::new(VIRTIO_BLK_DATA.offset, 0x4000);

        let mut guest = MockGuestRing::new(VIRTIO_BLK_RING);
        let mut dev =
            DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, data_region).unwrap();

        // Empty ring.
        assert_eq!(dev.pop_avail(&arena).unwrap(), None);
        assert!(!dev.has_pending_avail(&arena).unwrap());

        // Arm avail_event at 0 and confirm guest sees it.
        dev.arm_avail_event(&arena).unwrap();
        assert_eq!(guest.read_avail_event(&arena), 0);

        // Guest builds a 3-descriptor chain (readable hdr, readable data, writable status).
        let base = data_region.offset as u64;
        arena.write_bytes(base as usize, b"HDR!").unwrap();
        arena
            .write_bytes((base + 0x100) as usize, b"payload-data")
            .unwrap();
        guest.write_desc(&arena, 2, encode_desc(base, 16, VRING_DESC_F_NEXT, 5));
        guest.write_desc(
            &arena,
            5,
            encode_desc(base + 0x100, 512, VRING_DESC_F_NEXT, 9),
        );
        guest.write_desc(
            &arena,
            9,
            encode_desc(base + 0x300, 1, VRING_DESC_F_WRITE, 0),
        );
        guest.set_used_event(&arena, 0);
        guest.push_avail(&arena, 2);

        assert!(dev.has_pending_avail(&arena).unwrap());
        let mut chain = DescriptorChain::new();
        assert!(dev.pop_avail_into(&arena, &mut chain).unwrap());
        assert_eq!(chain.head(), 2);
        assert_eq!(chain.len(), 3);
        assert_eq!(chain.total_bytes(), 16 + 512 + 1);
        assert!(chain.get(0).unwrap().is_readable());
        assert!(chain.get(1).unwrap().is_readable());
        assert!(chain.get(2).unwrap().is_writable());
        assert_eq!(chain.get(0).unwrap().idx, 2);
        assert_eq!(chain.get(1).unwrap().idx, 5);
        assert_eq!(chain.get(2).unwrap().idx, 9);
        assert_eq!(dev.num_in_flight(), 1);
        assert!(dev.is_head_in_flight(2));
        assert!(dev.is_desc_in_flight(5));
        assert!(dev.is_desc_in_flight(9));

        // Duplicate completion of non-head or non-in-flight is rejected.
        assert_eq!(
            dev.complete_used(&arena, 5, 1),
            Err(DeviceRingError::NotInFlight(5))
        );
        assert_eq!(
            dev.complete_used(&arena, 999, 1),
            Err(DeviceRingError::NotInFlight(999))
        );

        // Complete via P0Frame and verify event injected & guest reads completion.
        arena.write_bytes((base + 0x300) as usize, &[0]).unwrap();
        let injected = dev
            .complete_used_with_frame(&arena, chain.head(), 1, &mut frame)
            .unwrap();
        assert!(injected);
        assert_eq!(frame.injected_events, alloc::vec![(1, EV_VIRTIO_BLK)]);
        assert_eq!(dev.num_in_flight(), 0);
        assert!(!dev.is_head_in_flight(2));
        assert!(!dev.is_desc_in_flight(5));
        assert!(!dev.is_desc_in_flight(9));
        assert_eq!(guest.pop_used(&arena), Some((2, 1)));
        assert_eq!(guest.pop_used(&arena), None);

        // Completing the same head again is rejected.
        assert_eq!(
            dev.complete_used(&arena, 2, 1),
            Err(DeviceRingError::NotInFlight(2))
        );
    }

    #[test]
    fn copy_then_validate_prevents_toctou_and_fences_before_used_event() {
        let arena = MockArenaView::with_len(VIRTIO_BLK_DATA.offset + 0x2000).unwrap();
        let data_region = ArenaRegion::new(VIRTIO_BLK_DATA.offset, 0x2000);
        let mut guest = MockGuestRing::new(VIRTIO_BLK_RING);
        let mut dev =
            DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, data_region).unwrap();

        // Populate a valid 2-descriptor chain.
        let base = data_region.offset as u64;
        guest.write_desc(&arena, 3, encode_desc(base, 64, VRING_DESC_F_NEXT, 4));
        guest.write_desc(
            &arena,
            4,
            encode_desc(base + 64, 128, VRING_DESC_F_WRITE, 0),
        );
        guest.set_used_event(&arena, 0);
        guest.push_avail(&arena, 3);

        // Wrapper corrupts every descriptor right after its single read.
        let wrapper = TearingCountingArena::new(&arena, true);
        let mut chain = DescriptorChain::new();
        assert!(dev.pop_avail_into(&wrapper, &mut chain).unwrap());
        assert_eq!(wrapper.desc_reads.get(), 2);
        assert_eq!(chain.head(), 3);
        assert_eq!(chain.len(), 2);
        assert_eq!(chain.get(0).unwrap().offset, base as usize);
        assert_eq!(chain.get(0).unwrap().len, 64);
        assert_eq!(chain.get(1).unwrap().offset, (base + 64) as usize);
        assert_eq!(chain.get(1).unwrap().len, 128);

        // Even though guest descriptors in DMA are now corrupted with cycles &
        // indirect flags, completion uses private shadow chain_next and succeeds.
        let fences_before = wrapper.fences.get();
        let mut injector = RecordingInjector::new();
        assert!(dev
            .complete_used_and_notify(&wrapper, 3, 128, &mut injector)
            .unwrap());
        assert_eq!(wrapper.fences.get(), fences_before + 1);
        assert!(wrapper.saw_fence_before_used_event.get());
        assert_eq!(injector.events, alloc::vec![(1, EV_VIRTIO_BLK)]);
        assert_eq!(dev.num_in_flight(), 0);
        assert!(!dev.is_desc_in_flight(3));
        assert!(!dev.is_desc_in_flight(4));
    }

    #[test]
    fn rejects_malformed_cyclic_indirect_overflow_oob_and_zeroes_output() {
        let arena = MockArenaView::with_len(VIRTIO_BLK_DATA.offset + 0x4000).unwrap();
        let data_region = ArenaRegion::new(VIRTIO_BLK_DATA.offset, 0x2000);
        let base = data_region.offset as u64;
        let end = (data_region.offset + data_region.len) as u64;
        let mut guest = MockGuestRing::new(VIRTIO_BLK_RING);
        let mut dev =
            DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, data_region).unwrap();
        let mut out = DescriptorChain::new();

        // Seed `out` with a valid chain first to confirm errors zero it cleanly.
        guest.write_desc(&arena, 0, encode_desc(base, 32, 0, 0));
        guest.push_avail(&arena, 0);
        assert!(dev.pop_avail_into(&arena, &mut out).unwrap());
        assert_eq!(out.len(), 1);
        assert!(dev.complete_used(&arena, 0, 0).is_ok());

        // Helper pushing a bad chain and verifying error + zeroed output + no leak.
        let assert_rejected = |dev: &mut DeviceSplitRing,
                               guest: &mut MockGuestRing,
                               head: u16,
                               expect: ChainError| {
            guest.push_avail(&arena, head);
            let mut chain = DescriptorChain::new();
            chain.head = 77;
            chain.len = 1;
            chain.descs[0] = ValidatedDesc {
                offset: 0x1234,
                len: 56,
                idx: 7,
                flags: VRING_DESC_F_WRITE,
            };
            assert_eq!(
                dev.pop_avail_into(&arena, &mut chain),
                Err(DeviceRingError::MalformedChain {
                    head,
                    error: expect,
                })
            );
            assert!(chain.is_empty());
            assert_eq!(chain.head(), 0);
            assert_eq!(chain.descs[0], ValidatedDesc::default());
            assert_eq!(dev.num_in_flight(), 0);
        };

        // 1. Out-of-range avail head index.
        assert_rejected(
            &mut dev,
            &mut guest,
            256,
            ChainError::InvalidDescriptorIndex(256),
        );

        // 2. Indirect descriptor rejected.
        guest.write_desc(&arena, 1, encode_desc(base, 16, VRING_DESC_F_INDIRECT, 0));
        assert_rejected(&mut dev, &mut guest, 1, ChainError::IndirectUnsupported);

        // 3. Unknown flag bit rejected.
        guest.write_desc(&arena, 2, encode_desc(base, 16, 1 << 7, 0));
        assert_rejected(&mut dev, &mut guest, 2, ChainError::InvalidFlags(1 << 7));

        // 4. Zero-length descriptor rejected.
        guest.write_desc(&arena, 3, encode_desc(base, 0, 0, 0));
        assert_rejected(&mut dev, &mut guest, 3, ChainError::ZeroLength);

        // 5. addr + len overflow u64.
        guest.write_desc(&arena, 4, encode_desc(u64::MAX - 3, 16, 0, 0));
        assert_rejected(&mut dev, &mut guest, 4, ChainError::AddressOverflow);

        // 6. Below data region (points into ring metadata page).
        guest.write_desc(
            &arena,
            5,
            encode_desc(VIRTIO_BLK_RING.offset as u64, 16, 0, 0),
        );
        assert_rejected(&mut dev, &mut guest, 5, ChainError::OutOfBounds);

        // 7. Past data region end.
        guest.write_desc(&arena, 6, encode_desc(end - 8, 16, 0, 0));
        assert_rejected(&mut dev, &mut guest, 6, ChainError::OutOfBounds);

        // 8. Out-of-range `next` link.
        guest.write_desc(&arena, 7, encode_desc(base, 16, VRING_DESC_F_NEXT, 300));
        assert_rejected(
            &mut dev,
            &mut guest,
            7,
            ChainError::InvalidDescriptorIndex(300),
        );

        // 9. Self-cycle (10 -> 10).
        guest.write_desc(&arena, 10, encode_desc(base, 16, VRING_DESC_F_NEXT, 10));
        assert_rejected(&mut dev, &mut guest, 10, ChainError::Cycle(10));

        // 10. Multi-hop cycle (11 -> 12 -> 13 -> 11). Hop 0 & 1 must not leak in-flight.
        guest.write_desc(&arena, 11, encode_desc(base, 16, VRING_DESC_F_NEXT, 12));
        guest.write_desc(&arena, 12, encode_desc(base, 16, VRING_DESC_F_NEXT, 13));
        guest.write_desc(&arena, 13, encode_desc(base, 16, VRING_DESC_F_NEXT, 11));
        assert_rejected(&mut dev, &mut guest, 11, ChainError::Cycle(11));
        assert!(!dev.is_desc_in_flight(11));
        assert!(!dev.is_desc_in_flight(12));
        assert!(!dev.is_desc_in_flight(13));

        // 11. Chain length > VRING_QUEUE_SIZE (256-entry ring closed into a cycle).
        for i in 0..VRING_QUEUE_SIZE as u16 {
            let next = (i + 1) % VRING_QUEUE_SIZE as u16;
            guest.write_desc(&arena, i, encode_desc(base, 8, VRING_DESC_F_NEXT, next));
        }
        assert_rejected(&mut dev, &mut guest, 0, ChainError::ChainTooLong);

        // 12. Valid maximum-length chain (256 distinct descriptors without trailing NEXT).
        guest.write_desc(
            &arena,
            (VRING_QUEUE_SIZE - 1) as u16,
            encode_desc(base, 8, 0, 0),
        );
        guest.push_avail(&arena, 0);
        assert!(dev.pop_avail_into(&arena, &mut out).unwrap());
        assert_eq!(out.len(), VRING_QUEUE_SIZE);
        assert_eq!(dev.num_in_flight(), 1);
        assert!(dev.complete_used(&arena, 0, 0).is_ok());

        // 13. Valid chain still processed right after dropped malformed chains.
        assert_eq!(dev.dropped_chains(), 11);

        // 14. In-flight descriptor aliasing rejected across two concurrent chains.
        guest.write_desc(&arena, 20, encode_desc(base, 16, VRING_DESC_F_NEXT, 21));
        guest.write_desc(&arena, 21, encode_desc(base, 16, 0, 0));
        guest.write_desc(&arena, 22, encode_desc(base, 16, VRING_DESC_F_NEXT, 21));
        guest.push_avail(&arena, 20);
        guest.push_avail(&arena, 22);
        assert!(dev.pop_avail_into(&arena, &mut out).unwrap());
        assert_eq!(
            dev.pop_avail_into(&arena, &mut out),
            Err(DeviceRingError::MalformedChain {
                head: 22,
                error: ChainError::DescriptorAlreadyInFlight(21),
            })
        );
        assert!(dev.is_desc_in_flight(20));
        assert!(dev.is_desc_in_flight(21));
        assert!(!dev.is_desc_in_flight(22));
        assert!(dev.complete_used(&arena, 20, 0).is_ok());

        // 15. Descriptor inside `data_region` but beyond truncated `arena.len()`.
        let small_arena = MockArenaView::with_len(VIRTIO_BLK_DATA.offset + 0x100).unwrap();
        let mut small_guest = MockGuestRing::new(VIRTIO_BLK_RING);
        small_guest.write_desc(&small_arena, 0, encode_desc(base + 0x200, 16, 0, 0));
        small_guest.push_avail(&small_arena, 0);
        dev.reset();
        assert_eq!(
            dev.pop_avail_into(&small_arena, &mut out),
            Err(DeviceRingError::MalformedChain {
                head: 0,
                error: ChainError::OutOfBounds,
            })
        );
    }

    #[test]
    fn rejects_invalid_avail_index_jump_or_backwards() {
        let arena = MockArenaView::with_len(VIRTIO_BLK_DATA.offset + 0x1000).unwrap();
        let data_region = ArenaRegion::new(VIRTIO_BLK_DATA.offset, 0x1000);
        let mut dev =
            DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, data_region).unwrap();

        // Forward jump beyond queue size (257 > 256).
        arena
            .store_u16_release(VIRTIO_BLK_RING.offset + VRING_AVAIL_IDX_OFFSET, 257)
            .unwrap();
        assert_eq!(
            dev.pop_avail(&arena),
            Err(DeviceRingError::InvalidAvailIndex {
                expected_max: 256,
                observed: 257,
            })
        );
        assert_eq!(dev.last_avail_idx(), 0);

        // Backwards index (wrapping diff = 65535 > 256).
        arena
            .store_u16_release(VIRTIO_BLK_RING.offset + VRING_AVAIL_IDX_OFFSET, u16::MAX)
            .unwrap();
        assert_eq!(
            dev.pop_avail(&arena),
            Err(DeviceRingError::InvalidAvailIndex {
                expected_max: 256,
                observed: u16::MAX,
            })
        );
        assert_eq!(dev.last_avail_idx(), 0);
    }

    #[test]
    fn wrapping_indices_and_used_event_suppression_across_u16_max() {
        // Pure formula checks across wrap-around.
        assert!(!need_event(0, 0, 0));
        assert!(need_event(1, 0, 0));
        assert!(!need_event(1, 0, 1));
        assert!(!need_event(1, 0, u16::MAX));

        assert!(need_event(0, u16::MAX, u16::MAX));
        assert!(!need_event(0, u16::MAX, 0));
        assert!(!need_event(0, u16::MAX, u16::MAX - 1));

        // Batch crossing 65535 -> 2 (4 completions: 65534, 65535, 0, 1).
        assert!(!need_event(2, 65534, 65533));
        assert!(need_event(2, 65534, 65534));
        assert!(need_event(2, 65534, 65535));
        assert!(need_event(2, 65534, 0));
        assert!(need_event(2, 65534, 1));
        assert!(!need_event(2, 65534, 2));

        // Drive the ring across u16::MAX -> 0.
        let arena = MockArenaView::with_len(VIRTIO_BLK_DATA.offset + 0x2000).unwrap();
        let data_region = ArenaRegion::new(VIRTIO_BLK_DATA.offset, 0x2000);
        let base = data_region.offset as u64;
        let mut guest = MockGuestRing::new(VIRTIO_BLK_RING);
        guest.avail_idx = u16::MAX - 1;
        guest.last_used_idx = u16::MAX - 1;
        arena
            .store_u16_release(
                VIRTIO_BLK_RING.offset + VRING_AVAIL_IDX_OFFSET,
                guest.avail_idx,
            )
            .unwrap();
        arena
            .store_u16_release(
                VIRTIO_BLK_RING.offset + VRING_USED_IDX_OFFSET,
                guest.last_used_idx,
            )
            .unwrap();

        let mut dev =
            DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, data_region).unwrap();
        dev.set_cursors_for_test(u16::MAX - 1, u16::MAX - 1);

        let mut injector = RecordingInjector::new();

        // Set used_event = u16::MAX so completion u16::MAX-1 -> u16::MAX is suppressed,
        // and completion u16::MAX -> 0 fires the event.
        guest.set_used_event(&arena, u16::MAX);
        for i in 0..4u16 {
            guest.write_desc(&arena, i, encode_desc(base + u64::from(i) * 64, 64, 0, 0));
            guest.push_avail(&arena, i);
        }

        let mut chain = DescriptorChain::new();
        // #1: used_idx 65534 -> 65535 (used_event = 65535 -> suppressed).
        assert!(dev.pop_avail_into(&arena, &mut chain).unwrap());
        assert!(!dev
            .complete_used_and_notify(&arena, chain.head(), 10, &mut injector)
            .unwrap());
        assert_eq!(dev.used_idx(), u16::MAX);
        assert!(injector.events.is_empty());

        // #2: used_idx 65535 -> 0 (used_event = 65535 -> injected!).
        assert!(dev.pop_avail_into(&arena, &mut chain).unwrap());
        assert!(dev
            .complete_used_and_notify(&arena, chain.head(), 20, &mut injector)
            .unwrap());
        assert_eq!(dev.used_idx(), 0);
        assert_eq!(injector.events.len(), 1);

        // #3 & #4 batched deferred completion: 0 -> 2, used_event = 1 -> injected once.
        let batch_start = dev.used_idx();
        assert!(dev.pop_avail_into(&arena, &mut chain).unwrap());
        dev.complete_used_deferred(&arena, chain.head(), 30)
            .unwrap();
        assert!(dev.pop_avail_into(&arena, &mut chain).unwrap());
        let batch_end = dev
            .complete_used_deferred(&arena, chain.head(), 40)
            .unwrap();
        assert_eq!(batch_end, 2);
        guest.set_used_event(&arena, 1);
        assert!(dev
            .notify_used_if_due(&arena, batch_start, batch_end, &mut injector)
            .unwrap());
        assert_eq!(injector.events.len(), 2);

        // Guest observes all 4 completions in exact wrapped slot order.
        assert_eq!(guest.pop_used(&arena), Some((0, 10)));
        assert_eq!(guest.pop_used(&arena), Some((1, 20)));
        assert_eq!(guest.pop_used(&arena), Some((2, 30)));
        assert_eq!(guest.pop_used(&arena), Some((3, 40)));
        assert_eq!(guest.pop_used(&arena), None);
    }

    #[test]
    fn event_injection_error_leaves_used_idx_advanced() {
        let arena = MockArenaView::with_len(VIRTIO_BLK_DATA.offset + 0x1000).unwrap();
        let data_region = ArenaRegion::new(VIRTIO_BLK_DATA.offset, 0x1000);
        let mut guest = MockGuestRing::new(VIRTIO_BLK_RING);
        let mut dev =
            DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, data_region).unwrap();

        guest.write_desc(&arena, 0, encode_desc(data_region.offset as u64, 64, 0, 0));
        guest.set_used_event(&arena, 0);
        guest.push_avail(&arena, 0);

        let chain = dev.pop_avail(&arena).unwrap().unwrap();
        let mut injector = RecordingInjector::new();
        injector.fail_with = Some(FrameError::InvalidState);

        assert_eq!(
            dev.complete_used_and_notify(&arena, chain.head(), 64, &mut injector),
            Err(DeviceRingError::EventInject(FrameError::InvalidState))
        );
        assert_eq!(dev.used_idx(), 1);
        assert_eq!(dev.last_used_notified(), 0);
        assert_eq!(dev.unchecked_used_publications(), 1);
        assert_eq!(dev.num_in_flight(), 0);
        assert_eq!(guest.pop_used(&arena), Some((0, 64)));
    }

    /// Test wrapper that can inject a one-shot error on reading `avail.used_event`.
    struct FailUsedEventArena<'a> {
        inner: &'a MockArenaView,
        fail_used_event: Cell<bool>,
        fences: Cell<usize>,
        used_event_reads: Cell<usize>,
    }

    impl<'a> FailUsedEventArena<'a> {
        fn new(inner: &'a MockArenaView) -> Self {
            Self {
                inner,
                fail_used_event: Cell::new(false),
                fences: Cell::new(0),
                used_event_reads: Cell::new(0),
            }
        }
    }

    impl UntypedSliceOps for FailUsedEventArena<'_> {
        fn len(&self) -> usize {
            self.inner.len()
        }

        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
            self.inner.read_bytes(off, dst)
        }

        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
            self.inner.write_bytes(off, src)
        }

        fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
            if off == VIRTIO_BLK_RING.offset + VRING_AVAIL_USED_EVENT_OFFSET {
                self.used_event_reads.set(self.used_event_reads.get() + 1);
                if self.fail_used_event.get() {
                    return Err(FrameError::Fault);
                }
            }
            self.inner.load_u16_acquire(off)
        }

        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
            self.inner.store_u16_release(off, val)
        }

        fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
            self.inner.load_u32_acquire(off)
        }

        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
            self.inner.store_u32_release(off, val)
        }

        fn fence_seq_cst(&self) {
            self.fences.set(self.fences.get() + 1);
            self.inner.fence_seq_cst();
        }
    }

    #[test]
    fn full_u16_wrap_between_used_checks_forces_notification() {
        let arena = MockArenaView::with_len(VIRTIO_BLK_DATA.offset + 0x1000).unwrap();
        let data_region = ArenaRegion::new(VIRTIO_BLK_DATA.offset, 0x1000);
        let mut guest = MockGuestRing::new(VIRTIO_BLK_RING);
        let mut dev =
            DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, data_region).unwrap();
        let mut chain = DescriptorChain::new();
        guest.write_desc(&arena, 0, encode_desc(data_region.offset as u64, 64, 0, 0));
        // Set `used_event` so `need_event(0, 0, 65535)` would return false.
        guest.set_used_event(&arena, u16::MAX);

        // Recycle 65,535 deferred completions without checking `used_event`.
        for _ in 0..u16::MAX {
            guest.push_avail(&arena, 0);
            assert!(dev.pop_avail_into(&arena, &mut chain).unwrap());
            dev.complete_used_deferred(&arena, 0, 64).unwrap();
            assert_eq!(guest.pop_used(&arena), Some((0, 64)));
        }
        assert_eq!(dev.used_idx(), u16::MAX);
        assert_eq!(dev.last_used_notified(), 0);
        assert_eq!(dev.unchecked_used_publications(), u16::MAX as u32);

        // 65,536th completion wraps `used_idx` back to `0 == last_used_notified`.
        guest.push_avail(&arena, 0);
        assert!(dev.pop_avail_into(&arena, &mut chain).unwrap());
        dev.complete_used_deferred(&arena, 0, 64).unwrap();
        assert_eq!(guest.pop_used(&arena), Some((0, 64)));
        assert_eq!(dev.used_idx(), 0);
        assert_eq!(dev.last_used_notified(), 0);
        assert_eq!(dev.unchecked_used_publications(), FULL_IDX_WRAP);
        assert!(!need_event(
            dev.used_idx(),
            dev.last_used_notified(),
            u16::MAX
        ));

        // DMA read error on `used_event` must preserve saturation.
        let tracked = FailUsedEventArena::new(&arena);
        tracked.fail_used_event.set(true);
        let mut injector = RecordingInjector::new();
        assert_eq!(
            dev.flush_used_notifications(&tracked, &mut injector),
            Err(DeviceRingError::Arena(FrameError::Fault))
        );
        assert_eq!(dev.unchecked_used_publications(), FULL_IDX_WRAP);
        assert!(injector.events.is_empty());

        // Injector error after `used_event` read must also preserve saturation.
        tracked.fail_used_event.set(false);
        injector.fail_with = Some(FrameError::InvalidState);
        assert_eq!(
            dev.flush_used_notifications(&tracked, &mut injector),
            Err(DeviceRingError::EventInject(FrameError::InvalidState))
        );
        assert_eq!(dev.unchecked_used_publications(), FULL_IDX_WRAP);

        // Retry succeeds: fences, reads `used_event`, forces wake, and clears saturation.
        injector.fail_with = None;
        let fences_before = tracked.fences.get();
        let reads_before = tracked.used_event_reads.get();
        assert!(dev
            .flush_used_notifications(&tracked, &mut injector)
            .unwrap());
        assert_eq!(tracked.fences.get(), fences_before + 1);
        assert_eq!(tracked.used_event_reads.get(), reads_before + 1);
        assert_eq!(injector.events, alloc::vec![(1, EV_VIRTIO_BLK)]);
        assert_eq!(dev.unchecked_used_publications(), 0);

        // Immediate follow-up is a strict zero-op (no fence, no read, no kick).
        let fences_after = tracked.fences.get();
        let reads_after = tracked.used_event_reads.get();
        assert!(!dev
            .flush_used_notifications(&tracked, &mut injector)
            .unwrap());
        assert_eq!(tracked.fences.get(), fences_after);
        assert_eq!(tracked.used_event_reads.get(), reads_after);
        assert_eq!(injector.events.len(), 1);

        // Also verify `notify_used_if_due(0, 0)` forces wake when saturated and
        // short-circuits on the follow-up call.
        for _ in 0..u16::MAX {
            guest.push_avail(&arena, 0);
            assert!(dev.pop_avail_into(&arena, &mut chain).unwrap());
            dev.complete_used_deferred(&arena, 0, 64).unwrap();
            assert_eq!(guest.pop_used(&arena), Some((0, 64)));
        }
        guest.push_avail(&arena, 0);
        assert!(dev.pop_avail_into(&arena, &mut chain).unwrap());
        assert!(dev
            .complete_used_and_notify(&arena, 0, 64, &mut injector)
            .unwrap());
        assert_eq!(guest.pop_used(&arena), Some((0, 64)));
        assert_eq!(injector.events.len(), 2);
        assert_eq!(dev.unchecked_used_publications(), 0);

        // Saturate once more, test `notify_used_if_due(0, 0)` and `reset()`.
        for _ in 0..FULL_IDX_WRAP {
            guest.push_avail(&arena, 0);
            assert!(dev.pop_avail_into(&arena, &mut chain).unwrap());
            dev.complete_used_deferred(&arena, 0, 64).unwrap();
            assert_eq!(guest.pop_used(&arena), Some((0, 64)));
        }
        assert!(dev
            .notify_used_if_due(&tracked, 0, 0, &mut injector)
            .unwrap());
        assert_eq!(injector.events.len(), 3);
        assert_eq!(dev.unchecked_used_publications(), 0);
        let fences_noop = tracked.fences.get();
        assert!(!dev
            .notify_used_if_due(&tracked, 0, 0, &mut injector)
            .unwrap());
        assert_eq!(tracked.fences.get(), fences_noop);

        // Reset clears pending unchecked publications without notifying.
        guest.push_avail(&arena, 0);
        assert!(dev.pop_avail_into(&arena, &mut chain).unwrap());
        dev.complete_used_deferred(&arena, 0, 64).unwrap();
        assert_eq!(dev.unchecked_used_publications(), 1);
        dev.reset();
        assert_eq!(dev.unchecked_used_publications(), 0);
        assert_eq!(dev.last_used_notified(), 0);
    }
}

#[cfg(kani)]
#[path = "device_ring_kani.rs"]
mod kani_proofs;
