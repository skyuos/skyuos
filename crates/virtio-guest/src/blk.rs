//! `virtio-blk` driver implementing [`snapfs_core::BlockIo`] over [`SplitRing`].
//!
//! Implements the pinned Virtio 1.2 §5.2 block-device profile specified in
//! `docs/skyuos-design.md` §5 and §7.1:
//! - Mandatory feature negotiation via [`negotiate_blk_features`] (refuses any
//!   device missing `VIRTIO_F_VERSION_1`, `VIRTIO_RING_F_EVENT_IDX`, or
//!   `VIRTIO_BLK_F_FLUSH` with no fallback).
//! - 3-descriptor chains `[header (R), data (R/W), status (W)]` for reads and
//!   writes, and 2-descriptor chains `[header (R), status (W)]` for `FLUSH`.
//! - Pipelined batch submission for [`BlockIo::read_batch`],
//!   [`BlockIo::write_batch`], and multi-chunk transfers using a fixed zero-heap
//!   DMA slot pool inside `VIRTIO_BLK_DATA`.
//! - `EVENT_IDX` doorbell suppression via [`SplitRing::publish_avail_and_should_notify`]
//!   and lost-wakeup-free completion waiting via
//!   [`SplitRing::recheck_used_event_before_halt`].
//! - Status-byte pre-poisoning (`0xFF`), strict `used.len` validation, and
//!   error mapping to [`BlockIoError`].
//! - In-flight descriptor chains and DMA slots are never reused until
//!   [`SplitRing::pop_used`] retires them.
//! - Writes return as soon as the device has the requests, which hold copies of the data.
//!   Reads and writes of the same blocks wait for them, and so does [`BlockIo::flush`]. If a
//!   write fails, all later writes and flushes fail too, so nothing becomes durable without it.

use core::fmt;

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{ArenaRegion, EV_VIRTIO_BLK, VIRTIO_BLK_DATA, VIRTIO_BLK_RING};
use snapfs_core::{
    validate_block_range, BlockId, BlockIo, BlockIoError, ReadDone, ReadRequest, WriteRequest,
    BLOCK_SIZE, SECTORS_PER_BLOCK,
};

use crate::event_idx::HaltCheck;
use crate::split_ring::{
    negotiate_blk_features, Desc, SplitRing, UsedElem, VirtioError, QUEUE_BASE_ALIGN,
    QUEUE_META_SIZE, QUEUE_SIZE, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};

pub use crate::split_ring::{REQUIRED_BLK_FEATURES, VIRTIO_BLK_F_FLUSH};

/// Virtio 1.2 §5.2.6: read sectors from device (`VIRTIO_BLK_T_IN`).
pub const VIRTIO_BLK_T_IN: u32 = 0;

/// Virtio 1.2 §5.2.6: write sectors to device (`VIRTIO_BLK_T_OUT`).
pub const VIRTIO_BLK_T_OUT: u32 = 1;

/// Virtio 1.2 §5.2.6: flush volatile write cache (`VIRTIO_BLK_T_FLUSH`).
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;

/// Virtio 1.2 §5.2.6: request completed successfully (`VIRTIO_BLK_S_OK`).
pub const VIRTIO_BLK_S_OK: u8 = 0;

/// Virtio 1.2 §5.2.6: device or driver error (`VIRTIO_BLK_S_IOERR`).
pub const VIRTIO_BLK_S_IOERR: u8 = 1;

/// Virtio 1.2 §5.2.6: request unsupported by device (`VIRTIO_BLK_S_UNSUPP`).
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

/// Sentinel written into each slot's status byte prior to submission so an
/// unwritten status byte cannot masquerade as [`VIRTIO_BLK_S_OK`].
const VIRTIO_BLK_S_SENTINEL: u8 = 0xFF;

/// Virtio 1.2 §5.2.4: sector size in bytes (`512`).
pub const VIRTIO_BLK_SECTOR_SIZE: usize = 512;

/// Number of 512-byte sectors per 4 KiB [`BLOCK_SIZE`] logical block (`8`).
pub const VIRTIO_BLK_SECTORS_PER_BLOCK: u64 = SECTORS_PER_BLOCK as u64;

/// Size in bytes of the little-endian [`VirtioBlkReqHdr`] wire header (`16`).
pub const VIRTIO_BLK_REQ_HDR_SIZE: usize = 16;

/// Size in bytes of the device-written request status byte (`1`).
pub const VIRTIO_BLK_STATUS_SIZE: usize = 1;

/// Default `HvCall::DmaNotify` bitmask for `virtio-blk` doorbells.
pub const VIRTIO_BLK_NOTIFY_MASK: u32 = EV_VIRTIO_BLK;

/// Maximum number of concurrent in-flight requests tracked by [`VirtioBlk`].
///
/// Each read/write chain consumes 3 descriptors, so `64 * 3 = 192 <= 256`
/// leaves ample headroom inside the pinned 256-slot split ring.
pub const VIRTIO_BLK_MAX_SLOTS: usize = 64;

/// Stride in bytes of each header+status metadata entry inside the data region.
///
/// Each entry holds [`VirtioBlkReqHdr`] at `+0..+16` and the 1-byte status at
/// `+16`, padded to 64 bytes to avoid false sharing between concurrent slots.
pub const VIRTIO_BLK_META_SLOT_SIZE: usize = 64;

/// Total reserved metadata bytes at the start of the `virtio-blk` DMA data region
/// (`64 * 64 = 4096` bytes = 1 page).
pub const VIRTIO_BLK_META_AREA_SIZE: usize = VIRTIO_BLK_MAX_SLOTS * VIRTIO_BLK_META_SLOT_SIZE;

/// Relative byte offset of the 1-byte status field within a slot's metadata entry.
pub const VIRTIO_BLK_META_STATUS_OFFSET: usize = VIRTIO_BLK_REQ_HDR_SIZE;

/// Default per-slot DMA data buffer capacity (64 KiB).
///
/// Inside [`VIRTIO_BLK_DATA`] (`3,968 KiB`), subtracting the 4 KiB metadata area
/// yields `61` concurrent 64 KiB slots (`3,908 KiB` used).
pub const DEFAULT_BLK_SLOT_DATA_LEN: usize = 64 * 1024;

/// Sentinel stored in `head_to_slot` when a descriptor index has no active slot.
const NO_SLOT: u8 = u8::MAX;

/// Reads in the background take at most this share of the slots, so that others find one.
const BACKGROUND_SHARE: usize = 2;

const _: () = {
    assert!(VIRTIO_BLK_SECTOR_SIZE == snapfs_core::SECTOR_SIZE);
    assert!(VIRTIO_BLK_SECTORS_PER_BLOCK == 8);
    assert!(BLOCK_SIZE == VIRTIO_BLK_SECTOR_SIZE * SECTORS_PER_BLOCK);
    assert!(VIRTIO_BLK_MAX_SLOTS * 3 <= QUEUE_SIZE);
    assert!(VIRTIO_BLK_MAX_SLOTS < NO_SLOT as usize);
    assert!(VIRTIO_BLK_META_SLOT_SIZE >= VIRTIO_BLK_REQ_HDR_SIZE + VIRTIO_BLK_STATUS_SIZE);
    assert!(VIRTIO_BLK_META_AREA_SIZE == 4096);
    assert!(DEFAULT_BLK_SLOT_DATA_LEN.is_multiple_of(BLOCK_SIZE));
    assert!(VIRTIO_BLK_DATA.len >= VIRTIO_BLK_META_AREA_SIZE + DEFAULT_BLK_SLOT_DATA_LEN);
};

/// 16-byte little-endian Virtio 1.2 §5.2.6 block request header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioBlkReqHdr {
    /// Request type ([`VIRTIO_BLK_T_IN`], [`VIRTIO_BLK_T_OUT`], or [`VIRTIO_BLK_T_FLUSH`]).
    pub req_type: u32,
    /// Reserved field; must be `0`.
    pub reserved: u32,
    /// Starting 512-byte sector offset (must be `0` for [`VIRTIO_BLK_T_FLUSH`]).
    pub sector: u64,
}

impl VirtioBlkReqHdr {
    /// Constructs a new request header with `reserved = 0`.
    #[inline]
    pub const fn new(req_type: u32, sector: u64) -> Self {
        Self {
            req_type,
            reserved: 0,
            sector,
        }
    }

    /// Constructs a `VIRTIO_BLK_T_FLUSH` request header (`sector = 0`).
    #[inline]
    pub const fn flush() -> Self {
        Self::new(VIRTIO_BLK_T_FLUSH, 0)
    }

    /// Encodes this header into its 16-byte little-endian wire format.
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; VIRTIO_BLK_REQ_HDR_SIZE] {
        let t = self.req_type.to_le_bytes();
        let r = self.reserved.to_le_bytes();
        let s = self.sector.to_le_bytes();
        [
            t[0], t[1], t[2], t[3], r[0], r[1], r[2], r[3], s[0], s[1], s[2], s[3], s[4], s[5],
            s[6], s[7],
        ]
    }

    /// Decodes a 16-byte little-endian wire header.
    #[inline]
    pub const fn from_le_bytes(raw: [u8; VIRTIO_BLK_REQ_HDR_SIZE]) -> Self {
        let req_type = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let reserved = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let sector = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        Self {
            req_type,
            reserved,
            sector,
        }
    }
}

/// Errors returned while constructing or resetting [`VirtioBlk`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VirtioBlkError {
    /// Underlying split-ring or feature-negotiation error.
    Virtio(VirtioError),
    /// Device did not offer a valid nonzero 4 KiB-aligned sector capacity.
    InvalidCapacity {
        /// Raw sector count advertised by the device.
        capacity_sectors: u64,
    },
    /// Data region is misaligned, overflows, overlaps the ring slot, exceeds DMA
    /// bounds, or cannot fit at least one data slot of the requested size.
    InvalidDataRegion,
    /// Configured `slot_data_len` is zero, not a multiple of [`BLOCK_SIZE`], or
    /// exceeds `u32::MAX - 1`.
    InvalidSlotDataLen(usize),
}

impl From<VirtioError> for VirtioBlkError {
    fn from(err: VirtioError) -> Self {
        Self::Virtio(err)
    }
}

impl From<FrameError> for VirtioBlkError {
    fn from(err: FrameError) -> Self {
        Self::Virtio(VirtioError::Frame(err))
    }
}

impl fmt::Display for VirtioBlkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Virtio(err) => write!(f, "{err}"),
            Self::InvalidCapacity { capacity_sectors } => write!(
                f,
                "invalid virtio-blk capacity: {capacity_sectors} sectors (must be nonzero multiple of {VIRTIO_BLK_SECTORS_PER_BLOCK})"
            ),
            Self::InvalidDataRegion => {
                f.write_str("invalid virtio-blk DMA data region offset, size, or alignment")
            }
            Self::InvalidSlotDataLen(len) => write!(
                f,
                "invalid virtio-blk slot data length: {len} (must be nonzero multiple of {BLOCK_SIZE})"
            ),
        }
    }
}

impl core::error::Error for VirtioBlkError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Virtio(err) => Some(err),
            _ => None,
        }
    }
}

/// Platform seam allowing [`VirtioBlk`] to ring doorbells and wait for
/// completions while remaining `#![no_std]` and testable on the host.
pub trait BlkTransport {
    /// Rings the device doorbell (`HvCall::DmaNotify`) with `dev_queue_mask`.
    ///
    /// Called only when `EVENT_IDX` reports that a notification is required.
    fn notify(&mut self, dev_queue_mask: u32);

    /// Forgets the events of earlier completions, which would end the next
    /// [`Self::wait`] at once. [`VirtioBlk`] looks at the used ring after this.
    fn clear_event(&mut self) {}

    /// Waits until a completion may be available in the used ring
    /// (`HvCall::PollOrHalt` in bare-metal guests).
    ///
    /// Called only after [`SplitRing::recheck_used_event_before_halt`] returns
    /// [`HaltCheck::SafeToHalt`].
    fn wait(&mut self);
}

/// Maps a device-written Virtio 1.2 §5.2.6 status byte and `used.len` into a
/// [`BlockIoError`] result.
///
/// Validates:
/// - `used_len >= 1` and `used_len <= expected_writable_len` (where
///   `expected_writable_len` is `expected_data_len + 1` for reads and `1` for
///   writes and flushes).
/// - On [`VIRTIO_BLK_S_OK`], requires exact `used_len == expected_writable_len`
///   so truncated read payloads are never silently accepted.
/// - [`VIRTIO_BLK_S_IOERR`] maps to [`BlockIoError::IoError`].
/// - [`VIRTIO_BLK_S_UNSUPP`] maps to [`BlockIoError::NotSupported`].
/// - Any unknown status byte (including the `0xFF` pre-poison sentinel) maps to
///   [`BlockIoError::IoError`].
pub fn map_blk_status(
    status: u8,
    used_len: u32,
    expected_data_len: usize,
) -> Result<(), BlockIoError> {
    let expected_writable = expected_data_len
        .checked_add(VIRTIO_BLK_STATUS_SIZE)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or(BlockIoError::IoError)?;

    if used_len < VIRTIO_BLK_STATUS_SIZE as u32 || used_len > expected_writable {
        return Err(BlockIoError::IoError);
    }

    match status {
        VIRTIO_BLK_S_OK => {
            if used_len != expected_writable {
                Err(BlockIoError::IoError)
            } else {
                Ok(())
            }
        }
        VIRTIO_BLK_S_IOERR => Err(BlockIoError::IoError),
        VIRTIO_BLK_S_UNSUPP => Err(BlockIoError::NotSupported),
        _ => Err(BlockIoError::IoError),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReqKind {
    Read,
    /// A read of [`BlockIo::start_read`]. Keeps its slot until [`BlockIo::finish_reads`].
    BackgroundRead,
    Write,
    Flush,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlotMeta {
    head: u16,
    kind: ReqKind,
    req_idx: usize,
    buf_off: usize,
    data_len: usize,
    sector: u64,
    /// How a [`ReqKind::BackgroundRead`] has ended.
    result: Option<Result<(), BlockIoError>>,
}

impl SlotMeta {
    /// Whether this is a write to one of the `len` bytes from `sector` on.
    const fn writes_to(&self, sector: u64, len: usize) -> bool {
        let sectors = (len / VIRTIO_BLK_SECTOR_SIZE) as u64;
        let own_sectors = (self.data_len / VIRTIO_BLK_SECTOR_SIZE) as u64;
        matches!(self.kind, ReqKind::Write)
            && self.sector < sector + sectors
            && sector < self.sector + own_sectors
    }
}

/// Guest `virtio-blk` driver over a 256-slot [`SplitRing`] implementing
/// [`snapfs_core::BlockIo`].
///
/// Intentionally not `Clone` so two handles cannot alias descriptor chains,
/// DMA slots, or ring cursors.
#[derive(Debug)]
pub struct VirtioBlk<D, T> {
    ring: SplitRing,
    dma: D,
    transport: T,
    data_region: ArenaRegion,
    slot_data_len: usize,
    slot_count: usize,
    capacity_sectors: u64,
    num_blocks: u64,
    queue_mask: u32,
    negotiated_features: u64,
    slots: [Option<SlotMeta>; VIRTIO_BLK_MAX_SLOTS],
    head_to_slot: [u8; QUEUE_SIZE],
    /// Requests that some call waits for.
    in_flight_slots: usize,
    /// Slots of background reads, also of those that have ended.
    background_slots: usize,
    /// The error of the first write that failed.
    write_error: Option<BlockIoError>,
    /// The ring is in a state that the protocol doesn't allow, so nothing can be trusted anymore.
    ring_failed: bool,
}

impl<D: UntypedSliceOps, T: BlkTransport> VirtioBlk<D, T> {
    /// Initializes a `virtio-blk` driver using the standard `hv_abi` regions
    /// ([`VIRTIO_BLK_RING`], [`VIRTIO_BLK_DATA`]), [`DEFAULT_BLK_SLOT_DATA_LEN`]
    /// (64 KiB slots), and [`VIRTIO_BLK_NOTIFY_MASK`].
    ///
    /// Strictly refuses any device that does not offer all bits in
    /// [`REQUIRED_BLK_FEATURES`] (including [`VIRTIO_BLK_F_FLUSH`]).
    pub fn new(
        dma: D,
        transport: T,
        offered_features: u64,
        capacity_sectors: u64,
    ) -> Result<Self, VirtioBlkError> {
        Self::with_regions(
            dma,
            transport,
            VIRTIO_BLK_RING,
            VIRTIO_BLK_DATA,
            DEFAULT_BLK_SLOT_DATA_LEN,
            offered_features,
            capacity_sectors,
            VIRTIO_BLK_NOTIFY_MASK,
        )
    }

    /// Initializes a `virtio-blk` driver over explicit ring and data regions
    /// and a caller-selected `slot_data_len` and `queue_mask`.
    ///
    /// Strictly refuses any device missing [`VIRTIO_BLK_F_FLUSH`],
    /// `VIRTIO_F_VERSION_1`, or `VIRTIO_RING_F_EVENT_IDX`.
    #[allow(clippy::too_many_arguments)]
    pub fn with_regions(
        dma: D,
        transport: T,
        ring_region: ArenaRegion,
        data_region: ArenaRegion,
        slot_data_len: usize,
        offered_features: u64,
        capacity_sectors: u64,
        queue_mask: u32,
    ) -> Result<Self, VirtioBlkError> {
        let negotiated_features = negotiate_blk_features(offered_features)?;

        if capacity_sectors == 0 || !capacity_sectors.is_multiple_of(VIRTIO_BLK_SECTORS_PER_BLOCK) {
            return Err(VirtioBlkError::InvalidCapacity { capacity_sectors });
        }
        let num_blocks = capacity_sectors / VIRTIO_BLK_SECTORS_PER_BLOCK;

        if slot_data_len == 0
            || !slot_data_len.is_multiple_of(BLOCK_SIZE)
            || slot_data_len
                .checked_add(VIRTIO_BLK_STATUS_SIZE)
                .and_then(|v| u32::try_from(v).ok())
                .is_none()
        {
            return Err(VirtioBlkError::InvalidSlotDataLen(slot_data_len));
        }

        let ring_end = ring_region
            .offset
            .checked_add(QUEUE_META_SIZE)
            .ok_or(VirtioBlkError::InvalidDataRegion)?;
        if ring_region.len < QUEUE_META_SIZE {
            return Err(VirtioBlkError::Virtio(VirtioError::InvalidQueueLayout));
        }

        let data_end = data_region
            .offset
            .checked_add(data_region.len)
            .ok_or(VirtioBlkError::InvalidDataRegion)?;
        if !data_region.offset.is_multiple_of(QUEUE_BASE_ALIGN)
            || data_end > dma.len()
            || data_region.len < VIRTIO_BLK_META_AREA_SIZE
        {
            return Err(VirtioBlkError::InvalidDataRegion);
        }
        if ranges_overlap(ring_region.offset, ring_end, data_region.offset, data_end) {
            return Err(VirtioBlkError::InvalidDataRegion);
        }

        let usable_bytes = data_region.len - VIRTIO_BLK_META_AREA_SIZE;
        let slot_count = (usable_bytes / slot_data_len).min(VIRTIO_BLK_MAX_SLOTS);
        if slot_count == 0 {
            return Err(VirtioBlkError::InvalidDataRegion);
        }

        let ring = SplitRing::init_from_region(ring_region, &dma)?;

        Ok(Self {
            ring,
            dma,
            transport,
            data_region,
            slot_data_len,
            slot_count,
            capacity_sectors,
            num_blocks,
            queue_mask,
            negotiated_features,
            slots: [None; VIRTIO_BLK_MAX_SLOTS],
            head_to_slot: [NO_SLOT; QUEUE_SIZE],
            in_flight_slots: 0,
            background_slots: 0,
            write_error: None,
            ring_failed: false,
        })
    }

    /// Returns the exact negotiated feature bitset ([`REQUIRED_BLK_FEATURES`]).
    #[inline]
    pub const fn negotiated_features(&self) -> u64 {
        self.negotiated_features
    }

    /// Returns the validated device capacity in 512-byte sectors.
    #[inline]
    pub const fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    /// Returns the number of concurrent DMA request slots configured.
    #[inline]
    pub const fn slot_count(&self) -> usize {
        self.slot_count
    }

    /// Returns the maximum byte payload carried by a single request slot.
    #[inline]
    pub const fn slot_data_len(&self) -> usize {
        self.slot_data_len
    }

    /// Returns the number of request slots currently in flight. Writes stay in flight until a
    /// later call finds out that the device has ended them.
    #[inline]
    pub const fn in_flight_count(&self) -> usize {
        self.in_flight_slots
    }

    /// Borrows the underlying [`SplitRing`].
    #[inline]
    pub const fn ring(&self) -> &SplitRing {
        &self.ring
    }

    /// Borrows the underlying DMA handle.
    #[inline]
    pub const fn dma(&self) -> &D {
        &self.dma
    }

    /// Borrows the transport hook implementation.
    #[inline]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutably borrows the transport hook implementation.
    #[inline]
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Arms `avail.used_event` and re-checks `used.idx` via the `VG02` protocol.
    pub fn recheck_used_event_before_halt(&self) -> Result<HaltCheck, VirtioError> {
        self.ring.recheck_used_event_before_halt(&self.dma)
    }

    fn meta_offset(&self, slot_idx: usize) -> usize {
        self.data_region.offset + slot_idx * VIRTIO_BLK_META_SLOT_SIZE
    }

    fn status_offset(&self, slot_idx: usize) -> usize {
        self.meta_offset(slot_idx) + VIRTIO_BLK_META_STATUS_OFFSET
    }

    fn data_offset(&self, slot_idx: usize) -> usize {
        self.data_region.offset + VIRTIO_BLK_META_AREA_SIZE + slot_idx * self.slot_data_len
    }

    fn alloc_slot(&self) -> Option<usize> {
        self.slots[..self.slot_count]
            .iter()
            .position(Option::is_none)
    }

    /// Whether there is a background read that the device has ended.
    fn has_ended_read(&self) -> bool {
        let mut slots = self.slots.iter().flatten();
        slots.any(|meta| meta.result.is_some())
    }

    /// How many slots requests of this kind have.
    const fn slots_of(&mut self, kind: ReqKind) -> &mut usize {
        match kind {
            ReqKind::BackgroundRead => &mut self.background_slots,
            ReqKind::Read | ReqKind::Write | ReqKind::Flush => &mut self.in_flight_slots,
        }
    }

    fn submit_rw(
        &mut self,
        kind: ReqKind,
        sector: u64,
        req_idx: usize,
        buf_off: usize,
        data_len: usize,
        write_src: Option<&[u8]>,
    ) -> Result<(), BlockIoError> {
        debug_assert!(data_len > 0 && data_len <= self.slot_data_len);

        let slot_idx = self.alloc_slot().ok_or(BlockIoError::IoError)?;
        let req_type = match kind {
            ReqKind::Read | ReqKind::BackgroundRead => VIRTIO_BLK_T_IN,
            ReqKind::Write => VIRTIO_BLK_T_OUT,
            ReqKind::Flush => return Err(BlockIoError::IoError),
        };
        let hdr = VirtioBlkReqHdr::new(req_type, sector);
        let meta_off = self.meta_offset(slot_idx);
        let status_off = self.status_offset(slot_idx);
        let data_off = self.data_offset(slot_idx);
        let data_len_u32 = u32::try_from(data_len).map_err(|_| BlockIoError::IoError)?;

        let mut ids = [0u16; 3];
        let head = self
            .ring
            .alloc_chain(&mut ids)
            .map_err(|_| BlockIoError::IoError)?;

        let stage = (|| -> Result<(), VirtioError> {
            self.dma.write_bytes(meta_off, &hdr.to_le_bytes())?;
            if let Some(src) = write_src {
                self.dma.write_bytes(data_off, src)?;
            }
            self.dma.write_bytes(status_off, &[VIRTIO_BLK_S_SENTINEL])?;

            let data_flags = match kind {
                ReqKind::Read | ReqKind::BackgroundRead => VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
                ReqKind::Write => VRING_DESC_F_NEXT,
                ReqKind::Flush => unreachable!(),
            };

            self.ring.write_desc(
                &self.dma,
                ids[0],
                Desc {
                    addr: meta_off as u64,
                    len: VIRTIO_BLK_REQ_HDR_SIZE as u32,
                    flags: VRING_DESC_F_NEXT,
                    next: ids[1],
                },
            )?;
            self.ring.write_desc(
                &self.dma,
                ids[1],
                Desc {
                    addr: data_off as u64,
                    len: data_len_u32,
                    flags: data_flags,
                    next: ids[2],
                },
            )?;
            self.ring.write_desc(
                &self.dma,
                ids[2],
                Desc {
                    addr: status_off as u64,
                    len: VIRTIO_BLK_STATUS_SIZE as u32,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            )?;
            self.ring.push_avail(&self.dma, head)?;
            Ok(())
        })();

        if stage.is_err() {
            let _ = self.ring.free_chain(head);
            return Err(BlockIoError::IoError);
        }

        self.slots[slot_idx] = Some(SlotMeta {
            head,
            kind,
            req_idx,
            buf_off,
            data_len,
            sector,
            result: None,
        });
        self.head_to_slot[head as usize] = slot_idx as u8;
        *self.slots_of(kind) += 1;
        Ok(())
    }

    fn submit_flush(&mut self) -> Result<(), BlockIoError> {
        let slot_idx = self.alloc_slot().ok_or(BlockIoError::IoError)?;
        let hdr = VirtioBlkReqHdr::flush();
        let meta_off = self.meta_offset(slot_idx);
        let status_off = self.status_offset(slot_idx);

        let mut ids = [0u16; 2];
        let head = self
            .ring
            .alloc_chain(&mut ids)
            .map_err(|_| BlockIoError::IoError)?;

        let stage = (|| -> Result<(), VirtioError> {
            self.dma.write_bytes(meta_off, &hdr.to_le_bytes())?;
            self.dma.write_bytes(status_off, &[VIRTIO_BLK_S_SENTINEL])?;

            self.ring.write_desc(
                &self.dma,
                ids[0],
                Desc {
                    addr: meta_off as u64,
                    len: VIRTIO_BLK_REQ_HDR_SIZE as u32,
                    flags: VRING_DESC_F_NEXT,
                    next: ids[1],
                },
            )?;
            self.ring.write_desc(
                &self.dma,
                ids[1],
                Desc {
                    addr: status_off as u64,
                    len: VIRTIO_BLK_STATUS_SIZE as u32,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            )?;
            self.ring.push_avail(&self.dma, head)?;
            Ok(())
        })();

        if stage.is_err() {
            let _ = self.ring.free_chain(head);
            return Err(BlockIoError::IoError);
        }

        self.slots[slot_idx] = Some(SlotMeta {
            head,
            kind: ReqKind::Flush,
            req_idx: 0,
            buf_off: 0,
            data_len: 0,
            sector: 0,
            result: None,
        });
        self.head_to_slot[head as usize] = slot_idx as u8;
        self.in_flight_slots += 1;
        Ok(())
    }

    /// Marks the ring as unusable.
    const fn ring_error(&mut self) -> BlockIoError {
        self.ring_failed = true;
        BlockIoError::IoError
    }

    const fn check_ring(&self) -> Result<(), BlockIoError> {
        if self.ring_failed {
            return Err(BlockIoError::IoError);
        }
        Ok(())
    }

    /// Returns the error of an earlier write, if one has failed.
    const fn check_writes(&self) -> Result<(), BlockIoError> {
        match self.write_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn publish_and_notify(&mut self) -> Result<(), BlockIoError> {
        let should_notify = self.ring.publish_avail_and_should_notify(&self.dma);
        if should_notify.map_err(|_| self.ring_error())? {
            self.transport.notify(self.queue_mask);
        }
        Ok(())
    }

    fn wait_pop_used(&mut self) -> Result<UsedElem, BlockIoError> {
        self.check_ring()?;
        loop {
            match self.ring.pop_used(&self.dma) {
                Ok(Some(elem)) => return Ok(elem),
                Ok(None) => {}
                Err(_) => return Err(self.ring_error()),
            }
            self.transport.clear_event();
            match self.ring.recheck_used_event_before_halt(&self.dma) {
                Ok(HaltCheck::WorkPending { .. }) => {}
                Ok(HaltCheck::SafeToHalt) => self.transport.wait(),
                Err(_) => return Err(self.ring_error()),
            }
        }
    }

    /// Frees the slot of a request that the device has ended. Returns the error of a read or
    /// flush. That of a write goes to `write_error`, because the write may be one of an earlier
    /// call.
    fn retire_used(
        &mut self,
        elem: UsedElem,
        read_reqs: Option<&mut [ReadRequest<'_>]>,
    ) -> Result<(), BlockIoError> {
        let slot_idx = usize::from(self.head_to_slot[elem.id as usize]);
        // A slot with another chain stays taken, so that it can't be reused.
        let slot = self.slots[..self.slot_count].get_mut(slot_idx);
        let Some(meta) = slot.and_then(|s| s.take_if(|m| m.head == elem.id)) else {
            return Err(self.ring_error());
        };
        self.head_to_slot[elem.id as usize] = NO_SLOT;
        if meta.kind != ReqKind::BackgroundRead {
            self.in_flight_slots -= 1;
        }

        let status_off = self.status_offset(slot_idx);
        let mut status = [VIRTIO_BLK_S_SENTINEL];
        let read_status_res = self.dma.read_bytes(status_off, &mut status);

        let expected_data_len = match meta.kind {
            ReqKind::Read | ReqKind::BackgroundRead => meta.data_len,
            ReqKind::Write | ReqKind::Flush => 0,
        };
        let mut result = match read_status_res {
            Ok(()) => map_blk_status(status[0], elem.len, expected_data_len),
            Err(_) => Err(BlockIoError::IoError),
        };
        match meta.kind {
            ReqKind::Read if result.is_ok() => {
                let range = meta.buf_off..meta.buf_off + meta.data_len;
                let dst = read_reqs
                    .and_then(|reqs| reqs.get_mut(meta.req_idx))
                    .and_then(|req| req.buf.get_mut(range));
                result = dst.ok_or(BlockIoError::IoError).and_then(|dst| {
                    let copied = self.dma.read_bytes(self.data_offset(slot_idx), dst);
                    copied.map_err(|_| BlockIoError::IoError)
                });
            }
            ReqKind::BackgroundRead => {
                // It keeps the slot, and nobody waits for it here.
                let result_of_read = Some(result);
                self.slots[slot_idx] = Some(SlotMeta {
                    result: result_of_read,
                    ..meta
                });
                result = Ok(());
            }
            ReqKind::Write => {
                self.write_error = self.write_error.or(result.err());
                result = Ok(());
            }
            ReqKind::Read | ReqKind::Flush => {}
        }

        let freed = self.ring.free_chain(elem.id);
        result.and(freed.map(|_| ()).map_err(|_| self.ring_error()))
    }

    /// Takes what the device has ended since the last look, without waiting.
    fn retire_ended_writes(&mut self) -> Result<(), BlockIoError> {
        while let Some(elem) = (self.ring.pop_used(&self.dma)).map_err(|_| self.ring_error())? {
            self.retire_used(elem, None)?;
        }
        Ok(())
    }

    /// Waits until the device has ended all requests that `picks` picks, and returns the first
    /// error.
    fn drain(
        &mut self,
        mut read_reqs: Option<&mut [ReadRequest<'_>]>,
        picks: impl Fn(&SlotMeta) -> bool,
    ) -> Result<(), BlockIoError> {
        let mut result = Ok(());
        while self.slots.iter().flatten().any(&picks) {
            match self.wait_pop_used() {
                Ok(elem) => result = result.and(self.retire_used(elem, read_reqs.as_deref_mut())),
                // There may never be another one.
                Err(err) => return result.and(Err(err)),
            }
        }
        result
    }

    /// Waits until there is a free slot, and no write in flight to one of the `len` bytes from
    /// `sector` on. The device may run requests in any order.
    fn wait_for_slot(
        &mut self,
        sector: u64,
        len: usize,
        mut read_reqs: Option<&mut [ReadRequest<'_>]>,
    ) -> Result<(), BlockIoError> {
        while self.alloc_slot().is_none()
            || self
                .slots
                .iter()
                .flatten()
                .any(|m| m.writes_to(sector, len))
        {
            self.publish_and_notify()?;
            let elem = self.wait_pop_used()?;
            self.retire_used(elem, read_reqs.as_deref_mut())?;
        }
        Ok(())
    }

    /// Splits the transfer of `len` bytes from block `start` on into requests of at most one slot,
    /// and calls `submit` with the sector, the offset and the length of each.
    fn for_each_chunk(
        &mut self,
        start: BlockId,
        len: usize,
        mut submit: impl FnMut(&mut Self, u64, usize, usize) -> Result<(), BlockIoError>,
    ) -> Result<(), BlockIoError> {
        let mut off = 0;
        while off < len {
            let chunk_len = (len - off).min(self.slot_data_len);
            submit(self, Self::block_to_sector(start, off)?, off, chunk_len)?;
            off += chunk_len;
        }
        Ok(())
    }

    fn block_to_sector(start: BlockId, byte_off: usize) -> Result<u64, BlockIoError> {
        let base_sector = start.to_sector_offset().ok_or(BlockIoError::OutOfBounds)?;
        let delta_sectors = (byte_off / VIRTIO_BLK_SECTOR_SIZE) as u64;
        base_sector
            .checked_add(delta_sectors)
            .ok_or(BlockIoError::OutOfBounds)
    }
}

impl<D: UntypedSliceOps, T: BlkTransport> BlockIo for VirtioBlk<D, T> {
    fn num_blocks(&self) -> u64 {
        self.num_blocks
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        let mut reqs = [ReadRequest { start, buf }];
        self.read_batch(&mut reqs)
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        let reqs = [WriteRequest { start, buf }];
        self.write_batch(&reqs)
    }

    /// Waits for all writes, and then asks the device to make them durable.
    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.check_ring()?;
        self.drain(None, |m| m.kind == ReqKind::Write)?;
        self.check_writes()?;
        self.submit_flush()?;
        self.publish_and_notify()?;
        self.drain(None, |m| m.kind == ReqKind::Flush)
    }

    fn read_batch(&mut self, reqs: &mut [ReadRequest<'_>]) -> Result<(), BlockIoError> {
        if reqs.is_empty() {
            return Ok(());
        }
        for req in reqs.iter() {
            validate_block_range(self.num_blocks, req.start, req.buf.len())?;
        }
        self.check_ring()?;
        let submitted = (0..reqs.len()).try_for_each(|req_idx| {
            let (start, len) = (reqs[req_idx].start, reqs[req_idx].buf.len());
            self.for_each_chunk(start, len, |blk, sector, off, len| {
                blk.wait_for_slot(sector, len, Some(&mut *reqs))?;
                blk.submit_rw(ReqKind::Read, sector, req_idx, off, len, None)
            })
        });
        // Also after an error, no request may be left that refers to `reqs`.
        let published = self.publish_and_notify();
        let drained = self.drain(Some(reqs), |m| m.kind == ReqKind::Read);
        submitted.and(published).and(drained)
    }

    /// Hands all writes to the device, but doesn't wait for them. So an error of the device comes
    /// with a later write or flush. Nothing is written once an error is known.
    fn write_batch(&mut self, reqs: &[WriteRequest<'_>]) -> Result<(), BlockIoError> {
        if reqs.is_empty() {
            return Ok(());
        }
        for req in reqs {
            validate_block_range(self.num_blocks, req.start, req.buf.len())?;
        }
        self.check_ring()?;
        self.retire_ended_writes()?;
        let submitted = reqs.iter().enumerate().try_for_each(|(req_idx, req)| {
            self.for_each_chunk(req.start, req.buf.len(), |blk, sector, off, len| {
                blk.wait_for_slot(sector, len, None)?;
                blk.check_writes()?;
                let data = Some(&req.buf[off..off + len]);
                blk.submit_rw(ReqKind::Write, sector, req_idx, off, len, data)
            })
        });
        submitted.and(self.publish_and_notify())
    }

    fn start_read(&mut self, start: BlockId, count: usize) -> usize {
        let count = count.min(self.slot_data_len / BLOCK_SIZE);
        let len = count * BLOCK_SIZE;
        let has_slot = self.background_slots < self.slot_count / BACKGROUND_SHARE;
        if !has_slot || validate_block_range(self.num_blocks, start, len).is_err() {
            return 0;
        }
        let submitted = Self::block_to_sector(start, 0).and_then(|sector| {
            let mut slots = self.slots.iter().flatten();
            if self.ring_failed || slots.any(|meta| meta.writes_to(sector, len)) {
                return Err(BlockIoError::IoError);
            }
            self.submit_rw(ReqKind::BackgroundRead, sector, 0, 0, len, None)
        });
        if submitted.is_err() {
            return 0;
        }
        // The device has it now. If it can't be told, the next call finds out why.
        let _ = self.publish_and_notify();
        count
    }

    fn finish_reads(&mut self, done: &mut ReadDone<'_>) {
        if self.background_slots == 0 {
            return;
        }
        let ring_result = loop {
            match self.ring.pop_used(&self.dma) {
                Ok(Some(elem)) => {
                    if let Err(err) = self.retire_used(elem, None) {
                        break Err(err);
                    }
                }
                Ok(None) => break self.check_ring(),
                Err(_) => break Err(self.ring_error()),
            }
        };
        if ring_result.is_ok() && !self.has_ended_read() {
            return;
        }
        let mut block = [0; BLOCK_SIZE];
        for slot_idx in 0..self.slot_count {
            let Some(meta) = self.slots[slot_idx] else {
                continue;
            };
            if meta.kind != ReqKind::BackgroundRead {
                continue;
            }
            let result = match (meta.result, ring_result) {
                (Some(result), _) => result,
                (None, Ok(())) => continue,
                // It never ends then.
                (None, Err(err)) => Err(err),
            };
            let first = meta.sector / VIRTIO_BLK_SECTORS_PER_BLOCK;
            for i in 0..meta.data_len / BLOCK_SIZE {
                let offset = self.data_offset(slot_idx) + i * BLOCK_SIZE;
                let result = result.and_then(|()| {
                    let read = self.dma.read_bytes(offset, &mut block);
                    read.map_err(|_| BlockIoError::IoError)
                });
                done(BlockId::new(first + i as u64), result.map(|()| &block));
            }
            self.background_slots -= 1;
            self.slots[slot_idx] = None;
            if meta.result.is_none() {
                // The device may still write to the slot, so that stays taken, and like after any
                // lost request, all later calls fail.
                let kind = ReqKind::Read;
                self.slots[slot_idx] = Some(SlotMeta { kind, ..meta });
                self.in_flight_slots += 1;
            }
        }
    }

    fn watch_reads(&mut self) -> bool {
        if self.background_slots == 0 {
            return false;
        }
        // A call that waited for something else may have noticed the end of a read too.
        if self.has_ended_read() {
            return true;
        }
        match self.recheck_used_event_before_halt() {
            Ok(HaltCheck::SafeToHalt) => false,
            Ok(HaltCheck::WorkPending { .. }) => true,
            Err(_) => {
                // No event would come. So the reads have to fail, which `finish_reads` does now.
                self.ring_failed = true;
                true
            }
        }
    }
}

const fn ranges_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    a_start < b_end && b_start < a_end
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::cell::{Cell, RefCell};
    use std::error::Error;
    use std::rc::Rc;
    use std::string::ToString;
    use std::vec;
    use std::vec::Vec;

    use frame_mock::MockDmaRegion;
    use hv_abi::{
        VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_RING_OFFSET, VRING_AVAIL_USED_EVENT_OFFSET,
        VRING_DESC_OFFSET, VRING_DESC_SIZE, VRING_USED_AVAIL_EVENT_OFFSET, VRING_USED_ELEM_SIZE,
        VRING_USED_IDX_OFFSET, VRING_USED_RING_OFFSET,
    };

    use super::*;
    use crate::split_ring::{RING_MASK, VIRTIO_F_VERSION_1, VIRTIO_RING_F_EVENT_IDX};

    #[derive(Clone, Copy, Debug)]
    enum FaultMode {
        None,
        /// Write `VIRTIO_BLK_S_IOERR` with only the 1-byte status length.
        IoErrStatusOnly,
        /// Write `VIRTIO_BLK_S_IOERR` with full writable length.
        IoErrFullLen,
        /// Write `VIRTIO_BLK_S_UNSUPP` with 1-byte status length.
        Unsupported,
        /// Write an unknown status byte (e.g. `0x42`).
        UnknownStatus(u8),
        /// Claim `VIRTIO_BLK_S_OK` but truncate `used.len` to 0.
        TruncatedZeroUsedLen,
        /// Claim `VIRTIO_BLK_S_OK` on a read but report short `used.len`.
        TruncatedReadUsedLen,
        /// Report `used.len` larger than total writable descriptor bytes.
        OversizedUsedLen,
        /// Report `used.len = expected` without touching the status byte.
        SkipStatusWrite,
        /// Inject a hostile `used.idx` jump past `num_in_flight`.
        HostileUsedIdxJump,
    }

    #[derive(Debug)]
    struct MockBlkDevice {
        dma: MockDmaRegion,
        ring_base: usize,
        disk: Vec<u8>,
        pending_disk: Vec<u8>,
        avail_idx: u16,
        used_idx: u16,
        notify_count: usize,
        wait_count: usize,
        /// A request has been completed since the last `BlkTransport::clear_event`.
        has_event: bool,
        last_notify_mask: u32,
        flushes: usize,
        processed_reads: usize,
        processed_writes: usize,
        max_batch_depth: usize,
        defer_until_wait: bool,
        reverse_completions: bool,
        next_fault: FaultMode,
        avail_event: u16,
        inject_complete_on_fence: bool,
        on_fence_done: bool,
    }

    impl MockBlkDevice {
        fn new(dma: MockDmaRegion, ring_base: usize, num_blocks: usize) -> Self {
            let bytes = num_blocks * BLOCK_SIZE;
            Self {
                dma,
                ring_base,
                disk: vec![0u8; bytes],
                pending_disk: vec![0u8; bytes],
                avail_idx: 0,
                used_idx: 0,
                notify_count: 0,
                wait_count: 0,
                has_event: false,
                last_notify_mask: 0,
                flushes: 0,
                processed_reads: 0,
                processed_writes: 0,
                max_batch_depth: 0,
                defer_until_wait: false,
                reverse_completions: false,
                next_fault: FaultMode::None,
                avail_event: 0,
                inject_complete_on_fence: false,
                on_fence_done: false,
            }
        }

        fn set_avail_event(&mut self, event: u16) {
            self.avail_event = event;
            self.dma
                .store_u16_release(self.ring_base + VRING_USED_AVAIL_EVENT_OFFSET, event)
                .unwrap();
        }

        fn read_desc(&self, idx: u16) -> Desc {
            let off = self.ring_base + VRING_DESC_OFFSET + usize::from(idx) * VRING_DESC_SIZE;
            let mut raw = [0u8; VRING_DESC_SIZE];
            self.dma.read_bytes(off, &mut raw).unwrap();
            Desc::from_le_bytes(raw)
        }

        fn push_used(&mut self, head: u16, len: u32) {
            let slot = usize::from(self.used_idx & RING_MASK);
            let elem_off = self.ring_base + VRING_USED_RING_OFFSET + slot * VRING_USED_ELEM_SIZE;
            self.dma
                .store_u32_release(elem_off, u32::from(head))
                .unwrap();
            self.dma.store_u32_release(elem_off + 4, len).unwrap();
            self.dma.fence_seq_cst();
            self.used_idx = self.used_idx.wrapping_add(1);
            self.dma
                .store_u16_release(self.ring_base + VRING_USED_IDX_OFFSET, self.used_idx)
                .unwrap();
            self.has_event = true;
        }

        fn process_available(&mut self) {
            let new_avail = self
                .dma
                .load_u16_acquire(self.ring_base + VRING_AVAIL_IDX_OFFSET)
                .unwrap();
            let count = usize::from(new_avail.wrapping_sub(self.avail_idx));
            if count == 0 {
                return;
            }
            if count > self.max_batch_depth {
                self.max_batch_depth = count;
            }

            let mut heads = Vec::with_capacity(count);
            while self.avail_idx != new_avail {
                let slot = usize::from(self.avail_idx & RING_MASK);
                let head = self
                    .dma
                    .load_u16_acquire(self.ring_base + VRING_AVAIL_RING_OFFSET + slot * 2)
                    .unwrap();
                heads.push(head);
                self.avail_idx = self.avail_idx.wrapping_add(1);
            }

            if self.reverse_completions {
                heads.reverse();
            }

            for head in heads {
                self.process_one(head);
            }
        }

        fn process_one(&mut self, head: u16) {
            let d0 = self.read_desc(head);
            assert_eq!(d0.len as usize, VIRTIO_BLK_REQ_HDR_SIZE);
            assert_ne!(d0.flags & VRING_DESC_F_NEXT, 0);
            assert_eq!(d0.flags & VRING_DESC_F_WRITE, 0);

            let mut hdr_raw = [0u8; VIRTIO_BLK_REQ_HDR_SIZE];
            self.dma.read_bytes(d0.addr as usize, &mut hdr_raw).unwrap();
            let hdr = VirtioBlkReqHdr::from_le_bytes(hdr_raw);
            assert_eq!(hdr.reserved, 0);

            let (data_desc, status_desc) = match hdr.req_type {
                VIRTIO_BLK_T_IN | VIRTIO_BLK_T_OUT => {
                    let d1 = self.read_desc(d0.next);
                    assert_ne!(d1.flags & VRING_DESC_F_NEXT, 0);
                    let d2 = self.read_desc(d1.next);
                    assert_eq!(d2.flags & VRING_DESC_F_NEXT, 0);
                    assert_ne!(d2.flags & VRING_DESC_F_WRITE, 0);
                    assert_eq!(d2.len as usize, VIRTIO_BLK_STATUS_SIZE);
                    (Some(d1), d2)
                }
                VIRTIO_BLK_T_FLUSH => {
                    assert_eq!(hdr.sector, 0);
                    let d1 = self.read_desc(d0.next);
                    assert_eq!(d1.flags & VRING_DESC_F_NEXT, 0);
                    assert_ne!(d1.flags & VRING_DESC_F_WRITE, 0);
                    assert_eq!(d1.len as usize, VIRTIO_BLK_STATUS_SIZE);
                    (None, d1)
                }
                other => panic!("unexpected virtio-blk req_type: {other}"),
            };

            let fault = self.next_fault;
            self.next_fault = FaultMode::None;

            let expected_writable = data_desc
                .filter(|d| (d.flags & VRING_DESC_F_WRITE) != 0)
                .map_or(1u32, |d| d.len + 1);

            match fault {
                FaultMode::None => {}
                FaultMode::IoErrStatusOnly => {
                    self.dma
                        .write_bytes(status_desc.addr as usize, &[VIRTIO_BLK_S_IOERR])
                        .unwrap();
                    self.push_used(head, 1);
                    return;
                }
                FaultMode::IoErrFullLen => {
                    self.dma
                        .write_bytes(status_desc.addr as usize, &[VIRTIO_BLK_S_IOERR])
                        .unwrap();
                    self.push_used(head, expected_writable);
                    return;
                }
                FaultMode::Unsupported => {
                    self.dma
                        .write_bytes(status_desc.addr as usize, &[VIRTIO_BLK_S_UNSUPP])
                        .unwrap();
                    self.push_used(head, 1);
                    return;
                }
                FaultMode::UnknownStatus(b) => {
                    self.dma
                        .write_bytes(status_desc.addr as usize, &[b])
                        .unwrap();
                    self.push_used(head, expected_writable);
                    return;
                }
                FaultMode::TruncatedZeroUsedLen => {
                    self.dma
                        .write_bytes(status_desc.addr as usize, &[VIRTIO_BLK_S_OK])
                        .unwrap();
                    self.push_used(head, 0);
                    return;
                }
                FaultMode::TruncatedReadUsedLen => {
                    self.dma
                        .write_bytes(status_desc.addr as usize, &[VIRTIO_BLK_S_OK])
                        .unwrap();
                    self.push_used(head, expected_writable.saturating_sub(1));
                    return;
                }
                FaultMode::OversizedUsedLen => {
                    self.dma
                        .write_bytes(status_desc.addr as usize, &[VIRTIO_BLK_S_OK])
                        .unwrap();
                    self.push_used(head, expected_writable + 1);
                    return;
                }
                FaultMode::SkipStatusWrite => {
                    // Leave guest's pre-poisoned sentinel untouched!
                    self.push_used(head, expected_writable);
                    return;
                }
                FaultMode::HostileUsedIdxJump => {
                    self.dma
                        .store_u16_release(
                            self.ring_base + VRING_USED_IDX_OFFSET,
                            self.used_idx.wrapping_add(10),
                        )
                        .unwrap();
                    return;
                }
            }

            let status = match hdr.req_type {
                VIRTIO_BLK_T_IN => {
                    let d1 = data_desc.unwrap();
                    assert_ne!(d1.flags & VRING_DESC_F_WRITE, 0);
                    let byte_off = (hdr.sector as usize) * VIRTIO_BLK_SECTOR_SIZE;
                    let len = d1.len as usize;
                    if byte_off + len > self.pending_disk.len() {
                        VIRTIO_BLK_S_IOERR
                    } else {
                        self.dma
                            .write_bytes(
                                d1.addr as usize,
                                &self.pending_disk[byte_off..byte_off + len],
                            )
                            .unwrap();
                        self.processed_reads += 1;
                        VIRTIO_BLK_S_OK
                    }
                }
                VIRTIO_BLK_T_OUT => {
                    let d1 = data_desc.unwrap();
                    assert_eq!(d1.flags & VRING_DESC_F_WRITE, 0);
                    let byte_off = (hdr.sector as usize) * VIRTIO_BLK_SECTOR_SIZE;
                    let len = d1.len as usize;
                    if byte_off + len > self.pending_disk.len() {
                        VIRTIO_BLK_S_IOERR
                    } else {
                        self.dma
                            .read_bytes(
                                d1.addr as usize,
                                &mut self.pending_disk[byte_off..byte_off + len],
                            )
                            .unwrap();
                        self.processed_writes += 1;
                        VIRTIO_BLK_S_OK
                    }
                }
                VIRTIO_BLK_T_FLUSH => {
                    self.disk.copy_from_slice(&self.pending_disk);
                    self.flushes += 1;
                    VIRTIO_BLK_S_OK
                }
                _ => unreachable!(),
            };

            self.dma
                .write_bytes(status_desc.addr as usize, &[status])
                .unwrap();
            let used_len = if status == VIRTIO_BLK_S_OK {
                expected_writable
            } else {
                1
            };
            self.push_used(head, used_len);
        }
    }

    #[derive(Debug)]
    struct MockTransport {
        dev: Rc<RefCell<MockBlkDevice>>,
    }

    impl BlkTransport for MockTransport {
        fn notify(&mut self, dev_queue_mask: u32) {
            let mut dev = self.dev.borrow_mut();
            dev.notify_count += 1;
            dev.last_notify_mask = dev_queue_mask;
            if !dev.defer_until_wait {
                dev.process_available();
            }
        }

        fn clear_event(&mut self) {
            self.dev.borrow_mut().has_event = false;
        }

        fn wait(&mut self) {
            let mut dev = self.dev.borrow_mut();
            assert!(!dev.has_event, "an old event ends the wait at once");
            dev.wait_count += 1;
            dev.process_available();
        }
    }

    /// DMA wrapper that can trigger device completion strictly inside the
    /// `fence_seq_cst` window of `recheck_used_event_before_halt`.
    struct RaceSpyDma {
        inner: MockDmaRegion,
        dev: Rc<RefCell<MockBlkDevice>>,
        arm_on_used_event_store: Cell<bool>,
        fire_on_next_fence: Cell<bool>,
        /// Stores of `used_event` fail.
        loses_used_event: Cell<bool>,
    }

    impl RaceSpyDma {
        fn new(inner: MockDmaRegion, dev: Rc<RefCell<MockBlkDevice>>) -> Self {
            Self {
                inner,
                dev,
                arm_on_used_event_store: Cell::new(false),
                fire_on_next_fence: Cell::new(false),
                loses_used_event: Cell::new(false),
            }
        }
    }

    impl UntypedSliceOps for RaceSpyDma {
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
            self.inner.load_u16_acquire(off)
        }

        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
            let is_used_event = off == VIRTIO_BLK_RING.offset + VRING_AVAIL_USED_EVENT_OFFSET;
            if is_used_event && self.loses_used_event.get() {
                return Err(FrameError::Fault);
            }
            let res = self.inner.store_u16_release(off, val);
            if self.arm_on_used_event_store.get() && is_used_event {
                self.fire_on_next_fence.set(true);
            }
            res
        }

        fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
            self.inner.load_u32_acquire(off)
        }

        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
            self.inner.store_u32_release(off, val)
        }

        fn fence_seq_cst(&self) {
            self.inner.fence_seq_cst();
            if self.fire_on_next_fence.replace(false) {
                let mut dev = self.dev.borrow_mut();
                if dev.inject_complete_on_fence && !dev.on_fence_done {
                    dev.on_fence_done = true;
                    dev.process_available();
                }
            }
        }
    }

    fn make_blk(
        num_blocks: usize,
    ) -> (
        VirtioBlk<MockDmaRegion, MockTransport>,
        Rc<RefCell<MockBlkDevice>>,
    ) {
        let dma = MockDmaRegion::default();
        let dev = Rc::new(RefCell::new(MockBlkDevice::new(
            dma.clone(),
            VIRTIO_BLK_RING.offset,
            num_blocks,
        )));
        let transport = MockTransport {
            dev: Rc::clone(&dev),
        };
        let blk = VirtioBlk::new(
            dma,
            transport,
            REQUIRED_BLK_FEATURES | (1 << 5), // Extra unrequested bit ignored.
            (num_blocks as u64) * VIRTIO_BLK_SECTORS_PER_BLOCK,
        )
        .unwrap();
        (blk, dev)
    }

    /// A device where each byte of a block is the last one of its number, and that works on requests only
    /// when it is told to, or when the driver waits.
    fn make_slow_blk(
        num_blocks: usize,
    ) -> (
        VirtioBlk<MockDmaRegion, MockTransport>,
        Rc<RefCell<MockBlkDevice>>,
    ) {
        let (blk, dev) = make_blk(num_blocks);
        {
            let mut dev = dev.borrow_mut();
            dev.defer_until_wait = true;
            dev.pending_disk = (0..num_blocks)
                .flat_map(|i| [i as u8; BLOCK_SIZE])
                .collect();
        }
        (blk, dev)
    }

    /// Returns the blocks of [`BlockIo::finish_reads`] in the order of their numbers, and checks
    /// what has been read.
    fn finished(blk: &mut impl BlockIo) -> Vec<(u64, Result<(), BlockIoError>)> {
        let mut finished = Vec::new();
        blk.finish_reads(&mut |block, stored| {
            let result = stored.map(|data| assert_eq!(data, &[block.get() as u8; BLOCK_SIZE]));
            finished.push((block.get(), result));
        });
        finished.sort_unstable_by_key(|&(block, _)| block);
        finished
    }

    fn ok(blocks: core::ops::Range<u64>) -> impl Iterator<Item = (u64, Result<(), BlockIoError>)> {
        blocks.map(|block| (block, Ok(())))
    }

    #[test]
    fn background_reads_end_on_their_own_and_in_any_order() {
        let (mut blk, dev) = make_slow_blk(64);
        assert_eq!(finished(&mut blk), []);
        assert!(!blk.watch_reads());

        // One request reads at most what a slot holds, and nothing behind the end of the disk.
        assert_eq!(blk.start_read(BlockId::new(3), 40), 16);
        assert_eq!(blk.start_read(BlockId::new(40), 2), 2);
        assert_eq!(blk.start_read(BlockId::new(63), 2), 0);
        assert_eq!(finished(&mut blk), []);
        assert!(!blk.watch_reads());

        dev.borrow_mut().reverse_completions = true;
        dev.borrow_mut().process_available();
        assert!(blk.watch_reads());
        assert!(finished(&mut blk)
            .into_iter()
            .eq(ok(3..19).chain(ok(40..42))));
        assert_eq!(finished(&mut blk), []);
        assert!(!blk.watch_reads());
        assert_eq!(dev.borrow().wait_count, 0);
        assert_eq!(blk.slots, [None; VIRTIO_BLK_MAX_SLOTS]);
    }

    #[test]
    fn other_requests_pass_background_reads() {
        let (mut blk, dev) = make_slow_blk(1024);
        let share = blk.slot_count / BACKGROUND_SHARE;
        let mut started = 0;
        while blk.start_read(BlockId::new(started), 1) == 1 {
            started += 1;
        }
        assert_eq!(started, share as u64);

        // These calls need more slots than there are, and take the ends of the others.
        let blocks = blk.slot_count * 16 + 1;
        let start = 30;
        let mut buf = vec![0; blocks * BLOCK_SIZE];
        blk.read_blocks(BlockId::new(start), &mut buf).unwrap();
        let want = (start..).flat_map(|i| [i as u8; BLOCK_SIZE]);
        let want = want.take(buf.len());
        assert!(buf.iter().copied().eq(want));
        blk.write_blocks(BlockId::new(start), &buf).unwrap();
        blk.flush().unwrap();

        // They have taken the events too.
        dev.borrow_mut().has_event = false;
        assert!(blk.watch_reads());
        assert!(finished(&mut blk).into_iter().eq(ok(0..started)));
        assert!(!blk.watch_reads());
        assert_eq!(blk.start_read(BlockId::new(0), 1), 1);
    }

    #[test]
    fn only_a_background_read_itself_notices_its_error() {
        let (mut blk, dev) = make_slow_blk(64);
        assert_eq!(blk.start_read(BlockId::new(8), 2), 2);
        dev.borrow_mut().next_fault = FaultMode::IoErrStatusOnly;
        dev.borrow_mut().process_available();
        assert_eq!(blk.start_read(BlockId::new(20), 1), 1);
        let mut buf = vec![0; BLOCK_SIZE];
        blk.read_blocks(BlockId::new(5), &mut buf).unwrap();
        assert_eq!(buf, [5; BLOCK_SIZE]);
        let failed = (8..10).map(|block| (block, Err(BlockIoError::IoError)));
        assert!(finished(&mut blk).into_iter().eq(failed.chain(ok(20..21))));
    }

    #[test]
    fn background_reads_end_when_the_ring_breaks() {
        let (mut blk, dev) = make_slow_blk(64);
        assert_eq!(blk.start_read(BlockId::new(8), 1), 1);
        dev.borrow_mut().process_available();
        assert_eq!(blk.start_read(BlockId::new(30), 1), 1);
        dev.borrow_mut().next_fault = FaultMode::HostileUsedIdxJump;
        dev.borrow_mut().process_available();
        // Nobody can wait for an event then.
        assert!(blk.watch_reads());
        let failed = [
            (8, Err(BlockIoError::IoError)),
            (30, Err(BlockIoError::IoError)),
        ];
        assert_eq!(finished(&mut blk), failed);
        assert!(!blk.watch_reads());
        // The device may still write to the slots.
        assert_eq!(blk.in_flight_slots, 2);
        let mut buf = vec![0; BLOCK_SIZE];
        assert!(blk.read_blocks(BlockId::new(5), &mut buf).is_err());
        assert_eq!(finished(&mut blk), []);
    }

    #[test]
    fn background_reads_end_when_the_driver_cannot_ask_for_an_event() {
        let (slow, dev) = make_slow_blk(64);
        let (dma, transport) = (slow.dma.clone(), slow.transport);
        let spy = RaceSpyDma::new(dma, Rc::clone(&dev));
        let mut blk = VirtioBlk::new(spy, transport, REQUIRED_BLK_FEATURES, 64 * 8).unwrap();
        assert_eq!(blk.start_read(BlockId::new(8), 1), 1);
        assert!(!blk.watch_reads());

        // The ring itself looks fine, and the device hasn't ended the read.
        blk.dma.loses_used_event.set(true);
        assert!(blk.watch_reads());
        assert_eq!(finished(&mut blk), [(8, Err(BlockIoError::IoError))]);
        assert!(!blk.watch_reads());
        assert_eq!(blk.in_flight_slots, 1);
        assert_eq!(blk.start_read(BlockId::new(9), 1), 0);
    }

    #[test]
    fn refuses_device_without_flush_or_required_features_and_validates_layout() {
        let dma = MockDmaRegion::default();
        let dev = Rc::new(RefCell::new(MockBlkDevice::new(
            dma.clone(),
            VIRTIO_BLK_RING.offset,
            16,
        )));

        // Missing VIRTIO_BLK_F_FLUSH must be rejected with MissingFeatures.
        let err = VirtioBlk::new(
            dma.clone(),
            MockTransport {
                dev: Rc::clone(&dev),
            },
            VIRTIO_F_VERSION_1 | VIRTIO_RING_F_EVENT_IDX,
            16 * 8,
        )
        .unwrap_err();
        assert_eq!(
            err,
            VirtioBlkError::Virtio(VirtioError::MissingFeatures {
                required: REQUIRED_BLK_FEATURES,
                missing: VIRTIO_BLK_F_FLUSH,
            })
        );
        assert!(err.to_string().contains("missing"));
        assert!(err.source().is_some());

        // Missing EVENT_IDX or VERSION_1 also refused.
        assert!(VirtioBlk::new(
            dma.clone(),
            MockTransport {
                dev: Rc::clone(&dev)
            },
            VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH,
            16 * 8,
        )
        .is_err());
        assert!(VirtioBlk::new(
            dma.clone(),
            MockTransport {
                dev: Rc::clone(&dev)
            },
            VIRTIO_RING_F_EVENT_IDX | VIRTIO_BLK_F_FLUSH,
            16 * 8,
        )
        .is_err());

        // Zero or non-4KiB-aligned capacity rejected.
        assert_eq!(
            VirtioBlk::new(
                dma.clone(),
                MockTransport {
                    dev: Rc::clone(&dev)
                },
                REQUIRED_BLK_FEATURES,
                0,
            )
            .unwrap_err(),
            VirtioBlkError::InvalidCapacity {
                capacity_sectors: 0
            }
        );
        assert_eq!(
            VirtioBlk::new(
                dma.clone(),
                MockTransport {
                    dev: Rc::clone(&dev)
                },
                REQUIRED_BLK_FEATURES,
                15,
            )
            .unwrap_err(),
            VirtioBlkError::InvalidCapacity {
                capacity_sectors: 15
            }
        );

        // Invalid slot_data_len (0 or unaligned).
        assert_eq!(
            VirtioBlk::with_regions(
                dma.clone(),
                MockTransport {
                    dev: Rc::clone(&dev)
                },
                VIRTIO_BLK_RING,
                VIRTIO_BLK_DATA,
                0,
                REQUIRED_BLK_FEATURES,
                16 * 8,
                VIRTIO_BLK_NOTIFY_MASK,
            )
            .unwrap_err(),
            VirtioBlkError::InvalidSlotDataLen(0)
        );
        assert_eq!(
            VirtioBlk::with_regions(
                dma.clone(),
                MockTransport {
                    dev: Rc::clone(&dev)
                },
                VIRTIO_BLK_RING,
                VIRTIO_BLK_DATA,
                512,
                REQUIRED_BLK_FEATURES,
                16 * 8,
                VIRTIO_BLK_NOTIFY_MASK,
            )
            .unwrap_err(),
            VirtioBlkError::InvalidSlotDataLen(512)
        );

        // Overlapping data and ring regions rejected.
        assert_eq!(
            VirtioBlk::with_regions(
                dma.clone(),
                MockTransport {
                    dev: Rc::clone(&dev)
                },
                VIRTIO_BLK_RING,
                ArenaRegion::new(VIRTIO_BLK_RING.offset, 0x1_0000),
                BLOCK_SIZE,
                REQUIRED_BLK_FEATURES,
                16 * 8,
                VIRTIO_BLK_NOTIFY_MASK,
            )
            .unwrap_err(),
            VirtioBlkError::InvalidDataRegion
        );

        // Too-small data region rejected.
        assert_eq!(
            VirtioBlk::with_regions(
                dma,
                MockTransport { dev },
                VIRTIO_BLK_RING,
                ArenaRegion::new(VIRTIO_BLK_DATA.offset, VIRTIO_BLK_META_AREA_SIZE),
                BLOCK_SIZE,
                REQUIRED_BLK_FEATURES,
                16 * 8,
                VIRTIO_BLK_NOTIFY_MASK,
            )
            .unwrap_err(),
            VirtioBlkError::InvalidDataRegion
        );
    }

    #[test]
    fn req_hdr_wire_roundtrip() {
        let hdr = VirtioBlkReqHdr::new(VIRTIO_BLK_T_OUT, 0x0123_4567_89AB_CDEF);
        let bytes = hdr.to_le_bytes();
        assert_eq!(&bytes[0..4], &VIRTIO_BLK_T_OUT.to_le_bytes());
        assert_eq!(&bytes[4..8], &0u32.to_le_bytes());
        assert_eq!(&bytes[8..16], &0x0123_4567_89AB_CDEFu64.to_le_bytes());
        assert_eq!(VirtioBlkReqHdr::from_le_bytes(bytes), hdr);

        let flush = VirtioBlkReqHdr::flush();
        assert_eq!(flush.req_type, VIRTIO_BLK_T_FLUSH);
        assert_eq!(flush.reserved, 0);
        assert_eq!(flush.sector, 0);
    }

    #[test]
    fn read_write_flush_roundtrip_and_object_safety() {
        let (mut blk, dev) = make_blk(32);
        assert_eq!(blk.negotiated_features(), REQUIRED_BLK_FEATURES);
        assert_eq!(blk.num_blocks(), 32);
        assert_eq!(blk.capacity_sectors(), 32 * 8);
        assert_eq!(blk.slot_count(), 61);
        assert_eq!(blk.slot_data_len(), DEFAULT_BLK_SLOT_DATA_LEN);
        assert_eq!(blk.in_flight_count(), 0);

        let mut wbuf = [0u8; BLOCK_SIZE * 3];
        for (i, b) in wbuf.iter_mut().enumerate() {
            *b = ((i * 37) ^ 0xA5) as u8;
        }

        let dyn_blk: &mut dyn BlockIo = &mut blk;
        dyn_blk.write_blocks(BlockId::new(4), &wbuf).unwrap();
        // Write reached pending_disk, not durable disk yet until flush!
        assert_eq!(dev.borrow().flushes, 0);
        assert_eq!(dev.borrow().disk[4 * BLOCK_SIZE], 0);
        assert_eq!(dev.borrow().pending_disk[4 * BLOCK_SIZE], wbuf[0]);

        dyn_blk.flush().unwrap();
        assert_eq!(dev.borrow().flushes, 1);
        assert_eq!(
            &dev.borrow().disk[4 * BLOCK_SIZE..7 * BLOCK_SIZE],
            &wbuf[..]
        );

        let mut rbuf = [0u8; BLOCK_SIZE * 3];
        dyn_blk.read_blocks(BlockId::new(4), &mut rbuf).unwrap();
        assert_eq!(rbuf, wbuf);
        assert_eq!(dev.borrow().last_notify_mask, VIRTIO_BLK_NOTIFY_MASK);
        assert_eq!(blk.in_flight_count(), 0);
        assert_eq!(blk.ring().free_count(), QUEUE_SIZE);
    }

    #[test]
    fn batched_multi_request_read_write_and_flush_with_out_of_order_completions() {
        let dma = MockDmaRegion::default();
        let dev = Rc::new(RefCell::new(MockBlkDevice::new(
            dma.clone(),
            VIRTIO_BLK_RING.offset,
            128,
        )));
        dev.borrow_mut().reverse_completions = true;

        // Small 4 KiB slots with a 16 KiB+4 KiB data area -> 4 concurrent slots
        // exercises slot throttling, batching, and out-of-order retirement!
        let mut blk = VirtioBlk::with_regions(
            dma,
            MockTransport {
                dev: Rc::clone(&dev),
            },
            VIRTIO_BLK_RING,
            ArenaRegion::new(
                VIRTIO_BLK_DATA.offset,
                VIRTIO_BLK_META_AREA_SIZE + 4 * BLOCK_SIZE,
            ),
            BLOCK_SIZE,
            REQUIRED_BLK_FEATURES,
            128 * 8,
            VIRTIO_BLK_NOTIFY_MASK,
        )
        .unwrap();
        assert_eq!(blk.slot_count(), 4);

        // Empty batches are no-ops.
        blk.read_batch(&mut []).unwrap();
        blk.write_batch(&[]).unwrap();
        assert_eq!(dev.borrow().notify_count, 0);

        // Write 6 distinct requests (exceeding the 4-slot pool).
        let bufs: Vec<Vec<u8>> = (0..6)
            .map(|i| vec![0x10u8 + i as u8; BLOCK_SIZE * if i == 2 { 2 } else { 1 }])
            .collect();
        let writes: Vec<WriteRequest<'_>> = vec![
            WriteRequest {
                start: BlockId::new(0),
                buf: &bufs[0],
            },
            WriteRequest {
                start: BlockId::new(5),
                buf: &bufs[1],
            },
            WriteRequest {
                start: BlockId::new(10),
                buf: &bufs[2],
            }, // 2 blocks -> 2 chunks
            WriteRequest {
                start: BlockId::new(20),
                buf: &bufs[3],
            },
            WriteRequest {
                start: BlockId::new(30),
                buf: &bufs[4],
            },
            WriteRequest {
                start: BlockId::new(40),
                buf: &bufs[5],
            },
        ];
        blk.write_batch(&writes).unwrap();
        assert!(dev.borrow().max_batch_depth >= 4);

        blk.flush().unwrap();
        assert_eq!(dev.borrow().processed_writes, 7);
        assert_eq!(dev.borrow().flushes, 1);
        assert_eq!(blk.in_flight_count(), 0);
        assert_eq!(blk.ring().free_count(), QUEUE_SIZE);

        // Read all 6 back in one batch with reversed completion order.
        let mut r0 = vec![0u8; bufs[0].len()];
        let mut r1 = vec![0u8; bufs[1].len()];
        let mut r2 = vec![0u8; bufs[2].len()];
        let mut r3 = vec![0u8; bufs[3].len()];
        let mut r4 = vec![0u8; bufs[4].len()];
        let mut r5 = vec![0u8; bufs[5].len()];
        {
            let mut reads = [
                ReadRequest {
                    start: BlockId::new(0),
                    buf: &mut r0,
                },
                ReadRequest {
                    start: BlockId::new(5),
                    buf: &mut r1,
                },
                ReadRequest {
                    start: BlockId::new(10),
                    buf: &mut r2,
                },
                ReadRequest {
                    start: BlockId::new(20),
                    buf: &mut r3,
                },
                ReadRequest {
                    start: BlockId::new(30),
                    buf: &mut r4,
                },
                ReadRequest {
                    start: BlockId::new(40),
                    buf: &mut r5,
                },
            ];
            blk.read_batch(&mut reads).unwrap();
        }
        assert_eq!(r0, bufs[0]);
        assert_eq!(r1, bufs[1]);
        assert_eq!(r2, bufs[2]);
        assert_eq!(r3, bufs[3]);
        assert_eq!(r4, bufs[4]);
        assert_eq!(r5, bufs[5]);
        assert_eq!(dev.borrow().processed_reads, 7);
        assert_eq!(blk.in_flight_count(), 0);
        assert_eq!(blk.ring().free_count(), QUEUE_SIZE);
    }

    #[test]
    fn large_single_transfer_spans_multiple_slots_with_one_notify_when_fits() {
        let (mut blk, dev) = make_blk(64);
        // 3 * 64 KiB = 192 KiB = 48 blocks -> 3 pipelined 64 KiB requests, 1 doorbell!
        let mut wbuf = vec![0u8; 3 * DEFAULT_BLK_SLOT_DATA_LEN];
        for (i, b) in wbuf.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        blk.write_blocks(BlockId::new(0), &wbuf).unwrap();
        assert_eq!(dev.borrow().notify_count, 1);
        assert_eq!(dev.borrow().max_batch_depth, 3);

        let mut rbuf = vec![0u8; 3 * DEFAULT_BLK_SLOT_DATA_LEN];
        // Stale avail_event = 0 suppresses doorbell for avail.idx 3 -> 6; wait() still drains it.
        blk.read_blocks(BlockId::new(0), &mut rbuf).unwrap();
        assert_eq!(dev.borrow().notify_count, 1);
        assert_eq!(dev.borrow().wait_count, 1);
        assert_eq!(rbuf, wbuf);

        // Once the device arms avail_event = 6, the next 3-chunk read rings exactly 1 doorbell.
        dev.borrow_mut().set_avail_event(6);
        rbuf.fill(0);
        blk.read_blocks(BlockId::new(0), &mut rbuf).unwrap();
        assert_eq!(dev.borrow().notify_count, 2);
        assert_eq!(rbuf, wbuf);
    }

    #[test]
    fn maps_ioerr_unsupp_unknown_status_truncated_and_oversized_used_len() {
        let (mut blk, dev) = make_blk(16);
        let wbuf = [0x77u8; BLOCK_SIZE];
        let mut rbuf = [0x33u8; BLOCK_SIZE];

        // Pure helper truth table.
        assert_eq!(map_blk_status(VIRTIO_BLK_S_OK, 1, 0), Ok(()));
        assert_eq!(map_blk_status(VIRTIO_BLK_S_OK, 4097, 4096), Ok(()));
        assert_eq!(
            map_blk_status(VIRTIO_BLK_S_IOERR, 1, 4096),
            Err(BlockIoError::IoError)
        );
        assert_eq!(
            map_blk_status(VIRTIO_BLK_S_IOERR, 4097, 4096),
            Err(BlockIoError::IoError)
        );
        assert_eq!(
            map_blk_status(VIRTIO_BLK_S_UNSUPP, 1, 0),
            Err(BlockIoError::NotSupported)
        );
        assert_eq!(map_blk_status(0x42, 1, 0), Err(BlockIoError::IoError));
        assert_eq!(
            map_blk_status(VIRTIO_BLK_S_OK, 0, 0),
            Err(BlockIoError::IoError)
        );
        assert_eq!(
            map_blk_status(VIRTIO_BLK_S_OK, 4096, 4096),
            Err(BlockIoError::IoError)
        );
        assert_eq!(
            map_blk_status(VIRTIO_BLK_S_OK, 4098, 4096),
            Err(BlockIoError::IoError)
        );
        assert_eq!(
            map_blk_status(VIRTIO_BLK_S_OK, 2, 0),
            Err(BlockIoError::IoError)
        );

        // 1. IOERR with 1-byte used.len on read leaves dst untouched & frees slot.
        dev.borrow_mut().next_fault = FaultMode::IoErrStatusOnly;
        assert_eq!(
            blk.read_blocks(BlockId::new(0), &mut rbuf),
            Err(BlockIoError::IoError)
        );
        assert_eq!(rbuf, [0x33u8; BLOCK_SIZE]);
        assert_eq!(blk.in_flight_count(), 0);
        assert_eq!(blk.ring().free_count(), QUEUE_SIZE);

        // 2. IOERR on flush, and with full used.len on read.
        dev.borrow_mut().next_fault = FaultMode::IoErrFullLen;
        assert_eq!(
            blk.read_blocks(BlockId::new(0), &mut rbuf),
            Err(BlockIoError::IoError)
        );
        dev.borrow_mut().next_fault = FaultMode::IoErrStatusOnly;
        assert_eq!(blk.flush(), Err(BlockIoError::IoError));

        // 3. UNSUPP -> NotSupported.
        dev.borrow_mut().next_fault = FaultMode::Unsupported;
        assert_eq!(blk.flush(), Err(BlockIoError::NotSupported));

        // 4. Unknown status byte -> IoError.
        dev.borrow_mut().next_fault = FaultMode::UnknownStatus(0x55);
        assert_eq!(blk.flush(), Err(BlockIoError::IoError));

        // 5. Truncated used.len == 0 -> IoError.
        dev.borrow_mut().next_fault = FaultMode::TruncatedZeroUsedLen;
        assert_eq!(blk.flush(), Err(BlockIoError::IoError));

        // 6. Truncated read used.len (missing 1 byte) -> IoError, dst untouched.
        dev.borrow_mut().next_fault = FaultMode::TruncatedReadUsedLen;
        assert_eq!(
            blk.read_blocks(BlockId::new(0), &mut rbuf),
            Err(BlockIoError::IoError)
        );
        assert_eq!(rbuf, [0x33u8; BLOCK_SIZE]);

        // 7. Oversized used.len -> IoError.
        dev.borrow_mut().next_fault = FaultMode::OversizedUsedLen;
        assert_eq!(blk.flush(), Err(BlockIoError::IoError));

        // 8. Device skips writing status byte -> pre-poisoned 0xFF sentinel catches it!
        // First do a clean write so slot 0's status byte previously held 0 (OK).
        blk.write_blocks(BlockId::new(0), &wbuf).unwrap();
        blk.flush().unwrap();
        dev.borrow_mut().next_fault = FaultMode::SkipStatusWrite;
        assert_eq!(
            blk.read_blocks(BlockId::new(0), &mut rbuf),
            Err(BlockIoError::IoError)
        );
        assert_eq!(rbuf, [0x33u8; BLOCK_SIZE]);

        // Ring stays healthy and zero descriptors leaked across all faults.
        assert_eq!(blk.in_flight_count(), 0);
        assert_eq!(blk.ring().free_count(), QUEUE_SIZE);
        blk.flush().unwrap();
    }

    #[test]
    fn batch_error_drains_all_in_flight_requests_without_leaking_slots() {
        let (mut blk, dev) = make_blk(16);
        let mut bufs = [[0xAA; BLOCK_SIZE], [0xBB; BLOCK_SIZE], [0xCC; BLOCK_SIZE]];

        // The first of three reads fails. The others must still end before the call returns.
        dev.borrow_mut().next_fault = FaultMode::IoErrStatusOnly;
        let mut reads = Vec::new();
        for (i, buf) in (0..).zip(&mut bufs) {
            let start = BlockId::new(i);
            reads.push(ReadRequest { start, buf });
        }
        assert_eq!(blk.read_batch(&mut reads), Err(BlockIoError::IoError));
        assert_eq!(dev.borrow().processed_reads, 2);
        assert_eq!(blk.in_flight_count(), 0);
        assert_eq!(blk.ring().free_count(), QUEUE_SIZE);
        assert_eq!(blk.ring().num_in_flight(), 0);
    }

    #[test]
    fn a_failed_write_fails_all_later_writes_and_flushes() {
        let faults = [
            (FaultMode::IoErrStatusOnly, BlockIoError::IoError),
            (FaultMode::IoErrFullLen, BlockIoError::IoError),
            (FaultMode::Unsupported, BlockIoError::NotSupported),
            (FaultMode::UnknownStatus(0x55), BlockIoError::IoError),
            (FaultMode::TruncatedZeroUsedLen, BlockIoError::IoError),
            (FaultMode::OversizedUsedLen, BlockIoError::IoError),
            (FaultMode::SkipStatusWrite, BlockIoError::IoError),
        ];
        for (fault, error) in faults {
            let (mut blk, dev) = make_blk(16);
            let data = [0xAA; BLOCK_SIZE];
            dev.borrow_mut().next_fault = fault;
            let writes = [0, 1, 2].map(|i| WriteRequest {
                start: BlockId::new(i),
                buf: &data,
            });
            // The device hasn't told the result yet.
            assert_eq!(blk.write_batch(&writes), Ok(()));

            for _ in 0..2 {
                assert_eq!(blk.flush(), Err(error), "{fault:?}");
                let again = blk.write_blocks(BlockId::new(0), &data);
                assert_eq!(again, Err(error), "{fault:?}");
            }
            assert_eq!(dev.borrow().flushes, 0);
            assert_eq!(dev.borrow().processed_writes, 2);
            assert_eq!(blk.in_flight_count(), 0);
            assert_eq!(blk.ring().free_count(), QUEUE_SIZE);

            // What did reach the device can still be read.
            let mut buf = [0; BLOCK_SIZE];
            assert_eq!(blk.read_blocks(BlockId::new(1), &mut buf), Ok(()));
            assert_eq!(buf, data);
        }
    }

    #[test]
    fn nothing_is_written_after_a_known_error() {
        // The device may have told the result before the next write, or only while that waits for
        // the blocks or for a slot.
        for (defers, next) in [(false, 0), (false, 63), (true, 0), (true, 63)] {
            let (mut blk, dev) = make_blk(64);
            let data = [0xAA; BLOCK_SIZE];
            dev.borrow_mut().defer_until_wait = defers;
            dev.borrow_mut().next_fault = FaultMode::IoErrStatusOnly;
            blk.write_blocks(BlockId::new(0), &data).unwrap();
            let mut writes = 0;
            if (defers, next) == (true, 63) {
                // These can't know it yet, and take all other slots.
                for i in 1..blk.slot_count() as u64 {
                    blk.write_blocks(BlockId::new(i), &data).unwrap();
                    writes += 1;
                }
            }
            for _ in 0..2 {
                let again = blk.write_blocks(BlockId::new(next), &data);
                assert_eq!(again, Err(BlockIoError::IoError), "{defers} {next}");
            }
            assert_eq!(blk.flush(), Err(BlockIoError::IoError));
            assert_eq!(dev.borrow().processed_writes, writes);
            assert_eq!(dev.borrow().flushes, 0);
            assert_eq!(blk.in_flight_count(), 0);
        }
    }

    #[test]
    fn writes_return_before_the_device_has_ended_them() {
        let (mut blk, dev) = make_blk(64);
        dev.borrow_mut().defer_until_wait = true;
        for i in 0..blk.slot_count() as u64 {
            let data = [i as u8; BLOCK_SIZE];
            blk.write_blocks(BlockId::new(i), &data).unwrap();
        }
        assert_eq!(blk.in_flight_count(), blk.slot_count());
        assert_eq!(dev.borrow().processed_writes, 0);
        assert_eq!(dev.borrow().wait_count, 0);

        // All slots are taken, so now it has to wait.
        blk.write_blocks(BlockId::new(63), &[63; BLOCK_SIZE])
            .unwrap();
        assert_eq!(dev.borrow().wait_count, 1);

        blk.flush().unwrap();
        assert_eq!(blk.in_flight_count(), 0);
        for i in 0..blk.slot_count() {
            assert_eq!(dev.borrow().disk[i * BLOCK_SIZE], i as u8);
        }
        assert_eq!(dev.borrow().disk[63 * BLOCK_SIZE], 63);
    }

    /// The device runs the requests that it finds together in reverse order.
    #[test]
    fn requests_wait_for_earlier_writes_of_the_same_blocks() {
        let (mut blk, dev) = make_blk(16);
        dev.borrow_mut().defer_until_wait = true;
        dev.borrow_mut().reverse_completions = true;
        let data = |value: u8, blocks: usize| vec![value; blocks * BLOCK_SIZE];

        blk.write_blocks(BlockId::new(2), &data(1, 3)).unwrap();
        blk.write_blocks(BlockId::new(5), &data(2, 1)).unwrap();
        // Neighbours don't wait for each other.
        assert_eq!(dev.borrow().wait_count, 0);

        // A later write of block 4 wins, also within one batch.
        let (third, fourth) = (data(3, 2), data(4, 1));
        let writes = [(4, &third), (4, &fourth)].map(|(start, buf)| WriteRequest {
            start: BlockId::new(start),
            buf,
        });
        blk.write_batch(&writes).unwrap();
        assert_eq!(dev.borrow().wait_count, 2);

        // A read finds the last write, which may not have ended yet.
        let mut buf = data(0, 4);
        blk.read_blocks(BlockId::new(2), &mut buf).unwrap();
        let expected = [data(1, 2), data(4, 1), data(3, 1)].concat();
        assert!(buf == expected);

        // A flush covers the writes before it.
        blk.write_blocks(BlockId::new(8), &data(5, 1)).unwrap();
        blk.flush().unwrap();
        assert!(dev.borrow().disk[2 * BLOCK_SIZE..6 * BLOCK_SIZE] == expected);
        assert!(dev.borrow().disk[8 * BLOCK_SIZE..9 * BLOCK_SIZE] == data(5, 1));
    }

    #[test]
    fn hostile_used_idx_jump_fails_and_preserves_in_flight_slot() {
        let (mut blk, dev) = make_blk(16);
        let wbuf = [0x99u8; BLOCK_SIZE];
        dev.borrow_mut().next_fault = FaultMode::HostileUsedIdxJump;
        blk.write_blocks(BlockId::new(0), &wbuf).unwrap();
        assert_eq!(blk.flush(), Err(BlockIoError::IoError));
        // The slot must NOT have been freed or made reusable while unretired!
        assert_eq!(blk.in_flight_count(), 1);
        assert_eq!(blk.ring().num_in_flight(), 1);
        // Subsequent I/O refuses to reuse or queue while prior slot is stuck.
        assert_eq!(
            blk.write_blocks(BlockId::new(1), &wbuf),
            Err(BlockIoError::IoError)
        );
        let mut rbuf = [0; BLOCK_SIZE];
        assert_eq!(
            blk.read_blocks(BlockId::new(1), &mut rbuf),
            Err(BlockIoError::IoError)
        );
        assert_eq!(blk.flush(), Err(BlockIoError::IoError));
        assert_eq!(blk.in_flight_count(), 1);
        assert_eq!(blk.read_batch(&mut []), Ok(()));
        assert_eq!(blk.write_batch(&[]), Ok(()));
    }

    #[test]
    fn empty_batches_do_nothing() {
        let (mut blk, _dev) = make_blk(8);
        // The device has done this write, but the driver hasn't looked at that yet.
        blk.write_blocks(BlockId::new(0), &[1; BLOCK_SIZE]).unwrap();
        assert_eq!(blk.in_flight_count(), 1);
        assert_eq!(blk.read_batch(&mut []), Ok(()));
        assert_eq!(blk.write_batch(&[]), Ok(()));
        assert_eq!(blk.in_flight_count(), 1);
    }

    #[test]
    fn rejects_zero_length_unaligned_and_out_of_range_requests_without_ring_traffic() {
        let (mut blk, dev) = make_blk(8);
        let mut empty = [];
        assert_eq!(
            blk.read_blocks(BlockId::new(0), &mut empty),
            Err(BlockIoError::InvalidBlockCount)
        );
        assert_eq!(
            blk.write_blocks(BlockId::new(0), &empty),
            Err(BlockIoError::InvalidBlockCount)
        );

        let mut unaligned = [0u8; BLOCK_SIZE + 512];
        assert_eq!(
            blk.read_blocks(BlockId::new(0), &mut unaligned),
            Err(BlockIoError::UnalignedLength)
        );
        assert_eq!(
            blk.write_blocks(BlockId::new(0), &unaligned),
            Err(BlockIoError::UnalignedLength)
        );

        let mut two_blocks = [0u8; BLOCK_SIZE * 2];
        assert_eq!(
            blk.read_blocks(BlockId::new(7), &mut two_blocks),
            Err(BlockIoError::OutOfBounds)
        );
        assert_eq!(
            blk.write_blocks(BlockId::new(8), &two_blocks),
            Err(BlockIoError::OutOfBounds)
        );

        // u64 overflow in BlockId + count.
        let mut one_block = [0u8; BLOCK_SIZE];
        assert_eq!(
            blk.read_blocks(BlockId::new(u64::MAX), &mut one_block),
            Err(BlockIoError::OutOfBounds)
        );

        // Invalid second request in a batch rejects the whole batch with zero DMA traffic.
        let writes = [
            WriteRequest {
                start: BlockId::new(0),
                buf: &one_block,
            },
            WriteRequest {
                start: BlockId::new(8),
                buf: &one_block,
            },
        ];
        assert_eq!(blk.write_batch(&writes), Err(BlockIoError::OutOfBounds));
        assert_eq!(dev.borrow().notify_count, 0);
        assert_eq!(blk.ring().avail_idx(), 0);
        assert_eq!(blk.in_flight_count(), 0);
    }

    #[test]
    fn event_idx_suppresses_notify_and_halt_recheck_catches_mid_barrier_completion() {
        let inner = MockDmaRegion::default();
        let dev = Rc::new(RefCell::new(MockBlkDevice::new(
            inner.clone(),
            VIRTIO_BLK_RING.offset,
            16,
        )));
        let spy = RaceSpyDma::new(inner, Rc::clone(&dev));
        let mut blk = VirtioBlk::new(
            spy,
            MockTransport {
                dev: Rc::clone(&dev),
            },
            REQUIRED_BLK_FEATURES,
            16 * 8,
        )
        .unwrap();

        // 1. Device is hot-polling (avail_event = 5) and completes strictly inside
        //    recheck_used_event_before_halt's SeqCst barrier: zero notify() and zero wait()!
        dev.borrow_mut().set_avail_event(5);
        dev.borrow_mut().inject_complete_on_fence = true;
        blk.dma().arm_on_used_event_store.set(true);

        let mut rbuf = [0x4Eu8; BLOCK_SIZE];
        blk.read_blocks(BlockId::new(0), &mut rbuf).unwrap();
        assert_eq!(dev.borrow().notify_count, 0);
        assert_eq!(dev.borrow().wait_count, 0);
        assert_eq!(dev.borrow().processed_reads, 1);

        // 2. When device defers completion until wait(), guest calls notify() once and wait() once.
        blk.dma().arm_on_used_event_store.set(false);
        dev.borrow_mut().inject_complete_on_fence = false;
        dev.borrow_mut().set_avail_event(1); // Matches avail.idx = 1 -> notify fires!
        dev.borrow_mut().defer_until_wait = true;

        blk.flush().unwrap();
        assert_eq!(dev.borrow().notify_count, 1);
        assert_eq!(dev.borrow().wait_count, 1);
        assert_eq!(dev.borrow().flushes, 1);
    }
}
