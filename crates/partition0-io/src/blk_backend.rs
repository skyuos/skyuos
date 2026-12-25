//! Device-side `virtio-blk` backend over [`DeviceSplitRing`] with static
//! per-agent volume extents and deferred upstream completion.
//!
//! Implements the Virtio 1.2 §5.2 block-device contract pinned by
//! `docs/skyuos-design.md` §7.1 (amended by `IO04`):
//! - Reuses standard Virtio 1.2 §5.2 constants aligned with
//!   `crates/virtio-guest/src/blk.rs` (`VIRTIO_BLK_T_{IN,OUT,FLUSH}`,
//!   `VIRTIO_BLK_S_{OK,IOERR,UNSUPP}`, `VIRTIO_BLK_F_FLUSH`,
//!   `VIRTIO_BLK_HDR_LEN = 16`, `VIRTIO_BLK_SECTOR_SIZE = 512`,
//!   `VIRTIO_BLK_SECTORS_PER_BLOCK = 8`).
//! - Static per-agent [`VolumeExtent`] placement validated by [`VolumeTable`]
//!   for non-zero 4 KiB / 8-sector alignment, overflow-free sector bounds,
//!   pairwise disjointness per `device_id`, and checked guest-to-upstream
//!   sector translation.
//! - Copy-then-validate parsing of 3-descriptor R/W chains
//!   (`[16B hdr (R), payload (R for OUT / W for IN), 1B status (W)]`) and
//!   2-descriptor `FLUSH` chains (`[16B hdr (R), 1B status (W)]`) with strict
//!   direction flags, exact header/status lengths, alignment, and extent bounds.
//! - Unsupported request types complete with [`VIRTIO_BLK_S_UNSUPP`] without
//!   issuing upstream I/O; malformed, out-of-extent, or failed upstream requests
//!   complete with [`VIRTIO_BLK_S_IOERR`] without leaking in-flight ring slots.
//! - Asynchronous [`UpstreamBlkTarget`] seam: guest writes, reads, and flushes
//!   complete on the guest `used` ring **strictly after**
//!   [`BlkBackend::on_upstream_complete`] (or
//!   [`BlkBackend::on_upstream_complete_with_data`]) fires, notifying the guest
//!   via `DeviceSplitRing` `EVENT_IDX` when due.

use alloc::vec::Vec;
use core::fmt;

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::VRING_QUEUE_SIZE;

use crate::device_ring::{
    ChainError, DescriptorChain, DeviceRingError, DeviceSplitRing, EventInjector, ValidatedDesc,
};
use crate::runtime::copy_then_validate;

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

/// Virtio 1.2 §5.2.3: cache flush command supported (`VIRTIO_BLK_F_FLUSH`, bit 9).
pub const VIRTIO_BLK_F_FLUSH: u64 = 1u64 << 9;

/// Size in bytes of the little-endian Virtio 1.2 §5.2.6 request header (`16`).
pub const VIRTIO_BLK_HDR_LEN: usize = 16;

/// Size in bytes of the device-written request status byte (`1`).
pub const VIRTIO_BLK_STATUS_LEN: usize = 1;

/// Virtio 1.2 §5.2.4: sector size in bytes (`512`).
pub const VIRTIO_BLK_SECTOR_SIZE: usize = 512;

/// Number of 512-byte sectors per 4 KiB logical block (`8`).
pub const VIRTIO_BLK_SECTORS_PER_BLOCK: u64 = 8;

/// Logical block size in bytes (`4096`).
pub const VIRTIO_BLK_BLOCK_SIZE: usize = 4096;

const _: () = {
    assert!(
        VIRTIO_BLK_BLOCK_SIZE == VIRTIO_BLK_SECTOR_SIZE * VIRTIO_BLK_SECTORS_PER_BLOCK as usize
    );
    assert!(VIRTIO_BLK_HDR_LEN == 16);
    assert!(VIRTIO_BLK_STATUS_LEN == 1);
};

/// 16-byte little-endian Virtio 1.2 §5.2.6 block request header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioBlkReqHdr {
    /// Request type ([`VIRTIO_BLK_T_IN`], [`VIRTIO_BLK_T_OUT`], or [`VIRTIO_BLK_T_FLUSH`]).
    pub req_type: u32,
    /// Reserved field; must be `0`.
    pub reserved: u32,
    /// Starting 512-byte guest-relative sector offset (must be `0` for `FLUSH`).
    pub sector: u64,
}

impl VirtioBlkReqHdr {
    /// Decodes a 16-byte little-endian wire header from a private snapshot.
    #[inline]
    pub const fn decode(raw: &[u8; VIRTIO_BLK_HDR_LEN]) -> Self {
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

    /// Encodes this header into its 16-byte little-endian wire representation.
    #[inline]
    pub const fn encode(self) -> [u8; VIRTIO_BLK_HDR_LEN] {
        let t = self.req_type.to_le_bytes();
        let r = self.reserved.to_le_bytes();
        let s = self.sector.to_le_bytes();
        [
            t[0], t[1], t[2], t[3], r[0], r[1], r[2], r[3], s[0], s[1], s[2], s[3], s[4], s[5],
            s[6], s[7],
        ]
    }
}

/// Translated upstream backing-device address for a validated guest sector range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UpstreamLocation {
    /// Static upstream backing device identifier.
    pub device_id: u16,
    /// Starting 512-byte sector on `device_id`.
    pub sector: u64,
}

/// Static per-agent volume extent on an upstream backing device (design §7.1).
///
/// `start_sector` must be a multiple of [`VIRTIO_BLK_SECTORS_PER_BLOCK`]
/// (8 sectors = 4 KiB), `num_sectors` must be a nonzero multiple of
/// [`VIRTIO_BLK_SECTORS_PER_BLOCK`], and `start_sector + num_sectors` must not
/// overflow `u64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VolumeExtent {
    /// Static upstream backing device identifier.
    pub device_id: u16,
    /// Starting 512-byte sector on `device_id` (8-sector / 4 KiB aligned).
    pub start_sector: u64,
    /// Total length in 512-byte sectors (nonzero, 8-sector / 4 KiB aligned).
    pub num_sectors: u64,
}

impl VolumeExtent {
    /// Constructs and validates a new [`VolumeExtent`].
    pub const fn new(
        device_id: u16,
        start_sector: u64,
        num_sectors: u64,
    ) -> Result<Self, VolumeError> {
        let extent = Self {
            device_id,
            start_sector,
            num_sectors,
        };
        match extent.validate() {
            Ok(()) => Ok(extent),
            Err(err) => Err(err),
        }
    }

    /// Validates non-zero length, 8-sector (4 KiB) alignment, and overflow-free bounds.
    pub const fn validate(&self) -> Result<(), VolumeError> {
        if self.num_sectors == 0 {
            return Err(VolumeError::EmptyExtent);
        }
        if !self
            .start_sector
            .is_multiple_of(VIRTIO_BLK_SECTORS_PER_BLOCK)
            || !self
                .num_sectors
                .is_multiple_of(VIRTIO_BLK_SECTORS_PER_BLOCK)
        {
            return Err(VolumeError::UnalignedExtent);
        }
        if self.start_sector.checked_add(self.num_sectors).is_none() {
            return Err(VolumeError::SectorOverflow);
        }
        Ok(())
    }

    /// Returns the exclusive ending 512-byte sector (`start_sector + num_sectors`).
    pub const fn end_sector(&self) -> Result<u64, VolumeError> {
        match self.start_sector.checked_add(self.num_sectors) {
            Some(end) => Ok(end),
            None => Err(VolumeError::SectorOverflow),
        }
    }

    /// Returns `true` if `self` and `other` share `device_id` and cover any common sector.
    pub const fn overlaps(&self, other: &Self) -> Result<bool, VolumeError> {
        if self.device_id != other.device_id {
            return Ok(false);
        }
        let self_end = match self.end_sector() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let other_end = match other.end_sector() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        Ok(self.start_sector < other_end && other.start_sector < self_end)
    }

    /// Translates a guest-relative `(guest_sector, num_sectors)` range into an
    /// upstream [`UpstreamLocation`] with checked arithmetic and extent bounds.
    pub const fn translate(
        &self,
        guest_sector: u64,
        num_sectors: u64,
    ) -> Result<UpstreamLocation, VolumeError> {
        if num_sectors == 0 {
            return Err(VolumeError::EmptyRange);
        }
        let guest_end = match guest_sector.checked_add(num_sectors) {
            Some(v) => v,
            None => return Err(VolumeError::SectorOverflow),
        };
        if guest_end > self.num_sectors {
            return Err(VolumeError::OutOfExtent);
        }
        let upstream_sector = match self.start_sector.checked_add(guest_sector) {
            Some(v) => v,
            None => return Err(VolumeError::SectorOverflow),
        };
        if upstream_sector.checked_add(num_sectors).is_none() {
            return Err(VolumeError::SectorOverflow);
        }
        Ok(UpstreamLocation {
            device_id: self.device_id,
            sector: upstream_sector,
        })
    }
}

/// Errors returned by [`VolumeExtent`] and [`VolumeTable`] validation or translation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VolumeError {
    /// Partition ID `0` belongs to Partition 0 itself and cannot own an agent volume.
    InvalidPartitionId(u16),
    /// The same agent partition ID appeared more than once in a [`VolumeTable`].
    DuplicatePartitionId(u16),
    /// No volume extent is registered for the requested agent partition ID.
    UnknownPartition(u16),
    /// Volume extent has zero sectors.
    EmptyExtent,
    /// Extent `start_sector` or `num_sectors` is not a multiple of
    /// [`VIRTIO_BLK_SECTORS_PER_BLOCK`] (8 sectors = 4 KiB).
    UnalignedExtent,
    /// Sector range has zero sectors.
    EmptyRange,
    /// Sector offset plus length overflowed `u64`.
    SectorOverflow,
    /// Guest sector range lies outside the agent's configured [`VolumeExtent`].
    OutOfExtent,
    /// Two agent volume extents overlap on the same upstream `device_id`.
    OverlappingExtents {
        /// Upstream backing device identifier carrying the conflict.
        device_id: u16,
        /// Lower-start (or earlier) conflicting partition ID.
        first_partition: u16,
        /// Conflicting second partition ID.
        second_partition: u16,
    },
}

impl fmt::Display for VolumeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPartitionId(id) => write!(f, "invalid agent partition id: {id}"),
            Self::DuplicatePartitionId(id) => write!(f, "duplicate agent partition id: {id}"),
            Self::UnknownPartition(id) => write!(f, "unknown agent partition id: {id}"),
            Self::EmptyExtent => f.write_str("volume extent must have nonzero sectors"),
            Self::UnalignedExtent => {
                f.write_str("volume extent start and length must be 8-sector (4 KiB) aligned")
            }
            Self::EmptyRange => f.write_str("sector range must have nonzero sectors"),
            Self::SectorOverflow => f.write_str("sector offset + length overflowed u64"),
            Self::OutOfExtent => f.write_str("guest sector range exceeds assigned volume extent"),
            Self::OverlappingExtents {
                device_id,
                first_partition,
                second_partition,
            } => write!(
                f,
                "overlapping volume extents on device {device_id} between partitions {first_partition} and {second_partition}"
            ),
        }
    }
}

impl core::error::Error for VolumeError {}

/// Validated static table mapping agent partition IDs to pairwise-disjoint
/// [`VolumeExtent`]s across upstream backing devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeTable {
    /// Sorted by `partition_id` for `O(log n)` lookups.
    entries: Vec<(u16, VolumeExtent)>,
}

impl VolumeTable {
    /// Validates and builds a [`VolumeTable`].
    ///
    /// Rejects `partition_id == 0`, duplicate partition IDs, empty / unaligned /
    /// overflowing extents, and any pair of extents that overlap on the same
    /// `device_id`.
    pub fn new(mut entries: Vec<(u16, VolumeExtent)>) -> Result<Self, VolumeError> {
        for &(partition_id, ref extent) in &entries {
            if partition_id == 0 {
                return Err(VolumeError::InvalidPartitionId(partition_id));
            }
            extent.validate()?;
        }

        entries.sort_unstable_by_key(|&(partition_id, _)| partition_id);
        for pair in entries.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(VolumeError::DuplicatePartitionId(pair[0].0));
            }
        }

        // Check pairwise disjointness per device_id in O(n log n).
        let mut by_device: Vec<(u16, u64, u64, u16)> = Vec::with_capacity(entries.len());
        for &(partition_id, extent) in &entries {
            let end = extent.end_sector()?;
            by_device.push((extent.device_id, extent.start_sector, end, partition_id));
        }
        by_device.sort_unstable_by_key(|&(dev, start, end, pid)| (dev, start, end, pid));
        for pair in by_device.windows(2) {
            let (dev_a, _start_a, end_a, pid_a) = pair[0];
            let (dev_b, start_b, _end_b, pid_b) = pair[1];
            if dev_a == dev_b && end_a > start_b {
                return Err(VolumeError::OverlappingExtents {
                    device_id: dev_a,
                    first_partition: pid_a,
                    second_partition: pid_b,
                });
            }
        }

        Ok(Self { entries })
    }

    /// Returns the number of configured agent volume extents.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the table contains no volume extents.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the sorted `(partition_id, VolumeExtent)` slice.
    pub fn entries(&self) -> &[(u16, VolumeExtent)] {
        &self.entries
    }

    /// Looks up the [`VolumeExtent`] assigned to `partition_id`.
    pub fn extent(&self, partition_id: u16) -> Option<VolumeExtent> {
        let idx = self
            .entries
            .binary_search_by_key(&partition_id, |&(pid, _)| pid)
            .ok()?;
        Some(self.entries[idx].1)
    }

    /// Returns the upstream `device_id` assigned to `partition_id`.
    pub fn device_for(&self, partition_id: u16) -> Result<u16, VolumeError> {
        let extent = self
            .extent(partition_id)
            .ok_or(VolumeError::UnknownPartition(partition_id))?;
        Ok(extent.device_id)
    }

    /// Translates a guest-relative sector range for `partition_id` to an upstream
    /// [`UpstreamLocation`].
    pub fn translate(
        &self,
        partition_id: u16,
        guest_sector: u64,
        num_sectors: u64,
    ) -> Result<UpstreamLocation, VolumeError> {
        let extent = self
            .extent(partition_id)
            .ok_or(VolumeError::UnknownPartition(partition_id))?;
        extent.translate(guest_sector, num_sectors)
    }
}

/// Logical request kind tracked while a guest request awaits upstream completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlkReqKind {
    /// `VIRTIO_BLK_T_IN` (device reads upstream into guest buffer).
    Read,
    /// `VIRTIO_BLK_T_OUT` (guest writes buffer to upstream).
    Write,
    /// `VIRTIO_BLK_T_FLUSH` (flush volatile write cache on backing device).
    Flush,
}

/// Opaque handle identifying an in-flight upstream block operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UpstreamHandle(pub u64);

/// Validated upstream block operation submitted by [`BlkBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkUpstreamOp {
    /// Read `data_len` bytes starting at `location.sector` on `location.device_id`
    /// for guest buffer at `arena[data_offset..data_offset + data_len]`.
    Read {
        /// Originating agent partition ID.
        partition_id: u16,
        /// Checked upstream device and sector location.
        location: UpstreamLocation,
        /// Validated writable guest arena byte offset.
        data_offset: usize,
        /// Byte length (nonzero multiple of [`VIRTIO_BLK_BLOCK_SIZE`]).
        data_len: u32,
    },
    /// Write `data_len` bytes from guest buffer at
    /// `arena[data_offset..data_offset + data_len]` to `location`.
    Write {
        /// Originating agent partition ID.
        partition_id: u16,
        /// Checked upstream device and sector location.
        location: UpstreamLocation,
        /// Validated readable guest arena byte offset.
        data_offset: usize,
        /// Byte length (nonzero multiple of [`VIRTIO_BLK_BLOCK_SIZE`]).
        data_len: u32,
    },
    /// Flush volatile write cache on `device_id`.
    Flush {
        /// Originating agent partition ID.
        partition_id: u16,
        /// Upstream backing device identifier.
        device_id: u16,
    },
}

/// Completion status returned by an upstream block target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UpstreamResult {
    /// Operation completed successfully.
    Ok,
    /// Upstream device failed; maps to [`VIRTIO_BLK_S_IOERR`].
    IoError,
    /// Request unsupported upstream; maps to [`VIRTIO_BLK_S_UNSUPP`].
    Unsupported,
}

impl UpstreamResult {
    const fn to_virtio_status(self) -> u8 {
        match self {
            Self::Ok => VIRTIO_BLK_S_OK,
            Self::IoError => VIRTIO_BLK_S_IOERR,
            Self::Unsupported => VIRTIO_BLK_S_UNSUPP,
        }
    }
}

/// Asynchronous upstream block-device seam driven by [`BlkBackend`].
///
/// Implementations enqueue validated reads, writes, and flushes and later
/// notify [`BlkBackend::on_upstream_complete`] (or
/// [`BlkBackend::on_upstream_complete_with_data`]). Guest writes and flushes
/// complete on the guest `used` ring **strictly after** that callback runs (or
/// immediately with `VIRTIO_BLK_S_IOERR`/`_UNSUPP` if `submit` returns `Err`).
pub trait UpstreamBlkTarget {
    /// Submits a validated upstream operation tagged with the unique monotonic
    /// `handle` allocated by [`BlkBackend`].
    ///
    /// For [`BlkUpstreamOp::Write`], implementations should read (and if
    /// encrypting, copy/encrypt) the payload from `arena[data_offset..data_offset + data_len]`
    /// once during submission to uphold the §3.2 no-double-fetch invariant.
    ///
    /// Returns `Ok(())` when the operation is accepted asynchronously (and will
    /// later be completed with the same `handle`), or `Err(result)` on
    /// immediate failure.
    fn submit(
        &mut self,
        arena: &dyn UntypedSliceOps,
        handle: UpstreamHandle,
        op: BlkUpstreamOp,
    ) -> Result<(), UpstreamResult>;
}

/// Reason a descriptor chain was rejected synchronously before upstream I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SyncRejectReason {
    /// Chain length was neither 2 (`FLUSH`) nor 3 (`IN`/`OUT`), or did not match
    /// the request type.
    InvalidChainLength(usize),
    /// Header descriptor was writable or did not have length [`VIRTIO_BLK_HDR_LEN`].
    InvalidHeaderDescriptor,
    /// Reading the 16-byte header from the guest arena failed.
    HeaderReadFailed,
    /// Request header had nonzero `reserved` field or nonzero `sector` on `FLUSH`.
    InvalidHeaderFields,
    /// Request type is not supported (`IN`, `OUT`, `FLUSH`).
    UnsupportedRequestType(u32),
    /// Payload descriptor had the wrong `VRING_DESC_F_WRITE` direction flag.
    InvalidDataDirection,
    /// Payload offset or length failed 512 B / 4 KiB alignment checks or overflowed.
    InvalidAlignmentOrLength,
    /// Status descriptor was read-only or did not have length [`VIRTIO_BLK_STATUS_LEN`].
    InvalidStatusDescriptor,
    /// Guest sector range failed [`VolumeExtent::translate`].
    Volume(VolumeError),
    /// Upstream target rejected submission synchronously.
    UpstreamSubmitRejected(UpstreamResult),
}

/// Outcome of polling one entry from the guest `avail` ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollOutcome {
    /// No available descriptor chain was present.
    Empty,
    /// A validated request was submitted upstream and awaits completion.
    Submitted {
        /// Guest descriptor chain head index.
        head: u16,
        /// Upstream handle expected on [`BlkBackend::on_upstream_complete`].
        handle: UpstreamHandle,
        /// Request kind (`Read`, `Write`, or `Flush`).
        kind: BlkReqKind,
    },
    /// A request was rejected or failed synchronously and completed on `used`.
    CompletedSync {
        /// Guest descriptor chain head index.
        head: u16,
        /// Virtio status byte written (or `VIRTIO_BLK_S_IOERR` with `used_len = 0`
        /// if no valid writable status descriptor existed).
        status: u8,
        /// Whether `EVENT_IDX` determined a guest event injection was due.
        notified: bool,
        /// Exact rejection reason.
        reason: SyncRejectReason,
    },
    /// A malformed descriptor chain was dropped by [`DeviceSplitRing`].
    DroppedMalformedChain {
        /// Poisoned `avail.ring` head index.
        head: u16,
        /// Validation failure from [`DeviceSplitRing`].
        error: ChainError,
    },
}

/// Outcome of completing one in-flight request from an upstream callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletionOutcome {
    /// Guest descriptor chain head index retired onto `used.ring`.
    pub head: u16,
    /// Virtio status byte written (if `used_len > 0`).
    pub status: u8,
    /// Total bytes reported in `used.len`.
    pub used_len: u32,
    /// Whether `EVENT_IDX` determined a guest event injection was due.
    pub notified: bool,
}

/// Errors returned by [`BlkBackend`] construction, polling, or completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkBackendError {
    /// Volume extent validation or lookup failed.
    Volume(VolumeError),
    /// Underlying [`DeviceSplitRing`] operation failed.
    Ring(DeviceRingError),
    /// Underlying guest arena read/write failed.
    Arena(FrameError),
    /// [`BlkBackend::on_upstream_complete`] received an unknown [`UpstreamHandle`].
    UnknownHandle(UpstreamHandle),
}

impl From<VolumeError> for BlkBackendError {
    fn from(err: VolumeError) -> Self {
        Self::Volume(err)
    }
}

impl From<DeviceRingError> for BlkBackendError {
    fn from(err: DeviceRingError) -> Self {
        Self::Ring(err)
    }
}

impl From<FrameError> for BlkBackendError {
    fn from(err: FrameError) -> Self {
        Self::Arena(err)
    }
}

impl fmt::Display for BlkBackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Volume(err) => write!(f, "volume error: {err}"),
            Self::Ring(err) => write!(f, "device ring error: {err}"),
            Self::Arena(err) => write!(f, "arena access error: {err}"),
            Self::UnknownHandle(handle) => {
                write!(f, "unknown upstream completion handle: {}", handle.0)
            }
        }
    }
}

impl core::error::Error for BlkBackendError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Volume(err) => Some(err),
            Self::Ring(err) => Some(err),
            Self::Arena(err) => Some(err),
            Self::UnknownHandle(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InFlightReq {
    handle: UpstreamHandle,
    head: u16,
    status_offset: usize,
    data_offset: usize,
    data_len: u32,
    kind: BlkReqKind,
}

/// Partition 0 `virtio-blk` device backend driving one agent's [`DeviceSplitRing`]
/// against a static [`VolumeExtent`] and an asynchronous [`UpstreamBlkTarget`].
///
/// Intentionally not `Clone` so ring cursors and in-flight handle tracking
/// cannot alias.
#[derive(Debug)]
pub struct BlkBackend {
    ring: DeviceSplitRing,
    extent: VolumeExtent,
    chain: DescriptorChain,
    in_flight: [Option<InFlightReq>; VRING_QUEUE_SIZE],
    in_flight_count: usize,
    next_handle: u64,
}

impl BlkBackend {
    /// Creates a new [`BlkBackend`] bound to `ring` and its validated `extent`.
    pub fn new(ring: DeviceSplitRing, extent: VolumeExtent) -> Result<Self, BlkBackendError> {
        extent.validate()?;
        Ok(Self {
            ring,
            extent,
            chain: DescriptorChain::new(),
            in_flight: [None; VRING_QUEUE_SIZE],
            in_flight_count: 0,
            next_handle: 1,
        })
    }

    /// Creates a new [`BlkBackend`] looking up `ring.partition_id()` in `table`.
    pub fn from_volume_table(
        ring: DeviceSplitRing,
        table: &VolumeTable,
    ) -> Result<Self, BlkBackendError> {
        let extent = table
            .extent(ring.partition_id())
            .ok_or(VolumeError::UnknownPartition(ring.partition_id()))?;
        Self::new(ring, extent)
    }

    /// Resets device ring cursors and clears all in-flight request slots for a
    /// quiesced queue.
    ///
    /// Preserves the monotonic upstream handle counter so stale handles from
    /// before the reset can never alias subsequent submissions.
    pub fn reset(&mut self) {
        self.ring.reset();
        self.chain.clear();
        self.in_flight.fill(None);
        self.in_flight_count = 0;
    }

    /// Returns the agent partition ID owning this backend's ring.
    pub const fn partition_id(&self) -> u16 {
        self.ring.partition_id()
    }

    /// Returns the static upstream [`VolumeExtent`] backing this agent volume.
    pub const fn extent(&self) -> VolumeExtent {
        self.extent
    }

    /// Borrows the underlying [`DeviceSplitRing`] (read-only to preserve the
    /// in-flight tracking invariant).
    pub const fn ring(&self) -> &DeviceSplitRing {
        &self.ring
    }

    /// Returns the number of requests currently awaiting upstream completion.
    pub const fn in_flight_count(&self) -> usize {
        self.in_flight_count
    }

    /// Returns `true` if `avail.idx` has advanced past the consumed cursor.
    pub fn has_pending_avail(&self, arena: &impl UntypedSliceOps) -> Result<bool, FrameError> {
        self.ring.has_pending_avail(arena)
    }

    /// Arms `used.avail_event` to `last_avail_idx` for poll-to-sleep safety.
    pub fn arm_avail_event(&self, arena: &impl UntypedSliceOps) -> Result<(), FrameError> {
        self.ring.arm_avail_event(arena)
    }

    /// Retries pending `EVENT_IDX` guest notifications after a transient
    /// [`DeviceRingError::EventInject`] or `used_event` read failure.
    pub fn flush_notifications(
        &mut self,
        arena: &impl UntypedSliceOps,
        injector: &mut impl EventInjector,
    ) -> Result<bool, BlkBackendError> {
        Ok(self.ring.flush_used_notifications(arena, injector)?)
    }

    /// Polls at most one descriptor chain from `avail.ring`, validates it via
    /// copy-then-validate, and either submits it upstream or completes it
    /// synchronously with `VIRTIO_BLK_S_IOERR` / `VIRTIO_BLK_S_UNSUPP`.
    pub fn poll_one(
        &mut self,
        arena: &impl UntypedSliceOps,
        target: &mut impl UpstreamBlkTarget,
        injector: &mut impl EventInjector,
    ) -> Result<PollOutcome, BlkBackendError> {
        let popped = match self.ring.pop_avail_into(arena, &mut self.chain) {
            Ok(flag) => flag,
            Err(DeviceRingError::MalformedChain { head, error }) => {
                return Ok(PollOutcome::DroppedMalformedChain { head, error });
            }
            Err(err) => return Err(BlkBackendError::Ring(err)),
        };
        if !popped {
            return Ok(PollOutcome::Empty);
        }

        let head = self.chain.head();
        let parsed = self.parse_current_chain(arena);
        self.chain.clear();

        let req = match parsed {
            Ok(req) => req,
            Err((status_off, status, reason)) => {
                return self
                    .complete_sync_reject(arena, injector, head, status_off, status, reason);
            }
        };

        let op = match req.kind {
            BlkReqKind::Read => BlkUpstreamOp::Read {
                partition_id: self.partition_id(),
                location: req.location,
                data_offset: req.data_offset,
                data_len: req.data_len,
            },
            BlkReqKind::Write => BlkUpstreamOp::Write {
                partition_id: self.partition_id(),
                location: req.location,
                data_offset: req.data_offset,
                data_len: req.data_len,
            },
            BlkReqKind::Flush => BlkUpstreamOp::Flush {
                partition_id: self.partition_id(),
                device_id: self.extent.device_id,
            },
        };

        let handle = self.alloc_handle();
        if let Err(err_res) = target.submit(arena, handle, op) {
            let status = match err_res {
                UpstreamResult::Unsupported => VIRTIO_BLK_S_UNSUPP,
                UpstreamResult::IoError | UpstreamResult::Ok => VIRTIO_BLK_S_IOERR,
            };
            return self.complete_sync_reject(
                arena,
                injector,
                head,
                Some(req.status_offset),
                status,
                SyncRejectReason::UpstreamSubmitRejected(err_res),
            );
        }

        self.in_flight[usize::from(head)] = Some(InFlightReq {
            handle,
            head,
            status_offset: req.status_offset,
            data_offset: req.data_offset,
            data_len: req.data_len,
            kind: req.kind,
        });
        self.in_flight_count += 1;

        Ok(PollOutcome::Submitted {
            head,
            handle,
            kind: req.kind,
        })
    }

    /// Allocates the next monotonic non-zero [`UpstreamHandle`] not currently in flight.
    fn alloc_handle(&mut self) -> UpstreamHandle {
        loop {
            let raw = self.next_handle;
            self.next_handle = self.next_handle.wrapping_add(1);
            if self.next_handle == 0 {
                self.next_handle = 1;
            }
            let handle = UpstreamHandle(raw);
            if !self.in_flight.iter().flatten().any(|e| e.handle == handle) {
                return handle;
            }
        }
    }

    /// Polls up to `max_requests` available descriptor chains, stopping early
    /// when the ring is empty, and returns the number of entries processed.
    pub fn poll_batch(
        &mut self,
        arena: &impl UntypedSliceOps,
        target: &mut impl UpstreamBlkTarget,
        injector: &mut impl EventInjector,
        max_requests: usize,
    ) -> Result<usize, BlkBackendError> {
        let mut processed = 0usize;
        while processed < max_requests {
            match self.poll_one(arena, target, injector)? {
                PollOutcome::Empty => break,
                PollOutcome::Submitted { .. }
                | PollOutcome::CompletedSync { .. }
                | PollOutcome::DroppedMalformedChain { .. } => {
                    processed += 1;
                }
            }
        }
        Ok(processed)
    }

    /// Completes an in-flight guest request strictly after its upstream
    /// operation completes, assuming any read payload has already been written
    /// into `arena[data_offset..data_offset + data_len]`.
    pub fn on_upstream_complete(
        &mut self,
        arena: &impl UntypedSliceOps,
        injector: &mut impl EventInjector,
        handle: UpstreamHandle,
        result: UpstreamResult,
    ) -> Result<CompletionOutcome, BlkBackendError> {
        self.on_upstream_complete_with_data(arena, injector, handle, result, None)
    }

    /// Completes an in-flight guest request strictly after its upstream
    /// operation completes, optionally copying `read_data` into the guest's
    /// writable data descriptor before writing the status byte and advancing
    /// `used.idx`.
    ///
    /// For [`BlkReqKind::Read`] with [`UpstreamResult::Ok`], if `read_data` is
    /// `Some(bytes)`, `bytes.len()` must exactly equal the requested `data_len`
    /// or the request fails with [`VIRTIO_BLK_S_IOERR`]. `read_data` is ignored
    /// for writes, flushes, and error completions.
    pub fn on_upstream_complete_with_data(
        &mut self,
        arena: &impl UntypedSliceOps,
        injector: &mut impl EventInjector,
        handle: UpstreamHandle,
        result: UpstreamResult,
        read_data: Option<&[u8]>,
    ) -> Result<CompletionOutcome, BlkBackendError> {
        let slot_idx = self
            .in_flight
            .iter()
            .position(|entry| entry.is_some_and(|e| e.handle == handle))
            .ok_or(BlkBackendError::UnknownHandle(handle))?;

        let req = self.in_flight[slot_idx]
            .take()
            .ok_or(BlkBackendError::UnknownHandle(handle))?;
        self.in_flight_count -= 1;

        let (mut status, mut used_len) = match result {
            UpstreamResult::Ok => match req.kind {
                BlkReqKind::Read => {
                    if let Some(bytes) = read_data {
                        if bytes.len() != req.data_len as usize
                            || arena.write_bytes(req.data_offset, bytes).is_err()
                        {
                            (VIRTIO_BLK_S_IOERR, VIRTIO_BLK_STATUS_LEN as u32)
                        } else {
                            match req.data_len.checked_add(VIRTIO_BLK_STATUS_LEN as u32) {
                                Some(total) => (VIRTIO_BLK_S_OK, total),
                                None => (VIRTIO_BLK_S_IOERR, VIRTIO_BLK_STATUS_LEN as u32),
                            }
                        }
                    } else {
                        match req.data_len.checked_add(VIRTIO_BLK_STATUS_LEN as u32) {
                            Some(total) => (VIRTIO_BLK_S_OK, total),
                            None => (VIRTIO_BLK_S_IOERR, VIRTIO_BLK_STATUS_LEN as u32),
                        }
                    }
                }
                BlkReqKind::Write | BlkReqKind::Flush => {
                    (VIRTIO_BLK_S_OK, VIRTIO_BLK_STATUS_LEN as u32)
                }
            },
            err => (err.to_virtio_status(), VIRTIO_BLK_STATUS_LEN as u32),
        };

        let status_write = arena.write_bytes(req.status_offset, &[status]);
        if status_write.is_err() {
            status = VIRTIO_BLK_S_IOERR;
            used_len = 0;
        }

        let notified = self
            .ring
            .complete_used_and_notify(arena, req.head, used_len, injector)?;
        if let Err(err) = status_write {
            return Err(BlkBackendError::Arena(err));
        }

        Ok(CompletionOutcome {
            head: req.head,
            status,
            used_len,
            notified,
        })
    }

    fn parse_current_chain(
        &self,
        arena: &impl UntypedSliceOps,
    ) -> Result<ParsedBlkReq, (Option<usize>, u8, SyncRejectReason)> {
        let descs = self.chain.as_slice();
        let fallback_status_off = find_valid_status_desc(descs).map(|d| d.offset);

        if descs.len() != 2 && descs.len() != 3 {
            return Err((
                fallback_status_off,
                VIRTIO_BLK_S_IOERR,
                SyncRejectReason::InvalidChainLength(descs.len()),
            ));
        }

        let hdr_desc = descs[0];
        if hdr_desc.is_writable() || hdr_desc.len != VIRTIO_BLK_HDR_LEN as u32 {
            return Err((
                fallback_status_off,
                VIRTIO_BLK_S_IOERR,
                SyncRejectReason::InvalidHeaderDescriptor,
            ));
        }

        // Copy the 16-byte header once into private stack memory (no double fetch).
        let hdr = copy_then_validate::<VIRTIO_BLK_HDR_LEN, _, ()>(arena, hdr_desc.offset, |raw| {
            Ok(VirtioBlkReqHdr::decode(raw))
        })
        .map_err(|_| {
            (
                fallback_status_off,
                VIRTIO_BLK_S_IOERR,
                SyncRejectReason::HeaderReadFailed,
            )
        })?;

        if hdr.reserved != 0 {
            return Err((
                fallback_status_off,
                VIRTIO_BLK_S_IOERR,
                SyncRejectReason::InvalidHeaderFields,
            ));
        }

        match hdr.req_type {
            VIRTIO_BLK_T_FLUSH => {
                if descs.len() != 2 {
                    return Err((
                        fallback_status_off,
                        VIRTIO_BLK_S_IOERR,
                        SyncRejectReason::InvalidChainLength(descs.len()),
                    ));
                }
                let status_desc = descs[1];
                if !is_valid_status_desc(status_desc) {
                    return Err((
                        None,
                        VIRTIO_BLK_S_IOERR,
                        SyncRejectReason::InvalidStatusDescriptor,
                    ));
                }
                if hdr.sector != 0 {
                    return Err((
                        Some(status_desc.offset),
                        VIRTIO_BLK_S_IOERR,
                        SyncRejectReason::InvalidHeaderFields,
                    ));
                }
                Ok(ParsedBlkReq {
                    kind: BlkReqKind::Flush,
                    location: UpstreamLocation {
                        device_id: self.extent.device_id,
                        sector: 0,
                    },
                    data_offset: 0,
                    data_len: 0,
                    status_offset: status_desc.offset,
                })
            }
            VIRTIO_BLK_T_IN | VIRTIO_BLK_T_OUT => {
                if descs.len() != 3 {
                    return Err((
                        fallback_status_off,
                        VIRTIO_BLK_S_IOERR,
                        SyncRejectReason::InvalidChainLength(descs.len()),
                    ));
                }
                let data_desc = descs[1];
                let status_desc = descs[2];
                if !is_valid_status_desc(status_desc) {
                    return Err((
                        None,
                        VIRTIO_BLK_S_IOERR,
                        SyncRejectReason::InvalidStatusDescriptor,
                    ));
                }
                let status_off = Some(status_desc.offset);

                let (kind, expect_writable) = if hdr.req_type == VIRTIO_BLK_T_IN {
                    (BlkReqKind::Read, true)
                } else {
                    (BlkReqKind::Write, false)
                };
                if data_desc.is_writable() != expect_writable {
                    return Err((
                        status_off,
                        VIRTIO_BLK_S_IOERR,
                        SyncRejectReason::InvalidDataDirection,
                    ));
                }

                let data_len = data_desc.len;
                let data_len_usize = data_len as usize;
                // Require 512 B offset alignment, 4 KiB (8-sector) length and
                // sector alignment, and overflow-free `data_len + 1`.
                if data_len == 0
                    || !data_desc.offset.is_multiple_of(VIRTIO_BLK_SECTOR_SIZE)
                    || !data_len_usize.is_multiple_of(VIRTIO_BLK_BLOCK_SIZE)
                    || !hdr.sector.is_multiple_of(VIRTIO_BLK_SECTORS_PER_BLOCK)
                    || data_len.checked_add(VIRTIO_BLK_STATUS_LEN as u32).is_none()
                {
                    return Err((
                        status_off,
                        VIRTIO_BLK_S_IOERR,
                        SyncRejectReason::InvalidAlignmentOrLength,
                    ));
                }

                let num_sectors = (data_len_usize / VIRTIO_BLK_SECTOR_SIZE) as u64;
                let location = self
                    .extent
                    .translate(hdr.sector, num_sectors)
                    .map_err(|e| (status_off, VIRTIO_BLK_S_IOERR, SyncRejectReason::Volume(e)))?;

                Ok(ParsedBlkReq {
                    kind,
                    location,
                    data_offset: data_desc.offset,
                    data_len,
                    status_offset: status_desc.offset,
                })
            }
            other => {
                let status_desc = fallback_status_off.ok_or((
                    None,
                    VIRTIO_BLK_S_IOERR,
                    SyncRejectReason::InvalidStatusDescriptor,
                ))?;
                Err((
                    Some(status_desc),
                    VIRTIO_BLK_S_UNSUPP,
                    SyncRejectReason::UnsupportedRequestType(other),
                ))
            }
        }
    }

    fn complete_sync_reject(
        &mut self,
        arena: &impl UntypedSliceOps,
        injector: &mut impl EventInjector,
        head: u16,
        status_off: Option<usize>,
        status: u8,
        reason: SyncRejectReason,
    ) -> Result<PollOutcome, BlkBackendError> {
        let mut status_write_err = None;
        let used_len = match status_off {
            Some(off) => match arena.write_bytes(off, &[status]) {
                Ok(()) => VIRTIO_BLK_STATUS_LEN as u32,
                Err(err) => {
                    status_write_err = Some(err);
                    0
                }
            },
            None => 0,
        };

        let notified = self
            .ring
            .complete_used_and_notify(arena, head, used_len, injector)?;
        if let Some(err) = status_write_err {
            return Err(BlkBackendError::Arena(err));
        }

        Ok(PollOutcome::CompletedSync {
            head,
            status,
            notified,
            reason,
        })
    }
}

struct ParsedBlkReq {
    kind: BlkReqKind,
    location: UpstreamLocation,
    data_offset: usize,
    data_len: u32,
    status_offset: usize,
}

const fn is_valid_status_desc(desc: ValidatedDesc) -> bool {
    desc.is_writable() && desc.len == VIRTIO_BLK_STATUS_LEN as u32
}

fn find_valid_status_desc(descs: &[ValidatedDesc]) -> Option<ValidatedDesc> {
    let last = *descs.last()?;
    is_valid_status_desc(last).then_some(last)
}

#[cfg(test)]
mod tests {
    use alloc::collections::VecDeque;
    use alloc::vec;
    use alloc::vec::Vec;

    use frame_api::P0Frame;
    use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
    use hv_abi::{
        EV_VIRTIO_BLK, VIRTIO_BLK_DATA, VIRTIO_BLK_RING, VRING_AVAIL_IDX_OFFSET,
        VRING_AVAIL_RING_OFFSET, VRING_AVAIL_USED_EVENT_OFFSET, VRING_DESC_OFFSET, VRING_DESC_SIZE,
        VRING_RING_MASK, VRING_USED_ELEM_SIZE, VRING_USED_IDX_OFFSET, VRING_USED_RING_OFFSET,
    };

    use super::*;
    use crate::device_ring::{P0FrameEventInjector, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};

    const HDR_OFF: usize = VIRTIO_BLK_DATA.offset;
    const STATUS_OFF: usize = VIRTIO_BLK_DATA.offset + 16;
    const DATA_OFF: usize = VIRTIO_BLK_DATA.offset + 4096;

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

    struct MockGuest {
        base: usize,
        avail_idx: u16,
        last_used_idx: u16,
    }

    impl MockGuest {
        fn new() -> Self {
            Self {
                base: VIRTIO_BLK_RING.offset,
                avail_idx: 0,
                last_used_idx: 0,
            }
        }

        fn write_desc(&self, arena: &MockArenaView, idx: u16, raw: [u8; VRING_DESC_SIZE]) {
            let off = self.base + VRING_DESC_OFFSET + usize::from(idx) * VRING_DESC_SIZE;
            arena.write_bytes(off, &raw).unwrap();
        }

        fn push_avail(&mut self, arena: &MockArenaView, head: u16) {
            let slot = usize::from(self.avail_idx & VRING_RING_MASK);
            arena
                .store_u16_release(self.base + VRING_AVAIL_RING_OFFSET + slot * 2, head)
                .unwrap();
            arena.fence_seq_cst();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            arena
                .store_u16_release(self.base + VRING_AVAIL_IDX_OFFSET, self.avail_idx)
                .unwrap();
        }

        fn used_idx(&self, arena: &MockArenaView) -> u16 {
            arena
                .load_u16_acquire(self.base + VRING_USED_IDX_OFFSET)
                .unwrap()
        }

        fn set_used_event(&self, arena: &MockArenaView, ev: u16) {
            arena
                .store_u16_release(self.base + VRING_AVAIL_USED_EVENT_OFFSET, ev)
                .unwrap();
        }

        fn pop_used(&mut self, arena: &MockArenaView) -> Option<(u16, u32)> {
            if self.used_idx(arena) == self.last_used_idx {
                return None;
            }
            let slot = usize::from(self.last_used_idx & VRING_RING_MASK);
            let off = self.base + VRING_USED_RING_OFFSET + slot * VRING_USED_ELEM_SIZE;
            let id = arena.load_u32_acquire(off).unwrap() as u16;
            let len = arena.load_u32_acquire(off + 4).unwrap();
            self.last_used_idx = self.last_used_idx.wrapping_add(1);
            Some((id, len))
        }

        #[allow(clippy::too_many_arguments)]
        fn submit_rw(
            &mut self,
            arena: &MockArenaView,
            head: u16,
            req_type: u32,
            sector: u64,
            data_off: usize,
            data_len: u32,
            data_flags: u16,
            status_flags: u16,
            hdr_flags: u16,
        ) {
            let slot_off = usize::from(head) * 64;
            let hdr_off = HDR_OFF + slot_off;
            let status_off = STATUS_OFF + slot_off;
            let hdr = VirtioBlkReqHdr {
                req_type,
                reserved: 0,
                sector,
            };
            arena.write_bytes(hdr_off, &hdr.encode()).unwrap();
            arena.write_bytes(status_off, &[0xFF]).unwrap();
            self.write_desc(
                arena,
                head,
                encode_desc(
                    hdr_off as u64,
                    VIRTIO_BLK_HDR_LEN as u32,
                    hdr_flags,
                    head + 1,
                ),
            );
            self.write_desc(
                arena,
                head + 1,
                encode_desc(data_off as u64, data_len, data_flags, head + 2),
            );
            self.write_desc(
                arena,
                head + 2,
                encode_desc(
                    status_off as u64,
                    VIRTIO_BLK_STATUS_LEN as u32,
                    status_flags,
                    0,
                ),
            );
            self.push_avail(arena, head);
        }

        fn submit_flush(&mut self, arena: &MockArenaView, head: u16, sector: u64) {
            let slot_off = usize::from(head) * 64;
            let hdr_off = HDR_OFF + slot_off;
            let status_off = STATUS_OFF + slot_off;
            let hdr = VirtioBlkReqHdr {
                req_type: VIRTIO_BLK_T_FLUSH,
                reserved: 0,
                sector,
            };
            arena.write_bytes(hdr_off, &hdr.encode()).unwrap();
            arena.write_bytes(status_off, &[0xFF]).unwrap();
            self.write_desc(
                arena,
                head,
                encode_desc(
                    hdr_off as u64,
                    VIRTIO_BLK_HDR_LEN as u32,
                    VRING_DESC_F_NEXT,
                    head + 1,
                ),
            );
            self.write_desc(
                arena,
                head + 1,
                encode_desc(
                    status_off as u64,
                    VIRTIO_BLK_STATUS_LEN as u32,
                    VRING_DESC_F_WRITE,
                    0,
                ),
            );
            self.push_avail(arena, head);
        }

        fn read_status(&self, arena: &MockArenaView, head: u16) -> u8 {
            let mut b = [0u8; 1];
            arena
                .read_bytes(STATUS_OFF + usize::from(head) * 64, &mut b)
                .unwrap();
            b[0]
        }
    }

    #[derive(Debug)]
    struct RecordedOp {
        handle: UpstreamHandle,
        op: BlkUpstreamOp,
        captured_write: Option<Vec<u8>>,
    }

    struct MockUpstream {
        submitted: VecDeque<RecordedOp>,
        fail_submit: Option<UpstreamResult>,
    }

    impl MockUpstream {
        fn new() -> Self {
            Self {
                submitted: VecDeque::new(),
                fail_submit: None,
            }
        }
    }

    impl UpstreamBlkTarget for MockUpstream {
        fn submit(
            &mut self,
            arena: &dyn UntypedSliceOps,
            handle: UpstreamHandle,
            op: BlkUpstreamOp,
        ) -> Result<(), UpstreamResult> {
            if let Some(err) = self.fail_submit {
                return Err(err);
            }
            let captured_write = match op {
                BlkUpstreamOp::Write {
                    data_offset,
                    data_len,
                    ..
                } => {
                    let mut buf = vec![0u8; data_len as usize];
                    arena.read_bytes(data_offset, &mut buf).unwrap();
                    Some(buf)
                }
                BlkUpstreamOp::Read { .. } | BlkUpstreamOp::Flush { .. } => None,
            };
            self.submitted.push_back(RecordedOp {
                handle,
                op,
                captured_write,
            });
            Ok(())
        }
    }

    fn setup_backend(
        partition_id: u16,
        extent: VolumeExtent,
    ) -> (MockP0Frame, MockArenaView, MockGuest, BlkBackend) {
        let frame = MockP0Frame::with_arena_size(0, 2, VIRTIO_BLK_DATA.offset + 0x10000).unwrap();
        let arena = frame.agent_arena(partition_id).unwrap().clone();
        let ring = DeviceSplitRing::from_regions(
            partition_id,
            EV_VIRTIO_BLK,
            VIRTIO_BLK_RING,
            VIRTIO_BLK_DATA,
        )
        .unwrap();
        let backend = BlkBackend::new(ring, extent).unwrap();
        (frame, arena, MockGuest::new(), backend)
    }

    #[test]
    fn volume_table_validates_disjointness_alignment_overflow_and_translation() {
        // Alignment & empty & overflow checks on VolumeExtent.
        assert_eq!(VolumeExtent::new(0, 0, 0), Err(VolumeError::EmptyExtent));
        assert_eq!(
            VolumeExtent::new(0, 1, 8),
            Err(VolumeError::UnalignedExtent)
        );
        assert_eq!(
            VolumeExtent::new(0, 8, 12),
            Err(VolumeError::UnalignedExtent)
        );
        assert_eq!(
            VolumeExtent::new(0, u64::MAX - 7, 16),
            Err(VolumeError::SectorOverflow)
        );

        let e1 = VolumeExtent::new(0, 8, 64).unwrap();
        let e2 = VolumeExtent::new(0, 72, 64).unwrap(); // adjacent, non-overlapping
        let e_overlap = VolumeExtent::new(0, 64, 16).unwrap();
        let e_other_dev = VolumeExtent::new(1, 8, 64).unwrap();

        assert!(!e1.overlaps(&e2).unwrap());
        assert!(e1.overlaps(&e_overlap).unwrap());
        assert!(!e1.overlaps(&e_other_dev).unwrap());

        // Partition ID 0 and duplicates rejected.
        assert_eq!(
            VolumeTable::new(vec![(0, e1)]),
            Err(VolumeError::InvalidPartitionId(0))
        );
        assert_eq!(
            VolumeTable::new(vec![(1, e1), (1, e2)]),
            Err(VolumeError::DuplicatePartitionId(1))
        );
        // Overlapping extents on the same device rejected.
        assert_eq!(
            VolumeTable::new(vec![(2, e_overlap), (1, e1)]),
            Err(VolumeError::OverlappingExtents {
                device_id: 0,
                first_partition: 1,
                second_partition: 2,
            })
        );

        // Adjacent same-device + overlapping other-device accepted.
        let table = VolumeTable::new(vec![(3, e_other_dev), (1, e1), (2, e2)]).unwrap();
        assert_eq!(table.len(), 3);
        assert_eq!(table.device_for(1), Ok(0));
        assert_eq!(table.device_for(3), Ok(1));
        assert_eq!(table.device_for(9), Err(VolumeError::UnknownPartition(9)));

        // Checked translation.
        assert_eq!(
            table.translate(1, 0, 8),
            Ok(UpstreamLocation {
                device_id: 0,
                sector: 8,
            })
        );
        assert_eq!(
            table.translate(1, 56, 8),
            Ok(UpstreamLocation {
                device_id: 0,
                sector: 64,
            })
        );
        assert_eq!(table.translate(1, 56, 16), Err(VolumeError::OutOfExtent));
        assert_eq!(table.translate(1, 64, 8), Err(VolumeError::OutOfExtent));
        assert_eq!(table.translate(1, 0, 0), Err(VolumeError::EmptyRange));
        assert_eq!(
            table.translate(1, u64::MAX, 8),
            Err(VolumeError::SectorOverflow)
        );
    }

    #[test]
    fn rw_and_flush_complete_strictly_after_upstream_completion() {
        let extent = VolumeExtent::new(2, 160, 128).unwrap();
        let table = VolumeTable::new(vec![(1, extent)]).unwrap();
        let mut frame =
            MockP0Frame::with_arena_size(0, 2, VIRTIO_BLK_DATA.offset + 0x10000).unwrap();
        let arena = frame.agent_arena(1).unwrap().clone();
        let ring =
            DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, VIRTIO_BLK_DATA)
                .unwrap();
        let mut backend = BlkBackend::from_volume_table(ring, &table).unwrap();
        let mut guest = MockGuest::new();
        let mut upstream = MockUpstream::new();

        // Prepare a 4 KiB write, a 4 KiB read, and a FLUSH.
        let write_payload = vec![0xABu8; VIRTIO_BLK_BLOCK_SIZE];
        arena.write_bytes(DATA_OFF, &write_payload).unwrap();
        guest.submit_rw(
            &arena,
            0,
            VIRTIO_BLK_T_OUT,
            8,
            DATA_OFF,
            VIRTIO_BLK_BLOCK_SIZE as u32,
            VRING_DESC_F_NEXT,
            VRING_DESC_F_WRITE,
            VRING_DESC_F_NEXT,
        );
        guest.submit_rw(
            &arena,
            3,
            VIRTIO_BLK_T_IN,
            16,
            DATA_OFF + VIRTIO_BLK_BLOCK_SIZE,
            VIRTIO_BLK_BLOCK_SIZE as u32,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            VRING_DESC_F_WRITE,
            VRING_DESC_F_NEXT,
        );
        guest.submit_flush(&arena, 6, 0);

        let count = {
            let mut inj = P0FrameEventInjector(&mut frame);
            backend
                .poll_batch(&arena, &mut upstream, &mut inj, 8)
                .unwrap()
        };
        assert_eq!(count, 3);
        assert_eq!(backend.in_flight_count(), 3);
        // Critical invariant: used.idx MUST NOT advance before on_upstream_complete!
        assert_eq!(guest.used_idx(&arena), 0);
        assert!(frame.injected_events.is_empty());

        // Verify translated upstream ops and captured write payload.
        let wr = upstream.submitted.pop_front().unwrap();
        assert_eq!(
            wr.op,
            BlkUpstreamOp::Write {
                partition_id: 1,
                location: UpstreamLocation {
                    device_id: 2,
                    sector: 168,
                },
                data_offset: DATA_OFF,
                data_len: VIRTIO_BLK_BLOCK_SIZE as u32,
            }
        );
        assert_eq!(wr.captured_write.as_deref(), Some(write_payload.as_slice()));

        let rd = upstream.submitted.pop_front().unwrap();
        assert_eq!(
            rd.op,
            BlkUpstreamOp::Read {
                partition_id: 1,
                location: UpstreamLocation {
                    device_id: 2,
                    sector: 176,
                },
                data_offset: DATA_OFF + VIRTIO_BLK_BLOCK_SIZE,
                data_len: VIRTIO_BLK_BLOCK_SIZE as u32,
            }
        );

        let fl = upstream.submitted.pop_front().unwrap();
        assert_eq!(
            fl.op,
            BlkUpstreamOp::Flush {
                partition_id: 1,
                device_id: 2,
            }
        );

        // Complete out of order: FLUSH first, then READ with payload, then WRITE.
        let out_fl = {
            let mut inj = P0FrameEventInjector(&mut frame);
            backend
                .on_upstream_complete(&arena, &mut inj, fl.handle, UpstreamResult::Ok)
                .unwrap()
        };
        assert_eq!(
            out_fl,
            CompletionOutcome {
                head: 6,
                status: VIRTIO_BLK_S_OK,
                used_len: 1,
                notified: true,
            }
        );
        assert_eq!(guest.used_idx(&arena), 1);
        assert_eq!(guest.pop_used(&arena), Some((6, 1)));
        assert_eq!(guest.read_status(&arena, 6), VIRTIO_BLK_S_OK);
        assert_eq!(backend.in_flight_count(), 2);

        let read_payload = vec![0x5Cu8; VIRTIO_BLK_BLOCK_SIZE];
        let out_rd = {
            let mut inj = P0FrameEventInjector(&mut frame);
            backend
                .on_upstream_complete_with_data(
                    &arena,
                    &mut inj,
                    rd.handle,
                    UpstreamResult::Ok,
                    Some(&read_payload),
                )
                .unwrap()
        };
        assert_eq!(out_rd.status, VIRTIO_BLK_S_OK);
        assert_eq!(out_rd.used_len, VIRTIO_BLK_BLOCK_SIZE as u32 + 1);
        assert_eq!(
            guest.pop_used(&arena),
            Some((3, VIRTIO_BLK_BLOCK_SIZE as u32 + 1))
        );
        assert_eq!(guest.read_status(&arena, 3), VIRTIO_BLK_S_OK);
        let mut got = vec![0u8; VIRTIO_BLK_BLOCK_SIZE];
        arena
            .read_bytes(DATA_OFF + VIRTIO_BLK_BLOCK_SIZE, &mut got)
            .unwrap();
        assert_eq!(got, read_payload);

        let out_wr = {
            let mut inj = P0FrameEventInjector(&mut frame);
            backend
                .on_upstream_complete(&arena, &mut inj, wr.handle, UpstreamResult::Ok)
                .unwrap()
        };
        assert_eq!(out_wr.status, VIRTIO_BLK_S_OK);
        assert_eq!(out_wr.used_len, 1);
        assert_eq!(guest.pop_used(&arena), Some((0, 1)));
        assert_eq!(guest.read_status(&arena, 0), VIRTIO_BLK_S_OK);
        assert_eq!(backend.in_flight_count(), 0);
        assert_eq!(backend.ring().num_in_flight(), 0);

        // Unknown handle fails cleanly.
        let mut inj = P0FrameEventInjector(&mut frame);
        assert_eq!(
            backend.on_upstream_complete(&arena, &mut inj, UpstreamHandle(999), UpstreamResult::Ok),
            Err(BlkBackendError::UnknownHandle(UpstreamHandle(999)))
        );
    }

    #[test]
    fn rejects_oob_unsupported_and_propagates_upstream_errors() {
        let extent = VolumeExtent::new(0, 64, 32).unwrap();
        let (mut frame, arena, mut guest, mut backend) = setup_backend(1, extent);
        let mut upstream = MockUpstream::new();

        // 1. Out-of-extent read -> IOERR, zero upstream I/O.
        guest.submit_rw(
            &arena,
            0,
            VIRTIO_BLK_T_IN,
            32,
            DATA_OFF,
            VIRTIO_BLK_BLOCK_SIZE as u32,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            VRING_DESC_F_WRITE,
            VRING_DESC_F_NEXT,
        );
        // 2. Unsupported request type (e.g., DISCARD = 11) -> UNSUPP, zero upstream I/O.
        guest.submit_rw(
            &arena,
            3,
            11,
            0,
            DATA_OFF,
            VIRTIO_BLK_BLOCK_SIZE as u32,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            VRING_DESC_F_WRITE,
            VRING_DESC_F_NEXT,
        );
        // 3. Valid write whose upstream completion fails -> IOERR propagation.
        guest.submit_rw(
            &arena,
            6,
            VIRTIO_BLK_T_OUT,
            0,
            DATA_OFF,
            VIRTIO_BLK_BLOCK_SIZE as u32,
            VRING_DESC_F_NEXT,
            VRING_DESC_F_WRITE,
            VRING_DESC_F_NEXT,
        );
        // 4. Valid FLUSH whose upstream completion fails -> IOERR propagation.
        guest.submit_flush(&arena, 9, 0);

        {
            let mut inj = P0FrameEventInjector(&mut frame);
            assert!(matches!(
                backend.poll_one(&arena, &mut upstream, &mut inj).unwrap(),
                PollOutcome::CompletedSync {
                    head: 0,
                    status: VIRTIO_BLK_S_IOERR,
                    reason: SyncRejectReason::Volume(VolumeError::OutOfExtent),
                    ..
                }
            ));
            assert!(matches!(
                backend.poll_one(&arena, &mut upstream, &mut inj).unwrap(),
                PollOutcome::CompletedSync {
                    head: 3,
                    status: VIRTIO_BLK_S_UNSUPP,
                    reason: SyncRejectReason::UnsupportedRequestType(11),
                    ..
                }
            ));
            assert!(matches!(
                backend.poll_one(&arena, &mut upstream, &mut inj).unwrap(),
                PollOutcome::Submitted {
                    head: 6,
                    kind: BlkReqKind::Write,
                    ..
                }
            ));
            assert!(matches!(
                backend.poll_one(&arena, &mut upstream, &mut inj).unwrap(),
                PollOutcome::Submitted {
                    head: 9,
                    kind: BlkReqKind::Flush,
                    ..
                }
            ));
        }

        assert_eq!(upstream.submitted.len(), 2);
        assert_eq!(guest.pop_used(&arena), Some((0, 1)));
        assert_eq!(guest.read_status(&arena, 0), VIRTIO_BLK_S_IOERR);
        assert_eq!(guest.pop_used(&arena), Some((3, 1)));
        assert_eq!(guest.read_status(&arena, 3), VIRTIO_BLK_S_UNSUPP);

        let wr = upstream.submitted.pop_front().unwrap();
        let fl = upstream.submitted.pop_front().unwrap();
        {
            let mut inj = P0FrameEventInjector(&mut frame);
            let wr_out = backend
                .on_upstream_complete(&arena, &mut inj, wr.handle, UpstreamResult::IoError)
                .unwrap();
            assert_eq!(wr_out.status, VIRTIO_BLK_S_IOERR);
            let fl_out = backend
                .on_upstream_complete(&arena, &mut inj, fl.handle, UpstreamResult::IoError)
                .unwrap();
            assert_eq!(fl_out.status, VIRTIO_BLK_S_IOERR);
        }
        assert_eq!(guest.pop_used(&arena), Some((6, 1)));
        assert_eq!(guest.read_status(&arena, 6), VIRTIO_BLK_S_IOERR);
        assert_eq!(guest.pop_used(&arena), Some((9, 1)));
        assert_eq!(guest.read_status(&arena, 9), VIRTIO_BLK_S_IOERR);
        assert_eq!(backend.in_flight_count(), 0);
        assert_eq!(backend.ring().num_in_flight(), 0);

        // Synchronous submit failure and duplicate handle also complete cleanly with IOERR.
        upstream.fail_submit = Some(UpstreamResult::IoError);
        guest.submit_flush(&arena, 12, 0);
        {
            let mut inj = P0FrameEventInjector(&mut frame);
            assert!(matches!(
                backend.poll_one(&arena, &mut upstream, &mut inj).unwrap(),
                PollOutcome::CompletedSync {
                    head: 12,
                    status: VIRTIO_BLK_S_IOERR,
                    reason: SyncRejectReason::UpstreamSubmitRejected(UpstreamResult::IoError),
                    ..
                }
            ));
        }
        upstream.fail_submit = None;
        guest.submit_flush(&arena, 14, 0);
        guest.submit_flush(&arena, 16, 0);
        let (h1, h2) = {
            let mut inj = P0FrameEventInjector(&mut frame);
            let h1 = match backend.poll_one(&arena, &mut upstream, &mut inj).unwrap() {
                PollOutcome::Submitted {
                    head: 14, handle, ..
                } => handle,
                other => panic!("expected Submitted for head 14, got {other:?}"),
            };
            let h2 = match backend.poll_one(&arena, &mut upstream, &mut inj).unwrap() {
                PollOutcome::Submitted {
                    head: 16, handle, ..
                } => handle,
                other => panic!("expected Submitted for head 16, got {other:?}"),
            };
            assert_ne!(h1, h2);
            assert!(h2.0 > h1.0);
            // Complete out of order: h2 succeeds, h1 fails with IOERR.
            let out2 = backend
                .on_upstream_complete(&arena, &mut inj, h2, UpstreamResult::Ok)
                .unwrap();
            assert_eq!(out2.head, 16);
            assert_eq!(out2.status, VIRTIO_BLK_S_OK);
            let out1 = backend
                .on_upstream_complete(&arena, &mut inj, h1, UpstreamResult::IoError)
                .unwrap();
            assert_eq!(out1.head, 14);
            assert_eq!(out1.status, VIRTIO_BLK_S_IOERR);
            (h1, h2)
        };
        assert_eq!(backend.in_flight_count(), 0);
        assert_eq!(backend.ring().num_in_flight(), 0);

        // Quiesced reset must preserve monotonic handle generation so stale handles never alias.
        backend.reset();
        guest.avail_idx = 0;
        guest.last_used_idx = 0;
        guest.submit_flush(&arena, 0, 0);
        {
            let mut inj = P0FrameEventInjector(&mut frame);
            let h3 = match backend.poll_one(&arena, &mut upstream, &mut inj).unwrap() {
                PollOutcome::Submitted {
                    head: 0, handle, ..
                } => handle,
                other => panic!("expected Submitted after reset, got {other:?}"),
            };
            assert!(h3.0 > h2.0 && h3.0 > h1.0);
            assert_eq!(
                backend.on_upstream_complete(&arena, &mut inj, h1, UpstreamResult::Ok),
                Err(BlkBackendError::UnknownHandle(h1))
            );
            backend
                .on_upstream_complete(&arena, &mut inj, h3, UpstreamResult::Ok)
                .unwrap();
        }
        assert_eq!(backend.in_flight_count(), 0);
        assert_eq!(backend.ring().num_in_flight(), 0);
    }

    #[test]
    fn rejects_bad_descriptor_flags_lengths_and_alignment_without_leaking_slots() {
        let extent = VolumeExtent::new(0, 0, 64).unwrap();
        let (mut frame, arena, mut guest, mut backend) = setup_backend(1, extent);
        let mut upstream = MockUpstream::new();

        // 1. Writable header -> IOERR with status written.
        guest.submit_rw(
            &arena,
            0,
            VIRTIO_BLK_T_IN,
            0,
            DATA_OFF,
            VIRTIO_BLK_BLOCK_SIZE as u32,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            VRING_DESC_F_WRITE,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
        );
        // 2. IN with read-only data buffer -> IOERR.
        guest.submit_rw(
            &arena,
            3,
            VIRTIO_BLK_T_IN,
            0,
            DATA_OFF,
            VIRTIO_BLK_BLOCK_SIZE as u32,
            VRING_DESC_F_NEXT,
            VRING_DESC_F_WRITE,
            VRING_DESC_F_NEXT,
        );
        // 3. OUT with writable data buffer -> IOERR.
        guest.submit_rw(
            &arena,
            6,
            VIRTIO_BLK_T_OUT,
            0,
            DATA_OFF,
            VIRTIO_BLK_BLOCK_SIZE as u32,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            VRING_DESC_F_WRITE,
            VRING_DESC_F_NEXT,
        );
        // 4. Read-only status descriptor -> completed with used_len = 0, sentinel preserved.
        guest.submit_rw(
            &arena,
            9,
            VIRTIO_BLK_T_OUT,
            0,
            DATA_OFF,
            VIRTIO_BLK_BLOCK_SIZE as u32,
            VRING_DESC_F_NEXT,
            0,
            VRING_DESC_F_NEXT,
        );
        // 5. Non-4 KiB payload length (512 B) -> IOERR.
        guest.submit_rw(
            &arena,
            12,
            VIRTIO_BLK_T_IN,
            0,
            DATA_OFF,
            VIRTIO_BLK_SECTOR_SIZE as u32,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            VRING_DESC_F_WRITE,
            VRING_DESC_F_NEXT,
        );
        // 6. Non-8-sector aligned sector offset -> IOERR.
        guest.submit_rw(
            &arena,
            15,
            VIRTIO_BLK_T_OUT,
            1,
            DATA_OFF,
            VIRTIO_BLK_BLOCK_SIZE as u32,
            VRING_DESC_F_NEXT,
            VRING_DESC_F_WRITE,
            VRING_DESC_F_NEXT,
        );
        // 7. FLUSH with nonzero sector -> IOERR.
        guest.submit_flush(&arena, 18, 8);
        // 8. Wrong header length (8 B) -> IOERR.
        let hdr_off = HDR_OFF + 20 * 64;
        let status_off = STATUS_OFF + 20 * 64;
        arena.write_bytes(status_off, &[0xFF]).unwrap();
        guest.write_desc(
            &arena,
            20,
            encode_desc(hdr_off as u64, 8, VRING_DESC_F_NEXT, 21),
        );
        guest.write_desc(
            &arena,
            21,
            encode_desc(status_off as u64, 1, VRING_DESC_F_WRITE, 0),
        );
        guest.push_avail(&arena, 20);

        // 9. Wrong chain length (1 descriptor) -> completed with used_len = 0.
        guest.write_desc(&arena, 22, encode_desc(hdr_off as u64, 16, 0, 0));
        guest.push_avail(&arena, 22);

        // 10. Nonzero reserved field in header -> IOERR.
        let bad_hdr = VirtioBlkReqHdr {
            req_type: VIRTIO_BLK_T_FLUSH,
            reserved: 1,
            sector: 0,
        };
        let hdr23 = HDR_OFF + 23 * 64;
        let st23 = STATUS_OFF + 23 * 64;
        arena.write_bytes(hdr23, &bad_hdr.encode()).unwrap();
        arena.write_bytes(st23, &[0xFF]).unwrap();
        guest.write_desc(
            &arena,
            23,
            encode_desc(hdr23 as u64, 16, VRING_DESC_F_NEXT, 24),
        );
        guest.write_desc(
            &arena,
            24,
            encode_desc(st23 as u64, 1, VRING_DESC_F_WRITE, 0),
        );
        guest.push_avail(&arena, 23);

        let processed = {
            let mut inj = P0FrameEventInjector(&mut frame);
            backend
                .poll_batch(&arena, &mut upstream, &mut inj, 16)
                .unwrap()
        };
        assert_eq!(processed, 10);
        assert!(upstream.submitted.is_empty());
        assert_eq!(backend.in_flight_count(), 0);
        assert_eq!(backend.ring().num_in_flight(), 0);

        assert_eq!(guest.pop_used(&arena), Some((0, 1)));
        assert_eq!(guest.read_status(&arena, 0), VIRTIO_BLK_S_IOERR);
        assert_eq!(guest.pop_used(&arena), Some((3, 1)));
        assert_eq!(guest.read_status(&arena, 3), VIRTIO_BLK_S_IOERR);
        assert_eq!(guest.pop_used(&arena), Some((6, 1)));
        assert_eq!(guest.read_status(&arena, 6), VIRTIO_BLK_S_IOERR);
        assert_eq!(guest.pop_used(&arena), Some((9, 0)));
        assert_eq!(guest.read_status(&arena, 9), 0xFF);
        assert_eq!(guest.pop_used(&arena), Some((12, 1)));
        assert_eq!(guest.read_status(&arena, 12), VIRTIO_BLK_S_IOERR);
        assert_eq!(guest.pop_used(&arena), Some((15, 1)));
        assert_eq!(guest.read_status(&arena, 15), VIRTIO_BLK_S_IOERR);
        assert_eq!(guest.pop_used(&arena), Some((18, 1)));
        assert_eq!(guest.read_status(&arena, 18), VIRTIO_BLK_S_IOERR);
        assert_eq!(guest.pop_used(&arena), Some((20, 1)));
        assert_eq!(guest.read_status(&arena, 20), VIRTIO_BLK_S_IOERR);
        assert_eq!(guest.pop_used(&arena), Some((22, 0)));
        assert_eq!(guest.pop_used(&arena), Some((23, 1)));
        assert_eq!(guest.read_status(&arena, 23), VIRTIO_BLK_S_IOERR);
    }

    #[test]
    fn event_idx_controls_guest_wakeups_on_completion() {
        let extent = VolumeExtent::new(0, 0, 64).unwrap();
        let (mut frame, arena, mut guest, mut backend) = setup_backend(1, extent);
        let mut upstream = MockUpstream::new();

        // Guest only wants wakeup when used.idx crosses 1 (i.e., after 2nd completion).
        guest.set_used_event(&arena, 1);

        guest.submit_flush(&arena, 0, 0);
        guest.submit_flush(&arena, 2, 0);
        {
            let mut inj = P0FrameEventInjector(&mut frame);
            assert_eq!(
                backend
                    .poll_batch(&arena, &mut upstream, &mut inj, 4)
                    .unwrap(),
                2
            );
        }
        let h1 = upstream.submitted.pop_front().unwrap().handle;
        let h2 = upstream.submitted.pop_front().unwrap().handle;

        // First completion: used.idx 0 -> 1 with used_event = 1 -> suppressed.
        {
            let mut inj = P0FrameEventInjector(&mut frame);
            let out1 = backend
                .on_upstream_complete(&arena, &mut inj, h1, UpstreamResult::Ok)
                .unwrap();
            assert!(!out1.notified);
        }
        assert!(frame.injected_events.is_empty());

        // Second completion: used.idx 1 -> 2 with used_event = 1 -> wakes guest.
        {
            let mut inj = P0FrameEventInjector(&mut frame);
            let out2 = backend
                .on_upstream_complete(&arena, &mut inj, h2, UpstreamResult::Ok)
                .unwrap();
            assert!(out2.notified);
        }
        assert_eq!(frame.injected_events, vec![(1, EV_VIRTIO_BLK)]);

        // Read payload length mismatch degrades cleanly to IOERR.
        guest.submit_rw(
            &arena,
            4,
            VIRTIO_BLK_T_IN,
            0,
            DATA_OFF,
            VIRTIO_BLK_BLOCK_SIZE as u32,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            VRING_DESC_F_WRITE,
            VRING_DESC_F_NEXT,
        );
        {
            let mut inj = P0FrameEventInjector(&mut frame);
            backend.poll_one(&arena, &mut upstream, &mut inj).unwrap();
        }
        let h3 = upstream.submitted.pop_front().unwrap().handle;
        {
            let mut inj = P0FrameEventInjector(&mut frame);
            let out3 = backend
                .on_upstream_complete_with_data(
                    &arena,
                    &mut inj,
                    h3,
                    UpstreamResult::Ok,
                    Some(&[0u8; 512]),
                )
                .unwrap();
            assert_eq!(out3.status, VIRTIO_BLK_S_IOERR);
            assert_eq!(out3.used_len, 1);
        }
        assert_eq!(guest.read_status(&arena, 4), VIRTIO_BLK_S_IOERR);
        assert_eq!(backend.in_flight_count(), 0);
        assert_eq!(backend.ring().num_in_flight(), 0);
    }
}
