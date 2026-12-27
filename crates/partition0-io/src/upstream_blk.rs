//! Upstream `virtio-blk` driver over `cvm-hv` bounce I/O (`p0-frame` / `hv-abi`)
//! with scatter-gather batch submission and completion tracking.
//!
//! Implements the upstream storage side of `docs/skyuos-design.md` §7.1
//! (pipeline 4, `IO05`):
//! - Strictly refuses to attach any upstream device that does not offer
//!   [`VIRTIO_BLK_F_FLUSH`] and explicitly never negotiates
//!   [`VIRTIO_BLK_F_CONFIG_WCE`] (writeback mode per design §5).
//! - Validates sector size (`512` bytes), non-zero device capacity, segment
//!   limits, bounce-staging bounds, `Read` segment disjointness, and checked
//!   sector ranges before queuing any descriptor.
//! - Decomposes single- and multi-segment scatter-gather reads/writes and
//!   `FLUSH` barriers into ordered [`BounceIoDesc`] batches submitted through
//!   [`P0Frame::submit_bounce_io`], handling partial ring acceptance via a
//!   strict FIFO retry queue so a `FLUSH` never bypasses earlier unsubmitted
//!   writes.
//! - Encodes `device_id` in the upper 16 bits of each monotonic descriptor
//!   correlation ID (`BounceIoDesc::req_id`) so multiple upstream devices can
//!   share a single [`P0Frame`] completion ring without ID collisions, and
//!   never resets ID counters across [`UpstreamBlkDriver::reset`].
//! - Aggregates multi-segment completions strictly after every segment finishes,
//!   propagating `HvStatus::Enosys` as [`UpstreamResult::Unsupported`], other
//!   errors / short transfers / unknown raw statuses as
//!   [`UpstreamResult::IoError`], and isolating stale or unexpected completions.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::fmt;

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{BounceIoComp, BounceIoDesc, BounceIoOp, HvStatus};

use crate::blk_backend::{BlkReqKind, UpstreamResult, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_SECTOR_SIZE};
use crate::runtime::P0Frame;

/// Virtio 1.2 §5.2.3: writeback/writethrough cache configuration feature bit
/// (`VIRTIO_BLK_F_CONFIG_WCE`, bit 11).
///
/// Explicitly **not** negotiated by Partition 0 (design §5: writeback mode).
pub const VIRTIO_BLK_F_CONFIG_WCE: u64 = 1u64 << 11;

/// Feature bits strictly required from every upstream `virtio-blk` device.
pub const REQUIRED_UPSTREAM_BLK_FEATURES: u64 = VIRTIO_BLK_F_FLUSH;

/// Default maximum scatter-gather segments permitted in a single read or write request.
pub const DEFAULT_MAX_SG_SEGMENTS: usize = 16;

/// Default maximum [`BounceIoDesc`] descriptors sent in a single `submit_bounce_io` call.
pub const DEFAULT_MAX_BATCH_DESCS: usize = 64;

/// Default maximum total tracked descriptors (pending submit + in flight) per device.
pub const DEFAULT_MAX_IN_FLIGHT_DESCS: usize = 256;

const DESC_SEQ_BITS: u32 = 48;
const DESC_SEQ_MASK: u64 = (1u64 << DESC_SEQ_BITS) - 1;

/// Extracts the upstream `device_id` encoded in a [`BounceIoDesc::req_id`]
/// allocated by [`UpstreamBlkDriver`].
pub const fn desc_id_device(desc_id: u64) -> u16 {
    (desc_id >> DESC_SEQ_BITS) as u16
}

/// Unique monotonic identifier for a logical upstream block request within one
/// [`UpstreamBlkDriver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpstreamReqId(pub u64);

/// Configuration and negotiated capabilities for an upstream `virtio-blk` device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpstreamBlkConfig {
    /// Upstream device selector passed in [`BounceIoDesc::device_id`].
    pub device_id: u16,
    /// Virtio feature bitmask offered by the upstream device.
    pub offered_features: u64,
    /// Total device capacity in 512-byte sectors.
    pub capacity_sectors: u64,
    /// Device logical sector size in bytes (must be [`VIRTIO_BLK_SECTOR_SIZE`]).
    pub sector_size: u32,
    /// Maximum scatter-gather segments allowed in a single read or write request.
    pub max_sg_segments: usize,
    /// Maximum [`BounceIoDesc`] entries passed to a single `submit_bounce_io` call.
    pub max_batch_descs: usize,
    /// Maximum tracked descriptors (queued + in flight) per driver instance.
    pub max_in_flight_descs: usize,
}

impl UpstreamBlkConfig {
    /// Constructs a config using the standard 512-byte sector size and default
    /// segment/batch/queue limits.
    pub const fn new(device_id: u16, offered_features: u64, capacity_sectors: u64) -> Self {
        Self {
            device_id,
            offered_features,
            capacity_sectors,
            sector_size: VIRTIO_BLK_SECTOR_SIZE as u32,
            max_sg_segments: DEFAULT_MAX_SG_SEGMENTS,
            max_batch_descs: DEFAULT_MAX_BATCH_DESCS,
            max_in_flight_descs: DEFAULT_MAX_IN_FLIGHT_DESCS,
        }
    }

    /// Validates required features, sector size, capacity, and queue limits.
    pub const fn validate(&self) -> Result<(), UpstreamBlkError> {
        if (self.offered_features & REQUIRED_UPSTREAM_BLK_FEATURES)
            != REQUIRED_UPSTREAM_BLK_FEATURES
        {
            return Err(UpstreamBlkError::MissingFlushFeature {
                device_id: self.device_id,
                offered_features: self.offered_features,
            });
        }
        if self.sector_size != VIRTIO_BLK_SECTOR_SIZE as u32 {
            return Err(UpstreamBlkError::UnsupportedSectorSize {
                sector_size: self.sector_size,
            });
        }
        if self.capacity_sectors == 0 {
            return Err(UpstreamBlkError::InvalidCapacity);
        }
        if self.max_sg_segments == 0 {
            return Err(UpstreamBlkError::InvalidConfig(
                "max_sg_segments must be nonzero",
            ));
        }
        if self.max_batch_descs == 0 {
            return Err(UpstreamBlkError::InvalidConfig(
                "max_batch_descs must be nonzero",
            ));
        }
        if self.max_in_flight_descs == 0 {
            return Err(UpstreamBlkError::InvalidConfig(
                "max_in_flight_descs must be nonzero",
            ));
        }
        Ok(())
    }
}

/// Reason an upstream device transitioned into [`DeviceState::Failed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceFailureReason {
    /// Caller explicitly marked the device failed (e.g., fatal upstream error).
    Explicit,
    /// `submit_bounce_io` reported accepting more descriptors than submitted.
    UnexpectedSubmitCount {
        /// Count returned by `submit_bounce_io`.
        accepted: u16,
        /// Slice length passed to `submit_bounce_io`.
        requested: usize,
    },
    /// Request or descriptor correlation ID space was exhausted.
    IdExhausted,
}

/// Operational state of an [`UpstreamBlkDriver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceState {
    /// Device is healthy and accepting submissions.
    Ready,
    /// Device has failed; new submissions are refused until [`UpstreamBlkDriver::reset`].
    Failed(DeviceFailureReason),
}

/// One contiguous segment inside Partition 0's dedicated bounce-staging region.
///
/// `buf_offset` is relative to `frame.bounce_staging_view()` (offset `0`
/// corresponds to `frame.bounce_staging_range().base`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SgSegment {
    /// Byte offset inside the bounce-staging region.
    pub buf_offset: usize,
    /// Transfer length in bytes (must be a nonzero multiple of 512 bytes).
    pub len: u32,
}

impl SgSegment {
    /// Constructs a new scatter-gather segment descriptor.
    pub const fn new(buf_offset: usize, len: u32) -> Self {
        Self { buf_offset, len }
    }

    /// Returns the number of 512-byte sectors covered by this segment
    /// (caller must validate sector alignment first).
    pub const fn sectors(&self) -> u64 {
        (self.len as u64) / (VIRTIO_BLK_SECTOR_SIZE as u64)
    }
}

/// Validatable upstream block request submitted individually or in a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamBlkReq<'a> {
    /// Read contiguous sectors starting at `start_sector` into `segments`.
    Read {
        /// Starting 512-byte logical block address on the upstream device.
        start_sector: u64,
        /// Disjoint destination segments in the bounce-staging buffer.
        segments: &'a [SgSegment],
    },
    /// Write `segments` to contiguous sectors starting at `start_sector`.
    Write {
        /// Starting 512-byte logical block address on the upstream device.
        start_sector: u64,
        /// Source segments in the bounce-staging buffer.
        segments: &'a [SgSegment],
    },
    /// Issue a `VIRTIO_BLK_T_FLUSH` barrier on the upstream device.
    Flush,
}

/// Aggregated completion for one logical [`UpstreamReqId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpstreamBlkCompletion {
    /// Logical request identifier returned when the request was submitted.
    pub req_id: UpstreamReqId,
    /// Upstream device identifier.
    pub device_id: u16,
    /// Request operation kind.
    pub kind: BlkReqKind,
    /// Mapped completion status (`Ok`, `IoError`, or `Unsupported`).
    pub result: UpstreamResult,
    /// Total bytes transferred (`0` for `Flush` or any failed request).
    pub bytes_done: u64,
    /// Representative hypervisor status, or `None` for unknown raw status
    /// codes or synthetic completions generated by [`UpstreamBlkDriver::reset`].
    pub raw_status: Option<HvStatus>,
}

/// Result of feeding one [`BounceIoComp`] into [`UpstreamBlkDriver::handle_completion`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionMatch {
    /// Completion retired one segment of a multi-segment request; `remaining`
    /// segments are still outstanding.
    PendingSegments {
        /// Logical request still in flight.
        req_id: UpstreamReqId,
        /// Number of segments still pending submission or completion.
        remaining: usize,
    },
    /// All segments of the request have now finished.
    Completed(UpstreamBlkCompletion),
    /// `comp.req_id` does not belong to any in-flight descriptor of this driver
    /// (stale, duplicate, post-reset, or owned by another device).
    Unmatched(BounceIoComp),
}

/// Summary returned by [`UpstreamBlkDriver::poll_completions`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PollCompletions {
    /// Logical requests that completed during this poll.
    pub completed: Vec<UpstreamBlkCompletion>,
    /// Number of intermediate segments retired for multi-segment requests.
    pub pending_segments: usize,
    /// Completions that did not match any in-flight descriptor of this driver.
    pub unexpected: Vec<BounceIoComp>,
}

/// Cumulative counters for an [`UpstreamBlkDriver`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpstreamBlkStats {
    /// Number of read descriptors accepted by `submit_bounce_io`.
    pub submitted_reads: u64,
    /// Number of write descriptors accepted by `submit_bounce_io`.
    pub submitted_writes: u64,
    /// Number of flush descriptors accepted by `submit_bounce_io`.
    pub submitted_flushes: u64,
    /// Total descriptors accepted by `submit_bounce_io`.
    pub submitted_descs: u64,
    /// Logical requests completed with [`UpstreamResult::Ok`].
    pub completed_ok: u64,
    /// Logical requests completed with [`UpstreamResult::IoError`].
    pub completed_ioerr: u64,
    /// Logical requests completed with [`UpstreamResult::Unsupported`].
    pub completed_unsupp: u64,
    /// Unmatched / stale completions observed by [`UpstreamBlkDriver::poll_completions`].
    pub stale_completions: u64,
    /// Completions with unknown raw status or mismatched `bytes_done`.
    pub invalid_completions: u64,
    /// Number of times [`UpstreamBlkDriver::reset`] was invoked.
    pub resets: u64,
}

/// Underlying submission error surfaced directly or inside
/// [`UpstreamBlkError::PartialSubmit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitError {
    /// Underlying `P0Frame` or bounce-staging validation error.
    Frame(FrameError),
    /// `submit_bounce_io` reported accepting more descriptors than requested.
    UnexpectedSubmitCount {
        /// Count returned by `submit_bounce_io`.
        accepted: u16,
        /// Slice length passed to `submit_bounce_io`.
        requested: usize,
    },
}

impl SubmitError {
    fn into_error(self) -> UpstreamBlkError {
        match self {
            Self::Frame(err) => UpstreamBlkError::Frame(err),
            Self::UnexpectedSubmitCount {
                accepted,
                requested,
            } => UpstreamBlkError::UnexpectedSubmitCount {
                accepted,
                requested,
            },
        }
    }
}

impl fmt::Display for SubmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(err) => write!(f, "frame bounce I/O error: {err}"),
            Self::UnexpectedSubmitCount {
                accepted,
                requested,
            } => write!(
                f,
                "submit_bounce_io returned accepted={accepted} > requested={requested}"
            ),
        }
    }
}

impl core::error::Error for SubmitError {}

/// Errors returned by [`UpstreamBlkDriver`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamBlkError {
    /// Device did not offer [`VIRTIO_BLK_F_FLUSH`] and was refused.
    MissingFlushFeature {
        /// Rejected upstream device identifier.
        device_id: u16,
        /// Feature bitmask offered by the device.
        offered_features: u64,
    },
    /// Device reported a sector size other than 512 bytes.
    UnsupportedSectorSize {
        /// Reported sector size in bytes.
        sector_size: u32,
    },
    /// Device capacity is zero sectors.
    InvalidCapacity,
    /// Configuration limit is invalid.
    InvalidConfig(&'static str),
    /// Device is in [`DeviceState::Failed`] and must be reset before reuse.
    DeviceFailed(DeviceFailureReason),
    /// `submit_batch` was called with an empty request slice.
    EmptyBatch,
    /// A read or write request contained zero scatter-gather segments.
    EmptySegments,
    /// A request exceeded `max_sg_segments`.
    TooManySegments {
        /// Segment count in the request.
        count: usize,
        /// Configured limit.
        max: usize,
    },
    /// A segment length was zero or not a multiple of 512 bytes.
    InvalidSegmentLength {
        /// Segment index within the request.
        index: usize,
        /// Invalid byte length.
        len: u32,
    },
    /// A segment lies outside Partition 0's dedicated bounce-staging region or overflows.
    BounceBufferOutOfBounds {
        /// Segment index within the request.
        index: usize,
        /// Requested bounce-staging byte offset.
        buf_offset: usize,
        /// Requested byte length.
        len: u32,
        /// Effective bounce-staging length in bytes.
        staging_len: u64,
    },
    /// Two bounce-staging intervals overlap across a request, batch, or
    /// pending/in-flight descriptors where at least one side is device-written
    /// (`Read`/`Read`, `Read`/`Write`, or `Write`/`Read`).
    BounceBufferOverlap {
        /// Kind of the existing/earlier conflicting descriptor.
        existing_kind: BlkReqKind,
        /// Start GPA of the existing/earlier conflicting interval.
        existing_gpa: u64,
        /// Length in bytes of the existing/earlier conflicting interval.
        existing_len: u32,
        /// Kind of the new conflicting descriptor.
        new_kind: BlkReqKind,
        /// Start GPA of the new conflicting interval.
        new_gpa: u64,
        /// Length in bytes of the new conflicting interval.
        new_len: u32,
    },
    /// Sector range overflows `u64` or exceeds device capacity.
    OutOfRange {
        /// Requested starting 512-byte sector.
        start_sector: u64,
        /// Total sectors covered by the request.
        sector_count: u64,
        /// Device capacity in 512-byte sectors.
        capacity_sectors: u64,
    },
    /// Submitting the request/batch would exceed `max_in_flight_descs`.
    QueueFull {
        /// Descriptors required by the request/batch.
        needed: usize,
        /// Remaining descriptor slots available.
        available: usize,
    },
    /// Underlying `P0Frame` or bounce-staging validation error.
    Frame(FrameError),
    /// `submit_bounce_io` reported accepting more descriptors than requested.
    UnexpectedSubmitCount {
        /// Count returned by `submit_bounce_io`.
        accepted: u16,
        /// Slice length passed to `submit_bounce_io`.
        requested: usize,
    },
    /// A batch was partially accepted before `drain_pending` encountered an error.
    ///
    /// Every request in `admitted_req_ids` had at least one descriptor accepted
    /// by `submit_bounce_io` and remains live in `active_reqs` (with any
    /// remaining unsubmitted segments of those admitted requests left queued in
    /// FIFO order). Every request from the batch with zero accepted descriptors
    /// was rolled back and removed.
    PartialSubmit {
        /// Logical request IDs that were admitted and remain live.
        admitted_req_ids: Vec<UpstreamReqId>,
        /// Number of descriptors from the new batch accepted before the error.
        accepted_descs: usize,
        /// Number of unsubmitted descriptors retained for admitted requests.
        pending_descs: usize,
        /// Underlying error returned by `drain_pending`.
        cause: SubmitError,
    },
    /// Monotonic request or descriptor ID space was exhausted.
    IdExhausted,
}

impl fmt::Display for UpstreamBlkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingFlushFeature {
                device_id,
                offered_features,
            } => write!(
                f,
                "upstream virtio-blk device {device_id} refused: missing VIRTIO_BLK_F_FLUSH (offered={offered_features:#x})"
            ),
            Self::UnsupportedSectorSize { sector_size } => {
                write!(f, "unsupported upstream sector size: {sector_size}")
            }
            Self::InvalidCapacity => f.write_str("upstream device capacity must be nonzero"),
            Self::InvalidConfig(msg) => write!(f, "invalid upstream blk config: {msg}"),
            Self::DeviceFailed(reason) => write!(f, "upstream blk device failed: {reason:?}"),
            Self::EmptyBatch => f.write_str("batch request slice must not be empty"),
            Self::EmptySegments => f.write_str("read/write request must contain at least one segment"),
            Self::TooManySegments { count, max } => {
                write!(f, "scatter-gather segment count {count} exceeds limit {max}")
            }
            Self::InvalidSegmentLength { index, len } => {
                write!(f, "segment {index} has invalid length {len} (expected nonzero multiple of 512)")
            }
            Self::BounceBufferOutOfBounds {
                index,
                buf_offset,
                len,
                staging_len,
            } => write!(
                f,
                "segment {index} range [{buf_offset}, +{len}) exceeds bounce staging length {staging_len}"
            ),
            Self::BounceBufferOverlap {
                existing_kind,
                existing_gpa,
                existing_len,
                new_kind,
                new_gpa,
                new_len,
            } => write!(
                f,
                "bounce buffer overlap: {new_kind:?} [{new_gpa:#x}, +{new_len}) conflicts with {existing_kind:?} [{existing_gpa:#x}, +{existing_len})"
            ),
            Self::OutOfRange {
                start_sector,
                sector_count,
                capacity_sectors,
            } => write!(
                f,
                "sector range [{start_sector}, +{sector_count}) exceeds capacity {capacity_sectors}"
            ),
            Self::QueueFull { needed, available } => {
                write!(f, "upstream queue full: need {needed} descriptor slots, {available} free")
            }
            Self::Frame(err) => write!(f, "frame bounce I/O error: {err}"),
            Self::UnexpectedSubmitCount {
                accepted,
                requested,
            } => write!(
                f,
                "submit_bounce_io returned accepted={accepted} > requested={requested}"
            ),
            Self::PartialSubmit {
                admitted_req_ids,
                accepted_descs,
                pending_descs,
                cause,
            } => write!(
                f,
                "partial batch submit ({} admitted reqs, {accepted_descs} accepted, {pending_descs} pending): {cause}",
                admitted_req_ids.len()
            ),
            Self::IdExhausted => f.write_str("upstream request or descriptor ID space exhausted"),
        }
    }
}

impl core::error::Error for UpstreamBlkError {}

#[derive(Clone, Copy, Debug)]
struct StagingInterval {
    kind: BlkReqKind,
    gpa: u64,
    len: u32,
}

impl StagingInterval {
    const fn end(self) -> u64 {
        self.gpa + self.len as u64
    }

    const fn conflicts_with(self, other: Self) -> bool {
        if self.len == 0 || other.len == 0 {
            return false;
        }
        let is_read_involved =
            matches!(self.kind, BlkReqKind::Read) || matches!(other.kind, BlkReqKind::Read);
        is_read_involved && self.gpa < other.end() && other.gpa < self.end()
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingDesc {
    req_id: UpstreamReqId,
    kind: BlkReqKind,
    desc: BounceIoDesc,
}

#[derive(Clone, Copy, Debug)]
struct InFlightDesc {
    req_id: UpstreamReqId,
    kind: BlkReqKind,
    buf_gpa: u64,
    expected_len: u32,
}

#[derive(Clone, Copy, Debug)]
struct ActiveReq {
    kind: BlkReqKind,
    remaining_segments: usize,
    total_bytes: u64,
    result: UpstreamResult,
    raw_status: Option<HvStatus>,
}

/// Upstream `virtio-blk` driver over `P0Frame` bounce I/O.
#[derive(Debug)]
pub struct UpstreamBlkDriver {
    config: UpstreamBlkConfig,
    negotiated_features: u64,
    state: DeviceState,
    next_req_id: u64,
    next_desc_seq: u64,
    pending_descs: VecDeque<PendingDesc>,
    in_flight_descs: BTreeMap<u64, InFlightDesc>,
    active_reqs: BTreeMap<UpstreamReqId, ActiveReq>,
    stats: UpstreamBlkStats,
}

impl UpstreamBlkDriver {
    /// Attaches to an upstream `virtio-blk` device described by `config`.
    ///
    /// Strictly refuses any device that does not offer [`VIRTIO_BLK_F_FLUSH`]
    /// (design §7.1), has a sector size other than 512 bytes, has zero
    /// capacity, or specifies zero queue/batch/segment limits.
    pub fn attach(config: UpstreamBlkConfig) -> Result<Self, UpstreamBlkError> {
        config.validate()?;
        Ok(Self {
            config,
            // Negotiate only `VIRTIO_BLK_F_FLUSH`; explicitly omit `VIRTIO_BLK_F_CONFIG_WCE`.
            negotiated_features: REQUIRED_UPSTREAM_BLK_FEATURES,
            state: DeviceState::Ready,
            next_req_id: 1,
            next_desc_seq: 1,
            pending_descs: VecDeque::new(),
            in_flight_descs: BTreeMap::new(),
            active_reqs: BTreeMap::new(),
            stats: UpstreamBlkStats::default(),
        })
    }

    /// Returns the attached upstream device selector.
    pub const fn device_id(&self) -> u16 {
        self.config.device_id
    }

    /// Returns the device configuration.
    pub const fn config(&self) -> UpstreamBlkConfig {
        self.config
    }

    /// Returns the negotiated feature mask (always includes
    /// [`VIRTIO_BLK_F_FLUSH`] and excludes [`VIRTIO_BLK_F_CONFIG_WCE`]).
    pub const fn negotiated_features(&self) -> u64 {
        self.negotiated_features
    }

    /// Returns the device capacity in 512-byte sectors.
    pub const fn capacity_sectors(&self) -> u64 {
        self.config.capacity_sectors
    }

    /// Returns the validated logical sector size in bytes (`512`).
    pub const fn sector_size(&self) -> u32 {
        self.config.sector_size
    }

    /// Returns the current [`DeviceState`].
    pub const fn state(&self) -> DeviceState {
        self.state
    }

    /// Returns cumulative driver statistics.
    pub const fn stats(&self) -> UpstreamBlkStats {
        self.stats
    }

    /// Returns the total number of active logical requests (queued or in flight).
    pub fn active_request_count(&self) -> usize {
        self.active_reqs.len()
    }

    /// Returns `true` if `desc_id` is currently tracked in flight as part of
    /// logical request `req_id`.
    #[must_use]
    pub fn desc_belongs_to_req(&self, desc_id: u64, req_id: UpstreamReqId) -> bool {
        self.in_flight_descs
            .get(&desc_id)
            .is_some_and(|entry| entry.req_id == req_id)
    }

    /// Returns the number of descriptors queued locally awaiting bounce ring space.
    pub fn pending_submit_count(&self) -> usize {
        self.pending_descs.len()
    }

    /// Returns the number of descriptors accepted by `submit_bounce_io` and
    /// awaiting completion.
    pub fn in_flight_desc_count(&self) -> usize {
        self.in_flight_descs.len()
    }

    /// Returns the number of active logical `Read` requests.
    pub fn in_flight_read_count(&self) -> usize {
        self.active_reqs
            .values()
            .filter(|r| r.kind == BlkReqKind::Read)
            .count()
    }

    /// Returns the number of active logical `Write` requests.
    pub fn in_flight_write_count(&self) -> usize {
        self.active_reqs
            .values()
            .filter(|r| r.kind == BlkReqKind::Write)
            .count()
    }

    /// Returns the number of active logical `Flush` requests.
    pub fn in_flight_flush_count(&self) -> usize {
        self.active_reqs
            .values()
            .filter(|r| r.kind == BlkReqKind::Flush)
            .count()
    }

    /// Marks the device as failed so subsequent submissions are rejected until
    /// [`Self::reset`] is called.
    pub fn mark_failed(&mut self, reason: DeviceFailureReason) {
        self.state = DeviceState::Failed(reason);
    }

    /// Resets the device back to [`DeviceState::Ready`], aborting all queued
    /// and in-flight requests with synthetic [`UpstreamResult::IoError`]
    /// completions.
    ///
    /// Monotonic request and descriptor ID counters are **preserved** across
    /// reset so any late completion from before reset is safely classified as
    /// unmatched instead of colliding with a post-reset request.
    pub fn reset(&mut self) -> Vec<UpstreamBlkCompletion> {
        self.stats.resets = self.stats.resets.saturating_add(1);
        self.pending_descs.clear();
        self.in_flight_descs.clear();
        let drained = core::mem::take(&mut self.active_reqs);
        let mut aborted = Vec::with_capacity(drained.len());
        for (req_id, req) in drained {
            self.stats.completed_ioerr = self.stats.completed_ioerr.saturating_add(1);
            aborted.push(UpstreamBlkCompletion {
                req_id,
                device_id: self.config.device_id,
                kind: req.kind,
                result: UpstreamResult::IoError,
                bytes_done: 0,
                raw_status: None,
            });
        }
        self.state = DeviceState::Ready;
        aborted
    }

    /// Submits a single single- or multi-segment scatter-gather read request.
    pub fn submit_read<F: P0Frame>(
        &mut self,
        frame: &mut F,
        start_sector: u64,
        segments: &[SgSegment],
    ) -> Result<UpstreamReqId, UpstreamBlkError> {
        let ids = self.submit_batch(
            frame,
            &[UpstreamBlkReq::Read {
                start_sector,
                segments,
            }],
        )?;
        Ok(ids[0])
    }

    /// Submits a single single- or multi-segment scatter-gather write request.
    pub fn submit_write<F: P0Frame>(
        &mut self,
        frame: &mut F,
        start_sector: u64,
        segments: &[SgSegment],
    ) -> Result<UpstreamReqId, UpstreamBlkError> {
        let ids = self.submit_batch(
            frame,
            &[UpstreamBlkReq::Write {
                start_sector,
                segments,
            }],
        )?;
        Ok(ids[0])
    }

    /// Submits a `VIRTIO_BLK_T_FLUSH` barrier.
    pub fn submit_flush<F: P0Frame>(
        &mut self,
        frame: &mut F,
    ) -> Result<UpstreamReqId, UpstreamBlkError> {
        let ids = self.submit_batch(frame, &[UpstreamBlkReq::Flush])?;
        Ok(ids[0])
    }

    /// Validates and submits a batch of read, write, and flush requests in
    /// strict FIFO order over the bounce I/O ring.
    ///
    /// Validation is all-or-nothing: if any request fails validation or exceeds
    /// queue capacity, no state is mutated and nothing is submitted. If the
    /// bounce ring accepts only a prefix, the remaining descriptors stay queued
    /// in strict FIFO order for [`Self::drain_pending`] so a later `FLUSH`
    /// never bypasses unsubmitted write segments.
    pub fn submit_batch<F: P0Frame>(
        &mut self,
        frame: &mut F,
        requests: &[UpstreamBlkReq<'_>],
    ) -> Result<Vec<UpstreamReqId>, UpstreamBlkError> {
        self.ensure_ready()?;
        if requests.is_empty() {
            return Err(UpstreamBlkError::EmptyBatch);
        }

        let staging_range = frame.bounce_staging_range();
        let staging_view_len = frame.bounce_staging_view().len() as u64;
        let effective_staging_len = staging_range.len.min(staging_view_len);

        // Phase 1: Validate every request and plan descriptors without mutating state.
        let mut total_descs = 0usize;
        let mut planned_intervals = Vec::new();
        let mut req_desc_counts = Vec::with_capacity(requests.len());
        for req in requests {
            let count = self.validate_req(
                *req,
                staging_range,
                effective_staging_len,
                &mut planned_intervals,
            )?;
            req_desc_counts.push(count);
            total_descs = total_descs
                .checked_add(count)
                .ok_or(UpstreamBlkError::QueueFull {
                    needed: usize::MAX,
                    available: 0,
                })?;
        }

        check_no_staging_overlaps(
            &self.pending_descs,
            &self.in_flight_descs,
            &planned_intervals,
        )?;

        let tracked = self.pending_descs.len() + self.in_flight_descs.len();
        let available = self.config.max_in_flight_descs.saturating_sub(tracked);
        if total_descs > available {
            return Err(UpstreamBlkError::QueueFull {
                needed: total_descs,
                available,
            });
        }

        // Verify monotonic ID space will not overflow before committing anything.
        let req_count = requests.len() as u64;
        if self.next_req_id.checked_add(req_count).is_none() {
            return Err(UpstreamBlkError::IdExhausted);
        }
        let desc_count = total_descs as u64;
        let next_seq_end = self
            .next_desc_seq
            .checked_add(desc_count)
            .ok_or(UpstreamBlkError::IdExhausted)?;
        if next_seq_end > DESC_SEQ_MASK + 1 {
            return Err(UpstreamBlkError::IdExhausted);
        }

        // Phase 2: Build and ABI-validate every descriptor before mutating driver state.
        let saved_next_req_id = self.next_req_id;
        let saved_next_desc_seq = self.next_desc_seq;

        let mut req_ids = Vec::with_capacity(requests.len());
        let mut staged_reqs = Vec::with_capacity(requests.len());
        let mut staged_descs = Vec::with_capacity(total_descs);

        let build_result: Result<(), UpstreamBlkError> = (|| {
            for req in requests {
                let req_id = UpstreamReqId(self.next_req_id);
                self.next_req_id += 1;
                req_ids.push(req_id);

                match *req {
                    UpstreamBlkReq::Read {
                        start_sector,
                        segments,
                    } => {
                        let total_bytes = self.build_rw_descs(
                            req_id,
                            BlkReqKind::Read,
                            BounceIoOp::Read,
                            start_sector,
                            segments,
                            staging_range,
                            &mut staged_descs,
                        )?;
                        staged_reqs.push((
                            req_id,
                            ActiveReq {
                                kind: BlkReqKind::Read,
                                remaining_segments: segments.len(),
                                total_bytes,
                                result: UpstreamResult::Ok,
                                raw_status: Some(HvStatus::Ok),
                            },
                        ));
                    }
                    UpstreamBlkReq::Write {
                        start_sector,
                        segments,
                    } => {
                        let total_bytes = self.build_rw_descs(
                            req_id,
                            BlkReqKind::Write,
                            BounceIoOp::Write,
                            start_sector,
                            segments,
                            staging_range,
                            &mut staged_descs,
                        )?;
                        staged_reqs.push((
                            req_id,
                            ActiveReq {
                                kind: BlkReqKind::Write,
                                remaining_segments: segments.len(),
                                total_bytes,
                                result: UpstreamResult::Ok,
                                raw_status: Some(HvStatus::Ok),
                            },
                        ));
                    }
                    UpstreamBlkReq::Flush => {
                        let desc_id = self.alloc_desc_id();
                        let desc = BounceIoDesc {
                            req_id: desc_id,
                            buf_gpa: 0,
                            lba: 0,
                            op: BounceIoOp::Flush.as_u16(),
                            device_id: self.config.device_id,
                            len: 0,
                            flags: 0,
                            reserved: 0,
                        };
                        staging_range
                            .validate_desc(&desc)
                            .map_err(UpstreamBlkError::Frame)?;
                        staged_descs.push(PendingDesc {
                            req_id,
                            kind: BlkReqKind::Flush,
                            desc,
                        });
                        staged_reqs.push((
                            req_id,
                            ActiveReq {
                                kind: BlkReqKind::Flush,
                                remaining_segments: 1,
                                total_bytes: 0,
                                result: UpstreamResult::Ok,
                                raw_status: Some(HvStatus::Ok),
                            },
                        ));
                    }
                }
            }
            Ok(())
        })();

        if let Err(err) = build_result {
            self.next_req_id = saved_next_req_id;
            self.next_desc_seq = saved_next_desc_seq;
            return Err(err);
        }

        let prior_pending_len = self.pending_descs.len();
        for (req_id, active) in staged_reqs {
            self.active_reqs.insert(req_id, active);
        }
        self.pending_descs.extend(staged_descs);

        // Phase 3: Attempt to flush queued descriptors to `submit_bounce_io`.
        let (accepted_total, drain_err) = self.drain_pending_inner(frame);
        let Some(cause) = drain_err else {
            return Ok(req_ids);
        };

        let new_accepted = accepted_total.saturating_sub(prior_pending_len);
        if new_accepted == 0 {
            // Nothing from the new batch was accepted (even if older queued
            // descriptors were accepted before the error): roll back the new
            // batch completely so zero orphaned requests remain.
            for _ in 0..total_descs {
                self.pending_descs.pop_back();
            }
            for req_id in req_ids {
                self.active_reqs.remove(&req_id);
            }
            self.next_req_id = saved_next_req_id;
            self.next_desc_seq = saved_next_desc_seq;
            return Err(cause.into_error());
        }

        // At least one descriptor from the new batch was accepted by `cvm-hv`.
        // Keep every request that has >= 1 accepted descriptor (leaving any
        // remaining unsubmitted segments of that same request queued in FIFO
        // order), and roll back every completely unsubmitted request.
        let mut admitted_req_ids = Vec::new();
        let mut unadmitted_descs = 0usize;
        let mut cursor = 0usize;
        for (req_id, count) in req_ids.into_iter().zip(req_desc_counts) {
            if cursor < new_accepted {
                admitted_req_ids.push(req_id);
            } else {
                unadmitted_descs += count;
                self.active_reqs.remove(&req_id);
            }
            cursor += count;
        }
        for _ in 0..unadmitted_descs {
            self.pending_descs.pop_back();
        }
        let pending_descs = total_descs - new_accepted - unadmitted_descs;

        Err(UpstreamBlkError::PartialSubmit {
            admitted_req_ids,
            accepted_descs: new_accepted,
            pending_descs,
            cause,
        })
    }

    /// Submits as many queued descriptors as `frame.submit_bounce_io` accepts,
    /// in strict FIFO order and bounded by `max_batch_descs` per call.
    ///
    /// Returns the number of descriptors accepted during this call.
    pub fn drain_pending<F: P0Frame>(&mut self, frame: &mut F) -> Result<usize, UpstreamBlkError> {
        self.ensure_ready()?;
        let (accepted, err) = self.drain_pending_inner(frame);
        match err {
            None => Ok(accepted),
            Some(cause) => Err(cause.into_error()),
        }
    }

    fn drain_pending_inner<F: P0Frame>(&mut self, frame: &mut F) -> (usize, Option<SubmitError>) {
        let mut total_accepted = 0usize;
        let mut batch = Vec::new();

        while !self.pending_descs.is_empty() {
            let chunk_len = self.pending_descs.len().min(self.config.max_batch_descs);
            batch.clear();
            batch.reserve(chunk_len);
            for item in self.pending_descs.iter().take(chunk_len) {
                batch.push(item.desc);
            }

            let accepted_u16 = match frame.submit_bounce_io(&batch) {
                Ok(n) => n,
                Err(err) => return (total_accepted, Some(SubmitError::Frame(err))),
            };
            let accepted = usize::from(accepted_u16);
            if accepted > chunk_len {
                let reason = DeviceFailureReason::UnexpectedSubmitCount {
                    accepted: accepted_u16,
                    requested: chunk_len,
                };
                self.state = DeviceState::Failed(reason);
                return (
                    total_accepted,
                    Some(SubmitError::UnexpectedSubmitCount {
                        accepted: accepted_u16,
                        requested: chunk_len,
                    }),
                );
            }

            for _ in 0..accepted {
                let entry = self
                    .pending_descs
                    .pop_front()
                    .expect("accepted <= pending_descs.len()");
                self.in_flight_descs.insert(
                    entry.desc.req_id,
                    InFlightDesc {
                        req_id: entry.req_id,
                        kind: entry.kind,
                        buf_gpa: entry.desc.buf_gpa,
                        expected_len: entry.desc.len,
                    },
                );
                match entry.kind {
                    BlkReqKind::Read => {
                        self.stats.submitted_reads = self.stats.submitted_reads.saturating_add(1);
                    }
                    BlkReqKind::Write => {
                        self.stats.submitted_writes = self.stats.submitted_writes.saturating_add(1);
                    }
                    BlkReqKind::Flush => {
                        self.stats.submitted_flushes =
                            self.stats.submitted_flushes.saturating_add(1);
                    }
                }
                self.stats.submitted_descs = self.stats.submitted_descs.saturating_add(1);
            }

            total_accepted += accepted;
            // Ring is full or partially full; preserve strict FIFO order.
            if accepted < chunk_len {
                break;
            }
        }

        (total_accepted, None)
    }

    /// Processes a single [`BounceIoComp`] pulled from `frame.poll_bounce_io`.
    ///
    /// Designed for multi-device setups (e.g., `IO06` / `IO09`) where a shared
    /// dispatcher routes completions across devices without dropping entries
    /// belonging to another device.
    pub fn handle_completion(&mut self, comp: BounceIoComp) -> CompletionMatch {
        let Some(desc_entry) = self.in_flight_descs.remove(&comp.req_id) else {
            return CompletionMatch::Unmatched(comp);
        };

        let (seg_result, seg_status) = self.classify_completion(desc_entry, comp);
        let req = self
            .active_reqs
            .get_mut(&desc_entry.req_id)
            .expect("in_flight_descs entry always has a matching active_reqs entry");

        // Error precedence: IoError > Unsupported > Ok.
        match (req.result, seg_result) {
            (UpstreamResult::IoError, _) => {}
            (_, UpstreamResult::IoError) => {
                req.result = UpstreamResult::IoError;
                req.raw_status = seg_status;
            }
            (UpstreamResult::Ok, UpstreamResult::Unsupported) => {
                req.result = UpstreamResult::Unsupported;
                req.raw_status = seg_status;
            }
            _ => {}
        }

        req.remaining_segments -= 1;
        if req.remaining_segments > 0 {
            return CompletionMatch::PendingSegments {
                req_id: desc_entry.req_id,
                remaining: req.remaining_segments,
            };
        }

        let finished = self
            .active_reqs
            .remove(&desc_entry.req_id)
            .expect("verified present");
        let bytes_done = match finished.result {
            UpstreamResult::Ok => {
                self.stats.completed_ok = self.stats.completed_ok.saturating_add(1);
                finished.total_bytes
            }
            UpstreamResult::IoError => {
                self.stats.completed_ioerr = self.stats.completed_ioerr.saturating_add(1);
                0
            }
            UpstreamResult::Unsupported => {
                self.stats.completed_unsupp = self.stats.completed_unsupp.saturating_add(1);
                0
            }
        };

        CompletionMatch::Completed(UpstreamBlkCompletion {
            req_id: desc_entry.req_id,
            device_id: self.config.device_id,
            kind: finished.kind,
            result: finished.result,
            bytes_done,
            raw_status: finished.raw_status,
        })
    }

    /// Polls up to `max_comps` entries directly from `frame.poll_bounce_io` and
    /// routes them through [`Self::handle_completion`].
    ///
    /// Any unmatched completion is recorded in `stats.stale_completions` and
    /// returned in [`PollCompletions::unexpected`] rather than panicking or
    /// corrupting in-flight requests.
    pub fn poll_completions<F: P0Frame>(
        &mut self,
        frame: &mut F,
        max_comps: usize,
    ) -> Result<PollCompletions, UpstreamBlkError> {
        let mut result = PollCompletions::default();
        if max_comps == 0 {
            return Ok(result);
        }
        let mut buf = alloc::vec![BounceIoComp::default(); max_comps];
        let count = frame
            .poll_bounce_io(&mut buf)
            .map_err(UpstreamBlkError::Frame)?;
        let count = usize::from(count).min(max_comps);

        for &comp in &buf[..count] {
            match self.handle_completion(comp) {
                CompletionMatch::PendingSegments { .. } => {
                    result.pending_segments += 1;
                }
                CompletionMatch::Completed(done) => {
                    result.completed.push(done);
                }
                CompletionMatch::Unmatched(raw) => {
                    self.stats.stale_completions = self.stats.stale_completions.saturating_add(1);
                    result.unexpected.push(raw);
                }
            }
        }
        Ok(result)
    }

    fn ensure_ready(&self) -> Result<(), UpstreamBlkError> {
        match self.state {
            DeviceState::Ready => Ok(()),
            DeviceState::Failed(reason) => Err(UpstreamBlkError::DeviceFailed(reason)),
        }
    }

    fn alloc_desc_id(&mut self) -> u64 {
        let seq = self.next_desc_seq;
        self.next_desc_seq += 1;
        (u64::from(self.config.device_id) << DESC_SEQ_BITS) | seq
    }

    fn classify_completion(
        &mut self,
        desc: InFlightDesc,
        comp: BounceIoComp,
    ) -> (UpstreamResult, Option<HvStatus>) {
        match comp.status_code() {
            Ok(HvStatus::Ok) => {
                if desc.kind == BlkReqKind::Flush {
                    if comp.bytes_done != 0 {
                        self.stats.invalid_completions =
                            self.stats.invalid_completions.saturating_add(1);
                        (UpstreamResult::IoError, Some(HvStatus::Eio))
                    } else {
                        (UpstreamResult::Ok, Some(HvStatus::Ok))
                    }
                } else if comp.bytes_done != desc.expected_len {
                    self.stats.invalid_completions =
                        self.stats.invalid_completions.saturating_add(1);
                    (UpstreamResult::IoError, Some(HvStatus::Eio))
                } else {
                    (UpstreamResult::Ok, Some(HvStatus::Ok))
                }
            }
            Ok(HvStatus::Enosys) => (UpstreamResult::Unsupported, Some(HvStatus::Enosys)),
            Ok(err) => (UpstreamResult::IoError, Some(err)),
            Err(_unknown) => {
                self.stats.invalid_completions = self.stats.invalid_completions.saturating_add(1);
                (UpstreamResult::IoError, None)
            }
        }
    }

    fn validate_req(
        &self,
        req: UpstreamBlkReq<'_>,
        staging_range: frame_api::BounceStagingRange,
        effective_staging_len: u64,
        planned_intervals: &mut Vec<StagingInterval>,
    ) -> Result<usize, UpstreamBlkError> {
        let (kind, start_sector, segments) = match req {
            UpstreamBlkReq::Flush => return Ok(1),
            UpstreamBlkReq::Read {
                start_sector,
                segments,
            } => (BlkReqKind::Read, start_sector, segments),
            UpstreamBlkReq::Write {
                start_sector,
                segments,
            } => (BlkReqKind::Write, start_sector, segments),
        };

        if segments.is_empty() {
            return Err(UpstreamBlkError::EmptySegments);
        }
        if segments.len() > self.config.max_sg_segments {
            return Err(UpstreamBlkError::TooManySegments {
                count: segments.len(),
                max: self.config.max_sg_segments,
            });
        }

        let mut total_sectors = 0u64;
        for (index, seg) in segments.iter().enumerate() {
            if seg.len == 0 || !(seg.len as usize).is_multiple_of(VIRTIO_BLK_SECTOR_SIZE) {
                return Err(UpstreamBlkError::InvalidSegmentLength {
                    index,
                    len: seg.len,
                });
            }
            let off_u64 = seg.buf_offset as u64;
            let len_u64 = u64::from(seg.len);
            let seg_end =
                off_u64
                    .checked_add(len_u64)
                    .ok_or(UpstreamBlkError::BounceBufferOutOfBounds {
                        index,
                        buf_offset: seg.buf_offset,
                        len: seg.len,
                        staging_len: effective_staging_len,
                    })?;
            if seg_end > effective_staging_len {
                return Err(UpstreamBlkError::BounceBufferOutOfBounds {
                    index,
                    buf_offset: seg.buf_offset,
                    len: seg.len,
                    staging_len: effective_staging_len,
                });
            }
            let buf_gpa = staging_range.base.checked_add(off_u64).ok_or(
                UpstreamBlkError::BounceBufferOutOfBounds {
                    index,
                    buf_offset: seg.buf_offset,
                    len: seg.len,
                    staging_len: effective_staging_len,
                },
            )?;
            if !staging_range.contains_range(buf_gpa, len_u64) {
                return Err(UpstreamBlkError::BounceBufferOutOfBounds {
                    index,
                    buf_offset: seg.buf_offset,
                    len: seg.len,
                    staging_len: effective_staging_len,
                });
            }
            planned_intervals.push(StagingInterval {
                kind,
                gpa: buf_gpa,
                len: seg.len,
            });
            total_sectors =
                total_sectors
                    .checked_add(seg.sectors())
                    .ok_or(UpstreamBlkError::OutOfRange {
                        start_sector,
                        sector_count: u64::MAX,
                        capacity_sectors: self.config.capacity_sectors,
                    })?;
        }

        let end_sector =
            start_sector
                .checked_add(total_sectors)
                .ok_or(UpstreamBlkError::OutOfRange {
                    start_sector,
                    sector_count: total_sectors,
                    capacity_sectors: self.config.capacity_sectors,
                })?;
        if end_sector > self.config.capacity_sectors {
            return Err(UpstreamBlkError::OutOfRange {
                start_sector,
                sector_count: total_sectors,
                capacity_sectors: self.config.capacity_sectors,
            });
        }

        Ok(segments.len())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_rw_descs(
        &mut self,
        req_id: UpstreamReqId,
        kind: BlkReqKind,
        op: BounceIoOp,
        start_sector: u64,
        segments: &[SgSegment],
        staging_range: frame_api::BounceStagingRange,
        out: &mut Vec<PendingDesc>,
    ) -> Result<u64, UpstreamBlkError> {
        let mut cursor_sector = start_sector;
        let mut total_bytes = 0u64;

        for seg in segments {
            let desc_id = self.alloc_desc_id();
            let buf_gpa = staging_range.base + (seg.buf_offset as u64);
            let desc = BounceIoDesc {
                req_id: desc_id,
                buf_gpa,
                lba: cursor_sector,
                op: op.as_u16(),
                device_id: self.config.device_id,
                len: seg.len,
                flags: 0,
                reserved: 0,
            };
            staging_range
                .validate_desc(&desc)
                .map_err(UpstreamBlkError::Frame)?;
            out.push(PendingDesc { req_id, kind, desc });
            cursor_sector += seg.sectors();
            total_bytes += u64::from(seg.len);
        }

        Ok(total_bytes)
    }
}

fn check_no_staging_overlaps(
    pending_descs: &VecDeque<PendingDesc>,
    in_flight_descs: &BTreeMap<u64, InFlightDesc>,
    planned: &[StagingInterval],
) -> Result<(), UpstreamBlkError> {
    if planned.is_empty() {
        return Ok(());
    }

    // Check against every pending and in-flight descriptor interval.
    for &new_iv in planned {
        for p in pending_descs {
            let existing = StagingInterval {
                kind: p.kind,
                gpa: p.desc.buf_gpa,
                len: p.desc.len,
            };
            if existing.conflicts_with(new_iv) {
                return Err(UpstreamBlkError::BounceBufferOverlap {
                    existing_kind: existing.kind,
                    existing_gpa: existing.gpa,
                    existing_len: existing.len,
                    new_kind: new_iv.kind,
                    new_gpa: new_iv.gpa,
                    new_len: new_iv.len,
                });
            }
        }
        for inflight in in_flight_descs.values() {
            let existing = StagingInterval {
                kind: inflight.kind,
                gpa: inflight.buf_gpa,
                len: inflight.expected_len,
            };
            if existing.conflicts_with(new_iv) {
                return Err(UpstreamBlkError::BounceBufferOverlap {
                    existing_kind: existing.kind,
                    existing_gpa: existing.gpa,
                    existing_len: existing.len,
                    new_kind: new_iv.kind,
                    new_gpa: new_iv.gpa,
                    new_len: new_iv.len,
                });
            }
        }
    }

    // Check intra-request and cross-request conflicts inside the new batch.
    if planned.len() <= 1 {
        return Ok(());
    }
    let mut sorted = planned.to_vec();
    sorted.sort_unstable_by_key(|iv| iv.gpa);

    let mut max_any: Option<StagingInterval> = None;
    let mut max_read: Option<StagingInterval> = None;
    for cur in sorted {
        let conflict = if matches!(cur.kind, BlkReqKind::Read) {
            max_any.filter(|prev| cur.gpa < prev.end())
        } else {
            max_read.filter(|prev| cur.gpa < prev.end())
        };
        if let Some(existing) = conflict {
            return Err(UpstreamBlkError::BounceBufferOverlap {
                existing_kind: existing.kind,
                existing_gpa: existing.gpa,
                existing_len: existing.len,
                new_kind: cur.kind,
                new_gpa: cur.gpa,
                new_len: cur.len,
            });
        }
        if max_any.is_none_or(|prev| cur.end() > prev.end()) {
            max_any = Some(cur);
        }
        if matches!(cur.kind, BlkReqKind::Read)
            && max_read.is_none_or(|prev| cur.end() > prev.end())
        {
            max_read = Some(cur);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use frame_api::BounceStagingRange;
    use frame_mock::p0_mock::{
        MockP0Frame, DEFAULT_BOUNCE_STAGING_BASE, DEFAULT_BOUNCE_STAGING_LEN,
    };

    use super::*;

    fn test_config(device_id: u16, capacity_sectors: u64) -> UpstreamBlkConfig {
        UpstreamBlkConfig::new(
            device_id,
            VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_CONFIG_WCE,
            capacity_sectors,
        )
    }

    fn make_frame() -> MockP0Frame {
        MockP0Frame::with_arena_size(0, 2, 0x4000).unwrap()
    }

    #[test]
    fn attach_refuses_device_missing_flush_feature() {
        let err = UpstreamBlkDriver::attach(UpstreamBlkConfig::new(0, 0, 1024)).unwrap_err();
        assert_eq!(
            err,
            UpstreamBlkError::MissingFlushFeature {
                device_id: 0,
                offered_features: 0,
            }
        );

        let err_wce_only =
            UpstreamBlkDriver::attach(UpstreamBlkConfig::new(3, VIRTIO_BLK_F_CONFIG_WCE, 1024))
                .unwrap_err();
        assert_eq!(
            err_wce_only,
            UpstreamBlkError::MissingFlushFeature {
                device_id: 3,
                offered_features: VIRTIO_BLK_F_CONFIG_WCE,
            }
        );

        // Device offering both FLUSH and CONFIG_WCE attaches, but CONFIG_WCE is NOT negotiated.
        let driver = UpstreamBlkDriver::attach(test_config(2, 1024)).unwrap();
        assert_eq!(driver.negotiated_features(), VIRTIO_BLK_F_FLUSH);
        assert_eq!(driver.negotiated_features() & VIRTIO_BLK_F_CONFIG_WCE, 0);
        assert_eq!(driver.device_id(), 2);
        assert_eq!(driver.capacity_sectors(), 1024);
        assert_eq!(driver.sector_size(), 512);
        assert_eq!(driver.state(), DeviceState::Ready);
    }

    #[test]
    fn attach_validates_sector_size_capacity_and_limits() {
        let mut bad_sector = test_config(0, 1024);
        bad_sector.sector_size = 4096;
        assert_eq!(
            UpstreamBlkDriver::attach(bad_sector).unwrap_err(),
            UpstreamBlkError::UnsupportedSectorSize { sector_size: 4096 }
        );

        let zero_cap = test_config(0, 0);
        assert_eq!(
            UpstreamBlkDriver::attach(zero_cap).unwrap_err(),
            UpstreamBlkError::InvalidCapacity
        );

        let mut bad_sg = test_config(0, 1024);
        bad_sg.max_sg_segments = 0;
        assert!(matches!(
            UpstreamBlkDriver::attach(bad_sg),
            Err(UpstreamBlkError::InvalidConfig(_))
        ));

        let mut bad_batch = test_config(0, 1024);
        bad_batch.max_batch_descs = 0;
        assert!(matches!(
            UpstreamBlkDriver::attach(bad_batch),
            Err(UpstreamBlkError::InvalidConfig(_))
        ));

        let mut bad_q = test_config(0, 1024);
        bad_q.max_in_flight_descs = 0;
        assert!(matches!(
            UpstreamBlkDriver::attach(bad_q),
            Err(UpstreamBlkError::InvalidConfig(_))
        ));
    }

    #[test]
    fn single_and_multi_segment_read_write_batches() {
        let mut frame = make_frame();
        let mut driver = UpstreamBlkDriver::attach(test_config(1, 128)).unwrap();

        // Populate staging buffer for writes.
        let pat_a = vec![0xA5u8; 4096];
        let pat_b = vec![0x5Au8; 1024];
        frame.bounce_staging_view().write_bytes(0, &pat_a).unwrap();
        frame
            .bounce_staging_view()
            .write_bytes(4096, &pat_b)
            .unwrap();

        // Single-segment read + multi-segment write in one batch.
        let read_segs = [SgSegment::new(8192, 2048)];
        let write_segs = [SgSegment::new(0, 4096), SgSegment::new(4096, 1024)];
        let ids = driver
            .submit_batch(
                &mut frame,
                &[
                    UpstreamBlkReq::Read {
                        start_sector: 4,
                        segments: &read_segs,
                    },
                    UpstreamBlkReq::Write {
                        start_sector: 16,
                        segments: &write_segs,
                    },
                ],
            )
            .unwrap();
        assert_eq!(ids.len(), 2);
        assert_eq!(driver.active_request_count(), 2);
        assert_eq!(driver.in_flight_read_count(), 1);
        assert_eq!(driver.in_flight_write_count(), 1);
        assert_eq!(driver.in_flight_desc_count(), 3);
        assert_eq!(driver.pending_submit_count(), 0);

        let descs = frame.submitted_bounce_io.clone();
        assert_eq!(descs.len(), 3);
        assert_eq!(descs[0].op, BounceIoOp::Read.as_u16());
        assert_eq!(descs[0].device_id, 1);
        assert_eq!(descs[0].lba, 4);
        assert_eq!(descs[0].buf_gpa, DEFAULT_BOUNCE_STAGING_BASE + 8192);
        assert_eq!(descs[0].len, 2048);
        assert_eq!(desc_id_device(descs[0].req_id), 1);

        assert_eq!(descs[1].op, BounceIoOp::Write.as_u16());
        assert_eq!(descs[1].lba, 16);
        assert_eq!(descs[1].buf_gpa, DEFAULT_BOUNCE_STAGING_BASE);
        assert_eq!(descs[1].len, 4096);

        assert_eq!(descs[2].op, BounceIoOp::Write.as_u16());
        assert_eq!(descs[2].lba, 24);
        assert_eq!(descs[2].buf_gpa, DEFAULT_BOUNCE_STAGING_BASE + 4096);
        assert_eq!(descs[2].len, 1024);

        // Complete first segment of write out of order; parent write must NOT complete yet.
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: descs[1].req_id,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 4096,
        });
        let p1 = driver.poll_completions(&mut frame, 8).unwrap();
        assert!(p1.completed.is_empty());
        assert_eq!(p1.pending_segments, 1);
        assert!(p1.unexpected.is_empty());
        assert_eq!(driver.active_request_count(), 2);

        // Complete read + remaining write segment.
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: descs[0].req_id,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 2048,
        });
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: descs[2].req_id,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 1024,
        });
        let p2 = driver.poll_completions(&mut frame, 8).unwrap();
        assert_eq!(p2.completed.len(), 2);
        assert_eq!(p2.completed[0].req_id, ids[0]);
        assert_eq!(p2.completed[0].kind, BlkReqKind::Read);
        assert_eq!(p2.completed[0].result, UpstreamResult::Ok);
        assert_eq!(p2.completed[0].bytes_done, 2048);
        assert_eq!(p2.completed[0].raw_status, Some(HvStatus::Ok));

        assert_eq!(p2.completed[1].req_id, ids[1]);
        assert_eq!(p2.completed[1].kind, BlkReqKind::Write);
        assert_eq!(p2.completed[1].result, UpstreamResult::Ok);
        assert_eq!(p2.completed[1].bytes_done, 5120);
        assert_eq!(driver.active_request_count(), 0);
        assert_eq!(driver.in_flight_desc_count(), 0);
        assert_eq!(driver.stats().submitted_reads, 1);
        assert_eq!(driver.stats().submitted_writes, 2);
        assert_eq!(driver.stats().completed_ok, 2);
    }

    #[test]
    fn flush_ordering_preserved_across_partial_ring_acceptance() {
        let mut frame = make_frame();
        frame.bounce_ring_cap = 2; // Force partial acceptance mid-write before flush.
        let mut driver = UpstreamBlkDriver::attach(test_config(0, 64)).unwrap();

        let segs = [
            SgSegment::new(0, 512),
            SgSegment::new(512, 512),
            SgSegment::new(1024, 512),
        ];
        let ids = driver
            .submit_batch(
                &mut frame,
                &[
                    UpstreamBlkReq::Write {
                        start_sector: 0,
                        segments: &segs,
                    },
                    UpstreamBlkReq::Flush,
                ],
            )
            .unwrap();
        assert_eq!(ids.len(), 2);
        // Only the first 2 write segments fit in the ring; segment 2 and FLUSH stay queued.
        assert_eq!(frame.submitted_bounce_io.len(), 2);
        assert_eq!(frame.submitted_bounce_io[0].op, BounceIoOp::Write.as_u16());
        assert_eq!(frame.submitted_bounce_io[1].op, BounceIoOp::Write.as_u16());
        assert_eq!(driver.in_flight_desc_count(), 2);
        assert_eq!(driver.pending_submit_count(), 2);
        assert_eq!(driver.in_flight_write_count(), 1);
        assert_eq!(driver.in_flight_flush_count(), 1);

        // Even if a second flush arrives while segment 2 is pending, FIFO keeps it behind.
        let flush2 = driver.submit_flush(&mut frame).unwrap();
        assert_eq!(frame.submitted_bounce_io.len(), 2);
        assert_eq!(driver.pending_submit_count(), 3);

        // Free ring slots and drain pending: segment 2 MUST precede both flushes.
        frame.submitted_bounce_io.clear();
        frame.bounce_ring_cap = 8;
        let drained = driver.drain_pending(&mut frame).unwrap();
        assert_eq!(drained, 3);
        assert_eq!(driver.pending_submit_count(), 0);
        assert_eq!(frame.submitted_bounce_io[0].op, BounceIoOp::Write.as_u16());
        assert_eq!(frame.submitted_bounce_io[0].lba, 2);
        assert_eq!(frame.submitted_bounce_io[1].op, BounceIoOp::Flush.as_u16());
        assert_eq!(frame.submitted_bounce_io[1].buf_gpa, 0);
        assert_eq!(frame.submitted_bounce_io[1].len, 0);
        assert_eq!(frame.submitted_bounce_io[1].lba, 0);
        assert_eq!(frame.submitted_bounce_io[2].op, BounceIoOp::Flush.as_u16());

        // Complete flush descriptors and confirm IDs match.
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: frame.submitted_bounce_io[1].req_id,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 0,
        });
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: frame.submitted_bounce_io[2].req_id,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 0,
        });
        let polled = driver.poll_completions(&mut frame, 4).unwrap();
        assert_eq!(polled.completed.len(), 2);
        assert_eq!(polled.completed[0].req_id, ids[1]);
        assert_eq!(polled.completed[0].kind, BlkReqKind::Flush);
        assert_eq!(polled.completed[0].bytes_done, 0);
        assert_eq!(polled.completed[1].req_id, flush2);
        assert_eq!(driver.stats().submitted_flushes, 2);
    }

    #[test]
    fn validates_bounce_bounds_segment_limits_alignment_overlap_and_capacity() {
        let mut frame = make_frame();
        let mut cfg = test_config(0, 16);
        cfg.max_sg_segments = 2;
        cfg.max_in_flight_descs = 3;
        let mut driver = UpstreamBlkDriver::attach(cfg).unwrap();

        // Empty batch.
        assert_eq!(
            driver.submit_batch(&mut frame, &[]),
            Err(UpstreamBlkError::EmptyBatch)
        );

        // Empty segments.
        assert_eq!(
            driver.submit_read(&mut frame, 0, &[]),
            Err(UpstreamBlkError::EmptySegments)
        );

        // Too many segments.
        let three_segs = [
            SgSegment::new(0, 512),
            SgSegment::new(512, 512),
            SgSegment::new(1024, 512),
        ];
        assert_eq!(
            driver.submit_write(&mut frame, 0, &three_segs),
            Err(UpstreamBlkError::TooManySegments { count: 3, max: 2 })
        );

        // Zero and non-sector-aligned segment lengths.
        assert_eq!(
            driver.submit_read(&mut frame, 0, &[SgSegment::new(0, 0)]),
            Err(UpstreamBlkError::InvalidSegmentLength { index: 0, len: 0 })
        );
        assert_eq!(
            driver.submit_write(&mut frame, 0, &[SgSegment::new(0, 513)]),
            Err(UpstreamBlkError::InvalidSegmentLength { index: 0, len: 513 })
        );

        // Bounce-staging bounds and overflow.
        let staging_len = DEFAULT_BOUNCE_STAGING_LEN as usize;
        assert_eq!(
            driver.submit_read(&mut frame, 0, &[SgSegment::new(staging_len, 512)]),
            Err(UpstreamBlkError::BounceBufferOutOfBounds {
                index: 0,
                buf_offset: staging_len,
                len: 512,
                staging_len: DEFAULT_BOUNCE_STAGING_LEN,
            })
        );
        assert_eq!(
            driver.submit_write(&mut frame, 0, &[SgSegment::new(usize::MAX, 512)]),
            Err(UpstreamBlkError::BounceBufferOutOfBounds {
                index: 0,
                buf_offset: usize::MAX,
                len: 512,
                staging_len: DEFAULT_BOUNCE_STAGING_LEN,
            })
        );

        // Out-of-range sectors and sector overflow.
        assert_eq!(
            driver.submit_read(&mut frame, 15, &[SgSegment::new(0, 1024)]),
            Err(UpstreamBlkError::OutOfRange {
                start_sector: 15,
                sector_count: 2,
                capacity_sectors: 16,
            })
        );
        assert_eq!(
            driver.submit_write(&mut frame, u64::MAX, &[SgSegment::new(0, 512)]),
            Err(UpstreamBlkError::OutOfRange {
                start_sector: u64::MAX,
                sector_count: 1,
                capacity_sectors: 16,
            })
        );

        // Overlapping READ segments rejected; duplicate WRITE source slice allowed.
        assert_eq!(
            driver.submit_read(
                &mut frame,
                0,
                &[SgSegment::new(0, 1024), SgSegment::new(512, 512)],
            ),
            Err(UpstreamBlkError::BounceBufferOverlap {
                existing_kind: BlkReqKind::Read,
                existing_gpa: DEFAULT_BOUNCE_STAGING_BASE,
                existing_len: 1024,
                new_kind: BlkReqKind::Read,
                new_gpa: DEFAULT_BOUNCE_STAGING_BASE + 512,
                new_len: 512,
            })
        );
        assert!(driver
            .submit_write(
                &mut frame,
                0,
                &[SgSegment::new(0, 512), SgSegment::new(0, 512)],
            )
            .is_ok());
        assert_eq!(driver.in_flight_desc_count(), 2);

        // Queue capacity check rejects atomic batch exceeding remaining slots.
        assert_eq!(
            driver.submit_write(
                &mut frame,
                2,
                &[SgSegment::new(0, 512), SgSegment::new(512, 512)],
            ),
            Err(UpstreamBlkError::QueueFull {
                needed: 2,
                available: 1,
            })
        );

        // Smaller staging range configured on frame is honored dynamically.
        frame
            .set_bounce_staging(BounceStagingRange::new(0x4000, 1024).unwrap())
            .unwrap();
        assert_eq!(
            driver.submit_read(&mut frame, 0, &[SgSegment::new(512, 1024)]),
            Err(UpstreamBlkError::BounceBufferOutOfBounds {
                index: 0,
                buf_offset: 512,
                len: 1024,
                staging_len: 1024,
            })
        );
    }

    #[test]
    fn error_propagation_precedence_and_short_transfer_rejection() {
        let mut frame = make_frame();
        let mut driver = UpstreamBlkDriver::attach(test_config(0, 64)).unwrap();

        let id_ioerr = driver
            .submit_write(
                &mut frame,
                0,
                &[SgSegment::new(0, 512), SgSegment::new(512, 512)],
            )
            .unwrap();
        let id_unsupp = driver.submit_flush(&mut frame).unwrap();
        let id_short = driver
            .submit_read(&mut frame, 4, &[SgSegment::new(1024, 1024)])
            .unwrap();
        let id_bad_flush = driver.submit_flush(&mut frame).unwrap();
        let id_unknown = driver
            .submit_read(&mut frame, 8, &[SgSegment::new(2048, 512)])
            .unwrap();

        let d = &frame.submitted_bounce_io;
        // Multi-segment write: first segment returns Enosys, second returns Eio => IoError wins.
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: d[0].req_id,
            status: HvStatus::Enosys.as_u32(),
            bytes_done: 0,
        });
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: d[1].req_id,
            status: HvStatus::Eio.as_u32(),
            bytes_done: 0,
        });
        // Flush returning Enosys => Unsupported.
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: d[2].req_id,
            status: HvStatus::Enosys.as_u32(),
            bytes_done: 0,
        });
        // Read returning Ok with short bytes_done => IoError.
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: d[3].req_id,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 512,
        });
        // Flush returning Ok with nonzero bytes_done => IoError.
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: d[4].req_id,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 512,
        });
        // Read returning unknown raw status => IoError with raw_status = None.
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: d[5].req_id,
            status: 9999,
            bytes_done: 0,
        });

        let polled = driver.poll_completions(&mut frame, 16).unwrap();
        assert_eq!(polled.pending_segments, 1);
        assert_eq!(polled.completed.len(), 5);

        assert_eq!(polled.completed[0].req_id, id_ioerr);
        assert_eq!(polled.completed[0].result, UpstreamResult::IoError);
        assert_eq!(polled.completed[0].bytes_done, 0);
        assert_eq!(polled.completed[0].raw_status, Some(HvStatus::Eio));

        assert_eq!(polled.completed[1].req_id, id_unsupp);
        assert_eq!(polled.completed[1].result, UpstreamResult::Unsupported);
        assert_eq!(polled.completed[1].raw_status, Some(HvStatus::Enosys));

        assert_eq!(polled.completed[2].req_id, id_short);
        assert_eq!(polled.completed[2].result, UpstreamResult::IoError);
        assert_eq!(polled.completed[2].bytes_done, 0);

        assert_eq!(polled.completed[3].req_id, id_bad_flush);
        assert_eq!(polled.completed[3].result, UpstreamResult::IoError);

        assert_eq!(polled.completed[4].req_id, id_unknown);
        assert_eq!(polled.completed[4].result, UpstreamResult::IoError);
        assert_eq!(polled.completed[4].raw_status, None);

        assert_eq!(driver.stats().completed_ioerr, 4);
        assert_eq!(driver.stats().completed_unsupp, 1);
        assert_eq!(driver.stats().invalid_completions, 3);
    }

    #[test]
    fn stale_duplicate_and_cross_device_completions_handled_cleanly() {
        let mut frame = make_frame();
        let mut drv0 = UpstreamBlkDriver::attach(test_config(0, 64)).unwrap();
        let mut drv1 = UpstreamBlkDriver::attach(test_config(1, 64)).unwrap();

        let id0 = drv0
            .submit_read(&mut frame, 0, &[SgSegment::new(0, 512)])
            .unwrap();
        let id1 = drv1
            .submit_read(&mut frame, 0, &[SgSegment::new(512, 512)])
            .unwrap();
        let desc0 = frame.submitted_bounce_io[0].req_id;
        let desc1 = frame.submitted_bounce_io[1].req_id;
        assert_ne!(desc0, desc1);
        assert_eq!(desc_id_device(desc0), 0);
        assert_eq!(desc_id_device(desc1), 1);

        // Shared completion dispatcher routes desc1 to drv1 without dropping it.
        let comp1 = BounceIoComp {
            req_id: desc1,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 512,
        };
        assert_eq!(
            drv0.handle_completion(comp1),
            CompletionMatch::Unmatched(comp1)
        );
        match drv1.handle_completion(comp1) {
            CompletionMatch::Completed(done) => {
                assert_eq!(done.req_id, id1);
                assert_eq!(done.device_id, 1);
                assert_eq!(done.result, UpstreamResult::Ok);
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // Complete desc0, then feed a duplicate and a bogus req_id to poll_completions.
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: desc0,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 512,
        });
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: desc0,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 512,
        });
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: 0xDEAD_BEEF,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 0,
        });
        let polled = drv0.poll_completions(&mut frame, 8).unwrap();
        assert_eq!(polled.completed.len(), 1);
        assert_eq!(polled.completed[0].req_id, id0);
        assert_eq!(polled.unexpected.len(), 2);
        assert_eq!(drv0.stats().stale_completions, 2);
    }

    #[test]
    fn device_failure_and_reset_abort_requests_and_preserve_monotonic_ids() {
        let mut frame = make_frame();
        frame.bounce_ring_cap = 1;
        let mut driver = UpstreamBlkDriver::attach(test_config(2, 64)).unwrap();

        let id1 = driver
            .submit_write(&mut frame, 0, &[SgSegment::new(0, 512)])
            .unwrap();
        let old_desc_id = frame.submitted_bounce_io[0].req_id;
        let id2 = driver.submit_flush(&mut frame).unwrap();
        assert_eq!(driver.in_flight_desc_count(), 1);
        assert_eq!(driver.pending_submit_count(), 1);

        // Explicit failure blocks new submissions until reset.
        driver.mark_failed(DeviceFailureReason::Explicit);
        assert_eq!(
            driver.state(),
            DeviceState::Failed(DeviceFailureReason::Explicit)
        );
        assert_eq!(
            driver.submit_flush(&mut frame),
            Err(UpstreamBlkError::DeviceFailed(
                DeviceFailureReason::Explicit
            ))
        );
        assert_eq!(
            driver.drain_pending(&mut frame),
            Err(UpstreamBlkError::DeviceFailed(
                DeviceFailureReason::Explicit
            ))
        );

        // Reset aborts both in-flight and queued requests with IoError.
        let aborted = driver.reset();
        assert_eq!(driver.state(), DeviceState::Ready);
        assert_eq!(driver.active_request_count(), 0);
        assert_eq!(driver.in_flight_desc_count(), 0);
        assert_eq!(driver.pending_submit_count(), 0);
        assert_eq!(driver.stats().resets, 1);
        assert_eq!(aborted.len(), 2);
        assert_eq!(aborted[0].req_id, id1);
        assert_eq!(aborted[0].result, UpstreamResult::IoError);
        assert_eq!(aborted[0].raw_status, None);
        assert_eq!(aborted[1].req_id, id2);
        assert_eq!(aborted[1].result, UpstreamResult::IoError);

        // Post-reset submission gets strictly newer IDs; late pre-reset comp is unmatched.
        frame.submitted_bounce_io.clear();
        frame.bounce_ring_cap = 4;
        let id3 = driver.submit_flush(&mut frame).unwrap();
        let new_desc_id = frame.submitted_bounce_io[0].req_id;
        assert!(id3 > id2);
        assert!(new_desc_id > old_desc_id);

        let stale = BounceIoComp {
            req_id: old_desc_id,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 512,
        };
        assert_eq!(
            driver.handle_completion(stale),
            CompletionMatch::Unmatched(stale)
        );
        assert_eq!(driver.active_request_count(), 1);
    }

    #[test]
    fn unexpected_submit_count_fails_device_cleanly_without_panicking() {
        struct BadSubmitFrame(MockP0Frame);

        impl P0Frame for BadSubmitFrame {
            type ArenaView = <MockP0Frame as P0Frame>::ArenaView;
            type StagingView = <MockP0Frame as P0Frame>::StagingView;

            fn worker_id(&self) -> u16 {
                self.0.worker_id()
            }
            fn agent_count(&self) -> u16 {
                self.0.agent_count()
            }
            fn agent_ids(&self) -> &[u16] {
                self.0.agent_ids()
            }
            fn agent_arena(&self, partition_id: u16) -> Option<&Self::ArenaView> {
                self.0.agent_arena(partition_id)
            }
            fn bounce_staging_range(&self) -> BounceStagingRange {
                self.0.bounce_staging_range()
            }
            fn bounce_staging_view(&self) -> &Self::StagingView {
                self.0.bounce_staging_view()
            }
            fn take_pending_events(&mut self) -> u32 {
                self.0.take_pending_events()
            }
            fn set_poll_active(&mut self, active: bool) {
                self.0.set_poll_active(active)
            }
            fn inject_agent_event(
                &mut self,
                target_partition: u16,
                event_mask: u32,
            ) -> Result<(), FrameError> {
                self.0.inject_agent_event(target_partition, event_mask)
            }
            fn submit_bounce_io(&mut self, _descs: &[BounceIoDesc]) -> Result<u16, FrameError> {
                Ok(99)
            }
            fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError> {
                self.0.poll_bounce_io(out)
            }
            fn poll_snap_commit_acks(
                &mut self,
                out: &mut [hv_abi::SnapCommitAckNotice],
            ) -> Result<u16, FrameError> {
                self.0.poll_snap_commit_acks(out)
            }
            fn request_attestation(
                &mut self,
                req: &hv_abi::AttestationReq,
                resp_buf: &mut [u8],
            ) -> Result<usize, FrameError> {
                self.0.request_attestation(req, resp_buf)
            }
            fn partition_control(
                &mut self,
                target_partition: u16,
                op: hv_abi::PartitionOp,
                arg: Option<&hv_abi::PartitionLoadSpec>,
            ) -> Result<u64, FrameError> {
                self.0.partition_control(target_partition, op, arg)
            }
            #[cfg(feature = "test-console")]
            fn console_write(
                &mut self,
                agent_partition: u16,
                bytes: &[u8],
            ) -> Result<(), FrameError> {
                self.0.console_write(agent_partition, bytes)
            }
            fn arm_timer(&mut self, deadline_ns: u64) {
                self.0.arm_timer(deadline_ns)
            }
            fn poll_or_halt(&mut self) {
                self.0.poll_or_halt()
            }
            fn monotonic_ns(&self) -> u64 {
                self.0.monotonic_ns()
            }
        }

        let mut frame = BadSubmitFrame(make_frame());
        let mut driver = UpstreamBlkDriver::attach(test_config(0, 64)).unwrap();
        let err = driver.submit_flush(&mut frame).unwrap_err();
        assert_eq!(
            err,
            UpstreamBlkError::UnexpectedSubmitCount {
                accepted: 99,
                requested: 1,
            }
        );
        assert_eq!(
            driver.state(),
            DeviceState::Failed(DeviceFailureReason::UnexpectedSubmitCount {
                accepted: 99,
                requested: 1,
            })
        );
    }

    #[test]
    fn submit_error_rolls_back_batch_atomically() {
        struct FailSubmitFrame(MockP0Frame);

        impl P0Frame for FailSubmitFrame {
            type ArenaView = <MockP0Frame as P0Frame>::ArenaView;
            type StagingView = <MockP0Frame as P0Frame>::StagingView;

            fn worker_id(&self) -> u16 {
                self.0.worker_id()
            }
            fn agent_count(&self) -> u16 {
                self.0.agent_count()
            }
            fn agent_ids(&self) -> &[u16] {
                self.0.agent_ids()
            }
            fn agent_arena(&self, partition_id: u16) -> Option<&Self::ArenaView> {
                self.0.agent_arena(partition_id)
            }
            fn bounce_staging_range(&self) -> BounceStagingRange {
                self.0.bounce_staging_range()
            }
            fn bounce_staging_view(&self) -> &Self::StagingView {
                self.0.bounce_staging_view()
            }
            fn take_pending_events(&mut self) -> u32 {
                self.0.take_pending_events()
            }
            fn set_poll_active(&mut self, active: bool) {
                self.0.set_poll_active(active)
            }
            fn inject_agent_event(
                &mut self,
                target_partition: u16,
                event_mask: u32,
            ) -> Result<(), FrameError> {
                self.0.inject_agent_event(target_partition, event_mask)
            }
            fn submit_bounce_io(&mut self, _descs: &[BounceIoDesc]) -> Result<u16, FrameError> {
                Err(FrameError::Hypercall(HvStatus::Eio))
            }
            fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError> {
                self.0.poll_bounce_io(out)
            }
            fn poll_snap_commit_acks(
                &mut self,
                out: &mut [hv_abi::SnapCommitAckNotice],
            ) -> Result<u16, FrameError> {
                self.0.poll_snap_commit_acks(out)
            }
            fn request_attestation(
                &mut self,
                req: &hv_abi::AttestationReq,
                resp_buf: &mut [u8],
            ) -> Result<usize, FrameError> {
                self.0.request_attestation(req, resp_buf)
            }
            fn partition_control(
                &mut self,
                target_partition: u16,
                op: hv_abi::PartitionOp,
                arg: Option<&hv_abi::PartitionLoadSpec>,
            ) -> Result<u64, FrameError> {
                self.0.partition_control(target_partition, op, arg)
            }
            #[cfg(feature = "test-console")]
            fn console_write(
                &mut self,
                agent_partition: u16,
                bytes: &[u8],
            ) -> Result<(), FrameError> {
                self.0.console_write(agent_partition, bytes)
            }
            fn arm_timer(&mut self, deadline_ns: u64) {
                self.0.arm_timer(deadline_ns)
            }
            fn poll_or_halt(&mut self) {
                self.0.poll_or_halt()
            }
            fn monotonic_ns(&self) -> u64 {
                self.0.monotonic_ns()
            }
        }

        let mut frame = FailSubmitFrame(make_frame());
        let mut driver = UpstreamBlkDriver::attach(test_config(0, 64)).unwrap();
        let segs = [SgSegment::new(0, 512), SgSegment::new(512, 512)];
        let err = driver
            .submit_batch(
                &mut frame,
                &[
                    UpstreamBlkReq::Write {
                        start_sector: 0,
                        segments: &segs,
                    },
                    UpstreamBlkReq::Flush,
                ],
            )
            .unwrap_err();
        assert_eq!(
            err,
            UpstreamBlkError::Frame(FrameError::Hypercall(HvStatus::Eio))
        );
        assert_eq!(driver.active_request_count(), 0);
        assert_eq!(driver.pending_submit_count(), 0);
        assert_eq!(driver.in_flight_desc_count(), 0);
        assert_eq!(driver.stats().submitted_descs, 0);
    }

    #[test]
    fn drain_pending_chunks_by_max_batch_descs() {
        let mut frame = make_frame();
        frame.bounce_ring_cap = 16;
        let mut cfg = test_config(0, 64);
        cfg.max_batch_descs = 2;
        let mut driver = UpstreamBlkDriver::attach(cfg).unwrap();

        let segs = [
            SgSegment::new(0, 512),
            SgSegment::new(512, 512),
            SgSegment::new(1024, 512),
            SgSegment::new(1536, 512),
            SgSegment::new(2048, 512),
        ];
        driver.submit_write(&mut frame, 0, &segs).unwrap();
        assert_eq!(driver.pending_submit_count(), 0);
        assert_eq!(driver.in_flight_desc_count(), 5);
        assert_eq!(frame.submitted_bounce_io.len(), 5);
        for (i, desc) in frame.submitted_bounce_io.iter().enumerate() {
            assert_eq!(desc.lba, i as u64);
        }
    }

    struct ScriptedSubmitFrame {
        inner: MockP0Frame,
        calls: usize,
        fail_on_call: usize,
        fail_err: FrameError,
    }

    impl ScriptedSubmitFrame {
        fn new(inner: MockP0Frame, fail_on_call: usize, fail_err: FrameError) -> Self {
            Self {
                inner,
                calls: 0,
                fail_on_call,
                fail_err,
            }
        }
    }

    impl P0Frame for ScriptedSubmitFrame {
        type ArenaView = <MockP0Frame as P0Frame>::ArenaView;
        type StagingView = <MockP0Frame as P0Frame>::StagingView;

        fn worker_id(&self) -> u16 {
            self.inner.worker_id()
        }
        fn agent_count(&self) -> u16 {
            self.inner.agent_count()
        }
        fn agent_ids(&self) -> &[u16] {
            self.inner.agent_ids()
        }
        fn agent_arena(&self, partition_id: u16) -> Option<&Self::ArenaView> {
            self.inner.agent_arena(partition_id)
        }
        fn bounce_staging_range(&self) -> BounceStagingRange {
            self.inner.bounce_staging_range()
        }
        fn bounce_staging_view(&self) -> &Self::StagingView {
            self.inner.bounce_staging_view()
        }
        fn take_pending_events(&mut self) -> u32 {
            self.inner.take_pending_events()
        }
        fn set_poll_active(&mut self, active: bool) {
            self.inner.set_poll_active(active)
        }
        fn inject_agent_event(
            &mut self,
            target_partition: u16,
            event_mask: u32,
        ) -> Result<(), FrameError> {
            self.inner.inject_agent_event(target_partition, event_mask)
        }
        fn submit_bounce_io(&mut self, descs: &[BounceIoDesc]) -> Result<u16, FrameError> {
            let call_idx = self.calls;
            self.calls += 1;
            if call_idx == self.fail_on_call {
                return Err(self.fail_err);
            }
            self.inner.submit_bounce_io(descs)
        }
        fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError> {
            self.inner.poll_bounce_io(out)
        }
        fn poll_snap_commit_acks(
            &mut self,
            out: &mut [hv_abi::SnapCommitAckNotice],
        ) -> Result<u16, FrameError> {
            self.inner.poll_snap_commit_acks(out)
        }
        fn request_attestation(
            &mut self,
            req: &hv_abi::AttestationReq,
            resp_buf: &mut [u8],
        ) -> Result<usize, FrameError> {
            self.inner.request_attestation(req, resp_buf)
        }
        fn partition_control(
            &mut self,
            target_partition: u16,
            op: hv_abi::PartitionOp,
            arg: Option<&hv_abi::PartitionLoadSpec>,
        ) -> Result<u64, FrameError> {
            self.inner.partition_control(target_partition, op, arg)
        }
        #[cfg(feature = "test-console")]
        fn console_write(&mut self, agent_partition: u16, bytes: &[u8]) -> Result<(), FrameError> {
            self.inner.console_write(agent_partition, bytes)
        }
        fn arm_timer(&mut self, deadline_ns: u64) {
            self.inner.arm_timer(deadline_ns)
        }
        fn poll_or_halt(&mut self) {
            self.inner.poll_or_halt()
        }
        fn monotonic_ns(&self) -> u64 {
            self.inner.monotonic_ns()
        }
    }

    #[test]
    fn drain_error_after_older_pending_accepted_rolls_back_new_batch() {
        let mut inner = make_frame();
        inner.bounce_ring_cap = 0; // Leave 2 older descriptors queued.
        let mut cfg = test_config(0, 64);
        cfg.max_batch_descs = 2;
        let mut driver = UpstreamBlkDriver::attach(cfg).unwrap();

        let old_segs = [SgSegment::new(0, 512), SgSegment::new(512, 512)];
        let old_id = driver.submit_write(&mut inner, 0, &old_segs).unwrap();
        assert_eq!(driver.pending_submit_count(), 2);
        assert_eq!(driver.in_flight_desc_count(), 0);

        // Now accept the 2 older descriptors on call 0, then fail call 1 (new batch).
        inner.bounce_ring_cap = 16;
        let mut frame = ScriptedSubmitFrame::new(inner, 1, FrameError::Hypercall(HvStatus::Eio));

        let new_segs = [SgSegment::new(1024, 512), SgSegment::new(1536, 512)];
        let err = driver
            .submit_batch(
                &mut frame,
                &[
                    UpstreamBlkReq::Read {
                        start_sector: 4,
                        segments: &new_segs,
                    },
                    UpstreamBlkReq::Flush,
                ],
            )
            .unwrap_err();
        assert_eq!(
            err,
            UpstreamBlkError::Frame(FrameError::Hypercall(HvStatus::Eio))
        );

        // Older request is now in flight; the entire new batch was rolled back cleanly.
        assert_eq!(driver.active_request_count(), 1);
        assert_eq!(driver.in_flight_desc_count(), 2);
        assert_eq!(driver.pending_submit_count(), 0);
        assert_eq!(driver.stats().submitted_descs, 2);

        // Completing the older write works and frees its ID; a new Read at [1024, +1024) succeeds.
        for desc in &frame.inner.submitted_bounce_io {
            frame.inner.bounce_completions.push_back(BounceIoComp {
                req_id: desc.req_id,
                status: HvStatus::Ok.as_u32(),
                bytes_done: 512,
            });
        }
        let polled = driver.poll_completions(&mut frame.inner, 4).unwrap();
        assert_eq!(polled.completed.len(), 1);
        assert_eq!(polled.completed[0].req_id, old_id);
        assert!(driver.submit_read(&mut frame.inner, 4, &new_segs).is_ok());
    }

    #[test]
    fn drain_error_after_partial_new_batch_reports_admitted_ids_and_drops_unsubmitted() {
        let mut inner = make_frame();
        inner.bounce_ring_cap = 16;
        let mut cfg = test_config(0, 64);
        cfg.max_batch_descs = 2;
        let mut driver = UpstreamBlkDriver::attach(cfg).unwrap();

        // Call 0 accepts chunk 0 (first 2 descriptors of reqA); call 1 fails before
        // reqA's 3rd descriptor and reqB's descriptor.
        let mut frame = ScriptedSubmitFrame::new(inner, 1, FrameError::Hypercall(HvStatus::Eio));
        let req_a_segs = [
            SgSegment::new(0, 512),
            SgSegment::new(512, 512),
            SgSegment::new(1024, 512),
        ];
        let req_b_segs = [SgSegment::new(2048, 512)];
        let err = driver
            .submit_batch(
                &mut frame,
                &[
                    UpstreamBlkReq::Read {
                        start_sector: 0,
                        segments: &req_a_segs,
                    },
                    UpstreamBlkReq::Read {
                        start_sector: 8,
                        segments: &req_b_segs,
                    },
                ],
            )
            .unwrap_err();

        let admitted_id = match err {
            UpstreamBlkError::PartialSubmit {
                admitted_req_ids,
                accepted_descs,
                pending_descs,
                cause,
            } => {
                assert_eq!(admitted_req_ids.len(), 1);
                assert_eq!(accepted_descs, 2);
                assert_eq!(pending_descs, 1);
                assert_eq!(
                    cause,
                    SubmitError::Frame(FrameError::Hypercall(HvStatus::Eio))
                );
                admitted_req_ids[0]
            }
            other => panic!("expected PartialSubmit, got {other:?}"),
        };

        // reqA stays live with 2 in-flight + 1 pending; reqB was rolled back completely.
        assert_eq!(driver.active_request_count(), 1);
        assert_eq!(driver.in_flight_desc_count(), 2);
        assert_eq!(driver.pending_submit_count(), 1);

        // reqB's staging range [2048, +512) was released and can be reused immediately;
        // submitting on the healthy inner frame also drains reqA's queued 3rd segment.
        assert!(driver
            .submit_read(&mut frame.inner, 12, &req_b_segs)
            .is_ok());
        assert_eq!(driver.pending_submit_count(), 0);
        assert_eq!(driver.in_flight_desc_count(), 4);
        for desc in &frame.inner.submitted_bounce_io[..3] {
            frame.inner.bounce_completions.push_back(BounceIoComp {
                req_id: desc.req_id,
                status: HvStatus::Ok.as_u32(),
                bytes_done: 512,
            });
        }
        let polled = driver.poll_completions(&mut frame.inner, 4).unwrap();
        assert_eq!(polled.completed.len(), 1);
        assert_eq!(polled.completed[0].req_id, admitted_id);
        assert_eq!(polled.completed[0].bytes_done, 1536);
    }

    #[test]
    fn cross_request_and_inflight_read_read_overlap_rejected_until_complete() {
        let mut frame = make_frame();
        frame.bounce_ring_cap = 1; // Exercise pending + in-flight overlap checks.
        let mut driver = UpstreamBlkDriver::attach(test_config(0, 64)).unwrap();

        // Cross-request Read/Read overlap in the same batch rejected atomically.
        let err = driver
            .submit_batch(
                &mut frame,
                &[
                    UpstreamBlkReq::Read {
                        start_sector: 0,
                        segments: &[SgSegment::new(0, 1024)],
                    },
                    UpstreamBlkReq::Read {
                        start_sector: 4,
                        segments: &[SgSegment::new(512, 512)],
                    },
                ],
            )
            .unwrap_err();
        assert_eq!(
            err,
            UpstreamBlkError::BounceBufferOverlap {
                existing_kind: BlkReqKind::Read,
                existing_gpa: DEFAULT_BOUNCE_STAGING_BASE,
                existing_len: 1024,
                new_kind: BlkReqKind::Read,
                new_gpa: DEFAULT_BOUNCE_STAGING_BASE + 512,
                new_len: 512,
            }
        );
        assert_eq!(driver.active_request_count(), 0);

        // Submit read1 (in-flight) and read2 (pending, abutting at offset 1024).
        let _r1 = driver
            .submit_read(&mut frame, 0, &[SgSegment::new(0, 1024)])
            .unwrap();
        let _r2 = driver
            .submit_read(&mut frame, 4, &[SgSegment::new(1024, 512)])
            .unwrap();
        assert_eq!(driver.in_flight_desc_count(), 1);
        assert_eq!(driver.pending_submit_count(), 1);

        // Overlapping in-flight read1 rejected.
        assert!(matches!(
            driver.submit_read(&mut frame, 8, &[SgSegment::new(512, 512)]),
            Err(UpstreamBlkError::BounceBufferOverlap {
                existing_kind: BlkReqKind::Read,
                new_kind: BlkReqKind::Read,
                ..
            })
        ));
        // Overlapping pending read2 rejected.
        assert!(matches!(
            driver.submit_read(&mut frame, 8, &[SgSegment::new(1024, 512)]),
            Err(UpstreamBlkError::BounceBufferOverlap {
                existing_kind: BlkReqKind::Read,
                new_kind: BlkReqKind::Read,
                ..
            })
        ));

        // Complete read1 -> [0, +1024) becomes reusable immediately.
        let r1_desc = frame.submitted_bounce_io[0].req_id;
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: r1_desc,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 1024,
        });
        assert_eq!(
            driver
                .poll_completions(&mut frame, 4)
                .unwrap()
                .completed
                .len(),
            1
        );
        assert!(driver
            .submit_read(&mut frame, 8, &[SgSegment::new(0, 1024)])
            .is_ok());

        // Reset releases all pending/in-flight reservations.
        driver.reset();
        assert!(driver
            .submit_read(&mut frame, 0, &[SgSegment::new(1024, 512)])
            .is_ok());
    }

    #[test]
    fn cross_request_and_inflight_read_write_overlap_rejected_until_complete() {
        let mut frame = make_frame();
        frame.bounce_ring_cap = 8;
        let mut driver = UpstreamBlkDriver::attach(test_config(0, 64)).unwrap();

        // Same-batch Write/Read overlap rejected even with wide Write spanning Read.
        let err = driver
            .submit_batch(
                &mut frame,
                &[
                    UpstreamBlkReq::Write {
                        start_sector: 0,
                        segments: &[SgSegment::new(0, 2048)],
                    },
                    UpstreamBlkReq::Write {
                        start_sector: 8,
                        segments: &[SgSegment::new(0, 512)],
                    },
                    UpstreamBlkReq::Read {
                        start_sector: 12,
                        segments: &[SgSegment::new(1024, 512)],
                    },
                ],
            )
            .unwrap_err();
        assert!(matches!(
            err,
            UpstreamBlkError::BounceBufferOverlap {
                existing_kind: BlkReqKind::Write,
                new_kind: BlkReqKind::Read,
                ..
            }
        ));

        // Active Write allows another overlapping Write, but rejects overlapping Read.
        let _w1 = driver
            .submit_write(&mut frame, 0, &[SgSegment::new(0, 1024)])
            .unwrap();
        assert!(driver
            .submit_write(&mut frame, 4, &[SgSegment::new(0, 1024)])
            .is_ok());
        assert!(matches!(
            driver.submit_read(&mut frame, 8, &[SgSegment::new(512, 512)]),
            Err(UpstreamBlkError::BounceBufferOverlap {
                existing_kind: BlkReqKind::Write,
                new_kind: BlkReqKind::Read,
                ..
            })
        ));

        // Complete both Writes -> Read at [512, +512) now accepted.
        for desc in &frame.submitted_bounce_io {
            frame.bounce_completions.push_back(BounceIoComp {
                req_id: desc.req_id,
                status: HvStatus::Ok.as_u32(),
                bytes_done: 1024,
            });
        }
        assert_eq!(
            driver
                .poll_completions(&mut frame, 8)
                .unwrap()
                .completed
                .len(),
            2
        );

        let _r1 = driver
            .submit_read(&mut frame, 8, &[SgSegment::new(512, 512)])
            .unwrap();
        // While Read is in flight, overlapping Write is rejected.
        assert!(matches!(
            driver.submit_write(&mut frame, 12, &[SgSegment::new(0, 1024)]),
            Err(UpstreamBlkError::BounceBufferOverlap {
                existing_kind: BlkReqKind::Read,
                new_kind: BlkReqKind::Write,
                ..
            })
        ));

        // Complete Read -> Write at [0, +1024) accepted.
        let r1_desc = frame.submitted_bounce_io[2].req_id;
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: r1_desc,
            status: HvStatus::Ok.as_u32(),
            bytes_done: 512,
        });
        assert_eq!(
            driver
                .poll_completions(&mut frame, 4)
                .unwrap()
                .completed
                .len(),
            1
        );
        assert!(driver
            .submit_write(&mut frame, 12, &[SgSegment::new(0, 1024)])
            .is_ok());
    }
}
