//! Multi-agent block harvester orchestrating `IO03` polling, `IO04`
//! [`BlkBackend`] rings, `IO05` [`UpstreamBlkDriver`] scatter-gather batches,
//! `IO06` [`DeviceFlushGroup`] commit barriers, and `IO07` [`VolumeCrypto`]
//! per-volume XTS-AES-256 encryption.
//!
//! Implements the multi-agent block pipeline specified in
//! `docs/skyuos-design.md` §7.1 (pipeline 4, `IO09`):
//! - One [`BlockHarvester::harvest_sweep`] drains pending block requests
//!   (`Read`, `Write`, `Flush`) across every active agent ring assigned to the
//!   current [`WorkerContext`].
//! - Copies each guest write payload from its DMA arena **once** (design §3.2
//!   no-double-fetch invariant), encrypts it into dedicated bounce staging via
//!   [`VolumeCrypto::open_volume`] using the volume-logical 4 KiB block LBA
//!   (`guest_sector / 8`) as the IEEE P1619 XTS tweak, and zeroizes scratch
//!   memory immediately.
//! - Any [`VolumeCryptoError::DualCheckMismatch`] or
//!   [`VolumeCryptoError::CryptoHalted`] (under `--features dual-check-crypto`
//!   or prior halt) zeroizes all staged unsubmitted buffers, completes pending
//!   unsubmitted descriptors with [`VIRTIO_BLK_S_IOERR`](crate::VIRTIO_BLK_S_IOERR)
//!   without issuing upstream I/O, latches a fail-closed halt across the entire
//!   harvester, and refuses every subsequent sweep.
//! - Coalesces non-conflicting contiguous writes per upstream device (within
//!   `max_sg_segments`) without reordering overlapping WAW/RAW/WAR accesses and
//!   submits **one coalesced scatter-gather batch per upstream device** via
//!   [`UpstreamBlkDriver::submit_batch`].
//! - Tracks every admitted write in the device's [`DeviceFlushGroup`], waits
//!   until covered writes complete before issuing one coalesced upstream
//!   `FLUSH`, validates extent bounds and decrypts read completions back into
//!   guest DMA buffers (zeroizing staging and scratch buffers on both success
//!   and failure), and completes guest descriptors strictly upon upstream
//!   completion.
//! - Handles [`UpstreamBlkError::PartialSubmit`],
//!   [`UpstreamBlkError::BounceBufferOverlap`], [`DeviceState::Failed`], and
//!   upstream `IOERR`/`UNSUPP` fan-out without losing, leaking, or
//!   double-completing any guest descriptor.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use frame_api::BounceStagingRange;
use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::BounceIoComp;
use zeroize::Zeroize;

use crate::blk_backend::{
    BlkBackend, BlkBackendError, BlkUpstreamOp, CompletionOutcome, PollOutcome, UpstreamBlkTarget,
    UpstreamHandle, UpstreamLocation, UpstreamResult, VolumeTable, VIRTIO_BLK_BLOCK_SIZE,
    VIRTIO_BLK_SECTORS_PER_BLOCK, VIRTIO_BLK_SECTOR_SIZE,
};
use crate::device_ring::EventInjector;
use crate::flush_group::{DeviceFlushGroup, FlushGroupError, FlushIssueOutcome, FlushWaiter};
use crate::poll_sleep::{PollSleepError, PollSleepOps};
use crate::runtime::{P0Frame, WorkerContext};
use crate::upstream_blk::{
    desc_id_device, CompletionMatch, DeviceState, SgSegment, UpstreamBlkCompletion,
    UpstreamBlkDriver, UpstreamBlkError, UpstreamBlkReq, UpstreamReqId,
};
#[cfg(feature = "dual-check-crypto")]
use crate::volume_crypto::XTS_BLOCK_LEN;
use crate::volume_crypto::{
    derive_volume_xts_key, VolumeCrypto, VolumeCryptoError, VolumeKeyTable, XtsAes256,
};

/// Default per-agent descriptor drain budget per [`BlockHarvester::harvest_sweep`].
pub const DEFAULT_PER_AGENT_BUDGET: usize = 64;

/// Default maximum upstream bounce completions polled per sweep.
pub const DEFAULT_MAX_COMPLETIONS_PER_SWEEP: usize = 128;

/// Chunk size used when zeroizing bounce-staging ranges without heap allocation.
const ZERO_CHUNK_LEN: usize = 512;

/// Tuning parameters for [`BlockHarvester`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HarvesterConfig {
    /// Maximum descriptor chains drained from each active agent ring per sweep.
    pub per_agent_budget: usize,
    /// Maximum [`BounceIoComp`] entries pulled from `P0Frame::poll_bounce_io` per sweep.
    pub max_completions_per_sweep: usize,
    /// Optional explicit per-agent bounce-staging quota in bytes (`None` uses
    /// dynamic fair share `capacity / active_agents`, floored at 4 KiB).
    pub per_agent_staging_quota: Option<usize>,
    /// Optional explicit per-agent in-flight upstream descriptor quota (`None`
    /// uses dynamic fair share `max_in_flight_descs / active_agents`, floored at 1).
    pub per_agent_desc_quota: Option<usize>,
    /// Optional upper bound (in bytes from staging offset `0`) confining
    /// `BlockHarvester` bounce staging (`None` uses the full staging range).
    pub staging_limit: Option<usize>,
    /// Least time that [`BlockHarvester::read_volume_blocks`] waits for the device, however
    /// often it polls. The number of polls says little about the time that has passed.
    pub sync_read_timeout_ns: u64,
}

impl Default for HarvesterConfig {
    fn default() -> Self {
        Self {
            per_agent_budget: DEFAULT_PER_AGENT_BUDGET,
            max_completions_per_sweep: DEFAULT_MAX_COMPLETIONS_PER_SWEEP,
            per_agent_staging_quota: None,
            per_agent_desc_quota: None,
            staging_limit: None,
            sync_read_timeout_ns: 0,
        }
    }
}

impl HarvesterConfig {
    /// Validates nonzero sweep limits and optional quotas.
    pub const fn validate(&self) -> Result<(), HarvesterError> {
        if self.per_agent_budget == 0 {
            return Err(HarvesterError::InvalidConfig(
                "per_agent_budget must be nonzero",
            ));
        }
        if self.max_completions_per_sweep == 0 {
            return Err(HarvesterError::InvalidConfig(
                "max_completions_per_sweep must be nonzero",
            ));
        }
        if let Some(bytes) = self.per_agent_staging_quota {
            if bytes == 0 || !bytes.is_multiple_of(VIRTIO_BLK_BLOCK_SIZE) {
                return Err(HarvesterError::InvalidConfig(
                    "per_agent_staging_quota must be a nonzero multiple of 4096",
                ));
            }
        }
        if let Some(descs) = self.per_agent_desc_quota {
            if descs == 0 {
                return Err(HarvesterError::InvalidConfig(
                    "per_agent_desc_quota must be nonzero",
                ));
            }
        }
        if let Some(limit) = self.staging_limit {
            if limit == 0 || !limit.is_multiple_of(VIRTIO_BLK_BLOCK_SIZE) {
                return Err(HarvesterError::InvalidConfig(
                    "staging_limit must be a nonzero multiple of 4096",
                ));
            }
        }
        Ok(())
    }
}

/// Cumulative counters maintained by [`BlockHarvester`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HarvesterStats {
    /// Total sweeps completed without a fatal error.
    pub sweeps: u64,
    /// Total guest write requests drained and staged.
    pub guest_writes_staged: u64,
    /// Total guest read requests drained and staged.
    pub guest_reads_staged: u64,
    /// Total guest flush requests drained and enqueued.
    pub guest_flushes_enqueued: u64,
    /// Total contiguous guest writes coalesced into existing SG write requests.
    pub coalesced_merges: u64,
    /// Total per-device `submit_batch` calls issued.
    pub batches_submitted: u64,
    /// Total upstream requests admitted across all devices.
    pub upstream_reqs_admitted: u64,
    /// Total upstream `FLUSH` barriers issued via [`DeviceFlushGroup`].
    pub upstream_flushes_issued: u64,
    /// Total guest completions delivered onto guest `used` rings.
    pub guest_completions_delivered: u64,
    /// Total unmatched/stale bounce completions ignored.
    pub stale_completions: u64,
    /// Total malformed descriptor chains dropped by [`BlkBackend`].
    pub dropped_malformed_chains: u64,
    /// Total guest requests completed synchronously with error/unsupp.
    pub sync_rejections: u64,
    /// Total times backpressure deferred polling or submission without `IOERR`.
    pub backpressure_deferrals: u64,
    /// Total backend instances quarantined due to sticky poll errors.
    pub quarantined_backends: u64,
    /// Total failed bounce-staging zeroization writes.
    pub staging_wipe_errors: u64,
}

/// Summary returned by one [`BlockHarvester::harvest_sweep`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Guest write requests staged during this sweep.
    pub writes_staged: usize,
    /// Guest read requests staged during this sweep.
    pub reads_staged: usize,
    /// Guest flush requests enqueued into flush groups during this sweep.
    pub flushes_enqueued: usize,
    /// Number of adjacent guest writes merged into an existing SG write request.
    pub coalesced_merges: usize,
    /// Number of per-device `submit_batch` calls performed during this sweep.
    pub batches_submitted: usize,
    /// Number of upstream logical requests admitted across all devices.
    pub upstream_reqs_admitted: usize,
    /// Number of upstream `FLUSH` requests issued during this sweep.
    pub upstream_flushes_issued: usize,
    /// Number of upstream completions processed during this sweep.
    pub upstream_completions: usize,
    /// Number of guest descriptors completed onto guest `used` rings this sweep.
    pub guest_completions: usize,
    /// Number of guest descriptors completed synchronously with error/unsupp.
    pub sync_rejections: usize,
    /// Number of malformed descriptor chains dropped by [`BlkBackend`].
    pub dropped_malformed_chains: usize,
    /// Number of unmatched/stale bounce completions observed.
    pub stale_completions: usize,
    /// Number of guest `EVENT_IDX` notifications injected during this sweep.
    pub notifications_sent: usize,
    /// Number of times polling or batch submission deferred due to backpressure.
    pub backpressure_deferrals: usize,
    /// Non-fatal per-agent poll errors that quarantined only the offending backend.
    pub backend_errors: Vec<(u16, BlkBackendError)>,
    /// Non-fatal per-device submission/flush errors handled without losing descriptors.
    pub device_errors: Vec<(u16, UpstreamBlkError)>,
}

impl SweepReport {
    /// Returns the total work units performed during this sweep for feeding
    /// into [`crate::poll_sleep::WorkerPoller::step_with_ops`].
    pub const fn work_count(&self) -> usize {
        self.writes_staged
            + self.reads_staged
            + self.flushes_enqueued
            + self.upstream_completions
            + self.guest_completions
            + self.upstream_flushes_issued
            + self.sync_rejections
            + self.dropped_malformed_chains
    }
}

/// Errors returned by [`BlockHarvester`] construction, configuration, or sweeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HarvesterError {
    /// Invalid [`HarvesterConfig`] parameter.
    InvalidConfig(&'static str),
    /// Duplicate upstream device ID registered with [`BlockHarvester::add_device`].
    DuplicateDevice {
        /// Conflicting upstream device identifier.
        device_id: u16,
    },
    /// Referenced upstream device is not registered on this harvester.
    UnknownDevice {
        /// Missing upstream device identifier.
        device_id: u16,
    },
    /// A configured [`crate::blk_backend::VolumeExtent`] extends past the upstream device's capacity.
    ExtentExceedsCapacity {
        /// Offending agent partition identifier.
        partition_id: u16,
        /// Upstream backing device identifier.
        device_id: u16,
        /// Exclusive ending sector of the volume extent.
        end_sector: u64,
        /// Upstream device capacity in 512-byte sectors.
        capacity_sectors: u64,
    },
    /// Attached backend belongs to an agent not statically routed to `ctx`.
    UnassignedPartition {
        /// Unassigned agent partition identifier.
        partition_id: u16,
    },
    /// Same agent partition ID appeared more than once in `backends`.
    DuplicatePartition {
        /// Duplicate agent partition identifier.
        partition_id: u16,
    },
    /// Backend's [`crate::blk_backend::VolumeExtent`] does not match the harvester's [`VolumeTable`].
    VolumeMismatch {
        /// Agent partition ID with mismatched extent.
        partition_id: u16,
    },
    /// `P0Frame::agent_arena` returned `None` for an assigned agent partition.
    MissingArena {
        /// Agent partition ID lacking an arena view.
        partition_id: u16,
    },
    /// Bounce-staging range changed incompatibly while operations were in flight.
    StagingMismatch,
    /// Fatal crypto error (`DualCheckMismatch` or `CryptoHalted`) latched fail-closed.
    Crypto(VolumeCryptoError),
    /// Underlying [`BlkBackendError`] during polling or completion.
    Backend {
        /// Agent partition ID whose backend errored.
        partition_id: u16,
        /// Underlying backend error.
        error: BlkBackendError,
    },
    /// Underlying [`FrameError`] while polling bounce completions.
    Frame(FrameError),
    /// Underlying [`FlushGroupError`] not resolved inside a sweep.
    FlushGroup {
        /// Upstream device identifier.
        device_id: u16,
        /// Underlying flush group error.
        error: FlushGroupError,
    },
}

impl From<VolumeCryptoError> for HarvesterError {
    fn from(err: VolumeCryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl fmt::Display for HarvesterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid harvester config: {msg}"),
            Self::DuplicateDevice { device_id } => {
                write!(f, "duplicate upstream device id: {device_id}")
            }
            Self::UnknownDevice { device_id } => {
                write!(f, "unknown upstream device id: {device_id}")
            }
            Self::ExtentExceedsCapacity {
                partition_id,
                device_id,
                end_sector,
                capacity_sectors,
            } => write!(
                f,
                "volume extent for partition {partition_id} on device {device_id} ends at sector {end_sector}, exceeding capacity {capacity_sectors}"
            ),
            Self::UnassignedPartition { partition_id } => {
                write!(
                    f,
                    "backend partition {partition_id} is not assigned to this worker"
                )
            }
            Self::DuplicatePartition { partition_id } => {
                write!(f, "duplicate backend partition id: {partition_id}")
            }
            Self::VolumeMismatch { partition_id } => {
                write!(
                    f,
                    "backend extent for partition {partition_id} does not match volume table"
                )
            }
            Self::MissingArena { partition_id } => {
                write!(f, "missing arena view for partition {partition_id}")
            }
            Self::StagingMismatch => {
                f.write_str("bounce staging range changed incompatibly while I/O was in flight")
            }
            Self::Crypto(err) => write!(f, "harvester crypto error (fail-closed): {err}"),
            Self::Backend {
                partition_id,
                error,
            } => write!(f, "backend error for partition {partition_id}: {error}"),
            Self::Frame(err) => write!(f, "frame bounce I/O error: {err}"),
            Self::FlushGroup { device_id, error } => {
                write!(f, "flush group error on device {device_id}: {error}")
            }
        }
    }
}

impl core::error::Error for HarvesterError {}

/// [`PollSleepOps`] adapter pairing a [`P0Frame`] with a slice of [`BlkBackend`]s
/// so `IO03`'s five-step poll-to-sleep protocol plugs straight into `IT02` and
/// [`BlockHarvester`].
pub struct BlkBackendPollOps<'a, F: P0Frame> {
    frame: &'a mut F,
    backends: &'a [BlkBackend],
}

impl<'a, F: P0Frame> BlkBackendPollOps<'a, F> {
    /// Wraps `frame` and the worker's attached `backends`.
    pub fn new(frame: &'a mut F, backends: &'a [BlkBackend]) -> Self {
        Self { frame, backends }
    }
}

impl<F: P0Frame> PollSleepOps for BlkBackendPollOps<'_, F> {
    fn ring_count(&self) -> usize {
        self.backends.len()
    }

    fn take_pending_events(&mut self) -> u32 {
        self.frame.take_pending_events()
    }

    fn arm_avail_event(&mut self, ring_index: usize) -> Result<(), PollSleepError> {
        let backend = &self.backends[ring_index];
        let partition_id = backend.partition_id();
        let arena = self
            .frame
            .agent_arena(partition_id)
            .ok_or(PollSleepError::MissingArena {
                ring_index,
                partition_id,
            })?;
        backend
            .arm_avail_event(arena)
            .map_err(|error| PollSleepError::Arena { ring_index, error })
    }

    fn set_poll_active(&mut self, active: bool) {
        self.frame.set_poll_active(active);
    }

    fn fence_seq_cst(&mut self) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }

    fn has_pending_avail(&mut self, ring_index: usize) -> Result<bool, PollSleepError> {
        let backend = &self.backends[ring_index];
        let partition_id = backend.partition_id();
        let arena = self
            .frame
            .agent_arena(partition_id)
            .ok_or(PollSleepError::MissingArena {
                ring_index,
                partition_id,
            })?;
        backend
            .has_pending_avail(arena)
            .map_err(|error| PollSleepError::Arena { ring_index, error })
    }

    fn sleep(&mut self) {
        self.frame.poll_or_halt();
    }

    fn monotonic_ns(&self) -> u64 {
        self.frame.monotonic_ns()
    }
}

/// First-fit coalescing allocator over Partition 0's dedicated bounce-staging region.
///
/// Guarantees that no two live operations share a staging byte range,
/// eliminating `BounceBufferOverlap` hazards across reads and writes.
#[derive(Debug)]
struct StagingAllocator {
    base_gpa: u64,
    capacity: usize,
    /// Sorted, non-overlapping, non-adjacent free ranges `(offset, len)`.
    free: Vec<(usize, usize)>,
}

impl StagingAllocator {
    fn new() -> Self {
        Self {
            base_gpa: 0,
            capacity: 0,
            free: Vec::new(),
        }
    }

    fn ensure_synced(
        &mut self,
        range: BounceStagingRange,
        view_len: usize,
        has_in_flight: bool,
    ) -> Result<(), HarvesterError> {
        let eff_u64 = range.len.min(view_len as u64);
        let aligned_cap = (usize::try_from(eff_u64).unwrap_or(usize::MAX) / VIRTIO_BLK_BLOCK_SIZE)
            * VIRTIO_BLK_BLOCK_SIZE;

        if self.capacity == 0 {
            self.base_gpa = range.base;
            self.capacity = aligned_cap;
            self.free.clear();
            if aligned_cap > 0 {
                self.free.push((0, aligned_cap));
            }
            return Ok(());
        }

        if self.base_gpa == range.base && self.capacity == aligned_cap {
            return Ok(());
        }

        if has_in_flight {
            return Err(HarvesterError::StagingMismatch);
        }

        self.base_gpa = range.base;
        self.capacity = aligned_cap;
        self.free.clear();
        if aligned_cap > 0 {
            self.free.push((0, aligned_cap));
        }
        Ok(())
    }

    fn alloc(&mut self, len: usize) -> Option<usize> {
        if len == 0 || !len.is_multiple_of(VIRTIO_BLK_BLOCK_SIZE) {
            return None;
        }
        let idx = self.free.iter().position(|&(_, flen)| flen >= len)?;
        let (off, flen) = self.free[idx];
        if flen == len {
            self.free.remove(idx);
        } else {
            self.free[idx] = (off + len, flen - len);
        }
        Some(off)
    }

    fn free(&mut self, off: usize, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = off.checked_add(len) else {
            return false;
        };
        if end > self.capacity
            || !off.is_multiple_of(VIRTIO_BLK_BLOCK_SIZE)
            || !len.is_multiple_of(VIRTIO_BLK_BLOCK_SIZE)
        {
            return false;
        }
        let insert_idx = self.free.partition_point(|&(foff, _)| foff < off);
        // Reject overlapping double-free rather than corrupting the free list.
        if insert_idx > 0 {
            let (prev_off, prev_len) = self.free[insert_idx - 1];
            if prev_off.saturating_add(prev_len) > off {
                return false;
            }
        }
        if insert_idx < self.free.len() && end > self.free[insert_idx].0 {
            return false;
        }
        self.free.insert(insert_idx, (off, len));

        // Coalesce with next range if adjacent.
        if insert_idx + 1 < self.free.len() {
            let next_off = self.free[insert_idx + 1].0;
            if end == next_off {
                let next_len = self.free[insert_idx + 1].1;
                self.free[insert_idx].1 += next_len;
                self.free.remove(insert_idx + 1);
            }
        }
        // Coalesce with previous range if adjacent.
        if insert_idx > 0 {
            let (prev_off, prev_len) = self.free[insert_idx - 1];
            if prev_off + prev_len == off {
                self.free[insert_idx - 1].1 += self.free[insert_idx].1;
                self.free.remove(insert_idx);
            }
        }
        true
    }

    fn largest_free_block(&self) -> usize {
        self.free.iter().map(|&(_, len)| len).max().unwrap_or(0)
    }

    #[cfg(test)]
    fn total_free_bytes(&self) -> usize {
        self.free.iter().map(|&(_, len)| len).sum()
    }
}

fn zeroize_staging(
    staging: &impl UntypedSliceOps,
    offset: usize,
    len: usize,
) -> Result<(), FrameError> {
    if len == 0 {
        return Ok(());
    }
    let zeros = [0u8; ZERO_CHUNK_LEN];
    let mut done = 0usize;
    let mut first_err: Option<FrameError> = None;
    while done < len {
        let chunk = (len - done).min(ZERO_CHUNK_LEN);
        if let Err(err) = staging.write_bytes(offset + done, &zeros[..chunk]) {
            if first_err.is_none() {
                first_err = Some(err);
            }
        }
        done += chunk;
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Heap byte buffer zeroized on explicit clear or drop without requiring
/// `zeroize`'s `alloc` Cargo feature.
struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    fn new(len: usize) -> Self {
        Self(vec![0u8; len])
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn resize_zeroed(&mut self, new_len: usize) {
        if new_len < self.0.len() {
            self.0[new_len..].zeroize();
        }
        self.0.resize(new_len, 0);
    }

    fn zeroize_bytes(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.zeroize_bytes();
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingWrite {
    partition_id: u16,
    partition_gen: u64,
    guest_handle: UpstreamHandle,
    start_sector: u64,
    sector_count: u64,
    staging_offset: usize,
    len: u32,
}

impl PendingWrite {
    const fn end_sector(&self) -> u64 {
        self.start_sector + self.sector_count
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingRead {
    device_id: u16,
    partition_id: u16,
    partition_gen: u64,
    guest_handle: UpstreamHandle,
    start_sector: u64,
    guest_sector: u64,
    sector_count: u64,
    staging_offset: usize,
    len: u32,
}

#[derive(Clone, Copy, Debug)]
struct PendingFlush {
    partition_id: u16,
    partition_gen: u64,
    guest_handle: UpstreamHandle,
}

#[derive(Clone, Copy, Debug)]
enum DrainedOp {
    Write(PendingWrite),
    Read(PendingRead),
}

impl DrainedOp {
    const fn partition_id(&self) -> u16 {
        match self {
            Self::Write(w) => w.partition_id,
            Self::Read(r) => r.partition_id,
        }
    }

    const fn start_sector(&self) -> u64 {
        match self {
            Self::Write(w) => w.start_sector,
            Self::Read(r) => r.start_sector,
        }
    }

    const fn sector_count(&self) -> u64 {
        match self {
            Self::Write(w) => w.sector_count,
            Self::Read(r) => r.sector_count,
        }
    }
}

#[derive(Clone, Debug)]
enum PlannedBatchItem {
    CoalescedWrite {
        start_sector: u64,
        segments: Vec<SgSegment>,
        members: Vec<PendingWrite>,
    },
    Read {
        read: PendingRead,
        segment: [SgSegment; 1],
    },
}

impl PlannedBatchItem {
    fn desc_count(&self) -> usize {
        match self {
            Self::CoalescedWrite { segments, .. } => segments.len(),
            Self::Read { .. } => 1,
        }
    }
}

#[derive(Clone, Debug)]
enum InFlightOp {
    Write { members: Vec<PendingWrite> },
    Read(PendingRead),
}

struct DeferredCompletion {
    partition_id: u16,
    partition_gen: u64,
    guest_handle: UpstreamHandle,
    result: UpstreamResult,
    read_data: Option<ZeroizingBytes>,
}

enum CarryoverOp {
    Write {
        partition_id: u16,
        partition_gen: u64,
        device_id: u16,
        guest_handle: UpstreamHandle,
        location: UpstreamLocation,
        guest_sector: u64,
        sector_count: u64,
        plaintext: ZeroizingBytes,
        len: u32,
    },
    Read {
        partition_id: u16,
        partition_gen: u64,
        device_id: u16,
        guest_handle: UpstreamHandle,
        location: UpstreamLocation,
        guest_sector: u64,
        sector_count: u64,
        len: u32,
    },
}

impl CarryoverOp {
    fn partition_id(&self) -> u16 {
        match self {
            Self::Write { partition_id, .. } | Self::Read { partition_id, .. } => *partition_id,
        }
    }

    fn partition_gen(&self) -> u64 {
        match self {
            Self::Write { partition_gen, .. } | Self::Read { partition_gen, .. } => *partition_gen,
        }
    }

    fn guest_handle(&self) -> UpstreamHandle {
        match self {
            Self::Write { guest_handle, .. } | Self::Read { guest_handle, .. } => *guest_handle,
        }
    }
}

struct DeferredInjector<'a> {
    partition_id: u16,
    queue: &'a mut Vec<(u16, u32)>,
}

impl EventInjector for DeferredInjector<'_> {
    fn inject_event(&mut self, target_partition: u16, event_mask: u32) -> Result<(), FrameError> {
        debug_assert_eq!(target_partition, self.partition_id);
        self.queue.push((target_partition, event_mask));
        Ok(())
    }
}

struct DeviceSlot {
    driver: UpstreamBlkDriver,
    flush_group: DeviceFlushGroup,
}

/// Sweep-local per-volume XTS-AES-256 key-schedule cache.
///
/// Derives each active volume's HKDF-SHA256 XTS key schedule at most once per
/// sweep (instead of per block request) and zeroizes/drops all cached schedules
/// when the sweep finishes so key rotations take effect immediately next sweep.
struct SweepKeyCache {
    entries: BTreeMap<u64, XtsAes256>,
}

impl SweepKeyCache {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    fn get_or_derive<'a, K: VolumeKeyTable>(
        &'a mut self,
        crypto: &mut VolumeCrypto<K>,
        volume_id: u64,
    ) -> Result<&'a mut XtsAes256, VolumeCryptoError> {
        if crypto.is_halted() {
            self.halt_and_zeroize();
            return Err(VolumeCryptoError::CryptoHalted);
        }
        if let alloc::collections::btree_map::Entry::Vacant(e) = self.entries.entry(volume_id) {
            let dek = crypto.key_table().get_volume_dek(volume_id)?;
            let xts_key = derive_volume_xts_key(dek.as_bytes(), volume_id)?;
            e.insert(XtsAes256::from_volume_key(&xts_key));
        }
        Ok(self.entries.get_mut(&volume_id).expect("inserted above"))
    }

    fn halt_and_zeroize(&mut self) {
        for cipher in self.entries.values_mut() {
            cipher.halt_and_zeroize();
        }
        self.entries.clear();
    }
}

impl Drop for SweepKeyCache {
    fn drop(&mut self) {
        self.halt_and_zeroize();
    }
}

#[cfg(feature = "dual-check-crypto")]
type HarvestFaultHook<'a, 'h> = &'a mut (dyn FnMut(u64, u64, usize, &mut [u8; XTS_BLOCK_LEN]) + 'h);

/// Adapter implementing [`UpstreamBlkTarget`] during a single agent's poll loop.
///
/// Enforces copy-once staging and per-volume XTS-AES-256 encryption for writes
/// (reusing per-volume schedules from [`SweepKeyCache`]), transient staging
/// carryover instead of `IOERR` on backpressure, and immediate capture of fatal
/// crypto halts.
struct SweepCollector<'a, 'h, K: VolumeKeyTable, S: UntypedSliceOps> {
    volume_table: &'a VolumeTable,
    volume_bindings: &'a BTreeMap<u16, u64>,
    partition_gen: u64,
    crypto: &'a mut VolumeCrypto<K>,
    key_cache: &'a mut SweepKeyCache,
    staging_alloc: &'a mut StagingAllocator,
    staging_view: &'a S,
    scratch: &'a mut ZeroizingBytes,
    agent_staging_used: &'a mut BTreeMap<u16, usize>,
    agent_descs_used: &'a mut BTreeMap<u16, usize>,
    device_free_descs: &'a mut BTreeMap<u16, usize>,
    staging_quota: usize,
    desc_quota: usize,
    device_ops: &'a mut BTreeMap<u16, Vec<DrainedOp>>,
    device_flushes: &'a mut BTreeMap<u16, Vec<PendingFlush>>,
    carryover_ops: &'a mut BTreeMap<u16, VecDeque<CarryoverOp>>,
    writes_staged: &'a mut usize,
    reads_staged: &'a mut usize,
    flushes_enqueued: &'a mut usize,
    backpressure_deferrals: &'a mut usize,
    staging_wipe_errors: &'a mut u64,
    fatal_crypto_error: &'a mut Option<VolumeCryptoError>,
    #[cfg(feature = "dual-check-crypto")]
    fault_hook: Option<HarvestFaultHook<'a, 'h>>,
    #[cfg(not(feature = "dual-check-crypto"))]
    _phantom_h: core::marker::PhantomData<&'h ()>,
}

impl<K: VolumeKeyTable, S: UntypedSliceOps> SweepCollector<'_, '_, K, S> {
    fn volume_id_for(&self, partition_id: u16) -> u64 {
        self.volume_bindings
            .get(&partition_id)
            .copied()
            .unwrap_or_else(|| u64::from(partition_id))
    }

    fn has_capacity_for(&self, partition_id: u16, device_id: u16, len_usize: usize) -> bool {
        let used_staging = self
            .agent_staging_used
            .get(&partition_id)
            .copied()
            .unwrap_or(0);
        let used_descs = self
            .agent_descs_used
            .get(&partition_id)
            .copied()
            .unwrap_or(0);
        let dev_free = self.device_free_descs.get(&device_id).copied().unwrap_or(0);
        if dev_free == 0 {
            return false;
        }
        // Allow an agent's first oversized request when idle so it cannot deadlock.
        if used_descs > 0 && used_descs >= self.desc_quota {
            return false;
        }
        if used_staging > 0 && used_staging.saturating_add(len_usize) > self.staging_quota {
            return false;
        }
        self.staging_alloc.largest_free_block() >= len_usize
    }

    fn record_wipe_res(&mut self, res: Result<(), FrameError>) {
        if res.is_err() {
            *self.staging_wipe_errors = self.staging_wipe_errors.saturating_add(1);
        }
    }

    fn encrypt_plaintext_to_staging(
        &mut self,
        partition_id: u16,
        guest_sector: u64,
        len_usize: usize,
        staging_offset: usize,
        mut read_block: impl FnMut(usize, &mut [u8]) -> bool,
    ) -> Result<(), Option<VolumeCryptoError>> {
        let volume_id = self.volume_id_for(partition_id);
        let cipher = match self.key_cache.get_or_derive(self.crypto, volume_id) {
            Ok(c) => c,
            Err(err) => {
                let wipe = zeroize_staging(self.staging_view, staging_offset, len_usize);
                self.record_wipe_res(wipe);
                let _ = self.staging_alloc.free(staging_offset, len_usize);
                if matches!(
                    err,
                    VolumeCryptoError::DualCheckMismatch | VolumeCryptoError::CryptoHalted
                ) {
                    self.crypto.halt_and_zeroize();
                    self.key_cache.halt_and_zeroize();
                    return Err(Some(err));
                }
                return Err(None);
            }
        };

        if self.scratch.len() < VIRTIO_BLK_BLOCK_SIZE {
            self.scratch.resize_zeroed(VIRTIO_BLK_BLOCK_SIZE);
        }

        let mut off = 0usize;
        while off < len_usize {
            let block_sector = guest_sector + (off / VIRTIO_BLK_SECTOR_SIZE) as u64;
            let block_lba = block_sector / VIRTIO_BLK_SECTORS_PER_BLOCK;

            if !read_block(
                off,
                &mut self.scratch.as_mut_slice()[..VIRTIO_BLK_BLOCK_SIZE],
            ) {
                self.scratch.zeroize_bytes();
                let wipe = zeroize_staging(self.staging_view, staging_offset, off);
                self.record_wipe_res(wipe);
                let _ = self.staging_alloc.free(staging_offset, len_usize);
                return Err(None);
            }

            let enc_res = {
                #[cfg(feature = "dual-check-crypto")]
                {
                    if let Some(hook) = self.fault_hook.as_deref_mut() {
                        cipher.encrypt_blocks_with_fault_hook(
                            block_lba,
                            &mut self.scratch.as_mut_slice()[..VIRTIO_BLK_BLOCK_SIZE],
                            |blk_idx, blk| hook(volume_id, block_lba, blk_idx, blk),
                        )
                    } else {
                        cipher.encrypt_sectors(
                            block_sector,
                            &mut self.scratch.as_mut_slice()[..VIRTIO_BLK_BLOCK_SIZE],
                        )
                    }
                }
                #[cfg(not(feature = "dual-check-crypto"))]
                {
                    let _ = block_lba;
                    cipher.encrypt_sectors(
                        block_sector,
                        &mut self.scratch.as_mut_slice()[..VIRTIO_BLK_BLOCK_SIZE],
                    )
                }
            };

            if let Err(err) = enc_res {
                self.scratch.zeroize_bytes();
                let wipe = zeroize_staging(self.staging_view, staging_offset, len_usize);
                self.record_wipe_res(wipe);
                let _ = self.staging_alloc.free(staging_offset, len_usize);
                if matches!(
                    err,
                    VolumeCryptoError::DualCheckMismatch | VolumeCryptoError::CryptoHalted
                ) {
                    self.crypto.halt_and_zeroize();
                    self.key_cache.halt_and_zeroize();
                    return Err(Some(err));
                }
                return Err(None);
            }

            if self
                .staging_view
                .write_bytes(
                    staging_offset + off,
                    &self.scratch.as_slice()[..VIRTIO_BLK_BLOCK_SIZE],
                )
                .is_err()
            {
                self.scratch.zeroize_bytes();
                let wipe = zeroize_staging(self.staging_view, staging_offset, len_usize);
                self.record_wipe_res(wipe);
                let _ = self.staging_alloc.free(staging_offset, len_usize);
                return Err(None);
            }

            self.scratch.zeroize_bytes();
            off += VIRTIO_BLK_BLOCK_SIZE;
        }

        Ok(())
    }

    fn charge_usage(&mut self, partition_id: u16, device_id: u16, len_usize: usize) {
        *self.agent_staging_used.entry(partition_id).or_insert(0) += len_usize;
        *self.agent_descs_used.entry(partition_id).or_insert(0) += 1;
        if let Some(free) = self.device_free_descs.get_mut(&device_id) {
            *free = free.saturating_sub(1);
        }
    }
}

impl<K: VolumeKeyTable, S: UntypedSliceOps> UpstreamBlkTarget for SweepCollector<'_, '_, K, S> {
    fn submit(
        &mut self,
        arena: &dyn UntypedSliceOps,
        handle: UpstreamHandle,
        op: BlkUpstreamOp,
    ) -> Result<(), UpstreamResult> {
        if self.fatal_crypto_error.is_some() || self.crypto.is_halted() {
            if self.fatal_crypto_error.is_none() {
                *self.fatal_crypto_error = Some(VolumeCryptoError::CryptoHalted);
            }
            return Err(UpstreamResult::IoError);
        }

        match op {
            BlkUpstreamOp::Write {
                partition_id,
                location,
                data_offset,
                data_len,
            } => {
                let Some(extent) = self.volume_table.extent(partition_id) else {
                    return Err(UpstreamResult::IoError);
                };
                if extent.device_id != location.device_id {
                    return Err(UpstreamResult::IoError);
                }
                let len_usize = data_len as usize;
                if len_usize == 0
                    || !len_usize.is_multiple_of(VIRTIO_BLK_BLOCK_SIZE)
                    || !location.sector.is_multiple_of(VIRTIO_BLK_SECTORS_PER_BLOCK)
                {
                    return Err(UpstreamResult::IoError);
                }
                let sector_count = (len_usize / VIRTIO_BLK_SECTOR_SIZE) as u64;
                let Some(guest_sector) = location.sector.checked_sub(extent.start_sector) else {
                    return Err(UpstreamResult::IoError);
                };
                if !guest_sector.is_multiple_of(VIRTIO_BLK_SECTORS_PER_BLOCK)
                    || extent.translate(guest_sector, sector_count) != Ok(location)
                {
                    return Err(UpstreamResult::IoError);
                }
                // Requests larger than total staging capacity can never fit;
                // reject synchronously without heap-allocating plaintext carryover.
                if len_usize > self.staging_alloc.capacity {
                    return Err(UpstreamResult::IoError);
                }

                // Backpressure: if a multi-block write doesn't fit right now, copy-once
                // into private carryover rather than returning a spurious guest IOERR.
                if !self.has_capacity_for(partition_id, location.device_id, len_usize) {
                    let mut plaintext = ZeroizingBytes::new(len_usize);
                    if arena
                        .read_bytes(data_offset, plaintext.as_mut_slice())
                        .is_err()
                    {
                        return Err(UpstreamResult::IoError);
                    }
                    self.carryover_ops
                        .entry(partition_id)
                        .or_default()
                        .push_back(CarryoverOp::Write {
                            partition_id,
                            partition_gen: self.partition_gen,
                            device_id: location.device_id,
                            guest_handle: handle,
                            location,
                            guest_sector,
                            sector_count,
                            plaintext,
                            len: data_len,
                        });
                    *self.backpressure_deferrals += 1;
                    return Ok(());
                }

                let Some(staging_offset) = self.staging_alloc.alloc(len_usize) else {
                    let mut plaintext = ZeroizingBytes::new(len_usize);
                    if arena
                        .read_bytes(data_offset, plaintext.as_mut_slice())
                        .is_err()
                    {
                        return Err(UpstreamResult::IoError);
                    }
                    self.carryover_ops
                        .entry(partition_id)
                        .or_default()
                        .push_back(CarryoverOp::Write {
                            partition_id,
                            partition_gen: self.partition_gen,
                            device_id: location.device_id,
                            guest_handle: handle,
                            location,
                            guest_sector,
                            sector_count,
                            plaintext,
                            len: data_len,
                        });
                    *self.backpressure_deferrals += 1;
                    return Ok(());
                };

                // Design §3.2 no-double-fetch: read each 4 KiB plaintext block once.
                let enc_res = self.encrypt_plaintext_to_staging(
                    partition_id,
                    guest_sector,
                    len_usize,
                    staging_offset,
                    |off, dst| arena.read_bytes(data_offset + off, dst).is_ok(),
                );
                if let Err(maybe_fatal) = enc_res {
                    if let Some(err) = maybe_fatal {
                        *self.fatal_crypto_error = Some(err);
                    }
                    return Err(UpstreamResult::IoError);
                }

                self.charge_usage(partition_id, location.device_id, len_usize);
                self.device_ops
                    .entry(location.device_id)
                    .or_default()
                    .push(DrainedOp::Write(PendingWrite {
                        partition_id,
                        partition_gen: self.partition_gen,
                        guest_handle: handle,
                        start_sector: location.sector,
                        sector_count,
                        staging_offset,
                        len: data_len,
                    }));
                *self.writes_staged += 1;
                Ok(())
            }
            BlkUpstreamOp::Read {
                partition_id,
                location,
                data_offset: _,
                data_len,
            } => {
                let Some(extent) = self.volume_table.extent(partition_id) else {
                    return Err(UpstreamResult::IoError);
                };
                if extent.device_id != location.device_id {
                    return Err(UpstreamResult::IoError);
                }
                let len_usize = data_len as usize;
                if len_usize == 0
                    || !len_usize.is_multiple_of(VIRTIO_BLK_BLOCK_SIZE)
                    || !location.sector.is_multiple_of(VIRTIO_BLK_SECTORS_PER_BLOCK)
                {
                    return Err(UpstreamResult::IoError);
                }
                let sector_count = (len_usize / VIRTIO_BLK_SECTOR_SIZE) as u64;
                let Some(guest_sector) = location.sector.checked_sub(extent.start_sector) else {
                    return Err(UpstreamResult::IoError);
                };
                if !guest_sector.is_multiple_of(VIRTIO_BLK_SECTORS_PER_BLOCK)
                    || extent.translate(guest_sector, sector_count) != Ok(location)
                {
                    return Err(UpstreamResult::IoError);
                }
                if len_usize > self.staging_alloc.capacity {
                    return Err(UpstreamResult::IoError);
                }

                if !self.has_capacity_for(partition_id, location.device_id, len_usize) {
                    self.carryover_ops
                        .entry(partition_id)
                        .or_default()
                        .push_back(CarryoverOp::Read {
                            partition_id,
                            partition_gen: self.partition_gen,
                            device_id: location.device_id,
                            guest_handle: handle,
                            location,
                            guest_sector,
                            sector_count,
                            len: data_len,
                        });
                    *self.backpressure_deferrals += 1;
                    return Ok(());
                }

                let Some(staging_offset) = self.staging_alloc.alloc(len_usize) else {
                    self.carryover_ops
                        .entry(partition_id)
                        .or_default()
                        .push_back(CarryoverOp::Read {
                            partition_id,
                            partition_gen: self.partition_gen,
                            device_id: location.device_id,
                            guest_handle: handle,
                            location,
                            guest_sector,
                            sector_count,
                            len: data_len,
                        });
                    *self.backpressure_deferrals += 1;
                    return Ok(());
                };

                self.charge_usage(partition_id, location.device_id, len_usize);
                self.device_ops
                    .entry(location.device_id)
                    .or_default()
                    .push(DrainedOp::Read(PendingRead {
                        device_id: location.device_id,
                        partition_id,
                        partition_gen: self.partition_gen,
                        guest_handle: handle,
                        start_sector: location.sector,
                        guest_sector,
                        sector_count,
                        staging_offset,
                        len: data_len,
                    }));
                *self.reads_staged += 1;
                Ok(())
            }
            BlkUpstreamOp::Flush {
                partition_id,
                device_id,
            } => {
                let Some(extent) = self.volume_table.extent(partition_id) else {
                    return Err(UpstreamResult::IoError);
                };
                if extent.device_id != device_id {
                    return Err(UpstreamResult::IoError);
                }
                self.device_flushes
                    .entry(device_id)
                    .or_default()
                    .push(PendingFlush {
                        partition_id,
                        partition_gen: self.partition_gen,
                        guest_handle: handle,
                    });
                *self.flushes_enqueued += 1;
                Ok(())
            }
        }
    }
}

/// Checks whether `[start, start + count)` overlaps any disjoint interval in
/// `intervals` (`start_sector -> end_sector`) in `O(log k)` time.
fn intervals_overlap(intervals: &BTreeMap<u64, u64>, start: u64, count: u64) -> bool {
    let end = start.saturating_add(count);
    if let Some((_, &prev_end)) = intervals.range(..=start).next_back() {
        if prev_end > start {
            return true;
        }
    }
    if let Some((&next_start, _)) = intervals.range(start..).next() {
        if next_start < end {
            return true;
        }
    }
    false
}

/// Plans a per-device batch of coalesced scatter-gather writes and reads
/// without reordering conflicting/overlapping WAW, RAW, or WAR operations.
///
/// Because [`VolumeTable`] guarantees pairwise-disjoint extents across distinct
/// `partition_id`s on the same device, conflict checks run strictly per
/// partition in `O(log k)` time using sorted disjoint intervals (zero
/// cross-agent overlap checks). Within each conflict-free run, writes are
/// sorted by LBA and contiguous extents merge into a single multi-segment
/// scatter-gather [`UpstreamBlkReq::Write`] bounded by `max_sg_segments`.
///
/// Note: conflict checks apply within the current batch; callers relying on
/// strict ordering across overlapping LBAs spanning separate sweeps depend on
/// the upstream bounce ring's FIFO submission order.
fn plan_device_batch(
    ops: Vec<DrainedOp>,
    max_sg_segments: usize,
) -> (Vec<PlannedBatchItem>, usize) {
    let seg_limit = max_sg_segments.max(1);
    let mut planned = Vec::new();
    let mut coalesced_merges = 0usize;

    let mut run_writes: Vec<PendingWrite> = Vec::new();
    let mut run_reads: Vec<PendingRead> = Vec::new();
    let mut run_by_partition: BTreeMap<u16, BTreeMap<u64, u64>> = BTreeMap::new();

    let flush_run = |run_writes: &mut Vec<PendingWrite>,
                     run_reads: &mut Vec<PendingRead>,
                     run_by_partition: &mut BTreeMap<u16, BTreeMap<u64, u64>>,
                     planned: &mut Vec<PlannedBatchItem>,
                     coalesced_merges: &mut usize| {
        if !run_writes.is_empty() {
            run_writes.sort_unstable_by_key(|w| w.start_sector);
            let mut iter = run_writes.drain(..);
            let first = iter.next().expect("non-empty run_writes");
            let mut cur_start = first.start_sector;
            let mut cur_end = first.end_sector();
            let mut cur_segments = vec![SgSegment::new(first.staging_offset, first.len)];
            let mut cur_members = vec![first];

            for w in iter {
                if w.start_sector == cur_end && cur_segments.len() < seg_limit {
                    cur_end = w.end_sector();
                    cur_segments.push(SgSegment::new(w.staging_offset, w.len));
                    cur_members.push(w);
                    *coalesced_merges += 1;
                } else {
                    planned.push(PlannedBatchItem::CoalescedWrite {
                        start_sector: cur_start,
                        segments: cur_segments,
                        members: cur_members,
                    });
                    cur_start = w.start_sector;
                    cur_end = w.end_sector();
                    cur_segments = vec![SgSegment::new(w.staging_offset, w.len)];
                    cur_members = vec![w];
                }
            }
            planned.push(PlannedBatchItem::CoalescedWrite {
                start_sector: cur_start,
                segments: cur_segments,
                members: cur_members,
            });
        }

        for r in run_reads.drain(..) {
            let segment = [SgSegment::new(r.staging_offset, r.len)];
            planned.push(PlannedBatchItem::Read { read: r, segment });
        }
        run_by_partition.clear();
    };

    for op in ops {
        let pid = op.partition_id();
        let start = op.start_sector();
        let count = op.sector_count();
        let conflicts = run_by_partition
            .get(&pid)
            .is_some_and(|intervals| intervals_overlap(intervals, start, count));
        if conflicts {
            flush_run(
                &mut run_writes,
                &mut run_reads,
                &mut run_by_partition,
                &mut planned,
                &mut coalesced_merges,
            );
        }
        match op {
            DrainedOp::Write(w) => run_writes.push(w),
            DrainedOp::Read(r) => run_reads.push(r),
        }
        run_by_partition
            .entry(pid)
            .or_default()
            .insert(start, start.saturating_add(count));
    }

    flush_run(
        &mut run_writes,
        &mut run_reads,
        &mut run_by_partition,
        &mut planned,
        &mut coalesced_merges,
    );

    (planned, coalesced_merges)
}

/// Multi-agent block harvester orchestrating Partition 0's per-worker storage
/// pipeline (design §7.1, pipeline 4).
pub struct BlockHarvester<K: VolumeKeyTable> {
    config: HarvesterConfig,
    volume_table: VolumeTable,
    volume_bindings: BTreeMap<u16, u64>,
    partition_generations: BTreeMap<u16, u64>,
    quarantined_partitions: BTreeMap<u16, BlkBackendError>,
    crypto: VolumeCrypto<K>,
    devices: BTreeMap<u16, DeviceSlot>,
    staging_alloc: StagingAllocator,
    /// Host-submitted staging ranges quarantined on `reset_device` /
    /// `halt_and_fail_all` until [`Self::mark_device_quiesced`] confirms no
    /// host DMA can still touch them.
    quarantined_staging: BTreeMap<u16, Vec<(usize, usize)>>,
    in_flight_ops: BTreeMap<(u16, UpstreamReqId), InFlightOp>,
    carryover_ops: BTreeMap<u16, VecDeque<CarryoverOp>>,
    pending_device_ops: BTreeMap<u16, Vec<PlannedBatchItem>>,
    /// Guest flushes deferred behind unsubmitted writes in `pending_device_ops`
    /// or `carryover_ops` so no `FLUSH` can bypass an earlier write.
    pending_flushes: BTreeMap<u16, VecDeque<PendingFlush>>,
    /// FIFO submission `partition_gen` queues keyed by
    /// `(device_id, partition_id, guest_handle.0)` so stale flush completions
    /// cannot reuse a newer generation after `detach_partition`.
    flush_waiter_gens: BTreeMap<(u16, u16, u64), VecDeque<u64>>,
    deferred_completions: Vec<DeferredCompletion>,
    /// Deduplicated per-partition `EVENT_IDX` notification bitmasks.
    pending_notifications: BTreeMap<u16, u32>,
    /// Upstream bounce completions observed while waiting on a synchronous
    /// `CK11` checkpoint read, drained on the next `harvest_sweep`.
    stashed_bounce_comps: VecDeque<BounceIoComp>,
    /// Staging ranges for synchronous `read_volume_blocks` reads that timed out
    /// or hit a `poll_bounce_io` error after `submit_batch` admitted them.
    /// Ownership stays held here (preventing reuse by other devices) until
    /// either the late completion arrives or `reset_device` moves the range
    /// into `quarantined_staging`.
    orphaned_read_staging: BTreeMap<(u16, UpstreamReqId), (usize, usize)>,
    poll_cursor: usize,
    scratch: ZeroizingBytes,
    halted: Option<VolumeCryptoError>,
    stats: HarvesterStats,
}

impl<K: VolumeKeyTable> BlockHarvester<K> {
    /// Creates a new [`BlockHarvester`] bound to `volume_table` and `crypto`.
    ///
    /// By default each agent `partition_id` maps to `volume_id = u64::from(partition_id)`;
    /// use [`Self::bind_volume`] to override specific partitions (e.g., `KM03`
    /// opaque tenant volume IDs).
    pub fn new(
        volume_table: VolumeTable,
        crypto: VolumeCrypto<K>,
        config: HarvesterConfig,
    ) -> Result<Self, HarvesterError> {
        config.validate()?;
        Ok(Self {
            config,
            volume_table,
            volume_bindings: BTreeMap::new(),
            partition_generations: BTreeMap::new(),
            quarantined_partitions: BTreeMap::new(),
            crypto,
            devices: BTreeMap::new(),
            staging_alloc: StagingAllocator::new(),
            quarantined_staging: BTreeMap::new(),
            in_flight_ops: BTreeMap::new(),
            carryover_ops: BTreeMap::new(),
            pending_device_ops: BTreeMap::new(),
            pending_flushes: BTreeMap::new(),
            flush_waiter_gens: BTreeMap::new(),
            deferred_completions: Vec::new(),
            pending_notifications: BTreeMap::new(),
            stashed_bounce_comps: VecDeque::new(),
            orphaned_read_staging: BTreeMap::new(),
            poll_cursor: 0,
            scratch: ZeroizingBytes::new(VIRTIO_BLK_BLOCK_SIZE),
            halted: None,
            stats: HarvesterStats::default(),
        })
    }

    /// Registers an upstream [`UpstreamBlkDriver`] paired 1:1 with a fresh
    /// [`DeviceFlushGroup`], validating that every configured [`crate::blk_backend::VolumeExtent`]
    /// on that device fits within `driver.capacity_sectors()`.
    pub fn add_device(&mut self, driver: UpstreamBlkDriver) -> Result<(), HarvesterError> {
        let device_id = driver.device_id();
        if self.devices.contains_key(&device_id) {
            return Err(HarvesterError::DuplicateDevice { device_id });
        }
        let capacity = driver.capacity_sectors();
        for &(partition_id, extent) in self.volume_table.entries() {
            if extent.device_id != device_id {
                continue;
            }
            let end_sector =
                extent
                    .end_sector()
                    .map_err(|_| HarvesterError::ExtentExceedsCapacity {
                        partition_id,
                        device_id,
                        end_sector: u64::MAX,
                        capacity_sectors: capacity,
                    })?;
            if end_sector > capacity {
                return Err(HarvesterError::ExtentExceedsCapacity {
                    partition_id,
                    device_id,
                    end_sector,
                    capacity_sectors: capacity,
                });
            }
        }
        self.devices.insert(
            device_id,
            DeviceSlot {
                driver,
                flush_group: DeviceFlushGroup::new(device_id),
            },
        );
        Ok(())
    }

    /// Binds an explicit `volume_id` to agent `partition_id` for HKDF-SHA256
    /// XTS-AES-256 key derivation.
    pub fn bind_volume(&mut self, partition_id: u16, volume_id: u64) -> Result<(), HarvesterError> {
        if self.volume_table.extent(partition_id).is_none() {
            return Err(HarvesterError::VolumeMismatch { partition_id });
        }
        self.volume_bindings.insert(partition_id, volume_id);
        Ok(())
    }

    /// Returns the configured `volume_id` for `partition_id` (defaulting to
    /// `u64::from(partition_id)`).
    pub fn volume_id_for(&self, partition_id: u16) -> u64 {
        self.volume_bindings
            .get(&partition_id)
            .copied()
            .unwrap_or_else(|| u64::from(partition_id))
    }

    /// Returns the current lifecycle generation for `partition_id` (starts at `1`).
    pub fn partition_generation(&self, partition_id: u16) -> u64 {
        self.partition_generations
            .get(&partition_id)
            .copied()
            .unwrap_or(1)
    }

    /// Returns `true` if `partition_id` is currently quarantined due to a sticky
    /// backend poll error.
    pub fn is_partition_quarantined(&self, partition_id: u16) -> bool {
        self.quarantined_partitions.contains_key(&partition_id)
    }

    /// Clears quarantine for `partition_id` after the caller resets or replaces
    /// the offending backend.
    pub fn unquarantine_partition(&mut self, partition_id: u16) -> bool {
        self.quarantined_partitions.remove(&partition_id).is_some()
    }

    /// Detaches `partition_id`, advancing its monotonic generation so stale
    /// completions from the detached instance can never match a recreated
    /// backend or stay deferred forever.
    ///
    /// Drops and zeroizes buffered plaintext/deferred completions, unsubmitted
    /// carryover/pending ops, quarantine state, volume bindings, and pending
    /// notifications for the detached generation. Returns the number of dropped
    /// entries.
    pub fn detach_partition<F: P0Frame>(&mut self, partition_id: u16, frame: &F) -> usize {
        let old_gen = self.partition_generation(partition_id);
        let new_gen = old_gen.saturating_add(1);
        self.partition_generations.insert(partition_id, new_gen);
        self.quarantined_partitions.remove(&partition_id);
        self.volume_bindings.remove(&partition_id);
        self.pending_notifications.remove(&partition_id);

        let mut dropped = 0usize;
        let before_def = self.deferred_completions.len();
        self.deferred_completions
            .retain(|c| !(c.partition_id == partition_id && c.partition_gen <= old_gen));
        dropped += before_def - self.deferred_completions.len();

        if let Some(queue) = self.carryover_ops.remove(&partition_id) {
            dropped += queue.len();
        }

        let pf_keys: Vec<u16> = self.pending_flushes.keys().copied().collect();
        for dev_id in pf_keys {
            let Some(queue) = self.pending_flushes.get_mut(&dev_id) else {
                continue;
            };
            let before = queue.len();
            queue.retain(|fl| !(fl.partition_id == partition_id && fl.partition_gen <= old_gen));
            dropped += before - queue.len();
            if queue.is_empty() {
                self.pending_flushes.remove(&dev_id);
            }
        }

        let staging_view = frame.bounce_staging_view();
        let dev_keys: Vec<u16> = self.pending_device_ops.keys().copied().collect();
        for dev_id in dev_keys {
            let Some(items) = self.pending_device_ops.get_mut(&dev_id) else {
                continue;
            };
            let mut kept = Vec::with_capacity(items.len());
            for item in items.drain(..) {
                match item {
                    PlannedBatchItem::Read { read, segment } => {
                        if read.partition_id == partition_id && read.partition_gen <= old_gen {
                            let wipe = zeroize_staging(
                                staging_view,
                                read.staging_offset,
                                read.len as usize,
                            );
                            if wipe.is_err() {
                                self.stats.staging_wipe_errors =
                                    self.stats.staging_wipe_errors.saturating_add(1);
                            }
                            let _ = self
                                .staging_alloc
                                .free(read.staging_offset, read.len as usize);
                            dropped += 1;
                        } else {
                            kept.push(PlannedBatchItem::Read { read, segment });
                        }
                    }
                    PlannedBatchItem::CoalescedWrite {
                        start_sector,
                        segments,
                        members,
                    } => {
                        let all_detached = members
                            .iter()
                            .all(|m| m.partition_id == partition_id && m.partition_gen <= old_gen);
                        if all_detached {
                            for m in members {
                                let wipe =
                                    zeroize_staging(staging_view, m.staging_offset, m.len as usize);
                                if wipe.is_err() {
                                    self.stats.staging_wipe_errors =
                                        self.stats.staging_wipe_errors.saturating_add(1);
                                }
                                let _ = self.staging_alloc.free(m.staging_offset, m.len as usize);
                                dropped += 1;
                            }
                        } else {
                            kept.push(PlannedBatchItem::CoalescedWrite {
                                start_sector,
                                segments,
                                members,
                            });
                        }
                    }
                }
            }
            if kept.is_empty() {
                self.pending_device_ops.remove(&dev_id);
            } else {
                *items = kept;
            }
        }
        dropped
    }

    /// Returns total bounce-staging bytes currently quarantined pending upstream
    /// DMA quiesce across all devices.
    pub fn quarantined_staging_bytes(&self) -> usize {
        self.quarantined_staging
            .values()
            .flat_map(|v| v.iter())
            .map(|&(_, len)| len)
            .sum()
    }

    /// Returns bounce-staging bytes quarantined for `device_id`.
    pub fn quarantined_staging_bytes_for(&self, device_id: u16) -> usize {
        self.quarantined_staging
            .get(&device_id)
            .map(|v| v.iter().map(|&(_, len)| len).sum())
            .unwrap_or(0)
    }

    /// Returns total staging bytes currently held by timed-out or poll-errored
    /// synchronous `CK11` reads awaiting late completion or device reset.
    #[must_use]
    pub fn orphaned_read_staging_bytes(&self) -> usize {
        self.orphaned_read_staging
            .values()
            .map(|&(_, len)| len)
            .sum()
    }

    /// Returns staging bytes held by orphaned synchronous `CK11` reads on `device_id`.
    #[must_use]
    pub fn orphaned_read_staging_bytes_for(&self, device_id: u16) -> usize {
        self.orphaned_read_staging
            .iter()
            .filter(|(&(dev, _), _)| dev == device_id)
            .map(|(_, &(_, len))| len)
            .sum()
    }

    /// Releases bounce-staging ranges quarantined for `device_id` back to the
    /// free list after the caller/hypervisor confirms the upstream device is
    /// quiesced (no DMA in flight).
    ///
    /// Note: if quarantined staging for any device is never quiesced, a later
    /// change to the bounce-staging range will permanently fail with
    /// [`HarvesterError::StagingMismatch`].
    pub fn mark_device_quiesced(
        &mut self,
        device_id: u16,
        staging_view: &impl UntypedSliceOps,
    ) -> usize {
        let Some(ranges) = self.quarantined_staging.remove(&device_id) else {
            return 0;
        };
        let mut released = 0usize;
        for (off, len) in ranges {
            if zeroize_staging(staging_view, off, len).is_err() {
                self.stats.staging_wipe_errors = self.stats.staging_wipe_errors.saturating_add(1);
            }
            if self.staging_alloc.free(off, len) {
                released += len;
            }
        }
        released
    }

    /// Returns `true` if a fatal crypto error halted this harvester or its
    /// underlying [`VolumeCrypto`] / [`VolumeKeyTable`].
    pub fn is_halted(&self) -> bool {
        self.halted.is_some() || self.crypto.is_halted()
    }

    /// Returns cumulative harvester statistics.
    pub const fn stats(&self) -> HarvesterStats {
        self.stats
    }

    /// Borrows the underlying [`VolumeTable`].
    pub const fn volume_table(&self) -> &VolumeTable {
        &self.volume_table
    }

    /// Borrows the underlying [`VolumeCrypto`] engine.
    pub const fn crypto(&self) -> &VolumeCrypto<K> {
        &self.crypto
    }

    /// Mutably borrows the underlying [`VolumeCrypto`] engine so `CK11`
    /// shares the exact same key table (e.g., `TenantDekTable`) as guest I/O.
    pub const fn crypto_mut(&mut self) -> &mut VolumeCrypto<K> {
        &mut self.crypto
    }

    /// Permanently latches this harvester halted and zeroizes all key material
    /// in the underlying [`VolumeCrypto`] / [`VolumeKeyTable`].
    pub fn halt_and_zeroize(&mut self) {
        self.halted = Some(VolumeCryptoError::CryptoHalted);
        self.crypto.halt_and_zeroize();
        self.scratch.zeroize_bytes();
    }

    /// Synchronously reads and XTS-decrypts contiguous 4 KiB blocks for
    /// `partition_id` through this harvester's [`VolumeTable`],
    /// [`UpstreamBlkDriver`], `P0Frame` bounce-I/O path, and shared
    /// [`VolumeCrypto`].
    ///
    /// Gives up on a request to the device after `max_polls` polls, but not before
    /// [`HarvesterConfig::sync_read_timeout_ns`] have passed.
    ///
    /// Any unrelated bounce completions encountered while polling are stashed
    /// in `stashed_bounce_comps` and drained on the next [`Self::harvest_sweep`].
    /// On any error, `buf` and staging bytes are zeroized before returning.
    pub fn read_volume_blocks<F: P0Frame, D: FnMut(&mut F)>(
        &mut self,
        frame: &mut F,
        partition_id: u16,
        start_block: u64,
        buf: &mut [u8],
        max_polls: usize,
        drive: &mut D,
    ) -> Result<(), HarvesterError> {
        if self.is_halted() {
            buf.zeroize();
            return Err(HarvesterError::Crypto(VolumeCryptoError::CryptoHalted));
        }
        if !buf.len().is_multiple_of(VIRTIO_BLK_BLOCK_SIZE) {
            buf.zeroize();
            return Err(HarvesterError::InvalidConfig(
                "read_volume_blocks buffer must be a multiple of 4096 bytes",
            ));
        }
        if buf.is_empty() {
            return Ok(());
        }
        let block_count = (buf.len() / VIRTIO_BLK_BLOCK_SIZE) as u64;
        let extent = self
            .volume_table
            .extent(partition_id)
            .ok_or(HarvesterError::VolumeMismatch { partition_id })?;
        let sector_off = start_block
            .checked_mul(VIRTIO_BLK_SECTORS_PER_BLOCK)
            .ok_or(HarvesterError::VolumeMismatch { partition_id })?;
        let sector_len = block_count
            .checked_mul(VIRTIO_BLK_SECTORS_PER_BLOCK)
            .ok_or(HarvesterError::VolumeMismatch { partition_id })?;
        let rel_end = sector_off
            .checked_add(sector_len)
            .ok_or(HarvesterError::VolumeMismatch { partition_id })?;
        if rel_end > extent.num_sectors {
            buf.zeroize();
            return Err(HarvesterError::VolumeMismatch { partition_id });
        }
        let upstream_start = extent
            .start_sector
            .checked_add(sector_off)
            .ok_or(HarvesterError::VolumeMismatch { partition_id })?;
        let device_id = extent.device_id;
        let volume_id = self.volume_id_for(partition_id);

        // Fail fast before allocating any staging if this device already has an
        // orphaned synchronous read so a hung device cannot accumulate staging.
        if self.orphaned_read_staging_bytes_for(device_id) > 0 {
            buf.zeroize();
            return Err(HarvesterError::InvalidConfig(
                "upstream block device has orphaned read staging",
            ));
        }

        // Verify the tenant DEK is present before issuing upstream bounce I/O.
        if let Err(err) = self.crypto.key_table().get_volume_dek(volume_id) {
            buf.zeroize();
            if matches!(err, VolumeCryptoError::CryptoHalted) {
                self.halt_and_zeroize();
            }
            return Err(HarvesterError::Crypto(err));
        }

        let staging_range = frame.bounce_staging_range();
        let staging_len = frame
            .bounce_staging_view()
            .len()
            .min(self.config.staging_limit.unwrap_or(usize::MAX));
        let has_live_staging = !self.in_flight_ops.is_empty()
            || !self.quarantined_staging.is_empty()
            || !self.orphaned_read_staging.is_empty()
            || !self.pending_device_ops.is_empty();
        if let Err(err) =
            self.staging_alloc
                .ensure_synced(staging_range, staging_len, has_live_staging)
        {
            buf.zeroize();
            return Err(err);
        }

        // Cap each synchronous read chunk so a single hung device can hold at
        // most 25% of staging (and at most 64 KiB, rounded down to 4 KiB).
        const MAX_SYNC_READ_CHUNK_BYTES: usize = 64 * 1024;
        let fair_cap = (staging_len / 4).clamp(VIRTIO_BLK_BLOCK_SIZE, MAX_SYNC_READ_CHUNK_BYTES);
        let fair_cap_aligned = (fair_cap / VIRTIO_BLK_BLOCK_SIZE) * VIRTIO_BLK_BLOCK_SIZE;

        let mut done_bytes = 0usize;
        while done_bytes < buf.len() {
            let max_chunk = self
                .staging_alloc
                .largest_free_block()
                .min(buf.len() - done_bytes)
                .min(fair_cap_aligned);
            let chunk_len = (max_chunk / VIRTIO_BLK_BLOCK_SIZE) * VIRTIO_BLK_BLOCK_SIZE;
            if chunk_len == 0 {
                buf.zeroize();
                return Err(HarvesterError::InvalidConfig(
                    "insufficient bounce staging capacity for 4 KiB read",
                ));
            }
            let Some(staging_off) = self.staging_alloc.alloc(chunk_len) else {
                buf.zeroize();
                return Err(HarvesterError::InvalidConfig(
                    "failed to allocate bounce staging for read",
                ));
            };
            let chunk_start_sector = upstream_start + (done_bytes / VIRTIO_BLK_SECTOR_SIZE) as u64;
            let seg = [SgSegment {
                buf_offset: staging_off,
                len: chunk_len as u32,
            }];
            let req = UpstreamBlkReq::Read {
                start_sector: chunk_start_sector,
                segments: &seg,
            };
            let req_id = {
                let Some(slot) = self.devices.get_mut(&device_id) else {
                    let _ = self.staging_alloc.free(staging_off, chunk_len);
                    buf.zeroize();
                    return Err(HarvesterError::UnknownDevice { device_id });
                };
                match slot.driver.submit_batch(frame, &[req]) {
                    Ok(ids) => ids[0],
                    Err(UpstreamBlkError::PartialSubmit {
                        admitted_req_ids, ..
                    }) => {
                        // At least one descriptor was accepted by the host: retain
                        // staging ownership until late completion or reset_device.
                        if let Some(&req_id) = admitted_req_ids.first() {
                            self.orphaned_read_staging
                                .insert((device_id, req_id), (staging_off, chunk_len));
                        } else {
                            let _ = self.staging_alloc.free(staging_off, chunk_len);
                        }
                        buf.zeroize();
                        return Err(HarvesterError::InvalidConfig(
                            "upstream bounce read partially submitted",
                        ));
                    }
                    Err(err) => {
                        let _ = self.staging_alloc.free(staging_off, chunk_len);
                        buf.zeroize();
                        return Err(HarvesterError::InvalidConfig(match err {
                            UpstreamBlkError::DeviceFailed(_) => "upstream block device failed",
                            _ => "upstream bounce read submit failed",
                        }));
                    }
                }
            };

            let mut completed: Option<UpstreamBlkCompletion> = None;
            let mut comps = vec![BounceIoComp::default(); 32];
            let mut polls = 0usize;
            let start_ns = frame.monotonic_ns();
            while completed.is_none() {
                let waited_ns = frame.monotonic_ns().saturating_sub(start_ns);
                if polls >= max_polls && waited_ns >= self.config.sync_read_timeout_ns {
                    // Request is already admitted by submit_batch: retain staging
                    // ownership by (device_id, req_id) until late completion or
                    // reset_device quiescence so another device cannot reuse it.
                    self.orphaned_read_staging
                        .insert((device_id, req_id), (staging_off, chunk_len));
                    buf.zeroize();
                    return Err(HarvesterError::InvalidConfig(
                        "upstream bounce read timed out",
                    ));
                }
                if let Some(slot) = self.devices.get_mut(&device_id) {
                    if slot.driver.pending_submit_count() > 0 {
                        let _ = slot.driver.drain_pending(frame);
                    }
                }
                drive(frame);
                let n = match frame.poll_bounce_io(&mut comps) {
                    Ok(c) => usize::from(c).min(comps.len()),
                    Err(err) => {
                        // Do not zeroize or free while host DMA may still write.
                        self.orphaned_read_staging
                            .insert((device_id, req_id), (staging_off, chunk_len));
                        buf.zeroize();
                        return Err(HarvesterError::Frame(err));
                    }
                };
                for &comp in &comps[..n] {
                    let comp_dev = desc_id_device(comp.req_id);
                    if comp_dev != device_id {
                        self.stashed_bounce_comps.push_back(comp);
                        continue;
                    }
                    let is_ours = self
                        .devices
                        .get(&device_id)
                        .is_some_and(|slot| slot.driver.desc_belongs_to_req(comp.req_id, req_id));
                    if !is_ours {
                        // Check if this completes a previously orphaned sync read.
                        let orphan_match = self.devices.get_mut(&device_id).and_then(|slot| {
                            let is_orphan = self.orphaned_read_staging.keys().any(|&(d, r)| {
                                d == device_id && slot.driver.desc_belongs_to_req(comp.req_id, r)
                            });
                            if is_orphan {
                                Some(slot.driver.handle_completion(comp))
                            } else {
                                None
                            }
                        });
                        match orphan_match {
                            Some(CompletionMatch::PendingSegments { .. }) => {}
                            Some(CompletionMatch::Completed(done)) => {
                                if let Some((off, len)) = self
                                    .orphaned_read_staging
                                    .remove(&(done.device_id, done.req_id))
                                {
                                    let wipe =
                                        zeroize_staging(frame.bounce_staging_view(), off, len);
                                    self.record_wipe(wipe);
                                    let _ = self.staging_alloc.free(off, len);
                                }
                            }
                            _ => {
                                self.stashed_bounce_comps.push_back(comp);
                            }
                        }
                        continue;
                    }
                    let matched = {
                        let Some(slot) = self.devices.get_mut(&device_id) else {
                            self.stashed_bounce_comps.push_back(comp);
                            continue;
                        };
                        slot.driver.handle_completion(comp)
                    };
                    match matched {
                        CompletionMatch::PendingSegments { .. } => {}
                        CompletionMatch::Completed(done) if done.req_id == req_id => {
                            completed = Some(done);
                        }
                        CompletionMatch::Completed(_other) => {
                            self.stashed_bounce_comps.push_back(comp);
                        }
                        CompletionMatch::Unmatched(_) => {
                            self.stashed_bounce_comps.push_back(comp);
                        }
                    }
                }
                polls += 1;
            }

            let done = completed.expect("loop exits only on completion");
            let copy_ok =
                if done.result == UpstreamResult::Ok && done.bytes_done == chunk_len as u64 {
                    frame
                        .bounce_staging_view()
                        .read_bytes(staging_off, &mut buf[done_bytes..done_bytes + chunk_len])
                        .is_ok()
                } else {
                    false
                };
            if zeroize_staging(frame.bounce_staging_view(), staging_off, chunk_len).is_err() {
                self.stats.staging_wipe_errors = self.stats.staging_wipe_errors.saturating_add(1);
            }
            let _ = self.staging_alloc.free(staging_off, chunk_len);
            if !copy_ok {
                buf.zeroize();
                return Err(HarvesterError::InvalidConfig(
                    "upstream bounce read returned error or short read",
                ));
            }
            done_bytes += chunk_len;
        }

        if let Err(err) = self.crypto.decrypt_blocks(volume_id, start_block, buf) {
            buf.zeroize();
            if matches!(err, VolumeCryptoError::CryptoHalted) {
                self.halt_and_zeroize();
            }
            return Err(HarvesterError::Crypto(err));
        }
        Ok(())
    }

    /// Borrows the registered [`UpstreamBlkDriver`] for `device_id`.
    pub fn device(&self, device_id: u16) -> Option<&UpstreamBlkDriver> {
        self.devices.get(&device_id).map(|slot| &slot.driver)
    }

    /// Mutably borrows the registered [`UpstreamBlkDriver`] for `device_id`.
    pub fn device_mut(&mut self, device_id: u16) -> Option<&mut UpstreamBlkDriver> {
        self.devices
            .get_mut(&device_id)
            .map(|slot| &mut slot.driver)
    }

    /// Borrows the registered [`DeviceFlushGroup`] for `device_id`.
    pub fn flush_group(&self, device_id: u16) -> Option<&DeviceFlushGroup> {
        self.devices.get(&device_id).map(|slot| &slot.flush_group)
    }

    /// Returns the number of logical upstream R/W operations currently in flight.
    pub fn in_flight_op_count(&self) -> usize {
        self.in_flight_ops.len()
    }

    /// Returns the number of deferred guest completions waiting for their backend.
    pub fn deferred_completion_count(&self) -> usize {
        self.deferred_completions.len()
    }

    /// Returns the number of unsubmitted requests carried over due to backpressure.
    pub fn carryover_op_count(&self) -> usize {
        self.carryover_ops
            .values()
            .map(VecDeque::len)
            .sum::<usize>()
            + self
                .pending_device_ops
                .values()
                .map(Vec::len)
                .sum::<usize>()
            + self
                .pending_flushes
                .values()
                .map(VecDeque::len)
                .sum::<usize>()
    }

    fn record_flush_waiter_gen(
        &mut self,
        device_id: u16,
        partition_id: u16,
        guest_handle: UpstreamHandle,
        partition_gen: u64,
    ) {
        self.flush_waiter_gens
            .entry((device_id, partition_id, guest_handle.0))
            .or_default()
            .push_back(partition_gen);
    }

    fn take_flush_waiter_gen(&mut self, device_id: u16, waiter: FlushWaiter) -> u64 {
        let key = (device_id, waiter.agent_id, waiter.guest_handle.0);
        let gen = if let Some(queue) = self.flush_waiter_gens.get_mut(&key) {
            let popped = queue.pop_front();
            if queue.is_empty() {
                self.flush_waiter_gens.remove(&key);
            }
            popped
        } else {
            None
        };
        gen.unwrap_or_else(|| self.partition_generation(waiter.agent_id))
    }

    fn carryover_has_write_for_partition(&self, partition_id: u16, device_id: u16) -> bool {
        self.carryover_ops.get(&partition_id).is_some_and(|queue| {
            queue.iter().any(|op| {
                matches!(
                    op,
                    CarryoverOp::Write {
                        device_id: op_dev, ..
                    } if *op_dev == device_id
                )
            })
        })
    }

    fn record_quarantined_backend(
        &mut self,
        partition_id: u16,
        error: BlkBackendError,
        report: &mut SweepReport,
    ) {
        if self
            .quarantined_partitions
            .insert(partition_id, error)
            .is_none()
        {
            self.stats.quarantined_backends = self.stats.quarantined_backends.saturating_add(1);
        }
        report.backend_errors.push((partition_id, error));
    }

    fn enqueue_notification(&mut self, partition_id: u16, event_mask: u32) {
        self.pending_notifications
            .entry(partition_id)
            .and_modify(|m| *m |= event_mask)
            .or_insert(event_mask);
    }

    fn extend_notifications(&mut self, notifs: impl IntoIterator<Item = (u16, u32)>) {
        for (pid, mask) in notifs {
            self.enqueue_notification(pid, mask);
        }
    }

    /// Retries any deferred deduplicated `EVENT_IDX` guest notifications.
    pub fn flush_notifications<F: P0Frame>(&mut self, frame: &mut F) -> usize {
        let pending = core::mem::take(&mut self.pending_notifications);
        let mut sent = 0usize;
        for (pid, mask) in pending {
            if frame.inject_agent_event(pid, mask).is_ok() {
                sent += 1;
            } else {
                self.enqueue_notification(pid, mask);
            }
        }
        sent
    }

    /// Resets a registered upstream device and its [`DeviceFlushGroup`],
    /// zeroizing and **quarantining** host-submitted bounce-staging slots
    /// (until [`Self::mark_device_quiesced`]) while immediately freeing
    /// unsubmitted pending slots, and completing every affected guest descriptor
    /// with [`UpstreamResult::IoError`].
    pub fn reset_device<F: P0Frame>(
        &mut self,
        device_id: u16,
        frame: &mut F,
        backends: &mut [BlkBackend],
    ) -> Result<usize, HarvesterError> {
        if !self.devices.contains_key(&device_id) {
            return Err(HarvesterError::UnknownDevice { device_id });
        }
        let mut completions = Vec::new();
        self.collect_device_abort(device_id, frame.bounce_staging_view(), &mut completions);
        let res = self.deliver_completions(frame, backends, completions);
        let _ = self.flush_notifications(frame);
        res
    }

    fn record_wipe(&mut self, res: Result<(), FrameError>) {
        if res.is_err() {
            self.stats.staging_wipe_errors = self.stats.staging_wipe_errors.saturating_add(1);
        }
    }

    fn drain_in_flight_op(
        &mut self,
        device_id: u16,
        quarantine_slot: bool,
        staging_view: &impl UntypedSliceOps,
        op: InFlightOp,
        completions: &mut Vec<DeferredCompletion>,
    ) {
        match op {
            InFlightOp::Write { members } => {
                for m in members {
                    let wipe = zeroize_staging(staging_view, m.staging_offset, m.len as usize);
                    self.record_wipe(wipe);
                    if quarantine_slot {
                        self.quarantined_staging
                            .entry(device_id)
                            .or_default()
                            .push((m.staging_offset, m.len as usize));
                    } else {
                        let _ = self.staging_alloc.free(m.staging_offset, m.len as usize);
                    }
                    completions.push(DeferredCompletion {
                        partition_id: m.partition_id,
                        partition_gen: m.partition_gen,
                        guest_handle: m.guest_handle,
                        result: UpstreamResult::IoError,
                        read_data: None,
                    });
                }
            }
            InFlightOp::Read(r) => {
                let wipe = zeroize_staging(staging_view, r.staging_offset, r.len as usize);
                self.record_wipe(wipe);
                if quarantine_slot {
                    self.quarantined_staging
                        .entry(device_id)
                        .or_default()
                        .push((r.staging_offset, r.len as usize));
                } else {
                    let _ = self.staging_alloc.free(r.staging_offset, r.len as usize);
                }
                completions.push(DeferredCompletion {
                    partition_id: r.partition_id,
                    partition_gen: r.partition_gen,
                    guest_handle: r.guest_handle,
                    result: UpstreamResult::IoError,
                    read_data: None,
                });
            }
        }
    }

    fn collect_device_abort(
        &mut self,
        device_id: u16,
        staging_view: &impl UntypedSliceOps,
        completions: &mut Vec<DeferredCompletion>,
    ) {
        let Some(slot) = self.devices.get_mut(&device_id) else {
            return;
        };
        let aborted_ops = slot.driver.reset();
        let aborted_flushes = slot.flush_group.reset();

        for comp in aborted_ops {
            if let Some(op) = self.in_flight_ops.remove(&(device_id, comp.req_id)) {
                self.drain_in_flight_op(device_id, true, staging_view, op, completions);
            }
        }
        let orphan_keys: Vec<(u16, UpstreamReqId)> = self
            .in_flight_ops
            .keys()
            .copied()
            .filter(|&(dev, _)| dev == device_id)
            .collect();
        for key in orphan_keys {
            if let Some(op) = self.in_flight_ops.remove(&key) {
                self.drain_in_flight_op(device_id, true, staging_view, op, completions);
            }
        }
        let orphan_read_keys: Vec<(u16, UpstreamReqId)> = self
            .orphaned_read_staging
            .keys()
            .copied()
            .filter(|&(dev, _)| dev == device_id)
            .collect();
        for key in orphan_read_keys {
            if let Some((off, len)) = self.orphaned_read_staging.remove(&key) {
                let wipe = zeroize_staging(staging_view, off, len);
                self.record_wipe(wipe);
                self.quarantined_staging
                    .entry(device_id)
                    .or_default()
                    .push((off, len));
            }
        }
        if let Some(pending) = self.pending_device_ops.remove(&device_id) {
            for item in pending {
                self.fail_planned_item(staging_view, item, UpstreamResult::IoError, completions);
            }
        }
        if let Some(flushes) = self.pending_flushes.remove(&device_id) {
            for fl in flushes {
                completions.push(DeferredCompletion {
                    partition_id: fl.partition_id,
                    partition_gen: fl.partition_gen,
                    guest_handle: fl.guest_handle,
                    result: UpstreamResult::IoError,
                    read_data: None,
                });
            }
        }
        for fc in aborted_flushes {
            let gen = self.take_flush_waiter_gen(device_id, fc.waiter);
            completions.push(DeferredCompletion {
                partition_id: fc.waiter.agent_id,
                partition_gen: gen,
                guest_handle: fc.waiter.guest_handle,
                result: fc.result,
                read_data: None,
            });
        }
    }

    /// Fail-closed global halt transition shared by every fatal crypto error path.
    #[allow(clippy::too_many_arguments)]
    fn halt_and_fail_all<F: P0Frame>(
        &mut self,
        frame: &mut F,
        backends: &mut [BlkBackend],
        crypto_err: VolumeCryptoError,
        prior_completions: Vec<DeferredCompletion>,
        remaining_finished: impl IntoIterator<Item = UpstreamBlkCompletion>,
        device_ops: BTreeMap<u16, Vec<DrainedOp>>,
        device_flushes: BTreeMap<u16, Vec<PendingFlush>>,
    ) -> HarvesterError {
        self.halted = Some(crypto_err);
        self.crypto.halt_and_zeroize();
        self.scratch.zeroize_bytes();

        let mut completions = Vec::new();
        for comp in prior_completions {
            completions.push(DeferredCompletion {
                partition_id: comp.partition_id,
                partition_gen: comp.partition_gen,
                guest_handle: comp.guest_handle,
                result: UpstreamResult::IoError,
                read_data: None,
            });
        }
        for comp in self.deferred_completions.drain(..) {
            completions.push(DeferredCompletion {
                partition_id: comp.partition_id,
                partition_gen: comp.partition_gen,
                guest_handle: comp.guest_handle,
                result: UpstreamResult::IoError,
                read_data: None,
            });
        }

        for done in remaining_finished {
            if let Some(op) = self.in_flight_ops.remove(&(done.device_id, done.req_id)) {
                self.drain_in_flight_op(
                    done.device_id,
                    false,
                    frame.bounce_staging_view(),
                    op,
                    &mut completions,
                );
            }
        }

        for (_, queue) in core::mem::take(&mut self.carryover_ops) {
            for op in queue {
                completions.push(DeferredCompletion {
                    partition_id: op.partition_id(),
                    partition_gen: op.partition_gen(),
                    guest_handle: op.guest_handle(),
                    result: UpstreamResult::IoError,
                    read_data: None,
                });
            }
        }

        self.drain_sweep_ops_to_ioerr(
            frame.bounce_staging_view(),
            device_ops,
            device_flushes,
            &mut completions,
        );

        let device_ids: Vec<u16> = self.devices.keys().copied().collect();
        for device_id in device_ids {
            self.collect_device_abort(device_id, frame.bounce_staging_view(), &mut completions);
        }

        let remaining_keys: Vec<(u16, UpstreamReqId)> =
            self.in_flight_ops.keys().copied().collect();
        for key in remaining_keys {
            if let Some(op) = self.in_flight_ops.remove(&key) {
                self.drain_in_flight_op(
                    key.0,
                    true,
                    frame.bounce_staging_view(),
                    op,
                    &mut completions,
                );
            }
        }

        let wipe = zeroize_staging(frame.bounce_staging_view(), 0, self.staging_alloc.capacity);
        self.record_wipe(wipe);

        let _ = self.deliver_completions(frame, backends, completions);
        let _ = self.flush_notifications(frame);
        HarvesterError::Crypto(crypto_err)
    }

    /// Executes one full multi-agent block harvesting sweep across `backends`.
    ///
    /// 1. Refuses to run fail-closed if crypto has halted (still retrying any
    ///    deferred guest notifications and aborting any live state).
    /// 2. Validates static worker routing, duplicate IDs, volume extents, and
    ///    bounce-staging bounds.
    /// 3. Flushes any deferred notifications and completions, drains pending
    ///    segments from prior partial submits, and polls upstream bounce
    ///    completions (decrypting reads via the sweep key cache and resolving
    ///    flush groups).
    /// 4. Drains carryover ops and pending requests across healthy assigned
    ///    agent rings in rotated round-robin order with backpressure & per-agent
    ///    quotas; sticky non-`MalformedChain` poll errors quarantine only the
    ///    offending backend.
    /// 5. Coalesces non-conflicting contiguous writes per device in `O(n log k)`
    ///    and submits chunks fitting remaining descriptor headroom (carrying
    ///    over excess or `QueueFull` items without `IOERR`).
    /// 6. Enqueues drained guest flushes into each device's
    ///    [`DeviceFlushGroup`] and issues at most one upstream `FLUSH` when
    ///    covered writes settle.
    /// 7. Flushes all deferred guest `EVENT_IDX` notifications.
    pub fn harvest_sweep<F: P0Frame>(
        &mut self,
        ctx: &mut WorkerContext,
        frame: &mut F,
        backends: &mut [BlkBackend],
    ) -> Result<SweepReport, HarvesterError> {
        #[cfg(feature = "dual-check-crypto")]
        {
            self.harvest_sweep_inner(ctx, frame, backends, None)
        }
        #[cfg(not(feature = "dual-check-crypto"))]
        {
            self.harvest_sweep_inner(ctx, frame, backends)
        }
    }

    /// Fault-injection variant of [`Self::harvest_sweep`] for verifying
    /// `dual-check-crypto` fail-closed latching end-to-end.
    ///
    /// Invokes `fault_hook(volume_id, block_lba, block_index, &mut ciphertext)`
    /// immediately after encrypting each 16-byte AES block during write staging.
    /// **For DFA fault-injection testing only.**
    #[cfg(feature = "dual-check-crypto")]
    pub fn harvest_sweep_with_fault_hook<F, H>(
        &mut self,
        ctx: &mut WorkerContext,
        frame: &mut F,
        backends: &mut [BlkBackend],
        mut fault_hook: H,
    ) -> Result<SweepReport, HarvesterError>
    where
        F: P0Frame,
        H: FnMut(u64, u64, usize, &mut [u8; XTS_BLOCK_LEN]),
    {
        self.harvest_sweep_inner(ctx, frame, backends, Some(&mut fault_hook))
    }

    fn harvest_sweep_inner<F: P0Frame>(
        &mut self,
        ctx: &mut WorkerContext,
        frame: &mut F,
        backends: &mut [BlkBackend],
        #[cfg(feature = "dual-check-crypto")] mut fault_hook: Option<HarvestFaultHook<'_, '_>>,
    ) -> Result<SweepReport, HarvesterError> {
        // Step 1: Fail-closed crypto halt guard.
        if self.is_halted() {
            let err = self.halted.unwrap_or(VolumeCryptoError::CryptoHalted);
            let has_live_state = !self.in_flight_ops.is_empty()
                || !self.deferred_completions.is_empty()
                || !self.carryover_ops.is_empty()
                || !self.pending_device_ops.is_empty()
                || !self.pending_flushes.is_empty()
                || self.devices.values().any(|slot| {
                    slot.driver.active_request_count() > 0
                        || slot.driver.pending_submit_count() > 0
                        || slot.flush_group.has_pending_flush()
                });
            if has_live_state {
                let _ = self.halt_and_fail_all(
                    frame,
                    backends,
                    err,
                    Vec::new(),
                    core::iter::empty(),
                    BTreeMap::new(),
                    BTreeMap::new(),
                );
            } else {
                self.halted = Some(err);
                self.crypto.halt_and_zeroize();
                let _ = self.flush_notifications(frame);
            }
            return Err(HarvesterError::Crypto(VolumeCryptoError::CryptoHalted));
        }

        // Step 2: Validate worker routing, uniqueness, extents, and staging bounds.
        self.validate_backends(ctx, frame, backends)?;
        let staging_range = frame.bounce_staging_range();
        let staging_len = frame
            .bounce_staging_view()
            .len()
            .min(self.config.staging_limit.unwrap_or(usize::MAX));
        let has_live_staging = !self.in_flight_ops.is_empty()
            || !self.quarantined_staging.is_empty()
            || !self.orphaned_read_staging.is_empty()
            || !self.pending_device_ops.is_empty();
        self.staging_alloc
            .ensure_synced(staging_range, staging_len, has_live_staging)?;

        ctx.record_sweep();
        let mut report = SweepReport::default();
        let mut key_cache = SweepKeyCache::new();

        // Step 3a: Retry any deferred notifications and completions.
        report.notifications_sent += self.flush_notifications(frame);
        if !self.deferred_completions.is_empty() {
            let pending = core::mem::take(&mut self.deferred_completions);
            match self.deliver_completions(frame, backends, pending) {
                Ok(n) => report.guest_completions += n,
                Err(HarvesterError::Backend {
                    partition_id,
                    error,
                }) => {
                    self.record_quarantined_backend(partition_id, error, &mut report);
                    let _ = self.flush_notifications(frame);
                }
                Err(err) => {
                    let _ = self.flush_notifications(frame);
                    return Err(err);
                }
            }
        }

        // Step 3b: Drain remaining descriptors from prior PartialSubmit batches.
        for (&device_id, slot) in &mut self.devices {
            if matches!(slot.driver.state(), DeviceState::Ready)
                && slot.driver.pending_submit_count() > 0
            {
                if let Err(err) = slot.driver.drain_pending(frame) {
                    report.device_errors.push((device_id, err));
                }
            }
        }

        // Step 3c: Poll upstream bounce completions BEFORE draining stashed
        // completions so a transient poll error never loses previously stashed
        // guest completions.
        let mut polled = vec![BounceIoComp::default(); self.config.max_completions_per_sweep];
        let count = frame
            .poll_bounce_io(&mut polled)
            .map_err(HarvesterError::Frame)?;
        let count = usize::from(count).min(polled.len());
        let mut comps: Vec<BounceIoComp> = self.stashed_bounce_comps.drain(..).collect();
        comps.extend_from_slice(&polled[..count]);

        let mut finished_ops = Vec::new();
        for &comp in &comps {
            let dev_id = desc_id_device(comp.req_id);
            let Some(slot) = self.devices.get_mut(&dev_id) else {
                report.stale_completions += 1;
                self.stats.stale_completions = self.stats.stale_completions.saturating_add(1);
                continue;
            };
            match slot.driver.handle_completion(comp) {
                CompletionMatch::PendingSegments { .. } => {}
                CompletionMatch::Completed(done) => {
                    report.upstream_completions += 1;
                    finished_ops.push(done);
                }
                CompletionMatch::Unmatched(_) => {
                    report.stale_completions += 1;
                    self.stats.stale_completions = self.stats.stale_completions.saturating_add(1);
                }
            }
        }

        let mut guest_comps = Vec::new();
        let mut finished_iter = finished_ops.into_iter();
        while let Some(done) = finished_iter.next() {
            if let Some((off, len)) = self
                .orphaned_read_staging
                .remove(&(done.device_id, done.req_id))
            {
                let wipe = zeroize_staging(frame.bounce_staging_view(), off, len);
                self.record_wipe(wipe);
                let _ = self.staging_alloc.free(off, len);
                continue;
            }
            match self.process_upstream_completion(frame, &done, &mut key_cache, &mut guest_comps) {
                Ok(()) => {}
                Err(HarvesterError::Crypto(err)) => {
                    key_cache.halt_and_zeroize();
                    return Err(self.halt_and_fail_all(
                        frame,
                        backends,
                        err,
                        guest_comps,
                        finished_iter,
                        BTreeMap::new(),
                        BTreeMap::new(),
                    ));
                }
                Err(err) => return Err(err),
            }
        }
        if !guest_comps.is_empty() {
            match self.deliver_completions(frame, backends, guest_comps) {
                Ok(n) => report.guest_completions += n,
                Err(HarvesterError::Backend {
                    partition_id,
                    error,
                }) => {
                    self.record_quarantined_backend(partition_id, error, &mut report);
                    let _ = self.flush_notifications(frame);
                }
                Err(err) => {
                    let _ = self.flush_notifications(frame);
                    return Err(err);
                }
            }
        }

        // Compute current per-device descriptor headroom and per-agent usage.
        let mut agent_staging_used: BTreeMap<u16, usize> = BTreeMap::new();
        let mut agent_descs_used: BTreeMap<u16, usize> = BTreeMap::new();
        for op in self.in_flight_ops.values() {
            match op {
                InFlightOp::Write { members } => {
                    for m in members {
                        *agent_staging_used.entry(m.partition_id).or_insert(0) += m.len as usize;
                        *agent_descs_used.entry(m.partition_id).or_insert(0) += 1;
                    }
                }
                InFlightOp::Read(r) => {
                    *agent_staging_used.entry(r.partition_id).or_insert(0) += r.len as usize;
                    *agent_descs_used.entry(r.partition_id).or_insert(0) += 1;
                }
            }
        }
        for items in self.pending_device_ops.values() {
            for item in items {
                match item {
                    PlannedBatchItem::CoalescedWrite { members, .. } => {
                        for m in members {
                            *agent_staging_used.entry(m.partition_id).or_insert(0) +=
                                m.len as usize;
                            *agent_descs_used.entry(m.partition_id).or_insert(0) += 1;
                        }
                    }
                    PlannedBatchItem::Read { read, .. } => {
                        *agent_staging_used.entry(read.partition_id).or_insert(0) +=
                            read.len as usize;
                        *agent_descs_used.entry(read.partition_id).or_insert(0) += 1;
                    }
                }
            }
        }

        // Work-conserving fair share: divide only among non-quarantined agents
        // with pending, carryover, or in-flight work so a lone busy agent uses 100%.
        let active_agents = backends
            .iter()
            .filter(|b| {
                let pid = b.partition_id();
                if self.quarantined_partitions.contains_key(&pid) {
                    return false;
                }
                agent_descs_used.contains_key(&pid)
                    || self.carryover_ops.get(&pid).is_some_and(|q| !q.is_empty())
                    || frame
                        .agent_arena(pid)
                        .is_some_and(|arena| b.has_pending_avail(arena).unwrap_or(false))
            })
            .count()
            .max(1);
        let staging_quota = self
            .config
            .per_agent_staging_quota
            .unwrap_or_else(|| {
                ((self.staging_alloc.capacity / active_agents) / VIRTIO_BLK_BLOCK_SIZE)
                    * VIRTIO_BLK_BLOCK_SIZE
            })
            .max(VIRTIO_BLK_BLOCK_SIZE);
        let mut device_free_descs: BTreeMap<u16, usize> = BTreeMap::new();
        let mut max_device_descs = 1usize;
        for (&dev_id, slot) in &self.devices {
            let max_d = slot.driver.config().max_in_flight_descs;
            max_device_descs = max_device_descs.max(max_d);
            let tracked = slot.driver.pending_submit_count() + slot.driver.in_flight_desc_count();
            let pending_here: usize = self
                .pending_device_ops
                .get(&dev_id)
                .map(|items| items.iter().map(PlannedBatchItem::desc_count).sum())
                .unwrap_or(0);
            device_free_descs.insert(dev_id, max_d.saturating_sub(tracked + pending_here));
        }
        let desc_quota = self
            .config
            .per_agent_desc_quota
            .unwrap_or(max_device_descs / active_agents)
            .max(1);

        // Step 4: Drain carryover ops and pending requests across healthy agents
        // in rotated round-robin order.
        let mut device_ops: BTreeMap<u16, Vec<DrainedOp>> = BTreeMap::new();
        let mut device_flushes: BTreeMap<u16, Vec<PendingFlush>> = BTreeMap::new();
        let mut fatal_crypto_error: Option<VolumeCryptoError> = None;
        let mut deferred_notifs = Vec::new();
        let mut carryover_failures: Vec<DeferredCompletion> = Vec::new();
        let n_backends = backends.len();
        let start_idx = if n_backends == 0 {
            0
        } else {
            self.poll_cursor % n_backends
        };

        for offset in 0..n_backends {
            let idx = (start_idx + offset) % n_backends;
            let partition_id = backends[idx].partition_id();
            let device_id = backends[idx].extent().device_id;
            let partition_gen = self.partition_generation(partition_id);

            // Quarantine only the offending backend; healthy tenants keep running.
            if self.quarantined_partitions.contains_key(&partition_id) {
                continue;
            }

            // Promote any carried-over ops for this agent first.
            let mut agent_has_carryover = false;
            if let Some(mut queue) = self.carryover_ops.remove(&partition_id) {
                while let Some(op) = queue.pop_front() {
                    let dev_free = device_free_descs.get(&device_id).copied().unwrap_or(0);
                    let len_usize = match &op {
                        CarryoverOp::Write { len, .. } | CarryoverOp::Read { len, .. } => {
                            *len as usize
                        }
                    };
                    if len_usize > self.staging_alloc.capacity {
                        carryover_failures.push(DeferredCompletion {
                            partition_id: op.partition_id(),
                            partition_gen: op.partition_gen(),
                            guest_handle: op.guest_handle(),
                            result: UpstreamResult::IoError,
                            read_data: None,
                        });
                        continue;
                    }
                    if dev_free == 0 || self.staging_alloc.largest_free_block() < len_usize {
                        queue.push_front(op);
                        agent_has_carryover = true;
                        report.backpressure_deferrals += 1;
                        break;
                    }
                    let used_descs = agent_descs_used.get(&partition_id).copied().unwrap_or(0);
                    let used_staging = agent_staging_used.get(&partition_id).copied().unwrap_or(0);
                    if used_descs > 0
                        && (used_descs >= desc_quota
                            || used_staging.saturating_add(len_usize) > staging_quota)
                    {
                        queue.push_front(op);
                        agent_has_carryover = true;
                        report.backpressure_deferrals += 1;
                        break;
                    }
                    let Some(staging_offset) = self.staging_alloc.alloc(len_usize) else {
                        queue.push_front(op);
                        agent_has_carryover = true;
                        report.backpressure_deferrals += 1;
                        break;
                    };

                    match op {
                        CarryoverOp::Write {
                            partition_id,
                            partition_gen,
                            device_id,
                            guest_handle,
                            location,
                            guest_sector,
                            sector_count,
                            plaintext,
                            len,
                        } => {
                            let volume_id = self.volume_id_for(partition_id);
                            let enc_res: Result<(), Option<VolumeCryptoError>> = (|| {
                                let cipher = key_cache
                                    .get_or_derive(&mut self.crypto, volume_id)
                                    .map_err(Some)?;
                                if self.scratch.len() < VIRTIO_BLK_BLOCK_SIZE {
                                    self.scratch.resize_zeroed(VIRTIO_BLK_BLOCK_SIZE);
                                }
                                let mut off = 0usize;
                                while off < len_usize {
                                    let block_sector =
                                        guest_sector + (off / VIRTIO_BLK_SECTOR_SIZE) as u64;
                                    let block_lba = block_sector / VIRTIO_BLK_SECTORS_PER_BLOCK;
                                    self.scratch.as_mut_slice()[..VIRTIO_BLK_BLOCK_SIZE]
                                        .copy_from_slice(
                                            &plaintext.as_slice()[off..off + VIRTIO_BLK_BLOCK_SIZE],
                                        );
                                    #[cfg(feature = "dual-check-crypto")]
                                    let r = if let Some(hook) = fault_hook.as_deref_mut() {
                                        cipher.encrypt_blocks_with_fault_hook(
                                            block_lba,
                                            &mut self.scratch.as_mut_slice()
                                                [..VIRTIO_BLK_BLOCK_SIZE],
                                            |blk_idx, blk| hook(volume_id, block_lba, blk_idx, blk),
                                        )
                                    } else {
                                        cipher.encrypt_sectors(
                                            block_sector,
                                            &mut self.scratch.as_mut_slice()
                                                [..VIRTIO_BLK_BLOCK_SIZE],
                                        )
                                    };
                                    #[cfg(not(feature = "dual-check-crypto"))]
                                    let r = {
                                        let _ = block_lba;
                                        cipher.encrypt_sectors(
                                            block_sector,
                                            &mut self.scratch.as_mut_slice()
                                                [..VIRTIO_BLK_BLOCK_SIZE],
                                        )
                                    };
                                    r.map_err(Some)?;
                                    if frame
                                        .bounce_staging_view()
                                        .write_bytes(
                                            staging_offset + off,
                                            &self.scratch.as_slice()[..VIRTIO_BLK_BLOCK_SIZE],
                                        )
                                        .is_err()
                                    {
                                        // Wipe and free once in the outer error handler; do not
                                        // treat a staging write failure as a global crypto halt.
                                        return Err(None);
                                    }
                                    self.scratch.zeroize_bytes();
                                    off += VIRTIO_BLK_BLOCK_SIZE;
                                }
                                Ok(())
                            })(
                            );

                            if let Err(maybe_err) = enc_res {
                                self.scratch.zeroize_bytes();
                                let wipe = zeroize_staging(
                                    frame.bounce_staging_view(),
                                    staging_offset,
                                    len_usize,
                                );
                                self.record_wipe(wipe);
                                let _ = self.staging_alloc.free(staging_offset, len_usize);
                                carryover_failures.push(DeferredCompletion {
                                    partition_id,
                                    partition_gen,
                                    guest_handle,
                                    result: UpstreamResult::IoError,
                                    read_data: None,
                                });
                                if let Some(err) = maybe_err {
                                    if matches!(
                                        err,
                                        VolumeCryptoError::DualCheckMismatch
                                            | VolumeCryptoError::CryptoHalted
                                    ) {
                                        key_cache.halt_and_zeroize();
                                        fatal_crypto_error = Some(err);
                                        break;
                                    }
                                }
                                continue;
                            }
                            *agent_staging_used.entry(partition_id).or_insert(0) += len_usize;
                            *agent_descs_used.entry(partition_id).or_insert(0) += 1;
                            if let Some(free) = device_free_descs.get_mut(&device_id) {
                                *free = free.saturating_sub(1);
                            }
                            device_ops
                                .entry(device_id)
                                .or_default()
                                .push(DrainedOp::Write(PendingWrite {
                                    partition_id,
                                    partition_gen,
                                    guest_handle,
                                    start_sector: location.sector,
                                    sector_count,
                                    staging_offset,
                                    len,
                                }));
                            report.writes_staged += 1;
                        }
                        CarryoverOp::Read {
                            partition_id,
                            partition_gen,
                            device_id,
                            guest_handle,
                            location,
                            guest_sector,
                            sector_count,
                            len,
                        } => {
                            *agent_staging_used.entry(partition_id).or_insert(0) += len_usize;
                            *agent_descs_used.entry(partition_id).or_insert(0) += 1;
                            if let Some(free) = device_free_descs.get_mut(&device_id) {
                                *free = free.saturating_sub(1);
                            }
                            device_ops
                                .entry(device_id)
                                .or_default()
                                .push(DrainedOp::Read(PendingRead {
                                    device_id,
                                    partition_id,
                                    partition_gen,
                                    guest_handle,
                                    start_sector: location.sector,
                                    guest_sector,
                                    sector_count,
                                    staging_offset,
                                    len,
                                }));
                            report.reads_staged += 1;
                        }
                    }
                }
                if !queue.is_empty() {
                    self.carryover_ops.insert(partition_id, queue);
                }
            }

            if fatal_crypto_error.is_some() {
                break;
            }
            if agent_has_carryover {
                continue;
            }

            if self
                .pending_device_ops
                .get(&device_id)
                .is_some_and(|v| !v.is_empty())
            {
                report.backpressure_deferrals += 1;
                continue;
            }

            let Some(arena) = frame.agent_arena(partition_id) else {
                self.extend_notifications(deferred_notifs);
                key_cache.halt_and_zeroize();
                self.abort_unsubmitted_sweep_ops(frame, backends, device_ops, device_flushes);
                let _ = self.flush_notifications(frame);
                return Err(HarvesterError::MissingArena { partition_id });
            };
            let staging_view = frame.bounce_staging_view();
            let mut collector = SweepCollector {
                volume_table: &self.volume_table,
                volume_bindings: &self.volume_bindings,
                partition_gen,
                crypto: &mut self.crypto,
                key_cache: &mut key_cache,
                staging_alloc: &mut self.staging_alloc,
                staging_view,
                scratch: &mut self.scratch,
                agent_staging_used: &mut agent_staging_used,
                agent_descs_used: &mut agent_descs_used,
                device_free_descs: &mut device_free_descs,
                staging_quota,
                desc_quota,
                device_ops: &mut device_ops,
                device_flushes: &mut device_flushes,
                carryover_ops: &mut self.carryover_ops,
                writes_staged: &mut report.writes_staged,
                reads_staged: &mut report.reads_staged,
                flushes_enqueued: &mut report.flushes_enqueued,
                backpressure_deferrals: &mut report.backpressure_deferrals,
                staging_wipe_errors: &mut self.stats.staging_wipe_errors,
                fatal_crypto_error: &mut fatal_crypto_error,
                #[cfg(feature = "dual-check-crypto")]
                fault_hook: fault_hook.as_deref_mut(),
                #[cfg(not(feature = "dual-check-crypto"))]
                _phantom_h: core::marker::PhantomData,
            };
            let mut injector = DeferredInjector {
                partition_id,
                queue: &mut deferred_notifs,
            };

            let mut polled = 0usize;
            while polled < self.config.per_agent_budget {
                let dev_free = collector
                    .device_free_descs
                    .get(&device_id)
                    .copied()
                    .unwrap_or(0);
                let used_descs = collector
                    .agent_descs_used
                    .get(&partition_id)
                    .copied()
                    .unwrap_or(0);
                let used_staging = collector
                    .agent_staging_used
                    .get(&partition_id)
                    .copied()
                    .unwrap_or(0);
                let at_quota = used_descs > 0
                    && (used_descs >= collector.desc_quota
                        || used_staging >= collector.staging_quota);
                if dev_free == 0
                    || collector.staging_alloc.largest_free_block() < VIRTIO_BLK_BLOCK_SIZE
                    || at_quota
                {
                    *collector.backpressure_deferrals += 1;
                    break;
                }

                match backends[idx].poll_one(arena, &mut collector, &mut injector) {
                    Ok(PollOutcome::Empty) => break,
                    Ok(PollOutcome::Submitted { .. }) => {
                        polled += 1;
                    }
                    Ok(PollOutcome::CompletedSync { .. }) => {
                        polled += 1;
                        report.sync_rejections += 1;
                        self.stats.sync_rejections = self.stats.sync_rejections.saturating_add(1);
                    }
                    Ok(PollOutcome::DroppedMalformedChain { .. }) => {
                        polled += 1;
                        report.dropped_malformed_chains += 1;
                        self.stats.dropped_malformed_chains =
                            self.stats.dropped_malformed_chains.saturating_add(1);
                    }
                    Err(error) => {
                        self.quarantined_partitions.insert(partition_id, error);
                        self.stats.quarantined_backends =
                            self.stats.quarantined_backends.saturating_add(1);
                        report.backend_errors.push((partition_id, error));
                        break;
                    }
                }

                if collector.fatal_crypto_error.is_some()
                    || collector
                        .carryover_ops
                        .get(&partition_id)
                        .is_some_and(|q| !q.is_empty())
                {
                    break;
                }
            }

            if fatal_crypto_error.is_some() {
                break;
            }
        }
        self.poll_cursor = self.poll_cursor.wrapping_add(1);
        self.extend_notifications(deferred_notifs);
        key_cache.halt_and_zeroize();

        if let Some(crypto_err) = fatal_crypto_error {
            return Err(self.halt_and_fail_all(
                frame,
                backends,
                crypto_err,
                carryover_failures,
                core::iter::empty(),
                device_ops,
                device_flushes,
            ));
        }

        self.stats.backpressure_deferrals = self
            .stats
            .backpressure_deferrals
            .saturating_add(report.backpressure_deferrals as u64);

        self.stats.guest_writes_staged = self
            .stats
            .guest_writes_staged
            .saturating_add(report.writes_staged as u64);
        self.stats.guest_reads_staged = self
            .stats
            .guest_reads_staged
            .saturating_add(report.reads_staged as u64);
        self.stats.guest_flushes_enqueued = self
            .stats
            .guest_flushes_enqueued
            .saturating_add(report.flushes_enqueued as u64);

        // Step 5: Coalesce writes and submit chunks fitting upstream descriptor headroom.
        let mut submit_failures: Vec<DeferredCompletion> = carryover_failures;
        let mut active_dev_ids: Vec<u16> = device_ops.keys().copied().collect();
        for &dev_id in self.pending_device_ops.keys() {
            if !active_dev_ids.contains(&dev_id) {
                active_dev_ids.push(dev_id);
            }
        }
        active_dev_ids.sort_unstable();

        for device_id in active_dev_ids {
            let max_sg = {
                let Some(slot) = self.devices.get(&device_id) else {
                    if !submit_failures.is_empty() {
                        let _ = self.deliver_completions(frame, backends, submit_failures);
                    }
                    self.abort_unsubmitted_sweep_ops(frame, backends, device_ops, device_flushes);
                    let _ = self.flush_notifications(frame);
                    return Err(HarvesterError::UnknownDevice { device_id });
                };
                slot.driver.config().max_sg_segments
            };

            let mut planned = self
                .pending_device_ops
                .remove(&device_id)
                .unwrap_or_default();
            if let Some(ops) = device_ops.remove(&device_id) {
                let (mut new_planned, merges) = plan_device_batch(ops, max_sg);
                report.coalesced_merges += merges;
                self.stats.coalesced_merges =
                    self.stats.coalesced_merges.saturating_add(merges as u64);
                planned.append(&mut new_planned);
            }

            if planned.is_empty() {
                continue;
            }

            let available = {
                let slot = self
                    .devices
                    .get(&device_id)
                    .expect("device verified present");
                let tracked =
                    slot.driver.pending_submit_count() + slot.driver.in_flight_desc_count();
                slot.driver
                    .config()
                    .max_in_flight_descs
                    .saturating_sub(tracked)
            };

            let mut split_at = 0usize;
            let mut descs_used = 0usize;
            for item in &planned {
                let need = item.desc_count();
                if descs_used + need <= available {
                    descs_used += need;
                    split_at += 1;
                } else {
                    break;
                }
            }

            if split_at == 0 {
                self.pending_device_ops.insert(device_id, planned);
                report.backpressure_deferrals += 1;
                self.stats.backpressure_deferrals =
                    self.stats.backpressure_deferrals.saturating_add(1);
                continue;
            }

            let remainder = planned.split_off(split_at);
            if !remainder.is_empty() {
                self.pending_device_ops.insert(device_id, remainder);
                report.backpressure_deferrals += 1;
                self.stats.backpressure_deferrals =
                    self.stats.backpressure_deferrals.saturating_add(1);
            }

            self.submit_planned_chunk(device_id, frame, planned, &mut report, &mut submit_failures);
        }

        // Step 6: Append drained guest flushes to per-device pending queues, and
        // enqueue into `flush_group` strictly after all earlier deferred writes
        // for that device have been submitted and tracked via `track_write`.
        for (device_id, flushes) in device_flushes {
            if !self.devices.contains_key(&device_id) {
                for fl in flushes {
                    submit_failures.push(DeferredCompletion {
                        partition_id: fl.partition_id,
                        partition_gen: fl.partition_gen,
                        guest_handle: fl.guest_handle,
                        result: UpstreamResult::IoError,
                        read_data: None,
                    });
                }
                continue;
            }
            self.pending_flushes
                .entry(device_id)
                .or_default()
                .extend(flushes);
        }

        let flush_dev_ids: Vec<u16> = self.pending_flushes.keys().copied().collect();
        for device_id in flush_dev_ids {
            let device_has_pending_writes = self
                .pending_device_ops
                .get(&device_id)
                .is_some_and(|v| !v.is_empty());
            let Some(flushes) = self.pending_flushes.remove(&device_id) else {
                continue;
            };
            let mut deferred = VecDeque::new();
            for fl in flushes {
                let blocked_by_own_carryover =
                    self.carryover_has_write_for_partition(fl.partition_id, device_id);
                if device_has_pending_writes || blocked_by_own_carryover {
                    deferred.push_back(fl);
                    report.backpressure_deferrals += 1;
                    self.stats.backpressure_deferrals =
                        self.stats.backpressure_deferrals.saturating_add(1);
                    continue;
                }
                let waiter = FlushWaiter::new(fl.partition_id, fl.guest_handle);
                let enq_ok = self
                    .devices
                    .get_mut(&device_id)
                    .expect("device verified present")
                    .flush_group
                    .enqueue_flush(waiter)
                    .is_ok();
                if enq_ok {
                    self.record_flush_waiter_gen(
                        device_id,
                        fl.partition_id,
                        fl.guest_handle,
                        fl.partition_gen,
                    );
                } else {
                    submit_failures.push(DeferredCompletion {
                        partition_id: fl.partition_id,
                        partition_gen: fl.partition_gen,
                        guest_handle: fl.guest_handle,
                        result: UpstreamResult::IoError,
                        read_data: None,
                    });
                }
            }
            if !deferred.is_empty() {
                self.pending_flushes.insert(device_id, deferred);
            }
        }

        // Step 7: Issue at most one coalesced upstream FLUSH per ready device.
        let device_ids: Vec<u16> = self.devices.keys().copied().collect();
        for device_id in device_ids {
            let outcome = {
                let slot = self
                    .devices
                    .get_mut(&device_id)
                    .expect("device_id from self.devices");
                slot.flush_group.try_issue_flush(&mut slot.driver, frame)
            };
            match outcome {
                Ok(FlushIssueOutcome::NotReady) => {}
                Ok(FlushIssueOutcome::Issued { .. }) => {
                    report.upstream_flushes_issued += 1;
                    self.stats.upstream_flushes_issued =
                        self.stats.upstream_flushes_issued.saturating_add(1);
                }
                Ok(FlushIssueOutcome::DeviceFailed {
                    reason,
                    completions,
                }) => {
                    report
                        .device_errors
                        .push((device_id, UpstreamBlkError::DeviceFailed(reason)));
                    for fc in completions {
                        let gen = self.take_flush_waiter_gen(device_id, fc.waiter);
                        submit_failures.push(DeferredCompletion {
                            partition_id: fc.waiter.agent_id,
                            partition_gen: gen,
                            guest_handle: fc.waiter.guest_handle,
                            result: fc.result,
                            read_data: None,
                        });
                    }
                }
                Err(FlushGroupError::Submit(err)) => {
                    report.device_errors.push((device_id, err));
                }
                Err(error) => {
                    if !submit_failures.is_empty() {
                        let _ = self.deliver_completions(frame, backends, submit_failures);
                    }
                    let _ = self.flush_notifications(frame);
                    return Err(HarvesterError::FlushGroup { device_id, error });
                }
            }
        }

        if !submit_failures.is_empty() {
            match self.deliver_completions(frame, backends, submit_failures) {
                Ok(n) => report.guest_completions += n,
                Err(HarvesterError::Backend {
                    partition_id,
                    error,
                }) => {
                    self.record_quarantined_backend(partition_id, error, &mut report);
                    let _ = self.flush_notifications(frame);
                }
                Err(err) => {
                    let _ = self.flush_notifications(frame);
                    return Err(err);
                }
            }
        }

        // Step 8: Flush all deferred EVENT_IDX notifications.
        report.notifications_sent += self.flush_notifications(frame);
        self.stats.sweeps = self.stats.sweeps.saturating_add(1);

        Ok(report)
    }

    fn submit_planned_chunk<F: P0Frame>(
        &mut self,
        device_id: u16,
        frame: &mut F,
        planned: Vec<PlannedBatchItem>,
        report: &mut SweepReport,
        submit_failures: &mut Vec<DeferredCompletion>,
    ) {
        let submit_res = {
            let slot = self
                .devices
                .get_mut(&device_id)
                .expect("device verified present");
            let reqs: Vec<UpstreamBlkReq<'_>> = planned
                .iter()
                .map(|item| match item {
                    PlannedBatchItem::CoalescedWrite {
                        start_sector,
                        segments,
                        ..
                    } => UpstreamBlkReq::Write {
                        start_sector: *start_sector,
                        segments,
                    },
                    PlannedBatchItem::Read { read, segment } => UpstreamBlkReq::Read {
                        start_sector: read.start_sector,
                        segments: segment,
                    },
                })
                .collect();
            report.batches_submitted += 1;
            self.stats.batches_submitted = self.stats.batches_submitted.saturating_add(1);
            slot.driver.submit_batch(frame, &reqs)
        };

        match submit_res {
            Ok(req_ids) => {
                self.record_admitted_items(device_id, &req_ids, planned);
                report.upstream_reqs_admitted += req_ids.len();
                self.stats.upstream_reqs_admitted = self
                    .stats
                    .upstream_reqs_admitted
                    .saturating_add(req_ids.len() as u64);
            }
            Err(UpstreamBlkError::QueueFull { .. }) => {
                let mut existing = self
                    .pending_device_ops
                    .remove(&device_id)
                    .unwrap_or_default();
                let mut combined = planned;
                combined.append(&mut existing);
                self.pending_device_ops.insert(device_id, combined);
                report.backpressure_deferrals += 1;
                self.stats.backpressure_deferrals =
                    self.stats.backpressure_deferrals.saturating_add(1);
            }
            Err(err @ UpstreamBlkError::PartialSubmit { .. }) => {
                let admitted_count = match &err {
                    UpstreamBlkError::PartialSubmit {
                        admitted_req_ids, ..
                    } => admitted_req_ids.len(),
                    _ => unreachable!(),
                };
                report.upstream_reqs_admitted += admitted_count;
                self.stats.upstream_reqs_admitted = self
                    .stats
                    .upstream_reqs_admitted
                    .saturating_add(admitted_count as u64);

                let mut iter = planned.into_iter();
                if let UpstreamBlkError::PartialSubmit {
                    ref admitted_req_ids,
                    ..
                } = err
                {
                    let admitted_items: Vec<PlannedBatchItem> =
                        iter.by_ref().take(admitted_count).collect();
                    self.record_admitted_items(device_id, admitted_req_ids, admitted_items);
                }

                for item in iter {
                    self.fail_planned_item(
                        frame.bounce_staging_view(),
                        item,
                        UpstreamResult::IoError,
                        submit_failures,
                    );
                }
                report.device_errors.push((device_id, err));
            }
            Err(err) if planned.len() > 1 && !matches!(err, UpstreamBlkError::DeviceFailed(_)) => {
                for item in planned {
                    self.submit_planned_chunk(
                        device_id,
                        frame,
                        vec![item],
                        report,
                        submit_failures,
                    );
                }
            }
            Err(err) => {
                for item in planned {
                    self.fail_planned_item(
                        frame.bounce_staging_view(),
                        item,
                        UpstreamResult::IoError,
                        submit_failures,
                    );
                }
                report.device_errors.push((device_id, err));
            }
        }
    }

    fn record_admitted_items(
        &mut self,
        device_id: u16,
        req_ids: &[UpstreamReqId],
        items: Vec<PlannedBatchItem>,
    ) {
        debug_assert_eq!(req_ids.len(), items.len());
        let slot = self
            .devices
            .get_mut(&device_id)
            .expect("device verified present");
        for (&req_id, item) in req_ids.iter().zip(items) {
            match item {
                PlannedBatchItem::CoalescedWrite { members, .. } => {
                    // Later flushes wait for the tracked writes. Keep the call out of
                    // the assertion, because release builds leave that out.
                    let tracked = slot.flush_group.track_write(req_id);
                    // It can't fail: `UpstreamBlkDriver` admits each `req_id` only once.
                    debug_assert!(tracked.is_ok(), "{tracked:?}");
                    self.in_flight_ops
                        .insert((device_id, req_id), InFlightOp::Write { members });
                }
                PlannedBatchItem::Read { read, .. } => {
                    self.in_flight_ops
                        .insert((device_id, req_id), InFlightOp::Read(read));
                }
            }
        }
    }

    fn validate_backends<F: P0Frame>(
        &self,
        ctx: &WorkerContext,
        frame: &F,
        backends: &[BlkBackend],
    ) -> Result<(), HarvesterError> {
        for (i, backend) in backends.iter().enumerate() {
            let partition_id = backend.partition_id();
            if !ctx.is_assigned(partition_id) {
                return Err(HarvesterError::UnassignedPartition { partition_id });
            }
            if backends[..i]
                .iter()
                .any(|other| other.partition_id() == partition_id)
            {
                return Err(HarvesterError::DuplicatePartition { partition_id });
            }
            let Some(expected_extent) = self.volume_table.extent(partition_id) else {
                return Err(HarvesterError::VolumeMismatch { partition_id });
            };
            if expected_extent != backend.extent() {
                return Err(HarvesterError::VolumeMismatch { partition_id });
            }
            let device_id = expected_extent.device_id;
            if !self.devices.contains_key(&device_id) {
                return Err(HarvesterError::UnknownDevice { device_id });
            }
            if frame.agent_arena(partition_id).is_none() {
                return Err(HarvesterError::MissingArena { partition_id });
            }
        }
        Ok(())
    }

    fn process_upstream_completion<F: P0Frame>(
        &mut self,
        frame: &F,
        done: &UpstreamBlkCompletion,
        key_cache: &mut SweepKeyCache,
        guest_comps: &mut Vec<DeferredCompletion>,
    ) -> Result<(), HarvesterError> {
        let key = (done.device_id, done.req_id);
        let mut fatal_crypto: Option<VolumeCryptoError> = None;

        if let Some(op) = self.in_flight_ops.remove(&key) {
            match op {
                InFlightOp::Write { members } => {
                    for m in members {
                        let wipe = zeroize_staging(
                            frame.bounce_staging_view(),
                            m.staging_offset,
                            m.len as usize,
                        );
                        self.record_wipe(wipe);
                        let _ = self.staging_alloc.free(m.staging_offset, m.len as usize);
                        if m.partition_gen != self.partition_generation(m.partition_id) {
                            self.stats.stale_completions =
                                self.stats.stale_completions.saturating_add(1);
                            continue;
                        }
                        guest_comps.push(DeferredCompletion {
                            partition_id: m.partition_id,
                            partition_gen: m.partition_gen,
                            guest_handle: m.guest_handle,
                            result: done.result,
                            read_data: None,
                        });
                    }
                }
                InFlightOp::Read(read) => {
                    let is_stale_gen =
                        read.partition_gen != self.partition_generation(read.partition_id);
                    let (result, read_data) = if is_stale_gen {
                        self.stats.stale_completions =
                            self.stats.stale_completions.saturating_add(1);
                        (UpstreamResult::IoError, None)
                    } else {
                        self.complete_read_from_staging(
                            frame.bounce_staging_view(),
                            done,
                            read,
                            key_cache,
                            &mut fatal_crypto,
                        )
                    };
                    let wipe = zeroize_staging(
                        frame.bounce_staging_view(),
                        read.staging_offset,
                        read.len as usize,
                    );
                    self.record_wipe(wipe);
                    let _ = self
                        .staging_alloc
                        .free(read.staging_offset, read.len as usize);
                    if !is_stale_gen {
                        guest_comps.push(DeferredCompletion {
                            partition_id: read.partition_id,
                            partition_gen: read.partition_gen,
                            guest_handle: read.guest_handle,
                            result,
                            read_data,
                        });
                    }
                }
            }
        }

        let flush_comps = self
            .devices
            .get_mut(&done.device_id)
            .map(|slot| slot.flush_group.on_upstream_completion(done))
            .unwrap_or_default();
        for fc in flush_comps {
            let gen = self.take_flush_waiter_gen(done.device_id, fc.waiter);
            guest_comps.push(DeferredCompletion {
                partition_id: fc.waiter.agent_id,
                partition_gen: gen,
                guest_handle: fc.waiter.guest_handle,
                result: fc.result,
                read_data: None,
            });
        }

        if let Some(err) = fatal_crypto {
            self.halted = Some(err);
            self.crypto.halt_and_zeroize();
            key_cache.halt_and_zeroize();
            return Err(HarvesterError::Crypto(err));
        }

        Ok(())
    }

    fn complete_read_from_staging(
        &mut self,
        staging_view: &impl UntypedSliceOps,
        done: &UpstreamBlkCompletion,
        read: PendingRead,
        key_cache: &mut SweepKeyCache,
        fatal_crypto: &mut Option<VolumeCryptoError>,
    ) -> (UpstreamResult, Option<ZeroizingBytes>) {
        if done.result != UpstreamResult::Ok {
            return (done.result, None);
        }

        let len_usize = read.len as usize;
        if done.bytes_done != u64::from(read.len)
            || len_usize == 0
            || !len_usize.is_multiple_of(VIRTIO_BLK_BLOCK_SIZE)
            || !read
                .guest_sector
                .is_multiple_of(VIRTIO_BLK_SECTORS_PER_BLOCK)
        {
            return (UpstreamResult::IoError, None);
        }

        let Some(extent) = self.volume_table.extent(read.partition_id) else {
            return (UpstreamResult::IoError, None);
        };
        let expected_loc = UpstreamLocation {
            device_id: read.device_id,
            sector: read.start_sector,
        };
        if extent.translate(read.guest_sector, read.sector_count) != Ok(expected_loc) {
            return (UpstreamResult::IoError, None);
        }

        let mut decrypted = ZeroizingBytes::new(len_usize);
        if staging_view
            .read_bytes(read.staging_offset, decrypted.as_mut_slice())
            .is_err()
        {
            return (UpstreamResult::IoError, None);
        }

        let volume_id = self.volume_id_for(read.partition_id);
        let cipher = match key_cache.get_or_derive(&mut self.crypto, volume_id) {
            Ok(c) => c,
            Err(err) => {
                if matches!(
                    err,
                    VolumeCryptoError::DualCheckMismatch | VolumeCryptoError::CryptoHalted
                ) {
                    *fatal_crypto = Some(err);
                }
                return (UpstreamResult::IoError, None);
            }
        };

        if let Err(err) = cipher.decrypt_sectors(read.guest_sector, decrypted.as_mut_slice()) {
            if matches!(
                err,
                VolumeCryptoError::DualCheckMismatch | VolumeCryptoError::CryptoHalted
            ) {
                self.crypto.halt_and_zeroize();
                key_cache.halt_and_zeroize();
                *fatal_crypto = Some(err);
            }
            return (UpstreamResult::IoError, None);
        }

        (UpstreamResult::Ok, Some(decrypted))
    }

    fn drain_sweep_ops_to_ioerr(
        &mut self,
        staging_view: &impl UntypedSliceOps,
        device_ops: BTreeMap<u16, Vec<DrainedOp>>,
        device_flushes: BTreeMap<u16, Vec<PendingFlush>>,
        completions: &mut Vec<DeferredCompletion>,
    ) {
        for (_dev_id, ops) in device_ops {
            for op in ops {
                match op {
                    DrainedOp::Write(w) => {
                        let wipe = zeroize_staging(staging_view, w.staging_offset, w.len as usize);
                        self.record_wipe(wipe);
                        let _ = self.staging_alloc.free(w.staging_offset, w.len as usize);
                        completions.push(DeferredCompletion {
                            partition_id: w.partition_id,
                            partition_gen: w.partition_gen,
                            guest_handle: w.guest_handle,
                            result: UpstreamResult::IoError,
                            read_data: None,
                        });
                    }
                    DrainedOp::Read(r) => {
                        let wipe = zeroize_staging(staging_view, r.staging_offset, r.len as usize);
                        self.record_wipe(wipe);
                        let _ = self.staging_alloc.free(r.staging_offset, r.len as usize);
                        completions.push(DeferredCompletion {
                            partition_id: r.partition_id,
                            partition_gen: r.partition_gen,
                            guest_handle: r.guest_handle,
                            result: UpstreamResult::IoError,
                            read_data: None,
                        });
                    }
                }
            }
        }
        for (_dev_id, flushes) in device_flushes {
            for fl in flushes {
                completions.push(DeferredCompletion {
                    partition_id: fl.partition_id,
                    partition_gen: fl.partition_gen,
                    guest_handle: fl.guest_handle,
                    result: UpstreamResult::IoError,
                    read_data: None,
                });
            }
        }
    }

    fn abort_unsubmitted_sweep_ops<F: P0Frame>(
        &mut self,
        frame: &mut F,
        backends: &mut [BlkBackend],
        device_ops: BTreeMap<u16, Vec<DrainedOp>>,
        device_flushes: BTreeMap<u16, Vec<PendingFlush>>,
    ) {
        let mut completions = Vec::new();
        self.drain_sweep_ops_to_ioerr(
            frame.bounce_staging_view(),
            device_ops,
            device_flushes,
            &mut completions,
        );
        let _ = self.deliver_completions(frame, backends, completions);
    }

    fn fail_planned_item<S: UntypedSliceOps>(
        &mut self,
        staging_view: &S,
        item: PlannedBatchItem,
        result: UpstreamResult,
        out: &mut Vec<DeferredCompletion>,
    ) {
        match item {
            PlannedBatchItem::CoalescedWrite { members, .. } => {
                for m in members {
                    let wipe = zeroize_staging(staging_view, m.staging_offset, m.len as usize);
                    self.record_wipe(wipe);
                    let _ = self.staging_alloc.free(m.staging_offset, m.len as usize);
                    out.push(DeferredCompletion {
                        partition_id: m.partition_id,
                        partition_gen: m.partition_gen,
                        guest_handle: m.guest_handle,
                        result,
                        read_data: None,
                    });
                }
            }
            PlannedBatchItem::Read { read: r, .. } => {
                let wipe = zeroize_staging(staging_view, r.staging_offset, r.len as usize);
                self.record_wipe(wipe);
                let _ = self.staging_alloc.free(r.staging_offset, r.len as usize);
                out.push(DeferredCompletion {
                    partition_id: r.partition_id,
                    partition_gen: r.partition_gen,
                    guest_handle: r.guest_handle,
                    result,
                    read_data: None,
                });
            }
        }
    }

    fn deliver_completions<F: P0Frame>(
        &mut self,
        frame: &F,
        backends: &mut [BlkBackend],
        completions: Vec<DeferredCompletion>,
    ) -> Result<usize, HarvesterError> {
        let mut delivered = 0usize;
        let mut notifs = Vec::new();
        let mut first_err: Option<HarvesterError> = None;
        for comp in completions {
            if comp.partition_gen != self.partition_generation(comp.partition_id) {
                self.stats.stale_completions = self.stats.stale_completions.saturating_add(1);
                continue;
            }
            let Some(idx) = backends
                .iter()
                .position(|b| b.partition_id() == comp.partition_id)
            else {
                self.deferred_completions.push(comp);
                continue;
            };
            let Some(arena) = frame.agent_arena(comp.partition_id) else {
                self.deferred_completions.push(comp);
                continue;
            };
            let mut injector = DeferredInjector {
                partition_id: comp.partition_id,
                queue: &mut notifs,
            };
            let data_ref = comp.read_data.as_ref().map(ZeroizingBytes::as_slice);
            let outcome: Result<CompletionOutcome, BlkBackendError> = backends[idx]
                .on_upstream_complete_with_data(
                    arena,
                    &mut injector,
                    comp.guest_handle,
                    comp.result,
                    data_ref,
                );
            match outcome {
                Ok(_) => {
                    delivered += 1;
                    self.stats.guest_completions_delivered =
                        self.stats.guest_completions_delivered.saturating_add(1);
                }
                Err(error) => {
                    if first_err.is_none() {
                        first_err = Some(HarvesterError::Backend {
                            partition_id: comp.partition_id,
                            error,
                        });
                    }
                }
            }
        }
        self.extend_notifications(notifs);
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(delivered)
    }
}

#[cfg(test)]
mod tests {
    use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
    use hv_abi::{
        AttestationReq, BounceIoDesc, BounceIoOp, HvStatus, PartitionLoadSpec, PartitionOp,
        SnapCommitAckNotice, EV_VIRTIO_BLK, VIRTIO_BLK_DATA, VIRTIO_BLK_RING,
        VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_RING_OFFSET, VRING_DESC_OFFSET, VRING_DESC_SIZE,
        VRING_RING_MASK, VRING_USED_ELEM_SIZE, VRING_USED_IDX_OFFSET, VRING_USED_RING_OFFSET,
    };

    use super::*;
    use crate::blk_backend::{
        VirtioBlkReqHdr, VolumeExtent, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_HDR_LEN,
        VIRTIO_BLK_STATUS_LEN, VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK, VIRTIO_BLK_T_FLUSH,
        VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT,
    };
    use crate::device_ring::{DeviceSplitRing, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
    use crate::poll_sleep::{PollStepOutcome, WorkerPoller};
    use crate::upstream_blk::{DeviceFailureReason, UpstreamBlkConfig};
    use crate::volume_crypto::{FixedKeyTestProvider, XTS_DEK_LEN};

    const ARENA_LEN: usize = VIRTIO_BLK_DATA.offset + 0x20_000;
    const HDR_BASE: usize = VIRTIO_BLK_DATA.offset;
    const STATUS_BASE: usize = VIRTIO_BLK_DATA.offset + 0x1000;
    const DATA_BASE: usize = VIRTIO_BLK_DATA.offset + 0x2000;
    const FIXTURE_DEK: [u8; XTS_DEK_LEN] = [0x5Au8; XTS_DEK_LEN];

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
        next_desc: u16,
        next_data_off: usize,
    }

    impl MockGuest {
        fn new() -> Self {
            Self {
                base: VIRTIO_BLK_RING.offset,
                avail_idx: 0,
                last_used_idx: 0,
                next_desc: 0,
                next_data_off: DATA_BASE,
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

        fn submit_write(
            &mut self,
            arena: &MockArenaView,
            guest_sector: u64,
            payload: &[u8],
        ) -> (u16, usize) {
            let head = self.next_desc;
            self.next_desc += 3;
            let data_off = self.next_data_off;
            self.next_data_off += payload.len().next_multiple_of(VIRTIO_BLK_BLOCK_SIZE);
            let hdr_off = HDR_BASE + usize::from(head) * 32;
            let status_off = STATUS_BASE + usize::from(head);
            arena.write_bytes(data_off, payload).unwrap();
            let hdr = VirtioBlkReqHdr {
                req_type: VIRTIO_BLK_T_OUT,
                reserved: 0,
                sector: guest_sector,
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
                    data_off as u64,
                    payload.len() as u32,
                    VRING_DESC_F_NEXT,
                    head + 2,
                ),
            );
            self.write_desc(
                arena,
                head + 2,
                encode_desc(
                    status_off as u64,
                    VIRTIO_BLK_STATUS_LEN as u32,
                    VRING_DESC_F_WRITE,
                    0,
                ),
            );
            self.push_avail(arena, head);
            (head, status_off)
        }

        fn submit_read(
            &mut self,
            arena: &MockArenaView,
            guest_sector: u64,
            len: u32,
        ) -> (u16, usize, usize) {
            let head = self.next_desc;
            self.next_desc += 3;
            let data_off = self.next_data_off;
            self.next_data_off += (len as usize).next_multiple_of(VIRTIO_BLK_BLOCK_SIZE);
            let hdr_off = HDR_BASE + usize::from(head) * 32;
            let status_off = STATUS_BASE + usize::from(head);
            arena
                .write_bytes(data_off, &vec![0xCCu8; len as usize])
                .unwrap();
            let hdr = VirtioBlkReqHdr {
                req_type: VIRTIO_BLK_T_IN,
                reserved: 0,
                sector: guest_sector,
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
                    data_off as u64,
                    len,
                    VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
                    head + 2,
                ),
            );
            self.write_desc(
                arena,
                head + 2,
                encode_desc(
                    status_off as u64,
                    VIRTIO_BLK_STATUS_LEN as u32,
                    VRING_DESC_F_WRITE,
                    0,
                ),
            );
            self.push_avail(arena, head);
            (head, data_off, status_off)
        }

        fn submit_flush(&mut self, arena: &MockArenaView) -> (u16, usize) {
            let head = self.next_desc;
            self.next_desc += 2;
            let hdr_off = HDR_BASE + usize::from(head) * 32;
            let status_off = STATUS_BASE + usize::from(head);
            let hdr = VirtioBlkReqHdr {
                req_type: VIRTIO_BLK_T_FLUSH,
                reserved: 0,
                sector: 0,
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
            (head, status_off)
        }

        fn pop_used_status(
            &mut self,
            arena: &MockArenaView,
            status_off: usize,
        ) -> Option<(u16, u32, u8)> {
            let used_idx = arena
                .load_u16_acquire(self.base + VRING_USED_IDX_OFFSET)
                .unwrap();
            if used_idx == self.last_used_idx {
                return None;
            }
            let slot = usize::from(self.last_used_idx & VRING_RING_MASK);
            let off = self.base + VRING_USED_RING_OFFSET + slot * VRING_USED_ELEM_SIZE;
            let id = arena.load_u32_acquire(off).unwrap() as u16;
            let len = arena.load_u32_acquire(off + 4).unwrap();
            self.last_used_idx = self.last_used_idx.wrapping_add(1);
            let mut status = [0u8; 1];
            arena.read_bytes(status_off, &mut status).unwrap();
            Some((id, len, status[0]))
        }
    }

    fn make_backend(partition_id: u16, extent: VolumeExtent) -> BlkBackend {
        let ring = DeviceSplitRing::new(
            partition_id,
            EV_VIRTIO_BLK,
            VIRTIO_BLK_RING.offset,
            VIRTIO_BLK_DATA,
        )
        .expect("device split ring");
        BlkBackend::new(ring, extent).expect("blk backend")
    }

    fn make_crypto() -> VolumeCrypto<FixedKeyTestProvider> {
        let provider = FixedKeyTestProvider::new(FIXTURE_DEK).expect("dek provider");
        VolumeCrypto::new(provider)
    }

    fn make_driver(device_id: u16, capacity_sectors: u64) -> UpstreamBlkDriver {
        UpstreamBlkDriver::attach(UpstreamBlkConfig::new(
            device_id,
            VIRTIO_BLK_F_FLUSH,
            capacity_sectors,
        ))
        .expect("attach driver")
    }

    fn complete_ok(frame: &mut MockP0Frame, desc: BounceIoDesc) {
        let bytes_done = if desc.op == BounceIoOp::Flush.as_u16() {
            0
        } else {
            desc.len
        };
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: desc.req_id,
            status: HvStatus::Ok.as_u32(),
            bytes_done,
        });
    }

    fn read_staging_bytes(frame: &MockP0Frame, desc: &BounceIoDesc) -> Vec<u8> {
        let off = (desc.buf_gpa - frame.bounce_staging_range().base) as usize;
        let mut buf = vec![0u8; desc.len as usize];
        frame
            .bounce_staging_view()
            .read_bytes(off, &mut buf)
            .unwrap();
        buf
    }

    #[test]
    fn multi_agent_same_device_coalesced_sg_batch() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let ext2 = VolumeExtent::new(0, 16, 16).unwrap();
        let ext3 = VolumeExtent::new(0, 24 + 8, 16).unwrap(); // intentional gap for test 2
        let ext3_adj = VolumeExtent::new(0, 32, 16).unwrap();
        let _ = ext3;
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2), (3, ext3_adj)]).unwrap();

        let mut frame = MockP0Frame::with_arena_size(0, 3, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2, 3]).unwrap();
        let mut backends = vec![
            make_backend(3, ext3_adj),
            make_backend(1, ext1),
            make_backend(2, ext2),
        ];

        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();
        let mut g3 = MockGuest::new();

        // Contiguous physical sectors across 3 agents: [8..16], [16..24], [24..32]
        // (with ext3 starting at 32, let's write ext2 [0..16] -> 16..32 and ext3 [0..8] -> 32..40).
        let (h1, s1) = g1.submit_write(&frame.clone_agent_arena(1).unwrap(), 8, &vec![0x11; 4096]);
        let (h2, s2) = g2.submit_write(&frame.clone_agent_arena(2).unwrap(), 0, &vec![0x22; 8192]);
        let (h3, s3) = g3.submit_write(&frame.clone_agent_arena(3).unwrap(), 0, &vec![0x33; 4096]);

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 256)).unwrap();

        let report = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();

        assert_eq!(report.writes_staged, 3);
        assert_eq!(report.batches_submitted, 1);
        assert_eq!(
            report.upstream_reqs_admitted, 1,
            "all 3 contiguous writes merge into 1 SG write"
        );
        assert_eq!(report.coalesced_merges, 2);
        assert_eq!(frame.submitted_bounce_io.len(), 3);
        assert_eq!(frame.submitted_bounce_io[0].lba, 8);
        assert_eq!(frame.submitted_bounce_io[1].lba, 16);
        assert_eq!(frame.submitted_bounce_io[2].lba, 32);
        assert!(frame
            .submitted_bounce_io
            .iter()
            .all(|d| d.device_id == 0 && d.op == BounceIoOp::Write.as_u16()));

        // No guest write may complete before all upstream segments finish.
        assert!(g1
            .pop_used_status(&frame.clone_agent_arena(1).unwrap(), s1)
            .is_none());
        assert!(g2
            .pop_used_status(&frame.clone_agent_arena(2).unwrap(), s2)
            .is_none());
        assert!(g3
            .pop_used_status(&frame.clone_agent_arena(3).unwrap(), s3)
            .is_none());

        let descs = core::mem::take(&mut frame.submitted_bounce_io);
        for d in descs {
            complete_ok(&mut frame, d);
        }

        let report2 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(report2.upstream_completions, 1);
        assert_eq!(report2.guest_completions, 3);
        assert_eq!(
            g1.pop_used_status(&frame.clone_agent_arena(1).unwrap(), s1),
            Some((h1, 1, VIRTIO_BLK_S_OK))
        );
        assert_eq!(
            g2.pop_used_status(&frame.clone_agent_arena(2).unwrap(), s2),
            Some((h2, 1, VIRTIO_BLK_S_OK))
        );
        assert_eq!(
            g3.pop_used_status(&frame.clone_agent_arena(3).unwrap(), s3),
            Some((h3, 1, VIRTIO_BLK_S_OK))
        );
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );
    }

    #[test]
    fn coalesced_batch_respects_max_sg_segments() {
        let ext1 = VolumeExtent::new(0, 0, 8).unwrap();
        let ext2 = VolumeExtent::new(0, 8, 8).unwrap();
        let ext3 = VolumeExtent::new(0, 16, 8).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2), (3, ext3)]).unwrap();

        let mut frame = MockP0Frame::with_arena_size(0, 3, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2, 3]).unwrap();
        let mut backends = vec![
            make_backend(1, ext1),
            make_backend(2, ext2),
            make_backend(3, ext3),
        ];
        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();
        let mut g3 = MockGuest::new();
        g1.submit_write(&frame.clone_agent_arena(1).unwrap(), 0, &vec![1; 4096]);
        g2.submit_write(&frame.clone_agent_arena(2).unwrap(), 0, &vec![2; 4096]);
        g3.submit_write(&frame.clone_agent_arena(3).unwrap(), 0, &vec![3; 4096]);

        let mut cfg = UpstreamBlkConfig::new(0, VIRTIO_BLK_F_FLUSH, 256);
        cfg.max_sg_segments = 2;
        let driver = UpstreamBlkDriver::attach(cfg).unwrap();

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(driver).unwrap();

        let report = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(report.batches_submitted, 1);
        assert_eq!(report.upstream_reqs_admitted, 2);
        assert_eq!(report.coalesced_merges, 1);
        assert_eq!(frame.submitted_bounce_io.len(), 3);
    }

    #[test]
    fn multi_agent_different_devices_isolated_batches() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let ext2 = VolumeExtent::new(1, 0, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap();

        let mut frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];

        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();
        let (h1, s1) = g1.submit_write(&frame.clone_agent_arena(1).unwrap(), 0, &vec![0xAA; 4096]);
        let (h2, s2) = g2.submit_write(&frame.clone_agent_arena(2).unwrap(), 0, &vec![0xBB; 4096]);

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();
        harvester.add_device(make_driver(1, 128)).unwrap();

        let report = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(report.batches_submitted, 2);
        assert_eq!(report.upstream_reqs_admitted, 2);
        assert_eq!(frame.submitted_bounce_io.len(), 2);
        assert_eq!(frame.submitted_bounce_io[0].device_id, 0);
        assert_eq!(desc_id_device(frame.submitted_bounce_io[0].req_id), 0);
        assert_eq!(frame.submitted_bounce_io[1].device_id, 1);
        assert_eq!(desc_id_device(frame.submitted_bounce_io[1].req_id), 1);

        // Complete device 1 before device 0 to verify cross-device routing.
        let d0 = frame.submitted_bounce_io[0];
        let d1 = frame.submitted_bounce_io[1];
        frame.submitted_bounce_io.clear();
        complete_ok(&mut frame, d1);
        let r2 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(r2.upstream_completions, 1);
        assert_eq!(r2.guest_completions, 1);
        assert_eq!(
            g2.pop_used_status(&frame.clone_agent_arena(2).unwrap(), s2),
            Some((h2, 1, VIRTIO_BLK_S_OK))
        );
        assert!(g1
            .pop_used_status(&frame.clone_agent_arena(1).unwrap(), s1)
            .is_none());

        complete_ok(&mut frame, d0);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g1.pop_used_status(&frame.clone_agent_arena(1).unwrap(), s1),
            Some((h1, 1, VIRTIO_BLK_S_OK))
        );
    }

    #[test]
    fn encrypt_write_decrypt_read_roundtrip_and_volume_isolation() {
        // Non-zero start_sector verifies tweak is guest-logical LBA (guest_sector / 8).
        let ext1 = VolumeExtent::new(0, 64, 32).unwrap();
        let ext2 = VolumeExtent::new(0, 96, 32).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap();

        let mut frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.bind_volume(1, 0x1001).unwrap();
        harvester.bind_volume(2, 0x2002).unwrap();
        harvester.add_device(make_driver(0, 256)).unwrap();

        let mut plaintext = vec![0u8; 8192];
        for (i, b) in plaintext.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(0x13);
        }

        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();
        let (hw1, sw1) = g1.submit_write(&frame.clone_agent_arena(1).unwrap(), 8, &plaintext);
        let (_hw2, _sw2) = g2.submit_write(&frame.clone_agent_arena(2).unwrap(), 8, &plaintext);

        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(frame.submitted_bounce_io.len(), 2);
        let dw1 = frame.submitted_bounce_io[0];
        let dw2 = frame.submitted_bounce_io[1];
        frame.submitted_bounce_io.clear();

        let ct1 = read_staging_bytes(&frame, &dw1);
        let ct2 = read_staging_bytes(&frame, &dw2);
        assert_ne!(
            ct1, plaintext,
            "upstream ciphertext must differ from plaintext"
        );
        assert_ne!(
            ct1, ct2,
            "distinct volume IDs must yield distinct ciphertext"
        );

        // Independent check matching IT02 / FS28 fixture contract: block LBA = 8 / 8 = 1.
        let mut verify = ct1.clone();
        make_crypto()
            .decrypt_blocks(0x1001, 1, &mut verify)
            .expect("decrypt with volume-logical LBA");
        assert_eq!(verify, plaintext);

        complete_ok(&mut frame, dw1);
        complete_ok(&mut frame, dw2);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g1.pop_used_status(&frame.clone_agent_arena(1).unwrap(), sw1),
            Some((hw1, 1, VIRTIO_BLK_S_OK))
        );

        // Now issue a guest read for the same 8 KiB range.
        let (hr1, read_data_off, sr1) =
            g1.submit_read(&frame.clone_agent_arena(1).unwrap(), 8, 8192);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(frame.submitted_bounce_io.len(), 1);
        let dr1 = frame.submitted_bounce_io.pop().unwrap();
        assert_eq!(dr1.lba, 72);
        let staging_off = (dr1.buf_gpa - frame.bounce_staging_range().base) as usize;
        frame
            .bounce_staging_view()
            .write_bytes(staging_off, &ct1)
            .unwrap();
        complete_ok(&mut frame, dr1);

        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g1.pop_used_status(&frame.clone_agent_arena(1).unwrap(), sr1),
            Some((hr1, 8193, VIRTIO_BLK_S_OK))
        );
        let mut guest_buf = vec![0u8; 8192];
        frame
            .clone_agent_arena(1)
            .unwrap()
            .read_bytes(read_data_off, &mut guest_buf)
            .unwrap();
        assert_eq!(guest_buf, plaintext);

        // Verify staging slot was zeroized after read completion.
        let after_staging = read_staging_bytes(&frame, &dr1);
        assert!(after_staging.iter().all(|&b| b == 0));
    }

    #[test]
    fn flush_group_commit_across_multiple_agents() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let ext2 = VolumeExtent::new(0, 16, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap();

        let mut frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];

        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();
        let (hw1, sw1) =
            g1.submit_write(&frame.clone_agent_arena(1).unwrap(), 0, &vec![0x01; 4096]);
        let (hf1, sf1) = g1.submit_flush(&frame.clone_agent_arena(1).unwrap());
        let (hw2, sw2) =
            g2.submit_write(&frame.clone_agent_arena(2).unwrap(), 0, &vec![0x02; 4096]);
        let (hf2, sf2) = g2.submit_flush(&frame.clone_agent_arena(2).unwrap());

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        // Sweep 1: writes submitted, NO premature upstream flush.
        let r1 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(r1.upstream_flushes_issued, 0);
        assert_eq!(frame.submitted_bounce_io.len(), 2);
        assert_eq!(harvester.flush_group(0).unwrap().total_waiter_count(), 2);

        let wdescs = core::mem::take(&mut frame.submitted_bounce_io);
        for d in wdescs {
            complete_ok(&mut frame, d);
        }

        // Sweep 2: writes complete -> exactly 1 upstream FLUSH issued; guest flushes still wait.
        let r2 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(r2.upstream_flushes_issued, 1);
        assert_eq!(frame.submitted_bounce_io.len(), 1);
        let flush_desc = frame.submitted_bounce_io.pop().unwrap();
        assert_eq!(flush_desc.op, BounceIoOp::Flush.as_u16());
        assert_eq!(
            g1.pop_used_status(&frame.clone_agent_arena(1).unwrap(), sw1),
            Some((hw1, 1, VIRTIO_BLK_S_OK))
        );
        assert_eq!(
            g2.pop_used_status(&frame.clone_agent_arena(2).unwrap(), sw2),
            Some((hw2, 1, VIRTIO_BLK_S_OK))
        );
        assert!(g1
            .pop_used_status(&frame.clone_agent_arena(1).unwrap(), sf1)
            .is_none());
        assert!(g2
            .pop_used_status(&frame.clone_agent_arena(2).unwrap(), sf2)
            .is_none());

        // Sweep 3: upstream FLUSH succeeds -> both guest flushes complete.
        complete_ok(&mut frame, flush_desc);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g1.pop_used_status(&frame.clone_agent_arena(1).unwrap(), sf1),
            Some((hf1, 1, VIRTIO_BLK_S_OK))
        );
        assert_eq!(
            g2.pop_used_status(&frame.clone_agent_arena(2).unwrap(), sf2),
            Some((hf2, 1, VIRTIO_BLK_S_OK))
        );
    }

    #[test]
    fn conflicting_waw_raw_war_not_reordered() {
        let ext1 = VolumeExtent::new(0, 0, 32).unwrap();
        let table = VolumeTable::new(vec![(1, ext1)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 1, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut backends = vec![make_backend(1, ext1)];
        let mut g1 = MockGuest::new();
        let a1 = frame.clone_agent_arena(1).unwrap();

        // W(0) -> W(0) -> R(0) -> W(0): every adjacent pair conflicts on sector 0..8.
        g1.submit_write(&a1, 0, &vec![0x11; 4096]);
        g1.submit_write(&a1, 0, &vec![0x22; 4096]);
        g1.submit_read(&a1, 0, 4096);
        g1.submit_write(&a1, 0, &vec![0x33; 4096]);

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        let report = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(report.coalesced_merges, 0);
        assert_eq!(report.upstream_reqs_admitted, 4);
        let ops: Vec<u16> = frame.submitted_bounce_io.iter().map(|d| d.op).collect();
        assert_eq!(
            ops,
            vec![
                BounceIoOp::Write.as_u16(),
                BounceIoOp::Write.as_u16(),
                BounceIoOp::Read.as_u16(),
                BounceIoOp::Write.as_u16(),
            ]
        );
    }

    struct FaultOnSecondSubmitFrame {
        inner: MockP0Frame,
        fail_after_submits: Option<usize>,
        submit_calls: usize,
        fail_inject: bool,
    }

    impl FaultOnSecondSubmitFrame {
        fn new(inner: MockP0Frame, fail_after_submits: usize) -> Self {
            Self {
                inner,
                fail_after_submits: Some(fail_after_submits),
                submit_calls: 0,
                fail_inject: false,
            }
        }
    }

    impl P0Frame for FaultOnSecondSubmitFrame {
        type ArenaView = MockArenaView;
        type StagingView = MockArenaView;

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
            self.inner.set_poll_active(active);
        }
        fn inject_agent_event(
            &mut self,
            target_partition: u16,
            event_mask: u32,
        ) -> Result<(), FrameError> {
            if self.fail_inject {
                return Err(FrameError::InvalidState);
            }
            self.inner.inject_agent_event(target_partition, event_mask)
        }
        fn submit_bounce_io(&mut self, descs: &[BounceIoDesc]) -> Result<u16, FrameError> {
            if let Some(limit) = self.fail_after_submits {
                if self.submit_calls >= limit {
                    return Err(FrameError::Hypercall(HvStatus::Ebusy));
                }
            }
            self.submit_calls += 1;
            self.inner.submit_bounce_io(descs)
        }
        fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError> {
            self.inner.poll_bounce_io(out)
        }
        fn poll_snap_commit_acks(
            &mut self,
            out: &mut [SnapCommitAckNotice],
        ) -> Result<u16, FrameError> {
            self.inner.poll_snap_commit_acks(out)
        }
        fn request_attestation(
            &mut self,
            req: &AttestationReq,
            resp_buf: &mut [u8],
        ) -> Result<usize, FrameError> {
            self.inner.request_attestation(req, resp_buf)
        }
        fn partition_control(
            &mut self,
            target_partition: u16,
            op: PartitionOp,
            arg: Option<&PartitionLoadSpec>,
        ) -> Result<u64, FrameError> {
            self.inner.partition_control(target_partition, op, arg)
        }
        fn poll_or_halt(&mut self) {
            self.inner.poll_or_halt();
        }
        fn monotonic_ns(&self) -> u64 {
            self.inner.monotonic_ns()
        }
        fn arm_timer(&mut self, deadline_ns: u64) {
            self.inner.arm_timer(deadline_ns);
        }
        #[cfg(feature = "test-console")]
        fn console_write(&mut self, agent_id: u16, bytes: &[u8]) -> Result<(), FrameError> {
            self.inner.console_write(agent_id, bytes)
        }
    }

    #[test]
    fn partial_submit_rolls_back_unsubmitted_and_drains_pending() {
        // Test 1: 2 separate requests with max_batch_descs = 1 -> 1 admitted, 1 rolled back with IOERR.
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let ext2 = VolumeExtent::new(0, 32, 16).unwrap(); // non-contiguous
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap();
        let base_frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let a1 = base_frame.clone_agent_arena(1).unwrap();
        let a2 = base_frame.clone_agent_arena(2).unwrap();
        let mut frame = FaultOnSecondSubmitFrame::new(base_frame, 1);

        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];
        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();
        let (h1, s1) = g1.submit_write(&a1, 0, &vec![0x41; 4096]);
        let (h2, s2) = g2.submit_write(&a2, 0, &vec![0x42; 4096]);

        let mut cfg = UpstreamBlkConfig::new(0, VIRTIO_BLK_F_FLUSH, 128);
        cfg.max_batch_descs = 1;
        let driver = UpstreamBlkDriver::attach(cfg).unwrap();
        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(driver).unwrap();

        let r1 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(r1.upstream_reqs_admitted, 1);
        assert_eq!(r1.guest_completions, 1);
        assert!(matches!(
            r1.device_errors.as_slice(),
            [(0, UpstreamBlkError::PartialSubmit { .. })]
        ));
        assert_eq!(
            g2.pop_used_status(&a2, s2),
            Some((h2, 1, VIRTIO_BLK_S_IOERR))
        );
        assert!(g1.pop_used_status(&a1, s1).is_none());

        let d1 = frame.inner.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame.inner, d1);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(g1.pop_used_status(&a1, s1), Some((h1, 1, VIRTIO_BLK_S_OK)));
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );

        // Test 2: 2-segment coalesced write with max_batch_descs = 1 -> segment 2 stays pending & drains next sweep.
        let ext_a = VolumeExtent::new(0, 0, 8).unwrap();
        let ext_b = VolumeExtent::new(0, 8, 8).unwrap();
        let table2 = VolumeTable::new(vec![(1, ext_a), (2, ext_b)]).unwrap();
        let base2 = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let aa = base2.clone_agent_arena(1).unwrap();
        let ab = base2.clone_agent_arena(2).unwrap();
        let mut frame2 = FaultOnSecondSubmitFrame::new(base2, 1);
        let mut backends2 = vec![make_backend(1, ext_a), make_backend(2, ext_b)];
        let mut ga = MockGuest::new();
        let mut gb = MockGuest::new();
        let (ha, sa) = ga.submit_write(&aa, 0, &vec![0x51; 4096]);
        let (hb, sb) = gb.submit_write(&ab, 0, &vec![0x52; 4096]);

        let mut cfg2 = UpstreamBlkConfig::new(0, VIRTIO_BLK_F_FLUSH, 128);
        cfg2.max_batch_descs = 1;
        let mut harvester2 =
            BlockHarvester::new(table2, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester2
            .add_device(UpstreamBlkDriver::attach(cfg2).unwrap())
            .unwrap();

        let rr1 = harvester2
            .harvest_sweep(&mut ctx, &mut frame2, &mut backends2)
            .unwrap();
        assert_eq!(rr1.upstream_reqs_admitted, 1);
        assert_eq!(harvester2.device(0).unwrap().pending_submit_count(), 1);
        assert!(ga.pop_used_status(&aa, sa).is_none());
        assert!(gb.pop_used_status(&ab, sb).is_none());

        frame2.fail_after_submits = None;
        harvester2
            .harvest_sweep(&mut ctx, &mut frame2, &mut backends2)
            .unwrap();
        assert_eq!(harvester2.device(0).unwrap().pending_submit_count(), 0);
        assert_eq!(frame2.inner.submitted_bounce_io.len(), 2);

        let descs = core::mem::take(&mut frame2.inner.submitted_bounce_io);
        for d in descs {
            complete_ok(&mut frame2.inner, d);
        }
        harvester2
            .harvest_sweep(&mut ctx, &mut frame2, &mut backends2)
            .unwrap();
        assert_eq!(ga.pop_used_status(&aa, sa), Some((ha, 1, VIRTIO_BLK_S_OK)));
        assert_eq!(gb.pop_used_status(&ab, sb), Some((hb, 1, VIRTIO_BLK_S_OK)));
        assert_eq!(
            harvester2.staging_alloc.total_free_bytes(),
            harvester2.staging_alloc.capacity
        );
    }

    #[test]
    fn upstream_ioerr_fanout_and_flush_abort() {
        let ext1 = VolumeExtent::new(0, 0, 8).unwrap();
        let ext2 = VolumeExtent::new(0, 8, 8).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];
        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();
        let (hw1, sw1) =
            g1.submit_write(&frame.clone_agent_arena(1).unwrap(), 0, &vec![0x11; 4096]);
        let (hf1, sf1) = g1.submit_flush(&frame.clone_agent_arena(1).unwrap());
        let (hw2, sw2) =
            g2.submit_write(&frame.clone_agent_arena(2).unwrap(), 0, &vec![0x22; 4096]);
        let (hf2, sf2) = g2.submit_flush(&frame.clone_agent_arena(2).unwrap());

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        let descs = core::mem::take(&mut frame.submitted_bounce_io);
        assert_eq!(descs.len(), 2);
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: descs[0].req_id,
            status: HvStatus::Eio.as_u32(),
            bytes_done: 0,
        });
        complete_ok(&mut frame, descs[1]);

        let r2 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            r2.upstream_flushes_issued, 0,
            "failed covered write must not issue spurious flush"
        );
        assert!(frame.submitted_bounce_io.is_empty());
        assert_eq!(
            g1.pop_used_status(&frame.clone_agent_arena(1).unwrap(), sw1),
            Some((hw1, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(
            g2.pop_used_status(&frame.clone_agent_arena(2).unwrap(), sw2),
            Some((hw2, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(
            g1.pop_used_status(&frame.clone_agent_arena(1).unwrap(), sf1),
            Some((hf1, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(
            g2.pop_used_status(&frame.clone_agent_arena(2).unwrap(), sf2),
            Some((hf2, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );
    }

    #[test]
    fn bounce_buffer_overlap_and_device_failed_handling() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 1, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut backends = vec![make_backend(1, ext1)];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let mut g1 = MockGuest::new();

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        // Force BounceBufferOverlap by submitting a read directly onto offset 0 outside allocator.
        let _rogue_id = harvester
            .device_mut(0)
            .unwrap()
            .submit_read(&mut frame, 8, &[SgSegment::new(0, 4096)])
            .unwrap();
        let (h_ov, s_ov) = g1.submit_write(&a1, 0, &vec![0x77; 4096]);
        let r_ov = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert!(matches!(
            r_ov.device_errors.as_slice(),
            [(0, UpstreamBlkError::BounceBufferOverlap { .. })]
        ));
        assert_eq!(
            g1.pop_used_status(&a1, s_ov),
            Some((h_ov, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );

        // Reset, then submit write + flush, mark failed, and verify reset_device aborts cleanly.
        harvester
            .reset_device(0, &mut frame, &mut backends)
            .unwrap();
        let (hw, sw) = g1.submit_write(&a1, 0, &vec![0x88; 4096]);
        let (hf, sf) = g1.submit_flush(&a1);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        harvester
            .device_mut(0)
            .unwrap()
            .mark_failed(DeviceFailureReason::Explicit);

        let aborted = harvester
            .reset_device(0, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(aborted, 2);
        assert_eq!(
            g1.pop_used_status(&a1, sw),
            Some((hw, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(
            g1.pop_used_status(&a1, sf),
            Some((hf, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(harvester.in_flight_op_count(), 0);
        assert_eq!(harvester.quarantined_staging_bytes_for(0), 4096);
        assert_eq!(
            harvester.staging_alloc.total_free_bytes() + harvester.quarantined_staging_bytes(),
            harvester.staging_alloc.capacity
        );

        // New write + flush while device is Failed must fail cleanly without losing descriptors.
        harvester
            .device_mut(0)
            .unwrap()
            .mark_failed(DeviceFailureReason::Explicit);
        let (hw2, sw2) = g1.submit_write(&a1, 0, &vec![0x99; 4096]);
        let (hf2, sf2) = g1.submit_flush(&a1);
        let rf = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert!(rf
            .device_errors
            .iter()
            .any(|(_, e)| matches!(e, UpstreamBlkError::DeviceFailed(_))));
        assert_eq!(
            g1.pop_used_status(&a1, sw2),
            Some((hw2, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(
            g1.pop_used_status(&a1, sf2),
            Some((hf2, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(harvester.quarantined_staging_bytes_for(0), 4096);
        assert_eq!(
            harvester.staging_alloc.total_free_bytes() + harvester.quarantined_staging_bytes(),
            harvester.staging_alloc.capacity
        );
        harvester.mark_device_quiesced(0, frame.bounce_staging_view());
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );
    }

    #[test]
    fn unaligned_and_out_of_extent_guest_requests_rejected() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 1, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut backends = vec![make_backend(1, ext1)];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let mut g1 = MockGuest::new();

        let (h_unaligned, s_unaligned) = g1.submit_write(&a1, 3, &vec![1; 4096]);
        let (h_oob, _, s_oob) = g1.submit_read(&a1, 16, 4096);
        let (h_ok, s_ok) = g1.submit_write(&a1, 0, &vec![2; 4096]);

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        let r = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(r.sync_rejections, 2);
        assert_eq!(r.writes_staged, 1);
        assert_eq!(frame.submitted_bounce_io.len(), 1);
        assert_eq!(
            g1.pop_used_status(&a1, s_unaligned),
            Some((h_unaligned, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(
            g1.pop_used_status(&a1, s_oob),
            Some((h_oob, 1, VIRTIO_BLK_S_IOERR))
        );
        assert!(g1.pop_used_status(&a1, s_ok).is_none());

        let d = frame.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame, d);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g1.pop_used_status(&a1, s_ok),
            Some((h_ok, 1, VIRTIO_BLK_S_OK))
        );
    }

    #[test]
    fn poller_integration_and_validation_errors() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 1, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut backends = vec![make_backend(1, ext1)];
        let mut poller = WorkerPoller::new(0);

        let mut harvester =
            BlockHarvester::new(table.clone(), make_crypto(), HarvesterConfig::default()).unwrap();
        assert_eq!(harvester.add_device(make_driver(0, 128)), Ok(()));
        assert_eq!(
            harvester.add_device(make_driver(0, 128)),
            Err(HarvesterError::DuplicateDevice { device_id: 0 })
        );

        assert!(matches!(
            BlockHarvester::new(
                table.clone(),
                make_crypto(),
                HarvesterConfig {
                    per_agent_budget: 0,
                    max_completions_per_sweep: 8,
                    ..HarvesterConfig::default()
                }
            ),
            Err(HarvesterError::InvalidConfig(_))
        ));

        let mut wrong_ctx = WorkerContext::new(1, vec![2]).unwrap();
        assert_eq!(
            harvester.harvest_sweep(&mut wrong_ctx, &mut frame, &mut backends),
            Err(HarvesterError::UnassignedPartition { partition_id: 1 })
        );

        let report = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        let mut ops = BlkBackendPollOps::new(&mut frame, &backends);
        let step = poller
            .step_with_ops(&mut ctx, &mut ops, report.work_count())
            .unwrap();
        assert!(matches!(step, PollStepOutcome::HotSpin { .. }));

        // Advance past HOT_WINDOW_NS to exercise 5-step poll-to-sleep transition.
        frame.monotonic_ns = 100_000;
        let mut ops2 = BlkBackendPollOps::new(&mut frame, &backends);
        let step2 = poller.step_with_ops(&mut ctx, &mut ops2, 0).unwrap();
        assert!(matches!(step2, PollStepOutcome::SleptAndWoke { .. }));
        assert_eq!(frame.poll_or_halt_calls, 1);
    }

    #[cfg(feature = "dual-check-crypto")]
    #[test]
    fn dual_check_crypto_mismatch_halts_fail_closed() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let ext2 = VolumeExtent::new(1, 0, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let a2 = frame.clone_agent_arena(2).unwrap();
        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();
        let (h1, s1) = g1.submit_write(&a1, 0, &vec![0xAA; 4096]);
        let (h2, s2) = g2.submit_write(&a2, 0, &vec![0xBB; 4096]);

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();
        harvester.add_device(make_driver(1, 128)).unwrap();

        // Corrupt a single bit on partition 2's ciphertext block 0.
        let err = harvester
            .harvest_sweep_with_fault_hook(
                &mut ctx,
                &mut frame,
                &mut backends,
                |vol, _, blk, ct| {
                    if vol == 2 && blk == 0 {
                        ct[0] ^= 0x01;
                    }
                },
            )
            .expect_err("dual-check mismatch must halt harvester");
        assert_eq!(
            err,
            HarvesterError::Crypto(VolumeCryptoError::DualCheckMismatch)
        );
        assert!(harvester.is_halted());
        assert!(harvester.crypto().is_halted());
        assert!(harvester.crypto().key_table().is_halted());
        assert!(!harvester.crypto().key_table().has_live_keys());
        assert!(
            frame.submitted_bounce_io.is_empty(),
            "no unencrypted/corrupt I/O may be submitted"
        );

        // Both guests must receive IOERR with zero leaked descriptors.
        assert_eq!(
            g1.pop_used_status(&a1, s1),
            Some((h1, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(
            g2.pop_used_status(&a2, s2),
            Some((h2, 1, VIRTIO_BLK_S_IOERR))
        );

        // Entire bounce staging must remain zeroed.
        let mut check_buf = vec![0u8; 8192];
        frame
            .bounce_staging_view()
            .read_bytes(0, &mut check_buf)
            .unwrap();
        assert!(check_buf.iter().all(|&b| b == 0));

        // Subsequent sweeps (even on volume 1 / device 0) must stay halted fail-closed.
        let (_h3, _s3) = g1.submit_write(&a1, 0, &vec![0xCC; 4096]);
        let next = harvester.harvest_sweep(&mut ctx, &mut frame, &mut backends);
        assert_eq!(
            next,
            Err(HarvesterError::Crypto(VolumeCryptoError::CryptoHalted))
        );
        assert!(frame.submitted_bounce_io.is_empty());
    }

    struct ToggleHaltKeyTable {
        inner: FixedKeyTestProvider,
        fail_next_lookup: core::cell::Cell<bool>,
    }

    impl ToggleHaltKeyTable {
        fn new(dek: [u8; XTS_DEK_LEN]) -> Self {
            Self {
                inner: FixedKeyTestProvider::new(dek).unwrap(),
                fail_next_lookup: core::cell::Cell::new(false),
            }
        }
    }

    impl VolumeKeyTable for ToggleHaltKeyTable {
        fn get_volume_dek(
            &self,
            volume_id: u64,
        ) -> Result<crate::volume_crypto::VolumeDek, VolumeCryptoError> {
            if self.fail_next_lookup.get() {
                return Err(VolumeCryptoError::CryptoHalted);
            }
            self.inner.get_volume_dek(volume_id)
        }

        fn halt_and_zeroize(&mut self) {
            self.inner.halt_and_zeroize();
        }

        fn is_halted(&self) -> bool {
            self.inner.is_halted()
        }
    }

    #[test]
    fn halt_on_decrypt_aborts_remaining_finished_and_in_flight_ops() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let ext2 = VolumeExtent::new(0, 16, 16).unwrap();
        let ext3 = VolumeExtent::new(1, 0, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2), (3, ext3)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 3, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2, 3]).unwrap();
        let mut backends = vec![
            make_backend(1, ext1),
            make_backend(2, ext2),
            make_backend(3, ext3),
        ];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let a2 = frame.clone_agent_arena(2).unwrap();
        let a3 = frame.clone_agent_arena(3).unwrap();
        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();
        let mut g3 = MockGuest::new();

        // Device 0: two reads completing in the same poll batch.
        let (hr1, _, sr1) = g1.submit_read(&a1, 0, 4096);
        let (hr2, _, sr2) = g2.submit_read(&a2, 0, 4096);
        // Device 1: older write + waiting flush remaining in flight.
        let (hw3, sw3) = g3.submit_write(&a3, 0, &vec![0x33; 4096]);
        let (hf3, sf3) = g3.submit_flush(&a3);

        let crypto = VolumeCrypto::new(ToggleHaltKeyTable::new(FIXTURE_DEK));
        let mut harvester = BlockHarvester::new(table, crypto, HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();
        harvester.add_device(make_driver(1, 128)).unwrap();

        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(harvester.in_flight_op_count(), 3);
        assert_eq!(harvester.flush_group(1).unwrap().total_waiter_count(), 1);

        let submitted = core::mem::take(&mut frame.submitted_bounce_io);
        assert_eq!(submitted.len(), 3);
        let read_descs: Vec<BounceIoDesc> = submitted
            .into_iter()
            .filter(|d| d.op == BounceIoOp::Read.as_u16())
            .collect();
        assert_eq!(read_descs.len(), 2);
        for d in read_descs {
            complete_ok(&mut frame, d);
        }

        // Trip fatal CryptoHalted on the first read decrypt inside the completion batch.
        harvester.crypto().key_table().fail_next_lookup.set(true);

        let err = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .expect_err("fatal decrypt halt must fail sweep");
        assert_eq!(err, HarvesterError::Crypto(VolumeCryptoError::CryptoHalted));
        assert!(harvester.is_halted());
        assert!(harvester.crypto().is_halted());
        assert!(harvester.crypto().key_table().is_halted());
        assert_eq!(harvester.in_flight_op_count(), 0);
        assert_eq!(harvester.deferred_completion_count(), 0);
        assert_eq!(harvester.device(0).unwrap().active_request_count(), 0);
        assert_eq!(harvester.device(1).unwrap().active_request_count(), 0);
        assert_eq!(harvester.flush_group(1).unwrap().total_waiter_count(), 0);
        assert_eq!(harvester.quarantined_staging_bytes_for(1), 4096);
        assert_eq!(
            harvester.staging_alloc.total_free_bytes() + harvester.quarantined_staging_bytes(),
            harvester.staging_alloc.capacity
        );
        harvester.mark_device_quiesced(1, frame.bounce_staging_view());
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );

        // Every guest descriptor (both reads, older write, and waiting flush) gets IOERR.
        assert_eq!(
            g1.pop_used_status(&a1, sr1),
            Some((hr1, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(
            g2.pop_used_status(&a2, sr2),
            Some((hr2, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(
            g3.pop_used_status(&a3, sw3),
            Some((hw3, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(
            g3.pop_used_status(&a3, sf3),
            Some((hf3, 1, VIRTIO_BLK_S_IOERR))
        );

        // Entire bounce staging must be zeroed.
        let mut staging_check = vec![0u8; 16 * 1024];
        frame
            .bounce_staging_view()
            .read_bytes(0, &mut staging_check)
            .unwrap();
        assert!(staging_check.iter().all(|&b| b == 0));

        // Subsequent sweep stays fail-closed.
        assert_eq!(
            harvester.harvest_sweep(&mut ctx, &mut frame, &mut backends),
            Err(HarvesterError::Crypto(VolumeCryptoError::CryptoHalted))
        );
    }

    #[cfg(feature = "dual-check-crypto")]
    #[test]
    fn dual_check_mismatch_aborts_older_in_flight_and_flushes() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let ext2 = VolumeExtent::new(1, 0, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let a2 = frame.clone_agent_arena(2).unwrap();
        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();

        // Sweep 1: older write + flush on device 0 and older read on device 1 stay in flight.
        let (hw1, sw1) = g1.submit_write(&a1, 0, &vec![0x11; 4096]);
        let (hf1, sf1) = g1.submit_flush(&a1);
        let (hr2, _, sr2) = g2.submit_read(&a2, 0, 4096);

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();
        harvester.add_device(make_driver(1, 128)).unwrap();

        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(harvester.in_flight_op_count(), 2);
        assert_eq!(harvester.flush_group(0).unwrap().total_waiter_count(), 1);
        frame.submitted_bounce_io.clear();

        // Sweep 2: new writes where volume 2 trips DFA dual-check mismatch.
        let (hw3, sw3) = g1.submit_write(&a1, 8, &vec![0x33; 4096]);
        let (hw4, sw4) = g2.submit_write(&a2, 8, &vec![0x44; 4096]);

        let err = harvester
            .harvest_sweep_with_fault_hook(
                &mut ctx,
                &mut frame,
                &mut backends,
                |vol, _, blk, ct| {
                    if vol == 2 && blk == 0 {
                        ct[0] ^= 0x80;
                    }
                },
            )
            .expect_err("dual-check mismatch must halt and abort older in-flight ops");
        assert_eq!(
            err,
            HarvesterError::Crypto(VolumeCryptoError::DualCheckMismatch)
        );
        assert!(harvester.is_halted());
        assert!(harvester.crypto().is_halted());
        assert!(harvester.crypto().key_table().is_halted());
        assert!(frame.submitted_bounce_io.is_empty());
        assert_eq!(harvester.in_flight_op_count(), 0);
        assert_eq!(harvester.deferred_completion_count(), 0);
        assert_eq!(harvester.device(0).unwrap().active_request_count(), 0);
        assert_eq!(harvester.device(1).unwrap().active_request_count(), 0);
        assert_eq!(harvester.device(0).unwrap().pending_submit_count(), 0);
        assert_eq!(harvester.device(1).unwrap().pending_submit_count(), 0);
        assert_eq!(harvester.flush_group(0).unwrap().total_waiter_count(), 0);
        assert_eq!(harvester.flush_group(1).unwrap().total_waiter_count(), 0);
        assert_eq!(harvester.quarantined_staging_bytes_for(0), 4096);
        assert_eq!(harvester.quarantined_staging_bytes_for(1), 4096);
        assert_eq!(
            harvester.staging_alloc.total_free_bytes() + harvester.quarantined_staging_bytes(),
            harvester.staging_alloc.capacity
        );
        harvester.mark_device_quiesced(0, frame.bounce_staging_view());
        harvester.mark_device_quiesced(1, frame.bounce_staging_view());
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );

        // All older in-flight ops (hw1, hf1, hr2) and faulting hw4 receive IOERR.
        // Because poll_cursor rotated to agent 2 first in sweep 2, hw3 was never
        // polled before halt (so it remains safely untouched in agent 1's avail ring).
        let mut g1_used = Vec::new();
        while let Some((head, len, _)) = g1.pop_used_status(&a1, sw1) {
            let status_off = match head {
                h if h == hw1 => sw1,
                h if h == hf1 => sf1,
                h if h == hw3 => sw3,
                other => panic!("unexpected g1 head {other}"),
            };
            let mut st = [0u8; 1];
            a1.read_bytes(status_off, &mut st).unwrap();
            g1_used.push((head, len, st[0]));
        }
        g1_used.sort_unstable();
        let mut g1_expected = vec![(hw1, 1, VIRTIO_BLK_S_IOERR), (hf1, 1, VIRTIO_BLK_S_IOERR)];
        if g1_used.iter().any(|&(h, _, _)| h == hw3) {
            g1_expected.push((hw3, 1, VIRTIO_BLK_S_IOERR));
        }
        g1_expected.sort_unstable();
        assert_eq!(g1_used, g1_expected);

        let mut g2_used = Vec::new();
        while let Some((head, len, _)) = g2.pop_used_status(&a2, sr2) {
            let status_off = match head {
                h if h == hr2 => sr2,
                h if h == hw4 => sw4,
                other => panic!("unexpected g2 head {other}"),
            };
            let mut st = [0u8; 1];
            a2.read_bytes(status_off, &mut st).unwrap();
            g2_used.push((head, len, st[0]));
        }
        g2_used.sort_unstable();
        let mut g2_expected = vec![(hr2, 1, VIRTIO_BLK_S_IOERR), (hw4, 1, VIRTIO_BLK_S_IOERR)];
        g2_expected.sort_unstable();
        assert_eq!(g2_used, g2_expected);

        let mut staging_check = vec![0u8; 16 * 1024];
        frame
            .bounce_staging_view()
            .read_bytes(0, &mut staging_check)
            .unwrap();
        assert!(staging_check.iter().all(|&b| b == 0));

        assert_eq!(
            harvester.harvest_sweep(&mut ctx, &mut frame, &mut backends),
            Err(HarvesterError::Crypto(VolumeCryptoError::CryptoHalted))
        );
    }

    #[test]
    fn halted_sweep_retries_deferred_notifications() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1)]).unwrap();
        let base_frame = MockP0Frame::with_arena_size(0, 1, ARENA_LEN).unwrap();
        let a1 = base_frame.clone_agent_arena(1).unwrap();
        let mut frame = FaultOnSecondSubmitFrame::new(base_frame, 100);
        frame.fail_after_submits = None;
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut backends = vec![make_backend(1, ext1)];
        let mut g1 = MockGuest::new();

        // Set used_event = 0 so the completion demands an EVENT_IDX notification.
        a1.store_u16_release(
            VIRTIO_BLK_RING.offset + hv_abi::VRING_AVAIL_USED_EVENT_OFFSET,
            0,
        )
        .unwrap();
        let (hr1, _, sr1) = g1.submit_read(&a1, 0, 4096);

        let crypto = VolumeCrypto::new(ToggleHaltKeyTable::new(FIXTURE_DEK));
        let mut harvester = BlockHarvester::new(table, crypto, HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        let d = frame.inner.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame.inner, d);

        // Fail event injection during the fatal crypto halt sweep.
        frame.fail_inject = true;
        harvester.crypto().key_table().fail_next_lookup.set(true);
        let err = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .expect_err("crypto halt must fail sweep");
        assert_eq!(err, HarvesterError::Crypto(VolumeCryptoError::CryptoHalted));
        assert_eq!(
            g1.pop_used_status(&a1, sr1),
            Some((hr1, 1, VIRTIO_BLK_S_IOERR))
        );
        assert!(frame.inner.injected_events.is_empty());
        assert_eq!(harvester.pending_notifications.len(), 1);
        assert_eq!(harvester.in_flight_op_count(), 0);
        assert_eq!(harvester.deferred_completion_count(), 0);

        // Subsequent halted sweep must retry and deliver the deferred notification.
        frame.fail_inject = false;
        let err2 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .expect_err("subsequent sweep must stay halted");
        assert_eq!(
            err2,
            HarvesterError::Crypto(VolumeCryptoError::CryptoHalted)
        );
        assert!(harvester.pending_notifications.is_empty());
        assert_eq!(frame.inner.injected_events, vec![(1, EV_VIRTIO_BLK)]);
    }

    #[test]
    fn deliver_completions_isolates_backend_error_across_tenants() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let ext2 = VolumeExtent::new(1, 0, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let a2 = frame.clone_agent_arena(2).unwrap();
        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();

        // Arm EVENT_IDX notifications for both guests.
        a1.store_u16_release(
            VIRTIO_BLK_RING.offset + hv_abi::VRING_AVAIL_USED_EVENT_OFFSET,
            0,
        )
        .unwrap();
        a2.store_u16_release(
            VIRTIO_BLK_RING.offset + hv_abi::VRING_AVAIL_USED_EVENT_OFFSET,
            0,
        )
        .unwrap();

        let (_hw1, _sw1) = g1.submit_write(&a1, 0, &vec![0x11; 4096]);
        let (hw2, sw2) = g2.submit_write(&a2, 0, &vec![0x22; 4096]);

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();
        harvester.add_device(make_driver(1, 128)).unwrap();

        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        let descs = core::mem::take(&mut frame.submitted_bounce_io);
        assert_eq!(descs.len(), 2);
        // Partition 1 completion comes BEFORE partition 2.
        complete_ok(&mut frame, descs[0]);
        complete_ok(&mut frame, descs[1]);

        // Reset partition 1's backend so its completion returns UnknownHandle.
        backends[0].reset();

        let report = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .expect("completion error on partition 1 must quarantine it and continue sweep");
        assert!(harvester.is_partition_quarantined(1));
        assert!(!harvester.is_partition_quarantined(2));
        assert!(report
            .backend_errors
            .iter()
            .any(|(pid, err)| { *pid == 1 && matches!(err, BlkBackendError::UnknownHandle(_)) }));

        // Healthy partition 2 MUST still receive its completion and notification!
        assert_eq!(
            g2.pop_used_status(&a2, sw2),
            Some((hw2, 1, VIRTIO_BLK_S_OK))
        );
        assert!(frame.injected_events.contains(&(2, EV_VIRTIO_BLK)));
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );

        // Also verify isolation during halt_and_fail_all.
        let mut frame_h = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let mut backends_h = vec![make_backend(1, ext1), make_backend(2, ext2)];
        let ah1 = frame_h.clone_agent_arena(1).unwrap();
        let ah2 = frame_h.clone_agent_arena(2).unwrap();
        let mut gh1 = MockGuest::new();
        let mut gh2 = MockGuest::new();
        let (_hh1, _sh1) = gh1.submit_write(&ah1, 0, &vec![0x33; 4096]);
        let (hh2, sh2) = gh2.submit_write(&ah2, 0, &vec![0x44; 4096]);

        let crypto_h = VolumeCrypto::new(ToggleHaltKeyTable::new(FIXTURE_DEK));
        let mut harvester_h = BlockHarvester::new(
            VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap(),
            crypto_h,
            HarvesterConfig::default(),
        )
        .unwrap();
        harvester_h.add_device(make_driver(0, 128)).unwrap();
        harvester_h.add_device(make_driver(1, 128)).unwrap();

        harvester_h
            .harvest_sweep(&mut ctx, &mut frame_h, &mut backends_h)
            .unwrap();
        // Reset partition 1 so its halt-time IOERR delivery fails with UnknownHandle.
        backends_h[0].reset();
        harvester_h.crypto().key_table().fail_next_lookup.set(true);
        let (_hh3, _sh3) = gh1.submit_write(&ah1, 8, &vec![0x55; 4096]);
        let err_h = harvester_h
            .harvest_sweep(&mut ctx, &mut frame_h, &mut backends_h)
            .expect_err("crypto halt must fail sweep");
        assert_eq!(
            err_h,
            HarvesterError::Crypto(VolumeCryptoError::CryptoHalted)
        );
        assert_eq!(
            gh2.pop_used_status(&ah2, sh2),
            Some((hh2, 1, VIRTIO_BLK_S_IOERR))
        );
    }

    #[test]
    fn poll_error_quarantines_only_offending_backend() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let ext2 = VolumeExtent::new(0, 16, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let a2 = frame.clone_agent_arena(2).unwrap();
        let mut g1 = MockGuest::new();

        // Agent 2 corrupts avail.idx = 300 (sticky InvalidAvailIndex error).
        a2.store_u16_release(VIRTIO_BLK_RING.offset + VRING_AVAIL_IDX_OFFSET, 300)
            .unwrap();
        // Agent 1 submits a valid write.
        let (hw1, sw1) = g1.submit_write(&a1, 0, &vec![0xAB; 4096]);

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        let r1 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .expect("sticky guest poll error must not fail healthy tenants");
        assert!(harvester.is_partition_quarantined(2));
        assert!(!harvester.is_partition_quarantined(1));
        assert_eq!(r1.backend_errors.len(), 1);
        assert_eq!(r1.backend_errors[0].0, 2);
        assert_eq!(r1.writes_staged, 1);
        assert_eq!(frame.submitted_bounce_io.len(), 1);

        let d1 = frame.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame, d1);
        let r2 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert!(
            r2.backend_errors.is_empty(),
            "quarantined backend is skipped on subsequent sweeps"
        );
        assert_eq!(
            g1.pop_used_status(&a1, sw1),
            Some((hw1, 1, VIRTIO_BLK_S_OK))
        );
    }

    #[test]
    fn queue_full_applies_backpressure_without_cross_tenant_ioerr() {
        let ext1 = VolumeExtent::new(0, 0, 32).unwrap();
        let ext2 = VolumeExtent::new(0, 32, 32).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let a2 = frame.clone_agent_arena(2).unwrap();
        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();

        let mut cfg = UpstreamBlkConfig::new(0, VIRTIO_BLK_F_FLUSH, 128);
        cfg.max_in_flight_descs = 2;
        let mut harvester = BlockHarvester::new(
            table,
            make_crypto(),
            HarvesterConfig {
                per_agent_desc_quota: Some(2),
                ..HarvesterConfig::default()
            },
        )
        .unwrap();
        harvester
            .add_device(UpstreamBlkDriver::attach(cfg).unwrap())
            .unwrap();

        // Sweep 1: Agent 1 fills all 2 upstream descriptors with in-flight reads.
        let (hr1a, _, sr1a) = g1.submit_read(&a1, 0, 4096);
        let (hr1b, _, sr1b) = g1.submit_read(&a1, 8, 4096);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(frame.submitted_bounce_io.len(), 2);

        // Sweep 2: Agent 2 submits a write while queue is completely full -> NO IOERR!
        let (hw2, sw2) = g2.submit_write(&a2, 0, &vec![0xCD; 4096]);
        let r2 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert!(r2.backpressure_deferrals > 0);
        assert!(
            g2.pop_used_status(&a2, sw2).is_none(),
            "agent 2 write must remain pending, never IOERR"
        );

        // Complete agent 1's reads; sweep 3 drains agent 2's write and completes OK.
        let d_reads = core::mem::take(&mut frame.submitted_bounce_io);
        for d in d_reads {
            complete_ok(&mut frame, d);
        }
        let r3 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(r3.writes_staged, 1);
        assert_eq!(
            g1.pop_used_status(&a1, sr1a),
            Some((hr1a, 4097, VIRTIO_BLK_S_OK))
        );
        assert_eq!(
            g1.pop_used_status(&a1, sr1b),
            Some((hr1b, 4097, VIRTIO_BLK_S_OK))
        );
        let dw2 = frame.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame, dw2);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g2.pop_used_status(&a2, sw2),
            Some((hw2, 1, VIRTIO_BLK_S_OK))
        );
    }

    #[test]
    fn staging_exhaustion_applies_backpressure_without_cross_tenant_ioerr() {
        let ext1 = VolumeExtent::new(0, 0, 32).unwrap();
        let ext2 = VolumeExtent::new(0, 32, 32).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        // Constrain bounce staging to exactly 8 KiB.
        frame
            .set_bounce_staging(BounceStagingRange::new(0x2000, 8192).unwrap())
            .unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let a2 = frame.clone_agent_arena(2).unwrap();
        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        // Sweep 1: Agent 1 holds the entire 8 KiB staging region with a single read.
        let (hr1, _, sr1) = g1.submit_read(&a1, 0, 8192);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(harvester.staging_alloc.total_free_bytes(), 0);

        // Sweep 2: Agent 2 submits a 4 KiB write while staging is full -> NO IOERR!
        let (hw2, sw2) = g2.submit_write(&a2, 0, &vec![0xEF; 4096]);
        let r2 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert!(r2.backpressure_deferrals > 0);
        assert!(g2.pop_used_status(&a2, sw2).is_none());

        // Complete agent 1's 8 KiB read; agent 2's 4 KiB write drains cleanly.
        let dr1 = frame.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame, dr1);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g1.pop_used_status(&a1, sr1),
            Some((hr1, 8193, VIRTIO_BLK_S_OK))
        );
        let dw2 = frame.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame, dw2);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g2.pop_used_status(&a2, sw2),
            Some((hw2, 1, VIRTIO_BLK_S_OK))
        );

        // Also test multi-block carryover: 4 KiB held, 8 KiB write popped -> carried over, NOT IOERR!
        let (hr3, _, sr3) = g1.submit_read(&a1, 0, 4096);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        let (hw4, sw4) = g2.submit_write(&a2, 8, &vec![0x7A; 8192]);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(harvester.carryover_op_count(), 1);
        assert!(g2.pop_used_status(&a2, sw4).is_none());
        let dr3 = frame.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame, dr3);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g1.pop_used_status(&a1, sr3),
            Some((hr3, 4097, VIRTIO_BLK_S_OK))
        );
        assert_eq!(harvester.carryover_op_count(), 0);
        let dw4 = frame.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame, dw4);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g2.pop_used_status(&a2, sw4),
            Some((hw4, 1, VIRTIO_BLK_S_OK))
        );
    }

    #[test]
    fn fairness_rotates_across_six_agents_at_full_budget() {
        let mut extents = Vec::new();
        let mut backends = Vec::new();
        for pid in 1u16..=6 {
            let ext = VolumeExtent::new(0, u64::from(pid - 1) * 16, 16).unwrap();
            extents.push((pid, ext));
            backends.push(make_backend(pid, ext));
        }
        let table = VolumeTable::new(extents).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 6, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2, 3, 4, 5, 6]).unwrap();

        let mut cfg = UpstreamBlkConfig::new(0, VIRTIO_BLK_F_FLUSH, 256);
        cfg.max_in_flight_descs = 3;
        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester
            .add_device(UpstreamBlkDriver::attach(cfg).unwrap())
            .unwrap();

        let mut guests: Vec<MockGuest> = (0..6).map(|_| MockGuest::new()).collect();
        let mut statuses = Vec::new();
        for pid in 1u16..=6 {
            let arena = frame.clone_agent_arena(pid).unwrap();
            let (h, s) =
                guests[usize::from(pid - 1)].submit_write(&arena, 0, &vec![pid as u8; 4096]);
            statuses.push((pid, h, s));
        }

        // Sweep 1 admits 3 agents (0..3).
        let r1 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(r1.writes_staged, 3);
        let d1 = core::mem::take(&mut frame.submitted_bounce_io);
        for d in d1 {
            complete_ok(&mut frame, d);
        }

        // Sweep 2 drains the remaining 3 agents (3..6) with zero IOERRs.
        let r2 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(r2.writes_staged, 3);
        let d2 = core::mem::take(&mut frame.submitted_bounce_io);
        for d in d2 {
            complete_ok(&mut frame, d);
        }
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();

        for (pid, h, s) in statuses {
            let arena = frame.clone_agent_arena(pid).unwrap();
            assert_eq!(
                guests[usize::from(pid - 1)].pop_used_status(&arena, s),
                Some((h, 1, VIRTIO_BLK_S_OK))
            );
        }
    }

    #[test]
    fn reset_device_quarantines_staging_until_quiesced() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 1, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut backends = vec![make_backend(1, ext1)];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let mut g1 = MockGuest::new();

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        let (hw1, sw1) = g1.submit_write(&a1, 0, &vec![0x11; 4096]);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        let old_desc = frame.submitted_bounce_io.pop().unwrap();
        let old_gpa = old_desc.buf_gpa;

        harvester
            .reset_device(0, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g1.pop_used_status(&a1, sw1),
            Some((hw1, 1, VIRTIO_BLK_S_IOERR))
        );
        assert_eq!(harvester.quarantined_staging_bytes_for(0), 4096);

        // New write after reset MUST NOT reuse old_gpa while not quiesced.
        let (hw2, sw2) = g1.submit_write(&a1, 8, &vec![0x22; 4096]);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        let new_desc = frame.submitted_bounce_io.pop().unwrap();
        assert_ne!(new_desc.buf_gpa, old_gpa);

        // Late completion for old_desc is treated as stale and never disturbs new_desc.
        complete_ok(&mut frame, old_desc);
        let rs = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(rs.stale_completions, 1);
        assert!(g1.pop_used_status(&a1, sw2).is_none());

        complete_ok(&mut frame, new_desc);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g1.pop_used_status(&a1, sw2),
            Some((hw2, 1, VIRTIO_BLK_S_OK))
        );

        // Explicit quiesce reclaims the quarantined slot.
        assert_eq!(
            harvester.mark_device_quiesced(0, frame.bounce_staging_view()),
            4096
        );
        assert_eq!(harvester.quarantined_staging_bytes(), 0);
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );
    }

    #[test]
    fn detach_partition_drops_stale_completions_and_prevents_reuse() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 1, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut backends = vec![make_backend(1, ext1)];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let mut g1 = MockGuest::new();

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        // Old generation submits a read.
        let (_hr_old, _, _sr_old) = g1.submit_read(&a1, 0, 4096);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        let d_old = frame.submitted_bounce_io.pop().unwrap();
        let old_gen = harvester.partition_generation(1);

        // Detach partition 1 and recreate a fresh backend with the same partition_id (handles reset to 1!).
        let _ = harvester.detach_partition(1, &frame);
        assert_eq!(harvester.partition_generation(1), old_gen + 1);
        backends[0].reset();
        let mut g1_new = MockGuest::new();
        // Reset guest ring indexes cleanly for new instance.
        a1.store_u16_release(VIRTIO_BLK_RING.offset + VRING_AVAIL_IDX_OFFSET, 0)
            .unwrap();
        a1.store_u16_release(VIRTIO_BLK_RING.offset + VRING_USED_IDX_OFFSET, 0)
            .unwrap();
        let (hw_new, sw_new) = g1_new.submit_write(&a1, 0, &vec![0x99; 4096]);

        // Stale read completion from old generation arrives on the same sweep.
        complete_ok(&mut frame, d_old);
        let r = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            r.guest_completions, 0,
            "stale completion must NOT hit recreated backend"
        );
        assert_eq!(harvester.deferred_completion_count(), 0);
        assert!(harvester.stats().stale_completions >= 1);

        let d_new = frame.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame, d_new);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g1_new.pop_used_status(&a1, sw_new),
            Some((hw_new, 1, VIRTIO_BLK_S_OK))
        );
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );
    }

    #[test]
    fn add_device_rejects_extent_exceeding_capacity() {
        let ext1 = VolumeExtent::new(0, 64, 64).unwrap(); // ends at 128
        let table = VolumeTable::new(vec![(1, ext1)]).unwrap();
        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        let err = harvester
            .add_device(make_driver(0, 100))
            .expect_err("extent past capacity must be rejected at registration");
        assert_eq!(
            err,
            HarvesterError::ExtentExceedsCapacity {
                partition_id: 1,
                device_id: 0,
                end_sector: 128,
                capacity_sectors: 100,
            }
        );
    }

    #[test]
    fn staging_mismatch_completion_overflow_and_allocator_bounds() {
        let ext1 = VolumeExtent::new(0, 0, 32).unwrap();
        let table = VolumeTable::new(vec![(1, ext1)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 1, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut backends = vec![make_backend(1, ext1)];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let mut g1 = MockGuest::new();

        let mut harvester = BlockHarvester::new(
            table,
            make_crypto(),
            HarvesterConfig {
                max_completions_per_sweep: 1,
                ..HarvesterConfig::default()
            },
        )
        .unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        let (hw1, sw1) = g1.submit_write(&a1, 0, &vec![1; 4096]);
        let (hw2, sw2) = g1.submit_write(&a1, 16, &vec![2; 4096]);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        let d_all = core::mem::take(&mut frame.submitted_bounce_io);
        assert_eq!(d_all.len(), 2);

        // Changing staging range while in flight returns StagingMismatch.
        frame
            .set_bounce_staging(BounceStagingRange::new(0x4000, 16384).unwrap())
            .unwrap();
        assert_eq!(
            harvester.harvest_sweep(&mut ctx, &mut frame, &mut backends),
            Err(HarvesterError::StagingMismatch)
        );
        // Restore original range; max_completions_per_sweep = 1 drains 1 per sweep.
        frame
            .set_bounce_staging(BounceStagingRange::new(0x2000, 256 * 1024).unwrap())
            .unwrap();
        for d in d_all {
            complete_ok(&mut frame, d);
        }
        let r1 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(r1.upstream_completions, 1);
        let r2 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(r2.upstream_completions, 1);
        assert_eq!(
            g1.pop_used_status(&a1, sw1),
            Some((hw1, 1, VIRTIO_BLK_S_OK))
        );
        assert_eq!(
            g1.pop_used_status(&a1, sw2),
            Some((hw2, 1, VIRTIO_BLK_S_OK))
        );

        // StagingAllocator::free rejects unaligned, out-of-bounds, and double-free safely.
        assert!(!harvester.staging_alloc.free(1, 4096));
        assert!(!harvester.staging_alloc.free(0, 4096)); // already free (double-free)
        assert!(!harvester
            .staging_alloc
            .free(harvester.staging_alloc.capacity, 4096));
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );
    }

    #[test]
    fn detached_flush_completion_dropped_by_submission_gen() {
        let ext1 = VolumeExtent::new(0, 0, 16).unwrap();
        let table = VolumeTable::new(vec![(1, ext1)]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 1, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut backends = vec![make_backend(1, ext1)];
        let a1 = frame.clone_agent_arena(1).unwrap();
        let mut g1 = MockGuest::new();

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        // Generation 1 submits a FLUSH that is issued upstream immediately.
        let (_hf_old, _sf_old) = g1.submit_flush(&a1);
        let r1 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(r1.upstream_flushes_issued, 1);
        let d_flush_old = frame.submitted_bounce_io.pop().unwrap();
        let old_gen = harvester.partition_generation(1);

        // Detach partition 1 and recreate backend with same partition_id (handles restart at 1).
        let _ = harvester.detach_partition(1, &frame);
        assert_eq!(harvester.partition_generation(1), old_gen + 1);
        backends[0].reset();
        let mut g1_new = MockGuest::new();
        a1.store_u16_release(VIRTIO_BLK_RING.offset + VRING_AVAIL_IDX_OFFSET, 0)
            .unwrap();
        a1.store_u16_release(VIRTIO_BLK_RING.offset + VRING_USED_IDX_OFFSET, 0)
            .unwrap();
        // Submit a new write in generation 2 using handle 1 (same handle as detached flush!).
        let (hw_new, sw_new) = g1_new.submit_write(&a1, 0, &vec![0x42; 4096]);

        // Stale upstream FLUSH completion from generation 1 arrives on the same sweep.
        complete_ok(&mut frame, d_flush_old);
        let r2 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            r2.guest_completions, 0,
            "stale flush completion must NOT be delivered to recreated partition"
        );
        assert_eq!(harvester.deferred_completion_count(), 0);
        assert!(harvester.stats().stale_completions >= 1);
        assert!(g1_new.pop_used_status(&a1, sw_new).is_none());

        // Generation 2's write completes cleanly with OK.
        let d_write_new = frame.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame, d_write_new);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g1_new.pop_used_status(&a1, sw_new),
            Some((hw_new, 1, VIRTIO_BLK_S_OK))
        );
    }

    #[test]
    fn flush_waits_behind_deferred_pending_writes() {
        let ext1 = VolumeExtent::new(0, 0, 32).unwrap();
        let ext2 = VolumeExtent::new(0, 32, 32).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut frame3 = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        frame3
            .set_bounce_staging(BounceStagingRange::new(0x2000, 8192).unwrap())
            .unwrap();
        let c1 = frame3.clone_agent_arena(1).unwrap();
        let c2 = frame3.clone_agent_arena(2).unwrap();
        let mut backends3 = vec![make_backend(1, ext1), make_backend(2, ext2)];
        let mut gc1 = MockGuest::new();
        let mut gc2 = MockGuest::new();
        let mut h3 = BlockHarvester::new(
            VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap(),
            make_crypto(),
            HarvesterConfig {
                per_agent_staging_quota: Some(8192),
                ..HarvesterConfig::default()
            },
        )
        .unwrap();
        h3.add_device(make_driver(0, 128)).unwrap();

        // Sweep 1: Agent 1 holds 4 KiB staging with a read.
        let (hr_hold, _, sr_hold) = gc1.submit_read(&c1, 0, 4096);
        h3.harvest_sweep(&mut ctx, &mut frame3, &mut backends3)
            .unwrap();
        let dr_hold = frame3.submitted_bounce_io.pop().unwrap();

        // Sweep 2: Agent 1 submits an 8 KiB write -> enters carryover_ops (doesn't fit in 4 KiB).
        let (hw_co, sw_co) = gc1.submit_write(&c1, 8, &vec![0xAA; 8192]);
        h3.harvest_sweep(&mut ctx, &mut frame3, &mut backends3)
            .unwrap();
        assert_eq!(h3.carryover_op_count(), 1);

        // Sweep 3: Seed Agent 1's own Flush into pending_flushes while Agent 1's
        // 8 KiB write is in carryover_ops; Agent 2 submits a Flush on the SAME device.
        // Agent 1's Flush MUST defer behind its own carryover write, while Agent 2's
        // Flush proceeds immediately without being blocked by Agent 1.
        let gen1 = h3.partition_generation(1);
        h3.pending_flushes
            .entry(0)
            .or_default()
            .push_back(PendingFlush {
                partition_id: 1,
                partition_gen: gen1,
                guest_handle: UpstreamHandle(999),
            });
        let (hf_other, sf_other) = gc2.submit_flush(&c2);
        let r2 = h3
            .harvest_sweep(&mut ctx, &mut frame3, &mut backends3)
            .unwrap();
        assert_eq!(
            r2.upstream_flushes_issued, 1,
            "agent 2 flush must NOT be blocked by agent 1 carryover write"
        );
        assert!(
            h3.pending_flushes
                .get(&0)
                .is_some_and(|q| q.len() == 1 && q[0].partition_id == 1),
            "agent 1 flush must remain deferred behind agent 1 carryover write"
        );
        let d_fl_other = frame3.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame3, d_fl_other);

        // Complete hold read + Agent 2 flush -> Sweep 4 promotes & submits Agent 1's 8 KiB write.
        complete_ok(&mut frame3, dr_hold);
        let r3 = h3
            .harvest_sweep(&mut ctx, &mut frame3, &mut backends3)
            .unwrap();
        assert_eq!(r3.writes_staged, 1);
        assert_eq!(r3.upstream_flushes_issued, 0);
        assert!(!h3.pending_flushes.contains_key(&0));
        assert_eq!(h3.flush_group(0).unwrap().total_waiter_count(), 1);
        assert_eq!(
            gc1.pop_used_status(&c1, sr_hold),
            Some((hr_hold, 4097, VIRTIO_BLK_S_OK))
        );
        assert_eq!(
            gc2.pop_used_status(&c2, sf_other),
            Some((hf_other, 1, VIRTIO_BLK_S_OK))
        );

        // Complete Agent 1's 8 KiB write -> Sweep 5 issues upstream FLUSH for Agent 1.
        let dw_co = frame3.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame3, dw_co);
        let r4 = h3
            .harvest_sweep(&mut ctx, &mut frame3, &mut backends3)
            .unwrap();
        assert_eq!(r4.upstream_flushes_issued, 1);
        assert_eq!(
            gc1.pop_used_status(&c1, sw_co),
            Some((hw_co, 1, VIRTIO_BLK_S_OK))
        );
    }

    #[test]
    fn oversized_write_fails_immediately_without_blocking_other_tenants() {
        let ext1 = VolumeExtent::new(0, 0, 32).unwrap();
        let ext2 = VolumeExtent::new(0, 32, 32).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        // Total bounce staging is 8 KiB.
        frame
            .set_bounce_staging(BounceStagingRange::new(0x2000, 8192).unwrap())
            .unwrap();
        let a1 = frame.clone_agent_arena(1).unwrap();
        let a2 = frame.clone_agent_arena(2).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];
        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();

        let mut harvester = BlockHarvester::new(
            VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap(),
            make_crypto(),
            HarvesterConfig::default(),
        )
        .unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();

        // Agent 1 submits an oversized 12 KiB write (> 8 KiB staging capacity).
        // Agent 2 submits a normal 4 KiB write followed by a Flush.
        let (hw1, sw1) = g1.submit_write(&a1, 0, &vec![0x11; 12 * 1024]);
        let (hw2, sw2) = g2.submit_write(&a2, 0, &vec![0x22; 4096]);
        let (hf2, sf2) = g2.submit_flush(&a2);

        let r1 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        // Agent 1 MUST fail synchronously with IOERR and NEVER enter carryover_ops.
        assert_eq!(harvester.carryover_op_count(), 0);
        assert_eq!(r1.sync_rejections, 1);
        assert_eq!(
            g1.pop_used_status(&a1, sw1),
            Some((hw1, 1, VIRTIO_BLK_S_IOERR))
        );
        // Agent 2's 4 KiB write is submitted normally.
        assert_eq!(r1.writes_staged, 1);
        assert_eq!(r1.upstream_flushes_issued, 0);
        let dw2 = frame.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame, dw2);

        // Complete Agent 2's write -> issues upstream FLUSH -> completes both OK.
        let r2 = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(r2.upstream_flushes_issued, 1);
        assert_eq!(
            g2.pop_used_status(&a2, sw2),
            Some((hw2, 1, VIRTIO_BLK_S_OK))
        );
        let d_fl = frame.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame, d_fl);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(
            g2.pop_used_status(&a2, sf2),
            Some((hf2, 1, VIRTIO_BLK_S_OK))
        );
    }

    struct FailNonZeroStagingWrite {
        inner: MockArenaView,
        fail: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
    }

    impl UntypedSliceOps for FailNonZeroStagingWrite {
        fn len(&self) -> usize {
            self.inner.len()
        }
        fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), FrameError> {
            self.inner.read_bytes(offset, dst)
        }
        fn write_bytes(&self, offset: usize, src: &[u8]) -> Result<(), FrameError> {
            if self.fail.load(core::sync::atomic::Ordering::Relaxed) && src.iter().any(|&b| b != 0)
            {
                return Err(FrameError::InvalidState);
            }
            self.inner.write_bytes(offset, src)
        }
        fn load_u16_acquire(&self, offset: usize) -> Result<u16, FrameError> {
            self.inner.load_u16_acquire(offset)
        }
        fn store_u16_release(&self, offset: usize, value: u16) -> Result<(), FrameError> {
            self.inner.store_u16_release(offset, value)
        }
        fn load_u32_acquire(&self, offset: usize) -> Result<u32, FrameError> {
            self.inner.load_u32_acquire(offset)
        }
        fn store_u32_release(&self, offset: usize, value: u32) -> Result<(), FrameError> {
            self.inner.store_u32_release(offset, value)
        }
        fn fence_seq_cst(&self) {
            self.inner.fence_seq_cst();
        }
    }

    struct FailStagingWriteFrame {
        inner: MockP0Frame,
        staging: FailNonZeroStagingWrite,
    }

    impl P0Frame for FailStagingWriteFrame {
        type ArenaView = MockArenaView;
        type StagingView = FailNonZeroStagingWrite;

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
            &self.staging
        }
        fn take_pending_events(&mut self) -> u32 {
            self.inner.take_pending_events()
        }
        fn set_poll_active(&mut self, active: bool) {
            self.inner.set_poll_active(active);
        }
        fn inject_agent_event(
            &mut self,
            target_partition: u16,
            event_mask: u32,
        ) -> Result<(), FrameError> {
            self.inner.inject_agent_event(target_partition, event_mask)
        }
        fn submit_bounce_io(&mut self, descs: &[BounceIoDesc]) -> Result<u16, FrameError> {
            self.inner.submit_bounce_io(descs)
        }
        fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError> {
            self.inner.poll_bounce_io(out)
        }
        fn poll_snap_commit_acks(
            &mut self,
            out: &mut [SnapCommitAckNotice],
        ) -> Result<u16, FrameError> {
            self.inner.poll_snap_commit_acks(out)
        }
        fn request_attestation(
            &mut self,
            req: &AttestationReq,
            resp_buf: &mut [u8],
        ) -> Result<usize, FrameError> {
            self.inner.request_attestation(req, resp_buf)
        }
        fn partition_control(
            &mut self,
            target_partition: u16,
            op: PartitionOp,
            arg: Option<&PartitionLoadSpec>,
        ) -> Result<u64, FrameError> {
            self.inner.partition_control(target_partition, op, arg)
        }
        fn poll_or_halt(&mut self) {
            self.inner.poll_or_halt();
        }
        fn monotonic_ns(&self) -> u64 {
            self.inner.monotonic_ns()
        }
        fn arm_timer(&mut self, deadline_ns: u64) {
            self.inner.arm_timer(deadline_ns);
        }
        #[cfg(feature = "test-console")]
        fn console_write(&mut self, agent_id: u16, bytes: &[u8]) -> Result<(), FrameError> {
            self.inner.console_write(agent_id, bytes)
        }
    }

    #[test]
    fn carryover_staging_write_error_does_not_halt_healthy_tenants() {
        let ext1 = VolumeExtent::new(0, 0, 32).unwrap();
        let ext2 = VolumeExtent::new(1, 0, 32).unwrap();
        let table = VolumeTable::new(vec![(1, ext1), (2, ext2)]).unwrap();
        let mut base = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        base.set_bounce_staging(BounceStagingRange::new(0x2000, 12288).unwrap())
            .unwrap();
        let a1 = base.clone_agent_arena(1).unwrap();
        let a2 = base.clone_agent_arena(2).unwrap();
        let fail_flag = alloc::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
        let staging_view = FailNonZeroStagingWrite {
            inner: base.bounce_staging_view().clone(),
            fail: fail_flag.clone(),
        };
        let mut frame = FailStagingWriteFrame {
            inner: base,
            staging: staging_view,
        };
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut backends = vec![make_backend(1, ext1), make_backend(2, ext2)];
        let mut g1 = MockGuest::new();
        let mut g2 = MockGuest::new();

        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();
        harvester.add_device(make_driver(1, 128)).unwrap();

        // Sweep 1: Agent 1 holds 8 KiB staging with a read (leaving only 4 KiB free).
        let (hr1, _, sr1) = g1.submit_read(&a1, 0, 8192);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        let dr1 = frame.inner.submitted_bounce_io.pop().unwrap();

        // Sweep 2: Agent 2 submits an 8 KiB write -> enters carryover_ops.
        let (hw2, sw2) = g2.submit_write(&a2, 0, &vec![0x77; 8192]);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(harvester.carryover_op_count(), 1);

        // Complete Agent 1's read, arm non-zero staging write failure, and enqueue a healthy read.
        complete_ok(&mut frame.inner, dr1);
        let (hr_ok, _, sr_ok) = g1.submit_read(&a1, 8, 4096);
        fail_flag.store(true, core::sync::atomic::Ordering::Relaxed);

        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .expect("staging write error during carryover must not halt crypto globally");
        assert!(!harvester.is_halted());
        assert!(!harvester.crypto().is_halted());
        assert_eq!(harvester.carryover_op_count(), 0);
        // Agent 2's failed carryover write completes cleanly with IOERR (no leak, no double-free).
        assert_eq!(
            g2.pop_used_status(&a2, sw2),
            Some((hw2, 1, VIRTIO_BLK_S_IOERR))
        );
        // Healthy Agent 1 read was still submitted and completes with OK.
        let dr_ok = frame.inner.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame.inner, dr_ok);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        // Pop the earlier hr1 completion first, then verify hr_ok completed OK.
        assert_eq!(
            g1.pop_used_status(&a1, sr1),
            Some((hr1, 8193, VIRTIO_BLK_S_OK))
        );
        assert_eq!(
            g1.pop_used_status(&a1, sr_ok),
            Some((hr_ok, 4097, VIRTIO_BLK_S_OK))
        );
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );
    }

    struct FailNextPollFrame {
        inner: MockP0Frame,
        fail_polls: usize,
    }

    impl P0Frame for FailNextPollFrame {
        type ArenaView = MockArenaView;
        type StagingView = MockArenaView;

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
            self.inner.set_poll_active(active);
        }
        fn inject_agent_event(
            &mut self,
            target_partition: u16,
            event_mask: u32,
        ) -> Result<(), FrameError> {
            self.inner.inject_agent_event(target_partition, event_mask)
        }
        fn submit_bounce_io(&mut self, descs: &[BounceIoDesc]) -> Result<u16, FrameError> {
            self.inner.submit_bounce_io(descs)
        }
        fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError> {
            if self.fail_polls > 0 {
                self.fail_polls -= 1;
                return Err(FrameError::InvalidState);
            }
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
        fn console_write(&mut self, agent_id: u16, bytes: &[u8]) -> Result<(), FrameError> {
            self.inner.console_write(agent_id, bytes)
        }
        fn arm_timer(&mut self, deadline_ns: u64) {
            self.inner.arm_timer(deadline_ns);
        }
        fn poll_or_halt(&mut self) {
            self.inner.poll_or_halt();
        }
        fn monotonic_ns(&self) -> u64 {
            self.inner.monotonic_ns()
        }
    }

    #[test]
    fn delayed_sync_read_on_dev_a_holds_staging_from_dev_b_until_completion() {
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut inner = MockP0Frame::with_arena_size(0, 2, 0x10_000).unwrap();
        // Single 4 KiB bounce-staging block shared across devices A (0) and B (1).
        inner
            .set_bounce_staging(BounceStagingRange::new(0x2000_0000, 4096).unwrap())
            .unwrap();
        let mut frame = FailNextPollFrame {
            inner,
            fail_polls: 0,
        };
        let ext_a = VolumeExtent::new(0, 0, 128).unwrap();
        let ext_b = VolumeExtent::new(1, 0, 128).unwrap();
        let table = VolumeTable::new(vec![(1, ext_a), (2, ext_b)]).unwrap();
        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();
        harvester.add_device(make_driver(1, 128)).unwrap();
        let mut backends = vec![make_backend(1, ext_a), make_backend(2, ext_b)];

        // 1. Delayed read on device A times out after submit_batch -> staging MUST stay held.
        let mut buf_a = [0xAAu8; 4096];
        assert!(harvester
            .read_volume_blocks(&mut frame, 1, 0, &mut buf_a, 1, &mut |_| {})
            .is_err());
        assert!(buf_a.iter().all(|&b| b == 0));
        assert_eq!(harvester.orphaned_read_staging_bytes_for(0), 4096);
        assert_eq!(harvester.staging_alloc.total_free_bytes(), 0);
        let desc_a = frame.inner.submitted_bounce_io.pop().unwrap();

        // 2. Request on device B BEFORE device A completes MUST NOT reuse A's staging block.
        let mut buf_b = [0xBBu8; 4096];
        assert!(harvester
            .read_volume_blocks(&mut frame, 2, 0, &mut buf_b, 1, &mut |_| {})
            .is_err());
        assert!(frame.inner.submitted_bounce_io.is_empty());
        assert_eq!(harvester.orphaned_read_staging_bytes_for(0), 4096);

        // 3. Deliver A's late completion -> harvest_sweep reclaims staging cleanly.
        complete_ok(&mut frame.inner, desc_a);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(harvester.orphaned_read_staging_bytes(), 0);
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );

        // 4. poll_bounce_io Err on device B also retains ownership until late completion arrives.
        frame.fail_polls = 1;
        assert!(matches!(
            harvester.read_volume_blocks(&mut frame, 2, 0, &mut buf_b, 2, &mut |_| {}),
            Err(HarvesterError::Frame(FrameError::InvalidState))
        ));
        assert_eq!(harvester.orphaned_read_staging_bytes_for(1), 4096);
        assert_eq!(harvester.staging_alloc.total_free_bytes(), 0);
        let desc_b = frame.inner.submitted_bounce_io.pop().unwrap();
        complete_ok(&mut frame.inner, desc_b);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(harvester.orphaned_read_staging_bytes(), 0);
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );
    }

    #[test]
    fn stashed_guest_completion_survives_poll_error_and_completes_once() {
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut inner = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        inner
            .set_bounce_staging(BounceStagingRange::new(0x2000_0000, 16 * 1024).unwrap())
            .unwrap();
        let a1 = inner.clone_agent_arena(1).unwrap();
        let mut frame = FailNextPollFrame {
            inner,
            fail_polls: 0,
        };
        let ext_a = VolumeExtent::new(0, 0, 128).unwrap();
        let ext_b = VolumeExtent::new(1, 0, 128).unwrap();
        let table = VolumeTable::new(vec![(1, ext_a), (2, ext_b)]).unwrap();
        let mut harvester =
            BlockHarvester::new(table, make_crypto(), HarvesterConfig::default()).unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();
        harvester.add_device(make_driver(1, 128)).unwrap();
        let mut backends = vec![make_backend(1, ext_a), make_backend(2, ext_b)];

        // Submit a guest read on device A (partition 1) and leave it in flight.
        let mut g1 = MockGuest::new();
        let (hr1, data_off, sr1) = g1.submit_read(&a1, 0, 4096);
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        let desc_guest = frame.inner.submitted_bounce_io.pop().unwrap();
        assert_eq!(harvester.in_flight_op_count(), 1);

        // Encrypt a known plaintext block into device A's guest staging offset.
        let plaintext = [0x5Au8; 4096];
        let mut ct = plaintext;
        harvester
            .crypto_mut()
            .encrypt_blocks(1, 0, &mut ct)
            .unwrap();
        let base = frame.bounce_staging_range().base;
        frame
            .inner
            .clone_staging_view()
            .write_bytes((desc_guest.buf_gpa - base) as usize, &ct)
            .unwrap();

        // Run a sync checkpoint read on device B during which device A's guest completion arrives!
        let mut buf_b = [0u8; 4096];
        let mut pushed_guest = false;
        harvester
            .read_volume_blocks(&mut frame, 2, 0, &mut buf_b, 4, &mut |f| {
                if !pushed_guest {
                    pushed_guest = true;
                    complete_ok(&mut f.inner, desc_guest);
                }
                while let Some(d) = f.inner.submitted_bounce_io.pop() {
                    complete_ok(&mut f.inner, d);
                }
            })
            .unwrap();
        assert_eq!(harvester.stashed_bounce_comps.len(), 1);

        // Fail the next harvest_sweep poll once: stashed completion MUST NOT be lost!
        frame.fail_polls = 1;
        assert!(matches!(
            harvester.harvest_sweep(&mut ctx, &mut frame, &mut backends),
            Err(HarvesterError::Frame(FrameError::InvalidState))
        ));
        assert_eq!(harvester.stashed_bounce_comps.len(), 1);
        assert_eq!(harvester.in_flight_op_count(), 1);

        // Next healthy sweep delivers the guest read EXACTLY ONCE and reclaims all staging.
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(harvester.in_flight_op_count(), 0);
        assert_eq!(harvester.stashed_bounce_comps.len(), 0);
        assert_eq!(
            g1.pop_used_status(&a1, sr1),
            Some((hr1, 4097, VIRTIO_BLK_S_OK))
        );
        assert_eq!(g1.pop_used_status(&a1, sr1), None);
        let mut got = [0u8; 4096];
        a1.read_bytes(data_off, &mut got).unwrap();
        assert_eq!(got, plaintext);
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );
    }

    #[test]
    fn staging_limit_confines_block_harvester_below_upper_region() {
        assert!(matches!(
            HarvesterConfig {
                staging_limit: Some(0),
                ..HarvesterConfig::default()
            }
            .validate(),
            Err(HarvesterError::InvalidConfig(_))
        ));
        assert!(matches!(
            HarvesterConfig {
                staging_limit: Some(4095),
                ..HarvesterConfig::default()
            }
            .validate(),
            Err(HarvesterError::InvalidConfig(_))
        ));

        let limit = 16 * 1024usize;
        let ext = VolumeExtent::new(0, 0, 128).unwrap();
        let vt = VolumeTable::new(vec![(1, ext)]).unwrap();
        let mut harvester = BlockHarvester::new(
            vt,
            make_crypto(),
            HarvesterConfig {
                staging_limit: Some(limit),
                ..HarvesterConfig::default()
            },
        )
        .unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();
        harvester.bind_volume(1, 1).unwrap();

        let mut frame = MockP0Frame::new(0, 1);
        let arena = frame.clone_agent_arena(1).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut backends = vec![make_backend(1, ext)];
        let staging_base = frame.bounce_staging_range().base;
        assert!(frame.bounce_staging_view().len() > limit);

        let mut g1 = MockGuest::new();
        for i in 0..6u64 {
            let _ = g1.submit_write(&arena, i * 8, &vec![(i as u8) + 1; 4096]);
        }
        harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .unwrap();
        assert!(!frame.submitted_bounce_io.is_empty());
        assert_eq!(harvester.staging_alloc.capacity, limit);
        for desc in &frame.submitted_bounce_io {
            let start = (desc.buf_gpa - staging_base) as usize;
            let end = start + (desc.len as usize);
            assert!(
                end <= limit,
                "BlockHarvester descriptor [{start}..{end}) escaped staging_limit {limit}"
            );
        }
    }

    #[test]
    fn read_volume_blocks_fails_fast_when_device_has_orphan() {
        let ext0 = VolumeExtent::new(0, 0, 128).unwrap();
        let ext1 = VolumeExtent::new(1, 0, 128).unwrap();
        let vt = VolumeTable::new(vec![(1, ext0), (2, ext1)]).unwrap();
        let mut harvester = BlockHarvester::new(
            vt,
            make_crypto(),
            HarvesterConfig {
                staging_limit: Some(32 * 1024),
                ..HarvesterConfig::default()
            },
        )
        .unwrap();
        harvester.add_device(make_driver(0, 128)).unwrap();
        harvester.add_device(make_driver(1, 128)).unwrap();
        harvester.bind_volume(1, 1).unwrap();
        harvester.bind_volume(2, 1).unwrap();

        let mut frame = MockP0Frame::new(0, 2);
        // First read on device 0 times out with max_polls = 1 -> leaves orphan.
        let mut buf_a = [0u8; 4096];
        let err1 = harvester
            .read_volume_blocks(&mut frame, 1, 0, &mut buf_a, 1, &mut |_| {})
            .unwrap_err();
        assert!(matches!(err1, HarvesterError::InvalidConfig(_)));
        assert_eq!(harvester.orphaned_read_staging_bytes_for(0), 4096);
        let submits_after_first = frame.submitted_bounce_io.len();

        // Second read on hung device 0 MUST fail fast before allocating or submitting I/O.
        let err2 = harvester
            .read_volume_blocks(&mut frame, 1, 1, &mut buf_a, 1, &mut |_| {})
            .unwrap_err();
        assert!(matches!(err2, HarvesterError::InvalidConfig(_)));
        assert_eq!(harvester.orphaned_read_staging_bytes_for(0), 4096);
        assert_eq!(frame.submitted_bounce_io.len(), submits_after_first);

        // Reset moves orphaned_read_staging into quarantined_staging (never freeing early).
        let mut backends = vec![make_backend(1, ext0), make_backend(2, ext1)];
        let _ = harvester
            .reset_device(0, &mut frame, &mut backends)
            .unwrap();
        assert_eq!(harvester.orphaned_read_staging_bytes_for(0), 0);
        assert_eq!(harvester.quarantined_staging_bytes_for(0), 4096);
        harvester.mark_device_quiesced(0, frame.bounce_staging_view());
        assert_eq!(harvester.quarantined_staging_bytes_for(0), 0);
    }

    #[test]
    fn read_volume_blocks_waits_for_a_slow_device() {
        let ext = VolumeExtent::new(0, 0, 128).unwrap();
        let config = HarvesterConfig {
            sync_read_timeout_ns: 1_000,
            ..HarvesterConfig::default()
        };
        // The device answers after some time, in which there are many more polls than `max_polls`.
        for (answer_ns, in_time) in [(990, true), (1_020, false)] {
            let vt = VolumeTable::new(vec![(1, ext)]).unwrap();
            let mut harvester = BlockHarvester::new(vt, make_crypto(), config).unwrap();
            harvester.add_device(make_driver(0, 128)).unwrap();
            harvester.bind_volume(1, 1).unwrap();
            let mut frame = MockP0Frame::new(0, 1);
            let mut buf = [0u8; 4096];
            let result = harvester.read_volume_blocks(&mut frame, 1, 0, &mut buf, 4, &mut |f| {
                f.monotonic_ns += 10;
                if f.monotonic_ns >= answer_ns {
                    while let Some(desc) = f.submitted_bounce_io.pop() {
                        complete_ok(f, desc);
                    }
                }
            });
            assert_eq!(result.is_ok(), in_time, "{result:?}");
            assert_eq!(
                harvester.orphaned_read_staging_bytes_for(0),
                if in_time { 0 } else { 4096 }
            );
        }
    }

    #[test]
    fn read_volume_blocks_caps_chunk_to_quarter_staging_and_64k() {
        // staging_limit = 32 KiB -> quarter = 8 KiB (well under 64 KiB cap).
        let ext = VolumeExtent::new(0, 0, 512).unwrap();
        let vt = VolumeTable::new(vec![(1, ext)]).unwrap();
        let mut harvester = BlockHarvester::new(
            vt,
            make_crypto(),
            HarvesterConfig {
                staging_limit: Some(32 * 1024),
                ..HarvesterConfig::default()
            },
        )
        .unwrap();
        harvester.add_device(make_driver(0, 512)).unwrap();
        harvester.bind_volume(1, 1).unwrap();

        let mut frame = MockP0Frame::new(0, 1);
        let mut buf = vec![0u8; 32 * 1024];
        let _ = harvester.read_volume_blocks(&mut frame, 1, 0, &mut buf, 1, &mut |_| {});
        assert_eq!(frame.submitted_bounce_io.len(), 1);
        assert_eq!(frame.submitted_bounce_io[0].len, 8 * 1024);

        // With staging >= 512 KiB, cap is 64 KiB.
        let ext2 = VolumeExtent::new(0, 0, 1024).unwrap();
        let vt2 = VolumeTable::new(vec![(1, ext2)]).unwrap();
        let mut harvester2 = BlockHarvester::new(
            vt2,
            make_crypto(),
            HarvesterConfig {
                staging_limit: Some(512 * 1024),
                ..HarvesterConfig::default()
            },
        )
        .unwrap();
        harvester2.add_device(make_driver(0, 1024)).unwrap();
        harvester2.bind_volume(1, 1).unwrap();

        let mut frame2 = MockP0Frame::new(0, 1);
        let mut buf2 = vec![0u8; 128 * 1024];
        let _ = harvester2.read_volume_blocks(&mut frame2, 1, 0, &mut buf2, 1, &mut |_| {});
        assert_eq!(frame2.submitted_bounce_io.len(), 1);
        assert_eq!(frame2.submitted_bounce_io[0].len, 64 * 1024);
    }
}
