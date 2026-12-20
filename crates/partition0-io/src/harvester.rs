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

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::BounceIoComp;
use p0_frame::BounceStagingRange;
use zeroize::Zeroize;

use crate::blk_backend::{
    BlkBackend, BlkBackendError, BlkUpstreamOp, CompletionOutcome, PollOutcome, UpstreamBlkTarget,
    UpstreamHandle, UpstreamLocation, UpstreamResult, VolumeExtent, VolumeTable,
    VIRTIO_BLK_BLOCK_SIZE, VIRTIO_BLK_SECTORS_PER_BLOCK, VIRTIO_BLK_SECTOR_SIZE,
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
use crate::volume_crypto::{VolumeCrypto, VolumeCryptoError, VolumeKeyTable};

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
}

impl Default for HarvesterConfig {
    fn default() -> Self {
        Self {
            per_agent_budget: DEFAULT_PER_AGENT_BUDGET,
            max_completions_per_sweep: DEFAULT_MAX_COMPLETIONS_PER_SWEEP,
        }
    }
}

impl HarvesterConfig {
    /// Validates nonzero sweep limits.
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
    /// Backend's [`VolumeExtent`] does not match the harvester's [`VolumeTable`].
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

    fn free(&mut self, off: usize, len: usize) {
        if len == 0 {
            return;
        }
        debug_assert!(off.checked_add(len).is_some_and(|end| end <= self.capacity));
        let end = off + len;
        let insert_idx = self.free.partition_point(|&(foff, _)| foff < off);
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
    }

    #[cfg(test)]
    fn total_free_bytes(&self) -> usize {
        self.free.iter().map(|&(_, len)| len).sum()
    }
}

fn zeroize_staging(staging: &impl UntypedSliceOps, offset: usize, len: usize) {
    if len == 0 {
        return;
    }
    let zeros = [0u8; ZERO_CHUNK_LEN];
    let mut done = 0usize;
    while done < len {
        let chunk = (len - done).min(ZERO_CHUNK_LEN);
        let _ = staging.write_bytes(offset + done, &zeros[..chunk]);
        done += chunk;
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

    const fn overlaps_sectors(&self, start: u64, count: u64) -> bool {
        let end = start + count;
        self.start_sector < end && start < self.end_sector()
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingRead {
    device_id: u16,
    partition_id: u16,
    guest_handle: UpstreamHandle,
    start_sector: u64,
    guest_sector: u64,
    sector_count: u64,
    staging_offset: usize,
    len: u32,
}

impl PendingRead {
    const fn overlaps_sectors(&self, start: u64, count: u64) -> bool {
        let self_end = self.start_sector + self.sector_count;
        let end = start + count;
        self.start_sector < end && start < self_end
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingFlush {
    partition_id: u16,
    guest_handle: UpstreamHandle,
}

#[derive(Clone, Copy, Debug)]
enum DrainedOp {
    Write(PendingWrite),
    Read(PendingRead),
}

impl DrainedOp {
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

    const fn overlaps(&self, start: u64, count: u64) -> bool {
        match self {
            Self::Write(w) => w.overlaps_sectors(start, count),
            Self::Read(r) => r.overlaps_sectors(start, count),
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

#[derive(Clone, Debug)]
enum InFlightOp {
    Write { members: Vec<PendingWrite> },
    Read(PendingRead),
}

struct DeferredCompletion {
    partition_id: u16,
    guest_handle: UpstreamHandle,
    result: UpstreamResult,
    read_data: Option<ZeroizingBytes>,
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

#[cfg(feature = "dual-check-crypto")]
type HarvestFaultHook<'a, 'h> = &'a mut (dyn FnMut(u64, u64, usize, &mut [u8; XTS_BLOCK_LEN]) + 'h);

/// Adapter implementing [`UpstreamBlkTarget`] during a single agent's poll loop.
///
/// Enforces copy-once staging and per-volume XTS-AES-256 encryption for writes,
/// staging allocation for reads, and immediate capture of fatal crypto halts.
struct SweepCollector<'a, 'h, K: VolumeKeyTable, S: UntypedSliceOps> {
    volume_table: &'a VolumeTable,
    volume_bindings: &'a BTreeMap<u16, u64>,
    crypto: &'a mut VolumeCrypto<K>,
    staging_alloc: &'a mut StagingAllocator,
    staging_view: &'a S,
    scratch: &'a mut ZeroizingBytes,
    device_ops: &'a mut BTreeMap<u16, Vec<DrainedOp>>,
    device_flushes: &'a mut BTreeMap<u16, Vec<PendingFlush>>,
    writes_staged: &'a mut usize,
    reads_staged: &'a mut usize,
    flushes_enqueued: &'a mut usize,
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

    fn encrypt_and_stage_write(
        &mut self,
        arena: &dyn UntypedSliceOps,
        partition_id: u16,
        extent: VolumeExtent,
        location: UpstreamLocation,
        data_offset: usize,
        data_len: u32,
    ) -> Result<(usize, u64), UpstreamResult> {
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
        if !guest_sector.is_multiple_of(VIRTIO_BLK_SECTORS_PER_BLOCK) {
            return Err(UpstreamResult::IoError);
        }
        if extent.translate(guest_sector, sector_count) != Ok(location) {
            return Err(UpstreamResult::IoError);
        }

        let Some(staging_offset) = self.staging_alloc.alloc(len_usize) else {
            return Err(UpstreamResult::IoError);
        };

        let volume_id = self.volume_id_for(partition_id);
        let mut guard = match self.crypto.open_volume(volume_id) {
            Ok(g) => g,
            Err(err) => {
                if matches!(
                    err,
                    VolumeCryptoError::DualCheckMismatch | VolumeCryptoError::CryptoHalted
                ) {
                    *self.fatal_crypto_error = Some(err);
                }
                zeroize_staging(self.staging_view, staging_offset, len_usize);
                self.staging_alloc.free(staging_offset, len_usize);
                return Err(UpstreamResult::IoError);
            }
        };

        if self.scratch.len() < VIRTIO_BLK_BLOCK_SIZE {
            self.scratch.resize_zeroed(VIRTIO_BLK_BLOCK_SIZE);
        }

        let mut off = 0usize;
        while off < len_usize {
            let block_sector = guest_sector + (off / VIRTIO_BLK_SECTOR_SIZE) as u64;
            let block_lba = block_sector / VIRTIO_BLK_SECTORS_PER_BLOCK;

            // Design §3.2 no-double-fetch: read each 4 KiB plaintext block once.
            if arena
                .read_bytes(
                    data_offset + off,
                    &mut self.scratch.as_mut_slice()[..VIRTIO_BLK_BLOCK_SIZE],
                )
                .is_err()
            {
                self.scratch.zeroize_bytes();
                zeroize_staging(self.staging_view, staging_offset, off);
                self.staging_alloc.free(staging_offset, len_usize);
                return Err(UpstreamResult::IoError);
            }

            let enc_res = {
                #[cfg(feature = "dual-check-crypto")]
                {
                    if let Some(hook) = self.fault_hook.as_deref_mut() {
                        guard.encrypt_blocks_with_fault_hook(
                            block_lba,
                            &mut self.scratch.as_mut_slice()[..VIRTIO_BLK_BLOCK_SIZE],
                            |blk_idx, blk| hook(volume_id, block_lba, blk_idx, blk),
                        )
                    } else {
                        guard.encrypt_sectors(
                            block_sector,
                            &mut self.scratch.as_mut_slice()[..VIRTIO_BLK_BLOCK_SIZE],
                        )
                    }
                }
                #[cfg(not(feature = "dual-check-crypto"))]
                {
                    let _ = block_lba;
                    guard.encrypt_sectors(
                        block_sector,
                        &mut self.scratch.as_mut_slice()[..VIRTIO_BLK_BLOCK_SIZE],
                    )
                }
            };

            if let Err(err) = enc_res {
                self.scratch.zeroize_bytes();
                zeroize_staging(self.staging_view, staging_offset, len_usize);
                self.staging_alloc.free(staging_offset, len_usize);
                if matches!(
                    err,
                    VolumeCryptoError::DualCheckMismatch | VolumeCryptoError::CryptoHalted
                ) {
                    *self.fatal_crypto_error = Some(err);
                }
                return Err(UpstreamResult::IoError);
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
                zeroize_staging(self.staging_view, staging_offset, len_usize);
                self.staging_alloc.free(staging_offset, len_usize);
                return Err(UpstreamResult::IoError);
            }

            self.scratch.zeroize_bytes();
            off += VIRTIO_BLK_BLOCK_SIZE;
        }

        Ok((staging_offset, sector_count))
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
                let (staging_offset, sector_count) = self.encrypt_and_stage_write(
                    arena,
                    partition_id,
                    extent,
                    location,
                    data_offset,
                    data_len,
                )?;
                self.device_ops
                    .entry(location.device_id)
                    .or_default()
                    .push(DrainedOp::Write(PendingWrite {
                        partition_id,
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
                let Some(staging_offset) = self.staging_alloc.alloc(len_usize) else {
                    return Err(UpstreamResult::IoError);
                };
                self.device_ops
                    .entry(location.device_id)
                    .or_default()
                    .push(DrainedOp::Read(PendingRead {
                        device_id: location.device_id,
                        partition_id,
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
                        guest_handle: handle,
                    });
                *self.flushes_enqueued += 1;
                Ok(())
            }
        }
    }
}

/// Plans a per-device batch of coalesced scatter-gather writes and reads
/// without reordering conflicting/overlapping WAW, RAW, or WAR operations.
///
/// Partitions the drained stream into conflict-free runs (usually exactly one).
/// Within each conflict-free run, writes are pairwise disjoint from each other
/// and from every read in that run, so sorting writes by LBA and merging
/// contiguous extents into a single multi-segment scatter-gather
/// [`UpstreamBlkReq::Write`] (bounded by `max_sg_segments`) is provably
/// order-preserving.
fn plan_device_batch(
    ops: Vec<DrainedOp>,
    max_sg_segments: usize,
) -> (Vec<PlannedBatchItem>, usize) {
    let seg_limit = max_sg_segments.max(1);
    let mut planned = Vec::new();
    let mut coalesced_merges = 0usize;

    let mut run_writes: Vec<PendingWrite> = Vec::new();
    let mut run_reads: Vec<PendingRead> = Vec::new();
    let mut run_ops: Vec<DrainedOp> = Vec::new();

    let flush_run = |run_writes: &mut Vec<PendingWrite>,
                     run_reads: &mut Vec<PendingRead>,
                     run_ops: &mut Vec<DrainedOp>,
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
        run_ops.clear();
    };

    for op in ops {
        let start = op.start_sector();
        let count = op.sector_count();
        let conflicts = run_ops
            .iter()
            .any(|existing| existing.overlaps(start, count));
        if conflicts {
            flush_run(
                &mut run_writes,
                &mut run_reads,
                &mut run_ops,
                &mut planned,
                &mut coalesced_merges,
            );
        }
        match op {
            DrainedOp::Write(w) => run_writes.push(w),
            DrainedOp::Read(r) => run_reads.push(r),
        }
        run_ops.push(op);
    }

    flush_run(
        &mut run_writes,
        &mut run_reads,
        &mut run_ops,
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
    crypto: VolumeCrypto<K>,
    devices: BTreeMap<u16, DeviceSlot>,
    staging_alloc: StagingAllocator,
    in_flight_ops: BTreeMap<(u16, UpstreamReqId), InFlightOp>,
    deferred_completions: Vec<DeferredCompletion>,
    pending_notifications: Vec<(u16, u32)>,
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
            crypto,
            devices: BTreeMap::new(),
            staging_alloc: StagingAllocator::new(),
            in_flight_ops: BTreeMap::new(),
            deferred_completions: Vec::new(),
            pending_notifications: Vec::new(),
            scratch: ZeroizingBytes::new(VIRTIO_BLK_BLOCK_SIZE),
            halted: None,
            stats: HarvesterStats::default(),
        })
    }

    /// Registers an upstream [`UpstreamBlkDriver`] paired 1:1 with a fresh
    /// [`DeviceFlushGroup`].
    pub fn add_device(&mut self, driver: UpstreamBlkDriver) -> Result<(), HarvesterError> {
        let device_id = driver.device_id();
        if self.devices.contains_key(&device_id) {
            return Err(HarvesterError::DuplicateDevice { device_id });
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

    /// Retries any deferred `EVENT_IDX` guest notifications.
    pub fn flush_notifications<F: P0Frame>(&mut self, frame: &mut F) -> usize {
        let pending = core::mem::take(&mut self.pending_notifications);
        let mut sent = 0usize;
        for (pid, mask) in pending {
            if frame.inject_agent_event(pid, mask).is_ok() {
                sent += 1;
            } else {
                self.pending_notifications.push((pid, mask));
            }
        }
        sent
    }

    /// Resets a registered upstream device and its [`DeviceFlushGroup`],
    /// zeroizing and freeing bounce-staging slots for every aborted operation
    /// and completing every affected guest descriptor (reads, writes, flushes)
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
        let delivered = self.deliver_completions(frame, backends, completions)?;
        let _ = self.flush_notifications(frame);
        Ok(delivered)
    }

    fn drain_in_flight_op(
        &mut self,
        staging_view: &impl UntypedSliceOps,
        op: InFlightOp,
        completions: &mut Vec<DeferredCompletion>,
    ) {
        match op {
            InFlightOp::Write { members } => {
                for m in members {
                    zeroize_staging(staging_view, m.staging_offset, m.len as usize);
                    self.staging_alloc.free(m.staging_offset, m.len as usize);
                    completions.push(DeferredCompletion {
                        partition_id: m.partition_id,
                        guest_handle: m.guest_handle,
                        result: UpstreamResult::IoError,
                        read_data: None,
                    });
                }
            }
            InFlightOp::Read(r) => {
                zeroize_staging(staging_view, r.staging_offset, r.len as usize);
                self.staging_alloc.free(r.staging_offset, r.len as usize);
                completions.push(DeferredCompletion {
                    partition_id: r.partition_id,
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
                self.drain_in_flight_op(staging_view, op, completions);
            }
        }
        // Also sweep any orphaned entries keyed by this device_id.
        let orphan_keys: Vec<(u16, UpstreamReqId)> = self
            .in_flight_ops
            .keys()
            .copied()
            .filter(|&(dev, _)| dev == device_id)
            .collect();
        for key in orphan_keys {
            if let Some(op) = self.in_flight_ops.remove(&key) {
                self.drain_in_flight_op(staging_view, op, completions);
            }
        }
        for fc in aborted_flushes {
            completions.push(DeferredCompletion {
                partition_id: fc.waiter.agent_id,
                guest_handle: fc.waiter.guest_handle,
                result: fc.result,
                read_data: None,
            });
        }
    }

    /// Fail-closed global halt transition shared by every fatal crypto error path.
    ///
    /// Latches halt globally, zeroizes key material/scratch/bounce staging,
    /// resets every upstream driver and [`DeviceFlushGroup`], drains ALL
    /// in-flight, deferred, remaining `finished_ops`, and unsubmitted sweep
    /// descriptors to [`UpstreamResult::IoError`] (dropping any buffered
    /// plaintext), and flushes pending guest notifications.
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

        // Normalize all already-collected completions to IoError with no plaintext.
        let mut completions = Vec::new();
        for comp in prior_completions {
            completions.push(DeferredCompletion {
                partition_id: comp.partition_id,
                guest_handle: comp.guest_handle,
                result: UpstreamResult::IoError,
                read_data: None,
            });
        }
        for comp in self.deferred_completions.drain(..) {
            completions.push(DeferredCompletion {
                partition_id: comp.partition_id,
                guest_handle: comp.guest_handle,
                result: UpstreamResult::IoError,
                read_data: None,
            });
        }

        // Drain any remaining completions from the same poll batch.
        for done in remaining_finished {
            if let Some(op) = self.in_flight_ops.remove(&(done.device_id, done.req_id)) {
                self.drain_in_flight_op(frame.bounce_staging_view(), op, &mut completions);
            }
        }

        // Drain all unsubmitted sweep operations and flushes.
        self.drain_sweep_ops_to_ioerr(
            frame.bounce_staging_view(),
            device_ops,
            device_flushes,
            &mut completions,
        );

        // Reset/abort every upstream device driver and DeviceFlushGroup.
        let device_ids: Vec<u16> = self.devices.keys().copied().collect();
        for device_id in device_ids {
            self.collect_device_abort(device_id, frame.bounce_staging_view(), &mut completions);
        }

        // Defensive sweep for any remaining in-flight ops not tied to a registered device.
        let remaining_keys: Vec<(u16, UpstreamReqId)> =
            self.in_flight_ops.keys().copied().collect();
        for key in remaining_keys {
            if let Some(op) = self.in_flight_ops.remove(&key) {
                self.drain_in_flight_op(frame.bounce_staging_view(), op, &mut completions);
            }
        }

        // Zeroize the entire managed bounce-staging capacity.
        zeroize_staging(frame.bounce_staging_view(), 0, self.staging_alloc.capacity);

        let _ = self.deliver_completions(frame, backends, completions);
        let _ = self.flush_notifications(frame);
        HarvesterError::Crypto(crypto_err)
    }

    /// Executes one full multi-agent block harvesting sweep across `backends`.
    ///
    /// 1. Refuses to run fail-closed if crypto has halted.
    /// 2. Validates static worker routing, duplicate IDs, volume extents, and
    ///    bounce-staging bounds.
    /// 3. Flushes any deferred notifications and completions, drains pending
    ///    segments from prior partial submits, and polls upstream bounce
    ///    completions (decrypting reads and resolving flush groups).
    /// 4. Drains pending requests across every active agent ring (copy-once +
    ///    XTS-encrypt writes into bounce staging).
    /// 5. Coalesces non-conflicting contiguous writes per device and submits
    ///    **one coalesced scatter-gather batch per upstream device**.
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
        let staging_len = frame.bounce_staging_view().len();
        self.staging_alloc.ensure_synced(
            staging_range,
            staging_len,
            !self.in_flight_ops.is_empty(),
        )?;

        ctx.record_sweep();
        let mut report = SweepReport::default();

        // Step 3a: Retry any deferred notifications and completions.
        report.notifications_sent += self.flush_notifications(frame);
        if !self.deferred_completions.is_empty() {
            let pending = core::mem::take(&mut self.deferred_completions);
            match self.deliver_completions(frame, backends, pending) {
                Ok(n) => report.guest_completions += n,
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

        // Step 3c: Poll upstream bounce completions once and route by device_id.
        let mut comps = vec![BounceIoComp::default(); self.config.max_completions_per_sweep];
        let count = frame
            .poll_bounce_io(&mut comps)
            .map_err(HarvesterError::Frame)?;
        let count = usize::from(count).min(comps.len());

        let mut finished_ops = Vec::new();
        for &comp in &comps[..count] {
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
            match self.process_upstream_completion(frame, &done, &mut guest_comps) {
                Ok(()) => {}
                Err(HarvesterError::Crypto(err)) => {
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
                Err(err) => {
                    let _ = self.flush_notifications(frame);
                    return Err(err);
                }
            }
        }

        // Step 4: Drain pending requests across every active agent ring.
        let mut device_ops: BTreeMap<u16, Vec<DrainedOp>> = BTreeMap::new();
        let mut device_flushes: BTreeMap<u16, Vec<PendingFlush>> = BTreeMap::new();
        let mut fatal_crypto_error: Option<VolumeCryptoError> = None;
        let mut deferred_notifs = Vec::new();

        for backend in backends.iter_mut() {
            let partition_id = backend.partition_id();
            let Some(arena) = frame.agent_arena(partition_id) else {
                return Err(HarvesterError::MissingArena { partition_id });
            };
            let staging_view = frame.bounce_staging_view();
            let mut collector = SweepCollector {
                volume_table: &self.volume_table,
                volume_bindings: &self.volume_bindings,
                crypto: &mut self.crypto,
                staging_alloc: &mut self.staging_alloc,
                staging_view,
                scratch: &mut self.scratch,
                device_ops: &mut device_ops,
                device_flushes: &mut device_flushes,
                writes_staged: &mut report.writes_staged,
                reads_staged: &mut report.reads_staged,
                flushes_enqueued: &mut report.flushes_enqueued,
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
                match backend.poll_one(arena, &mut collector, &mut injector) {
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
                        self.pending_notifications.extend(deferred_notifs);
                        self.abort_unsubmitted_sweep_ops(
                            frame,
                            backends,
                            device_ops,
                            device_flushes,
                        );
                        let _ = self.flush_notifications(frame);
                        return Err(HarvesterError::Backend {
                            partition_id,
                            error,
                        });
                    }
                }

                if collector.fatal_crypto_error.is_some() {
                    break;
                }
            }

            if fatal_crypto_error.is_some() {
                break;
            }
        }
        self.pending_notifications.extend(deferred_notifs);

        if let Some(crypto_err) = fatal_crypto_error {
            return Err(self.halt_and_fail_all(
                frame,
                backends,
                crypto_err,
                Vec::new(),
                core::iter::empty(),
                device_ops,
                device_flushes,
            ));
        }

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

        // Step 5: Coalesce writes and submit one scatter-gather batch per upstream device.
        let mut submit_failures: Vec<DeferredCompletion> = Vec::new();
        for (device_id, ops) in device_ops {
            let max_sg = {
                let Some(slot) = self.devices.get(&device_id) else {
                    return Err(HarvesterError::UnknownDevice { device_id });
                };
                slot.driver.config().max_sg_segments
            };
            let (planned, merges) = plan_device_batch(ops, max_sg);
            report.coalesced_merges += merges;
            self.stats.coalesced_merges = self.stats.coalesced_merges.saturating_add(merges as u64);

            if planned.is_empty() {
                continue;
            }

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
                Err(err) => {
                    let admitted_count = match &err {
                        UpstreamBlkError::PartialSubmit {
                            admitted_req_ids, ..
                        } => {
                            let n = admitted_req_ids.len();
                            report.upstream_reqs_admitted += n;
                            self.stats.upstream_reqs_admitted =
                                self.stats.upstream_reqs_admitted.saturating_add(n as u64);
                            n
                        }
                        _ => 0,
                    };

                    let mut iter = planned.into_iter();
                    if admitted_count > 0 {
                        if let UpstreamBlkError::PartialSubmit {
                            ref admitted_req_ids,
                            ..
                        } = err
                        {
                            let admitted_items: Vec<PlannedBatchItem> =
                                iter.by_ref().take(admitted_count).collect();
                            self.record_admitted_items(device_id, admitted_req_ids, admitted_items);
                        }
                    }

                    // Roll back and fail every unsubmitted request so no descriptor leaks.
                    for item in iter {
                        self.fail_planned_item(
                            frame.bounce_staging_view(),
                            item,
                            UpstreamResult::IoError,
                            &mut submit_failures,
                        );
                    }

                    report.device_errors.push((device_id, err));
                }
            }
        }

        // Step 6: Enqueue guest flushes after all sweep writes are tracked.
        for (device_id, flushes) in device_flushes {
            let Some(slot) = self.devices.get_mut(&device_id) else {
                for fl in flushes {
                    submit_failures.push(DeferredCompletion {
                        partition_id: fl.partition_id,
                        guest_handle: fl.guest_handle,
                        result: UpstreamResult::IoError,
                        read_data: None,
                    });
                }
                continue;
            };
            for fl in flushes {
                let waiter = FlushWaiter::new(fl.partition_id, fl.guest_handle);
                if slot.flush_group.enqueue_flush(waiter).is_err() {
                    submit_failures.push(DeferredCompletion {
                        partition_id: fl.partition_id,
                        guest_handle: fl.guest_handle,
                        result: UpstreamResult::IoError,
                        read_data: None,
                    });
                }
            }
        }

        // Step 7: Issue at most one coalesced upstream FLUSH per ready device.
        let device_ids: Vec<u16> = self.devices.keys().copied().collect();
        for device_id in device_ids {
            let slot = self
                .devices
                .get_mut(&device_id)
                .expect("device_id from self.devices");
            match slot.flush_group.try_issue_flush(&mut slot.driver, frame) {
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
                        submit_failures.push(DeferredCompletion {
                            partition_id: fc.waiter.agent_id,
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
                    let _ = slot.flush_group.track_write(req_id);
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
        guest_comps: &mut Vec<DeferredCompletion>,
    ) -> Result<(), HarvesterError> {
        let key = (done.device_id, done.req_id);
        let mut fatal_crypto: Option<VolumeCryptoError> = None;

        if let Some(op) = self.in_flight_ops.remove(&key) {
            match op {
                InFlightOp::Write { members } => {
                    for m in members {
                        zeroize_staging(
                            frame.bounce_staging_view(),
                            m.staging_offset,
                            m.len as usize,
                        );
                        self.staging_alloc.free(m.staging_offset, m.len as usize);
                        guest_comps.push(DeferredCompletion {
                            partition_id: m.partition_id,
                            guest_handle: m.guest_handle,
                            result: done.result,
                            read_data: None,
                        });
                    }
                }
                InFlightOp::Read(read) => {
                    let (result, read_data) = self.complete_read_from_staging(
                        frame.bounce_staging_view(),
                        done,
                        read,
                        &mut fatal_crypto,
                    );
                    zeroize_staging(
                        frame.bounce_staging_view(),
                        read.staging_offset,
                        read.len as usize,
                    );
                    self.staging_alloc
                        .free(read.staging_offset, read.len as usize);
                    guest_comps.push(DeferredCompletion {
                        partition_id: read.partition_id,
                        guest_handle: read.guest_handle,
                        result,
                        read_data,
                    });
                }
            }
        }

        if let Some(slot) = self.devices.get_mut(&done.device_id) {
            for fc in slot.flush_group.on_upstream_completion(done) {
                guest_comps.push(DeferredCompletion {
                    partition_id: fc.waiter.agent_id,
                    guest_handle: fc.waiter.guest_handle,
                    result: fc.result,
                    read_data: None,
                });
            }
        }

        if let Some(err) = fatal_crypto {
            self.halted = Some(err);
            self.crypto.halt_and_zeroize();
            return Err(HarvesterError::Crypto(err));
        }

        Ok(())
    }

    fn complete_read_from_staging(
        &mut self,
        staging_view: &impl UntypedSliceOps,
        done: &UpstreamBlkCompletion,
        read: PendingRead,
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
        let mut guard = match self.crypto.open_volume(volume_id) {
            Ok(g) => g,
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

        if let Err(err) = guard.decrypt_sectors(read.guest_sector, decrypted.as_mut_slice()) {
            if matches!(
                err,
                VolumeCryptoError::DualCheckMismatch | VolumeCryptoError::CryptoHalted
            ) {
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
                        zeroize_staging(staging_view, w.staging_offset, w.len as usize);
                        self.staging_alloc.free(w.staging_offset, w.len as usize);
                        completions.push(DeferredCompletion {
                            partition_id: w.partition_id,
                            guest_handle: w.guest_handle,
                            result: UpstreamResult::IoError,
                            read_data: None,
                        });
                    }
                    DrainedOp::Read(r) => {
                        zeroize_staging(staging_view, r.staging_offset, r.len as usize);
                        self.staging_alloc.free(r.staging_offset, r.len as usize);
                        completions.push(DeferredCompletion {
                            partition_id: r.partition_id,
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
                    zeroize_staging(staging_view, m.staging_offset, m.len as usize);
                    self.staging_alloc.free(m.staging_offset, m.len as usize);
                    out.push(DeferredCompletion {
                        partition_id: m.partition_id,
                        guest_handle: m.guest_handle,
                        result,
                        read_data: None,
                    });
                }
            }
            PlannedBatchItem::Read { read: r, .. } => {
                zeroize_staging(staging_view, r.staging_offset, r.len as usize);
                self.staging_alloc.free(r.staging_offset, r.len as usize);
                out.push(DeferredCompletion {
                    partition_id: r.partition_id,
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
        self.pending_notifications.extend(notifs);
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(delivered)
    }
}

#[cfg(test)]
mod tests {
    use hv_abi::{
        AttestationReq, BounceIoDesc, BounceIoOp, HvStatus, PartitionLoadSpec, PartitionOp,
        SnapCommitAckNotice, EV_VIRTIO_BLK, VIRTIO_BLK_DATA, VIRTIO_BLK_RING,
        VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_RING_OFFSET, VRING_DESC_OFFSET, VRING_DESC_SIZE,
        VRING_RING_MASK, VRING_USED_ELEM_SIZE, VRING_USED_IDX_OFFSET, VRING_USED_RING_OFFSET,
    };
    use p0_frame::mock::{MockArenaView, MockP0Frame};

    use super::*;
    use crate::blk_backend::{
        VirtioBlkReqHdr, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_HDR_LEN, VIRTIO_BLK_STATUS_LEN,
        VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT,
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
        fn console_write(&mut self, agent_id: u16, bytes: &[u8]) -> Result<usize, FrameError> {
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
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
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
        assert_eq!(
            harvester.staging_alloc.total_free_bytes(),
            harvester.staging_alloc.capacity
        );

        // ALL 5 descriptors (older write/flush/read + new writes) receive IOERR.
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
        let mut g1_expected = vec![
            (hw1, 1, VIRTIO_BLK_S_IOERR),
            (hf1, 1, VIRTIO_BLK_S_IOERR),
            (hw3, 1, VIRTIO_BLK_S_IOERR),
        ];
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

        let err = harvester
            .harvest_sweep(&mut ctx, &mut frame, &mut backends)
            .expect_err("partition 1 backend error must be surfaced");
        assert!(matches!(
            err,
            HarvesterError::Backend {
                partition_id: 1,
                error: BlkBackendError::UnknownHandle(_),
            }
        ));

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
}
