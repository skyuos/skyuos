//! Crash-injecting, deterministic [`BlockIo`] simulator for `SnapFS` tests.

use snapfs_core::{validate_block_range, BlockId, BlockIo, BlockIoError, BLOCK_SIZE, SECTOR_SIZE};

use crate::prng::SeededRng;

/// Operation recorded at a crash boundary.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum OpKind {
    /// Contiguous block write of `block_count` 4 KiB blocks starting at `start`.
    Write { start: BlockId, block_count: usize },
    /// Cache flush barrier.
    Flush,
}

/// Operation class targeted by a [`FaultRule`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum FaultTarget {
    /// Matches a valid [`BlockIo::read_blocks`] call.
    Read,
    /// Matches a valid [`BlockIo::write_blocks`] call.
    Write,
    /// Matches a [`BlockIo::flush`] call.
    Flush,
}

/// A fault-injection rule matching one 0-based operation index.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct FaultRule {
    /// Operation class to match.
    pub target: FaultTarget,
    /// 0-based index within that operation class.
    pub op_index: usize,
    /// Error to return when this rule matches.
    pub error: BlockIoError,
}

/// Configurable fault-injection plan for [`SimBlockDev`].
///
/// Indices are 0-based per operation class (read, write, flush).
/// Convenience fields (`fail_*_at`) are checked before [`Self::rules`]; when
/// multiple entries in `rules` match the same `(target, op_index)`, the first
/// matching rule wins.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FaultPlan {
    /// Fail the Nth valid read operation with [`BlockIoError::IoError`].
    pub fail_read_at: Option<usize>,
    /// Fail the Nth valid write operation with [`BlockIoError::IoError`].
    pub fail_write_at: Option<usize>,
    /// Fail the Nth flush operation with [`BlockIoError::IoError`].
    pub fail_flush_at: Option<usize>,
    /// Additional fault rules returning caller-specified [`BlockIoError`] values.
    pub rules: Vec<FaultRule>,
    /// If `true`, a failed write leaves partial dirty volatile data in the write
    /// cache before returning its error. Defaults to `false`.
    pub partial_on_write_error: bool,
}

impl FaultPlan {
    /// Returns an empty fault plan that injects no errors.
    #[inline]
    pub fn none() -> Self {
        Self::default()
    }

    /// Appends a custom [`FaultRule`] and returns the updated plan.
    pub fn with_rule(mut self, target: FaultTarget, op_index: usize, error: BlockIoError) -> Self {
        self.rules.push(FaultRule {
            target,
            op_index,
            error,
        });
        self
    }

    /// Evaluates whether the given `(target, op_index)` should fail.
    pub fn check(&self, target: FaultTarget, op_index: usize) -> Option<BlockIoError> {
        let shortcut = match target {
            FaultTarget::Read => self.fail_read_at,
            FaultTarget::Write => self.fail_write_at,
            FaultTarget::Flush => self.fail_flush_at,
        };
        if shortcut == Some(op_index) {
            return Some(BlockIoError::IoError);
        }
        self.rules
            .iter()
            .find(|r| r.target == target && r.op_index == op_index)
            .map(|r| r.error)
    }
}

/// A single block write (full or torn prefix) held in the volatile write cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingWrite {
    /// Target logical 4 KiB block offset.
    pub block: BlockId,
    /// Payload bytes; only the leading `written_len` bytes are applied on read,
    /// flush, or crash replay.
    pub data: Vec<u8>,
    /// Number of bytes from the start of the block actually written
    /// (`1..=BLOCK_SIZE`).
    pub written_len: usize,
}

/// Policy deciding which un-flushed volatile writes survive a simulated crash.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SubsetPolicy {
    /// Drop all un-flushed writes (immediate power loss).
    DropAll,
    /// Persist all un-flushed writes in arrival order.
    KeepAll,
    /// Persist a seeded random subset of un-flushed writes in a seeded order.
    RandomSubset { seed: u64 },
}

/// Metadata identifying a recorded write or flush boundary.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CrashPoint {
    /// 0-based sequence index of this recorded boundary.
    pub op_index: usize,
    /// Operation that ended at this boundary.
    pub kind: OpKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingEpoch {
    durable_epoch: usize,
    writes: Vec<PendingWrite>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct RecordedState {
    point: CrashPoint,
    pending_epoch: usize,
    pending_len: usize,
}

/// Records `(durable, pending_writes)` history at every write and flush
/// boundary so tests can deterministically materialize crash images.
///
/// Durable images are stored once per flush epoch rather than copied on every
/// write, keeping long runs between flushes compact in memory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrashRecorder {
    durable_epochs: Vec<Vec<u8>>,
    pending_epochs: Vec<PendingEpoch>,
    states: Vec<RecordedState>,
}

impl CrashRecorder {
    /// Creates a recorder initialized from the given baseline state.
    pub fn new(durable: &[u8], pending: &[PendingWrite]) -> Self {
        let mut recorder = Self::default();
        recorder.sync_baseline(durable, pending);
        recorder
    }

    /// Returns the number of recorded crash boundaries.
    #[inline]
    pub fn len(&self) -> usize {
        self.states.len()
    }

    /// Returns `true` if no crash boundaries have been recorded.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.states.is_empty()
    }

    /// Returns the number of stored durable disk-image epochs.
    #[inline]
    pub fn durable_epoch_count(&self) -> usize {
        self.durable_epochs.len()
    }

    /// Returns metadata for crash boundary `idx`, if present.
    #[inline]
    pub fn point(&self, idx: usize) -> Option<CrashPoint> {
        self.states.get(idx).map(|s| s.point)
    }

    /// Iterates over all recorded [`CrashPoint`] descriptors in order.
    pub fn iter_points(&self) -> impl Iterator<Item = CrashPoint> + '_ {
        self.states.iter().map(|s| s.point)
    }

    /// Materializes a disk image at crash boundary `idx` under `policy`.
    pub fn image_at(&self, idx: usize, policy: SubsetPolicy) -> Option<Vec<u8>> {
        let state = self.states.get(idx)?;
        let pe = &self.pending_epochs[state.pending_epoch];
        let durable = &self.durable_epochs[pe.durable_epoch];
        let pending = &pe.writes[..state.pending_len];
        Some(apply_subset(durable, pending, policy))
    }

    /// Materializes a disk image for every recorded boundary under `policy`.
    pub fn enumerate_images(&self, policy: SubsetPolicy) -> Vec<Vec<u8>> {
        (0..self.states.len())
            .filter_map(|idx| self.image_at(idx, policy))
            .collect()
    }

    /// Clears all recorded states and re-seeds the baseline from current state.
    pub fn reset(&mut self, durable: &[u8], pending: &[PendingWrite]) {
        self.durable_epochs.clear();
        self.pending_epochs.clear();
        self.states.clear();
        self.sync_baseline(durable, pending);
    }

    fn sync_baseline(&mut self, durable: &[u8], pending: &[PendingWrite]) {
        let durable_epoch = self.durable_epochs.len();
        self.durable_epochs.push(durable.to_vec());
        self.pending_epochs.push(PendingEpoch {
            durable_epoch,
            writes: pending.to_vec(),
        });
    }

    fn push_pending(&mut self, write: &PendingWrite) {
        if let Some(epoch) = self.pending_epochs.last_mut() {
            epoch.writes.push(write.clone());
        }
    }

    fn record_flush(&mut self, durable: &[u8]) {
        let durable_epoch = self.durable_epochs.len();
        self.durable_epochs.push(durable.to_vec());
        self.pending_epochs.push(PendingEpoch {
            durable_epoch,
            writes: Vec::new(),
        });
    }

    fn record_power_loss(&mut self) {
        if let Some(current) = self.pending_epochs.last() {
            let durable_epoch = current.durable_epoch;
            self.pending_epochs.push(PendingEpoch {
                durable_epoch,
                writes: Vec::new(),
            });
        }
    }

    fn record_point(&mut self, kind: OpKind) {
        let Some(epoch) = self.pending_epochs.last() else {
            return;
        };
        let point = CrashPoint {
            op_index: self.states.len(),
            kind,
        };
        self.states.push(RecordedState {
            point,
            pending_epoch: self.pending_epochs.len() - 1,
            pending_len: epoch.writes.len(),
        });
    }
}

/// Applies `pending` to a copy of `durable` according to `policy`.
fn apply_subset(durable: &[u8], pending: &[PendingWrite], policy: SubsetPolicy) -> Vec<u8> {
    let mut image = durable.to_vec();
    match policy {
        SubsetPolicy::DropAll => {}
        SubsetPolicy::KeepAll => {
            for pw in pending {
                apply_pending_write(&mut image, pw);
            }
        }
        SubsetPolicy::RandomSubset { seed } => {
            if !pending.is_empty() {
                let mut rng = SeededRng::new(seed);
                let mut kept: Vec<usize> = (0..pending.len()).filter(|_| rng.next_bool()).collect();
                rng.shuffle(&mut kept);
                for idx in kept {
                    apply_pending_write(&mut image, &pending[idx]);
                }
            }
        }
    }
    image
}

#[inline]
fn apply_pending_write(image: &mut [u8], pw: &PendingWrite) {
    let off = (pw.block.get() as usize) * BLOCK_SIZE;
    let len = pw.written_len.min(pw.data.len()).min(BLOCK_SIZE);
    image[off..off + len].copy_from_slice(&pw.data[..len]);
}

/// In-memory writeback block device with fault injection and crash replay.
///
/// Writes enter a volatile cache (`pending_writes`) that overlays `durable` on
/// reads and becomes durable only when [`BlockIo::flush`] succeeds. A failed
/// flush leaves `durable` untouched, matching the §7.1 durability contract.
#[derive(Clone, Debug)]
pub struct SimBlockDev {
    durable: Vec<u8>,
    pending_writes: Vec<PendingWrite>,
    fault_plan: FaultPlan,
    read_ops: usize,
    write_ops: usize,
    flush_ops: usize,
    recording: bool,
    recorder: CrashRecorder,
}

impl SimBlockDev {
    /// Creates a zero-filled device with `num_blocks` 4 KiB blocks and crash
    /// boundary recording enabled.
    ///
    /// # Panics
    ///
    /// Panics if `num_blocks * BLOCK_SIZE` overflows `usize`.
    pub fn new(num_blocks: u64) -> Self {
        let len = usize::try_from(num_blocks)
            .ok()
            .and_then(|n| n.checked_mul(BLOCK_SIZE))
            .expect("SimBlockDev capacity overflows usize");
        let durable = vec![0u8; len];
        let recorder = CrashRecorder::new(&durable, &[]);
        Self {
            durable,
            pending_writes: Vec::new(),
            fault_plan: FaultPlan::default(),
            read_ops: 0,
            write_ops: 0,
            flush_ops: 0,
            recording: true,
            recorder,
        }
    }

    /// Opens a device initialized with the given durable disk `image`.
    ///
    /// Rejects empty buffers with [`BlockIoError::InvalidBlockCount`] and
    /// non-block-aligned buffers with [`BlockIoError::UnalignedLength`].
    pub fn open_from_image(image: Vec<u8>) -> Result<Self, BlockIoError> {
        if image.is_empty() {
            return Err(BlockIoError::InvalidBlockCount);
        }
        if !image.len().is_multiple_of(BLOCK_SIZE) {
            return Err(BlockIoError::UnalignedLength);
        }
        let recorder = CrashRecorder::new(&image, &[]);
        Ok(Self {
            durable: image,
            pending_writes: Vec::new(),
            fault_plan: FaultPlan::default(),
            read_ops: 0,
            write_ops: 0,
            flush_ops: 0,
            recording: true,
            recorder,
        })
    }

    /// Builder helper to configure the initial [`FaultPlan`].
    pub fn with_fault_plan(mut self, fault_plan: FaultPlan) -> Self {
        self.fault_plan = fault_plan;
        self
    }

    /// Builder helper to enable or disable crash-boundary recording.
    pub fn with_recording(mut self, enabled: bool) -> Self {
        self.set_recording(enabled);
        self
    }

    /// Enables or disables recording at every write and flush boundary.
    ///
    /// Re-enabling after recording was disabled captures the current
    /// `(durable, pending_writes)` state as a new baseline epoch.
    pub fn set_recording(&mut self, enabled: bool) {
        if enabled && !self.recording {
            self.recorder
                .sync_baseline(&self.durable, &self.pending_writes);
        }
        self.recording = enabled;
    }

    /// Returns whether crash-boundary recording is enabled.
    #[inline]
    pub fn is_recording(&self) -> bool {
        self.recording
    }

    /// Replaces the active [`FaultPlan`].
    #[inline]
    pub fn set_fault_plan(&mut self, fault_plan: FaultPlan) {
        self.fault_plan = fault_plan;
    }

    /// Returns a reference to the active [`FaultPlan`].
    #[inline]
    pub fn fault_plan(&self) -> &FaultPlan {
        &self.fault_plan
    }

    /// Clears the active [`FaultPlan`] so subsequent operations do not fail.
    #[inline]
    pub fn reset_faults(&mut self) {
        self.fault_plan = FaultPlan::default();
    }

    /// Returns the last flushed durable disk image.
    #[inline]
    pub fn durable_bytes(&self) -> &[u8] {
        &self.durable
    }

    /// Returns the un-flushed volatile writes in arrival order.
    #[inline]
    pub fn pending_writes(&self) -> &[PendingWrite] {
        &self.pending_writes
    }

    /// Returns the number of un-flushed volatile block writes.
    #[inline]
    pub fn pending_write_count(&self) -> usize {
        self.pending_writes.len()
    }

    /// Returns the number of valid read operations attempted.
    #[inline]
    pub fn read_ops(&self) -> usize {
        self.read_ops
    }

    /// Returns the number of valid write operations attempted.
    #[inline]
    pub fn write_ops(&self) -> usize {
        self.write_ops
    }

    /// Returns the number of flush operations attempted.
    #[inline]
    pub fn flush_ops(&self) -> usize {
        self.flush_ops
    }

    /// Returns the total number of write and flush operations attempted.
    #[inline]
    pub fn total_ops(&self) -> usize {
        self.write_ops + self.flush_ops
    }

    /// Returns the [`CrashRecorder`] capturing write and flush boundaries.
    #[inline]
    pub fn recorder(&self) -> &CrashRecorder {
        &self.recorder
    }

    /// Clears recorded crash boundaries and re-seeds from current state.
    pub fn clear_recorder(&mut self) {
        self.recorder.reset(&self.durable, &self.pending_writes);
    }

    /// Simulates immediate power loss by discarding all un-flushed writes.
    pub fn crash_power_loss(&mut self) {
        self.pending_writes.clear();
        if self.recording {
            self.recorder.record_power_loss();
        }
    }

    /// Returns a disk image containing `durable` overlaid with a deterministic
    /// seeded subset and order of the currently un-flushed writes.
    ///
    /// Does not modify `self`, so callers can probe multiple seeds against the
    /// same volatile write cache state.
    pub fn crash_with_subset(&self, seed: u64) -> Vec<u8> {
        apply_subset(
            &self.durable,
            &self.pending_writes,
            SubsetPolicy::RandomSubset { seed },
        )
    }

    /// Returns the cumulative disk image (`durable` overlaid by all writes
    /// issued up to that point) at every recorded write and flush boundary.
    pub fn enumerate_write_boundary_images(&self) -> Vec<Vec<u8>> {
        self.recorder.enumerate_images(SubsetPolicy::KeepAll)
    }

    /// Returns a disk image for every recorded boundary using `policy`.
    pub fn enumerate_boundary_images(&self, policy: SubsetPolicy) -> Vec<Vec<u8>> {
        self.recorder.enumerate_images(policy)
    }

    /// Materializes a disk image at recorded crash boundary `idx` under `policy`.
    pub fn image_at_crash_point(&self, idx: usize, policy: SubsetPolicy) -> Option<Vec<u8>> {
        self.recorder.image_at(idx, policy)
    }

    fn push_pending(&mut self, write: PendingWrite) {
        if self.recording {
            self.recorder.push_pending(&write);
        }
        self.pending_writes.push(write);
    }

    fn inject_partial_write(&mut self, start: BlockId, count: usize, buf: &[u8]) {
        if count == 1 {
            // Simulate a torn single-block write recording only the first sector.
            // Untouched trailing bytes are NOT copied from any earlier pending write.
            let data = buf[..SECTOR_SIZE].to_vec();
            self.push_pending(PendingWrite {
                block: start,
                data,
                written_len: SECTOR_SIZE,
            });
        } else {
            let persisted = count / 2;
            for i in 0..persisted {
                let block = BlockId::new(start.get() + i as u64);
                let data = buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].to_vec();
                self.push_pending(PendingWrite {
                    block,
                    data,
                    written_len: BLOCK_SIZE,
                });
            }
        }
    }
}

impl BlockIo for SimBlockDev {
    fn num_blocks(&self) -> u64 {
        (self.durable.len() / BLOCK_SIZE) as u64
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
        let op_idx = self.read_ops;
        self.read_ops += 1;
        if let Some(err) = self.fault_plan.check(FaultTarget::Read, op_idx) {
            return Err(err);
        }

        let start_off = (start.get() as usize) * BLOCK_SIZE;
        let end_off = start_off + buf.len();
        buf.copy_from_slice(&self.durable[start_off..end_off]);

        let start_block = start.get();
        let end_block = start_block + count as u64;
        for pw in &self.pending_writes {
            let b = pw.block.get();
            if b >= start_block && b < end_block {
                let rel = (b - start_block) as usize;
                let dst = rel * BLOCK_SIZE;
                let len = pw.written_len.min(pw.data.len()).min(BLOCK_SIZE);
                buf[dst..dst + len].copy_from_slice(&pw.data[..len]);
            }
        }
        Ok(())
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
        let op_idx = self.write_ops;
        self.write_ops += 1;
        let kind = OpKind::Write {
            start,
            block_count: count,
        };

        if let Some(err) = self.fault_plan.check(FaultTarget::Write, op_idx) {
            if self.fault_plan.partial_on_write_error {
                self.inject_partial_write(start, count, buf);
            }
            if self.recording {
                self.recorder.record_point(kind);
            }
            return Err(err);
        }

        for i in 0..count {
            let block = BlockId::new(start.get() + i as u64);
            let data = buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].to_vec();
            self.push_pending(PendingWrite {
                block,
                data,
                written_len: BLOCK_SIZE,
            });
        }
        if self.recording {
            self.recorder.record_point(kind);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        let op_idx = self.flush_ops;
        self.flush_ops += 1;
        let kind = OpKind::Flush;

        if let Some(err) = self.fault_plan.check(FaultTarget::Flush, op_idx) {
            if self.recording {
                self.recorder.record_point(kind);
            }
            return Err(err);
        }

        let had_pending = !self.pending_writes.is_empty();
        for pw in self.pending_writes.drain(..) {
            apply_pending_write(&mut self.durable, &pw);
        }
        if self.recording {
            if had_pending {
                self.recorder.record_flush(&self.durable);
            }
            self.recorder.record_point(kind);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filled_block(byte: u8) -> [u8; BLOCK_SIZE] {
        [byte; BLOCK_SIZE]
    }

    fn read_block(dev: &mut SimBlockDev, block: u64) -> [u8; BLOCK_SIZE] {
        let mut buf = [0u8; BLOCK_SIZE];
        dev.read_blocks(BlockId::new(block), &mut buf).unwrap();
        buf
    }

    fn block_slice(image: &[u8], block: u64) -> &[u8] {
        let off = (block as usize) * BLOCK_SIZE;
        &image[off..off + BLOCK_SIZE]
    }

    #[test]
    fn basic_read_write_flush_and_writeback_visibility() {
        let mut dev = SimBlockDev::new(8);
        assert_eq!(dev.num_blocks(), 8);
        assert_eq!(dev.pending_write_count(), 0);
        assert_eq!(dev.total_ops(), 0);

        let a = filled_block(0xAA);
        let b = filled_block(0xBB);
        dev.write_blocks(BlockId::new(1), &a).unwrap();
        dev.write_blocks(BlockId::new(3), &b).unwrap();

        // Visible before flush via writeback overlay, but not yet durable.
        assert_eq!(read_block(&mut dev, 1), a);
        assert_eq!(read_block(&mut dev, 3), b);
        assert_eq!(block_slice(dev.durable_bytes(), 1), &[0u8; BLOCK_SIZE]);
        assert_eq!(dev.pending_write_count(), 2);
        assert_eq!(dev.write_ops(), 2);
        assert_eq!(dev.flush_ops(), 0);
        assert_eq!(dev.total_ops(), 2);

        // Overwrite block 1 before flush; latest volatile write wins.
        let a2 = filled_block(0xCC);
        dev.write_blocks(BlockId::new(1), &a2).unwrap();
        assert_eq!(read_block(&mut dev, 1), a2);
        assert_eq!(dev.pending_write_count(), 3);

        // Multi-block read combines durable and pending blocks.
        let mut span = [0u8; BLOCK_SIZE * 4];
        dev.read_blocks(BlockId::new(0), &mut span).unwrap();
        assert_eq!(&span[..BLOCK_SIZE], &[0u8; BLOCK_SIZE]);
        assert_eq!(&span[BLOCK_SIZE..BLOCK_SIZE * 2], &a2);
        assert_eq!(&span[BLOCK_SIZE * 2..BLOCK_SIZE * 3], &[0u8; BLOCK_SIZE]);
        assert_eq!(&span[BLOCK_SIZE * 3..BLOCK_SIZE * 4], &b);

        dev.flush().unwrap();
        assert_eq!(dev.pending_write_count(), 0);
        assert_eq!(dev.flush_ops(), 1);
        assert_eq!(dev.total_ops(), 4);
        assert_eq!(block_slice(dev.durable_bytes(), 1), &a2);
        assert_eq!(block_slice(dev.durable_bytes(), 3), &b);

        // Reopen from durable image matches flushed contents.
        let mut reopened = SimBlockDev::open_from_image(dev.durable_bytes().to_vec()).unwrap();
        assert_eq!(read_block(&mut reopened, 1), a2);
        assert_eq!(read_block(&mut reopened, 3), b);
        assert_eq!(read_block(&mut reopened, 0), [0u8; BLOCK_SIZE]);
    }

    #[test]
    fn validates_bounds_alignment_and_open_from_image() {
        let mut dev = SimBlockDev::new(4);
        let mut empty = [];
        assert_eq!(
            dev.read_blocks(BlockId::new(0), &mut empty),
            Err(BlockIoError::InvalidBlockCount)
        );
        assert_eq!(
            dev.write_blocks(BlockId::new(0), &empty),
            Err(BlockIoError::InvalidBlockCount)
        );

        let mut unaligned = [0u8; BLOCK_SIZE + 1];
        assert_eq!(
            dev.read_blocks(BlockId::new(0), &mut unaligned),
            Err(BlockIoError::UnalignedLength)
        );
        assert_eq!(
            dev.write_blocks(BlockId::new(0), &unaligned),
            Err(BlockIoError::UnalignedLength)
        );

        let mut two = [0u8; BLOCK_SIZE * 2];
        assert_eq!(
            dev.read_blocks(BlockId::new(3), &mut two),
            Err(BlockIoError::OutOfBounds)
        );
        assert_eq!(
            dev.write_blocks(BlockId::new(3), &two),
            Err(BlockIoError::OutOfBounds)
        );

        // Validation errors do not consume op indices or touch the recorder.
        assert_eq!(dev.read_ops(), 0);
        assert_eq!(dev.write_ops(), 0);
        assert!(dev.recorder().is_empty());

        assert_eq!(
            SimBlockDev::open_from_image(Vec::new()).unwrap_err(),
            BlockIoError::InvalidBlockCount
        );
        assert_eq!(
            SimBlockDev::open_from_image(vec![0u8; BLOCK_SIZE - 1]).unwrap_err(),
            BlockIoError::UnalignedLength
        );
    }

    #[test]
    fn crash_power_loss_drops_unflushed_and_keeps_flushed() {
        let mut dev = SimBlockDev::new(4);
        let flushed = filled_block(0x11);
        let volatile = filled_block(0x22);
        let overwrite = filled_block(0x33);

        dev.write_blocks(BlockId::new(0), &flushed).unwrap();
        dev.flush().unwrap();

        dev.write_blocks(BlockId::new(0), &overwrite).unwrap();
        dev.write_blocks(BlockId::new(2), &volatile).unwrap();
        assert_eq!(read_block(&mut dev, 0), overwrite);
        assert_eq!(read_block(&mut dev, 2), volatile);
        assert_eq!(dev.pending_write_count(), 2);

        dev.crash_power_loss();
        assert_eq!(dev.pending_write_count(), 0);
        assert_eq!(read_block(&mut dev, 0), flushed);
        assert_eq!(read_block(&mut dev, 2), [0u8; BLOCK_SIZE]);

        // Writes after power loss record cleanly against the post-crash state.
        let post = filled_block(0x44);
        dev.write_blocks(BlockId::new(1), &post).unwrap();
        let last_idx = dev.recorder().len() - 1;
        let img = dev
            .image_at_crash_point(last_idx, SubsetPolicy::KeepAll)
            .unwrap();
        assert_eq!(block_slice(&img, 0), &flushed);
        assert_eq!(block_slice(&img, 1), &post);
        assert_eq!(block_slice(&img, 2), &[0u8; BLOCK_SIZE]);
    }

    #[test]
    fn crash_with_subset_is_deterministic_and_varies_across_seeds() {
        let mut dev = SimBlockDev::new(16);
        let base = filled_block(0xFE);
        dev.write_blocks(BlockId::new(0), &base).unwrap();
        dev.flush().unwrap();

        for i in 1..16u64 {
            let block = filled_block(i as u8);
            dev.write_blocks(BlockId::new(i), &block).unwrap();
        }

        let s1_a = dev.crash_with_subset(12345);
        let s1_b = dev.crash_with_subset(12345);
        let s2 = dev.crash_with_subset(67890);

        assert_eq!(s1_a, s1_b);
        assert_ne!(s1_a, s2);
        // Flushed block 0 is always present in every subset image.
        assert_eq!(block_slice(&s1_a, 0), &base);
        assert_eq!(block_slice(&s2, 0), &base);
        // Reopening a subset image only contains either 0 or the written byte per block.
        let mut recovered = SimBlockDev::open_from_image(s1_a).unwrap();
        let mut saw_persisted = false;
        let mut saw_dropped = false;
        for i in 1..16u64 {
            let data = read_block(&mut recovered, i);
            if data == filled_block(i as u8) {
                saw_persisted = true;
            } else {
                assert_eq!(data, [0u8; BLOCK_SIZE]);
                saw_dropped = true;
            }
        }
        assert!(saw_persisted && saw_dropped);
    }

    #[test]
    fn crash_at_every_write_and_flush_boundary() {
        let mut dev = SimBlockDev::new(4);
        let a = filled_block(0xA1);
        let b = filled_block(0xB2);
        let c = filled_block(0xC3);

        // write A (0), write B (1), flush (2), write C (3)
        dev.write_blocks(BlockId::new(0), &a).unwrap();
        dev.write_blocks(BlockId::new(1), &b).unwrap();
        dev.flush().unwrap();
        dev.write_blocks(BlockId::new(2), &c).unwrap();

        let points: Vec<CrashPoint> = dev.recorder().iter_points().collect();
        assert_eq!(
            points,
            vec![
                CrashPoint {
                    op_index: 0,
                    kind: OpKind::Write {
                        start: BlockId::new(0),
                        block_count: 1,
                    },
                },
                CrashPoint {
                    op_index: 1,
                    kind: OpKind::Write {
                        start: BlockId::new(1),
                        block_count: 1,
                    },
                },
                CrashPoint {
                    op_index: 2,
                    kind: OpKind::Flush,
                },
                CrashPoint {
                    op_index: 3,
                    kind: OpKind::Write {
                        start: BlockId::new(2),
                        block_count: 1,
                    },
                },
            ]
        );

        // Durable view (DropAll): empty before flush, A+B at and after flush.
        let durable_imgs = dev.enumerate_boundary_images(SubsetPolicy::DropAll);
        assert_eq!(durable_imgs.len(), 4);
        assert_eq!(block_slice(&durable_imgs[0], 0), &[0u8; BLOCK_SIZE]);
        assert_eq!(block_slice(&durable_imgs[1], 1), &[0u8; BLOCK_SIZE]);
        assert_eq!(block_slice(&durable_imgs[2], 0), &a);
        assert_eq!(block_slice(&durable_imgs[2], 1), &b);
        assert_eq!(block_slice(&durable_imgs[3], 0), &a);
        assert_eq!(block_slice(&durable_imgs[3], 1), &b);
        assert_eq!(block_slice(&durable_imgs[3], 2), &[0u8; BLOCK_SIZE]);

        // Cumulative view (enumerate_write_boundary_images uses KeepAll).
        let keep_imgs = dev.enumerate_write_boundary_images();
        assert_eq!(keep_imgs.len(), 4);
        assert_eq!(block_slice(&keep_imgs[0], 0), &a);
        assert_eq!(block_slice(&keep_imgs[0], 1), &[0u8; BLOCK_SIZE]);
        assert_eq!(block_slice(&keep_imgs[1], 0), &a);
        assert_eq!(block_slice(&keep_imgs[1], 1), &b);
        assert_eq!(block_slice(&keep_imgs[2], 0), &a);
        assert_eq!(block_slice(&keep_imgs[2], 1), &b);
        assert_eq!(block_slice(&keep_imgs[3], 2), &c);

        // Subset persistence at boundary 3 always keeps durable A+B, and may or may not keep C.
        let mut saw_c = false;
        let mut missed_c = false;
        for seed in 0..32u64 {
            let img = dev
                .image_at_crash_point(3, SubsetPolicy::RandomSubset { seed })
                .unwrap();
            assert_eq!(block_slice(&img, 0), &a);
            assert_eq!(block_slice(&img, 1), &b);
            if block_slice(&img, 2) == c {
                saw_c = true;
            } else {
                assert_eq!(block_slice(&img, 2), &[0u8; BLOCK_SIZE]);
                missed_c = true;
            }
        }
        assert!(saw_c && missed_c);
        assert_eq!(dev.image_at_crash_point(99, SubsetPolicy::DropAll), None);
    }

    #[test]
    fn injected_write_flush_and_read_errors_preserve_durability_contract() {
        let plan = FaultPlan {
            fail_read_at: Some(1),
            fail_write_at: Some(1),
            fail_flush_at: Some(0),
            rules: Vec::new(),
            partial_on_write_error: false,
        };
        let mut dev = SimBlockDev::new(4).with_fault_plan(plan);
        let a = filled_block(0x55);
        let b = filled_block(0x66);

        // Write 0 succeeds; write 1 fails and leaves cache/durable untouched.
        dev.write_blocks(BlockId::new(0), &a).unwrap();
        assert_eq!(
            dev.write_blocks(BlockId::new(1), &b),
            Err(BlockIoError::IoError)
        );
        assert_eq!(dev.pending_write_count(), 1);
        assert_eq!(read_block(&mut dev, 1), [0u8; BLOCK_SIZE]); // read 0 succeeds

        // Read 1 fails with injected IoError.
        let mut tmp = [0u8; BLOCK_SIZE];
        assert_eq!(
            dev.read_blocks(BlockId::new(0), &mut tmp),
            Err(BlockIoError::IoError)
        );

        // Flush 0 fails; durable image must remain untouched (§7.1).
        assert_eq!(dev.flush(), Err(BlockIoError::IoError));
        assert_eq!(block_slice(dev.durable_bytes(), 0), &[0u8; BLOCK_SIZE]);
        assert_eq!(dev.pending_write_count(), 1);

        // Resetting faults allows subsequent flush to commit pending write 0.
        dev.reset_faults();
        dev.flush().unwrap();
        assert_eq!(block_slice(dev.durable_bytes(), 0), &a);
        assert_eq!(dev.pending_write_count(), 0);
    }

    #[test]
    fn custom_fault_rule_and_partial_write_on_error() {
        let plan = FaultPlan::none()
            .with_rule(FaultTarget::Write, 0, BlockIoError::IoError)
            .with_rule(FaultTarget::Flush, 0, BlockIoError::VolumeFailed);
        let mut dev = SimBlockDev::new(4).with_fault_plan(FaultPlan {
            partial_on_write_error: true,
            ..plan
        });

        let payload = filled_block(0xEE);
        assert_eq!(
            dev.write_blocks(BlockId::new(0), &payload),
            Err(BlockIoError::IoError)
        );
        // Partial torn write left first sector dirty in volatile cache only.
        assert_eq!(dev.pending_write_count(), 1);
        let visible = read_block(&mut dev, 0);
        assert_eq!(&visible[..SECTOR_SIZE], &[0xEE; SECTOR_SIZE]);
        assert_eq!(&visible[SECTOR_SIZE..], &[0u8; BLOCK_SIZE - SECTOR_SIZE]);
        assert_eq!(block_slice(dev.durable_bytes(), 0), &[0u8; BLOCK_SIZE]);

        // Multi-block failed write persists first half of blocks when partial mode is enabled.
        dev.set_fault_plan(FaultPlan {
            fail_write_at: Some(1),
            partial_on_write_error: true,
            ..FaultPlan::default()
        });
        let two = [0x99u8; BLOCK_SIZE * 2];
        assert_eq!(
            dev.write_blocks(BlockId::new(1), &two),
            Err(BlockIoError::IoError)
        );
        assert_eq!(read_block(&mut dev, 1), filled_block(0x99));
        assert_eq!(read_block(&mut dev, 2), [0u8; BLOCK_SIZE]);

        // Custom flush rule returns VolumeFailed and keeps durable clean.
        dev.set_fault_plan(FaultPlan::none().with_rule(
            FaultTarget::Flush,
            0,
            BlockIoError::VolumeFailed,
        ));
        assert_eq!(dev.flush(), Err(BlockIoError::VolumeFailed));
        assert_eq!(block_slice(dev.durable_bytes(), 0), &[0u8; BLOCK_SIZE]);
        assert_eq!(block_slice(dev.durable_bytes(), 1), &[0u8; BLOCK_SIZE]);
    }

    #[test]
    fn recording_toggle_syncs_baseline_and_reorders_same_block_writes() {
        let mut dev = SimBlockDev::new(2).with_recording(false);
        assert!(!dev.is_recording());
        let v1 = filled_block(0x01);
        let v2 = filled_block(0x02);
        let v3 = filled_block(0x03);

        dev.write_blocks(BlockId::new(0), &v1).unwrap();
        dev.flush().unwrap();
        dev.write_blocks(BlockId::new(0), &v2).unwrap();
        assert!(dev.recorder().is_empty());

        dev.set_recording(true);
        dev.write_blocks(BlockId::new(0), &v3).unwrap();
        assert_eq!(dev.recorder().len(), 1);
        let keep = dev.image_at_crash_point(0, SubsetPolicy::KeepAll).unwrap();
        let drop = dev.image_at_crash_point(0, SubsetPolicy::DropAll).unwrap();
        assert_eq!(block_slice(&keep, 0), &v3);
        assert_eq!(block_slice(&drop, 0), &v1);

        // Overwriting the same block with multiple un-flushed writes allows any version to win.
        let mut seen = [false; 3];
        for seed in 0..64u64 {
            let img = dev
                .image_at_crash_point(0, SubsetPolicy::RandomSubset { seed })
                .unwrap();
            match img[0] {
                0x01 => seen[0] = true,
                0x02 => seen[1] = true,
                0x03 => seen[2] = true,
                other => panic!("unexpected byte {other}"),
            }
        }
        assert_eq!(seen, [true, true, true]);

        dev.clear_recorder();
        assert!(dev.recorder().is_empty());
    }

    #[test]
    fn torn_partial_write_does_not_leak_dropped_pending_tail() {
        let mut dev = SimBlockDev::new(2).with_fault_plan(FaultPlan {
            fail_write_at: Some(1),
            partial_on_write_error: true,
            ..FaultPlan::default()
        });

        let first = filled_block(0x11);
        let second = filled_block(0x22);

        // First write succeeds in volatile cache; second fails leaving a torn first sector.
        dev.write_blocks(BlockId::new(0), &first).unwrap();
        assert_eq!(
            dev.write_blocks(BlockId::new(0), &second),
            Err(BlockIoError::IoError)
        );
        assert_eq!(dev.pending_writes()[1].written_len, SECTOR_SIZE);

        // Under seed 3 the first write is dropped and the torn second write is kept:
        // offset 0 must be 0x22, while untouched offset 512 must remain durable 0x00.
        let subset = dev.crash_with_subset(3);
        assert_eq!(subset[0], 0x22);
        assert_eq!(subset[SECTOR_SIZE - 1], 0x22);
        assert_eq!(subset[SECTOR_SIZE], 0x00);
        assert_eq!(subset[BLOCK_SIZE - 1], 0x00);

        // When both writes survive (KeepAll), the torn prefix overlays the 0x11 tail.
        let keep = dev.image_at_crash_point(1, SubsetPolicy::KeepAll).unwrap();
        assert_eq!(keep[0], 0x22);
        assert_eq!(keep[SECTOR_SIZE - 1], 0x22);
        assert_eq!(keep[SECTOR_SIZE], 0x11);
        assert_eq!(keep[BLOCK_SIZE - 1], 0x11);
    }

    #[test]
    fn empty_flush_reuses_durable_epoch() {
        let mut dev = SimBlockDev::new(2);
        assert_eq!(dev.recorder().durable_epoch_count(), 1);
        assert_eq!(dev.recorder().len(), 0);

        // Empty flush records a crash point without duplicating the durable image.
        dev.flush().unwrap();
        assert_eq!(dev.recorder().len(), 1);
        assert_eq!(dev.recorder().durable_epoch_count(), 1);

        // Flush with pending work advances durable epoch count by 1.
        dev.write_blocks(BlockId::new(0), &filled_block(0x77))
            .unwrap();
        dev.flush().unwrap();
        assert_eq!(dev.recorder().len(), 3);
        assert_eq!(dev.recorder().durable_epoch_count(), 2);

        // Another empty flush still keeps durable_epoch_count at 2 while recording a point.
        dev.flush().unwrap();
        assert_eq!(dev.recorder().len(), 4);
        assert_eq!(dev.recorder().durable_epoch_count(), 2);
        let img = dev.image_at_crash_point(3, SubsetPolicy::DropAll).unwrap();
        assert_eq!(block_slice(&img, 0), &filled_block(0x77));
    }
}
