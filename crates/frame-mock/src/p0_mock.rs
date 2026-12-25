//! Host-side safe mock implementation of [`P0Frame`] and [`UntypedSliceOps`].
//!
//! Moved from `p0-frame::mock` into `frame-mock` (`IT02`) so safe crates
//! (`partition0-io`) can test against [`MockP0Frame`] without depending on
//! `p0-frame`.

use std::collections::VecDeque;
use std::sync::atomic::{fence, AtomicU32, Ordering};
use std::sync::Arc;
use std::vec::Vec;

use frame_api::{
    find_agent_arena, find_agent_arena_index, validate_agent_arena_slots, AgentArenaSlot,
    BounceStagingRange, FrameError, P0Frame, UntypedSliceOps,
};
use hv_abi::{
    AttestationReq, BounceIoComp, BounceIoDesc, PartitionLoadSpec, PartitionOp, PartitionState,
    SnapCommitAckNotice, EV_ALL_VALID, STATIC_DMA_ARENA_SIZE,
};

/// Default simulated bounce I/O submission ring capacity in [`MockP0Frame`].
pub const DEFAULT_BOUNCE_RING_CAP: usize = 64;

/// Default base GPA for [`MockP0Frame`]'s mandatory bounce-staging region.
pub const DEFAULT_BOUNCE_STAGING_BASE: u64 = 0x2000;

/// Default byte length (256 KiB) for [`MockP0Frame`]'s mandatory bounce-staging region.
pub const DEFAULT_BOUNCE_STAGING_LEN: u64 = 256 * 1024;

/// Shared, safe, atomic host mock of an agent partition's `[STATIC_DMA_ARENA]`
/// or Partition 0 bounce-staging region.
///
/// Backed by `Arc<Vec<AtomicU32>>` so clones share the exact same underlying
/// storage across simulated endpoints without `unsafe`.
#[derive(Clone, Debug)]
pub struct MockArenaView {
    words: Arc<Vec<AtomicU32>>,
    len: usize,
}

impl MockArenaView {
    /// Creates a zero-initialized [`MockArenaView`] of size [`STATIC_DMA_ARENA_SIZE`].
    pub fn new() -> Self {
        Self::with_len(STATIC_DMA_ARENA_SIZE).expect("STATIC_DMA_ARENA_SIZE is valid")
    }

    /// Creates a zero-initialized [`MockArenaView`] with explicit byte length `len`
    /// (`len <= STATIC_DMA_ARENA_SIZE`).
    pub fn with_len(len: usize) -> Result<Self, FrameError> {
        if len > STATIC_DMA_ARENA_SIZE {
            return Err(FrameError::InvalidRange);
        }
        Self::with_len_unchecked_cap(len)
    }

    /// Creates a zero-initialized [`MockArenaView`] for a bounce-staging region
    /// without the [`STATIC_DMA_ARENA_SIZE`] cap.
    pub fn with_staging_len(len: usize) -> Result<Self, FrameError> {
        if len == 0 || len > isize::MAX as usize {
            return Err(FrameError::InvalidRange);
        }
        Self::with_len_unchecked_cap(len)
    }

    fn with_len_unchecked_cap(len: usize) -> Result<Self, FrameError> {
        let word_size = core::mem::size_of::<AtomicU32>();
        let word_count = len.div_ceil(word_size);
        let max_words = isize::MAX as usize / word_size;
        if word_count > max_words {
            return Err(FrameError::InvalidRange);
        }
        let mut storage = Vec::new();
        storage
            .try_reserve_exact(word_count)
            .map_err(|_| FrameError::NoMemory)?;
        for _ in 0..word_count {
            storage.push(AtomicU32::new(0));
        }
        Ok(Self {
            words: Arc::new(storage),
            len,
        })
    }

    fn check_bounds(&self, off: usize, len: usize) -> Result<(), FrameError> {
        let end = off.checked_add(len).ok_or(FrameError::OutOfBounds)?;
        if end > self.len {
            return Err(FrameError::OutOfBounds);
        }
        Ok(())
    }

    fn update_bytes_in_word(&self, word_idx: usize, mask: u32, bits: u32, order: Ordering) {
        let _ = self.words[word_idx].try_update(order, Ordering::Relaxed, |old| {
            Some((old & !mask) | (bits & mask))
        });
    }
}

impl Default for MockArenaView {
    fn default() -> Self {
        Self::new()
    }
}

impl UntypedSliceOps for MockArenaView {
    fn len(&self) -> usize {
        self.len
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        self.check_bounds(off, dst.len())?;
        let mut cached_word_idx = usize::MAX;
        let mut cached_word = 0u32;
        for (i, slot) in dst.iter_mut().enumerate() {
            let pos = off + i;
            let word_idx = pos / 4;
            if word_idx != cached_word_idx {
                cached_word_idx = word_idx;
                cached_word = self.words[word_idx].load(Ordering::Relaxed);
            }
            let shift = (pos & 3) * 8;
            *slot = (cached_word >> shift) as u8;
        }
        Ok(())
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        self.check_bounds(off, src.len())?;
        let mut i = 0usize;
        while i < src.len() {
            let pos = off + i;
            let word_idx = pos / 4;
            let lane = pos & 3;
            let remaining = src.len() - i;
            if lane == 0 && remaining >= 4 {
                let word = u32::from_le_bytes([src[i], src[i + 1], src[i + 2], src[i + 3]]);
                self.words[word_idx].store(word, Ordering::Relaxed);
                i += 4;
            } else {
                let count = (4 - lane).min(remaining);
                let mut mask = 0u32;
                let mut bits = 0u32;
                for j in 0..count {
                    let shift = (lane + j) * 8;
                    mask |= 0xFFu32 << shift;
                    bits |= u32::from(src[i + j]) << shift;
                }
                self.update_bytes_in_word(word_idx, mask, bits, Ordering::Relaxed);
                i += count;
            }
        }
        Ok(())
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        if !off.is_multiple_of(2) {
            return Err(FrameError::Unaligned);
        }
        self.check_bounds(off, 2)?;
        let word = self.words[off / 4].load(Ordering::Acquire);
        let shift = (off & 2) * 8;
        Ok((word >> shift) as u16)
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        if !off.is_multiple_of(2) {
            return Err(FrameError::Unaligned);
        }
        self.check_bounds(off, 2)?;
        let shift = (off & 2) * 8;
        let mask = 0xFFFFu32 << shift;
        let bits = u32::from(val) << shift;
        self.update_bytes_in_word(off / 4, mask, bits, Ordering::Release);
        Ok(())
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        if !off.is_multiple_of(4) {
            return Err(FrameError::Unaligned);
        }
        self.check_bounds(off, 4)?;
        Ok(self.words[off / 4].load(Ordering::Acquire))
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        if !off.is_multiple_of(4) {
            return Err(FrameError::Unaligned);
        }
        self.check_bounds(off, 4)?;
        self.words[off / 4].store(val, Ordering::Release);
        Ok(())
    }

    fn fence_seq_cst(&self) {
        fence(Ordering::SeqCst);
    }
}

/// Host mock implementing [`P0Frame`] for unit and integration testing.
#[derive(Debug)]
pub struct MockP0Frame {
    worker_id: u16,
    arenas: Vec<AgentArenaSlot<MockArenaView>>,
    agent_ids: Vec<u16>,
    bounce_staging: BounceStagingRange,
    staging_view: MockArenaView,
    /// Simulated `VcpuSharedState.pending_events` (`P0_EV_*`).
    pub pending_events: u32,
    /// Simulated `VcpuSharedState.poll_active`.
    pub poll_active: bool,
    /// Most recent deadline passed to `arm_timer`.
    pub armed_timer_ns: Option<u64>,
    /// Number of times `poll_or_halt` was invoked.
    pub poll_or_halt_calls: u64,
    /// Simulated monotonic clock in nanoseconds.
    pub monotonic_ns: u64,
    /// Recorded `(target_partition, event_mask)` injections.
    pub injected_events: Vec<(u16, u32)>,
    /// Maximum accepted descriptors held in `submitted_bounce_io`.
    pub bounce_ring_cap: usize,
    /// Accepted bounce I/O descriptors recorded by `submit_bounce_io`.
    pub submitted_bounce_io: Vec<BounceIoDesc>,
    /// Pending bounce I/O completions drained by `poll_bounce_io`.
    pub bounce_completions: VecDeque<BounceIoComp>,
    /// Pending `SnapCommitAckNotice` entries drained by `poll_snap_commit_acks`.
    pub snap_commit_acks: VecDeque<SnapCommitAckNotice>,
    /// Recorded `(target_partition, op, spec)` lifecycle calls.
    pub partition_ops: Vec<(u16, PartitionOp, Option<PartitionLoadSpec>)>,
    /// Simulated state for each configured agent slot (parallel to `arenas`).
    pub partition_states: Vec<PartitionState>,
    /// Recorded attestation requests.
    pub attestation_requests: Vec<AttestationReq>,
    /// Canned bytes copied into `resp_buf` by `request_attestation`.
    pub attestation_response: Vec<u8>,
    /// Recorded `(agent_partition, bytes)` writes under `test-console`.
    #[cfg(feature = "test-console")]
    pub console_writes: Vec<(u16, Vec<u8>)>,
}

impl MockP0Frame {
    /// Creates a [`MockP0Frame`] with dense agent IDs `1..=agent_count`,
    /// full-size (16 MiB) agent arenas, and the default bounce-staging region.
    pub fn new(worker_id: u16, agent_count: u16) -> Self {
        Self::with_arena_size(worker_id, agent_count, STATIC_DMA_ARENA_SIZE)
            .expect("STATIC_DMA_ARENA_SIZE is valid")
    }

    /// Creates a [`MockP0Frame`] with dense agent IDs `1..=agent_count`,
    /// arenas of `arena_len` bytes each, and the default bounce-staging region.
    pub fn with_arena_size(
        worker_id: u16,
        agent_count: u16,
        arena_len: usize,
    ) -> Result<Self, FrameError> {
        let ids: Vec<u16> = (1..=agent_count).collect();
        Self::with_partition_ids(worker_id, &ids, arena_len)
    }

    /// Creates a [`MockP0Frame`] for explicit (possibly sparse) strictly
    /// increasing nonzero `partition_ids`, arenas of `arena_len` bytes each,
    /// and the default bounce-staging region.
    pub fn with_partition_ids(
        worker_id: u16,
        partition_ids: &[u16],
        arena_len: usize,
    ) -> Result<Self, FrameError> {
        let mut arenas = Vec::with_capacity(partition_ids.len());
        for &id in partition_ids {
            arenas.push(AgentArenaSlot::new(id, MockArenaView::with_len(arena_len)?));
        }
        validate_agent_arena_slots(&arenas)?;
        let count = arenas.len();
        let bounce_staging =
            BounceStagingRange::new(DEFAULT_BOUNCE_STAGING_BASE, DEFAULT_BOUNCE_STAGING_LEN)?;
        let staging_len =
            usize::try_from(bounce_staging.len).map_err(|_| FrameError::InvalidRange)?;
        let staging_view = MockArenaView::with_staging_len(staging_len)?;
        Ok(Self {
            worker_id,
            arenas,
            agent_ids: partition_ids.to_vec(),
            bounce_staging,
            staging_view,
            pending_events: 0,
            poll_active: false,
            armed_timer_ns: None,
            poll_or_halt_calls: 0,
            monotonic_ns: 0,
            injected_events: Vec::new(),
            bounce_ring_cap: DEFAULT_BOUNCE_RING_CAP,
            submitted_bounce_io: Vec::new(),
            bounce_completions: VecDeque::new(),
            snap_commit_acks: VecDeque::new(),
            partition_ops: Vec::new(),
            partition_states: std::vec![PartitionState::Empty; count],
            attestation_requests: Vec::new(),
            attestation_response: Vec::new(),
            #[cfg(feature = "test-console")]
            console_writes: Vec::new(),
        })
    }

    /// Replaces the mandatory bounce-staging GPA range and reallocates its
    /// backing [`MockArenaView`] so range and view lengths stay identical.
    pub fn set_bounce_staging(&mut self, range: BounceStagingRange) -> Result<(), FrameError> {
        let validated = BounceStagingRange::new(range.base, range.len)?;
        let staging_len = usize::try_from(validated.len).map_err(|_| FrameError::InvalidRange)?;
        let staging_view = MockArenaView::with_staging_len(staging_len)?;
        self.bounce_staging = validated;
        self.staging_view = staging_view;
        Ok(())
    }

    /// Returns a cloned handle to the shared bounce-staging mock view.
    pub fn clone_staging_view(&self) -> MockArenaView {
        self.staging_view.clone()
    }

    /// Checks that `partition_id` identifies a configured agent slot and
    /// returns its index inside `arenas` / `partition_states`.
    fn check_agent_id(&self, partition_id: u16) -> Result<usize, FrameError> {
        find_agent_arena_index(&self.arenas, partition_id).ok_or(FrameError::InvalidRange)
    }

    /// Returns a cloned handle to the shared mock arena for `partition_id`.
    pub fn clone_agent_arena(&self, partition_id: u16) -> Option<MockArenaView> {
        self.agent_arena(partition_id).cloned()
    }
}

impl P0Frame for MockP0Frame {
    type ArenaView = MockArenaView;
    type StagingView = MockArenaView;

    fn worker_id(&self) -> u16 {
        self.worker_id
    }

    fn agent_count(&self) -> u16 {
        self.arenas.len() as u16
    }

    fn agent_ids(&self) -> &[u16] {
        &self.agent_ids
    }

    fn agent_arena(&self, partition_id: u16) -> Option<&Self::ArenaView> {
        find_agent_arena(&self.arenas, partition_id)
    }

    fn bounce_staging_range(&self) -> BounceStagingRange {
        self.bounce_staging
    }

    fn bounce_staging_view(&self) -> &Self::StagingView {
        &self.staging_view
    }

    fn take_pending_events(&mut self) -> u32 {
        let prev = self.pending_events;
        self.pending_events = 0;
        prev
    }

    fn set_poll_active(&mut self, active: bool) {
        self.poll_active = active;
        fence(Ordering::SeqCst);
    }

    fn inject_agent_event(
        &mut self,
        target_partition: u16,
        event_mask: u32,
    ) -> Result<(), FrameError> {
        self.check_agent_id(target_partition)?;
        if event_mask & !EV_ALL_VALID != 0 {
            return Err(FrameError::InvalidRange);
        }
        self.injected_events.push((target_partition, event_mask));
        Ok(())
    }

    fn submit_bounce_io(&mut self, descs: &[BounceIoDesc]) -> Result<u16, FrameError> {
        if u16::try_from(descs.len()).is_err() {
            return Err(FrameError::InvalidRange);
        }
        // Validate every descriptor against ABI rules and mandatory staging range (WS06).
        for desc in descs {
            self.bounce_staging.validate_desc(desc)?;
        }
        let avail = self
            .bounce_ring_cap
            .saturating_sub(self.submitted_bounce_io.len());
        let accepted = descs.len().min(avail);
        self.submitted_bounce_io
            .extend_from_slice(&descs[..accepted]);
        Ok(accepted as u16)
    }

    fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError> {
        if u16::try_from(out.len()).is_err() {
            return Err(FrameError::InvalidRange);
        }
        let mut n = 0usize;
        while n < out.len() {
            let Some(comp) = self.bounce_completions.pop_front() else {
                break;
            };
            out[n] = comp;
            n += 1;
        }
        Ok(n as u16)
    }

    fn poll_snap_commit_acks(
        &mut self,
        out: &mut [SnapCommitAckNotice],
    ) -> Result<u16, FrameError> {
        if u16::try_from(out.len()).is_err() {
            return Err(FrameError::InvalidRange);
        }
        let mut n = 0usize;
        while n < out.len() {
            let Some(notice) = self.snap_commit_acks.pop_front() else {
                break;
            };
            out[n] = notice;
            n += 1;
        }
        Ok(n as u16)
    }

    fn request_attestation(
        &mut self,
        req: &AttestationReq,
        resp_buf: &mut [u8],
    ) -> Result<usize, FrameError> {
        req.validate().map_err(FrameError::from)?;
        if u32::try_from(resp_buf.len()).is_err() {
            return Err(FrameError::InvalidRange);
        }
        if resp_buf.len() < self.attestation_response.len() {
            return Err(FrameError::OutOfBounds);
        }
        self.attestation_requests.push(*req);
        let n = self.attestation_response.len();
        resp_buf[..n].copy_from_slice(&self.attestation_response);
        Ok(n)
    }

    fn partition_control(
        &mut self,
        target_partition: u16,
        op: PartitionOp,
        arg: Option<&PartitionLoadSpec>,
    ) -> Result<u64, FrameError> {
        let idx = self.check_agent_id(target_partition)?;
        let spec = match (op, arg) {
            (PartitionOp::LoadElf, Some(s)) => {
                s.validate().map_err(FrameError::from)?;
                Some(*s)
            }
            (PartitionOp::LoadElf, None) => return Err(FrameError::InvalidRange),
            (_, Some(_)) => return Err(FrameError::InvalidRange),
            (_, None) => None,
        };
        self.partition_ops.push((target_partition, op, spec));
        let ret = match op {
            PartitionOp::Stop => {
                self.partition_states[idx] = PartitionState::Stopped;
                0
            }
            PartitionOp::Scrub => {
                self.partition_states[idx] = PartitionState::Empty;
                0
            }
            PartitionOp::LoadElf => {
                self.partition_states[idx] = PartitionState::Ready;
                0
            }
            PartitionOp::Start => {
                self.partition_states[idx] = PartitionState::Running;
                0
            }
            PartitionOp::QueryState => self.partition_states[idx].as_u32() as u64,
        };
        Ok(ret)
    }

    #[cfg(feature = "test-console")]
    fn console_write(&mut self, agent_partition: u16, bytes: &[u8]) -> Result<(), FrameError> {
        self.check_agent_id(agent_partition)?;
        if u32::try_from(bytes.len()).is_err() {
            return Err(FrameError::InvalidRange);
        }
        self.console_writes.push((agent_partition, bytes.to_vec()));
        Ok(())
    }

    fn arm_timer(&mut self, deadline_ns: u64) {
        self.armed_timer_ns = Some(deadline_ns);
    }

    fn poll_or_halt(&mut self) {
        self.poll_or_halt_calls = self.poll_or_halt_calls.saturating_add(1);
    }

    fn monotonic_ns(&self) -> u64 {
        self.monotonic_ns
    }
}
