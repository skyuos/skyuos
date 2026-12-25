//! Pure-safe Partition 0 frame trait contract ([`P0Frame`]) and arena helpers.
//!
//! Moved from `p0-frame` into `frame-api` (`IT02`) so `#![forbid(unsafe_code)]`
//! crates (`partition0-io`) depend only on `frame-api`, allowing `p0-frame`'s
//! bare-metal `p0-kernel` binary to depend on `partition0-io` without a cycle.

use crate::{FrameError, UntypedSliceOps};
use hv_abi::{
    AttestationReq, BounceIoComp, BounceIoDesc, BounceIoOp, HvStatus, PartitionLoadSpec,
    PartitionOp, SnapCommitAckNotice,
};

/// Pairs a configured agent `partition_id` (`>= 1`) with its shared arena view.
///
/// Supports non-dense strictly increasing IDs (such as `[1, 3]`) permitted by
/// `HV02`'s `StaticPartitionMap::validate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentArenaSlot<V> {
    /// Static agent partition identifier (`>= 1`).
    pub partition_id: u16,
    /// Shared DMA arena handle for `partition_id`.
    pub view: V,
}

impl<V> AgentArenaSlot<V> {
    /// Constructs a new [`AgentArenaSlot`].
    pub const fn new(partition_id: u16, view: V) -> Self {
        Self { partition_id, view }
    }
}

/// Validates that `slots` holds at most `u16::MAX` entries with strictly
/// increasing nonzero partition IDs.
pub fn validate_agent_arena_slots<V>(slots: &[AgentArenaSlot<V>]) -> Result<(), FrameError> {
    if u16::try_from(slots.len()).is_err() {
        return Err(FrameError::InvalidRange);
    }
    let mut prev = 0u16;
    for slot in slots {
        if slot.partition_id == 0 || slot.partition_id <= prev {
            return Err(FrameError::InvalidRange);
        }
        prev = slot.partition_id;
    }
    Ok(())
}

/// Finds the slice index for `partition_id` in a validated strictly increasing
/// `slots` slice.
pub fn find_agent_arena_index<V>(slots: &[AgentArenaSlot<V>], partition_id: u16) -> Option<usize> {
    if partition_id == 0 {
        return None;
    }
    slots
        .binary_search_by_key(&partition_id, |slot| slot.partition_id)
        .ok()
}

/// Looks up the shared arena view for `partition_id` in a validated strictly
/// increasing `slots` slice.
pub fn find_agent_arena<V>(slots: &[AgentArenaSlot<V>], partition_id: u16) -> Option<&V> {
    let idx = find_agent_arena_index(slots, partition_id)?;
    Some(&slots[idx].view)
}

/// Dedicated untyped Partition 0 bounce-staging GPA range (`[base, base + len)`).
///
/// Passed to `BareMetalP0Frame::new` so [`P0Frame::submit_bounce_io`] rejects
/// caller-chosen `buf_gpa` values that fall outside dedicated untyped memory
/// disjoint from Partition 0's Rust stack, heap, or statics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BounceStagingRange {
    /// Start GPA of the dedicated untyped bounce-staging region.
    pub base: u64,
    /// Length in bytes of the dedicated untyped bounce-staging region.
    pub len: u64,
}

impl BounceStagingRange {
    /// Constructs a validated [`BounceStagingRange`], rejecting empty or
    /// overflowing ranges.
    pub const fn new(base: u64, len: u64) -> Result<Self, FrameError> {
        if len == 0 || base.checked_add(len).is_none() {
            return Err(FrameError::InvalidRange);
        }
        Ok(Self { base, len })
    }

    /// Returns `true` if `[gpa, gpa + len)` lies completely inside this staging
    /// range without integer overflow.
    pub const fn contains_range(&self, gpa: u64, len: u64) -> bool {
        let Some(range_end) = self.base.checked_add(self.len) else {
            return false;
        };
        let Some(end) = gpa.checked_add(len) else {
            return false;
        };
        gpa >= self.base && end <= range_end
    }

    /// Validates a [`BounceIoDesc`] against both ABI rules
    /// ([`BounceIoDesc::validate`]) and this bounce-staging range.
    ///
    /// For [`BounceIoOp::Flush`], `buf_gpa` and `len` must be `0`. For all
    /// other ops, `[desc.buf_gpa, desc.buf_gpa + desc.len)` must lie completely
    /// inside `[self.base, self.base + self.len)`.
    pub fn validate_desc(&self, desc: &BounceIoDesc) -> Result<(), FrameError> {
        desc.validate().map_err(FrameError::from)?;
        let op = desc
            .op_kind()
            .map_err(|_| FrameError::from(HvStatus::Einval))?;
        if op != BounceIoOp::Flush && !self.contains_range(desc.buf_gpa, u64::from(desc.len)) {
            return Err(FrameError::from(HvStatus::Einval));
        }
        Ok(())
    }
}

/// Safe interface over Partition 0's privileged `cvm-hv` hypercalls and mapped
/// agent DMA arenas (design §3.2, §4.3, §7.1).
///
/// Implemented by `p0_frame::BareMetalP0Frame` on `x86_64-unknown-none` and by
/// `frame_mock::MockP0Frame` (re-exported as `p0_frame::mock::MockP0Frame`) in
/// host tests.
pub trait P0Frame {
    /// Bounds-checked handle to an agent partition's `[STATIC_DMA_ARENA]`.
    type ArenaView: UntypedSliceOps;

    /// Bounds-checked handle to Partition 0's dedicated untyped bounce-staging region.
    type StagingView: UntypedSliceOps;

    /// Returns this Partition 0 worker's static worker identifier.
    fn worker_id(&self) -> u16;

    /// Returns the number of configured agent partitions.
    fn agent_count(&self) -> u16;

    /// Returns the configured strictly increasing agent partition IDs so
    /// callers can enumerate sparse layouts (e.g., `[1, 3]`) without assuming
    /// `1..=agent_count()`.
    fn agent_ids(&self) -> &[u16];

    /// Returns the shared DMA arena view for the configured `partition_id`, or
    /// `None` if `partition_id` is `0` or not present in the partition map.
    fn agent_arena(&self, partition_id: u16) -> Option<&Self::ArenaView>;

    /// Returns the GPA `[base, base + len)` range of Partition 0's dedicated
    /// untyped bounce-staging region backing [`Self::bounce_staging_view`].
    fn bounce_staging_range(&self) -> BounceStagingRange;

    /// Returns a safe [`UntypedSliceOps`] view over Partition 0's dedicated
    /// untyped bounce-staging region (offset `0` corresponds to
    /// `self.bounce_staging_range().base`).
    fn bounce_staging_view(&self) -> &Self::StagingView;

    /// Atomically swaps this worker's `VcpuSharedState.pending_events` with `0`
    /// and returns the cleared `P0_EV_*` bitmask.
    fn take_pending_events(&mut self) -> u32;

    /// Sets or clears this worker's `VcpuSharedState.poll_active` flag so `cvm-hv`
    /// elides doorbell IPIs while the worker is hot-polling (design §7.1).
    fn set_poll_active(&mut self, active: bool);

    /// Injects `event_mask` bits into `target_partition`'s `VcpuSharedState.pending_events`
    /// (`P0Call::InjectAgentEvent`).
    fn inject_agent_event(
        &mut self,
        target_partition: u16,
        event_mask: u32,
    ) -> Result<(), FrameError>;

    /// Submits bounce I/O descriptors to `cvm-hv`'s `L0_SWIOTLB` ring
    /// (`P0Call::BounceIoSubmit`).
    ///
    /// Validates all descriptors (including that non-`Flush` `buf_gpa` ranges
    /// lie inside the dedicated untyped bounce-staging region on bare metal)
    /// before accepting any: returns `Err` with zero accepted descriptors if
    /// any entry is invalid, or `Ok(n)` indicating that the prefix `[0, n)` was
    /// queued and the caller must retry `&descs[n..]` (`n == 0` when full).
    fn submit_bounce_io(&mut self, descs: &[BounceIoDesc]) -> Result<u16, FrameError>;

    /// Polls up to `out.len()` completed bounce I/O entries (`P0Call::BounceIoPoll`).
    fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError>;

    /// Drains up to `out.len()` queued [`SnapCommitAckNotice`] records
    /// (`P0Call::PollSnapCommitAcks`).
    fn poll_snap_commit_acks(&mut self, out: &mut [SnapCommitAckNotice])
        -> Result<u16, FrameError>;

    /// Requests a hardware-bound attestation report (`P0Call::GetAttestationReport`),
    /// returning the number of bytes written into `resp_buf`.
    fn request_attestation(
        &mut self,
        req: &AttestationReq,
        resp_buf: &mut [u8],
    ) -> Result<usize, FrameError>;

    /// Performs lifecycle operation `op` on `target_partition`
    /// (`P0Call::PartitionControl`).
    ///
    /// `arg` must be `Some` iff `op == PartitionOp::LoadElf`. Returns `RDX`
    /// (`PartitionState` zero-extended for `QueryState`, `0` otherwise).
    fn partition_control(
        &mut self,
        target_partition: u16,
        op: PartitionOp,
        arg: Option<&PartitionLoadSpec>,
    ) -> Result<u64, FrameError>;

    /// Forwards console bytes tagged with `agent_partition` to the host test
    /// console (`P0Call::ConsoleWrite`, `test-console` feature only).
    #[cfg(feature = "test-console")]
    fn console_write(&mut self, agent_partition: u16, bytes: &[u8]) -> Result<(), FrameError>;

    /// Arms this worker's monotonic timer (`HvCall::SetTimer`).
    fn arm_timer(&mut self, deadline_ns: u64);

    /// Yields this worker vCPU until a pending `P0_EV_*` bit arrives or the
    /// armed timer expires (`HvCall::PollOrHalt`).
    fn poll_or_halt(&mut self);

    /// Returns the current monotonic timestamp in nanoseconds.
    fn monotonic_ns(&self) -> u64;
}
