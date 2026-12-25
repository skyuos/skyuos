//! Per-device flush group-commit state machine for Partition 0 block I/O.
//!
//! Implements the durability and group-commit protocol specified in
//! `docs/skyuos-design.md` §7.1 (pipeline 4, `IO06`), layered between
//! [`crate::blk_backend::BlkBackend`] and
//! [`crate::upstream_blk::UpstreamBlkDriver`]:
//! - Tracks in-flight upstream writes per backing device by [`UpstreamReqId`].
//! - Coalesces guest `VIRTIO_BLK_T_FLUSH` waiters (carrying
//!   `(agent_id, guest_handle)`) arriving while an epoch is `Idle`,
//!   `Collecting`, or `WaitingForWrites` into the active epoch, expanding its
//!   `covered_writes` set to cover all writes currently in flight.
//! - Waits until **every** covered write of the active epoch completes before
//!   issuing **exactly one** upstream `FLUSH` via
//!   [`UpstreamBlkDriver::submit_flush`].
//! - Never issues a spurious upstream `FLUSH` (and never completes a guest
//!   flush with [`UpstreamResult::Ok`]) if any covered write failed; instead,
//!   fans the worst error (`IoError > Unsupported > Ok`) out to every waiter in
//!   the epoch once its covered writes settle.
//! - Isolates late guest flushes arriving while an upstream `FLUSH` is already
//!   in flight in a dedicated **next** epoch so they wait for a subsequent
//!   upstream flush and never piggyback on the in-flight barrier.
//! - Preserves FIFO epoch ordering across `active` and `next`, keeping an
//!   unrelated later epoch clean after a single-epoch upstream flush error, and
//!   failing **every** waiter across both epochs on device failure or reset.
//!
//! The core transitions ([`DeviceFlushGroup::track_write`],
//! [`DeviceFlushGroup::enqueue_flush`],
//! [`DeviceFlushGroup::mark_flush_issued`],
//! [`DeviceFlushGroup::on_upstream_completion`], [`DeviceFlushGroup::fail_all`],
//! and [`DeviceFlushGroup::reset`]) are pure state-machine operations with no
//! direct hypercall or I/O dependencies, keeping the model straightforward to
//! verify in Verus (`IO42`).
//!
//! ## Epoch State Invariants
//! - `Idle` ⇔ `waiters.is_empty() ∧ covered_writes.is_empty() ∧ write_error == Ok`
//! - `Collecting` ⇔ `!waiters.is_empty() ∧ covered_writes.is_empty() ∧ write_error == Ok`
//! - `WaitingForWrites` ⇔ `!waiters.is_empty() ∧ !covered_writes.is_empty()`
//! - `Flushing(req_id)` ⇔ `!waiters.is_empty() ∧ covered_writes.is_empty() ∧ write_error == Ok`
//! - Whenever `!active.is_flushing()`, `next` is strictly empty.
//! - `active.covered_writes` and `next.covered_writes` are always disjoint.
//! - `active.epoch < next.epoch < next_epoch_id`.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;

use crate::blk_backend::{BlkReqKind, UpstreamHandle, UpstreamResult};
use crate::runtime::P0Frame;
use crate::upstream_blk::{
    DeviceFailureReason, DeviceState, UpstreamBlkCompletion, UpstreamBlkDriver, UpstreamBlkError,
    UpstreamReqId,
};

/// Combines two [`UpstreamResult`] values preserving severity precedence:
/// `IoError > Unsupported > Ok`.
///
/// This operation is associative, commutative, and idempotent, with identity
/// [`UpstreamResult::Ok`] and absorbing element [`UpstreamResult::IoError`].
#[inline]
pub const fn merge_upstream_result(
    current: UpstreamResult,
    incoming: UpstreamResult,
) -> UpstreamResult {
    match (current, incoming) {
        (UpstreamResult::IoError, _) | (_, UpstreamResult::IoError) => UpstreamResult::IoError,
        (UpstreamResult::Unsupported, _) | (_, UpstreamResult::Unsupported) => {
            UpstreamResult::Unsupported
        }
        (UpstreamResult::Ok, UpstreamResult::Ok) => UpstreamResult::Ok,
    }
}

/// Identifies a guest `VIRTIO_BLK_T_FLUSH` request waiting on a device flush
/// group commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlushWaiter {
    /// Originating agent partition ID (must be non-zero; `0` belongs to Partition 0).
    pub agent_id: u16,
    /// Guest completion handle from [`crate::blk_backend::PollOutcome::Submitted`].
    pub guest_handle: UpstreamHandle,
}

impl FlushWaiter {
    /// Constructs a new [`FlushWaiter`].
    #[inline]
    pub const fn new(agent_id: u16, guest_handle: UpstreamHandle) -> Self {
        Self {
            agent_id,
            guest_handle,
        }
    }
}

/// Resolved completion delivered to a guest `VIRTIO_BLK_T_FLUSH` waiter once
/// its epoch completes or fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlushCompletion {
    /// Upstream backing device identifier.
    pub device_id: u16,
    /// Monotonic epoch number that resolved this waiter.
    pub epoch: u64,
    /// Originating guest flush waiter.
    pub waiter: FlushWaiter,
    /// Outcome (`Ok`, `Unsupported`, or `IoError`).
    ///
    /// Guaranteed never to be [`UpstreamResult::Ok`] if any write covered by
    /// `epoch` failed or the upstream flush itself failed.
    pub result: UpstreamResult,
}

/// Phase of a [`DeviceFlushGroup`]'s active flush epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlushEpochPhase {
    /// No guest flush waiters are queued and no upstream flush is in flight.
    Idle,
    /// Guest flush waiters are queued with zero pending covered writes and no
    /// covered-write errors; new arrivals still coalesce until an upstream
    /// flush is issued.
    Collecting,
    /// Guest flush waiters are queued and waiting for covered upstream writes
    /// to complete before issuing an upstream flush (or failing the epoch).
    WaitingForWrites,
    /// Exactly one upstream `FLUSH` request is currently in flight for this
    /// epoch. Any new guest flush must wait in the next epoch.
    Flushing(UpstreamReqId),
}

/// Cumulative counters for a [`DeviceFlushGroup`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlushGroupStats {
    /// Total upstream writes registered via [`DeviceFlushGroup::track_write`].
    pub tracked_writes: u64,
    /// Total guest flush waiters admitted via [`DeviceFlushGroup::enqueue_flush`].
    pub enqueued_flushes: u64,
    /// Total guest flush waiters routed into the queued `next` epoch because
    /// an upstream flush was already in flight.
    pub late_queued_flushes: u64,
    /// Total upstream `FLUSH` requests issued for this device.
    pub issued_flushes: u64,
    /// Total guest flush waiters completed with [`UpstreamResult::Ok`].
    pub completed_ok: u64,
    /// Total guest flush waiters completed with [`UpstreamResult::IoError`].
    pub completed_ioerr: u64,
    /// Total guest flush waiters completed with [`UpstreamResult::Unsupported`].
    pub completed_unsupp: u64,
    /// Number of epochs aborted without issuing an upstream flush because a
    /// covered write failed.
    pub write_error_aborted_epochs: u64,
    /// Number of times [`DeviceFlushGroup::reset`] was called.
    pub resets: u64,
}

/// Outcome of calling [`DeviceFlushGroup::try_issue_flush`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlushIssueOutcome {
    /// No upstream flush was issued (active epoch is `Idle`,
    /// `WaitingForWrites`, or already `Flushing`).
    NotReady,
    /// Exactly one upstream `FLUSH` request was issued for the active epoch.
    Issued {
        /// Monotonic active epoch number.
        epoch: u64,
        /// Upstream request ID returned by [`UpstreamBlkDriver::submit_flush`].
        req_id: UpstreamReqId,
        /// Number of guest flush waiters coalesced into this flush.
        waiter_count: usize,
    },
    /// The upstream device is in [`DeviceState::Failed`]; every waiter across
    /// both active and queued-next epochs has been drained and failed with
    /// [`UpstreamResult::IoError`] so none are dropped.
    DeviceFailed {
        /// Underlying failure reason reported by [`UpstreamBlkDriver`].
        reason: DeviceFailureReason,
        /// Failed completion entries for all drained waiters.
        completions: Vec<FlushCompletion>,
    },
}

/// Errors returned by [`DeviceFlushGroup`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlushGroupError {
    /// `agent_id` was `0` (reserved for Partition 0).
    InvalidAgentId(u16),
    /// The same `(agent_id, guest_handle)` waiter is already queued in either
    /// the active or queued-next epoch.
    DuplicateWaiter(FlushWaiter),
    /// `req_id` is already tracked as an in-flight write on this device.
    DuplicateWrite(UpstreamReqId),
    /// [`DeviceFlushGroup::mark_flush_issued`] was called when the active
    /// epoch was not in [`FlushEpochPhase::Collecting`].
    NotCollecting(FlushEpochPhase),
    /// The supplied [`UpstreamBlkDriver`] belongs to a different `device_id`.
    DeviceMismatch {
        /// Backing device ID owned by this [`DeviceFlushGroup`].
        expected: u16,
        /// Backing device ID of the supplied [`UpstreamBlkDriver`].
        actual: u16,
    },
    /// Monotonic epoch counter overflowed `u64`.
    EpochExhausted,
    /// Transient or non-fatal error returned by [`UpstreamBlkDriver::submit_flush`].
    ///
    /// The active epoch remains in [`FlushEpochPhase::Collecting`] so callers
    /// can retry once ring space is available.
    Submit(UpstreamBlkError),
}

impl fmt::Display for FlushGroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAgentId(id) => write!(f, "invalid agent partition id: {id}"),
            Self::DuplicateWaiter(w) => write!(
                f,
                "duplicate flush waiter for agent {} handle {}",
                w.agent_id, w.guest_handle.0
            ),
            Self::DuplicateWrite(id) => write!(f, "duplicate in-flight write req_id {}", id.0),
            Self::NotCollecting(phase) => {
                write!(f, "cannot mark flush issued while epoch phase is {phase:?}")
            }
            Self::DeviceMismatch { expected, actual } => write!(
                f,
                "flush group device mismatch: expected {expected}, got {actual}"
            ),
            Self::EpochExhausted => f.write_str("flush group epoch counter exhausted"),
            Self::Submit(err) => write!(f, "upstream flush submit failed: {err}"),
        }
    }
}

impl core::error::Error for FlushGroupError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Submit(err) => Some(err),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct FlushEpoch {
    epoch: u64,
    phase: FlushEpochPhase,
    covered_writes: BTreeSet<UpstreamReqId>,
    waiters: Vec<FlushWaiter>,
    write_error: UpstreamResult,
}

impl FlushEpoch {
    fn new(epoch: u64) -> Self {
        Self {
            epoch,
            phase: FlushEpochPhase::Idle,
            covered_writes: BTreeSet::new(),
            waiters: Vec::new(),
            write_error: UpstreamResult::Ok,
        }
    }

    const fn is_flushing(&self) -> bool {
        matches!(self.phase, FlushEpochPhase::Flushing(_))
    }

    fn contains_waiter(&self, waiter: FlushWaiter) -> bool {
        self.waiters.contains(&waiter)
    }

    fn drain_with(
        &mut self,
        device_id: u16,
        result: UpstreamResult,
        out: &mut Vec<FlushCompletion>,
    ) {
        let epoch_id = self.epoch;
        out.reserve(self.waiters.len());
        for waiter in self.waiters.drain(..) {
            out.push(FlushCompletion {
                device_id,
                epoch: epoch_id,
                waiter,
                result,
            });
        }
        self.covered_writes.clear();
        self.write_error = UpstreamResult::Ok;
        self.phase = FlushEpochPhase::Idle;
    }
}

/// Per-device flush group-commit coordinator for one upstream backing device.
///
/// Tracks in-flight upstream writes, coalesces guest `VIRTIO_BLK_T_FLUSH`
/// waiters into an active epoch, isolates late arrivals into a queued `next`
/// epoch while an upstream flush is in flight, and propagates write/flush
/// errors to every affected guest waiter.
#[derive(Debug)]
pub struct DeviceFlushGroup {
    device_id: u16,
    in_flight_writes: BTreeSet<UpstreamReqId>,
    active: FlushEpoch,
    next: FlushEpoch,
    next_epoch_id: Option<u64>,
    epochs_exhausted: bool,
    next_exhausted: bool,
    stats: FlushGroupStats,
}

impl DeviceFlushGroup {
    /// Creates a new idle [`DeviceFlushGroup`] for `device_id`.
    pub fn new(device_id: u16) -> Self {
        Self {
            device_id,
            in_flight_writes: BTreeSet::new(),
            active: FlushEpoch::new(1),
            next: FlushEpoch::new(2),
            next_epoch_id: Some(3),
            epochs_exhausted: false,
            next_exhausted: false,
            stats: FlushGroupStats::default(),
        }
    }

    /// Returns the upstream backing device identifier owned by this group.
    pub const fn device_id(&self) -> u16 {
        self.device_id
    }

    /// Returns the monotonic epoch number of the active epoch.
    pub const fn active_epoch(&self) -> u64 {
        self.active.epoch
    }

    /// Returns the current [`FlushEpochPhase`] of the active epoch.
    pub const fn active_phase(&self) -> FlushEpochPhase {
        self.active.phase
    }

    /// Returns the monotonic epoch number of the queued-next epoch.
    pub const fn next_epoch(&self) -> u64 {
        self.next.epoch
    }

    /// Returns the number of upstream writes currently in flight on this device.
    pub fn in_flight_write_count(&self) -> usize {
        self.in_flight_writes.len()
    }

    /// Returns the number of covered writes still pending for the active epoch.
    pub fn active_covered_write_count(&self) -> usize {
        self.active.covered_writes.len()
    }

    /// Returns the number of covered writes still pending for the queued-next epoch.
    pub fn next_covered_write_count(&self) -> usize {
        self.next.covered_writes.len()
    }

    /// Returns the number of guest flush waiters coalesced in the active epoch.
    pub fn active_waiter_count(&self) -> usize {
        self.active.waiters.len()
    }

    /// Returns the number of late guest flush waiters queued in the next epoch.
    pub fn next_waiter_count(&self) -> usize {
        self.next.waiters.len()
    }

    /// Returns the total number of waiting guest flushes across both epochs.
    pub fn total_waiter_count(&self) -> usize {
        self.active.waiters.len() + self.next.waiters.len()
    }

    /// Returns `true` if any guest flush waiter is pending in either epoch.
    pub fn has_pending_flush(&self) -> bool {
        !self.active.waiters.is_empty() || !self.next.waiters.is_empty()
    }

    /// Returns `true` if the active epoch is ready to issue one upstream `FLUSH`.
    pub const fn is_ready_to_flush(&self) -> bool {
        matches!(self.active.phase, FlushEpochPhase::Collecting)
    }

    /// Returns `true` if the monotonic epoch ID space has been exhausted and no
    /// new active epochs can be started.
    pub const fn is_epoch_exhausted(&self) -> bool {
        self.epochs_exhausted
    }

    /// Returns cumulative counters for this flush group.
    pub const fn stats(&self) -> FlushGroupStats {
        self.stats
    }

    /// Registers an upstream write admitted to this backing device.
    ///
    /// Call this once per admitted write [`UpstreamReqId`] returned by
    /// [`UpstreamBlkDriver::submit_write`] or
    /// [`UpstreamBlkDriver::submit_batch`] (including admitted entries in
    /// [`UpstreamBlkError::PartialSubmit`]).
    pub fn track_write(&mut self, req_id: UpstreamReqId) -> Result<(), FlushGroupError> {
        if !self.in_flight_writes.insert(req_id) {
            return Err(FlushGroupError::DuplicateWrite(req_id));
        }
        self.stats.tracked_writes = self.stats.tracked_writes.saturating_add(1);
        Ok(())
    }

    /// Enqueues a guest `VIRTIO_BLK_T_FLUSH` waiter and returns the epoch
    /// number it joined.
    ///
    /// - If the active epoch is `Idle`, `Collecting`, or `WaitingForWrites`,
    ///   the waiter coalesces into the active epoch and snapshots all currently
    ///   in-flight writes into `active.covered_writes`.
    /// - If the active epoch is already `Flushing(_)`, the late waiter is
    ///   placed into the queued `next` epoch and snapshots all currently
    ///   in-flight writes into `next.covered_writes` so it never piggybacks on
    ///   the in-flight upstream flush.
    /// - Returns [`FlushGroupError::EpochExhausted`] without mutating state if
    ///   no fresh unique epoch ID remains for the target epoch.
    pub fn enqueue_flush(&mut self, waiter: FlushWaiter) -> Result<u64, FlushGroupError> {
        if waiter.agent_id == 0 {
            return Err(FlushGroupError::InvalidAgentId(waiter.agent_id));
        }
        if self.active.contains_waiter(waiter) || self.next.contains_waiter(waiter) {
            return Err(FlushGroupError::DuplicateWaiter(waiter));
        }

        if self.active.is_flushing() {
            if self.next_exhausted {
                return Err(FlushGroupError::EpochExhausted);
            }
            self.stats.enqueued_flushes = self.stats.enqueued_flushes.saturating_add(1);
            self.next
                .covered_writes
                .extend(self.in_flight_writes.iter().copied());
            self.next.waiters.push(waiter);
            self.stats.late_queued_flushes = self.stats.late_queued_flushes.saturating_add(1);
            return Ok(self.next.epoch);
        }

        if self.epochs_exhausted {
            return Err(FlushGroupError::EpochExhausted);
        }

        self.stats.enqueued_flushes = self.stats.enqueued_flushes.saturating_add(1);
        self.active
            .covered_writes
            .extend(self.in_flight_writes.iter().copied());
        self.active.waiters.push(waiter);
        self.active.phase = if self.active.covered_writes.is_empty() {
            FlushEpochPhase::Collecting
        } else {
            FlushEpochPhase::WaitingForWrites
        };
        Ok(self.active.epoch)
    }

    /// Pure state transition recording that the active epoch's single upstream
    /// `FLUSH` request (`req_id`) has been submitted.
    ///
    /// Requires the active epoch to be in [`FlushEpochPhase::Collecting`].
    pub fn mark_flush_issued(&mut self, req_id: UpstreamReqId) -> Result<u64, FlushGroupError> {
        if !matches!(self.active.phase, FlushEpochPhase::Collecting) {
            return Err(FlushGroupError::NotCollecting(self.active.phase));
        }
        self.active.phase = FlushEpochPhase::Flushing(req_id);
        self.stats.issued_flushes = self.stats.issued_flushes.saturating_add(1);
        Ok(self.active.epoch)
    }

    /// Issues **at most one** upstream `FLUSH` via `driver` if the active epoch
    /// is in [`FlushEpochPhase::Collecting`].
    ///
    /// - If `driver` belongs to another device, returns
    ///   [`FlushGroupError::DeviceMismatch`] without mutating state.
    /// - If `driver.state()` is [`DeviceState::Failed`] (either on entry or
    ///   after `submit_flush` transitions the driver to `Failed`), drains and
    ///   fails **every** waiter across both active and queued-next epochs with
    ///   [`UpstreamResult::IoError`] and returns them in
    ///   [`FlushIssueOutcome::DeviceFailed`].
    /// - On transient submission errors (e.g., `QueueFull` backpressure),
    ///   leaves the active epoch in [`FlushEpochPhase::Collecting`] and returns
    ///   [`FlushGroupError::Submit`] for retry.
    pub fn try_issue_flush<F: P0Frame>(
        &mut self,
        driver: &mut UpstreamBlkDriver,
        frame: &mut F,
    ) -> Result<FlushIssueOutcome, FlushGroupError> {
        if driver.device_id() != self.device_id {
            return Err(FlushGroupError::DeviceMismatch {
                expected: self.device_id,
                actual: driver.device_id(),
            });
        }

        if let DeviceState::Failed(reason) = driver.state() {
            if self.has_pending_flush() {
                let completions = self.fail_all(UpstreamResult::IoError);
                return Ok(FlushIssueOutcome::DeviceFailed {
                    reason,
                    completions,
                });
            }
            return Ok(FlushIssueOutcome::NotReady);
        }

        if !self.is_ready_to_flush() {
            return Ok(FlushIssueOutcome::NotReady);
        }

        let waiter_count = self.active.waiters.len();
        match driver.submit_flush(frame) {
            Ok(req_id) => {
                let epoch = self.mark_flush_issued(req_id)?;
                Ok(FlushIssueOutcome::Issued {
                    epoch,
                    req_id,
                    waiter_count,
                })
            }
            Err(err) => {
                if let UpstreamBlkError::PartialSubmit {
                    ref admitted_req_ids,
                    ..
                } = err
                {
                    if let Some(&req_id) = admitted_req_ids.first() {
                        let epoch = self.mark_flush_issued(req_id)?;
                        return Ok(FlushIssueOutcome::Issued {
                            epoch,
                            req_id,
                            waiter_count,
                        });
                    }
                }
                if let DeviceState::Failed(reason) = driver.state() {
                    let completions = self.fail_all(UpstreamResult::IoError);
                    return Ok(FlushIssueOutcome::DeviceFailed {
                        reason,
                        completions,
                    });
                }
                Err(FlushGroupError::Submit(err))
            }
        }
    }

    /// Feeds one completed logical upstream operation into the state machine
    /// and returns all guest flush completions resolved by it.
    ///
    /// - Completions for other devices, reads, or untracked/stale request IDs
    ///   are safely ignored (returning an empty `Vec`).
    /// - For a covered write failure, the error severity is merged into the
    ///   owning epoch (`IoError > Unsupported > Ok`). Once all covered writes
    ///   of the active epoch complete with a non-`Ok` status, every waiter in
    ///   that epoch is failed immediately without issuing a spurious upstream
    ///   flush.
    /// - For the active epoch's matching upstream `FLUSH`, every waiter in the
    ///   active epoch receives the flush's exact result (`Ok`, `Unsupported`,
    ///   or `IoError`), and the queued `next` epoch (if any) is promoted to
    ///   `active`. If the promoted epoch already had its covered writes finish
    ///   with an error, its waiters are immediately failed and appended to the
    ///   returned completions without issuing a spurious flush.
    pub fn on_upstream_completion(&mut self, comp: &UpstreamBlkCompletion) -> Vec<FlushCompletion> {
        if comp.device_id != self.device_id {
            return Vec::new();
        }

        match comp.kind {
            BlkReqKind::Read => Vec::new(),
            BlkReqKind::Write => self.on_write_completion(comp.req_id, comp.result),
            BlkReqKind::Flush => self.on_flush_completion(comp.req_id, comp.result),
        }
    }

    /// Fails and drains **every** waiting guest flush across both the active
    /// and queued-next epochs, clears all tracked in-flight writes, and resets
    /// both epochs to empty while preserving monotonic epoch numbering.
    ///
    /// If `error` is [`UpstreamResult::Ok`], it is normalized to
    /// [`UpstreamResult::IoError`] so `fail_all` can never falsely acknowledge
    /// an aborted flush.
    pub fn fail_all(&mut self, error: UpstreamResult) -> Vec<FlushCompletion> {
        let effective = match error {
            UpstreamResult::Ok => UpstreamResult::IoError,
            other => other,
        };

        let mut out = Vec::with_capacity(self.total_waiter_count());
        self.in_flight_writes.clear();
        self.active.drain_with(self.device_id, effective, &mut out);
        self.next.drain_with(self.device_id, effective, &mut out);
        self.record_completions(effective, out.len());
        let _ = self.advance_epoch_ids();
        out
    }

    /// Resets the flush group after a device failure or reset, failing every
    /// waiting guest flush across both active and queued-next epochs with
    /// [`UpstreamResult::IoError`].
    ///
    /// Monotonic epoch numbers are preserved so logs and completion tags from
    /// before reset never alias post-reset epochs.
    pub fn reset(&mut self) -> Vec<FlushCompletion> {
        self.stats.resets = self.stats.resets.saturating_add(1);
        self.fail_all(UpstreamResult::IoError)
    }

    fn on_write_completion(
        &mut self,
        req_id: UpstreamReqId,
        result: UpstreamResult,
    ) -> Vec<FlushCompletion> {
        self.in_flight_writes.remove(&req_id);

        if self.active.covered_writes.remove(&req_id) {
            self.active.write_error = merge_upstream_result(self.active.write_error, result);
            if self.active.covered_writes.is_empty()
                && !self.active.is_flushing()
                && !self.active.waiters.is_empty()
            {
                if self.active.write_error != UpstreamResult::Ok {
                    let err = self.active.write_error;
                    self.stats.write_error_aborted_epochs =
                        self.stats.write_error_aborted_epochs.saturating_add(1);
                    let mut out = Vec::new();
                    self.active.drain_with(self.device_id, err, &mut out);
                    self.record_completions(err, out.len());
                    let _ = self.advance_epoch_ids();
                    return out;
                }
                self.active.phase = FlushEpochPhase::Collecting;
            }
            return Vec::new();
        }

        if self.next.covered_writes.remove(&req_id) {
            self.next.write_error = merge_upstream_result(self.next.write_error, result);
        }

        Vec::new()
    }

    fn on_flush_completion(
        &mut self,
        req_id: UpstreamReqId,
        result: UpstreamResult,
    ) -> Vec<FlushCompletion> {
        if self.active.phase != FlushEpochPhase::Flushing(req_id) {
            return Vec::new();
        }

        let mut out = Vec::new();
        self.active.drain_with(self.device_id, result, &mut out);
        self.record_completions(result, out.len());

        // Promote the queued `next` epoch (if any) into `active` preserving FIFO order.
        match self.alloc_epoch() {
            Ok(fresh_epoch) => {
                let promoted = core::mem::replace(&mut self.next, FlushEpoch::new(fresh_epoch));
                self.active = promoted;
                self.next_exhausted = false;
            }
            Err(FlushGroupError::EpochExhausted) => {
                if self.next.waiters.is_empty() {
                    self.active.covered_writes.clear();
                    self.active.write_error = UpstreamResult::Ok;
                    self.active.phase = FlushEpochPhase::Idle;
                    self.epochs_exhausted = true;
                    self.next_exhausted = true;
                    return out;
                }
                // `self.next` already owns a unique epoch ID returned to its waiters;
                // promote it to complete cleanly while blocking any late arrivals into
                // a nonexistent subsequent epoch.
                let promoted = core::mem::replace(&mut self.next, FlushEpoch::new(0));
                self.active = promoted;
                self.next_exhausted = true;
            }
            Err(_) => unreachable!("alloc_epoch only returns EpochExhausted"),
        }

        if self.active.waiters.is_empty() {
            self.active.covered_writes.clear();
            self.active.write_error = UpstreamResult::Ok;
            self.active.phase = FlushEpochPhase::Idle;
        } else if !self.active.covered_writes.is_empty() {
            self.active.phase = FlushEpochPhase::WaitingForWrites;
        } else if self.active.write_error != UpstreamResult::Ok {
            let err = self.active.write_error;
            self.stats.write_error_aborted_epochs =
                self.stats.write_error_aborted_epochs.saturating_add(1);
            let mut aborted = Vec::new();
            self.active.drain_with(self.device_id, err, &mut aborted);
            self.record_completions(err, aborted.len());
            let _ = self.advance_epoch_ids();
            out.extend(aborted);
        } else {
            self.active.phase = FlushEpochPhase::Collecting;
        }

        out
    }

    fn alloc_epoch(&mut self) -> Result<u64, FlushGroupError> {
        let id = self.next_epoch_id.ok_or(FlushGroupError::EpochExhausted)?;
        self.next_epoch_id = id.checked_add(1);
        Ok(id)
    }

    fn advance_epoch_ids(&mut self) -> Result<(), FlushGroupError> {
        debug_assert!(self.active.waiters.is_empty() && self.next.waiters.is_empty());
        // Allocate both strictly increasing IDs before mutating `active`/`next`
        // so exhaustion never assigns duplicate or aliased epoch IDs.
        let Some(active_id) = self.next_epoch_id else {
            self.epochs_exhausted = true;
            self.next_exhausted = true;
            return Err(FlushGroupError::EpochExhausted);
        };
        let Some(next_id) = active_id.checked_add(1) else {
            self.next_epoch_id = None;
            self.epochs_exhausted = true;
            self.next_exhausted = true;
            return Err(FlushGroupError::EpochExhausted);
        };
        self.next_epoch_id = next_id.checked_add(1);
        self.active = FlushEpoch::new(active_id);
        self.next = FlushEpoch::new(next_id);
        self.epochs_exhausted = false;
        self.next_exhausted = false;
        Ok(())
    }

    fn record_completions(&mut self, result: UpstreamResult, count: usize) {
        let n = count as u64;
        match result {
            UpstreamResult::Ok => {
                self.stats.completed_ok = self.stats.completed_ok.saturating_add(n);
            }
            UpstreamResult::IoError => {
                self.stats.completed_ioerr = self.stats.completed_ioerr.saturating_add(n);
            }
            UpstreamResult::Unsupported => {
                self.stats.completed_unsupp = self.stats.completed_unsupp.saturating_add(n);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use frame_api::BounceStagingRange;
    use frame_mock::p0_mock::MockP0Frame;
    use hv_abi::{BounceIoComp, BounceIoDesc, BounceIoOp, HvStatus};

    use super::*;
    use crate::upstream_blk::{desc_id_device, CompletionMatch, SgSegment, UpstreamBlkConfig};
    use crate::VIRTIO_BLK_F_FLUSH;

    const BLOCK_BYTES: u32 = 4096;

    fn make_driver(device_id: u16) -> UpstreamBlkDriver {
        let cfg = UpstreamBlkConfig::new(device_id, VIRTIO_BLK_F_FLUSH, 1024);
        UpstreamBlkDriver::attach(cfg).expect("attach upstream blk")
    }

    fn make_frame() -> MockP0Frame {
        MockP0Frame::with_arena_size(0, 2, 0x4000).expect("mock frame")
    }

    fn waiter(agent_id: u16, handle: u64) -> FlushWaiter {
        FlushWaiter::new(agent_id, UpstreamHandle(handle))
    }

    fn complete_desc_ok(
        driver: &mut UpstreamBlkDriver,
        desc: BounceIoDesc,
    ) -> UpstreamBlkCompletion {
        let bytes_done = if desc.op == BounceIoOp::Flush.as_u16() {
            0
        } else {
            desc.len
        };
        match driver.handle_completion(BounceIoComp {
            req_id: desc.req_id,
            status: HvStatus::Ok.as_u32(),
            bytes_done,
        }) {
            CompletionMatch::Completed(c) => c,
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    fn complete_desc_status(
        driver: &mut UpstreamBlkDriver,
        desc: BounceIoDesc,
        status: HvStatus,
    ) -> UpstreamBlkCompletion {
        match driver.handle_completion(BounceIoComp {
            req_id: desc.req_id,
            status: status.as_u32(),
            bytes_done: 0,
        }) {
            CompletionMatch::Completed(c) => c,
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn coalesce_multiple_flushes_after_all_covered_writes() {
        let mut frame = make_frame();
        let mut driver = make_driver(0);
        let mut group = DeviceFlushGroup::new(0);

        let w1 = driver
            .submit_write(&mut frame, 0, &[SgSegment::new(0, BLOCK_BYTES)])
            .unwrap();
        let w2 = driver
            .submit_write(&mut frame, 8, &[SgSegment::new(0x1000, BLOCK_BYTES)])
            .unwrap();
        group.track_write(w1).unwrap();
        group.track_write(w2).unwrap();

        let descs = core::mem::take(&mut frame.submitted_bounce_io);
        assert_eq!(descs.len(), 2);

        // Two guests submit FLUSH while both writes are still in flight.
        let e1 = group.enqueue_flush(waiter(1, 10)).unwrap();
        let e2 = group.enqueue_flush(waiter(2, 20)).unwrap();
        assert_eq!(e1, e2);
        assert_eq!(group.active_phase(), FlushEpochPhase::WaitingForWrites);
        assert_eq!(group.active_covered_write_count(), 2);
        assert_eq!(group.active_waiter_count(), 2);

        // Upstream FLUSH must NOT be issued prematurely while any covered write is in flight.
        assert_eq!(
            group.try_issue_flush(&mut driver, &mut frame).unwrap(),
            FlushIssueOutcome::NotReady
        );
        assert!(core::mem::take(&mut frame.submitted_bounce_io).is_empty());

        // First write completes: still waiting for w2!
        let c1 = complete_desc_ok(&mut driver, descs[0]);
        assert!(group.on_upstream_completion(&c1).is_empty());
        assert_eq!(group.active_phase(), FlushEpochPhase::WaitingForWrites);
        assert_eq!(group.active_covered_write_count(), 1);
        assert_eq!(
            group.try_issue_flush(&mut driver, &mut frame).unwrap(),
            FlushIssueOutcome::NotReady
        );
        assert!(core::mem::take(&mut frame.submitted_bounce_io).is_empty());

        // Third guest flush joins before w2 completes -> coalesces into the same epoch!
        let w3 = driver
            .submit_write(&mut frame, 16, &[SgSegment::new(0x2000, BLOCK_BYTES)])
            .unwrap();
        group.track_write(w3).unwrap();
        let d3 = core::mem::take(&mut frame.submitted_bounce_io);
        assert_eq!(d3.len(), 1);
        let e3 = group.enqueue_flush(waiter(3, 30)).unwrap();
        assert_eq!(e3, e1);
        assert_eq!(group.active_covered_write_count(), 2); // w2 + w3
        assert_eq!(group.active_waiter_count(), 3);

        // w2 completes, w3 still pending -> still NotReady.
        let c2 = complete_desc_ok(&mut driver, descs[1]);
        assert!(group.on_upstream_completion(&c2).is_empty());
        assert_eq!(
            group.try_issue_flush(&mut driver, &mut frame).unwrap(),
            FlushIssueOutcome::NotReady
        );

        // w3 completes -> now Collecting and ready to issue ONE upstream FLUSH.
        let c3 = complete_desc_ok(&mut driver, d3[0]);
        assert!(group.on_upstream_completion(&c3).is_empty());
        assert_eq!(group.active_phase(), FlushEpochPhase::Collecting);

        let issued = group.try_issue_flush(&mut driver, &mut frame).unwrap();
        let flush_req_id = match issued {
            FlushIssueOutcome::Issued {
                epoch,
                req_id,
                waiter_count,
            } => {
                assert_eq!(epoch, e1);
                assert_eq!(waiter_count, 3);
                req_id
            }
            other => panic!("expected Issued, got {other:?}"),
        };
        assert_eq!(
            group.active_phase(),
            FlushEpochPhase::Flushing(flush_req_id)
        );

        let flush_descs = core::mem::take(&mut frame.submitted_bounce_io);
        assert_eq!(flush_descs.len(), 1);
        assert_eq!(flush_descs[0].op, BounceIoOp::Flush.as_u16());

        // Calling try_issue_flush again while Flushing must NOT issue a second flush.
        assert_eq!(
            group.try_issue_flush(&mut driver, &mut frame).unwrap(),
            FlushIssueOutcome::NotReady
        );
        assert!(core::mem::take(&mut frame.submitted_bounce_io).is_empty());

        // Complete the single upstream flush -> all 3 guest flushes complete Ok.
        let fc = complete_desc_ok(&mut driver, flush_descs[0]);
        let resolved = group.on_upstream_completion(&fc);
        assert_eq!(
            resolved,
            vec![
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(1, 10),
                    result: UpstreamResult::Ok,
                },
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(2, 20),
                    result: UpstreamResult::Ok,
                },
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(3, 30),
                    result: UpstreamResult::Ok,
                },
            ]
        );
        assert_eq!(group.active_phase(), FlushEpochPhase::Idle);
        assert_eq!(group.total_waiter_count(), 0);
        assert_eq!(group.stats().issued_flushes, 1);
        assert_eq!(group.stats().completed_ok, 3);
    }

    #[test]
    fn late_flush_during_inflight_flush_waits_for_next_epoch() {
        let mut frame = make_frame();
        let mut driver = make_driver(0);
        let mut group = DeviceFlushGroup::new(0);

        let e1 = group.enqueue_flush(waiter(1, 1)).unwrap();
        assert_eq!(group.active_phase(), FlushEpochPhase::Collecting);

        let flush1_id = match group.try_issue_flush(&mut driver, &mut frame).unwrap() {
            FlushIssueOutcome::Issued { req_id, .. } => req_id,
            other => panic!("expected Issued, got {other:?}"),
        };
        let f1_descs = core::mem::take(&mut frame.submitted_bounce_io);
        assert_eq!(f1_descs.len(), 1);

        // Late write and late guest flush arrive while flush1 is in flight.
        let late_w = driver
            .submit_write(&mut frame, 0, &[SgSegment::new(0, BLOCK_BYTES)])
            .unwrap();
        group.track_write(late_w).unwrap();
        let late_w_descs = core::mem::take(&mut frame.submitted_bounce_io);
        assert_eq!(late_w_descs.len(), 1);

        let e2 = group.enqueue_flush(waiter(2, 2)).unwrap();
        assert!(e2 > e1, "late flush must enter a strictly later epoch");
        assert_eq!(group.active_waiter_count(), 1);
        assert_eq!(group.next_waiter_count(), 1);
        assert_eq!(group.next_covered_write_count(), 1);
        assert_eq!(group.stats().late_queued_flushes, 1);

        // Completing flush1 completes ONLY waiter 1 — never waiter 2!
        let f1_comp = complete_desc_ok(&mut driver, f1_descs[0]);
        let resolved1 = group.on_upstream_completion(&f1_comp);
        assert_eq!(
            resolved1,
            vec![FlushCompletion {
                device_id: 0,
                epoch: e1,
                waiter: waiter(1, 1),
                result: UpstreamResult::Ok,
            }]
        );

        // Epoch 2 is now active and still waiting for late_w before issuing flush2.
        assert_eq!(group.active_epoch(), e2);
        assert_eq!(group.active_phase(), FlushEpochPhase::WaitingForWrites);
        assert_eq!(group.active_waiter_count(), 1);
        assert_eq!(group.next_waiter_count(), 0);
        assert_eq!(
            group.try_issue_flush(&mut driver, &mut frame).unwrap(),
            FlushIssueOutcome::NotReady
        );
        assert!(core::mem::take(&mut frame.submitted_bounce_io).is_empty());

        // Completing late_w unlocks the second upstream FLUSH.
        let lw_comp = complete_desc_ok(&mut driver, late_w_descs[0]);
        assert!(group.on_upstream_completion(&lw_comp).is_empty());
        assert_eq!(group.active_phase(), FlushEpochPhase::Collecting);

        let flush2_id = match group.try_issue_flush(&mut driver, &mut frame).unwrap() {
            FlushIssueOutcome::Issued { epoch, req_id, .. } => {
                assert_eq!(epoch, e2);
                assert_ne!(req_id, flush1_id);
                req_id
            }
            other => panic!("expected Issued, got {other:?}"),
        };
        let f2_descs = core::mem::take(&mut frame.submitted_bounce_io);
        assert_eq!(f2_descs.len(), 1);
        assert_eq!(f2_descs[0].op, BounceIoOp::Flush.as_u16());

        let f2_comp = complete_desc_ok(&mut driver, f2_descs[0]);
        let resolved2 = group.on_upstream_completion(&f2_comp);
        assert_eq!(
            resolved2,
            vec![FlushCompletion {
                device_id: 0,
                epoch: e2,
                waiter: waiter(2, 2),
                result: UpstreamResult::Ok,
            }]
        );
        assert_eq!(group.active_phase(), FlushEpochPhase::Idle);
        assert_eq!(group.stats().issued_flushes, 2);
        assert_ne!(flush1_id, flush2_id);
    }

    #[test]
    fn covered_write_failure_propagates_to_all_waiters_without_spurious_flush() {
        let mut frame = make_frame();
        let mut driver = make_driver(0);
        let mut group = DeviceFlushGroup::new(0);

        let w1 = driver
            .submit_write(&mut frame, 0, &[SgSegment::new(0, BLOCK_BYTES)])
            .unwrap();
        let w2 = driver
            .submit_write(&mut frame, 8, &[SgSegment::new(0x1000, BLOCK_BYTES)])
            .unwrap();
        group.track_write(w1).unwrap();
        group.track_write(w2).unwrap();
        let descs = core::mem::take(&mut frame.submitted_bounce_io);

        let e1 = group.enqueue_flush(waiter(1, 100)).unwrap();
        let e2 = group.enqueue_flush(waiter(2, 200)).unwrap();
        assert_eq!(e1, e2);

        // First write fails with Unsupported; second write is still in flight.
        let c1 = complete_desc_status(&mut driver, descs[0], HvStatus::Enosys);
        assert_eq!(c1.result, UpstreamResult::Unsupported);
        // Must wait for w2 to settle so worst error severity is preserved!
        assert!(group.on_upstream_completion(&c1).is_empty());
        assert_eq!(group.active_phase(), FlushEpochPhase::WaitingForWrites);

        // Second write fails with IoError -> IoError overrides Unsupported!
        let c2 = complete_desc_status(&mut driver, descs[1], HvStatus::Eio);
        assert_eq!(c2.result, UpstreamResult::IoError);
        let resolved = group.on_upstream_completion(&c2);
        assert_eq!(
            resolved,
            vec![
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(1, 100),
                    result: UpstreamResult::IoError,
                },
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(2, 200),
                    result: UpstreamResult::IoError,
                },
            ]
        );

        // No spurious upstream FLUSH may be issued after a failed covered write.
        assert_eq!(group.active_phase(), FlushEpochPhase::Idle);
        assert_eq!(
            group.try_issue_flush(&mut driver, &mut frame).unwrap(),
            FlushIssueOutcome::NotReady
        );
        assert!(core::mem::take(&mut frame.submitted_bounce_io).is_empty());
        assert_eq!(group.stats().issued_flushes, 0);
        assert_eq!(group.stats().write_error_aborted_epochs, 1);
        assert_eq!(group.stats().completed_ioerr, 2);
    }

    #[test]
    fn covered_write_unsupported_preserved_when_no_ioerr() {
        let mut frame = make_frame();
        let mut driver = make_driver(0);
        let mut group = DeviceFlushGroup::new(0);

        let w1 = driver
            .submit_write(&mut frame, 0, &[SgSegment::new(0, BLOCK_BYTES)])
            .unwrap();
        let w2 = driver
            .submit_write(&mut frame, 8, &[SgSegment::new(0x1000, BLOCK_BYTES)])
            .unwrap();
        group.track_write(w1).unwrap();
        group.track_write(w2).unwrap();
        let descs = core::mem::take(&mut frame.submitted_bounce_io);

        let e1 = group.enqueue_flush(waiter(1, 1)).unwrap();
        group.enqueue_flush(waiter(2, 2)).unwrap();

        let c1 = complete_desc_ok(&mut driver, descs[0]);
        assert!(group.on_upstream_completion(&c1).is_empty());
        let c2 = complete_desc_status(&mut driver, descs[1], HvStatus::Enosys);
        let resolved = group.on_upstream_completion(&c2);
        assert_eq!(
            resolved,
            vec![
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(1, 1),
                    result: UpstreamResult::Unsupported,
                },
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(2, 2),
                    result: UpstreamResult::Unsupported,
                },
            ]
        );
        assert_eq!(group.stats().issued_flushes, 0);
        assert_eq!(group.stats().completed_unsupp, 2);
    }

    #[test]
    fn late_epoch_write_failure_isolated_from_active_flush() {
        let mut frame = make_frame();
        let mut driver = make_driver(0);
        let mut group = DeviceFlushGroup::new(0);

        // Epoch 1 issues flush1.
        let e1 = group.enqueue_flush(waiter(1, 1)).unwrap();
        assert!(matches!(
            group.try_issue_flush(&mut driver, &mut frame).unwrap(),
            FlushIssueOutcome::Issued { .. }
        ));
        let f1_descs = core::mem::take(&mut frame.submitted_bounce_io);

        // While flush1 is in flight, a new write fails after waiter 2 joins epoch 2.
        let w2 = driver
            .submit_write(&mut frame, 0, &[SgSegment::new(0, BLOCK_BYTES)])
            .unwrap();
        group.track_write(w2).unwrap();
        let w2_descs = core::mem::take(&mut frame.submitted_bounce_io);

        let e2 = group.enqueue_flush(waiter(2, 2)).unwrap();
        assert!(e2 > e1);

        // w2 fails before flush1 finishes; must NOT affect epoch 1!
        let w2_comp = complete_desc_status(&mut driver, w2_descs[0], HvStatus::Eio);
        assert!(group.on_upstream_completion(&w2_comp).is_empty());

        // Waiter 3 joins epoch 2 before flush1 completes -> also inherits w2's error!
        assert_eq!(group.enqueue_flush(waiter(3, 3)).unwrap(), e2);

        // flush1 succeeds -> waiter 1 gets Ok, waiters 2 & 3 immediately fail with IoError
        // without issuing a spurious second upstream FLUSH!
        let f1_comp = complete_desc_ok(&mut driver, f1_descs[0]);
        let resolved = group.on_upstream_completion(&f1_comp);
        assert_eq!(
            resolved,
            vec![
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(1, 1),
                    result: UpstreamResult::Ok,
                },
                FlushCompletion {
                    device_id: 0,
                    epoch: e2,
                    waiter: waiter(2, 2),
                    result: UpstreamResult::IoError,
                },
                FlushCompletion {
                    device_id: 0,
                    epoch: e2,
                    waiter: waiter(3, 3),
                    result: UpstreamResult::IoError,
                },
            ]
        );
        assert_eq!(group.active_phase(), FlushEpochPhase::Idle);
        assert_eq!(group.stats().issued_flushes, 1);
        assert_eq!(group.stats().write_error_aborted_epochs, 1);
        assert!(core::mem::take(&mut frame.submitted_bounce_io).is_empty());
    }

    #[test]
    fn upstream_flush_failure_fans_out_and_keeps_next_epoch_clean() {
        let mut frame = make_frame();
        let mut driver = make_driver(0);
        let mut group = DeviceFlushGroup::new(0);

        let e1 = group.enqueue_flush(waiter(1, 10)).unwrap();
        group.enqueue_flush(waiter(2, 20)).unwrap();
        assert!(matches!(
            group.try_issue_flush(&mut driver, &mut frame).unwrap(),
            FlushIssueOutcome::Issued { .. }
        ));
        let f1_descs = core::mem::take(&mut frame.submitted_bounce_io);

        // Late flush enters epoch 2 while flush1 is in flight.
        let e2 = group.enqueue_flush(waiter(3, 30)).unwrap();
        assert!(e2 > e1);

        // flush1 fails with IoError -> BOTH epoch 1 waiters receive IoError;
        // epoch 2 is promoted cleanly and ready for its own flush.
        let f1_comp = complete_desc_status(&mut driver, f1_descs[0], HvStatus::Eio);
        let resolved1 = group.on_upstream_completion(&f1_comp);
        assert_eq!(
            resolved1,
            vec![
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(1, 10),
                    result: UpstreamResult::IoError,
                },
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(2, 20),
                    result: UpstreamResult::IoError,
                },
            ]
        );
        assert_eq!(group.active_epoch(), e2);
        assert_eq!(group.active_phase(), FlushEpochPhase::Collecting);

        // Epoch 2 issues its own upstream FLUSH and succeeds cleanly.
        assert!(matches!(
            group.try_issue_flush(&mut driver, &mut frame).unwrap(),
            FlushIssueOutcome::Issued { epoch, .. } if epoch == e2
        ));
        let f2_descs = core::mem::take(&mut frame.submitted_bounce_io);
        let f2_comp = complete_desc_ok(&mut driver, f2_descs[0]);
        assert_eq!(
            group.on_upstream_completion(&f2_comp),
            vec![FlushCompletion {
                device_id: 0,
                epoch: e2,
                waiter: waiter(3, 30),
                result: UpstreamResult::Ok,
            }]
        );
    }

    #[test]
    fn upstream_flush_unsupported_severity_preserved() {
        let mut frame = make_frame();
        let mut driver = make_driver(0);
        let mut group = DeviceFlushGroup::new(0);

        let e1 = group.enqueue_flush(waiter(1, 1)).unwrap();
        group.enqueue_flush(waiter(2, 2)).unwrap();
        assert!(matches!(
            group.try_issue_flush(&mut driver, &mut frame).unwrap(),
            FlushIssueOutcome::Issued { .. }
        ));
        let f1_descs = core::mem::take(&mut frame.submitted_bounce_io);
        let f1_comp = complete_desc_status(&mut driver, f1_descs[0], HvStatus::Enosys);
        assert_eq!(
            group.on_upstream_completion(&f1_comp),
            vec![
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(1, 1),
                    result: UpstreamResult::Unsupported,
                },
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(2, 2),
                    result: UpstreamResult::Unsupported,
                },
            ]
        );
    }

    #[test]
    fn multi_device_independence() {
        let mut frame = make_frame();
        let mut drv0 = make_driver(0);
        let mut drv1 = make_driver(1);
        let mut grp0 = DeviceFlushGroup::new(0);
        let mut grp1 = DeviceFlushGroup::new(1);

        // Device 0 has an in-flight write blocking its flush.
        let w0 = drv0
            .submit_write(&mut frame, 0, &[SgSegment::new(0, BLOCK_BYTES)])
            .unwrap();
        grp0.track_write(w0).unwrap();
        let e0 = grp0.enqueue_flush(waiter(1, 10)).unwrap();
        assert_eq!(
            grp0.try_issue_flush(&mut drv0, &mut frame).unwrap(),
            FlushIssueOutcome::NotReady
        );

        // Device 1 has no writes and completes its flush immediately.
        let e1 = grp1.enqueue_flush(waiter(2, 20)).unwrap();
        assert!(matches!(
            grp1.try_issue_flush(&mut drv1, &mut frame).unwrap(),
            FlushIssueOutcome::Issued { epoch, .. } if epoch == e1
        ));

        let submitted = core::mem::take(&mut frame.submitted_bounce_io);
        assert_eq!(submitted.len(), 2);
        let (d0_write, d1_flush) = if desc_id_device(submitted[0].req_id) == 0 {
            (submitted[0], submitted[1])
        } else {
            (submitted[1], submitted[0])
        };

        let c1_flush = complete_desc_ok(&mut drv1, d1_flush);
        // Cross-device completion fed to grp0 is safely ignored.
        assert!(grp0.on_upstream_completion(&c1_flush).is_empty());
        assert_eq!(
            grp1.on_upstream_completion(&c1_flush),
            vec![FlushCompletion {
                device_id: 1,
                epoch: e1,
                waiter: waiter(2, 20),
                result: UpstreamResult::Ok,
            }]
        );
        assert_eq!(grp1.active_phase(), FlushEpochPhase::Idle);
        assert_eq!(grp0.active_phase(), FlushEpochPhase::WaitingForWrites);

        // Now fail device 0's write; device 1 stays unaffected and clean.
        let c0_write = complete_desc_status(&mut drv0, d0_write, HvStatus::Eio);
        assert_eq!(
            grp0.on_upstream_completion(&c0_write),
            vec![FlushCompletion {
                device_id: 0,
                epoch: e0,
                waiter: waiter(1, 10),
                result: UpstreamResult::IoError,
            }]
        );

        // Device mismatch check rejects wrong driver without mutating state.
        let err = grp0.try_issue_flush(&mut drv1, &mut frame).unwrap_err();
        assert_eq!(
            err,
            FlushGroupError::DeviceMismatch {
                expected: 0,
                actual: 1,
            }
        );
    }

    #[test]
    fn reset_and_device_failure_fail_all_waiters_across_both_epochs() {
        let mut frame = make_frame();
        let mut driver = make_driver(0);
        let mut group = DeviceFlushGroup::new(0);

        let e1 = group.enqueue_flush(waiter(1, 1)).unwrap();
        group.enqueue_flush(waiter(2, 2)).unwrap();
        assert!(matches!(
            group.try_issue_flush(&mut driver, &mut frame).unwrap(),
            FlushIssueOutcome::Issued { .. }
        ));
        let f1_descs = core::mem::take(&mut frame.submitted_bounce_io);

        let e2 = group.enqueue_flush(waiter(3, 3)).unwrap();
        group.enqueue_flush(waiter(4, 4)).unwrap();

        let failed = group.reset();
        assert_eq!(
            failed,
            vec![
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(1, 1),
                    result: UpstreamResult::IoError,
                },
                FlushCompletion {
                    device_id: 0,
                    epoch: e1,
                    waiter: waiter(2, 2),
                    result: UpstreamResult::IoError,
                },
                FlushCompletion {
                    device_id: 0,
                    epoch: e2,
                    waiter: waiter(3, 3),
                    result: UpstreamResult::IoError,
                },
                FlushCompletion {
                    device_id: 0,
                    epoch: e2,
                    waiter: waiter(4, 4),
                    result: UpstreamResult::IoError,
                },
            ]
        );
        assert_eq!(group.active_phase(), FlushEpochPhase::Idle);
        assert_eq!(group.total_waiter_count(), 0);
        assert_eq!(group.in_flight_write_count(), 0);
        assert!(group.active_epoch() > e2);
        assert_eq!(group.stats().resets, 1);

        // Late pre-reset flush completion is safely ignored.
        let stale_comp = complete_desc_ok(&mut driver, f1_descs[0]);
        assert!(group.on_upstream_completion(&stale_comp).is_empty());

        // Driver transitioning to Failed causes try_issue_flush to drain all waiters.
        let e3 = group.enqueue_flush(waiter(5, 5)).unwrap();
        driver.mark_failed(DeviceFailureReason::Explicit);
        match group.try_issue_flush(&mut driver, &mut frame).unwrap() {
            FlushIssueOutcome::DeviceFailed {
                reason,
                completions,
            } => {
                assert_eq!(reason, DeviceFailureReason::Explicit);
                assert_eq!(
                    completions,
                    vec![FlushCompletion {
                        device_id: 0,
                        epoch: e3,
                        waiter: waiter(5, 5),
                        result: UpstreamResult::IoError,
                    }]
                );
            }
            other => panic!("expected DeviceFailed, got {other:?}"),
        }
        assert_eq!(group.total_waiter_count(), 0);
        assert_eq!(group.active_phase(), FlushEpochPhase::Idle);

        // Reset driver and verify fail_all normalizes Ok -> IoError.
        let _ = driver.reset();
        let e4 = group.enqueue_flush(waiter(6, 6)).unwrap();
        assert_eq!(
            group.fail_all(UpstreamResult::Ok),
            vec![FlushCompletion {
                device_id: 0,
                epoch: e4,
                waiter: waiter(6, 6),
                result: UpstreamResult::IoError,
            }]
        );
    }

    #[test]
    fn device_failed_while_waiting_for_writes_drains_all_waiters() {
        let mut frame = make_frame();
        let mut driver = make_driver(0);
        let mut group = DeviceFlushGroup::new(0);

        let w1 = driver
            .submit_write(&mut frame, 0, &[SgSegment::new(0, BLOCK_BYTES)])
            .unwrap();
        group.track_write(w1).unwrap();
        let e1 = group.enqueue_flush(waiter(1, 11)).unwrap();
        group.enqueue_flush(waiter(2, 22)).unwrap();
        assert_eq!(group.active_phase(), FlushEpochPhase::WaitingForWrites);

        driver.mark_failed(DeviceFailureReason::IdExhausted);
        match group.try_issue_flush(&mut driver, &mut frame).unwrap() {
            FlushIssueOutcome::DeviceFailed {
                reason,
                completions,
            } => {
                assert_eq!(reason, DeviceFailureReason::IdExhausted);
                assert_eq!(
                    completions,
                    vec![
                        FlushCompletion {
                            device_id: 0,
                            epoch: e1,
                            waiter: waiter(1, 11),
                            result: UpstreamResult::IoError,
                        },
                        FlushCompletion {
                            device_id: 0,
                            epoch: e1,
                            waiter: waiter(2, 22),
                            result: UpstreamResult::IoError,
                        },
                    ]
                );
            }
            other => panic!("expected DeviceFailed, got {other:?}"),
        }
        assert_eq!(group.active_phase(), FlushEpochPhase::Idle);
        assert_eq!(group.total_waiter_count(), 0);
    }

    #[test]
    fn validation_and_transient_submit_failure_preserve_collecting_epoch() {
        struct FailOnceFrame {
            inner: MockP0Frame,
            fail: bool,
        }

        impl P0Frame for FailOnceFrame {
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
            ) -> Result<(), frame_api::FrameError> {
                self.inner.inject_agent_event(target_partition, event_mask)
            }
            fn submit_bounce_io(
                &mut self,
                descs: &[BounceIoDesc],
            ) -> Result<u16, frame_api::FrameError> {
                if self.fail {
                    self.fail = false;
                    return Err(frame_api::FrameError::Hypercall(HvStatus::Ebusy));
                }
                self.inner.submit_bounce_io(descs)
            }
            fn poll_bounce_io(
                &mut self,
                out: &mut [BounceIoComp],
            ) -> Result<u16, frame_api::FrameError> {
                self.inner.poll_bounce_io(out)
            }
            fn poll_snap_commit_acks(
                &mut self,
                out: &mut [hv_abi::SnapCommitAckNotice],
            ) -> Result<u16, frame_api::FrameError> {
                self.inner.poll_snap_commit_acks(out)
            }
            fn request_attestation(
                &mut self,
                req: &hv_abi::AttestationReq,
                resp_buf: &mut [u8],
            ) -> Result<usize, frame_api::FrameError> {
                self.inner.request_attestation(req, resp_buf)
            }
            fn partition_control(
                &mut self,
                target_partition: u16,
                op: hv_abi::PartitionOp,
                arg: Option<&hv_abi::PartitionLoadSpec>,
            ) -> Result<u64, frame_api::FrameError> {
                self.inner.partition_control(target_partition, op, arg)
            }
            #[cfg(feature = "test-console")]
            fn console_write(
                &mut self,
                agent_partition: u16,
                bytes: &[u8],
            ) -> Result<(), frame_api::FrameError> {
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

        let mut frame = FailOnceFrame {
            inner: make_frame(),
            fail: true,
        };
        let mut driver = make_driver(0);
        let mut group = DeviceFlushGroup::new(0);

        assert_eq!(
            group.enqueue_flush(waiter(0, 1)).unwrap_err(),
            FlushGroupError::InvalidAgentId(0)
        );
        let e1 = group.enqueue_flush(waiter(1, 7)).unwrap();
        assert_eq!(
            group.enqueue_flush(waiter(1, 7)).unwrap_err(),
            FlushGroupError::DuplicateWaiter(waiter(1, 7))
        );
        group.track_write(UpstreamReqId(99)).unwrap();
        assert_eq!(
            group.track_write(UpstreamReqId(99)).unwrap_err(),
            FlushGroupError::DuplicateWrite(UpstreamReqId(99))
        );

        // Transient submit error keeps epoch in Collecting so retry succeeds.
        assert!(matches!(
            group.try_issue_flush(&mut driver, &mut frame),
            Err(FlushGroupError::Submit(_))
        ));
        assert_eq!(group.active_phase(), FlushEpochPhase::Collecting);
        assert_eq!(group.active_waiter_count(), 1);

        // Retry succeeds and issues the flush.
        assert!(matches!(
            group.try_issue_flush(&mut driver, &mut frame).unwrap(),
            FlushIssueOutcome::Issued { epoch, .. } if epoch == e1
        ));
        assert_eq!(
            group.mark_flush_issued(UpstreamReqId(500)).unwrap_err(),
            FlushGroupError::NotCollecting(group.active_phase())
        );

        // Duplicate waiter check spans active and next epochs.
        assert_eq!(
            group.enqueue_flush(waiter(1, 7)).unwrap_err(),
            FlushGroupError::DuplicateWaiter(waiter(1, 7))
        );
    }

    #[test]
    fn merge_result_precedence_table() {
        assert_eq!(
            merge_upstream_result(UpstreamResult::Ok, UpstreamResult::Ok),
            UpstreamResult::Ok
        );
        assert_eq!(
            merge_upstream_result(UpstreamResult::Ok, UpstreamResult::Unsupported),
            UpstreamResult::Unsupported
        );
        assert_eq!(
            merge_upstream_result(UpstreamResult::Unsupported, UpstreamResult::Ok),
            UpstreamResult::Unsupported
        );
        assert_eq!(
            merge_upstream_result(UpstreamResult::Unsupported, UpstreamResult::IoError),
            UpstreamResult::IoError
        );
        assert_eq!(
            merge_upstream_result(UpstreamResult::IoError, UpstreamResult::Unsupported),
            UpstreamResult::IoError
        );
        assert_eq!(
            merge_upstream_result(UpstreamResult::IoError, UpstreamResult::Ok),
            UpstreamResult::IoError
        );
    }

    #[test]
    fn epoch_exhaustion_on_reset_near_u64_max_never_aliases() {
        let mut group = DeviceFlushGroup::new(0);
        group.active = FlushEpoch::new(u64::MAX - 2);
        group.next = FlushEpoch::new(u64::MAX - 1);
        group.next_epoch_id = Some(u64::MAX);

        let e = group.enqueue_flush(waiter(1, 1)).unwrap();
        assert_eq!(e, u64::MAX - 2);

        // Reset drains the live waiter and refuses to assign u64::MAX to both slots.
        let failed = group.reset();
        assert_eq!(
            failed,
            vec![FlushCompletion {
                device_id: 0,
                epoch: u64::MAX - 2,
                waiter: waiter(1, 1),
                result: UpstreamResult::IoError,
            }]
        );
        assert_eq!(group.active_epoch(), u64::MAX - 2);
        assert_eq!(group.next_epoch(), u64::MAX - 1);
        assert!(group.active_epoch() < group.next_epoch());
        assert!(group.is_epoch_exhausted());

        let enqueued_before = group.stats().enqueued_flushes;
        assert_eq!(
            group.enqueue_flush(waiter(2, 2)),
            Err(FlushGroupError::EpochExhausted)
        );
        assert_eq!(group.stats().enqueued_flushes, enqueued_before);
        assert_eq!(group.total_waiter_count(), 0);
        assert_eq!(
            group.advance_epoch_ids(),
            Err(FlushGroupError::EpochExhausted)
        );
        assert_eq!(group.active_epoch(), u64::MAX - 2);
        assert_eq!(group.next_epoch(), u64::MAX - 1);
    }

    #[test]
    fn epoch_exhaustion_across_promotions_through_u64_max() {
        let mut group = DeviceFlushGroup::new(0);
        group.active = FlushEpoch::new(u64::MAX - 2);
        group.next = FlushEpoch::new(u64::MAX - 1);
        group.next_epoch_id = Some(u64::MAX);

        // Epoch u64::MAX - 2 enters Flushing; late waiter joins u64::MAX - 1.
        assert_eq!(group.enqueue_flush(waiter(1, 1)).unwrap(), u64::MAX - 2);
        group.mark_flush_issued(UpstreamReqId(10)).unwrap();
        assert_eq!(group.enqueue_flush(waiter(2, 2)).unwrap(), u64::MAX - 1);

        // Completing u64::MAX - 2 promotes u64::MAX - 1 and allocates u64::MAX for next.
        let r1 = group.on_upstream_completion(&UpstreamBlkCompletion {
            req_id: UpstreamReqId(10),
            device_id: 0,
            kind: BlkReqKind::Flush,
            result: UpstreamResult::Ok,
            bytes_done: 0,
            raw_status: Some(HvStatus::Ok),
        });
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].epoch, u64::MAX - 2);
        assert_eq!(group.active_epoch(), u64::MAX - 1);
        assert_eq!(group.next_epoch(), u64::MAX);
        assert!(!group.is_epoch_exhausted());

        // Epoch u64::MAX - 1 enters Flushing; late waiter joins the final valid epoch u64::MAX.
        group.mark_flush_issued(UpstreamReqId(11)).unwrap();
        assert_eq!(group.enqueue_flush(waiter(3, 3)).unwrap(), u64::MAX);

        // Completing u64::MAX - 1 promotes u64::MAX while blocking any further late arrivals.
        let r2 = group.on_upstream_completion(&UpstreamBlkCompletion {
            req_id: UpstreamReqId(11),
            device_id: 0,
            kind: BlkReqKind::Flush,
            result: UpstreamResult::Ok,
            bytes_done: 0,
            raw_status: Some(HvStatus::Ok),
        });
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].epoch, u64::MAX - 1);
        assert_eq!(group.active_epoch(), u64::MAX);
        assert_eq!(group.active_phase(), FlushEpochPhase::Collecting);

        // Issuing u64::MAX succeeds; a late arrival while it is Flushing gets EpochExhausted
        // without mutating state or dropping waiter 3.
        group.mark_flush_issued(UpstreamReqId(12)).unwrap();
        let enqueued_before = group.stats().enqueued_flushes;
        assert_eq!(
            group.enqueue_flush(waiter(4, 4)),
            Err(FlushGroupError::EpochExhausted)
        );
        assert_eq!(group.stats().enqueued_flushes, enqueued_before);
        assert_eq!(group.active_waiter_count(), 1);
        assert_eq!(group.next_waiter_count(), 0);

        // Completing u64::MAX returns waiter 3 and permanently latches exhaustion.
        let r3 = group.on_upstream_completion(&UpstreamBlkCompletion {
            req_id: UpstreamReqId(12),
            device_id: 0,
            kind: BlkReqKind::Flush,
            result: UpstreamResult::Ok,
            bytes_done: 0,
            raw_status: Some(HvStatus::Ok),
        });
        assert_eq!(
            r3,
            vec![FlushCompletion {
                device_id: 0,
                epoch: u64::MAX,
                waiter: waiter(3, 3),
                result: UpstreamResult::Ok,
            }]
        );
        assert!(group.is_epoch_exhausted());
        assert_eq!(
            group.enqueue_flush(waiter(5, 5)),
            Err(FlushGroupError::EpochExhausted)
        );
        assert_eq!(group.alloc_epoch(), Err(FlushGroupError::EpochExhausted));
    }
}
