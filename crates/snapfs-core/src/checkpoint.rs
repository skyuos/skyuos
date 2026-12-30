//! Guest checkpoint step handling `EV_SNAP_DOORBELL`, `SnapAck`, `SnapRelease`,
//! and `SnapRevoke` (`docs/skyuos-design.md` §6.3, `FS22`).
//!
//! ## Protocol Flow
//!
//! 1. **On `EV_SNAP_DOORBELL` ([`CheckpointStep::handle_doorbell`],
//!    [`crate::fs::SnapFs::handle_snap_doorbell`],
//!    [`crate::fs::SnapFs::checkpoint_for_send`]):**
//!    - Prefer the [`crate::fs::SnapFs`] entry points whenever an intent log is
//!      live so `IntentLogWriter::prepare_checkpoint` / `confirm_checkpoint` run
//!      around the TXG commit and clear `pending_log_ops` / `log_covers_dirty`.
//!    - Rejects immediately if the pool is already in [`VolumeState::Failed`].
//!    - Drains incoming `SnapRelease` records from `SNAP_CTRL_P2G_DATA` first
//!      when using `handle_doorbell` / `handle_snap_doorbell`, and only runs a
//!      checkpoint commit when `checkpoint_tick` is `true` (§6.3 step 2).
//!    - If [`MAX_SEND_HOLDS`] (`2`) holds are already outstanding (or if a
//!      non-forced tick arrives on a clean pool whose `(committed_txg, root_bp)`
//!      is already held), does **not** commit or create another hold; emits a
//!      `WS05`-compliant `hv_abi::snap_ctrl::SnapAck::skipped(lineage_id)`
//!      (`txg = 0`, `hold_id = 0`, `root_blkptr = [0; 64]`).
//!    - Pre-validates hold capacity, `hold_id` headroom, `ReleaseTracker`
//!      admission, and non-aliasing against active holds **before** Barrier #1.
//!      If commit returns `NoSpace`, loops revoking holds oldest-to-newest with
//!      [`SnapRevokeReason::AllocatorPressure`] (bounded by `MAX_SEND_HOLDS`)
//!      until commit succeeds or all holds are exhausted (§6.3 step 4).
//!    - After Barrier #2 succeeds, creates the new hold and encodes the 128 B
//!      wire `SnapAck::committed(...)` **first** (infallible after
//!      pre-validation), then routes `commit.freed` through active holds,
//!      drains unprotected frees up to `committed_txg`, and enforces
//!      `hold_reserve_blocks` (returning any `SnapRevoke` notices alongside the
//!      `SnapAck`).
//!    - If the G2P ring is full when publishing, callers should either check
//!      [`g2p_ring_is_full`] before committing, republish the exact same
//!      `wire` bytes on retry (without invoking the doorbell again), or back
//!      out the hold via [`CheckpointStep::cancel_hold`].
//! 2. **On `SnapRelease` ([`CheckpointStep::apply_snap_release`] /
//!    [`CheckpointStep::apply_snap_release_bytes`]):**
//!    - Decodes and strictly validates the 32-byte wire record via `hv-abi`.
//!    - Releases the matching hold through [`SendHoldTable::release_hold`].
//!    - Valid wire records naming an unknown, stale, duplicate, or
//!      already-revoked `hold_id` are ignored idempotently.
//! 3. **Control-ring helpers:** pure slice encode/decode helpers matching
//!    `SNAP_CTRL_G2P_RING` (32 × 128 B slots) and `SNAP_CTRL_P2G_RING`
//!    (128 × 32 B slots). **Callers reading/writing untrusted shared guest DMA
//!    memory MUST operate on a private copy of the slot/ring bytes (§3.2).**

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use hv_abi::arena::{
    snap_ctrl_g2p_slot_offset, snap_ctrl_p2g_slot_offset, SNAP_CTRL_G2P_DATA_LEN,
    SNAP_CTRL_G2P_SLOTS, SNAP_CTRL_G2P_SLOT_SIZE, SNAP_CTRL_P2G_DATA_LEN, SNAP_CTRL_P2G_SLOTS,
    SNAP_CTRL_P2G_SLOT_SIZE,
};
use hv_abi::snap_ctrl::{
    SnapAck, SnapCtrlError, SnapRelease, SnapReleaseOutcome, SNAP_ACK_LEN, SNAP_ACK_TAG,
    SNAP_BLKPTR_LEN, SNAP_LINEAGE_ID_LEN, SNAP_RELEASE_LEN, SNAP_REVOKE_LEN as HV_SNAP_REVOKE_LEN,
    SNAP_REVOKE_TAG as HV_SNAP_REVOKE_TAG,
};

use crate::alloc_tree::AllocError;
use crate::blkptr::{BlkPtr, BlkPtrError, BLKPTR_LEN};
use crate::block_io::BlockIo;
use crate::holds::{
    AllocRequirement, HoldError, HoldReleaseSummary, SendHoldTable, SnapRevoke, SnapRevokeReason,
    MAX_SEND_HOLDS, SNAP_REVOKE_LEN, SNAP_REVOKE_TAG,
};
use crate::intent_log::IntentLogError;
use crate::release::{ReleaseError, ReleaseTracker};
use crate::txg::{Pool, TxgCommitResult, TxgError, VolumeState};
use crate::types::Txg;

const _: () = {
    assert!(SNAP_REVOKE_TAG == HV_SNAP_REVOKE_TAG);
    assert!(SNAP_REVOKE_LEN == HV_SNAP_REVOKE_LEN);
    assert!(BLKPTR_LEN == SNAP_BLKPTR_LEN);
    assert!(SNAP_CTRL_G2P_SLOT_SIZE == SNAP_ACK_LEN);
    assert!(SNAP_CTRL_P2G_SLOT_SIZE == SNAP_RELEASE_LEN);
};

/// Computes a non-zero per-boot starting `hold_id` from `committed_txg`
/// (`((committed_txg & 0xFFFF_FFFF) << 32) | 1`), preventing stale pre-restart
/// `SnapRelease` messages from earlier TXGs from releasing live holds.
///
/// **Same-TXG caveat:** If a guest places a hold on a clean pool without
/// committing a new TXG and restarts at the same `committed_txg`, this value
/// repeats. In that case callers MUST either pass a per-boot nonce/epoch to
/// [`CheckpointStep::for_pool_with_nonce`] / [`CheckpointStep::with_hold_id_seed`],
/// construct the step only after `SnapFs::rotate_log_key` commits a new TXG, or
/// drain stale `SNAP_CTRL_P2G_DATA` entries before placing the first hold.
#[inline]
pub const fn boot_hold_id_seed(committed_txg: Txg) -> u64 {
    ((committed_txg.get() & 0xFFFF_FFFF) << 32) | 1
}

/// Computes a non-zero per-boot starting `hold_id` from a caller-supplied boot
/// epoch or CSPRNG nonce (`((boot_nonce as u64) << 32) | 1`), ensuring disjoint
/// hold ID ranges even across restarts at the exact same `committed_txg`.
#[inline]
pub const fn boot_hold_id_seed_with_nonce(boot_nonce: u32) -> u64 {
    ((boot_nonce as u64) << 32) | 1
}

impl From<SnapRevokeReason> for hv_abi::snap_ctrl::SnapRevokeReason {
    #[inline]
    fn from(reason: SnapRevokeReason) -> Self {
        match reason {
            SnapRevokeReason::ReserveExceeded => Self::ReserveExceeded,
            SnapRevokeReason::AllocatorPressure => Self::AllocatorPressure,
            SnapRevokeReason::Restart => Self::Restart,
        }
    }
}

impl From<hv_abi::snap_ctrl::SnapRevokeReason> for SnapRevokeReason {
    #[inline]
    fn from(reason: hv_abi::snap_ctrl::SnapRevokeReason) -> Self {
        match reason {
            hv_abi::snap_ctrl::SnapRevokeReason::ReserveExceeded => Self::ReserveExceeded,
            hv_abi::snap_ctrl::SnapRevokeReason::AllocatorPressure => Self::AllocatorPressure,
            hv_abi::snap_ctrl::SnapRevokeReason::Restart => Self::Restart,
        }
    }
}

impl From<SnapRevoke> for hv_abi::snap_ctrl::SnapRevoke {
    #[inline]
    fn from(revoke: SnapRevoke) -> Self {
        Self {
            reason: revoke.reason.into(),
            hold_id: revoke.hold_id,
        }
    }
}

impl From<hv_abi::snap_ctrl::SnapRevoke> for SnapRevoke {
    #[inline]
    fn from(revoke: hv_abi::snap_ctrl::SnapRevoke) -> Self {
        Self {
            reason: revoke.reason.into(),
            hold_id: revoke.hold_id,
        }
    }
}

/// Errors produced by [`CheckpointStep`] and snapshot control-ring helpers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CheckpointError {
    /// Underlying [`Pool`] / TXG commit error (including [`TxgError::VolumeFailed`]).
    Txg(TxgError),
    /// Intent-log checkpoint error during `SnapFs::checkpoint_for_send`.
    IntentLog(IntentLogError),
    /// Send-hold creation or release error.
    Hold(HoldError),
    /// Release-tracker error while routing freed blocks or draining durable TXGs.
    Release(ReleaseError),
    /// Wire-format encode/decode error from `hv_abi::snap_ctrl`.
    Codec(SnapCtrlError),
    /// Error encoding the committed root [`BlkPtr`] into 64 wire bytes.
    BlkPtr(BlkPtrError),
    /// Commit returned no durable [`crate::uberblock::Uberblock`] to anchor a hold.
    NoCommittedUberblock,
    /// `SnapFs` checkpoint entrypoint was called without an attached [`CheckpointStep`].
    StepNotAttached,
    /// `SnapFs::checkpoint_for_send_with_step` was called while another
    /// [`CheckpointStep`] is attached.
    StepAlreadyAttached,
    /// Snapshot control ring is full (`head.wrapping_sub(tail) >= SLOTS`).
    RingFull,
    /// Snapshot control ring is empty (`head == tail`).
    RingEmpty,
    /// Snapshot control ring occupancy exceeded capacity (`head.wrapping_sub(tail) > SLOTS`).
    RingCorrupt,
    /// Supplied ring data slice was shorter than the required ring capacity.
    RingBufferTooSmall {
        /// Minimum required byte length.
        expected: usize,
        /// Actual supplied byte length.
        actual: usize,
    },
}

impl CheckpointError {
    /// Returns `true` if this error wraps an underlying block I/O error or
    /// permanently failed volume.
    #[inline]
    pub const fn is_io_error(&self) -> bool {
        match self {
            Self::Txg(err) => err.is_io_error() || matches!(err, TxgError::VolumeFailed),
            Self::IntentLog(IntentLogError::Io(_) | IntentLogError::VolumeFailed) => true,
            Self::IntentLog(IntentLogError::Txg(err)) => {
                err.is_io_error() || matches!(err, TxgError::VolumeFailed)
            }
            Self::Release(ReleaseError::Alloc(AllocError::Io(_)))
            | Self::Hold(HoldError::Release(ReleaseError::Alloc(AllocError::Io(_)))) => true,
            _ => false,
        }
    }
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Txg(err) => write!(f, "checkpoint TXG error: {err}"),
            Self::IntentLog(err) => write!(f, "checkpoint intent-log error: {err}"),
            Self::Hold(err) => write!(f, "checkpoint hold error: {err}"),
            Self::Release(err) => write!(f, "checkpoint release error: {err}"),
            Self::Codec(err) => write!(f, "snapshot control codec error: {err:?}"),
            Self::BlkPtr(err) => write!(f, "checkpoint root BlkPtr encode error: {err}"),
            Self::NoCommittedUberblock => {
                f.write_str("checkpoint commit produced no durable uberblock")
            }
            Self::StepNotAttached => {
                f.write_str("no CheckpointStep is attached to this SnapFs instance")
            }
            Self::StepAlreadyAttached => {
                f.write_str("another CheckpointStep is attached to this SnapFs instance")
            }
            Self::RingFull => f.write_str("snapshot control ring is full"),
            Self::RingEmpty => f.write_str("snapshot control ring is empty"),
            Self::RingCorrupt => f.write_str("snapshot control ring occupancy exceeds capacity"),
            Self::RingBufferTooSmall { expected, actual } => write!(
                f,
                "snapshot control ring buffer too small: expected at least {expected} bytes, got {actual}"
            ),
        }
    }
}

impl core::error::Error for CheckpointError {}

impl From<TxgError> for CheckpointError {
    #[inline]
    fn from(err: TxgError) -> Self {
        Self::Txg(err)
    }
}

impl From<IntentLogError> for CheckpointError {
    #[inline]
    fn from(err: IntentLogError) -> Self {
        Self::IntentLog(err)
    }
}

impl From<HoldError> for CheckpointError {
    #[inline]
    fn from(err: HoldError) -> Self {
        Self::Hold(err)
    }
}

impl From<ReleaseError> for CheckpointError {
    #[inline]
    fn from(err: ReleaseError) -> Self {
        Self::Release(err)
    }
}

impl From<SnapCtrlError> for CheckpointError {
    #[inline]
    fn from(err: SnapCtrlError) -> Self {
        Self::Codec(err)
    }
}

impl From<BlkPtrError> for CheckpointError {
    #[inline]
    fn from(err: BlkPtrError) -> Self {
        Self::BlkPtr(err)
    }
}

/// Result emitted by [`CheckpointStep::on_snap_doorbell`] and
/// [`crate::fs::SnapFs::checkpoint_for_send`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointAck {
    /// Current TXG committed (or reused the last clean committed uberblock) and
    /// a send hold now anchors `root_bp`.
    Committed {
        /// Structured `hv_abi` acknowledgment record.
        ack: SnapAck,
        /// Exact 128-byte little-endian wire encoding of [`Self::Committed::ack`].
        wire: [u8; SNAP_ACK_LEN],
        /// Durably committed TXG anchored by the hold.
        txg: Txg,
        /// Unique non-zero send hold identifier.
        hold_id: u64,
        /// Pinned `ObjSetRoot` block pointer (or canonical hole for an empty dataset).
        root_bp: BlkPtr,
        /// Placement-independent logical digest carried inside `root_bp`.
        root_logical_blake3: [u8; 16],
        /// Full commit result from [`Pool::commit_txg`].
        commit: Box<TxgCommitResult>,
        /// Any wire-format `SnapRevoke` notices emitted during this checkpoint
        /// (`AllocatorPressure` on `NoSpace` retry and/or `ReserveExceeded`
        /// after routing freed blocks into older holds).
        revocations: Vec<hv_abi::snap_ctrl::SnapRevoke>,
    },
    /// [`MAX_SEND_HOLDS`] holds were already active (or the pool was clean and
    /// the current `(committed_txg, root_bp)` was already held); no TXG commit
    /// or additional hold occurred, and a `WS05`-compliant `Skipped` `SnapAck`
    /// was emitted.
    Skipped {
        /// Structured `hv_abi` acknowledgment record (`txg = 0`, `hold_id = 0`, `root_blkptr = [0; 64]`).
        ack: SnapAck,
        /// Exact 128-byte little-endian wire encoding of [`Self::Skipped::ack`].
        wire: [u8; SNAP_ACK_LEN],
    },
}

impl CheckpointAck {
    /// Returns the structured `hv_abi` [`SnapAck`] record.
    #[inline]
    pub const fn ack(&self) -> &SnapAck {
        match self {
            Self::Committed { ack, .. } | Self::Skipped { ack, .. } => ack,
        }
    }

    /// Returns the exact 128-byte little-endian wire encoding of the [`SnapAck`].
    #[inline]
    pub const fn wire_bytes(&self) -> &[u8; SNAP_ACK_LEN] {
        match self {
            Self::Committed { wire, .. } | Self::Skipped { wire, .. } => wire,
        }
    }

    /// Returns `true` if this doorbell was acknowledged as `Skipped`.
    #[inline]
    pub const fn is_skipped(&self) -> bool {
        matches!(self, Self::Skipped { .. })
    }

    /// Returns any [`hv_abi::snap_ctrl::SnapRevoke`] notices emitted alongside
    /// this acknowledgment.
    #[inline]
    pub fn revocations(&self) -> &[hv_abi::snap_ctrl::SnapRevoke] {
        match self {
            Self::Committed { revocations, .. } => revocations.as_slice(),
            Self::Skipped { .. } => &[],
        }
    }
}

/// Outcome of applying a validated [`SnapRelease`] record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SnapReleaseApplied {
    /// Matching active hold was released and its blocks re-entered the release path.
    Released {
        /// Outcome reported by Partition 0.
        outcome: SnapReleaseOutcome,
        /// Per-hold release accounting from [`SendHoldTable::release_hold`].
        summary: HoldReleaseSummary,
    },
    /// Valid wire record referenced a `hold_id` that is not active (stale,
    /// duplicate, or already revoked); no pool or hold state changed.
    IgnoredUnknownHold {
        /// Outcome reported by Partition 0.
        outcome: SnapReleaseOutcome,
        /// Unmatched hold identifier.
        hold_id: u64,
    },
}

/// Outcome of reading a single slot from a snapshot control ring.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RingRead<T> {
    /// Slot decoded cleanly.
    Record(T),
    /// Slot bytes were malformed; the consumer cursor was still advanced past
    /// this slot so a single corrupt entry cannot wedge the ring.
    CorruptSlot(SnapCtrlError),
}

/// Summary returned by [`CheckpointStep::handle_doorbell`] and
/// [`crate::fs::SnapFs::handle_snap_doorbell`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoorbellResult {
    /// Applied (or ignored stale/duplicate) `SnapRelease` entries drained from
    /// `SNAP_CTRL_P2G_DATA` before evaluating any checkpoint tick.
    pub releases: Vec<SnapReleaseApplied>,
    /// Decode errors encountered while draining malformed P2G slots (cursor
    /// advanced past each so the ring stays live).
    pub decode_errors: Vec<SnapCtrlError>,
    /// Emitted `SnapAck` (present only when `checkpoint_tick == true`).
    pub ack: Option<CheckpointAck>,
}

/// Decoded record stored in a 128-byte `SNAP_CTRL_G2P_RING` slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum G2pRecord {
    /// 128-byte `SnapAck` record (`tag = 0x01`).
    Ack(SnapAck),
    /// 32-byte `SnapRevoke` record (`tag = 0x03`), zero-padded to 128 bytes.
    Revoke(hv_abi::snap_ctrl::SnapRevoke),
}

/// Guest-side checkpoint coordinator combining [`SendHoldTable`] (`FS20`/`FS21`)
/// and [`ReleaseTracker`] (`FS12`) with `hv-abi` wire codecs (`WS05`).
///
/// Intentionally does not implement `Clone` so active hold state cannot be
/// accidentally duplicated.
#[derive(Debug)]
pub struct CheckpointStep {
    lineage_id: [u8; SNAP_LINEAGE_ID_LEN],
    holds: SendHoldTable,
    tracker: ReleaseTracker,
    try_lz4: bool,
    pending_revokes: Vec<hv_abi::snap_ctrl::SnapRevoke>,
}

impl CheckpointStep {
    /// Creates a new [`CheckpointStep`] with explicit optional reserve cap and
    /// initial `durable_txg` (seeding `next_hold_id` via [`boot_hold_id_seed`]).
    pub fn new(
        lineage_id: [u8; SNAP_LINEAGE_ID_LEN],
        hold_reserve_blocks: Option<u64>,
        durable_txg: Txg,
        try_lz4: bool,
    ) -> Self {
        let mut holds = match hold_reserve_blocks {
            Some(cap) => SendHoldTable::with_hold_reserve_blocks(cap),
            None => SendHoldTable::new(),
        };
        let seed = boot_hold_id_seed(durable_txg);
        let _ = holds.seed_next_hold_id(seed);
        Self {
            lineage_id,
            holds,
            tracker: ReleaseTracker::with_durable_txg(durable_txg),
            try_lz4,
            pending_revokes: Vec::new(),
        }
    }

    /// Creates a [`CheckpointStep`] initialized for `pool` using the default
    /// 10%-of-data-region `hold_reserve_blocks` cap and a `committed_txg`-seeded
    /// `next_hold_id` via [`boot_hold_id_seed`].
    ///
    /// See [`boot_hold_id_seed`] for the same-TXG clean-hold caveat.
    pub fn for_pool(lineage_id: [u8; SNAP_LINEAGE_ID_LEN], pool: &Pool, try_lz4: bool) -> Self {
        let mut holds = SendHoldTable::for_layout(pool.layout());
        let _ = holds.seed_next_hold_id(boot_hold_id_seed(pool.committed_txg()));
        Self {
            lineage_id,
            holds,
            tracker: ReleaseTracker::with_durable_txg(pool.committed_txg()),
            try_lz4,
            pending_revokes: Vec::new(),
        }
    }

    /// Creates a [`CheckpointStep`] initialized for `pool` using the default
    /// 10%-of-data-region reserve cap and a caller-supplied per-boot `u32`
    /// epoch/nonce via [`boot_hold_id_seed_with_nonce`].
    pub fn for_pool_with_nonce(
        lineage_id: [u8; SNAP_LINEAGE_ID_LEN],
        pool: &Pool,
        boot_nonce: u32,
        try_lz4: bool,
    ) -> Self {
        let mut holds = SendHoldTable::for_layout(pool.layout());
        let _ = holds.seed_next_hold_id(boot_hold_id_seed_with_nonce(boot_nonce));
        Self {
            lineage_id,
            holds,
            tracker: ReleaseTracker::with_durable_txg(pool.committed_txg()),
            try_lz4,
            pending_revokes: Vec::new(),
        }
    }

    /// Creates a [`CheckpointStep`] initialized for `pool` with an explicit
    /// `hold_reserve_blocks` cap (for example, from `BootInfo::hold_reserve_blocks`)
    /// and a `committed_txg`-seeded `next_hold_id`.
    pub fn with_hold_reserve(
        lineage_id: [u8; SNAP_LINEAGE_ID_LEN],
        hold_reserve_blocks: u64,
        pool: &Pool,
        try_lz4: bool,
    ) -> Self {
        let mut holds = SendHoldTable::with_hold_reserve_blocks(hold_reserve_blocks);
        let _ = holds.seed_next_hold_id(boot_hold_id_seed(pool.committed_txg()));
        Self {
            lineage_id,
            holds,
            tracker: ReleaseTracker::with_durable_txg(pool.committed_txg()),
            try_lz4,
            pending_revokes: Vec::new(),
        }
    }

    /// Creates a [`CheckpointStep`] initialized for `pool` with an explicit
    /// `hold_reserve_blocks` cap and caller-supplied non-zero `hold_id_seed`
    /// (for example, derived from a monotonic boot epoch or CSPRNG nonce).
    pub fn with_hold_id_seed(
        lineage_id: [u8; SNAP_LINEAGE_ID_LEN],
        hold_reserve_blocks: u64,
        pool: &Pool,
        hold_id_seed: u64,
        try_lz4: bool,
    ) -> Result<Self, HoldError> {
        let mut holds = SendHoldTable::with_hold_reserve_blocks(hold_reserve_blocks);
        holds.seed_next_hold_id(hold_id_seed)?;
        Ok(Self {
            lineage_id,
            holds,
            tracker: ReleaseTracker::with_durable_txg(pool.committed_txg()),
            try_lz4,
            pending_revokes: Vec::new(),
        })
    }

    /// Returns the guest lineage identifier placed in emitted [`SnapAck`] records.
    #[inline]
    pub const fn lineage_id(&self) -> &[u8; SNAP_LINEAGE_ID_LEN] {
        &self.lineage_id
    }

    /// Returns an immutable reference to the active [`SendHoldTable`].
    #[inline]
    pub const fn holds(&self) -> &SendHoldTable {
        &self.holds
    }

    /// Returns an immutable reference to the paired [`ReleaseTracker`].
    #[inline]
    pub const fn tracker(&self) -> &ReleaseTracker {
        &self.tracker
    }

    /// Returns whether LZ4 compression is attempted when committing TXGs.
    #[inline]
    pub const fn try_lz4(&self) -> bool {
        self.try_lz4
    }

    /// Configures whether LZ4 compression is attempted when committing TXGs.
    #[inline]
    pub fn set_try_lz4(&mut self, try_lz4: bool) {
        self.try_lz4 = try_lz4;
    }

    /// Drains any [`hv_abi::snap_ctrl::SnapRevoke`] notices buffered from
    /// non-doorbell commits (such as `SnapFs::fsync`/`sync`) or a failed
    /// `NoSpace` retry after hold revocation.
    pub fn take_pending_revokes(&mut self) -> Vec<hv_abi::snap_ctrl::SnapRevoke> {
        core::mem::take(&mut self.pending_revokes)
    }

    /// Routes prior-TXG freed blocks from any durable [`TxgCommitResult`]
    /// (doorbell or non-doorbell `fsync`/`sync`) through active send holds,
    /// drains unprotected frees up to `commit.committed_txg`, and enforces
    /// `hold_reserve_blocks` (§6.3 step 4).
    ///
    /// Returns any wire-format `SnapRevoke` (`ReserveExceeded`) notices emitted.
    pub fn route_commit(
        &mut self,
        commit: &TxgCommitResult,
        pool: &mut Pool,
    ) -> Result<Vec<hv_abi::snap_ctrl::SnapRevoke>, CheckpointError> {
        let committed_txg = commit.committed_txg;
        let curr_txg = pool.curr_txg();
        let holds = &mut self.holds;
        let tracker = &mut self.tracker;
        let revokes =
            pool.with_allocator_mut(|allocator| -> Result<Vec<_>, CheckpointError> {
                for &bp in &commit.freed {
                    tracker.release_already_marked_with_hook(
                        bp,
                        committed_txg,
                        curr_txg,
                        allocator,
                        holds,
                    )?;
                }
                // Drain newly durable unheld frees *before* enforcing reserve cap so
                // any hold revoked below drains its `freeing_txg <= committed_txg`
                // blocks immediately back into `allocatable`.
                if committed_txg > tracker.durable_txg() {
                    tracker.drain_durable(committed_txg, allocator)?;
                }
                let report = holds.enforce_hold_reserve(0, curr_txg, tracker, allocator)?;
                Ok(report.revocations.into_iter().map(Into::into).collect())
            })??;
        Ok(revokes)
    }

    /// Reclaims holds oldest-to-newest with [`SnapRevokeReason::AllocatorPressure`]
    /// until at least one additional block is immediately allocatable or all
    /// holds are exhausted (§6.3 step 4). Used by both commit-path and
    /// `SnapFs` write-path `NoSpace` retry loops.
    pub(crate) fn reclaim_for_no_space(
        &mut self,
        pool: &mut Pool,
    ) -> Result<Vec<hv_abi::snap_ctrl::SnapRevoke>, CheckpointError> {
        let curr_txg = pool.curr_txg();
        let holds = &mut self.holds;
        let tracker = &mut self.tracker;
        let reclaim = pool.with_allocator_mut(|allocator| -> Result<_, CheckpointError> {
            let need = allocator.allocatable_blocks().saturating_add(1);
            Ok(holds.reclaim_for_allocation(
                AllocRequirement::Blocks(need),
                curr_txg,
                tracker,
                allocator,
            )?)
        })??;
        Ok(reclaim
            .revocations
            .into_iter()
            .map(hv_abi::snap_ctrl::SnapRevoke::from)
            .collect())
    }

    pub(crate) fn commit_txg_with_reclaim(
        &mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
        timestamp_ns: u64,
        try_lz4: bool,
        force: bool,
    ) -> Result<(TxgCommitResult, Vec<hv_abi::snap_ctrl::SnapRevoke>), CheckpointError> {
        let mut revokes = Vec::new();
        loop {
            match pool.commit_txg_for_checkpoint(
                io,
                timestamp_ns,
                try_lz4,
                force,
                &mut self.tracker,
                Some(&self.holds),
            ) {
                Ok(commit) => return Ok((commit, revokes)),
                Err(err) if err.is_no_space() && !self.holds.is_empty() => {
                    let newly_revoked = match self.reclaim_for_no_space(pool) {
                        Ok(r) => r,
                        Err(reclaim_err) => {
                            self.pending_revokes.extend(revokes);
                            return Err(reclaim_err);
                        }
                    };
                    if newly_revoked.is_empty() {
                        self.pending_revokes.extend(revokes);
                        return Err(CheckpointError::Txg(err));
                    }
                    revokes.extend(newly_revoked);
                }
                Err(err) => {
                    self.pending_revokes.extend(revokes);
                    return Err(CheckpointError::Txg(err));
                }
            }
        }
    }

    pub(crate) fn should_skip_before_commit(
        &self,
        pool: &Pool,
        force: bool,
    ) -> Result<bool, CheckpointError> {
        if self.holds.active_hold_count() >= MAX_SEND_HOLDS {
            return Ok(true);
        }
        if !force && !pool.is_dirty() {
            if let Some(ub) = pool.last_uberblock() {
                if self
                    .holds
                    .holds()
                    .iter()
                    .any(|h| h.hold_txg() == ub.txg && h.root_bp() == ub.root_bp)
                {
                    return Ok(true);
                }
            } else {
                return Err(CheckpointError::NoCommittedUberblock);
            }
        }
        Ok(false)
    }

    pub(crate) fn commit_and_hold(
        &mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
        timestamp_ns: u64,
        try_lz4: bool,
        force: bool,
    ) -> Result<CheckpointAck, CheckpointError> {
        if pool.state() == VolumeState::Failed {
            return Err(CheckpointError::Txg(TxgError::VolumeFailed));
        }
        if self.should_skip_before_commit(pool, force)? {
            let ack = SnapAck::skipped(self.lineage_id);
            let wire = ack.encode()?;
            return Ok(CheckpointAck::Skipped { ack, wire });
        }

        // Pre-validate hold creation capacity and counter before Barrier #1.
        let target_txg_hint = if !force && !pool.is_dirty() {
            pool.committed_txg()
        } else {
            pool.curr_txg()
        };
        self.holds
            .can_create_hold(target_txg_hint, BlkPtr::hole())?;

        let (commit, mut revocations) =
            self.commit_txg_with_reclaim(pool, io, timestamp_ns, try_lz4, force)?;

        // Create the hold and encode `SnapAck` FIRST: guaranteed infallible after
        // pre-validation, and `hold_txg == committed_txg` is never `< freeing_txg`.
        let ub = commit
            .uberblock
            .as_ref()
            .ok_or(CheckpointError::NoCommittedUberblock)?;
        let committed_txg = commit.committed_txg;
        let root_bp = ub.root_bp;
        let root_bytes = root_bp.to_bytes()?;
        let root_logical_blake3 = root_bp.logical_blake3;
        let hold_id = self.holds.create_hold(committed_txg, root_bp)?;
        let ack = SnapAck::committed(self.lineage_id, committed_txg.get(), hold_id, root_bytes);
        let wire = ack.encode()?;

        let reserve_revokes = self.route_commit(&commit, pool)?;
        revocations.extend(reserve_revokes);

        Ok(CheckpointAck::Committed {
            ack,
            wire,
            txg: committed_txg,
            hold_id,
            root_bp,
            root_logical_blake3,
            commit: Box::new(commit),
            revocations,
        })
    }

    /// Handles a bare-`Pool` `EV_SNAP_DOORBELL` checkpoint tick (§6.3 steps 1 & 3).
    ///
    /// **Note:** Callers writing through [`crate::fs::SnapFs`] with a live
    /// intent log MUST use [`crate::fs::SnapFs::checkpoint_for_send`] (or
    /// [`crate::fs::SnapFs::handle_snap_doorbell`]) instead so
    /// `IntentLogWriter::prepare_checkpoint` / `confirm_checkpoint` advance the
    /// log replay cursor atomically with the uberblock.
    pub fn on_snap_doorbell(
        &mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
        timestamp_ns: u64,
        force: bool,
    ) -> Result<CheckpointAck, CheckpointError> {
        let try_lz4 = self.try_lz4;
        self.commit_and_hold(pool, io, timestamp_ns, try_lz4, force)
    }

    /// Drains all pending `SnapRelease` entries from a **private copy** of
    /// `SNAP_CTRL_P2G_DATA` first, then runs [`Self::on_snap_doorbell`] only
    /// when `checkpoint_tick` is `true` (§6.3 step 2).
    ///
    /// Callers using [`crate::fs::SnapFs`] with a live intent log MUST use
    /// [`crate::fs::SnapFs::handle_snap_doorbell`] instead.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_doorbell(
        &mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
        p2g_data: &[u8],
        p2g_head: u32,
        p2g_tail: &mut u32,
        checkpoint_tick: bool,
        timestamp_ns: u64,
        force: bool,
    ) -> Result<DoorbellResult, CheckpointError> {
        let (releases, decode_errors) =
            self.drain_p2g_releases(pool, p2g_data, p2g_head, p2g_tail)?;
        let ack = if checkpoint_tick {
            Some(self.on_snap_doorbell(pool, io, timestamp_ns, force)?)
        } else {
            None
        };
        Ok(DoorbellResult {
            releases,
            decode_errors,
            ack,
        })
    }

    pub(crate) fn drain_p2g_releases(
        &mut self,
        pool: &mut Pool,
        p2g_data: &[u8],
        p2g_head: u32,
        p2g_tail: &mut u32,
    ) -> Result<(Vec<SnapReleaseApplied>, Vec<SnapCtrlError>), CheckpointError> {
        let mut releases = Vec::new();
        let mut decode_errors = Vec::new();
        while *p2g_tail != p2g_head {
            let (read, next_tail) = read_p2g_slot(p2g_data, p2g_head, *p2g_tail)?;
            *p2g_tail = next_tail;
            match read {
                RingRead::Record(release) => {
                    releases.push(self.apply_snap_release(release, pool)?);
                }
                RingRead::CorruptSlot(err) => {
                    decode_errors.push(err);
                }
            }
        }
        Ok((releases, decode_errors))
    }

    /// Cancels an active hold in-process (for example, when a caller could not
    /// reserve a G2P ring slot and needs to back out without synthesizing a
    /// `SnapRelease`).
    pub fn cancel_hold(
        &mut self,
        hold_id: u64,
        pool: &mut Pool,
    ) -> Result<SnapReleaseApplied, CheckpointError> {
        self.apply_snap_release(
            SnapRelease {
                outcome: SnapReleaseOutcome::Cancelled,
                hold_id,
            },
            pool,
        )
    }

    /// Applies an already-decoded [`SnapRelease`] record (§6.3 step 2).
    ///
    /// Releases the matching hold and drains newly unheld `HeldForSend` blocks
    /// back through [`ReleaseTracker::release_already_marked_with_hook`]. Valid
    /// records targeting an unknown, stale, duplicate, or already-revoked
    /// `hold_id` return [`SnapReleaseApplied::IgnoredUnknownHold`] without
    /// mutating state.
    pub fn apply_snap_release(
        &mut self,
        release: SnapRelease,
        pool: &mut Pool,
    ) -> Result<SnapReleaseApplied, CheckpointError> {
        let curr_txg = pool.curr_txg();
        let holds = &mut self.holds;
        let tracker = &mut self.tracker;
        let res = pool.with_allocator_mut(|allocator| {
            holds.release_hold(release.hold_id, curr_txg, tracker, allocator)
        })?;
        match res {
            Ok(summary) => Ok(SnapReleaseApplied::Released {
                outcome: release.outcome,
                summary,
            }),
            Err(HoldError::UnknownHold { hold_id }) => Ok(SnapReleaseApplied::IgnoredUnknownHold {
                outcome: release.outcome,
                hold_id,
            }),
            Err(err) => Err(CheckpointError::Hold(err)),
        }
    }

    /// Decodes a raw wire-format [`SnapRelease`] and applies it via
    /// [`Self::apply_snap_release`].
    ///
    /// Malformed records (wrong length, bad tag, unknown outcome byte, or
    /// nonzero reserved bytes) return [`CheckpointError::Codec`] without
    /// mutating hold or pool state.
    pub fn apply_snap_release_bytes(
        &mut self,
        raw: &[u8],
        pool: &mut Pool,
    ) -> Result<SnapReleaseApplied, CheckpointError> {
        let release = SnapRelease::decode(raw)?;
        self.apply_snap_release(release, pool)
    }

    /// Releases every active hold in-process oldest-to-newest through
    /// [`ReleaseTracker`] and `pool`'s allocator, returning wire-format
    /// `hv_abi::snap_ctrl::SnapRevoke` (`Restart`) notices with zero leaked
    /// blocks.
    pub fn drop_all_on_restart(
        &mut self,
        pool: &mut Pool,
    ) -> Result<Vec<hv_abi::snap_ctrl::SnapRevoke>, CheckpointError> {
        let hold_ids: Vec<u64> = self.holds.holds().iter().map(|h| h.hold_id()).collect();
        let curr_txg = pool.curr_txg();
        let holds = &mut self.holds;
        let tracker = &mut self.tracker;
        let revokes =
            pool.with_allocator_mut(|allocator| -> Result<Vec<_>, CheckpointError> {
                let mut out = Vec::with_capacity(hold_ids.len());
                for hold_id in hold_ids {
                    holds.release_hold(hold_id, curr_txg, tracker, allocator)?;
                    out.push(hv_abi::snap_ctrl::SnapRevoke {
                        reason: hv_abi::snap_ctrl::SnapRevokeReason::Restart,
                        hold_id,
                    });
                }
                Ok(out)
            })??;
        Ok(revokes)
    }

    /// Discards all volatile holds immediately **without** releasing their
    /// blocks in-process.
    ///
    /// **Only valid immediately before dropping `Pool`** (true guest restart
    /// per §6.3 step 5), where reopening from the on-disk `alloc_tree` recovers
    /// held blocks cleanly as `allocatable`. For in-process teardown, use
    /// [`Self::drop_all_on_restart`].
    pub fn drop_all_before_pool_drop(&mut self) -> Vec<hv_abi::snap_ctrl::SnapRevoke> {
        self.holds
            .drop_all_with_revokes()
            .into_iter()
            .map(Into::into)
            .collect()
    }
}

/// Encodes a [`SnapAck`] into a 128-byte `SNAP_CTRL_G2P_RING` slot.
pub fn encode_g2p_ack_slot(
    ack: &SnapAck,
    slot: &mut [u8; SNAP_CTRL_G2P_SLOT_SIZE],
) -> Result<(), SnapCtrlError> {
    let encoded = ack.encode()?;
    slot.copy_from_slice(&encoded);
    Ok(())
}

/// Encodes a [`hv_abi::snap_ctrl::SnapRevoke`] into a 128-byte
/// `SNAP_CTRL_G2P_RING` slot, zero-padding bytes `[32..128]`.
pub fn encode_g2p_revoke_slot(
    revoke: &hv_abi::snap_ctrl::SnapRevoke,
    slot: &mut [u8; SNAP_CTRL_G2P_SLOT_SIZE],
) {
    slot.fill(0);
    slot[..HV_SNAP_REVOKE_LEN].copy_from_slice(&revoke.encode());
}

/// Encodes a [`G2pRecord`] into a 128-byte `SNAP_CTRL_G2P_RING` slot.
pub fn encode_g2p_slot(
    record: &G2pRecord,
    slot: &mut [u8; SNAP_CTRL_G2P_SLOT_SIZE],
) -> Result<(), SnapCtrlError> {
    match record {
        G2pRecord::Ack(ack) => encode_g2p_ack_slot(ack, slot),
        G2pRecord::Revoke(revoke) => {
            encode_g2p_revoke_slot(revoke, slot);
            Ok(())
        }
    }
}

/// Decodes a 128-byte `SNAP_CTRL_G2P_RING` slot into a [`G2pRecord`].
///
/// Rejects wrong slot length, unknown tags, malformed payloads, and nonzero
/// padding bytes `[32..128]` on `SnapRevoke` slots. (On an unknown tag,
/// `SnapCtrlError::InvalidTag::expected` reports `SNAP_ACK_TAG` because
/// `hv-abi`'s error type carries a single `expected: u8`; both `SNAP_ACK_TAG`
/// and `SNAP_REVOKE_TAG` are accepted.)
pub fn decode_g2p_slot(slot: &[u8]) -> Result<G2pRecord, SnapCtrlError> {
    if slot.len() != SNAP_CTRL_G2P_SLOT_SIZE {
        return Err(SnapCtrlError::InvalidLen {
            expected: SNAP_CTRL_G2P_SLOT_SIZE,
            actual: slot.len(),
        });
    }
    match slot[0] {
        SNAP_ACK_TAG => Ok(G2pRecord::Ack(SnapAck::decode(slot)?)),
        HV_SNAP_REVOKE_TAG => {
            let revoke = hv_abi::snap_ctrl::SnapRevoke::decode(&slot[..HV_SNAP_REVOKE_LEN])?;
            if slot[HV_SNAP_REVOKE_LEN..].iter().any(|&b| b != 0) {
                return Err(SnapCtrlError::NonZeroReserved);
            }
            Ok(G2pRecord::Revoke(revoke))
        }
        other => Err(SnapCtrlError::InvalidTag {
            expected: SNAP_ACK_TAG,
            actual: other,
        }),
    }
}

/// Returns `true` if `SNAP_CTRL_G2P_RING` has no free slots.
#[inline]
pub const fn g2p_ring_is_full(head: u32, tail: u32) -> bool {
    head.wrapping_sub(tail) >= SNAP_CTRL_G2P_SLOTS as u32
}

/// Returns `true` if `SNAP_CTRL_P2G_RING` has no free slots.
#[inline]
pub const fn p2g_ring_is_full(head: u32, tail: u32) -> bool {
    head.wrapping_sub(tail) >= SNAP_CTRL_P2G_SLOTS as u32
}

/// Returns the number of free slots remaining in `SNAP_CTRL_G2P_RING` (`0` when
/// full or corrupt).
#[inline]
pub const fn g2p_free_slots(head: u32, tail: u32) -> usize {
    let used = head.wrapping_sub(tail) as usize;
    SNAP_CTRL_G2P_SLOTS.saturating_sub(used)
}

/// Writes `record` into a **private copy** of `SNAP_CTRL_G2P_DATA` at wrapping
/// index `head`, returning `(arena_dma_off, next_head)`.
///
/// `arena_dma_off` is the exact `u32` offset from the start of
/// `[STATIC_DMA_ARENA]` (directly usable as `HvCall::SnapCommitAck { ack_dma_off }`).
/// Rejects over-occupied cursors (`head.wrapping_sub(tail) > SLOTS`) with
/// [`CheckpointError::RingCorrupt`].
pub fn write_g2p_slot(
    g2p_data: &mut [u8],
    head: u32,
    tail: u32,
    record: &G2pRecord,
) -> Result<(u32, u32), CheckpointError> {
    if g2p_data.len() < SNAP_CTRL_G2P_DATA_LEN {
        return Err(CheckpointError::RingBufferTooSmall {
            expected: SNAP_CTRL_G2P_DATA_LEN,
            actual: g2p_data.len(),
        });
    }
    let used = head.wrapping_sub(tail);
    if used > SNAP_CTRL_G2P_SLOTS as u32 {
        return Err(CheckpointError::RingCorrupt);
    }
    if used == SNAP_CTRL_G2P_SLOTS as u32 {
        return Err(CheckpointError::RingFull);
    }
    let rel = ((head as usize) & (SNAP_CTRL_G2P_SLOTS - 1)) * SNAP_CTRL_G2P_SLOT_SIZE;
    let mut encoded = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
    encode_g2p_slot(record, &mut encoded)?;
    g2p_data[rel..rel + SNAP_CTRL_G2P_SLOT_SIZE].copy_from_slice(&encoded);
    Ok((snap_ctrl_g2p_slot_offset(head) as u32, head.wrapping_add(1)))
}

/// Reads a [`G2pRecord`] from a **private copy** of `SNAP_CTRL_G2P_DATA` at
/// wrapping index `tail`, returning `(RingRead<G2pRecord>, next_tail)` (§3.2).
///
/// Rejects over-occupied cursors (`head.wrapping_sub(tail) > SLOTS`) with
/// [`CheckpointError::RingCorrupt`]. On malformed slot bytes, returns
/// [`RingRead::CorruptSlot`] together with the advanced `next_tail` so a single
/// corrupt entry cannot wedge the consumer.
pub fn read_g2p_slot(
    g2p_data: &[u8],
    head: u32,
    tail: u32,
) -> Result<(RingRead<G2pRecord>, u32), CheckpointError> {
    if g2p_data.len() < SNAP_CTRL_G2P_DATA_LEN {
        return Err(CheckpointError::RingBufferTooSmall {
            expected: SNAP_CTRL_G2P_DATA_LEN,
            actual: g2p_data.len(),
        });
    }
    let used = head.wrapping_sub(tail);
    if used > SNAP_CTRL_G2P_SLOTS as u32 {
        return Err(CheckpointError::RingCorrupt);
    }
    if used == 0 {
        return Err(CheckpointError::RingEmpty);
    }
    let rel = ((tail as usize) & (SNAP_CTRL_G2P_SLOTS - 1)) * SNAP_CTRL_G2P_SLOT_SIZE;
    let outcome = match decode_g2p_slot(&g2p_data[rel..rel + SNAP_CTRL_G2P_SLOT_SIZE]) {
        Ok(record) => RingRead::Record(record),
        Err(err) => RingRead::CorruptSlot(err),
    };
    Ok((outcome, tail.wrapping_add(1)))
}

/// Writes a [`SnapRelease`] into a **private copy** of `SNAP_CTRL_P2G_DATA` at
/// wrapping index `head`, returning `(arena_dma_off, next_head)`.
///
/// Rejects over-occupied cursors (`head.wrapping_sub(tail) > SLOTS`) with
/// [`CheckpointError::RingCorrupt`].
pub fn write_p2g_slot(
    p2g_data: &mut [u8],
    head: u32,
    tail: u32,
    release: &SnapRelease,
) -> Result<(u32, u32), CheckpointError> {
    if p2g_data.len() < SNAP_CTRL_P2G_DATA_LEN {
        return Err(CheckpointError::RingBufferTooSmall {
            expected: SNAP_CTRL_P2G_DATA_LEN,
            actual: p2g_data.len(),
        });
    }
    let used = head.wrapping_sub(tail);
    if used > SNAP_CTRL_P2G_SLOTS as u32 {
        return Err(CheckpointError::RingCorrupt);
    }
    if used == SNAP_CTRL_P2G_SLOTS as u32 {
        return Err(CheckpointError::RingFull);
    }
    let rel = ((head as usize) & (SNAP_CTRL_P2G_SLOTS - 1)) * SNAP_CTRL_P2G_SLOT_SIZE;
    let encoded = release.encode();
    p2g_data[rel..rel + SNAP_CTRL_P2G_SLOT_SIZE].copy_from_slice(&encoded);
    Ok((snap_ctrl_p2g_slot_offset(head) as u32, head.wrapping_add(1)))
}

/// Reads a [`SnapRelease`] from a **private copy** of `SNAP_CTRL_P2G_DATA` at
/// wrapping index `tail`, returning `(RingRead<SnapRelease>, next_tail)` (§3.2).
///
/// Rejects over-occupied cursors (`head.wrapping_sub(tail) > SLOTS`) with
/// [`CheckpointError::RingCorrupt`]. On malformed slot bytes, returns
/// [`RingRead::CorruptSlot`] together with the advanced `next_tail` so a single
/// corrupt entry cannot wedge the consumer.
pub fn read_p2g_slot(
    p2g_data: &[u8],
    head: u32,
    tail: u32,
) -> Result<(RingRead<SnapRelease>, u32), CheckpointError> {
    if p2g_data.len() < SNAP_CTRL_P2G_DATA_LEN {
        return Err(CheckpointError::RingBufferTooSmall {
            expected: SNAP_CTRL_P2G_DATA_LEN,
            actual: p2g_data.len(),
        });
    }
    let used = head.wrapping_sub(tail);
    if used > SNAP_CTRL_P2G_SLOTS as u32 {
        return Err(CheckpointError::RingCorrupt);
    }
    if used == 0 {
        return Err(CheckpointError::RingEmpty);
    }
    let rel = ((tail as usize) & (SNAP_CTRL_P2G_SLOTS - 1)) * SNAP_CTRL_P2G_SLOT_SIZE;
    let outcome = match SnapRelease::decode(&p2g_data[rel..rel + SNAP_CTRL_P2G_SLOT_SIZE]) {
        Ok(release) => RingRead::Record(release),
        Err(err) => RingRead::CorruptSlot(err),
    };
    Ok((outcome, tail.wrapping_add(1)))
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use hv_abi::arena::{SNAP_CTRL_G2P_DATA, SNAP_CTRL_P2G_DATA};
    use hv_abi::snap_ctrl::{SnapAckStatus, SNAP_RELEASE_TAG};

    use super::*;
    use crate::block_io::validate_block_range;
    use crate::fs::{CreateAttrs, FsOps, SnapFs};
    use crate::types::{BlockId, BlockIoError, BLOCK_SIZE};
    use crate::uberblock::{ObjectType, PoolLayout};

    #[derive(Clone)]
    struct MemBlockIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        fail_write_at: Option<usize>,
        fail_flush_at: Option<usize>,
        writes: usize,
        flushes: usize,
    }

    impl MemBlockIo {
        fn new(num_blocks: usize) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; num_blocks],
                fail_write_at: None,
                fail_flush_at: None,
                writes: 0,
                flushes: 0,
            }
        }
    }

    impl BlockIo for MemBlockIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            for i in 0..count {
                let dst = &mut buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE];
                dst.copy_from_slice(&self.blocks[start.get() as usize + i]);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let call = self.writes;
            self.writes += 1;
            if self.fail_write_at == Some(call) {
                return Err(BlockIoError::IoError);
            }
            for i in 0..count {
                let src = &buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE];
                self.blocks[start.get() as usize + i].copy_from_slice(src);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            let call = self.flushes;
            self.flushes += 1;
            if self.fail_flush_at == Some(call) {
                return Err(BlockIoError::IoError);
            }
            Ok(())
        }
    }

    fn test_layout() -> PoolLayout {
        PoolLayout::new(256, 8).unwrap()
    }

    fn test_lineage() -> [u8; SNAP_LINEAGE_ID_LEN] {
        [
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED,
            0xFE, 0x0F,
        ]
    }

    fn new_pool_and_step() -> (Pool, MemBlockIo, CheckpointStep) {
        let layout = test_layout();
        let io = MemBlockIo::new(layout.total_blocks() as usize);
        let pool = Pool::new_empty(layout, [0x42; 32], 16).unwrap();
        let step = CheckpointStep::for_pool(test_lineage(), &pool, false);
        (pool, io, step)
    }

    #[test]
    fn snap_revoke_parity_between_fs21_and_hv_abi() {
        for (fs_reason, hv_reason, code) in [
            (
                SnapRevokeReason::ReserveExceeded,
                hv_abi::snap_ctrl::SnapRevokeReason::ReserveExceeded,
                0u8,
            ),
            (
                SnapRevokeReason::AllocatorPressure,
                hv_abi::snap_ctrl::SnapRevokeReason::AllocatorPressure,
                1u8,
            ),
            (
                SnapRevokeReason::Restart,
                hv_abi::snap_ctrl::SnapRevokeReason::Restart,
                2u8,
            ),
        ] {
            let conv_hv: hv_abi::snap_ctrl::SnapRevokeReason = fs_reason.into();
            let conv_fs: SnapRevokeReason = hv_reason.into();
            assert_eq!(conv_hv, hv_reason);
            assert_eq!(conv_fs, fs_reason);
            assert_eq!(fs_reason.as_u8(), code);
            assert_eq!(hv_reason as u8, code);

            let hold_id = 0x0123_4567_89AB_CDEFu64;
            let fs_rec = SnapRevoke::new(fs_reason, hold_id);
            let hv_rec: hv_abi::snap_ctrl::SnapRevoke = fs_rec.into();
            assert_eq!(hv_rec.reason, hv_reason);
            assert_eq!(hv_rec.hold_id, hold_id);
            assert_eq!(SnapRevoke::from(hv_rec), fs_rec);

            let fs_bytes = fs_rec.encode();
            let hv_bytes = hv_rec.encode();
            assert_eq!(fs_bytes, hv_bytes);
            assert_eq!(hv_abi::snap_ctrl::SnapRevoke::decode(&fs_bytes), Ok(hv_rec));
        }
    }

    #[test]
    fn normal_doorbells_commit_place_two_holds_and_skip_third() {
        let (mut pool, mut io, mut step) = new_pool_and_step();

        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 100)
            .unwrap();
        let data1 = [0xAAu8; BLOCK_SIZE];
        pool.write_object_block(&mut io, file, 0, &data1, Some(BLOCK_SIZE as u64), false)
            .unwrap();

        let ack1 = step
            .on_snap_doorbell(&mut pool, &mut io, 1_000, false)
            .unwrap();
        let (h1, txg1, root1) = match &ack1 {
            CheckpointAck::Committed {
                ack,
                wire,
                txg,
                hold_id,
                root_bp,
                root_logical_blake3,
                commit,
                revocations,
            } => {
                assert!(commit.wrote_uberblock);
                assert!(revocations.is_empty());
                assert_eq!(*txg, Txg::new(1));
                assert_eq!(*hold_id, 1);
                assert_eq!(ack.status, SnapAckStatus::Committed);
                assert_eq!(ack.lineage_id, test_lineage());
                assert_eq!(ack.txg, 1);
                assert_eq!(ack.hold_id, 1);
                assert_eq!(&ack.root_blkptr, &root_bp.to_bytes().unwrap());
                assert_eq!(*root_logical_blake3, root_bp.logical_blake3);
                assert_eq!(SnapAck::decode(wire), Ok(*ack));
                assert_eq!(BlkPtr::decode(&ack.root_blkptr), Ok(*root_bp));
                (*hold_id, *txg, *root_bp)
            }
            CheckpointAck::Skipped { .. } => panic!("expected Committed ack"),
        };
        assert_eq!(step.holds().active_hold_count(), 1);
        assert_eq!(txg1, pool.committed_txg());
        assert!(!root1.is_hole());

        // Non-forced doorbell on the same clean root skips instead of burning hold #2.
        let clean_ack = step
            .on_snap_doorbell(&mut pool, &mut io, 1_500, false)
            .unwrap();
        assert!(clean_ack.is_skipped());
        assert_eq!(step.holds().active_hold_count(), 1);

        // Doorbell #2 after overwrite: old blocks must be held by h1.
        let data2 = [0xBBu8; BLOCK_SIZE];
        pool.write_object_block(&mut io, file, 0, &data2, None, false)
            .unwrap();
        let alloc_before_2 = pool.allocator().allocatable_blocks();

        let ack2 = step
            .on_snap_doorbell(&mut pool, &mut io, 2_000, false)
            .unwrap();
        let h2 = match &ack2 {
            CheckpointAck::Committed {
                ack,
                wire,
                txg,
                hold_id,
                root_bp,
                commit,
                ..
            } => {
                assert!(commit.wrote_uberblock);
                assert_eq!(*txg, Txg::new(2));
                assert_eq!(*hold_id, 2);
                assert_eq!(SnapAck::decode(wire), Ok(*ack));
                assert_eq!(BlkPtr::decode(&ack.root_blkptr), Ok(*root_bp));
                assert!(!commit.freed.is_empty());
                *hold_id
            }
            CheckpointAck::Skipped { .. } => panic!("expected Committed ack"),
        };
        assert_eq!(step.holds().active_hold_count(), 2);
        let retained_h1 = step.holds().hold_retained_blocks(h1).unwrap();
        assert!(
            retained_h1 > 0,
            "hold #1 must retain blocks overwritten in TXG 2"
        );
        assert!(pool.allocator().allocatable_blocks() <= alloc_before_2);

        // Doorbell #3 while two holds are active: emits Skipped with zero I/O.
        pool.write_object_block(&mut io, file, 0, &[0xCCu8; BLOCK_SIZE], None, false)
            .unwrap();
        let writes_before = io.writes;
        let flushes_before = io.flushes;
        let ack3 = step
            .on_snap_doorbell(&mut pool, &mut io, 3_000, false)
            .unwrap();
        assert!(ack3.is_skipped());
        let decoded3 = SnapAck::decode(ack3.wire_bytes()).unwrap();
        assert_eq!(decoded3, SnapAck::skipped(test_lineage()));
        assert_eq!(decoded3.txg, 0);
        assert_eq!(decoded3.hold_id, 0);
        assert_eq!(decoded3.root_blkptr, [0u8; SNAP_BLKPTR_LEN]);
        assert_eq!(pool.committed_txg(), Txg::new(2));
        assert_eq!(io.writes, writes_before);
        assert_eq!(io.flushes, flushes_before);
        assert_eq!(step.holds().active_hold_count(), 2);
        assert!(step.holds().get_hold(h1).is_some());
        assert!(step.holds().get_hold(h2).is_some());
    }

    #[test]
    fn snap_release_drains_held_blocks_and_unblocks_next_doorbell() {
        let (mut pool, mut io, mut step) = new_pool_and_step();

        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 10)
            .unwrap();
        pool.write_object_block(
            &mut io,
            file,
            0,
            &[0x11u8; BLOCK_SIZE],
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let CheckpointAck::Committed { hold_id: h1, .. } = step
            .on_snap_doorbell(&mut pool, &mut io, 100, false)
            .unwrap()
        else {
            panic!("expected hold 1");
        };

        pool.write_object_block(&mut io, file, 0, &[0x22u8; BLOCK_SIZE], None, false)
            .unwrap();
        let CheckpointAck::Committed { hold_id: h2, .. } = step
            .on_snap_doorbell(&mut pool, &mut io, 200, false)
            .unwrap()
        else {
            panic!("expected hold 2");
        };

        let retained_h1 = step.holds().hold_retained_blocks(h1).unwrap();
        assert!(retained_h1 > 0);
        let alloc_before = pool.allocator().allocatable_blocks();

        let rel_wire = SnapRelease {
            outcome: SnapReleaseOutcome::Staged,
            hold_id: h1,
        }
        .encode();
        let applied = step.apply_snap_release_bytes(&rel_wire, &mut pool).unwrap();
        match applied {
            SnapReleaseApplied::Released { outcome, summary } => {
                assert_eq!(outcome, SnapReleaseOutcome::Staged);
                assert_eq!(summary.hold_id, h1);
                assert_eq!(summary.released_blocks, retained_h1);
                assert_eq!(summary.drained_immediately, retained_h1);
            }
            SnapReleaseApplied::IgnoredUnknownHold { .. } => panic!("expected Released"),
        }
        assert_eq!(
            pool.allocator().allocatable_blocks(),
            alloc_before + retained_h1 as u64
        );
        assert_eq!(step.holds().active_hold_count(), 1);
        assert!(step.holds().get_hold(h2).is_some());

        pool.write_object_block(&mut io, file, 0, &[0x33u8; BLOCK_SIZE], None, false)
            .unwrap();
        let ack3 = step
            .on_snap_doorbell(&mut pool, &mut io, 300, false)
            .unwrap();
        match ack3 {
            CheckpointAck::Committed { hold_id, txg, .. } => {
                assert_eq!(hold_id, 3);
                assert_eq!(txg, Txg::new(3));
            }
            CheckpointAck::Skipped { .. } => panic!("expected hold 3 after release"),
        }
        assert_eq!(step.holds().active_hold_count(), 2);
    }

    #[test]
    fn reserve_overflow_revokes_oldest_hold_and_emits_snap_revoke() {
        let layout = test_layout();
        let mut io = MemBlockIo::new(layout.total_blocks() as usize);
        let mut pool = Pool::new_empty(layout, [0x42; 32], 16).unwrap();
        // Tight reserve cap so TXG 2's overwritten blocks force revoking hold #1.
        let mut step = CheckpointStep::with_hold_reserve(test_lineage(), 2, &pool, false);

        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 10)
            .unwrap();
        for blk in 0..4u64 {
            pool.write_object_block(
                &mut io,
                file,
                blk,
                &[(blk + 1) as u8; BLOCK_SIZE],
                Some((blk + 1) * BLOCK_SIZE as u64),
                false,
            )
            .unwrap();
        }
        let CheckpointAck::Committed { hold_id: h1, .. } = step
            .on_snap_doorbell(&mut pool, &mut io, 100, false)
            .unwrap()
        else {
            panic!("expected hold 1");
        };

        // Overwrite all 4 blocks -> exceeds reserve cap of 2 when TXG 2 commits.
        for blk in 0..4u64 {
            pool.write_object_block(
                &mut io,
                file,
                blk,
                &[(blk + 10) as u8; BLOCK_SIZE],
                None,
                false,
            )
            .unwrap();
        }
        let ack2 = step
            .on_snap_doorbell(&mut pool, &mut io, 200, false)
            .unwrap();
        match ack2 {
            CheckpointAck::Committed {
                hold_id: h2,
                revocations,
                ..
            } => {
                assert_eq!(
                    revocations,
                    vec![hv_abi::snap_ctrl::SnapRevoke {
                        reason: hv_abi::snap_ctrl::SnapRevokeReason::ReserveExceeded,
                        hold_id: h1,
                    }]
                );
                assert!(step.holds().get_hold(h1).is_none());
                assert!(step.holds().get_hold(h2).is_some());
                assert_eq!(step.holds().retained_blocks(), 0);
            }
            CheckpointAck::Skipped { .. } => panic!("expected Committed ack"),
        }
    }

    #[test]
    fn duplicate_unknown_and_malformed_snap_release_are_handled_safely() {
        let (mut pool, mut io, mut step) = new_pool_and_step();
        let CheckpointAck::Committed { hold_id: h1, .. } = step
            .on_snap_doorbell(&mut pool, &mut io, 100, false)
            .unwrap()
        else {
            panic!("expected hold 1");
        };

        let unknown_wire = SnapRelease {
            outcome: SnapReleaseOutcome::Cancelled,
            hold_id: 999,
        }
        .encode();
        assert_eq!(
            step.apply_snap_release_bytes(&unknown_wire, &mut pool),
            Ok(SnapReleaseApplied::IgnoredUnknownHold {
                outcome: SnapReleaseOutcome::Cancelled,
                hold_id: 999,
            })
        );
        assert_eq!(step.holds().active_hold_count(), 1);

        let rel_wire = SnapRelease {
            outcome: SnapReleaseOutcome::Staged,
            hold_id: h1,
        }
        .encode();
        assert!(matches!(
            step.apply_snap_release_bytes(&rel_wire, &mut pool),
            Ok(SnapReleaseApplied::Released { .. })
        ));

        assert_eq!(
            step.apply_snap_release_bytes(&rel_wire, &mut pool),
            Ok(SnapReleaseApplied::IgnoredUnknownHold {
                outcome: SnapReleaseOutcome::Staged,
                hold_id: h1,
            })
        );

        assert!(matches!(
            step.apply_snap_release_bytes(&rel_wire[..31], &mut pool),
            Err(CheckpointError::Codec(SnapCtrlError::InvalidLen { .. }))
        ));
        let mut bad_tag = rel_wire;
        bad_tag[0] = SNAP_ACK_TAG;
        assert!(matches!(
            step.apply_snap_release_bytes(&bad_tag, &mut pool),
            Err(CheckpointError::Codec(SnapCtrlError::InvalidTag { .. }))
        ));
        let mut bad_reserved = rel_wire;
        bad_reserved[20] = 1;
        assert_eq!(
            step.apply_snap_release_bytes(&bad_reserved, &mut pool),
            Err(CheckpointError::Codec(SnapCtrlError::NonZeroReserved))
        );
        let mut bad_outcome = rel_wire;
        bad_outcome[1] = 9;
        assert_eq!(
            step.apply_snap_release_bytes(&bad_outcome, &mut pool),
            Err(CheckpointError::Codec(SnapCtrlError::InvalidOutcome(9)))
        );
    }

    #[test]
    fn commit_io_and_flush_failures_poison_volume_without_hold_or_false_ack() {
        // Write failure during commit.
        {
            let (mut pool, mut io, mut step) = new_pool_and_step();
            let file = pool
                .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 10)
                .unwrap();
            pool.write_object_block(
                &mut io,
                file,
                0,
                &[0x55u8; BLOCK_SIZE],
                Some(BLOCK_SIZE as u64),
                false,
            )
            .unwrap();

            io.fail_write_at = Some(io.writes);
            let err = step
                .on_snap_doorbell(&mut pool, &mut io, 500, false)
                .unwrap_err();
            assert!(err.is_io_error());
            assert_eq!(pool.state(), VolumeState::Failed);
            assert_eq!(pool.committed_txg(), Txg::ZERO);
            assert_eq!(step.holds().active_hold_count(), 0);
        }

        // Flush failure at Barrier #1 and Barrier #2.
        for barrier in [0usize, 1usize] {
            let (mut pool, mut io, mut step) = new_pool_and_step();
            io.fail_flush_at = Some(barrier);
            let err = step
                .on_snap_doorbell(&mut pool, &mut io, 500, false)
                .unwrap_err();
            assert!(err.is_io_error());
            assert_eq!(pool.state(), VolumeState::Failed);
            assert_eq!(pool.committed_txg(), Txg::ZERO);
            assert_eq!(step.holds().active_hold_count(), 0);
            assert_eq!(
                step.on_snap_doorbell(&mut pool, &mut io, 600, false),
                Err(CheckpointError::Txg(TxgError::VolumeFailed))
            );
            let rel_wire = SnapRelease {
                outcome: SnapReleaseOutcome::Error,
                hold_id: 1,
            }
            .encode();
            assert_eq!(
                step.apply_snap_release_bytes(&rel_wire, &mut pool),
                Err(CheckpointError::Txg(TxgError::VolumeFailed))
            );
        }
    }

    #[test]
    fn restart_release_drains_in_process_and_boot_seed_rejects_stale_release() {
        let (mut pool, mut io, mut step) = new_pool_and_step();
        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 10)
            .unwrap();
        pool.write_object_block(
            &mut io,
            file,
            0,
            &[0xAAu8; BLOCK_SIZE],
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let CheckpointAck::Committed { hold_id: h1, .. } = step
            .on_snap_doorbell(&mut pool, &mut io, 100, false)
            .unwrap()
        else {
            panic!("expected h1");
        };
        pool.write_object_block(&mut io, file, 0, &[0xBBu8; BLOCK_SIZE], None, false)
            .unwrap();
        let CheckpointAck::Committed { hold_id: h2, .. } = step
            .on_snap_doorbell(&mut pool, &mut io, 200, false)
            .unwrap()
        else {
            panic!("expected h2");
        };

        let retained = step.holds().retained_blocks();
        assert!(retained > 0);
        let alloc_before = pool.allocator().allocatable_blocks();

        // In-process restart releases held blocks directly back into `allocatable`.
        let revokes = step.drop_all_on_restart(&mut pool).unwrap();
        assert_eq!(
            revokes,
            vec![
                hv_abi::snap_ctrl::SnapRevoke {
                    reason: hv_abi::snap_ctrl::SnapRevokeReason::Restart,
                    hold_id: h1,
                },
                hv_abi::snap_ctrl::SnapRevoke {
                    reason: hv_abi::snap_ctrl::SnapRevokeReason::Restart,
                    hold_id: h2,
                },
            ]
        );
        assert!(step.holds().is_empty());
        assert_eq!(
            pool.allocator().allocatable_blocks(),
            alloc_before + retained as u64
        );

        // Simulated reopen at committed_txg = 2: new step seeds hold IDs above TXG 1's IDs.
        let mut reopened_pool = Pool::open(&mut io, test_layout(), None, 16)
            .unwrap()
            .unwrap();
        let mut reopened_step = CheckpointStep::for_pool(test_lineage(), &reopened_pool, false);
        let CheckpointAck::Committed {
            hold_id: new_hold, ..
        } = reopened_step
            .on_snap_doorbell(&mut reopened_pool, &mut io, 300, true)
            .unwrap()
        else {
            panic!("expected new hold after reopen");
        };
        assert_eq!(new_hold, boot_hold_id_seed(Txg::new(2)));
        assert_ne!(new_hold, h1);

        // Stale pre-restart `SnapRelease { hold_id: h1 }` must be ignored cleanly.
        let stale = SnapRelease {
            outcome: SnapReleaseOutcome::Staged,
            hold_id: h1,
        };
        assert_eq!(
            reopened_step.apply_snap_release(stale, &mut reopened_pool),
            Ok(SnapReleaseApplied::IgnoredUnknownHold {
                outcome: SnapReleaseOutcome::Staged,
                hold_id: h1,
            })
        );
        assert!(reopened_step.holds().get_hold(new_hold).is_some());

        // `cancel_hold` cleanly releases a live hold without a synthetic P2G message.
        assert!(matches!(
            reopened_step.cancel_hold(new_hold, &mut reopened_pool),
            Ok(SnapReleaseApplied::Released {
                outcome: SnapReleaseOutcome::Cancelled,
                ..
            })
        ));
        assert!(reopened_step.holds().is_empty());
    }

    #[test]
    fn snapfs_checkpoint_for_send_advances_intent_log_and_routes_non_doorbell_commits() {
        let layout = PoolLayout::new(256, 32).unwrap();
        let io = MemBlockIo::new(layout.total_blocks() as usize);
        let mut fs = SnapFs::format(io, layout, [0x77; 32], 16, 100, false).unwrap();
        let step = CheckpointStep::for_pool(test_lineage(), fs.pool(), false);
        fs.attach_checkpoint_step(step);

        // Create + write + fsync (logged in intent log, no uberblock written).
        let root = fs.root();
        let attrs = CreateAttrs::new(0o100_644, 0, 0, 101);
        let file = fs.create(root, b"a", attrs).unwrap();
        fs.write(file, 0, &[0x11u8; BLOCK_SIZE], 102).unwrap();
        fs.fsync(file, 103).unwrap();

        // Further mutation before doorbell.
        fs.write(file, 0, &[0x22u8; BLOCK_SIZE], 104).unwrap();

        let ack1 = fs.checkpoint_for_send(105, false).unwrap();
        let h1 = match ack1 {
            CheckpointAck::Committed { hold_id, .. } => hold_id,
            CheckpointAck::Skipped { .. } => panic!("expected Committed ack"),
        };

        // Crash right after doorbell and reopen: must NOT fail with `AlreadyExists`
        // and must reflect the post-doorbell contents (`0x22`).
        let io_clone = fs.io().clone();
        let mut reopened = SnapFs::open(io_clone, layout, None, 16, false)
            .unwrap()
            .unwrap();
        let reopened_file = reopened.lookup_at(reopened.root(), b"a").unwrap();
        let mut buf = [0u8; BLOCK_SIZE];
        let n = reopened.read(reopened_file.handle, 0, &mut buf).unwrap();
        assert_eq!(n, BLOCK_SIZE);
        assert_eq!(buf, [0x22u8; BLOCK_SIZE]);

        // Non-doorbell `sync` while hold h1 is active must route freed blocks into h1
        // (instead of auto-draining them while Partition 0 streams).
        fs.write(file, 0, &[0x33u8; BLOCK_SIZE], 106).unwrap();
        fs.sync(107).unwrap();
        let retained = fs
            .checkpoint_step()
            .unwrap()
            .holds()
            .hold_retained_blocks(h1)
            .unwrap();
        assert!(
            retained > 0,
            "non-doorbell sync must retain overwritten blocks in active hold #1"
        );
    }

    #[test]
    fn nospace_during_commit_reclaims_hold_and_retries() {
        // Tiny 64-data-block pool so filling allocatable blocks while hold `b1`
        // pins prior blocks forces `NoSpace` during `commit_txg` and triggers
        // oldest-to-newest `AllocatorPressure` reclaim + retry.
        let layout = PoolLayout::new(64 + 64 + 4, 4).unwrap();
        let mut pool = Pool::new_empty(layout, [0x33; 32], 16).unwrap();
        let mut io = MemBlockIo::new(layout.total_blocks() as usize);
        let mut step = CheckpointStep::with_hold_reserve(test_lineage(), 64, &pool, false);
        let f = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 10)
            .unwrap();
        for blk in 0..10u64 {
            pool.write_object_block(
                &mut io,
                f,
                blk,
                &[(blk + 1) as u8; BLOCK_SIZE],
                Some((blk + 1) * BLOCK_SIZE as u64),
                false,
            )
            .unwrap();
        }
        let CheckpointAck::Committed { hold_id: b1, .. } = step
            .on_snap_doorbell(&mut pool, &mut io, 100, false)
            .unwrap()
        else {
            panic!("expected b1");
        };
        for blk in 0..10u64 {
            pool.write_object_block(
                &mut io,
                f,
                blk,
                &[(blk + 50) as u8; BLOCK_SIZE],
                None,
                false,
            )
            .unwrap();
        }
        // Push TXG 2 via non-doorbell commit + `route_commit` so hold b1 retains 10+
        // blocks and only 1 hold is active.
        let c2 = pool.commit_txg(&mut io, 200, false, false).unwrap();
        let _ = step.route_commit(&c2, &mut pool).unwrap();
        assert_eq!(step.holds().active_hold_count(), 1);
        assert!(step.holds().hold_retained_blocks(b1).unwrap() >= 10);

        // Consume remaining allocatable blocks down to 1 so `on_snap_doorbell`
        // hits `NoSpace` during commit (meta-dnode + ObjSetRoot + alloc_tree need > 1).
        let mut next_blk = 10u64;
        while pool.allocator().allocatable_blocks() > 1 {
            if pool
                .write_object_block(
                    &mut io,
                    f,
                    next_blk,
                    &[0x99u8; BLOCK_SIZE],
                    Some((next_blk + 1) * BLOCK_SIZE as u64),
                    false,
                )
                .is_err()
            {
                break;
            }
            next_blk += 1;
        }
        assert!(
            pool.allocator().allocatable_blocks() <= 2,
            "expected near-zero free blocks before doorbell"
        );

        // Doorbell commit hits `NoSpace`, revokes `b1` with `AllocatorPressure`,
        // retries, and succeeds.
        let ack = step
            .on_snap_doorbell(&mut pool, &mut io, 300, false)
            .unwrap();
        match ack {
            CheckpointAck::Committed { revocations, .. } => {
                assert_eq!(
                    revocations,
                    vec![hv_abi::snap_ctrl::SnapRevoke {
                        reason: hv_abi::snap_ctrl::SnapRevokeReason::AllocatorPressure,
                        hold_id: b1,
                    }]
                );
                assert!(step.holds().get_hold(b1).is_none());
            }
            CheckpointAck::Skipped { .. } => panic!("expected Committed after reclaim"),
        }
    }

    #[test]
    fn nospace_reclaim_loops_across_two_holds_on_non_doorbell_sync() {
        // Reproduces the exact 2-hold case: H1 holds only TXG 1's small 1-level
        // metadata (<= 3 blocks), while H2 holds >= 10 overwritten data blocks.
        // Dirtying 3 `meta_dnode` leaves makes `sync` require 6 blocks at commit
        // time, so revoking H1 alone still hits `NoSpace`; the loop must revoke
        // H2 and commit cleanly returning both `AllocatorPressure` notices.
        let layout = PoolLayout::new(64 + 128 + 32, 32).unwrap();
        let io = MemBlockIo::new(layout.total_blocks() as usize);
        let mut fs = SnapFs::format(io, layout, [0x55; 32], 16, 100, false).unwrap();
        let step = CheckpointStep::with_hold_reserve(test_lineage(), 128, fs.pool(), false);
        fs.attach_checkpoint_step(step);

        // Hold H1 on the freshly formatted 1-level pool (TXG 1).
        let CheckpointAck::Committed { hold_id: h1, .. } =
            fs.checkpoint_for_send(101, false).unwrap()
        else {
            panic!("expected h1");
        };

        let root = fs.root();
        let attrs = CreateAttrs::new(0o100_644, 0, 0, 102);
        let f = fs.create(root, b"f", attrs).unwrap();
        let big = [0x22u8; 10 * BLOCK_SIZE];
        fs.write(f, 0, &big, 103).unwrap();
        // Hold H2 on TXG 2 (also captures TXG 1's <= 3 metadata blocks into H1).
        let CheckpointAck::Committed { hold_id: h2, .. } =
            fs.checkpoint_for_send(104, false).unwrap()
        else {
            panic!("expected h2");
        };

        // Overwrite those 10 blocks so H2 retains >= 10 blocks, and create enough
        // empty files to grow `meta_dnode` to 3 leaves (`ObjectId` 3..=36).
        let big2 = [0x33u8; 10 * BLOCK_SIZE];
        fs.write(f, 0, &big2, 105).unwrap();
        for i in 0..34u8 {
            let name = [b'e', b'0' + (i / 10), b'0' + (i % 10)];
            fs.create(root, &name, attrs).unwrap();
        }
        fs.sync(106).unwrap();

        let h1_ret = fs
            .checkpoint_step()
            .unwrap()
            .holds()
            .hold_retained_blocks(h1)
            .unwrap();
        let h2_ret = fs
            .checkpoint_step()
            .unwrap()
            .holds()
            .hold_retained_blocks(h2)
            .unwrap();
        assert!(h1_ret <= 3, "expected tiny H1, got {h1_ret}");
        assert!(h2_ret >= 10, "expected large H2, got {h2_ret}");

        // Fill remaining allocatable blocks down to <= 1, then dirty all 3
        // `meta_dnode` leaves (`f` in leaf 0, `e15` in leaf 1, `e33` in leaf 2)
        // so commit needs 3 leaves + 1 indirect + 1 ObjSetRoot + 1 alloc_tree = 6
        // blocks (> `allocatable + h1_ret` <= 4).
        let e15 = fs.lookup_at(root, b"e15").unwrap().handle;
        let e33 = fs.lookup_at(root, b"e33").unwrap().handle;
        let mut off = 10 * BLOCK_SIZE as u64;
        while fs.pool().allocator().allocatable_blocks() > 0 {
            if fs.write(f, off, &[0x99u8; BLOCK_SIZE], 200).is_err() {
                break;
            }
            off += BLOCK_SIZE as u64;
        }
        assert!(
            fs.pool().allocator().allocatable_blocks() <= 1,
            "expected <= 1 allocatable block before sync, got {}",
            fs.pool().allocator().allocatable_blocks()
        );
        for (h, ts) in [(e15, 201), (e33, 202)] {
            fs.setattr(
                h,
                crate::fs::SetAttr {
                    mtime_ns: Some(ts),
                    ..Default::default()
                },
            )
            .unwrap();
        }

        // Non-doorbell `sync` hits NoSpace, revokes H1 (still NoSpace because
        // commit needs >= 4 blocks > `h1_ret`), loops to revoke H2, and commits.
        fs.sync(300).unwrap();
        let revokes = fs.take_pending_revokes();
        assert_eq!(
            revokes,
            vec![
                hv_abi::snap_ctrl::SnapRevoke {
                    reason: hv_abi::snap_ctrl::SnapRevokeReason::AllocatorPressure,
                    hold_id: h1,
                },
                hv_abi::snap_ctrl::SnapRevoke {
                    reason: hv_abi::snap_ctrl::SnapRevokeReason::AllocatorPressure,
                    hold_id: h2,
                },
            ]
        );
        assert!(fs.checkpoint_step().unwrap().holds().is_empty());
    }

    #[test]
    fn write_path_nospace_reclaims_hold_and_succeeds() {
        // Reproduces Fable P2-1: `fs.write` hits `NoSpace` while a hold pins
        // reclaimable blocks; `SnapFs::run_atomic` revokes the hold with
        // `AllocatorPressure`, buffers the `SnapRevoke`, and retries the write.
        let layout = PoolLayout::new(64 + 64 + 32, 32).unwrap();
        let io = MemBlockIo::new(layout.total_blocks() as usize);
        let mut fs = SnapFs::format(io, layout, [0x66; 32], 16, 100, false).unwrap();
        // Verify unattached calls report `StepNotAttached` (not `NoCommittedUberblock`).
        assert_eq!(
            fs.checkpoint_for_send(100, false),
            Err(CheckpointError::StepNotAttached)
        );
        let p2g_empty = vec![0u8; SNAP_CTRL_P2G_DATA_LEN];
        let mut tail_zero = 0u32;
        assert_eq!(
            fs.handle_snap_doorbell(&p2g_empty, 0, &mut tail_zero, false, 100, false),
            Err(CheckpointError::StepNotAttached)
        );

        let step = CheckpointStep::with_hold_reserve(test_lineage(), 64, fs.pool(), false);
        fs.attach_checkpoint_step(step);

        let root = fs.root();
        let attrs = CreateAttrs::new(0o100_644, 0, 0, 101);
        let f = fs.create(root, b"f", attrs).unwrap();
        fs.write(f, 0, &[0x11u8; 10 * BLOCK_SIZE], 102).unwrap();
        let CheckpointAck::Committed { hold_id: h1, .. } =
            fs.checkpoint_for_send(103, false).unwrap()
        else {
            panic!("expected h1");
        };

        // Overwrite those 10 blocks and sync so h1 retains >= 10 durable blocks.
        fs.write(f, 0, &[0x22u8; 10 * BLOCK_SIZE], 104).unwrap();
        fs.sync(105).unwrap();
        assert!(
            fs.checkpoint_step()
                .unwrap()
                .holds()
                .hold_retained_blocks(h1)
                .unwrap()
                >= 10
        );

        // Drain remaining allocatable blocks down to 1 (or 0) so the next write
        // cannot allocate without revoking h1.
        let mut off = 10 * BLOCK_SIZE as u64;
        while fs.pool().allocator().allocatable_blocks() > 1 {
            if fs.write(f, off, &[0xAAu8; BLOCK_SIZE], 106).is_err() {
                break;
            }
            off += BLOCK_SIZE as u64;
        }
        assert!(fs.pool().allocator().allocatable_blocks() <= 1);

        // Writing 2 fresh blocks must revoke h1 with `AllocatorPressure` and succeed.
        let payload = [0xBBu8; 2 * BLOCK_SIZE];
        let wrote = fs.write(f, off, &payload, 107).unwrap();
        assert_eq!(wrote, payload.len());
        assert!(fs.checkpoint_step().unwrap().holds().get_hold(h1).is_none());
        assert_eq!(
            fs.take_pending_revokes(),
            vec![hv_abi::snap_ctrl::SnapRevoke {
                reason: hv_abi::snap_ctrl::SnapRevokeReason::AllocatorPressure,
                hold_id: h1,
            }]
        );
        let mut readback = [0u8; 2 * BLOCK_SIZE];
        assert_eq!(fs.read(f, off, &mut readback).unwrap(), payload.len());
        assert_eq!(readback, payload);
    }

    #[test]
    fn same_txg_reboot_with_boot_nonce_rejects_stale_clean_hold_release() {
        // Reproduces Fable P2-2: boot 1 places a clean-pool hold without
        // committing a new TXG; reopening at the same `committed_txg` with a
        // new boot nonce produces a disjoint hold ID so a stale P2G release
        // cannot drop boot 2's live hold.
        let layout = PoolLayout::new(64 + 64 + 32, 32).unwrap();
        let io = MemBlockIo::new(layout.total_blocks() as usize);
        let mut fs1 = SnapFs::format(io, layout, [0x77; 32], 16, 100, false).unwrap();
        let step1 = CheckpointStep::for_pool_with_nonce(test_lineage(), fs1.pool(), 1, false);
        fs1.attach_checkpoint_step(step1);

        let CheckpointAck::Committed {
            hold_id: h1,
            commit: c1,
            txg: txg1,
            ..
        } = fs1.checkpoint_for_send(101, false).unwrap()
        else {
            panic!("expected clean-pool hold h1");
        };
        assert!(!c1.wrote_uberblock);

        // Reopen at the exact same `committed_txg` with boot nonce 2.
        let io_reopen = fs1.io().clone();
        let mut fs2 = SnapFs::open(io_reopen, layout, None, 16, false)
            .unwrap()
            .unwrap();
        assert_eq!(fs2.pool().committed_txg(), txg1);
        let step2 = CheckpointStep::for_pool_with_nonce(test_lineage(), fs2.pool(), 2, false);
        fs2.attach_checkpoint_step(step2);

        let CheckpointAck::Committed { hold_id: h2, .. } =
            fs2.checkpoint_for_send(200, false).unwrap()
        else {
            panic!("expected hold h2");
        };
        assert_ne!(h1, h2);

        // Queue stale `SnapRelease { hold_id: h1 }` and drain via `handle_snap_doorbell`.
        let mut p2g = vec![0u8; SNAP_CTRL_P2G_DATA_LEN];
        let mut tail = 0u32;
        let (_, head) = write_p2g_slot(
            &mut p2g,
            0,
            0,
            &SnapRelease {
                outcome: SnapReleaseOutcome::Staged,
                hold_id: h1,
            },
        )
        .unwrap();
        let res = fs2
            .handle_snap_doorbell(&p2g, head, &mut tail, false, 201, false)
            .unwrap();
        assert_eq!(
            res.releases,
            vec![SnapReleaseApplied::IgnoredUnknownHold {
                outcome: SnapReleaseOutcome::Staged,
                hold_id: h1,
            }]
        );
        assert!(fs2
            .checkpoint_step()
            .unwrap()
            .holds()
            .get_hold(h2)
            .is_some());
    }

    #[test]
    fn handle_doorbell_drains_p2g_releases_before_tick_and_skips_corrupt_slot() {
        let (mut pool, mut io, mut step) = new_pool_and_step();
        let mut p2g = vec![0u8; SNAP_CTRL_P2G_DATA_LEN];
        let CheckpointAck::Committed { hold_id: h1, .. } = step
            .on_snap_doorbell(&mut pool, &mut io, 100, false)
            .unwrap()
        else {
            panic!("expected h1");
        };
        let CheckpointAck::Committed { hold_id: h2, .. } = step
            .on_snap_doorbell(&mut pool, &mut io, 200, true)
            .unwrap()
        else {
            panic!("expected h2");
        };
        assert!(step.holds().is_full());

        // Queue a corrupt slot followed by a valid release for h1.
        let mut p2g_head = 0u32;
        let mut p2g_tail = 0u32;
        p2g[0] = 0xFF; // corrupt tag in slot 0
        p2g_head = p2g_head.wrapping_add(1);
        let rel = SnapRelease {
            outcome: SnapReleaseOutcome::Staged,
            hold_id: h1,
        };
        let (_, next_head) = write_p2g_slot(&mut p2g, p2g_head, p2g_tail, &rel).unwrap();
        p2g_head = next_head;

        // Release-only doorbell (checkpoint_tick = false) must NOT commit or emit ack.
        let writes_before = io.writes;
        let res = step
            .handle_doorbell(
                &mut pool,
                &mut io,
                &p2g,
                p2g_head,
                &mut p2g_tail,
                false,
                300,
                false,
            )
            .unwrap();
        assert_eq!(res.decode_errors.len(), 1);
        assert_eq!(res.releases.len(), 1);
        assert!(matches!(
            res.releases[0],
            SnapReleaseApplied::Released { .. }
        ));
        assert!(res.ack.is_none());
        assert_eq!(p2g_tail, p2g_head);
        assert_eq!(io.writes, writes_before);
        assert_eq!(step.holds().active_hold_count(), 1);
        assert!(step.holds().get_hold(h2).is_some());

        // Subsequent tick doorbell succeeds because h1 was already released.
        let res2 = step
            .handle_doorbell(
                &mut pool,
                &mut io,
                &p2g,
                p2g_head,
                &mut p2g_tail,
                true,
                400,
                true,
            )
            .unwrap();
        assert!(matches!(res2.ack, Some(CheckpointAck::Committed { .. })));
        assert_eq!(step.holds().active_hold_count(), 2);
    }

    #[test]
    fn control_ring_slot_helpers_round_trip_bound_occupancy_and_advance_past_corrupt() {
        let mut g2p = vec![0u8; SNAP_CTRL_G2P_DATA_LEN];
        let mut p2g = vec![0u8; SNAP_CTRL_P2G_DATA_LEN];

        let ack = SnapAck::committed(test_lineage(), 7, 3, [0xAB; SNAP_BLKPTR_LEN]);
        let revoke = hv_abi::snap_ctrl::SnapRevoke {
            reason: hv_abi::snap_ctrl::SnapRevokeReason::AllocatorPressure,
            hold_id: 2,
        };

        let (off0, head) = write_g2p_slot(&mut g2p, 0, 0, &G2pRecord::Ack(ack)).unwrap();
        assert_eq!(off0, SNAP_CTRL_G2P_DATA.offset as u32);
        assert_eq!(head, 1);

        let (off1, head) = write_g2p_slot(&mut g2p, head, 0, &G2pRecord::Revoke(revoke)).unwrap();
        assert_eq!(
            off1,
            (SNAP_CTRL_G2P_DATA.offset + SNAP_CTRL_G2P_SLOT_SIZE) as u32
        );
        assert_eq!(head, 2);

        let (rec0, tail) = read_g2p_slot(&g2p, head, 0).unwrap();
        assert_eq!(rec0, RingRead::Record(G2pRecord::Ack(ack)));
        let (rec1, tail) = read_g2p_slot(&g2p, head, tail).unwrap();
        assert_eq!(rec1, RingRead::Record(G2pRecord::Revoke(revoke)));
        assert_eq!(tail, 2);
        assert_eq!(
            read_g2p_slot(&g2p, head, tail),
            Err(CheckpointError::RingEmpty)
        );

        // Over-occupancy (> SLOTS) rejected on both G2P and P2G.
        assert_eq!(
            read_g2p_slot(&g2p, (SNAP_CTRL_G2P_SLOTS as u32) + 1, 0),
            Err(CheckpointError::RingCorrupt)
        );
        assert_eq!(
            read_p2g_slot(&p2g, (SNAP_CTRL_P2G_SLOTS as u32) + 1, 0),
            Err(CheckpointError::RingCorrupt)
        );
        assert_eq!(
            write_g2p_slot(
                &mut g2p,
                (SNAP_CTRL_G2P_SLOTS as u32) + 1,
                0,
                &G2pRecord::Ack(ack)
            ),
            Err(CheckpointError::RingCorrupt)
        );
        assert_eq!(g2p_free_slots((SNAP_CTRL_G2P_SLOTS as u32) + 1, 0), 0);

        // Corrupt slot returns CorruptSlot AND still advances cursor.
        let mut dirty_slot = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
        encode_g2p_revoke_slot(&revoke, &mut dirty_slot);
        dirty_slot[127] = 1;
        g2p[..SNAP_CTRL_G2P_SLOT_SIZE].copy_from_slice(&dirty_slot);
        let (corrupt, next_tail) = read_g2p_slot(&g2p, 1, 0).unwrap();
        assert_eq!(
            corrupt,
            RingRead::CorruptSlot(SnapCtrlError::NonZeroReserved)
        );
        assert_eq!(next_tail, 1);

        // Invalid tag rejected by decode_g2p_slot.
        let mut bad_tag_slot = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
        bad_tag_slot[0] = SNAP_RELEASE_TAG;
        assert_eq!(
            decode_g2p_slot(&bad_tag_slot),
            Err(SnapCtrlError::InvalidTag {
                expected: SNAP_ACK_TAG,
                actual: SNAP_RELEASE_TAG,
            })
        );

        assert_eq!(
            write_g2p_slot(
                &mut g2p,
                SNAP_CTRL_G2P_SLOTS as u32,
                0,
                &G2pRecord::Ack(ack),
            ),
            Err(CheckpointError::RingFull)
        );

        let rel = SnapRelease {
            outcome: SnapReleaseOutcome::Staged,
            hold_id: 42,
        };
        let (poff, phead) = write_p2g_slot(&mut p2g, u32::MAX, u32::MAX, &rel).unwrap();
        assert_eq!(
            poff,
            (SNAP_CTRL_P2G_DATA.offset + (SNAP_CTRL_P2G_SLOTS - 1) * SNAP_CTRL_P2G_SLOT_SIZE)
                as u32
        );
        assert_eq!(phead, 0);
        let (decoded_rel, ptail) = read_p2g_slot(&p2g, phead, u32::MAX).unwrap();
        assert_eq!(decoded_rel, RingRead::Record(rel));
        assert_eq!(ptail, 0);

        assert!(matches!(
            read_g2p_slot(&g2p[..16], 1, 0),
            Err(CheckpointError::RingBufferTooSmall { .. })
        ));
        assert!(matches!(
            read_p2g_slot(&p2g[..16], 1, 0),
            Err(CheckpointError::RingBufferTooSmall { .. })
        ));
    }
}
