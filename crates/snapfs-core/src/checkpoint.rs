//! Guest checkpoint step handling `EV_SNAP_DOORBELL`, `SnapAck`, `SnapRelease`,
//! and `SnapRevoke` (`docs/skyuos-design.md` §6.3, `FS22`).
//!
//! ## Protocol Flow
//!
//! 1. **On `EV_SNAP_DOORBELL` ([`CheckpointStep::on_snap_doorbell`]):**
//!    - Rejects immediately if the pool is already in [`VolumeState::Failed`].
//!    - If [`MAX_SEND_HOLDS`] (`2`) holds are already outstanding, does **not**
//!      commit a new TXG or place a third hold; encodes and returns a wire-format
//!      `hv_abi::snap_ctrl::SnapAck::skipped(lineage_id)` (`txg = 0`,
//!      `hold_id = 0`, `root_blkptr = [0; 64]` per `WS05`).
//!    - Otherwise runs [`Pool::commit_txg`] (strict four-phase durability
//!      barrier). If commit fails (for example, an I/O error poisoning the
//!      volume to [`VolumeState::Failed`]), returns the error without placing a
//!      hold or emitting a `Committed` `SnapAck`.
//!    - Routes `commit.freed` through [`ReleaseTracker::release_already_marked_with_hook`]
//!      using [`SendHoldTable`] so blocks covered by earlier holds stay in
//!      `HeldForSend`, then drains unprotected blocks up to `committed_txg`.
//!    - Places a new send hold anchored at `(committed_txg, root_bp)` and
//!      encodes the 128-byte wire [`SnapAck`] carrying `lineage_id`, `txg`,
//!      `hold_id`, and `root_bp.to_bytes()` (which embeds `logical_blake3`).
//! 2. **On `SnapRelease` ([`CheckpointStep::apply_snap_release`] /
//!    [`CheckpointStep::apply_snap_release_bytes`]):**
//!    - Decodes and strictly validates the 32-byte wire record via `hv-abi`.
//!    - Releases the matching hold through [`SendHoldTable::release_hold`],
//!      returning newly unheld blocks via the `FS20`/`FS12` release path.
//!    - Valid wire records naming an unknown, stale, duplicate, or
//!      already-revoked `hold_id` are ignored idempotently without mutating
//!      state.
//! 3. **Control-ring helpers:** pure slice encode/decode helpers matching
//!    `SNAP_CTRL_G2P_RING` (32 × 128 B slots) and `SNAP_CTRL_P2G_RING`
//!    (128 × 32 B slots) so `LX17` and `FS34` can wire directly onto
//!    `frame_api` DMA arenas without duplicating framing logic.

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

use crate::blkptr::{BlkPtr, BlkPtrError, BLKPTR_LEN};
use crate::block_io::BlockIo;
use crate::holds::{
    HoldError, HoldReleaseSummary, SendHoldTable, SnapRevoke, SnapRevokeReason, MAX_SEND_HOLDS,
    SNAP_REVOKE_LEN, SNAP_REVOKE_TAG,
};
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
    /// Snapshot control ring is full (`head.wrapping_sub(tail) >= SLOTS`).
    RingFull,
    /// Snapshot control ring is empty (`head == tail`).
    RingEmpty,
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
        matches!(self, Self::Txg(err) if err.is_io_error() || matches!(err, TxgError::VolumeFailed))
    }
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Txg(err) => write!(f, "checkpoint TXG error: {err}"),
            Self::Hold(err) => write!(f, "checkpoint hold error: {err}"),
            Self::Release(err) => write!(f, "checkpoint release error: {err}"),
            Self::Codec(err) => write!(f, "snapshot control codec error: {err:?}"),
            Self::BlkPtr(err) => write!(f, "checkpoint root BlkPtr encode error: {err}"),
            Self::NoCommittedUberblock => {
                f.write_str("checkpoint commit produced no durable uberblock")
            }
            Self::RingFull => f.write_str("snapshot control ring is full"),
            Self::RingEmpty => f.write_str("snapshot control ring is empty"),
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

/// Result emitted by [`CheckpointStep::on_snap_doorbell`].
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
    },
    /// [`MAX_SEND_HOLDS`] holds were already active; no TXG commit or third hold
    /// occurred, and a `WS05`-compliant `Skipped` `SnapAck` was emitted.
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointStep {
    lineage_id: [u8; SNAP_LINEAGE_ID_LEN],
    holds: SendHoldTable,
    tracker: ReleaseTracker,
    try_lz4: bool,
}

impl CheckpointStep {
    /// Creates a new [`CheckpointStep`] with explicit optional reserve cap and
    /// initial `durable_txg`.
    pub fn new(
        lineage_id: [u8; SNAP_LINEAGE_ID_LEN],
        hold_reserve_blocks: Option<u64>,
        durable_txg: Txg,
        try_lz4: bool,
    ) -> Self {
        let holds = match hold_reserve_blocks {
            Some(cap) => SendHoldTable::with_hold_reserve_blocks(cap),
            None => SendHoldTable::new(),
        };
        Self {
            lineage_id,
            holds,
            tracker: ReleaseTracker::with_durable_txg(durable_txg),
            try_lz4,
        }
    }

    /// Creates a [`CheckpointStep`] initialized for `pool` using the default
    /// 10%-of-data-region `hold_reserve_blocks` cap.
    pub fn for_pool(lineage_id: [u8; SNAP_LINEAGE_ID_LEN], pool: &Pool, try_lz4: bool) -> Self {
        Self {
            lineage_id,
            holds: SendHoldTable::for_layout(pool.layout()),
            tracker: ReleaseTracker::with_durable_txg(pool.committed_txg()),
            try_lz4,
        }
    }

    /// Creates a [`CheckpointStep`] initialized for `pool` with an explicit
    /// `hold_reserve_blocks` cap (for example, from `BootInfo::hold_reserve_blocks`).
    pub fn with_hold_reserve(
        lineage_id: [u8; SNAP_LINEAGE_ID_LEN],
        hold_reserve_blocks: u64,
        pool: &Pool,
        try_lz4: bool,
    ) -> Self {
        Self {
            lineage_id,
            holds: SendHoldTable::with_hold_reserve_blocks(hold_reserve_blocks),
            tracker: ReleaseTracker::with_durable_txg(pool.committed_txg()),
            try_lz4,
        }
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

    /// Returns a mutable reference to the active [`SendHoldTable`].
    #[inline]
    pub fn holds_mut(&mut self) -> &mut SendHoldTable {
        &mut self.holds
    }

    /// Returns an immutable reference to the paired [`ReleaseTracker`].
    #[inline]
    pub const fn tracker(&self) -> &ReleaseTracker {
        &self.tracker
    }

    /// Returns a mutable reference to the paired [`ReleaseTracker`].
    #[inline]
    pub fn tracker_mut(&mut self) -> &mut ReleaseTracker {
        &mut self.tracker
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

    /// Handles an incoming `EV_SNAP_DOORBELL` checkpoint tick (§6.3 steps 1 & 3).
    ///
    /// - If `pool` is [`VolumeState::Failed`], returns
    ///   [`CheckpointError::Txg`]`(`[`TxgError::VolumeFailed`]`)` immediately.
    /// - If [`MAX_SEND_HOLDS`] (`2`) holds are already active, emits a
    ///   `WS05`-compliant `SnapAck::skipped(lineage_id)` without committing or
    ///   creating a third hold.
    /// - Otherwise commits via [`Pool::commit_txg`], routes `commit.freed`
    ///   through the release path (retaining blocks covered by older holds and
    ///   draining unheld blocks up to `commit.committed_txg`), places a new send
    ///   hold on `(committed_txg, ub.root_bp)`, and returns the encoded
    ///   `SnapAck::committed(...)`.
    pub fn on_snap_doorbell(
        &mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
        timestamp_ns: u64,
        force: bool,
    ) -> Result<CheckpointAck, CheckpointError> {
        if pool.state() == VolumeState::Failed {
            return Err(CheckpointError::Txg(TxgError::VolumeFailed));
        }

        if self.holds.active_hold_count() >= MAX_SEND_HOLDS {
            let ack = SnapAck::skipped(self.lineage_id);
            let wire = ack.encode()?;
            return Ok(CheckpointAck::Skipped { ack, wire });
        }

        let commit = pool.commit_txg(io, timestamp_ns, self.try_lz4, force)?;

        // Route prior-TXG freed blocks marked on_disk_free during commit through
        // the active hold table before placing the new hold, so blocks freed by
        // this TXG are never held by this TXG's own hold (`hold.txg < freeing_txg`).
        let committed_txg = commit.committed_txg;
        let curr_txg = pool.curr_txg();
        let holds = &mut self.holds;
        let tracker = &mut self.tracker;
        pool.with_allocator_mut(|allocator| -> Result<(), CheckpointError> {
            for &bp in &commit.freed {
                tracker.release_already_marked_with_hook(
                    bp,
                    committed_txg,
                    curr_txg,
                    allocator,
                    holds,
                )?;
            }
            if committed_txg > tracker.durable_txg() {
                tracker.drain_durable(committed_txg, allocator)?;
            }
            Ok(())
        })??;

        let ub = commit
            .uberblock
            .as_ref()
            .ok_or(CheckpointError::NoCommittedUberblock)?;
        let root_bp = ub.root_bp;
        let root_bytes = root_bp.to_bytes()?;
        let root_logical_blake3 = root_bp.logical_blake3;
        let hold_id = self.holds.create_hold(committed_txg, root_bp)?;
        let ack = SnapAck::committed(self.lineage_id, committed_txg.get(), hold_id, root_bytes);
        let wire = ack.encode()?;

        Ok(CheckpointAck::Committed {
            ack,
            wire,
            txg: committed_txg,
            hold_id,
            root_bp,
            root_logical_blake3,
            commit: Box::new(commit),
        })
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

    /// Drops all volatile holds on guest restart (§6.3 step 5) and returns
    /// wire-format `hv_abi::snap_ctrl::SnapRevoke` notices ordered
    /// oldest-to-newest.
    pub fn drop_all_on_restart(&mut self) -> Vec<hv_abi::snap_ctrl::SnapRevoke> {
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
/// padding bytes `[32..128]` on `SnapRevoke` slots.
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

/// Writes `record` into the `SNAP_CTRL_G2P_DATA` byte slice at wrapping index
/// `head`, returning `(arena_dma_off, next_head)`.
///
/// `arena_dma_off` is the exact offset from the start of `[STATIC_DMA_ARENA]`
/// (suitable for `HvCall::SnapCommitAck { ack_dma_off }`).
pub fn write_g2p_slot(
    g2p_data: &mut [u8],
    head: u32,
    tail: u32,
    record: &G2pRecord,
) -> Result<(usize, u32), CheckpointError> {
    if g2p_data.len() < SNAP_CTRL_G2P_DATA_LEN {
        return Err(CheckpointError::RingBufferTooSmall {
            expected: SNAP_CTRL_G2P_DATA_LEN,
            actual: g2p_data.len(),
        });
    }
    if g2p_ring_is_full(head, tail) {
        return Err(CheckpointError::RingFull);
    }
    let rel = ((head as usize) & (SNAP_CTRL_G2P_SLOTS - 1)) * SNAP_CTRL_G2P_SLOT_SIZE;
    let mut encoded = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
    encode_g2p_slot(record, &mut encoded)?;
    g2p_data[rel..rel + SNAP_CTRL_G2P_SLOT_SIZE].copy_from_slice(&encoded);
    Ok((snap_ctrl_g2p_slot_offset(head), head.wrapping_add(1)))
}

/// Reads a [`G2pRecord`] from `SNAP_CTRL_G2P_DATA` at wrapping index `tail`,
/// returning `(record, next_tail)`.
pub fn read_g2p_slot(
    g2p_data: &[u8],
    head: u32,
    tail: u32,
) -> Result<(G2pRecord, u32), CheckpointError> {
    if g2p_data.len() < SNAP_CTRL_G2P_DATA_LEN {
        return Err(CheckpointError::RingBufferTooSmall {
            expected: SNAP_CTRL_G2P_DATA_LEN,
            actual: g2p_data.len(),
        });
    }
    if head == tail {
        return Err(CheckpointError::RingEmpty);
    }
    let rel = ((tail as usize) & (SNAP_CTRL_G2P_SLOTS - 1)) * SNAP_CTRL_G2P_SLOT_SIZE;
    let record = decode_g2p_slot(&g2p_data[rel..rel + SNAP_CTRL_G2P_SLOT_SIZE])?;
    Ok((record, tail.wrapping_add(1)))
}

/// Writes a [`SnapRelease`] into `SNAP_CTRL_P2G_DATA` at wrapping index `head`,
/// returning `(arena_dma_off, next_head)`.
pub fn write_p2g_slot(
    p2g_data: &mut [u8],
    head: u32,
    tail: u32,
    release: &SnapRelease,
) -> Result<(usize, u32), CheckpointError> {
    if p2g_data.len() < SNAP_CTRL_P2G_DATA_LEN {
        return Err(CheckpointError::RingBufferTooSmall {
            expected: SNAP_CTRL_P2G_DATA_LEN,
            actual: p2g_data.len(),
        });
    }
    if p2g_ring_is_full(head, tail) {
        return Err(CheckpointError::RingFull);
    }
    let rel = ((head as usize) & (SNAP_CTRL_P2G_SLOTS - 1)) * SNAP_CTRL_P2G_SLOT_SIZE;
    let encoded = release.encode();
    p2g_data[rel..rel + SNAP_CTRL_P2G_SLOT_SIZE].copy_from_slice(&encoded);
    Ok((snap_ctrl_p2g_slot_offset(head), head.wrapping_add(1)))
}

/// Reads a [`SnapRelease`] from `SNAP_CTRL_P2G_DATA` at wrapping index `tail`,
/// returning `(release, next_tail)`.
pub fn read_p2g_slot(
    p2g_data: &[u8],
    head: u32,
    tail: u32,
) -> Result<(SnapRelease, u32), CheckpointError> {
    if p2g_data.len() < SNAP_CTRL_P2G_DATA_LEN {
        return Err(CheckpointError::RingBufferTooSmall {
            expected: SNAP_CTRL_P2G_DATA_LEN,
            actual: p2g_data.len(),
        });
    }
    if head == tail {
        return Err(CheckpointError::RingEmpty);
    }
    let rel = ((tail as usize) & (SNAP_CTRL_P2G_SLOTS - 1)) * SNAP_CTRL_P2G_SLOT_SIZE;
    let release = SnapRelease::decode(&p2g_data[rel..rel + SNAP_CTRL_P2G_SLOT_SIZE])?;
    Ok((release, tail.wrapping_add(1)))
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use hv_abi::arena::{SNAP_CTRL_G2P_DATA, SNAP_CTRL_P2G_DATA};
    use hv_abi::snap_ctrl::{SnapAckStatus, SNAP_RELEASE_TAG};

    use super::*;
    use crate::block_io::validate_block_range;
    use crate::types::{BlockId, BlockIoError, BLOCK_SIZE};
    use crate::uberblock::{ObjectType, PoolLayout};

    struct MemBlockIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        fail_write_at: Option<usize>,
        writes: usize,
        flushes: usize,
    }

    impl MemBlockIo {
        fn new(num_blocks: usize) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; num_blocks],
                fail_write_at: None,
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
            self.flushes += 1;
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

        // Doorbell #1: commits TXG 1 and places hold #1.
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
            } => {
                assert!(commit.wrote_uberblock);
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

        // Doorbell #2: overwrites file (old blocks must be held by h1!), commits TXG 2, places hold #2.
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

        // Doorbell #3 while two holds are active: emits Skipped without committing or adding a hold.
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

        // Release hold #1 via wire bytes.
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

        // Subsequent doorbell succeeds and places hold #3.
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
    fn duplicate_unknown_and_malformed_snap_release_are_handled_safely() {
        let (mut pool, mut io, mut step) = new_pool_and_step();
        let CheckpointAck::Committed { hold_id: h1, .. } = step
            .on_snap_doorbell(&mut pool, &mut io, 100, false)
            .unwrap()
        else {
            panic!("expected hold 1");
        };

        // Unknown hold ID -> ignored cleanly.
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

        // First release succeeds.
        let rel_wire = SnapRelease {
            outcome: SnapReleaseOutcome::Staged,
            hold_id: h1,
        }
        .encode();
        assert!(matches!(
            step.apply_snap_release_bytes(&rel_wire, &mut pool),
            Ok(SnapReleaseApplied::Released { .. })
        ));

        // Duplicate release -> ignored cleanly.
        assert_eq!(
            step.apply_snap_release_bytes(&rel_wire, &mut pool),
            Ok(SnapReleaseApplied::IgnoredUnknownHold {
                outcome: SnapReleaseOutcome::Staged,
                hold_id: h1,
            })
        );

        // Malformed wire records -> Codec error.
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
    fn commit_io_failure_poisons_volume_without_hold_or_false_ack() {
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

        // Fail the next write performed during commit_txg.
        io.fail_write_at = Some(io.writes);
        let err = step
            .on_snap_doorbell(&mut pool, &mut io, 500, false)
            .unwrap_err();
        assert!(err.is_io_error());
        assert_eq!(pool.state(), VolumeState::Failed);
        assert_eq!(pool.committed_txg(), Txg::ZERO);
        assert_eq!(step.holds().active_hold_count(), 0);

        // Subsequent doorbell and release both fail cleanly on the poisoned volume.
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

    #[test]
    fn restart_drop_returns_hv_abi_revokes_in_order() {
        let (mut pool, mut io, mut step) = new_pool_and_step();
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
        let revokes = step.drop_all_on_restart();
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
    }

    #[test]
    fn control_ring_slot_helpers_round_trip_and_validate() {
        let mut g2p = vec![0u8; SNAP_CTRL_G2P_DATA_LEN];
        let mut p2g = vec![0u8; SNAP_CTRL_P2G_DATA_LEN];

        let ack = SnapAck::committed(test_lineage(), 7, 3, [0xAB; SNAP_BLKPTR_LEN]);
        let revoke = hv_abi::snap_ctrl::SnapRevoke {
            reason: hv_abi::snap_ctrl::SnapRevokeReason::AllocatorPressure,
            hold_id: 2,
        };

        let (off0, head) = write_g2p_slot(&mut g2p, 0, 0, &G2pRecord::Ack(ack)).unwrap();
        assert_eq!(off0, SNAP_CTRL_G2P_DATA.offset);
        assert_eq!(head, 1);

        let (off1, head) = write_g2p_slot(&mut g2p, head, 0, &G2pRecord::Revoke(revoke)).unwrap();
        assert_eq!(off1, SNAP_CTRL_G2P_DATA.offset + SNAP_CTRL_G2P_SLOT_SIZE);
        assert_eq!(head, 2);

        let (rec0, tail) = read_g2p_slot(&g2p, head, 0).unwrap();
        assert_eq!(rec0, G2pRecord::Ack(ack));
        let (rec1, tail) = read_g2p_slot(&g2p, head, tail).unwrap();
        assert_eq!(rec1, G2pRecord::Revoke(revoke));
        assert_eq!(tail, 2);
        assert_eq!(
            read_g2p_slot(&g2p, head, tail),
            Err(CheckpointError::RingEmpty)
        );

        // Nonzero padding after a SnapRevoke inside a 128 B slot must be rejected.
        let mut dirty_slot = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
        encode_g2p_revoke_slot(&revoke, &mut dirty_slot);
        dirty_slot[127] = 1;
        assert_eq!(
            decode_g2p_slot(&dirty_slot),
            Err(SnapCtrlError::NonZeroReserved)
        );

        // Invalid tag rejected.
        let mut bad_tag_slot = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
        bad_tag_slot[0] = SNAP_RELEASE_TAG;
        assert_eq!(
            decode_g2p_slot(&bad_tag_slot),
            Err(SnapCtrlError::InvalidTag {
                expected: SNAP_ACK_TAG,
                actual: SNAP_RELEASE_TAG,
            })
        );

        // Full ring check & wrapping cursor.
        assert_eq!(
            write_g2p_slot(
                &mut g2p,
                SNAP_CTRL_G2P_SLOTS as u32,
                0,
                &G2pRecord::Ack(ack),
            ),
            Err(CheckpointError::RingFull)
        );

        // P2G release slot round-trip across u32::MAX wrap.
        let rel = SnapRelease {
            outcome: SnapReleaseOutcome::Staged,
            hold_id: 42,
        };
        let (poff, phead) = write_p2g_slot(&mut p2g, u32::MAX, u32::MAX, &rel).unwrap();
        assert_eq!(
            poff,
            SNAP_CTRL_P2G_DATA.offset + (SNAP_CTRL_P2G_SLOTS - 1) * SNAP_CTRL_P2G_SLOT_SIZE
        );
        assert_eq!(phead, 0);
        let (decoded_rel, ptail) = read_p2g_slot(&p2g, phead, u32::MAX).unwrap();
        assert_eq!(decoded_rel, rel);
        assert_eq!(ptail, 0);

        // Too-small buffers rejected without panicking.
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
