//! Partition 0 checkpoint streamer (`CK05`, `docs/skyuos-design.md` §6.3).
//!
//! Consumes guest-emitted `SnapAck` and `SnapRevoke` records from an agent's
//! `[STATIC_DMA_ARENA]` using strict single-pass copy-then-validate reads,
//! chooses incremental vs. full `snapfs-core` send from the agent's durable
//! pinned [`BaseRecord`], streams canonical records into `CK04` encrypted
//! packfiles and a sealed [`PackIndex`], and guarantees `SnapRelease` delivery
//! (with ring-full retry and `EV_SNAP_DOORBELL` injection) on completion,
//! cancellation, or error.
//!
//! # Security & crash-retry invariants
//!
//! - **No double fetch (§3.2):** Every `SnapAck` and `SnapRevoke` is copied
//!   once into private Partition 0 memory via [`read_snap_ack`],
//!   [`read_snap_revoke`], or [`copy_then_validate`] before inspecting any
//!   field.
//! - **Read-only volume path:** [`ReadOnlyBlockIo`] implements
//!   [`snapfs_core::BlockIo`] over [`VolumeBlockReader`] and rejects writes and
//!   flushes unconditionally.
//! - **Single-use CSPRNG IDs (`CK04`):** `PackfileWriter::new` and
//!   `PackIndex::encode_sealed_with_ref` draw fresh nonzero 128-bit IDs from
//!   the caller-supplied [`EntropySource`] (`rng` is a trust boundary and
//!   **must** be a CSPRNG in production). Staged packfiles carry exact sealed
//!   ciphertext bytes so retries re-upload identical bytes without re-encrypting
//!   under an old ID.
//! - **No partial publication on revoke/restart/error:** Aborting a send drops
//!   open writers and returns no [`StagedCheckpoint`]. Only a verified,
//!   complete stream produces a [`StagedCheckpoint`] for `CK06-publisher`.
//! - **Local TXG discipline (§6.3):** Fast-path [`BaseRecord`] state is kept in
//!   memory (callers persist/rebuild it from the coordinator across Partition 0
//!   restarts) and updated only after a remote pin (`confirm_pin` /
//!   `confirm_staged_pin`) or a committed `recv` (`set_base_from_recv`), always
//!   using the pool-local TXG.
//! - **Staging & revocation bounds:** `extent_buf` holds at most
//!   `PACKFILE_MAX_EXTENT_BYTES` (flushed before encoding when the next record
//!   would exceed it) and total staged ciphertext per checkpoint is capped at
//!   [`AgentStreamConfig::max_staged_bytes`]. Live `SnapRevoke` peeking scans
//!   up to `32` `SNAP_CTRL_G2P_RING` slots per emitted stream record and reads
//!   guest-writable `tail` (a dishonest guest can hide a revoke only until a
//!   reused block fails `phys_blake3` verification per §6.3 step 4). Revoked
//!   `hold_id` tracking is bounded to the most recent `64` IDs per epoch.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ckpt_types::{ManifestId, ObjectRef, DIGEST_128_LEN, MAX_OBJECT_KEY_LEN};
use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, snap_ctrl_p2g_slot_offset, SnapAck, SnapAckStatus,
    SnapCommitAckNotice, SnapCtrlError, SnapRelease, SnapReleaseOutcome, SnapRevoke,
    SnapRevokeReason, EV_SNAP_DOORBELL, SNAP_CTRL_G2P_DATA, SNAP_CTRL_G2P_RING,
    SNAP_CTRL_G2P_SLOTS, SNAP_CTRL_G2P_SLOT_SIZE, SNAP_CTRL_P2G_RING, SNAP_CTRL_P2G_SLOTS,
    SNAP_RELEASE_LEN,
};
use snapfs_core::{
    decode_g2p_slot, g2p_ring_is_full, send_full, send_incremental_from_base_record_with_next_gen,
    send_incremental_with_base, validate_block_range, AgentBaseState, BaseRecord, BaseRecordError,
    BaseSendError, BlkPtr, BlkPtrError, BlockCache, BlockIo, BlockIoError, G2pRecord, LineageId,
    PoolLayout, RecvSummary, SendError, SendSummary, StreamHeader, StreamRecord, StreamSink, Txg,
};
use zeroize::{Zeroize, Zeroizing};

use crate::device_ring::EventInjector;
use crate::identity::EntropySource;
use crate::l3_forwarder::AgentId;
use crate::packfile::{
    ExtentKey, IndexId, PackId, PackIndex, PackfileError, PackfileWriter, TenantId, WrittenExtent,
    PACKFILE_DEK_LEN, PACKFILE_MAX_EXTENT_BYTES,
};
use crate::runtime::{copy_then_validate, read_snap_ack, read_snap_revoke, CopyValidateError};

/// Default capacity (in 4 KiB blocks) of the per-send [`BlockCache`].
pub const DEFAULT_STREAM_CACHE_BLOCKS: usize = 64;

/// Default target uncompressed batch size (in bytes) packed into each extent.
///
/// Batching canonical stream records into 64 KiB extents improves LZ4
/// compression ratio while keeping peak staging memory strictly bounded.
pub const DEFAULT_STREAM_EXTENT_TARGET_BYTES: usize = 64 * 1024;

/// Default maximum total staged ciphertext bytes (packs + sealed index) per checkpoint (32 MiB).
pub const DEFAULT_MAX_STAGED_BYTES: usize = 32 * 1024 * 1024;

/// Maximum queued [`SnapRelease`] records retained per agent while `P2G` is full.
pub const MAX_PENDING_RELEASES_PER_AGENT: usize = SNAP_CTRL_P2G_SLOTS;

/// Maximum number of revoked `hold_id`s remembered per agent within an epoch.
const MAX_TRACKED_REVOKED_HOLDS: usize = 64;

/// Reserve headroom (in bytes) required inside [`MAX_OBJECT_KEY_LEN`] for
/// generated packfile and index key suffixes (e.g., `/index-<32 hex chars>`).
const KEY_SUFFIX_RESERVE_LEN: usize = 48;

/// Byte offset of `head` (`u32`) inside a `SnapCtrlRingHeader`.
const RING_HEADER_HEAD_OFFSET: usize = 0;

/// Byte offset of `tail` (`u32`) inside a `SnapCtrlRingHeader`.
const RING_HEADER_TAIL_OFFSET: usize = 4;

/// Read-only 4 KiB block reader bridging an agent volume read path to
/// [`snapfs_core::BlockIo`] with zero `unsafe`.
pub trait VolumeBlockReader {
    /// Total capacity of the agent volume in 4 KiB logical blocks.
    fn num_blocks(&self) -> u64;

    /// Reads `buf.len() / BLOCK_SIZE` contiguous 4 KiB blocks starting at `start`.
    fn read_blocks(
        &mut self,
        start: snapfs_core::BlockId,
        buf: &mut [u8],
    ) -> Result<(), BlockIoError>;
}

/// Adapts any [`VolumeBlockReader`] into a strictly read-only [`snapfs_core::BlockIo`].
///
/// `write_blocks` and `flush` unconditionally return [`BlockIoError::IoError`]
/// so the checkpoint streamer can never mutate an agent volume.
pub struct ReadOnlyBlockIo<R>(pub R);

impl<R: VolumeBlockReader> BlockIo for ReadOnlyBlockIo<R> {
    #[inline]
    fn num_blocks(&self) -> u64 {
        self.0.num_blocks()
    }

    #[inline]
    fn read_blocks(
        &mut self,
        start: snapfs_core::BlockId,
        buf: &mut [u8],
    ) -> Result<(), BlockIoError> {
        let _count = validate_block_range(self.0.num_blocks(), start, buf.len())?;
        self.0.read_blocks(start, buf)
    }

    #[inline]
    fn write_blocks(
        &mut self,
        _start: snapfs_core::BlockId,
        _buf: &[u8],
    ) -> Result<(), BlockIoError> {
        Err(BlockIoError::IoError)
    }

    #[inline]
    fn flush(&mut self) -> Result<(), BlockIoError> {
        Err(BlockIoError::IoError)
    }
}

/// Adapts any mutable reference to a [`snapfs_core::BlockIo`] into a
/// [`VolumeBlockReader`].
pub struct BlockIoReader<'a, B: BlockIo + ?Sized>(pub &'a mut B);

impl<B: BlockIo + ?Sized> VolumeBlockReader for BlockIoReader<'_, B> {
    #[inline]
    fn num_blocks(&self) -> u64 {
        self.0.num_blocks()
    }

    #[inline]
    fn read_blocks(
        &mut self,
        start: snapfs_core::BlockId,
        buf: &mut [u8],
    ) -> Result<(), BlockIoError> {
        self.0.read_blocks(start, buf)
    }
}

/// Static per-agent configuration registered with [`CheckpointStreamer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentStreamConfig {
    /// Agent partition ID (`>= 1`).
    pub agent_id: AgentId,
    /// Single tenant owning this agent's checkpoints and DEK.
    pub tenant_id: TenantId,
    /// Active single-writer lineage identifier for this agent.
    pub lineage_id: LineageId,
    /// On-disk SnapFS pool layout bounding all verified `BlkPtr` reads.
    pub layout: PoolLayout,
    /// Object-store key prefix (e.g., `"tenants/acme/agent-1"`).
    pub volume_prefix: String,
    /// Maximum blocks cached in memory while running `send`.
    pub cache_blocks: usize,
    /// Target uncompressed byte size per packfile extent batch.
    pub extent_target_bytes: usize,
    /// Maximum total staged ciphertext bytes (packs + sealed index) buffered per checkpoint.
    pub max_staged_bytes: usize,
    /// Whether packfile extents attempt LZ4 compression.
    pub try_lz4: bool,
}

impl AgentStreamConfig {
    /// Constructs a validated configuration with default cache, extent, and staging bounds.
    pub fn new(
        agent_id: AgentId,
        tenant_id: TenantId,
        lineage_id: LineageId,
        layout: PoolLayout,
        volume_prefix: impl Into<String>,
    ) -> Result<Self, StreamerError> {
        let cfg = Self {
            agent_id,
            tenant_id,
            lineage_id,
            layout,
            volume_prefix: volume_prefix.into(),
            cache_blocks: DEFAULT_STREAM_CACHE_BLOCKS,
            extent_target_bytes: DEFAULT_STREAM_EXTENT_TARGET_BYTES,
            max_staged_bytes: DEFAULT_MAX_STAGED_BYTES,
            try_lz4: true,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all configuration invariants.
    pub fn validate(&self) -> Result<(), StreamerError> {
        if self.agent_id.0 == 0 {
            return Err(StreamerError::InvalidAgentId(0));
        }
        let prefix = self.volume_prefix.as_str();
        if prefix.is_empty()
            || prefix.as_bytes().contains(&0)
            || prefix.len() + KEY_SUFFIX_RESERVE_LEN > MAX_OBJECT_KEY_LEN
        {
            return Err(StreamerError::InvalidVolumePrefix);
        }
        if self.cache_blocks == 0 {
            return Err(StreamerError::InvalidCacheBlocks);
        }
        if self.extent_target_bytes == 0 || self.extent_target_bytes > PACKFILE_MAX_EXTENT_BYTES {
            return Err(StreamerError::InvalidExtentTargetBytes);
        }
        if self.max_staged_bytes == 0 {
            return Err(StreamerError::InvalidMaxStagedBytes);
        }
        Ok(())
    }
}

/// Selected `snapfs-core` send mode for a checkpoint.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SendMode {
    /// Full dataset send (`StreamHeader::base == None`).
    Full,
    /// Fast-path birth-TXG incremental send from a verified pinned ancestor.
    Incremental {
        /// Base checkpoint manifest ID.
        base_manifest_id: ManifestId,
        /// Pool-local TXG at which the sending pool matched the base manifest.
        base_txg: Txg,
    },
}

/// Reason the streamer fell back from incremental send to full send.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum FallbackReason {
    /// No pinned base record exists yet for this agent (e.g., first checkpoint
    /// or after rollback/branch switch).
    NoBaseRecord,
    /// Recorded base record's lineage did not match the target lineage.
    LineageMismatch,
    /// A [`BaseRecord`] existed, but its sender-local `BlkPtr` was unavailable.
    BaseRootMissing,
    /// Base root pointer's `logical_blake3` did not match the recorded digest.
    BaseDigestMismatch,
    /// Base root pointer's `birth_txg` exceeded the recorded local TXG.
    BaseTxgRegression,
    /// Recorded local TXG exceeded the target root pointer's `birth_txg`.
    TargetTxgRegression,
    /// Base root hole pointer carried nonzero fields.
    NonCanonicalBaseHole,
    /// Durable base record was invalidated by a guest restart epoch change.
    BaseInvalidatedByRestart,
    /// Failed to compute the empty `ObjSetRoot` logical digest.
    ObjSetError,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ValidatedSnapAckKind {
    Committed {
        agent_id: AgentId,
        lineage_id: LineageId,
        txg: Txg,
        hold_id: u64,
        root_bp: BlkPtr,
    },
    Skipped {
        agent_id: AgentId,
        lineage_id: LineageId,
    },
}

/// Opaque validated `SnapAck` produced strictly by copy-then-validate ingestion.
///
/// Inner fields are private so external callers cannot forge committed `txg`,
/// `hold_id`, `lineage_id`, or `root_bp` values passed into
/// [`CheckpointStreamer::stream_committed_ack`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSnapAck(ValidatedSnapAckKind);

impl ValidatedSnapAck {
    pub(crate) const fn committed(
        agent_id: AgentId,
        lineage_id: LineageId,
        txg: Txg,
        hold_id: u64,
        root_bp: BlkPtr,
    ) -> Self {
        Self(ValidatedSnapAckKind::Committed {
            agent_id,
            lineage_id,
            txg,
            hold_id,
            root_bp,
        })
    }

    pub(crate) const fn skipped(agent_id: AgentId, lineage_id: LineageId) -> Self {
        Self(ValidatedSnapAckKind::Skipped {
            agent_id,
            lineage_id,
        })
    }

    /// Returns the originating agent partition ID.
    #[inline]
    #[must_use]
    pub const fn agent_id(&self) -> AgentId {
        match self.0 {
            ValidatedSnapAckKind::Committed { agent_id, .. }
            | ValidatedSnapAckKind::Skipped { agent_id, .. } => agent_id,
        }
    }

    /// Returns the lineage identifier carried by the acknowledged record.
    #[inline]
    #[must_use]
    pub const fn lineage_id(&self) -> LineageId {
        match self.0 {
            ValidatedSnapAckKind::Committed { lineage_id, .. }
            | ValidatedSnapAckKind::Skipped { lineage_id, .. } => lineage_id,
        }
    }

    /// Returns `true` if the guest acknowledged the tick as `Skipped`.
    #[inline]
    #[must_use]
    pub const fn is_skipped(&self) -> bool {
        matches!(self.0, ValidatedSnapAckKind::Skipped { .. })
    }

    /// Returns `true` if the guest acknowledged a committed TXG with a send hold.
    #[inline]
    #[must_use]
    pub const fn is_committed(&self) -> bool {
        matches!(self.0, ValidatedSnapAckKind::Committed { .. })
    }

    /// Returns the committed pool-local TXG, or `None` for `Skipped`.
    #[inline]
    #[must_use]
    pub const fn txg(&self) -> Option<Txg> {
        match self.0 {
            ValidatedSnapAckKind::Committed { txg, .. } => Some(txg),
            ValidatedSnapAckKind::Skipped { .. } => None,
        }
    }

    /// Returns the nonzero send hold ID, or `None` for `Skipped`.
    #[inline]
    #[must_use]
    pub const fn hold_id(&self) -> Option<u64> {
        match self.0 {
            ValidatedSnapAckKind::Committed { hold_id, .. } => Some(hold_id),
            ValidatedSnapAckKind::Skipped { .. } => None,
        }
    }

    /// Returns the validated `ObjSetRoot` block pointer, or `None` for `Skipped`.
    #[inline]
    #[must_use]
    pub const fn root_bp(&self) -> Option<&BlkPtr> {
        match &self.0 {
            ValidatedSnapAckKind::Committed { root_bp, .. } => Some(root_bp),
            ValidatedSnapAckKind::Skipped { .. } => None,
        }
    }
}

/// A single decoded record drained from an agent's `SNAP_CTRL_G2P_RING`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum G2pEvent {
    /// Validated `SnapAck` record.
    Ack(ValidatedSnapAck),
    /// Validated `SnapRevoke` record (already reconciled against agent state).
    Revoke {
        /// Revoked hold ID.
        hold_id: u64,
        /// Reason reported by the guest.
        reason: SnapRevokeReason,
        /// `true` if this revocation hit an active in-flight send.
        aborted_in_flight: bool,
    },
    /// Slot was corrupt or rejected; consumer `tail` still advanced so the ring
    /// cannot wedge.
    RejectedSlot(StreamerError),
}

/// Sealed packfile staged in memory for `CK06-publisher`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedPack {
    /// Single-use random pack ID drawn internally by `CK04`.
    pub pack_id: PackId,
    /// Object reference computed strictly over the sealed ciphertext bytes.
    pub object_ref: ObjectRef,
    /// Exact sealed packfile ciphertext bytes (safe to re-upload identically on retry).
    pub bytes: Vec<u8>,
    /// Number of stream extents stored in this packfile.
    pub extent_count: usize,
    /// Total decrypted plaintext stream byte length in this packfile.
    pub stream_len: u64,
    /// Total number of encrypted 64 KiB chunks in this packfile.
    pub chunk_count: u32,
}

/// Complete staged checkpoint bundle produced by [`CheckpointStreamer`] for `CK06-publisher`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedCheckpoint {
    /// Agent partition that produced this checkpoint.
    pub agent_id: AgentId,
    /// Single tenant owning all packfiles and the sealed index.
    pub tenant_id: TenantId,
    /// Single-writer lineage identifier for this checkpoint.
    pub lineage_id: LineageId,
    /// Guest send hold ID released upon staging.
    pub hold_id: u64,
    /// Sender pool-local committed TXG (`sender_txg` on the manifest, and
    /// `local_txg` when confirming the sender's own pin).
    pub local_txg: Txg,
    /// Pinned `ObjSetRoot` block pointer.
    pub root_bp: BlkPtr,
    /// Sender physical root digest (`BLAKE3-128`).
    pub root_phys_blake3: [u8; DIGEST_128_LEN],
    /// Placement-independent logical digest (`BLAKE3-128`).
    pub root_logical_blake3: [u8; DIGEST_128_LEN],
    /// Base manifest ID when incremental, or `None` for a full send.
    pub base: Option<ManifestId>,
    /// Chosen send mode.
    pub mode: SendMode,
    /// Fallback reason when [`SendMode::Full`] was chosen instead of incremental.
    pub fallback_reason: Option<FallbackReason>,
    /// Summary returned by `snapfs-core`.
    pub send_summary: SendSummary,
    /// Sealed packfiles in upload order (must be uploaded before the index).
    pub packs: Vec<StagedPack>,
    /// Single-use random index ID drawn internally by `CK04`.
    pub index_id: IndexId,
    /// Object reference computed strictly over `index_bytes`.
    pub index_ref: ObjectRef,
    /// Complete sealed [`PackIndex`] ciphertext bytes.
    pub index_bytes: Vec<u8>,
    /// Total uncompressed canonical stream byte length staged across all extents.
    pub stream_byte_len: u64,
    /// Agent restart epoch in which this checkpoint was staged.
    pub epoch: u64,
    /// Base-record generation in which this checkpoint was staged (bumped on
    /// rollback, branch switch, or base-invalidating restart).
    pub base_gen: u64,
    /// `true` if the `SnapRelease(Staged)` record has already been published to
    /// `SNAP_CTRL_P2G_RING`; `false` if it remains queued for retry (e.g., ring full).
    pub release_posted: bool,
}

/// Summary returned by [`CheckpointStreamer::flush_pending_releases`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FlushReleasesReport {
    /// Number of `SnapRelease` records written and published in this flush.
    pub posted: usize,
    /// Number of `SnapRelease` records still queued because `P2G` was full.
    pub remaining: usize,
    /// `true` if `EV_SNAP_DOORBELL` was injected on this flush.
    pub doorbell_injected: bool,
}

/// Outcome of [`CheckpointStreamer::handle_guest_restart`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RestartReport {
    /// Restarted agent partition ID.
    pub agent_id: AgentId,
    /// New ephemeral restart epoch.
    pub new_epoch: u64,
    /// Active hold whose in-flight send was aborted, if any.
    pub cancelled_hold_id: Option<u64>,
    /// Number of stale pre-restart pending releases discarded.
    pub discarded_pending_releases: usize,
    /// `true` if the durable pinned [`BaseRecord`] was preserved; `false` if it
    /// was invalidated (e.g., epoch/image change).
    pub base_preserved: bool,
}

/// Cumulative counters tracked by [`CheckpointStreamer`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamerMetrics {
    /// Valid `SnapAck::Committed` records accepted.
    pub acks_accepted: u64,
    /// Valid `SnapAck::Skipped` records accepted.
    pub acks_skipped: u64,
    /// Malformed, mismatched, stale, or replayed `SnapAck` records rejected.
    pub acks_rejected: u64,
    /// Checkpoints streamed via `send_full`.
    pub full_sends: u64,
    /// Checkpoints streamed via `send_incremental`.
    pub incremental_sends: u64,
    /// Times incremental selection fell back to full send.
    pub fallbacks_to_full: u64,
    /// In-flight sends aborted due to `SnapRevoke`.
    pub sends_aborted_revoke: u64,
    /// In-flight sends aborted due to guest restart.
    pub sends_aborted_restart: u64,
    /// In-flight sends failed due to I/O, integrity, or packfile errors.
    pub sends_failed_error: u64,
    /// Valid `SnapRevoke` records accepted.
    pub revokes_accepted: u64,
    /// Malformed or invalid `SnapRevoke` records rejected.
    pub revokes_rejected: u64,
    /// `SnapRelease` records enqueued for delivery.
    pub releases_enqueued: u64,
    /// `SnapRelease` records written to `SNAP_CTRL_P2G_RING`.
    pub releases_posted: u64,
    /// Times a `SnapRelease` had to wait because `SNAP_CTRL_P2G_RING` was full.
    pub releases_deferred_ring_full: u64,
    /// Guest restart transitions handled.
    pub guest_restarts: u64,
    /// `EV_SNAP_DOORBELL` notifications injected.
    pub doorbells_injected: u64,
}

/// Cooperative cancellation signal checked between stream records.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CancelSignal {
    /// Guest revoked the hold currently being streamed.
    Revoke(SnapRevokeReason),
    /// Guest restarted while this send was in flight.
    Restart,
}

/// Errors produced by [`CheckpointStreamer`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StreamerError {
    /// Agent partition ID `0` is reserved for Partition 0 itself.
    InvalidAgentId(u16),
    /// Attempted to register an agent ID that is already present.
    DuplicateAgent(AgentId),
    /// Referenced agent ID is not registered with this streamer.
    UnknownAgent(AgentId),
    /// `volume_prefix` was empty, contained NUL bytes, or left insufficient key headroom.
    InvalidVolumePrefix,
    /// Another registered agent already uses the same `volume_prefix`.
    DuplicateVolumePrefix,
    /// `extent_target_bytes` was zero or exceeded [`PACKFILE_MAX_EXTENT_BYTES`].
    InvalidExtentTargetBytes,
    /// `cache_blocks` was zero.
    InvalidCacheBlocks,
    /// `max_staged_bytes` was zero.
    InvalidMaxStagedBytes,
    /// Total staged ciphertext (packfiles + sealed index) exceeded `max_staged_bytes`.
    StagingLimitExceeded {
        /// Configured ceiling in bytes.
        limit: usize,
        /// Required bytes when the ceiling was exceeded.
        required: usize,
    },
    /// Attempted to confirm a pin for a [`StagedCheckpoint`] from a stale restart epoch.
    StaleEpoch {
        /// Epoch recorded when the checkpoint was staged.
        staged_epoch: u64,
        /// Agent's current restart epoch.
        current_epoch: u64,
    },
    /// Attempted to confirm a pin for a [`StagedCheckpoint`] from a stale base generation
    /// (e.g., after rollback, branch switch, or base-invalidating restart).
    StaleBaseGeneration {
        /// Base generation recorded when the checkpoint was staged.
        staged_base_gen: u64,
        /// Agent's current base generation.
        current_base_gen: u64,
    },
    /// `SnapCommitAckNotice::validate` rejected the notice (partition 0 or nonzero reserved).
    InvalidNotice,
    /// Notice partition ID did not match the target agent ID.
    NoticeAgentMismatch {
        /// Agent expected by the caller.
        expected: AgentId,
        /// Agent reported in the notice.
        actual: AgentId,
    },
    /// Copy-then-validate failed on a `SnapAck` or `SnapRevoke` slot.
    CopyValidate(CopyValidateError<SnapCtrlError>),
    /// `SnapAck::lineage_id` did not match the agent's configured lineage.
    LineageMismatch {
        /// Expected active lineage.
        expected: LineageId,
        /// Lineage carried in the ack.
        actual: LineageId,
    },
    /// `SnapAckStatus::Committed` carried `txg == 0` or `hold_id == 0`.
    InvalidCommittedAck,
    /// `SnapAck::txg` was strictly older than the last accepted TXG in this epoch.
    StaleTxg {
        /// Highest TXG accepted so far in this epoch.
        last_seen_txg: Txg,
        /// Older TXG carried in the rejected ack.
        received_txg: Txg,
    },
    /// `SnapAck::hold_id` was already accepted, active, or revoked in this epoch.
    DuplicateOrRevokedHoldId(u64),
    /// `SnapRevoke::hold_id` was zero.
    InvalidRevokeHoldId,
    /// `SnapAck::root_blkptr` failed `BlkPtr` decoding or canonical validation.
    InvalidRootBlkPtr(BlkPtrError),
    /// `SnapAck::root_blkptr` violated layout bounds or `birth_txg <= ack.txg`.
    RootBlkPtrOutOfBounds,
    /// An in-flight send is already active for this agent.
    SendAlreadyInFlight(AgentId),
    /// Base-record update failed (e.g., TXG regression without rollback clear).
    BaseRecord(BaseRecordError),
    /// `snapfs-core` send failed (integrity error, I/O error, etc.).
    SendFailed,
    /// In-flight send was aborted because the guest revoked its hold.
    Revoked {
        /// Hold ID that was revoked.
        hold_id: u64,
        /// Revocation reason reported by the guest.
        reason: SnapRevokeReason,
    },
    /// In-flight send was aborted due to a guest restart.
    Restarted {
        /// Restarted agent partition ID.
        agent_id: AgentId,
        /// Hold ID cancelled by the restart.
        hold_id: u64,
    },
    /// Pending `SnapRelease` queue reached [`MAX_PENDING_RELEASES_PER_AGENT`].
    PendingReleaseQueueFull {
        /// Agent whose release queue is saturated.
        agent_id: AgentId,
    },
    /// Snapshot control ring cursors reported occupancy exceeding capacity.
    RingCorrupt,
    /// Underlying agent arena read/write failed.
    Arena(FrameError),
    /// `EV_SNAP_DOORBELL` injection failed (already-published ring slots stay published).
    EventInject(FrameError),
    /// `CK04` packfile or sealed index encoding failed.
    Packfile(PackfileError),
    /// `snapfs-core` ring decode error.
    Codec(SnapCtrlError),
}

impl fmt::Display for StreamerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAgentId(id) => write!(f, "invalid agent partition id: {id}"),
            Self::DuplicateAgent(id) => write!(f, "agent already registered: {}", id.0),
            Self::UnknownAgent(id) => write!(f, "unknown agent: {}", id.0),
            Self::InvalidVolumePrefix => f.write_str("invalid volume object-key prefix"),
            Self::DuplicateVolumePrefix => {
                f.write_str("volume object-key prefix already registered to another agent")
            }
            Self::InvalidExtentTargetBytes => {
                f.write_str("extent_target_bytes must be in 1..=PACKFILE_MAX_EXTENT_BYTES")
            }
            Self::InvalidCacheBlocks => f.write_str("cache_blocks must be greater than zero"),
            Self::InvalidMaxStagedBytes => {
                f.write_str("max_staged_bytes must be greater than zero")
            }
            Self::StagingLimitExceeded { limit, required } => write!(
                f,
                "staged checkpoint ciphertext exceeded limit: required={required}, limit={limit}"
            ),
            Self::StaleEpoch {
                staged_epoch,
                current_epoch,
            } => write!(
                f,
                "stale checkpoint epoch: staged={staged_epoch}, current={current_epoch}"
            ),
            Self::StaleBaseGeneration {
                staged_base_gen,
                current_base_gen,
            } => write!(
                f,
                "stale base generation: staged={staged_base_gen}, current={current_base_gen}"
            ),
            Self::InvalidNotice => f.write_str("invalid SnapCommitAckNotice"),
            Self::NoticeAgentMismatch { expected, actual } => write!(
                f,
                "SnapCommitAckNotice agent mismatch: expected {}, got {}",
                expected.0, actual.0
            ),
            Self::CopyValidate(err) => write!(f, "copy-then-validate failed: {err:?}"),
            Self::LineageMismatch { expected, actual } => {
                write!(
                    f,
                    "SnapAck lineage mismatch: expected {expected:02x?}, got {actual:02x?}"
                )
            }
            Self::InvalidCommittedAck => {
                f.write_str("committed SnapAck must have nonzero txg and hold_id")
            }
            Self::StaleTxg {
                last_seen_txg,
                received_txg,
            } => write!(
                f,
                "stale SnapAck txg: last_seen={}, received={}",
                last_seen_txg.get(),
                received_txg.get()
            ),
            Self::DuplicateOrRevokedHoldId(id) => {
                write!(f, "duplicate or revoked hold_id: {id}")
            }
            Self::InvalidRevokeHoldId => f.write_str("SnapRevoke hold_id must be nonzero"),
            Self::InvalidRootBlkPtr(err) => write!(f, "invalid root BlkPtr: {err}"),
            Self::RootBlkPtrOutOfBounds => {
                f.write_str("root BlkPtr violates pool layout bounds or birth_txg monotonicity")
            }
            Self::SendAlreadyInFlight(id) => {
                write!(f, "send already in flight for agent {}", id.0)
            }
            Self::BaseRecord(err) => write!(f, "base record error: {err}"),
            Self::SendFailed => f.write_str("snapfs-core send failed"),
            Self::Revoked { hold_id, reason } => {
                write!(f, "send for hold {hold_id} aborted by revoke: {reason:?}")
            }
            Self::Restarted { agent_id, hold_id } => write!(
                f,
                "send for agent {} hold {hold_id} aborted by guest restart",
                agent_id.0
            ),
            Self::PendingReleaseQueueFull { agent_id } => {
                write!(f, "pending SnapRelease queue full for agent {}", agent_id.0)
            }
            Self::RingCorrupt => f.write_str("snapshot control ring occupancy exceeds capacity"),
            Self::Arena(err) => write!(f, "arena access failed: {err}"),
            Self::EventInject(err) => write!(f, "EV_SNAP_DOORBELL injection failed: {err}"),
            Self::Packfile(err) => write!(f, "packfile staging error: {err}"),
            Self::Codec(err) => write!(f, "snapshot control codec error: {err:?}"),
        }
    }
}

impl core::error::Error for StreamerError {}

impl From<BaseRecordError> for StreamerError {
    #[inline]
    fn from(err: BaseRecordError) -> Self {
        Self::BaseRecord(err)
    }
}

impl From<PackfileError> for StreamerError {
    #[inline]
    fn from(err: PackfileError) -> Self {
        Self::Packfile(err)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct InFlightSend {
    hold_id: u64,
    txg: Txg,
    root_bp: BlkPtr,
    mode: SendMode,
    epoch: u64,
}

#[derive(Clone, Debug)]
struct AgentStreamState {
    config: AgentStreamConfig,
    /// In-memory fast-path base record (preserved across same-lineage guest
    /// restarts; callers persist/rebuild across Partition 0 restarts).
    base_state: AgentBaseState,
    /// Sender-local root `BlkPtr` corresponding to `base_state.current()`.
    base_root_bp: Option<BlkPtr>,
    /// Sender `ObjSetRoot::next_generation` corresponding to `base_root_bp`,
    /// enabling exact target-only incremental `replace` classification without
    /// reading old base blocks.
    base_next_generation: Option<u64>,
    /// Bounded cache mapping recently staged `root_bp`s to their `next_generation`.
    staged_next_gens: VecDeque<(BlkPtr, u64)>,
    /// Set when a restart invalidated the previous base record; cleared on next pin/recv.
    base_invalidated_by_restart: bool,
    /// Ephemeral restart epoch incremented on every guest restart.
    epoch: u64,
    /// Base-record generation incremented on rollback, branch switch, or
    /// base-invalidating restart to reject late stale `confirm_staged_pin` calls.
    base_gen: u64,
    /// Ephemeral consumer cursor for `SNAP_CTRL_G2P_RING`.
    g2p_tail: u32,
    /// Ephemeral producer cursor shadow for `SNAP_CTRL_P2G_RING`.
    p2g_head: u32,
    /// Highest committed TXG accepted in the current epoch.
    last_ack_txg: Option<Txg>,
    /// Highest committed `hold_id` accepted in the current epoch.
    last_acked_hold_id: Option<u64>,
    /// Bounded FIFO + set of the most recent `MAX_TRACKED_REVOKED_HOLDS` hold
    /// IDs revoked in the current epoch.
    revoked_holds_order: VecDeque<u64>,
    revoked_holds_set: BTreeSet<u64>,
    /// Currently executing send for this agent, if any.
    in_flight: Option<InFlightSend>,
    /// Pending `SnapRelease` messages awaiting space in `SNAP_CTRL_P2G_RING`.
    pending_releases: VecDeque<SnapRelease>,
    /// Set if a `P2G` head update succeeded but `EV_SNAP_DOORBELL` injection failed.
    doorbell_pending: bool,
}

impl AgentStreamState {
    fn new(config: AgentStreamConfig) -> Self {
        let lineage_id = config.lineage_id;
        Self {
            config,
            base_state: AgentBaseState::with_lineage(lineage_id),
            base_root_bp: None,
            base_next_generation: None,
            staged_next_gens: VecDeque::new(),
            base_invalidated_by_restart: false,
            epoch: 0,
            base_gen: 0,
            g2p_tail: 0,
            p2g_head: 0,
            last_ack_txg: None,
            last_acked_hold_id: None,
            revoked_holds_order: VecDeque::new(),
            revoked_holds_set: BTreeSet::new(),
            in_flight: None,
            pending_releases: VecDeque::new(),
            doorbell_pending: false,
        }
    }

    fn record_revoked_hold(&mut self, hold_id: u64) -> bool {
        if self.revoked_holds_set.insert(hold_id) {
            if self.revoked_holds_order.len() >= MAX_TRACKED_REVOKED_HOLDS {
                if let Some(evicted) = self.revoked_holds_order.pop_front() {
                    self.revoked_holds_set.remove(&evicted);
                }
            }
            self.revoked_holds_order.push_back(hold_id);
            true
        } else {
            false
        }
    }

    fn enqueue_release(&mut self, release: SnapRelease) -> Result<(), StreamerError> {
        if self.pending_releases.len() >= MAX_PENDING_RELEASES_PER_AGENT {
            return Err(StreamerError::PendingReleaseQueueFull {
                agent_id: self.config.agent_id,
            });
        }
        self.pending_releases.push_back(release);
        Ok(())
    }

    fn validate_root_blkptr(&self, root_bp: &BlkPtr, ack_txg: Txg) -> Result<(), StreamerError> {
        if root_bp.is_hole() {
            if *root_bp != BlkPtr::hole() {
                return Err(StreamerError::RootBlkPtrOutOfBounds);
            }
            return Ok(());
        }
        let start = self.config.layout.data_start().get();
        let end = self.config.layout.data_end().get();
        let off = root_bp.offset_blocks.get();
        if off < start
            || off >= end
            || root_bp.birth_txg > ack_txg
            || root_bp.birth_txg == Txg::ZERO
        {
            return Err(StreamerError::RootBlkPtrOutOfBounds);
        }
        Ok(())
    }
}

/// Multi-tenant Partition 0 checkpoint streamer (`CK05`).
#[derive(Clone, Debug, Default)]
pub struct CheckpointStreamer {
    agents: BTreeMap<AgentId, AgentStreamState>,
    metrics: StreamerMetrics,
}

impl CheckpointStreamer {
    /// Creates an empty [`CheckpointStreamer`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            agents: BTreeMap::new(),
            metrics: StreamerMetrics {
                acks_accepted: 0,
                acks_skipped: 0,
                acks_rejected: 0,
                full_sends: 0,
                incremental_sends: 0,
                fallbacks_to_full: 0,
                sends_aborted_revoke: 0,
                sends_aborted_restart: 0,
                sends_failed_error: 0,
                revokes_accepted: 0,
                revokes_rejected: 0,
                releases_enqueued: 0,
                releases_posted: 0,
                releases_deferred_ring_full: 0,
                guest_restarts: 0,
                doorbells_injected: 0,
            },
        }
    }

    /// Registers a new agent partition with the streamer.
    pub fn register_agent(&mut self, config: AgentStreamConfig) -> Result<(), StreamerError> {
        config.validate()?;
        let agent_id = config.agent_id;
        if self.agents.contains_key(&agent_id) {
            return Err(StreamerError::DuplicateAgent(agent_id));
        }
        if self
            .agents
            .values()
            .any(|existing| existing.config.volume_prefix == config.volume_prefix)
        {
            return Err(StreamerError::DuplicateVolumePrefix);
        }
        self.agents.insert(agent_id, AgentStreamState::new(config));
        Ok(())
    }

    /// Returns cumulative streamer metrics.
    #[inline]
    pub const fn metrics(&self) -> &StreamerMetrics {
        &self.metrics
    }

    /// Returns the durable pinned [`BaseRecord`] for `agent_id`, if any.
    pub fn base_record(&self, agent_id: AgentId) -> Result<Option<&BaseRecord>, StreamerError> {
        Ok(self.agent(agent_id)?.base_state.current())
    }

    /// Returns the active [`AgentBaseState`] for `agent_id`.
    pub fn base_state(&self, agent_id: AgentId) -> Result<&AgentBaseState, StreamerError> {
        Ok(&self.agent(agent_id)?.base_state)
    }

    /// Returns the current restart epoch for `agent_id`.
    pub fn agent_epoch(&self, agent_id: AgentId) -> Result<u64, StreamerError> {
        Ok(self.agent(agent_id)?.epoch)
    }

    /// Returns the current base-record generation for `agent_id`.
    ///
    /// Incremented on rollback, branch switch, and base-invalidating restart so
    /// late confirmations from an earlier generation are rejected with
    /// [`StreamerError::StaleBaseGeneration`].
    pub fn agent_base_gen(&self, agent_id: AgentId) -> Result<u64, StreamerError> {
        Ok(self.agent(agent_id)?.base_gen)
    }

    /// Returns the pinned `ObjSetRoot` block pointer associated with
    /// `agent_id`'s current base record, if any.
    pub fn base_root_bp(&self, agent_id: AgentId) -> Result<Option<BlkPtr>, StreamerError> {
        Ok(self.agent(agent_id)?.base_root_bp)
    }

    /// Returns the number of queued `SnapRelease` messages awaiting `P2G` space.
    pub fn pending_release_count(&self, agent_id: AgentId) -> Result<usize, StreamerError> {
        Ok(self.agent(agent_id)?.pending_releases.len())
    }

    /// Returns `true` if `agent_id` currently has an in-flight send.
    pub fn has_in_flight(&self, agent_id: AgentId) -> Result<bool, StreamerError> {
        Ok(self.agent(agent_id)?.in_flight.is_some())
    }

    /// Returns `true` if `agent_id` has a pending `EV_SNAP_DOORBELL` retry.
    pub fn doorbell_pending(&self, agent_id: AgentId) -> Result<bool, StreamerError> {
        Ok(self.agent(agent_id)?.doorbell_pending)
    }

    /// Updates an agent's fast-path [`BaseRecord`] after `CK06` pins a manifest
    /// with the coordinator, using the sending pool's explicit **local** TXG.
    pub fn confirm_pin(
        &mut self,
        agent_id: AgentId,
        manifest_id: ManifestId,
        base_logical_digest: [u8; DIGEST_128_LEN],
        local_txg: Txg,
        root_bp: BlkPtr,
        lineage_id: LineageId,
    ) -> Result<(), StreamerError> {
        let state = self.agent_mut(agent_id)?;
        let next_gen = state
            .staged_next_gens
            .iter()
            .rev()
            .find(|(bp, _)| *bp == root_bp)
            .map(|(_, g)| *g);
        if let Some(g) = next_gen {
            state.base_state.set_from_pin_with_next_gen(
                manifest_id,
                base_logical_digest,
                local_txg,
                lineage_id,
                g,
            )?;
        } else {
            state.base_state.set_from_pin(
                manifest_id,
                base_logical_digest,
                local_txg,
                lineage_id,
            )?;
        }
        state.config.lineage_id = lineage_id;
        state.base_root_bp = Some(root_bp);
        state.base_next_generation = state.base_state.next_generation();
        state.base_invalidated_by_restart = false;
        Ok(())
    }

    /// Like [`Self::confirm_pin`], additionally recording the base root's
    /// `ObjSetRoot::next_generation` directly inside [`BaseRecord`] (used by
    /// `seed_base_from_restore` so the very first send after restore/fork runs
    /// target-only incrementally with zero base block reads).
    #[allow(clippy::too_many_arguments)]
    pub fn confirm_pin_with_next_gen(
        &mut self,
        agent_id: AgentId,
        manifest_id: ManifestId,
        base_logical_digest: [u8; DIGEST_128_LEN],
        local_txg: Txg,
        root_bp: BlkPtr,
        lineage_id: LineageId,
        next_generation: Option<u64>,
    ) -> Result<(), StreamerError> {
        self.confirm_pin(
            agent_id,
            manifest_id,
            base_logical_digest,
            local_txg,
            root_bp,
            lineage_id,
        )?;
        if let Some(g) = next_generation {
            let state = self.agent_mut(agent_id)?;
            state.base_state.set_from_pin_with_next_gen(
                manifest_id,
                base_logical_digest,
                local_txg,
                lineage_id,
                g,
            )?;
            state.base_next_generation = Some(g);
        }
        Ok(())
    }

    /// Updates an agent's fast-path [`BaseRecord`] after verifying both
    /// `staged_epoch` and `staged_base_gen` match the agent's live state.
    ///
    /// Rejects stale checkpoints from an earlier guest-restart epoch
    /// ([`StreamerError::StaleEpoch`]) or earlier base generation after a
    /// rollback, branch switch, or base-invalidating restart
    /// ([`StreamerError::StaleBaseGeneration`]), without clearing
    /// `base_invalidated_by_restart` or mutating the active [`BaseRecord`].
    #[allow(clippy::too_many_arguments)]
    pub fn confirm_pin_checked(
        &mut self,
        agent_id: AgentId,
        staged_epoch: u64,
        staged_base_gen: u64,
        manifest_id: ManifestId,
        base_logical_digest: [u8; DIGEST_128_LEN],
        local_txg: Txg,
        root_bp: BlkPtr,
        lineage_id: LineageId,
    ) -> Result<(), StreamerError> {
        let state = self.agent(agent_id)?;
        if staged_epoch != state.epoch {
            return Err(StreamerError::StaleEpoch {
                staged_epoch,
                current_epoch: state.epoch,
            });
        }
        if staged_base_gen != state.base_gen {
            return Err(StreamerError::StaleBaseGeneration {
                staged_base_gen,
                current_base_gen: state.base_gen,
            });
        }
        self.confirm_pin(
            agent_id,
            manifest_id,
            base_logical_digest,
            local_txg,
            root_bp,
            lineage_id,
        )
    }

    /// Convenience helper confirming a pin directly from a [`StagedCheckpoint`].
    ///
    /// Rejects stale checkpoints staged in an earlier guest-restart epoch
    /// ([`StreamerError::StaleEpoch`]) or earlier base generation after a
    /// rollback, branch switch, or base-invalidating restart
    /// ([`StreamerError::StaleBaseGeneration`]), without clearing
    /// `base_invalidated_by_restart` or mutating the active [`BaseRecord`].
    pub fn confirm_staged_pin(
        &mut self,
        staged: &StagedCheckpoint,
        manifest_id: ManifestId,
    ) -> Result<(), StreamerError> {
        self.confirm_pin_checked(
            staged.agent_id,
            staged.epoch,
            staged.base_gen,
            manifest_id,
            staged.root_logical_blake3,
            staged.local_txg,
            staged.root_bp,
            staged.lineage_id,
        )
    }

    /// Sets an agent's fast-path [`BaseRecord`] from a committed [`RecvSummary`]
    /// using strictly `summary.local_commit_txg` (never `sender_txg`).
    pub fn set_base_from_recv(
        &mut self,
        agent_id: AgentId,
        received_manifest_id: ManifestId,
        summary: &RecvSummary,
        root_bp: BlkPtr,
    ) -> Result<(), StreamerError> {
        let state = self.agent_mut(agent_id)?;
        state
            .base_state
            .set_from_recv(received_manifest_id, summary)?;
        state.config.lineage_id = summary.header.lineage_id;
        state.base_root_bp = Some(root_bp);
        state.base_next_generation = state.base_state.next_generation();
        state.base_invalidated_by_restart = false;
        Ok(())
    }

    /// Clears an agent's fast-path [`BaseRecord`] after a pool rollback while
    /// preserving its active lineage, forcing the next checkpoint to send full.
    pub fn clear_base_on_rollback(&mut self, agent_id: AgentId) -> Result<(), StreamerError> {
        let state = self.agent_mut(agent_id)?;
        state.base_state.clear_on_rollback();
        state.base_root_bp = None;
        state.base_next_generation = None;
        state.base_invalidated_by_restart = false;
        state.base_gen = state.base_gen.wrapping_add(1);
        Ok(())
    }

    /// Clears an agent's fast-path [`BaseRecord`] without bumping `base_gen`,
    /// so already-published pins queued in `PinBatcher` can still confirm while
    /// the next checkpoint immediately falls back to [`SendMode::Full`].
    pub fn clear_base_keep_gen(&mut self, agent_id: AgentId) -> Result<(), StreamerError> {
        let state = self.agent_mut(agent_id)?;
        state.base_state.clear_on_rollback();
        state.base_root_bp = None;
        state.base_next_generation = None;
        state.base_invalidated_by_restart = false;
        Ok(())
    }

    /// Clears an agent's fast-path [`BaseRecord`] and switches its active lineage.
    pub fn clear_base_on_branch_switch(
        &mut self,
        agent_id: AgentId,
        new_lineage: LineageId,
    ) -> Result<(), StreamerError> {
        let state = self.agent_mut(agent_id)?;
        state.base_state.clear_on_branch_switch(new_lineage);
        state.config.lineage_id = new_lineage;
        state.base_root_bp = None;
        state.base_next_generation = None;
        state.base_invalidated_by_restart = false;
        state.base_gen = state.base_gen.wrapping_add(1);
        Ok(())
    }

    /// Consumes and strictly validates a [`SnapAck`] referenced by a
    /// [`SnapCommitAckNotice`] using single-pass copy-then-validate
    /// ([`read_snap_ack`]).
    ///
    /// Rejects malformed, misaligned, out-of-bounds, mismatched-agent,
    /// mismatched-lineage, stale-TXG, or duplicate/revoked `hold_id` records
    /// cleanly without mutating state.
    pub fn consume_snap_ack_notice(
        &mut self,
        agent_id: AgentId,
        notice: &SnapCommitAckNotice,
        arena: &impl UntypedSliceOps,
    ) -> Result<ValidatedSnapAck, StreamerError> {
        if notice.validate().is_err() {
            self.metrics.acks_rejected = self.metrics.acks_rejected.saturating_add(1);
            return Err(StreamerError::InvalidNotice);
        }
        let notice_agent = AgentId(notice.partition_id);
        if notice_agent != agent_id {
            self.metrics.acks_rejected = self.metrics.acks_rejected.saturating_add(1);
            return Err(StreamerError::NoticeAgentMismatch {
                expected: agent_id,
                actual: notice_agent,
            });
        }
        let ack = match read_snap_ack(arena, notice.ack_dma_off as usize) {
            Ok(ack) => ack,
            Err(err) => {
                self.metrics.acks_rejected = self.metrics.acks_rejected.saturating_add(1);
                return Err(StreamerError::CopyValidate(err));
            }
        };
        self.validate_and_accept_ack(agent_id, ack)
    }

    /// Consumes and strictly validates a zero-padded [`SnapRevoke`] from a
    /// 128-byte-aligned slot in `SNAP_CTRL_G2P_DATA` using single-pass
    /// copy-then-validate ([`read_snap_revoke`]).
    ///
    /// Records the revocation, aborts any matching in-flight send, and enqueues
    /// a `SnapRelease(Cancelled)` record for idempotent reconciliation.
    pub fn consume_snap_revoke(
        &mut self,
        agent_id: AgentId,
        slot_off: usize,
        arena: &impl UntypedSliceOps,
    ) -> Result<(SnapRevoke, bool), StreamerError> {
        let revoke = match read_snap_revoke(arena, slot_off) {
            Ok(rev) => rev,
            Err(err) => {
                self.metrics.revokes_rejected = self.metrics.revokes_rejected.saturating_add(1);
                return Err(StreamerError::CopyValidate(err));
            }
        };
        self.apply_snap_revoke(agent_id, revoke)
    }

    /// Drains all pending entries from an agent's `SNAP_CTRL_G2P_RING` using a
    /// single-pass 128-byte copy per slot (no double fetch).
    ///
    /// Corrupt or rejected slots advance `tail` so a single poisoned entry
    /// cannot wedge the ring.
    pub fn poll_g2p_ring(
        &mut self,
        agent_id: AgentId,
        arena: &impl UntypedSliceOps,
    ) -> Result<Vec<G2pEvent>, StreamerError> {
        let head = arena
            .load_u32_acquire(SNAP_CTRL_G2P_RING.offset + RING_HEADER_HEAD_OFFSET)
            .map_err(StreamerError::Arena)?;
        let initial_tail = self.agent(agent_id)?.g2p_tail;
        let used = head.wrapping_sub(initial_tail);
        if used > SNAP_CTRL_G2P_SLOTS as u32 {
            return Err(StreamerError::RingCorrupt);
        }

        let mut tail = initial_tail;
        let mut events = Vec::new();
        while tail != head {
            let slot_off = snap_ctrl_g2p_slot_offset(tail);
            if !SNAP_CTRL_G2P_DATA.contains_range(slot_off, SNAP_CTRL_G2P_SLOT_SIZE) {
                return Err(StreamerError::RingCorrupt);
            }
            let decoded =
                copy_then_validate::<SNAP_CTRL_G2P_SLOT_SIZE, _, _>(arena, slot_off, |raw| {
                    decode_g2p_slot(raw)
                });
            tail = tail.wrapping_add(1);

            match decoded {
                Ok(G2pRecord::Ack(ack)) => match self.validate_and_accept_ack(agent_id, ack) {
                    Ok(valid) => events.push(G2pEvent::Ack(valid)),
                    Err(err) => events.push(G2pEvent::RejectedSlot(err)),
                },
                Ok(G2pRecord::Revoke(revoke)) => match self.apply_snap_revoke(agent_id, revoke) {
                    Ok((rev, aborted)) => events.push(G2pEvent::Revoke {
                        hold_id: rev.hold_id,
                        reason: rev.reason,
                        aborted_in_flight: aborted,
                    }),
                    Err(err) => events.push(G2pEvent::RejectedSlot(err)),
                },
                Err(err) => {
                    self.metrics.acks_rejected = self.metrics.acks_rejected.saturating_add(1);
                    events.push(G2pEvent::RejectedSlot(StreamerError::CopyValidate(err)));
                }
            }
        }

        if tail != initial_tail {
            let state = self.agent_mut(agent_id)?;
            state.g2p_tail = tail;
            arena
                .store_u32_release(SNAP_CTRL_G2P_RING.offset + RING_HEADER_TAIL_OFFSET, tail)
                .map_err(StreamerError::Arena)?;
        }
        Ok(events)
    }

    /// FIFO variant of [`Self::poll_g2p_ring`] that also enqueues and flushes
    /// `SnapRelease(Error, hold_id)` for any rejected `SnapAckStatus::Committed`
    /// slot whose `hold_id` is not already active in flight or revoked, so a
    /// stale/invalid committed ack never leaks its send hold.
    pub fn poll_g2p_ring_releasing_rejected<I: EventInjector>(
        &mut self,
        agent_id: AgentId,
        arena: &impl UntypedSliceOps,
        injector: &mut I,
    ) -> Result<Vec<G2pEvent>, StreamerError> {
        let head = arena
            .load_u32_acquire(SNAP_CTRL_G2P_RING.offset + RING_HEADER_HEAD_OFFSET)
            .map_err(StreamerError::Arena)?;
        let initial_tail = self.agent(agent_id)?.g2p_tail;
        let used = head.wrapping_sub(initial_tail);
        if used > SNAP_CTRL_G2P_SLOTS as u32 {
            return Err(StreamerError::RingCorrupt);
        }

        let mut tail = initial_tail;
        let mut events = Vec::new();
        let mut need_flush = false;
        while tail != head {
            let slot_off = snap_ctrl_g2p_slot_offset(tail);
            if !SNAP_CTRL_G2P_DATA.contains_range(slot_off, SNAP_CTRL_G2P_SLOT_SIZE) {
                return Err(StreamerError::RingCorrupt);
            }
            let decoded =
                copy_then_validate::<SNAP_CTRL_G2P_SLOT_SIZE, _, _>(arena, slot_off, |raw| {
                    decode_g2p_slot(raw)
                });
            tail = tail.wrapping_add(1);

            match decoded {
                Ok(G2pRecord::Ack(ack)) => match self.validate_and_accept_ack(agent_id, ack) {
                    Ok(valid) => events.push(G2pEvent::Ack(valid)),
                    Err(err) => {
                        if ack.status == SnapAckStatus::Committed && ack.hold_id != 0 {
                            let should_release = {
                                let state = self.agent(agent_id)?;
                                let is_active =
                                    state.in_flight.is_some_and(|f| f.hold_id == ack.hold_id);
                                let is_revoked = state.revoked_holds_set.contains(&ack.hold_id);
                                let is_last_accepted =
                                    state.last_acked_hold_id == Some(ack.hold_id);
                                !is_active && !is_revoked && !is_last_accepted
                            };
                            if should_release {
                                if let Ok(state) = self.agent_mut(agent_id) {
                                    if state
                                        .enqueue_release(SnapRelease {
                                            outcome: SnapReleaseOutcome::Error,
                                            hold_id: ack.hold_id,
                                        })
                                        .is_ok()
                                    {
                                        self.metrics.releases_enqueued =
                                            self.metrics.releases_enqueued.saturating_add(1);
                                        need_flush = true;
                                    }
                                }
                            }
                        }
                        events.push(G2pEvent::RejectedSlot(err));
                    }
                },
                Ok(G2pRecord::Revoke(revoke)) => match self.apply_snap_revoke(agent_id, revoke) {
                    Ok((rev, aborted)) => {
                        need_flush = true;
                        events.push(G2pEvent::Revoke {
                            hold_id: rev.hold_id,
                            reason: rev.reason,
                            aborted_in_flight: aborted,
                        });
                    }
                    Err(err) => events.push(G2pEvent::RejectedSlot(err)),
                },
                Err(err) => {
                    self.metrics.acks_rejected = self.metrics.acks_rejected.saturating_add(1);
                    events.push(G2pEvent::RejectedSlot(StreamerError::CopyValidate(err)));
                }
            }
        }

        if tail != initial_tail {
            let state = self.agent_mut(agent_id)?;
            state.g2p_tail = tail;
            arena
                .store_u32_release(SNAP_CTRL_G2P_RING.offset + RING_HEADER_TAIL_OFFSET, tail)
                .map_err(StreamerError::Arena)?;
        }
        if need_flush {
            let _ = self.flush_pending_releases(agent_id, arena, injector);
        }
        Ok(events)
    }

    /// Chooses [`SendMode::Incremental`] or [`SendMode::Full`] for `agent_id`
    /// targeting `(target_lineage, target_root_bp)`.
    pub fn choose_send_mode(
        &self,
        agent_id: AgentId,
        target_lineage: LineageId,
        target_root_bp: &BlkPtr,
    ) -> Result<(SendMode, Option<FallbackReason>), StreamerError> {
        let state = self.agent(agent_id)?;
        if state.base_invalidated_by_restart {
            return Ok((
                SendMode::Full,
                Some(FallbackReason::BaseInvalidatedByRestart),
            ));
        }
        if state.base_state.current().is_none() {
            return Ok((SendMode::Full, Some(FallbackReason::NoBaseRecord)));
        }
        let Some(base_root_bp) = state.base_root_bp.as_ref() else {
            return Ok((SendMode::Full, Some(FallbackReason::BaseRootMissing)));
        };

        match state
            .base_state
            .check_for_incremental(target_lineage, base_root_bp, target_root_bp)
        {
            Ok(rec) => Ok((
                SendMode::Incremental {
                    base_manifest_id: rec.manifest_id,
                    base_txg: rec.local_txg,
                },
                None,
            )),
            Err(BaseRecordError::NoBase) => {
                Ok((SendMode::Full, Some(FallbackReason::NoBaseRecord)))
            }
            Err(BaseRecordError::LineageMismatch { .. }) => {
                Ok((SendMode::Full, Some(FallbackReason::LineageMismatch)))
            }
            Err(BaseRecordError::BaseDigestMismatch { .. }) => {
                Ok((SendMode::Full, Some(FallbackReason::BaseDigestMismatch)))
            }
            Err(BaseRecordError::BaseTxgRegression { .. }) => {
                Ok((SendMode::Full, Some(FallbackReason::BaseTxgRegression)))
            }
            Err(BaseRecordError::TargetTxgRegression { .. }) => {
                Ok((SendMode::Full, Some(FallbackReason::TargetTxgRegression)))
            }
            Err(BaseRecordError::NonCanonicalHole) => {
                Ok((SendMode::Full, Some(FallbackReason::NonCanonicalBaseHole)))
            }
            Err(BaseRecordError::ObjSet(_)) => {
                Ok((SendMode::Full, Some(FallbackReason::ObjSetError)))
            }
            Err(BaseRecordError::LocalTxgRegression { .. })
            | Err(BaseRecordError::BaseManifestMismatch { .. }) => {
                Ok((SendMode::Full, Some(FallbackReason::BaseDigestMismatch)))
            }
        }
    }

    /// Consumes a `SnapCommitAckNotice`, streams the acknowledged checkpoint
    /// (if `Committed`), and posts `SnapRelease` + `EV_SNAP_DOORBELL`.
    ///
    /// Returns `Ok(None)` for a valid `SnapAck::Skipped` record.
    #[allow(clippy::too_many_arguments)]
    pub fn stream_checkpoint_from_notice<R, E, I>(
        &mut self,
        agent_id: AgentId,
        notice: &SnapCommitAckNotice,
        arena: &impl UntypedSliceOps,
        volume: R,
        tenant_dek: &[u8; PACKFILE_DEK_LEN],
        rng: &mut E,
        injector: &mut I,
    ) -> Result<Option<StagedCheckpoint>, StreamerError>
    where
        R: VolumeBlockReader,
        E: EntropySource + ?Sized,
        I: EventInjector,
    {
        let ack = self.consume_snap_ack_notice(agent_id, notice, arena)?;
        if ack.is_skipped() {
            return Ok(None);
        }
        let staged = self.stream_committed_ack(
            agent_id,
            &ack,
            arena,
            volume,
            tenant_dek,
            rng,
            injector,
            || None,
        )?;
        Ok(Some(staged))
    }

    /// Streams an already-validated committed [`ValidatedSnapAck`] into `CK04`
    /// packfiles and a sealed [`PackIndex`], guaranteeing `SnapRelease`
    /// enqueue/posting on completion, revocation, or error.
    ///
    /// Takes `&ValidatedSnapAck` (whose fields are private) so callers cannot
    /// forge `txg`, `hold_id`, `lineage_id`, or `root_bp`. `cancel_poll` is
    /// invoked between emitted stream records and can return
    /// [`CancelSignal::Revoke`] or [`CancelSignal::Restart`] to abort mid-stream
    /// (in addition to peeking `SNAP_CTRL_G2P_RING` for live `SnapRevoke`
    /// records via `arena`).
    #[allow(clippy::too_many_arguments)]
    pub fn stream_committed_ack<R, E, I, C>(
        &mut self,
        agent_id: AgentId,
        ack: &ValidatedSnapAck,
        arena: &impl UntypedSliceOps,
        volume: R,
        tenant_dek: &[u8; PACKFILE_DEK_LEN],
        rng: &mut E,
        injector: &mut I,
        mut cancel_poll: C,
    ) -> Result<StagedCheckpoint, StreamerError>
    where
        R: VolumeBlockReader,
        E: EntropySource + ?Sized,
        I: EventInjector,
        C: FnMut() -> Option<CancelSignal>,
    {
        if ack.agent_id() != agent_id {
            return Err(StreamerError::NoticeAgentMismatch {
                expected: agent_id,
                actual: ack.agent_id(),
            });
        }
        let (lineage_id, txg, hold_id, root_bp) = match ack.0 {
            ValidatedSnapAckKind::Committed {
                lineage_id,
                txg,
                hold_id,
                root_bp,
                ..
            } => (lineage_id, txg, hold_id, root_bp),
            ValidatedSnapAckKind::Skipped { .. } => {
                return Err(StreamerError::InvalidCommittedAck);
            }
        };

        let (mut mode, mut fallback_reason) =
            self.choose_send_mode(agent_id, lineage_id, &root_bp)?;
        let (config, base_state, base_root_bp, base_next_generation, epoch, base_gen) = {
            let state = self.agent(agent_id)?;
            if lineage_id != state.config.lineage_id {
                return Err(StreamerError::LineageMismatch {
                    expected: state.config.lineage_id,
                    actual: lineage_id,
                });
            }
            if state.in_flight.is_some() {
                return Err(StreamerError::SendAlreadyInFlight(agent_id));
            }
            if state.revoked_holds_set.contains(&hold_id) {
                return Err(StreamerError::DuplicateOrRevokedHoldId(hold_id));
            }
            if state.pending_releases.len() >= MAX_PENDING_RELEASES_PER_AGENT {
                return Err(StreamerError::PendingReleaseQueueFull { agent_id });
            }
            state.config.validate()?;
            (
                state.config.clone(),
                state.base_state,
                state.base_root_bp,
                state.base_next_generation,
                state.epoch,
                state.base_gen,
            )
        };

        // Allocate the block cache before marking `in_flight` so an invalid or
        // unallocatable cache can never wedge the agent.
        let mut cache =
            BlockCache::new(config.cache_blocks).map_err(|_| StreamerError::InvalidCacheBlocks)?;

        {
            let state = self.agent_mut(agent_id)?;
            if state.in_flight.is_some() {
                return Err(StreamerError::SendAlreadyInFlight(agent_id));
            }
            state.in_flight = Some(InFlightSend {
                hold_id,
                txg,
                root_bp,
                mode,
                epoch,
            });
        }

        // Run the streaming send against a strictly read-only BlockIo adapter.
        let mut ro_io = ReadOnlyBlockIo(volume);
        let mut incremental_io_err = false;
        let outcome = {
            let mut sink = PackfileStreamSink::new(
                config.tenant_id.clone(),
                tenant_dek,
                rng,
                &config.volume_prefix,
                config.extent_target_bytes,
                config.max_staged_bytes,
                config.try_lz4,
                || {
                    if let Some(sig) = cancel_poll() {
                        return Some(sig);
                    }
                    poll_ring_for_revoke(arena, hold_id)
                },
            );

            let send_res = match mode {
                SendMode::Full => send_full(
                    &mut ro_io,
                    &mut cache,
                    &config.layout,
                    &root_bp,
                    lineage_id,
                    &mut sink,
                )
                .map_err(map_send_error),
                SendMode::Incremental { .. } => if let Some(next_gen) = base_next_generation {
                    send_incremental_from_base_record_with_next_gen(
                        &mut ro_io,
                        &mut cache,
                        &config.layout,
                        &base_state,
                        next_gen,
                        &root_bp,
                        lineage_id,
                        &mut sink,
                    )
                } else {
                    let base_bp = base_root_bp.unwrap_or_else(BlkPtr::hole);
                    send_incremental_with_base(
                        &mut ro_io,
                        &mut cache,
                        &config.layout,
                        &base_state,
                        &base_bp,
                        &root_bp,
                        lineage_id,
                        &mut sink,
                    )
                }
                .map_err(|err| {
                    if matches!(
                        err,
                        BaseSendError::Send(SendError::Tree(snapfs_core::TreeError::Io(_)))
                    ) {
                        incremental_io_err = true;
                    }
                    match err {
                        BaseSendError::Base(b) => StreamerError::BaseRecord(b),
                        BaseSendError::Send(s) => map_send_error(s),
                    }
                }),
            };

            match send_res {
                Ok(summary) => sink.finalize(summary),
                Err(err) => Err(err),
            }
        };

        // P2-1: If an incremental send fails strictly with a non-I/O `SendFailed`
        // (e.g., unheld base block reused/corrupted), keep `hold_id` active, clear
        // the stale local base (preserving `base_gen` so queued pins still confirm),
        // and retry `send_full` reusing the cleared `BlockCache` so we cannot fail
        // early with `in_flight` left set.
        let outcome = if matches!(mode, SendMode::Incremental { .. })
            && !incremental_io_err
            && matches!(outcome, Err(StreamerError::SendFailed))
        {
            if let Some(state) = self.agents.get_mut(&agent_id) {
                state.base_state.clear_on_rollback();
                state.base_root_bp = None;
                state.base_next_generation = None;
                state.base_invalidated_by_restart = false;
                if let Some(inf) = state.in_flight.as_mut() {
                    inf.mode = SendMode::Full;
                }
            }
            mode = SendMode::Full;
            fallback_reason = Some(FallbackReason::BaseDigestMismatch);
            cache.clear_unpinned();
            cache.reset_stats();
            let mut fallback_sink = PackfileStreamSink::new(
                config.tenant_id.clone(),
                tenant_dek,
                rng,
                &config.volume_prefix,
                config.extent_target_bytes,
                config.max_staged_bytes,
                config.try_lz4,
                || {
                    if let Some(sig) = cancel_poll() {
                        return Some(sig);
                    }
                    poll_ring_for_revoke(arena, hold_id)
                },
            );
            let full_res = send_full(
                &mut ro_io,
                &mut cache,
                &config.layout,
                &root_bp,
                lineage_id,
                &mut fallback_sink,
            )
            .map_err(map_send_error);
            match full_res {
                Ok(summary) => fallback_sink.finalize(summary),
                Err(err) => Err(err),
            }
        } else {
            outcome
        };

        // Clear `in_flight` on non-restart exits and drop `sink` before
        // returning on error so partial packfile writers and keys are zeroized
        // and never published. On `Restarted`, `handle_guest_restart` takes
        // `in_flight` itself so `sends_aborted_restart` and `cancelled_hold_id`
        // are recorded accurately.
        let (final_result, final_release) = match outcome {
            Ok(bundle) => {
                let target_next_gen = bundle.summary.target_next_generation;
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.in_flight = None;
                    if state.staged_next_gens.len() >= 8 {
                        state.staged_next_gens.pop_front();
                    }
                    state.staged_next_gens.push_back((root_bp, target_next_gen));
                }
                match mode {
                    SendMode::Full => {
                        self.metrics.full_sends = self.metrics.full_sends.saturating_add(1);
                    }
                    SendMode::Incremental { .. } => {
                        self.metrics.incremental_sends =
                            self.metrics.incremental_sends.saturating_add(1);
                    }
                }
                if fallback_reason.is_some() {
                    self.metrics.fallbacks_to_full =
                        self.metrics.fallbacks_to_full.saturating_add(1);
                }
                (Ok(bundle), Some(SnapReleaseOutcome::Staged))
            }
            Err(StreamerError::Revoked { reason, .. }) => {
                self.metrics.sends_aborted_revoke =
                    self.metrics.sends_aborted_revoke.saturating_add(1);
                self.metrics.revokes_accepted = self.metrics.revokes_accepted.saturating_add(1);
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.in_flight = None;
                    let _ = state.record_revoked_hold(hold_id);
                }
                (
                    Err(StreamerError::Revoked { hold_id, reason }),
                    Some(SnapReleaseOutcome::Cancelled),
                )
            }
            Err(StreamerError::Restarted { .. }) => {
                // Guest restarted mid-stream: abort cleanly, reset ephemeral
                // state (preserving in-memory pinned BaseRecord), and do NOT post
                // a stale pre-restart SnapRelease into the new guest's ring.
                let _ = self.handle_guest_restart(agent_id, false);
                return Err(StreamerError::Restarted { agent_id, hold_id });
            }
            Err(err) => {
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.in_flight = None;
                }
                self.metrics.sends_failed_error = self.metrics.sends_failed_error.saturating_add(1);
                (Err(err), Some(SnapReleaseOutcome::Error))
            }
        };

        let mut release_posted = false;
        if let Some(outcome) = final_release {
            let release = SnapRelease { outcome, hold_id };
            if let Some(state) = self.agents.get_mut(&agent_id) {
                state.enqueue_release(release)?;
                self.metrics.releases_enqueued = self.metrics.releases_enqueued.saturating_add(1);
            }
            if let Ok(report) = self.flush_pending_releases(agent_id, arena, injector) {
                release_posted = report.remaining == 0 && !self.agent(agent_id)?.doorbell_pending;
            }
        }

        let bundle = final_result?;
        let base = match mode {
            SendMode::Full => None,
            SendMode::Incremental {
                base_manifest_id, ..
            } => Some(base_manifest_id),
        };

        Ok(StagedCheckpoint {
            agent_id,
            tenant_id: config.tenant_id,
            lineage_id,
            hold_id,
            local_txg: txg,
            root_bp,
            root_phys_blake3: bundle.summary.header.target_root_phys,
            root_logical_blake3: bundle.summary.header.target_root_logical,
            base,
            mode,
            fallback_reason,
            send_summary: bundle.summary,
            packs: bundle.packs,
            index_id: bundle.index_id,
            index_ref: bundle.index_ref,
            index_bytes: bundle.index_bytes,
            stream_byte_len: bundle.stream_byte_len,
            epoch,
            base_gen,
            release_posted,
        })
    }

    /// Cancels a validated committed [`ValidatedSnapAck`] without reading the
    /// volume or touching any DEK/packfile, enqueuing and flushing
    /// `SnapRelease(Error, hold_id)` so the guest does not stall at the
    /// two-hold cap (e.g., when the tenant's DEK was evicted or destroyed).
    pub fn release_ack_with_error<I: EventInjector>(
        &mut self,
        agent_id: AgentId,
        ack: &ValidatedSnapAck,
        arena: &impl UntypedSliceOps,
        injector: &mut I,
    ) -> Result<FlushReleasesReport, StreamerError> {
        if ack.agent_id() != agent_id {
            return Err(StreamerError::NoticeAgentMismatch {
                expected: agent_id,
                actual: ack.agent_id(),
            });
        }
        let hold_id = match ack.0 {
            ValidatedSnapAckKind::Committed { hold_id, .. } => hold_id,
            ValidatedSnapAckKind::Skipped { .. } => {
                return Err(StreamerError::InvalidCommittedAck);
            }
        };
        let state = self.agent_mut(agent_id)?;
        state.enqueue_release(SnapRelease {
            outcome: SnapReleaseOutcome::Error,
            hold_id,
        })?;
        self.metrics.releases_enqueued = self.metrics.releases_enqueued.saturating_add(1);
        self.metrics.sends_failed_error = self.metrics.sends_failed_error.saturating_add(1);
        self.flush_pending_releases(agent_id, arena, injector)
    }

    /// Publishes queued `SnapRelease` records into the agent's
    /// `SNAP_CTRL_P2G_RING` and injects `EV_SNAP_DOORBELL`.
    ///
    /// Entries remain queued and `p2g_head` stays unchanged until
    /// `store_u32_release(HEAD, new_head)` succeeds, so a failed `write_bytes`
    /// or `store_u32_release` never loses any `SnapRelease`. On ring-full,
    /// remaining entries stay queued in FIFO order for safe retry. If
    /// `injector.inject_event` fails after advancing `head`, `doorbell_pending`
    /// stays set so the next call re-injects `EV_SNAP_DOORBELL` without
    /// duplicating any `SnapRelease`.
    pub fn flush_pending_releases<I: EventInjector>(
        &mut self,
        agent_id: AgentId,
        arena: &impl UntypedSliceOps,
        injector: &mut I,
    ) -> Result<FlushReleasesReport, StreamerError> {
        let state = self.agent_mut(agent_id)?;
        let tail = arena
            .load_u32_acquire(SNAP_CTRL_P2G_RING.offset + RING_HEADER_TAIL_OFFSET)
            .map_err(StreamerError::Arena)?;
        let initial_head = state.p2g_head;
        let used = initial_head.wrapping_sub(tail);
        if used > SNAP_CTRL_P2G_SLOTS as u32 {
            return Err(StreamerError::RingCorrupt);
        }

        let free_slots = SNAP_CTRL_P2G_SLOTS - used as usize;
        let pending_len = state.pending_releases.len();
        let to_post = pending_len.min(free_slots);
        let hit_full = pending_len > free_slots;

        let mut new_head = initial_head;
        let mut written = 0usize;
        let mut write_err = None;
        for release in state.pending_releases.iter().take(to_post) {
            let encoded: [u8; SNAP_RELEASE_LEN] = release.encode();
            let slot_off = snap_ctrl_p2g_slot_offset(new_head);
            if let Err(err) = arena.write_bytes(slot_off, &encoded) {
                write_err = Some(err);
                break;
            }
            new_head = new_head.wrapping_add(1);
            written += 1;
        }

        // Only advance `p2g_head` and dequeue entries after the guest-visible
        // `head` store succeeds. If `store_u32_release` fails, all entries stay
        // queued and `p2g_head` stays unchanged so retry safely overwrites the
        // uncommitted slots.
        let mut posted = 0usize;
        if written > 0 {
            if let Err(err) = arena.store_u32_release(
                SNAP_CTRL_P2G_RING.offset + RING_HEADER_HEAD_OFFSET,
                new_head,
            ) {
                return Err(StreamerError::Arena(err));
            }
            arena.fence_seq_cst();
            state.p2g_head = new_head;
            for _ in 0..written {
                let _ = state.pending_releases.pop_front();
            }
            state.doorbell_pending = true;
            posted = written;
        }

        let remaining = state.pending_releases.len();
        let need_doorbell = state.doorbell_pending;

        if hit_full {
            self.metrics.releases_deferred_ring_full =
                self.metrics.releases_deferred_ring_full.saturating_add(1);
        }
        self.metrics.releases_posted = self.metrics.releases_posted.saturating_add(posted as u64);

        if let Some(err) = write_err {
            return Err(StreamerError::Arena(err));
        }

        let mut doorbell_injected = false;
        if need_doorbell {
            injector
                .inject_event(agent_id.0, EV_SNAP_DOORBELL)
                .map_err(StreamerError::EventInject)?;
            if let Some(s) = self.agents.get_mut(&agent_id) {
                s.doorbell_pending = false;
            }
            self.metrics.doorbells_injected = self.metrics.doorbells_injected.saturating_add(1);
            doorbell_injected = true;
        }

        Ok(FlushReleasesReport {
            posted,
            remaining,
            doorbell_injected,
        })
    }

    /// Handles a guest restart for `agent_id` (§6.3 step 5).
    ///
    /// Cancels any in-flight send, resets ephemeral ring cursors and hold
    /// tracking, discards stale pre-restart pending releases, and either
    /// preserves the durable pinned [`BaseRecord`] (`invalidate_base = false`)
    /// or invalidates it cleanly (`invalidate_base = true`, forcing the next
    /// checkpoint to send full).
    pub fn handle_guest_restart(
        &mut self,
        agent_id: AgentId,
        invalidate_base: bool,
    ) -> Result<RestartReport, StreamerError> {
        let state = self.agent_mut(agent_id)?;
        state.epoch = state.epoch.wrapping_add(1);
        let new_epoch = state.epoch;

        let cancelled_hold_id = state.in_flight.take().map(|f| f.hold_id);
        let discarded_pending_releases = state.pending_releases.len();
        state.pending_releases.clear();
        state.doorbell_pending = false;
        state.g2p_tail = 0;
        state.p2g_head = 0;
        state.last_ack_txg = None;
        state.last_acked_hold_id = None;
        state.revoked_holds_order.clear();
        state.revoked_holds_set.clear();
        state.staged_next_gens.clear();

        if invalidate_base {
            state.base_state.clear_on_rollback();
            state.base_root_bp = None;
            state.base_next_generation = None;
            state.base_invalidated_by_restart = true;
            state.base_gen = state.base_gen.wrapping_add(1);
        }

        let base_preserved = !invalidate_base && state.base_state.current().is_some();

        self.metrics.guest_restarts = self.metrics.guest_restarts.saturating_add(1);
        if cancelled_hold_id.is_some() {
            self.metrics.sends_aborted_restart =
                self.metrics.sends_aborted_restart.saturating_add(1);
        }

        Ok(RestartReport {
            agent_id,
            new_epoch,
            cancelled_hold_id,
            discarded_pending_releases,
            base_preserved,
        })
    }

    fn validate_and_accept_ack(
        &mut self,
        agent_id: AgentId,
        ack: SnapAck,
    ) -> Result<ValidatedSnapAck, StreamerError> {
        let state = self.agent_mut(agent_id)?;
        let expected_lineage = state.config.lineage_id;
        if ack.lineage_id != expected_lineage {
            self.metrics.acks_rejected = self.metrics.acks_rejected.saturating_add(1);
            return Err(StreamerError::LineageMismatch {
                expected: expected_lineage,
                actual: ack.lineage_id,
            });
        }

        match ack.status {
            SnapAckStatus::Skipped => {
                self.metrics.acks_skipped = self.metrics.acks_skipped.saturating_add(1);
                Ok(ValidatedSnapAck::skipped(agent_id, ack.lineage_id))
            }
            SnapAckStatus::Committed => {
                if ack.txg == 0 || ack.hold_id == 0 {
                    self.metrics.acks_rejected = self.metrics.acks_rejected.saturating_add(1);
                    return Err(StreamerError::InvalidCommittedAck);
                }
                let root_bp = match BlkPtr::decode(&ack.root_blkptr) {
                    Ok(bp) => bp,
                    Err(err) => {
                        self.metrics.acks_rejected = self.metrics.acks_rejected.saturating_add(1);
                        return Err(StreamerError::InvalidRootBlkPtr(err));
                    }
                };
                let txg = Txg::new(ack.txg);
                if let Err(err) = state.validate_root_blkptr(&root_bp, txg) {
                    self.metrics.acks_rejected = self.metrics.acks_rejected.saturating_add(1);
                    return Err(err);
                }
                if let Some(last_txg) = state.last_ack_txg {
                    if txg < last_txg {
                        self.metrics.acks_rejected = self.metrics.acks_rejected.saturating_add(1);
                        return Err(StreamerError::StaleTxg {
                            last_seen_txg: last_txg,
                            received_txg: txg,
                        });
                    }
                }
                if state.revoked_holds_set.contains(&ack.hold_id)
                    || state
                        .last_acked_hold_id
                        .is_some_and(|last| ack.hold_id <= last)
                    || state.in_flight.is_some_and(|f| f.hold_id == ack.hold_id)
                {
                    self.metrics.acks_rejected = self.metrics.acks_rejected.saturating_add(1);
                    return Err(StreamerError::DuplicateOrRevokedHoldId(ack.hold_id));
                }

                state.last_ack_txg = Some(txg);
                state.last_acked_hold_id = Some(ack.hold_id);
                self.metrics.acks_accepted = self.metrics.acks_accepted.saturating_add(1);
                Ok(ValidatedSnapAck::committed(
                    agent_id,
                    ack.lineage_id,
                    txg,
                    ack.hold_id,
                    root_bp,
                ))
            }
        }
    }

    fn apply_snap_revoke(
        &mut self,
        agent_id: AgentId,
        revoke: SnapRevoke,
    ) -> Result<(SnapRevoke, bool), StreamerError> {
        if revoke.hold_id == 0 {
            self.metrics.revokes_rejected = self.metrics.revokes_rejected.saturating_add(1);
            return Err(StreamerError::InvalidRevokeHoldId);
        }
        let state = self.agent_mut(agent_id)?;
        let aborted_in_flight = state
            .in_flight
            .as_ref()
            .is_some_and(|in_flight| in_flight.hold_id == revoke.hold_id);
        let already_revoked = state.revoked_holds_set.contains(&revoke.hold_id);

        // Preserve one reserved release slot for any active in-flight send so
        // an external revoke cannot steal it and cause a release drop.
        if !already_revoked && !aborted_in_flight {
            let reserved = usize::from(state.in_flight.is_some());
            if state.pending_releases.len().saturating_add(reserved)
                >= MAX_PENDING_RELEASES_PER_AGENT
            {
                return Err(StreamerError::PendingReleaseQueueFull { agent_id });
            }
        }

        let newly_recorded = state.record_revoked_hold(revoke.hold_id);

        // Reconcile release state idempotently for revocations not attached to
        // an actively executing send (which posts Cancelled upon unwinding).
        if newly_recorded && !aborted_in_flight {
            state.enqueue_release(SnapRelease {
                outcome: SnapReleaseOutcome::Cancelled,
                hold_id: revoke.hold_id,
            })?;
            self.metrics.releases_enqueued = self.metrics.releases_enqueued.saturating_add(1);
        }

        self.metrics.revokes_accepted = self.metrics.revokes_accepted.saturating_add(1);
        Ok((revoke, aborted_in_flight))
    }

    fn agent(&self, agent_id: AgentId) -> Result<&AgentStreamState, StreamerError> {
        self.agents
            .get(&agent_id)
            .ok_or(StreamerError::UnknownAgent(agent_id))
    }

    fn agent_mut(&mut self, agent_id: AgentId) -> Result<&mut AgentStreamState, StreamerError> {
        self.agents
            .get_mut(&agent_id)
            .ok_or(StreamerError::UnknownAgent(agent_id))
    }
}

/// Scans `SNAP_CTRL_G2P_RING` non-destructively using single-pass copies to
/// detect a live `SnapRevoke` targeting `hold_id` while `send` is executing.
fn poll_ring_for_revoke(arena: &impl UntypedSliceOps, hold_id: u64) -> Option<CancelSignal> {
    let head = arena
        .load_u32_acquire(SNAP_CTRL_G2P_RING.offset + RING_HEADER_HEAD_OFFSET)
        .ok()?;
    let tail = arena
        .load_u32_acquire(SNAP_CTRL_G2P_RING.offset + RING_HEADER_TAIL_OFFSET)
        .ok()?;
    let used = head.wrapping_sub(tail);
    if used == 0 || used > SNAP_CTRL_G2P_SLOTS as u32 {
        return None;
    }
    let mut cur = tail;
    while cur != head {
        let slot_off = snap_ctrl_g2p_slot_offset(cur);
        if SNAP_CTRL_G2P_DATA.contains_range(slot_off, SNAP_CTRL_G2P_SLOT_SIZE) {
            if let Ok(G2pRecord::Revoke(rev)) =
                copy_then_validate::<SNAP_CTRL_G2P_SLOT_SIZE, _, _>(arena, slot_off, |raw| {
                    decode_g2p_slot(raw)
                })
            {
                if rev.hold_id == hold_id {
                    return Some(CancelSignal::Revoke(rev.reason));
                }
            }
        }
        cur = cur.wrapping_add(1);
    }
    None
}

fn map_send_error(err: SendError<StreamerError>) -> StreamerError {
    match err {
        SendError::Sink(sink_err) => sink_err,
        _ => StreamerError::SendFailed,
    }
}

struct FinalizedStreamBundle {
    summary: SendSummary,
    packs: Vec<StagedPack>,
    index_id: IndexId,
    index_ref: ObjectRef,
    index_bytes: Vec<u8>,
    stream_byte_len: u64,
}

fn format_hex16(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Streaming [`StreamSink`] that batches canonical `snapfs-core` records into
/// `CK04` encrypted packfiles and builds a sealed [`PackIndex`].
struct PackfileStreamSink<'a, E: EntropySource + ?Sized, F> {
    tenant_id: TenantId,
    tenant_dek: Zeroizing<[u8; PACKFILE_DEK_LEN]>,
    rng: &'a mut E,
    volume_prefix: &'a str,
    extent_target_bytes: usize,
    max_staged_bytes: usize,
    staged_ciphertext_bytes: usize,
    try_lz4: bool,
    extent_buf: Vec<u8>,
    extent_seq: u32,
    writer: Option<PackfileWriter>,
    current_pack_extents: Vec<(ExtentKey, WrittenExtent)>,
    index: PackIndex,
    packs: Vec<StagedPack>,
    stream_byte_len: u64,
    cancel_check: F,
}

impl<'a, E: EntropySource + ?Sized, F: FnMut() -> Option<CancelSignal>>
    PackfileStreamSink<'a, E, F>
{
    #[allow(clippy::too_many_arguments)]
    fn new(
        tenant_id: TenantId,
        tenant_dek: &[u8; PACKFILE_DEK_LEN],
        rng: &'a mut E,
        volume_prefix: &'a str,
        extent_target_bytes: usize,
        max_staged_bytes: usize,
        try_lz4: bool,
        cancel_check: F,
    ) -> Self {
        let index = PackIndex::new(tenant_id.clone());
        Self {
            tenant_id,
            tenant_dek: Zeroizing::new(*tenant_dek),
            rng,
            volume_prefix,
            extent_target_bytes,
            max_staged_bytes,
            staged_ciphertext_bytes: 0,
            try_lz4,
            extent_buf: Vec::with_capacity(extent_target_bytes.min(128 * 1024)),
            extent_seq: 0,
            writer: None,
            current_pack_extents: Vec::new(),
            index,
            packs: Vec::new(),
            stream_byte_len: 0,
            cancel_check,
        }
    }

    fn check_staged_limit(&self, additional: usize) -> Result<usize, StreamerError> {
        let required = self.staged_ciphertext_bytes.checked_add(additional).ok_or(
            StreamerError::StagingLimitExceeded {
                limit: self.max_staged_bytes,
                required: usize::MAX,
            },
        )?;
        if required > self.max_staged_bytes {
            return Err(StreamerError::StagingLimitExceeded {
                limit: self.max_staged_bytes,
                required,
            });
        }
        Ok(required)
    }

    fn check_cancelled(&mut self) -> Result<(), StreamerError> {
        if let Some(sig) = (self.cancel_check)() {
            return match sig {
                CancelSignal::Revoke(reason) => Err(StreamerError::Revoked { hold_id: 0, reason }),
                CancelSignal::Restart => Err(StreamerError::Restarted {
                    agent_id: AgentId(0),
                    hold_id: 0,
                }),
            };
        }
        Ok(())
    }

    fn ensure_writer(&mut self) -> Result<&mut PackfileWriter, PackfileError> {
        if self.writer.is_none() {
            let writer = PackfileWriter::new(self.tenant_id.clone(), &self.tenant_dek, self.rng)?;
            self.writer = Some(writer);
        }
        Ok(self.writer.as_mut().expect("writer just initialized"))
    }

    fn seal_current_pack(&mut self) -> Result<(), StreamerError> {
        let Some(writer) = self.writer.take() else {
            return Ok(());
        };
        let sealed = writer.finish()?;
        let new_total = self.check_staged_limit(sealed.bytes.len())?;
        let pack_key = format!(
            "{}/pack-{}",
            self.volume_prefix,
            format_hex16(sealed.pack_id.as_bytes())
        );
        let index_pack = sealed.index_pack(pack_key)?;
        let object_ref = index_pack.object_ref.clone();
        self.index.add_pack(index_pack)?;

        for (ext_key, written) in self.current_pack_extents.drain(..) {
            self.index.add_written_extent(ext_key, &written)?;
        }

        self.staged_ciphertext_bytes = new_total;
        self.packs.push(StagedPack {
            pack_id: sealed.pack_id,
            object_ref,
            bytes: sealed.bytes,
            extent_count: sealed.extent_count,
            stream_len: sealed.stream_len,
            chunk_count: sealed.chunk_count,
        });
        Ok(())
    }

    fn flush_extent(&mut self) -> Result<(), StreamerError> {
        if self.extent_buf.is_empty() {
            return Ok(());
        }
        let ext_key = ExtentKey::new(format!("{}/ext-{:08}", self.volume_prefix, self.extent_seq))?;
        self.extent_seq = self
            .extent_seq
            .checked_add(1)
            .ok_or(PackfileError::IntegerOverflow)?;

        let try_lz4 = self.try_lz4;
        self.ensure_writer()?;
        let written = match self
            .writer
            .as_mut()
            .expect("writer initialized")
            .append_extent_with_compression(self.extent_buf.as_slice(), try_lz4)
        {
            Ok(w) => w,
            Err(PackfileError::PackfileFull) => {
                self.seal_current_pack()?;
                self.ensure_writer()?;
                self.writer
                    .as_mut()
                    .expect("writer initialized")
                    .append_extent_with_compression(self.extent_buf.as_slice(), try_lz4)?
            }
            Err(err) => return Err(StreamerError::Packfile(err)),
        };

        let open_wire_len = self
            .writer
            .as_ref()
            .expect("writer initialized")
            .current_wire_len();
        self.check_staged_limit(open_wire_len)?;

        self.current_pack_extents.push((ext_key, written));
        self.stream_byte_len = self
            .stream_byte_len
            .checked_add(self.extent_buf.len() as u64)
            .ok_or(PackfileError::IntegerOverflow)?;
        self.extent_buf.zeroize();
        self.extent_buf.clear();
        Ok(())
    }

    fn finalize(mut self, summary: SendSummary) -> Result<FinalizedStreamBundle, StreamerError> {
        self.flush_extent()?;
        self.seal_current_pack()?;

        let (index_bytes, index_id) = self.index.encode_sealed(&self.tenant_dek, self.rng)?;
        let _new_total = self.check_staged_limit(index_bytes.len())?;
        let index_key = format!(
            "{}/index-{}",
            self.volume_prefix,
            format_hex16(index_id.as_bytes())
        );
        let len = u64::try_from(index_bytes.len()).map_err(|_| PackfileError::IntegerOverflow)?;
        let index_ref = ObjectRef {
            key: index_key,
            len,
            blake3_256: *blake3::hash(&index_bytes).as_bytes(),
        };
        index_ref
            .validate()
            .map_err(|_| PackfileError::InvalidObjectRef)?;

        Ok(FinalizedStreamBundle {
            summary,
            packs: core::mem::take(&mut self.packs),
            index_id,
            index_ref,
            index_bytes,
            stream_byte_len: self.stream_byte_len,
        })
    }
}

impl<E: EntropySource + ?Sized, F> Drop for PackfileStreamSink<'_, E, F> {
    fn drop(&mut self) {
        self.extent_buf.zeroize();
        self.extent_buf.clear();
    }
}

impl<E: EntropySource + ?Sized, F: FnMut() -> Option<CancelSignal>> StreamSink
    for PackfileStreamSink<'_, E, F>
{
    type Error = StreamerError;

    fn on_header(&mut self, header: &StreamHeader) -> Result<(), Self::Error> {
        self.check_cancelled()?;
        if !self.extent_buf.is_empty()
            && self.extent_buf.len().saturating_add(header.encoded_len())
                > PACKFILE_MAX_EXTENT_BYTES
        {
            self.flush_extent()?;
        }
        header.encode_into(&mut self.extent_buf);
        if self.extent_buf.len() >= self.extent_target_bytes {
            self.flush_extent()?;
        }
        Ok(())
    }

    fn on_record(&mut self, record: &StreamRecord) -> Result<(), Self::Error> {
        self.check_cancelled()?;
        let rec_len = record.encoded_len();
        if !self.extent_buf.is_empty()
            && self.extent_buf.len().saturating_add(rec_len) > PACKFILE_MAX_EXTENT_BYTES
        {
            self.flush_extent()?;
        }
        record
            .encode_into(&mut self.extent_buf)
            .map_err(|_| StreamerError::SendFailed)?;
        if self.extent_buf.len() >= self.extent_target_bytes {
            self.flush_extent()?;
        }
        Ok(())
    }
}

/// Checks whether a `SNAP_CTRL_G2P_RING` is currently full without consuming entries.
#[inline]
pub fn is_g2p_ring_full(arena: &impl UntypedSliceOps) -> Result<bool, StreamerError> {
    let head = arena
        .load_u32_acquire(SNAP_CTRL_G2P_RING.offset + RING_HEADER_HEAD_OFFSET)
        .map_err(StreamerError::Arena)?;
    let tail = arena
        .load_u32_acquire(SNAP_CTRL_G2P_RING.offset + RING_HEADER_TAIL_OFFSET)
        .map_err(StreamerError::Arena)?;
    Ok(g2p_ring_is_full(head, tail))
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::{Cell, RefCell};

    use frame_api::P0Frame;
    use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
    use hv_abi::{
        snap_ctrl_g2p_slot_offset, snap_ctrl_p2g_slot_offset, SnapAck, SnapRelease,
        SnapReleaseOutcome, SnapRevoke, SnapRevokeReason, SNAP_CTRL_G2P_RING, SNAP_CTRL_P2G_DATA,
        SNAP_CTRL_P2G_RING, SNAP_CTRL_P2G_SLOTS, SNAP_RELEASE_LEN, SNAP_REVOKE_LEN,
    };
    use snapfs_core::{
        encode_g2p_revoke_slot, recv_bytes_with_base, CheckpointAck, CheckpointStep, CreateAttrs,
        FsOps, ObjectType, Pool, SnapFs, DEFAULT_LOG_BLOCKS,
    };

    use super::*;
    use crate::device_ring::P0FrameEventInjector;
    use crate::identity::IdentityError;
    use crate::packfile::PackfileReader;

    /// Deterministic test-only entropy source (NOT cryptographic).
    struct SeqRng {
        counter: u64,
    }

    impl SeqRng {
        fn new(seed: u64) -> Self {
            Self { counter: seed }
        }
    }

    impl EntropySource for SeqRng {
        fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IdentityError> {
            for chunk in out.chunks_mut(8) {
                self.counter = self.counter.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.counter;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                let bytes = z.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    /// In-memory `snapfs_core::BlockIo` test volume.
    #[derive(Clone)]
    struct MemBlockIo {
        blocks: Vec<[u8; snapfs_core::BLOCK_SIZE]>,
        corrupt_on_read_count: Option<usize>,
        reads: usize,
    }

    impl MemBlockIo {
        fn new(num_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; snapfs_core::BLOCK_SIZE]; num_blocks as usize],
                corrupt_on_read_count: None,
                reads: 0,
            }
        }
    }

    impl BlockIo for MemBlockIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(
            &mut self,
            start: snapfs_core::BlockId,
            buf: &mut [u8],
        ) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            for i in 0..count {
                let dst = &mut buf[i * snapfs_core::BLOCK_SIZE..(i + 1) * snapfs_core::BLOCK_SIZE];
                dst.copy_from_slice(&self.blocks[start.get() as usize + i]);
                if self.corrupt_on_read_count == Some(self.reads) {
                    dst[0] ^= 0xFF;
                }
                self.reads += 1;
            }
            Ok(())
        }

        fn write_blocks(
            &mut self,
            start: snapfs_core::BlockId,
            buf: &[u8],
        ) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            for i in 0..count {
                let src = &buf[i * snapfs_core::BLOCK_SIZE..(i + 1) * snapfs_core::BLOCK_SIZE];
                self.blocks[start.get() as usize + i].copy_from_slice(src);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    /// Arena wrapper flipping byte 0 after read to catch any illegal double fetch.
    struct FlipOnReadArena<'a> {
        inner: &'a MockArenaView,
        reads: Cell<usize>,
    }

    impl<'a> FlipOnReadArena<'a> {
        fn new(inner: &'a MockArenaView) -> Self {
            Self {
                inner,
                reads: Cell::new(0),
            }
        }
    }

    impl UntypedSliceOps for FlipOnReadArena<'_> {
        fn len(&self) -> usize {
            self.inner.len()
        }

        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
            self.reads.set(self.reads.get() + 1);
            self.inner.read_bytes(off, dst)?;
            if !dst.is_empty() {
                let mut cur = [0u8; 1];
                self.inner.read_bytes(off, &mut cur)?;
                self.inner.write_bytes(off, &[cur[0] ^ 0xFF])?;
            }
            Ok(())
        }

        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
            self.inner.write_bytes(off, src)
        }

        fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
            self.inner.load_u16_acquire(off)
        }

        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
            self.inner.store_u16_release(off, val)
        }

        fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
            self.inner.load_u32_acquire(off)
        }

        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
            self.inner.store_u32_release(off, val)
        }

        fn fence_seq_cst(&self) {
            self.inner.fence_seq_cst();
        }
    }

    struct FailingInjector {
        fail: bool,
        events: Vec<(u16, u32)>,
    }

    impl EventInjector for FailingInjector {
        fn inject_event(
            &mut self,
            target_partition: u16,
            event_mask: u32,
        ) -> Result<(), FrameError> {
            if self.fail {
                return Err(FrameError::InvalidState);
            }
            self.events.push((target_partition, event_mask));
            Ok(())
        }
    }

    fn test_layout(data_blocks: u64) -> PoolLayout {
        let total = 32 + DEFAULT_LOG_BLOCKS + data_blocks + 32;
        PoolLayout::new(total, DEFAULT_LOG_BLOCKS).expect("valid layout")
    }

    fn make_streamer(
        agent: AgentId,
        tenant: &str,
        lineage: LineageId,
        layout: PoolLayout,
    ) -> CheckpointStreamer {
        let mut s = CheckpointStreamer::new();
        let cfg = AgentStreamConfig::new(
            agent,
            TenantId::new(tenant).unwrap(),
            lineage,
            layout,
            format!("tenants/{tenant}/agent-{}", agent.0),
        )
        .unwrap();
        s.register_agent(cfg).unwrap();
        s
    }

    fn write_g2p_ack(arena: &MockArenaView, slot_idx: u32, ack: &SnapAck) -> u32 {
        let off = snap_ctrl_g2p_slot_offset(slot_idx);
        let bytes = ack.encode().unwrap();
        arena.write_bytes(off, &bytes).unwrap();
        off as u32
    }

    fn write_g2p_revoke(arena: &MockArenaView, slot_idx: u32, rev: &SnapRevoke) -> u32 {
        let off = snap_ctrl_g2p_slot_offset(slot_idx);
        let mut slot = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
        encode_g2p_revoke_slot(rev, &mut slot);
        arena.write_bytes(off, &slot).unwrap();
        off as u32
    }

    fn read_p2g_release(arena: &MockArenaView, slot_idx: u32) -> SnapRelease {
        let off = snap_ctrl_p2g_slot_offset(slot_idx);
        let mut buf = [0u8; SNAP_RELEASE_LEN];
        arena.read_bytes(off, &mut buf).unwrap();
        SnapRelease::decode(&buf).unwrap()
    }

    /// Reassembles the canonical `snapfs-core` stream bytes from a [`StagedCheckpoint`].
    fn reassemble_stream(staged: &StagedCheckpoint, dek: &[u8; PACKFILE_DEK_LEN]) -> Vec<u8> {
        let index = PackIndex::decode_verified(
            &staged.index_bytes,
            dek,
            &staged.tenant_id,
            &staged.index_ref,
        )
        .expect("decode sealed index");

        let mut readers = BTreeMap::new();
        for pack in &staged.packs {
            let reader = PackfileReader::open_verified(
                &pack.bytes,
                &staged.tenant_id,
                dek,
                &pack.object_ref,
            )
            .expect("open verified packfile");
            let idx_pack = index
                .get_pack(&pack.pack_id)
                .expect("pack present in index");
            reader
                .verify_against_index_pack(idx_pack)
                .expect("match index pack");
            readers.insert(pack.pack_id, reader);
        }

        let mut stream = Vec::new();
        for (ext_key, entry) in index.entries() {
            let reader = readers.get(&entry.pack_id).expect("reader for pack");
            let bytes = reader.read_extent(entry).expect("read verified extent");
            let _ = ext_key;
            stream.extend_from_slice(&bytes);
        }
        assert_eq!(stream.len() as u64, staged.stream_byte_len);
        stream
    }

    fn setup_fs_with_file(
        layout: PoolLayout,
        lineage: LineageId,
        data: &[u8],
    ) -> (SnapFs<MemBlockIo>, CheckpointStep, snapfs_core::ObjHandle) {
        let io = MemBlockIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x11; 32], 64, 1, false).unwrap();
        let step = CheckpointStep::for_pool(lineage, fs.pool_mut(), false);
        let root = fs.root();
        let attrs = CreateAttrs {
            mode: 0o100_644,
            uid: 0,
            gid: 0,
            now_ns: 10,
        };
        let file = fs.create(root, b"hello.txt", attrs).unwrap();
        fs.write(file, 0, data, 11).unwrap();
        (fs, step, file)
    }

    #[test]
    fn copy_then_validate_rejects_hostile_snap_ack_and_revoke_without_double_fetch() {
        let layout = test_layout(128);
        let lineage = [0xAA; 16];
        let agent = AgentId(1);
        let mut streamer = make_streamer(agent, "acme", lineage, layout);
        let frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap();

        let mut valid_bp = BlkPtr::hole();
        valid_bp.offset_blocks = layout.data_start();
        valid_bp.birth_txg = Txg::new(5);
        valid_bp.phys_len_sectors = 8;
        valid_bp.obj_type = ObjectType::ObjSetRoot.as_u8();
        let ack = SnapAck::committed(lineage, 5, 10, valid_bp.to_bytes().unwrap());
        let off = write_g2p_ack(arena, 0, &ack);
        let notice = SnapCommitAckNotice {
            partition_id: 1,
            reserved: 0,
            ack_dma_off: off,
        };

        // Single-fetch check: arena mutates byte 0 immediately after copy.
        let flip = FlipOnReadArena::new(arena);
        let parsed = streamer
            .consume_snap_ack_notice(agent, &notice, &flip)
            .unwrap();
        assert_eq!(flip.reads.get(), 1);
        assert!(parsed.is_committed());
        assert_eq!(parsed.txg(), Some(Txg::new(5)));
        assert_eq!(parsed.hold_id(), Some(10));

        // Re-write valid ack so we can test validation rejections cleanly.
        write_g2p_ack(arena, 0, &ack);

        // Agent mismatch rejected.
        let bad_agent = SnapCommitAckNotice {
            partition_id: 2,
            reserved: 0,
            ack_dma_off: off,
        };
        assert!(matches!(
            streamer.consume_snap_ack_notice(agent, &bad_agent, arena),
            Err(StreamerError::NoticeAgentMismatch { .. })
        ));

        // Nonzero reserved notice field rejected.
        let bad_res = SnapCommitAckNotice {
            partition_id: 1,
            reserved: 1,
            ack_dma_off: off,
        };
        assert_eq!(
            streamer.consume_snap_ack_notice(agent, &bad_res, arena),
            Err(StreamerError::InvalidNotice)
        );

        // Unaligned & wrong-region offsets rejected.
        let unaligned = SnapCommitAckNotice {
            partition_id: 1,
            reserved: 0,
            ack_dma_off: off + 64,
        };
        assert!(matches!(
            streamer.consume_snap_ack_notice(agent, &unaligned, arena),
            Err(StreamerError::CopyValidate(CopyValidateError::Unaligned))
        ));
        let wrong_region = SnapCommitAckNotice {
            partition_id: 1,
            reserved: 0,
            ack_dma_off: SNAP_CTRL_P2G_DATA.offset as u32,
        };
        assert!(matches!(
            streamer.consume_snap_ack_notice(agent, &wrong_region, arena),
            Err(StreamerError::CopyValidate(
                CopyValidateError::InvalidOffset
            ))
        ));

        // Duplicate hold_id rejected.
        assert_eq!(
            streamer.consume_snap_ack_notice(agent, &notice, arena),
            Err(StreamerError::DuplicateOrRevokedHoldId(10))
        );

        // Stale TXG rejected.
        let stale_ack = SnapAck::committed(lineage, 4, 11, BlkPtr::hole().to_bytes().unwrap());
        let off1 = write_g2p_ack(arena, 1, &stale_ack);
        assert!(matches!(
            streamer.consume_snap_ack_notice(
                agent,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off1
                },
                arena
            ),
            Err(StreamerError::StaleTxg { .. })
        ));

        // Lineage mismatch rejected.
        let bad_lin = SnapAck::committed([0xBB; 16], 6, 12, BlkPtr::hole().to_bytes().unwrap());
        let off2 = write_g2p_ack(arena, 2, &bad_lin);
        assert!(matches!(
            streamer.consume_snap_ack_notice(
                agent,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off2
                },
                arena
            ),
            Err(StreamerError::LineageMismatch { .. })
        ));

        // Out-of-bounds root BlkPtr rejected.
        let mut oob_bp = valid_bp;
        oob_bp.offset_blocks = layout.data_end();
        let oob_ack = SnapAck::committed(lineage, 6, 13, oob_bp.to_bytes().unwrap());
        let off3 = write_g2p_ack(arena, 3, &oob_ack);
        assert_eq!(
            streamer.consume_snap_ack_notice(
                agent,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off3
                },
                arena
            ),
            Err(StreamerError::RootBlkPtrOutOfBounds)
        );

        // Committed with hold_id == 0 rejected.
        let zero_hold = SnapAck::committed(lineage, 6, 0, BlkPtr::hole().to_bytes().unwrap());
        let off4 = write_g2p_ack(arena, 4, &zero_hold);
        assert_eq!(
            streamer.consume_snap_ack_notice(
                agent,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off4
                },
                arena
            ),
            Err(StreamerError::InvalidCommittedAck)
        );

        // Skipped ack succeeds without advancing TXG or hold state.
        let skipped = SnapAck::skipped(lineage);
        let off5 = write_g2p_ack(arena, 5, &skipped);
        assert_eq!(
            streamer.consume_snap_ack_notice(
                agent,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off5
                },
                arena
            ),
            Ok(ValidatedSnapAck::skipped(agent, lineage))
        );

        // M9: root_bp.birth_txg > ack.txg must be rejected.
        let mut future_bp = valid_bp;
        future_bp.birth_txg = Txg::new(9);
        let future_ack = SnapAck::committed(lineage, 6, 14, future_bp.to_bytes().unwrap());
        let off_future = write_g2p_ack(arena, 9, &future_ack);
        assert_eq!(
            streamer.consume_snap_ack_notice(
                agent,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off_future
                },
                arena
            ),
            Err(StreamerError::RootBlkPtrOutOfBounds)
        );

        // Single-fetch SnapRevoke check + nonzero trailing pad rejection.
        let rev = SnapRevoke {
            reason: SnapRevokeReason::ReserveExceeded,
            hold_id: 42,
        };
        let rev_off = write_g2p_revoke(arena, 6, &rev) as usize;
        let flip_rev = FlipOnReadArena::new(arena);
        let (parsed_rev, aborted) = streamer
            .consume_snap_revoke(agent, rev_off, &flip_rev)
            .unwrap();
        assert_eq!(flip_rev.reads.get(), 1);
        assert_eq!(parsed_rev, rev);
        assert!(!aborted);

        // Delayed SnapAck for the already-revoked hold_id 42 is rejected.
        let delayed_ack = SnapAck::committed(lineage, 7, 42, BlkPtr::hole().to_bytes().unwrap());
        let off7 = write_g2p_ack(arena, 7, &delayed_ack);
        assert_eq!(
            streamer.consume_snap_ack_notice(
                agent,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off7
                },
                arena
            ),
            Err(StreamerError::DuplicateOrRevokedHoldId(42))
        );

        // Nonzero trailing byte inside 128-byte revoke slot rejected.
        let rev_off2 = write_g2p_revoke(arena, 8, &rev) as usize;
        arena.write_bytes(rev_off2 + SNAP_REVOKE_LEN, &[1]).unwrap();
        assert!(matches!(
            streamer.consume_snap_revoke(agent, rev_off2, arena),
            Err(StreamerError::CopyValidate(CopyValidateError::Validation(
                SnapCtrlError::NonZeroReserved
            )))
        ));
    }

    #[test]
    fn base_record_mode_selection_full_incremental_and_fallbacks() {
        let layout = test_layout(128);
        let lin_a = [0x01; 16];
        let lin_b = [0x02; 16];
        let agent = AgentId(1);
        let mut streamer = make_streamer(agent, "acme", lin_a, layout);

        let mut bp1 = BlkPtr::hole();
        bp1.offset_blocks = layout.data_start();
        bp1.birth_txg = Txg::new(2);
        bp1.phys_len_sectors = 8;
        bp1.obj_type = ObjectType::ObjSetRoot.as_u8();
        bp1.logical_blake3 = [0x11; 16];

        let mut bp2 = bp1;
        bp2.birth_txg = Txg::new(5);
        bp2.logical_blake3 = [0x22; 16];

        // Initially no base -> Full (NoBaseRecord).
        assert_eq!(
            streamer.choose_send_mode(agent, lin_a, &bp1).unwrap(),
            (SendMode::Full, Some(FallbackReason::NoBaseRecord))
        );

        // Confirm pin -> Incremental when lineage & TXG match.
        let m1 = ManifestId::from_bytes([0xAA; 32]);
        streamer
            .confirm_pin(agent, m1, [0x11; 16], Txg::new(2), bp1, lin_a)
            .unwrap();
        assert_eq!(
            streamer.choose_send_mode(agent, lin_a, &bp2).unwrap(),
            (
                SendMode::Incremental {
                    base_manifest_id: m1,
                    base_txg: Txg::new(2)
                },
                None
            )
        );

        // Wrong lineage -> Full (LineageMismatch).
        assert_eq!(
            streamer.choose_send_mode(agent, lin_b, &bp2).unwrap(),
            (SendMode::Full, Some(FallbackReason::LineageMismatch))
        );

        // Target TXG regression -> Full (TargetTxgRegression).
        let mut bp_old = bp1;
        bp_old.birth_txg = Txg::new(1);
        assert_eq!(
            streamer.choose_send_mode(agent, lin_a, &bp_old).unwrap(),
            (SendMode::Full, Some(FallbackReason::TargetTxgRegression))
        );

        // Rollback clears base -> Full (NoBaseRecord).
        streamer.clear_base_on_rollback(agent).unwrap();
        assert_eq!(
            streamer.choose_send_mode(agent, lin_a, &bp2).unwrap(),
            (SendMode::Full, Some(FallbackReason::NoBaseRecord))
        );

        // Branch switch switches active lineage & forces Full.
        streamer.clear_base_on_branch_switch(agent, lin_b).unwrap();
        assert_eq!(
            streamer.base_state(agent).unwrap().active_lineage(),
            Some(lin_b)
        );
        assert_eq!(
            streamer.choose_send_mode(agent, lin_b, &bp2).unwrap(),
            (SendMode::Full, Some(FallbackReason::NoBaseRecord))
        );
    }

    #[test]
    fn end_to_end_full_then_incremental_send_recv_and_release() {
        let layout = test_layout(256);
        let lineage = [0x42; 16];
        let agent = AgentId(1);
        let dek = [0x5Au8; PACKFILE_DEK_LEN];
        let mut rng = SeqRng::new(1);

        let (mut fs, mut step, file) =
            setup_fs_with_file(layout, lineage, b"hello skyuos checkpoint v1!");

        // Commit checkpoint 1 (full send).
        let ck1 = fs
            .checkpoint_for_send_with_step(&mut step, 100, true)
            .unwrap();
        let (ack1, hold1) = match ck1 {
            CheckpointAck::Committed { ack, hold_id, .. } => (ack, hold_id),
            other => panic!("expected committed ack, got {other:?}"),
        };

        let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let off1 = {
            let arena = frame.agent_arena(1).unwrap();
            write_g2p_ack(arena, 0, &ack1)
        };
        let mut streamer = make_streamer(agent, "tenant-a", lineage, layout);
        let staged1 = {
            let arena = frame.agent_arena(1).unwrap().clone();
            let mut injector = P0FrameEventInjector(&mut frame);
            streamer
                .stream_checkpoint_from_notice(
                    agent,
                    &SnapCommitAckNotice {
                        partition_id: 1,
                        reserved: 0,
                        ack_dma_off: off1,
                    },
                    &arena,
                    BlockIoReader(fs.io_mut()),
                    &dek,
                    &mut rng,
                    &mut injector,
                )
                .unwrap()
                .expect("expected staged checkpoint 1")
        };

        assert_eq!(staged1.mode, SendMode::Full);
        assert_eq!(staged1.fallback_reason, Some(FallbackReason::NoBaseRecord));
        assert!(staged1.release_posted);
        assert_eq!(frame.injected_events, vec![(1, EV_SNAP_DOORBELL)]);
        let rel1 = read_p2g_release(frame.agent_arena(1).unwrap(), 0);
        assert_eq!(
            rel1,
            SnapRelease {
                outcome: SnapReleaseOutcome::Staged,
                hold_id: hold1
            }
        );

        // Wrong tenant DEK cannot decrypt staged packfiles/index.
        assert!(PackIndex::decode_verified(
            &staged1.index_bytes,
            &[0x99; PACKFILE_DEK_LEN],
            &staged1.tenant_id,
            &staged1.index_ref,
        )
        .is_err());

        // Release guest hold using the posted SnapRelease.
        step.apply_snap_release(rel1, fs.pool_mut()).unwrap();
        assert_eq!(step.holds().active_hold_count(), 0);

        // Decrypt and replay full stream into a brand-new receiver pool.
        let mut dst_io = MemBlockIo::new(layout.total_blocks());
        let mut dst_pool = Pool::new_empty(layout, [0x22; 32], 64).unwrap();
        let mut dst_base = AgentBaseState::new();
        let stream1 = reassemble_stream(&staged1, &dek);
        let m1 = ManifestId::from_bytes([0x01; 32]);
        let recv1 = recv_bytes_with_base(
            &mut dst_pool,
            &mut dst_io,
            &mut dst_base,
            m1,
            &stream1,
            Some(staged1.send_summary.root_dir_id),
            false,
            200,
        )
        .unwrap();
        assert_eq!(recv1.root_logical_blake3, staged1.root_logical_blake3);

        // Confirm pin on sender streamer -> next checkpoint is incremental!
        streamer.confirm_staged_pin(&staged1, m1).unwrap();

        // Mutate file and commit checkpoint 2.
        fs.write(file, 0, b"hello skyuos checkpoint v2 incremental!", 20)
            .unwrap();
        let ck2 = fs
            .checkpoint_for_send_with_step(&mut step, 300, true)
            .unwrap();
        let (ack2, hold2) = match ck2 {
            CheckpointAck::Committed { ack, hold_id, .. } => (ack, hold_id),
            other => panic!("expected committed ack, got {other:?}"),
        };
        let off2 = write_g2p_ack(frame.agent_arena(1).unwrap(), 1, &ack2);
        let staged2 = {
            let arena = frame.agent_arena(1).unwrap().clone();
            let mut injector = P0FrameEventInjector(&mut frame);
            streamer
                .stream_checkpoint_from_notice(
                    agent,
                    &SnapCommitAckNotice {
                        partition_id: 1,
                        reserved: 0,
                        ack_dma_off: off2,
                    },
                    &arena,
                    BlockIoReader(fs.io_mut()),
                    &dek,
                    &mut rng,
                    &mut injector,
                )
                .unwrap()
                .expect("expected staged checkpoint 2")
        };

        assert_eq!(
            staged2.mode,
            SendMode::Incremental {
                base_manifest_id: m1,
                base_txg: staged1.local_txg
            }
        );
        assert_eq!(staged2.base, Some(m1));
        assert_eq!(staged2.fallback_reason, None);
        assert!(staged2.release_posted);
        assert_ne!(staged1.index_id, staged2.index_id);

        let rel2 = read_p2g_release(frame.agent_arena(1).unwrap(), 1);
        assert_eq!(
            rel2,
            SnapRelease {
                outcome: SnapReleaseOutcome::Staged,
                hold_id: hold2
            }
        );

        // Replay incremental stream onto receiver pool -> exact logical match.
        let stream2 = reassemble_stream(&staged2, &dek);
        let m2 = ManifestId::from_bytes([0x02; 32]);
        let recv2 = recv_bytes_with_base(
            &mut dst_pool,
            &mut dst_io,
            &mut dst_base,
            m2,
            &stream2,
            Some(staged2.send_summary.root_dir_id),
            false,
            400,
        )
        .unwrap();
        assert_eq!(recv2.root_logical_blake3, staged2.root_logical_blake3);
        assert_eq!(streamer.metrics().full_sends, 1);
        assert_eq!(streamer.metrics().incremental_sends, 1);
    }

    #[test]
    fn corrupt_block_aborts_and_still_posts_error_snap_release() {
        let layout = test_layout(256);
        let lineage = [0x55; 16];
        let agent = AgentId(1);
        let dek = [0x33u8; PACKFILE_DEK_LEN];
        let mut rng = SeqRng::new(7);

        let (mut fs, mut step, _file) =
            setup_fs_with_file(layout, lineage, b"integrity check payload");
        let ck = fs
            .checkpoint_for_send_with_step(&mut step, 100, true)
            .unwrap();
        let (ack, hold_id) = match ck {
            CheckpointAck::Committed { ack, hold_id, .. } => (ack, hold_id),
            other => panic!("expected committed ack, got {other:?}"),
        };

        // Inject a phys_blake3 corruption on the first block read (simulates reused block).
        let base_reads = fs.io_mut().reads;
        fs.io_mut().corrupt_on_read_count = Some(base_reads);

        let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let off = write_g2p_ack(frame.agent_arena(1).unwrap(), 0, &ack);
        let mut streamer = make_streamer(agent, "tenant-b", lineage, layout);
        let arena = frame.agent_arena(1).unwrap().clone();
        let mut injector = P0FrameEventInjector(&mut frame);

        let res = streamer.stream_checkpoint_from_notice(
            agent,
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: off,
            },
            &arena,
            BlockIoReader(fs.io_mut()),
            &dek,
            &mut rng,
            &mut injector,
        );
        assert_eq!(res, Err(StreamerError::SendFailed));
        assert_eq!(streamer.metrics().sends_failed_error, 1);
        assert!(!streamer.has_in_flight(agent).unwrap());

        let rel = read_p2g_release(frame.agent_arena(1).unwrap(), 0);
        assert_eq!(
            rel,
            SnapRelease {
                outcome: SnapReleaseOutcome::Error,
                hold_id
            }
        );
        assert_eq!(frame.injected_events, vec![(1, EV_SNAP_DOORBELL)]);
    }

    #[test]
    fn mid_stream_snap_revoke_aborts_cleanly_without_partial_output() {
        let layout = test_layout(256);
        let lineage = [0x66; 16];
        let agent = AgentId(1);
        let dek = [0x44u8; PACKFILE_DEK_LEN];
        let mut rng = SeqRng::new(9);

        let (mut fs, mut step, _file) =
            setup_fs_with_file(layout, lineage, b"revoke mid-stream payload");
        let ck = fs
            .checkpoint_for_send_with_step(&mut step, 100, true)
            .unwrap();
        let (ack, hold_id) = match ck {
            CheckpointAck::Committed { ack, hold_id, .. } => (ack, hold_id),
            other => panic!("expected committed ack, got {other:?}"),
        };

        let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap().clone();
        let off = write_g2p_ack(&arena, 0, &ack);
        let mut streamer = make_streamer(agent, "tenant-c", lineage, layout);
        let parsed = streamer
            .consume_snap_ack_notice(
                agent,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off,
                },
                &arena,
            )
            .unwrap();
        assert!(parsed.is_committed());

        let record_calls = RefCell::new(0usize);
        let mut injector = P0FrameEventInjector(&mut frame);
        let res = streamer.stream_committed_ack(
            agent,
            &parsed,
            &arena,
            BlockIoReader(fs.io_mut()),
            &dek,
            &mut rng,
            &mut injector,
            || {
                let mut n = record_calls.borrow_mut();
                *n += 1;
                if *n == 2 {
                    // Simulate live guest SnapRevoke written to G2P ring mid-stream.
                    write_g2p_revoke(
                        &arena,
                        0,
                        &SnapRevoke {
                            reason: SnapRevokeReason::AllocatorPressure,
                            hold_id,
                        },
                    );
                    arena
                        .store_u32_release(SNAP_CTRL_G2P_RING.offset + RING_HEADER_HEAD_OFFSET, 1)
                        .unwrap();
                }
                None
            },
        );
        assert_eq!(
            res,
            Err(StreamerError::Revoked {
                hold_id,
                reason: SnapRevokeReason::AllocatorPressure
            })
        );
        assert_eq!(streamer.metrics().sends_aborted_revoke, 1);
        assert!(!streamer.has_in_flight(agent).unwrap());

        let rel = read_p2g_release(&arena, 0);
        assert_eq!(
            rel,
            SnapRelease {
                outcome: SnapReleaseOutcome::Cancelled,
                hold_id
            }
        );
    }

    #[test]
    fn guest_restart_cancels_in_flight_resets_ephemeral_state_and_recovers() {
        let layout = test_layout(256);
        let lineage = [0x77; 16];
        let agent = AgentId(1);
        let dek = [0x71u8; PACKFILE_DEK_LEN];
        let mut rng = SeqRng::new(13);

        let (mut fs, mut step, _file) =
            setup_fs_with_file(layout, lineage, b"restart recovery data");
        let ck1 = fs
            .checkpoint_for_send_with_step(&mut step, 100, true)
            .unwrap();
        let (ack1, hold1) = match ck1 {
            CheckpointAck::Committed { ack, hold_id, .. } => (ack, hold_id),
            other => panic!("expected committed ack, got {other:?}"),
        };

        let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap().clone();
        let off1 = write_g2p_ack(&arena, 0, &ack1);
        let mut streamer = make_streamer(agent, "tenant-r", lineage, layout);
        let staged1 = {
            let mut injector = P0FrameEventInjector(&mut frame);
            streamer
                .stream_checkpoint_from_notice(
                    agent,
                    &SnapCommitAckNotice {
                        partition_id: 1,
                        reserved: 0,
                        ack_dma_off: off1,
                    },
                    &arena,
                    BlockIoReader(fs.io_mut()),
                    &dek,
                    &mut rng,
                    &mut injector,
                )
                .unwrap()
                .unwrap()
        };
        let m1 = ManifestId::from_bytes([0x10; 32]);
        streamer.confirm_staged_pin(&staged1, m1).unwrap();
        step.apply_snap_release(
            SnapRelease {
                outcome: SnapReleaseOutcome::Staged,
                hold_id: hold1,
            },
            fs.pool_mut(),
        )
        .unwrap();

        // Pre-queue a stale release before mid-stream restart and verify it is NOT written to P2G.
        let stale_rel = SnapRelease {
            outcome: SnapReleaseOutcome::Cancelled,
            hold_id: 999,
        };
        streamer
            .agent_mut(agent)
            .unwrap()
            .enqueue_release(stale_rel)
            .unwrap();
        let p2g_head_before = arena
            .load_u32_acquire(SNAP_CTRL_P2G_RING.offset + RING_HEADER_HEAD_OFFSET)
            .unwrap();

        // Simulate a mid-stream restart signal during send.
        let restart_ack = ValidatedSnapAck::committed(
            agent,
            lineage,
            staged1.local_txg,
            hold1 + 10,
            staged1.root_bp,
        );
        let mut injector = P0FrameEventInjector(&mut frame);
        let res = streamer.stream_committed_ack(
            agent,
            &restart_ack,
            &arena,
            BlockIoReader(fs.io_mut()),
            &dek,
            &mut rng,
            &mut injector,
            || Some(CancelSignal::Restart),
        );
        assert_eq!(
            res,
            Err(StreamerError::Restarted {
                agent_id: agent,
                hold_id: hold1 + 10
            })
        );
        assert_eq!(streamer.agent_epoch(agent).unwrap(), 1);
        assert_eq!(streamer.pending_release_count(agent).unwrap(), 0);
        // M3/M25: P2G ring head and contents stay untouched by stale pre-restart releases.
        assert_eq!(
            arena
                .load_u32_acquire(SNAP_CTRL_P2G_RING.offset + RING_HEADER_HEAD_OFFSET)
                .unwrap(),
            p2g_head_before
        );
        assert_eq!(streamer.metrics().sends_aborted_restart, 1);
        assert_eq!(streamer.metrics().guest_restarts, 1);
        // Durable pinned BaseRecord preserved across same-lineage restart.
        assert_eq!(
            streamer.base_record(agent).unwrap().unwrap().manifest_id,
            m1
        );

        // Restarted guest can reuse a lower hold_id (e.g., 1) and resume cleanly!
        let new_ack = SnapAck::committed(
            lineage,
            staged1.local_txg.get(),
            1,
            staged1.root_bp.to_bytes().unwrap(),
        );
        let off_new = write_g2p_ack(&arena, 0, &new_ack);
        let staged_after = streamer
            .stream_checkpoint_from_notice(
                agent,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off_new,
                },
                &arena,
                BlockIoReader(fs.io_mut()),
                &dek,
                &mut rng,
                &mut injector,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            staged_after.mode,
            SendMode::Incremental {
                base_manifest_id: m1,
                base_txg: staged1.local_txg
            }
        );

        // Epoch-changing restart invalidates BaseRecord -> forces full send.
        let report = streamer.handle_guest_restart(agent, true).unwrap();
        assert!(!report.base_preserved);
        assert_eq!(report.new_epoch, 2);
        assert_eq!(
            streamer
                .choose_send_mode(agent, lineage, &staged1.root_bp)
                .unwrap(),
            (
                SendMode::Full,
                Some(FallbackReason::BaseInvalidatedByRestart)
            )
        );
    }

    #[test]
    fn ring_full_defers_snap_release_and_retries_without_duplication() {
        let layout = test_layout(256);
        let lineage = [0x88; 16];
        let agent = AgentId(1);
        let dek = [0x82u8; PACKFILE_DEK_LEN];
        let mut rng = SeqRng::new(21);

        let (mut fs, mut step, _file) = setup_fs_with_file(layout, lineage, b"ring full test");
        let ck = fs
            .checkpoint_for_send_with_step(&mut step, 100, true)
            .unwrap();
        let (ack, hold_id) = match ck {
            CheckpointAck::Committed { ack, hold_id, .. } => (ack, hold_id),
            other => panic!("expected committed ack, got {other:?}"),
        };

        let frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap().clone();
        let mut streamer = make_streamer(agent, "tenant-f", lineage, layout);

        // Fill P2G ring completely (head = 128, tail = 0).
        streamer.agent_mut(agent).unwrap().p2g_head = SNAP_CTRL_P2G_SLOTS as u32;
        arena
            .store_u32_release(
                SNAP_CTRL_P2G_RING.offset + RING_HEADER_HEAD_OFFSET,
                SNAP_CTRL_P2G_SLOTS as u32,
            )
            .unwrap();
        arena
            .store_u32_release(SNAP_CTRL_P2G_RING.offset + RING_HEADER_TAIL_OFFSET, 0)
            .unwrap();

        let off = write_g2p_ack(&arena, 0, &ack);
        let mut injector = FailingInjector {
            fail: false,
            events: Vec::new(),
        };
        let staged = streamer
            .stream_checkpoint_from_notice(
                agent,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off,
                },
                &arena,
                BlockIoReader(fs.io_mut()),
                &dek,
                &mut rng,
                &mut injector,
            )
            .unwrap()
            .unwrap();

        assert!(!staged.release_posted);
        assert_eq!(streamer.pending_release_count(agent).unwrap(), 1);
        assert_eq!(streamer.metrics().releases_deferred_ring_full, 1);
        assert!(injector.events.is_empty());

        // Guest frees 1 slot (tail = 1); injector fails on first retry.
        arena
            .store_u32_release(SNAP_CTRL_P2G_RING.offset + RING_HEADER_TAIL_OFFSET, 1)
            .unwrap();
        injector.fail = true;
        assert_eq!(
            streamer.flush_pending_releases(agent, &arena, &mut injector),
            Err(StreamerError::EventInject(FrameError::InvalidState))
        );
        // Release was published to slot 0 (128 & 127) and dequeued; doorbell stays pending.
        assert_eq!(streamer.pending_release_count(agent).unwrap(), 0);
        assert!(streamer.doorbell_pending(agent).unwrap());
        assert_eq!(
            read_p2g_release(&arena, SNAP_CTRL_P2G_SLOTS as u32),
            SnapRelease {
                outcome: SnapReleaseOutcome::Staged,
                hold_id
            }
        );

        // Next flush retries only EV_SNAP_DOORBELL without posting a duplicate release.
        injector.fail = false;
        let report = streamer
            .flush_pending_releases(agent, &arena, &mut injector)
            .unwrap();
        assert_eq!(report.posted, 0);
        assert_eq!(report.remaining, 0);
        assert!(report.doorbell_injected);
        assert!(!streamer.doorbell_pending(agent).unwrap());
        assert_eq!(injector.events, vec![(1, EV_SNAP_DOORBELL)]);
    }

    #[test]
    fn poll_g2p_ring_skips_corrupt_slot_and_processes_ack_and_revoke() {
        let layout = test_layout(128);
        let lineage = [0x99; 16];
        let agent = AgentId(1);
        let mut streamer = make_streamer(agent, "tenant-g", lineage, layout);
        let frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap();

        // Slot 0: corrupt tag.
        arena
            .write_bytes(snap_ctrl_g2p_slot_offset(0), &[0xEE; 128])
            .unwrap();
        // Slot 1: valid Skipped SnapAck.
        write_g2p_ack(arena, 1, &SnapAck::skipped(lineage));
        // Slot 2: valid SnapRevoke.
        write_g2p_revoke(
            arena,
            2,
            &SnapRevoke {
                reason: SnapRevokeReason::ReserveExceeded,
                hold_id: 77,
            },
        );
        arena
            .store_u32_release(SNAP_CTRL_G2P_RING.offset + RING_HEADER_HEAD_OFFSET, 3)
            .unwrap();

        let events = streamer.poll_g2p_ring(agent, arena).unwrap();
        assert_eq!(events.len(), 3);
        assert!(matches!(events[0], G2pEvent::RejectedSlot(_)));
        assert!(matches!(events[1], G2pEvent::Ack(ack) if ack.is_skipped()));
        assert!(matches!(
            events[2],
            G2pEvent::Revoke {
                hold_id: 77,
                reason: SnapRevokeReason::ReserveExceeded,
                aborted_in_flight: false
            }
        ));
        assert_eq!(
            arena
                .load_u32_acquire(SNAP_CTRL_G2P_RING.offset + RING_HEADER_TAIL_OFFSET)
                .unwrap(),
            3
        );
        assert_eq!(streamer.pending_release_count(agent).unwrap(), 1);
    }

    #[test]
    fn read_only_block_io_rejects_writes_and_flushes() {
        let mut mem = MemBlockIo::new(4);
        let mut ro = ReadOnlyBlockIo(BlockIoReader(&mut mem));
        assert_eq!(ro.num_blocks(), 4);
        let mut buf = [0u8; snapfs_core::BLOCK_SIZE];
        assert!(ro
            .read_blocks(snapfs_core::BlockId::new(0), &mut buf)
            .is_ok());
        assert_eq!(
            ro.write_blocks(snapfs_core::BlockId::new(0), &buf),
            Err(BlockIoError::IoError)
        );
        assert_eq!(ro.flush(), Err(BlockIoError::IoError));
    }

    struct FaultArena<'a> {
        inner: &'a MockArenaView,
        fail_write_at: Option<usize>,
        writes: Cell<usize>,
        fail_store_u32: Cell<bool>,
    }

    impl<'a> FaultArena<'a> {
        fn new(inner: &'a MockArenaView) -> Self {
            Self {
                inner,
                fail_write_at: None,
                writes: Cell::new(0),
                fail_store_u32: Cell::new(false),
            }
        }
    }

    impl UntypedSliceOps for FaultArena<'_> {
        fn len(&self) -> usize {
            self.inner.len()
        }

        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
            self.inner.read_bytes(off, dst)
        }

        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
            let idx = self.writes.get();
            self.writes.set(idx + 1);
            if self.fail_write_at == Some(idx) {
                return Err(FrameError::Fault);
            }
            self.inner.write_bytes(off, src)
        }

        fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
            self.inner.load_u16_acquire(off)
        }

        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
            self.inner.store_u16_release(off, val)
        }

        fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
            self.inner.load_u32_acquire(off)
        }

        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
            if self.fail_store_u32.get() {
                return Err(FrameError::Fault);
            }
            self.inner.store_u32_release(off, val)
        }

        fn fence_seq_cst(&self) {
            self.inner.fence_seq_cst();
        }
    }

    #[test]
    fn flush_pending_releases_preserves_entries_on_write_and_head_store_errors() {
        let layout = test_layout(128);
        let lineage = [0x31; 16];
        let agent = AgentId(1);
        let mut streamer = make_streamer(agent, "tenant-w", lineage, layout);
        let frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap();
        let mut injector = FailingInjector {
            fail: false,
            events: Vec::new(),
        };

        let r1 = SnapRelease {
            outcome: SnapReleaseOutcome::Staged,
            hold_id: 1,
        };
        let r2 = SnapRelease {
            outcome: SnapReleaseOutcome::Cancelled,
            hold_id: 2,
        };
        streamer
            .agent_mut(agent)
            .unwrap()
            .enqueue_release(r1)
            .unwrap();
        streamer
            .agent_mut(agent)
            .unwrap()
            .enqueue_release(r2)
            .unwrap();

        // Fail on first write_bytes: both entries stay queued, head stays 0.
        let mut fault = FaultArena::new(arena);
        fault.fail_write_at = Some(0);
        assert_eq!(
            streamer.flush_pending_releases(agent, &fault, &mut injector),
            Err(StreamerError::Arena(FrameError::Fault))
        );
        assert_eq!(streamer.pending_release_count(agent).unwrap(), 2);
        assert_eq!(streamer.agent(agent).unwrap().p2g_head, 0);
        assert_eq!(
            arena
                .load_u32_acquire(SNAP_CTRL_P2G_RING.offset + RING_HEADER_HEAD_OFFSET)
                .unwrap(),
            0
        );

        // Fail on second write_bytes (mid-batch): first entry commits, second stays queued.
        fault.fail_write_at = Some(1);
        fault.writes.set(0);
        assert_eq!(
            streamer.flush_pending_releases(agent, &fault, &mut injector),
            Err(StreamerError::Arena(FrameError::Fault))
        );
        assert_eq!(streamer.pending_release_count(agent).unwrap(), 1);
        assert_eq!(streamer.agent(agent).unwrap().p2g_head, 1);
        assert_eq!(read_p2g_release(arena, 0), r1);

        // Fail on store_u32_release(HEAD): remaining entry stays queued, p2g_head stays 1.
        fault.fail_write_at = None;
        fault.fail_store_u32.set(true);
        assert_eq!(
            streamer.flush_pending_releases(agent, &fault, &mut injector),
            Err(StreamerError::Arena(FrameError::Fault))
        );
        assert_eq!(streamer.pending_release_count(agent).unwrap(), 1);
        assert_eq!(streamer.agent(agent).unwrap().p2g_head, 1);
        assert_eq!(
            arena
                .load_u32_acquire(SNAP_CTRL_P2G_RING.offset + RING_HEADER_HEAD_OFFSET)
                .unwrap(),
            1
        );

        // Retry succeeds and delivers r2 cleanly with zero lost or duplicated releases.
        fault.fail_store_u32.set(false);
        let report = streamer
            .flush_pending_releases(agent, &fault, &mut injector)
            .unwrap();
        assert_eq!(report.posted, 1);
        assert_eq!(report.remaining, 0);
        assert!(report.doorbell_injected);
        assert_eq!(read_p2g_release(arena, 0), r1);
        assert_eq!(read_p2g_release(arena, 1), r2);
    }

    #[test]
    fn stream_committed_ack_rejects_zero_cache_and_full_release_queue_without_wedging() {
        let layout = test_layout(128);
        let lineage = [0x32; 16];
        let agent = AgentId(1);
        let dek = [0x42u8; PACKFILE_DEK_LEN];
        let mut rng = SeqRng::new(33);

        // AgentStreamConfig::validate rejects cache_blocks == 0.
        let mut bad_cfg = AgentStreamConfig::new(
            agent,
            TenantId::new("tenant-c0").unwrap(),
            lineage,
            layout,
            "tenant-c0/a1",
        )
        .unwrap();
        bad_cfg.cache_blocks = 0;
        assert_eq!(bad_cfg.validate(), Err(StreamerError::InvalidCacheBlocks));

        let (mut fs, mut step, _file) = setup_fs_with_file(layout, lineage, b"guard checks");
        let CheckpointAck::Committed {
            hold_id,
            txg,
            root_bp,
            ..
        } = fs
            .checkpoint_for_send_with_step(&mut step, 100, true)
            .unwrap()
        else {
            panic!("expected committed ack");
        };

        let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap().clone();
        let mut inj = P0FrameEventInjector(&mut frame);

        let parsed_ack = ValidatedSnapAck::committed(agent, lineage, txg, hold_id, root_bp);

        // Mutating cache_blocks = 0 post-registration fails cleanly without setting in_flight.
        let mut streamer = make_streamer(agent, "tenant-c0", lineage, layout);
        streamer.agent_mut(agent).unwrap().config.cache_blocks = 0;
        assert_eq!(
            streamer.stream_committed_ack(
                agent,
                &parsed_ack,
                &arena,
                BlockIoReader(fs.io_mut()),
                &dek,
                &mut rng,
                &mut inj,
                || None,
            ),
            Err(StreamerError::InvalidCacheBlocks)
        );
        assert!(!streamer.has_in_flight(agent).unwrap());

        // Restore cache_blocks and fill pending_releases to capacity: send refuses cleanly.
        streamer.agent_mut(agent).unwrap().config.cache_blocks = DEFAULT_STREAM_CACHE_BLOCKS;
        for i in 0..MAX_PENDING_RELEASES_PER_AGENT {
            streamer
                .agent_mut(agent)
                .unwrap()
                .enqueue_release(SnapRelease {
                    outcome: SnapReleaseOutcome::Cancelled,
                    hold_id: 1000 + i as u64,
                })
                .unwrap();
        }
        assert_eq!(
            streamer.stream_committed_ack(
                agent,
                &parsed_ack,
                &arena,
                BlockIoReader(fs.io_mut()),
                &dek,
                &mut rng,
                &mut inj,
                || None,
            ),
            Err(StreamerError::PendingReleaseQueueFull { agent_id: agent })
        );
        assert!(!streamer.has_in_flight(agent).unwrap());

        // apply_snap_revoke also fails explicitly without silently dropping or inflating metrics.
        let enq_before = streamer.metrics().releases_enqueued;
        let rev_before = streamer.metrics().revokes_accepted;
        assert_eq!(
            streamer.apply_snap_revoke(
                agent,
                SnapRevoke {
                    reason: SnapRevokeReason::ReserveExceeded,
                    hold_id: 9999,
                },
            ),
            Err(StreamerError::PendingReleaseQueueFull { agent_id: agent })
        );
        assert_eq!(streamer.metrics().releases_enqueued, enq_before);
        assert_eq!(streamer.metrics().revokes_accepted, rev_before);

        // With 1 slot left and an active in_flight send, external revoke respects reserved slot.
        let _ = streamer
            .agent_mut(agent)
            .unwrap()
            .pending_releases
            .pop_back();
        streamer.agent_mut(agent).unwrap().in_flight = Some(InFlightSend {
            hold_id: 500,
            txg,
            root_bp,
            mode: SendMode::Full,
            epoch: 0,
        });
        assert_eq!(
            streamer.apply_snap_revoke(
                agent,
                SnapRevoke {
                    reason: SnapRevokeReason::ReserveExceeded,
                    hold_id: 8888,
                },
            ),
            Err(StreamerError::PendingReleaseQueueFull { agent_id: agent })
        );
    }

    #[test]
    fn packfile_stream_sink_flushes_before_exceeding_max_extent_bytes_and_zeroizes() {
        let tenant = TenantId::new("tenant-z").unwrap();
        let dek = [0x61u8; PACKFILE_DEK_LEN];
        let mut rng = SeqRng::new(77);
        let mut sink = PackfileStreamSink::new(
            tenant,
            &dek,
            &mut rng,
            "tenant-z/ckpt-0",
            PACKFILE_MAX_EXTENT_BYTES,
            DEFAULT_MAX_STAGED_BYTES,
            true,
            || None,
        );

        // Pre-fill extent_buf just below PACKFILE_MAX_EXTENT_BYTES with compressible bytes.
        sink.extent_buf.resize(PACKFILE_MAX_EXTENT_BYTES - 10, 0u8);
        let rec = StreamRecord::Object {
            id: snapfs_core::ObjectId::new(1),
            obj_type: ObjectType::Directory,
            replace: true,
            nlevels: 1,
            mode: 0o040_755,
            size: 0,
            uid: 0,
            gid: 0,
            nlink: 2,
            flags: 0,
            atime_ns: 1,
            mtime_ns: 1,
            ctime_ns: 1,
        };
        sink.on_record(&rec).unwrap();

        // Pre-encode flush kept the buffer strictly within PACKFILE_MAX_EXTENT_BYTES.
        assert_eq!(sink.extent_buf.len(), rec.encoded_len());
        assert_eq!(sink.extent_seq, 1);
        assert_eq!(
            sink.stream_byte_len,
            (PACKFILE_MAX_EXTENT_BYTES - 10) as u64
        );

        // Explicit flush zeroizes & clears extent_buf cleanly.
        sink.flush_extent().unwrap();
        assert!(sink.extent_buf.is_empty());
        assert_eq!(sink.extent_seq, 2);
    }

    #[test]
    fn confirm_staged_pin_rejects_stale_epoch_after_restart() {
        let layout = test_layout(128);
        let lineage = [0x39; 16];
        let agent = AgentId(1);
        let dek = [0x51u8; PACKFILE_DEK_LEN];
        let mut rng = SeqRng::new(55);

        let (mut fs, mut step, _file) = setup_fs_with_file(layout, lineage, b"stale pin test");
        let CheckpointAck::Committed { ack, .. } = fs
            .checkpoint_for_send_with_step(&mut step, 100, true)
            .unwrap()
        else {
            panic!("expected committed ack");
        };

        let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap().clone();
        let off = write_g2p_ack(&arena, 0, &ack);
        let mut streamer = make_streamer(agent, "tenant-s", lineage, layout);
        let mut inj = P0FrameEventInjector(&mut frame);

        let staged_old = streamer
            .stream_checkpoint_from_notice(
                agent,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off,
                },
                &arena,
                BlockIoReader(fs.io_mut()),
                &dek,
                &mut rng,
                &mut inj,
            )
            .unwrap()
            .unwrap();
        assert_eq!(staged_old.epoch, 0);

        // Restart invalidating base bumps epoch to 1.
        let report = streamer.handle_guest_restart(agent, true).unwrap();
        assert_eq!(report.new_epoch, 1);
        assert!(!report.base_preserved);

        // Late pre-restart pin must be rejected without restoring base or clearing invalidation.
        let m1 = ManifestId::from_bytes([0xAB; 32]);
        assert_eq!(
            streamer.confirm_staged_pin(&staged_old, m1),
            Err(StreamerError::StaleEpoch {
                staged_epoch: 0,
                current_epoch: 1
            })
        );
        assert!(streamer.base_record(agent).unwrap().is_none());
        assert_eq!(
            streamer
                .choose_send_mode(agent, lineage, &staged_old.root_bp)
                .unwrap(),
            (
                SendMode::Full,
                Some(FallbackReason::BaseInvalidatedByRestart)
            )
        );
    }

    #[test]
    fn duplicate_volume_prefix_rejected_and_two_fresh_streamers_produce_distinct_keys() {
        let layout = test_layout(128);
        let lineage = [0x44; 16];
        let agent1 = AgentId(1);
        let agent2 = AgentId(2);
        let dek = [0x52u8; PACKFILE_DEK_LEN];

        let mut s1 = CheckpointStreamer::new();
        let cfg1 = AgentStreamConfig::new(
            agent1,
            TenantId::new("tenant-k").unwrap(),
            lineage,
            layout,
            "tenant-k/shared",
        )
        .unwrap();
        s1.register_agent(cfg1.clone()).unwrap();

        let cfg_dup = AgentStreamConfig::new(
            agent2,
            TenantId::new("tenant-k").unwrap(),
            lineage,
            layout,
            "tenant-k/shared",
        )
        .unwrap();
        assert_eq!(
            s1.register_agent(cfg_dup),
            Err(StreamerError::DuplicateVolumePrefix)
        );

        // Two fresh streamers (simulating a Partition 0 restart) with identical
        // config must emit distinct pack and index object keys.
        let mut s2 = CheckpointStreamer::new();
        s2.register_agent(cfg1).unwrap();

        let (mut fs, mut step, _file) = setup_fs_with_file(layout, lineage, b"restart key test");
        let CheckpointAck::Committed { ack, .. } = fs
            .checkpoint_for_send_with_step(&mut step, 100, true)
            .unwrap()
        else {
            panic!("expected committed ack");
        };

        let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap().clone();
        let off = write_g2p_ack(&arena, 0, &ack);
        let mut inj = P0FrameEventInjector(&mut frame);

        let mut rng1 = SeqRng::new(101);
        let staged1 = s1
            .stream_checkpoint_from_notice(
                agent1,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off,
                },
                &arena,
                BlockIoReader(fs.io_mut()),
                &dek,
                &mut rng1,
                &mut inj,
            )
            .unwrap()
            .unwrap();

        let mut rng2 = SeqRng::new(202);
        let staged2 = s2
            .stream_checkpoint_from_notice(
                agent1,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off,
                },
                &arena,
                BlockIoReader(fs.io_mut()),
                &dek,
                &mut rng2,
                &mut inj,
            )
            .unwrap()
            .unwrap();

        assert_ne!(staged1.packs[0].pack_id, staged2.packs[0].pack_id);
        assert_ne!(
            staged1.packs[0].object_ref.key,
            staged2.packs[0].object_ref.key
        );
        assert_ne!(staged1.index_id, staged2.index_id);
        assert_ne!(staged1.index_ref.key, staged2.index_ref.key);
    }

    #[test]
    fn confirm_staged_pin_rejects_stale_base_gen_after_rollback_and_branch_switch() {
        let layout = test_layout(128);
        let lin_a = [0x61; 16];
        let lin_b = [0x62; 16];
        let agent = AgentId(1);
        let dek = [0x63u8; PACKFILE_DEK_LEN];
        let mut rng = SeqRng::new(66);

        let (mut fs, mut step, _file) = setup_fs_with_file(layout, lin_a, b"rollback pin test");
        let CheckpointAck::Committed { ack, .. } = fs
            .checkpoint_for_send_with_step(&mut step, 100, true)
            .unwrap()
        else {
            panic!("expected committed ack");
        };

        let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap().clone();
        let off = write_g2p_ack(&arena, 0, &ack);
        let mut streamer = make_streamer(agent, "tenant-bg", lin_a, layout);
        let mut inj = P0FrameEventInjector(&mut frame);

        let staged = streamer
            .stream_checkpoint_from_notice(
                agent,
                &SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: off,
                },
                &arena,
                BlockIoReader(fs.io_mut()),
                &dek,
                &mut rng,
                &mut inj,
            )
            .unwrap()
            .unwrap();
        assert_eq!(staged.base_gen, 0);

        // Rollback bumps base_gen -> late confirm_staged_pin must fail.
        streamer.clear_base_on_rollback(agent).unwrap();
        let m1 = ManifestId::from_bytes([0xC1; 32]);
        assert_eq!(
            streamer.confirm_staged_pin(&staged, m1),
            Err(StreamerError::StaleBaseGeneration {
                staged_base_gen: 0,
                current_base_gen: 1
            })
        );
        assert!(streamer.base_record(agent).unwrap().is_none());

        // Branch switch also bumps base_gen.
        streamer.clear_base_on_branch_switch(agent, lin_b).unwrap();
        assert_eq!(
            streamer.confirm_staged_pin(&staged, m1),
            Err(StreamerError::StaleBaseGeneration {
                staged_base_gen: 0,
                current_base_gen: 2
            })
        );
        assert!(streamer.base_record(agent).unwrap().is_none());
    }

    #[test]
    fn max_staged_bytes_exceeded_fails_closed_with_error_snap_release() {
        let layout = test_layout(128);
        let lineage = [0x71; 16];
        let agent = AgentId(1);
        let dek = [0x72u8; PACKFILE_DEK_LEN];
        let mut rng = SeqRng::new(71);

        let (mut fs, mut step, _file) = setup_fs_with_file(layout, lineage, b"size cap payload");
        let CheckpointAck::Committed { ack, hold_id, .. } = fs
            .checkpoint_for_send_with_step(&mut step, 100, true)
            .unwrap()
        else {
            panic!("expected committed ack");
        };

        let mut cfg = AgentStreamConfig::new(
            agent,
            TenantId::new("tenant-cap").unwrap(),
            lineage,
            layout,
            "tenant-cap/a1",
        )
        .unwrap();
        cfg.max_staged_bytes = 0;
        assert_eq!(cfg.validate(), Err(StreamerError::InvalidMaxStagedBytes));

        cfg.max_staged_bytes = 64;
        let mut streamer = CheckpointStreamer::new();
        streamer.register_agent(cfg).unwrap();

        let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap().clone();
        let off = write_g2p_ack(&arena, 0, &ack);
        let mut inj = P0FrameEventInjector(&mut frame);

        let res = streamer.stream_checkpoint_from_notice(
            agent,
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: off,
            },
            &arena,
            BlockIoReader(fs.io_mut()),
            &dek,
            &mut rng,
            &mut inj,
        );
        assert!(matches!(
            res,
            Err(StreamerError::StagingLimitExceeded { limit: 64, .. })
        ));
        assert!(!streamer.has_in_flight(agent).unwrap());
        assert_eq!(streamer.metrics().sends_failed_error, 1);
        assert_eq!(
            read_p2g_release(&arena, 0),
            SnapRelease {
                outcome: SnapReleaseOutcome::Error,
                hold_id
            }
        );
    }

    #[test]
    fn duplicate_snap_revoke_does_not_reenqueue_cancelled_release() {
        let layout = test_layout(128);
        let lineage = [0x81; 16];
        let agent = AgentId(1);
        let mut streamer = make_streamer(agent, "tenant-dup", lineage, layout);
        let frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap();

        let rev = SnapRevoke {
            reason: SnapRevokeReason::ReserveExceeded,
            hold_id: 55,
        };
        let off0 = write_g2p_revoke(arena, 0, &rev) as usize;
        let off1 = write_g2p_revoke(arena, 1, &rev) as usize;

        streamer.consume_snap_revoke(agent, off0, arena).unwrap();
        assert_eq!(streamer.pending_release_count(agent).unwrap(), 1);
        let enq_after_first = streamer.metrics().releases_enqueued;

        streamer.consume_snap_revoke(agent, off1, arena).unwrap();
        assert_eq!(streamer.pending_release_count(agent).unwrap(), 1);
        assert_eq!(streamer.metrics().releases_enqueued, enq_after_first);
    }

    #[test]
    fn multi_pack_rollover_produces_distinct_pack_ids_and_keys() {
        let tenant = TenantId::new("tenant-mp").unwrap();
        let dek = [0x91u8; PACKFILE_DEK_LEN];
        let mut rng = SeqRng::new(91);
        let mut fill_rng = SeqRng::new(191);
        let mut ext = vec![0u8; 9 * 1024 * 1024];
        fill_rng.fill_bytes(&mut ext).unwrap();
        let mut ext2 = vec![0u8; 9 * 1024 * 1024];
        fill_rng.fill_bytes(&mut ext2).unwrap();

        let mut sink = PackfileStreamSink::new(
            tenant,
            &dek,
            &mut rng,
            "tenant-mp/a1",
            9 * 1024 * 1024,
            DEFAULT_MAX_STAGED_BYTES,
            false,
            || None,
        );

        sink.extent_buf = ext;
        sink.flush_extent().unwrap();

        sink.extent_buf = ext2;
        sink.flush_extent().unwrap();

        let summary = SendSummary {
            header: StreamHeader {
                lineage_id: [0x92; 16],
                target_root_phys: [0x11; 16],
                target_root_logical: [0x22; 16],
                base: None,
            },
            sender_txg: Txg::new(1),
            root_dir_id: snapfs_core::ObjectId::new(1),
            record_count: 0,
            object_count: 0,
            write_count: 0,
            target_next_generation: 1,
        };
        let bundle = sink.finalize(summary).unwrap();
        assert_eq!(bundle.packs.len(), 2);
        assert_ne!(bundle.packs[0].pack_id, bundle.packs[1].pack_id);
        assert_ne!(
            bundle.packs[0].object_ref.key,
            bundle.packs[1].object_ref.key
        );
    }

    struct FailRng;

    impl EntropySource for FailRng {
        fn fill_bytes(&mut self, _out: &mut [u8]) -> Result<(), IdentityError> {
            Err(IdentityError::EntropyFailed)
        }
    }

    #[test]
    fn entropy_failure_fails_closed_with_error_snap_release() {
        let layout = test_layout(128);
        let lineage = [0xA1; 16];
        let agent = AgentId(1);
        let dek = [0xA2u8; PACKFILE_DEK_LEN];
        let mut fail_rng = FailRng;

        let (mut fs, mut step, _file) = setup_fs_with_file(layout, lineage, b"entropy failure");
        let CheckpointAck::Committed { ack, hold_id, .. } = fs
            .checkpoint_for_send_with_step(&mut step, 100, true)
            .unwrap()
        else {
            panic!("expected committed ack");
        };

        let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
        let arena = frame.agent_arena(1).unwrap().clone();
        let off = write_g2p_ack(&arena, 0, &ack);
        let mut streamer = make_streamer(agent, "tenant-ent", lineage, layout);
        let mut inj = P0FrameEventInjector(&mut frame);

        let res = streamer.stream_checkpoint_from_notice(
            agent,
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: off,
            },
            &arena,
            BlockIoReader(fs.io_mut()),
            &dek,
            &mut fail_rng,
            &mut inj,
        );
        assert!(matches!(
            res,
            Err(StreamerError::Packfile(PackfileError::EntropyFailed(
                IdentityError::EntropyFailed
            )))
        ));
        assert!(!streamer.has_in_flight(agent).unwrap());
        assert_eq!(
            read_p2g_release(&arena, 0),
            SnapRelease {
                outcome: SnapReleaseOutcome::Error,
                hold_id
            }
        );
    }
}
