//! Tick-batched `PinRoots` RPC coordinator client helper (`CK07`).
//!
//! **Wiring status:** Library-only / currently unwired. No non-test caller or
//! monotonic clock source exists in the workspace yet; `CK11` wires
//! [`PinBatcher`] into the Partition 0 runtime loop and consumes
//! [`PinTickReport::failed`] / [`PinTickReport::retried`].
//!
//! Implements the building blocks for `docs/skyuos-design.md` §6.5 & §7.1:
//! - **10–50 ms tick coalescing:** Enforces a configurable tick interval
//!   strictly validated within [`MIN_PIN_TICK_MS`]..=[`MAX_PIN_TICK_MS`]
//!   (`10..=50 ms`), coalescing pending published checkpoints across agents
//!   into **at most one `Coordinator::pin_roots` RPC per tick**.
//! - **Monotonic clock contract:** Tick and retry gating use half-range
//!   wrapping serial-number arithmetic (`now_ms.wrapping_sub(target_ms) < 2^63`)
//!   over a **monotonic** millisecond clock. `u64` wraparound advances cleanly,
//!   while a backward clock jump stalls pins until the clock catches up to
//!   `last_tick_ms + tick_interval_ms`. The very first tick after creation
//!   (while `last_tick_ms` is `None`) fires immediately with whatever is queued
//!   (matching §7.1 depth-1 pass-through).
//! - **Bounded queues & §6.5 chain ordering:** Caps total pending entries,
//!   per-agent pending entries, and per-RPC batch size so a misbehaving tenant
//!   cannot exhaust Partition 0 memory. [`PinBatcher::enqueue`] enforces that
//!   each entry's `(base, seq)` chains directly from the lineage's last pending
//!   entry or confirmed/seeded head (requiring `(None, 0)` for a brand-new
//!   lineage). Within each lineage, `select_due_batch` sends only the
//!   lowest-`seq` entry per tick so `seq = N + 1` never overtakes an
//!   unconfirmed `seq = N`.
//! - **Per-agent independent outcomes & non-dropping ambiguous retries:**
//!   - [`PinRootOutcome::Pinned`] and [`PinRootOutcome::IdempotentRetry`]
//!     (strictly verified to match the submitted `new_head` and
//!     `writer_epoch`) confirm the pin, remove it from the pending queue, and
//!     update the agent's [`BaseRecord`] only when both restart `epoch` and
//!     `base_gen` still match the agent's live guard.
//!   - [`PinRootOutcome::AlreadyPinned`] in `CK03` (`coordinator.rs`) rejects
//!     rollbacks, delayed duplicates, and non-idempotent self-pins; it is
//!     treated as a terminal conflict and **never** advances the base record.
//!   - [`PinRootOutcome::HeadMismatch`], [`PinRootOutcome::FencedEpoch`],
//!     [`PinRootOutcome::UnauthorizedKey`], and
//!     [`PinRootOutcome::UnknownLineage`] fail terminally without poisoning
//!     unrelated agents in the same batch; any queued successors on the **same**
//!     lineage are immediately cascaded to [`PinTerminalReason::PredecessorFailed`]
//!     locally in the same [`PinTickReport`] without burning extra RPCs.
//!   - Ambiguous failures ([`PinRetryReason::ReplyDropped`],
//!     [`PinRetryReason::TransportError`], [`PinRetryReason::MissingResponse`],
//!     [`PinRetryReason::RpcError`], and [`PinRetryReason::ResponseMismatch`])
//!     are **never** dropped on `max_retries`: they keep retrying at capped
//!     exponential backoff while queue limits apply backpressure, because the
//!     coordinator may already have committed them (§6.5 "a lost reply is
//!     therefore harmless").
//! - **Duplicate & already-confirmed dedupe:** Identical pending manifests
//!   return `Ok(`[`EnqueueOutcome::AlreadyQueued`]`)` even at queue capacity;
//!   conflicting metadata for a pending `(agent_id, manifest_id)` fails closed
//!   with [`PinBatcherError::ConflictingDuplicate`]. A bounded per-agent ring
//!   ([`MAX_RECENT_CONFIRMED_PER_AGENT`]) remembers recently confirmed manifest
//!   IDs so re-enqueueing an already-confirmed manifest after head advances
//!   returns `Ok(`[`EnqueueOutcome::AlreadyConfirmed`]`)`.
//! - **Validation scope honesty:** [`PinBatcher::enqueue`] recomputes
//!   `manifest_id` from `manifest.encode_with_id()`, checks `manifest_ref`,
//!   `index_ref`, `pack_refs`, summary fields, and `release_posted == true`.
//!   Because `PublishedCheckpoint` fields are `pub` and `TenantId` carries no
//!   object-store prefix, tenant-prefix authorization and unforgeable
//!   publication tokens remain the responsibility of `CK06`/`CK11`.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use ckpt_types::{ManifestError, ManifestId, DIGEST_128_LEN, MAX_OBJECT_KEY_LEN};
use snapfs_core::{BaseRecord, BaseRecordError, BaseRecordTable, BlkPtr, Txg};

use crate::coordinator::{
    Coordinator, CoordinatorError, CoordinatorSession, LineageId, PinRootEntry, PinRootOutcome,
};
use crate::l3_forwarder::AgentId;
use crate::publisher::PublishedCheckpoint;
use crate::streamer::{CheckpointStreamer, StreamerError};

/// Minimum permitted `PinRoots` batching tick interval in milliseconds (§7.1).
pub const MIN_PIN_TICK_MS: u64 = 10;
/// Maximum permitted `PinRoots` batching tick interval in milliseconds (§7.1).
pub const MAX_PIN_TICK_MS: u64 = 50;
/// Default `PinRoots` batching tick interval in milliseconds (`10..=50 ms`).
pub const DEFAULT_PIN_TICK_MS: u64 = 25;
/// Default maximum number of pending pin entries across all agents.
pub const DEFAULT_MAX_PENDING_PINS: usize = 1024;
/// Default maximum number of pending pin entries allowed per agent.
pub const DEFAULT_MAX_PENDING_PINS_PER_AGENT: usize = 16;
/// Default maximum number of entries sent in a single `PinRoots` RPC.
pub const DEFAULT_MAX_BATCH_ENTRIES: usize = 64;
/// Default maximum retry attempts allowed for any future non-ambiguous retry
/// reason after the initial attempt.
///
/// All current [`PinRetryReason`] variants (`ReplyDropped`, `TransportError`,
/// `MissingResponse`, `RpcError`, `ResponseMismatch`) are ambiguous and are
/// never dropped by this cap.
pub const DEFAULT_MAX_RETRIES: u32 = 5;
/// Default base exponential retry backoff in milliseconds.
pub const DEFAULT_INITIAL_RETRY_BACKOFF_MS: u64 = 10;
/// Default upper bound on exponential retry backoff in milliseconds.
pub const DEFAULT_MAX_RETRY_BACKOFF_MS: u64 = 1_000;
/// Maximum number of recently confirmed manifest IDs retained per agent for
/// already-confirmed deduplication.
pub const MAX_RECENT_CONFIRMED_PER_AGENT: usize = 16;

/// Half the `u64` timestamp space, used for wrapping serial-number comparisons.
const HALF_U64_RANGE: u64 = 1u64 << 63;

/// Configuration for [`PinBatcher`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PinBatcherConfig {
    /// Batching tick interval in milliseconds. Must be in
    /// [`MIN_PIN_TICK_MS`]..=[`MAX_PIN_TICK_MS`] (`10..=50`).
    pub tick_interval_ms: u64,
    /// Maximum total pending entries retained across all agents (`>= 1`).
    pub max_pending_pins: usize,
    /// Maximum pending entries retained for a single agent
    /// (`1..=max_pending_pins`).
    pub max_pending_per_agent: usize,
    /// Maximum entries coalesced into a single `PinRoots` RPC
    /// (`1..=max_pending_pins`).
    pub max_batch_entries: usize,
    /// Maximum retry attempts allowed after the initial attempt for any
    /// future non-ambiguous retry reason.
    ///
    /// All current [`PinRetryReason`] variants (`ReplyDropped`,
    /// `TransportError`, `MissingResponse`, `RpcError`, `ResponseMismatch`) are
    /// ambiguous and are never dropped by this cap; they continue retrying at
    /// `max_retry_backoff_ms`.
    pub max_retries: u32,
    /// Initial retry backoff in milliseconds (`0` disables extra backoff beyond
    /// the tick interval).
    pub initial_retry_backoff_ms: u64,
    /// Maximum retry backoff cap in milliseconds
    /// (`>= initial_retry_backoff_ms`).
    pub max_retry_backoff_ms: u64,
}

impl Default for PinBatcherConfig {
    fn default() -> Self {
        Self {
            tick_interval_ms: DEFAULT_PIN_TICK_MS,
            max_pending_pins: DEFAULT_MAX_PENDING_PINS,
            max_pending_per_agent: DEFAULT_MAX_PENDING_PINS_PER_AGENT,
            max_batch_entries: DEFAULT_MAX_BATCH_ENTRIES,
            max_retries: DEFAULT_MAX_RETRIES,
            initial_retry_backoff_ms: DEFAULT_INITIAL_RETRY_BACKOFF_MS,
            max_retry_backoff_ms: DEFAULT_MAX_RETRY_BACKOFF_MS,
        }
    }
}

impl PinBatcherConfig {
    /// Validates all tick, queue-bound, batch-bound, and backoff invariants.
    pub fn validate(&self) -> Result<(), PinBatcherError> {
        if self.tick_interval_ms < MIN_PIN_TICK_MS || self.tick_interval_ms > MAX_PIN_TICK_MS {
            return Err(PinBatcherError::InvalidTickIntervalMs(
                self.tick_interval_ms,
            ));
        }
        if self.max_pending_pins == 0 {
            return Err(PinBatcherError::InvalidQueueLimit);
        }
        if self.max_pending_per_agent == 0 || self.max_pending_per_agent > self.max_pending_pins {
            return Err(PinBatcherError::InvalidPerAgentLimit);
        }
        if self.max_batch_entries == 0 || self.max_batch_entries > self.max_pending_pins {
            return Err(PinBatcherError::InvalidBatchLimit);
        }
        if self.max_retry_backoff_ms < self.initial_retry_backoff_ms {
            return Err(PinBatcherError::InvalidBackoffConfig);
        }
        Ok(())
    }
}

/// Outcome of updating [`PinBatcher`]'s internal [`BaseRecordTable`] on a
/// confirmed pin.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BaseRecordUpdate {
    /// Internal [`BaseRecordTable`] advanced to the confirmed manifest.
    Updated,
    /// Skipped because the entry's restart `epoch` predates the agent's live
    /// restart epoch.
    StaleEpoch {
        /// Restart epoch recorded when the checkpoint was staged.
        staged_epoch: u64,
        /// Agent's current restart epoch in the batcher.
        current_epoch: u64,
    },
    /// Skipped because the entry's `base_gen` predates the agent's live base
    /// generation (after rollback, branch switch, or base-invalidating restart).
    StaleBaseGeneration {
        /// Base generation recorded when the checkpoint was staged.
        staged_base_gen: u64,
        /// Agent's current base generation in the batcher.
        current_base_gen: u64,
    },
    /// Rejected by [`BaseRecordTable::set_from_pin`] (for example, lineage
    /// mismatch or local TXG regression).
    Rejected(BaseRecordError),
}

/// Errors returned by [`PinBatcher`] configuration, enqueue, and streamer-sync
/// operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PinBatcherError {
    /// `tick_interval_ms` fell outside [`MIN_PIN_TICK_MS`]..=[`MAX_PIN_TICK_MS`].
    InvalidTickIntervalMs(u64),
    /// `max_pending_pins` must be nonzero.
    InvalidQueueLimit,
    /// `max_pending_per_agent` must be in `1..=max_pending_pins`.
    InvalidPerAgentLimit,
    /// `max_batch_entries` must be in `1..=max_pending_pins`.
    InvalidBatchLimit,
    /// `max_retry_backoff_ms` was smaller than `initial_retry_backoff_ms`.
    InvalidBackoffConfig,
    /// Agent partition ID `0` is reserved for Partition 0 itself.
    InvalidAgentId(u16),
    /// Fencing `writer_epoch` must be nonzero (epochs start at `1`).
    InvalidWriterEpoch,
    /// Incremental manifest (`base = Some(_)`) had sequence number `0`.
    InvalidSeq,
    /// Manifest, index, or pack object key/reference failed validation.
    InvalidManifestKey,
    /// `PublishedCheckpoint` summary fields, `manifest_id`, `manifest_ref`,
    /// `index_ref`, or `pack_refs` disagreed with its embedded
    /// `CheckpointManifest`.
    InconsistentManifest,
    /// Canonical `CheckpointManifest` encoding failed.
    Manifest(ManifestError),
    /// `SnapRelease(Staged)` has not yet been posted for this checkpoint.
    ReleaseNotPosted,
    /// Enqueued entry did not chain directly from the lineage's last pending
    /// entry or confirmed/seeded head (§6.5).
    ChainMismatch {
        /// Lineage identifier whose chain precondition failed.
        lineage_id: LineageId,
        /// Expected parent manifest ID (`None` only for a brand-new lineage).
        expected_base: Option<ManifestId>,
        /// Actual `published.base` supplied.
        actual_base: Option<ManifestId>,
        /// Expected sequence number (`None` on `u64` overflow).
        expected_seq: Option<u64>,
        /// Actual `published.seq` supplied.
        actual_seq: u64,
    },
    /// Same `(agent_id, manifest_id)` is already queued with different
    /// metadata.
    ConflictingDuplicate {
        /// Agent partition ID of the conflicting entry.
        agent_id: AgentId,
        /// Manifest identifier of the conflicting entry.
        manifest_id: ManifestId,
    },
    /// Total pending pin queue reached `max_pending_pins`.
    QueueFull {
        /// Configured global queue capacity.
        limit: usize,
    },
    /// Pending queue for `agent_id` reached `max_pending_per_agent`.
    AgentQueueFull {
        /// Saturated agent partition ID.
        agent_id: AgentId,
        /// Configured per-agent queue capacity.
        limit: usize,
    },
    /// Checkpoint came from an older guest-restart epoch than the batcher or
    /// streamer currently holds.
    StaleEpoch {
        /// Agent partition ID.
        agent_id: AgentId,
        /// Restart epoch recorded when the checkpoint was staged.
        staged_epoch: u64,
        /// Current restart epoch.
        current_epoch: u64,
    },
    /// Checkpoint came from an older base generation than the batcher or
    /// streamer currently holds (after rollback, branch switch, or
    /// base-invalidating restart).
    StaleBaseGeneration {
        /// Agent partition ID.
        agent_id: AgentId,
        /// Base generation recorded when the checkpoint was staged.
        staged_base_gen: u64,
        /// Current base generation.
        current_base_gen: u64,
    },
    /// Refused to apply a [`ConfirmedPin`] to [`CheckpointStreamer`] because
    /// its internal [`BaseRecordTable`] update did not succeed.
    BaseRecordNotUpdated(BaseRecordUpdate),
    /// Propagated error while synchronizing a confirmed pin into
    /// [`CheckpointStreamer`].
    Streamer(StreamerError),
}

impl fmt::Display for PinBatcherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTickIntervalMs(ms) => write!(
                f,
                "invalid pin tick interval {ms} ms (expected {MIN_PIN_TICK_MS}..={MAX_PIN_TICK_MS})"
            ),
            Self::InvalidQueueLimit => f.write_str("max_pending_pins must be nonzero"),
            Self::InvalidPerAgentLimit => {
                f.write_str("max_pending_per_agent must be in 1..=max_pending_pins")
            }
            Self::InvalidBatchLimit => {
                f.write_str("max_batch_entries must be in 1..=max_pending_pins")
            }
            Self::InvalidBackoffConfig => {
                f.write_str("max_retry_backoff_ms must be >= initial_retry_backoff_ms")
            }
            Self::InvalidAgentId(id) => write!(f, "invalid agent partition id: {id}"),
            Self::InvalidWriterEpoch => f.write_str("writer_epoch must be nonzero"),
            Self::InvalidSeq => f.write_str("incremental manifest must have seq >= 1"),
            Self::InvalidManifestKey => f.write_str("invalid manifest or artifact object key"),
            Self::InconsistentManifest => {
                f.write_str("published checkpoint fields do not match embedded manifest")
            }
            Self::Manifest(err) => write!(f, "manifest encoding error: {err}"),
            Self::ReleaseNotPosted => {
                f.write_str("cannot enqueue checkpoint before SnapRelease(Staged) is posted")
            }
            Self::ChainMismatch {
                expected_seq,
                actual_seq,
                ..
            } => write!(
                f,
                "manifest chain mismatch: expected seq {expected_seq:?}, got {actual_seq}"
            ),
            Self::ConflictingDuplicate { agent_id, .. } => write!(
                f,
                "conflicting duplicate manifest already queued for agent {}",
                agent_id.0
            ),
            Self::QueueFull { limit } => {
                write!(f, "pin batcher queue full (limit {limit})")
            }
            Self::AgentQueueFull { agent_id, limit } => write!(
                f,
                "pin batcher queue full for agent {} (limit {limit})",
                agent_id.0
            ),
            Self::StaleEpoch {
                agent_id,
                staged_epoch,
                current_epoch,
            } => write!(
                f,
                "stale restart epoch for agent {}: staged={staged_epoch}, current={current_epoch}",
                agent_id.0
            ),
            Self::StaleBaseGeneration {
                agent_id,
                staged_base_gen,
                current_base_gen,
            } => write!(
                f,
                "stale base generation for agent {}: staged={staged_base_gen}, current={current_base_gen}",
                agent_id.0
            ),
            Self::BaseRecordNotUpdated(update) => {
                write!(f, "confirmed pin base record not updated: {update:?}")
            }
            Self::Streamer(err) => write!(f, "streamer sync error: {err}"),
        }
    }
}

impl core::error::Error for PinBatcherError {}

/// Outcome of [`PinBatcher::enqueue`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// Entry was newly added to the pending batch queue.
    Queued,
    /// Identical manifest identity and metadata were already pending; no
    /// duplicate entry was added.
    AlreadyQueued,
    /// Manifest was already confirmed for this agent; no duplicate RPC was
    /// queued.
    AlreadyConfirmed,
}

/// Stable manifest identity used for deduplication, per-entry reporting, and
/// idempotent retries.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ManifestIdentity {
    /// Agent partition producing the checkpoint.
    pub agent_id: AgentId,
    /// Single-writer lineage identifier.
    pub lineage_id: LineageId,
    /// Content-addressed manifest identifier (`BLAKE3-256` of canonical bytes).
    pub manifest_id: ManifestId,
    /// Object-store key where the manifest ciphertext was uploaded.
    pub manifest_key: String,
    /// Monotonic manifest sequence number.
    pub seq: u64,
}

impl ManifestIdentity {
    /// Extracts the [`ManifestIdentity`] of a [`PublishedCheckpoint`].
    #[must_use]
    pub fn from_published(published: &PublishedCheckpoint) -> Self {
        Self {
            agent_id: published.agent_id,
            lineage_id: published.lineage_id,
            manifest_id: published.manifest_id,
            manifest_key: published.manifest_ref.key.clone(),
            seq: published.seq,
        }
    }
}

/// Reason a pin entry was retained in the queue for idempotent retry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PinRetryReason {
    /// Coordinator RPC returned [`CoordinatorError::ReplyDropped`].
    ReplyDropped,
    /// Coordinator RPC returned [`CoordinatorError::TransportError`].
    TransportError,
    /// Coordinator RPC returned another RPC-level error.
    RpcError(CoordinatorError),
    /// Coordinator response omitted this entry (truncated response vector).
    MissingResponse,
    /// Coordinator returned `Pinned` or `IdempotentRetry` with a mismatched
    /// `head` or `writer_epoch` (e.g., out-of-order or buggy response).
    ResponseMismatch {
        /// `true` if the mismatched outcome was `IdempotentRetry`.
        idempotent_retry: bool,
        /// Head returned by the coordinator.
        returned_head: ManifestId,
        /// Writer epoch returned by the coordinator.
        returned_epoch: u64,
    },
}

impl PinRetryReason {
    /// Returns `true` when the coordinator outcome is ambiguous (the pin may
    /// already have committed server-side), so the entry must **never** be
    /// dropped by `max_retries`.
    #[inline]
    #[must_use]
    pub const fn is_ambiguous(self) -> bool {
        matches!(
            self,
            Self::ReplyDropped
                | Self::TransportError
                | Self::RpcError(_)
                | Self::MissingResponse
                | Self::ResponseMismatch { .. }
        )
    }
}

/// Reason a pin entry failed terminally and was removed from the retry queue.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PinTerminalReason {
    /// Coordinator returned [`PinRootOutcome::AlreadyPinned`], rejecting a
    /// rollback, delayed duplicate, or non-idempotent self-pin.
    AlreadyPinned {
        /// Current lineage head observed on the coordinator.
        current_head: ManifestId,
    },
    /// Lineage head did not match `expected_head`.
    HeadMismatch {
        /// Current lineage head observed on the coordinator.
        current_head: Option<ManifestId>,
    },
    /// Entry's `writer_epoch` did not match the lineage's current epoch.
    FencedEpoch {
        /// Current epoch observed on the coordinator.
        current_epoch: u64,
    },
    /// Session's authenticated key did not match the lineage epoch's bound key.
    UnauthorizedKey,
    /// Target lineage does not exist on the coordinator.
    UnknownLineage,
    /// Queued successor was failed locally in the same tick because its
    /// lineage's head entry failed terminally.
    PredecessorFailed {
        /// Manifest ID of the head entry that failed terminally.
        head_manifest_id: ManifestId,
        /// Sequence number of the head entry that failed terminally.
        head_seq: u64,
    },
    /// Non-ambiguous [`PinRetryReason::ResponseMismatch`] exhausted
    /// [`PinBatcherConfig::max_retries`] retry attempts.
    MaxRetriesExceeded {
        /// Total RPC attempts performed.
        attempts: u32,
        /// Last retryable error observed.
        last_reason: PinRetryReason,
    },
}

/// Verified confirmed pin emitted by [`PinBatcher::tick`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedPin {
    /// Identity of the confirmed manifest.
    pub identity: ManifestIdentity,
    /// Fencing writer epoch confirmed by the coordinator.
    pub writer_epoch: u64,
    /// Expected head passed to `PinRoots`.
    pub expected_head: Option<ManifestId>,
    /// Sender pool-local committed TXG used for [`BaseRecord`] updates.
    pub local_txg: Txg,
    /// Pinned `ObjSetRoot` block pointer for [`CheckpointStreamer::confirm_pin_checked`].
    pub root_bp: BlkPtr,
    /// Placement-independent logical dataset digest (`BLAKE3-128`).
    pub root_logical_blake3: [u8; DIGEST_128_LEN],
    /// Guest-restart epoch preserved from staging.
    pub epoch: u64,
    /// Base-record generation preserved from staging.
    pub base_gen: u64,
    /// Guest send hold ID associated with this checkpoint.
    pub hold_id: u64,
    /// `true` if confirmed via [`PinRootOutcome::IdempotentRetry`].
    pub idempotent_retry: bool,
    /// `true` if the batcher's internal [`BaseRecordTable`] advanced cleanly.
    pub base_record_updated: bool,
    /// Detailed outcome of updating the batcher's internal [`BaseRecordTable`].
    pub base_record_update: BaseRecordUpdate,
}

/// Pending entry kept in the queue for an idempotent retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetriedPin {
    /// Identity of the manifest retained for retry.
    pub identity: ManifestIdentity,
    /// Total RPC attempts performed so far.
    pub attempts: u32,
    /// Earliest timestamp (ms) at which the next attempt may run.
    pub next_retry_at_ms: u64,
    /// Reason the previous attempt did not confirm.
    pub reason: PinRetryReason,
}

/// Entry dropped after a terminal conflict, cascaded head failure, or
/// non-ambiguous retry exhaustion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedPin {
    /// Identity of the failed manifest.
    pub identity: ManifestIdentity,
    /// Writer epoch carried by the failed pin entry.
    pub writer_epoch: u64,
    /// Total RPC attempts performed (`0` for locally cascaded successors).
    pub attempts: u32,
    /// Terminal failure reason.
    pub reason: PinTerminalReason,
}

/// Per-tick report returned by [`PinBatcher::tick`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinTickReport {
    /// Monotonic timestamp (ms) passed to `tick`.
    pub tick_ms: u64,
    /// `true` if `Coordinator::pin_roots` was called during this tick.
    pub rpc_issued: bool,
    /// Number of entries submitted in the `PinRoots` RPC.
    pub submitted_count: usize,
    /// Confirmed pins whose returned `head` and `writer_epoch` matched.
    pub confirmed: Vec<ConfirmedPin>,
    /// Entries kept in the queue for retry by manifest identity.
    pub retried: Vec<RetriedPin>,
    /// Entries dropped after terminal conflict, cascaded predecessor failure,
    /// or non-ambiguous retry exhaustion.
    pub failed: Vec<FailedPin>,
    /// RPC-level error if `pin_roots` returned `Err(_)`.
    pub rpc_error: Option<CoordinatorError>,
    /// Count of unexpected trailing outcomes ignored beyond `submitted_count`.
    pub extra_outcomes_ignored: usize,
}

impl PinTickReport {
    fn idle(tick_ms: u64) -> Self {
        Self {
            tick_ms,
            rpc_issued: false,
            submitted_count: 0,
            confirmed: Vec::new(),
            retried: Vec::new(),
            failed: Vec::new(),
            rpc_error: None,
            extra_outcomes_ignored: 0,
        }
    }
}

/// Cumulative counters tracked by [`PinBatcher`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PinBatcherMetrics {
    /// Newly queued checkpoints accepted by `enqueue`.
    pub enqueued: u64,
    /// Duplicate pending enqueues deduplicated idempotently.
    pub duplicates_deduped: u64,
    /// Already-confirmed manifest enqueues deduplicated idempotently.
    pub already_confirmed_deduped: u64,
    /// `Coordinator::pin_roots` RPC calls issued.
    pub rpcs_issued: u64,
    /// Per-agent entries submitted across all `PinRoots` RPCs.
    pub entries_submitted: u64,
    /// Pins confirmed via [`PinRootOutcome::Pinned`].
    pub pins_confirmed: u64,
    /// Pins confirmed via [`PinRootOutcome::IdempotentRetry`].
    pub pins_idempotent_retry: u64,
    /// Internal [`BaseRecord`] updates committed on confirmed pins.
    pub base_records_updated: u64,
    /// Confirmed pins whose internal [`BaseRecord`] update was rejected by
    /// `BaseRecordTable`.
    pub base_record_rejections: u64,
    /// Confirmed pins whose internal [`BaseRecord`] update was skipped due to
    /// stale `epoch` or `base_gen`.
    pub stale_confirmations_skipped: u64,
    /// Per-entry retries scheduled (including RPC errors and missing replies).
    pub retries_scheduled: u64,
    /// Terminal conflict/rejection outcomes (excluding `max_retries` and
    /// cascaded successors).
    pub terminal_conflicts: u64,
    /// Queued successors failed locally after their lineage head failed
    /// terminally.
    pub cascaded_failures: u64,
    /// Entries dropped after non-ambiguous `ResponseMismatch` exceeded
    /// `max_retries`.
    pub max_retries_exceeded: u64,
    /// Pending entries purged via `cancel_agent`, `cancel_stale`, rollback,
    /// branch switch, or restart.
    pub cancelled: u64,
    /// RPC-level errors returned by `pin_roots`.
    pub rpc_errors: u64,
    /// Missing per-entry outcomes in truncated coordinator responses.
    pub missing_responses: u64,
    /// Mismatched `Pinned` / `IdempotentRetry` replies rejected fail-closed.
    pub response_mismatches: u64,
    /// Extra trailing outcomes ignored beyond the submitted batch length.
    pub extra_outcomes_ignored: u64,
    /// `tick` calls skipped because the tick interval had not elapsed or the
    /// clock moved backward.
    pub ticks_gated: u64,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct AgentGuard {
    epoch: u64,
    base_gen: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingPin {
    identity: ManifestIdentity,
    writer_epoch: u64,
    stream_base: Option<ManifestId>,
    expected_head: Option<ManifestId>,
    local_txg: Txg,
    root_bp: BlkPtr,
    root_logical_blake3: [u8; DIGEST_128_LEN],
    epoch: u64,
    base_gen: u64,
    hold_id: u64,
    attempts: u32,
    next_retry_at_ms: u64,
}

impl PendingPin {
    fn from_published(published: &PublishedCheckpoint) -> Self {
        Self {
            identity: ManifestIdentity::from_published(published),
            writer_epoch: published.writer_epoch,
            stream_base: published.base,
            expected_head: published.base,
            local_txg: published.local_txg,
            root_bp: published.root_bp,
            root_logical_blake3: published.root_logical_blake3,
            epoch: published.epoch,
            base_gen: published.base_gen,
            hold_id: published.hold_id,
            attempts: 0,
            next_retry_at_ms: 0,
        }
    }

    fn matches_published(&self, other: &Self) -> bool {
        self.identity == other.identity
            && self.writer_epoch == other.writer_epoch
            && self.stream_base == other.stream_base
            && self.local_txg == other.local_txg
            && self.root_bp == other.root_bp
            && self.root_logical_blake3 == other.root_logical_blake3
            && self.epoch == other.epoch
            && self.base_gen == other.base_gen
            && self.hold_id == other.hold_id
    }

    #[cfg(test)]
    fn matches_metadata(&self, other: &Self) -> bool {
        self.matches_published(other) && self.expected_head == other.expected_head
    }

    fn pin_root_entry(&self) -> PinRootEntry {
        PinRootEntry {
            lineage_id: self.identity.lineage_id,
            writer_epoch: self.writer_epoch,
            expected_head: self.expected_head,
            new_head: self.identity.manifest_id,
        }
    }
}

/// Coalesces published checkpoints across agents into at most one
/// [`Coordinator::pin_roots`] RPC per 10–50 ms tick, handles per-agent
/// outcomes independently, retries ambiguous failures idempotently by
/// [`ManifestIdentity`] without dropping committed pins, and gates
/// [`BaseRecord`] updates on confirmed pins plus `(epoch, base_gen)`.
///
/// Intentionally does not implement `Clone` so callers cannot duplicate the
/// pending queue or base-record guard state.
#[derive(Debug)]
pub struct PinBatcher {
    config: PinBatcherConfig,
    metrics: PinBatcherMetrics,
    last_tick_ms: Option<u64>,
    pending: VecDeque<PendingPin>,
    agent_guards: BTreeMap<AgentId, AgentGuard>,
    confirmed_heads: BTreeMap<LineageId, (ManifestId, u64)>,
    recent_confirmed: BTreeMap<AgentId, VecDeque<ManifestId>>,
    base_records: BaseRecordTable,
}

impl Default for PinBatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl PinBatcher {
    /// Creates a [`PinBatcher`] with [`PinBatcherConfig::default`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            config: PinBatcherConfig {
                tick_interval_ms: DEFAULT_PIN_TICK_MS,
                max_pending_pins: DEFAULT_MAX_PENDING_PINS,
                max_pending_per_agent: DEFAULT_MAX_PENDING_PINS_PER_AGENT,
                max_batch_entries: DEFAULT_MAX_BATCH_ENTRIES,
                max_retries: DEFAULT_MAX_RETRIES,
                initial_retry_backoff_ms: DEFAULT_INITIAL_RETRY_BACKOFF_MS,
                max_retry_backoff_ms: DEFAULT_MAX_RETRY_BACKOFF_MS,
            },
            metrics: PinBatcherMetrics {
                enqueued: 0,
                duplicates_deduped: 0,
                already_confirmed_deduped: 0,
                rpcs_issued: 0,
                entries_submitted: 0,
                pins_confirmed: 0,
                pins_idempotent_retry: 0,
                base_records_updated: 0,
                base_record_rejections: 0,
                stale_confirmations_skipped: 0,
                retries_scheduled: 0,
                terminal_conflicts: 0,
                cascaded_failures: 0,
                max_retries_exceeded: 0,
                cancelled: 0,
                rpc_errors: 0,
                missing_responses: 0,
                response_mismatches: 0,
                extra_outcomes_ignored: 0,
                ticks_gated: 0,
            },
            last_tick_ms: None,
            pending: VecDeque::new(),
            agent_guards: BTreeMap::new(),
            confirmed_heads: BTreeMap::new(),
            recent_confirmed: BTreeMap::new(),
            base_records: BaseRecordTable::new(),
        }
    }

    /// Creates a [`PinBatcher`] after validating `config`.
    pub fn with_config(config: PinBatcherConfig) -> Result<Self, PinBatcherError> {
        config.validate()?;
        Ok(Self {
            config,
            ..Self::new()
        })
    }

    /// Returns the active batcher configuration.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> &PinBatcherConfig {
        &self.config
    }

    /// Returns cumulative batcher metrics.
    #[inline]
    #[must_use]
    pub const fn metrics(&self) -> &PinBatcherMetrics {
        &self.metrics
    }

    /// Returns the timestamp (ms) of the last `PinRoots` RPC, if any.
    #[inline]
    #[must_use]
    pub const fn last_tick_ms(&self) -> Option<u64> {
        self.last_tick_ms
    }

    /// Returns the total number of pending pin entries across all agents.
    #[inline]
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Returns the number of pending pin entries queued for `agent_id`.
    #[must_use]
    pub fn pending_for_agent(&self, agent_id: AgentId) -> usize {
        self.pending
            .iter()
            .filter(|entry| entry.identity.agent_id == agent_id)
            .count()
    }

    /// Returns `true` if no pin entries are currently queued.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Returns `true` if `(agent_id, manifest_id)` is currently pending.
    #[must_use]
    pub fn contains_pending(&self, agent_id: AgentId, manifest_id: ManifestId) -> bool {
        self.pending.iter().any(|entry| {
            entry.identity.agent_id == agent_id && entry.identity.manifest_id == manifest_id
        })
    }

    /// Returns the confirmed [`BaseRecord`] for `agent_id`, if any.
    #[inline]
    #[must_use]
    pub fn base_record(&self, agent_id: AgentId) -> Option<&BaseRecord> {
        self.base_records.base(u64::from(agent_id.0))
    }

    /// Returns a read-only view of the confirmed [`BaseRecordTable`].
    #[inline]
    #[must_use]
    pub const fn base_records(&self) -> &BaseRecordTable {
        &self.base_records
    }

    /// Returns the live `(epoch, base_gen)` guard tracked for `agent_id`.
    #[must_use]
    pub fn agent_guard(&self, agent_id: AgentId) -> (u64, u64) {
        let g = self.guard_for(agent_id);
        (g.epoch, g.base_gen)
    }

    /// Returns the last confirmed or seeded `(manifest_id, seq)` for `lineage_id`.
    #[must_use]
    pub fn lineage_head(&self, lineage_id: LineageId) -> Option<(ManifestId, u64)> {
        self.confirmed_heads.get(&lineage_id).copied()
    }

    /// Seeds the known coordinator head `(head, seq)` for `lineage_id` when
    /// resuming an existing lineage after Partition 0 restart or following a
    /// §6.5 `Fork`.
    pub fn seed_lineage_head(&mut self, lineage_id: LineageId, head: ManifestId, seq: u64) {
        self.confirmed_heads.insert(lineage_id, (head, seq));
    }

    /// Removes all pending pins for `agent_id` and returns the number purged.
    pub fn cancel_agent(&mut self, agent_id: AgentId) -> usize {
        let before = self.pending.len();
        self.pending
            .retain(|entry| entry.identity.agent_id != agent_id);
        let removed = before - self.pending.len();
        self.metrics.cancelled = self.metrics.cancelled.saturating_add(removed as u64);
        removed
    }

    /// Updates `agent_id`'s live `(epoch, base_gen)` guard and purges any
    /// pending entries for `agent_id` that do not match it.
    pub fn cancel_stale(
        &mut self,
        agent_id: AgentId,
        current_epoch: u64,
        current_base_gen: u64,
    ) -> usize {
        self.agent_guards.insert(
            agent_id,
            AgentGuard {
                epoch: current_epoch,
                base_gen: current_base_gen,
            },
        );
        let before = self.pending.len();
        self.pending.retain(|entry| {
            entry.identity.agent_id != agent_id
                || (entry.epoch == current_epoch && entry.base_gen == current_base_gen)
        });
        let removed = before - self.pending.len();
        self.metrics.cancelled = self.metrics.cancelled.saturating_add(removed as u64);
        removed
    }

    /// Clears `agent_id`'s local [`BaseRecord`], bumps its `base_gen`, and
    /// purges pending pins for `agent_id` from the invalidated generation.
    pub fn clear_base_on_rollback(&mut self, agent_id: AgentId) -> usize {
        let guard = self.agent_guards.entry(agent_id).or_default();
        guard.base_gen = guard.base_gen.wrapping_add(1);
        let current_epoch = guard.epoch;
        let current_base_gen = guard.base_gen;
        self.base_records
            .entry_or_insert(u64::from(agent_id.0))
            .clear_on_rollback();
        self.cancel_stale(agent_id, current_epoch, current_base_gen)
    }

    /// Clears `agent_id`'s local [`BaseRecord`], switches its active lineage to
    /// `new_lineage`, bumps its `base_gen`, and purges pending pins for
    /// `agent_id` from the invalidated generation.
    pub fn clear_base_on_branch_switch(
        &mut self,
        agent_id: AgentId,
        new_lineage: LineageId,
    ) -> usize {
        let guard = self.agent_guards.entry(agent_id).or_default();
        guard.base_gen = guard.base_gen.wrapping_add(1);
        let current_epoch = guard.epoch;
        let current_base_gen = guard.base_gen;
        self.base_records
            .entry_or_insert(u64::from(agent_id.0))
            .clear_on_branch_switch(new_lineage);
        self.cancel_stale(agent_id, current_epoch, current_base_gen)
    }

    /// Records a guest restart for `agent_id`, bumping `epoch` (and `base_gen`
    /// plus clearing the base record when `invalidate_base` is `true`), and
    /// purges pending pins from the old epoch/generation.
    pub fn handle_guest_restart(&mut self, agent_id: AgentId, invalidate_base: bool) -> usize {
        let guard = self.agent_guards.entry(agent_id).or_default();
        guard.epoch = guard.epoch.wrapping_add(1);
        if invalidate_base {
            guard.base_gen = guard.base_gen.wrapping_add(1);
            self.base_records
                .entry_or_insert(u64::from(agent_id.0))
                .clear_on_rollback();
        }
        let current_epoch = guard.epoch;
        let current_base_gen = guard.base_gen;
        self.cancel_stale(agent_id, current_epoch, current_base_gen)
    }

    /// Returns `true` if `agent_id` has any already-submitted (`attempts > 0`)
    /// pending pin whose coordinator outcome is still ambiguous.
    #[must_use]
    pub fn has_ambiguous_pending(&self, agent_id: AgentId) -> bool {
        self.pending
            .iter()
            .any(|p| p.identity.agent_id == agent_id && p.attempts > 0)
    }

    /// Returns the highest pending manifest sequence number queued for `lineage_id`.
    #[must_use]
    pub fn last_pending_seq_for_lineage(&self, lineage_id: LineageId) -> Option<u64> {
        self.last_pending_for_lineage(lineage_id)
            .map(|p| p.identity.seq)
    }

    /// Returns the highest confirmed or pending manifest sequence number known
    /// for `lineage_id`.
    #[must_use]
    pub fn last_known_seq_for_lineage(&self, lineage_id: LineageId) -> Option<u64> {
        match (
            self.confirmed_heads.get(&lineage_id).map(|(_, seq)| *seq),
            self.last_pending_seq_for_lineage(lineage_id),
        ) {
            (Some(c), Some(p)) => Some(c.max(p)),
            (Some(c), None) => Some(c),
            (None, Some(p)) => Some(p),
            (None, None) => None,
        }
    }

    /// Like [`Self::handle_guest_restart`], but **preserves** already-submitted
    /// (`attempts > 0`) ambiguous pins so retry-by-manifest-ID completes and
    /// advances `confirmed_heads` without blocking the lineage on `HeadMismatch`.
    ///
    /// Because the agent's guard `(epoch, base_gen)` advances, preserved pins
    /// will not overwrite the restarted guest's local [`BaseRecord`] when they
    /// confirm. Returns the count of never-submitted entries dropped.
    pub fn handle_guest_restart_keeping_ambiguous(
        &mut self,
        agent_id: AgentId,
        invalidate_base: bool,
    ) -> usize {
        let guard = self.agent_guards.entry(agent_id).or_default();
        guard.epoch = guard.epoch.wrapping_add(1);
        if invalidate_base {
            guard.base_gen = guard.base_gen.wrapping_add(1);
            self.base_records
                .entry_or_insert(u64::from(agent_id.0))
                .clear_on_rollback();
        }
        let current_epoch = guard.epoch;
        let current_base_gen = guard.base_gen;
        let before = self.pending.len();
        self.pending.retain(|entry| {
            if entry.identity.agent_id != agent_id {
                return true;
            }
            if entry.attempts > 0 {
                return true;
            }
            entry.epoch == current_epoch && entry.base_gen == current_base_gen
        });
        let removed = before - self.pending.len();
        self.metrics.cancelled = self.metrics.cancelled.saturating_add(removed as u64);
        removed
    }

    /// Clears `agent_id`'s local [`BaseRecord`] and bumps `base_gen` while
    /// **preserving** already-submitted (`attempts > 0`) ambiguous pins so a
    /// DEK rotation mid-RPC still retries by manifest ID and avoids blocking
    /// the lineage on `HeadMismatch`.
    pub fn clear_base_keeping_ambiguous(&mut self, agent_id: AgentId) -> usize {
        let guard = self.agent_guards.entry(agent_id).or_default();
        guard.base_gen = guard.base_gen.wrapping_add(1);
        let current_epoch = guard.epoch;
        let current_base_gen = guard.base_gen;
        self.base_records
            .entry_or_insert(u64::from(agent_id.0))
            .clear_on_rollback();
        let before = self.pending.len();
        self.pending.retain(|entry| {
            if entry.identity.agent_id != agent_id {
                return true;
            }
            if entry.attempts > 0 {
                return true;
            }
            entry.epoch == current_epoch && entry.base_gen == current_base_gen
        });
        let removed = before - self.pending.len();
        self.metrics.cancelled = self.metrics.cancelled.saturating_add(removed as u64);
        removed
    }

    /// Cancels never-submitted (`attempts == 0`) pending pins for `agent_id`
    /// carrying a writer epoch strictly older than `new_writer_epoch`.
    pub fn cancel_stale_writer_epoch(&mut self, agent_id: AgentId, new_writer_epoch: u64) -> usize {
        let before = self.pending.len();
        self.pending.retain(|entry| {
            !(entry.identity.agent_id == agent_id
                && entry.attempts == 0
                && entry.writer_epoch < new_writer_epoch)
        });
        let removed = before - self.pending.len();
        self.metrics.cancelled = self.metrics.cancelled.saturating_add(removed as u64);
        removed
    }

    /// Validates and enqueues a [`PublishedCheckpoint`] for the next tick.
    ///
    /// - Identical pending manifests return
    ///   `Ok(`[`EnqueueOutcome::AlreadyQueued`]`)` without consuming extra
    ///   queue capacity (even when full).
    /// - Already-confirmed manifests for the same agent return
    ///   `Ok(`[`EnqueueOutcome::AlreadyConfirmed`]`)`.
    /// - Conflicting metadata for a pending `(agent_id, manifest_id)` fails
    ///   closed with [`PinBatcherError::ConflictingDuplicate`].
    /// - Entries whose `(epoch, base_gen)` trail the agent's live guard or
    ///   whose `(base, seq)` do not chain directly from the lineage's last
    ///   pending entry / confirmed head fail closed.
    pub fn enqueue(
        &mut self,
        published: &PublishedCheckpoint,
    ) -> Result<EnqueueOutcome, PinBatcherError> {
        validate_published(published)?;
        let mut candidate = PendingPin::from_published(published);

        // Dedupe against pending entries before capacity checks so idempotent
        // re-enqueues succeed even when the queue is full.
        for existing in &self.pending {
            if existing.identity.agent_id == candidate.identity.agent_id
                && existing.identity.manifest_id == candidate.identity.manifest_id
            {
                if existing.matches_published(&candidate) {
                    self.metrics.duplicates_deduped =
                        self.metrics.duplicates_deduped.saturating_add(1);
                    return Ok(EnqueueOutcome::AlreadyQueued);
                }
                return Err(PinBatcherError::ConflictingDuplicate {
                    agent_id: candidate.identity.agent_id,
                    manifest_id: candidate.identity.manifest_id,
                });
            }
        }

        // Dedupe against recently confirmed manifests for the same agent.
        if self
            .recent_confirmed
            .get(&candidate.identity.agent_id)
            .is_some_and(|ids| ids.contains(&candidate.identity.manifest_id))
        {
            self.metrics.already_confirmed_deduped =
                self.metrics.already_confirmed_deduped.saturating_add(1);
            return Ok(EnqueueOutcome::AlreadyConfirmed);
        }

        let guard = self.guard_for(candidate.identity.agent_id);
        if candidate.epoch != guard.epoch {
            return Err(PinBatcherError::StaleEpoch {
                agent_id: candidate.identity.agent_id,
                staged_epoch: candidate.epoch,
                current_epoch: guard.epoch,
            });
        }
        if candidate.base_gen != guard.base_gen {
            return Err(PinBatcherError::StaleBaseGeneration {
                agent_id: candidate.identity.agent_id,
                staged_base_gen: candidate.base_gen,
                current_base_gen: guard.base_gen,
            });
        }

        // Derive the coordinator CAS precondition (`expected_head`) and expected
        // `seq` from the lineage's latest pending entry or confirmed/seeded head,
        // independently from the invalidated local streamer base. Validate
        // `published.base` against it only for incremental sends (`Some`); a
        // mid-lineage full send (`base = None`, e.g., after local rollback)
        // still pins against `expected_head = Some(prev_head)`.
        let (cas_expected_head, expected_seq) = if let Some(prev) =
            self.last_pending_for_lineage(candidate.identity.lineage_id)
        {
            (
                Some(prev.identity.manifest_id),
                prev.identity.seq.checked_add(1),
            )
        } else if let Some((head, seq)) = self.confirmed_heads.get(&candidate.identity.lineage_id) {
            (Some(*head), seq.checked_add(1))
        } else {
            (None, Some(0))
        };
        let seq_ok = Some(candidate.identity.seq) == expected_seq;
        let base_ok = match candidate.stream_base {
            Some(base) => Some(base) == cas_expected_head,
            None => true,
        };
        if !seq_ok || !base_ok {
            return Err(PinBatcherError::ChainMismatch {
                lineage_id: candidate.identity.lineage_id,
                expected_base: cas_expected_head,
                actual_base: candidate.stream_base,
                expected_seq,
                actual_seq: candidate.identity.seq,
            });
        }
        candidate.expected_head = cas_expected_head;

        if self.pending.len() >= self.config.max_pending_pins {
            return Err(PinBatcherError::QueueFull {
                limit: self.config.max_pending_pins,
            });
        }
        let agent_pending = self.pending_for_agent(candidate.identity.agent_id);
        if agent_pending >= self.config.max_pending_per_agent {
            return Err(PinBatcherError::AgentQueueFull {
                agent_id: candidate.identity.agent_id,
                limit: self.config.max_pending_per_agent,
            });
        }

        self.pending.push_back(candidate);
        self.metrics.enqueued = self.metrics.enqueued.saturating_add(1);
        Ok(EnqueueOutcome::Queued)
    }

    /// Issues at most one [`Coordinator::pin_roots`] RPC if the tick interval
    /// has elapsed (using wrapping monotonic half-range arithmetic) and at
    /// least one lowest-`seq` lineage entry is eligible.
    ///
    /// Never re-uploads packfiles, indices, or manifests; ambiguous failures
    /// keep retrying by [`ManifestIdentity`] at capped exponential backoff.
    pub fn tick(
        &mut self,
        coordinator: &mut dyn Coordinator,
        session: &CoordinatorSession,
        now_ms: u64,
    ) -> PinTickReport {
        if let Some(last_ms) = self.last_tick_ms {
            let next_tick_ms = last_ms.wrapping_add(self.config.tick_interval_ms);
            if !is_time_reached(now_ms, next_tick_ms) {
                self.metrics.ticks_gated = self.metrics.ticks_gated.saturating_add(1);
                return PinTickReport::idle(now_ms);
            }
        }

        let selected_indices = self.select_due_batch(now_ms);
        if selected_indices.is_empty() {
            return PinTickReport::idle(now_ms);
        }

        let entries: Vec<PinRootEntry> = selected_indices
            .iter()
            .map(|&idx| self.pending[idx].pin_root_entry())
            .collect();

        self.last_tick_ms = Some(now_ms);
        self.metrics.rpcs_issued = self.metrics.rpcs_issued.saturating_add(1);
        self.metrics.entries_submitted = self
            .metrics
            .entries_submitted
            .saturating_add(entries.len() as u64);

        let mut report = PinTickReport {
            tick_ms: now_ms,
            rpc_issued: true,
            submitted_count: entries.len(),
            confirmed: Vec::new(),
            retried: Vec::new(),
            failed: Vec::new(),
            rpc_error: None,
            extra_outcomes_ignored: 0,
        };

        let mut remove = vec![false; self.pending.len()];
        let rpc_result = coordinator.pin_roots(session, &entries);

        match rpc_result {
            Err(err) => {
                self.metrics.rpc_errors = self.metrics.rpc_errors.saturating_add(1);
                report.rpc_error = Some(err);
                let retry_reason = classify_rpc_error(err);
                for &idx in &selected_indices {
                    self.record_retry_or_exhaust(
                        idx,
                        now_ms,
                        retry_reason,
                        &mut remove,
                        &mut report,
                    );
                }
            }
            Ok(outcomes) => {
                if outcomes.len() > entries.len() {
                    let extra = outcomes.len() - entries.len();
                    report.extra_outcomes_ignored = extra;
                    self.metrics.extra_outcomes_ignored = self
                        .metrics
                        .extra_outcomes_ignored
                        .saturating_add(extra as u64);
                }

                for (pos, &idx) in selected_indices.iter().enumerate() {
                    let expected = entries[pos];
                    let Some(outcome) = outcomes.get(pos) else {
                        self.metrics.missing_responses =
                            self.metrics.missing_responses.saturating_add(1);
                        self.record_retry_or_exhaust(
                            idx,
                            now_ms,
                            PinRetryReason::MissingResponse,
                            &mut remove,
                            &mut report,
                        );
                        continue;
                    };

                    match *outcome {
                        PinRootOutcome::Pinned { head, writer_epoch } => {
                            if head != expected.new_head || writer_epoch != expected.writer_epoch {
                                self.metrics.response_mismatches =
                                    self.metrics.response_mismatches.saturating_add(1);
                                self.record_retry_or_exhaust(
                                    idx,
                                    now_ms,
                                    PinRetryReason::ResponseMismatch {
                                        idempotent_retry: false,
                                        returned_head: head,
                                        returned_epoch: writer_epoch,
                                    },
                                    &mut remove,
                                    &mut report,
                                );
                            } else {
                                self.record_confirmed(idx, false, &mut remove, &mut report);
                            }
                        }
                        PinRootOutcome::IdempotentRetry { head, writer_epoch } => {
                            if head != expected.new_head || writer_epoch != expected.writer_epoch {
                                self.metrics.response_mismatches =
                                    self.metrics.response_mismatches.saturating_add(1);
                                self.record_retry_or_exhaust(
                                    idx,
                                    now_ms,
                                    PinRetryReason::ResponseMismatch {
                                        idempotent_retry: true,
                                        returned_head: head,
                                        returned_epoch: writer_epoch,
                                    },
                                    &mut remove,
                                    &mut report,
                                );
                            } else {
                                self.record_confirmed(idx, true, &mut remove, &mut report);
                            }
                        }
                        PinRootOutcome::AlreadyPinned { current_head } => {
                            self.record_terminal(
                                idx,
                                PinTerminalReason::AlreadyPinned { current_head },
                                &mut remove,
                                &mut report,
                            );
                        }
                        PinRootOutcome::HeadMismatch { current_head } => {
                            self.record_terminal(
                                idx,
                                PinTerminalReason::HeadMismatch { current_head },
                                &mut remove,
                                &mut report,
                            );
                        }
                        PinRootOutcome::FencedEpoch { current_epoch } => {
                            self.record_terminal(
                                idx,
                                PinTerminalReason::FencedEpoch { current_epoch },
                                &mut remove,
                                &mut report,
                            );
                        }
                        PinRootOutcome::UnauthorizedKey => {
                            self.record_terminal(
                                idx,
                                PinTerminalReason::UnauthorizedKey,
                                &mut remove,
                                &mut report,
                            );
                        }
                        PinRootOutcome::UnknownLineage => {
                            self.record_terminal(
                                idx,
                                PinTerminalReason::UnknownLineage,
                                &mut remove,
                                &mut report,
                            );
                        }
                    }
                }
            }
        }

        let mut cursor = 0usize;
        self.pending.retain(|_| {
            let keep = !remove[cursor];
            cursor += 1;
            keep
        });

        report
    }

    /// Synchronizes a verified [`ConfirmedPin`] into a [`CheckpointStreamer`],
    /// rejecting pins from an outdated restart epoch, an outdated base
    /// generation, or a confirmation whose internal base record was not updated.
    pub fn apply_confirmed_to_streamer(
        streamer: &mut CheckpointStreamer,
        confirmed: &ConfirmedPin,
    ) -> Result<(), PinBatcherError> {
        let agent_id = confirmed.identity.agent_id;
        let current_epoch = streamer
            .agent_epoch(agent_id)
            .map_err(PinBatcherError::Streamer)?;
        if confirmed.epoch != current_epoch {
            return Err(PinBatcherError::StaleEpoch {
                agent_id,
                staged_epoch: confirmed.epoch,
                current_epoch,
            });
        }
        let current_base_gen = streamer
            .agent_base_gen(agent_id)
            .map_err(PinBatcherError::Streamer)?;
        if confirmed.base_gen != current_base_gen {
            return Err(PinBatcherError::StaleBaseGeneration {
                agent_id,
                staged_base_gen: confirmed.base_gen,
                current_base_gen,
            });
        }
        if !confirmed.base_record_updated {
            return Err(PinBatcherError::BaseRecordNotUpdated(
                confirmed.base_record_update,
            ));
        }
        streamer
            .confirm_pin_checked(
                agent_id,
                confirmed.epoch,
                confirmed.base_gen,
                confirmed.identity.manifest_id,
                confirmed.root_logical_blake3,
                confirmed.local_txg,
                confirmed.root_bp,
                confirmed.identity.lineage_id,
            )
            .map_err(PinBatcherError::Streamer)
    }

    fn guard_for(&self, agent_id: AgentId) -> AgentGuard {
        self.agent_guards
            .get(&agent_id)
            .copied()
            .unwrap_or_default()
    }

    fn last_pending_for_lineage(&self, lineage_id: LineageId) -> Option<&PendingPin> {
        self.pending
            .iter()
            .rev()
            .find(|entry| entry.identity.lineage_id == lineage_id)
    }

    /// Selects the lowest-`seq` entry per lineage (preserving causal order even
    /// if a lineage had multiple entries), up to `max_batch_entries`.
    fn select_due_batch(&self, now_ms: u64) -> Vec<usize> {
        let mut head_by_lineage: BTreeMap<LineageId, (u64, usize)> = BTreeMap::new();
        for (idx, entry) in self.pending.iter().enumerate() {
            let seq = entry.identity.seq;
            match head_by_lineage.get(&entry.identity.lineage_id) {
                Some(&(best_seq, _)) if best_seq <= seq => {}
                _ => {
                    head_by_lineage.insert(entry.identity.lineage_id, (seq, idx));
                }
            }
        }

        let mut selected = Vec::new();
        let head_indices: BTreeSet<usize> = head_by_lineage.values().map(|&(_, idx)| idx).collect();
        for (idx, entry) in self.pending.iter().enumerate() {
            if selected.len() >= self.config.max_batch_entries {
                break;
            }
            if !head_indices.contains(&idx) {
                continue;
            }
            if entry.attempts == 0 || is_time_reached(now_ms, entry.next_retry_at_ms) {
                selected.push(idx);
            }
        }
        selected
    }

    fn record_confirmed(
        &mut self,
        idx: usize,
        idempotent_retry: bool,
        remove: &mut [bool],
        report: &mut PinTickReport,
    ) {
        remove[idx] = true;
        let entry = &self.pending[idx];
        let agent_id = entry.identity.agent_id;
        let lineage_id = entry.identity.lineage_id;
        let manifest_id = entry.identity.manifest_id;
        let seq = entry.identity.seq;
        let epoch = entry.epoch;
        let base_gen = entry.base_gen;

        if idempotent_retry {
            self.metrics.pins_idempotent_retry =
                self.metrics.pins_idempotent_retry.saturating_add(1);
        } else {
            self.metrics.pins_confirmed = self.metrics.pins_confirmed.saturating_add(1);
        }

        // Track confirmed coordinator head and bounded per-agent dedupe ring.
        self.confirmed_heads.insert(lineage_id, (manifest_id, seq));
        let recent = self.recent_confirmed.entry(agent_id).or_default();
        if !recent.contains(&manifest_id) {
            if recent.len() >= MAX_RECENT_CONFIRMED_PER_AGENT {
                recent.pop_front();
            }
            recent.push_back(manifest_id);
        }

        let guard = self.guard_for(agent_id);
        let base_record_update = if epoch != guard.epoch {
            self.metrics.stale_confirmations_skipped =
                self.metrics.stale_confirmations_skipped.saturating_add(1);
            BaseRecordUpdate::StaleEpoch {
                staged_epoch: epoch,
                current_epoch: guard.epoch,
            }
        } else if base_gen != guard.base_gen {
            self.metrics.stale_confirmations_skipped =
                self.metrics.stale_confirmations_skipped.saturating_add(1);
            BaseRecordUpdate::StaleBaseGeneration {
                staged_base_gen: base_gen,
                current_base_gen: guard.base_gen,
            }
        } else {
            match self.base_records.set_from_pin(
                u64::from(agent_id.0),
                manifest_id,
                entry.root_logical_blake3,
                entry.local_txg,
                lineage_id,
            ) {
                Ok(()) => {
                    self.metrics.base_records_updated =
                        self.metrics.base_records_updated.saturating_add(1);
                    BaseRecordUpdate::Updated
                }
                Err(err) => {
                    self.metrics.base_record_rejections =
                        self.metrics.base_record_rejections.saturating_add(1);
                    BaseRecordUpdate::Rejected(err)
                }
            }
        };

        let base_record_updated = matches!(base_record_update, BaseRecordUpdate::Updated);
        report.confirmed.push(ConfirmedPin {
            identity: entry.identity.clone(),
            writer_epoch: entry.writer_epoch,
            expected_head: entry.expected_head,
            local_txg: entry.local_txg,
            root_bp: entry.root_bp,
            root_logical_blake3: entry.root_logical_blake3,
            epoch,
            base_gen,
            hold_id: entry.hold_id,
            idempotent_retry,
            base_record_updated,
            base_record_update,
        });
    }

    fn record_terminal(
        &mut self,
        idx: usize,
        reason: PinTerminalReason,
        remove: &mut [bool],
        report: &mut PinTickReport,
    ) {
        remove[idx] = true;
        let (lineage_id, head_manifest_id, head_seq) = {
            let entry = &mut self.pending[idx];
            entry.attempts = entry.attempts.saturating_add(1);
            self.metrics.terminal_conflicts = self.metrics.terminal_conflicts.saturating_add(1);
            report.failed.push(FailedPin {
                identity: entry.identity.clone(),
                writer_epoch: entry.writer_epoch,
                attempts: entry.attempts,
                reason,
            });
            (
                entry.identity.lineage_id,
                entry.identity.manifest_id,
                entry.identity.seq,
            )
        };
        self.cascade_lineage_failure(lineage_id, head_manifest_id, head_seq, remove, report);
    }

    fn record_retry_or_exhaust(
        &mut self,
        idx: usize,
        now_ms: u64,
        reason: PinRetryReason,
        remove: &mut [bool],
        report: &mut PinTickReport,
    ) {
        let exhausted_head = {
            let entry = &mut self.pending[idx];
            entry.attempts = entry.attempts.saturating_add(1);
            if !reason.is_ambiguous() && entry.attempts > self.config.max_retries {
                remove[idx] = true;
                self.metrics.max_retries_exceeded =
                    self.metrics.max_retries_exceeded.saturating_add(1);
                report.failed.push(FailedPin {
                    identity: entry.identity.clone(),
                    writer_epoch: entry.writer_epoch,
                    attempts: entry.attempts,
                    reason: PinTerminalReason::MaxRetriesExceeded {
                        attempts: entry.attempts,
                        last_reason: reason,
                    },
                });
                Some((
                    entry.identity.lineage_id,
                    entry.identity.manifest_id,
                    entry.identity.seq,
                ))
            } else {
                None
            }
        };

        if let Some((lineage_id, head_manifest_id, head_seq)) = exhausted_head {
            self.cascade_lineage_failure(lineage_id, head_manifest_id, head_seq, remove, report);
            return;
        }

        let retry_index = self.pending[idx].attempts - 1;
        let retry_backoff_ms = self.backoff_ms(retry_index);
        let entry = &mut self.pending[idx];
        entry.next_retry_at_ms = now_ms.wrapping_add(retry_backoff_ms);
        self.metrics.retries_scheduled = self.metrics.retries_scheduled.saturating_add(1);
        report.retried.push(RetriedPin {
            identity: entry.identity.clone(),
            attempts: entry.attempts,
            next_retry_at_ms: entry.next_retry_at_ms,
            reason,
        });
    }

    fn cascade_lineage_failure(
        &mut self,
        lineage_id: LineageId,
        head_manifest_id: ManifestId,
        head_seq: u64,
        remove: &mut [bool],
        report: &mut PinTickReport,
    ) {
        for (succ_idx, succ) in self.pending.iter().enumerate() {
            if remove[succ_idx] || succ.identity.lineage_id != lineage_id {
                continue;
            }
            remove[succ_idx] = true;
            self.metrics.cascaded_failures = self.metrics.cascaded_failures.saturating_add(1);
            report.failed.push(FailedPin {
                identity: succ.identity.clone(),
                writer_epoch: succ.writer_epoch,
                attempts: succ.attempts,
                reason: PinTerminalReason::PredecessorFailed {
                    head_manifest_id,
                    head_seq,
                },
            });
        }
    }

    fn backoff_ms(&self, retry_index: u32) -> u64 {
        if self.config.initial_retry_backoff_ms == 0 {
            return 0;
        }
        let mut delay = self.config.initial_retry_backoff_ms;
        for _ in 0..retry_index {
            delay = delay.saturating_mul(2);
            if delay >= self.config.max_retry_backoff_ms {
                return self.config.max_retry_backoff_ms;
            }
        }
        delay.min(self.config.max_retry_backoff_ms)
    }
}

/// Returns `true` when `now_ms` is at or after `target_ms` under wrapping
/// half-range serial-number arithmetic (handling `u64` wrap while gating
/// backward clock jumps).
#[inline]
const fn is_time_reached(now_ms: u64, target_ms: u64) -> bool {
    now_ms.wrapping_sub(target_ms) < HALF_U64_RANGE
}

#[inline]
const fn classify_rpc_error(err: CoordinatorError) -> PinRetryReason {
    match err {
        CoordinatorError::ReplyDropped => PinRetryReason::ReplyDropped,
        CoordinatorError::TransportError => PinRetryReason::TransportError,
        other => PinRetryReason::RpcError(other),
    }
}

fn validate_object_key(key: &str) -> Result<(), PinBatcherError> {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_OBJECT_KEY_LEN || bytes.contains(&0) {
        return Err(PinBatcherError::InvalidManifestKey);
    }
    Ok(())
}

fn validate_published(published: &PublishedCheckpoint) -> Result<(), PinBatcherError> {
    if published.agent_id.0 == 0 {
        return Err(PinBatcherError::InvalidAgentId(0));
    }
    if published.writer_epoch == 0 {
        return Err(PinBatcherError::InvalidWriterEpoch);
    }
    if published.base.is_some() && published.seq == 0 {
        return Err(PinBatcherError::InvalidSeq);
    }
    if !published.release_posted {
        return Err(PinBatcherError::ReleaseNotPosted);
    }
    validate_object_key(&published.manifest_ref.key)?;
    validate_object_key(&published.index_ref.key)?;
    for pack_ref in &published.pack_refs {
        validate_object_key(&pack_ref.key)?;
    }

    let (encoded, recomputed_id) = published
        .manifest
        .encode_with_id()
        .map_err(PinBatcherError::Manifest)?;
    if recomputed_id != published.manifest_id
        || published.manifest_ref.len != encoded.len() as u64
        || published.manifest_ref.blake3_256 != *recomputed_id.as_bytes()
        || published.manifest.lineage_id != published.lineage_id
        || published.manifest.seq != published.seq
        || published.manifest.writer_epoch != published.writer_epoch
        || published.manifest.base != published.base
        || published.manifest.sender_txg != published.local_txg.get()
        || published.manifest.root_phys_blake3 != published.root_phys_blake3
        || published.manifest.root_logical_blake3 != published.root_logical_blake3
        || published.manifest.index != published.index_ref
        || published.manifest.packs != published.pack_refs
    {
        return Err(PinBatcherError::InconsistentManifest);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::collections::VecDeque;
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    use ckpt_types::{CheckpointManifest, ObjectRef, DIGEST_256_LEN, LINEAGE_ID_LEN};
    use snapfs_core::{BaseRecordError, BlkPtr, PoolLayout, Txg, DEFAULT_LOG_BLOCKS};

    use super::*;
    use crate::coordinator::{CoordinatorFault, InstanceKey, LineageSnapshot, MockCoordinator};
    use crate::identity::{EntropySource, IdentityError};
    use crate::object_store::MockObjectStore;
    use crate::packfile::{ExtentKey, TenantId, PACKFILE_DEK_LEN};
    use crate::publisher::{CheckpointPublisher, PendingAgentCheckpoint, PublisherConfig};
    use crate::streamer::AgentStreamConfig;

    fn test_session(raw: &[u8]) -> CoordinatorSession {
        CoordinatorSession::new(InstanceKey::new(raw).expect("valid instance key"))
    }

    fn lid(byte: u8) -> LineageId {
        [byte; LINEAGE_ID_LEN]
    }

    fn sample_bp(txg: u64, fill: u8) -> BlkPtr {
        let mut bp = BlkPtr::hole();
        bp.birth_txg = Txg::new(txg);
        bp.logical_blake3 = [fill; DIGEST_128_LEN];
        bp
    }

    fn make_published(
        agent: u16,
        lineage: u8,
        seq: u64,
        writer_epoch: u64,
        local_txg: u64,
        base: Option<ManifestId>,
        fill: u8,
    ) -> PublishedCheckpoint {
        let tenant_id = TenantId::new("tenant-a").expect("valid tenant");
        let lineage_id = lid(lineage);
        let root_phys = [fill; DIGEST_128_LEN];
        let root_logical = [fill.wrapping_add(1); DIGEST_128_LEN];
        let index_ref = ObjectRef {
            key: format!("tenant-a/agent-{agent}/index-{seq:04}"),
            len: 64,
            blake3_256: [fill; DIGEST_256_LEN],
        };
        let manifest = CheckpointManifest {
            lineage_id,
            seq,
            writer_epoch,
            sender_txg: local_txg,
            root_phys_blake3: root_phys,
            root_logical_blake3: root_logical,
            base,
            index: index_ref.clone(),
            packs: Vec::new(),
        };
        let (encoded, manifest_id) = manifest.encode_with_id().expect("encode manifest");
        let manifest_ref = ObjectRef {
            key: format!("tenant-a/agent-{agent}/manifest-{seq:04}-{fill:02x}"),
            len: encoded.len() as u64,
            blake3_256: *manifest_id.as_bytes(),
        };
        PublishedCheckpoint {
            agent_id: AgentId(agent),
            tenant_id,
            lineage_id,
            seq,
            writer_epoch,
            local_txg: Txg::new(local_txg),
            root_bp: sample_bp(local_txg, root_logical[0]),
            root_phys_blake3: root_phys,
            root_logical_blake3: root_logical,
            base,
            manifest_id,
            manifest_ref,
            manifest,
            index_ref,
            pack_refs: Vec::new(),
            epoch: 0,
            base_gen: 0,
            hold_id: seq.saturating_add(1),
            release_posted: true,
        }
    }

    fn make_streamer(agents: &[(u16, u8)]) -> CheckpointStreamer {
        let tenant = TenantId::new("tenant-a").expect("valid tenant");
        let layout = PoolLayout::new(4096, DEFAULT_LOG_BLOCKS).expect("valid pool layout");
        let mut streamer = CheckpointStreamer::new();
        for &(agent, lineage) in agents {
            streamer
                .register_agent(
                    AgentStreamConfig::new(
                        AgentId(agent),
                        tenant.clone(),
                        lid(lineage),
                        layout,
                        format!("agent-{agent}"),
                    )
                    .expect("valid cfg"),
                )
                .expect("register agent");
        }
        streamer
    }

    struct CountingCoordinator {
        inner: MockCoordinator,
        pin_calls: Vec<Vec<PinRootEntry>>,
        scripted_responses: VecDeque<Result<Vec<PinRootOutcome>, CoordinatorError>>,
    }

    impl CountingCoordinator {
        fn new() -> Self {
            Self {
                inner: MockCoordinator::new(),
                pin_calls: Vec::new(),
                scripted_responses: VecDeque::new(),
            }
        }
    }

    impl Coordinator for CountingCoordinator {
        fn pin_roots(
            &mut self,
            session: &CoordinatorSession,
            entries: &[PinRootEntry],
        ) -> Result<Vec<PinRootOutcome>, CoordinatorError> {
            self.pin_calls.push(entries.to_vec());
            if let Some(resp) = self.scripted_responses.pop_front() {
                return resp;
            }
            self.inner.pin_roots(session, entries)
        }

        fn acquire_writer(
            &mut self,
            session: &CoordinatorSession,
            lineage_id: LineageId,
            expected_head: Option<ManifestId>,
        ) -> Result<u64, CoordinatorError> {
            self.inner
                .acquire_writer(session, lineage_id, expected_head)
        }

        fn fork(
            &mut self,
            session: &CoordinatorSession,
            parent_lineage: LineageId,
            forked_manifest: ManifestId,
            new_lineage_id: LineageId,
        ) -> Result<u64, CoordinatorError> {
            self.inner
                .fork(session, parent_lineage, forked_manifest, new_lineage_id)
        }

        fn get_lineage(&self, lineage_id: LineageId) -> Option<LineageSnapshot> {
            self.inner.get_lineage(lineage_id)
        }
    }

    struct SeqRng {
        next: u64,
    }

    impl SeqRng {
        fn new(seed: u64) -> Self {
            Self { next: seed }
        }
    }

    impl EntropySource for SeqRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
            for chunk in dest.chunks_mut(8) {
                self.next = self
                    .next
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let bytes = self.next.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    #[test]
    fn send_sync_and_display_error() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<PinBatcher>();
        assert_send_sync::<PinBatcherConfig>();
        assert_send_sync::<PinTickReport>();

        fn assert_error<E: core::error::Error>(_: E) {}
        let errs = [
            PinBatcherError::InvalidTickIntervalMs(5),
            PinBatcherError::InvalidQueueLimit,
            PinBatcherError::InvalidPerAgentLimit,
            PinBatcherError::InvalidBatchLimit,
            PinBatcherError::InvalidBackoffConfig,
            PinBatcherError::InvalidAgentId(0),
            PinBatcherError::InvalidWriterEpoch,
            PinBatcherError::InvalidSeq,
            PinBatcherError::InvalidManifestKey,
            PinBatcherError::InconsistentManifest,
            PinBatcherError::Manifest(ManifestError::InvalidSeq),
            PinBatcherError::ReleaseNotPosted,
            PinBatcherError::ChainMismatch {
                lineage_id: lid(1),
                expected_base: None,
                actual_base: None,
                expected_seq: Some(0),
                actual_seq: 1,
            },
            PinBatcherError::ConflictingDuplicate {
                agent_id: AgentId(1),
                manifest_id: ManifestId::from_bytes([1; DIGEST_256_LEN]),
            },
            PinBatcherError::QueueFull { limit: 4 },
            PinBatcherError::AgentQueueFull {
                agent_id: AgentId(2),
                limit: 2,
            },
            PinBatcherError::StaleEpoch {
                agent_id: AgentId(3),
                staged_epoch: 0,
                current_epoch: 1,
            },
            PinBatcherError::StaleBaseGeneration {
                agent_id: AgentId(3),
                staged_base_gen: 0,
                current_base_gen: 1,
            },
            PinBatcherError::BaseRecordNotUpdated(BaseRecordUpdate::StaleBaseGeneration {
                staged_base_gen: 0,
                current_base_gen: 1,
            }),
            PinBatcherError::Streamer(StreamerError::UnknownAgent(AgentId(4))),
        ];
        for err in errs {
            assert_error(err);
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn config_validation_enforces_tick_bounds_and_limits() {
        for bad_ms in [0, 1, 9, 51, 100, u64::MAX] {
            let cfg = PinBatcherConfig {
                tick_interval_ms: bad_ms,
                ..PinBatcherConfig::default()
            };
            assert_eq!(
                PinBatcher::with_config(cfg).unwrap_err(),
                PinBatcherError::InvalidTickIntervalMs(bad_ms)
            );
        }

        for good_ms in [MIN_PIN_TICK_MS, 25, MAX_PIN_TICK_MS] {
            let cfg = PinBatcherConfig {
                tick_interval_ms: good_ms,
                ..PinBatcherConfig::default()
            };
            let batcher = PinBatcher::with_config(cfg).expect("valid tick interval");
            assert_eq!(batcher.config().tick_interval_ms, good_ms);
        }

        assert_eq!(
            PinBatcher::with_config(PinBatcherConfig {
                max_pending_pins: 0,
                ..PinBatcherConfig::default()
            })
            .unwrap_err(),
            PinBatcherError::InvalidQueueLimit
        );
        assert_eq!(
            PinBatcher::with_config(PinBatcherConfig {
                max_pending_pins: 4,
                max_pending_per_agent: 5,
                ..PinBatcherConfig::default()
            })
            .unwrap_err(),
            PinBatcherError::InvalidPerAgentLimit
        );
        assert_eq!(
            PinBatcher::with_config(PinBatcherConfig {
                max_pending_pins: 4,
                max_pending_per_agent: 2,
                max_batch_entries: 0,
                ..PinBatcherConfig::default()
            })
            .unwrap_err(),
            PinBatcherError::InvalidBatchLimit
        );
        assert_eq!(
            PinBatcher::with_config(PinBatcherConfig {
                initial_retry_backoff_ms: 50,
                max_retry_backoff_ms: 49,
                ..PinBatcherConfig::default()
            })
            .unwrap_err(),
            PinBatcherError::InvalidBackoffConfig
        );
    }

    #[test]
    fn coalesces_multiple_agents_into_single_rpc_per_tick() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        for l in [1u8, 2, 3] {
            assert_eq!(coord.acquire_writer(&session, lid(l), None), Ok(1));
        }

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 20,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");

        let p1 = make_published(1, 1, 0, 1, 10, None, 0x10);
        let p2 = make_published(2, 2, 0, 1, 11, None, 0x20);
        let p3 = make_published(3, 3, 0, 1, 12, None, 0x30);

        assert_eq!(batcher.enqueue(&p1), Ok(EnqueueOutcome::Queued));
        assert_eq!(batcher.enqueue(&p2), Ok(EnqueueOutcome::Queued));
        assert_eq!(batcher.enqueue(&p3), Ok(EnqueueOutcome::Queued));
        assert_eq!(batcher.pending_count(), 3);

        let report = batcher.tick(&mut coord, &session, 100);
        assert!(report.rpc_issued);
        assert_eq!(report.submitted_count, 3);
        assert_eq!(coord.pin_calls.len(), 1);
        assert_eq!(coord.pin_calls[0].len(), 3);
        assert_eq!(report.confirmed.len(), 3);
        assert!(report.retried.is_empty());
        assert!(report.failed.is_empty());
        assert!(batcher.is_empty());

        for p in [&p1, &p2, &p3] {
            let rec = batcher.base_record(p.agent_id).expect("base record set");
            assert_eq!(rec.manifest_id, p.manifest_id);
            assert_eq!(rec.local_txg, p.local_txg);
            assert_eq!(rec.base_logical_digest, p.root_logical_blake3);
            assert_eq!(rec.lineage_id, p.lineage_id);
        }

        // Empty tick does not issue an RPC.
        let idle = batcher.tick(&mut coord, &session, 150);
        assert!(!idle.rpc_issued);
        assert_eq!(coord.pin_calls.len(), 1);
        assert_eq!(batcher.metrics().rpcs_issued, 1);
        assert_eq!(batcher.metrics().pins_confirmed, 3);
        assert_eq!(batcher.metrics().base_records_updated, 3);
    }

    #[test]
    fn partial_outcomes_isolate_confirmed_retry_and_terminal_agents() {
        let session_a = test_session(b"p0-instance-a");
        let session_other = test_session(b"p0-instance-other");
        let mut coord = CountingCoordinator::new();

        assert_eq!(coord.acquire_writer(&session_a, lid(1), None), Ok(1));
        assert_eq!(coord.acquire_writer(&session_a, lid(2), None), Ok(1));
        assert_eq!(coord.acquire_writer(&session_a, lid(3), None), Ok(1));
        assert_eq!(coord.acquire_writer(&session_other, lid(3), None), Ok(2));
        assert_eq!(coord.acquire_writer(&session_a, lid(4), None), Ok(1));
        let m4_1 = ManifestId::from_bytes([0x41; DIGEST_256_LEN]);

        let p1 = make_published(1, 1, 0, 1, 10, None, 0x10);
        let p2 = make_published(2, 2, 0, 1, 20, None, 0x20);
        let p3 = make_published(3, 3, 0, 1, 30, None, 0x30);
        let p4 = make_published(4, 4, 0, 1, 40, None, 0x40);

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 10,
            initial_retry_backoff_ms: 10,
            max_retry_backoff_ms: 100,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");
        batcher.enqueue(&p1).unwrap();
        batcher.enqueue(&p3).unwrap();
        batcher.enqueue(&p4).unwrap();
        batcher.enqueue(&p2).unwrap();

        coord.scripted_responses.push_back(Ok(vec![
            PinRootOutcome::Pinned {
                head: p1.manifest_id,
                writer_epoch: 1,
            },
            PinRootOutcome::FencedEpoch { current_epoch: 2 },
            PinRootOutcome::AlreadyPinned { current_head: m4_1 },
            // p2 intentionally omitted!
        ]));

        let r1 = batcher.tick(&mut coord, &session_a, 100);
        assert!(r1.rpc_issued);
        assert_eq!(r1.submitted_count, 4);
        assert_eq!(r1.confirmed.len(), 1);
        assert_eq!(r1.confirmed[0].identity.agent_id, AgentId(1));
        assert_eq!(r1.failed.len(), 2);
        assert_eq!(
            r1.failed[0].reason,
            PinTerminalReason::FencedEpoch { current_epoch: 2 }
        );
        assert_eq!(
            r1.failed[1].reason,
            PinTerminalReason::AlreadyPinned { current_head: m4_1 }
        );
        assert_eq!(r1.retried.len(), 1);
        assert_eq!(r1.retried[0].identity.agent_id, AgentId(2));
        assert_eq!(r1.retried[0].reason, PinRetryReason::MissingResponse);

        // Only agent 1's base record was updated.
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.manifest_id),
            Some(p1.manifest_id)
        );
        assert!(batcher.base_record(AgentId(2)).is_none());
        assert!(batcher.base_record(AgentId(3)).is_none());
        assert!(batcher.base_record(AgentId(4)).is_none());

        // Tick 2 retries ONLY agent 2 by the exact same manifest identity.
        let r2 = batcher.tick(&mut coord, &session_a, 110);
        assert!(r2.rpc_issued);
        assert_eq!(r2.submitted_count, 1);
        assert_eq!(coord.pin_calls[1], vec![p2.pin_root_entry()]);
        assert_eq!(r2.confirmed.len(), 1);
        assert_eq!(
            r2.confirmed[0].identity,
            ManifestIdentity::from_published(&p2)
        );
        assert_eq!(
            batcher.base_record(AgentId(2)).map(|b| b.manifest_id),
            Some(p2.manifest_id)
        );
        assert!(batcher.is_empty());
        assert_eq!(batcher.metrics().missing_responses, 1);
        assert_eq!(batcher.metrics().terminal_conflicts, 2);

        // Also cover HeadMismatch, UnauthorizedKey, and UnknownLineage via real MockCoordinator.
        assert_eq!(coord.acquire_writer(&session_a, lid(5), None), Ok(1));
        assert_eq!(coord.acquire_writer(&session_other, lid(6), None), Ok(1));
        let wrong_base = ManifestId::from_bytes([0xEE; DIGEST_256_LEN]);
        // Seed lineage 5 so enqueue chains cleanly, while coordinator actually has head None.
        batcher.seed_lineage_head(lid(5), wrong_base, 0);
        let p5 = make_published(5, 5, 1, 1, 1, Some(wrong_base), 0x50);
        let p6 = make_published(6, 6, 0, 1, 1, None, 0x60);
        let p7 = make_published(7, 7, 0, 1, 1, None, 0x70);
        batcher.enqueue(&p5).unwrap();
        batcher.enqueue(&p6).unwrap();
        batcher.enqueue(&p7).unwrap();

        let r3 = batcher.tick(&mut coord, &session_a, 120);
        assert_eq!(r3.submitted_count, 3);
        assert!(r3.confirmed.is_empty());
        assert!(r3.retried.is_empty());
        assert_eq!(r3.failed.len(), 3);
        assert_eq!(
            r3.failed[0].reason,
            PinTerminalReason::HeadMismatch { current_head: None }
        );
        assert_eq!(r3.failed[1].reason, PinTerminalReason::UnauthorizedKey);
        assert_eq!(r3.failed[2].reason, PinTerminalReason::UnknownLineage);
        for agent in [5u16, 6, 7] {
            assert!(batcher.base_record(AgentId(agent)).is_none());
        }
        assert_eq!(batcher.metrics().terminal_conflicts, 5);
    }

    #[test]
    fn dropped_reply_retries_idempotently_and_updates_base_record_once() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session, lid(7), None), Ok(1));

        let p0 = make_published(7, 7, 0, 1, 10, None, 0x70);
        coord
            .inner
            .inject_fault(CoordinatorFault::DropReplyAfterCommit { lineage_id: lid(7) });

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 15,
            initial_retry_backoff_ms: 10,
            max_retry_backoff_ms: 100,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");
        batcher.enqueue(&p0).unwrap();

        let r1 = batcher.tick(&mut coord, &session, 1_000);
        assert!(r1.rpc_issued);
        assert_eq!(r1.rpc_error, Some(CoordinatorError::ReplyDropped));
        assert!(r1.confirmed.is_empty());
        assert_eq!(r1.retried.len(), 1);
        assert_eq!(r1.retried[0].reason, PinRetryReason::ReplyDropped);
        assert!(batcher.base_record(AgentId(7)).is_none());

        let r2 = batcher.tick(&mut coord, &session, 1_015);
        assert!(r2.rpc_issued);
        assert_eq!(r2.confirmed.len(), 1);
        assert!(r2.confirmed[0].idempotent_retry);
        assert!(r2.confirmed[0].base_record_updated);
        assert_eq!(
            r2.confirmed[0].base_record_update,
            BaseRecordUpdate::Updated
        );
        assert_eq!(coord.pin_calls[0], coord.pin_calls[1]);
        assert_eq!(
            batcher.base_record(AgentId(7)).map(|b| b.manifest_id),
            Some(p0.manifest_id)
        );
        let snap = coord.get_lineage(lid(7)).expect("lineage exists");
        assert_eq!(snap.pinned_history, vec![p0.manifest_id]);
        assert_eq!(batcher.metrics().pins_idempotent_retry, 1);
        assert_eq!(batcher.metrics().base_records_updated, 1);
    }

    #[test]
    fn ambiguous_retries_never_drop_committed_pins_across_outage() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session, lid(9), None), Ok(1));

        let p0 = make_published(9, 9, 0, 1, 1, None, 0x99);
        let p1 = make_published(9, 9, 1, 1, 2, Some(p0.manifest_id), 0x9A);
        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 10,
            max_retries: 2, // intentionally tiny cap
            initial_retry_backoff_ms: 10,
            max_retry_backoff_ms: 20,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");
        batcher.enqueue(&p0).unwrap();
        batcher.enqueue(&p1).unwrap();

        // 5 TransportErrors followed by DropReplyAfterCommit (6 ambiguous failures).
        for _ in 0..5 {
            coord.inner.inject_fault(CoordinatorFault::FailNextPin(
                CoordinatorError::TransportError,
            ));
        }
        coord
            .inner
            .inject_fault(CoordinatorFault::DropReplyAfterCommit { lineage_id: lid(9) });

        let mut now = 100u64;
        for attempt in 1..=6u32 {
            let r = batcher.tick(&mut coord, &session, now);
            assert!(r.rpc_issued, "attempt {attempt} should issue RPC");
            assert!(r.confirmed.is_empty());
            assert!(r.failed.is_empty(), "ambiguous error must never drop pin");
            assert_eq!(r.retried.len(), 1);
            assert_eq!(r.retried[0].attempts, attempt);
            let expected_reason = if attempt <= 5 {
                PinRetryReason::TransportError
            } else {
                PinRetryReason::ReplyDropped
            };
            assert_eq!(r.retried[0].reason, expected_reason);
            let expected_backoff = if attempt == 1 { 10 } else { 20 };
            assert_eq!(r.retried[0].next_retry_at_ms, now + expected_backoff);
            now = r.retried[0].next_retry_at_ms;
        }
        assert!(batcher.base_record(AgentId(9)).is_none());

        // Attempt 7 confirms via IdempotentRetry without losing p0 or p1!
        let r7 = batcher.tick(&mut coord, &session, now);
        assert_eq!(r7.confirmed.len(), 1);
        assert!(r7.confirmed[0].idempotent_retry);
        assert_eq!(r7.confirmed[0].identity.manifest_id, p0.manifest_id);
        assert_eq!(
            batcher.base_record(AgentId(9)).map(|b| b.manifest_id),
            Some(p0.manifest_id)
        );

        // Next tick confirms successor p1 cleanly.
        let r8 = batcher.tick(&mut coord, &session, now + 10);
        assert_eq!(r8.confirmed.len(), 1);
        assert_eq!(r8.confirmed[0].identity.manifest_id, p1.manifest_id);
        assert!(batcher.is_empty());
        assert_eq!(batcher.metrics().max_retries_exceeded, 0);
    }

    #[test]
    fn terminal_head_failure_cascades_queued_successors_locally() {
        let session_a = test_session(b"p0-instance-a");
        let session_b = test_session(b"p0-instance-b");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session_a, lid(1), None), Ok(1));
        assert_eq!(coord.acquire_writer(&session_b, lid(1), None), Ok(2));
        assert_eq!(coord.acquire_writer(&session_a, lid(2), None), Ok(1));

        let a0 = make_published(1, 1, 0, 1, 1, None, 0x10);
        let a1 = make_published(1, 1, 1, 1, 2, Some(a0.manifest_id), 0x11);
        let a2 = make_published(1, 1, 2, 1, 3, Some(a1.manifest_id), 0x12);
        let b0 = make_published(2, 2, 0, 1, 1, None, 0x20);

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 10,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");
        batcher.enqueue(&a0).unwrap();
        batcher.enqueue(&a1).unwrap();
        batcher.enqueue(&a2).unwrap();
        batcher.enqueue(&b0).unwrap();

        let r1 = batcher.tick(&mut coord, &session_a, 100);
        assert_eq!(r1.submitted_count, 2); // only a0 and b0 sent
        assert_eq!(r1.confirmed.len(), 1);
        assert_eq!(r1.confirmed[0].identity.agent_id, AgentId(2));
        assert_eq!(r1.failed.len(), 3); // a0 + cascaded a1 & a2
        assert_eq!(
            r1.failed[0].reason,
            PinTerminalReason::FencedEpoch { current_epoch: 2 }
        );
        for (succ, expected_id) in [
            (&r1.failed[1], a1.manifest_id),
            (&r1.failed[2], a2.manifest_id),
        ] {
            assert_eq!(succ.identity.manifest_id, expected_id);
            assert_eq!(succ.attempts, 0);
            assert_eq!(
                succ.reason,
                PinTerminalReason::PredecessorFailed {
                    head_manifest_id: a0.manifest_id,
                    head_seq: 0,
                }
            );
        }
        assert!(batcher.is_empty());
        assert_eq!(batcher.metrics().cascaded_failures, 2);
        assert_eq!(coord.pin_calls.len(), 1);
    }

    #[test]
    fn out_of_order_wrong_epoch_and_extra_outcomes_fail_closed() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session, lid(1), None), Ok(1));
        assert_eq!(coord.acquire_writer(&session, lid(2), None), Ok(1));

        let p1 = make_published(1, 1, 0, 1, 1, None, 0x11);
        let p2 = make_published(2, 2, 0, 1, 2, None, 0x22);

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 10,
            initial_retry_backoff_ms: 10,
            max_retry_backoff_ms: 50,
            max_retries: 2,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");
        batcher.enqueue(&p1).unwrap();
        batcher.enqueue(&p2).unwrap();

        // Case 1: swapped heads + extra trailing outcome.
        coord.scripted_responses.push_back(Ok(vec![
            PinRootOutcome::Pinned {
                head: p2.manifest_id,
                writer_epoch: 7,
            },
            PinRootOutcome::IdempotentRetry {
                head: p1.manifest_id,
                writer_epoch: 8,
            },
            PinRootOutcome::Pinned {
                head: ManifestId::from_bytes([0xFF; DIGEST_256_LEN]),
                writer_epoch: 99,
            },
        ]));

        let r1 = batcher.tick(&mut coord, &session, 10);
        assert!(r1.confirmed.is_empty());
        assert_eq!(r1.retried.len(), 2);
        assert_eq!(r1.extra_outcomes_ignored, 1);
        assert_eq!(
            r1.retried[0].reason,
            PinRetryReason::ResponseMismatch {
                idempotent_retry: false,
                returned_head: p2.manifest_id,
                returned_epoch: 7,
            }
        );
        assert_eq!(
            r1.retried[1].reason,
            PinRetryReason::ResponseMismatch {
                idempotent_retry: true,
                returned_head: p1.manifest_id,
                returned_epoch: 8,
            }
        );

        // Case 2: RIGHT head with WRONG writer_epoch on both Pinned and IdempotentRetry (kills M03/M05).
        coord.scripted_responses.push_back(Ok(vec![
            PinRootOutcome::Pinned {
                head: p1.manifest_id,
                writer_epoch: 2,
            },
            PinRootOutcome::IdempotentRetry {
                head: p2.manifest_id,
                writer_epoch: 3,
            },
        ]));
        let r2 = batcher.tick(&mut coord, &session, 20);
        assert!(r2.confirmed.is_empty());
        assert_eq!(r2.retried.len(), 2);
        assert_eq!(
            r2.retried[0].reason,
            PinRetryReason::ResponseMismatch {
                idempotent_retry: false,
                returned_head: p1.manifest_id,
                returned_epoch: 2,
            }
        );
        assert_eq!(
            r2.retried[1].reason,
            PinRetryReason::ResponseMismatch {
                idempotent_retry: true,
                returned_head: p2.manifest_id,
                returned_epoch: 3,
            }
        );
        assert!(batcher.base_record(AgentId(1)).is_none());
        assert!(batcher.base_record(AgentId(2)).is_none());
        assert_eq!(batcher.metrics().response_mismatches, 4);
        assert_eq!(batcher.metrics().extra_outcomes_ignored, 1);

        // Case 3: Even past max_retries = 2, ResponseMismatch is treated as ambiguous
        // (the coordinator may have committed) and keeps retrying instead of dropping.
        coord.scripted_responses.push_back(Ok(vec![
            PinRootOutcome::Pinned {
                head: p1.manifest_id,
                writer_epoch: 9,
            },
            PinRootOutcome::IdempotentRetry {
                head: p2.manifest_id,
                writer_epoch: 9,
            },
        ]));
        let r3 = batcher.tick(&mut coord, &session, 40);
        assert!(r3.confirmed.is_empty());
        assert!(r3.failed.is_empty());
        assert_eq!(r3.retried.len(), 2);
        assert_eq!(
            r3.retried[0].reason,
            PinRetryReason::ResponseMismatch {
                idempotent_retry: false,
                returned_head: p1.manifest_id,
                returned_epoch: 9,
            }
        );
        assert_eq!(batcher.metrics().max_retries_exceeded, 0);
        assert!(batcher.base_record(AgentId(1)).is_none());
        assert!(batcher.base_record(AgentId(2)).is_none());

        // Attempt 4 returns valid outcomes and confirms both cleanly.
        let r4 = batcher.tick(&mut coord, &session, 80);
        assert_eq!(r4.confirmed.len(), 2);
        assert!(r4.failed.is_empty());
        assert!(batcher.is_empty());
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.manifest_id),
            Some(p1.manifest_id)
        );
        assert_eq!(
            batcher.base_record(AgentId(2)).map(|b| b.manifest_id),
            Some(p2.manifest_id)
        );
    }

    #[test]
    fn rollback_full_send_fallback_uses_coordinator_head_as_expected_head() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session, lid(1), None), Ok(1));

        let m0 = make_published(1, 1, 0, 1, 10, None, 0x10);
        let outcomes = coord
            .inner
            .pin_roots(&session, &[m0.pin_root_entry()])
            .expect("seed m0");
        assert!(matches!(outcomes[0], PinRootOutcome::Pinned { .. }));

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 10,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");
        batcher.seed_lineage_head(lid(1), m0.manifest_id, 0);
        assert_eq!(batcher.clear_base_on_rollback(AgentId(1)), 0);
        assert!(batcher.base_record(AgentId(1)).is_none());
        assert_eq!(batcher.agent_guard(AgentId(1)), (0, 1));

        // After local rollback, streamer falls back to a full send (base = None, seq = 1).
        let mut full_after_rollback = make_published(1, 1, 1, 1, 11, None, 0x11);
        full_after_rollback.base_gen = 1;
        assert_eq!(
            batcher.enqueue(&full_after_rollback),
            Ok(EnqueueOutcome::Queued)
        );
        // Re-enqueueing the identical mid-lineage full send dedupes cleanly.
        assert_eq!(
            batcher.enqueue(&full_after_rollback),
            Ok(EnqueueOutcome::AlreadyQueued)
        );

        let r = batcher.tick(&mut coord, &session, 100);
        assert!(r.rpc_issued);
        assert_eq!(coord.pin_calls.len(), 1);
        assert_eq!(
            coord.pin_calls[0],
            vec![PinRootEntry {
                lineage_id: lid(1),
                writer_epoch: 1,
                expected_head: Some(m0.manifest_id),
                new_head: full_after_rollback.manifest_id,
            }]
        );
        assert_eq!(r.confirmed.len(), 1);
        assert_eq!(r.confirmed[0].expected_head, Some(m0.manifest_id));
        assert!(r.confirmed[0].base_record_updated);
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.manifest_id),
            Some(full_after_rollback.manifest_id)
        );
        assert_eq!(
            batcher.lineage_head(lid(1)),
            Some((full_after_rollback.manifest_id, 1))
        );
    }

    #[test]
    fn committed_batch_with_swapped_responses_retries_ambiguously_even_at_max_retries_zero() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session, lid(1), None), Ok(1));
        assert_eq!(coord.acquire_writer(&session, lid(2), None), Ok(1));

        let a0 = make_published(1, 1, 0, 1, 1, None, 0x10);
        let a1 = make_published(1, 1, 1, 1, 2, Some(a0.manifest_id), 0x11);
        let b0 = make_published(2, 2, 0, 1, 1, None, 0x20);

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 10,
            max_retries: 0,
            initial_retry_backoff_ms: 10,
            max_retry_backoff_ms: 50,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");
        batcher.enqueue(&a0).unwrap();
        batcher.enqueue(&a1).unwrap();
        batcher.enqueue(&b0).unwrap();

        // Coordinator actually commits BOTH a0 and b0, then returns their outcomes swapped.
        let committed = coord
            .inner
            .pin_roots(&session, &[a0.pin_root_entry(), b0.pin_root_entry()])
            .expect("commit both on mock coordinator");
        coord
            .scripted_responses
            .push_back(Ok(vec![committed[1], committed[0]]));

        let r1 = batcher.tick(&mut coord, &session, 100);
        assert!(r1.confirmed.is_empty());
        assert!(
            r1.failed.is_empty(),
            "swapped reply must not drop pins or cascade a1"
        );
        assert_eq!(r1.retried.len(), 2);
        assert_eq!(batcher.pending_count(), 3);
        assert!(batcher.base_record(AgentId(1)).is_none());
        assert!(batcher.base_record(AgentId(2)).is_none());
        assert_eq!(batcher.metrics().max_retries_exceeded, 0);
        assert_eq!(batcher.metrics().cascaded_failures, 0);

        // Retry gets IdempotentRetry in proper order and confirms both a0 and b0.
        let r2 = batcher.tick(&mut coord, &session, 110);
        assert_eq!(r2.confirmed.len(), 2);
        assert!(r2.confirmed[0].idempotent_retry);
        assert!(r2.confirmed[1].idempotent_retry);
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.manifest_id),
            Some(a0.manifest_id)
        );
        assert_eq!(
            batcher.base_record(AgentId(2)).map(|b| b.manifest_id),
            Some(b0.manifest_id)
        );

        // Queued successor a1 now commits cleanly on the next tick.
        let r3 = batcher.tick(&mut coord, &session, 120);
        assert_eq!(r3.confirmed.len(), 1);
        assert_eq!(r3.confirmed[0].identity.manifest_id, a1.manifest_id);
        assert!(batcher.is_empty());
    }

    #[test]
    fn duplicate_enqueue_dedupes_per_agent_after_confirm_and_rejects_every_metadata_conflict() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session, lid(1), None), Ok(1));

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 10,
            max_pending_pins: 2,
            max_pending_per_agent: 1,
            max_batch_entries: 2,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");

        let p1 = make_published(1, 1, 0, 1, 10, None, 0x10);
        assert_eq!(batcher.enqueue(&p1), Ok(EnqueueOutcome::Queued));
        assert!(batcher.contains_pending(AgentId(1), p1.manifest_id));

        // Identical duplicate succeeds even though per-agent queue is full.
        assert_eq!(batcher.enqueue(&p1), Ok(EnqueueOutcome::AlreadyQueued));
        assert_eq!(batcher.pending_count(), 1);
        assert_eq!(batcher.metrics().duplicates_deduped, 1);

        // Same manifest_id under a distinct agent is NOT cross-agent deduped (kills M12):
        // it bypasses dedupe and is rejected by the lineage chain check instead of AlreadyQueued.
        let mut p1_agent2 = p1.clone();
        p1_agent2.agent_id = AgentId(2);
        assert_eq!(
            batcher.enqueue(&p1_agent2),
            Err(PinBatcherError::ChainMismatch {
                lineage_id: lid(1),
                expected_base: Some(p1.manifest_id),
                actual_base: None,
                expected_seq: Some(1),
                actual_seq: 0,
            })
        );
        assert_eq!(batcher.pending_count(), 1);

        // Conflicting duplicate checked for every metadata field in matches_metadata.
        let mut diff_epoch = p1.clone();
        diff_epoch.epoch = 1;
        let mut diff_base_gen = p1.clone();
        diff_base_gen.base_gen = 1;
        let mut diff_hold = p1.clone();
        diff_hold.hold_id = 999;
        let mut diff_root_bp = p1.clone();
        diff_root_bp.root_bp = sample_bp(10, 0xEE);
        let mut diff_key = p1.clone();
        diff_key.manifest_ref.key = "tenant-a/agent-1/other-key".into();
        for bad in [diff_epoch, diff_base_gen, diff_hold, diff_root_bp, diff_key] {
            assert_eq!(
                batcher.enqueue(&bad),
                Err(PinBatcherError::ConflictingDuplicate {
                    agent_id: AgentId(1),
                    manifest_id: p1.manifest_id,
                })
            );
        }
        // Directly cover writer_epoch, expected_head, local_txg, root_logical_blake3, seq
        // in PendingPin::matches_metadata (since validate_published recomputes manifest_id).
        let base_pending = PendingPin::from_published(&p1);
        let mut m = base_pending.clone();
        m.writer_epoch += 1;
        assert!(!base_pending.matches_metadata(&m));
        let mut m = base_pending.clone();
        m.expected_head = Some(ManifestId::from_bytes([0xAB; DIGEST_256_LEN]));
        assert!(!base_pending.matches_metadata(&m));
        let mut m = base_pending.clone();
        m.local_txg = Txg::new(99);
        assert!(!base_pending.matches_metadata(&m));
        let mut m = base_pending.clone();
        m.root_logical_blake3[0] ^= 1;
        assert!(!base_pending.matches_metadata(&m));
        let mut m = base_pending.clone();
        m.identity.seq += 1;
        assert!(!base_pending.matches_metadata(&m));

        // Queue and cancel an unrelated agent/lineage to verify cancel_agent().
        let p_other = make_published(2, 2, 0, 1, 10, None, 0x20);
        assert_eq!(batcher.enqueue(&p_other), Ok(EnqueueOutcome::Queued));
        assert_eq!(batcher.cancel_agent(AgentId(2)), 1);
        let r1 = batcher.tick(&mut coord, &session, 10);
        assert_eq!(r1.confirmed.len(), 1);
        let p2 = make_published(1, 1, 1, 1, 11, Some(p1.manifest_id), 0x11);
        assert_eq!(batcher.enqueue(&p2), Ok(EnqueueOutcome::Queued));
        let r2 = batcher.tick(&mut coord, &session, 20);
        assert_eq!(r2.confirmed.len(), 1);

        // Re-enqueueing p1 after head advanced to p2 returns AlreadyConfirmed (not FailedPin!).
        assert_eq!(batcher.enqueue(&p1), Ok(EnqueueOutcome::AlreadyConfirmed));
        assert_eq!(batcher.metrics().already_confirmed_deduped, 1);
        assert!(batcher.is_empty());
    }

    #[test]
    fn enqueue_enforces_chain_order_and_rejects_out_of_order_seq() {
        let mut batcher = PinBatcher::new();
        let p0 = make_published(1, 1, 0, 1, 1, None, 0x01);
        let p1 = make_published(1, 1, 1, 1, 2, Some(p0.manifest_id), 0x02);
        let p2 = make_published(1, 1, 2, 1, 3, Some(p1.manifest_id), 0x03);
        let p2_wrong_base = make_published(
            1,
            1,
            2,
            1,
            3,
            Some(ManifestId::from_bytes([0xCC; DIGEST_256_LEN])),
            0x03,
        );

        // Out-of-order seq 1 before seq 0 fails closed at enqueue.
        assert_eq!(
            batcher.enqueue(&p1),
            Err(PinBatcherError::ChainMismatch {
                lineage_id: lid(1),
                expected_base: None,
                actual_base: Some(p0.manifest_id),
                expected_seq: Some(0),
                actual_seq: 1,
            })
        );

        assert_eq!(batcher.enqueue(&p0), Ok(EnqueueOutcome::Queued));
        // Skipping seq 1 fails closed.
        assert_eq!(
            batcher.enqueue(&p2),
            Err(PinBatcherError::ChainMismatch {
                lineage_id: lid(1),
                expected_base: Some(p0.manifest_id),
                actual_base: Some(p1.manifest_id),
                expected_seq: Some(1),
                actual_seq: 2,
            })
        );
        assert_eq!(batcher.enqueue(&p1), Ok(EnqueueOutcome::Queued));
        // Wrong base at seq 2 fails closed.
        assert_eq!(
            batcher.enqueue(&p2_wrong_base),
            Err(PinBatcherError::ChainMismatch {
                lineage_id: lid(1),
                expected_base: Some(p1.manifest_id),
                actual_base: Some(ManifestId::from_bytes([0xCC; DIGEST_256_LEN])),
                expected_seq: Some(2),
                actual_seq: 2,
            })
        );
        assert_eq!(batcher.enqueue(&p2), Ok(EnqueueOutcome::Queued));
    }

    #[test]
    fn per_agent_queue_cap_and_max_batch_entries_enforced() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        for l in [1u8, 2, 3, 4] {
            assert_eq!(coord.acquire_writer(&session, lid(l), None), Ok(1));
        }

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 10,
            max_pending_pins: 8,
            max_pending_per_agent: 2,
            max_batch_entries: 2,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");

        let a0 = make_published(1, 1, 0, 1, 1, None, 0x01);
        let a1 = make_published(1, 1, 1, 1, 2, Some(a0.manifest_id), 0x02);
        let a2 = make_published(1, 1, 2, 1, 3, Some(a1.manifest_id), 0x03);
        assert_eq!(batcher.enqueue(&a0), Ok(EnqueueOutcome::Queued));
        assert_eq!(batcher.enqueue(&a1), Ok(EnqueueOutcome::Queued));
        assert_eq!(
            batcher.enqueue(&a2),
            Err(PinBatcherError::AgentQueueFull {
                agent_id: AgentId(1),
                limit: 2,
            })
        );

        let b0 = make_published(2, 2, 0, 1, 1, None, 0x11);
        let c0 = make_published(3, 3, 0, 1, 1, None, 0x21);
        batcher.enqueue(&b0).unwrap();
        batcher.enqueue(&c0).unwrap();

        let r1 = batcher.tick(&mut coord, &session, 100);
        assert_eq!(r1.submitted_count, 2);
        assert_eq!(
            coord.pin_calls[0],
            vec![a0.pin_root_entry(), b0.pin_root_entry()]
        );

        let r2 = batcher.tick(&mut coord, &session, 110);
        assert_eq!(r2.submitted_count, 2);
        assert_eq!(
            coord.pin_calls[1],
            vec![a1.pin_root_entry(), c0.pin_root_entry()]
        );
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.manifest_id),
            Some(a1.manifest_id)
        );
        assert!(batcher.is_empty());
    }

    #[test]
    fn causal_lineage_head_of_line_blocks_seq_n_plus_1_during_backoff() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session, lid(1), None), Ok(1));
        assert_eq!(coord.acquire_writer(&session, lid(2), None), Ok(1));

        let a0 = make_published(1, 1, 0, 1, 1, None, 0x10);
        let a1 = make_published(1, 1, 1, 1, 2, Some(a0.manifest_id), 0x11);
        let b0 = make_published(2, 2, 0, 1, 1, None, 0x20);

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 10,
            initial_retry_backoff_ms: 50,
            max_retry_backoff_ms: 200,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");
        batcher.enqueue(&a0).unwrap();
        batcher.enqueue(&a1).unwrap();

        coord.inner.inject_fault(CoordinatorFault::FailNextPin(
            CoordinatorError::TransportError,
        ));
        let r1 = batcher.tick(&mut coord, &session, 100);
        assert_eq!(r1.submitted_count, 1);
        assert_eq!(coord.pin_calls[0], vec![a0.pin_root_entry()]);
        assert_eq!(r1.retried[0].next_retry_at_ms, 150);

        batcher.enqueue(&b0).unwrap();
        let r2 = batcher.tick(&mut coord, &session, 120);
        assert_eq!(r2.submitted_count, 1);
        assert_eq!(coord.pin_calls[1], vec![b0.pin_root_entry()]);
        assert!(batcher.base_record(AgentId(1)).is_none());

        let r3 = batcher.tick(&mut coord, &session, 150);
        assert_eq!(r3.submitted_count, 1);
        assert_eq!(coord.pin_calls[2], vec![a0.pin_root_entry()]);
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.manifest_id),
            Some(a0.manifest_id)
        );

        let r4 = batcher.tick(&mut coord, &session, 160);
        assert_eq!(r4.submitted_count, 1);
        assert_eq!(coord.pin_calls[3], vec![a1.pin_root_entry()]);
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.manifest_id),
            Some(a1.manifest_id)
        );
    }

    #[test]
    fn rollback_and_branch_switch_reject_stale_base_gen_on_batcher_and_streamer() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session, lid(1), None), Ok(1));
        assert_eq!(coord.acquire_writer(&session, lid(2), None), Ok(1));

        let mut streamer = make_streamer(&[(1, 1)]);
        let mut batcher = PinBatcher::new();

        let p0 = make_published(1, 1, 0, 1, 10, None, 0x10);
        batcher.enqueue(&p0).unwrap();
        let r1 = batcher.tick(&mut coord, &session, 100);
        let c0 = &r1.confirmed[0];
        assert!(c0.base_record_updated);

        // Simulate rollback on streamer only: apply_confirmed_to_streamer must reject StaleBaseGeneration!
        streamer.clear_base_on_rollback(AgentId(1)).unwrap();
        assert_eq!(
            PinBatcher::apply_confirmed_to_streamer(&mut streamer, c0),
            Err(PinBatcherError::StaleBaseGeneration {
                agent_id: AgentId(1),
                staged_base_gen: 0,
                current_base_gen: 1,
            })
        );
        assert!(streamer.base_record(AgentId(1)).unwrap().is_none());
        assert!(streamer.base_root_bp(AgentId(1)).unwrap().is_none());

        // Rollback on batcher clears its base_record, bumps base_gen, and purges queued stale pins.
        let p1 = make_published(1, 1, 1, 1, 11, Some(p0.manifest_id), 0x11);
        batcher.enqueue(&p1).unwrap();
        assert_eq!(batcher.clear_base_on_rollback(AgentId(1)), 1);
        assert!(batcher.base_record(AgentId(1)).is_none());
        assert_eq!(batcher.agent_guard(AgentId(1)), (0, 1));
        assert!(batcher.is_empty());

        // Branch switch on streamer & batcher to lineage 2 rejects stale base_gen 1 and accepts base_gen 2.
        streamer
            .clear_base_on_branch_switch(AgentId(1), lid(2))
            .unwrap();
        batcher.clear_base_on_branch_switch(AgentId(1), lid(2));
        assert_eq!(batcher.agent_guard(AgentId(1)), (0, 2));

        let mut p_stale_branch = make_published(1, 2, 0, 1, 12, None, 0x20);
        p_stale_branch.base_gen = 1;
        assert_eq!(
            batcher.enqueue(&p_stale_branch),
            Err(PinBatcherError::StaleBaseGeneration {
                agent_id: AgentId(1),
                staged_base_gen: 1,
                current_base_gen: 2,
            })
        );

        let mut p_new_branch = make_published(1, 2, 0, 1, 12, None, 0x20);
        p_new_branch.base_gen = 2;
        batcher.enqueue(&p_new_branch).unwrap();
        let r2 = batcher.tick(&mut coord, &session, 125);
        assert!(r2.confirmed[0].base_record_updated);
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.lineage_id),
            Some(lid(2))
        );
        PinBatcher::apply_confirmed_to_streamer(&mut streamer, &r2.confirmed[0]).unwrap();
        assert_eq!(
            streamer.base_root_bp(AgentId(1)).unwrap(),
            Some(p_new_branch.root_bp)
        );
    }

    #[test]
    fn cancel_stale_and_handle_guest_restart_purge_old_entries() {
        let mut batcher = PinBatcher::new();
        let p0 = make_published(1, 1, 0, 1, 1, None, 0x01);
        batcher.enqueue(&p0).unwrap();
        assert_eq!(batcher.cancel_stale(AgentId(1), 0, 0), 0);
        assert_eq!(batcher.pending_count(), 1);
        assert_eq!(batcher.handle_guest_restart(AgentId(1), true), 1);
        assert_eq!(batcher.agent_guard(AgentId(1)), (1, 1));
        assert!(batcher.is_empty());

        let mut p_old_epoch = make_published(1, 1, 0, 1, 2, None, 0x02);
        p_old_epoch.epoch = 0;
        p_old_epoch.base_gen = 1;
        assert_eq!(
            batcher.enqueue(&p_old_epoch),
            Err(PinBatcherError::StaleEpoch {
                agent_id: AgentId(1),
                staged_epoch: 0,
                current_epoch: 1,
            })
        );
    }

    #[test]
    fn monotonic_tick_gating_and_u64_wraparound() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session, lid(1), None), Ok(1));

        let p0 = make_published(1, 1, 0, 1, 1, None, 0x01);
        let p1 = make_published(1, 1, 1, 1, 2, Some(p0.manifest_id), 0x02);
        let p2 = make_published(1, 1, 2, 1, 3, Some(p1.manifest_id), 0x03);

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 10,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");

        batcher.enqueue(&p0).unwrap();
        let start = u64::MAX - 5;
        assert!(batcher.tick(&mut coord, &session, start).rpc_issued);
        assert_eq!(batcher.last_tick_ms(), Some(start));

        batcher.enqueue(&p1).unwrap();
        assert!(!batcher.tick(&mut coord, &session, u64::MAX).rpc_issued);
        assert!(!batcher.tick(&mut coord, &session, 3).rpc_issued);
        assert_eq!(batcher.metrics().ticks_gated, 2);

        assert!(batcher.tick(&mut coord, &session, 4).rpc_issued);
        assert_eq!(batcher.last_tick_ms(), Some(4));

        batcher.enqueue(&p2).unwrap();
        assert!(!batcher.tick(&mut coord, &session, 2).rpc_issued);
        assert_eq!(batcher.metrics().ticks_gated, 3);
        assert!(batcher.tick(&mut coord, &session, 14).rpc_issued);
        assert_eq!(coord.pin_calls.len(), 3);
    }

    #[test]
    fn base_record_rejection_blocks_streamer_apply_and_preserves_existing_record() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session, lid(1), None), Ok(1));
        let mut streamer = make_streamer(&[(1, 1)]);

        let p0 = make_published(1, 1, 0, 1, 20, None, 0x10);
        let p_regress = make_published(1, 1, 1, 1, 10, Some(p0.manifest_id), 0x11);

        let mut batcher = PinBatcher::new();
        batcher.enqueue(&p0).unwrap();
        let r1 = batcher.tick(&mut coord, &session, 100);
        assert!(r1.confirmed[0].base_record_updated);
        PinBatcher::apply_confirmed_to_streamer(&mut streamer, &r1.confirmed[0]).unwrap();
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.local_txg),
            Some(Txg::new(20))
        );

        batcher.enqueue(&p_regress).unwrap();
        let r2 = batcher.tick(&mut coord, &session, 125);
        assert_eq!(r2.confirmed.len(), 1);
        assert!(!r2.confirmed[0].base_record_updated);
        assert!(matches!(
            r2.confirmed[0].base_record_update,
            BaseRecordUpdate::Rejected(BaseRecordError::LocalTxgRegression { .. })
        ));
        assert_eq!(
            PinBatcher::apply_confirmed_to_streamer(&mut streamer, &r2.confirmed[0]),
            Err(PinBatcherError::BaseRecordNotUpdated(
                r2.confirmed[0].base_record_update
            ))
        );
        assert_eq!(batcher.metrics().base_record_rejections, 1);
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.manifest_id),
            Some(p0.manifest_id)
        );
    }

    #[test]
    fn validate_published_rejects_every_inconsistent_or_forged_field() {
        let mut batcher = PinBatcher::new();
        let valid = make_published(1, 1, 0, 1, 1, None, 0x10);

        let mut zero_agent = valid.clone();
        zero_agent.agent_id = AgentId(0);
        assert_eq!(
            batcher.enqueue(&zero_agent),
            Err(PinBatcherError::InvalidAgentId(0))
        );

        let mut zero_epoch = valid.clone();
        zero_epoch.writer_epoch = 0;
        assert_eq!(
            batcher.enqueue(&zero_epoch),
            Err(PinBatcherError::InvalidWriterEpoch)
        );

        let mut bad_seq = valid.clone();
        bad_seq.base = Some(ManifestId::from_bytes([0xAA; DIGEST_256_LEN]));
        bad_seq.seq = 0;
        assert_eq!(batcher.enqueue(&bad_seq), Err(PinBatcherError::InvalidSeq));

        let mut not_released = valid.clone();
        not_released.release_posted = false;
        assert_eq!(
            batcher.enqueue(&not_released),
            Err(PinBatcherError::ReleaseNotPosted)
        );

        // Key empty, too long, and containing NUL.
        for bad_key in [
            String::new(),
            "k".repeat(MAX_OBJECT_KEY_LEN + 1),
            String::from("bad\0key"),
        ] {
            let mut m = valid.clone();
            m.manifest_ref.key = bad_key;
            assert_eq!(
                batcher.enqueue(&m),
                Err(PinBatcherError::InvalidManifestKey)
            );
        }

        // Forged manifest_id matching manifest_ref.blake3_256 must be rejected by recomputation!
        let mut forged = valid.clone();
        let fake_id = ManifestId::from_bytes([0xDE; DIGEST_256_LEN]);
        forged.manifest_id = fake_id;
        forged.manifest_ref.blake3_256 = *fake_id.as_bytes();
        assert_eq!(
            batcher.enqueue(&forged),
            Err(PinBatcherError::InconsistentManifest)
        );

        // One InconsistentManifest test per compared field.
        let mut bad = valid.clone();
        bad.manifest.lineage_id = lid(99);
        assert_eq!(
            batcher.enqueue(&bad),
            Err(PinBatcherError::InconsistentManifest)
        );

        let mut bad = valid.clone();
        bad.manifest.seq = 99;
        assert_eq!(
            batcher.enqueue(&bad),
            Err(PinBatcherError::InconsistentManifest)
        );

        let mut bad = valid.clone();
        bad.manifest.writer_epoch = 99;
        assert_eq!(
            batcher.enqueue(&bad),
            Err(PinBatcherError::InconsistentManifest)
        );

        let mut bad = valid.clone();
        bad.manifest.base = Some(ManifestId::from_bytes([0xAA; DIGEST_256_LEN]));
        assert_eq!(
            batcher.enqueue(&bad),
            Err(PinBatcherError::Manifest(ManifestError::InvalidSeq))
        );

        let valid_inc = make_published(
            1,
            1,
            1,
            1,
            2,
            Some(ManifestId::from_bytes([0xAA; DIGEST_256_LEN])),
            0x11,
        );
        let mut bad = valid_inc;
        bad.manifest.base = Some(ManifestId::from_bytes([0xBB; DIGEST_256_LEN]));
        assert_eq!(
            batcher.enqueue(&bad),
            Err(PinBatcherError::InconsistentManifest)
        );

        let mut bad = valid.clone();
        bad.manifest.sender_txg = 99;
        assert_eq!(
            batcher.enqueue(&bad),
            Err(PinBatcherError::InconsistentManifest)
        );

        let mut bad = valid.clone();
        bad.manifest.root_phys_blake3[0] ^= 1;
        assert_eq!(
            batcher.enqueue(&bad),
            Err(PinBatcherError::InconsistentManifest)
        );

        let mut bad = valid.clone();
        bad.manifest.root_logical_blake3[0] ^= 1;
        assert_eq!(
            batcher.enqueue(&bad),
            Err(PinBatcherError::InconsistentManifest)
        );

        let mut bad = valid.clone();
        bad.manifest_ref.blake3_256[0] ^= 1;
        assert_eq!(
            batcher.enqueue(&bad),
            Err(PinBatcherError::InconsistentManifest)
        );

        let mut bad = valid.clone();
        bad.manifest_ref.len += 1;
        assert_eq!(
            batcher.enqueue(&bad),
            Err(PinBatcherError::InconsistentManifest)
        );

        let mut bad = valid.clone();
        bad.index_ref.blake3_256[0] ^= 1;
        assert_eq!(
            batcher.enqueue(&bad),
            Err(PinBatcherError::InconsistentManifest)
        );

        let mut bad = valid.clone();
        bad.pack_refs.push(ObjectRef {
            key: "tenant-a/extra-pack".into(),
            len: 12,
            blake3_256: [0x11; DIGEST_256_LEN],
        });
        assert_eq!(
            batcher.enqueue(&bad),
            Err(PinBatcherError::InconsistentManifest)
        );
    }

    #[test]
    fn end_to_end_publisher_to_pin_batcher_and_streamer_sync() {
        let mut store = MockObjectStore::new();
        let mut rng = SeqRng::new(0xC07_BEEF);
        let mut publisher = CheckpointPublisher::with_config(PublisherConfig::default())
            .expect("valid publisher config");
        let tenant = TenantId::new("tenant-alpha").expect("valid tenant");
        let dek = [0x42u8; PACKFILE_DEK_LEN];
        publisher
            .register_tenant(tenant.clone(), "tenant-alpha", dek)
            .expect("register tenant");

        let mut coord = CountingCoordinator::new();
        let session = test_session(b"p0-e2e-instance");
        assert_eq!(coord.acquire_writer(&session, lid(1), None), Ok(1));
        assert_eq!(coord.acquire_writer(&session, lid(2), None), Ok(1));

        let bp1 = sample_bp(1, 0xA1);
        let bp2 = sample_bp(2, 0xB2);

        let layout = PoolLayout::new(4096, DEFAULT_LOG_BLOCKS).expect("valid pool layout");
        let mut streamer = CheckpointStreamer::new();
        streamer
            .register_agent(
                AgentStreamConfig::new(AgentId(1), tenant.clone(), lid(1), layout, "agent-1")
                    .expect("cfg 1"),
            )
            .expect("reg 1");
        streamer
            .register_agent(
                AgentStreamConfig::new(AgentId(2), tenant.clone(), lid(2), layout, "agent-2")
                    .expect("cfg 2"),
            )
            .expect("reg 2");

        publisher
            .append_tenant_extent(
                &tenant,
                AgentId(1),
                ExtentKey::new("a1-root").expect("key"),
                b"hello agent one checkpoint",
                false,
                &mut rng,
            )
            .expect("append a1");
        publisher
            .append_tenant_extent(
                &tenant,
                AgentId(2),
                ExtentKey::new("a2-root").expect("key"),
                b"hello agent two checkpoint",
                false,
                &mut rng,
            )
            .expect("append a2");

        publisher
            .queue_agent_checkpoint(
                &tenant,
                PendingAgentCheckpoint {
                    agent_id: AgentId(1),
                    lineage_id: lid(1),
                    seq: 0,
                    writer_epoch: 1,
                    local_txg: Txg::new(1),
                    root_bp: bp1,
                    root_phys_blake3: [0x11; DIGEST_128_LEN],
                    root_logical_blake3: bp1.logical_blake3,
                    base: None,
                    index_prefix: "tenant-alpha/a1".into(),
                    manifest_prefix: "tenant-alpha/a1".into(),
                    epoch: 0,
                    base_gen: 0,
                    hold_id: 10,
                    release_posted: true,
                },
            )
            .expect("queue a1");
        publisher
            .queue_agent_checkpoint(
                &tenant,
                PendingAgentCheckpoint {
                    agent_id: AgentId(2),
                    lineage_id: lid(2),
                    seq: 0,
                    writer_epoch: 1,
                    local_txg: Txg::new(2),
                    root_bp: bp2,
                    root_phys_blake3: [0x22; DIGEST_128_LEN],
                    root_logical_blake3: bp2.logical_blake3,
                    base: None,
                    index_prefix: "tenant-alpha/a2".into(),
                    manifest_prefix: "tenant-alpha/a2".into(),
                    epoch: 0,
                    base_gen: 0,
                    hold_id: 20,
                    release_posted: true,
                },
            )
            .expect("queue a2");

        let publish_report = publisher.flush_tick(&mut store, &mut rng);
        assert!(publish_report.all_succeeded());
        let published = publish_report.published();
        assert_eq!(published.len(), 2);

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 25,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");
        for cp in published {
            assert_eq!(batcher.enqueue(cp), Ok(EnqueueOutcome::Queued));
        }

        let pin_report = batcher.tick(&mut coord, &session, 50);
        assert!(pin_report.rpc_issued);
        assert_eq!(coord.pin_calls.len(), 1);
        assert_eq!(pin_report.confirmed.len(), 2);

        // Apply agent 1's confirmed pin into streamer and verify exact base_root_bp (kills M51).
        PinBatcher::apply_confirmed_to_streamer(&mut streamer, &pin_report.confirmed[0])
            .expect("sync agent 1");
        assert_eq!(
            streamer
                .base_record(AgentId(1))
                .unwrap()
                .map(|b| b.manifest_id),
            Some(pin_report.confirmed[0].identity.manifest_id)
        );
        assert_eq!(streamer.base_root_bp(AgentId(1)).unwrap(), Some(bp1));

        // Simulate restart on agent 2 before applying its stale-epoch confirmed pin.
        streamer
            .handle_guest_restart(AgentId(2), true)
            .expect("restart agent 2");
        assert_eq!(
            PinBatcher::apply_confirmed_to_streamer(&mut streamer, &pin_report.confirmed[1]),
            Err(PinBatcherError::StaleEpoch {
                agent_id: AgentId(2),
                staged_epoch: 0,
                current_epoch: 1,
            })
        );
        assert!(streamer.base_record(AgentId(2)).unwrap().is_none());
        assert!(streamer.base_root_bp(AgentId(2)).unwrap().is_none());
    }
}
