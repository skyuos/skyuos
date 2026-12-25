//! Tick-batched `PinRoots` RPC coordinator client helper (`CK07`).
//!
//! Implements the batched root-pinning contract in `docs/skyuos-design.md`
//! §6.5 & §7.1:
//! - **10–50 ms tick coalescing:** Enforces a configurable tick interval
//!   strictly validated within [`MIN_PIN_TICK_MS`]..=[`MAX_PIN_TICK_MS`]
//!   (`10..=50 ms`), coalescing pending published checkpoints across agents
//!   into **at most one `Coordinator::pin_roots` RPC per tick** using
//!   wrapping monotonic half-range arithmetic.
//! - **Bounded queues & causal per-lineage ordering:** Caps total pending
//!   entries, per-agent pending entries, and per-RPC batch size so a
//!   misbehaving tenant cannot exhaust Partition 0 memory. Within each
//!   lineage, sends at most the head-of-line entry per tick so `seq = N + 1`
//!   never overtakes or races an unconfirmed `seq = N`.
//! - **Per-agent independent outcomes:** Processes each [`PinRootOutcome`]
//!   independently without letting one agent's conflict poison unrelated
//!   agents in the same batch:
//!   - [`PinRootOutcome::Pinned`] and [`PinRootOutcome::IdempotentRetry`]
//!     (strictly verified to match the submitted `new_head` and
//!     `writer_epoch`) confirm the pin, remove it from the pending queue, and
//!     update the agent's [`BaseRecord`] via [`BaseRecordTable`].
//!   - [`PinRootOutcome::AlreadyPinned`] in `CK03` (`coordinator.rs`) rejects
//!     rollbacks, delayed duplicates, and non-idempotent self-pins; it is
//!     treated as a terminal conflict and **never** advances the base record.
//!   - [`PinRootOutcome::HeadMismatch`], [`PinRootOutcome::FencedEpoch`],
//!     [`PinRootOutcome::UnauthorizedKey`], and
//!     [`PinRootOutcome::UnknownLineage`] are surfaced as terminal conflicts
//!     without touching the agent's base record.
//!   - RPC-level failures (`ReplyDropped`, `TransportError`, etc.), missing
//!     response entries, and mismatched `Pinned` / `IdempotentRetry` replies
//!     fail closed (never advancing the base record) and keep the entry queued
//!     for idempotent retry by [`ManifestIdentity`] with capped exponential
//!     backoff.
//! - **Duplicate enqueue dedupe:** Re-enqueueing an identical pending manifest
//!   succeeds idempotently with [`EnqueueOutcome::AlreadyQueued`] (even when
//!   the queue is full); conflicting metadata for an already-pending
//!   `(agent_id, manifest_id)` fails closed with
//!   [`PinBatcherError::ConflictingDuplicate`].

use alloc::collections::{BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use ckpt_types::{ManifestId, DIGEST_128_LEN, MAX_OBJECT_KEY_LEN};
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
/// Default maximum retry attempts allowed after the initial RPC attempt.
pub const DEFAULT_MAX_RETRIES: u32 = 5;
/// Default base exponential retry backoff in milliseconds.
pub const DEFAULT_INITIAL_RETRY_BACKOFF_MS: u64 = 10;
/// Default upper bound on exponential retry backoff in milliseconds.
pub const DEFAULT_MAX_RETRY_BACKOFF_MS: u64 = 1_000;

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
    /// Maximum retry attempts allowed after the initial RPC attempt.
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
    /// Manifest object key was empty, contained a NUL byte, or exceeded
    /// [`MAX_OBJECT_KEY_LEN`].
    InvalidManifestKey,
    /// `PublishedCheckpoint` summary fields disagreed with its embedded
    /// `CheckpointManifest` or `manifest_ref` digest.
    InconsistentManifest,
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
    /// Confirmed pin came from an older guest-restart epoch than the streamer
    /// currently holds.
    StaleEpoch {
        /// Agent partition ID.
        agent_id: AgentId,
        /// Restart epoch recorded when the checkpoint was staged.
        staged_epoch: u64,
        /// Current restart epoch in [`CheckpointStreamer`].
        current_epoch: u64,
    },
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
            Self::InvalidManifestKey => f.write_str("invalid manifest object key"),
            Self::InconsistentManifest => {
                f.write_str("published checkpoint fields do not match embedded manifest")
            }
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
    /// Entry exhausted [`PinBatcherConfig::max_retries`] retry attempts.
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
    /// Pinned `ObjSetRoot` block pointer for [`CheckpointStreamer::confirm_pin`].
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
    /// Rejection error if the internal [`BaseRecordTable`] refused the update
    /// (for example, lineage mismatch or local TXG regression).
    pub base_record_error: Option<BaseRecordError>,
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

/// Entry dropped after a terminal conflict or retry exhaustion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedPin {
    /// Identity of the failed manifest.
    pub identity: ManifestIdentity,
    /// Total RPC attempts performed.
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
    /// Entries dropped after terminal conflict or retry exhaustion.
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
    /// Duplicate enqueues deduplicated idempotently.
    pub duplicates_deduped: u64,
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
    /// Confirmed pins whose internal [`BaseRecord`] update was rejected.
    pub base_record_rejections: u64,
    /// Per-entry retries scheduled (including RPC errors and missing replies).
    pub retries_scheduled: u64,
    /// Terminal conflict/rejection outcomes (excluding `max_retries` exhaustion).
    pub terminal_conflicts: u64,
    /// Entries dropped after exceeding `max_retries`.
    pub max_retries_exceeded: u64,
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingPin {
    identity: ManifestIdentity,
    writer_epoch: u64,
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

    fn matches_metadata(&self, other: &Self) -> bool {
        self.identity == other.identity
            && self.writer_epoch == other.writer_epoch
            && self.expected_head == other.expected_head
            && self.local_txg == other.local_txg
            && self.root_bp == other.root_bp
            && self.root_logical_blake3 == other.root_logical_blake3
            && self.epoch == other.epoch
            && self.base_gen == other.base_gen
            && self.hold_id == other.hold_id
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
/// outcomes independently, retries idempotently by [`ManifestIdentity`], and
/// updates per-agent [`BaseRecord`] state strictly on confirmed pins.
#[derive(Clone, Debug)]
pub struct PinBatcher {
    config: PinBatcherConfig,
    metrics: PinBatcherMetrics,
    last_tick_ms: Option<u64>,
    pending: VecDeque<PendingPin>,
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
                rpcs_issued: 0,
                entries_submitted: 0,
                pins_confirmed: 0,
                pins_idempotent_retry: 0,
                base_records_updated: 0,
                base_record_rejections: 0,
                retries_scheduled: 0,
                terminal_conflicts: 0,
                max_retries_exceeded: 0,
                rpc_errors: 0,
                missing_responses: 0,
                response_mismatches: 0,
                extra_outcomes_ignored: 0,
                ticks_gated: 0,
            },
            last_tick_ms: None,
            pending: VecDeque::new(),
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

    /// Returns a mutable view of the [`BaseRecordTable`] (for example, to
    /// clear on rollback/branch switch or initialize after restore).
    #[inline]
    pub fn base_records_mut(&mut self) -> &mut BaseRecordTable {
        &mut self.base_records
    }

    /// Validates and enqueues a [`PublishedCheckpoint`] for the next tick.
    ///
    /// Duplicate enqueue of an identical pending manifest returns
    /// `Ok(`[`EnqueueOutcome::AlreadyQueued`]`)` without consuming extra queue
    /// capacity (even when the queue is full). Conflicting metadata for an
    /// already-pending `(agent_id, manifest_id)` fails closed with
    /// [`PinBatcherError::ConflictingDuplicate`].
    pub fn enqueue(
        &mut self,
        published: &PublishedCheckpoint,
    ) -> Result<EnqueueOutcome, PinBatcherError> {
        validate_published(published)?;
        let candidate = PendingPin::from_published(published);

        // Dedupe before capacity checks so idempotent re-enqueues succeed even
        // when the queue is at its configured ceiling.
        for existing in &self.pending {
            if existing.identity.agent_id == candidate.identity.agent_id
                && existing.identity.manifest_id == candidate.identity.manifest_id
            {
                if existing.matches_metadata(&candidate) {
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
    /// least one head-of-line lineage entry is eligible.
    ///
    /// Never re-uploads packfiles, indices, or manifests; retries reuse the
    /// queued [`ManifestIdentity`] and [`PinRootEntry`] directly.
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
    /// rejecting pins from an outdated guest-restart epoch.
    pub fn apply_confirmed_to_streamer(
        streamer: &mut CheckpointStreamer,
        confirmed: &ConfirmedPin,
    ) -> Result<(), PinBatcherError> {
        let current_epoch = streamer
            .agent_epoch(confirmed.identity.agent_id)
            .map_err(PinBatcherError::Streamer)?;
        if confirmed.epoch != current_epoch {
            return Err(PinBatcherError::StaleEpoch {
                agent_id: confirmed.identity.agent_id,
                staged_epoch: confirmed.epoch,
                current_epoch,
            });
        }
        streamer
            .confirm_pin(
                confirmed.identity.agent_id,
                confirmed.identity.manifest_id,
                confirmed.root_logical_blake3,
                confirmed.local_txg,
                confirmed.root_bp,
                confirmed.identity.lineage_id,
            )
            .map_err(PinBatcherError::Streamer)
    }

    /// Selects at most one head-of-line entry per lineage in FIFO order, up to
    /// `max_batch_entries`.
    ///
    /// If the head-of-line entry for a lineage is still in retry backoff, later
    /// entries for that same lineage stay blocked behind it so causal `seq`
    /// ordering is preserved.
    fn select_due_batch(&self, now_ms: u64) -> Vec<usize> {
        let mut seen_lineages = BTreeSet::new();
        let mut selected = Vec::new();
        for (idx, entry) in self.pending.iter().enumerate() {
            if selected.len() >= self.config.max_batch_entries {
                break;
            }
            if !seen_lineages.insert(entry.identity.lineage_id) {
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
        if idempotent_retry {
            self.metrics.pins_idempotent_retry =
                self.metrics.pins_idempotent_retry.saturating_add(1);
        } else {
            self.metrics.pins_confirmed = self.metrics.pins_confirmed.saturating_add(1);
        }

        let base_res = self.base_records.set_from_pin(
            u64::from(entry.identity.agent_id.0),
            entry.identity.manifest_id,
            entry.root_logical_blake3,
            entry.local_txg,
            entry.identity.lineage_id,
        );
        let (base_record_updated, base_record_error) = match base_res {
            Ok(()) => {
                self.metrics.base_records_updated =
                    self.metrics.base_records_updated.saturating_add(1);
                (true, None)
            }
            Err(err) => {
                self.metrics.base_record_rejections =
                    self.metrics.base_record_rejections.saturating_add(1);
                (false, Some(err))
            }
        };

        report.confirmed.push(ConfirmedPin {
            identity: entry.identity.clone(),
            writer_epoch: entry.writer_epoch,
            expected_head: entry.expected_head,
            local_txg: entry.local_txg,
            root_bp: entry.root_bp,
            root_logical_blake3: entry.root_logical_blake3,
            epoch: entry.epoch,
            base_gen: entry.base_gen,
            hold_id: entry.hold_id,
            idempotent_retry,
            base_record_updated,
            base_record_error,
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
        let entry = &mut self.pending[idx];
        entry.attempts = entry.attempts.saturating_add(1);
        self.metrics.terminal_conflicts = self.metrics.terminal_conflicts.saturating_add(1);
        report.failed.push(FailedPin {
            identity: entry.identity.clone(),
            attempts: entry.attempts,
            reason,
        });
    }

    fn record_retry_or_exhaust(
        &mut self,
        idx: usize,
        now_ms: u64,
        reason: PinRetryReason,
        remove: &mut [bool],
        report: &mut PinTickReport,
    ) {
        let retry_index = {
            let entry = &mut self.pending[idx];
            entry.attempts = entry.attempts.saturating_add(1);
            if entry.attempts > self.config.max_retries {
                remove[idx] = true;
                self.metrics.max_retries_exceeded =
                    self.metrics.max_retries_exceeded.saturating_add(1);
                report.failed.push(FailedPin {
                    identity: entry.identity.clone(),
                    attempts: entry.attempts,
                    reason: PinTerminalReason::MaxRetriesExceeded {
                        attempts: entry.attempts,
                        last_reason: reason,
                    },
                });
                return;
            }
            entry.attempts - 1
        };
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
    let key = published.manifest_ref.key.as_bytes();
    if key.is_empty() || key.len() > MAX_OBJECT_KEY_LEN || key.contains(&0) {
        return Err(PinBatcherError::InvalidManifestKey);
    }
    if published.manifest.lineage_id != published.lineage_id
        || published.manifest.seq != published.seq
        || published.manifest.writer_epoch != published.writer_epoch
        || published.manifest.base != published.base
        || published.manifest.sender_txg != published.local_txg.get()
        || published.manifest.root_phys_blake3 != published.root_phys_blake3
        || published.manifest.root_logical_blake3 != published.root_logical_blake3
        || published.manifest_ref.blake3_256 != *published.manifest_id.as_bytes()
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

        // Agent 1 (lineage 1): normal pin succeeds.
        assert_eq!(coord.acquire_writer(&session_a, lid(1), None), Ok(1));
        // Agent 2 (lineage 2): missing outcome on tick 1 -> retried idempotently on tick 2.
        assert_eq!(coord.acquire_writer(&session_a, lid(2), None), Ok(1));
        // Agent 3 (lineage 3): fenced at epoch 2.
        assert_eq!(coord.acquire_writer(&session_a, lid(3), None), Ok(1));
        assert_eq!(coord.acquire_writer(&session_other, lid(3), None), Ok(2));
        // Agent 4 (lineage 4): already has head M0; self-pin / rollback returns AlreadyPinned.
        assert_eq!(coord.acquire_writer(&session_a, lid(4), None), Ok(1));
        let m4_0 = make_published(4, 4, 0, 1, 5, None, 0x40);
        let m4_1 = make_published(4, 4, 1, 1, 6, Some(m4_0.manifest_id), 0x41);
        let _ = coord
            .inner
            .pin_roots(&session_a, &[m4_0.pin_root_entry(), m4_1.pin_root_entry()])
            .expect("seed lineage 4");

        let p1 = make_published(1, 1, 0, 1, 10, None, 0x10);
        let p2 = make_published(2, 2, 0, 1, 20, None, 0x20);
        let p3 = make_published(3, 3, 0, 1, 30, None, 0x30);
        let p4_stale = make_published(4, 4, 0, 1, 5, None, 0x40);

        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 10,
            initial_retry_backoff_ms: 10,
            max_retry_backoff_ms: 100,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");
        batcher.enqueue(&p1).unwrap();
        batcher.enqueue(&p3).unwrap();
        batcher.enqueue(&p4_stale).unwrap();
        batcher.enqueue(&p2).unwrap();

        coord.scripted_responses.push_back(Ok(vec![
            PinRootOutcome::Pinned {
                head: p1.manifest_id,
                writer_epoch: 1,
            },
            PinRootOutcome::FencedEpoch { current_epoch: 2 },
            PinRootOutcome::AlreadyPinned {
                current_head: m4_1.manifest_id,
            },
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
            PinTerminalReason::AlreadyPinned {
                current_head: m4_1.manifest_id
            }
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

        // First tick commits on coordinator, but reply is dropped.
        let r1 = batcher.tick(&mut coord, &session, 1_000);
        assert!(r1.rpc_issued);
        assert_eq!(r1.rpc_error, Some(CoordinatorError::ReplyDropped));
        assert!(r1.confirmed.is_empty());
        assert_eq!(r1.retried.len(), 1);
        assert_eq!(r1.retried[0].reason, PinRetryReason::ReplyDropped);
        assert!(batcher.base_record(AgentId(7)).is_none());

        // Second tick retries same PinRootEntry -> IdempotentRetry confirms cleanly.
        let r2 = batcher.tick(&mut coord, &session, 1_015);
        assert!(r2.rpc_issued);
        assert_eq!(r2.confirmed.len(), 1);
        assert!(r2.confirmed[0].idempotent_retry);
        assert!(r2.confirmed[0].base_record_updated);
        assert_eq!(coord.pin_calls[0], coord.pin_calls[1]);
        assert_eq!(
            batcher.base_record(AgentId(7)).map(|b| b.manifest_id),
            Some(p0.manifest_id)
        );
        // History on coordinator must contain the manifest exactly once.
        let snap = coord.get_lineage(lid(7)).expect("lineage exists");
        assert_eq!(snap.pinned_history, vec![p0.manifest_id]);
        assert_eq!(batcher.metrics().pins_idempotent_retry, 1);
        assert_eq!(batcher.metrics().base_records_updated, 1);
    }

    #[test]
    fn out_of_order_and_extra_outcomes_fail_closed() {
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

        // Hostile/buggy coordinator swaps responses and appends an extra entry.
        coord.scripted_responses.push_back(Ok(vec![
            PinRootOutcome::Pinned {
                head: p2.manifest_id,
                writer_epoch: 1,
            },
            PinRootOutcome::IdempotentRetry {
                head: p1.manifest_id,
                writer_epoch: 1,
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
        assert!(matches!(
            r1.retried[0].reason,
            PinRetryReason::ResponseMismatch {
                idempotent_retry: false,
                ..
            }
        ));
        assert!(matches!(
            r1.retried[1].reason,
            PinRetryReason::ResponseMismatch {
                idempotent_retry: true,
                ..
            }
        ));
        assert!(batcher.base_record(AgentId(1)).is_none());
        assert!(batcher.base_record(AgentId(2)).is_none());
        assert_eq!(batcher.metrics().response_mismatches, 2);
        assert_eq!(batcher.metrics().extra_outcomes_ignored, 1);

        // Next tick with real MockCoordinator succeeds cleanly.
        let r2 = batcher.tick(&mut coord, &session, 20);
        assert_eq!(r2.confirmed.len(), 2);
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
    fn duplicate_enqueue_dedupes_and_rejects_conflicts() {
        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            max_pending_pins: 1,
            max_pending_per_agent: 1,
            max_batch_entries: 1,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");

        let p1 = make_published(1, 1, 0, 1, 10, None, 0x10);
        assert_eq!(batcher.enqueue(&p1), Ok(EnqueueOutcome::Queued));
        assert!(batcher.contains_pending(AgentId(1), p1.manifest_id));

        // Identical duplicate succeeds even though queue is at capacity.
        assert_eq!(batcher.enqueue(&p1), Ok(EnqueueOutcome::AlreadyQueued));
        assert_eq!(batcher.pending_count(), 1);
        assert_eq!(batcher.metrics().duplicates_deduped, 1);

        // Same (agent_id, manifest_id) with altered hold_id fails closed.
        let mut tampered = p1.clone();
        tampered.hold_id = 999;
        assert_eq!(
            batcher.enqueue(&tampered),
            Err(PinBatcherError::ConflictingDuplicate {
                agent_id: AgentId(1),
                manifest_id: p1.manifest_id,
            })
        );

        // Distinct manifest rejected by global/per-agent cap.
        let p2 = make_published(2, 2, 0, 1, 10, None, 0x20);
        assert_eq!(
            batcher.enqueue(&p2),
            Err(PinBatcherError::QueueFull { limit: 1 })
        );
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

        // Tick 1: capped at 2 entries; sends a0 (NOT a1!) and b0.
        let r1 = batcher.tick(&mut coord, &session, 100);
        assert_eq!(r1.submitted_count, 2);
        assert_eq!(
            coord.pin_calls[0],
            vec![a0.pin_root_entry(), b0.pin_root_entry()]
        );

        // Tick 2: sends a1 (now head-of-line after a0 confirmed) and c0.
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

        // Tick 1: only a0 sent; transport failure puts a0 in 50 ms backoff (until 150).
        coord.inner.inject_fault(CoordinatorFault::FailNextPin(
            CoordinatorError::TransportError,
        ));
        let r1 = batcher.tick(&mut coord, &session, 100);
        assert_eq!(r1.submitted_count, 1);
        assert_eq!(coord.pin_calls[0], vec![a0.pin_root_entry()]);
        assert_eq!(r1.retried[0].next_retry_at_ms, 150);

        // Enqueue unrelated agent b0; tick at 120 must send b0 and MUST NOT let a1 overtake a0.
        batcher.enqueue(&b0).unwrap();
        let r2 = batcher.tick(&mut coord, &session, 120);
        assert_eq!(r2.submitted_count, 1);
        assert_eq!(coord.pin_calls[1], vec![b0.pin_root_entry()]);
        assert!(batcher.base_record(AgentId(1)).is_none());

        // Tick at 150 retries a0 (still not a1).
        let r3 = batcher.tick(&mut coord, &session, 150);
        assert_eq!(r3.submitted_count, 1);
        assert_eq!(coord.pin_calls[2], vec![a0.pin_root_entry()]);
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.manifest_id),
            Some(a0.manifest_id)
        );

        // Tick at 160 advances cleanly to a1 with expected_head == a0.
        let r4 = batcher.tick(&mut coord, &session, 160);
        assert_eq!(r4.submitted_count, 1);
        assert_eq!(coord.pin_calls[3], vec![a1.pin_root_entry()]);
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.manifest_id),
            Some(a1.manifest_id)
        );
    }

    #[test]
    fn retry_exhaustion_drops_entry_without_updating_base_record() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session, lid(9), None), Ok(1));

        let p = make_published(9, 9, 0, 1, 1, None, 0x99);
        let mut batcher = PinBatcher::with_config(PinBatcherConfig {
            tick_interval_ms: 10,
            max_retries: 2,
            initial_retry_backoff_ms: 10,
            max_retry_backoff_ms: 20,
            ..PinBatcherConfig::default()
        })
        .expect("valid config");
        batcher.enqueue(&p).unwrap();

        for _ in 0..3 {
            coord.inner.inject_fault(CoordinatorFault::FailNextPin(
                CoordinatorError::TransportError,
            ));
        }

        // Attempt 1 (initial) -> backoff 10 (due at 110)
        let r1 = batcher.tick(&mut coord, &session, 100);
        assert_eq!(r1.retried.len(), 1);
        assert_eq!(r1.retried[0].attempts, 1);
        assert_eq!(r1.retried[0].next_retry_at_ms, 110);

        // Attempt 2 (retry 1) -> backoff 20 (due at 130)
        let r2 = batcher.tick(&mut coord, &session, 110);
        assert_eq!(r2.retried.len(), 1);
        assert_eq!(r2.retried[0].attempts, 2);
        assert_eq!(r2.retried[0].next_retry_at_ms, 130);

        // Tick at 120 skipped due to backoff (no RPC issued).
        let r_wait = batcher.tick(&mut coord, &session, 120);
        assert!(!r_wait.rpc_issued);

        // Attempt 3 (retry 2) -> exceeds max_retries = 2 -> terminal!
        let r3 = batcher.tick(&mut coord, &session, 130);
        assert!(r3.confirmed.is_empty());
        assert!(r3.retried.is_empty());
        assert_eq!(r3.failed.len(), 1);
        assert_eq!(
            r3.failed[0].reason,
            PinTerminalReason::MaxRetriesExceeded {
                attempts: 3,
                last_reason: PinRetryReason::TransportError,
            }
        );
        assert!(batcher.is_empty());
        assert!(batcher.base_record(AgentId(9)).is_none());
        assert_eq!(batcher.metrics().max_retries_exceeded, 1);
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
        // Before wrap target (target = 4): gated.
        assert!(!batcher.tick(&mut coord, &session, u64::MAX).rpc_issued);
        assert!(!batcher.tick(&mut coord, &session, 3).rpc_issued);
        assert_eq!(batcher.metrics().ticks_gated, 2);

        // Exact wrap target (4): fires!
        assert!(batcher.tick(&mut coord, &session, 4).rpc_issued);
        assert_eq!(batcher.last_tick_ms(), Some(4));

        // Backward clock jump (2 < 4): gated fail-closed!
        batcher.enqueue(&p2).unwrap();
        assert!(!batcher.tick(&mut coord, &session, 2).rpc_issued);
        assert_eq!(batcher.metrics().ticks_gated, 3);
        assert!(batcher.tick(&mut coord, &session, 14).rpc_issued);
        assert_eq!(coord.pin_calls.len(), 3);
    }

    #[test]
    fn base_record_rejection_does_not_overwrite_existing_record() {
        let session = test_session(b"p0-instance-a");
        let mut coord = CountingCoordinator::new();
        assert_eq!(coord.acquire_writer(&session, lid(1), None), Ok(1));

        let p0 = make_published(1, 1, 0, 1, 20, None, 0x10);
        let p_regress = make_published(1, 1, 1, 1, 10, Some(p0.manifest_id), 0x11);

        let mut batcher = PinBatcher::new();
        batcher.enqueue(&p0).unwrap();
        let r1 = batcher.tick(&mut coord, &session, 100);
        assert!(r1.confirmed[0].base_record_updated);
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.local_txg),
            Some(Txg::new(20))
        );

        batcher.enqueue(&p_regress).unwrap();
        let r2 = batcher.tick(&mut coord, &session, 125);
        assert_eq!(r2.confirmed.len(), 1);
        assert!(!r2.confirmed[0].base_record_updated);
        assert!(matches!(
            r2.confirmed[0].base_record_error,
            Some(BaseRecordError::LocalTxgRegression { .. })
        ));
        assert_eq!(batcher.metrics().base_record_rejections, 1);
        assert_eq!(
            batcher.base_record(AgentId(1)).map(|b| b.manifest_id),
            Some(p0.manifest_id)
        );
    }

    #[test]
    fn validate_published_rejects_inconsistent_metadata() {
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

        let mut bad_key = valid.clone();
        bad_key.manifest_ref.key = String::new();
        assert_eq!(
            batcher.enqueue(&bad_key),
            Err(PinBatcherError::InvalidManifestKey)
        );

        let mut mismatch = valid.clone();
        mismatch.manifest.seq = 99;
        assert_eq!(
            batcher.enqueue(&mismatch),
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

        // Apply agent 1's confirmed pin into streamer.
        PinBatcher::apply_confirmed_to_streamer(&mut streamer, &pin_report.confirmed[0])
            .expect("sync agent 1");
        assert_eq!(
            streamer
                .base_record(AgentId(1))
                .unwrap()
                .map(|b| b.manifest_id),
            Some(pin_report.confirmed[0].identity.manifest_id)
        );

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
    }
}
