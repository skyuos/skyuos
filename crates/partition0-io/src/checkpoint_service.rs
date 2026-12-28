//! Partition 0 checkpoint service orchestrating `CK05`–`CK07`, `IO07`/`IO09`, and `KM03`.
//!
//! Implements `CK11-checkpoint-service` per `docs/skyuos-design.md` §6.3, §6.5,
//! and §8.1:
//! - **Shared key table with `BlockHarvester` (`IO09`):** `CheckpointService`
//!   holds **no** duplicate `TenantDekTable`. Every DEK lookup, KMS install,
//!   eviction, destruction, and `halt_and_zeroize` operates directly on the
//!   caller's / [`BlockHarvester`]'s `&mut VolumeCrypto<TenantDekTable>`, so
//!   halting or crypto-shredding propagates immediately across both guest block
//!   I/O and checkpoint streaming.
//! - **Real bounce-I/O block path:** [`HarvesterVolumeReader`] reads and
//!   XTS-decrypts 4 KiB blocks directly through [`BlockHarvester`]'s
//!   `VolumeTable`, `UpstreamBlkDriver`, `P0Frame` bounce-I/O ring, and shared
//!   `VolumeCrypto<TenantDekTable>`, stashing unrelated guest completions so
//!   none are lost. [`BlockHarvester::harvest_sweep_with_checkpoints`] joins a
//!   harvester sweep and checkpoint tick through [`WorkerContext`].
//! - **Periodic tick & FIFO hold handling:** `10–50 ms` doorbell pacing
//!   (`MIN_PIN_TICK_MS..=MAX_PIN_TICK_MS`). Hypervisor `SnapCommitAckNotice`s
//!   from `P0Frame::poll_snap_commit_acks` are treated strictly as wake hints;
//!   `SNAP_CTRL_G2P_RING` is drained strictly once in FIFO order via
//!   `poll_g2p_ring_releasing_rejected`, preventing out-of-order notice hold
//!   leaks and eliminating duplicate `DuplicateOrRevokedHoldId` errors.
//! - **Lossless publish & pin queueing:** Deferred releases, latched doorbells,
//!   retryable `ObjectStore` uploads (with exponential backoff, max retry cap,
//!   terminal error classification, and per-tick publish fairness cap), and
//!   failed `PinBatcher::enqueue` calls (`QueueFull`, `AgentQueueFull`)
//!   retain exact sealed/published state without dropping checkpoints,
//!   re-encrypting, or reusing `seq` numbers.
//! - **Automatic recovery & fencing:** Incremental send failures reading an
//!   evicted/unheld base clear stale bases in both `CheckpointStreamer` and
//!   `PinBatcher` (falling back to full send). DEK `key_id` rotation and
//!   `remove_tenant_dek` immediately clear bases and drop pending
//!   publishes/enqueues for the affected tenant so v2 never chains onto v1.
//!   Guest restarts preserve ambiguous already-submitted pins via
//!   `handle_guest_restart_keeping_ambiguous` (and [`CheckpointService::reconcile_lineage`]
//!   supports explicit coordinator reconciliation). `FencedEpoch` /
//!   `UnauthorizedKey` fences the agent until `set_writer_epoch` installs a
//!   strictly higher epoch.
//! - **Bounded publisher state:** Prunes oldest confirmed keys in
//!   [`CheckpointPublisher`] after pin confirmations (unconfirmed retry keys
//!   are never evicted).
//! - **`BootIdentity` key binding:** Verifies in constant time that KMS
//!   (`P0KmsV1`) and Coordinator (`P0CoordV1`) sessions bind the exact same
//!   Ed25519 signing public key (`instance_key`).
//!
//! Scope & honesty notes:
//! - This module is `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`,
//!   zero `unsafe`, and `Send + Sync`.
//! - `ObjectStore::put_object` in `CK02`/`CK06` is synchronous, so
//!   `max_publishes_per_tick` bounds upload *count* per tick rather than
//!   wall-clock latency; non-blocking/async upload streaming remains a follow-up.
//! - `crates/p0-frame/src/bin/p0-kernel.rs` depends on `partition0-io` (sits
//!   above it in the crate graph); wiring this service into the bare-metal
//!   `p0-kernel` main loop with live `CK10`/`CK13`/`KM04` transports and
//!   multi-instance restart/`Fork` orchestration belongs to `IT06-checkpoint-e2e`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use ckpt_types::ManifestId;
use frame_api::{FrameError, P0Frame, UntypedSliceOps};
use hv_abi::{SnapCommitAckNotice, EV_SNAP_DOORBELL};
use snapfs_core::{AgentBaseState, BaseRecordError, BlkPtr, BlockId, BlockIoError, PoolLayout};
use zeroize::Zeroize;

use crate::coord_attest::CoordAttestError;
use crate::coordinator::{
    Coordinator, CoordinatorError, CoordinatorSession, InstanceKey, LineageId,
};
use crate::device_ring::{EventInjector, P0FrameEventInjector};
use crate::harvester::{BlockHarvester, HarvesterError, SweepReport};
use crate::identity::{BootIdentity, EntropySource};
use crate::kms_client::{KmsClientError, KmsSession, TenantDekTable};
use crate::l3_forwarder::AgentId;
use crate::mock_kms::HpkeDekEnvelope;
use crate::object_store::{ObjectStore, ObjectStoreError};
use crate::packfile::{PackfileError, TenantId};
use crate::pin_batcher::{
    ConfirmedPin, EnqueueOutcome, FailedPin, PinBatcher, PinBatcherConfig, PinBatcherError,
    PinTerminalReason, PinTickReport, RetriedPin, DEFAULT_PIN_TICK_MS, MAX_PIN_TICK_MS,
    MIN_PIN_TICK_MS,
};
use crate::publisher::{
    CheckpointPublisher, PublishMetadata, PublishedCheckpoint, PublisherConfig, PublisherError,
};
use crate::restore::RestoreResult;
use crate::runtime::{WorkerContext, WorkerTickHook};
use crate::streamer::{
    AgentStreamConfig, CheckpointStreamer, FlushReleasesReport, G2pEvent, RestartReport, SendMode,
    StagedCheckpoint, StreamerError, ValidatedSnapAck, VolumeBlockReader,
};
use crate::volume_crypto::{VolumeCrypto, VolumeCryptoError, VolumeKeyTable};
use crate::writer_epoch::{WriterEpochError, WriterLease};

/// Default maximum `SnapCommitAckNotice` entries drained per worker tick.
pub const DEFAULT_MAX_ACK_NOTICES_PER_TICK: usize = 64;

/// Default initial backoff in milliseconds before retrying a failed `publish_staged`.
pub const DEFAULT_PUBLISH_INITIAL_BACKOFF_MS: u64 = 10;

/// Default maximum backoff in milliseconds between `publish_staged` retries.
pub const DEFAULT_PUBLISH_MAX_BACKOFF_MS: u64 = 1_000;

/// Default maximum consecutive retryable `publish_staged` failures before dropping.
pub const DEFAULT_MAX_PUBLISH_RETRIES: u32 = 5;

/// Default per-tick cap on synchronous `publish_staged` calls (fairness bound).
pub const DEFAULT_MAX_PUBLISHES_PER_TICK: usize = 8;

/// Default maximum confirmed keys retained in [`CheckpointPublisher`] tracking sets.
pub const DEFAULT_MAX_TRACKED_PUBLISHER_KEYS: usize = 4_096;

/// Default maximum poll iterations for a synchronous [`HarvesterVolumeReader`] read.
pub const DEFAULT_HARVESTER_READ_MAX_POLLS: usize = 1_024;

/// Configuration for [`CheckpointService`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointServiceConfig {
    /// Periodic checkpoint tick interval in milliseconds (`10..=50 ms`).
    pub tick_interval_ms: u64,
    /// Maximum `SnapCommitAckNotice` entries drained per worker tick.
    pub max_ack_notices_per_tick: usize,
    /// Initial exponential backoff (ms) for retryable `publish_staged` errors.
    pub publish_initial_backoff_ms: u64,
    /// Maximum exponential backoff (ms) for retryable `publish_staged` errors.
    pub publish_max_backoff_ms: u64,
    /// Maximum consecutive retryable `publish_staged` failures before dropping.
    pub max_publish_retries: u32,
    /// Per-tick cap on synchronous `publish_staged` calls across agents.
    pub max_publishes_per_tick: usize,
    /// Maximum confirmed object keys retained inside [`CheckpointPublisher`].
    pub max_tracked_publisher_keys: usize,
    /// `CK06` object-store publisher configuration.
    pub publisher: PublisherConfig,
    /// `CK07` coordinator pin-batcher configuration (tick interval must match
    /// [`Self::tick_interval_ms`]).
    pub pin_batcher: PinBatcherConfig,
    /// When `true` (default), verify `coord_session.instance_key()` matches
    /// the service's attested `BootIdentity` signing key on every tick.
    pub verify_bound_key_on_tick: bool,
}

impl Default for CheckpointServiceConfig {
    fn default() -> Self {
        Self {
            tick_interval_ms: DEFAULT_PIN_TICK_MS,
            max_ack_notices_per_tick: DEFAULT_MAX_ACK_NOTICES_PER_TICK,
            publish_initial_backoff_ms: DEFAULT_PUBLISH_INITIAL_BACKOFF_MS,
            publish_max_backoff_ms: DEFAULT_PUBLISH_MAX_BACKOFF_MS,
            max_publish_retries: DEFAULT_MAX_PUBLISH_RETRIES,
            max_publishes_per_tick: DEFAULT_MAX_PUBLISHES_PER_TICK,
            max_tracked_publisher_keys: DEFAULT_MAX_TRACKED_PUBLISHER_KEYS,
            publisher: PublisherConfig::default(),
            pin_batcher: PinBatcherConfig::default(),
            verify_bound_key_on_tick: true,
        }
    }
}

impl CheckpointServiceConfig {
    /// Builds a default configuration with `tick_interval_ms` synchronized across
    /// both doorbell pacing and the `CK07` [`PinBatcher`].
    pub fn with_tick_interval_ms(tick_interval_ms: u64) -> Result<Self, CheckpointServiceError> {
        let mut cfg = Self {
            tick_interval_ms,
            ..Self::default()
        };
        cfg.pin_batcher.tick_interval_ms = tick_interval_ms;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates tick bounds, retry/fairness limits, and sub-component configs.
    pub fn validate(&self) -> Result<(), CheckpointServiceError> {
        if !(MIN_PIN_TICK_MS..=MAX_PIN_TICK_MS).contains(&self.tick_interval_ms) {
            return Err(CheckpointServiceError::InvalidConfig(
                "tick_interval_ms must be within 10..=50 ms",
            ));
        }
        if self.max_ack_notices_per_tick == 0 {
            return Err(CheckpointServiceError::InvalidConfig(
                "max_ack_notices_per_tick must be nonzero",
            ));
        }
        if self.publish_initial_backoff_ms > self.publish_max_backoff_ms {
            return Err(CheckpointServiceError::InvalidConfig(
                "publish_initial_backoff_ms must be <= publish_max_backoff_ms",
            ));
        }
        if self.max_publishes_per_tick == 0 {
            return Err(CheckpointServiceError::InvalidConfig(
                "max_publishes_per_tick must be nonzero",
            ));
        }
        if self.pin_batcher.tick_interval_ms != self.tick_interval_ms {
            return Err(CheckpointServiceError::InvalidConfig(
                "pin_batcher.tick_interval_ms must match tick_interval_ms",
            ));
        }
        self.publisher
            .validate()
            .map_err(CheckpointServiceError::Publisher)?;
        self.pin_batcher
            .validate()
            .map_err(CheckpointServiceError::PinBatcher)?;
        Ok(())
    }
}

/// Static registration parameters for one agent served by [`CheckpointService`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceAgentConfig {
    /// Agent partition identifier (`>= 1`, must be assigned to [`WorkerContext`]).
    pub agent_id: AgentId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Active single-writer lineage identifier for this agent.
    pub lineage_id: LineageId,
    /// Volume identifier bound inside [`TenantDekTable`] for `IO07` XTS reads.
    pub volume_id: u64,
    /// Object-store key prefix under which manifests for this agent are published.
    pub manifest_prefix: String,
    /// Active coordinator writer epoch (`0` until acquired, `>= 1` before publishing).
    pub writer_epoch: u64,
    /// `CK05` checkpoint streaming configuration for this agent.
    pub stream_config: AgentStreamConfig,
}

impl ServiceAgentConfig {
    /// Constructs a validated registration config with sensible defaults.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        agent_id: AgentId,
        tenant_id: TenantId,
        lineage_id: LineageId,
        volume_id: u64,
        layout: PoolLayout,
        volume_prefix: impl Into<String>,
        manifest_prefix: impl Into<String>,
        writer_epoch: u64,
    ) -> Result<Self, CheckpointServiceError> {
        let stream_config = AgentStreamConfig::new(
            agent_id,
            tenant_id.clone(),
            lineage_id,
            layout,
            volume_prefix,
        )?;
        let cfg = Self {
            agent_id,
            tenant_id,
            lineage_id,
            volume_id,
            manifest_prefix: manifest_prefix.into(),
            writer_epoch,
            stream_config,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all per-agent configuration invariants.
    pub fn validate(&self) -> Result<(), CheckpointServiceError> {
        self.stream_config.validate()?;
        if self.agent_id != self.stream_config.agent_id {
            return Err(CheckpointServiceError::InvalidConfig(
                "agent_id must match stream_config.agent_id",
            ));
        }
        if self.tenant_id != self.stream_config.tenant_id {
            return Err(CheckpointServiceError::InvalidConfig(
                "tenant_id must match stream_config.tenant_id",
            ));
        }
        if self.lineage_id != self.stream_config.lineage_id {
            return Err(CheckpointServiceError::InvalidConfig(
                "lineage_id must match stream_config.lineage_id",
            ));
        }
        let _ = PublishMetadata::new(0, 1, self.manifest_prefix.as_str())?;
        Ok(())
    }
}

/// Errors produced by [`CheckpointService`].
///
/// No variant exposes raw DEKs, private keys, or TLS exporter bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointServiceError {
    /// Invalid configuration parameter.
    InvalidConfig(&'static str),
    /// Referenced agent partition is not statically assigned to the worker.
    AgentNotAssigned(u16),
    /// Referenced agent is not registered with this service.
    UnknownAgent(AgentId),
    /// Agent partition ID is already registered with this service.
    DuplicateAgent(AgentId),
    /// `P0Frame::agent_arena` returned `None` for an assigned agent.
    MissingArena(AgentId),
    /// Underlying `CK05` streamer error.
    Streamer(StreamerError),
    /// Underlying `CK06` publisher error.
    Publisher(PublisherError),
    /// Underlying `CK07` pin-batcher error.
    PinBatcher(PinBatcherError),
    /// Underlying `KM03` KMS client or DEK table error.
    Kms(KmsClientError),
    /// Underlying `IO07` volume crypto error.
    Crypto(VolumeCryptoError),
    /// Underlying `IO09` harvester error.
    Harvester(HarvesterError),
    /// Underlying `P0Frame` hypercall or arena error.
    Frame(FrameError),
    /// Underlying `CK12` coordinator attestation error.
    CoordAttest(CoordAttestError),
    /// Underlying `CK03` coordinator RPC error.
    Coordinator(CoordinatorError),
    /// Underlying `CK08` writer-epoch error.
    WriterEpoch(WriterEpochError),
    /// Underlying `CK04` packfile error.
    Packfile(PackfileError),
    /// KMS or coordinator session signing key did not match this service's
    /// expected [`BootIdentity`] signing public key (`instance_key`).
    InstanceKeyMismatch,
    /// `TenantDekTable::halt_and_zeroize` latched permanently.
    TableHalted,
    /// Agent tried to publish a checkpoint without an active writer epoch (`>= 1`).
    NoWriterEpoch(AgentId),
    /// `set_writer_epoch` rejected a non-advancing writer epoch.
    StaleWriterEpoch {
        /// Agent partition identifier.
        agent_id: AgentId,
        /// Current writer epoch stored for the agent.
        current: u64,
        /// Rejected requested epoch.
        requested: u64,
    },
    /// Agent lineage is fenced after `FencedEpoch` / `UnauthorizedKey`.
    Fenced(AgentId),
    /// `publish_staged` exhausted `max_publish_retries` and dropped `pending_publish`.
    PublishRetryExhausted {
        /// Agent partition identifier.
        agent_id: AgentId,
        /// Attempts performed before giving up.
        attempts: u32,
        /// Last retryable publisher error observed.
        last_error: PublisherError,
    },
    /// Manifest sequence number overflowed `u64`.
    SeqOverflow(AgentId),
    /// Underlying backing block reader failed.
    BackingRead(BlockIoError),
}

impl fmt::Display for CheckpointServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid checkpoint service config: {msg}"),
            Self::AgentNotAssigned(id) => {
                write!(f, "agent partition {id} is not assigned to this worker")
            }
            Self::UnknownAgent(id) => write!(f, "unregistered agent {id:?}"),
            Self::DuplicateAgent(id) => write!(f, "duplicate agent registration {id:?}"),
            Self::MissingArena(id) => write!(f, "missing DMA arena for agent {id:?}"),
            Self::Streamer(err) => write!(f, "checkpoint streamer error: {err}"),
            Self::Publisher(err) => write!(f, "checkpoint publisher error: {err}"),
            Self::PinBatcher(err) => write!(f, "pin batcher error: {err}"),
            Self::Kms(err) => write!(f, "KMS client error: {err}"),
            Self::Crypto(err) => write!(f, "volume crypto error: {err}"),
            Self::Harvester(err) => write!(f, "harvester error: {err}"),
            Self::Frame(err) => write!(f, "frame error: {err}"),
            Self::CoordAttest(err) => write!(f, "coordinator attestation error: {err}"),
            Self::Coordinator(err) => write!(f, "coordinator error: {err}"),
            Self::WriterEpoch(err) => write!(f, "writer epoch error: {err}"),
            Self::Packfile(err) => write!(f, "packfile error: {err}"),
            Self::InstanceKeyMismatch => {
                f.write_str("session signing key does not match attested BootIdentity instance_key")
            }
            Self::TableHalted => f.write_str("volume crypto / tenant DEK table is halted"),
            Self::NoWriterEpoch(id) => write!(f, "agent {id:?} has no active writer epoch"),
            Self::StaleWriterEpoch {
                agent_id,
                current,
                requested,
            } => write!(
                f,
                "stale writer epoch for agent {agent_id:?}: requested {requested} <= current {current}"
            ),
            Self::Fenced(id) => write!(f, "agent {id:?} lineage is fenced pending new epoch"),
            Self::PublishRetryExhausted {
                agent_id,
                attempts,
                last_error,
            } => write!(
                f,
                "publish retries exhausted for agent {agent_id:?} after {attempts} attempts: {last_error}"
            ),
            Self::SeqOverflow(id) => write!(f, "manifest sequence overflow for agent {id:?}"),
            Self::BackingRead(err) => write!(f, "encrypted volume backing read failed: {err}"),
        }
    }
}

impl core::error::Error for CheckpointServiceError {}

impl From<StreamerError> for CheckpointServiceError {
    fn from(err: StreamerError) -> Self {
        Self::Streamer(err)
    }
}
impl From<PublisherError> for CheckpointServiceError {
    fn from(err: PublisherError) -> Self {
        Self::Publisher(err)
    }
}
impl From<PinBatcherError> for CheckpointServiceError {
    fn from(err: PinBatcherError) -> Self {
        Self::PinBatcher(err)
    }
}
impl From<KmsClientError> for CheckpointServiceError {
    fn from(err: KmsClientError) -> Self {
        Self::Kms(err)
    }
}
impl From<VolumeCryptoError> for CheckpointServiceError {
    fn from(err: VolumeCryptoError) -> Self {
        Self::Crypto(err)
    }
}
impl From<HarvesterError> for CheckpointServiceError {
    fn from(err: HarvesterError) -> Self {
        Self::Harvester(err)
    }
}
impl From<FrameError> for CheckpointServiceError {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}
impl From<CoordAttestError> for CheckpointServiceError {
    fn from(err: CoordAttestError) -> Self {
        Self::CoordAttest(err)
    }
}
impl From<CoordinatorError> for CheckpointServiceError {
    fn from(err: CoordinatorError) -> Self {
        Self::Coordinator(err)
    }
}
impl From<WriterEpochError> for CheckpointServiceError {
    fn from(err: WriterEpochError) -> Self {
        Self::WriterEpoch(err)
    }
}
impl From<PackfileError> for CheckpointServiceError {
    fn from(err: PackfileError) -> Self {
        Self::Packfile(err)
    }
}

/// Read-only adapter decrypting ciphertext blocks read from `backing` through
/// [`VolumeCrypto<K>`] (`IO07`) using each 4 KiB block's logical LBA tweak.
///
/// On any decryption or key-table error, `buf` is zeroized before returning
/// [`BlockIoError::IoError`] and the precise [`VolumeCryptoError`] is captured
/// in [`Self::last_error`].
pub struct EncryptedVolumeReader<'a, R: VolumeBlockReader, K: VolumeKeyTable> {
    backing: R,
    crypto: &'a VolumeCrypto<K>,
    volume_id: u64,
    last_error: Option<VolumeCryptoError>,
}

impl<'a, R: VolumeBlockReader, K: VolumeKeyTable> EncryptedVolumeReader<'a, R, K> {
    /// Wraps `backing` so all reads decrypt through `crypto` for `volume_id`.
    #[must_use]
    pub const fn new(backing: R, crypto: &'a VolumeCrypto<K>, volume_id: u64) -> Self {
        Self {
            backing,
            crypto,
            volume_id,
            last_error: None,
        }
    }

    /// Returns the most recent [`VolumeCryptoError`] encountered during reads.
    #[must_use]
    pub const fn last_error(&self) -> Option<VolumeCryptoError> {
        self.last_error
    }

    /// Consumes this reader and returns the underlying backing reader.
    pub fn into_inner(self) -> R {
        self.backing
    }
}

impl<R: VolumeBlockReader, K: VolumeKeyTable> VolumeBlockReader
    for EncryptedVolumeReader<'_, R, K>
{
    fn num_blocks(&self) -> u64 {
        self.backing.num_blocks()
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        let _count =
            snapfs_core::validate_block_range(self.backing.num_blocks(), start, buf.len())?;
        if self.crypto.is_halted() {
            buf.zeroize();
            self.last_error = Some(VolumeCryptoError::CryptoHalted);
            return Err(BlockIoError::IoError);
        }
        self.backing.read_blocks(start, buf)?;
        if let Err(err) = self.crypto.decrypt_blocks(self.volume_id, start.get(), buf) {
            buf.zeroize();
            self.last_error = Some(err);
            return Err(BlockIoError::IoError);
        }
        Ok(())
    }
}

/// Read-only [`VolumeBlockReader`] reading encrypted 4 KiB blocks directly
/// through [`BlockHarvester<TenantDekTable>`]'s `VolumeTable`,
/// `UpstreamBlkDriver`, `P0Frame` bounce-I/O ring, and shared
/// `VolumeCrypto<TenantDekTable>`.
pub struct HarvesterVolumeReader<'a, 'b, 'c, F: P0Frame, D: FnMut(&mut F)> {
    harvester: &'a mut BlockHarvester<TenantDekTable>,
    frame: &'b mut F,
    partition_id: u16,
    num_blocks: u64,
    max_polls: usize,
    drive: &'c mut D,
    last_error: Option<HarvesterError>,
}

impl<'a, 'b, 'c, F: P0Frame, D: FnMut(&mut F)> HarvesterVolumeReader<'a, 'b, 'c, F, D> {
    /// Constructs a reader over `partition_id`'s extent inside `harvester`.
    pub fn new(
        harvester: &'a mut BlockHarvester<TenantDekTable>,
        frame: &'b mut F,
        partition_id: u16,
        max_polls: usize,
        drive: &'c mut D,
    ) -> Result<Self, HarvesterError> {
        let extent = harvester
            .volume_table()
            .extent(partition_id)
            .ok_or(HarvesterError::VolumeMismatch { partition_id })?;
        let num_blocks = extent.num_sectors / crate::blk_backend::VIRTIO_BLK_SECTORS_PER_BLOCK;
        Ok(Self {
            harvester,
            frame,
            partition_id,
            num_blocks,
            max_polls,
            drive,
            last_error: None,
        })
    }

    /// Returns the most recent [`HarvesterError`] observed during reads.
    #[must_use]
    pub fn last_error(&self) -> Option<&HarvesterError> {
        self.last_error.as_ref()
    }
}

impl<F: P0Frame, D: FnMut(&mut F)> VolumeBlockReader for HarvesterVolumeReader<'_, '_, '_, F, D> {
    fn num_blocks(&self) -> u64 {
        self.num_blocks
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        if let Err(err) = self.harvester.read_volume_blocks(
            self.frame,
            self.partition_id,
            start.get(),
            buf,
            self.max_polls,
            self.drive,
        ) {
            buf.zeroize();
            self.last_error = Some(err);
            return Err(BlockIoError::IoError);
        }
        Ok(())
    }
}

/// Cumulative counters tracked by [`CheckpointService`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CheckpointServiceMetrics {
    /// Total worker ticks executed.
    pub ticks: u64,
    /// Total `EV_SNAP_DOORBELL` injections sent for periodic checkpoints.
    pub doorbells_injected: u64,
    /// Total `EV_SNAP_DOORBELL` injection attempts that failed and latched retry.
    pub doorbell_failures: u64,
    /// Total `SnapAck::Skipped` acknowledgments consumed cleanly.
    pub acks_skipped: u64,
    /// Total committed checkpoints streamed into `CK04` packfiles.
    pub checkpoints_staged: u64,
    /// Total checkpoints published and confirmed in the object store.
    pub checkpoints_published: u64,
    /// Total `SnapRevoke` events observed and handled.
    pub revokes_handled: u64,
    /// Total checkpoints confirmed by the coordinator (`Pinned` or `IdempotentRetry`).
    pub pins_confirmed: u64,
    /// Total pin retries scheduled by `PinBatcher`.
    pub pins_retried: u64,
    /// Total terminal pin failures reported by `PinBatcher`.
    pub pins_failed: u64,
    /// Total per-agent non-fatal errors isolated during ticks.
    pub agent_errors: u64,
    /// Total per-agent publish/release retries deferred to a subsequent tick.
    pub publish_retries_deferred: u64,
    /// Total publish retries exhausted and dropped after `max_publish_retries`.
    pub publish_retries_exhausted: u64,
    /// Total times a failed `PinBatcher::enqueue` retained a `PublishedCheckpoint`.
    pub enqueue_retries_deferred: u64,
    /// Total times an incremental failure cleared a stale base for full fallback.
    pub base_fallbacks_cleared: u64,
    /// Total confirmed keys pruned from [`CheckpointPublisher`].
    pub publisher_keys_pruned: u64,
    /// Total times `FencedEpoch` / `UnauthorizedKey` fenced an agent lineage.
    pub lineages_fenced: u64,
}

/// Outcome returned by a single [`CheckpointService::worker_tick`] or
/// [`CheckpointService::worker_tick_with_harvester`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckpointTickReport {
    /// Monotonic tick timestamp in milliseconds.
    pub tick_ms: u64,
    /// Whether the periodic doorbell interval fired on this tick.
    pub doorbell_tick_fired: bool,
    /// Agents injected with `EV_SNAP_DOORBELL` on this tick.
    pub doorbells_sent: Vec<AgentId>,
    /// Agents whose `SnapAck` was acknowledged as `Skipped`.
    pub skipped_acks: Vec<AgentId>,
    /// `(agent_id, hold_id)` pairs revoked during this tick.
    pub revokes_handled: Vec<(AgentId, u64)>,
    /// Checkpoints published to the object store (and enqueued or queued for enqueue retry).
    pub published: Vec<PublishedCheckpoint>,
    /// Checkpoints whose `PinRoots` confirmation succeeded (and base updated).
    pub confirmed_pins: Vec<ConfirmedPin>,
    /// Checkpoints scheduled for retry by `PinBatcher`.
    pub retried_pins: Vec<RetriedPin>,
    /// Terminal pin failures reported by `PinBatcher`.
    pub failed_pins: Vec<FailedPin>,
    /// Per-agent errors isolated so unrelated agents keep progressing.
    pub agent_errors: Vec<(AgentId, CheckpointServiceError)>,
    /// Raw `CK07` tick report (if pinning ran).
    pub pin_report: Option<PinTickReport>,
}

struct PreflightAck {
    volume_id: u64,
    manifest_prefix: String,
    writer_epoch: u64,
    next_seq: u64,
    tenant_dek: crate::volume_crypto::VolumeDek,
}

struct PendingPublish {
    staged: StagedCheckpoint,
    meta: PublishMetadata,
    attempts: u32,
    next_retry_ms: u64,
}

struct ServiceAgentState {
    tenant_id: TenantId,
    lineage_id: LineageId,
    volume_id: u64,
    manifest_prefix: String,
    writer_epoch: u64,
    last_enqueued_seq: Option<u64>,
    fenced: bool,
    doorbell_pending: bool,
    pending_publish: Option<PendingPublish>,
    /// Published checkpoint retained when `PinBatcher::enqueue` fails transiently
    /// so it is never dropped or re-uploaded and `last_enqueued_seq` stays exact.
    pending_enqueue: Option<PublishedCheckpoint>,
}

/// Buffers `EventInjector` calls while an immutable `P0Frame::agent_arena`
/// borrow is active, matching `IO09`'s `DeferredInjector` pattern.
#[derive(Default)]
struct BufferedEventInjector {
    pending: Vec<(u16, u32)>,
}

impl BufferedEventInjector {
    fn drain_into<F: P0Frame>(&mut self, frame: &mut F) -> Vec<(u16, FrameError)> {
        let mut errors = Vec::new();
        for (target, mask) in self.pending.drain(..) {
            if let Err(err) = frame.inject_agent_event(target, mask) {
                errors.push((target, err));
            }
        }
        errors
    }
}

impl EventInjector for BufferedEventInjector {
    fn inject_event(&mut self, target_partition: u16, event_mask: u32) -> Result<(), FrameError> {
        self.pending.push((target_partition, event_mask));
        Ok(())
    }
}

/// Extracts the validated Ed25519 [`InstanceKey`] from Partition 0's [`BootIdentity`].
pub fn attested_instance_key(
    identity: &BootIdentity,
) -> Result<InstanceKey, CheckpointServiceError> {
    Ok(InstanceKey::new(identity.signing_key().public_key())?)
}

/// Verifies that `coord_session` binds the exact same Ed25519 signing public
/// key (`instance_key`) as `identity`.
pub fn verify_coordinator_session_binding(
    identity: &BootIdentity,
    coord_session: &CoordinatorSession,
) -> Result<(), CheckpointServiceError> {
    if !ct_eq(
        identity.signing_key().public_key(),
        coord_session.instance_key().as_bytes(),
    ) {
        return Err(CheckpointServiceError::InstanceKeyMismatch);
    }
    Ok(())
}

/// Returns `true` if `err` represents a transient `ObjectStore` failure safe to
/// retry with the exact same sealed ciphertext bytes.
const fn is_retryable_publisher_error(err: &PublisherError) -> bool {
    matches!(
        err,
        PublisherError::ObjectStore {
            err: ObjectStoreError::IoError | ObjectStoreError::PartialUpload,
            ..
        }
    )
}

/// Partition 0 checkpoint service joining `CK05` [`CheckpointStreamer`], `CK06`
/// [`CheckpointPublisher`], and `CK07` [`PinBatcher`] against a **shared**
/// `VolumeCrypto<TenantDekTable>` (typically owned by [`BlockHarvester<TenantDekTable>`]).
pub struct CheckpointService {
    config: CheckpointServiceConfig,
    expected_instance_key: InstanceKey,
    agents: BTreeMap<AgentId, ServiceAgentState>,
    streamer: CheckpointStreamer,
    publisher: CheckpointPublisher,
    pin_batcher: PinBatcher,
    last_doorbell_ms: Option<u64>,
    publish_cursor: usize,
    metrics: CheckpointServiceMetrics,
}

impl CheckpointService {
    /// Creates a new [`CheckpointService`] anchored to `expected_instance_key`.
    pub fn with_config(
        config: CheckpointServiceConfig,
        expected_instance_key: InstanceKey,
    ) -> Result<Self, CheckpointServiceError> {
        config.validate()?;
        let publisher = CheckpointPublisher::with_config(config.publisher)?;
        let pin_batcher = PinBatcher::with_config(config.pin_batcher)?;
        Ok(Self {
            config,
            expected_instance_key,
            agents: BTreeMap::new(),
            streamer: CheckpointStreamer::new(),
            publisher,
            pin_batcher,
            last_doorbell_ms: None,
            publish_cursor: 0,
            metrics: CheckpointServiceMetrics::default(),
        })
    }

    /// Creates a new [`CheckpointService`] anchored to Partition 0's [`BootIdentity`].
    pub fn from_identity(
        config: CheckpointServiceConfig,
        identity: &BootIdentity,
    ) -> Result<Self, CheckpointServiceError> {
        let instance_key = attested_instance_key(identity)?;
        Self::with_config(config, instance_key)
    }

    /// Returns the service configuration.
    #[must_use]
    pub const fn config(&self) -> &CheckpointServiceConfig {
        &self.config
    }

    /// Returns the attested Ed25519 signing public key (`instance_key`) bound
    /// to this service instance.
    #[must_use]
    pub const fn expected_instance_key(&self) -> &InstanceKey {
        &self.expected_instance_key
    }

    /// Returns cumulative service metrics.
    #[must_use]
    pub const fn metrics(&self) -> &CheckpointServiceMetrics {
        &self.metrics
    }

    /// Borrows the underlying [`CheckpointStreamer`].
    #[must_use]
    pub const fn streamer(&self) -> &CheckpointStreamer {
        &self.streamer
    }

    /// Mutably borrows the underlying [`CheckpointStreamer`].
    pub fn streamer_mut(&mut self) -> &mut CheckpointStreamer {
        &mut self.streamer
    }

    /// Borrows the underlying [`CheckpointPublisher`].
    #[must_use]
    pub const fn publisher(&self) -> &CheckpointPublisher {
        &self.publisher
    }

    /// Mutably borrows the underlying [`CheckpointPublisher`].
    pub fn publisher_mut(&mut self) -> &mut CheckpointPublisher {
        &mut self.publisher
    }

    /// Borrows the underlying [`PinBatcher`].
    #[must_use]
    pub const fn pin_batcher(&self) -> &PinBatcher {
        &self.pin_batcher
    }

    /// Mutably borrows the underlying [`PinBatcher`].
    pub fn pin_batcher_mut(&mut self) -> &mut PinBatcher {
        &mut self.pin_batcher
    }

    /// Returns `true` if `agent_id` is fenced after `FencedEpoch` / `UnauthorizedKey`.
    #[must_use]
    pub fn is_fenced(&self, agent_id: AgentId) -> bool {
        self.agents.get(&agent_id).is_some_and(|s| s.fenced)
    }

    /// Returns whether `agent_id` currently has a deferred publish/release retry.
    #[must_use]
    pub fn has_pending_publish(&self, agent_id: AgentId) -> bool {
        self.agents
            .get(&agent_id)
            .is_some_and(|s| s.pending_publish.is_some())
    }

    /// Returns whether `agent_id` retains a published checkpoint awaiting `PinBatcher::enqueue`.
    #[must_use]
    pub fn has_pending_enqueue(&self, agent_id: AgentId) -> bool {
        self.agents
            .get(&agent_id)
            .is_some_and(|s| s.pending_enqueue.is_some())
    }

    /// Verifies that both the KMS session (`P0KmsV1`) and the Coordinator
    /// session (`P0CoordV1`) bind this service's exact [`BootIdentity`]
    /// signing public key (`instance_key`).
    pub fn verify_key_binding(
        &self,
        kms_session: &KmsSession<'_>,
        coord_session: &CoordinatorSession,
    ) -> Result<(), CheckpointServiceError> {
        let expected = self.expected_instance_key.as_bytes();
        if !ct_eq(kms_session.signing_pubkey(), expected)
            || !ct_eq(coord_session.instance_key().as_bytes(), expected)
        {
            return Err(CheckpointServiceError::InstanceKeyMismatch);
        }
        Ok(())
    }

    /// Verifies `kms_session` matches this service's attested `instance_key`,
    /// then atomically unwraps (or rotates) `envelopes` into the shared
    /// `crypto` [`TenantDekTable`].
    ///
    /// On any tenant `key_id` change (rotation), immediately clears fast-path
    /// bases in both `CheckpointStreamer` and `PinBatcher` and drops any
    /// `pending_publish` / `pending_enqueue` for that tenant's agents so v2
    /// checkpoints never chain incrementally onto v1.
    pub fn install_kms_deks(
        &mut self,
        crypto: &mut VolumeCrypto<TenantDekTable>,
        kms_session: &mut KmsSession<'_>,
        envelopes: &[HpkeDekEnvelope],
        rotate: bool,
    ) -> Result<usize, CheckpointServiceError> {
        if crypto.is_halted() {
            return Err(CheckpointServiceError::TableHalted);
        }
        if !ct_eq(
            kms_session.signing_pubkey(),
            self.expected_instance_key.as_bytes(),
        ) {
            return Err(CheckpointServiceError::InstanceKeyMismatch);
        }

        // Snapshot prior live or evicted key_ids for registered tenants to
        // detect rotations even when the prior key was evicted before rotate.
        let mut prior_key_ids: BTreeMap<String, Option<String>> = BTreeMap::new();
        for state in self.agents.values() {
            let tid = state.tenant_id.as_str();
            if !prior_key_ids.contains_key(tid) {
                let prev = crypto.key_table().last_key_id(tid).map(String::from);
                prior_key_ids.insert(String::from(tid), prev);
            }
        }

        let table = crypto.key_table_mut();
        let count = if rotate {
            kms_session.rotate_into_table(envelopes, table)?
        } else {
            kms_session.unwrap_into_table(envelopes, table)?
        };

        // Any tenant whose active key_id changed (including across eviction)
        // must start a fresh full send under the new DEK and drop pre-rotation
        // pending publishes/enqueues.
        let mut rotated_tenants = BTreeSet::new();
        for (tid, old_key_id) in prior_key_ids {
            let new_key_id = crypto.key_table().last_key_id(&tid);
            if old_key_id.as_deref() != new_key_id && old_key_id.is_some() {
                rotated_tenants.insert(tid);
            }
        }
        if !rotated_tenants.is_empty() {
            let agent_ids: Vec<AgentId> = self
                .agents
                .iter()
                .filter(|(_, s)| rotated_tenants.contains(s.tenant_id.as_str()))
                .map(|(&id, _)| id)
                .collect();
            for agent_id in agent_ids {
                self.reset_agent_base_and_pending(agent_id, true);
            }
        }

        Ok(count)
    }

    /// Evicts and zeroizes the cached DEK for `tenant_id` in the shared
    /// `crypto` table **without** retiring its `key_id` (idle tenant unload;
    /// a fresh valid KMS release with the current key can re-populate it).
    pub fn evict_tenant_dek(
        &mut self,
        crypto: &mut VolumeCrypto<TenantDekTable>,
        tenant_id: &str,
    ) -> bool {
        crypto.key_table_mut().evict_tenant_dek(tenant_id)
    }

    /// Destroys and zeroizes the DEK for `tenant_id` in the shared `crypto`
    /// table, permanently retires its `key_id` in memory, clears affected
    /// agents' bases in both `CheckpointStreamer` and `PinBatcher`, and drops
    /// any `pending_publish` / `pending_enqueue` plus all pending or
    /// already-submitted pins so destroyed tenants never upload or pin stale
    /// checkpoints.
    pub fn remove_tenant_dek(
        &mut self,
        crypto: &mut VolumeCrypto<TenantDekTable>,
        tenant_id: &str,
    ) -> bool {
        let affected: Vec<AgentId> = self
            .agents
            .iter()
            .filter(|(_, s)| s.tenant_id.as_str() == tenant_id)
            .map(|(&id, _)| id)
            .collect();
        for agent_id in affected {
            self.reset_agent_base_and_pending(agent_id, false);
        }
        crypto.key_table_mut().remove_tenant_dek(tenant_id)
    }

    /// Permanently halts the shared `crypto` table, zeroizes every cached DEK,
    /// and clears all pending publishes/enqueues/doorbells in this service.
    pub fn halt_and_zeroize(&mut self, crypto: &mut VolumeCrypto<TenantDekTable>) {
        crypto.halt_and_zeroize();
        for state in self.agents.values_mut() {
            state.pending_publish = None;
            state.pending_enqueue = None;
            state.doorbell_pending = false;
        }
    }

    /// Halts a shared [`BlockHarvester<TenantDekTable>`] and clears all
    /// pending checkpoint service state atomically.
    pub fn halt_harvester_and_zeroize(&mut self, harvester: &mut BlockHarvester<TenantDekTable>) {
        harvester.halt_and_zeroize();
        for state in self.agents.values_mut() {
            state.pending_publish = None;
            state.pending_enqueue = None;
            state.doorbell_pending = false;
        }
    }

    fn clear_stale_incremental_base(&mut self, agent_id: AgentId) {
        if self.pin_batcher.pending_for_agent(agent_id) > 0 {
            // Preserve already-queued pins' base_gen so they can still confirm;
            // only clear the local base record so the next send falls back to full.
            let _ = self.streamer.clear_base_keep_gen(agent_id);
        } else {
            let _ = self.streamer.clear_base_on_rollback(agent_id);
            let _ = self.pin_batcher.clear_base_on_rollback(agent_id);
        }
        self.metrics.base_fallbacks_cleared = self.metrics.base_fallbacks_cleared.saturating_add(1);
    }

    fn reset_agent_base_and_pending(&mut self, agent_id: AgentId, keep_ambiguous: bool) {
        let lineage_id = if let Some(state) = self.agents.get_mut(&agent_id) {
            state.pending_publish = None;
            state.pending_enqueue = None;
            state.lineage_id
        } else {
            return;
        };
        let _ = self.streamer.clear_base_on_rollback(agent_id);
        if keep_ambiguous {
            let _ = self.pin_batcher.clear_base_keeping_ambiguous(agent_id);
        } else {
            let _ = self.pin_batcher.clear_base_on_rollback(agent_id);
        }
        self.metrics.base_fallbacks_cleared = self.metrics.base_fallbacks_cleared.saturating_add(1);
        if let Some(state) = self.agents.get_mut(&agent_id) {
            state.last_enqueued_seq = self.pin_batcher.last_known_seq_for_lineage(lineage_id);
        }
    }

    /// Registers an assigned agent partition with this service and binds its
    /// `volume_id -> tenant_id` inside the shared `crypto` [`TenantDekTable`].
    pub fn register_agent(
        &mut self,
        ctx: &WorkerContext,
        crypto: &mut VolumeCrypto<TenantDekTable>,
        cfg: ServiceAgentConfig,
    ) -> Result<(), CheckpointServiceError> {
        if crypto.is_halted() {
            return Err(CheckpointServiceError::TableHalted);
        }
        cfg.validate()?;
        if !ctx.is_assigned(cfg.agent_id.0) {
            return Err(CheckpointServiceError::AgentNotAssigned(cfg.agent_id.0));
        }
        if self.agents.contains_key(&cfg.agent_id) {
            return Err(CheckpointServiceError::DuplicateAgent(cfg.agent_id));
        }

        let bind_existed_before = !matches!(
            crypto.key_table().get_volume_dek(cfg.volume_id),
            Err(VolumeCryptoError::UnknownVolume { .. })
        );
        crypto
            .key_table_mut()
            .bind_volume(cfg.volume_id, cfg.tenant_id.as_str())?;

        if let Err(err) = self.streamer.register_agent(cfg.stream_config) {
            if !bind_existed_before {
                let _ = crypto.key_table_mut().unbind_volume(cfg.volume_id);
            }
            return Err(CheckpointServiceError::Streamer(err));
        }

        let last_enqueued_seq = self.pin_batcher.last_known_seq_for_lineage(cfg.lineage_id);

        self.agents.insert(
            cfg.agent_id,
            ServiceAgentState {
                tenant_id: cfg.tenant_id,
                lineage_id: cfg.lineage_id,
                volume_id: cfg.volume_id,
                manifest_prefix: cfg.manifest_prefix,
                writer_epoch: cfg.writer_epoch,
                last_enqueued_seq,
                fenced: false,
                doorbell_pending: false,
                pending_publish: None,
                pending_enqueue: None,
            },
        );
        Ok(())
    }

    /// Updates the coordinator writer epoch for `agent_id` (e.g., after `CK08`
    /// `acquire_writer_on_resume` or `fork_from_checkpoint`).
    ///
    /// Rejects `0` (`NoWriterEpoch`) and any non-advancing epoch
    /// (`writer_epoch <= current`, returning `StaleWriterEpoch`). Installing a
    /// strictly higher epoch clears `fenced`.
    pub fn set_writer_epoch(
        &mut self,
        agent_id: AgentId,
        writer_epoch: u64,
    ) -> Result<(), CheckpointServiceError> {
        let lineage_id = {
            let state = self
                .agents
                .get_mut(&agent_id)
                .ok_or(CheckpointServiceError::UnknownAgent(agent_id))?;
            if writer_epoch == 0 {
                return Err(CheckpointServiceError::NoWriterEpoch(agent_id));
            }
            if writer_epoch <= state.writer_epoch {
                return Err(CheckpointServiceError::StaleWriterEpoch {
                    agent_id,
                    current: state.writer_epoch,
                    requested: writer_epoch,
                });
            }
            state.writer_epoch = writer_epoch;
            state.fenced = false;
            if state
                .pending_publish
                .as_ref()
                .is_some_and(|p| p.meta.writer_epoch < writer_epoch)
            {
                state.pending_publish = None;
            }
            if state
                .pending_enqueue
                .as_ref()
                .is_some_and(|p| p.manifest.writer_epoch < writer_epoch)
            {
                state.pending_enqueue = None;
            }
            state.lineage_id
        };
        let _ = self
            .pin_batcher
            .cancel_stale_writer_epoch(agent_id, writer_epoch);
        if let Some(state) = self.agents.get_mut(&agent_id) {
            state.last_enqueued_seq = self.pin_batcher.last_known_seq_for_lineage(lineage_id);
        }
        Ok(())
    }

    /// Seeds the confirmed head for `lineage_id` in [`PinBatcher`] and aligns
    /// matching registered agents' `last_enqueued_seq`.
    pub fn seed_lineage_head(&mut self, lineage_id: LineageId, head: ManifestId, seq: u64) {
        self.pin_batcher.seed_lineage_head(lineage_id, head, seq);
        for state in self.agents.values_mut() {
            if state.lineage_id == lineage_id {
                state.last_enqueued_seq = self.pin_batcher.last_known_seq_for_lineage(lineage_id);
            }
        }
    }

    /// Atomically rebinds `agent_id` inside this service (including both its
    /// internal [`PinBatcher`] and [`CheckpointStreamer`]) to a forked
    /// [`WriterLease`] per §6.5, clearing stale pending publish/enqueue state
    /// and aligning `last_enqueued_seq` to the forked lineage head.
    pub fn rebind_for_fork(
        &mut self,
        lease: &WriterLease,
        agent_id: AgentId,
        base_state: &mut AgentBaseState,
        root_bp: BlkPtr,
    ) -> Result<usize, CheckpointServiceError> {
        let (old_lineage, old_epoch, old_fenced) = {
            let state = self
                .agents
                .get(&agent_id)
                .ok_or(CheckpointServiceError::UnknownAgent(agent_id))?;
            (state.lineage_id, state.writer_epoch, state.fenced)
        };
        let lineage_id = lease.lineage_id();
        let lease_epoch = lease.writer_epoch();
        let same_lineage = old_lineage == lineage_id;

        // Never allow replaying an older lease on the same lineage to lower
        // `writer_epoch` or clear local fencing state.
        if same_lineage && lease_epoch < old_epoch {
            return Err(CheckpointServiceError::StaleWriterEpoch {
                agent_id,
                current: old_epoch,
                requested: lease_epoch,
            });
        }

        // Distinguish an already-bound idempotent retry from an actual branch
        // switch BEFORE calling `writer_epoch::rebind_for_fork` (both can return
        // `Ok(0)`). An idempotent retry MUST preserve `pending_publish`,
        // `pending_enqueue`, `last_enqueued_seq`, and (at equal epoch) `fenced`.
        let already_bound = if same_lineage {
            if let (Some(forked_manifest), Some(forked_seq)) = (lease.head(), lease.head_seq()) {
                let base_bound = base_state.active_lineage() == Some(lineage_id)
                    && base_state.manifest_id() == Some(forked_manifest);
                let batcher_bound = self.pin_batcher.lineage_head(lineage_id)
                    == Some((forked_manifest, forked_seq));
                let streamer_bound = self.streamer.base_state(agent_id).ok().is_some_and(|s| {
                    s.active_lineage() == Some(lineage_id)
                        && s.manifest_id() == Some(forked_manifest)
                }) && self.streamer.base_root_bp(agent_id).ok().flatten()
                    == Some(root_bp);
                base_bound && batcher_bound && streamer_bound
            } else {
                false
            }
        } else {
            false
        };

        let purged = crate::writer_epoch::rebind_for_fork(
            lease,
            agent_id,
            base_state,
            &mut self.pin_batcher,
            &mut self.streamer,
            root_bp,
        )
        .map_err(CheckpointServiceError::WriterEpoch)?;
        let last_seq = self.pin_batcher.last_known_seq_for_lineage(lineage_id);
        if same_lineage && already_bound {
            if lease_epoch > old_epoch {
                self.set_writer_epoch(agent_id, lease_epoch)?;
            } else if let Some(state) = self.agents.get_mut(&agent_id) {
                state.fenced = old_fenced;
            }
        } else if same_lineage {
            if lease_epoch > old_epoch {
                self.set_writer_epoch(agent_id, lease_epoch)?;
            }
            if let Some(state) = self.agents.get_mut(&agent_id) {
                state.fenced = if lease_epoch > old_epoch {
                    false
                } else {
                    old_fenced
                };
                state.pending_publish = None;
                state.pending_enqueue = None;
                state.last_enqueued_seq = self.pin_batcher.last_known_seq_for_lineage(lineage_id);
            }
        } else if let Some(state) = self.agents.get_mut(&agent_id) {
            // Genuinely new fork lineage: allowed to start at epoch 1.
            state.lineage_id = lineage_id;
            state.writer_epoch = lease_epoch;
            state.fenced = false;
            state.pending_publish = None;
            state.pending_enqueue = None;
            state.last_enqueued_seq = last_seq;
        }
        Ok(purged)
    }

    /// Seeds `agent_id`'s fast-path incremental [`BaseRecord`] and sender-local
    /// root [`BlkPtr`] from a verified `CK09` [`RestoreResult`] so the resumed
    /// writer immediately chains incremental checkpoints off the restored head.
    ///
    /// Fails closed without mutating state unless [`PinBatcher`] already knows
    /// a lineage head matching both `restore.target_manifest_id` and
    /// `restore.target_manifest.seq`, and `agent_id` has no pending
    /// publish/enqueue/pin work.
    pub fn seed_base_from_restore(
        &mut self,
        agent_id: AgentId,
        restore: &RestoreResult,
    ) -> Result<(), CheckpointServiceError> {
        let (lineage_id, has_pending_local) = {
            let state = self
                .agents
                .get(&agent_id)
                .ok_or(CheckpointServiceError::UnknownAgent(agent_id))?;
            (
                state.lineage_id,
                state.pending_publish.is_some() || state.pending_enqueue.is_some(),
            )
        };
        if restore.base_record.lineage_id != lineage_id {
            return Err(CheckpointServiceError::Streamer(
                StreamerError::LineageMismatch {
                    expected: lineage_id,
                    actual: restore.base_record.lineage_id,
                },
            ));
        }
        let Some((head, head_seq)) = self.pin_batcher.lineage_head(lineage_id) else {
            return Err(CheckpointServiceError::PinBatcher(
                PinBatcherError::ChainMismatch {
                    lineage_id,
                    expected_base: None,
                    actual_base: Some(restore.target_manifest_id),
                    expected_seq: None,
                    actual_seq: restore.target_manifest.seq,
                },
            ));
        };
        if head != restore.target_manifest_id || head_seq != restore.target_manifest.seq {
            return Err(CheckpointServiceError::PinBatcher(
                PinBatcherError::ChainMismatch {
                    lineage_id,
                    expected_base: Some(head),
                    actual_base: Some(restore.target_manifest_id),
                    expected_seq: Some(head_seq),
                    actual_seq: restore.target_manifest.seq,
                },
            ));
        }
        if has_pending_local || self.pin_batcher.pending_for_agent(agent_id) > 0 {
            return Err(CheckpointServiceError::InvalidConfig(
                "pending checkpoint work must settle before seeding restore base",
            ));
        }
        let root_bp = restore
            .pool
            .last_uberblock()
            .ok_or(CheckpointServiceError::Streamer(StreamerError::BaseRecord(
                BaseRecordError::NoBase,
            )))?
            .root_bp;
        restore
            .base_state
            .check_for_incremental(lineage_id, &root_bp, &root_bp)
            .map_err(|err| CheckpointServiceError::Streamer(StreamerError::BaseRecord(err)))?;
        self.streamer
            .confirm_pin_with_next_gen(
                agent_id,
                restore.target_manifest_id,
                restore.root_logical_blake3,
                restore.local_commit_txg,
                root_bp,
                restore.base_record.lineage_id,
                restore.base_record.next_generation,
            )
            .map_err(CheckpointServiceError::Streamer)
    }

    /// Reconciles `agent_id`'s lineage head from the coordinator and reads the
    /// canonical `head` manifest from `store` so `seq` is exact even for forked
    /// lineages (where `pinned_history.len() - 1` does not match `manifest.seq`).
    pub fn reconcile_lineage(
        &mut self,
        agent_id: AgentId,
        coordinator: &mut dyn Coordinator,
        store: &mut dyn ObjectStore,
    ) -> Result<Option<(ManifestId, u64)>, CheckpointServiceError> {
        let lineage_id = self
            .agents
            .get(&agent_id)
            .ok_or(CheckpointServiceError::UnknownAgent(agent_id))?
            .lineage_id;
        let Some(snapshot) = coordinator.fetch_lineage(lineage_id)? else {
            return Ok(None);
        };
        self.reconcile_lineage_from_snapshot(agent_id, &snapshot, store)
    }

    /// Reconciles `agent_id`'s lineage head from a pre-fetched, epoch-checked
    /// [`LineageSnapshot`] without issuing a second coordinator RPC.
    pub fn reconcile_lineage_from_snapshot(
        &mut self,
        agent_id: AgentId,
        snapshot: &crate::coordinator::LineageSnapshot,
        store: &mut dyn ObjectStore,
    ) -> Result<Option<(ManifestId, u64)>, CheckpointServiceError> {
        let (lineage_id, manifest_prefix) = {
            let state = self
                .agents
                .get(&agent_id)
                .ok_or(CheckpointServiceError::UnknownAgent(agent_id))?;
            (state.lineage_id, state.manifest_prefix.clone())
        };
        let Some(head) = snapshot.head else {
            return Ok(None);
        };
        let key = crate::publisher::manifest_object_key(&manifest_prefix, &head)?;
        let bytes = store.get_object(&key).map_err(|err| {
            CheckpointServiceError::Publisher(PublisherError::ObjectStore {
                phase: crate::publisher::PublishPhase::Manifest,
                err,
            })
        })?;
        // Verify content-addressed ManifestId before decoding or consuming seq
        // (mirrors restore.rs; do NOT require manifest.lineage_id == child because
        // a fork may legitimately reference the parent's manifest).
        let actual_id = ManifestId::from_bytes(*blake3::hash(&bytes).as_bytes());
        if !ct_eq(actual_id.as_bytes(), head.as_bytes()) {
            return Err(CheckpointServiceError::Publisher(
                PublisherError::LocalDigestMismatch {
                    phase: crate::publisher::PublishPhase::Manifest,
                },
            ));
        }
        let manifest = ckpt_types::CheckpointManifest::decode(&bytes)
            .map_err(|err| CheckpointServiceError::Publisher(PublisherError::Manifest(err)))?;
        let seq = manifest.seq;
        self.pin_batcher.seed_lineage_head(lineage_id, head, seq);
        if let Some(state) = self.agents.get_mut(&agent_id) {
            state.last_enqueued_seq = self.pin_batcher.last_known_seq_for_lineage(lineage_id);
        }
        Ok(Some((head, seq)))
    }

    /// Handles a guest restart for `agent_id`, cancelling any in-flight send,
    /// discarding pre-restart pending publishes/enqueues, and calling
    /// [`PinBatcher::handle_guest_restart_keeping_ambiguous`] so ambiguous
    /// already-submitted pins retry by manifest ID instead of blocking the
    /// lineage on `HeadMismatch`.
    pub fn handle_guest_restart(
        &mut self,
        agent_id: AgentId,
        invalidate_base: bool,
    ) -> Result<RestartReport, CheckpointServiceError> {
        let lineage_id = {
            let state = self
                .agents
                .get_mut(&agent_id)
                .ok_or(CheckpointServiceError::UnknownAgent(agent_id))?;
            state.pending_publish = None;
            state.pending_enqueue = None;
            state.doorbell_pending = false;
            state.lineage_id
        };
        let report = self
            .streamer
            .handle_guest_restart(agent_id, invalidate_base)?;
        let _ = self
            .pin_batcher
            .handle_guest_restart_keeping_ambiguous(agent_id, invalidate_base);
        if let Some(state) = self.agents.get_mut(&agent_id) {
            state.last_enqueued_seq = self.pin_batcher.last_known_seq_for_lineage(lineage_id);
        }
        Ok(report)
    }

    /// Injects `EV_SNAP_DOORBELL` for all assigned, registered, unfenced agents
    /// whose tenant DEK is currently live and that have no deferred publish or
    /// enqueue retry.
    pub fn inject_doorbells<F: P0Frame>(
        &mut self,
        ctx: &mut WorkerContext,
        frame: &mut F,
        crypto: &VolumeCrypto<TenantDekTable>,
    ) -> Result<Vec<AgentId>, CheckpointServiceError> {
        if crypto.is_halted() {
            return Err(CheckpointServiceError::Crypto(
                VolumeCryptoError::CryptoHalted,
            ));
        }
        let ids: Vec<AgentId> = self
            .agents
            .keys()
            .copied()
            .filter(|id| ctx.is_assigned(id.0))
            .collect();
        let mut injected = Vec::new();
        for agent_id in ids {
            let (volume_id, blocked) = {
                let s = &self.agents[&agent_id];
                (
                    s.volume_id,
                    s.fenced || s.pending_publish.is_some() || s.pending_enqueue.is_some(),
                )
            };
            if blocked {
                continue;
            }
            match crypto.key_table().get_volume_dek(volume_id) {
                Ok(_) => {}
                Err(VolumeCryptoError::CryptoHalted) => {
                    return Err(CheckpointServiceError::Crypto(
                        VolumeCryptoError::CryptoHalted,
                    ));
                }
                Err(_) => continue,
            }
            match frame.inject_agent_event(agent_id.0, EV_SNAP_DOORBELL) {
                Ok(()) => {
                    if let Some(s) = self.agents.get_mut(&agent_id) {
                        s.doorbell_pending = false;
                    }
                    ctx.record_doorbell();
                    self.metrics.doorbells_injected =
                        self.metrics.doorbells_injected.saturating_add(1);
                    injected.push(agent_id);
                }
                Err(_) => {
                    if let Some(s) = self.agents.get_mut(&agent_id) {
                        s.doorbell_pending = true;
                    }
                    self.metrics.doorbell_failures =
                        self.metrics.doorbell_failures.saturating_add(1);
                }
            }
        }
        Ok(injected)
    }

    /// Runs one complete Partition 0 checkpoint service tick using a caller-supplied
    /// `crypto` table and `open_backing` reader opener.
    #[allow(clippy::too_many_arguments)]
    pub fn worker_tick<F, R, Open, E>(
        &mut self,
        ctx: &mut WorkerContext,
        frame: &mut F,
        crypto: &mut VolumeCrypto<TenantDekTable>,
        mut open_backing: Open,
        store: &mut dyn ObjectStore,
        coordinator: &mut dyn Coordinator,
        coord_session: &CoordinatorSession,
        rng: &mut E,
        now_ms: u64,
    ) -> Result<CheckpointTickReport, CheckpointServiceError>
    where
        F: P0Frame,
        R: VolumeBlockReader,
        Open: FnMut(AgentId) -> Result<R, BlockIoError>,
        E: EntropySource + ?Sized,
    {
        if crypto.is_halted() {
            return Err(CheckpointServiceError::Crypto(
                VolumeCryptoError::CryptoHalted,
            ));
        }
        self.check_tick_key_binding(coord_session)?;

        let mut report = CheckpointTickReport {
            tick_ms: now_ms,
            ..CheckpointTickReport::default()
        };
        let agent_ids: Vec<AgentId> = self
            .agents
            .keys()
            .copied()
            .filter(|id| ctx.is_assigned(id.0))
            .collect();

        // 1. Retry deferred releases, latched doorbells, pending enqueues, and
        //    fair-scheduled pending publishes.
        let mut publishes_this_tick = 0usize;
        self.retry_all_pending(
            &agent_ids,
            frame,
            crypto,
            store,
            now_ms,
            &mut publishes_this_tick,
            &mut report,
        );

        // 2. Periodic doorbell injection.
        if self.is_doorbell_due(now_ms) {
            report.doorbell_tick_fired = true;
            self.last_doorbell_ms = Some(now_ms);
            report.doorbells_sent = self.inject_doorbells(ctx, frame, crypto)?;
        }

        // 3. Drain P0_EV_SNAP_ACK notices strictly as wake hints (never out-of-order consume).
        let _woken = self.drain_notice_hints(ctx, frame, &mut report)?;

        // 4. Drain SNAP_CTRL_G2P_RING strictly once in FIFO order per assigned agent.
        for agent_id in agent_ids {
            let (events_res, mut deferred) = {
                let Some(arena) = frame.agent_arena(agent_id.0) else {
                    self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                    report
                        .agent_errors
                        .push((agent_id, CheckpointServiceError::MissingArena(agent_id)));
                    continue;
                };
                let mut inj = BufferedEventInjector::default();
                let ev = self
                    .streamer
                    .poll_g2p_ring_releasing_rejected(agent_id, arena, &mut inj);
                (ev, inj)
            };
            self.drain_deferred_events(agent_id, &mut deferred, frame, &mut report);

            let events = match events_res {
                Ok(ev) => ev,
                Err(err) => {
                    self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                    report
                        .agent_errors
                        .push((agent_id, CheckpointServiceError::Streamer(err)));
                    continue;
                }
            };
            for event in events {
                match event {
                    G2pEvent::Ack(ack) => {
                        self.handle_ack_with_frame(
                            agent_id,
                            &ack,
                            frame,
                            crypto,
                            &mut open_backing,
                            store,
                            rng,
                            now_ms,
                            &mut publishes_this_tick,
                            &mut report,
                        )?;
                    }
                    G2pEvent::Revoke { hold_id, .. } => {
                        self.metrics.revokes_handled =
                            self.metrics.revokes_handled.saturating_add(1);
                        report.revokes_handled.push((agent_id, hold_id));
                    }
                    G2pEvent::RejectedSlot(err) => {
                        self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                        report
                            .agent_errors
                            .push((agent_id, CheckpointServiceError::Streamer(err)));
                    }
                }
            }
        }

        // 5. Batched coordinator pinning + base sync + publisher pruning.
        self.run_pin_phase(
            ctx,
            coordinator,
            coord_session,
            Some(store),
            now_ms,
            &mut report,
        );
        Ok(report)
    }

    /// Runs one complete Partition 0 checkpoint service tick reading 4 KiB
    /// encrypted volume blocks directly through `harvester`'s `VolumeTable`,
    /// `UpstreamBlkDriver`, `P0Frame` bounce-I/O ring, and **shared**
    /// `VolumeCrypto<TenantDekTable>`.
    #[allow(clippy::too_many_arguments)]
    pub fn worker_tick_with_harvester<F, A, CloneArena, Drive, E>(
        &mut self,
        ctx: &mut WorkerContext,
        frame: &mut F,
        harvester: &mut BlockHarvester<TenantDekTable>,
        clone_arena: CloneArena,
        mut drive_bounce: Drive,
        max_read_polls: usize,
        store: &mut dyn ObjectStore,
        coordinator: &mut dyn Coordinator,
        coord_session: &CoordinatorSession,
        rng: &mut E,
        now_ms: u64,
    ) -> Result<CheckpointTickReport, CheckpointServiceError>
    where
        F: P0Frame,
        A: UntypedSliceOps,
        CloneArena: Fn(&F, u16) -> Option<A>,
        Drive: FnMut(&mut F),
        E: EntropySource + ?Sized,
    {
        if harvester.is_halted() {
            return Err(CheckpointServiceError::Crypto(
                VolumeCryptoError::CryptoHalted,
            ));
        }
        self.check_tick_key_binding(coord_session)?;

        let mut report = CheckpointTickReport {
            tick_ms: now_ms,
            ..CheckpointTickReport::default()
        };
        let agent_ids: Vec<AgentId> = self
            .agents
            .keys()
            .copied()
            .filter(|id| ctx.is_assigned(id.0))
            .collect();

        // 1. Retry pending releases, doorbells, enqueues, and publishes.
        let mut publishes_this_tick = 0usize;
        self.retry_all_pending(
            &agent_ids,
            frame,
            harvester.crypto(),
            store,
            now_ms,
            &mut publishes_this_tick,
            &mut report,
        );

        // 2. Periodic doorbell injection.
        if self.is_doorbell_due(now_ms) {
            report.doorbell_tick_fired = true;
            self.last_doorbell_ms = Some(now_ms);
            report.doorbells_sent = self.inject_doorbells(ctx, frame, harvester.crypto())?;
        }

        // 3. Drain wake hints only.
        let _woken = self.drain_notice_hints(ctx, frame, &mut report)?;

        // 4. Drain G2P ring strictly FIFO per assigned agent using cloned arena handles
        //    so HarvesterVolumeReader can mutably borrow `frame` for bounce I/O.
        for agent_id in agent_ids {
            let Some(arena) = clone_arena(frame, agent_id.0) else {
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::MissingArena(agent_id)));
                continue;
            };
            let mut deferred = BufferedEventInjector::default();
            let events_res =
                self.streamer
                    .poll_g2p_ring_releasing_rejected(agent_id, &arena, &mut deferred);
            self.drain_deferred_events(agent_id, &mut deferred, frame, &mut report);

            let events = match events_res {
                Ok(ev) => ev,
                Err(err) => {
                    self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                    report
                        .agent_errors
                        .push((agent_id, CheckpointServiceError::Streamer(err)));
                    continue;
                }
            };
            for event in events {
                match event {
                    G2pEvent::Ack(ack) => {
                        self.handle_ack_with_harvester(
                            agent_id,
                            &ack,
                            &arena,
                            frame,
                            harvester,
                            &mut drive_bounce,
                            max_read_polls,
                            store,
                            rng,
                            now_ms,
                            &mut publishes_this_tick,
                            &mut report,
                        )?;
                    }
                    G2pEvent::Revoke { hold_id, .. } => {
                        self.metrics.revokes_handled =
                            self.metrics.revokes_handled.saturating_add(1);
                        report.revokes_handled.push((agent_id, hold_id));
                    }
                    G2pEvent::RejectedSlot(err) => {
                        self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                        report
                            .agent_errors
                            .push((agent_id, CheckpointServiceError::Streamer(err)));
                    }
                }
            }
        }

        // 5. Batched coordinator pinning + base sync + publisher pruning.
        self.run_pin_phase(
            ctx,
            coordinator,
            coord_session,
            Some(store),
            now_ms,
            &mut report,
        );
        Ok(report)
    }

    fn check_tick_key_binding(
        &self,
        coord_session: &CoordinatorSession,
    ) -> Result<(), CheckpointServiceError> {
        if self.config.verify_bound_key_on_tick
            && !ct_eq(
                coord_session.instance_key().as_bytes(),
                self.expected_instance_key.as_bytes(),
            )
        {
            return Err(CheckpointServiceError::InstanceKeyMismatch);
        }
        Ok(())
    }

    fn is_doorbell_due(&self, now_ms: u64) -> bool {
        match self.last_doorbell_ms {
            None => true,
            Some(last_ms) => {
                is_time_reached(now_ms, last_ms.wrapping_add(self.config.tick_interval_ms))
            }
        }
    }

    fn drain_notice_hints<F: P0Frame>(
        &mut self,
        ctx: &WorkerContext,
        frame: &mut F,
        report: &mut CheckpointTickReport,
    ) -> Result<BTreeSet<AgentId>, CheckpointServiceError> {
        let mut notices = vec![
            SnapCommitAckNotice {
                partition_id: 0,
                reserved: 0,
                ack_dma_off: 0,
            };
            self.config.max_ack_notices_per_tick
        ];
        let notice_count = frame.poll_snap_commit_acks(&mut notices)? as usize;
        let mut woken = BTreeSet::new();
        for notice in notices.iter().take(notice_count) {
            let agent_id = AgentId(notice.partition_id);
            if !ctx.is_assigned(agent_id.0) || !self.agents.contains_key(&agent_id) {
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report.agent_errors.push((
                    agent_id,
                    CheckpointServiceError::AgentNotAssigned(agent_id.0),
                ));
                continue;
            }
            woken.insert(agent_id);
        }
        Ok(woken)
    }

    fn drain_deferred_events<F: P0Frame>(
        &mut self,
        agent_id: AgentId,
        deferred: &mut BufferedEventInjector,
        frame: &mut F,
        report: &mut CheckpointTickReport,
    ) -> bool {
        let inj_errors = deferred.drain_into(frame);
        let ok = inj_errors.is_empty();
        if !ok {
            if let Some(s) = self.agents.get_mut(&agent_id) {
                s.doorbell_pending = true;
            }
            for (_, err) in inj_errors {
                self.metrics.doorbell_failures = self.metrics.doorbell_failures.saturating_add(1);
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::Frame(err)));
            }
        }
        ok
    }

    #[allow(clippy::too_many_arguments)]
    fn retry_all_pending<F: P0Frame>(
        &mut self,
        agent_ids: &[AgentId],
        frame: &mut F,
        crypto: &VolumeCrypto<TenantDekTable>,
        store: &mut dyn ObjectStore,
        now_ms: u64,
        publishes_this_tick: &mut usize,
        report: &mut CheckpointTickReport,
    ) {
        if agent_ids.is_empty() {
            return;
        }
        let start = self.publish_cursor % agent_ids.len();
        let mut next_cursor = start;
        for offset in 0..agent_ids.len() {
            let idx = (start + offset) % agent_ids.len();
            let agent_id = agent_ids[idx];
            let has_pending_releases = self
                .streamer
                .pending_release_count(agent_id)
                .is_ok_and(|c| c > 0);
            let needs_retry = has_pending_releases
                || self.agents.get(&agent_id).is_some_and(|s| {
                    s.pending_publish.is_some() || s.pending_enqueue.is_some() || s.doorbell_pending
                });
            if !needs_retry {
                continue;
            }
            match self.retry_pending_with_frame(
                agent_id,
                frame,
                crypto,
                store,
                now_ms,
                publishes_this_tick,
            ) {
                Ok(Some(published)) => {
                    report.published.push(published);
                    next_cursor = (idx + 1) % agent_ids.len();
                }
                Ok(None) => {}
                Err(err) => {
                    self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                    report.agent_errors.push((agent_id, err));
                }
            }
        }
        self.publish_cursor = next_cursor;
    }

    fn run_pin_phase(
        &mut self,
        ctx: &mut WorkerContext,
        coordinator: &mut dyn Coordinator,
        coord_session: &CoordinatorSession,
        store: Option<&mut dyn ObjectStore>,
        now_ms: u64,
        report: &mut CheckpointTickReport,
    ) {
        let pin_report = self.pin_batcher.tick(coordinator, coord_session, now_ms);
        for confirmed in &pin_report.confirmed {
            if let Err(err) = PinBatcher::apply_confirmed_to_streamer(&mut self.streamer, confirmed)
            {
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report.agent_errors.push((
                    confirmed.identity.agent_id,
                    CheckpointServiceError::PinBatcher(err),
                ));
            }
            self.metrics.pins_confirmed = self.metrics.pins_confirmed.saturating_add(1);
            report.confirmed_pins.push(confirmed.clone());
        }
        if !pin_report.confirmed.is_empty() {
            let pruned = self
                .publisher
                .prune_confirmed_keys(self.config.max_tracked_publisher_keys);
            self.metrics.publisher_keys_pruned = self
                .metrics
                .publisher_keys_pruned
                .saturating_add(pruned as u64);
        }
        for retried in &pin_report.retried {
            self.metrics.pins_retried = self.metrics.pins_retried.saturating_add(1);
            report.retried_pins.push(retried.clone());
        }
        let mut head_mismatch_agents: Vec<AgentId> = Vec::new();
        for failed in &pin_report.failed {
            self.metrics.pins_failed = self.metrics.pins_failed.saturating_add(1);
            let agent_id = failed.identity.agent_id;
            if matches!(failed.reason, PinTerminalReason::HeadMismatch { .. })
                && !head_mismatch_agents.contains(&agent_id)
            {
                head_mismatch_agents.push(agent_id);
            }
            let should_fence = match failed.reason {
                PinTerminalReason::FencedEpoch { current_epoch } => self
                    .agents
                    .get(&agent_id)
                    .is_some_and(|s| current_epoch > s.writer_epoch),
                PinTerminalReason::UnauthorizedKey => self
                    .agents
                    .get(&agent_id)
                    .is_some_and(|s| failed.writer_epoch >= s.writer_epoch),
                _ => false,
            };
            if should_fence {
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    if !state.fenced {
                        state.fenced = true;
                        self.metrics.lineages_fenced =
                            self.metrics.lineages_fenced.saturating_add(1);
                    }
                    state.pending_publish = None;
                    state.pending_enqueue = None;
                }
            }
            if let Some(state) = self.agents.get_mut(&agent_id) {
                state.last_enqueued_seq = self
                    .pin_batcher
                    .last_known_seq_for_lineage(state.lineage_id);
            }
            report.failed_pins.push(failed.clone());
        }
        if let Some(store) = store {
            for agent_id in head_mismatch_agents {
                let Some((lineage_id, local_epoch, is_fenced)) = self
                    .agents
                    .get(&agent_id)
                    .map(|s| (s.lineage_id, s.writer_epoch, s.fenced))
                else {
                    continue;
                };
                // Only auto-reconcile unfenced agents to avoid masking epoch fences.
                if is_fenced {
                    continue;
                }
                // Check coordinator writer_epoch first: if another writer holds a
                // higher epoch, fence this agent instead of reconciling over it (§6.5).
                let snapshot = match coordinator.fetch_lineage(lineage_id) {
                    Ok(Some(snap)) => snap,
                    Ok(None) => continue,
                    Err(err) => {
                        self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                        report
                            .agent_errors
                            .push((agent_id, CheckpointServiceError::Coordinator(err)));
                        continue;
                    }
                };
                let coord_epoch = snapshot.writer_epoch;
                if coord_epoch > local_epoch {
                    if let Some(state) = self.agents.get_mut(&agent_id) {
                        state.fenced = true;
                        state.pending_publish = None;
                        state.pending_enqueue = None;
                    }
                    self.metrics.lineages_fenced = self.metrics.lineages_fenced.saturating_add(1);
                    continue;
                }
                if coord_epoch != local_epoch {
                    continue;
                }
                self.clear_stale_incremental_base(agent_id);
                if let Err(err) = self.reconcile_lineage_from_snapshot(agent_id, &snapshot, store) {
                    self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                    report.agent_errors.push((agent_id, err));
                }
            }
        }
        report.pin_report = Some(pin_report);

        ctx.record_checkpoint_tick();
        self.metrics.ticks = self.metrics.ticks.saturating_add(1);
    }

    fn try_enqueue_published(
        &mut self,
        agent_id: AgentId,
        published: PublishedCheckpoint,
    ) -> Result<Option<PublishedCheckpoint>, CheckpointServiceError> {
        let seq = published.manifest.seq;
        match self.pin_batcher.enqueue(&published) {
            Ok(
                EnqueueOutcome::Queued
                | EnqueueOutcome::AlreadyQueued
                | EnqueueOutcome::AlreadyConfirmed,
            ) => {
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.last_enqueued_seq = Some(seq);
                    state.pending_enqueue = None;
                }
                Ok(Some(published))
            }
            Err(
                err @ (PinBatcherError::QueueFull { .. } | PinBatcherError::AgentQueueFull { .. }),
            ) => {
                // Transient queue saturation: keep exact PublishedCheckpoint so
                // subsequent ticks retry without re-uploading or reusing seq.
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.pending_enqueue = Some(published);
                }
                self.metrics.enqueue_retries_deferred =
                    self.metrics.enqueue_retries_deferred.saturating_add(1);
                Err(CheckpointServiceError::PinBatcher(err))
            }
            Err(err) => {
                // Permanent enqueue rejection (e.g., ChainMismatch): drop
                // pending_enqueue, clear the stale incremental base, and sync
                // seq so the next checkpoint falls back cleanly to a full send.
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.pending_enqueue = None;
                }
                self.clear_stale_incremental_base(agent_id);
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.last_enqueued_seq = self
                        .pin_batcher
                        .last_known_seq_for_lineage(state.lineage_id);
                }
                Err(CheckpointServiceError::PinBatcher(err))
            }
        }
    }

    fn next_publish_backoff_ms(&self, attempts: u32) -> u64 {
        let shift = attempts.saturating_sub(1).min(63);
        self.config
            .publish_initial_backoff_ms
            .saturating_mul(1u64 << shift)
            .min(self.config.publish_max_backoff_ms)
    }

    fn forget_pending_publish_keys(&mut self, pending: &PendingPublish) {
        let mut keys: Vec<String> = pending
            .staged
            .packs
            .iter()
            .map(|p| p.object_ref.key.clone())
            .collect();
        keys.push(pending.staged.index_ref.key.clone());
        let pruned = self.publisher.forget_abandoned_keys(&keys);
        self.metrics.publisher_keys_pruned = self
            .metrics
            .publisher_keys_pruned
            .saturating_add(pruned as u64);
    }

    fn record_publish_failure(
        &mut self,
        agent_id: AgentId,
        mut pending: PendingPublish,
        err: PublisherError,
        now_ms: u64,
    ) -> CheckpointServiceError {
        if !is_retryable_publisher_error(&err) {
            self.forget_pending_publish_keys(&pending);
            return CheckpointServiceError::Publisher(err);
        }
        pending.attempts = pending.attempts.saturating_add(1);
        if pending.attempts >= self.config.max_publish_retries {
            self.forget_pending_publish_keys(&pending);
            self.metrics.publish_retries_exhausted =
                self.metrics.publish_retries_exhausted.saturating_add(1);
            return CheckpointServiceError::PublishRetryExhausted {
                agent_id,
                attempts: pending.attempts,
                last_error: err,
            };
        }
        let backoff = self.next_publish_backoff_ms(pending.attempts);
        pending.next_retry_ms = now_ms.wrapping_add(backoff);
        if let Some(state) = self.agents.get_mut(&agent_id) {
            state.pending_publish = Some(pending);
        }
        self.metrics.publish_retries_deferred =
            self.metrics.publish_retries_deferred.saturating_add(1);
        CheckpointServiceError::Publisher(err)
    }

    fn preflight_ack(
        &mut self,
        agent_id: AgentId,
        ack: &ValidatedSnapAck,
        crypto: &VolumeCrypto<TenantDekTable>,
    ) -> Result<Option<PreflightAck>, (Option<CheckpointServiceError>, bool)> {
        if crypto.is_halted() {
            return Err((
                Some(CheckpointServiceError::Crypto(
                    VolumeCryptoError::CryptoHalted,
                )),
                false,
            ));
        }
        if ack.is_skipped() {
            self.metrics.acks_skipped = self.metrics.acks_skipped.saturating_add(1);
            return Ok(None);
        }
        let (tenant_id, volume_id, manifest_prefix, writer_epoch, next_seq, blocked) = {
            let Some(state) = self.agents.get(&agent_id) else {
                return Err((Some(CheckpointServiceError::UnknownAgent(agent_id)), false));
            };
            if state.fenced {
                return Err((Some(CheckpointServiceError::Fenced(agent_id)), true));
            }
            if state.writer_epoch == 0 {
                return Err((Some(CheckpointServiceError::NoWriterEpoch(agent_id)), true));
            }
            let Some(next_seq) = state
                .last_enqueued_seq
                .map_or(Some(0), |s| s.checked_add(1))
            else {
                return Err((Some(CheckpointServiceError::SeqOverflow(agent_id)), true));
            };
            (
                state.tenant_id.clone(),
                state.volume_id,
                state.manifest_prefix.clone(),
                state.writer_epoch,
                next_seq,
                state.pending_publish.is_some() || state.pending_enqueue.is_some(),
            )
        };
        if blocked {
            return Err((
                Some(CheckpointServiceError::InvalidConfig(
                    "agent has pending publish or enqueue retry",
                )),
                true,
            ));
        }

        let tenant_dek = match crypto.key_table().get_tenant_dek(tenant_id.as_str()) {
            Ok(dek) => dek,
            Err(KmsClientError::TableHalted) => {
                return Err((
                    Some(CheckpointServiceError::Crypto(
                        VolumeCryptoError::CryptoHalted,
                    )),
                    false,
                ));
            }
            Err(err) => {
                return Err((Some(CheckpointServiceError::Kms(err)), true));
            }
        };
        Ok(Some(PreflightAck {
            volume_id,
            manifest_prefix,
            writer_epoch,
            next_seq,
            tenant_dek,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_ack_with_frame<F, R, Open, E>(
        &mut self,
        agent_id: AgentId,
        ack: &ValidatedSnapAck,
        frame: &mut F,
        crypto: &VolumeCrypto<TenantDekTable>,
        open_backing: &mut Open,
        store: &mut dyn ObjectStore,
        rng: &mut E,
        now_ms: u64,
        publishes_this_tick: &mut usize,
        report: &mut CheckpointTickReport,
    ) -> Result<(), CheckpointServiceError>
    where
        F: P0Frame,
        R: VolumeBlockReader,
        Open: FnMut(AgentId) -> Result<R, BlockIoError>,
        E: EntropySource + ?Sized,
    {
        let PreflightAck {
            volume_id,
            manifest_prefix,
            writer_epoch,
            next_seq,
            tenant_dek,
        } = match self.preflight_ack(agent_id, ack, crypto) {
            Ok(Some(v)) => v,
            Ok(None) => {
                report.skipped_acks.push(agent_id);
                return Ok(());
            }
            Err((Some(CheckpointServiceError::Crypto(VolumeCryptoError::CryptoHalted)), false)) => {
                return Err(CheckpointServiceError::Crypto(
                    VolumeCryptoError::CryptoHalted,
                ));
            }
            Err((err_opt, release_hold)) => {
                if let Some(err) = err_opt {
                    self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                    report.agent_errors.push((agent_id, err));
                }
                if release_hold {
                    self.cancel_ack_with_frame(agent_id, ack, frame, report);
                }
                return Ok(());
            }
        };

        let backing = match open_backing(agent_id) {
            Ok(b) => b,
            Err(err) => {
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::BackingRead(err)));
                self.cancel_ack_with_frame(agent_id, ack, frame, report);
                return Ok(());
            }
        };

        let was_incremental = ack
            .root_bp()
            .and_then(|bp| {
                self.streamer
                    .choose_send_mode(agent_id, ack.lineage_id(), bp)
                    .ok()
            })
            .is_some_and(|(m, _)| matches!(m, SendMode::Incremental { .. }));

        let mut deferred = BufferedEventInjector::default();
        let stage_res = {
            let Some(arena) = frame.agent_arena(agent_id.0) else {
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::MissingArena(agent_id)));
                return Ok(());
            };
            let reader = EncryptedVolumeReader::new(backing, crypto, volume_id);
            self.streamer.stream_committed_ack(
                agent_id,
                ack,
                arena,
                reader,
                tenant_dek.as_bytes(),
                rng,
                &mut deferred,
                || None,
            )
        };
        let doorbell_ok = self.drain_deferred_events(agent_id, &mut deferred, frame, report);
        if crypto.is_halted() {
            return Err(CheckpointServiceError::Crypto(
                VolumeCryptoError::CryptoHalted,
            ));
        }

        let mut staged = match stage_res {
            Ok(s) => {
                if was_incremental && matches!(s.mode, SendMode::Full) {
                    self.metrics.base_fallbacks_cleared =
                        self.metrics.base_fallbacks_cleared.saturating_add(1);
                }
                self.metrics.checkpoints_staged = self.metrics.checkpoints_staged.saturating_add(1);
                s
            }
            Err(err) => {
                if was_incremental && matches!(err, StreamerError::SendFailed) {
                    // Evicted/corrupted unheld base: clear stale base in both
                    // streamer and PinBatcher so next checkpoint falls back to full.
                    self.clear_stale_incremental_base(agent_id);
                }
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::Streamer(err)));
                return Ok(());
            }
        };

        if !doorbell_ok {
            staged.release_posted = false;
        }
        self.finish_staged_publish(
            agent_id,
            staged,
            next_seq,
            writer_epoch,
            manifest_prefix,
            store,
            now_ms,
            publishes_this_tick,
            report,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_ack_with_harvester<F, A, Drive, E>(
        &mut self,
        agent_id: AgentId,
        ack: &ValidatedSnapAck,
        arena: &A,
        frame: &mut F,
        harvester: &mut BlockHarvester<TenantDekTable>,
        drive_bounce: &mut Drive,
        max_read_polls: usize,
        store: &mut dyn ObjectStore,
        rng: &mut E,
        now_ms: u64,
        publishes_this_tick: &mut usize,
        report: &mut CheckpointTickReport,
    ) -> Result<(), CheckpointServiceError>
    where
        F: P0Frame,
        A: UntypedSliceOps,
        Drive: FnMut(&mut F),
        E: EntropySource + ?Sized,
    {
        let PreflightAck {
            volume_id: _,
            manifest_prefix,
            writer_epoch,
            next_seq,
            tenant_dek,
        } = match self.preflight_ack(agent_id, ack, harvester.crypto()) {
            Ok(Some(v)) => v,
            Ok(None) => {
                report.skipped_acks.push(agent_id);
                return Ok(());
            }
            Err((Some(CheckpointServiceError::Crypto(VolumeCryptoError::CryptoHalted)), false)) => {
                return Err(CheckpointServiceError::Crypto(
                    VolumeCryptoError::CryptoHalted,
                ));
            }
            Err((err_opt, release_hold)) => {
                if let Some(err) = err_opt {
                    self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                    report.agent_errors.push((agent_id, err));
                }
                if release_hold {
                    let mut deferred = BufferedEventInjector::default();
                    let _ =
                        self.streamer
                            .release_ack_with_error(agent_id, ack, arena, &mut deferred);
                    self.drain_deferred_events(agent_id, &mut deferred, frame, report);
                }
                return Ok(());
            }
        };

        let was_incremental = ack
            .root_bp()
            .and_then(|bp| {
                self.streamer
                    .choose_send_mode(agent_id, ack.lineage_id(), bp)
                    .ok()
            })
            .is_some_and(|(m, _)| matches!(m, SendMode::Incremental { .. }));

        let reader = match HarvesterVolumeReader::new(
            harvester,
            frame,
            agent_id.0,
            max_read_polls,
            drive_bounce,
        ) {
            Ok(r) => r,
            Err(err) => {
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::Harvester(err)));
                let mut deferred = BufferedEventInjector::default();
                let _ = self
                    .streamer
                    .release_ack_with_error(agent_id, ack, arena, &mut deferred);
                self.drain_deferred_events(agent_id, &mut deferred, frame, report);
                return Ok(());
            }
        };

        let mut deferred = BufferedEventInjector::default();
        let stage_res = self.streamer.stream_committed_ack(
            agent_id,
            ack,
            arena,
            reader,
            tenant_dek.as_bytes(),
            rng,
            &mut deferred,
            || None,
        );
        let doorbell_ok = self.drain_deferred_events(agent_id, &mut deferred, frame, report);
        if harvester.is_halted() {
            return Err(CheckpointServiceError::Crypto(
                VolumeCryptoError::CryptoHalted,
            ));
        }

        let mut staged = match stage_res {
            Ok(s) => {
                if was_incremental && matches!(s.mode, SendMode::Full) {
                    self.metrics.base_fallbacks_cleared =
                        self.metrics.base_fallbacks_cleared.saturating_add(1);
                }
                self.metrics.checkpoints_staged = self.metrics.checkpoints_staged.saturating_add(1);
                s
            }
            Err(err) => {
                if was_incremental && matches!(err, StreamerError::SendFailed) {
                    self.clear_stale_incremental_base(agent_id);
                }
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::Streamer(err)));
                return Ok(());
            }
        };

        if !doorbell_ok {
            staged.release_posted = false;
        }
        self.finish_staged_publish(
            agent_id,
            staged,
            next_seq,
            writer_epoch,
            manifest_prefix,
            store,
            now_ms,
            publishes_this_tick,
            report,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_staged_publish(
        &mut self,
        agent_id: AgentId,
        staged: StagedCheckpoint,
        next_seq: u64,
        writer_epoch: u64,
        manifest_prefix: String,
        store: &mut dyn ObjectStore,
        now_ms: u64,
        publishes_this_tick: &mut usize,
        report: &mut CheckpointTickReport,
    ) -> Result<(), CheckpointServiceError> {
        let meta = PublishMetadata::new(next_seq, writer_epoch, manifest_prefix)?;
        let pending = PendingPublish {
            staged,
            meta,
            attempts: 0,
            next_retry_ms: now_ms,
        };
        if !pending.staged.release_posted
            || *publishes_this_tick >= self.config.max_publishes_per_tick
        {
            if let Some(state) = self.agents.get_mut(&agent_id) {
                state.pending_publish = Some(pending);
            }
            self.metrics.publish_retries_deferred =
                self.metrics.publish_retries_deferred.saturating_add(1);
            return Ok(());
        }

        *publishes_this_tick += 1;
        match self
            .publisher
            .publish_staged(store, &pending.staged, &pending.meta)
        {
            Ok(published) => {
                self.metrics.checkpoints_published =
                    self.metrics.checkpoints_published.saturating_add(1);
                match self.try_enqueue_published(agent_id, published) {
                    Ok(Some(p)) => report.published.push(p),
                    Ok(None) => {}
                    Err(err) => {
                        self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                        report.agent_errors.push((agent_id, err));
                    }
                }
            }
            Err(err) => {
                let recorded = self.record_publish_failure(agent_id, pending, err, now_ms);
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report.agent_errors.push((agent_id, recorded));
            }
        }
        Ok(())
    }

    fn cancel_ack_with_frame<F: P0Frame>(
        &mut self,
        agent_id: AgentId,
        ack: &ValidatedSnapAck,
        frame: &mut F,
        report: &mut CheckpointTickReport,
    ) {
        let mut deferred = BufferedEventInjector::default();
        let res = {
            let Some(arena) = frame.agent_arena(agent_id.0) else {
                return;
            };
            self.streamer
                .release_ack_with_error(agent_id, ack, arena, &mut deferred)
        };
        let _ = self.drain_deferred_events(agent_id, &mut deferred, frame, report);
        if let Err(err) = res {
            report
                .agent_errors
                .push((agent_id, CheckpointServiceError::Streamer(err)));
        }
    }

    fn retry_pending_with_frame<F: P0Frame>(
        &mut self,
        agent_id: AgentId,
        frame: &mut F,
        crypto: &VolumeCrypto<TenantDekTable>,
        store: &mut dyn ObjectStore,
        now_ms: u64,
        publishes_this_tick: &mut usize,
    ) -> Result<Option<PublishedCheckpoint>, CheckpointServiceError> {
        // 1. Always retry queued P2G releases even when no publish is pending (Fable P2-1).
        if self
            .streamer
            .pending_release_count(agent_id)
            .is_ok_and(|c| c > 0)
        {
            let mut deferred = BufferedEventInjector::default();
            let flush_res = {
                let Some(arena) = frame.agent_arena(agent_id.0) else {
                    return Err(CheckpointServiceError::MissingArena(agent_id));
                };
                self.streamer
                    .flush_pending_releases(agent_id, arena, &mut deferred)
            };
            let inj_errors = deferred.drain_into(frame);
            if !inj_errors.is_empty() {
                if let Some(s) = self.agents.get_mut(&agent_id) {
                    s.doorbell_pending = true;
                }
                self.metrics.doorbell_failures = self.metrics.doorbell_failures.saturating_add(1);
                return Err(CheckpointServiceError::Frame(inj_errors[0].1));
            }
            match flush_res {
                Ok(flush) => {
                    if let Some(s) = self.agents.get_mut(&agent_id) {
                        if let Some(p) = s.pending_publish.as_mut() {
                            if flush.remaining == 0 {
                                p.staged.release_posted = true;
                            }
                        }
                    }
                }
                Err(err) => return Err(CheckpointServiceError::Streamer(err)),
            }
        }

        // 1b. If queued releases already drained elsewhere and no doorbell is
        //     pending, clear a stale `release_posted == false` latch so the
        //     agent cannot stick forever on `pending_publish`.
        if self
            .streamer
            .pending_release_count(agent_id)
            .is_ok_and(|c| c == 0)
        {
            if let Some(s) = self.agents.get_mut(&agent_id) {
                if !s.doorbell_pending {
                    if let Some(p) = s.pending_publish.as_mut() {
                        p.staged.release_posted = true;
                    }
                }
            }
        }

        // 2. Retry any latched EV_SNAP_DOORBELL without re-writing P2G slots.
        let need_doorbell = self
            .agents
            .get(&agent_id)
            .is_some_and(|s| s.doorbell_pending);
        if need_doorbell {
            match frame.inject_agent_event(agent_id.0, EV_SNAP_DOORBELL) {
                Ok(()) => {
                    if let Some(s) = self.agents.get_mut(&agent_id) {
                        s.doorbell_pending = false;
                        if let Some(p) = s.pending_publish.as_mut() {
                            if self
                                .streamer
                                .pending_release_count(agent_id)
                                .is_ok_and(|rem| rem == 0)
                            {
                                p.staged.release_posted = true;
                            }
                        }
                    }
                    self.metrics.doorbells_injected =
                        self.metrics.doorbells_injected.saturating_add(1);
                }
                Err(err) => {
                    self.metrics.doorbell_failures =
                        self.metrics.doorbell_failures.saturating_add(1);
                    return Err(CheckpointServiceError::Frame(err));
                }
            }
        }

        // 3. Retry any already-published checkpoint awaiting PinBatcher::enqueue (Astra blocker).
        //    Check key availability BEFORE taking so a reversible `evict_tenant_dek`
        //    pauses cleanly without dropping `pending_enqueue` (`remove_tenant_dek`,
        //    `halt_and_zeroize`, and key rotation explicitly clear it).
        let (has_pending_enqueue, pending_enqueue_tenant) = match self.agents.get(&agent_id) {
            Some(s) => (s.pending_enqueue.is_some(), s.tenant_id.clone()),
            None => return Err(CheckpointServiceError::UnknownAgent(agent_id)),
        };
        if has_pending_enqueue {
            if crypto
                .key_table()
                .get_tenant_dek(pending_enqueue_tenant.as_str())
                .is_err()
            {
                return Ok(None);
            }
            if let Some(published) = self
                .agents
                .get_mut(&agent_id)
                .and_then(|s| s.pending_enqueue.take())
            {
                return self.try_enqueue_published(agent_id, published);
            }
        }

        // 4. Retry pending publish if release is posted, backoff elapsed, DEK live, and within cap.
        let (has_pending, ready, tenant_id, fenced) = match self.agents.get(&agent_id) {
            Some(s) => match s.pending_publish.as_ref() {
                Some(p) => (
                    true,
                    p.staged.release_posted && is_time_reached(now_ms, p.next_retry_ms),
                    s.tenant_id.clone(),
                    s.fenced,
                ),
                None => (false, false, s.tenant_id.clone(), s.fenced),
            },
            None => return Err(CheckpointServiceError::UnknownAgent(agent_id)),
        };
        if !has_pending || fenced || !ready {
            return Ok(None);
        }
        if crypto
            .key_table()
            .get_tenant_dek(tenant_id.as_str())
            .is_err()
        {
            return Ok(None);
        }
        if *publishes_this_tick >= self.config.max_publishes_per_tick {
            return Ok(None);
        }

        let pending = self
            .agents
            .get_mut(&agent_id)
            .and_then(|s| s.pending_publish.take())
            .expect("checked Some above");
        *publishes_this_tick += 1;
        match self
            .publisher
            .publish_staged(store, &pending.staged, &pending.meta)
        {
            Ok(published) => {
                self.metrics.checkpoints_published =
                    self.metrics.checkpoints_published.saturating_add(1);
                self.try_enqueue_published(agent_id, published)
            }
            Err(err) => Err(self.record_publish_failure(agent_id, pending, err, now_ms)),
        }
    }

    /// Streams, releases hold, publishes, and enqueues pinning for a single
    /// validated `SnapAck` using a separately borrowed `arena` view and
    /// `injector`. Preserves `pending_enqueue` only on transient
    /// `PinBatcherError::QueueFull` / `PinBatcherError::AgentQueueFull`.
    #[allow(clippy::too_many_arguments)]
    pub fn process_ack_with_arena<R, E, I>(
        &mut self,
        agent_id: AgentId,
        ack: &ValidatedSnapAck,
        arena: &impl UntypedSliceOps,
        crypto: &VolumeCrypto<TenantDekTable>,
        backing: R,
        store: &mut dyn ObjectStore,
        rng: &mut E,
        injector: &mut I,
        now_ms: u64,
    ) -> Result<Option<PublishedCheckpoint>, CheckpointServiceError>
    where
        R: VolumeBlockReader,
        E: EntropySource + ?Sized,
        I: EventInjector,
    {
        let PreflightAck {
            volume_id,
            manifest_prefix,
            writer_epoch,
            next_seq,
            tenant_dek,
        } = match self.preflight_ack(agent_id, ack, crypto) {
            Ok(Some(v)) => v,
            Ok(None) => return Ok(None),
            Err((Some(err), release_hold)) => {
                if release_hold {
                    let _ = self
                        .streamer
                        .release_ack_with_error(agent_id, ack, arena, injector);
                }
                return Err(err);
            }
            Err((None, _)) => return Ok(None),
        };

        // If an earlier unconfirmed manifest is still queued in `PinBatcher`,
        // `streamer`'s confirmed base lags behind `cas_expected_head`. Clear
        // only the local base (keeping `base_gen` so queued pins confirm) so
        // this checkpoint sends `Full` (`base: None`) instead of producing a
        // `ChainMismatch` fork off the older confirmed base.
        if self.pin_batcher.pending_for_agent(agent_id) > 0 {
            let _ = self.streamer.clear_base_keep_gen(agent_id);
        }

        let was_incremental = ack
            .root_bp()
            .and_then(|bp| {
                self.streamer
                    .choose_send_mode(agent_id, ack.lineage_id(), bp)
                    .ok()
            })
            .is_some_and(|(m, _)| matches!(m, SendMode::Incremental { .. }));

        let reader = EncryptedVolumeReader::new(backing, crypto, volume_id);
        let mut staged = match self.streamer.stream_committed_ack(
            agent_id,
            ack,
            arena,
            reader,
            tenant_dek.as_bytes(),
            rng,
            injector,
            || None,
        ) {
            Ok(s) => {
                if was_incremental && matches!(s.mode, SendMode::Full) {
                    self.metrics.base_fallbacks_cleared =
                        self.metrics.base_fallbacks_cleared.saturating_add(1);
                }
                s
            }
            Err(err) => {
                if was_incremental && matches!(err, StreamerError::SendFailed) {
                    self.clear_stale_incremental_base(agent_id);
                }
                return Err(CheckpointServiceError::Streamer(err));
            }
        };
        self.metrics.checkpoints_staged = self.metrics.checkpoints_staged.saturating_add(1);

        if !staged.release_posted {
            let flush = self
                .streamer
                .flush_pending_releases(agent_id, arena, injector)?;
            staged.release_posted =
                flush.remaining == 0 && !self.streamer.doorbell_pending(agent_id)?;
        }

        let meta = PublishMetadata::new(next_seq, writer_epoch, manifest_prefix)?;
        let pending = PendingPublish {
            staged,
            meta,
            attempts: 0,
            next_retry_ms: now_ms,
        };
        if !pending.staged.release_posted {
            if let Some(state) = self.agents.get_mut(&agent_id) {
                state.pending_publish = Some(pending);
            }
            self.metrics.publish_retries_deferred =
                self.metrics.publish_retries_deferred.saturating_add(1);
            return Ok(None);
        }

        match self
            .publisher
            .publish_staged(store, &pending.staged, &pending.meta)
        {
            Ok(published) => {
                self.metrics.checkpoints_published =
                    self.metrics.checkpoints_published.saturating_add(1);
                self.try_enqueue_published(agent_id, published)
            }
            Err(err) => Err(self.record_publish_failure(agent_id, pending, err, now_ms)),
        }
    }

    /// Runs `PinBatcher::tick` after verifying the coordinator session key
    /// binding, applies every `ConfirmedPin` back into `CheckpointStreamer`,
    /// handles `FencedEpoch` fencing, and prunes confirmed publisher keys.
    pub fn tick_pins(
        &mut self,
        ctx: &mut WorkerContext,
        coordinator: &mut dyn Coordinator,
        coord_session: &CoordinatorSession,
        now_ms: u64,
    ) -> Result<PinTickReport, CheckpointServiceError> {
        self.check_tick_key_binding(coord_session)?;
        let mut dummy = CheckpointTickReport {
            tick_ms: now_ms,
            ..CheckpointTickReport::default()
        };
        self.run_pin_phase(ctx, coordinator, coord_session, None, now_ms, &mut dummy);
        Ok(dummy.pin_report.expect("pin phase always populates report"))
    }

    /// Helper wrapping `P0FrameEventInjector` to flush queued `SnapRelease`s
    /// for `agent_id` when the caller supplies a cloned arena view.
    pub fn flush_releases_with_frame<F: P0Frame>(
        &mut self,
        agent_id: AgentId,
        arena: &F::ArenaView,
        frame: &mut F,
    ) -> Result<FlushReleasesReport, CheckpointServiceError> {
        let mut injector = P0FrameEventInjector(frame);
        Ok(self
            .streamer
            .flush_pending_releases(agent_id, arena, &mut injector)?)
    }
}

impl BlockHarvester<TenantDekTable> {
    /// Runs one multi-agent block harvester sweep followed by a checkpoint
    /// service tick sharing this harvester's exact [`VolumeCrypto<TenantDekTable>`]
    /// and real bounce-I/O read path.
    #[allow(clippy::too_many_arguments)]
    pub fn harvest_sweep_with_checkpoints<F, A, CloneArena, Drive, E>(
        &mut self,
        ctx: &mut WorkerContext,
        frame: &mut F,
        backends: &mut [crate::blk_backend::BlkBackend],
        service: &mut CheckpointService,
        clone_arena: CloneArena,
        drive_bounce: Drive,
        max_read_polls: usize,
        store: &mut dyn ObjectStore,
        coordinator: &mut dyn Coordinator,
        coord_session: &CoordinatorSession,
        rng: &mut E,
        now_ms: u64,
    ) -> Result<(SweepReport, CheckpointTickReport), CheckpointServiceError>
    where
        F: P0Frame,
        A: UntypedSliceOps,
        CloneArena: Fn(&F, u16) -> Option<A>,
        Drive: FnMut(&mut F),
        E: EntropySource + ?Sized,
    {
        let sweep_report = self.harvest_sweep(ctx, frame, backends)?;
        let ckpt_report = service.worker_tick_with_harvester(
            ctx,
            frame,
            self,
            clone_arena,
            drive_bounce,
            max_read_polls,
            store,
            coordinator,
            coord_session,
            rng,
            now_ms,
        )?;
        Ok((sweep_report, ckpt_report))
    }
}

/// Adapter implementing [`WorkerTickHook`] so Partition 0 worker loops can
/// drive [`CheckpointService::worker_tick`] via [`WorkerContext::run_tick_hook`].
pub struct CheckpointServiceHook<'a, F, R, Open, E>
where
    F: P0Frame,
    R: VolumeBlockReader,
    Open: FnMut(AgentId) -> Result<R, BlockIoError>,
    E: EntropySource + ?Sized,
{
    /// Checkpoint service being ticked.
    pub service: &'a mut CheckpointService,
    /// Partition 0 frame providing arena access, doorbell injection, and ack notices.
    pub frame: &'a mut F,
    /// Shared `VolumeCrypto<TenantDekTable>` (same instance used by `BlockHarvester`).
    pub crypto: &'a mut VolumeCrypto<TenantDekTable>,
    /// Backing encrypted block reader opener for each agent.
    pub open_backing: Open,
    /// Object store receiving packfiles, indices, and manifests.
    pub store: &'a mut dyn ObjectStore,
    /// Coordinator endpoint receiving batched `PinRoots` RPCs.
    pub coordinator: &'a mut dyn Coordinator,
    /// Attested coordinator session (`P0CoordV1`).
    pub coord_session: &'a CoordinatorSession,
    /// Entropy source used for single-use `PackId`/`IndexId` generation.
    pub rng: &'a mut E,
    /// Result of the most recent tick invoked through [`WorkerTickHook::on_tick`].
    pub last_result: Option<Result<CheckpointTickReport, CheckpointServiceError>>,
}

impl<F, R, Open, E> WorkerTickHook for CheckpointServiceHook<'_, F, R, Open, E>
where
    F: P0Frame,
    R: VolumeBlockReader,
    Open: FnMut(AgentId) -> Result<R, BlockIoError>,
    E: EntropySource + ?Sized,
{
    fn on_tick(&mut self, ctx: &mut WorkerContext, now_ms: u64) {
        let res = self.service.worker_tick(
            ctx,
            self.frame,
            self.crypto,
            &mut self.open_backing,
            self.store,
            self.coordinator,
            self.coord_session,
            self.rng,
            now_ms,
        );
        self.last_result = Some(res);
    }
}

#[inline]
const fn is_time_reached(now_ms: u64, target_ms: u64) -> bool {
    now_ms.wrapping_sub(target_ms) < (1u64 << 63)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
