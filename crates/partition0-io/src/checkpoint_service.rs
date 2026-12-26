//! Partition 0 checkpoint service orchestrating `CK05`–`CK07`, `IO07`, and `KM03`.
//!
//! Implements `CK11-checkpoint-service` per `docs/skyuos-design.md` §6.3, §6.5,
//! and §8.1:
//! - Periodic checkpoint tick (`10–50 ms`, matching [`MIN_PIN_TICK_MS`]..=[`MAX_PIN_TICK_MS`])
//!   injecting `EV_SNAP_DOORBELL` through [`P0Frame`].
//! - Single-pass `SnapCommitAckNotice` (`P0Frame::poll_snap_commit_acks`) and
//!   `SNAP_CTRL_G2P_RING` (`CheckpointStreamer::poll_g2p_ring`) ingestion.
//! - Deferred doorbell flushing (`BufferedEventInjector`) matching `IO09`
//!   [`crate::harvester`]'s pattern so `P0Frame::agent_arena(&self)` and
//!   `P0Frame::inject_agent_event(&mut self)` never alias across any `P0Frame`.
//! - Encrypted volume reads through [`VolumeCrypto<TenantDekTable>`] via
//!   [`EncryptedVolumeReader`], wrapped by `CheckpointStreamer`'s strictly
//!   read-only `ReadOnlyBlockIo`.
//! - Clean `SnapRelease(Error)` hold release when a tenant DEK is evicted or
//!   destroyed so unrelated tenants stay isolated and the guest never stalls at
//!   the two-hold cap.
//! - Safe cache eviction ([`CheckpointService::evict_tenant_dek`]) distinct from
//!   in-memory key destruction/retirement ([`CheckpointService::remove_tenant_dek`]),
//!   plus fail-closed global halt/zeroize ([`CheckpointService::halt_and_zeroize`]).
//! - [`BootIdentity`]-anchored key binding ensuring the attested
//!   `CoordinatorSession` (`P0CoordV1`) binds the exact same Ed25519 signing
//!   public key (`instance_key`) that KMS attested (`P0KmsV1`).
//! - Safe publication retry (`CK06` preserves exact sealed ciphertext bytes in
//!   `pending_publish` if `release_posted == false`, doorbell injection fails, or
//!   `publish_staged` fails), batched `PinRoots` submission (`CK07`), and
//!   `BaseRecord` synchronization back into `CheckpointStreamer`.
//!
//! Scope note: this module is `#![no_std]` and `#![forbid(unsafe_code)]` with
//! `Send + Sync`. Wiring [`CheckpointServiceHook`] into the bare-metal
//! `p0-kernel` main loop and multi-instance restart/fork lifecycle remains a
//! follow-up for `IT06`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use ckpt_types::ManifestId;
use frame_api::{FrameError, P0Frame, UntypedSliceOps};
use hv_abi::{SnapCommitAckNotice, EV_SNAP_DOORBELL};
use snapfs_core::{validate_block_range, BlockId, BlockIoError, PoolLayout};
use zeroize::Zeroize;

use crate::coord_attest::CoordAttestError;
use crate::coordinator::{
    Coordinator, CoordinatorError, CoordinatorSession, InstanceKey, LineageId,
};
use crate::device_ring::{EventInjector, P0FrameEventInjector};
use crate::identity::{BootIdentity, EntropySource};
use crate::kms_client::{KmsClientError, KmsSession, TenantDekTable};
use crate::l3_forwarder::AgentId;
use crate::mock_kms::HpkeDekEnvelope;
use crate::object_store::ObjectStore;
use crate::packfile::{PackfileError, TenantId};
use crate::pin_batcher::{
    ConfirmedPin, EnqueueOutcome, FailedPin, PinBatcher, PinBatcherConfig, PinBatcherError,
    PinTickReport, RetriedPin, DEFAULT_PIN_TICK_MS, MAX_PIN_TICK_MS, MIN_PIN_TICK_MS,
};
use crate::publisher::{
    CheckpointPublisher, PublishMetadata, PublishedCheckpoint, PublisherConfig, PublisherError,
};
use crate::runtime::{WorkerContext, WorkerTickHook};
use crate::streamer::{
    AgentStreamConfig, CheckpointStreamer, FlushReleasesReport, G2pEvent, RestartReport,
    StagedCheckpoint, StreamerError, ValidatedSnapAck, VolumeBlockReader,
};
use crate::volume_crypto::{VolumeCrypto, VolumeCryptoError, VolumeKeyTable};
use crate::writer_epoch::WriterEpochError;

/// Default maximum `SnapCommitAckNotice` entries drained per worker tick.
pub const DEFAULT_MAX_ACK_NOTICES_PER_TICK: usize = 64;

/// Configuration for [`CheckpointService`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointServiceConfig {
    /// Periodic checkpoint tick interval in milliseconds (`10..=50 ms`).
    pub tick_interval_ms: u64,
    /// Maximum `SnapCommitAckNotice` entries drained per worker tick.
    pub max_ack_notices_per_tick: usize,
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

    /// Validates tick bounds and sub-component configurations.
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
        let _count = validate_block_range(self.backing.num_blocks(), start, buf.len())?;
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
}

/// Outcome returned by a single [`CheckpointService::worker_tick`].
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
    /// Checkpoints published to the object store and enqueued for pinning.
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

struct PendingPublish {
    staged: StagedCheckpoint,
    meta: PublishMetadata,
}

struct ServiceAgentState {
    tenant_id: TenantId,
    lineage_id: LineageId,
    volume_id: u64,
    manifest_prefix: String,
    writer_epoch: u64,
    last_enqueued_seq: Option<u64>,
    doorbell_pending: bool,
    pending_publish: Option<PendingPublish>,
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

/// Partition 0 checkpoint service joining `CK05` [`CheckpointStreamer`], `CK06`
/// [`CheckpointPublisher`], `CK07` [`PinBatcher`], and `IO07`/`KM03`
/// [`VolumeCrypto<TenantDekTable>`] under one attested [`InstanceKey`].
pub struct CheckpointService {
    config: CheckpointServiceConfig,
    expected_instance_key: InstanceKey,
    agents: BTreeMap<AgentId, ServiceAgentState>,
    streamer: CheckpointStreamer,
    publisher: CheckpointPublisher,
    pin_batcher: PinBatcher,
    volume_crypto: VolumeCrypto<TenantDekTable>,
    last_doorbell_ms: Option<u64>,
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
            volume_crypto: VolumeCrypto::new(TenantDekTable::new()),
            last_doorbell_ms: None,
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

    /// Borrows the underlying [`VolumeCrypto<TenantDekTable>`].
    #[must_use]
    pub const fn volume_crypto(&self) -> &VolumeCrypto<TenantDekTable> {
        &self.volume_crypto
    }

    /// Mutably borrows the underlying [`VolumeCrypto<TenantDekTable>`].
    pub fn volume_crypto_mut(&mut self) -> &mut VolumeCrypto<TenantDekTable> {
        &mut self.volume_crypto
    }

    /// Returns `true` if [`Self::halt_and_zeroize`] or a DFA fault check has
    /// permanently halted volume crypto and DEK access.
    #[must_use]
    pub fn is_halted(&self) -> bool {
        self.volume_crypto.is_halted()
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
    /// then atomically unwraps (or rotates) `envelopes` into the service's
    /// [`TenantDekTable`].
    pub fn install_kms_deks(
        &mut self,
        kms_session: &mut KmsSession<'_>,
        envelopes: &[HpkeDekEnvelope],
        rotate: bool,
    ) -> Result<usize, CheckpointServiceError> {
        if self.volume_crypto.is_halted() {
            return Err(CheckpointServiceError::TableHalted);
        }
        if !ct_eq(
            kms_session.signing_pubkey(),
            self.expected_instance_key.as_bytes(),
        ) {
            return Err(CheckpointServiceError::InstanceKeyMismatch);
        }
        let table = self.volume_crypto.key_table_mut();
        let count = if rotate {
            kms_session.rotate_into_table(envelopes, table)?
        } else {
            kms_session.unwrap_into_table(envelopes, table)?
        };
        Ok(count)
    }

    /// Evicts and zeroizes the cached DEK for `tenant_id` **without** retiring
    /// its `key_id` (idle tenant unload; a fresh valid KMS release with the
    /// current key can re-populate it).
    ///
    /// Delegates to [`TenantDekTable::evict_tenant_dek`].
    pub fn evict_tenant_dek(&mut self, tenant_id: &str) -> bool {
        self.volume_crypto
            .key_table_mut()
            .evict_tenant_dek(tenant_id)
    }

    /// Destroys and zeroizes the DEK for `tenant_id` and permanently retires
    /// its `key_id` in memory (crypto-shredding).
    ///
    /// Delegates to [`TenantDekTable::remove_tenant_dek`].
    pub fn remove_tenant_dek(&mut self, tenant_id: &str) -> bool {
        self.volume_crypto
            .key_table_mut()
            .remove_tenant_dek(tenant_id)
    }

    /// Permanently halts volume crypto and zeroizes every cached DEK.
    pub fn halt_and_zeroize(&mut self) {
        self.volume_crypto.halt_and_zeroize();
        for state in self.agents.values_mut() {
            state.pending_publish = None;
            state.doorbell_pending = false;
        }
    }

    /// Registers an assigned agent partition with this service and binds its
    /// `volume_id -> tenant_id` inside [`TenantDekTable`].
    pub fn register_agent(
        &mut self,
        ctx: &WorkerContext,
        cfg: ServiceAgentConfig,
    ) -> Result<(), CheckpointServiceError> {
        if self.volume_crypto.is_halted() {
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
            self.volume_crypto.key_table().get_volume_dek(cfg.volume_id),
            Err(VolumeCryptoError::UnknownVolume { .. })
        );
        self.volume_crypto
            .key_table_mut()
            .bind_volume(cfg.volume_id, cfg.tenant_id.as_str())?;

        if let Err(err) = self.streamer.register_agent(cfg.stream_config) {
            if !bind_existed_before {
                let _ = self
                    .volume_crypto
                    .key_table_mut()
                    .unbind_volume(cfg.volume_id);
            }
            return Err(CheckpointServiceError::Streamer(err));
        }

        let last_enqueued_seq = self
            .pin_batcher
            .lineage_head(cfg.lineage_id)
            .map(|(_, seq)| seq);

        self.agents.insert(
            cfg.agent_id,
            ServiceAgentState {
                tenant_id: cfg.tenant_id,
                lineage_id: cfg.lineage_id,
                volume_id: cfg.volume_id,
                manifest_prefix: cfg.manifest_prefix,
                writer_epoch: cfg.writer_epoch,
                last_enqueued_seq,
                doorbell_pending: false,
                pending_publish: None,
            },
        );
        Ok(())
    }

    /// Updates the coordinator writer epoch for `agent_id` (e.g., after
    /// `CK08` `acquire_writer_on_resume` or `fork_from_checkpoint`).
    pub fn set_writer_epoch(
        &mut self,
        agent_id: AgentId,
        writer_epoch: u64,
    ) -> Result<(), CheckpointServiceError> {
        let state = self
            .agents
            .get_mut(&agent_id)
            .ok_or(CheckpointServiceError::UnknownAgent(agent_id))?;
        if writer_epoch == 0 {
            return Err(CheckpointServiceError::NoWriterEpoch(agent_id));
        }
        state.writer_epoch = writer_epoch;
        Ok(())
    }

    /// Seeds the confirmed head for `lineage_id` in [`PinBatcher`] and aligns
    /// matching registered agents' `last_enqueued_seq`.
    pub fn seed_lineage_head(&mut self, lineage_id: LineageId, head: ManifestId, seq: u64) {
        self.pin_batcher.seed_lineage_head(lineage_id, head, seq);
        for state in self.agents.values_mut() {
            if state.lineage_id == lineage_id {
                state.last_enqueued_seq = Some(seq);
            }
        }
    }

    /// Returns whether `agent_id` currently has a deferred publish/release retry.
    #[must_use]
    pub fn has_pending_publish(&self, agent_id: AgentId) -> bool {
        self.agents
            .get(&agent_id)
            .is_some_and(|s| s.pending_publish.is_some())
    }

    /// Handles a guest restart for `agent_id`, cancelling any in-flight send,
    /// discarding pre-restart pending publishes/releases, and synchronizing
    /// both `CheckpointStreamer` and `PinBatcher`.
    pub fn handle_guest_restart(
        &mut self,
        agent_id: AgentId,
        invalidate_base: bool,
    ) -> Result<RestartReport, CheckpointServiceError> {
        let state = self
            .agents
            .get_mut(&agent_id)
            .ok_or(CheckpointServiceError::UnknownAgent(agent_id))?;
        state.pending_publish = None;
        state.doorbell_pending = false;
        let report = self
            .streamer
            .handle_guest_restart(agent_id, invalidate_base)?;
        let _ = self
            .pin_batcher
            .handle_guest_restart(agent_id, invalidate_base);
        state.last_enqueued_seq = self
            .pin_batcher
            .lineage_head(state.lineage_id)
            .map(|(_, seq)| seq);
        Ok(report)
    }

    /// Injects `EV_SNAP_DOORBELL` for all assigned, registered agents whose
    /// tenant DEK is currently live and that have no deferred publish/release.
    pub fn inject_doorbells<F: P0Frame>(
        &mut self,
        ctx: &mut WorkerContext,
        frame: &mut F,
    ) -> Result<Vec<AgentId>, CheckpointServiceError> {
        if self.volume_crypto.is_halted() {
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
            let (volume_id, has_pending_publish) = {
                let s = &self.agents[&agent_id];
                (s.volume_id, s.pending_publish.is_some())
            };
            if has_pending_publish {
                continue;
            }
            match self.volume_crypto.key_table().get_volume_dek(volume_id) {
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

    /// Runs one complete Partition 0 checkpoint service tick at monotonic
    /// timestamp `now_ms`:
    ///
    /// 1. Fails closed immediately if [`VolumeCrypto<TenantDekTable>`] is halted.
    /// 2. Optionally verifies `coord_session.instance_key()` matches this
    ///    service's attested `BootIdentity` signing public key.
    /// 3. Retries any deferred `SnapRelease` drains, latched doorbells, and
    ///    pending `CK06` uploads (exact same sealed ciphertext bytes).
    /// 4. If `tick_interval_ms` has elapsed (or on first tick), injects
    ///    `EV_SNAP_DOORBELL` into assigned agents with live DEKs.
    /// 5. Drains `P0Frame::poll_snap_commit_acks` notices and each assigned
    ///    agent's `SNAP_CTRL_G2P_RING` (`SnapRevoke` + any ring-delivered `SnapAck`),
    ///    streaming committed checkpoints through [`EncryptedVolumeReader`],
    ///    flushing `SnapRelease` + `EV_SNAP_DOORBELL` via [`BufferedEventInjector`],
    ///    and publishing `pack* -> index -> manifest` to `store`.
    /// 6. Runs `PinBatcher::tick` against `coordinator` using `coord_session`,
    ///    synchronizes every `ConfirmedPin` back into `CheckpointStreamer`, and
    ///    resets local `last_enqueued_seq` on any failed lineage cascade.
    #[allow(clippy::too_many_arguments)]
    pub fn worker_tick<F, R, Open, E>(
        &mut self,
        ctx: &mut WorkerContext,
        frame: &mut F,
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
        if self.volume_crypto.is_halted() {
            return Err(CheckpointServiceError::Crypto(
                VolumeCryptoError::CryptoHalted,
            ));
        }
        if self.config.verify_bound_key_on_tick
            && !ct_eq(
                coord_session.instance_key().as_bytes(),
                self.expected_instance_key.as_bytes(),
            )
        {
            return Err(CheckpointServiceError::InstanceKeyMismatch);
        }

        let mut report = CheckpointTickReport {
            tick_ms: now_ms,
            ..CheckpointTickReport::default()
        };

        // 1. Retry any deferred releases, latched doorbells, or pending uploads.
        let agent_ids: Vec<AgentId> = self
            .agents
            .keys()
            .copied()
            .filter(|id| ctx.is_assigned(id.0))
            .collect();
        for &agent_id in &agent_ids {
            let needs_retry = self
                .agents
                .get(&agent_id)
                .is_some_and(|s| s.pending_publish.is_some() || s.doorbell_pending);
            if !needs_retry {
                continue;
            }
            match self.retry_pending_with_frame(agent_id, frame, store) {
                Ok(Some(published)) => report.published.push(published),
                Ok(None) => {}
                Err(err) => {
                    self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                    report.agent_errors.push((agent_id, err));
                }
            }
        }

        // 2. Periodic doorbell injection (wrapping monotonic comparison).
        let doorbell_due = match self.last_doorbell_ms {
            None => true,
            Some(last_ms) => {
                is_time_reached(now_ms, last_ms.wrapping_add(self.config.tick_interval_ms))
            }
        };
        if doorbell_due {
            report.doorbell_tick_fired = true;
            self.last_doorbell_ms = Some(now_ms);
            report.doorbells_sent = self.inject_doorbells(ctx, frame)?;
        }

        // 3. Drain P0_EV_SNAP_ACK notices.
        let mut notices = vec![
            SnapCommitAckNotice {
                partition_id: 0,
                reserved: 0,
                ack_dma_off: 0,
            };
            self.config.max_ack_notices_per_tick
        ];
        let notice_count = frame.poll_snap_commit_acks(&mut notices)? as usize;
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
            let ack_res = {
                let Some(arena) = frame.agent_arena(agent_id.0) else {
                    self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                    report
                        .agent_errors
                        .push((agent_id, CheckpointServiceError::MissingArena(agent_id)));
                    continue;
                };
                self.streamer
                    .consume_snap_ack_notice(agent_id, notice, arena)
            };
            match ack_res {
                Ok(ack) => {
                    self.handle_ack_with_frame(
                        agent_id,
                        &ack,
                        frame,
                        &mut open_backing,
                        store,
                        rng,
                        &mut report,
                    )?;
                }
                Err(err) => {
                    self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                    report
                        .agent_errors
                        .push((agent_id, CheckpointServiceError::Streamer(err)));
                }
            }
        }

        // 4. Drain SNAP_CTRL_G2P_RING per assigned agent (revokes + ring-queued acks).
        for agent_id in agent_ids {
            let (events_res, mut deferred) = {
                let Some(arena) = frame.agent_arena(agent_id.0) else {
                    self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                    report
                        .agent_errors
                        .push((agent_id, CheckpointServiceError::MissingArena(agent_id)));
                    continue;
                };
                let ev = self.streamer.poll_g2p_ring(agent_id, arena);
                let mut deferred = BufferedEventInjector::default();
                if matches!(ev, Ok(ref list) if list.iter().any(|e| matches!(e, G2pEvent::Revoke { .. })))
                {
                    let _ = self
                        .streamer
                        .flush_pending_releases(agent_id, arena, &mut deferred);
                }
                (ev, deferred)
            };
            let inj_errors = deferred.drain_into(frame);
            if !inj_errors.is_empty() {
                if let Some(s) = self.agents.get_mut(&agent_id) {
                    s.doorbell_pending = true;
                }
                for (_, err) in inj_errors {
                    self.metrics.doorbell_failures =
                        self.metrics.doorbell_failures.saturating_add(1);
                    self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                    report
                        .agent_errors
                        .push((agent_id, CheckpointServiceError::Frame(err)));
                }
            }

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
                            &mut open_backing,
                            store,
                            rng,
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

        // 5. Batched coordinator pinning (`PinBatcher::tick`).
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
        for retried in &pin_report.retried {
            self.metrics.pins_retried = self.metrics.pins_retried.saturating_add(1);
            report.retried_pins.push(retried.clone());
        }
        for failed in &pin_report.failed {
            self.metrics.pins_failed = self.metrics.pins_failed.saturating_add(1);
            if let Some(state) = self.agents.get_mut(&failed.identity.agent_id) {
                state.last_enqueued_seq = self
                    .pin_batcher
                    .lineage_head(state.lineage_id)
                    .map(|(_, seq)| seq);
            }
            report.failed_pins.push(failed.clone());
        }
        report.pin_report = Some(pin_report);

        ctx.record_checkpoint_tick();
        self.metrics.ticks = self.metrics.ticks.saturating_add(1);
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_ack_with_frame<F, R, Open, E>(
        &mut self,
        agent_id: AgentId,
        ack: &ValidatedSnapAck,
        frame: &mut F,
        open_backing: &mut Open,
        store: &mut dyn ObjectStore,
        rng: &mut E,
        report: &mut CheckpointTickReport,
    ) -> Result<(), CheckpointServiceError>
    where
        F: P0Frame,
        R: VolumeBlockReader,
        Open: FnMut(AgentId) -> Result<R, BlockIoError>,
        E: EntropySource + ?Sized,
    {
        if self.volume_crypto.is_halted() {
            return Err(CheckpointServiceError::Crypto(
                VolumeCryptoError::CryptoHalted,
            ));
        }
        if ack.is_skipped() {
            self.metrics.acks_skipped = self.metrics.acks_skipped.saturating_add(1);
            report.skipped_acks.push(agent_id);
            return Ok(());
        }

        let (tenant_id, volume_id, manifest_prefix, writer_epoch, next_seq) = {
            let Some(state) = self.agents.get(&agent_id) else {
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::UnknownAgent(agent_id)));
                return Ok(());
            };
            if state.writer_epoch == 0 {
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::NoWriterEpoch(agent_id)));
                self.cancel_ack_with_frame(agent_id, ack, frame, report);
                return Ok(());
            }
            let Some(next_seq) = state
                .last_enqueued_seq
                .map_or(Some(0), |s| s.checked_add(1))
            else {
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::SeqOverflow(agent_id)));
                self.cancel_ack_with_frame(agent_id, ack, frame, report);
                return Ok(());
            };
            (
                state.tenant_id.clone(),
                state.volume_id,
                state.manifest_prefix.clone(),
                state.writer_epoch,
                next_seq,
            )
        };

        let tenant_dek = match self
            .volume_crypto
            .key_table()
            .get_tenant_dek(tenant_id.as_str())
        {
            Ok(dek) => dek,
            Err(KmsClientError::TableHalted) => {
                return Err(CheckpointServiceError::Crypto(
                    VolumeCryptoError::CryptoHalted,
                ));
            }
            Err(err) => {
                // Evicted or destroyed DEK: release guest hold with Error and
                // keep other tenants running unaffected.
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::Kms(err)));
                self.cancel_ack_with_frame(agent_id, ack, frame, report);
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

        let mut deferred = BufferedEventInjector::default();
        let stage_res = {
            let Some(arena) = frame.agent_arena(agent_id.0) else {
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::MissingArena(agent_id)));
                return Ok(());
            };
            let reader = EncryptedVolumeReader::new(backing, &self.volume_crypto, volume_id);
            let res = self.streamer.stream_committed_ack(
                agent_id,
                ack,
                arena,
                reader,
                tenant_dek.as_bytes(),
                rng,
                &mut deferred,
                || None,
            );
            res
        };
        let inj_errors = deferred.drain_into(frame);
        let doorbell_ok = inj_errors.is_empty();
        if !doorbell_ok {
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

        if self.volume_crypto.is_halted() {
            return Err(CheckpointServiceError::Crypto(
                VolumeCryptoError::CryptoHalted,
            ));
        }

        let mut staged = match stage_res {
            Ok(s) => {
                self.metrics.checkpoints_staged = self.metrics.checkpoints_staged.saturating_add(1);
                s
            }
            Err(err) => {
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

        let meta = PublishMetadata::new(next_seq, writer_epoch, manifest_prefix)?;
        if !staged.release_posted {
            if let Some(state) = self.agents.get_mut(&agent_id) {
                state.pending_publish = Some(PendingPublish { staged, meta });
            }
            self.metrics.publish_retries_deferred =
                self.metrics.publish_retries_deferred.saturating_add(1);
            return Ok(());
        }

        match self.publisher.publish_staged(store, &staged, &meta) {
            Ok(published) => {
                self.metrics.checkpoints_published =
                    self.metrics.checkpoints_published.saturating_add(1);
                match self.pin_batcher.enqueue(&published) {
                    Ok(
                        EnqueueOutcome::Queued
                        | EnqueueOutcome::AlreadyQueued
                        | EnqueueOutcome::AlreadyConfirmed,
                    ) => {
                        if let Some(state) = self.agents.get_mut(&agent_id) {
                            state.last_enqueued_seq = Some(next_seq);
                        }
                        report.published.push(published);
                    }
                    Err(err) => {
                        self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                        report
                            .agent_errors
                            .push((agent_id, CheckpointServiceError::PinBatcher(err)));
                    }
                }
            }
            Err(err) => {
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.pending_publish = Some(PendingPublish { staged, meta });
                }
                self.metrics.publish_retries_deferred =
                    self.metrics.publish_retries_deferred.saturating_add(1);
                self.metrics.agent_errors = self.metrics.agent_errors.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::Publisher(err)));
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
        let inj_errors = deferred.drain_into(frame);
        if !inj_errors.is_empty() {
            if let Some(s) = self.agents.get_mut(&agent_id) {
                s.doorbell_pending = true;
            }
            for (_, err) in inj_errors {
                self.metrics.doorbell_failures = self.metrics.doorbell_failures.saturating_add(1);
                report
                    .agent_errors
                    .push((agent_id, CheckpointServiceError::Frame(err)));
            }
        }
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
        store: &mut dyn ObjectStore,
    ) -> Result<Option<PublishedCheckpoint>, CheckpointServiceError> {
        // First retry any latched EV_SNAP_DOORBELL without re-writing P2G slots.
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

        let Some(mut pending) = self
            .agents
            .get_mut(&agent_id)
            .ok_or(CheckpointServiceError::UnknownAgent(agent_id))?
            .pending_publish
            .take()
        else {
            return Ok(None);
        };

        if !pending.staged.release_posted {
            let mut deferred = BufferedEventInjector::default();
            let flush_res = {
                let Some(arena) = frame.agent_arena(agent_id.0) else {
                    if let Some(state) = self.agents.get_mut(&agent_id) {
                        state.pending_publish = Some(pending);
                    }
                    return Err(CheckpointServiceError::MissingArena(agent_id));
                };
                self.streamer
                    .flush_pending_releases(agent_id, arena, &mut deferred)
            };
            let inj_errors = deferred.drain_into(frame);
            if !inj_errors.is_empty() {
                if let Some(s) = self.agents.get_mut(&agent_id) {
                    s.doorbell_pending = true;
                    s.pending_publish = Some(pending);
                }
                self.metrics.doorbell_failures = self.metrics.doorbell_failures.saturating_add(1);
                return Err(CheckpointServiceError::Frame(inj_errors[0].1));
            }
            match flush_res {
                Ok(flush) => {
                    pending.staged.release_posted = flush.remaining == 0;
                }
                Err(err) => {
                    if let Some(state) = self.agents.get_mut(&agent_id) {
                        state.pending_publish = Some(pending);
                    }
                    return Err(CheckpointServiceError::Streamer(err));
                }
            }
            if !pending.staged.release_posted {
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.pending_publish = Some(pending);
                }
                self.metrics.publish_retries_deferred =
                    self.metrics.publish_retries_deferred.saturating_add(1);
                return Ok(None);
            }
        }

        let published = match self
            .publisher
            .publish_staged(store, &pending.staged, &pending.meta)
        {
            Ok(p) => p,
            Err(err) => {
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.pending_publish = Some(pending);
                }
                self.metrics.publish_retries_deferred =
                    self.metrics.publish_retries_deferred.saturating_add(1);
                return Err(CheckpointServiceError::Publisher(err));
            }
        };
        self.metrics.checkpoints_published = self.metrics.checkpoints_published.saturating_add(1);

        let enqueued_seq = pending.meta.seq;
        match self.pin_batcher.enqueue(&published)? {
            EnqueueOutcome::Queued
            | EnqueueOutcome::AlreadyQueued
            | EnqueueOutcome::AlreadyConfirmed => {
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.last_enqueued_seq = Some(enqueued_seq);
                }
            }
        }
        Ok(Some(published))
    }

    /// Streams, releases hold, publishes, and enqueues pinning for a single
    /// validated `SnapAck` using a separately borrowed `arena` view and
    /// `injector`.
    #[allow(clippy::too_many_arguments)]
    pub fn process_ack_with_arena<R, E, I>(
        &mut self,
        agent_id: AgentId,
        ack: &ValidatedSnapAck,
        arena: &impl UntypedSliceOps,
        backing: R,
        store: &mut dyn ObjectStore,
        rng: &mut E,
        injector: &mut I,
    ) -> Result<Option<PublishedCheckpoint>, CheckpointServiceError>
    where
        R: VolumeBlockReader,
        E: EntropySource + ?Sized,
        I: EventInjector,
    {
        if self.volume_crypto.is_halted() {
            return Err(CheckpointServiceError::Crypto(
                VolumeCryptoError::CryptoHalted,
            ));
        }
        if ack.is_skipped() {
            self.metrics.acks_skipped = self.metrics.acks_skipped.saturating_add(1);
            return Ok(None);
        }
        let (tenant_id, volume_id, manifest_prefix, writer_epoch, next_seq) = {
            let state = self
                .agents
                .get(&agent_id)
                .ok_or(CheckpointServiceError::UnknownAgent(agent_id))?;
            if state.writer_epoch == 0 {
                return Err(CheckpointServiceError::NoWriterEpoch(agent_id));
            }
            let next_seq = match state.last_enqueued_seq {
                Some(seq) => seq
                    .checked_add(1)
                    .ok_or(CheckpointServiceError::SeqOverflow(agent_id))?,
                None => 0,
            };
            (
                state.tenant_id.clone(),
                state.volume_id,
                state.manifest_prefix.clone(),
                state.writer_epoch,
                next_seq,
            )
        };

        let tenant_dek = match self
            .volume_crypto
            .key_table()
            .get_tenant_dek(tenant_id.as_str())
        {
            Ok(dek) => dek,
            Err(KmsClientError::TableHalted) => {
                return Err(CheckpointServiceError::Crypto(
                    VolumeCryptoError::CryptoHalted,
                ));
            }
            Err(err) => {
                let _ = self
                    .streamer
                    .release_ack_with_error(agent_id, ack, arena, injector);
                return Err(CheckpointServiceError::Kms(err));
            }
        };

        let reader = EncryptedVolumeReader::new(backing, &self.volume_crypto, volume_id);
        let mut staged = self.streamer.stream_committed_ack(
            agent_id,
            ack,
            arena,
            reader,
            tenant_dek.as_bytes(),
            rng,
            injector,
            || None,
        )?;
        self.metrics.checkpoints_staged = self.metrics.checkpoints_staged.saturating_add(1);

        if !staged.release_posted {
            let flush = self
                .streamer
                .flush_pending_releases(agent_id, arena, injector)?;
            staged.release_posted =
                flush.remaining == 0 && !self.streamer.doorbell_pending(agent_id)?;
        }

        let meta = PublishMetadata::new(next_seq, writer_epoch, manifest_prefix)?;
        if !staged.release_posted {
            if let Some(state) = self.agents.get_mut(&agent_id) {
                state.pending_publish = Some(PendingPublish { staged, meta });
            }
            self.metrics.publish_retries_deferred =
                self.metrics.publish_retries_deferred.saturating_add(1);
            return Ok(None);
        }

        let published = match self.publisher.publish_staged(store, &staged, &meta) {
            Ok(p) => p,
            Err(err) => {
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.pending_publish = Some(PendingPublish { staged, meta });
                }
                self.metrics.publish_retries_deferred =
                    self.metrics.publish_retries_deferred.saturating_add(1);
                return Err(CheckpointServiceError::Publisher(err));
            }
        };
        self.metrics.checkpoints_published = self.metrics.checkpoints_published.saturating_add(1);

        match self.pin_batcher.enqueue(&published)? {
            EnqueueOutcome::Queued
            | EnqueueOutcome::AlreadyQueued
            | EnqueueOutcome::AlreadyConfirmed => {
                if let Some(state) = self.agents.get_mut(&agent_id) {
                    state.last_enqueued_seq = Some(next_seq);
                }
            }
        }
        Ok(Some(published))
    }

    /// Runs `PinBatcher::tick` after verifying the coordinator session key
    /// binding, and applies every `ConfirmedPin` back into `CheckpointStreamer`.
    pub fn tick_pins(
        &mut self,
        ctx: &mut WorkerContext,
        coordinator: &mut dyn Coordinator,
        coord_session: &CoordinatorSession,
        now_ms: u64,
    ) -> Result<PinTickReport, CheckpointServiceError> {
        if self.config.verify_bound_key_on_tick
            && !ct_eq(
                coord_session.instance_key().as_bytes(),
                self.expected_instance_key.as_bytes(),
            )
        {
            return Err(CheckpointServiceError::InstanceKeyMismatch);
        }
        let pin_report = self.pin_batcher.tick(coordinator, coord_session, now_ms);
        for confirmed in &pin_report.confirmed {
            PinBatcher::apply_confirmed_to_streamer(&mut self.streamer, confirmed)?;
            self.metrics.pins_confirmed = self.metrics.pins_confirmed.saturating_add(1);
        }
        for _ in &pin_report.retried {
            self.metrics.pins_retried = self.metrics.pins_retried.saturating_add(1);
        }
        for failed in &pin_report.failed {
            self.metrics.pins_failed = self.metrics.pins_failed.saturating_add(1);
            if let Some(state) = self.agents.get_mut(&failed.identity.agent_id) {
                state.last_enqueued_seq = self
                    .pin_batcher
                    .lineage_head(state.lineage_id)
                    .map(|(_, seq)| seq);
            }
        }
        ctx.record_checkpoint_tick();
        self.metrics.ticks = self.metrics.ticks.saturating_add(1);
        Ok(pin_report)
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
