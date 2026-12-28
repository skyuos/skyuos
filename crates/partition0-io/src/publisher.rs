//! Ordered checkpoint publisher and per-tenant packfile tick bundler (`CK06`).
//!
//! Implements the publication contract in `docs/skyuos-design.md` §6.5 & §7.1:
//! - **Strict 3-phase publication order:** For every checkpoint, uploads and
//!   confirms **all packfiles** first, then the sealed **index**, and only then
//!   the canonical **manifest**. Any failure, partial upload, or checksum
//!   mismatch aborts promotion strictly before uploading downstream artifacts.
//! - **Read-after-write checksum confirmation:** Every `put_object` reply is
//!   verified in constant time against the locally computed `BLAKE3-256` digest
//!   and byte length of the uploaded ciphertext. When
//!   [`PublisherConfig::verify_read_after_write`] is enabled (the default), a
//!   subsequent `head_object` check confirms read-after-write visibility and
//!   digest agreement.
//! - **Per-tenant 16 MiB / end-of-tick packfile closure:** Supports batching
//!   extents across multiple agents sharing one [`TenantId`] (never mixing
//!   tenants in a packfile), closing a tenant's packfile immediately upon
//!   reaching [`PACKFILE_MAX_BYTES`] (16 MiB, or configured
//!   [`PublisherConfig::max_packfile_bytes`]) or at end-of-tick (`flush_tick` /
//!   `flush_tenant_tick`), whichever comes first.
//! - **Single-use key & safe retry discipline:** Retrying a failed upload
//!   re-uploads the exact identical ciphertext bytes under the same object key
//!   without ever re-encrypting under a reused `PackId`/`IndexId`. Any attempt
//!   to reuse a previously submitted object key with different ciphertext bytes
//!   fails closed with [`PublisherError::DuplicateKeyMismatch`].
//! - **`CK07` metadata preservation:** [`PublishedCheckpoint`] preserves
//!   `epoch`, `base_gen`, `local_txg`, `root_bp`, `base`, and `manifest_id` so
//!   `CK07-pin-batcher` can build [`PinRootEntry`] batches and confirm pins
//!   directly.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ckpt_types::{
    CheckpointManifest, ManifestError, ManifestId, ObjectRef, DIGEST_128_LEN, DIGEST_256_LEN,
    MAX_OBJECT_KEY_LEN, MAX_PACKS,
};
use snapfs_core::{BlkPtr, Txg};
use zeroize::Zeroizing;

use crate::coordinator::{LineageId, PinRootEntry};
use crate::identity::EntropySource;
use crate::l3_forwarder::AgentId;
use crate::object_store::{ObjectStore, ObjectStoreError};
use crate::packfile::{
    ExtentKey, IndexId, PackId, PackIndex, PackIndexPack, PackfileError, PackfileWriter, TenantId,
    WrittenExtent, EXTENT_HEADER_LEN, PACKFILE_CHUNK_OVERHEAD, PACKFILE_CHUNK_SIZE,
    PACKFILE_DEK_LEN, PACKFILE_MAX_BYTES,
};
use crate::streamer::StagedCheckpoint;

/// Reserve length for `"/pack-"` + 32 hex chars.
const PACK_KEY_SUFFIX_LEN: usize = 38;
/// Reserve length for `"/index-"` + 32 hex chars.
const INDEX_KEY_SUFFIX_LEN: usize = 39;
/// Reserve length for `"/manifest-"` + 64 hex chars.
const MANIFEST_KEY_SUFFIX_LEN: usize = 74;

/// Publication phase at which an upload, validation, or confirmation occurred.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PublishPhase {
    /// Phase 1: encrypted packfile object(s).
    Packfile,
    /// Phase 2: sealed [`PackIndex`] object.
    Index,
    /// Phase 3: canonical [`CheckpointManifest`] object.
    Manifest,
}

impl fmt::Display for PublishPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packfile => f.write_str("packfile"),
            Self::Index => f.write_str("index"),
            Self::Manifest => f.write_str("manifest"),
        }
    }
}

/// Reason a store confirmation [`ObjectRef`] disagreed with the uploaded ciphertext.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ConfirmationMismatchKind {
    /// Returned key differed from the requested object key.
    KeyMismatch,
    /// Returned byte length differed from the uploaded ciphertext length.
    LengthMismatch,
    /// Returned `BLAKE3-256` digest differed from the computed ciphertext digest.
    ChecksumMismatch,
}

impl fmt::Display for ConfirmationMismatchKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyMismatch => f.write_str("key mismatch"),
            Self::LengthMismatch => f.write_str("length mismatch"),
            Self::ChecksumMismatch => f.write_str("BLAKE3-256 checksum mismatch"),
        }
    }
}

/// Errors produced by [`CheckpointPublisher`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PublisherError {
    /// Underlying [`ObjectStore`] operation failed during `phase`.
    ObjectStore {
        /// Publication phase where the error occurred.
        phase: PublishPhase,
        /// Underlying store error.
        err: ObjectStoreError,
    },
    /// Confirmation [`ObjectRef`] returned by `put_object` or `head_object`
    /// did not match the uploaded ciphertext bytes.
    ConfirmationMismatch {
        /// Publication phase where confirmation failed.
        phase: PublishPhase,
        /// Specific field that mismatched.
        kind: ConfirmationMismatchKind,
    },
    /// Local staging bytes had a different length than the declared [`ObjectRef`].
    LocalLengthMismatch {
        /// Publication phase of the mismatched artifact.
        phase: PublishPhase,
        /// Declared length from `ObjectRef::len`.
        expected: u64,
        /// Actual byte length of the buffer.
        found: u64,
    },
    /// Local staging bytes failed constant-time `BLAKE3-256` verification
    /// against the declared [`ObjectRef`].
    LocalDigestMismatch {
        /// Publication phase of the mismatched artifact.
        phase: PublishPhase,
    },
    /// Declared [`ObjectRef`] failed `ckpt-types` validation.
    InvalidObjectRef {
        /// Publication phase of the invalid reference.
        phase: PublishPhase,
    },
    /// A key prefix was empty, contained a NUL byte, or left insufficient
    /// headroom within [`MAX_OBJECT_KEY_LEN`].
    InvalidKeyPrefix,
    /// Two artifacts within the same checkpoint shared an object key or [`PackId`].
    DuplicateArtifactKey,
    /// An object key previously submitted to this publisher was supplied again
    /// with a different byte length or `BLAKE3-256` digest.
    DuplicateKeyMismatch,
    /// A duplicate [`ExtentKey`] was appended for the same agent in the same tick.
    DuplicateExtentKey,
    /// [`PublisherConfig::max_packfile_bytes`] was `0` or exceeded [`PACKFILE_MAX_BYTES`].
    InvalidMaxPackfileBytes,
    /// Attempted to register a [`TenantId`] that is already registered.
    DuplicateTenant,
    /// Attempted to register a `tenant_prefix` already owned by another tenant.
    DuplicateTenantPrefix,
    /// Referenced [`TenantId`] is not registered with this publisher.
    UnknownTenant,
    /// Agent partition ID `0` is reserved for Partition 0 itself.
    InvalidAgentId(u16),
    /// A queued checkpoint for the same agent is already pending in this tenant tick.
    DuplicateAgentCheckpoint(AgentId),
    /// Packfile count exceeded [`MAX_PACKS`].
    TooManyPacks(usize),
    /// Canonical [`CheckpointManifest`] validation or encoding failed.
    Manifest(ManifestError),
    /// `CK04` packfile or sealed [`PackIndex`] operation failed.
    Packfile(PackfileError),
    /// Checked integer arithmetic overflowed.
    IntegerOverflow,
}

impl fmt::Display for PublisherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ObjectStore { phase, err } => {
                write!(f, "object store error during {phase} upload: {err}")
            }
            Self::ConfirmationMismatch { phase, kind } => {
                write!(f, "{phase} upload confirmation failed: {kind}")
            }
            Self::LocalLengthMismatch {
                phase,
                expected,
                found,
            } => write!(
                f,
                "local {phase} length mismatch: expected {expected}, found {found}"
            ),
            Self::LocalDigestMismatch { phase } => {
                write!(f, "local {phase} BLAKE3-256 digest mismatch")
            }
            Self::InvalidObjectRef { phase } => write!(f, "invalid {phase} ObjectRef"),
            Self::InvalidKeyPrefix => f.write_str("invalid object key prefix"),
            Self::DuplicateArtifactKey => {
                f.write_str("duplicate object key or pack ID in checkpoint")
            }
            Self::DuplicateKeyMismatch => {
                f.write_str("duplicate object key submitted with different ciphertext")
            }
            Self::DuplicateExtentKey => {
                f.write_str("duplicate extent key for agent in current tick")
            }
            Self::InvalidMaxPackfileBytes => {
                write!(f, "max_packfile_bytes must be in 1..={PACKFILE_MAX_BYTES}")
            }
            Self::DuplicateTenant => f.write_str("tenant already registered with publisher"),
            Self::DuplicateTenantPrefix => {
                f.write_str("tenant prefix already registered to another tenant")
            }
            Self::UnknownTenant => f.write_str("unknown tenant"),
            Self::InvalidAgentId(id) => write!(f, "invalid agent partition id: {id}"),
            Self::DuplicateAgentCheckpoint(id) => {
                write!(f, "checkpoint already queued for agent {}", id.0)
            }
            Self::TooManyPacks(n) => write!(f, "too many packs: {n} (max {MAX_PACKS})"),
            Self::Manifest(err) => write!(f, "manifest error: {err}"),
            Self::Packfile(err) => write!(f, "packfile error: {err}"),
            Self::IntegerOverflow => f.write_str("integer overflow in publisher"),
        }
    }
}

impl core::error::Error for PublisherError {}

impl From<ManifestError> for PublisherError {
    #[inline]
    fn from(err: ManifestError) -> Self {
        Self::Manifest(err)
    }
}

impl From<PackfileError> for PublisherError {
    #[inline]
    fn from(err: PackfileError) -> Self {
        Self::Packfile(err)
    }
}

/// Configuration controlling confirmation checks and packfile closure threshold.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PublisherConfig {
    /// Issue a read-after-write `head_object` check after every `put_object`
    /// and verify its key, length, and `BLAKE3-256` digest match the uploaded
    /// ciphertext. Defaults to `true`.
    pub verify_read_after_write: bool,
    /// Maximum encoded wire size (in bytes) before a tenant packfile is closed
    /// immediately during extent batching. Must be in `1..=PACKFILE_MAX_BYTES`.
    /// Defaults to [`PACKFILE_MAX_BYTES`] (16 MiB).
    pub max_packfile_bytes: usize,
}

impl Default for PublisherConfig {
    fn default() -> Self {
        Self {
            verify_read_after_write: true,
            max_packfile_bytes: PACKFILE_MAX_BYTES,
        }
    }
}

impl PublisherConfig {
    /// Validates configuration invariants.
    pub fn validate(&self) -> Result<(), PublisherError> {
        if self.max_packfile_bytes == 0 || self.max_packfile_bytes > PACKFILE_MAX_BYTES {
            return Err(PublisherError::InvalidMaxPackfileBytes);
        }
        Ok(())
    }
}

/// Manifest metadata supplied when publishing a [`StagedCheckpoint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishMetadata {
    /// Monotonic manifest sequence number (`base.seq + 1` when `base` is `Some`,
    /// `0` only when `base` is `None`).
    pub seq: u64,
    /// Fencing writer epoch returned by `AcquireWriter` or `Fork`.
    pub writer_epoch: u64,
    /// Object-store key prefix under which the content-addressed manifest
    /// (`{manifest_prefix}/manifest-{hex32(manifest_id)}`) is uploaded.
    pub manifest_prefix: String,
}

impl PublishMetadata {
    /// Creates validated publication metadata for a manifest.
    pub fn new(
        seq: u64,
        writer_epoch: u64,
        manifest_prefix: impl Into<String>,
    ) -> Result<Self, PublisherError> {
        let meta = Self {
            seq,
            writer_epoch,
            manifest_prefix: manifest_prefix.into(),
        };
        validate_prefix(&meta.manifest_prefix, MANIFEST_KEY_SUFFIX_LEN)?;
        Ok(meta)
    }
}

/// Per-agent checkpoint metadata queued to join a shared tenant tick bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingAgentCheckpoint {
    /// Agent partition producing this checkpoint.
    pub agent_id: AgentId,
    /// Single-writer lineage identifier for this checkpoint.
    pub lineage_id: LineageId,
    /// Monotonic manifest sequence number (`base.seq + 1` when `base` is `Some`).
    pub seq: u64,
    /// Fencing writer epoch returned by `AcquireWriter` or `Fork`.
    pub writer_epoch: u64,
    /// Sender pool-local committed TXG (`sender_txg` on the manifest).
    pub local_txg: Txg,
    /// Pinned `ObjSetRoot` block pointer.
    pub root_bp: BlkPtr,
    /// Sender physical root digest (`BLAKE3-128`).
    pub root_phys_blake3: [u8; DIGEST_128_LEN],
    /// Placement-independent logical dataset digest (`BLAKE3-128`).
    pub root_logical_blake3: [u8; DIGEST_128_LEN],
    /// Parent manifest ID for incremental sends, or `None` for full sends.
    pub base: Option<ManifestId>,
    /// Object-store prefix for this agent's sealed [`PackIndex`].
    pub index_prefix: String,
    /// Object-store prefix for this agent's canonical [`CheckpointManifest`].
    pub manifest_prefix: String,
    /// Agent restart epoch preserved for `CK07` / `confirm_staged_pin`.
    pub epoch: u64,
    /// Base-record generation preserved for `CK07` / `confirm_staged_pin`.
    pub base_gen: u64,
    /// Guest send hold ID associated with this checkpoint.
    pub hold_id: u64,
    /// Whether `SnapRelease(Staged)` has already been posted.
    pub release_posted: bool,
}

impl PendingAgentCheckpoint {
    /// Validates agent ID, prefixes, and `seq`/`base` manifest invariants.
    pub fn validate(&self) -> Result<(), PublisherError> {
        if self.agent_id.0 == 0 {
            return Err(PublisherError::InvalidAgentId(0));
        }
        if self.base.is_some() && self.seq == 0 {
            return Err(PublisherError::Manifest(ManifestError::InvalidSeq));
        }
        validate_prefix(&self.index_prefix, INDEX_KEY_SUFFIX_LEN)?;
        validate_prefix(&self.manifest_prefix, MANIFEST_KEY_SUFFIX_LEN)?;
        Ok(())
    }
}

/// Summary of a tenant packfile closed at [`PublisherConfig::max_packfile_bytes`]
/// or at end-of-tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedPack {
    /// Single tenant owning this packfile.
    pub tenant_id: TenantId,
    /// Single-use random pack ID.
    pub pack_id: PackId,
    /// Content-addressed [`ObjectRef`] computed over the sealed ciphertext.
    pub object_ref: ObjectRef,
    /// Number of extents contained in this packfile.
    pub extent_count: usize,
    /// Total decrypted plaintext stream byte length.
    pub stream_len: u64,
    /// Total encrypted 64 KiB chunk count.
    pub chunk_count: u32,
    /// `true` if closed because it hit the size cap; `false` if closed on tick flush.
    pub closed_full: bool,
}

/// Published checkpoint bundle returned after packfiles, index, and manifest
/// are all uploaded and checksum-confirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedCheckpoint {
    /// Agent partition that produced this checkpoint.
    pub agent_id: AgentId,
    /// Single tenant owning all referenced packfiles and the sealed index.
    pub tenant_id: TenantId,
    /// Single-writer lineage identifier.
    pub lineage_id: LineageId,
    /// Manifest sequence number.
    pub seq: u64,
    /// Fencing writer epoch.
    pub writer_epoch: u64,
    /// Sender pool-local committed TXG (`sender_txg`).
    pub local_txg: Txg,
    /// Pinned `ObjSetRoot` block pointer.
    pub root_bp: BlkPtr,
    /// Sender physical root digest (`BLAKE3-128`).
    pub root_phys_blake3: [u8; DIGEST_128_LEN],
    /// Placement-independent logical dataset digest (`BLAKE3-128`).
    pub root_logical_blake3: [u8; DIGEST_128_LEN],
    /// Parent manifest ID (`expected_head` for `PinRoots`), or `None`.
    pub base: Option<ManifestId>,
    /// Content-addressed manifest ID (`new_head` for `PinRoots`).
    pub manifest_id: ManifestId,
    /// Confirmed [`ObjectRef`] for the uploaded manifest bytes.
    pub manifest_ref: ObjectRef,
    /// Canonical [`CheckpointManifest`] that was encoded and uploaded.
    pub manifest: CheckpointManifest,
    /// Confirmed [`ObjectRef`] for the uploaded sealed [`PackIndex`].
    pub index_ref: ObjectRef,
    /// Confirmed [`ObjectRef`]s for all uploaded packfiles referenced by the manifest.
    pub pack_refs: Vec<ObjectRef>,
    /// Agent restart epoch preserved from `StagedCheckpoint` for `CK07`.
    pub epoch: u64,
    /// Base-record generation preserved from `StagedCheckpoint` for `CK07`.
    pub base_gen: u64,
    /// Guest send hold ID associated with this checkpoint.
    pub hold_id: u64,
    /// Whether `SnapRelease(Staged)` has already been posted.
    pub release_posted: bool,
}

impl PublishedCheckpoint {
    /// Builds the [`PinRootEntry`] for `CK07-pin-batcher` / `Coordinator::pin_roots`.
    #[inline]
    #[must_use]
    pub const fn pin_root_entry(&self) -> PinRootEntry {
        PinRootEntry {
            lineage_id: self.lineage_id,
            writer_epoch: self.writer_epoch,
            expected_head: self.base,
            new_head: self.manifest_id,
        }
    }
}

/// Outcome of flushing and publishing a single tenant's tick bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantTickReport {
    /// Tenant flushed in this report.
    pub tenant_id: TenantId,
    /// Confirmed [`ObjectRef`]s of all packfiles uploaded in Phase 1.
    pub uploaded_packs: Vec<ObjectRef>,
    /// Checkpoints published and confirmed through all 3 phases.
    pub published: Vec<PublishedCheckpoint>,
}

/// Aggregated per-tenant outcomes returned by [`CheckpointPublisher::flush_tick`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TickPublishReport {
    /// Independent outcome for each registered tenant that had pending work.
    pub tenants: Vec<(TenantId, Result<TenantTickReport, PublisherError>)>,
}

impl TickPublishReport {
    /// Returns `true` if every tenant tick succeeded.
    #[must_use]
    pub fn all_succeeded(&self) -> bool {
        self.tenants.iter().all(|(_, res)| res.is_ok())
    }

    /// Collects references to all successfully published checkpoints across tenants.
    #[must_use]
    pub fn published(&self) -> Vec<&PublishedCheckpoint> {
        let mut out = Vec::new();
        for (_, res) in &self.tenants {
            if let Ok(report) = res {
                out.extend(report.published.iter());
            }
        }
        out
    }

    /// Collects references to all tenant errors encountered during this tick.
    #[must_use]
    pub fn failures(&self) -> Vec<(&TenantId, PublisherError)> {
        let mut out = Vec::new();
        for (tenant_id, res) in &self.tenants {
            if let Err(err) = res {
                out.push((tenant_id, *err));
            }
        }
        out
    }
}

/// Cumulative counters tracked by [`CheckpointPublisher`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherMetrics {
    /// Packfile objects uploaded and confirmed.
    pub packs_uploaded: u64,
    /// Total packfile ciphertext bytes uploaded and confirmed.
    pub pack_bytes_uploaded: u64,
    /// Sealed index objects uploaded and confirmed.
    pub indices_uploaded: u64,
    /// Total sealed index ciphertext bytes uploaded and confirmed.
    pub index_bytes_uploaded: u64,
    /// Manifest objects uploaded and confirmed.
    pub manifests_uploaded: u64,
    /// Total manifest bytes uploaded and confirmed.
    pub manifest_bytes_uploaded: u64,
    /// Successful read-after-write `head_object` confirmations.
    pub head_confirmations: u64,
    /// Failed `put_object` or `head_object` operations.
    pub upload_failures: u64,
    /// Detected local or remote digest/length/key mismatches.
    pub checksum_mismatches: u64,
    /// Rejected attempts to reuse an object key with different ciphertext.
    pub duplicate_key_rejections: u64,
    /// Tenant tick flushes executed.
    pub ticks_flushed: u64,
    /// Tenant packfiles closed immediately upon reaching the size cap.
    pub packfiles_closed_full: u64,
    /// Tenant packfiles closed at the end of a tick while below the size cap.
    pub packfiles_closed_tick: u64,
}

/// Builds the canonical object key for a packfile (`{prefix}/pack-{hex16}`).
pub fn pack_object_key(prefix: &str, pack_id: &PackId) -> Result<String, PublisherError> {
    validate_prefix(prefix, PACK_KEY_SUFFIX_LEN)?;
    Ok(format!("{prefix}/pack-{}", format_hex(pack_id.as_bytes())))
}

/// Builds the canonical object key for a sealed index (`{prefix}/index-{hex16}`).
pub fn index_object_key(prefix: &str, index_id: &IndexId) -> Result<String, PublisherError> {
    validate_prefix(prefix, INDEX_KEY_SUFFIX_LEN)?;
    Ok(format!(
        "{prefix}/index-{}",
        format_hex(index_id.as_bytes())
    ))
}

/// Builds the canonical content-addressed object key for a manifest
/// (`{prefix}/manifest-{hex32}`).
pub fn manifest_object_key(
    prefix: &str,
    manifest_id: &ManifestId,
) -> Result<String, PublisherError> {
    validate_prefix(prefix, MANIFEST_KEY_SUFFIX_LEN)?;
    Ok(format!(
        "{prefix}/manifest-{}",
        format_hex(manifest_id.as_bytes())
    ))
}

struct SealedTenantPack {
    index_pack: PackIndexPack,
    bytes: Vec<u8>,
}

struct PreparedAgentPublish {
    checkpoint: PendingAgentCheckpoint,
    index_ref: ObjectRef,
    index_bytes: Vec<u8>,
    manifest: CheckpointManifest,
    manifest_id: ManifestId,
    manifest_ref: ObjectRef,
    manifest_bytes: Vec<u8>,
    pack_refs: Vec<ObjectRef>,
}

struct TenantPackState {
    tenant_id: TenantId,
    tenant_prefix: String,
    dek: Zeroizing<[u8; PACKFILE_DEK_LEN]>,
    open_writer: Option<PackfileWriter>,
    closed_packs: Vec<SealedTenantPack>,
    pack_summaries: BTreeMap<PackId, PackIndexPack>,
    agent_extents: BTreeMap<AgentId, Vec<(ExtentKey, WrittenExtent)>>,
    agent_extent_keys: BTreeMap<AgentId, BTreeSet<ExtentKey>>,
    queued_checkpoints: BTreeMap<AgentId, PendingAgentCheckpoint>,
    prepared: BTreeMap<AgentId, PreparedAgentPublish>,
}

impl fmt::Debug for TenantPackState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantPackState")
            .field("tenant_id", &self.tenant_id)
            .field("tenant_prefix", &self.tenant_prefix)
            .field("dek", &"[REDACTED]")
            .field("has_open_writer", &self.open_writer.is_some())
            .field("closed_packs", &self.closed_packs.len())
            .field("queued_checkpoints", &self.queued_checkpoints.len())
            .field("prepared", &self.prepared.len())
            .finish()
    }
}

impl TenantPackState {
    fn new(tenant_id: TenantId, tenant_prefix: String, dek: [u8; PACKFILE_DEK_LEN]) -> Self {
        Self {
            tenant_id,
            tenant_prefix,
            dek: Zeroizing::new(dek),
            open_writer: None,
            closed_packs: Vec::new(),
            pack_summaries: BTreeMap::new(),
            agent_extents: BTreeMap::new(),
            agent_extent_keys: BTreeMap::new(),
            queued_checkpoints: BTreeMap::new(),
            prepared: BTreeMap::new(),
        }
    }

    fn has_pending_work(&self) -> bool {
        self.open_writer.is_some()
            || !self.closed_packs.is_empty()
            || !self.queued_checkpoints.is_empty()
            || !self.prepared.is_empty()
    }

    fn seal_open_writer(
        &mut self,
        closed_full: bool,
    ) -> Result<Option<ClosedPack>, PublisherError> {
        let Some(pack_id) = self.open_writer.as_ref().map(PackfileWriter::pack_id) else {
            return Ok(None);
        };
        let pack_key = pack_object_key(&self.tenant_prefix, &pack_id)?;
        let writer = self.open_writer.take().expect("open_writer checked above");
        let sealed = writer.finish()?;
        let index_pack = sealed.index_pack(pack_key)?;
        let summary = ClosedPack {
            tenant_id: self.tenant_id.clone(),
            pack_id: sealed.pack_id,
            object_ref: index_pack.object_ref.clone(),
            extent_count: sealed.extent_count,
            stream_len: sealed.stream_len,
            chunk_count: sealed.chunk_count,
            closed_full,
        };
        self.pack_summaries
            .insert(sealed.pack_id, index_pack.clone());
        self.closed_packs.push(SealedTenantPack {
            index_pack,
            bytes: sealed.bytes,
        });
        Ok(Some(summary))
    }

    fn record_extent(&mut self, agent_id: AgentId, extent_key: ExtentKey, written: WrittenExtent) {
        self.agent_extent_keys
            .entry(agent_id)
            .or_default()
            .insert(extent_key.clone());
        self.agent_extents
            .entry(agent_id)
            .or_default()
            .push((extent_key, written));
    }

    fn prepare_queued<E: EntropySource + ?Sized>(
        &mut self,
        rng: &mut E,
    ) -> Result<(), PublisherError> {
        let pending_agents: Vec<AgentId> = self.queued_checkpoints.keys().copied().collect();
        for agent_id in pending_agents {
            let cp = match self.queued_checkpoints.get(&agent_id) {
                Some(cp) => cp.clone(),
                None => continue,
            };

            let mut index = PackIndex::new(self.tenant_id.clone());
            let mut used_packs: BTreeSet<PackId> = BTreeSet::new();
            if let Some(extents) = self.agent_extents.get(&agent_id) {
                for (ext_key, written) in extents {
                    if used_packs.insert(written.pack_id) {
                        let pack_meta = self
                            .pack_summaries
                            .get(&written.pack_id)
                            .ok_or(PublisherError::Packfile(PackfileError::UnknownPackId))?;
                        index.add_pack(pack_meta.clone())?;
                    }
                    index.add_written_extent(ext_key.clone(), written)?;
                }
            }

            let pack_refs: Vec<ObjectRef> = index
                .packs()
                .values()
                .map(|p| p.object_ref.clone())
                .collect();
            if pack_refs.len() > MAX_PACKS {
                return Err(PublisherError::TooManyPacks(pack_refs.len()));
            }

            let (index_bytes, index_id) = index.encode_sealed(&self.dek, rng)?;
            let index_key = index_object_key(&cp.index_prefix, &index_id)?;
            let index_len =
                u64::try_from(index_bytes.len()).map_err(|_| PublisherError::IntegerOverflow)?;
            let index_ref = ObjectRef {
                key: index_key,
                len: index_len,
                blake3_256: *blake3::hash(&index_bytes).as_bytes(),
            };
            index_ref
                .validate()
                .map_err(|_| PublisherError::InvalidObjectRef {
                    phase: PublishPhase::Index,
                })?;

            let manifest = CheckpointManifest {
                lineage_id: cp.lineage_id,
                seq: cp.seq,
                writer_epoch: cp.writer_epoch,
                sender_txg: cp.local_txg.get(),
                root_phys_blake3: cp.root_phys_blake3,
                root_logical_blake3: cp.root_logical_blake3,
                base: cp.base,
                index: index_ref.clone(),
                packs: pack_refs.clone(),
            };
            let (manifest_bytes, manifest_id) = manifest.encode_with_id()?;
            let manifest_key = manifest_object_key(&cp.manifest_prefix, &manifest_id)?;
            let manifest_len =
                u64::try_from(manifest_bytes.len()).map_err(|_| PublisherError::IntegerOverflow)?;
            let manifest_ref = ObjectRef {
                key: manifest_key,
                len: manifest_len,
                blake3_256: *manifest_id.as_bytes(),
            };
            manifest_ref
                .validate()
                .map_err(|_| PublisherError::InvalidObjectRef {
                    phase: PublishPhase::Manifest,
                })?;

            ensure_distinct_artifact_keys(&pack_refs, &index_ref.key, &manifest_ref.key)?;

            self.queued_checkpoints.remove(&agent_id);
            self.prepared.insert(
                agent_id,
                PreparedAgentPublish {
                    checkpoint: cp,
                    index_ref,
                    index_bytes,
                    manifest,
                    manifest_id,
                    manifest_ref,
                    manifest_bytes,
                    pack_refs,
                },
            );
        }
        Ok(())
    }
}

/// Ordered `CK06` checkpoint publisher with checksum confirmation and
/// per-tenant 16 MiB / end-of-tick packfile batching.
pub struct CheckpointPublisher {
    config: PublisherConfig,
    metrics: PublisherMetrics,
    /// Every `(key -> (len, blake3_256))` previously submitted to `put_object`.
    /// Prevents reusing a key with different (e.g., re-encrypted) ciphertext.
    seen_objects: BTreeMap<String, (u64, [u8; DIGEST_256_LEN])>,
    /// Keys confirmed via `put_object` (and `head_object` when configured).
    confirmed_objects: BTreeSet<String>,
    /// FIFO confirmation order enabling bounded pruning via [`Self::prune_confirmed_keys`].
    confirmed_order: VecDeque<String>,
    /// Per-tenant packfile accumulators (never mixing tenants in one packfile).
    tenants: BTreeMap<TenantId, TenantPackState>,
}

impl fmt::Debug for CheckpointPublisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckpointPublisher")
            .field("config", &self.config)
            .field("metrics", &self.metrics)
            .field("seen_objects", &self.seen_objects.len())
            .field("confirmed_objects", &self.confirmed_objects.len())
            .field("tenants", &self.tenants)
            .finish()
    }
}

impl Default for CheckpointPublisher {
    fn default() -> Self {
        Self::new()
    }
}

impl CheckpointPublisher {
    /// Creates a publisher with default configuration (read-after-write `head_object`
    /// confirmation enabled, 16 MiB packfile close cap).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            config: PublisherConfig {
                verify_read_after_write: true,
                max_packfile_bytes: PACKFILE_MAX_BYTES,
            },
            metrics: PublisherMetrics {
                packs_uploaded: 0,
                pack_bytes_uploaded: 0,
                indices_uploaded: 0,
                index_bytes_uploaded: 0,
                manifests_uploaded: 0,
                manifest_bytes_uploaded: 0,
                head_confirmations: 0,
                upload_failures: 0,
                checksum_mismatches: 0,
                duplicate_key_rejections: 0,
                ticks_flushed: 0,
                packfiles_closed_full: 0,
                packfiles_closed_tick: 0,
            },
            seen_objects: BTreeMap::new(),
            confirmed_objects: BTreeSet::new(),
            confirmed_order: VecDeque::new(),
            tenants: BTreeMap::new(),
        }
    }

    /// Creates a publisher with explicit validated configuration.
    pub fn with_config(config: PublisherConfig) -> Result<Self, PublisherError> {
        config.validate()?;
        let mut publisher = Self::new();
        publisher.config = config;
        Ok(publisher)
    }

    /// Returns the active publisher configuration.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> &PublisherConfig {
        &self.config
    }

    /// Returns cumulative publisher metrics.
    #[inline]
    #[must_use]
    pub const fn metrics(&self) -> &PublisherMetrics {
        &self.metrics
    }

    /// Returns the number of distinct object keys submitted to this publisher.
    #[inline]
    #[must_use]
    pub fn seen_key_count(&self) -> usize {
        self.seen_objects.len()
    }

    /// Returns the number of distinct object keys confirmed on the object store.
    #[inline]
    #[must_use]
    pub fn confirmed_key_count(&self) -> usize {
        self.confirmed_objects.len()
    }

    /// Prunes the oldest confirmed object keys from both `confirmed_objects` and
    /// `seen_objects` so tracking memory remains bounded at `max_retained`.
    ///
    /// Unconfirmed keys in `seen_objects` (e.g., pending retries after partial
    /// uploads) are never removed by this call. Returns the number of keys pruned.
    pub fn prune_confirmed_keys(&mut self, max_retained: usize) -> usize {
        let mut pruned = 0usize;
        while self.confirmed_objects.len() > max_retained {
            let Some(oldest) = self.confirmed_order.pop_front() else {
                break;
            };
            if self.confirmed_objects.remove(&oldest) {
                self.seen_objects.remove(&oldest);
                pruned = pruned.saturating_add(1);
            }
        }
        pruned
    }

    /// Removes the specified confirmed object keys from both `confirmed_objects`
    /// and `seen_objects` (leaving any unconfirmed retry keys untouched).
    pub fn forget_confirmed_keys(&mut self, keys: &[String]) -> usize {
        let mut removed = 0usize;
        for key in keys {
            if self.confirmed_objects.remove(key) {
                self.seen_objects.remove(key);
                removed = removed.saturating_add(1);
            }
        }
        if removed > 0 {
            self.confirmed_order
                .retain(|k| self.confirmed_objects.contains(k));
        }
        removed
    }

    /// Removes abandoned (exhausted or terminal) object keys from both
    /// `seen_objects` and `confirmed_objects` so long-running workers do not
    /// accumulate dead keys. Callers must only pass keys that will never be
    /// retried.
    pub fn forget_abandoned_keys(&mut self, keys: &[String]) -> usize {
        let mut removed = 0usize;
        for key in keys {
            let had_seen = self.seen_objects.remove(key).is_some();
            let had_conf = self.confirmed_objects.remove(key);
            if had_seen || had_conf {
                removed = removed.saturating_add(1);
            }
        }
        if removed > 0 {
            self.confirmed_order
                .retain(|k| self.confirmed_objects.contains(k));
        }
        removed
    }

    /// Registers a tenant and its DEK for multi-agent tick packfile batching.
    ///
    /// Rejects duplicate tenant IDs, invalid prefixes, and all-zero DEKs.
    pub fn register_tenant(
        &mut self,
        tenant_id: TenantId,
        tenant_prefix: impl Into<String>,
        tenant_dek: [u8; PACKFILE_DEK_LEN],
    ) -> Result<(), PublisherError> {
        if self.tenants.contains_key(&tenant_id) {
            return Err(PublisherError::DuplicateTenant);
        }
        let prefix = tenant_prefix.into();
        validate_prefix(&prefix, PACK_KEY_SUFFIX_LEN)?;
        if self.tenants.values().any(|t| t.tenant_prefix == prefix) {
            return Err(PublisherError::DuplicateTenantPrefix);
        }
        if tenant_dek.iter().all(|&b| b == 0) {
            return Err(PublisherError::Packfile(PackfileError::DegenerateKey));
        }
        self.tenants.insert(
            tenant_id.clone(),
            TenantPackState::new(tenant_id, prefix, tenant_dek),
        );
        Ok(())
    }

    /// Returns the projected wire byte size of a tenant's currently open
    /// packfile (`0` if no packfile is currently open).
    pub fn tenant_open_pack_bytes(&self, tenant_id: &TenantId) -> Result<usize, PublisherError> {
        let state = self
            .tenants
            .get(tenant_id)
            .ok_or(PublisherError::UnknownTenant)?;
        Ok(state
            .open_writer
            .as_ref()
            .map_or(0, PackfileWriter::current_wire_len))
    }

    /// Returns the number of closed packfiles waiting to be uploaded for `tenant_id`.
    pub fn tenant_closed_pack_count(&self, tenant_id: &TenantId) -> Result<usize, PublisherError> {
        let state = self
            .tenants
            .get(tenant_id)
            .ok_or(PublisherError::UnknownTenant)?;
        Ok(state.closed_packs.len())
    }

    /// Returns the number of prepared (sealed, awaiting upload confirmation)
    /// agent checkpoints retained for retry for `tenant_id`.
    pub fn tenant_prepared_count(&self, tenant_id: &TenantId) -> Result<usize, PublisherError> {
        let state = self
            .tenants
            .get(tenant_id)
            .ok_or(PublisherError::UnknownTenant)?;
        Ok(state.prepared.len())
    }

    /// Appends an extent from `agent_id` into `tenant_id`'s active packfile.
    ///
    /// Multiple agents belonging to the same tenant share the open packfile;
    /// different tenants never share a packfile. Closes the packfile immediately
    /// when it reaches [`PublisherConfig::max_packfile_bytes`] (16 MiB by
    /// default) and opens a fresh writer with a new random single-use [`PackId`].
    /// Returns metadata for any packfile(s) closed during this append.
    pub fn append_tenant_extent<E: EntropySource + ?Sized>(
        &mut self,
        tenant_id: &TenantId,
        agent_id: AgentId,
        extent_key: ExtentKey,
        data: &[u8],
        try_lz4: bool,
        rng: &mut E,
    ) -> Result<Vec<ClosedPack>, PublisherError> {
        if agent_id.0 == 0 {
            return Err(PublisherError::InvalidAgentId(0));
        }
        let max_pack_bytes = self.config.max_packfile_bytes;
        let state = self
            .tenants
            .get_mut(tenant_id)
            .ok_or(PublisherError::UnknownTenant)?;

        if state
            .agent_extent_keys
            .get(&agent_id)
            .is_some_and(|keys| keys.contains(&extent_key))
        {
            return Err(PublisherError::DuplicateExtentKey);
        }

        let mut closed = Vec::new();
        if max_pack_bytes < PACKFILE_MAX_BYTES {
            let exceeds_cap = state.open_writer.as_ref().is_some_and(|w| {
                w.extent_count() > 0
                    && projected_wire_len_after(w, data.len())
                        .is_none_or(|projected| projected > max_pack_bytes)
            });
            if exceeds_cap {
                if let Some(summary) = state.seal_open_writer(true)? {
                    self.metrics.packfiles_closed_full =
                        self.metrics.packfiles_closed_full.saturating_add(1);
                    closed.push(summary);
                }
            }
        }

        if state.open_writer.is_none() {
            let writer = PackfileWriter::new(state.tenant_id.clone(), &state.dek, rng)?;
            state.open_writer = Some(writer);
        }

        let written = match state
            .open_writer
            .as_mut()
            .expect("writer initialized")
            .append_extent_with_compression(data, try_lz4)
        {
            Ok(w) => w,
            Err(PackfileError::PackfileFull) => {
                if let Some(summary) = state.seal_open_writer(true)? {
                    self.metrics.packfiles_closed_full =
                        self.metrics.packfiles_closed_full.saturating_add(1);
                    closed.push(summary);
                }
                let writer = PackfileWriter::new(state.tenant_id.clone(), &state.dek, rng)?;
                state.open_writer = Some(writer);
                state
                    .open_writer
                    .as_mut()
                    .expect("fresh writer initialized")
                    .append_extent_with_compression(data, try_lz4)?
            }
            Err(err) => return Err(PublisherError::Packfile(err)),
        };

        let should_close = state.open_writer.as_ref().is_some_and(|w| {
            w.current_wire_len() >= max_pack_bytes || w.remaining_wire_bytes() == 0
        });
        if should_close {
            if let Some(summary) = state.seal_open_writer(true)? {
                self.metrics.packfiles_closed_full =
                    self.metrics.packfiles_closed_full.saturating_add(1);
                closed.push(summary);
            }
        }

        // Record the extent only after any immediate packfile close succeeds so
        // a failed seal can never strand an unindexed PackId in agent_extents.
        state.record_extent(agent_id, extent_key, written);

        Ok(closed)
    }

    /// Queues an agent checkpoint to be sealed and published with `tenant_id`'s
    /// next tick flush.
    pub fn queue_agent_checkpoint(
        &mut self,
        tenant_id: &TenantId,
        checkpoint: PendingAgentCheckpoint,
    ) -> Result<(), PublisherError> {
        checkpoint.validate()?;
        let state = self
            .tenants
            .get_mut(tenant_id)
            .ok_or(PublisherError::UnknownTenant)?;
        if state.queued_checkpoints.contains_key(&checkpoint.agent_id)
            || state.prepared.contains_key(&checkpoint.agent_id)
        {
            return Err(PublisherError::DuplicateAgentCheckpoint(
                checkpoint.agent_id,
            ));
        }
        state
            .queued_checkpoints
            .insert(checkpoint.agent_id, checkpoint);
        Ok(())
    }

    /// Closes every tenant's currently open packfile (even when below 16 MiB)
    /// without uploading yet.
    pub fn close_open_packfiles(&mut self) -> Result<Vec<ClosedPack>, PublisherError> {
        let mut closed = Vec::new();
        for state in self.tenants.values_mut() {
            if let Some(summary) = state.seal_open_writer(false)? {
                self.metrics.packfiles_closed_tick =
                    self.metrics.packfiles_closed_tick.saturating_add(1);
                closed.push(summary);
            }
        }
        Ok(closed)
    }

    /// Flushes a single tenant's tick bundle:
    /// 1. Closes any open packfile (even if `< 16 MiB`).
    /// 2. Seals any queued agent indices and manifests once (retained in memory
    ///    on upload failure so retries re-upload identical ciphertext bytes).
    /// 3. Uploads and confirms **all packfiles**, then **all indices**, then
    ///    **all manifests** (failing closed on any error/mismatch).
    pub fn flush_tenant_tick<E: EntropySource + ?Sized>(
        &mut self,
        tenant_id: &TenantId,
        store: &mut dyn ObjectStore,
        rng: &mut E,
    ) -> Result<TenantTickReport, PublisherError> {
        if !self.tenants.contains_key(tenant_id) {
            return Err(PublisherError::UnknownTenant);
        }

        // Step 1: Close open packfile (end-of-tick) and prepare sealed indices/manifests once.
        {
            let state = self
                .tenants
                .get_mut(tenant_id)
                .expect("tenant existence checked");
            if state.seal_open_writer(false)?.is_some() {
                self.metrics.packfiles_closed_tick =
                    self.metrics.packfiles_closed_tick.saturating_add(1);
            }
            state.prepare_queued(rng)?;
        }

        // Pre-flight duplicate-key conflict and cross-agent uniqueness check
        // across all phases before any upload begins.
        {
            let state = self
                .tenants
                .get(tenant_id)
                .expect("tenant existence checked");
            let mut tick_pack_ids = BTreeSet::new();
            let mut tick_keys = BTreeSet::new();
            for pack in &state.closed_packs {
                if !tick_pack_ids.insert(pack.index_pack.pack_id) {
                    return Err(PublisherError::DuplicateArtifactKey);
                }
                if !tick_keys.insert(pack.index_pack.object_ref.key.as_str()) {
                    return Err(PublisherError::DuplicateArtifactKey);
                }
                check_seen_conflict(
                    &mut self.metrics,
                    &self.seen_objects,
                    &pack.index_pack.object_ref,
                    &pack.bytes,
                    PublishPhase::Packfile,
                )?;
            }
            for prep in state.prepared.values() {
                if !tick_keys.insert(prep.index_ref.key.as_str())
                    || !tick_keys.insert(prep.manifest_ref.key.as_str())
                {
                    return Err(PublisherError::DuplicateArtifactKey);
                }
                check_seen_conflict(
                    &mut self.metrics,
                    &self.seen_objects,
                    &prep.index_ref,
                    &prep.index_bytes,
                    PublishPhase::Index,
                )?;
                check_seen_conflict(
                    &mut self.metrics,
                    &self.seen_objects,
                    &prep.manifest_ref,
                    &prep.manifest_bytes,
                    PublishPhase::Manifest,
                )?;
            }
        }

        // Step 2: Phase 1 — upload and confirm all closed tenant packfiles.
        let mut uploaded_packs = Vec::new();
        {
            let state = self
                .tenants
                .get(tenant_id)
                .expect("tenant existence checked");
            for pack in &state.closed_packs {
                let confirmed = upload_and_confirm(
                    self.config,
                    &mut self.metrics,
                    &mut self.seen_objects,
                    &mut self.confirmed_objects,
                    &mut self.confirmed_order,
                    store,
                    PublishPhase::Packfile,
                    &pack.index_pack.object_ref,
                    &pack.bytes,
                )?;
                uploaded_packs.push(confirmed);
            }
        }

        // Step 3: Phase 2 — upload and confirm all sealed index objects.
        {
            let state = self
                .tenants
                .get(tenant_id)
                .expect("tenant existence checked");
            for prep in state.prepared.values() {
                upload_and_confirm(
                    self.config,
                    &mut self.metrics,
                    &mut self.seen_objects,
                    &mut self.confirmed_objects,
                    &mut self.confirmed_order,
                    store,
                    PublishPhase::Index,
                    &prep.index_ref,
                    &prep.index_bytes,
                )?;
            }
        }

        // Step 4: Phase 3 — upload and confirm all canonical manifest objects.
        let mut published = Vec::new();
        {
            let state = self
                .tenants
                .get(tenant_id)
                .expect("tenant existence checked");
            for prep in state.prepared.values() {
                let manifest_ref = upload_and_confirm(
                    self.config,
                    &mut self.metrics,
                    &mut self.seen_objects,
                    &mut self.confirmed_objects,
                    &mut self.confirmed_order,
                    store,
                    PublishPhase::Manifest,
                    &prep.manifest_ref,
                    &prep.manifest_bytes,
                )?;
                published.push(PublishedCheckpoint {
                    agent_id: prep.checkpoint.agent_id,
                    tenant_id: state.tenant_id.clone(),
                    lineage_id: prep.checkpoint.lineage_id,
                    seq: prep.checkpoint.seq,
                    writer_epoch: prep.checkpoint.writer_epoch,
                    local_txg: prep.checkpoint.local_txg,
                    root_bp: prep.checkpoint.root_bp,
                    root_phys_blake3: prep.checkpoint.root_phys_blake3,
                    root_logical_blake3: prep.checkpoint.root_logical_blake3,
                    base: prep.checkpoint.base,
                    manifest_id: prep.manifest_id,
                    manifest_ref,
                    manifest: prep.manifest.clone(),
                    index_ref: prep.index_ref.clone(),
                    pack_refs: prep.pack_refs.clone(),
                    epoch: prep.checkpoint.epoch,
                    base_gen: prep.checkpoint.base_gen,
                    hold_id: prep.checkpoint.hold_id,
                    release_posted: prep.checkpoint.release_posted,
                });
            }
        }

        // Clear only uploaded packs and published agents; retain extents and
        // pack summaries for any agent that has not queued its checkpoint yet.
        let state = self
            .tenants
            .get_mut(tenant_id)
            .expect("tenant existence checked");
        let published_agents: Vec<AgentId> = state.prepared.keys().copied().collect();
        for agent_id in published_agents {
            state.agent_extents.remove(&agent_id);
            state.agent_extent_keys.remove(&agent_id);
        }
        state.closed_packs.clear();
        state.prepared.clear();

        let referenced_packs: BTreeSet<PackId> = state
            .agent_extents
            .values()
            .flat_map(|extents| extents.iter().map(|(_, written)| written.pack_id))
            .collect();
        state
            .pack_summaries
            .retain(|pack_id, _| referenced_packs.contains(pack_id));

        self.metrics.ticks_flushed = self.metrics.ticks_flushed.saturating_add(1);

        Ok(TenantTickReport {
            tenant_id: tenant_id.clone(),
            uploaded_packs,
            published,
        })
    }

    /// Flushes every registered tenant that has pending work independently so
    /// one tenant's store failure never blocks another tenant's publication.
    pub fn flush_tick<E: EntropySource + ?Sized>(
        &mut self,
        store: &mut dyn ObjectStore,
        rng: &mut E,
    ) -> TickPublishReport {
        let active_tenants: Vec<TenantId> = self
            .tenants
            .iter()
            .filter(|(_, state)| state.has_pending_work())
            .map(|(id, _)| id.clone())
            .collect();

        let mut tenants = Vec::with_capacity(active_tenants.len());
        for tenant_id in active_tenants {
            let res = self.flush_tenant_tick(&tenant_id, store, rng);
            tenants.push((tenant_id, res));
        }

        TickPublishReport { tenants }
    }

    /// Publishes a `CK05` [`StagedCheckpoint`] in strict order:
    /// `pack*` -> `index` -> `manifest`, confirming every checksum before
    /// advancing to the next phase.
    ///
    /// Performs full local validation and duplicate-key conflict checks before
    /// issuing any `put_object` call. Safe to retry with the exact same
    /// `staged` and `meta` after any transient error or partial upload.
    pub fn publish_staged(
        &mut self,
        store: &mut dyn ObjectStore,
        staged: &StagedCheckpoint,
        meta: &PublishMetadata,
    ) -> Result<PublishedCheckpoint, PublisherError> {
        if staged.agent_id.0 == 0 {
            return Err(PublisherError::InvalidAgentId(0));
        }
        if staged.packs.len() > MAX_PACKS {
            return Err(PublisherError::TooManyPacks(staged.packs.len()));
        }
        validate_prefix(&meta.manifest_prefix, MANIFEST_KEY_SUFFIX_LEN)?;

        // Pre-flight validation: verify all local digests and key uniqueness.
        let mut seen_pack_ids = BTreeSet::new();
        let mut pack_refs = Vec::with_capacity(staged.packs.len());
        for pack in &staged.packs {
            if !seen_pack_ids.insert(pack.pack_id) {
                return Err(PublisherError::DuplicateArtifactKey);
            }
            check_seen_conflict(
                &mut self.metrics,
                &self.seen_objects,
                &pack.object_ref,
                &pack.bytes,
                PublishPhase::Packfile,
            )?;
            pack_refs.push(pack.object_ref.clone());
        }

        check_seen_conflict(
            &mut self.metrics,
            &self.seen_objects,
            &staged.index_ref,
            &staged.index_bytes,
            PublishPhase::Index,
        )?;

        let manifest = CheckpointManifest {
            lineage_id: staged.lineage_id,
            seq: meta.seq,
            writer_epoch: meta.writer_epoch,
            sender_txg: staged.local_txg.get(),
            root_phys_blake3: staged.root_phys_blake3,
            root_logical_blake3: staged.root_logical_blake3,
            base: staged.base,
            index: staged.index_ref.clone(),
            packs: pack_refs.clone(),
        };
        let (manifest_bytes, manifest_id) = manifest.encode_with_id()?;
        let manifest_key = manifest_object_key(&meta.manifest_prefix, &manifest_id)?;
        let manifest_len =
            u64::try_from(manifest_bytes.len()).map_err(|_| PublisherError::IntegerOverflow)?;
        let manifest_ref = ObjectRef {
            key: manifest_key,
            len: manifest_len,
            blake3_256: *manifest_id.as_bytes(),
        };
        check_seen_conflict(
            &mut self.metrics,
            &self.seen_objects,
            &manifest_ref,
            &manifest_bytes,
            PublishPhase::Manifest,
        )?;

        ensure_distinct_artifact_keys(&pack_refs, &staged.index_ref.key, &manifest_ref.key)?;

        // Phase 1: Upload and confirm every packfile before touching the index.
        let mut confirmed_packs = Vec::with_capacity(staged.packs.len());
        for pack in &staged.packs {
            let confirmed = upload_and_confirm(
                self.config,
                &mut self.metrics,
                &mut self.seen_objects,
                &mut self.confirmed_objects,
                &mut self.confirmed_order,
                store,
                PublishPhase::Packfile,
                &pack.object_ref,
                &pack.bytes,
            )?;
            confirmed_packs.push(confirmed);
        }

        // Phase 2: Upload and confirm the sealed index before touching the manifest.
        let confirmed_index = upload_and_confirm(
            self.config,
            &mut self.metrics,
            &mut self.seen_objects,
            &mut self.confirmed_objects,
            &mut self.confirmed_order,
            store,
            PublishPhase::Index,
            &staged.index_ref,
            &staged.index_bytes,
        )?;

        // Phase 3: Upload and confirm the canonical manifest.
        let confirmed_manifest = upload_and_confirm(
            self.config,
            &mut self.metrics,
            &mut self.seen_objects,
            &mut self.confirmed_objects,
            &mut self.confirmed_order,
            store,
            PublishPhase::Manifest,
            &manifest_ref,
            &manifest_bytes,
        )?;

        Ok(PublishedCheckpoint {
            agent_id: staged.agent_id,
            tenant_id: staged.tenant_id.clone(),
            lineage_id: staged.lineage_id,
            seq: meta.seq,
            writer_epoch: meta.writer_epoch,
            local_txg: staged.local_txg,
            root_bp: staged.root_bp,
            root_phys_blake3: staged.root_phys_blake3,
            root_logical_blake3: staged.root_logical_blake3,
            base: staged.base,
            manifest_id,
            manifest_ref: confirmed_manifest,
            manifest,
            index_ref: confirmed_index,
            pack_refs: confirmed_packs,
            epoch: staged.epoch,
            base_gen: staged.base_gen,
            hold_id: staged.hold_id,
            release_posted: staged.release_posted,
        })
    }
}

fn check_seen_conflict(
    metrics: &mut PublisherMetrics,
    seen_objects: &BTreeMap<String, (u64, [u8; DIGEST_256_LEN])>,
    expected_ref: &ObjectRef,
    bytes: &[u8],
    phase: PublishPhase,
) -> Result<[u8; DIGEST_256_LEN], PublisherError> {
    let local_digest = verify_local_object(metrics, expected_ref, bytes, phase)?;
    if let Some(&(prev_len, prev_digest)) = seen_objects.get(&expected_ref.key) {
        if prev_len != expected_ref.len || !ct_eq(&prev_digest, &local_digest) {
            metrics.duplicate_key_rejections = metrics.duplicate_key_rejections.saturating_add(1);
            return Err(PublisherError::DuplicateKeyMismatch);
        }
    }
    Ok(local_digest)
}

fn verify_local_object(
    metrics: &mut PublisherMetrics,
    expected_ref: &ObjectRef,
    bytes: &[u8],
    phase: PublishPhase,
) -> Result<[u8; DIGEST_256_LEN], PublisherError> {
    expected_ref
        .validate()
        .map_err(|_| PublisherError::InvalidObjectRef { phase })?;
    let actual_len = u64::try_from(bytes.len()).map_err(|_| PublisherError::IntegerOverflow)?;
    if actual_len != expected_ref.len {
        metrics.checksum_mismatches = metrics.checksum_mismatches.saturating_add(1);
        return Err(PublisherError::LocalLengthMismatch {
            phase,
            expected: expected_ref.len,
            found: actual_len,
        });
    }
    let local_digest = *blake3::hash(bytes).as_bytes();
    if !ct_eq(&local_digest, &expected_ref.blake3_256) {
        metrics.checksum_mismatches = metrics.checksum_mismatches.saturating_add(1);
        return Err(PublisherError::LocalDigestMismatch { phase });
    }
    Ok(local_digest)
}

#[allow(clippy::too_many_arguments)]
fn upload_and_confirm(
    config: PublisherConfig,
    metrics: &mut PublisherMetrics,
    seen_objects: &mut BTreeMap<String, (u64, [u8; DIGEST_256_LEN])>,
    confirmed_objects: &mut BTreeSet<String>,
    confirmed_order: &mut VecDeque<String>,
    store: &mut dyn ObjectStore,
    phase: PublishPhase,
    expected_ref: &ObjectRef,
    bytes: &[u8],
) -> Result<ObjectRef, PublisherError> {
    let local_digest = verify_local_object(metrics, expected_ref, bytes, phase)?;
    let actual_len = expected_ref.len;

    if let Some(&(prev_len, prev_digest)) = seen_objects.get(&expected_ref.key) {
        if prev_len != actual_len || !ct_eq(&prev_digest, &local_digest) {
            metrics.duplicate_key_rejections = metrics.duplicate_key_rejections.saturating_add(1);
            return Err(PublisherError::DuplicateKeyMismatch);
        }
    } else {
        // Bind the key to its exact ciphertext digest before calling put_object
        // so any subsequent retry after partial upload or mismatch must supply
        // the identical bytes (never re-encrypted under the same key).
        seen_objects.insert(expected_ref.key.clone(), (actual_len, local_digest));
    }

    if confirmed_objects.contains(&expected_ref.key) {
        match store.head_object(&expected_ref.key) {
            Ok(head_ref) => {
                verify_confirmed_ref(
                    metrics,
                    phase,
                    &expected_ref.key,
                    actual_len,
                    &local_digest,
                    &head_ref,
                )?;
                return Ok(expected_ref.clone());
            }
            Err(ObjectStoreError::NotFound) => {
                confirmed_objects.remove(&expected_ref.key);
                confirmed_order.retain(|k| k != &expected_ref.key);
            }
            Err(err) => {
                metrics.upload_failures = metrics.upload_failures.saturating_add(1);
                return Err(PublisherError::ObjectStore { phase, err });
            }
        }
    }

    let put_ref = store.put_object(&expected_ref.key, bytes).map_err(|err| {
        metrics.upload_failures = metrics.upload_failures.saturating_add(1);
        PublisherError::ObjectStore { phase, err }
    })?;
    verify_confirmed_ref(
        metrics,
        phase,
        &expected_ref.key,
        actual_len,
        &local_digest,
        &put_ref,
    )?;

    if config.verify_read_after_write {
        let head_ref = store.head_object(&expected_ref.key).map_err(|err| {
            metrics.upload_failures = metrics.upload_failures.saturating_add(1);
            PublisherError::ObjectStore { phase, err }
        })?;
        verify_confirmed_ref(
            metrics,
            phase,
            &expected_ref.key,
            actual_len,
            &local_digest,
            &head_ref,
        )?;
        metrics.head_confirmations = metrics.head_confirmations.saturating_add(1);
    }

    if confirmed_objects.insert(expected_ref.key.clone()) {
        confirmed_order.push_back(expected_ref.key.clone());
    }
    match phase {
        PublishPhase::Packfile => {
            metrics.packs_uploaded = metrics.packs_uploaded.saturating_add(1);
            metrics.pack_bytes_uploaded = metrics.pack_bytes_uploaded.saturating_add(actual_len);
        }
        PublishPhase::Index => {
            metrics.indices_uploaded = metrics.indices_uploaded.saturating_add(1);
            metrics.index_bytes_uploaded = metrics.index_bytes_uploaded.saturating_add(actual_len);
        }
        PublishPhase::Manifest => {
            metrics.manifests_uploaded = metrics.manifests_uploaded.saturating_add(1);
            metrics.manifest_bytes_uploaded =
                metrics.manifest_bytes_uploaded.saturating_add(actual_len);
        }
    }
    Ok(expected_ref.clone())
}

fn verify_confirmed_ref(
    metrics: &mut PublisherMetrics,
    phase: PublishPhase,
    expected_key: &str,
    expected_len: u64,
    expected_digest: &[u8; DIGEST_256_LEN],
    confirmed: &ObjectRef,
) -> Result<(), PublisherError> {
    if confirmed.key != expected_key {
        metrics.checksum_mismatches = metrics.checksum_mismatches.saturating_add(1);
        return Err(PublisherError::ConfirmationMismatch {
            phase,
            kind: ConfirmationMismatchKind::KeyMismatch,
        });
    }
    if confirmed.len != expected_len {
        metrics.checksum_mismatches = metrics.checksum_mismatches.saturating_add(1);
        return Err(PublisherError::ConfirmationMismatch {
            phase,
            kind: ConfirmationMismatchKind::LengthMismatch,
        });
    }
    if !ct_eq(&confirmed.blake3_256, expected_digest) {
        metrics.checksum_mismatches = metrics.checksum_mismatches.saturating_add(1);
        return Err(PublisherError::ConfirmationMismatch {
            phase,
            kind: ConfirmationMismatchKind::ChecksumMismatch,
        });
    }
    Ok(())
}

fn ensure_distinct_artifact_keys(
    pack_refs: &[ObjectRef],
    index_key: &str,
    manifest_key: &str,
) -> Result<(), PublisherError> {
    let mut keys = BTreeSet::new();
    for pack in pack_refs {
        if !keys.insert(pack.key.as_str()) {
            return Err(PublisherError::DuplicateArtifactKey);
        }
    }
    if !keys.insert(index_key) || !keys.insert(manifest_key) {
        return Err(PublisherError::DuplicateArtifactKey);
    }
    Ok(())
}

/// Computes a conservative upper bound (assuming no compression) on the
/// packfile wire length after appending an extent of `raw_data_len` bytes.
fn projected_wire_len_after(writer: &PackfileWriter, raw_data_len: usize) -> Option<usize> {
    let cur_wire = writer.current_wire_len();
    let cur_stream = writer.stream_len();
    let cur_chunks = u64::from(writer.chunk_count());
    let encoded_len = EXTENT_HEADER_LEN.checked_add(raw_data_len)?;
    let new_stream = cur_stream.checked_add(encoded_len as u64)?;
    let new_chunks = new_stream.div_ceil(PACKFILE_CHUNK_SIZE as u64);
    let delta_chunks = new_chunks.checked_sub(cur_chunks)?;
    let delta_overhead = delta_chunks.checked_mul(PACKFILE_CHUNK_OVERHEAD as u64)?;
    let delta_wire = usize::try_from((encoded_len as u64).checked_add(delta_overhead)?).ok()?;
    cur_wire.checked_add(delta_wire)
}

fn validate_prefix(prefix: &str, suffix_reserve: usize) -> Result<(), PublisherError> {
    if prefix.is_empty()
        || prefix.as_bytes().contains(&0)
        || prefix.len().saturating_add(suffix_reserve) > MAX_OBJECT_KEY_LEN
    {
        return Err(PublisherError::InvalidKeyPrefix);
    }
    Ok(())
}

fn format_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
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

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use snapfs_core::{SendSummary, StreamHeader};

    use super::*;
    use crate::identity::IdentityError;
    use crate::object_store::MockObjectStore;
    use crate::packfile::{PackfileReader, PackfileWriter};
    use crate::streamer::{SendMode, StagedPack};

    struct TestRng(u64);

    impl EntropySource for TestRng {
        fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IdentityError> {
            for chunk in out.chunks_mut(8) {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                let bytes = z.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    struct RecordingObjectStore {
        inner: MockObjectStore,
        put_order: Vec<String>,
        head_order: Vec<String>,
        corrupt_head_for: Option<(String, ConfirmationMismatchKind)>,
        fail_head_for: Option<(String, ObjectStoreError)>,
    }

    impl RecordingObjectStore {
        fn new() -> Self {
            Self {
                inner: MockObjectStore::new(),
                put_order: Vec::new(),
                head_order: Vec::new(),
                corrupt_head_for: None,
                fail_head_for: None,
            }
        }
    }

    impl ObjectStore for RecordingObjectStore {
        fn put_object(&mut self, key: &str, data: &[u8]) -> Result<ObjectRef, ObjectStoreError> {
            self.put_order.push(String::from(key));
            self.inner.put_object(key, data)
        }

        fn get_object(&mut self, key: &str) -> Result<Vec<u8>, ObjectStoreError> {
            self.inner.get_object(key)
        }

        fn head_object(&mut self, key: &str) -> Result<ObjectRef, ObjectStoreError> {
            self.head_order.push(String::from(key));
            if let Some((target, err)) = &self.fail_head_for {
                if target == key {
                    let e = *err;
                    self.fail_head_for = None;
                    return Err(e);
                }
            }
            let mut obj_ref = self.inner.head_object(key)?;
            if let Some((target, kind)) = &self.corrupt_head_for {
                if target == key {
                    match kind {
                        ConfirmationMismatchKind::KeyMismatch => {
                            obj_ref.key = String::from("wrong/key");
                        }
                        ConfirmationMismatchKind::LengthMismatch => {
                            obj_ref.len = obj_ref.len.wrapping_add(1);
                        }
                        ConfirmationMismatchKind::ChecksumMismatch => {
                            obj_ref.blake3_256[0] ^= 0xAA;
                        }
                    }
                    self.corrupt_head_for = None;
                }
            }
            Ok(obj_ref)
        }

        fn delete_object(&mut self, key: &str) -> Result<(), ObjectStoreError> {
            self.inner.delete_object(key)
        }
    }

    fn test_dek(seed: u8) -> [u8; PACKFILE_DEK_LEN] {
        let mut dek = [0u8; PACKFILE_DEK_LEN];
        for (i, b) in dek.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8).wrapping_mul(37).max(1);
        }
        dek
    }

    fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut rng = TestRng(seed);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf).expect("fill");
        buf
    }

    #[allow(clippy::too_many_arguments)]
    fn build_staged_checkpoint(
        tenant_name: &str,
        dek: &[u8; PACKFILE_DEK_LEN],
        agent_id: AgentId,
        lineage_id: LineageId,
        pack_payloads: &[&[u8]],
        base: Option<ManifestId>,
        epoch: u64,
        base_gen: u64,
        rng: &mut TestRng,
    ) -> StagedCheckpoint {
        let tenant_id = TenantId::new(tenant_name).expect("tenant");
        let prefix = format!("tenants/{tenant_name}/agent-{}", agent_id.0);
        let mut index = PackIndex::new(tenant_id.clone());
        let mut packs = Vec::new();
        let mut stream_byte_len = 0u64;

        for (i, payload) in pack_payloads.iter().enumerate() {
            let mut writer = PackfileWriter::new(tenant_id.clone(), dek, rng).expect("writer");
            let ext_key = ExtentKey::new(format!("{prefix}/ext-{i:04}")).expect("ext key");
            let written = writer.append_extent(payload).expect("append");
            let sealed = writer.finish().expect("finish");
            let pack_key = pack_object_key(&prefix, &sealed.pack_id).expect("pack key");
            let index_pack = sealed.index_pack(pack_key).expect("index pack");
            let obj_ref = index_pack.object_ref.clone();
            index.add_pack(index_pack).expect("add pack");
            index
                .add_written_extent(ext_key, &written)
                .expect("add extent");
            stream_byte_len += payload.len() as u64;
            packs.push(StagedPack {
                pack_id: sealed.pack_id,
                object_ref: obj_ref,
                bytes: sealed.bytes,
                extent_count: sealed.extent_count,
                stream_len: sealed.stream_len,
                chunk_count: sealed.chunk_count,
            });
        }

        let (index_bytes, index_id) = index.encode_sealed(dek, rng).expect("encode index");
        let index_key = index_object_key(&prefix, &index_id).expect("index key");
        let index_ref = ObjectRef {
            key: index_key,
            len: index_bytes.len() as u64,
            blake3_256: *blake3::hash(&index_bytes).as_bytes(),
        };

        StagedCheckpoint {
            agent_id,
            tenant_id,
            lineage_id,
            hold_id: 42,
            local_txg: Txg::new(7),
            root_bp: BlkPtr::hole(),
            root_phys_blake3: [0x11; DIGEST_128_LEN],
            root_logical_blake3: [0x22; DIGEST_128_LEN],
            base,
            mode: SendMode::Full,
            fallback_reason: None,
            send_summary: SendSummary {
                header: StreamHeader {
                    lineage_id,
                    target_root_phys: [0x11; DIGEST_128_LEN],
                    target_root_logical: [0x22; DIGEST_128_LEN],
                    base: base.map(|manifest_id| snapfs_core::StreamBase {
                        manifest_id,
                        root_logical: [0x33; DIGEST_128_LEN],
                    }),
                },
                sender_txg: Txg::new(7),
                root_dir_id: snapfs_core::ObjectId::new(1),
                record_count: pack_payloads.len() as u64,
                object_count: 1,
                write_count: pack_payloads.len() as u64,
                target_next_generation: 1,
            },
            packs,
            index_id,
            index_ref,
            index_bytes,
            stream_byte_len,
            epoch,
            base_gen,
            release_posted: true,
        }
    }

    #[test]
    fn publish_staged_enforces_exact_order_and_preserves_metadata() {
        let mut rng = TestRng(1);
        let dek = test_dek(10);
        let lineage = [0xA1; 16];
        let base = Some(ManifestId::from_bytes([0x55; 32]));
        let staged = build_staged_checkpoint(
            "acme",
            &dek,
            AgentId(3),
            lineage,
            &[b"chunk-one-payload", b"chunk-two-payload"],
            base,
            9,
            14,
            &mut rng,
        );
        let meta = PublishMetadata::new(4, 2, "tenants/acme/agent-3").expect("meta");

        let mut store = RecordingObjectStore::new();
        let mut publisher = CheckpointPublisher::new();
        let published = publisher
            .publish_staged(&mut store, &staged, &meta)
            .expect("publish succeeds");

        // Exact upload order: pack0 -> pack1 -> index -> manifest.
        assert_eq!(
            store.put_order,
            vec![
                staged.packs[0].object_ref.key.clone(),
                staged.packs[1].object_ref.key.clone(),
                staged.index_ref.key.clone(),
                published.manifest_ref.key.clone(),
            ]
        );
        // Every put was followed by a read-after-write head confirmation.
        assert_eq!(store.head_order, store.put_order);

        // Published manifest in store decodes identically and hashes to manifest_id.
        let stored_manifest_bytes = store
            .get_object(&published.manifest_ref.key)
            .expect("get manifest");
        let decoded = CheckpointManifest::decode(&stored_manifest_bytes).expect("decode manifest");
        assert_eq!(decoded, published.manifest);
        assert_eq!(decoded.manifest_id().expect("id"), published.manifest_id);
        assert_eq!(decoded.sender_txg, staged.local_txg.get());
        assert_eq!(decoded.base, base);
        assert_eq!(decoded.seq, 4);
        assert_eq!(decoded.writer_epoch, 2);

        // Stored index and packs verify under the tenant DEK.
        let stored_idx = store.get_object(&published.index_ref.key).expect("get idx");
        let index =
            PackIndex::decode_verified(&stored_idx, &dek, &staged.tenant_id, &decoded.index)
                .expect("index verified");
        assert_eq!(index.packs().len(), 2);
        for pack_ref in &decoded.packs {
            let pack_bytes = store.get_object(&pack_ref.key).expect("get pack");
            let reader =
                PackfileReader::open_verified(&pack_bytes, &staged.tenant_id, &dek, pack_ref)
                    .expect("pack verified");
            reader.verify_all_chunks().expect("chunks valid");
        }

        // CK07 metadata preserved intact.
        assert_eq!(published.epoch, 9);
        assert_eq!(published.base_gen, 14);
        assert_eq!(published.hold_id, 42);
        assert!(published.release_posted);
        assert_eq!(published.local_txg, staged.local_txg);
        assert_eq!(
            published.pin_root_entry(),
            PinRootEntry {
                lineage_id: lineage,
                writer_epoch: 2,
                expected_head: base,
                new_head: published.manifest_id,
            }
        );

        let m = publisher.metrics();
        assert_eq!(m.packs_uploaded, 2);
        assert_eq!(m.indices_uploaded, 1);
        assert_eq!(m.manifests_uploaded, 1);
        assert_eq!(m.head_confirmations, 4);
        assert_eq!(m.upload_failures, 0);
        assert_eq!(m.checksum_mismatches, 0);
    }

    #[test]
    fn fault_on_pack_1_pack_2_index_or_manifest_blocks_all_downstream_uploads() {
        let mut rng = TestRng(7);
        let dek = test_dek(22);
        let staged = build_staged_checkpoint(
            "beta",
            &dek,
            AgentId(1),
            [0xB2; 16],
            &[b"pack-1-bytes", b"pack-2-bytes"],
            None,
            1,
            0,
            &mut rng,
        );
        let meta = PublishMetadata::new(0, 1, "tenants/beta/agent-1").expect("meta");
        let manifest_id = CheckpointManifest {
            lineage_id: staged.lineage_id,
            seq: meta.seq,
            writer_epoch: meta.writer_epoch,
            sender_txg: staged.local_txg.get(),
            root_phys_blake3: staged.root_phys_blake3,
            root_logical_blake3: staged.root_logical_blake3,
            base: staged.base,
            index: staged.index_ref.clone(),
            packs: staged.packs.iter().map(|p| p.object_ref.clone()).collect(),
        }
        .manifest_id()
        .expect("id");
        let manifest_key = manifest_object_key(&meta.manifest_prefix, &manifest_id).expect("mkey");

        // 1. Partial upload on pack #1 -> zero pack #2, index, or manifest uploads.
        {
            let mut store = RecordingObjectStore::new();
            store
                .inner
                .inject_partial_upload(&staged.packs[0].object_ref.key);
            let mut publisher = CheckpointPublisher::new();
            let err = publisher
                .publish_staged(&mut store, &staged, &meta)
                .expect_err("pack 1 fails");
            assert_eq!(
                err,
                PublisherError::ObjectStore {
                    phase: PublishPhase::Packfile,
                    err: ObjectStoreError::PartialUpload,
                }
            );
            assert_eq!(
                store.put_order,
                vec![staged.packs[0].object_ref.key.clone()]
            );
            assert!(store.inner.is_empty());
        }

        // 2. Corrupted confirmation checksum on pack #2 -> zero index or manifest uploads.
        {
            let mut store = RecordingObjectStore::new();
            store
                .inner
                .inject_corrupt_reported_checksum(&staged.packs[1].object_ref.key);
            let mut publisher = CheckpointPublisher::new();
            let err = publisher
                .publish_staged(&mut store, &staged, &meta)
                .expect_err("pack 2 checksum fails");
            assert_eq!(
                err,
                PublisherError::ConfirmationMismatch {
                    phase: PublishPhase::Packfile,
                    kind: ConfirmationMismatchKind::ChecksumMismatch,
                }
            );
            assert_eq!(
                store.put_order,
                vec![
                    staged.packs[0].object_ref.key.clone(),
                    staged.packs[1].object_ref.key.clone(),
                ]
            );
            assert!(!store.inner.contains_key(&staged.index_ref.key));
            assert!(!store.inner.contains_key(&manifest_key));
        }

        // 3. Transient IoError on index -> zero manifest uploads.
        {
            let mut store = RecordingObjectStore::new();
            let mut publisher = CheckpointPublisher::new();
            let p0 = staged.packs[0].object_ref.key.clone();
            let p1 = staged.packs[1].object_ref.key.clone();
            struct FailOnKey {
                inner: RecordingObjectStore,
                fail_key: String,
                err: ObjectStoreError,
            }
            impl ObjectStore for FailOnKey {
                fn put_object(
                    &mut self,
                    key: &str,
                    data: &[u8],
                ) -> Result<ObjectRef, ObjectStoreError> {
                    if key == self.fail_key {
                        self.inner.put_order.push(String::from(key));
                        return Err(self.err);
                    }
                    self.inner.put_object(key, data)
                }
                fn get_object(&mut self, key: &str) -> Result<Vec<u8>, ObjectStoreError> {
                    self.inner.get_object(key)
                }
                fn head_object(&mut self, key: &str) -> Result<ObjectRef, ObjectStoreError> {
                    self.inner.head_object(key)
                }
                fn delete_object(&mut self, key: &str) -> Result<(), ObjectStoreError> {
                    self.inner.delete_object(key)
                }
            }
            let mut s = FailOnKey {
                inner: store,
                fail_key: staged.index_ref.key.clone(),
                err: ObjectStoreError::IoError,
            };
            let err = publisher
                .publish_staged(&mut s, &staged, &meta)
                .expect_err("index fails");
            store = s.inner;
            assert_eq!(
                err,
                PublisherError::ObjectStore {
                    phase: PublishPhase::Index,
                    err: ObjectStoreError::IoError,
                }
            );
            assert_eq!(store.put_order, vec![p0, p1, staged.index_ref.key.clone()]);
            assert!(!store.inner.contains_key(&manifest_key));
        }

        // 4. Corrupt head_object confirmation on manifest -> fails closed.
        {
            let mut store = RecordingObjectStore::new();
            store.corrupt_head_for = Some((
                manifest_key.clone(),
                ConfirmationMismatchKind::ChecksumMismatch,
            ));
            let mut publisher = CheckpointPublisher::new();
            let err = publisher
                .publish_staged(&mut store, &staged, &meta)
                .expect_err("manifest head mismatch");
            assert_eq!(
                err,
                PublisherError::ConfirmationMismatch {
                    phase: PublishPhase::Manifest,
                    kind: ConfirmationMismatchKind::ChecksumMismatch,
                }
            );
        }

        // 5. Partial upload on manifest -> fails closed with exact error.
        {
            let mut store = RecordingObjectStore::new();
            store.inner.inject_partial_upload(&manifest_key);
            let mut publisher = CheckpointPublisher::new();
            let err = publisher
                .publish_staged(&mut store, &staged, &meta)
                .expect_err("manifest partial upload");
            assert_eq!(
                err,
                PublisherError::ObjectStore {
                    phase: PublishPhase::Manifest,
                    err: ObjectStoreError::PartialUpload,
                }
            );
            assert!(!store.inner.contains_key(&manifest_key));
            assert!(store.inner.contains_key(&staged.index_ref.key));
        }
    }

    #[test]
    fn idempotent_retry_succeeds_and_duplicate_key_different_bytes_fails_closed() {
        let mut rng = TestRng(99);
        let dek = test_dek(5);
        let staged = build_staged_checkpoint(
            "gamma",
            &dek,
            AgentId(2),
            [0xC3; 16],
            &[b"retry-pack-1", b"retry-pack-2"],
            None,
            3,
            5,
            &mut rng,
        );
        let meta = PublishMetadata::new(0, 1, "tenants/gamma/agent-2").expect("meta");

        let mut store = RecordingObjectStore::new();
        let mut publisher = CheckpointPublisher::new();

        // Fail pack #2 on first attempt.
        store
            .inner
            .inject_partial_upload(&staged.packs[1].object_ref.key);
        assert_eq!(
            publisher.publish_staged(&mut store, &staged, &meta),
            Err(PublisherError::ObjectStore {
                phase: PublishPhase::Packfile,
                err: ObjectStoreError::PartialUpload,
            })
        );
        assert_eq!(publisher.seen_key_count(), 2);
        assert_eq!(publisher.confirmed_key_count(), 1);

        // Tampering with pack #2 bytes under the same key & updated ref must fail closed.
        let mut reencrypted = staged.clone();
        reencrypted.packs[1].bytes[0] ^= 0x01;
        reencrypted.packs[1].object_ref.blake3_256 =
            *blake3::hash(&reencrypted.packs[1].bytes).as_bytes();
        let puts_before = store.put_order.len();
        assert_eq!(
            publisher.publish_staged(&mut store, &reencrypted, &meta),
            Err(PublisherError::DuplicateKeyMismatch)
        );
        assert_eq!(store.put_order.len(), puts_before);

        // Retrying with the exact original ciphertext succeeds cleanly.
        let published = publisher
            .publish_staged(&mut store, &staged, &meta)
            .expect("retry succeeds");
        assert_eq!(published.epoch, 3);
        assert_eq!(published.base_gen, 5);
        assert_eq!(publisher.confirmed_key_count(), 4);

        // Calling publish_staged again with identical bytes is idempotent.
        let published_again = publisher
            .publish_staged(&mut store, &staged, &meta)
            .expect("idempotent repeat succeeds");
        assert_eq!(published_again.manifest_id, published.manifest_id);
        assert_eq!(publisher.metrics().duplicate_key_rejections, 1);
    }

    #[test]
    fn tampered_local_pack_index_or_digest_fails_closed_before_upload() {
        let mut rng = TestRng(123);
        let dek = test_dek(77);
        let staged = build_staged_checkpoint(
            "delta",
            &dek,
            AgentId(4),
            [0xD4; 16],
            &[b"tamper-check"],
            None,
            1,
            0,
            &mut rng,
        );
        let meta = PublishMetadata::new(0, 1, "tenants/delta/agent-4").expect("meta");
        let mut store = RecordingObjectStore::new();
        let mut publisher = CheckpointPublisher::new();

        // Tampered pack bytes.
        let mut bad_pack = staged.clone();
        bad_pack.packs[0].bytes[5] ^= 0xFF;
        assert_eq!(
            publisher.publish_staged(&mut store, &bad_pack, &meta),
            Err(PublisherError::LocalDigestMismatch {
                phase: PublishPhase::Packfile,
            })
        );
        assert!(store.put_order.is_empty());

        // Tampered index bytes.
        let mut bad_index = staged.clone();
        bad_index.index_bytes[0] ^= 0xFF;
        assert_eq!(
            publisher.publish_staged(&mut store, &bad_index, &meta),
            Err(PublisherError::LocalDigestMismatch {
                phase: PublishPhase::Index,
            })
        );
        assert!(store.put_order.is_empty());

        // Tampered index length.
        let mut bad_len = staged.clone();
        bad_len.index_ref.len += 1;
        assert_eq!(
            publisher.publish_staged(&mut store, &bad_len, &meta),
            Err(PublisherError::LocalLengthMismatch {
                phase: PublishPhase::Index,
                expected: staged.index_ref.len + 1,
                found: staged.index_ref.len,
            })
        );
        assert!(store.put_order.is_empty());

        // Invalid manifest seq (0 with base = Some).
        let mut bad_seq_staged = staged;
        bad_seq_staged.base = Some(ManifestId::from_bytes([0x99; 32]));
        assert_eq!(
            publisher.publish_staged(&mut store, &bad_seq_staged, &meta),
            Err(PublisherError::Manifest(ManifestError::InvalidSeq))
        );
        assert!(store.put_order.is_empty());
    }

    #[test]
    fn tenant_tick_batches_multiple_agents_and_closes_under_16_mib_on_flush() {
        let mut rng = TestRng(505);
        let tenant_a = TenantId::new("tenant-a").expect("tenant a");
        let tenant_b = TenantId::new("tenant-b").expect("tenant b");
        let dek_a = test_dek(1);
        let dek_b = test_dek(2);

        let mut publisher = CheckpointPublisher::new();
        publisher
            .register_tenant(tenant_a.clone(), "tenants/a", dek_a)
            .expect("register a");
        publisher
            .register_tenant(tenant_b.clone(), "tenants/b", dek_b)
            .expect("register b");

        // Two agents in tenant A share ONE open packfile.
        let c1 = publisher
            .append_tenant_extent(
                &tenant_a,
                AgentId(1),
                ExtentKey::new("a/1/ext-0").expect("k"),
                b"agent-1-first",
                true,
                &mut rng,
            )
            .expect("append a1");
        let c2 = publisher
            .append_tenant_extent(
                &tenant_a,
                AgentId(2),
                ExtentKey::new("a/2/ext-0").expect("k"),
                b"agent-2-first",
                true,
                &mut rng,
            )
            .expect("append a2");
        assert!(c1.is_empty());
        assert!(c2.is_empty());
        assert!(publisher.tenant_open_pack_bytes(&tenant_a).expect("open") > 0);
        assert!(publisher.tenant_open_pack_bytes(&tenant_a).expect("open") < PACKFILE_MAX_BYTES);

        // Tenant B gets its own separate packfile (never mixed with A).
        let cb = publisher
            .append_tenant_extent(
                &tenant_b,
                AgentId(3),
                ExtentKey::new("b/3/ext-0").expect("k"),
                b"tenant-b-secret",
                true,
                &mut rng,
            )
            .expect("append b3");
        assert!(cb.is_empty());

        for (tenant, agent, lineage, prefix, epoch, base_gen) in [
            (&tenant_a, AgentId(1), [0x11; 16], "tenants/a/agent-1", 2, 1),
            (&tenant_a, AgentId(2), [0x22; 16], "tenants/a/agent-2", 4, 3),
            (&tenant_b, AgentId(3), [0x33; 16], "tenants/b/agent-3", 6, 5),
        ] {
            publisher
                .queue_agent_checkpoint(
                    tenant,
                    PendingAgentCheckpoint {
                        agent_id: agent,
                        lineage_id: lineage,
                        seq: 0,
                        writer_epoch: 1,
                        local_txg: Txg::new(10),
                        root_bp: BlkPtr::hole(),
                        root_phys_blake3: [0xAA; DIGEST_128_LEN],
                        root_logical_blake3: [0xBB; DIGEST_128_LEN],
                        base: None,
                        index_prefix: String::from(prefix),
                        manifest_prefix: String::from(prefix),
                        epoch,
                        base_gen,
                        hold_id: 100 + u64::from(agent.0),
                        release_posted: false,
                    },
                )
                .expect("queue");
        }

        // Flush tick closes both < 16 MiB packfiles and publishes strictly pack* -> index -> manifest.
        let mut store = RecordingObjectStore::new();
        let report = publisher.flush_tick(&mut store, &mut rng);
        assert!(report.all_succeeded());
        assert_eq!(report.published().len(), 3);
        assert_eq!(publisher.metrics().packfiles_closed_tick, 2);
        assert_eq!(publisher.metrics().packs_uploaded, 2);
        assert_eq!(publisher.metrics().indices_uploaded, 3);
        assert_eq!(publisher.metrics().manifests_uploaded, 3);

        // Tenant A's two agents reference the exact SAME single packfile, while tenant B's differs.
        let a_report = report
            .tenants
            .iter()
            .find(|(t, _)| t == &tenant_a)
            .expect("tenant a")
            .1
            .as_ref()
            .expect("ok");
        assert_eq!(a_report.uploaded_packs.len(), 1);
        assert_eq!(a_report.published[0].pack_refs, a_report.uploaded_packs);
        assert_eq!(a_report.published[1].pack_refs, a_report.uploaded_packs);

        let b_report = report
            .tenants
            .iter()
            .find(|(t, _)| t == &tenant_b)
            .expect("tenant b")
            .1
            .as_ref()
            .expect("ok");
        assert_eq!(b_report.uploaded_packs.len(), 1);
        assert_ne!(
            b_report.uploaded_packs[0].key,
            a_report.uploaded_packs[0].key
        );

        // Confirm tenant A's packfile contains only tenant A extents and decrypts with dek_a (not dek_b).
        let pack_a_bytes = store
            .get_object(&a_report.uploaded_packs[0].key)
            .expect("pack a");
        assert!(PackfileReader::open_verified(
            &pack_a_bytes,
            &tenant_a,
            &dek_b,
            &a_report.uploaded_packs[0]
        )
        .is_err());
        let reader_a = PackfileReader::open_verified(
            &pack_a_bytes,
            &tenant_a,
            &dek_a,
            &a_report.uploaded_packs[0],
        )
        .expect("pack a verified");
        assert_eq!(
            reader_a.read_all_extents().expect("extents"),
            vec![b"agent-1-first".to_vec(), b"agent-2-first".to_vec()]
        );

        // Verify upload ordering within tenant A: pack -> index1, index2 -> manifest1, manifest2.
        let pos = |key: &str| {
            store
                .put_order
                .iter()
                .position(|k| k == key)
                .expect("present")
        };
        let pa = pos(&a_report.uploaded_packs[0].key);
        let ia0 = pos(&a_report.published[0].index_ref.key);
        let ia1 = pos(&a_report.published[1].index_ref.key);
        let ma0 = pos(&a_report.published[0].manifest_ref.key);
        let ma1 = pos(&a_report.published[1].manifest_ref.key);
        assert!(pa < ia0 && pa < ia1);
        assert!(ia0 < ma0 && ia1 < ma0);
        assert!(ia0 < ma1 && ia1 < ma1);
    }

    #[test]
    fn tenant_packfile_closes_automatically_at_16_mib() {
        let mut rng = TestRng(808);
        let tenant = TenantId::new("big-tenant").expect("tenant");
        let dek = test_dek(44);
        let mut publisher = CheckpointPublisher::new();
        publisher
            .register_tenant(tenant.clone(), "tenants/big", dek)
            .expect("register");

        // Incompressible 4 MiB chunks -> 4 chunks fit (~16 MiB), 5th triggers PackfileFull rollover!
        let chunk = pseudo_random_bytes(0xDEAD_BEEF, 4 * 1024 * 1024);
        let mut closed_full_count = 0usize;
        for i in 0..5 {
            let ext_key = ExtentKey::new(format!("big/ext-{i}")).expect("key");
            let closed = publisher
                .append_tenant_extent(&tenant, AgentId(1), ext_key, &chunk, false, &mut rng)
                .expect("append");
            for pack in closed {
                assert!(pack.closed_full);
                assert!(pack.object_ref.len <= PACKFILE_MAX_BYTES as u64);
                assert!(pack.object_ref.len > 12 * 1024 * 1024);
                closed_full_count += 1;
            }
        }
        assert_eq!(closed_full_count, 1);
        assert_eq!(publisher.metrics().packfiles_closed_full, 1);
        assert_eq!(publisher.tenant_closed_pack_count(&tenant).expect("cnt"), 1);
        assert!(publisher.tenant_open_pack_bytes(&tenant).expect("open") > 0);

        // Flush tick closes the remaining partial packfile (< 16 MiB) and uploads both.
        let mut store = RecordingObjectStore::new();
        let report = publisher
            .flush_tenant_tick(&tenant, &mut store, &mut rng)
            .expect("flush");
        assert_eq!(report.uploaded_packs.len(), 2);
        assert_eq!(publisher.metrics().packfiles_closed_tick, 1);
        assert_eq!(publisher.metrics().packs_uploaded, 2);
        assert!(report.uploaded_packs[0].len <= PACKFILE_MAX_BYTES as u64);
        assert!(report.uploaded_packs[1].len < PACKFILE_MAX_BYTES as u64);
    }

    #[test]
    fn tenant_tick_retry_reuploads_identical_bytes_after_index_failure() {
        let mut rng = TestRng(314);
        let tenant = TenantId::new("retry-tenant").expect("tenant");
        let dek = test_dek(88);
        let mut publisher = CheckpointPublisher::new();
        publisher
            .register_tenant(tenant.clone(), "tenants/rt", dek)
            .expect("register");

        publisher
            .append_tenant_extent(
                &tenant,
                AgentId(1),
                ExtentKey::new("rt/ext-0").expect("k"),
                b"important-data",
                true,
                &mut rng,
            )
            .expect("append");
        publisher
            .queue_agent_checkpoint(
                &tenant,
                PendingAgentCheckpoint {
                    agent_id: AgentId(1),
                    lineage_id: [0xEE; 16],
                    seq: 0,
                    writer_epoch: 1,
                    local_txg: Txg::new(3),
                    root_bp: BlkPtr::hole(),
                    root_phys_blake3: [1; DIGEST_128_LEN],
                    root_logical_blake3: [2; DIGEST_128_LEN],
                    base: None,
                    index_prefix: String::from("tenants/rt/a1"),
                    manifest_prefix: String::from("tenants/rt/a1"),
                    epoch: 7,
                    base_gen: 9,
                    hold_id: 55,
                    release_posted: true,
                },
            )
            .expect("queue");

        struct FailOnceAtSecondPut {
            inner: RecordingObjectStore,
            failed: bool,
        }
        impl ObjectStore for FailOnceAtSecondPut {
            fn put_object(
                &mut self,
                key: &str,
                data: &[u8],
            ) -> Result<ObjectRef, ObjectStoreError> {
                if !self.failed && self.inner.put_order.len() == 1 {
                    self.failed = true;
                    self.inner.put_order.push(String::from(key));
                    return Err(ObjectStoreError::IoError);
                }
                self.inner.put_object(key, data)
            }
            fn get_object(&mut self, key: &str) -> Result<Vec<u8>, ObjectStoreError> {
                self.inner.get_object(key)
            }
            fn head_object(&mut self, key: &str) -> Result<ObjectRef, ObjectStoreError> {
                self.inner.head_object(key)
            }
            fn delete_object(&mut self, key: &str) -> Result<(), ObjectStoreError> {
                self.inner.delete_object(key)
            }
        }

        let mut store = FailOnceAtSecondPut {
            inner: RecordingObjectStore::new(),
            failed: false,
        };
        let err = publisher
            .flush_tenant_tick(&tenant, &mut store, &mut rng)
            .expect_err("index upload fails");
        assert_eq!(
            err,
            PublisherError::ObjectStore {
                phase: PublishPhase::Index,
                err: ObjectStoreError::IoError,
            }
        );
        // Sealed index & manifest remain prepared so retry does NOT re-encrypt.
        assert_eq!(publisher.tenant_prepared_count(&tenant).expect("prep"), 1);
        let first_attempt_pack = store.inner.put_order[0].clone();
        let first_attempt_index = store.inner.put_order[1].clone();

        let report = publisher
            .flush_tenant_tick(&tenant, &mut store, &mut rng)
            .expect("retry succeeds");
        assert_eq!(report.uploaded_packs[0].key, first_attempt_pack);
        assert_eq!(report.published[0].index_ref.key, first_attempt_index);
        assert_eq!(publisher.tenant_prepared_count(&tenant).expect("prep"), 0);
        assert_eq!(publisher.tenant_closed_pack_count(&tenant).expect("cp"), 0);
    }

    #[test]
    fn error_display_and_config_validation() {
        fn assert_error<E: core::error::Error>(err: E) {
            assert!(!err.to_string().is_empty());
        }
        assert_error(PublisherError::ObjectStore {
            phase: PublishPhase::Packfile,
            err: ObjectStoreError::PartialUpload,
        });
        assert_error(PublisherError::ConfirmationMismatch {
            phase: PublishPhase::Manifest,
            kind: ConfirmationMismatchKind::ChecksumMismatch,
        });
        assert_error(PublisherError::DuplicateKeyMismatch);
        assert_error(PublisherError::InvalidMaxPackfileBytes);

        assert_eq!(
            CheckpointPublisher::with_config(PublisherConfig {
                verify_read_after_write: true,
                max_packfile_bytes: 0,
            })
            .unwrap_err(),
            PublisherError::InvalidMaxPackfileBytes
        );
        assert_eq!(
            CheckpointPublisher::with_config(PublisherConfig {
                verify_read_after_write: true,
                max_packfile_bytes: PACKFILE_MAX_BYTES + 1,
            })
            .unwrap_err(),
            PublisherError::InvalidMaxPackfileBytes
        );

        let dbg = format!("{:?}", CheckpointPublisher::new());
        assert!(!dbg.is_empty());
    }

    #[test]
    fn multi_tenant_flush_isolates_tenant_failure() {
        let mut rng = TestRng(404);
        let t1 = TenantId::new("t1").expect("t1");
        let t2 = TenantId::new("t2").expect("t2");
        let mut publisher = CheckpointPublisher::new();
        publisher
            .register_tenant(t1.clone(), "tenants/t1", test_dek(11))
            .expect("reg t1");
        publisher
            .register_tenant(t2.clone(), "tenants/t2", test_dek(12))
            .expect("reg t2");

        publisher
            .append_tenant_extent(
                &t1,
                AgentId(1),
                ExtentKey::new("t1/e0").expect("k"),
                b"t1-payload",
                true,
                &mut rng,
            )
            .expect("a1");
        publisher
            .append_tenant_extent(
                &t2,
                AgentId(2),
                ExtentKey::new("t2/e0").expect("k"),
                b"t2-payload",
                true,
                &mut rng,
            )
            .expect("a2");

        let mut store = RecordingObjectStore::new();
        store.inner.fail_next_put(ObjectStoreError::IoError);

        let report = publisher.flush_tick(&mut store, &mut rng);
        assert!(!report.all_succeeded());
        assert_eq!(report.failures().len(), 1);
        assert_eq!(report.failures()[0].0, &t1);
        assert_eq!(publisher.tenant_closed_pack_count(&t1).expect("t1"), 1);
        assert_eq!(publisher.tenant_closed_pack_count(&t2).expect("t2"), 0);
    }

    #[test]
    fn unqueued_agent_extents_survive_sibling_flush_and_publish_later() {
        let mut rng = TestRng(707);
        let tenant = TenantId::new("shared-tenant").expect("tenant");
        let dek = test_dek(61);
        let mut publisher = CheckpointPublisher::new();
        publisher
            .register_tenant(tenant.clone(), "tenants/shared", dek)
            .expect("register");

        // Both A1 and A2 append into the same open packfile P1.
        publisher
            .append_tenant_extent(
                &tenant,
                AgentId(1),
                ExtentKey::new("shared/a1/ext-0").expect("k"),
                b"a1-data-in-p1",
                true,
                &mut rng,
            )
            .expect("a1 ext");
        publisher
            .append_tenant_extent(
                &tenant,
                AgentId(2),
                ExtentKey::new("shared/a2/ext-0").expect("k"),
                b"a2-data-in-p1",
                true,
                &mut rng,
            )
            .expect("a2 ext");

        // Only A1 queues & flushes now; A2 has not queued yet.
        publisher
            .queue_agent_checkpoint(
                &tenant,
                PendingAgentCheckpoint {
                    agent_id: AgentId(1),
                    lineage_id: [0x11; 16],
                    seq: 0,
                    writer_epoch: 1,
                    local_txg: Txg::new(1),
                    root_bp: BlkPtr::hole(),
                    root_phys_blake3: [1; DIGEST_128_LEN],
                    root_logical_blake3: [2; DIGEST_128_LEN],
                    base: None,
                    index_prefix: String::from("tenants/shared/a1"),
                    manifest_prefix: String::from("tenants/shared/a1"),
                    epoch: 1,
                    base_gen: 0,
                    hold_id: 1,
                    release_posted: true,
                },
            )
            .expect("queue a1");

        let mut store = RecordingObjectStore::new();
        let r1 = publisher
            .flush_tenant_tick(&tenant, &mut store, &mut rng)
            .expect("flush a1");
        assert_eq!(r1.uploaded_packs.len(), 1);
        assert_eq!(r1.published.len(), 1);
        let p1_ref = r1.uploaded_packs[0].clone();

        // A2's extent and P1's pack summary must survive A1's flush.
        {
            let state = publisher.tenants.get(&tenant).expect("state");
            assert!(!state.agent_extents.contains_key(&AgentId(1)));
            assert_eq!(state.agent_extents.get(&AgentId(2)).expect("a2").len(), 1);
            assert_eq!(state.pack_summaries.len(), 1);
        }

        // A2 appends a second extent (into fresh P2), queues, and flushes.
        publisher
            .append_tenant_extent(
                &tenant,
                AgentId(2),
                ExtentKey::new("shared/a2/ext-1").expect("k"),
                b"a2-data-in-p2",
                true,
                &mut rng,
            )
            .expect("a2 ext 2");
        publisher
            .queue_agent_checkpoint(
                &tenant,
                PendingAgentCheckpoint {
                    agent_id: AgentId(2),
                    lineage_id: [0x22; 16],
                    seq: 0,
                    writer_epoch: 1,
                    local_txg: Txg::new(2),
                    root_bp: BlkPtr::hole(),
                    root_phys_blake3: [3; DIGEST_128_LEN],
                    root_logical_blake3: [4; DIGEST_128_LEN],
                    base: None,
                    index_prefix: String::from("tenants/shared/a2"),
                    manifest_prefix: String::from("tenants/shared/a2"),
                    epoch: 1,
                    base_gen: 0,
                    hold_id: 2,
                    release_posted: true,
                },
            )
            .expect("queue a2");

        let r2 = publisher
            .flush_tenant_tick(&tenant, &mut store, &mut rng)
            .expect("flush a2");
        assert_eq!(r2.uploaded_packs.len(), 1);
        let p2_ref = r2.uploaded_packs[0].clone();
        assert_ne!(p1_ref.key, p2_ref.key);

        // Verify A2's sealed PackIndex contains BOTH extents across P1 and P2.
        let idx_bytes = store
            .get_object(&r2.published[0].index_ref.key)
            .expect("idx");
        let idx = PackIndex::decode_verified(&idx_bytes, &dek, &tenant, &r2.published[0].index_ref)
            .expect("decode idx");
        assert_eq!(idx.packs().len(), 2);
        assert_eq!(idx.entries().len(), 2);
        let e0 = idx
            .get_entry(&ExtentKey::new("shared/a2/ext-0").expect("k"))
            .expect("ext-0");
        let e1 = idx
            .get_entry(&ExtentKey::new("shared/a2/ext-1").expect("k"))
            .expect("ext-1");
        let p1_bytes = store.get_object(&p1_ref.key).expect("p1");
        let p2_bytes = store.get_object(&p2_ref.key).expect("p2");
        let p1_reader =
            PackfileReader::open_verified(&p1_bytes, &tenant, &dek, &p1_ref).expect("r1");
        let p2_reader =
            PackfileReader::open_verified(&p2_bytes, &tenant, &dek, &p2_ref).expect("r2");
        assert_eq!(
            p1_reader.read_extent(e0).expect("read e0"),
            b"a2-data-in-p1"
        );
        assert_eq!(
            p2_reader.read_extent(e1).expect("read e1"),
            b"a2-data-in-p2"
        );

        // All tenant state is cleanly drained once every agent is published.
        let state = publisher.tenants.get(&tenant).expect("state");
        assert!(state.agent_extents.is_empty());
        assert!(state.agent_extent_keys.is_empty());
        assert!(state.pack_summaries.is_empty());
        assert!(state.closed_packs.is_empty());
    }

    #[test]
    fn custom_max_packfile_bytes_seals_before_overshoot_and_failed_seal_leaves_no_stranded_extent()
    {
        let mut rng = TestRng(909);
        let tenant = TenantId::new("capped-tenant").expect("tenant");
        let dek = test_dek(71);
        let cap = 128 * 1024;
        let mut publisher = CheckpointPublisher::with_config(PublisherConfig {
            verify_read_after_write: true,
            max_packfile_bytes: cap,
        })
        .expect("config");
        publisher
            .register_tenant(tenant.clone(), "tenants/cap", dek)
            .expect("register");

        let chunk = pseudo_random_bytes(0xCAFE_BABE, 70 * 1024);
        let c1 = publisher
            .append_tenant_extent(
                &tenant,
                AgentId(1),
                ExtentKey::new("cap/ext-0").expect("k"),
                &chunk,
                false,
                &mut rng,
            )
            .expect("append 1");
        assert!(c1.is_empty());
        assert!(publisher.tenant_open_pack_bytes(&tenant).expect("open") <= cap);

        // Second 70 KiB chunk would exceed 128 KiB -> must seal the FIRST packfile BEFORE appending.
        let c2 = publisher
            .append_tenant_extent(
                &tenant,
                AgentId(1),
                ExtentKey::new("cap/ext-1").expect("k"),
                &chunk,
                false,
                &mut rng,
            )
            .expect("append 2");
        assert_eq!(c2.len(), 1);
        assert!(c2[0].closed_full);
        assert!(c2[0].object_ref.len as usize <= cap);
        assert_eq!(c2[0].extent_count, 1);
        assert!(publisher.tenant_open_pack_bytes(&tenant).expect("open") <= cap);

        // Simulate a seal_open_writer failure on an append that crosses the cap:
        // record_extent must NOT run, leaving no unindexed PackId in agent_extents.
        publisher
            .tenants
            .get_mut(&tenant)
            .expect("state")
            .tenant_prefix = String::new();
        let err = publisher
            .append_tenant_extent(
                &tenant,
                AgentId(1),
                ExtentKey::new("cap/ext-2").expect("k"),
                &chunk,
                false,
                &mut rng,
            )
            .expect_err("invalid prefix fails seal");
        assert_eq!(err, PublisherError::InvalidKeyPrefix);
        let state = publisher.tenants.get(&tenant).expect("state");
        assert_eq!(state.agent_extents.get(&AgentId(1)).expect("a1").len(), 2);
        assert!(!state
            .agent_extent_keys
            .get(&AgentId(1))
            .expect("keys")
            .contains(&ExtentKey::new("cap/ext-2").expect("k")));
        assert!(state.open_writer.is_some());
    }

    #[test]
    fn retry_against_write_once_store_skips_reput_and_avoids_double_counting() {
        struct WriteOnceStore {
            inner: RecordingObjectStore,
            fail_put_index_once: bool,
            fail_head_key_not_found_once: Option<String>,
        }
        impl ObjectStore for WriteOnceStore {
            fn put_object(
                &mut self,
                key: &str,
                data: &[u8],
            ) -> Result<ObjectRef, ObjectStoreError> {
                if self.fail_put_index_once && key.contains("/index-") {
                    self.fail_put_index_once = false;
                    self.inner.put_order.push(String::from(key));
                    return Err(ObjectStoreError::IoError);
                }
                if self.inner.inner.contains_key(key) {
                    return Err(ObjectStoreError::IoError);
                }
                self.inner.put_object(key, data)
            }
            fn get_object(&mut self, key: &str) -> Result<Vec<u8>, ObjectStoreError> {
                self.inner.get_object(key)
            }
            fn head_object(&mut self, key: &str) -> Result<ObjectRef, ObjectStoreError> {
                if self.fail_head_key_not_found_once.as_deref() == Some(key) {
                    self.fail_head_key_not_found_once = None;
                    self.inner.inner.delete_object(key)?;
                    return Err(ObjectStoreError::NotFound);
                }
                self.inner.head_object(key)
            }
            fn delete_object(&mut self, key: &str) -> Result<(), ObjectStoreError> {
                self.inner.delete_object(key)
            }
        }

        let mut rng = TestRng(1111);
        let tenant = TenantId::new("wo-tenant").expect("tenant");
        let dek = test_dek(33);
        let mut publisher = CheckpointPublisher::new();
        publisher
            .register_tenant(tenant.clone(), "tenants/wo", dek)
            .expect("register");
        publisher
            .append_tenant_extent(
                &tenant,
                AgentId(1),
                ExtentKey::new("wo/ext-0").expect("k"),
                b"write-once-data",
                true,
                &mut rng,
            )
            .expect("append");
        publisher
            .queue_agent_checkpoint(
                &tenant,
                PendingAgentCheckpoint {
                    agent_id: AgentId(1),
                    lineage_id: [0x5A; 16],
                    seq: 0,
                    writer_epoch: 1,
                    local_txg: Txg::new(4),
                    root_bp: BlkPtr::hole(),
                    root_phys_blake3: [5; DIGEST_128_LEN],
                    root_logical_blake3: [6; DIGEST_128_LEN],
                    base: None,
                    index_prefix: String::from("tenants/wo/a1"),
                    manifest_prefix: String::from("tenants/wo/a1"),
                    epoch: 1,
                    base_gen: 0,
                    hold_id: 9,
                    release_posted: true,
                },
            )
            .expect("queue");

        let mut store = WriteOnceStore {
            inner: RecordingObjectStore::new(),
            fail_put_index_once: true,
            fail_head_key_not_found_once: None,
        };

        assert_eq!(
            publisher.flush_tenant_tick(&tenant, &mut store, &mut rng),
            Err(PublisherError::ObjectStore {
                phase: PublishPhase::Index,
                err: ObjectStoreError::IoError,
            })
        );
        let after_fail = *publisher.metrics();
        assert_eq!(after_fail.ticks_flushed, 0);
        assert_eq!(after_fail.packs_uploaded, 1);
        assert_eq!(after_fail.head_confirmations, 1);

        // Retry succeeds against write-once store without re-PUTting the packfile
        // or double-counting packs_uploaded / pack_bytes_uploaded / head_confirmations.
        let report = publisher
            .flush_tenant_tick(&tenant, &mut store, &mut rng)
            .expect("retry succeeds");
        let after_ok = *publisher.metrics();
        assert_eq!(after_ok.ticks_flushed, 1);
        assert_eq!(after_ok.packs_uploaded, 1);
        assert_eq!(after_ok.pack_bytes_uploaded, after_fail.pack_bytes_uploaded);
        assert_eq!(after_ok.indices_uploaded, 1);
        assert_eq!(after_ok.manifests_uploaded, 1);
        assert_eq!(after_ok.head_confirmations, 3);
        let pack_puts = store
            .inner
            .put_order
            .iter()
            .filter(|k| k.as_str() == report.uploaded_packs[0].key)
            .count();
        assert_eq!(pack_puts, 1);

        // Repeat publish_staged against write-once store skips all PUTs and keeps metrics steady.
        let staged = build_staged_checkpoint(
            "wo2",
            &dek,
            AgentId(2),
            [0x6B; 16],
            &[b"staged-wo"],
            None,
            1,
            0,
            &mut rng,
        );
        let meta = PublishMetadata::new(0, 1, "tenants/wo2/a2").expect("meta");
        publisher
            .publish_staged(&mut store, &staged, &meta)
            .expect("first staged publish");
        let staged_metrics = *publisher.metrics();
        let puts_before = store.inner.put_order.len();
        publisher
            .publish_staged(&mut store, &staged, &meta)
            .expect("second staged publish skips re-put");
        assert_eq!(store.inner.put_order.len(), puts_before);
        assert_eq!(*publisher.metrics(), staged_metrics);

        // If head_object returns NotFound for a previously confirmed key, publisher re-PUTs it.
        store.fail_head_key_not_found_once = Some(staged.packs[0].object_ref.key.clone());
        publisher
            .publish_staged(&mut store, &staged, &meta)
            .expect("fallback re-put succeeds on NotFound");
        assert_eq!(store.inner.put_order.len(), puts_before + 1);
        assert_eq!(
            publisher.metrics().packs_uploaded,
            staged_metrics.packs_uploaded + 1
        );
    }

    #[test]
    fn cross_agent_key_collision_duplicate_tenant_prefix_and_agent_zero_rejected() {
        let mut rng = TestRng(1212);
        let t1 = TenantId::new("dup-t1").expect("t1");
        let t2 = TenantId::new("dup-t2").expect("t2");
        let dek1 = test_dek(15);
        let dek2 = test_dek(16);

        let mut publisher = CheckpointPublisher::new();
        publisher
            .register_tenant(t1.clone(), "tenants/shared-prefix", dek1)
            .expect("reg t1");
        assert_eq!(
            publisher.register_tenant(t2, "tenants/shared-prefix", dek2),
            Err(PublisherError::DuplicateTenantPrefix)
        );

        // publish_staged rejects AgentId(0) before touching the store.
        let mut staged_zero = build_staged_checkpoint(
            "dup-t1",
            &dek1,
            AgentId(1),
            [0x77; 16],
            &[b"zero-agent"],
            None,
            1,
            0,
            &mut rng,
        );
        staged_zero.agent_id = AgentId(0);
        let meta = PublishMetadata::new(0, 1, "tenants/shared-prefix/a0").expect("meta");
        let mut store = RecordingObjectStore::new();
        assert_eq!(
            publisher.publish_staged(&mut store, &staged_zero, &meta),
            Err(PublisherError::InvalidAgentId(0))
        );
        assert!(store.put_order.is_empty());

        // Cross-agent key collision within a single tenant tick fails before Phase 1 uploads.
        publisher
            .append_tenant_extent(
                &t1,
                AgentId(1),
                ExtentKey::new("dup/a1/e0").expect("k"),
                b"p1",
                true,
                &mut rng,
            )
            .expect("append");
        for agent in [AgentId(1), AgentId(2)] {
            publisher
                .queue_agent_checkpoint(
                    &t1,
                    PendingAgentCheckpoint {
                        agent_id: agent,
                        lineage_id: [0x88; 16],
                        seq: 0,
                        writer_epoch: 1,
                        local_txg: Txg::new(1),
                        root_bp: BlkPtr::hole(),
                        root_phys_blake3: [7; DIGEST_128_LEN],
                        root_logical_blake3: [8; DIGEST_128_LEN],
                        base: None,
                        index_prefix: String::from("tenants/shared-prefix/idx"),
                        manifest_prefix: String::from("tenants/shared-prefix/man"),
                        epoch: 1,
                        base_gen: 0,
                        hold_id: u64::from(agent.0),
                        release_posted: true,
                    },
                )
                .expect("queue");
        }
        // Prepare both agents, then force Agent 2 to collide on Agent 1's index key.
        {
            let state = publisher.tenants.get_mut(&t1).expect("state");
            state.seal_open_writer(false).expect("seal");
            state.prepare_queued(&mut rng).expect("prep");
            let a1_idx_key = state
                .prepared
                .get(&AgentId(1))
                .expect("a1")
                .index_ref
                .key
                .clone();
            state
                .prepared
                .get_mut(&AgentId(2))
                .expect("a2")
                .index_ref
                .key = a1_idx_key;
        }
        assert_eq!(
            publisher.flush_tenant_tick(&t1, &mut store, &mut rng),
            Err(PublisherError::DuplicateArtifactKey)
        );
        assert!(store.put_order.is_empty());
    }

    #[test]
    fn publisher_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<CheckpointPublisher>();
        assert_send_sync::<PublishedCheckpoint>();
        assert_send_sync::<PendingAgentCheckpoint>();
        assert_send_sync::<ClosedPack>();
    }
}
