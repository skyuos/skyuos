//! Verified checkpoint manifest-chain restore (`docs/skyuos-design.md` §6.3, §6.5).
//!
//! [`restore_checkpoint`] and [`restore_checkpoint_from_ref`] fetch a target
//! checkpoint manifest and walk its parent chain back to a full (`base == None`)
//! checkpoint, strictly enforcing:
//!
//! 1. **Bounded, cycle-free chain walking:** rejects cycles (`BTreeSet` of
//!    visited [`ManifestId`]s — defense-in-depth alongside content-addressed
//!    `BLAKE3-256` verification), chains deeper than
//!    [`RestoreConfig::max_chain_len`], and manifests exceeding
//!    [`MAX_MANIFEST_BYTES`].
//! 2. **Per-manifest integrity, lineage, and §6.5 fork-chain validation:**
//!    verifies constant-time `BLAKE3-256` against the expected [`ManifestId`],
//!    canonical decoding, nonzero `writer_epoch`, exact [`LineageId`] match on
//!    the target manifest, strictly monotonic `seq` (`child.seq == parent.seq + 1`),
//!    non-decreasing `writer_epoch` within each lineage, and distinct artifact
//!    keys. Across a §6.5 `Fork` edge (`parent.lineage_id != child.lineage_id`),
//!    `writer_epoch` may reset (must remain `>= 1`), and lineage ping-pong
//!    (`L_a -> L_b -> L_a`) is rejected via a `completed_lineages` set.
//! 3. **Fresh target volume check:** `verify_target_volume_empty` verifies
//!    `target_io.num_blocks() >= layout.total_blocks()` and scans the primary
//!    and mirror uberblock rings (`2 * UBERBLOCK_RING_SLOTS` blocks) for all
//!    zeros before writing any block. (It does not scan the intent-log or data
//!    regions.)
//! 4. **Two-phase atomic restore with rollback scrub:**
//!    - **Phase 1 (pre-verify):** Fetches and authenticates every manifest's
//!      [`PackIndex`] (`<= MAX_PACK_INDEX_BYTES`), pack list, packfiles
//!      (`open_verified` + `verify_against_index_pack`), unreferenced pack
//!      chunks (`verify_all_chunks`), extent AEAD/MAC tags, `EmptyStream`,
//!      `max_stream_bytes`, and [`StreamHeader`] against its manifest and
//!      parent **before** writing a single block to `target_io`. Verified
//!      streams stay buffered only while total chain stream bytes remain
//!      `<= RestoreConfig::max_stream_bytes`; otherwise they are dropped after
//!      Phase 1 verification and reloaded per step in Phase 2.
//!    - **Phase 2 (apply + scrub):** Replays chronologically
//!      (`base -> ... -> target`) via [`snapfs_core::recv_bytes`] (allowing
//!      §6.5 fork lineage transitions across a chain). On **any** Phase 2 error
//!      after `recv_bytes` is entered (including step 0, where a primary
//!      uberblock may already be written before its mirror fails), both
//!      uberblock rings are zeroed and flushed so `Pool::open` returns
//!      `Ok(None)` and retry succeeds; if the scrub itself fails,
//!      [`RestoreError::RollbackCleanupFailed`] is returned and the target
//!      must not be opened.
//! 5. **Local TXG base record:** Returns [`RestoreResult`] (with
//!    [`BaseRecord`] pinned strictly to `RecvSummary::local_commit_txg`, never
//!    `sender_txg`) only after the entire chain commits and both
//!    [`snapfs_core::RecvSummary::root_logical_blake3`] and the durable
//!    uberblock root's `logical_blake3` match the target manifest in constant
//!    time.
//!
//! # Operational contracts & limits
//!
//! - **Power-loss contract:** Because each Phase 2 step commits its own durable
//!   TXG, a sudden power loss mid-Phase-2 can leave an older checkpoint
//!   openable on `target_io`. Callers (`CK11`) must never open a target volume
//!   without a completed [`RestoreResult`], and must zero both uberblock rings
//!   before retrying after power loss.
//! - **Fork chain `manifest_prefix`:** Walking ancestor manifests currently
//!   assumes a single shared `manifest_prefix` across the chain; cross-prefix
//!   forks fail closed with [`ObjectStoreError::NotFound`] (noted for `CK08`).
//! - **Freshness / rollback protection:** Any authentic manifest ID passing
//!   these checks is accepted; this module takes no `expected_head` or minimum
//!   `seq` / `writer_epoch`. Callers (`CK11`) are responsible for obtaining the
//!   authoritative pinned head from the coordinator.
//! - **Object store size bounds:** [`ObjectStore::get_object`] currently
//!   returns an unbounded `Vec<u8>`, so [`MAX_MANIFEST_BYTES`],
//!   [`MAX_PACK_INDEX_BYTES`], and [`PACKFILE_MAX_BYTES`] are enforced after
//!   fetch here. Real network stores (`CK10`) **must** enforce bounded /
//!   size-capped reads inside `get_object`.
//! - **Memory bound & alternating-pack cost:** Packfiles are loaded lazily one
//!   at a time via `PackfileCache` (bounded by `max_pack_cache_bytes`, default
//!   `32 MiB`), keeping one verified `PackfileReader` (`<= 16 MiB`) open per
//!   contiguous run of extents sharing a `pack_id`, alongside at most one
//!   decoded `PackIndex` (`<= 64 MiB`), buffered stream bytes
//!   (`<= max_stream_bytes`, default `128 MiB`), and `snapfs-core`'s transient
//!   decoded records during `recv_bytes`. Alternating extents across multiple
//!   packs re-open and re-hash each run (tracked by
//!   [`RestoreMetrics::pack_readers_opened`]).
//! - **Publish vs. restore stream size units:** `CK05` caps staged *compressed*
//!   ciphertext at `32 MiB` (with LZ4 enabled), whereas
//!   [`DEFAULT_MAX_STREAM_BYTES`] caps the *uncompressed* raw stream at
//!   `128 MiB`. Highly compressible checkpoints could exceed `128 MiB` raw
//!   while fitting under `32 MiB` compressed; `CK11` should align/cap raw
//!   stream bytes at publish time.
//! - **Extent ordering contract:** Streams are reassembled in lexicographical
//!   [`ExtentKey`](crate::ExtentKey) order (`BTreeMap<ExtentKey, PackIndexEntry>`).
//!   This relies on `CK05` emitting zero-padded sequential keys
//!   (`{volume_prefix}/ext-{:08}`). Unpadded keys (e.g., `ext-{i}`) sort
//!   incorrectly and fail closed during stream decoding/verification.
//! - **Zeroization scope:** `RestoreConfig::log_key` and the transient `dek`
//!   are wrapped in [`Zeroizing`]; reassembled streams and extent scratch
//!   buffers use local `ZeroizingBuf` (wiped on drop). `*config.log_key` is
//!   copied by value into `Pool::new_empty`, `snapfs-core`'s decoded
//!   `StreamRecord` payloads during `recv_bytes` are not scrubbed by this
//!   module, and cached packfile bytes are encrypted ciphertext.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;
use core::ops::{Deref, DerefMut};

use ckpt_types::{
    CheckpointManifest, ManifestError, ManifestId, ObjectRef, DIGEST_128_LEN, DIGEST_256_LEN,
    MAX_OBJECT_KEY_LEN, MAX_PACKS,
};
use snapfs_core::{
    recv_bytes, AgentBaseState, BaseRecord, BaseRecordError, BlkPtr, BlockId, BlockIo,
    BlockIoError, ObjSetRoot, ObjectId, Pool, PoolLayout, RecvError, RecvOptions, StreamError,
    StreamHeader, Txg, TxgError, BLOCK_SIZE, UBERBLOCK_RING_SLOTS,
};
use zeroize::{Zeroize, Zeroizing};

use crate::coordinator::LineageId;
use crate::object_store::{ObjectStore, ObjectStoreError};
use crate::packfile::{
    PackId, PackIndex, PackfileError, PackfileReader, TenantId, MAX_PACK_INDEX_BYTES,
    PACKFILE_DEK_LEN, PACKFILE_MAX_BYTES,
};
use crate::publisher::{manifest_object_key, PublisherError};

/// Default maximum manifest chain depth (`base -> ... -> target`).
pub const DEFAULT_MAX_CHAIN_LEN: usize = 64;

/// Default maximum bytes held in the bounded cross-manifest packfile cache.
pub const DEFAULT_MAX_PACK_CACHE_BYTES: usize = 2 * PACKFILE_MAX_BYTES;

/// Default maximum *uncompressed* raw stream byte length per manifest step
/// (and aggregate Phase 1 buffered stream cap across a chain).
///
/// Note: `CK05` caps staged *compressed* ciphertext at 32 MiB; see the module
/// doc for the unit relationship.
pub const DEFAULT_MAX_STREAM_BYTES: usize = 128 * 1024 * 1024;

/// Default SnapFS block-cache capacity used during restore.
pub const DEFAULT_RESTORE_CACHE_BLOCKS: usize = 64;

/// Upper bound on the canonical byte size of any valid [`CheckpointManifest`].
///
/// Computed from `ckpt-types` wire limits: 121-byte fixed header (including
/// optional 32-byte `base` ID and 4-byte `pack_count`) plus `1` index ref and
/// [`MAX_PACKS`] pack refs.
pub const MAX_MANIFEST_BYTES: usize =
    121 + (MAX_PACKS + 1) * (4 + MAX_OBJECT_KEY_LEN + 8 + DIGEST_256_LEN);

/// Configuration and security bindings for a checkpoint restore operation.
#[derive(Clone)]
pub struct RestoreConfig {
    /// Expected single tenant owning every index and packfile in the chain.
    pub tenant_id: TenantId,
    /// Expected single-writer lineage identifier for the **target** manifest.
    ///
    /// Ancestor manifests may belong to parent lineages joined across valid
    /// §6.5 `Fork` edges.
    pub expected_lineage_id: LineageId,
    /// Target volume physical layout.
    pub layout: PoolLayout,
    /// Per-session intent-log MAC key assigned to the freshly restored pool.
    ///
    /// Should be freshly generated from a CSPRNG in production. Wrapped in
    /// [`Zeroizing`] and redacted from `Debug` (copied by value into
    /// `Pool::new_empty`).
    pub log_key: Zeroizing<[u8; 32]>,
    /// Target dataset `root_dir_id` passed to `snapfs_core::recv_bytes`.
    ///
    /// `StreamHeader` and `CheckpointManifest` omit `root_dir_id`, while
    /// `ObjSetRoot::logical_blake3` hashes it. `SnapFs::format` allocates
    /// `ObjectId::new(1)` as the root directory; callers restoring a raw
    /// meta-only `Pool` may set this to `None`.
    pub root_dir_id: Option<ObjectId>,
    /// Maximum allowed manifest chain depth (must be `>= 1`).
    pub max_chain_len: usize,
    /// Maximum aggregate ciphertext bytes cached across manifests in the chain.
    pub max_pack_cache_bytes: usize,
    /// Maximum uncompressed stream byte length accepted for a single manifest
    /// (and maximum aggregate bytes retained in memory between Phase 1 and Phase 2).
    pub max_stream_bytes: usize,
    /// SnapFS verified block-cache capacity in 4 KiB blocks (must be `>= 1`).
    pub cache_blocks: usize,
    /// Whether `recv` attempts LZ4 compression when writing restored blocks.
    pub try_lz4: bool,
    /// Timestamp written to the restored volume's committed uberblock(s).
    pub timestamp_ns: u64,
}

impl RestoreConfig {
    /// Creates a [`RestoreConfig`] with default bounds and
    /// `root_dir_id = Some(ObjectId::new(1))` matching `SnapFs::format`.
    #[must_use]
    pub fn new(
        tenant_id: TenantId,
        expected_lineage_id: LineageId,
        layout: PoolLayout,
        log_key: [u8; 32],
    ) -> Self {
        Self {
            tenant_id,
            expected_lineage_id,
            layout,
            log_key: Zeroizing::new(log_key),
            root_dir_id: Some(ObjectId::new(1)),
            max_chain_len: DEFAULT_MAX_CHAIN_LEN,
            max_pack_cache_bytes: DEFAULT_MAX_PACK_CACHE_BYTES,
            max_stream_bytes: DEFAULT_MAX_STREAM_BYTES,
            cache_blocks: DEFAULT_RESTORE_CACHE_BLOCKS,
            try_lz4: false,
            timestamp_ns: 0,
        }
    }

    /// Validates all bounds in this configuration before fetching any objects.
    pub fn validate(&self) -> Result<(), RestoreError> {
        if self.max_chain_len == 0 {
            return Err(RestoreError::InvalidConfig("max_chain_len must be >= 1"));
        }
        if self.max_stream_bytes == 0 {
            return Err(RestoreError::InvalidConfig("max_stream_bytes must be >= 1"));
        }
        if self.cache_blocks == 0 {
            return Err(RestoreError::InvalidConfig("cache_blocks must be >= 1"));
        }
        Ok(())
    }
}

impl fmt::Debug for RestoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestoreConfig")
            .field("tenant_id", &self.tenant_id)
            .field("expected_lineage_id", &self.expected_lineage_id)
            .field("layout", &self.layout)
            .field("log_key", &"[REDACTED]")
            .field("root_dir_id", &self.root_dir_id)
            .field("max_chain_len", &self.max_chain_len)
            .field("max_pack_cache_bytes", &self.max_pack_cache_bytes)
            .field("max_stream_bytes", &self.max_stream_bytes)
            .field("cache_blocks", &self.cache_blocks)
            .field("try_lz4", &self.try_lz4)
            .field("timestamp_ns", &self.timestamp_ns)
            .finish()
    }
}

/// A manifest fetched from the object store whose content-addressed ID,
/// encoding, lineage, sequence, epoch, and artifact keys have been verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedManifest {
    /// Verified `BLAKE3-256` digest of the canonical manifest encoding.
    pub manifest_id: ManifestId,
    /// Object store key from which this manifest was fetched.
    pub object_key: String,
    /// Strictly decoded canonical manifest.
    pub manifest: CheckpointManifest,
}

/// Cumulative counters recorded during a restore operation.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreMetrics {
    /// Number of manifest objects fetched and verified.
    pub manifests_fetched: usize,
    /// Number of sealed `PackIndex` objects fetched and verified.
    pub indices_fetched: usize,
    /// Number of packfile objects fetched from the object store.
    pub packs_fetched: usize,
    /// Number of packfile lookups satisfied by the bounded cache.
    pub pack_cache_hits: usize,
    /// Number of times `PackfileReader::open_verified` was invoked (one per
    /// contiguous run of extents sharing a `pack_id`, plus one per unreferenced
    /// packfile).
    pub pack_readers_opened: usize,
    /// Total packfile ciphertext bytes fetched from the object store.
    pub pack_bytes_fetched: u64,
    /// Total extent records read, decompressed, and MAC-verified.
    pub extents_read: u64,
    /// Total uncompressed stream bytes replayed through `recv`.
    pub stream_bytes_replayed: u64,
    /// Number of chain steps applied (`base -> ... -> target`).
    pub steps_applied: usize,
}

/// Outcome returned only after the entire manifest chain replays cleanly and
/// the final committed logical digest matches the target manifest.
#[derive(Debug)]
pub struct RestoreResult {
    /// Restored, committed SnapFS [`Pool`] anchored at `local_commit_txg`.
    pub pool: Pool,
    /// Verified [`BaseRecord`] pinned strictly to `local_commit_txg` (never `sender_txg`).
    pub base_record: BaseRecord,
    /// Full [`AgentBaseState`] populated from the final verified restore commit.
    pub base_state: AgentBaseState,
    /// Target checkpoint [`ManifestId`].
    pub target_manifest_id: ManifestId,
    /// Verified target [`CheckpointManifest`].
    pub target_manifest: CheckpointManifest,
    /// Receiving pool's final local commit TXG.
    pub local_commit_txg: Txg,
    /// Final verified placement-independent logical digest (`BLAKE3-128`).
    pub root_logical_blake3: [u8; DIGEST_128_LEN],
    /// Dataset root directory object ID in the restored pool.
    pub root_dir_id: ObjectId,
    /// Chronological list of restored manifest IDs (`base -> ... -> target`).
    pub chain_ids: Vec<ManifestId>,
    /// Fetch, cache, and replay metrics for this restore.
    pub metrics: RestoreMetrics,
}

/// Errors returned by manifest-chain verification and restore operations.
#[derive(Debug)]
pub enum RestoreError {
    /// Caller-supplied [`RestoreConfig`] failed validation.
    InvalidConfig(&'static str),
    /// Internal consistency invariant failed unexpectedly.
    InternalInvariant(&'static str),
    /// Object store operation failed.
    ObjectStore(ObjectStoreError),
    /// Manifest key construction failed.
    Publisher(PublisherError),
    /// Manifest wire decoding or validation failed.
    Manifest(ManifestError),
    /// Fetched manifest exceeded [`MAX_MANIFEST_BYTES`].
    ManifestTooLarge {
        /// Observed byte length.
        len: usize,
        /// Configured upper bound.
        max: usize,
    },
    /// Fetched manifest length did not match its expected [`ObjectRef::len`].
    ManifestLengthMismatch {
        /// Expected byte length.
        expected: u64,
        /// Observed byte length.
        found: u64,
    },
    /// Fetched manifest `BLAKE3-256` did not match the expected [`ManifestId`].
    ManifestDigestMismatch {
        /// Expected manifest identifier.
        expected: ManifestId,
        /// Digest computed over fetched bytes.
        found: ManifestId,
    },
    /// Parent chain contains a cycle referencing an already-visited manifest.
    ///
    /// Defense-in-depth guard: unreachable under collision-resistant
    /// `BLAKE3-256` content addressing.
    ManifestCycle {
        /// Repeated manifest identifier closing the cycle.
        manifest_id: ManifestId,
    },
    /// Parent chain exceeded [`RestoreConfig::max_chain_len`].
    ChainTooLong {
        /// Configured depth limit.
        max_chain_len: usize,
    },
    /// Target manifest had an unexpected lineage, or an ancestor chain
    /// revisited a completed lineage across a fork edge (ping-pong).
    LineageMismatch {
        /// Offending manifest identifier.
        manifest_id: ManifestId,
        /// Expected lineage identifier.
        expected: LineageId,
        /// Lineage identifier found in the manifest.
        found: LineageId,
    },
    /// A manifest carried `writer_epoch == 0` (§6.5 epochs start at `1`).
    InvalidWriterEpoch {
        /// Offending manifest identifier.
        manifest_id: ManifestId,
    },
    /// Child `seq` did not equal `parent.seq + 1`.
    SequenceMismatch {
        /// Child manifest identifier.
        child_id: ManifestId,
        /// Parent manifest identifier.
        parent_id: ManifestId,
        /// Parent sequence number.
        parent_seq: u64,
        /// Child sequence number.
        child_seq: u64,
    },
    /// Child `writer_epoch` regressed below its parent's `writer_epoch` on the same lineage.
    WriterEpochRegression {
        /// Child manifest identifier.
        child_id: ManifestId,
        /// Parent manifest identifier.
        parent_id: ManifestId,
        /// Parent writer epoch.
        parent_epoch: u64,
        /// Child writer epoch.
        child_epoch: u64,
    },
    /// A manifest listed duplicate or colliding artifact keys.
    DuplicatePackRef {
        /// Offending manifest identifier.
        manifest_id: ManifestId,
    },
    /// `manifest.packs` did not match the pack summaries inside the verified [`PackIndex`].
    PackListMismatch {
        /// Offending manifest identifier.
        manifest_id: ManifestId,
    },
    /// Packfile or sealed index opening, decryption, or MAC verification failed.
    Packfile(PackfileError),
    /// Reassembled stream exceeded [`RestoreConfig::max_stream_bytes`].
    StreamTooLarge {
        /// Configured upper bound.
        max_stream_bytes: usize,
    },
    /// Verified index produced an empty stream buffer.
    EmptyStream {
        /// Offending manifest identifier.
        manifest_id: ManifestId,
    },
    /// Stream header decoding failed.
    Stream(StreamError),
    /// Stream header disagreed with its verified manifest or parent link.
    StreamHeaderMismatch {
        /// Offending manifest identifier.
        manifest_id: ManifestId,
        /// Name of the mismatched header field.
        field: &'static str,
    },
    /// Target volume already contains a non-zero byte in its primary or mirror uberblock ring.
    TargetVolumeNotEmpty,
    /// Target volume has fewer blocks than required by [`RestoreConfig::layout`].
    TargetVolumeTooSmall {
        /// Required block count from `PoolLayout::total_blocks`.
        expected: u64,
        /// Actual block count reported by `BlockIo::num_blocks`.
        found: u64,
    },
    /// Target volume block I/O failed while checking emptiness.
    TargetVolumeIo(BlockIoError),
    /// Pool creation failed.
    Pool(TxgError),
    /// SnapFS `recv` failed (uberblock rings were scrubbed after `recv_bytes` was entered).
    Recv(RecvError),
    /// Phase 2 failed after `recv_bytes` was entered (with `steps_applied`
    /// committed steps), and scrubbing the primary/mirror uberblock rings also
    /// failed. The target volume **must not** be opened.
    RollbackCleanupFailed {
        /// Number of chain steps committed before the failure (may be `0` if step 0 failed).
        steps_applied: usize,
        /// Storage error returned while zeroing or flushing the uberblock rings.
        cleanup_error: BlockIoError,
    },
    /// Committed logical root digest did not match the expected manifest digest.
    FinalLogicalDigestMismatch {
        /// Expected digest from the verified manifest.
        expected: [u8; DIGEST_128_LEN],
        /// Digest observed on the restored pool.
        found: [u8; DIGEST_128_LEN],
    },
    /// Post-restore [`BaseRecord`] disagreed with the target manifest or commit summary.
    BaseRecordMismatch {
        /// Target manifest identifier.
        manifest_id: ManifestId,
        /// Name of the mismatched base-record field.
        field: &'static str,
    },
    /// Post-restore base record update failed.
    BaseRecord(BaseRecordError),
    /// Integer arithmetic overflowed.
    IntegerOverflow,
}

impl fmt::Display for RestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid restore config: {msg}"),
            Self::InternalInvariant(msg) => write!(f, "restore internal invariant violated: {msg}"),
            Self::ObjectStore(err) => write!(f, "object store error during restore: {err}"),
            Self::Publisher(err) => write!(f, "manifest key error during restore: {err}"),
            Self::Manifest(err) => write!(f, "manifest decode error: {err}"),
            Self::ManifestTooLarge { len, max } => {
                write!(f, "manifest too large: {len} bytes (max {max})")
            }
            Self::ManifestLengthMismatch { expected, found } => {
                write!(
                    f,
                    "manifest length mismatch: expected {expected}, found {found}"
                )
            }
            Self::ManifestDigestMismatch { expected, found } => write!(
                f,
                "manifest digest mismatch: expected {:02x?}, found {:02x?}",
                expected.as_bytes(),
                found.as_bytes()
            ),
            Self::ManifestCycle { manifest_id } => {
                write!(f, "manifest chain cycle at {:02x?}", manifest_id.as_bytes())
            }
            Self::ChainTooLong { max_chain_len } => {
                write!(f, "manifest chain exceeds max_chain_len ({max_chain_len})")
            }
            Self::LineageMismatch {
                manifest_id,
                expected,
                found,
            } => write!(
                f,
                "manifest {:02x?} lineage mismatch: expected {expected:02x?}, found {found:02x?}",
                manifest_id.as_bytes()
            ),
            Self::InvalidWriterEpoch { manifest_id } => write!(
                f,
                "manifest {:02x?} has invalid writer_epoch 0 (must be >= 1)",
                manifest_id.as_bytes()
            ),
            Self::SequenceMismatch {
                child_id,
                parent_id,
                parent_seq,
                child_seq,
            } => write!(
                f,
                "manifest sequence mismatch: child {:02x?} seq={child_seq}, parent {:02x?} seq={parent_seq}",
                child_id.as_bytes(),
                parent_id.as_bytes()
            ),
            Self::WriterEpochRegression {
                child_id,
                parent_id,
                parent_epoch,
                child_epoch,
            } => write!(
                f,
                "manifest writer_epoch regression: child {:02x?} epoch={child_epoch}, parent {:02x?} epoch={parent_epoch}",
                child_id.as_bytes(),
                parent_id.as_bytes()
            ),
            Self::DuplicatePackRef { manifest_id } => write!(
                f,
                "manifest {:02x?} contains duplicate or colliding artifact keys",
                manifest_id.as_bytes()
            ),
            Self::PackListMismatch { manifest_id } => write!(
                f,
                "manifest {:02x?} pack list does not match verified PackIndex",
                manifest_id.as_bytes()
            ),
            Self::Packfile(err) => write!(f, "packfile/index verification failed: {err}"),
            Self::StreamTooLarge { max_stream_bytes } => {
                write!(
                    f,
                    "reassembled stream exceeds limit ({max_stream_bytes} bytes)"
                )
            }
            Self::EmptyStream { manifest_id } => write!(
                f,
                "manifest {:02x?} produced an empty stream",
                manifest_id.as_bytes()
            ),
            Self::Stream(err) => write!(f, "stream header error: {err}"),
            Self::StreamHeaderMismatch { manifest_id, field } => write!(
                f,
                "manifest {:02x?} stream header mismatch on {field}",
                manifest_id.as_bytes()
            ),
            Self::TargetVolumeNotEmpty => f.write_str("target volume is not empty"),
            Self::TargetVolumeTooSmall { expected, found } => write!(
                f,
                "target volume too small: expected >= {expected} blocks, found {found}"
            ),
            Self::TargetVolumeIo(err) => write!(f, "target volume I/O error: {err}"),
            Self::Pool(err) => write!(f, "pool initialization failed: {err}"),
            Self::Recv(err) => write!(f, "snapfs recv failed: {err}"),
            Self::RollbackCleanupFailed {
                steps_applied,
                cleanup_error,
            } => write!(
                f,
                "restore failed after {steps_applied} committed step(s) and uberblock ring scrub failed: {cleanup_error}"
            ),
            Self::FinalLogicalDigestMismatch { expected, found } => write!(
                f,
                "restored logical digest mismatch: expected {expected:02x?}, found {found:02x?}"
            ),
            Self::BaseRecordMismatch { manifest_id, field } => write!(
                f,
                "manifest {:02x?} base record mismatch on {field}",
                manifest_id.as_bytes()
            ),
            Self::BaseRecord(err) => write!(f, "base record error: {err}"),
            Self::IntegerOverflow => f.write_str("integer overflow during restore"),
        }
    }
}

impl Error for RestoreError {}

impl From<ObjectStoreError> for RestoreError {
    #[inline]
    fn from(err: ObjectStoreError) -> Self {
        Self::ObjectStore(err)
    }
}

impl From<PublisherError> for RestoreError {
    #[inline]
    fn from(err: PublisherError) -> Self {
        Self::Publisher(err)
    }
}

impl From<ManifestError> for RestoreError {
    #[inline]
    fn from(err: ManifestError) -> Self {
        Self::Manifest(err)
    }
}

impl From<PackfileError> for RestoreError {
    #[inline]
    fn from(err: PackfileError) -> Self {
        Self::Packfile(err)
    }
}

impl From<StreamError> for RestoreError {
    #[inline]
    fn from(err: StreamError) -> Self {
        Self::Stream(err)
    }
}

impl From<BlockIoError> for RestoreError {
    #[inline]
    fn from(err: BlockIoError) -> Self {
        Self::TargetVolumeIo(err)
    }
}

impl From<TxgError> for RestoreError {
    #[inline]
    fn from(err: TxgError) -> Self {
        Self::Pool(err)
    }
}

impl From<RecvError> for RestoreError {
    #[inline]
    fn from(err: RecvError) -> Self {
        Self::Recv(err)
    }
}

impl From<BaseRecordError> for RestoreError {
    #[inline]
    fn from(err: BaseRecordError) -> Self {
        Self::BaseRecord(err)
    }
}

/// Fetches `target_manifest_id` (under `manifest_prefix`) and walks its parent
/// chain back to a full (`base == None`) manifest, returning the verified chain
/// in chronological **base -> target** order together with the manifest fetch
/// count.
///
/// The target manifest must match `expected_lineage_id`. Ancestor manifests may
/// transition to a parent lineage across a §6.5 `Fork` edge: `seq` must always
/// increase by `1` (`parent.seq + 1 == child.seq`), `writer_epoch` must be
/// `>= 1` on every manifest and non-decreasing within each lineage (allowed to
/// reset across a fork edge), and a lineage completed at a fork edge may never
/// reappear higher up in the chain (preventing `L_a -> L_b -> L_a` ping-pong).
pub fn fetch_and_verify_chain(
    store: &mut dyn ObjectStore,
    manifest_prefix: &str,
    target_manifest_id: ManifestId,
    expected_target_ref: Option<&ObjectRef>,
    expected_lineage_id: LineageId,
    max_chain_len: usize,
) -> Result<(Vec<VerifiedManifest>, usize), RestoreError> {
    if max_chain_len == 0 {
        return Err(RestoreError::InvalidConfig("max_chain_len must be >= 1"));
    }

    if let Some(target_ref) = expected_target_ref {
        target_ref
            .validate()
            .map_err(|_| RestoreError::Manifest(ManifestError::InvalidKey))?;
        if !ct_eq(&target_ref.blake3_256, target_manifest_id.as_bytes()) {
            return Err(RestoreError::ManifestDigestMismatch {
                expected: target_manifest_id,
                found: ManifestId::from_bytes(target_ref.blake3_256),
            });
        }
    }

    let mut visited: BTreeSet<ManifestId> = BTreeSet::new();
    let mut completed_lineages: BTreeSet<LineageId> = BTreeSet::new();
    let mut chain: Vec<VerifiedManifest> = Vec::new();
    let mut current_id = target_manifest_id;
    let mut child_link: Option<(ManifestId, LineageId, u64, u64)> = None;
    let mut fetched = 0usize;

    loop {
        // Defense-in-depth cycle guard (unreachable under collision-resistant BLAKE3-256).
        if !visited.insert(current_id) {
            return Err(RestoreError::ManifestCycle {
                manifest_id: current_id,
            });
        }
        if chain.len() >= max_chain_len {
            return Err(RestoreError::ChainTooLong { max_chain_len });
        }

        let is_target = child_link.is_none();
        let key = if is_target {
            match expected_target_ref {
                Some(tref) => tref.key.clone(),
                None => manifest_object_key(manifest_prefix, &current_id)?,
            }
        } else {
            manifest_object_key(manifest_prefix, &current_id)?
        };

        let raw = store.get_object(&key)?;
        fetched = fetched
            .checked_add(1)
            .ok_or(RestoreError::IntegerOverflow)?;

        if raw.len() > MAX_MANIFEST_BYTES {
            return Err(RestoreError::ManifestTooLarge {
                len: raw.len(),
                max: MAX_MANIFEST_BYTES,
            });
        }
        if is_target {
            if let Some(tref) = expected_target_ref {
                let found_len = raw.len() as u64;
                if found_len != tref.len {
                    return Err(RestoreError::ManifestLengthMismatch {
                        expected: tref.len,
                        found: found_len,
                    });
                }
            }
        }

        let actual_id = ManifestId::from_bytes(*blake3::hash(&raw).as_bytes());
        if !ct_eq(actual_id.as_bytes(), current_id.as_bytes()) {
            return Err(RestoreError::ManifestDigestMismatch {
                expected: current_id,
                found: actual_id,
            });
        }

        let manifest = CheckpointManifest::decode(&raw)?;
        if manifest.writer_epoch == 0 {
            return Err(RestoreError::InvalidWriterEpoch {
                manifest_id: current_id,
            });
        }

        if is_target && manifest.lineage_id != expected_lineage_id {
            return Err(RestoreError::LineageMismatch {
                manifest_id: current_id,
                expected: expected_lineage_id,
                found: manifest.lineage_id,
            });
        }

        if let Some((child_id, child_lineage, child_seq, child_epoch)) = child_link {
            let expected_child_seq = manifest.seq.checked_add(1);
            if expected_child_seq != Some(child_seq) {
                return Err(RestoreError::SequenceMismatch {
                    child_id,
                    parent_id: current_id,
                    parent_seq: manifest.seq,
                    child_seq,
                });
            }
            if manifest.lineage_id == child_lineage {
                if child_epoch < manifest.writer_epoch {
                    return Err(RestoreError::WriterEpochRegression {
                        child_id,
                        parent_id: current_id,
                        parent_epoch: manifest.writer_epoch,
                        child_epoch,
                    });
                }
            } else {
                // §6.5 Fork edge: close out the child lineage and disallow revisiting it.
                completed_lineages.insert(child_lineage);
                if completed_lineages.contains(&manifest.lineage_id) {
                    return Err(RestoreError::LineageMismatch {
                        manifest_id: current_id,
                        expected: child_lineage,
                        found: manifest.lineage_id,
                    });
                }
            }
        }

        validate_manifest_refs(current_id, &key, &manifest)?;

        let parent = manifest.base;
        child_link = Some((
            current_id,
            manifest.lineage_id,
            manifest.seq,
            manifest.writer_epoch,
        ));
        chain.push(VerifiedManifest {
            manifest_id: current_id,
            object_key: key,
            manifest,
        });

        match parent {
            Some(parent_id) => current_id = parent_id,
            None => break,
        }
    }

    chain.reverse();
    Ok((chain, fetched))
}

/// Restores the checkpoint identified by `target_manifest_id` under
/// `manifest_prefix` into the fresh volume `target_io`.
///
/// The target volume must have zeroed primary and mirror uberblock rings.
/// Phase 1 verifies the entire chain (manifests, indices, pack lists, packfiles,
/// unreferenced pack chunks, extent MACs, and stream headers) before Phase 2
/// writes any block. If Phase 2 fails after `recv_bytes` is entered (including
/// step 0), both uberblock rings are zeroed and flushed so retry succeeds (or
/// [`RestoreError::RollbackCleanupFailed`] is returned if scrubbing fails).
pub fn restore_checkpoint(
    store: &mut dyn ObjectStore,
    manifest_prefix: &str,
    target_manifest_id: ManifestId,
    tenant_dek: &[u8; PACKFILE_DEK_LEN],
    config: &RestoreConfig,
    target_io: &mut impl BlockIo,
) -> Result<RestoreResult, RestoreError> {
    restore_checkpoint_inner(
        store,
        manifest_prefix,
        target_manifest_id,
        None,
        tenant_dek,
        config,
        target_io,
    )
}

/// Restores the checkpoint identified by `target_manifest_ref` (for example
/// [`PublishedCheckpoint::manifest_ref`](crate::PublishedCheckpoint::manifest_ref))
/// into the fresh volume `target_io`.
///
/// Verifies `target_manifest_ref.len` and `blake3_256` against the fetched
/// target manifest and walks parent manifests using `manifest_prefix`.
pub fn restore_checkpoint_from_ref(
    store: &mut dyn ObjectStore,
    manifest_prefix: &str,
    target_manifest_ref: &ObjectRef,
    tenant_dek: &[u8; PACKFILE_DEK_LEN],
    config: &RestoreConfig,
    target_io: &mut impl BlockIo,
) -> Result<RestoreResult, RestoreError> {
    let target_id = ManifestId::from_bytes(target_manifest_ref.blake3_256);
    restore_checkpoint_inner(
        store,
        manifest_prefix,
        target_id,
        Some(target_manifest_ref),
        tenant_dek,
        config,
        target_io,
    )
}

fn restore_checkpoint_inner(
    store: &mut dyn ObjectStore,
    manifest_prefix: &str,
    target_manifest_id: ManifestId,
    expected_target_ref: Option<&ObjectRef>,
    tenant_dek: &[u8; PACKFILE_DEK_LEN],
    config: &RestoreConfig,
    target_io: &mut impl BlockIo,
) -> Result<RestoreResult, RestoreError> {
    config.validate()?;
    let dek = Zeroizing::new(*tenant_dek);

    let (chain, manifests_fetched) = fetch_and_verify_chain(
        store,
        manifest_prefix,
        target_manifest_id,
        expected_target_ref,
        config.expected_lineage_id,
        config.max_chain_len,
    )?;

    // Reject non-empty or undersized target volumes before downloading packs or writing blocks.
    verify_target_volume_empty(target_io, config.layout)?;

    let mut metrics = RestoreMetrics {
        manifests_fetched,
        ..RestoreMetrics::default()
    };
    let mut pack_cache = PackfileCache::new(config.max_pack_cache_bytes);

    // Phase 1: pre-verify every step's index, pack list, packs, extents, and
    // stream header before writing a single block to target_io. Retain decoded
    // streams only while total bytes fit within config.max_stream_bytes.
    let mut buffered_streams: Option<VecDeque<ZeroizingBuf>> =
        Some(VecDeque::with_capacity(chain.len()));
    let mut buffered_bytes: usize = 0;
    let mut prev_manifest: Option<(ManifestId, [u8; DIGEST_128_LEN])> = None;

    for vm in &chain {
        let stream_bytes = load_and_verify_manifest_stream(
            store,
            &mut pack_cache,
            vm,
            &config.tenant_id,
            &dek,
            config.max_stream_bytes,
            &mut metrics,
        )?;
        verify_stream_header(vm, prev_manifest, &stream_bytes)?;

        let keep = buffered_streams.is_some()
            && buffered_bytes
                .checked_add(stream_bytes.len())
                .is_some_and(|total| total <= config.max_stream_bytes);
        if keep {
            buffered_bytes += stream_bytes.len();
            if let Some(bufs) = buffered_streams.as_mut() {
                bufs.push_back(stream_bytes);
            }
        } else {
            // Exceeded aggregate stream buffer cap: drop cached streams now
            // and reload verified streams one step at a time during Phase 2.
            buffered_streams = None;
            buffered_bytes = 0;
            drop(stream_bytes);
        }

        prev_manifest = Some((vm.manifest_id, vm.manifest.root_logical_blake3));
    }

    // Phase 2: apply chronologically via recv_bytes (supports §6.5 fork lineage
    // transitions). Track whether any recv_bytes call may have touched the
    // uberblock rings (including step 0 failing between primary and mirror
    // uberblock writes) and scrub/flush both rings on error.
    let mut pool = Pool::new_empty(config.layout, *config.log_key, config.cache_blocks)?;
    let mut steps_applied = 0usize;
    let mut target_touched = false;
    let apply_result = apply_verified_chain(
        store,
        &mut pack_cache,
        &chain,
        buffered_streams,
        &dek,
        config,
        &mut pool,
        target_io,
        &mut metrics,
        &mut steps_applied,
        &mut target_touched,
    );

    let (final_summary, chain_ids) = match apply_result {
        Ok(ok) => ok,
        Err(err) => {
            if target_touched {
                if let Err(cleanup_error) = scrub_uberblock_rings(target_io, config.layout) {
                    return Err(RestoreError::RollbackCleanupFailed {
                        steps_applied,
                        cleanup_error,
                    });
                }
            }
            return Err(err);
        }
    };

    let target = chain
        .last()
        .ok_or(RestoreError::InternalInvariant("empty manifest chain"))?;

    // Populate AgentBaseState only after the entire chain and durable root digest succeed;
    // scrub rings on any unexpected post-apply invariant error as well.
    let base_res: Result<(AgentBaseState, BaseRecord), RestoreError> = (|| {
        let mut local_base = AgentBaseState::new();
        local_base.set_from_pin_with_next_gen(
            target.manifest_id,
            final_summary.root_logical_blake3,
            final_summary.local_commit_txg,
            target.manifest.lineage_id,
            final_summary.local_next_generation,
        )?;
        let base_record = *local_base
            .current()
            .ok_or(RestoreError::BaseRecord(BaseRecordError::NoBase))?;
        if base_record.manifest_id != target.manifest_id {
            return Err(RestoreError::BaseRecordMismatch {
                manifest_id: target.manifest_id,
                field: "manifest_id",
            });
        }
        if base_record.lineage_id != target.manifest.lineage_id {
            return Err(RestoreError::BaseRecordMismatch {
                manifest_id: target.manifest_id,
                field: "lineage_id",
            });
        }
        if base_record.local_txg != final_summary.local_commit_txg {
            return Err(RestoreError::BaseRecordMismatch {
                manifest_id: target.manifest_id,
                field: "local_txg",
            });
        }
        if !ct_eq(
            &base_record.base_logical_digest,
            &target.manifest.root_logical_blake3,
        ) {
            return Err(RestoreError::BaseRecordMismatch {
                manifest_id: target.manifest_id,
                field: "base_logical_digest",
            });
        }
        Ok((local_base, base_record))
    })();

    let (local_base, base_record) = match base_res {
        Ok(pair) => pair,
        Err(err) => {
            if target_touched {
                if let Err(cleanup_error) = scrub_uberblock_rings(target_io, config.layout) {
                    return Err(RestoreError::RollbackCleanupFailed {
                        steps_applied,
                        cleanup_error,
                    });
                }
            }
            return Err(err);
        }
    };

    Ok(RestoreResult {
        pool,
        base_record,
        base_state: local_base,
        target_manifest_id: target.manifest_id,
        target_manifest: target.manifest.clone(),
        local_commit_txg: final_summary.local_commit_txg,
        root_logical_blake3: final_summary.root_logical_blake3,
        root_dir_id: final_summary.root_dir_id,
        chain_ids,
        metrics,
    })
}

#[allow(clippy::too_many_arguments)]
fn apply_verified_chain(
    store: &mut dyn ObjectStore,
    pack_cache: &mut PackfileCache,
    chain: &[VerifiedManifest],
    mut buffered_streams: Option<VecDeque<ZeroizingBuf>>,
    dek: &[u8; PACKFILE_DEK_LEN],
    config: &RestoreConfig,
    pool: &mut Pool,
    target_io: &mut impl BlockIo,
    metrics: &mut RestoreMetrics,
    steps_applied: &mut usize,
    target_touched: &mut bool,
) -> Result<(snapfs_core::RecvSummary, Vec<ManifestId>), RestoreError> {
    let mut prev_manifest: Option<(ManifestId, [u8; DIGEST_128_LEN])> = None;
    let mut last_summary = None;
    let mut chain_ids = Vec::with_capacity(chain.len());

    for vm in chain {
        let stream_bytes = match buffered_streams.as_mut() {
            Some(bufs) => bufs
                .pop_front()
                .ok_or(RestoreError::InternalInvariant("missing buffered stream"))?,
            None => {
                let reloaded = load_and_verify_manifest_stream(
                    store,
                    pack_cache,
                    vm,
                    &config.tenant_id,
                    dek,
                    config.max_stream_bytes,
                    metrics,
                )?;
                verify_stream_header(vm, prev_manifest, &reloaded)?;
                reloaded
            }
        };

        let opts = match prev_manifest {
            None => RecvOptions::full(config.root_dir_id, config.try_lz4, config.timestamp_ns),
            Some((prev_id, _)) => RecvOptions::incremental(
                prev_id,
                config.root_dir_id,
                config.try_lz4,
                config.timestamp_ns,
            ),
        };

        *target_touched = true;
        let summary = recv_bytes(pool, target_io, &stream_bytes, opts)?;
        metrics.stream_bytes_replayed = metrics
            .stream_bytes_replayed
            .checked_add(stream_bytes.len() as u64)
            .ok_or(RestoreError::IntegerOverflow)?;
        drop(stream_bytes);

        if !ct_eq(
            &summary.root_logical_blake3,
            &vm.manifest.root_logical_blake3,
        ) {
            return Err(RestoreError::FinalLogicalDigestMismatch {
                expected: vm.manifest.root_logical_blake3,
                found: summary.root_logical_blake3,
            });
        }

        prev_manifest = Some((vm.manifest_id, vm.manifest.root_logical_blake3));
        chain_ids.push(vm.manifest_id);
        last_summary = Some(summary);
        *steps_applied = steps_applied
            .checked_add(1)
            .ok_or(RestoreError::IntegerOverflow)?;
        metrics.steps_applied = *steps_applied;
    }

    let target = chain
        .last()
        .ok_or(RestoreError::InternalInvariant("empty manifest chain"))?;
    let final_summary = last_summary.ok_or(RestoreError::InternalInvariant(
        "chain produced no recv summary",
    ))?;

    // Defense-in-depth: confirm the durable uberblock root logical digest
    // agrees with the target manifest before exposing any BaseRecord.
    let durable_ub = final_summary.commit.uberblock.as_ref().ok_or(
        RestoreError::FinalLogicalDigestMismatch {
            expected: target.manifest.root_logical_blake3,
            found: [0u8; DIGEST_128_LEN],
        },
    )?;
    let durable_root_logical = logical_digest_for_root_bp(&durable_ub.root_bp)?;
    if !ct_eq(&durable_root_logical, &target.manifest.root_logical_blake3)
        || !ct_eq(
            &final_summary.root_logical_blake3,
            &target.manifest.root_logical_blake3,
        )
    {
        return Err(RestoreError::FinalLogicalDigestMismatch {
            expected: target.manifest.root_logical_blake3,
            found: durable_root_logical,
        });
    }

    Ok((final_summary, chain_ids))
}

fn scrub_uberblock_rings(
    target_io: &mut impl BlockIo,
    layout: PoolLayout,
) -> Result<(), BlockIoError> {
    let zeros = [0u8; BLOCK_SIZE];
    for ring_start in [
        layout.primary_ub_start().get(),
        layout.mirror_ub_start().get(),
    ] {
        for slot in 0..UBERBLOCK_RING_SLOTS {
            target_io.write_blocks(BlockId::new(ring_start + slot), &zeros)?;
        }
    }
    target_io.flush()
}

fn validate_manifest_refs(
    manifest_id: ManifestId,
    manifest_key: &str,
    manifest: &CheckpointManifest,
) -> Result<(), RestoreError> {
    manifest.index.validate()?;
    if manifest.packs.len() > MAX_PACKS {
        return Err(RestoreError::Manifest(ManifestError::TooManyPacks(
            manifest.packs.len(),
        )));
    }
    if manifest.index.key == manifest_key {
        return Err(RestoreError::DuplicatePackRef { manifest_id });
    }
    let mut seen_pack_keys: BTreeSet<&str> = BTreeSet::new();
    for pack in &manifest.packs {
        pack.validate()?;
        if pack.key == manifest_key || pack.key == manifest.index.key {
            return Err(RestoreError::DuplicatePackRef { manifest_id });
        }
        if !seen_pack_keys.insert(pack.key.as_str()) {
            return Err(RestoreError::DuplicatePackRef { manifest_id });
        }
    }
    Ok(())
}

/// Checks that `target_io` fits `layout.total_blocks()` and that both the
/// primary and mirror uberblock rings (`2 * UBERBLOCK_RING_SLOTS` blocks)
/// contain only zero bytes. Does not inspect the intent-log or data regions.
fn verify_target_volume_empty(
    target_io: &mut impl BlockIo,
    layout: PoolLayout,
) -> Result<(), RestoreError> {
    let actual_blocks = target_io.num_blocks();
    if actual_blocks < layout.total_blocks() {
        return Err(RestoreError::TargetVolumeTooSmall {
            expected: layout.total_blocks(),
            found: actual_blocks,
        });
    }

    let mut block = [0u8; BLOCK_SIZE];
    for ring_start in [
        layout.primary_ub_start().get(),
        layout.mirror_ub_start().get(),
    ] {
        for slot in 0..UBERBLOCK_RING_SLOTS {
            target_io.read_blocks(BlockId::new(ring_start + slot), &mut block)?;
            if block.iter().any(|&b| b != 0) {
                return Err(RestoreError::TargetVolumeNotEmpty);
            }
        }
    }
    Ok(())
}

fn load_and_verify_manifest_stream(
    store: &mut dyn ObjectStore,
    pack_cache: &mut PackfileCache,
    vm: &VerifiedManifest,
    tenant_id: &TenantId,
    dek: &[u8; PACKFILE_DEK_LEN],
    max_stream_bytes: usize,
    metrics: &mut RestoreMetrics,
) -> Result<ZeroizingBuf, RestoreError> {
    let idx_raw = store.get_object(&vm.manifest.index.key)?;
    metrics.indices_fetched = metrics
        .indices_fetched
        .checked_add(1)
        .ok_or(RestoreError::IntegerOverflow)?;
    if idx_raw.len() > MAX_PACK_INDEX_BYTES {
        return Err(RestoreError::Packfile(PackfileError::IndexTooLarge));
    }

    let index = PackIndex::decode_verified(&idx_raw, dek, tenant_id, &vm.manifest.index)?;
    drop(idx_raw);

    verify_pack_list_matches_index(vm.manifest_id, &vm.manifest, &index)?;

    // Pre-check total uncompressed stream size before allocating and identify
    // referenced pack IDs so unreferenced packs are still fully authenticated.
    let mut total_raw_len: usize = 0;
    let mut referenced_packs: BTreeSet<PackId> = BTreeSet::new();
    for entry in index.entries().values() {
        total_raw_len = total_raw_len
            .checked_add(entry.raw_len as usize)
            .ok_or(RestoreError::StreamTooLarge { max_stream_bytes })?;
        if total_raw_len > max_stream_bytes {
            return Err(RestoreError::StreamTooLarge { max_stream_bytes });
        }
        referenced_packs.insert(entry.pack_id);
    }

    // Group consecutive extent entries by pack_id so each contiguous run opens
    // and full-pack-hashes its PackfileReader once while keeping at most one
    // active packfile outside PackfileCache and preserving exact output order.
    let mut runs: Vec<(PackId, Vec<&crate::packfile::PackIndexEntry>)> = Vec::new();
    for entry in index.entries().values() {
        match runs.last_mut() {
            Some((run_pack_id, run_entries)) if *run_pack_id == entry.pack_id => {
                run_entries.push(entry);
            }
            _ => runs.push((entry.pack_id, alloc::vec![entry])),
        }
    }

    let mut verified_packs: BTreeSet<PackId> = BTreeSet::new();
    let mut stream = ZeroizingBuf::with_capacity(total_raw_len);

    for (pack_id, run_entries) in runs {
        let idx_pack = index
            .get_pack(&pack_id)
            .ok_or(RestoreError::PackListMismatch {
                manifest_id: vm.manifest_id,
            })?;
        let raw = pack_cache.get_or_fetch(store, &idx_pack.object_ref, metrics)?;
        let reader = PackfileReader::open_verified(&raw, tenant_id, dek, &idx_pack.object_ref)?;
        metrics.pack_readers_opened = metrics
            .pack_readers_opened
            .checked_add(1)
            .ok_or(RestoreError::IntegerOverflow)?;
        if verified_packs.insert(pack_id) {
            reader.verify_against_index_pack(idx_pack)?;
        }
        for entry in run_entries {
            let extent = ZeroizingBuf::new(reader.read_extent(entry)?);
            let new_len = stream
                .len()
                .checked_add(extent.len())
                .ok_or(RestoreError::StreamTooLarge { max_stream_bytes })?;
            if new_len > max_stream_bytes {
                return Err(RestoreError::StreamTooLarge { max_stream_bytes });
            }
            stream.extend_from_slice(&extent);
            metrics.extents_read = metrics
                .extents_read
                .checked_add(1)
                .ok_or(RestoreError::IntegerOverflow)?;
        }
        drop(reader);
        drop(raw);
    }

    // Authenticate every chunk of any packfile that has no indexed extents.
    for (pack_id, idx_pack) in index.packs() {
        if !referenced_packs.contains(pack_id) {
            let raw = pack_cache.get_or_fetch(store, &idx_pack.object_ref, metrics)?;
            let reader = PackfileReader::open_verified(&raw, tenant_id, dek, &idx_pack.object_ref)?;
            metrics.pack_readers_opened = metrics
                .pack_readers_opened
                .checked_add(1)
                .ok_or(RestoreError::IntegerOverflow)?;
            reader.verify_against_index_pack(idx_pack)?;
            reader.verify_all_chunks()?;
        }
    }

    if stream.is_empty() {
        return Err(RestoreError::EmptyStream {
            manifest_id: vm.manifest_id,
        });
    }

    Ok(stream)
}

fn verify_pack_list_matches_index(
    manifest_id: ManifestId,
    manifest: &CheckpointManifest,
    index: &PackIndex,
) -> Result<(), RestoreError> {
    if manifest.packs.len() != index.packs().len() {
        return Err(RestoreError::PackListMismatch { manifest_id });
    }
    let mut expected_by_key: BTreeMap<&str, &ObjectRef> = BTreeMap::new();
    for pack in &manifest.packs {
        if expected_by_key.insert(pack.key.as_str(), pack).is_some() {
            return Err(RestoreError::DuplicatePackRef { manifest_id });
        }
    }
    for idx_pack in index.packs().values() {
        let Some(expected) = expected_by_key.remove(idx_pack.object_ref.key.as_str()) else {
            return Err(RestoreError::PackListMismatch { manifest_id });
        };
        if expected.len != idx_pack.object_ref.len
            || !ct_eq(&expected.blake3_256, &idx_pack.object_ref.blake3_256)
        {
            return Err(RestoreError::PackListMismatch { manifest_id });
        }
    }
    if !expected_by_key.is_empty() {
        return Err(RestoreError::PackListMismatch { manifest_id });
    }
    Ok(())
}

fn verify_stream_header(
    vm: &VerifiedManifest,
    prev_manifest: Option<(ManifestId, [u8; DIGEST_128_LEN])>,
    stream_bytes: &[u8],
) -> Result<(), RestoreError> {
    let (header, _) = StreamHeader::decode_prefix(stream_bytes)?;
    if header.lineage_id != vm.manifest.lineage_id {
        return Err(RestoreError::StreamHeaderMismatch {
            manifest_id: vm.manifest_id,
            field: "lineage_id",
        });
    }
    if !ct_eq(&header.target_root_phys, &vm.manifest.root_phys_blake3) {
        return Err(RestoreError::StreamHeaderMismatch {
            manifest_id: vm.manifest_id,
            field: "target_root_phys",
        });
    }
    if !ct_eq(
        &header.target_root_logical,
        &vm.manifest.root_logical_blake3,
    ) {
        return Err(RestoreError::StreamHeaderMismatch {
            manifest_id: vm.manifest_id,
            field: "target_root_logical",
        });
    }
    match (header.base, vm.manifest.base, prev_manifest) {
        (None, None, None) => Ok(()),
        (Some(sb), Some(expected_base_id), Some((prev_id, prev_logical))) => {
            if sb.manifest_id != expected_base_id || expected_base_id != prev_id {
                return Err(RestoreError::StreamHeaderMismatch {
                    manifest_id: vm.manifest_id,
                    field: "base.manifest_id",
                });
            }
            if !ct_eq(&sb.root_logical, &prev_logical) {
                return Err(RestoreError::StreamHeaderMismatch {
                    manifest_id: vm.manifest_id,
                    field: "base.root_logical",
                });
            }
            Ok(())
        }
        _ => Err(RestoreError::StreamHeaderMismatch {
            manifest_id: vm.manifest_id,
            field: "base",
        }),
    }
}

fn logical_digest_for_root_bp(root_bp: &BlkPtr) -> Result<[u8; DIGEST_128_LEN], RestoreError> {
    if root_bp.is_hole() {
        if *root_bp != BlkPtr::hole() {
            return Err(RestoreError::BaseRecord(BaseRecordError::NonCanonicalHole));
        }
        ObjSetRoot::empty()
            .logical_blake3()
            .map_err(|_| RestoreError::BaseRecord(BaseRecordError::NonCanonicalHole))
    } else {
        Ok(root_bp.logical_blake3)
    }
}

struct CachedPack {
    bytes: Arc<[u8]>,
    blake3_256: [u8; DIGEST_256_LEN],
}

struct PackfileCache {
    max_bytes: usize,
    used_bytes: usize,
    order: VecDeque<String>,
    entries: BTreeMap<String, CachedPack>,
}

impl PackfileCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            order: VecDeque::new(),
            entries: BTreeMap::new(),
        }
    }

    fn get_or_fetch(
        &mut self,
        store: &mut dyn ObjectStore,
        expected_ref: &ObjectRef,
        metrics: &mut RestoreMetrics,
    ) -> Result<Arc<[u8]>, RestoreError> {
        expected_ref
            .validate()
            .map_err(|_| RestoreError::Packfile(PackfileError::InvalidObjectRef))?;
        if expected_ref.len > PACKFILE_MAX_BYTES as u64 {
            return Err(RestoreError::Packfile(PackfileError::PackfileFull));
        }

        if let Some(cached) = self.entries.get(&expected_ref.key) {
            let cached_len = cached.bytes.len() as u64;
            if cached_len != expected_ref.len {
                return Err(RestoreError::Packfile(
                    PackfileError::ObjectLengthMismatch {
                        expected: expected_ref.len,
                        found: cached_len,
                    },
                ));
            }
            if !ct_eq(&cached.blake3_256, &expected_ref.blake3_256) {
                return Err(RestoreError::Packfile(PackfileError::ChecksumMismatch));
            }
            metrics.pack_cache_hits = metrics
                .pack_cache_hits
                .checked_add(1)
                .ok_or(RestoreError::IntegerOverflow)?;
            return Ok(Arc::clone(&cached.bytes));
        }

        let raw = store.get_object(&expected_ref.key)?;
        metrics.packs_fetched = metrics
            .packs_fetched
            .checked_add(1)
            .ok_or(RestoreError::IntegerOverflow)?;
        metrics.pack_bytes_fetched = metrics
            .pack_bytes_fetched
            .checked_add(raw.len() as u64)
            .ok_or(RestoreError::IntegerOverflow)?;

        let found_len = raw.len() as u64;
        if found_len != expected_ref.len {
            return Err(RestoreError::Packfile(
                PackfileError::ObjectLengthMismatch {
                    expected: expected_ref.len,
                    found: found_len,
                },
            ));
        }
        if raw.len() > PACKFILE_MAX_BYTES {
            return Err(RestoreError::Packfile(PackfileError::PackfileFull));
        }
        let actual_digest = *blake3::hash(&raw).as_bytes();
        if !ct_eq(&actual_digest, &expected_ref.blake3_256) {
            return Err(RestoreError::Packfile(PackfileError::ChecksumMismatch));
        }

        let byte_len = raw.len();
        let arc: Arc<[u8]> = Arc::from(raw);
        if byte_len <= self.max_bytes {
            while self.used_bytes.saturating_add(byte_len) > self.max_bytes {
                let Some(evict_key) = self.order.pop_front() else {
                    break;
                };
                if let Some(removed) = self.entries.remove(&evict_key) {
                    self.used_bytes = self.used_bytes.saturating_sub(removed.bytes.len());
                }
            }
            self.order.push_back(expected_ref.key.clone());
            self.entries.insert(
                expected_ref.key.clone(),
                CachedPack {
                    bytes: Arc::clone(&arc),
                    blake3_256: actual_digest,
                },
            );
            self.used_bytes = self.used_bytes.saturating_add(byte_len);
        }
        Ok(arc)
    }
}

struct ZeroizingBuf(Vec<u8>);

impl ZeroizingBuf {
    #[inline]
    fn new(inner: Vec<u8>) -> Self {
        Self(inner)
    }

    #[inline]
    fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    #[inline]
    fn extend_from_slice(&mut self, slice: &[u8]) {
        self.0.extend_from_slice(slice);
    }
}

impl Deref for ZeroizingBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for ZeroizingBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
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
    use alloc::format;
    use alloc::vec;

    use ckpt_types::LINEAGE_ID_LEN;
    use snapfs_core::{StreamBase, DEFAULT_LOG_BLOCKS};

    use super::*;
    use crate::object_store::MockObjectStore;

    fn test_layout() -> PoolLayout {
        PoolLayout::new(32 + DEFAULT_LOG_BLOCKS + 128 + 32, DEFAULT_LOG_BLOCKS).expect("layout")
    }

    fn sample_manifest(
        lineage: [u8; 16],
        seq: u64,
        base: Option<ManifestId>,
    ) -> CheckpointManifest {
        CheckpointManifest {
            lineage_id: lineage,
            seq,
            writer_epoch: 1,
            sender_txg: 10,
            root_phys_blake3: [0x11; DIGEST_128_LEN],
            root_logical_blake3: [0x22; DIGEST_128_LEN],
            base,
            index: ObjectRef {
                key: String::from("t/idx"),
                len: 10,
                blake3_256: [0x33; DIGEST_256_LEN],
            },
            packs: vec![ObjectRef {
                key: String::from("t/pack-0"),
                len: 100,
                blake3_256: [0x44; DIGEST_256_LEN],
            }],
        }
    }

    #[test]
    fn restore_config_validation_and_debug_redaction() {
        let tenant = TenantId::new("tenant-a").unwrap();
        let layout = test_layout();
        let mut cfg = RestoreConfig::new(tenant, [0x11; LINEAGE_ID_LEN], layout, [0xAB; 32]);
        assert_eq!(cfg.root_dir_id, Some(ObjectId::new(1)));
        assert!(cfg.validate().is_ok());

        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("171")); // 0xAB must not leak

        cfg.max_chain_len = 0;
        assert!(matches!(
            cfg.validate(),
            Err(RestoreError::InvalidConfig(_))
        ));
        cfg.max_chain_len = 1;
        cfg.max_stream_bytes = 0;
        assert!(matches!(
            cfg.validate(),
            Err(RestoreError::InvalidConfig(_))
        ));
        cfg.max_stream_bytes = 1024;
        cfg.cache_blocks = 0;
        assert!(matches!(
            cfg.validate(),
            Err(RestoreError::InvalidConfig(_))
        ));
    }

    #[test]
    fn restore_error_display_and_error_trait() {
        fn assert_error<E: Error>(_: &E) {}
        let id = ManifestId::from_bytes([0x01; DIGEST_256_LEN]);
        let errs: Vec<RestoreError> = vec![
            RestoreError::InvalidConfig("bad"),
            RestoreError::InternalInvariant("oops"),
            RestoreError::ObjectStore(ObjectStoreError::NotFound),
            RestoreError::Publisher(PublisherError::InvalidKeyPrefix),
            RestoreError::Manifest(ManifestError::InvalidMagic),
            RestoreError::ManifestTooLarge { len: 10, max: 5 },
            RestoreError::ManifestLengthMismatch {
                expected: 10,
                found: 9,
            },
            RestoreError::ManifestDigestMismatch {
                expected: id,
                found: id,
            },
            RestoreError::ManifestCycle { manifest_id: id },
            RestoreError::ChainTooLong { max_chain_len: 2 },
            RestoreError::LineageMismatch {
                manifest_id: id,
                expected: [1; 16],
                found: [2; 16],
            },
            RestoreError::InvalidWriterEpoch { manifest_id: id },
            RestoreError::SequenceMismatch {
                child_id: id,
                parent_id: id,
                parent_seq: 0,
                child_seq: 2,
            },
            RestoreError::WriterEpochRegression {
                child_id: id,
                parent_id: id,
                parent_epoch: 2,
                child_epoch: 1,
            },
            RestoreError::DuplicatePackRef { manifest_id: id },
            RestoreError::PackListMismatch { manifest_id: id },
            RestoreError::Packfile(PackfileError::ChecksumMismatch),
            RestoreError::StreamTooLarge {
                max_stream_bytes: 16,
            },
            RestoreError::EmptyStream { manifest_id: id },
            RestoreError::Stream(StreamError::InvalidMagic),
            RestoreError::StreamHeaderMismatch {
                manifest_id: id,
                field: "lineage_id",
            },
            RestoreError::TargetVolumeNotEmpty,
            RestoreError::TargetVolumeTooSmall {
                expected: 100,
                found: 10,
            },
            RestoreError::TargetVolumeIo(BlockIoError::OutOfBounds),
            RestoreError::Recv(RecvError::DirtyPool),
            RestoreError::RollbackCleanupFailed {
                steps_applied: 1,
                cleanup_error: BlockIoError::IoError,
            },
            RestoreError::FinalLogicalDigestMismatch {
                expected: [1; 16],
                found: [2; 16],
            },
            RestoreError::BaseRecordMismatch {
                manifest_id: id,
                field: "local_txg",
            },
            RestoreError::BaseRecord(BaseRecordError::NoBase),
            RestoreError::IntegerOverflow,
        ];
        for err in &errs {
            assert_error(err);
            assert!(!format!("{err}").is_empty());
        }
    }

    #[test]
    fn validate_manifest_refs_rejects_key_collisions() {
        let id = ManifestId::from_bytes([0x01; DIGEST_256_LEN]);
        let mut m = sample_manifest([0x11; 16], 0, None);

        // index.key == manifest_key
        m.index.key = String::from("t/manifest-0");
        assert!(matches!(
            validate_manifest_refs(id, "t/manifest-0", &m),
            Err(RestoreError::DuplicatePackRef { .. })
        ));

        // pack.key == manifest_key
        m = sample_manifest([0x11; 16], 0, None);
        m.packs[0].key = String::from("t/manifest-0");
        assert!(matches!(
            validate_manifest_refs(id, "t/manifest-0", &m),
            Err(RestoreError::DuplicatePackRef { .. })
        ));

        // pack.key == index.key
        m = sample_manifest([0x11; 16], 0, None);
        m.packs[0].key = m.index.key.clone();
        assert!(matches!(
            validate_manifest_refs(id, "t/manifest-0", &m),
            Err(RestoreError::DuplicatePackRef { .. })
        ));
    }

    #[test]
    fn verify_pack_list_matches_index_rejects_len_and_digest_mismatch() {
        let tenant = TenantId::new("t").unwrap();
        let mut index = PackIndex::new(tenant.clone());
        let mut writer =
            PackfileWriter::new(tenant, &[0x11; PACKFILE_DEK_LEN], &mut FixedRng(1)).unwrap();
        let _ = writer
            .append_extent_with_compression(b"abc", false)
            .unwrap();
        let sealed = writer.finish().unwrap();
        let p_ref = ObjectRef {
            key: String::from("t/pack-0"),
            len: sealed.bytes.len() as u64,
            blake3_256: *blake3::hash(&sealed.bytes).as_bytes(),
        };
        index
            .add_pack(sealed.index_pack(p_ref.key.clone()).unwrap())
            .unwrap();

        let id = ManifestId::from_bytes([0xAA; DIGEST_256_LEN]);
        let mut m = sample_manifest([0x11; 16], 0, None);
        m.packs = vec![p_ref.clone()];
        assert!(verify_pack_list_matches_index(id, &m, &index).is_ok());

        // Length mismatch
        m.packs[0].len += 1;
        assert!(matches!(
            verify_pack_list_matches_index(id, &m, &index),
            Err(RestoreError::PackListMismatch { .. })
        ));

        // Digest mismatch
        m.packs[0] = p_ref;
        m.packs[0].blake3_256[0] ^= 0xFF;
        assert!(matches!(
            verify_pack_list_matches_index(id, &m, &index),
            Err(RestoreError::PackListMismatch { .. })
        ));
    }

    #[test]
    fn verify_stream_header_checks_every_field() {
        let id = ManifestId::from_bytes([0x02; DIGEST_256_LEN]);
        let parent_id = ManifestId::from_bytes([0x01; DIGEST_256_LEN]);
        let lineage = [0x11; 16];
        let vm_full = VerifiedManifest {
            manifest_id: id,
            object_key: String::from("m"),
            manifest: sample_manifest(lineage, 0, None),
        };
        let encode = |hdr: &StreamHeader| snapfs_core::encode_stream(hdr, &[]).unwrap();

        // Wrong lineage_id
        let bad_lin = encode(&StreamHeader {
            lineage_id: [0x99; 16],
            target_root_phys: [0x11; 16],
            target_root_logical: [0x22; 16],
            base: None,
        });
        assert!(matches!(
            verify_stream_header(&vm_full, None, &bad_lin),
            Err(RestoreError::StreamHeaderMismatch {
                field: "lineage_id",
                ..
            })
        ));

        // Wrong target_root_phys
        let bad_phys = encode(&StreamHeader {
            lineage_id: lineage,
            target_root_phys: [0x99; 16],
            target_root_logical: [0x22; 16],
            base: None,
        });
        assert!(matches!(
            verify_stream_header(&vm_full, None, &bad_phys),
            Err(RestoreError::StreamHeaderMismatch {
                field: "target_root_phys",
                ..
            })
        ));

        // Unexpected base on step 0
        let unexpected_base = encode(&StreamHeader {
            lineage_id: lineage,
            target_root_phys: [0x11; 16],
            target_root_logical: [0x22; 16],
            base: Some(StreamBase {
                manifest_id: parent_id,
                root_logical: [0xAA; 16],
            }),
        });
        assert!(matches!(
            verify_stream_header(&vm_full, None, &unexpected_base),
            Err(RestoreError::StreamHeaderMismatch { field: "base", .. })
        ));

        // Incremental checks: missing base, wrong base.manifest_id, wrong base.root_logical
        let vm_inc = VerifiedManifest {
            manifest_id: id,
            object_key: String::from("m"),
            manifest: sample_manifest(lineage, 1, Some(parent_id)),
        };
        let prev = Some((parent_id, [0xAA; 16]));

        let missing_base = encode(&StreamHeader {
            lineage_id: lineage,
            target_root_phys: [0x11; 16],
            target_root_logical: [0x22; 16],
            base: None,
        });
        assert!(matches!(
            verify_stream_header(&vm_inc, prev, &missing_base),
            Err(RestoreError::StreamHeaderMismatch { field: "base", .. })
        ));

        let wrong_base_id = encode(&StreamHeader {
            lineage_id: lineage,
            target_root_phys: [0x11; 16],
            target_root_logical: [0x22; 16],
            base: Some(StreamBase {
                manifest_id: ManifestId::from_bytes([0x99; 32]),
                root_logical: [0xAA; 16],
            }),
        });
        assert!(matches!(
            verify_stream_header(&vm_inc, prev, &wrong_base_id),
            Err(RestoreError::StreamHeaderMismatch {
                field: "base.manifest_id",
                ..
            })
        ));

        let wrong_base_log = encode(&StreamHeader {
            lineage_id: lineage,
            target_root_phys: [0x11; 16],
            target_root_logical: [0x22; 16],
            base: Some(StreamBase {
                manifest_id: parent_id,
                root_logical: [0xBB; 16],
            }),
        });
        assert!(matches!(
            verify_stream_header(&vm_inc, prev, &wrong_base_log),
            Err(RestoreError::StreamHeaderMismatch {
                field: "base.root_logical",
                ..
            })
        ));
    }

    #[test]
    fn packfile_cache_dedupes_evicts_and_rejects_digest_mismatch() {
        let mut store = MockObjectStore::new();
        let ref_a = store.put_object("t/pack-a", &[0x11u8; 64]).unwrap();
        let ref_b = store.put_object("t/pack-b", &[0x22u8; 64]).unwrap();
        let ref_c = store.put_object("t/pack-c", &[0x33u8; 64]).unwrap();

        let mut cache = PackfileCache::new(128);
        let mut metrics = RestoreMetrics::default();

        let a1 = cache
            .get_or_fetch(&mut store, &ref_a, &mut metrics)
            .unwrap();
        let a2 = cache
            .get_or_fetch(&mut store, &ref_a, &mut metrics)
            .unwrap();
        assert_eq!(a1.as_ref(), a2.as_ref());
        assert_eq!(metrics.packs_fetched, 1);
        assert_eq!(metrics.pack_cache_hits, 1);

        // Tampered expected ref for cached key fails closed.
        let mut bad_ref_a = ref_a.clone();
        bad_ref_a.blake3_256[0] ^= 0xFF;
        assert!(matches!(
            cache.get_or_fetch(&mut store, &bad_ref_a, &mut metrics),
            Err(RestoreError::Packfile(PackfileError::ChecksumMismatch))
        ));

        // Loading b fills cache to 128, loading c evicts a.
        cache
            .get_or_fetch(&mut store, &ref_b, &mut metrics)
            .unwrap();
        cache
            .get_or_fetch(&mut store, &ref_c, &mut metrics)
            .unwrap();
        assert_eq!(cache.used_bytes, 128);
        assert!(!cache.entries.contains_key("t/pack-a"));
        assert!(cache.entries.contains_key("t/pack-b"));
        assert!(cache.entries.contains_key("t/pack-c"));
    }

    #[test]
    fn restore_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RestoreConfig>();
        assert_send_sync::<VerifiedManifest>();
        assert_send_sync::<RestoreMetrics>();
        assert_send_sync::<RestoreResult>();
        assert_send_sync::<RestoreError>();
    }

    use crate::identity::{EntropySource, IdentityError};
    use crate::packfile::PackfileWriter;

    struct FixedRng(u64);
    impl EntropySource for FixedRng {
        fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IdentityError> {
            for chunk in out.chunks_mut(8) {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let b = self.0.to_le_bytes();
                chunk.copy_from_slice(&b[..chunk.len()]);
            }
            Ok(())
        }
    }
}
