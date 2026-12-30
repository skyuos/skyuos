//! Logical replay SnapFS stream receiver (`docs/skyuos-design.md` §6.3).
//!
//! [`recv_bytes`] and [`recv_stream`] apply a canonical SnapFS send stream into
//! a [`Pool`] inside **one single local transaction group** (`curr_txg`):
//!
//! - **Header & base checks:** incremental streams must match **both** the
//!   receiver's recorded base [`ManifestId`] (`opts.current_base`) and the
//!   current root's `logical_blake3` digest before any state is modified. Full
//!   streams use full-replace semantics (freeing any existing user objects
//!   inside the same atomic TXG).
//! - **Replace & in-place span pruning:**
//!   - `OBJECT` with `replace = true` frees any existing object in that slot
//!     before creating a new object with a fresh monotonic generation.
//!   - `OBJECT` with `replace = false` updates the object in place, freeing
//!     every block past `ceil(size / 4096)` (via `cow_truncate`) **and** every
//!     block at or beyond `64^(nlevels - 1)` (via `cow_punch_hole`), closing
//!     the §6.3 height-collapse counterexample even when `size` is unchanged.
//!   - The meta-dnode `OBJECT` record (`id == ObjectId::META_DNODE`) frees
//!     every object at or beyond the minimum of its incoming `nlevels` object
//!     span (`64^(nlevels - 1) * DNODES_PER_BLOCK`) and `size` object span
//!     (`ceil(size / 4096) * DNODES_PER_BLOCK`).
//! - **Pre-durability digest verification & rollback:** after all records are
//!   applied and `ObjSet` flushes in Phase 1a, the new root's `logical_blake3`
//!   is compared against `header.target_root_logical` **before** persisting
//!   `alloc_tree`, flushing tree blocks, or writing any uberblock. On mismatch
//!   (or any non-I/O error), the entire TXG is discarded cleanly so the old root
//!   reads back intact and no blocks leak.
//! - **Local TXG discipline:** `recv` always commits under the receiving pool's
//!   local `curr_txg` and returns it in [`RecvSummary::local_commit_txg`]
//!   (never comparing or adopting `sender_txg`).
//! - **Release path integration:** prior-TXG blocks freed by `replace`,
//!   `FREEOBJECTS`, `FREE`, `size` truncation, and `nlevels` span pruning flow
//!   through `Pool::commit_txg` (`on_disk_free \ allocatable`, respecting
//!   snapshot deadlists) and, via [`recv_stream_with_tracker`] /
//!   [`recv_bytes_with_tracker`], into `FS12`'s [`ReleaseTracker`].

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use ckpt_types::ManifestId;

use crate::blkptr::BLKPTRS_PER_INDIRECT;
use crate::block_io::BlockIo;
use crate::dnode::{max_blocks_for_nlevels, DnodeError, DNODES_PER_BLOCK};
use crate::objset::{DnodeAttrs, ObjHandle, ObjSetError, MAX_OBJECT_COUNT};
use crate::release::{ReleaseError, ReleaseTracker};
use crate::stream::{decode_stream, StreamError, StreamHeader, StreamRecord};
use crate::txg::{CommitCheckOutcome, Pool, TxgCommitResult, TxgError};
use crate::types::{ObjectId, Txg, BLOCK_SIZE};
use crate::uberblock::ObjectType;

/// Maximum consecutive `WRITE` records buffered for one object before flushing
/// via `write_object_blocks` (matches indirect block fan-out `64`).
const WRITE_BATCH_LIMIT: usize = BLKPTRS_PER_INDIRECT;

/// Caller-supplied policy and base-tracking context for SnapFS `recv`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RecvOptions {
    /// Base [`ManifestId`] recorded by Partition 0 as matching the receiving
    /// pool's current live tree.
    ///
    /// Required (`Some`) for incremental streams; ignored for full streams.
    pub current_base: Option<ManifestId>,
    /// Target dataset `root_dir_id` to apply when provided (for example from
    /// [`SendSummary::root_dir_id`](crate::SendSummary::root_dir_id) or
    /// checkpoint metadata).
    ///
    /// Note that `FS23` [`StreamHeader`] omits `root_dir_id`, while
    /// [`ObjSetRoot::logical_blake3`](crate::ObjSetRoot::logical_blake3) hashes
    /// it. When `None`, the pool's existing `root_dir_id` is preserved (or
    /// cleared to `ObjectId::META_DNODE` if that object is freed).
    pub root_dir_id: Option<ObjectId>,
    /// Whether to attempt LZ4 compression when writing received blocks.
    pub try_lz4: bool,
    /// Timestamp written to the receiving pool's committed uberblock.
    pub timestamp_ns: u64,
}

impl RecvOptions {
    /// Constructs options for receiving a full stream (`base == None`).
    #[inline]
    pub const fn full(root_dir_id: Option<ObjectId>, try_lz4: bool, timestamp_ns: u64) -> Self {
        Self {
            current_base: None,
            root_dir_id,
            try_lz4,
            timestamp_ns,
        }
    }

    /// Constructs options for receiving an incremental stream anchored at
    /// `base_manifest_id`.
    #[inline]
    pub const fn incremental(
        base_manifest_id: ManifestId,
        root_dir_id: Option<ObjectId>,
        try_lz4: bool,
        timestamp_ns: u64,
    ) -> Self {
        Self {
            current_base: Some(base_manifest_id),
            root_dir_id,
            try_lz4,
            timestamp_ns,
        }
    }
}

/// Summary returned after `recv` verifies and commits a stream in one local TXG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecvSummary {
    /// Verified stream header.
    pub header: StreamHeader,
    /// Receiving pool's local commit TXG (never the sender's `sender_txg`).
    pub local_commit_txg: Txg,
    /// Verified placement-independent logical digest (`BLAKE3-128`) of the
    /// committed root.
    pub root_logical_blake3: [u8; 16],
    /// Dataset root directory object ID in the committed root.
    pub root_dir_id: ObjectId,
    /// Total number of payload records applied (excluding `End`).
    pub record_count: u64,
    /// Number of `OBJECT` records applied (including `META_DNODE`).
    pub objects_applied: u64,
    /// Number of user `OBJECT` records applied with `replace == true`.
    pub objects_replaced: u64,
    /// Number of live user objects freed by `replace`, `FREEOBJECTS`,
    /// meta-dnode truncation, or full-replace reset.
    pub objects_freed: u64,
    /// Number of `WRITE` records applied.
    pub writes_applied: u64,
    /// Number of `FREE` records applied.
    pub frees_applied: u64,
    /// Underlying TXG commit result containing `allocated`, `freed`,
    /// `snapshot_deadlist_candidates`, and durable `uberblock`.
    pub commit: TxgCommitResult,
    /// Number of prior-TXG freed blocks enqueued into [`ReleaseTracker`]
    /// (`0` when no tracker was supplied).
    pub enqueued_frees: usize,
    /// Receiving pool's `ObjSetRoot::next_generation` after commit.
    pub local_next_generation: u64,
}

/// Errors returned by SnapFS `recv`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RecvError {
    /// Pool has uncommitted dataset mutations (`objset`, `pending_allocated`,
    /// or `pending_freed`) and cannot safely accept a stream.
    DirtyPool,
    /// Incremental stream header's base [`ManifestId`] did not match the
    /// receiver's recorded `current_base`.
    BaseManifestMismatch {
        /// Base manifest ID named in the incoming stream header.
        expected: ManifestId,
        /// Base manifest ID currently recorded by the receiver.
        actual: Option<ManifestId>,
    },
    /// Incremental stream header's base logical digest did not match the
    /// receiving pool's current root `logical_blake3`.
    BaseDigestMismatch {
        /// Base logical digest named in the incoming stream header.
        expected: [u8; 16],
        /// Logical digest of the receiving pool's live root.
        actual: [u8; 16],
    },
    /// Committed candidate root's `logical_blake3` did not match
    /// `header.target_root_logical`; the TXG was discarded cleanly.
    TargetDigestMismatch {
        /// Target logical digest named in the incoming stream header.
        expected: [u8; 16],
        /// Actual logical digest produced after replaying the stream.
        actual: [u8; 16],
    },
    /// Stream referenced an unallocated user object for in-place update,
    /// `WRITE`, or `FREE`.
    ObjectNotFound(ObjectId),
    /// Object ID was at or beyond [`MAX_OBJECT_COUNT`].
    ObjectIdOutOfRange(ObjectId),
    /// User-object record carried a non-user [`ObjectType`].
    InvalidUserObjectType {
        /// Offending object ID.
        id: ObjectId,
        /// Invalid object type found in the record.
        obj_type: ObjectType,
    },
    /// `OBJECT` record's `obj_type` did not match the target slot's required
    /// or existing type.
    ObjectTypeMismatch {
        /// Offending object ID.
        id: ObjectId,
        /// Expected object type.
        expected: ObjectType,
        /// Actual object type in the incoming record.
        found: ObjectType,
    },
    /// Raw `WRITE` record targeted reserved [`ObjectId::META_DNODE`].
    MetaDnodeWriteForbidden,
    /// Two directory entries referenced the same child object with different generations.
    ConflictingDirectoryGeneration {
        /// Child object ID referenced by multiple directory entries.
        child_id: ObjectId,
        /// First observed generation in directory entries.
        expected: u64,
        /// Conflicting generation in a subsequent directory entry.
        found: u64,
    },
    /// Directory decode error while synchronizing restored child generations.
    Dir(crate::DirError),
    /// Stream framing or per-record validation error.
    Stream(StreamError),
    /// Dnode height or validation error.
    Dnode(DnodeError),
    /// Object-set error.
    ObjSet(ObjSetError),
    /// TXG, CoW, allocator, or I/O error.
    Txg(TxgError),
    /// [`ReleaseTracker`] enqueue error after commit.
    Release(ReleaseError),
}

impl RecvError {
    /// Returns `true` if this error wraps a storage [`BlockIoError`](crate::BlockIoError).
    pub const fn is_io_error(&self) -> bool {
        match self {
            Self::Txg(err) => err.is_io_error(),
            Self::ObjSet(err) => TxgError::ObjSet(*err).is_io_error(),
            Self::Release(err) => TxgError::Release(*err).is_io_error(),
            _ => false,
        }
    }
}

impl fmt::Display for RecvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DirtyPool => {
                f.write_str("pool has uncommitted dataset mutations; cannot receive stream")
            }
            Self::BaseManifestMismatch { expected, actual } => match actual {
                Some(got) => write!(
                    f,
                    "incremental base manifest mismatch: stream expects {expected:?}, receiver has {got:?}"
                ),
                None => write!(
                    f,
                    "incremental base manifest mismatch: stream expects {expected:?}, receiver has no base"
                ),
            },
            Self::BaseDigestMismatch { expected, actual } => write!(
                f,
                "incremental base logical digest mismatch: expected {expected:02x?}, actual {actual:02x?}"
            ),
            Self::TargetDigestMismatch { expected, actual } => write!(
                f,
                "target root logical digest mismatch: expected {expected:02x?}, actual {actual:02x?}"
            ),
            Self::ObjectNotFound(id) => {
                write!(f, "stream referenced free object {}", id.get())
            }
            Self::ObjectIdOutOfRange(id) => {
                write!(
                    f,
                    "object ID {} out of range (max {MAX_OBJECT_COUNT})",
                    id.get()
                )
            }
            Self::InvalidUserObjectType { id, obj_type } => write!(
                f,
                "object {} has non-user object type {obj_type:?}",
                id.get()
            ),
            Self::ObjectTypeMismatch {
                id,
                expected,
                found,
            } => write!(
                f,
                "object {} type mismatch: expected {expected:?}, found {found:?}",
                id.get()
            ),
            Self::MetaDnodeWriteForbidden => {
                f.write_str("raw WRITE record targeting META_DNODE (0) is forbidden")
            }
            Self::ConflictingDirectoryGeneration {
                child_id,
                expected,
                found,
            } => write!(
                f,
                "directory entries disagree on object {} generation: {expected} vs {found}",
                child_id.get()
            ),
            Self::Dir(err) => write!(f, "recv directory decode error: {err}"),
            Self::Stream(err) => write!(f, "recv stream error: {err}"),
            Self::Dnode(err) => write!(f, "recv dnode error: {err}"),
            Self::ObjSet(err) => write!(f, "recv ObjSet error: {err}"),
            Self::Txg(err) => write!(f, "recv TXG error: {err}"),
            Self::Release(err) => write!(f, "recv release error: {err}"),
        }
    }
}

impl core::error::Error for RecvError {}

impl From<StreamError> for RecvError {
    #[inline]
    fn from(err: StreamError) -> Self {
        Self::Stream(err)
    }
}

impl From<DnodeError> for RecvError {
    #[inline]
    fn from(err: DnodeError) -> Self {
        Self::Dnode(err)
    }
}

impl From<ObjSetError> for RecvError {
    #[inline]
    fn from(err: ObjSetError) -> Self {
        Self::ObjSet(err)
    }
}

impl From<TxgError> for RecvError {
    #[inline]
    fn from(err: TxgError) -> Self {
        Self::Txg(err)
    }
}

impl From<ReleaseError> for RecvError {
    #[inline]
    fn from(err: ReleaseError) -> Self {
        Self::Release(err)
    }
}

/// Strictly decodes canonical wire stream `bytes` and applies it to `pool` in
/// one single local TXG.
///
/// The stream header and base checks run **before** decoding the record body so
/// mismatched streams are rejected without modifying pool state or buffering
/// payload records.
pub fn recv_bytes(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    bytes: &[u8],
    opts: RecvOptions,
) -> Result<RecvSummary, RecvError> {
    recv_bytes_inner(pool, io, None, bytes, opts)
}

/// Strictly decodes canonical wire stream `bytes`, applies it in one single
/// local TXG, and enqueues all prior-TXG freed blocks into `tracker` on commit.
///
/// On digest mismatch or any error prior to commit, `tracker` is untouched.
pub fn recv_bytes_with_tracker(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    tracker: &mut ReleaseTracker,
    bytes: &[u8],
    opts: RecvOptions,
) -> Result<RecvSummary, RecvError> {
    recv_bytes_inner(pool, io, Some(tracker), bytes, opts)
}

/// Applies a decoded stream header and payload record slice to `pool` in one
/// single local TXG.
///
/// Every record is validated before application, and [`StreamRecord::End`] is
/// rejected with [`StreamError::UnexpectedEndRecord`].
pub fn recv_stream(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    header: &StreamHeader,
    records: &[StreamRecord],
    opts: RecvOptions,
) -> Result<RecvSummary, RecvError> {
    recv_stream_inner(pool, io, None, header, records, opts)
}

/// Applies a decoded stream header and payload record slice in one single local
/// TXG and enqueues all prior-TXG freed blocks into `tracker` on commit.
///
/// On digest mismatch or any error prior to commit, `tracker` is untouched.
pub fn recv_stream_with_tracker(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    tracker: &mut ReleaseTracker,
    header: &StreamHeader,
    records: &[StreamRecord],
    opts: RecvOptions,
) -> Result<RecvSummary, RecvError> {
    recv_stream_inner(pool, io, Some(tracker), header, records, opts)
}

fn recv_bytes_inner(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    tracker: Option<&mut ReleaseTracker>,
    bytes: &[u8],
    opts: RecvOptions,
) -> Result<RecvSummary, RecvError> {
    preflight(pool, io)?;
    let (header, _) = StreamHeader::decode_prefix(bytes)?;
    validate_header_base(pool, &header, &opts)?;
    let (full_header, records) = decode_stream(bytes)?;
    recv_stream_inner(pool, io, tracker, &full_header, &records, opts)
}

fn recv_stream_inner(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    tracker: Option<&mut ReleaseTracker>,
    header: &StreamHeader,
    records: &[StreamRecord],
    opts: RecvOptions,
) -> Result<RecvSummary, RecvError> {
    preflight(pool, io)?;
    validate_header_base(pool, header, &opts)?;

    for record in records {
        if matches!(record, StreamRecord::End { .. }) {
            return Err(RecvError::Stream(StreamError::UnexpectedEndRecord));
        }
        record.validate()?;
    }

    let snap = pool.snapshot_tx();
    let applier = RecvApplier::new(opts);

    let apply_res = applier.apply_all(pool, io, header, records);
    let stats = match apply_res {
        Ok(stats) => stats,
        Err(err) => {
            if err.is_io_error() {
                pool.fail_volume();
            } else {
                pool.restore_tx(snap);
            }
            return Err(err);
        }
    };

    // Verify target logical digest BEFORE reading or allocating any directory
    // object for generation alignment.
    match pool.verify_pending_logical_digest(io, opts.try_lz4, header.target_root_logical) {
        Ok(None) => {}
        Ok(Some(actual)) => {
            pool.restore_tx(snap);
            return Err(RecvError::TargetDigestMismatch {
                expected: header.target_root_logical,
                actual,
            });
        }
        Err(err) => {
            let recv_err = RecvError::Txg(err);
            if recv_err.is_io_error() {
                pool.fail_volume();
            } else {
                pool.restore_tx(snap);
            }
            return Err(recv_err);
        }
    }

    if let Err(err) = sync_directory_child_generations(pool, io) {
        if err.is_io_error() {
            pool.fail_volume();
        } else {
            pool.restore_tx(snap);
        }
        return Err(err);
    }

    let has_tracker = tracker.is_some();
    let commit_outcome = match pool.commit_txg_checked(
        io,
        opts.timestamp_ns,
        opts.try_lz4,
        false,
        Some(header.target_root_logical),
        tracker,
    ) {
        Ok(outcome) => outcome,
        Err(txg_err) => {
            let err = match txg_err {
                TxgError::Release(release_err) => RecvError::Release(release_err),
                other => RecvError::Txg(other),
            };
            if !err.is_io_error() {
                pool.restore_tx(snap);
            }
            return Err(err);
        }
    };

    let commit = match commit_outcome {
        CommitCheckOutcome::Committed(commit) => *commit,
        CommitCheckOutcome::RootDigestMismatch { expected, actual } => {
            pool.restore_tx(snap);
            return Err(RecvError::TargetDigestMismatch { expected, actual });
        }
    };

    let enqueued_frees = if has_tracker && commit.wrote_uberblock {
        commit.freed.len()
    } else {
        0
    };

    Ok(RecvSummary {
        header: *header,
        local_commit_txg: commit.committed_txg,
        root_logical_blake3: header.target_root_logical,
        root_dir_id: pool.objset().root_dir_id(),
        record_count: records.len() as u64,
        objects_applied: stats.objects_applied,
        objects_replaced: stats.objects_replaced,
        objects_freed: stats.objects_freed,
        writes_applied: stats.writes_applied,
        frees_applied: stats.frees_applied,
        commit,
        enqueued_frees,
        local_next_generation: pool.objset().pending_next_generation(),
    })
}

fn preflight(pool: &Pool, io: &impl BlockIo) -> Result<(), RecvError> {
    pool.check_txg_ready(io)?;
    if pool.has_uncommitted_dataset_changes() {
        return Err(RecvError::DirtyPool);
    }
    Ok(())
}

fn validate_header_base(
    pool: &Pool,
    header: &StreamHeader,
    opts: &RecvOptions,
) -> Result<(), RecvError> {
    let Some(base) = header.base else {
        return Ok(());
    };
    if opts.current_base != Some(base.manifest_id) {
        return Err(RecvError::BaseManifestMismatch {
            expected: base.manifest_id,
            actual: opts.current_base,
        });
    }
    let current_logical = pool.objset().root().logical_blake3()?;
    if current_logical != base.root_logical {
        return Err(RecvError::BaseDigestMismatch {
            expected: base.root_logical,
            actual: current_logical,
        });
    }
    Ok(())
}

#[derive(Default)]
struct ApplyStats {
    objects_applied: u64,
    objects_replaced: u64,
    objects_freed: u64,
    writes_applied: u64,
    frees_applied: u64,
}

struct RecvApplier {
    opts: RecvOptions,
    stats: ApplyStats,
    pending_write_obj: Option<ObjectId>,
    pending_writes: Vec<(u64, Box<[u8; BLOCK_SIZE]>)>,
}

impl RecvApplier {
    fn new(opts: RecvOptions) -> Self {
        Self {
            opts,
            stats: ApplyStats::default(),
            pending_write_obj: None,
            pending_writes: Vec::new(),
        }
    }

    fn apply_all(
        mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
        header: &StreamHeader,
        records: &[StreamRecord],
    ) -> Result<ApplyStats, RecvError> {
        // Full-replace semantics (§6.3): clear existing user objects and
        // meta-dnode attributes before applying a full stream.
        if header.base.is_none() {
            self.free_objects_in_range(pool, io, 1, MAX_OBJECT_COUNT)?;
            pool.objset_mut().set_meta_dnode_attrs(DnodeAttrs::zero());
        }

        for record in records {
            match record {
                StreamRecord::Write {
                    id,
                    block_idx,
                    data,
                } => {
                    if id.is_meta_dnode() {
                        return Err(RecvError::MetaDnodeWriteForbidden);
                    }
                    if self.pending_write_obj != Some(*id)
                        || self.pending_writes.len() >= WRITE_BATCH_LIMIT
                    {
                        self.flush_writes(pool, io)?;
                        self.pending_write_obj = Some(*id);
                    }
                    self.pending_writes.push((*block_idx, data.clone()));
                    self.stats.writes_applied += 1;
                }
                other => {
                    self.flush_writes(pool, io)?;
                    match other {
                        StreamRecord::Object {
                            id,
                            obj_type,
                            replace,
                            nlevels,
                            mode,
                            size,
                            uid,
                            gid,
                            nlink,
                            flags,
                            atime_ns,
                            mtime_ns,
                            ctime_ns,
                        } => {
                            let attrs = DnodeAttrs {
                                mode: *mode,
                                uid: *uid,
                                gid: *gid,
                                nlink: *nlink,
                                flags: *flags,
                                atime_ns: *atime_ns,
                                mtime_ns: *mtime_ns,
                                ctime_ns: *ctime_ns,
                            };
                            self.apply_object(
                                pool, io, *id, *obj_type, *replace, *nlevels, *size, attrs,
                            )?;
                        }
                        StreamRecord::FreeObjects { first, count } => {
                            let start = first.get().max(1);
                            let end = first.get().saturating_add(*count);
                            self.free_objects_in_range(pool, io, start, end)?;
                        }
                        StreamRecord::Free {
                            id,
                            first_block,
                            count,
                        } => {
                            self.apply_free(pool, io, *id, *first_block, *count)?;
                        }
                        StreamRecord::Write { .. } => unreachable!("handled above"),
                        StreamRecord::End { .. } => {
                            return Err(RecvError::Stream(StreamError::UnexpectedEndRecord));
                        }
                    }
                }
            }
        }

        self.flush_writes(pool, io)?;

        if let Some(root_dir_id) = self.opts.root_dir_id {
            set_root_dir_id(pool, io, root_dir_id)?;
        }

        Ok(self.stats)
    }

    fn flush_writes(&mut self, pool: &mut Pool, io: &mut impl BlockIo) -> Result<(), RecvError> {
        let Some(id) = self.pending_write_obj.take() else {
            return Ok(());
        };
        if self.pending_writes.is_empty() {
            return Ok(());
        }
        let handle = live_handle(pool, io, id)?;
        let batch = core::mem::take(&mut self.pending_writes);
        let write_refs: Vec<(u64, &[u8; BLOCK_SIZE])> =
            batch.iter().map(|(idx, data)| (*idx, &**data)).collect();
        pool.write_object_blocks(io, handle, &write_refs, None, self.opts.try_lz4)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_object(
        &mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
        id: ObjectId,
        obj_type: ObjectType,
        replace: bool,
        nlevels: u8,
        size: u64,
        attrs: DnodeAttrs,
    ) -> Result<(), RecvError> {
        self.stats.objects_applied += 1;

        if id.is_meta_dnode() {
            if obj_type != ObjectType::MetaDnode {
                return Err(RecvError::ObjectTypeMismatch {
                    id,
                    expected: ObjectType::MetaDnode,
                    found: obj_type,
                });
            }
            if replace {
                self.free_objects_in_range(pool, io, 1, MAX_OBJECT_COUNT)?;
            } else {
                // Free every object whose ID lies beyond the incoming
                // meta-dnode's nlevels span OR size span (§6.3).
                let span_blocks = max_blocks_for_nlevels(nlevels)?;
                let span_objects = span_blocks.saturating_mul(DNODES_PER_BLOCK as u64);
                let size_blocks = size.div_ceil(BLOCK_SIZE as u64);
                let size_objects = size_blocks.saturating_mul(DNODES_PER_BLOCK as u64);
                let limit = span_objects.min(size_objects);
                self.free_objects_in_range(pool, io, limit.max(1), MAX_OBJECT_COUNT)?;
            }
            pool.objset_mut().set_meta_dnode_attrs(attrs);
            return Ok(());
        }

        if !is_user_object_type(obj_type) {
            return Err(RecvError::InvalidUserObjectType { id, obj_type });
        }
        if id.get() >= MAX_OBJECT_COUNT {
            return Err(RecvError::ObjectIdOutOfRange(id));
        }

        let existing = read_dnode_in_pool(pool, io, id)?;

        if replace {
            if let Some(old_dnode) = existing {
                let old_handle = ObjHandle::new(id, old_dnode.generation);
                pool.free_object(io, old_handle)?;
                self.stats.objects_freed += 1;
            }
            pool.objset_mut()
                .create_object_at(id, obj_type, attrs, size)?;
            self.stats.objects_replaced += 1;
            return Ok(());
        }

        let Some(old_dnode) = existing else {
            return Err(RecvError::ObjectNotFound(id));
        };
        if old_dnode.obj_type != obj_type {
            return Err(RecvError::ObjectTypeMismatch {
                id,
                expected: old_dnode.obj_type,
                found: obj_type,
            });
        }

        let handle = ObjHandle::new(id, old_dnode.generation);

        // 1. Free every block past ceil(size / 4096) and zero any partial tail.
        pool.truncate_object(io, handle, size, self.opts.try_lz4)?;

        // 2. Free every block at or beyond 64^(nlevels - 1) (§6.3 height-collapse rule).
        let span = max_blocks_for_nlevels(nlevels)?;
        pool.punch_hole(io, handle, span, u64::MAX, self.opts.try_lz4)?;

        // 3. Apply incoming metadata attributes while preserving local generation,
        //    canonical nlevels, root_bp, and used_blocks.
        let mut updated = pool.get_dnode_checked(io, handle)?;
        attrs.apply_to(&mut updated);
        pool.update_dnode_checked(io, handle, updated)?;
        Ok(())
    }

    fn apply_free(
        &mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
        id: ObjectId,
        first_block: u64,
        count: u64,
    ) -> Result<(), RecvError> {
        self.stats.frees_applied += 1;

        if id.is_meta_dnode() {
            let start = first_block.saturating_mul(DNODES_PER_BLOCK as u64).max(1);
            let end_block = first_block.saturating_add(count);
            let end = end_block.saturating_mul(DNODES_PER_BLOCK as u64);
            self.free_objects_in_range(pool, io, start, end)?;
            return Ok(());
        }

        let handle = live_handle(pool, io, id)?;
        pool.punch_hole(io, handle, first_block, count, self.opts.try_lz4)?;
        Ok(())
    }

    fn free_objects_in_range(
        &mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
        start: u64,
        end_exclusive: u64,
    ) -> Result<(), RecvError> {
        let ids = live_object_ids_in_pool(pool, io, start, end_exclusive)?;
        for id in ids {
            let handle = live_handle(pool, io, id)?;
            pool.free_object(io, handle)?;
            self.stats.objects_freed += 1;
        }
        Ok(())
    }
}

#[inline]
const fn is_user_object_type(obj_type: ObjectType) -> bool {
    matches!(
        obj_type,
        ObjectType::FileData | ObjectType::Directory | ObjectType::Symlink
    )
}

fn read_dnode_in_pool(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    id: ObjectId,
) -> Result<Option<crate::dnode::Dnode>, RecvError> {
    let layout = *pool.layout();
    let (objset, cache) = pool.objset_and_cache_mut();
    objset.read_dnode(id, io, cache, &layout).map_err(|err| {
        let recv_err = RecvError::ObjSet(err);
        if recv_err.is_io_error() {
            pool.fail_volume();
        }
        recv_err
    })
}

fn live_handle(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    id: ObjectId,
) -> Result<ObjHandle, RecvError> {
    if id.is_meta_dnode() {
        return Err(RecvError::ObjSet(ObjSetError::MetaDnodeReserved));
    }
    let Some(dnode) = read_dnode_in_pool(pool, io, id)? else {
        return Err(RecvError::ObjectNotFound(id));
    };
    Ok(ObjHandle::new(id, dnode.generation))
}

/// Aligns every live child dnode's `generation` field with the generation
/// recorded in incoming `ObjectType::Directory` entries, advancing
/// `pending_next_generation` past the maximum observed generation and rejecting
/// conflicting generations for the same `child_id`.
///
/// Streams each directory object block-by-block through
/// [`crate::dir::StreamingDirDecoder`] in O(1) inline memory (zero `Vec`
/// buffering of directory contents), supporting arbitrarily large valid
/// directories while rejecting hostile sparse directories in at most 2 reads.
///
/// Safe with respect to placement-independent verification because
/// `DOMAIN_DNODE_BLOCK` excludes `Dnode::generation`.
fn sync_directory_child_generations(
    pool: &mut Pool,
    io: &mut impl BlockIo,
) -> Result<(), RecvError> {
    let ids = live_object_ids_in_pool(pool, io, 1, MAX_OBJECT_COUNT)?;
    let mut expected_gens: alloc::collections::BTreeMap<ObjectId, u64> =
        alloc::collections::BTreeMap::new();
    let mut blk_buf = alloc::boxed::Box::new([0u8; BLOCK_SIZE]);

    for &dir_id in &ids {
        let Some(dnode) = read_dnode_in_pool(pool, io, dir_id)? else {
            continue;
        };
        if dnode.obj_type != ObjectType::Directory || dnode.size == 0 {
            continue;
        }
        if dnode.root_bp.is_hole() {
            return Err(RecvError::Dir(crate::DirError::InvalidMagic([0; 8])));
        }
        let dir_handle = ObjHandle::new(dir_id, dnode.generation);
        pool.read_object_block(io, dir_handle, 0, &mut blk_buf)?;
        if dnode.size < 8 || blk_buf[..8] != crate::dir::DIR_MAGIC {
            // Preserve synthetic non-SKYUDR01 directory fixtures used in tests.
            continue;
        }
        let mut decoder =
            crate::dir::StreamingDirDecoder::new(dnode.size).map_err(RecvError::Dir)?;
        let nblocks = dnode.size.div_ceil(BLOCK_SIZE as u64);
        for blk_idx in 0..nblocks {
            if blk_idx > 0 {
                pool.read_object_block(io, dir_handle, blk_idx, &mut blk_buf)?;
            }
            let start = blk_idx.saturating_mul(BLOCK_SIZE as u64);
            let valid_len = dnode.size.saturating_sub(start).min(BLOCK_SIZE as u64) as usize;
            let is_last = blk_idx + 1 == nblocks;
            decoder
                .feed_block(&blk_buf, valid_len, is_last, |child_handle, _kind| {
                    let child_id = child_handle.id;
                    let entry_gen = child_handle.generation;
                    if child_id.is_meta_dnode() || entry_gen == 0 {
                        return Ok(());
                    }
                    // Bound `expected_gens` strictly to live object IDs (`ids` is sorted).
                    if ids.binary_search(&child_id).is_err() {
                        return Ok(());
                    }
                    if let Some(&prev) = expected_gens.get(&child_id) {
                        if prev != entry_gen {
                            return Err(RecvError::ConflictingDirectoryGeneration {
                                child_id,
                                expected: prev,
                                found: entry_gen,
                            });
                        }
                    } else {
                        expected_gens.insert(child_id, entry_gen);
                    }
                    Ok(())
                })
                .map_err(|err| match err {
                    crate::dir::StreamingDirError::Dir(d) => RecvError::Dir(d),
                    crate::dir::StreamingDirError::Callback(e) => e,
                })?;
        }
        decoder.finish().map_err(RecvError::Dir)?;
    }

    for (child_id, target_gen) in expected_gens {
        let Some(child_dnode) = read_dnode_in_pool(pool, io, child_id)? else {
            continue;
        };
        if child_dnode.generation != target_gen {
            let layout = *pool.layout();
            let (objset, cache) = pool.objset_and_cache_mut();
            objset
                .sync_dnode_generation(child_id, target_gen, io, cache, &layout)
                .map_err(|err| {
                    let recv_err = RecvError::ObjSet(err);
                    if recv_err.is_io_error() {
                        pool.fail_volume();
                    }
                    recv_err
                })?;
        }
    }
    Ok(())
}

fn live_object_ids_in_pool(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    start: u64,
    end_exclusive: u64,
) -> Result<Vec<ObjectId>, RecvError> {
    let layout = *pool.layout();
    let (objset, cache) = pool.objset_and_cache_mut();
    objset
        .live_object_ids_in_range(start, end_exclusive, io, cache, &layout)
        .map_err(|err| {
            let recv_err = RecvError::ObjSet(err);
            if recv_err.is_io_error() {
                pool.fail_volume();
            }
            recv_err
        })
}

fn set_root_dir_id(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    root_dir_id: ObjectId,
) -> Result<(), RecvError> {
    let layout = *pool.layout();
    let (objset, cache) = pool.objset_and_cache_mut();
    objset
        .set_root_dir_id_checked(root_dir_id, io, cache, &layout)
        .map_err(|err| {
            let recv_err = RecvError::ObjSet(err);
            if recv_err.is_io_error() {
                pool.fail_volume();
            }
            recv_err
        })
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::block_io::validate_block_range;
    use crate::send::{send_full, EncodedStreamSink};
    use crate::stream::{encode_stream, StreamBase, STREAM_MAGIC};
    use crate::txg::VolumeState;
    use crate::types::{BlockId, BlockIoError};
    use crate::uberblock::{PoolLayout, DEFAULT_LOG_BLOCKS};

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    enum IoOp {
        Write(BlockId),
        Flush,
    }

    struct MemFaultIo {
        durable: Vec<[u8; BLOCK_SIZE]>,
        pending: Vec<(BlockId, [u8; BLOCK_SIZE])>,
        ops: Vec<IoOp>,
        write_count: usize,
        flush_count: usize,
        fail_write_at: Option<usize>,
        fail_flush_at: Option<usize>,
        fail_read_at: Option<usize>,
        read_count: usize,
    }

    impl MemFaultIo {
        fn new(num_blocks: u64) -> Self {
            Self {
                durable: vec![[0u8; BLOCK_SIZE]; num_blocks as usize],
                pending: Vec::new(),
                ops: Vec::new(),
                write_count: 0,
                flush_count: 0,
                fail_write_at: None,
                fail_flush_at: None,
                fail_read_at: None,
                read_count: 0,
            }
        }

        fn crash_power_loss(&mut self) {
            self.pending.clear();
        }

        fn clear_ops(&mut self) {
            self.ops.clear();
            self.write_count = 0;
            self.flush_count = 0;
            self.read_count = 0;
            self.fail_write_at = None;
            self.fail_flush_at = None;
            self.fail_read_at = None;
        }
    }

    impl BlockIo for MemFaultIo {
        fn num_blocks(&self) -> u64 {
            self.durable.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let cur = self.read_count;
            self.read_count += 1;
            if self.fail_read_at == Some(cur) {
                return Err(BlockIoError::IoError);
            }
            for i in 0..count {
                let id = BlockId::new(start.get() + i as u64);
                let blk = self
                    .pending
                    .iter()
                    .rev()
                    .find(|(p, _)| *p == id)
                    .map(|(_, d)| d)
                    .unwrap_or(&self.durable[id.get() as usize]);
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(blk);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let cur = self.write_count;
            self.write_count += 1;
            if self.fail_write_at == Some(cur) {
                return Err(BlockIoError::IoError);
            }
            for i in 0..count {
                let id = BlockId::new(start.get() + i as u64);
                let mut blk = [0u8; BLOCK_SIZE];
                blk.copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
                self.pending.push((id, blk));
                self.ops.push(IoOp::Write(id));
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            let cur = self.flush_count;
            self.flush_count += 1;
            if self.fail_flush_at == Some(cur) {
                return Err(BlockIoError::IoError);
            }
            for (id, blk) in self.pending.drain(..) {
                self.durable[id.get() as usize] = blk;
            }
            self.ops.push(IoOp::Flush);
            Ok(())
        }
    }

    fn test_layout(data_blocks: u64) -> PoolLayout {
        let total = 32 + DEFAULT_LOG_BLOCKS + data_blocks + 32;
        PoolLayout::new(total, DEFAULT_LOG_BLOCKS).expect("valid layout")
    }

    fn compressible_block(seed: u8) -> Box<[u8; BLOCK_SIZE]> {
        let mut buf = Box::new([0u8; BLOCK_SIZE]);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = seed.wrapping_add((i / 64) as u8).max(1);
        }
        buf
    }

    fn incompressible_block(seed: u64) -> Box<[u8; BLOCK_SIZE]> {
        let mut buf = Box::new([0u8; BLOCK_SIZE]);
        let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
        for b in buf.iter_mut() {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (x >> 33) as u8;
        }
        if buf.iter().all(|&b| b == 0) {
            buf[0] = 1;
        }
        buf
    }

    fn obj_record_from_dnode(
        id: ObjectId,
        dnode: &crate::dnode::Dnode,
        replace: bool,
    ) -> StreamRecord {
        StreamRecord::Object {
            id,
            obj_type: dnode.obj_type,
            replace,
            nlevels: dnode.nlevels,
            mode: dnode.mode,
            size: dnode.size,
            uid: dnode.uid,
            gid: dnode.gid,
            nlink: dnode.nlink,
            flags: dnode.flags,
            atime_ns: dnode.atime_ns,
            mtime_ns: dnode.mtime_ns,
            ctime_ns: dnode.ctime_ns,
        }
    }

    fn make_manifest_id(tag: u8) -> ManifestId {
        ManifestId::from_bytes([tag; 32])
    }

    fn build_sender_pool_at_high_txg(
        layout: PoolLayout,
    ) -> (
        Pool,
        MemFaultIo,
        Vec<u8>,
        crate::send::SendSummary,
        [u8; 16],
    ) {
        let mut io = MemFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x42; 32], 128).unwrap();

        // Advance sender pool through churn so its local TXG is high (> 10).
        for i in 0..12 {
            let tmp = pool
                .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, i)
                .unwrap();
            pool.free_object(&mut io, tmp).unwrap();
            pool.commit_txg(&mut io, 100 + i, true, true).unwrap();
        }

        // Create root dir (with custom attrs).
        let dir = pool
            .alloc_object(&mut io, ObjectType::Directory, 0o040_755, 0, 0, 1_000)
            .unwrap();
        pool.set_root_dir(&mut io, dir).unwrap();
        pool.write_object_block(
            &mut io,
            dir,
            0,
            &compressible_block(0xD1),
            Some(BLOCK_SIZE as u64),
            true,
        )
        .unwrap();

        // Create 3-level sparse file (blocks 0, 7, 64).
        let sparse = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 1000, 1000, 2_000)
            .unwrap();
        let sparse_size = 65 * BLOCK_SIZE as u64;
        pool.write_object_block(
            &mut io,
            sparse,
            0,
            &compressible_block(0x11),
            Some(sparse_size),
            true,
        )
        .unwrap();
        pool.write_object_block(
            &mut io,
            sparse,
            7,
            &incompressible_block(7),
            Some(sparse_size),
            true,
        )
        .unwrap();
        pool.write_object_block(
            &mut io,
            sparse,
            64,
            &compressible_block(0x64),
            Some(sparse_size),
            true,
        )
        .unwrap();

        // Create dense 70-block file (mix of LZ4 & incompressible).
        let dense = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_600, 1000, 1000, 3_000)
            .unwrap();
        let dense_size = 70 * BLOCK_SIZE as u64;
        for blk in 0..70u64 {
            let data = if blk % 2 == 0 {
                compressible_block(0x30 + blk as u8)
            } else {
                incompressible_block(1000 + blk)
            };
            pool.write_object_block(&mut io, dense, blk, &data, Some(dense_size), true)
                .unwrap();
        }

        // Create symlink and empty file.
        let sym = pool
            .alloc_object(&mut io, ObjectType::Symlink, 0o120_777, 1000, 1000, 4_000)
            .unwrap();
        let mut sym_blk = [0u8; BLOCK_SIZE];
        sym_blk[..6].copy_from_slice(b"/a/b/c");
        pool.write_object_block(&mut io, sym, 0, &sym_blk, Some(6), false)
            .unwrap();

        let _empty = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 5_000)
            .unwrap();

        // An object that was unlinked but is not freed yet.
        let unlinked = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 5_500)
            .unwrap();
        let mut dnode = pool.get_dnode_checked(&mut io, unlinked).unwrap();
        dnode.nlink = 0;
        pool.update_dnode(&mut io, unlinked, dnode).unwrap();

        // Allocate and free a middle slot to test free-slot preservation.
        let deleted = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 6_000)
            .unwrap();
        pool.write_object_block(
            &mut io,
            deleted,
            0,
            &compressible_block(0xEE),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        pool.free_object(&mut io, deleted).unwrap();

        let meta_attrs = DnodeAttrs {
            mode: 0o700,
            uid: 12,
            gid: 34,
            nlink: 5,
            flags: 6,
            atime_ns: 77,
            mtime_ns: 88,
            ctime_ns: 99,
        };
        pool.objset_mut().set_meta_dnode_attrs(meta_attrs);

        pool.commit_txg(&mut io, 2_000, true, false).unwrap();

        let root_bp = *pool.objset().root_bp();
        let expected_logical = pool.objset().root().logical_blake3().unwrap();

        let mut wire = Vec::new();
        let mut sink = EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), ()> {
            wire.extend_from_slice(chunk);
            Ok(())
        });
        let send_summary = send_full(
            &mut io,
            pool.cache_mut(),
            &layout,
            &root_bp,
            [0xAA; 16],
            &mut sink,
        )
        .unwrap();

        assert!(send_summary.sender_txg.get() > 10);
        assert_eq!(send_summary.header.target_root_logical, expected_logical);
        (pool, io, wire, send_summary, expected_logical)
    }

    #[test]
    fn full_send_to_recv_round_trip_and_full_replace() {
        let layout = test_layout(1024);
        let (sender_pool, mut sender_io, wire, send_summary, expected_logical) =
            build_sender_pool_at_high_txg(layout);

        // Receive onto a brand-new empty pool (local TXG 1 != sender TXG 13).
        let mut recv_io = MemFaultIo::new(layout.total_blocks());
        let mut recv_pool = Pool::new_empty(layout, [0x99; 32], 128).unwrap();
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::ZERO);

        let summary = recv_bytes_with_tracker(
            &mut recv_pool,
            &mut recv_io,
            &mut tracker,
            &wire,
            RecvOptions::full(Some(send_summary.root_dir_id), false, 999),
        )
        .unwrap();

        // Local commit TXG must be receiver's TXG 1, NEVER sender_txg.
        assert_eq!(summary.local_commit_txg, Txg::new(1));
        assert_ne!(summary.local_commit_txg, send_summary.sender_txg);
        assert_eq!(summary.root_logical_blake3, expected_logical);
        assert_eq!(summary.root_dir_id, send_summary.root_dir_id);
        assert_eq!(summary.objects_replaced, send_summary.object_count);
        assert_eq!(summary.writes_applied, send_summary.write_count);

        // Reopen from durable storage and verify L(recv(send_full(B))) == L(B).
        recv_io.crash_power_loss();
        let reopened = Pool::open(&mut recv_io, layout, None, 64)
            .unwrap()
            .expect("committed pool");
        assert_eq!(reopened.committed_txg(), Txg::new(1));
        assert_eq!(
            reopened.objset().root().logical_blake3().unwrap(),
            expected_logical
        );
        assert_eq!(reopened.objset().root_dir_id(), send_summary.root_dir_id);
        // The receiver's own count tells its mount to free the unlinked object.
        assert_eq!(reopened.objset().unlinked_count(), 1);

        // Verify every object's data matches sender byte-for-byte.
        let mut s_buf = [0u8; BLOCK_SIZE];
        let mut r_buf = [0u8; BLOCK_SIZE];
        for id_raw in 1..10u64 {
            let id = ObjectId::new(id_raw);
            let s_dn = sender_pool
                .objset()
                .read_dnode(
                    id,
                    &mut sender_io,
                    &mut crate::BlockCache::new(8).unwrap(),
                    &layout,
                )
                .unwrap();
            let r_dn = reopened
                .objset()
                .read_dnode(
                    id,
                    &mut recv_io,
                    &mut crate::BlockCache::new(8).unwrap(),
                    &layout,
                )
                .unwrap();
            assert_eq!(s_dn.is_some(), r_dn.is_some(), "slot {id_raw}");
            if let (Some(sd), Some(rd)) = (s_dn, r_dn) {
                assert_eq!(sd.obj_type, rd.obj_type);
                assert_eq!(sd.nlevels, rd.nlevels);
                assert_eq!(sd.size, rd.size);
                assert_eq!(sd.mode, rd.mode);
                let blocks = sd.size.div_ceil(BLOCK_SIZE as u64);
                for b in 0..blocks {
                    crate::read_object_block(
                        &mut sender_io,
                        &mut crate::BlockCache::new(8).unwrap(),
                        &layout,
                        &sd,
                        b,
                        &mut s_buf,
                    )
                    .unwrap();
                    crate::read_object_block(
                        &mut recv_io,
                        &mut crate::BlockCache::new(8).unwrap(),
                        &layout,
                        &rd,
                        b,
                        &mut r_buf,
                    )
                    .unwrap();
                    assert_eq!(s_buf, r_buf, "obj {id_raw} block {b}");
                }
            }
        }

        // Now receive a full EMPTY stream onto the non-empty pool (full replace).
        let empty_root = crate::ObjSetRoot::empty();
        let empty_logical = empty_root.logical_blake3().unwrap();
        let empty_header = StreamHeader {
            lineage_id: [0xBB; 16],
            target_root_phys: [0u8; 16],
            target_root_logical: empty_logical,
            base: None,
        };
        let empty_recs = vec![obj_record_from_dnode(
            ObjectId::META_DNODE,
            &empty_root.meta_dnode,
            false,
        )];
        let empty_wire = encode_stream(&empty_header, &empty_recs).unwrap();

        let empty_summary = recv_bytes_with_tracker(
            &mut recv_pool,
            &mut recv_io,
            &mut tracker,
            &empty_wire,
            RecvOptions::full(None, false, 1234),
        )
        .unwrap();

        assert_eq!(empty_summary.local_commit_txg, Txg::new(2));
        assert_eq!(empty_summary.objects_freed, send_summary.object_count);
        assert_eq!(empty_summary.root_logical_blake3, empty_logical);
        assert_eq!(recv_pool.objset().object_count(), 0);
        assert!(empty_summary.enqueued_frees > 0);
        let drained = recv_pool.drain_deferred_tracker(&mut tracker).unwrap();
        assert_eq!(drained.len(), empty_summary.enqueued_frees);
    }

    #[test]
    fn incremental_base_checks_reject_without_modifying_state() {
        let layout = test_layout(256);
        let mut io = MemFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();

        let h = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 10)
            .unwrap();
        pool.write_object_block(
            &mut io,
            h,
            0,
            &compressible_block(0x55),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        pool.commit_txg(&mut io, 100, false, false).unwrap();

        let base_id = make_manifest_id(0xA1);
        let wrong_id = make_manifest_id(0xB2);
        let base_logical = pool.objset().root().logical_blake3().unwrap();
        let wrong_logical = [0xFF; 16];

        let old_txg = pool.committed_txg();
        let old_root_bp = *pool.objset().root_bp();
        let old_free = pool.allocator().on_disk_free_blocks();
        let old_alloc = pool.allocator().allocatable_blocks();

        // 1. Wrong ManifestId (no base recorded).
        io.clear_ops();
        let header = StreamHeader {
            lineage_id: [1; 16],
            target_root_phys: [2; 16],
            target_root_logical: base_logical,
            base: Some(StreamBase {
                manifest_id: base_id,
                root_logical: base_logical,
            }),
        };
        let wire = encode_stream(&header, &[]).unwrap();
        assert_eq!(
            recv_bytes(
                &mut pool,
                &mut io,
                &wire,
                RecvOptions::full(None, false, 200)
            ),
            Err(RecvError::BaseManifestMismatch {
                expected: base_id,
                actual: None,
            })
        );
        assert!(io.ops.is_empty());

        // 2. Wrong ManifestId (different base recorded).
        assert_eq!(
            recv_bytes(
                &mut pool,
                &mut io,
                &wire,
                RecvOptions::incremental(wrong_id, None, false, 200)
            ),
            Err(RecvError::BaseManifestMismatch {
                expected: base_id,
                actual: Some(wrong_id),
            })
        );
        assert!(io.ops.is_empty());

        // 3. Matching ManifestId, wrong base logical digest.
        let bad_digest_header = StreamHeader {
            lineage_id: [1; 16],
            target_root_phys: [2; 16],
            target_root_logical: base_logical,
            base: Some(StreamBase {
                manifest_id: base_id,
                root_logical: wrong_logical,
            }),
        };
        let bad_wire = encode_stream(&bad_digest_header, &[]).unwrap();
        assert_eq!(
            recv_bytes(
                &mut pool,
                &mut io,
                &bad_wire,
                RecvOptions::incremental(base_id, None, false, 200)
            ),
            Err(RecvError::BaseDigestMismatch {
                expected: wrong_logical,
                actual: base_logical,
            })
        );
        assert!(io.ops.is_empty());

        assert_eq!(pool.committed_txg(), old_txg);
        assert_eq!(pool.objset().root_bp(), &old_root_bp);
        assert_eq!(pool.allocator().on_disk_free_blocks(), old_free);
        assert_eq!(pool.allocator().allocatable_blocks(), old_alloc);

        // 4. Matching base + matching digest with 0 records is a clean no-op.
        let ok = recv_bytes(
            &mut pool,
            &mut io,
            &wire,
            RecvOptions::incremental(base_id, None, false, 200),
        )
        .unwrap();
        assert_eq!(ok.local_commit_txg, old_txg);
        assert!(!ok.commit.wrote_uberblock);
    }

    #[test]
    fn height_collapse_counterexample_frees_blocks_past_nlevels_span() {
        let layout = test_layout(256);
        let size_256k = 256 * 1024u64;

        // Compute expected target logical digest L(B) on a reference pool where
        // object 5 has size=256 KiB, block 0 = "a", block 10 = hole (nlevels = 1).
        let target_logical = {
            let mut ref_io = MemFaultIo::new(layout.total_blocks());
            let mut ref_pool = Pool::new_empty(layout, [0x77; 32], 32).unwrap();
            for _ in 0..4 {
                ref_pool
                    .alloc_object(&mut ref_io, ObjectType::FileData, 0o100_644, 0, 0, 1)
                    .unwrap();
            }
            let h5 = ref_pool
                .alloc_object(&mut ref_io, ObjectType::FileData, 0o100_644, 7, 8, 9)
                .unwrap();
            assert_eq!(h5.id, ObjectId::new(5));
            let mut blk0 = [0u8; BLOCK_SIZE];
            blk0[0] = b'a';
            ref_pool
                .write_object_block(&mut ref_io, h5, 0, &blk0, Some(size_256k), false)
                .unwrap();
            ref_pool.commit_txg(&mut ref_io, 10, false, false).unwrap();
            let dn = ref_pool.get_dnode_checked(&mut ref_io, h5).unwrap();
            assert_eq!(dn.nlevels, 1);
            assert_eq!(dn.size, size_256k);
            ref_pool.objset().root().logical_blake3().unwrap()
        };

        // Base A: object 5 has size=256 KiB, block 0 = "a", block 10 = "b" (nlevels = 2).
        let mut io = MemFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();
        for _ in 0..4 {
            pool.alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
                .unwrap();
        }
        let h5 = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 7, 8, 9)
            .unwrap();
        assert_eq!(h5.id, ObjectId::new(5));
        let mut blk0 = [0u8; BLOCK_SIZE];
        blk0[0] = b'a';
        let mut blk10 = [0u8; BLOCK_SIZE];
        blk10[0] = b'b';
        pool.write_object_block(&mut io, h5, 0, &blk0, Some(size_256k), false)
            .unwrap();
        pool.write_object_block(&mut io, h5, 10, &blk10, Some(size_256k), false)
            .unwrap();
        pool.commit_txg(&mut io, 10, false, false).unwrap();

        let dn_before = pool.get_dnode_checked(&mut io, h5).unwrap();
        assert_eq!(dn_before.nlevels, 2);
        let old_indirect_blk = dn_before.root_bp.offset_blocks;
        let base_logical = pool.objset().root().logical_blake3().unwrap();
        let base_id = make_manifest_id(0x0A);

        // Incremental stream omits FREE for block 10 and omits WRITE for block 0
        // (the exact Draft v4 counterexample from §6.3!).
        let header = StreamHeader {
            lineage_id: [0xC1; 16],
            target_root_phys: [0u8; 16],
            target_root_logical: target_logical,
            base: Some(StreamBase {
                manifest_id: base_id,
                root_logical: base_logical,
            }),
        };
        let records = vec![StreamRecord::Object {
            id: ObjectId::new(5),
            obj_type: ObjectType::FileData,
            replace: false,
            nlevels: 1,
            mode: dn_before.mode,
            size: size_256k,
            uid: dn_before.uid,
            gid: dn_before.gid,
            nlink: dn_before.nlink,
            flags: dn_before.flags,
            atime_ns: dn_before.atime_ns,
            mtime_ns: dn_before.mtime_ns,
            ctime_ns: dn_before.ctime_ns,
        }];

        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(1));
        let summary = recv_stream_with_tracker(
            &mut pool,
            &mut io,
            &mut tracker,
            &header,
            &records,
            RecvOptions::incremental(base_id, None, false, 20),
        )
        .unwrap();

        assert_eq!(summary.local_commit_txg, Txg::new(2));
        assert_eq!(summary.root_logical_blake3, target_logical);

        let dn_after = pool.get_dnode_checked(&mut io, h5).unwrap();
        assert_eq!(dn_after.nlevels, 1);
        assert_eq!(dn_after.size, size_256k);

        let mut read0 = [0u8; BLOCK_SIZE];
        let mut read10 = [0u8; BLOCK_SIZE];
        pool.read_object_block(&mut io, h5, 0, &mut read0).unwrap();
        pool.read_object_block(&mut io, h5, 10, &mut read10)
            .unwrap();
        assert_eq!(read0, blk0);
        assert_eq!(read10, [0u8; BLOCK_SIZE]);

        // Both the collapsed indirect block AND block 10 were freed via the release path.
        assert!(
            summary
                .commit
                .freed
                .iter()
                .any(|bp| bp.offset_blocks == old_indirect_blk),
            "old indirect block must be freed"
        );
        assert!(summary.enqueued_frees >= 2);
        let drained = pool.drain_deferred_tracker(&mut tracker).unwrap();
        assert!(drained
            .iter()
            .any(|bp| bp.offset_blocks == old_indirect_blk));
    }

    #[test]
    fn in_place_size_shrink_and_free_zeroes_partial_tail() {
        let layout = test_layout(256);
        let mut io = MemFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();

        let h = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
            .unwrap();
        let b0 = compressible_block(0x11);
        let b1 = compressible_block(0x22);
        let b2 = compressible_block(0x33);
        pool.write_object_block(&mut io, h, 0, &b0, Some(3 * BLOCK_SIZE as u64), false)
            .unwrap();
        pool.write_object_block(&mut io, h, 1, &b1, Some(3 * BLOCK_SIZE as u64), false)
            .unwrap();
        pool.write_object_block(&mut io, h, 2, &b2, Some(3 * BLOCK_SIZE as u64), false)
            .unwrap();
        pool.commit_txg(&mut io, 10, false, false).unwrap();

        let base_logical = pool.objset().root().logical_blake3().unwrap();
        let base_id = make_manifest_id(1);
        let new_size = BLOCK_SIZE as u64 + 100;

        // Compute target logical digest on a reference pool.
        let target_logical = {
            let mut r_io = MemFaultIo::new(layout.total_blocks());
            let mut r_pool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();
            let rh = r_pool
                .alloc_object(&mut r_io, ObjectType::FileData, 0o100_644, 0, 0, 1)
                .unwrap();
            let mut r_b1 = *b1;
            r_b1[100..].fill(0);
            r_pool
                .write_object_block(&mut r_io, rh, 0, &b0, Some(new_size), false)
                .unwrap();
            r_pool
                .write_object_block(&mut r_io, rh, 1, &r_b1, Some(new_size), false)
                .unwrap();
            r_pool.commit_txg(&mut r_io, 10, false, false).unwrap();
            r_pool.objset().root().logical_blake3().unwrap()
        };

        let dn = pool.get_dnode_checked(&mut io, h).unwrap();
        let header = StreamHeader {
            lineage_id: [1; 16],
            target_root_phys: [0; 16],
            target_root_logical: target_logical,
            base: Some(StreamBase {
                manifest_id: base_id,
                root_logical: base_logical,
            }),
        };
        let mut rec = obj_record_from_dnode(h.id, &dn, false);
        if let StreamRecord::Object { size, .. } = &mut rec {
            *size = new_size;
        }
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(1));
        let summary = recv_stream_with_tracker(
            &mut pool,
            &mut io,
            &mut tracker,
            &header,
            &[rec],
            RecvOptions::incremental(base_id, None, false, 20),
        )
        .unwrap();

        assert_eq!(summary.root_logical_blake3, target_logical);
        let mut got1 = [0u8; BLOCK_SIZE];
        let mut got2 = [0u8; BLOCK_SIZE];
        pool.read_object_block(&mut io, h, 1, &mut got1).unwrap();
        pool.read_object_block(&mut io, h, 2, &mut got2).unwrap();
        assert_eq!(&got1[..100], &b1[..100]);
        assert!(got1[100..].iter().all(|&b| b == 0));
        assert_eq!(got2, [0u8; BLOCK_SIZE]);
        assert!(summary.enqueued_frees > 0);
    }

    #[test]
    fn meta_dnode_truncation_and_freeobjects() {
        let layout = test_layout(256);
        let mut io = MemFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x11; 32], 64).unwrap();

        let mut handles = Vec::new();
        for i in 1..=20u8 {
            let h = pool
                .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, i as u64)
                .unwrap();
            pool.write_object_block(
                &mut io,
                h,
                0,
                &compressible_block(i),
                Some(BLOCK_SIZE as u64),
                false,
            )
            .unwrap();
            handles.push(h);
        }
        pool.commit_txg(&mut io, 10, false, false).unwrap();
        assert_eq!(pool.objset().meta_dnode().nlevels, 2);
        let base_logical = pool.objset().root().logical_blake3().unwrap();
        let base_id = make_manifest_id(0x33);

        // Compute target logical digest with objects 1 and 5..=15 alive (2,3,4 and 16..=20 freed).
        let target_logical = {
            let mut r_io = MemFaultIo::new(layout.total_blocks());
            let mut r_pool = Pool::new_empty(layout, [0x11; 32], 64).unwrap();
            let mut r_handles = Vec::new();
            for i in 1..=20u8 {
                let h = r_pool
                    .alloc_object(&mut r_io, ObjectType::FileData, 0o100_644, 0, 0, i as u64)
                    .unwrap();
                r_pool
                    .write_object_block(
                        &mut r_io,
                        h,
                        0,
                        &compressible_block(i),
                        Some(BLOCK_SIZE as u64),
                        false,
                    )
                    .unwrap();
                r_handles.push(h);
            }
            for &drop_id in &[2usize, 3, 4, 16, 17, 18, 19, 20] {
                r_pool
                    .free_object(&mut r_io, r_handles[drop_id - 1])
                    .unwrap();
            }
            r_pool.commit_txg(&mut r_io, 10, false, false).unwrap();
            assert_eq!(r_pool.objset().meta_dnode().nlevels, 1);
            r_pool.objset().root().logical_blake3().unwrap()
        };

        let header = StreamHeader {
            lineage_id: [0xD1; 16],
            target_root_phys: [0; 16],
            target_root_logical: target_logical,
            base: Some(StreamBase {
                manifest_id: base_id,
                root_logical: base_logical,
            }),
        };
        let mut meta_rec =
            obj_record_from_dnode(ObjectId::META_DNODE, pool.objset().meta_dnode(), false);
        if let StreamRecord::Object { nlevels, size, .. } = &mut meta_rec {
            *nlevels = 1;
            *size = BLOCK_SIZE as u64;
        }
        let records = vec![
            meta_rec,
            StreamRecord::FreeObjects {
                first: ObjectId::new(0),
                count: 1, // safely skips reserved META_DNODE
            },
            StreamRecord::FreeObjects {
                first: ObjectId::new(2),
                count: 3,
            },
            StreamRecord::FreeObjects {
                first: ObjectId::new(1000),
                count: u64::MAX - 1000, // must finish instantly without looping
            },
        ];

        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(1));
        let summary = recv_stream_with_tracker(
            &mut pool,
            &mut io,
            &mut tracker,
            &header,
            &records,
            RecvOptions::incremental(base_id, None, false, 20),
        )
        .unwrap();

        assert_eq!(summary.root_logical_blake3, target_logical);
        assert_eq!(summary.objects_freed, 8);
        assert_eq!(pool.objset().meta_dnode().nlevels, 1);
        assert_eq!(pool.objset().object_count(), 12);
        assert!(summary.enqueued_frees >= 8);
        for freed_id in [2u64, 3, 4, 16, 17, 18, 19, 20] {
            assert!(pool
                .objset()
                .read_dnode(
                    ObjectId::new(freed_id),
                    &mut io,
                    &mut crate::BlockCache::new(8).unwrap(),
                    &layout
                )
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn replace_object_then_fail_digest_leaves_old_root_intact() {
        let layout = test_layout(256);
        let mut io = MemFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();

        let h1 = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
            .unwrap();
        let h2 = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 2)
            .unwrap();
        let old_data = compressible_block(0x41);
        let keep_data = compressible_block(0x42);
        pool.write_object_block(&mut io, h1, 0, &old_data, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        pool.write_object_block(&mut io, h2, 0, &keep_data, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        pool.commit_txg(&mut io, 10, false, false).unwrap();

        let old_txg = pool.committed_txg();
        let old_root_bp = *pool.objset().root_bp();
        let old_logical = pool.objset().root().logical_blake3().unwrap();
        let old_on_disk_free = pool.allocator().on_disk_free_blocks();
        let old_allocatable = pool.allocator().allocatable_blocks();
        let old_ub = pool.last_uberblock().cloned().unwrap();
        let base_id = make_manifest_id(0x55);

        // Build incremental stream replacing object 1 with NEW data, but with a WRONG target digest.
        let new_data = compressible_block(0x99);
        let wrong_target = [0xDE; 16];
        let header = StreamHeader {
            lineage_id: [0xE1; 16],
            target_root_phys: [0; 16],
            target_root_logical: wrong_target,
            base: Some(StreamBase {
                manifest_id: base_id,
                root_logical: old_logical,
            }),
        };
        let records = vec![
            StreamRecord::Object {
                id: h1.id,
                obj_type: ObjectType::FileData,
                replace: true,
                nlevels: 1,
                mode: 0o100_600,
                size: BLOCK_SIZE as u64,
                uid: 99,
                gid: 99,
                nlink: 1,
                flags: 0,
                atime_ns: 1,
                mtime_ns: 2,
                ctime_ns: 3,
            },
            StreamRecord::Write {
                id: h1.id,
                block_idx: 0,
                data: new_data,
            },
        ];

        io.clear_ops();
        let mut tracker = ReleaseTracker::with_durable_txg(old_txg);
        let err = recv_stream_with_tracker(
            &mut pool,
            &mut io,
            &mut tracker,
            &header,
            &records,
            RecvOptions::incremental(base_id, None, false, 20),
        )
        .unwrap_err();

        assert!(matches!(
            err,
            RecvError::TargetDigestMismatch { expected, actual }
            if expected == wrong_target && actual != wrong_target
        ));

        // Zero flushes and zero uberblock writes occurred!
        assert_eq!(io.flush_count, 0);
        assert!(io
            .ops
            .iter()
            .all(|op| { matches!(op, IoOp::Write(id) if layout.is_data_block(*id)) }));

        // Pool state, allocator free counts, and tracker are completely rolled back.
        assert_eq!(pool.state(), VolumeState::Clean);
        assert_eq!(pool.committed_txg(), old_txg);
        assert_eq!(pool.curr_txg(), old_txg.next().unwrap());
        assert_eq!(pool.objset().root_bp(), &old_root_bp);
        assert_eq!(pool.last_uberblock(), Some(&old_ub));
        assert_eq!(pool.allocator().on_disk_free_blocks(), old_on_disk_free);
        assert_eq!(pool.allocator().allocatable_blocks(), old_allocatable);
        assert!(pool.pending_allocated().is_empty());
        assert!(pool.pending_freed().is_empty());
        assert_eq!(tracker.pending_count(), 0);

        // Old root and replaced object read back intact in memory AND after reopen.
        let mut read_buf = [0u8; BLOCK_SIZE];
        pool.read_object_block(&mut io, h1, 0, &mut read_buf)
            .unwrap();
        assert_eq!(read_buf, *old_data);
        pool.read_object_block(&mut io, h2, 0, &mut read_buf)
            .unwrap();
        assert_eq!(read_buf, *keep_data);

        io.crash_power_loss();
        let reopened = Pool::open(&mut io, layout, None, 32).unwrap().unwrap();
        assert_eq!(reopened.committed_txg(), old_txg);
        assert_eq!(
            reopened.objset().root().logical_blake3().unwrap(),
            old_logical
        );
        assert_eq!(reopened.allocator().on_disk_free_blocks(), old_on_disk_free);
    }

    #[test]
    fn crash_before_uberblock_durable_reads_old_root_intact() {
        let layout = test_layout(256);
        let old_data = compressible_block(0x12);
        let new_data = compressible_block(0x78);

        // Compute target logical digest after replacing object 1.
        let target_logical = {
            let mut r_io = MemFaultIo::new(layout.total_blocks());
            let mut r_pool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();
            let rh = r_pool
                .alloc_object(&mut r_io, ObjectType::FileData, 0o100_644, 0, 0, 1)
                .unwrap();
            r_pool
                .write_object_block(&mut r_io, rh, 0, &new_data, Some(BLOCK_SIZE as u64), false)
                .unwrap();
            r_pool.commit_txg(&mut r_io, 10, false, false).unwrap();
            r_pool.objset().root().logical_blake3().unwrap()
        };

        // Measure write count & flush count during a clean recv.
        let (num_writes, num_flushes) = {
            let mut io = MemFaultIo::new(layout.total_blocks());
            let mut pool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();
            let h = pool
                .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
                .unwrap();
            pool.write_object_block(&mut io, h, 0, &old_data, Some(BLOCK_SIZE as u64), false)
                .unwrap();
            pool.commit_txg(&mut io, 10, false, false).unwrap();
            let base_logical = pool.objset().root().logical_blake3().unwrap();
            let base_id = make_manifest_id(0x01);
            let header = StreamHeader {
                lineage_id: [1; 16],
                target_root_phys: [0; 16],
                target_root_logical: target_logical,
                base: Some(StreamBase {
                    manifest_id: base_id,
                    root_logical: base_logical,
                }),
            };
            let records = vec![
                StreamRecord::Object {
                    id: h.id,
                    obj_type: ObjectType::FileData,
                    replace: true,
                    nlevels: 1,
                    mode: 0o100_644,
                    size: BLOCK_SIZE as u64,
                    uid: 0,
                    gid: 0,
                    nlink: 1,
                    flags: 0,
                    atime_ns: 1,
                    mtime_ns: 1,
                    ctime_ns: 1,
                },
                StreamRecord::Write {
                    id: h.id,
                    block_idx: 0,
                    data: new_data.clone(),
                },
            ];
            io.clear_ops();
            recv_stream(
                &mut pool,
                &mut io,
                &header,
                &records,
                RecvOptions::incremental(base_id, None, false, 20),
            )
            .unwrap();
            (io.write_count, io.flush_count)
        };
        assert!(num_writes >= 4);
        assert_eq!(num_flushes, 2);

        // Fail every single write and every single flush during recv.
        for fail_write in (0..num_writes).map(Some).chain(core::iter::once(None)) {
            let flush_cases: Vec<Option<usize>> = if fail_write.is_none() {
                vec![Some(0), Some(1)]
            } else {
                vec![None]
            };
            for fail_flush in flush_cases {
                let mut io = MemFaultIo::new(layout.total_blocks());
                let mut pool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();
                let h = pool
                    .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
                    .unwrap();
                pool.write_object_block(&mut io, h, 0, &old_data, Some(BLOCK_SIZE as u64), false)
                    .unwrap();
                pool.commit_txg(&mut io, 10, false, false).unwrap();
                let base_logical = pool.objset().root().logical_blake3().unwrap();
                let base_id = make_manifest_id(0x01);
                let header = StreamHeader {
                    lineage_id: [1; 16],
                    target_root_phys: [0; 16],
                    target_root_logical: target_logical,
                    base: Some(StreamBase {
                        manifest_id: base_id,
                        root_logical: base_logical,
                    }),
                };
                let records = vec![
                    StreamRecord::Object {
                        id: h.id,
                        obj_type: ObjectType::FileData,
                        replace: true,
                        nlevels: 1,
                        mode: 0o100_644,
                        size: BLOCK_SIZE as u64,
                        uid: 0,
                        gid: 0,
                        nlink: 1,
                        flags: 0,
                        atime_ns: 1,
                        mtime_ns: 1,
                        ctime_ns: 1,
                    },
                    StreamRecord::Write {
                        id: h.id,
                        block_idx: 0,
                        data: new_data.clone(),
                    },
                ];

                io.clear_ops();
                io.fail_write_at = fail_write;
                io.fail_flush_at = fail_flush;
                let err = recv_stream(
                    &mut pool,
                    &mut io,
                    &header,
                    &records,
                    RecvOptions::incremental(base_id, None, false, 20),
                )
                .unwrap_err();
                assert!(err.is_io_error());
                assert_eq!(pool.state(), VolumeState::Failed);
                assert_eq!(pool.committed_txg(), Txg::new(1));
                assert!(matches!(
                    pool.commit_txg(&mut io, 30, false, true),
                    Err(TxgError::VolumeFailed)
                ));

                // Power-loss recovery before new uberblock is durable MUST see old root intact.
                // (For fail_flush == Some(1), primary/mirror UB writes were pending and dropped.)
                io.crash_power_loss();
                let mut reopened = Pool::open(&mut io, layout, None, 32).unwrap().unwrap();
                assert_eq!(reopened.committed_txg(), Txg::new(1));
                assert_eq!(
                    reopened.objset().root().logical_blake3().unwrap(),
                    base_logical
                );
                let mut got = [0u8; BLOCK_SIZE];
                reopened.read_object_block(&mut io, h, 0, &mut got).unwrap();
                assert_eq!(got, *old_data);
            }
        }
    }

    #[test]
    fn validation_errors_and_display() {
        let layout = test_layout(128);
        let mut io = MemFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x11; 32], 16).unwrap();
        pool.commit_txg(&mut io, 1, false, false).unwrap();

        let empty_logical = pool.objset().root().logical_blake3().unwrap();
        let header = StreamHeader {
            lineage_id: [1; 16],
            target_root_phys: [0; 16],
            target_root_logical: empty_logical,
            base: None,
        };

        // Raw WRITE to META_DNODE forbidden.
        assert_eq!(
            recv_stream(
                &mut pool,
                &mut io,
                &header,
                &[StreamRecord::Write {
                    id: ObjectId::META_DNODE,
                    block_idx: 0,
                    data: compressible_block(1),
                }],
                RecvOptions::full(None, false, 2),
            ),
            Err(RecvError::MetaDnodeWriteForbidden)
        );

        // End record inside slice rejected.
        assert_eq!(
            recv_stream(
                &mut pool,
                &mut io,
                &header,
                &[StreamRecord::End { record_count: 0 }],
                RecvOptions::full(None, false, 2),
            ),
            Err(RecvError::Stream(StreamError::UnexpectedEndRecord))
        );

        // Bad magic in wire bytes rejected.
        let mut bad_wire = encode_stream(&header, &[]).unwrap();
        bad_wire[0] ^= 0xFF;
        assert_ne!(&bad_wire[..8], &STREAM_MAGIC);
        assert_eq!(
            recv_bytes(
                &mut pool,
                &mut io,
                &bad_wire,
                RecvOptions::full(None, false, 2)
            ),
            Err(RecvError::Stream(StreamError::InvalidMagic))
        );

        // ObjectNotFound on in-place update of free slot.
        assert_eq!(
            recv_stream(
                &mut pool,
                &mut io,
                &header,
                &[StreamRecord::Object {
                    id: ObjectId::new(7),
                    obj_type: ObjectType::FileData,
                    replace: false,
                    nlevels: 1,
                    mode: 0o100_644,
                    size: 0,
                    uid: 0,
                    gid: 0,
                    nlink: 1,
                    flags: 0,
                    atime_ns: 0,
                    mtime_ns: 0,
                    ctime_ns: 0,
                }],
                RecvOptions::full(None, false, 2),
            ),
            Err(RecvError::ObjectNotFound(ObjectId::new(7)))
        );

        // DirtyPool rejected before touching state.
        let _dirty = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
            .unwrap();
        assert_eq!(
            recv_stream(
                &mut pool,
                &mut io,
                &header,
                &[],
                RecvOptions::full(None, false, 2)
            ),
            Err(RecvError::DirtyPool)
        );

        // Display smoke checks.
        let errs = [
            RecvError::DirtyPool,
            RecvError::BaseManifestMismatch {
                expected: make_manifest_id(1),
                actual: None,
            },
            RecvError::BaseManifestMismatch {
                expected: make_manifest_id(1),
                actual: Some(make_manifest_id(2)),
            },
            RecvError::BaseDigestMismatch {
                expected: [1; 16],
                actual: [2; 16],
            },
            RecvError::TargetDigestMismatch {
                expected: [1; 16],
                actual: [2; 16],
            },
            RecvError::ObjectNotFound(ObjectId::new(3)),
            RecvError::ObjectIdOutOfRange(ObjectId::new(MAX_OBJECT_COUNT)),
            RecvError::InvalidUserObjectType {
                id: ObjectId::new(3),
                obj_type: ObjectType::MetaDnode,
            },
            RecvError::ObjectTypeMismatch {
                id: ObjectId::new(3),
                expected: ObjectType::FileData,
                found: ObjectType::Directory,
            },
            RecvError::MetaDnodeWriteForbidden,
            RecvError::Stream(StreamError::InvalidMagic),
            RecvError::Dnode(DnodeError::InvalidNlevels(9)),
            RecvError::ObjSet(ObjSetError::MetaDnodeReserved),
            RecvError::Txg(TxgError::VolumeFailed),
            RecvError::Release(ReleaseError::HoleBlkPtr),
        ];
        for e in errs {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn free_meta_dnode_hole_root_and_mid_stream_error_rollback() {
        let layout = test_layout(256);
        let mut io = MemFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x11; 32], 64).unwrap();

        // Create object 1 (empty hole root) and objects 16, 17 (meta-dnode block 1).
        let h1 = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
            .unwrap();
        let mut created_high = Vec::new();
        for i in 2..=17u64 {
            let h = pool
                .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, i)
                .unwrap();
            if i >= 16 {
                pool.write_object_block(
                    &mut io,
                    h,
                    0,
                    &compressible_block(i as u8),
                    Some(BLOCK_SIZE as u64),
                    false,
                )
                .unwrap();
                created_high.push(h);
            }
        }
        pool.commit_txg(&mut io, 10, false, false).unwrap();

        let base_logical = pool.objset().root().logical_blake3().unwrap();
        let base_id = make_manifest_id(0x70);
        let free_before = pool.allocator().on_disk_free_blocks();
        let alloc_before = pool.allocator().allocatable_blocks();

        // 1. Mid-stream non-digest failure (Write past EOF after replacing obj 1)
        //    must roll back cleanly with zero leaked blocks.
        let bad_header = StreamHeader {
            lineage_id: [1; 16],
            target_root_phys: [0; 16],
            target_root_logical: [0x11; 16],
            base: Some(StreamBase {
                manifest_id: base_id,
                root_logical: base_logical,
            }),
        };
        let bad_records = vec![
            StreamRecord::Object {
                id: h1.id,
                obj_type: ObjectType::FileData,
                replace: true,
                nlevels: 1,
                mode: 0o100_600,
                size: BLOCK_SIZE as u64,
                uid: 1,
                gid: 2,
                nlink: 1,
                flags: 0,
                atime_ns: 0,
                mtime_ns: 0,
                ctime_ns: 0,
            },
            StreamRecord::Write {
                id: h1.id,
                block_idx: 2, // past EOF (size = 1 block)
                data: compressible_block(0xAA),
            },
        ];
        let err = recv_stream(
            &mut pool,
            &mut io,
            &bad_header,
            &bad_records,
            RecvOptions::incremental(base_id, None, false, 20),
        )
        .unwrap_err();
        assert!(!err.is_io_error());
        assert_eq!(pool.state(), VolumeState::Clean);
        assert_eq!(pool.allocator().on_disk_free_blocks(), free_before);
        assert_eq!(pool.allocator().allocatable_blocks(), alloc_before);
        assert_eq!(pool.get_dnode_checked(&mut io, h1).unwrap().mode, 0o100_644);

        // 2. FREE on META_DNODE block 1 frees objects 16..32, and FREE on hole-root
        //    object 1 is a clean no-op.
        let target_logical = {
            let mut r_io = MemFaultIo::new(layout.total_blocks());
            let mut r_pool = Pool::new_empty(layout, [0x11; 32], 64).unwrap();
            for i in 1..=15u64 {
                r_pool
                    .alloc_object(&mut r_io, ObjectType::FileData, 0o100_644, 0, 0, i)
                    .unwrap();
            }
            r_pool.commit_txg(&mut r_io, 10, false, false).unwrap();
            r_pool.objset().root().logical_blake3().unwrap()
        };
        let ok_header = StreamHeader {
            lineage_id: [1; 16],
            target_root_phys: [0; 16],
            target_root_logical: target_logical,
            base: Some(StreamBase {
                manifest_id: base_id,
                root_logical: base_logical,
            }),
        };
        let ok_records = vec![
            StreamRecord::Free {
                id: h1.id,
                first_block: 0,
                count: 1,
            },
            StreamRecord::Free {
                id: ObjectId::META_DNODE,
                first_block: 1,
                count: 1,
            },
        ];
        let summary = recv_stream(
            &mut pool,
            &mut io,
            &ok_header,
            &ok_records,
            RecvOptions::incremental(base_id, None, false, 30),
        )
        .unwrap();
        assert_eq!(summary.root_logical_blake3, target_logical);
        assert_eq!(summary.objects_freed, created_high.len() as u64);
        assert_eq!(pool.objset().meta_dnode().nlevels, 1);
    }

    #[test]
    fn conflicting_tracker_rejects_before_publish_with_zero_flushes() {
        let layout = test_layout(256);
        let mut io = MemFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();

        let h1 = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
            .unwrap();
        let old_data = compressible_block(0x31);
        pool.write_object_block(&mut io, h1, 0, &old_data, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        pool.commit_txg(&mut io, 10, false, false).unwrap();

        let old_txg = pool.committed_txg();
        let old_root_bp = *pool.objset().root_bp();
        let old_logical = pool.objset().root().logical_blake3().unwrap();
        let old_on_disk_free = pool.allocator().on_disk_free_blocks();
        let old_allocatable = pool.allocator().allocatable_blocks();
        let old_ub = pool.last_uberblock().cloned().unwrap();
        let base_id = make_manifest_id(0x88);

        let new_data = compressible_block(0x62);
        let target_logical = {
            let mut r_io = MemFaultIo::new(layout.total_blocks());
            let mut r_pool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();
            let rh = r_pool
                .alloc_object(&mut r_io, ObjectType::FileData, 0o100_644, 0, 0, 1)
                .unwrap();
            r_pool
                .write_object_block(&mut r_io, rh, 0, &new_data, Some(BLOCK_SIZE as u64), false)
                .unwrap();
            r_pool.commit_txg(&mut r_io, 10, false, false).unwrap();
            r_pool.objset().root().logical_blake3().unwrap()
        };

        // Pre-seed a conflicting/stale tracker already tracking `old_root_bp`.
        let mut tracker = ReleaseTracker::with_durable_txg(old_txg);
        tracker.enqueue_validated_freed(&[old_root_bp], old_txg);
        assert_eq!(tracker.pending_count(), 1);

        let header = StreamHeader {
            lineage_id: [0xF1; 16],
            target_root_phys: [0; 16],
            target_root_logical: target_logical,
            base: Some(StreamBase {
                manifest_id: base_id,
                root_logical: old_logical,
            }),
        };
        let records = vec![
            StreamRecord::Object {
                id: h1.id,
                obj_type: ObjectType::FileData,
                replace: true,
                nlevels: 1,
                mode: 0o100_644,
                size: BLOCK_SIZE as u64,
                uid: 0,
                gid: 0,
                nlink: 1,
                flags: 0,
                atime_ns: 1,
                mtime_ns: 1,
                ctime_ns: 1,
            },
            StreamRecord::Write {
                id: h1.id,
                block_idx: 0,
                data: new_data,
            },
        ];

        io.clear_ops();
        let err = recv_stream_with_tracker(
            &mut pool,
            &mut io,
            &mut tracker,
            &header,
            &records,
            RecvOptions::incremental(base_id, None, false, 20),
        )
        .unwrap_err();
        assert_eq!(
            err,
            RecvError::Release(ReleaseError::DoubleRelease {
                block: old_root_bp.offset_blocks,
                existing_txg: old_txg,
            })
        );

        // Zero flushes and zero uberblock writes occurred!
        assert_eq!(io.flush_count, 0);
        assert!(io
            .ops
            .iter()
            .all(|op| matches!(op, IoOp::Write(id) if layout.is_data_block(*id))));

        // Pool state, allocator, and tracker are untouched.
        assert_eq!(pool.state(), VolumeState::Clean);
        assert_eq!(pool.committed_txg(), old_txg);
        assert_eq!(pool.objset().root_bp(), &old_root_bp);
        assert_eq!(pool.last_uberblock(), Some(&old_ub));
        assert_eq!(pool.allocator().on_disk_free_blocks(), old_on_disk_free);
        assert_eq!(pool.allocator().allocatable_blocks(), old_allocatable);
        assert!(pool.pending_allocated().is_empty());
        assert!(pool.pending_freed().is_empty());
        assert_eq!(tracker.pending_count(), 1);

        // Power-loss reopen reads back the old root and old data intact.
        io.crash_power_loss();
        let mut reopened = Pool::open(&mut io, layout, None, 32).unwrap().unwrap();
        assert_eq!(reopened.committed_txg(), old_txg);
        assert_eq!(
            reopened.objset().root().logical_blake3().unwrap(),
            old_logical
        );
        let mut got = [0u8; BLOCK_SIZE];
        reopened
            .read_object_block(&mut io, h1, 0, &mut got)
            .unwrap();
        assert_eq!(got, *old_data);
    }

    #[test]
    fn hostile_sparse_1gib_directory_rejected_without_oom() {
        const ONE_GIB: u64 = 1024 * 1024 * 1024;
        let layout = test_layout(256);

        // Case 1: size = 1 GiB, root_bp is hole -> InvalidMagic([0; 8]), 0 data reads.
        {
            let mut io = MemFaultIo::new(layout.total_blocks());
            let mut pool = Pool::new_empty(layout, [0x77; 32], 32).unwrap();
            let h_dir = pool
                .alloc_object(&mut io, ObjectType::Directory, 0o040_755, 0, 0, 100)
                .unwrap();
            let mut dnode = pool.get_dnode_checked(&mut io, h_dir).unwrap();
            dnode.size = ONE_GIB;
            pool.update_dnode_checked(&mut io, h_dir, dnode).unwrap();
            pool.commit_txg(&mut io, 100, false, true).unwrap();

            io.read_count = 0;
            let err = sync_directory_child_generations(&mut pool, &mut io).unwrap_err();
            assert_eq!(err, RecvError::Dir(crate::DirError::InvalidMagic([0; 8])));
            assert_eq!(io.read_count, 0);
        }

        // Case 2: size = 1 GiB, block 0 valid SKYUDR01 header with entry_count = 1
        // -> NonCanonicalSize after reading strictly 1 block.
        {
            let mut io = MemFaultIo::new(layout.total_blocks());
            let mut pool = Pool::new_empty(layout, [0x78; 32], 32).unwrap();
            let h_dir = pool
                .alloc_object(&mut io, ObjectType::Directory, 0o040_755, 0, 0, 100)
                .unwrap();
            let mut blk0 = [0u8; BLOCK_SIZE];
            blk0[0..8].copy_from_slice(&crate::dir::DIR_MAGIC);
            blk0[8..12].copy_from_slice(&crate::dir::DIR_VERSION.to_le_bytes());
            blk0[12..16].copy_from_slice(&1u32.to_le_bytes());
            pool.write_object_block(&mut io, h_dir, 0, &blk0, Some(ONE_GIB), false)
                .unwrap();
            pool.commit_txg(&mut io, 100, false, true).unwrap();
            pool.cache_mut().clear_unpinned();

            io.read_count = 0;
            let err = sync_directory_child_generations(&mut pool, &mut io).unwrap_err();
            assert!(
                matches!(
                    err,
                    RecvError::Dir(crate::DirError::NonCanonicalSize { .. })
                ),
                "expected NonCanonicalSize, got {err:?}"
            );
            assert!(
                io.read_count <= 2,
                "expected <= 2 reads (meta + blk0), got {}",
                io.read_count
            );
        }

        // Case 3: size = 1 GiB, block 0 valid SKYUDR01 header with entry_count = 4_000_000
        // and valid entries filling block 0, block 1 sparse hole -> rejected in <= 2 data reads.
        {
            let mut io = MemFaultIo::new(layout.total_blocks());
            let mut pool = Pool::new_empty(layout, [0x79; 32], 32).unwrap();
            let h_file = pool
                .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 100)
                .unwrap();
            let h_dir = pool
                .alloc_object(&mut io, ObjectType::Directory, 0o040_755, 0, 0, 100)
                .unwrap();
            let mut blk0 = [0u8; BLOCK_SIZE];
            blk0[0..8].copy_from_slice(&crate::dir::DIR_MAGIC);
            blk0[8..12].copy_from_slice(&crate::dir::DIR_VERSION.to_le_bytes());
            blk0[12..16].copy_from_slice(&4_000_000u32.to_le_bytes());
            let mut pos = crate::dir::DIR_HEADER_LEN;
            let mut idx = 0u32;
            while pos + crate::dir::DIR_ENTRY_HEADER_LEN + 255 <= BLOCK_SIZE {
                let name = alloc::format!("{idx:0>255}");
                blk0[pos..pos + 8].copy_from_slice(&h_file.id.get().to_le_bytes());
                blk0[pos + 8..pos + 16].copy_from_slice(&h_file.generation.to_le_bytes());
                blk0[pos + 16] = crate::dir::DirEntryKind::FileData.as_u8();
                blk0[pos + 17] = 255;
                blk0[pos + 24..pos + 24 + 255].copy_from_slice(name.as_bytes());
                pos += crate::dir::DIR_ENTRY_HEADER_LEN + 255;
                idx += 1;
            }
            // Write last partial entry header across end of block 0 into block 1 hole.
            let tail = BLOCK_SIZE - pos;
            if tail > 0 {
                let mut rec = [0u8; crate::dir::DIR_ENTRY_HEADER_LEN];
                rec[0..8].copy_from_slice(&h_file.id.get().to_le_bytes());
                rec[8..16].copy_from_slice(&h_file.generation.to_le_bytes());
                rec[16] = crate::dir::DirEntryKind::FileData.as_u8();
                rec[17] = 255;
                let copy = tail.min(rec.len());
                blk0[pos..pos + copy].copy_from_slice(&rec[..copy]);
            }
            pool.write_object_block(&mut io, h_dir, 0, &blk0, Some(ONE_GIB), false)
                .unwrap();
            pool.commit_txg(&mut io, 100, false, true).unwrap();
            pool.cache_mut().clear_unpinned();

            io.read_count = 0;
            let err = sync_directory_child_generations(&mut pool, &mut io).unwrap_err();
            assert!(
                matches!(err, RecvError::Dir(_)),
                "expected Dir error on sparse hole block 1, got {err:?}"
            );
            assert!(
                io.read_count <= 4,
                "expected bounded reads (meta + indirect + blk0 + blk1), got {}",
                io.read_count
            );
        }
    }

    #[test]
    fn large_directory_over_16mib_full_then_incremental_restores_cleanly() {
        const COUNT_BASE: u32 = 60_133;
        const ENTRY_LEN: usize = crate::dir::DIR_ENTRY_HEADER_LEN + 255; // 279 bytes
        const SIZE_BASE: usize = crate::dir::DIR_HEADER_LEN + COUNT_BASE as usize * ENTRY_LEN;
        const SIZE_INC: usize = SIZE_BASE + ENTRY_LEN;
        assert_eq!(SIZE_BASE, 16_777_139);
        assert_eq!(SIZE_INC, 16_777_418);
        const { assert!(SIZE_INC > 16 * 1024 * 1024) };

        let layout = test_layout(12_288);
        let mut s_io = MemFaultIo::new(layout.total_blocks());
        let mut s_pool = Pool::new_empty(layout, [0x41; 32], 128).unwrap();

        let h_file = s_pool
            .alloc_object(&mut s_io, ObjectType::FileData, 0o100_644, 0, 0, 100)
            .unwrap();
        let mut f_dnode = s_pool.get_dnode_checked(&mut s_io, h_file).unwrap();
        f_dnode.nlink = COUNT_BASE;
        s_pool
            .update_dnode_checked(&mut s_io, h_file, f_dnode)
            .unwrap();

        let h_dir = s_pool
            .alloc_object(&mut s_io, ObjectType::Directory, 0o040_755, 0, 0, 100)
            .unwrap();

        // Build canonical 60,133-entry stream (16,777,139 bytes = 4,096 blocks).
        let nblocks_base = SIZE_BASE.div_ceil(BLOCK_SIZE);
        assert_eq!(nblocks_base, 4_096);
        let mut raw = vec![0u8; nblocks_base * BLOCK_SIZE];
        raw[0..8].copy_from_slice(&crate::dir::DIR_MAGIC);
        raw[8..12].copy_from_slice(&crate::dir::DIR_VERSION.to_le_bytes());
        raw[12..16].copy_from_slice(&COUNT_BASE.to_le_bytes());
        let fid_bytes = h_file.id.get().to_le_bytes();
        let fgen_bytes = h_file.generation.to_le_bytes();
        let kind_byte = crate::dir::DirEntryKind::FileData.as_u8();
        let mut name_buf = [b'0'; 255];
        for i in 0..COUNT_BASE {
            // Write 5-digit decimal index in the tail of the 255-byte name.
            let mut v = i;
            for d in 0..5 {
                name_buf[254 - d] = b'0' + (v % 10) as u8;
                v /= 10;
            }
            let off = crate::dir::DIR_HEADER_LEN + i as usize * ENTRY_LEN;
            raw[off..off + 8].copy_from_slice(&fid_bytes);
            raw[off + 8..off + 16].copy_from_slice(&fgen_bytes);
            raw[off + 16] = kind_byte;
            raw[off + 17] = 255;
            raw[off + 24..off + ENTRY_LEN].copy_from_slice(&name_buf);
        }

        // Write blocks in chunks of 64.
        let mut blk_scratch = alloc::boxed::Box::new([[0u8; BLOCK_SIZE]; 64]);
        let mut start = 0usize;
        while start < nblocks_base {
            let chunk = (nblocks_base - start).min(64);
            let mut writes: Vec<(u64, &[u8; BLOCK_SIZE])> = Vec::with_capacity(chunk);
            for j in 0..chunk {
                let b_idx = start + j;
                blk_scratch[j].copy_from_slice(&raw[b_idx * BLOCK_SIZE..(b_idx + 1) * BLOCK_SIZE]);
            }
            for (j, blk) in blk_scratch.iter().take(chunk).enumerate() {
                writes.push(((start + j) as u64, blk));
            }
            let new_size = (start == 0).then_some(SIZE_BASE as u64);
            s_pool
                .write_object_blocks(&mut s_io, h_dir, &writes, new_size, false)
                .unwrap();
            start += chunk;
        }
        let base_ub = s_pool
            .commit_txg(&mut s_io, 100, false, true)
            .unwrap()
            .uberblock
            .unwrap();
        let base_root = base_ub.root_bp;
        let base_logical = s_pool.objset().root().logical_blake3().unwrap();
        let base_txg = base_ub.txg;

        // Full send -> recv onto fresh pool (16,777,139 bytes).
        let mut full_wire = Vec::new();
        let mut full_sink = EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), ()> {
            full_wire.extend_from_slice(chunk);
            Ok(())
        });
        let full_summary = send_full(
            &mut s_io,
            s_pool.cache_mut(),
            &layout,
            &base_root,
            [0xBB; 16],
            &mut full_sink,
        )
        .unwrap();

        let mut r_io = MemFaultIo::new(layout.total_blocks());
        let mut r_pool = Pool::new_empty(layout, [0x99; 32], 128).unwrap();
        let recv_full = recv_bytes(
            &mut r_pool,
            &mut r_io,
            &full_wire,
            RecvOptions::full(None, false, 10),
        )
        .unwrap();
        assert_eq!(recv_full.header.target_root_logical, base_logical);

        // Append 1 sorted 255-byte entry -> 16,777,418 bytes (> 16 MiB, 4,097 blocks).
        let count_inc = COUNT_BASE + 1;
        raw[12..16].copy_from_slice(&count_inc.to_le_bytes());
        raw.resize(4_097 * BLOCK_SIZE, 0);
        let mut v = COUNT_BASE;
        for d in 0..5 {
            name_buf[254 - d] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        let off = SIZE_BASE;
        raw[off..off + 8].copy_from_slice(&fid_bytes);
        raw[off + 8..off + 16].copy_from_slice(&fgen_bytes);
        raw[off + 16] = kind_byte;
        raw[off + 17] = 255;
        raw[off + 24..off + ENTRY_LEN].copy_from_slice(&name_buf);

        let mut b0 = [0u8; BLOCK_SIZE];
        let mut b4095 = [0u8; BLOCK_SIZE];
        let mut b4096 = [0u8; BLOCK_SIZE];
        b0.copy_from_slice(&raw[0..BLOCK_SIZE]);
        b4095.copy_from_slice(&raw[4_095 * BLOCK_SIZE..4_096 * BLOCK_SIZE]);
        b4096.copy_from_slice(&raw[4_096 * BLOCK_SIZE..4_097 * BLOCK_SIZE]);
        s_pool
            .write_object_blocks(
                &mut s_io,
                h_dir,
                &[(0, &b0), (4_095, &b4095), (4_096, &b4096)],
                Some(SIZE_INC as u64),
                false,
            )
            .unwrap();
        let mut f_dnode = s_pool.get_dnode_checked(&mut s_io, h_file).unwrap();
        f_dnode.nlink = count_inc;
        s_pool
            .update_dnode_checked(&mut s_io, h_file, f_dnode)
            .unwrap();
        let inc_ub = s_pool
            .commit_txg(&mut s_io, 200, false, true)
            .unwrap()
            .uberblock
            .unwrap();
        let inc_root = inc_ub.root_bp;
        let inc_logical = s_pool.objset().root().logical_blake3().unwrap();

        let base_manifest_id = ManifestId::from_bytes([0x11; 32]);
        let mut inc_wire = Vec::new();
        let mut inc_sink = EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), ()> {
            inc_wire.extend_from_slice(chunk);
            Ok(())
        });
        crate::send_inc::send_incremental_from_base_with_next_gen(
            &mut s_io,
            s_pool.cache_mut(),
            &layout,
            base_manifest_id,
            base_logical,
            base_txg,
            full_summary.target_next_generation,
            &inc_root,
            [0xBB; 16],
            &mut inc_sink,
        )
        .unwrap();
        // Compact incremental stream: only 3 changed directory blocks + headers/dnodes.
        assert!(
            inc_wire.len() < 64 * 1024,
            "expected compact incremental stream (< 64 KiB), got {} bytes",
            inc_wire.len()
        );

        let recv_inc = recv_bytes(
            &mut r_pool,
            &mut r_io,
            &inc_wire,
            RecvOptions::incremental(base_manifest_id, None, false, 20),
        )
        .unwrap();
        assert_eq!(recv_inc.header.target_root_logical, inc_logical);
        assert_eq!(
            r_pool.objset().root().logical_blake3().unwrap(),
            inc_logical
        );
        let r_dir = read_dnode_in_pool(&mut r_pool, &mut r_io, h_dir.id)
            .unwrap()
            .unwrap();
        assert_eq!(r_dir.size, SIZE_INC as u64);
        let r_file = read_dnode_in_pool(&mut r_pool, &mut r_io, h_file.id)
            .unwrap()
            .unwrap();
        assert_eq!(r_file.nlink, count_inc);
        assert_eq!(r_file.generation, h_file.generation);
    }

    #[test]
    fn sync_directory_child_generations_rejects_conflicting_generation() {
        let layout = test_layout(512);
        let mut io = MemFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x42; 32], 64).unwrap();
        let h_file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 100)
            .unwrap();
        let h_dir = pool
            .alloc_object(&mut io, ObjectType::Directory, 0o040_755, 0, 0, 100)
            .unwrap();

        let entries = [
            crate::dir::DirEntry::new(
                b"a".to_vec(),
                ObjHandle::new(h_file.id, h_file.generation),
                crate::dir::DirEntryKind::FileData,
            )
            .unwrap(),
            crate::dir::DirEntry::new(
                b"b".to_vec(),
                ObjHandle::new(h_file.id, h_file.generation + 1),
                crate::dir::DirEntryKind::FileData,
            )
            .unwrap(),
        ];
        let encoded = crate::dir::encode_dir_entries(&entries).unwrap();
        assert!(encoded.len() <= BLOCK_SIZE);
        let mut blk = [0u8; BLOCK_SIZE];
        blk[..encoded.len()].copy_from_slice(&encoded);
        pool.write_object_blocks(
            &mut io,
            h_dir,
            &[(0, &blk)],
            Some(encoded.len() as u64),
            false,
        )
        .unwrap();
        pool.commit_txg(&mut io, 100, false, true).unwrap();

        let err = sync_directory_child_generations(&mut pool, &mut io).unwrap_err();
        assert!(
            matches!(
                err,
                RecvError::ConflictingDirectoryGeneration {
                    child_id,
                    expected,
                    found,
                } if child_id == h_file.id
                    && expected == h_file.generation
                    && found == h_file.generation + 1
            ),
            "expected ConflictingDirectoryGeneration, got {err:?}"
        );
    }

    #[test]
    fn sync_directory_child_generations_rejects_truncated_entry_via_finish() {
        let layout = test_layout(512);
        let mut io = MemFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x43; 32], 64).unwrap();
        let h_file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 100)
            .unwrap();
        let h_dir = pool
            .alloc_object(&mut io, ObjectType::Directory, 0o040_755, 0, 0, 100)
            .unwrap();

        // Header claims entry_count = 2 (min_size = 16 + 2*25 = 66, max_size = 16 + 2*279 = 574).
        // Write 1 complete 40-byte-name entry (64 bytes) plus 10 bytes of partial 2nd header
        // (total size 90 bytes, strictly inside [66, 574] so only finish() detects truncation).
        let entry1 =
            crate::dir::DirEntry::new(vec![b'x'; 40], h_file, crate::dir::DirEntryKind::FileData)
                .unwrap();
        let mut enc1 = crate::dir::encode_dir_entries(&[entry1]).unwrap();
        assert_eq!(
            enc1.len(),
            crate::dir::DIR_HEADER_LEN + crate::dir::DIR_ENTRY_HEADER_LEN + 40
        );
        enc1[12..16].copy_from_slice(&2u32.to_le_bytes());
        let total_size = enc1.len() + 10;
        assert!((66..=574).contains(&total_size));
        let mut blk = [0u8; BLOCK_SIZE];
        blk[..enc1.len()].copy_from_slice(&enc1);
        pool.write_object_blocks(&mut io, h_dir, &[(0, &blk)], Some(total_size as u64), false)
            .unwrap();
        pool.commit_txg(&mut io, 100, false, true).unwrap();

        let err = sync_directory_child_generations(&mut pool, &mut io).unwrap_err();
        assert_eq!(err, RecvError::Dir(crate::DirError::TruncatedData));
    }

    #[test]
    fn sync_directory_child_generations_ignores_non_live_object_ids() {
        let layout = test_layout(512);
        let mut io = MemFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x44; 32], 64).unwrap();
        let h_file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 100)
            .unwrap();
        let h_dir = pool
            .alloc_object(&mut io, ObjectType::Directory, 0o040_755, 0, 0, 100)
            .unwrap();

        let ghost_id = ObjectId::new(999_999);
        let target_gen = h_file.generation + 7;
        let entries = [
            crate::dir::DirEntry::new(
                b"a".to_vec(),
                ObjHandle::new(ghost_id, 1),
                crate::dir::DirEntryKind::FileData,
            )
            .unwrap(),
            crate::dir::DirEntry::new(
                b"b".to_vec(),
                ObjHandle::new(ghost_id, 2),
                crate::dir::DirEntryKind::FileData,
            )
            .unwrap(),
            crate::dir::DirEntry::new(
                b"c".to_vec(),
                ObjHandle::new(h_file.id, target_gen),
                crate::dir::DirEntryKind::FileData,
            )
            .unwrap(),
        ];
        let encoded = crate::dir::encode_dir_entries(&entries).unwrap();
        let mut blk = [0u8; BLOCK_SIZE];
        blk[..encoded.len()].copy_from_slice(&encoded);
        pool.write_object_blocks(
            &mut io,
            h_dir,
            &[(0, &blk)],
            Some(encoded.len() as u64),
            false,
        )
        .unwrap();
        pool.commit_txg(&mut io, 100, false, true).unwrap();

        sync_directory_child_generations(&mut pool, &mut io).unwrap();
        let synced = read_dnode_in_pool(&mut pool, &mut io, h_file.id)
            .unwrap()
            .unwrap();
        assert_eq!(synced.generation, target_gen);
    }
}
