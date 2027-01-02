//! Value-passing [`FsOps`] filesystem interface over a single mounted SnapFS
//! dataset (`docs/skyuos-design.md` §§4, 6.1–6.4, 6.6, 7.1).
//!
//! This module wraps [`Pool`], [`IntentLogWriter`], [`dir`], [`crate::cow`],
//! and [`crate::tree`] into a clean value-passing surface consumed by
//! `linux-abi` (`LX06`) and host tools (`FS28`). [`FsOps::fsync`] coalesces
//! pending dirty writes (targeting 64–256 KiB extents) and metadata mutations
//! into a single sequence-numbered [`IntentLogWriter::append_group`] with one
//! covering `FLUSH`. Oversized records (> half ring) and full-ring conditions
//! force a four-phase `FS11` TXG commit (`tree blocks -> FLUSH -> uberblock ->
//! FLUSH`).
//!
//! ## Caller & Failure Contract
//!
//! - All methods validate object handles against `generation` and reject stale
//!   or freed handles with [`FsError::StaleHandle`] / [`FsError::NotFound`].
//! - Path resolution strictly walks components left-to-right (no lexical `..`
//!   collapsing before lookup), clamps `..` at the dataset root (`/`), rejects
//!   embedded NUL bytes, enforces trailing `/` to mean "must be a directory",
//!   and checks [`MAX_PATH_LEN`] (`4096`) and [`MAX_DIR_NAME_LEN`] (`255`).
//! - Canonical SnapFS directories do not store `"."` or `".."` entries on disk;
//!   [`FsOps::readdir`] returns sorted child entries via [`dir::ReaddirPage`],
//!   and [`FsOps::parent_dir`] finds the directory that `..` means.
//! - Any I/O error during a mutating operation, intent-log append, ring zero,
//!   key rotation, or [`FsOps::fsync`] / [`FsOps::sync`] permanently transitions
//!   the underlying [`Pool`] to [`VolumeState::Failed`]. Subsequent mutations
//!   return [`FsError::VolumeFailed`] until the volume is reopened from disk.
//! - Non-I/O failures (e.g., [`FsError::NoSpace`], [`FsError::AlreadyExists`],
//!   [`FsError::DirectoryNotEmpty`]) roll back same-TXG allocations and pending
//!   intent-log entries, leaving the pool [`VolumeState::Clean`].
//! - [`SnapFs::open`] replays the valid contiguous intent-log prefix via
//!   [`replay_intent_log`] (`FS18`). Use [`SnapFs::open_with_session_key`] (or
//!   call [`SnapFs::rotate_log_key`]) to checkpoint replayed state and commit a
//!   fresh per-session `log_key` before appending new intent-log records (§6.4).
//! - Until `FS12` integrates send holds directly into `SnapFs`,
//!   `auto_drain_deferred_frees` defaults to `true`, draining unprotected
//!   prior-TXG `TxgCommitResult::freed` blocks into `allocatable` immediately
//!   after a durable `commit_txg`. Snapshot-protected blocks
//!   (`birth_txg <= latest_snap_txg`) remain excluded by `FS11`.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::mem::{self, size_of};
use core::ops::Range;

use crate::alloc_tree::AllocError;
use crate::background::BackgroundReads;
use crate::blkptr::BlkPtr;
use crate::block_io::BlockIo;
use crate::checkpoint::{CheckpointAck, CheckpointError, CheckpointStep, DoorbellResult};
use crate::cow::CowError;
use crate::dir::{
    self, DirEntry, DirEntryKind, DirError, DirFailure, ReaddirPage, MAX_DIR_NAME_LEN,
};
use crate::dir_parents::DirParents;
use crate::dnode::{max_blocks_for_nlevels, Dnode, MAX_NLEVELS};
use crate::fsync::{
    coalesce_intent_ops, decode_intent_op, effective_coalesce_max_bytes, encode_intent_op,
    IntentOp, IntentOpCodecError, COALESCE_MAX_EXTENT_BYTES, SYMLINK_OP_HEADER_LEN,
    WRITE_OP_HEADER_LEN,
};
use crate::intent_log::{
    record_len_blocks, AppendOutcome, GroupAppendSummary, IntentLogError, IntentLogWriter,
    LogAppendEntry,
};
use crate::intent_log_replay::{replay_intent_log, ReplayStopReason};
use crate::objset::{ObjHandle, ObjSetError, MAX_OBJECT_COUNT};
use crate::tree::{
    find_tail, missing_blocks, prefetch_object_blocks, read_object_block, TreeError,
    MAX_PREFETCH_BLOCKS,
};
use crate::txg::{Pool, TxgCommitResult, TxgError, VolumeState};
use crate::types::{BlockId, BlockIoError, ObjectId, Txg, BLOCK_SIZE};
use crate::uberblock::{ObjectType, PoolLayout, Uberblock, UberblockError};
use crate::unlinked::UnlinkedObjects;

/// Maximum accepted pathname length in bytes (Linux `PATH_MAX`).
pub const MAX_PATH_LEN: usize = 4096;

/// Most intent-log space, in bytes, that operations queued for the next `fsync`
/// may need before `fsync` switches to a full TXG commit.
///
/// Queued writes hold a copy of their data, so without a limit a program that
/// never calls `fsync` would use up the kernel heap. File data is written to
/// its final blocks straight away, so above this size a commit also writes less
/// than logging the same data a second time.
pub const MAX_PENDING_LOG_BYTES: usize = 1024 * 1024;

/// Heap bytes of uncommitted TXG state at which the next mutation first commits
/// the TXG.
///
/// Every copy-on-write block adds a [`BlkPtr`] to the open TXG and every changed
/// object a [`Dnode`], and only a commit releases them. This bounds both for
/// programs that never call `fsync` or `sync`.
pub const MAX_UNCOMMITTED_TXG_BYTES: usize = 512 * 1024;

/// Most blocks (256 KiB) that [`SnapFs::start_read`] reads for one call.
pub const MAX_BACKGROUND_BLOCKS: usize = 64;

/// Most allocated blocks (8 MiB) that one step of a large delete or truncate frees.
///
/// Each step is a mutation of its own, so [`MAX_UNCOMMITTED_TXG_BYTES`] also
/// bounds the memory needed to free a file of any size.
pub const RECLAIM_STEP_BLOCKS: u64 = 2048;

/// Like [`RECLAIM_STEP_BLOCKS`] (512 KiB), while there is too little heap for larger steps.
const SMALL_RECLAIM_STEP_BLOCKS: u64 = 128;

/// Most blocks (24 MiB) in the list of freed blocks when a file is freed at once,
/// because there is no space for the blocks that a step has to write. A longer
/// list may not fit in the agent kernel's heap.
const MAX_RECLAIM_AT_ONCE_BLOCKS: u64 = 6 * 1024;

/// Blocks (128 KiB) that only deleting and truncating may use, on top of what the
/// next commit needs. Without them a full volume could not be emptied again.
const RESERVED_BLOCKS: i64 = 32;

/// Below this many blocks of headroom, the open TXG is committed as soon as that
/// gives [`MIN_BLOCKS_FOR_COMMIT`] blocks back.
const LOW_SPACE_BLOCKS: i64 = 2 * RESERVED_BLOCKS;

/// Least number of blocks, freed or replaced by the commit, that make a commit
/// worthwhile. Each one replaces about 4 on the way to the changed objects.
const MIN_BLOCKS_FOR_COMMIT: u64 = 12;

/// Least headroom for a step of a large delete or truncate: the indirect blocks
/// above the cut, and what the blocks it frees add to the next commit.
const RECLAIM_STEP_HEADROOM: i64 = 16;

/// Heap that [`SnapFs`] leaves free for small allocations, whatever else it needs.
const HEAP_MARGIN: usize = 128 * 1024;

/// Smallest block that counts as free heap for [`SnapFs`]. Most of its buffers are smaller.
const MIN_HEAP_BLOCK: usize = 64 * 1024;

/// Tells whether the free blocks of the heap of at least `block` bytes have `total` bytes
/// together.
pub type HeapCheck = fn(block: usize, total: usize) -> bool;

/// Maximum symbolic link expansion depth during path traversal (Linux `SYMLOOP_MAX`).
pub const MAX_SYMLINK_DEPTH: usize = 40;

/// Names in the root directory where the kernel shows files of its own instead of those of SnapFS.
/// A symbolic link that leads there is an exit from SnapFS, and so is one that leads on from a
/// directory of SnapFS with such a name. See [`FsOps::find_exit`].
pub const EXIT_NAMES: [&[u8]; 2] = [b"dev", b"proc"];

/// Directory entries that [`FsOps::dir_path`] reads at a time to find a name.
const DIR_PATH_PAGE: usize = 256;

/// Maximum addressable logical file size in bytes (`64 GiB`).
pub const MAX_FILE_SIZE: u64 = (1u64 << (6 * (MAX_NLEVELS - 1) as u32)) * BLOCK_SIZE as u64;

/// Default POSIX mode for a newly formatted root directory (`040755`).
pub const DEFAULT_ROOT_MODE: u32 = 0o040_755;

/// Metadata supplied when creating a new regular file or directory.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CreateAttrs {
    /// POSIX mode bits stored verbatim in the dnode.
    pub mode: u32,
    /// Owner user ID.
    pub uid: u32,
    /// Owner group ID.
    pub gid: u32,
    /// Creation timestamp in nanoseconds (applied to `atime`, `mtime`, `ctime`).
    pub now_ns: u64,
}

impl CreateAttrs {
    /// Constructs a new [`CreateAttrs`] value.
    #[inline]
    pub const fn new(mode: u32, uid: u32, gid: u32, now_ns: u64) -> Self {
        Self {
            mode,
            uid,
            gid,
            now_ns,
        }
    }
}

/// Value-passing file/directory attributes returned by [`FsOps::getattr`] and
/// [`FsOps::setattr`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct FileAttr {
    /// Generation-tagged object handle.
    pub handle: ObjHandle,
    /// On-disk object type (`FileData`, `Directory`, or `Symlink`).
    pub obj_type: ObjectType,
    /// POSIX mode bits.
    pub mode: u32,
    /// Logical byte size.
    pub size: u64,
    /// Owner user ID.
    pub uid: u32,
    /// Owner group ID.
    pub gid: u32,
    /// Hard-link count.
    pub nlink: u32,
    /// Object flags.
    pub flags: u32,
    /// Last access timestamp in nanoseconds.
    pub atime_ns: u64,
    /// Last modification timestamp in nanoseconds.
    pub mtime_ns: u64,
    /// Last metadata change timestamp in nanoseconds.
    pub ctime_ns: u64,
    /// Physical space accounting in 4 KiB blocks.
    pub used_blocks: u64,
}

impl FileAttr {
    /// Builds a [`FileAttr`] snapshot from a live [`Dnode`] and its [`ObjectId`].
    #[inline]
    pub const fn from_dnode(id: ObjectId, dnode: &Dnode) -> Self {
        Self {
            handle: ObjHandle::new(id, dnode.generation),
            obj_type: dnode.obj_type,
            mode: dnode.mode,
            size: dnode.size,
            uid: dnode.uid,
            gid: dnode.gid,
            nlink: dnode.nlink,
            flags: dnode.flags,
            atime_ns: dnode.atime_ns,
            mtime_ns: dnode.mtime_ns,
            ctime_ns: dnode.ctime_ns,
            used_blocks: dnode.used_blocks,
        }
    }
}

/// Partial metadata update accepted by [`FsOps::setattr`].
///
/// Size changes must go through [`FsOps::truncate`] so partial-tail zeroing and
/// CoW block reclamation are always enforced.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SetAttr {
    /// New POSIX mode bits, if updating.
    pub mode: Option<u32>,
    /// New owner user ID, if updating.
    pub uid: Option<u32>,
    /// New owner group ID, if updating.
    pub gid: Option<u32>,
    /// New object flags, if updating.
    pub flags: Option<u32>,
    /// New last-access timestamp (ns), if updating.
    pub atime_ns: Option<u64>,
    /// New last-modification timestamp (ns), if updating.
    pub mtime_ns: Option<u64>,
    /// New last-metadata-change timestamp (ns), if updating.
    pub ctime_ns: Option<u64>,
}

/// Errors returned by [`FsOps`] operations.
///
/// Variants align cleanly with Linux `errno` values (`LX06`):
/// - [`Self::NotFound`] / [`Self::StaleHandle`] → `ENOENT`
/// - [`Self::AlreadyExists`] → `EEXIST`
/// - [`Self::NotDirectory`] → `ENOTDIR`
/// - [`Self::IsDirectory`] → `EISDIR`
/// - [`Self::DirectoryNotEmpty`] → `ENOTEMPTY`
/// - [`Self::InvalidArgument`] → `EINVAL`
/// - [`Self::NameTooLong`] → `ENAMETOOLONG`
/// - [`Self::NoSpace`] → `ENOSPC`
/// - [`Self::VolumeFailed`] / [`Self::Io`] → `EIO`
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum FsError {
    /// Path, entry, or object does not exist (`ENOENT`).
    NotFound,
    /// Target entry already exists (`EEXIST`).
    AlreadyExists,
    /// Expected a directory for traversal, `rmdir`, or directory rename (`ENOTDIR`).
    NotDirectory,
    /// Operation is not valid on a directory (`EISDIR`).
    IsDirectory,
    /// Directories cannot have more than one name (`EPERM`).
    DirectoryLink,
    /// Directory is not empty (`ENOTEMPTY`).
    DirectoryNotEmpty,
    /// Invalid path syntax, NUL byte, non-file target, overflow, or rename cycle (`EINVAL`).
    InvalidArgument,
    /// Path exceeds [`MAX_PATH_LEN`] or a component exceeds [`MAX_DIR_NAME_LEN`] (`ENAMETOOLONG`).
    NameTooLong,
    /// More than [`MAX_SYMLINK_DEPTH`] symbolic links were followed (`ELOOP`).
    TooManySymlinks,
    /// The path leads out of SnapFS. Lookups fail with it only after [`FsOps::report_exits`].
    Exit,
    /// Handle generation does not match the live object slot (`ENOENT` / stale handle).
    StaleHandle,
    /// Pool has insufficient free blocks to complete the operation (`ENOSPC`).
    NoSpace,
    /// Too little of the heap is free for the operation (`ENOMEM`). See
    /// [`SnapFs::set_heap_check`].
    OutOfMemory,
    /// Volume permanently entered [`VolumeState::Failed`] (`EIO`).
    VolumeFailed,
    /// Underlying block device I/O error (`EIO`).
    Io(BlockIoError),
    /// Wrapped [`TxgError`] for lower-level pool/TXG failures.
    Txg(TxgError),
    /// Wrapped [`DirError`] for structural/codec directory errors.
    Dir(DirError),
    /// Wrapped [`ObjSetError`] for lower-level object-set errors.
    ObjSet(ObjSetError),
    /// Wrapped [`TreeError`] for lower-level Merkle tree errors.
    Tree(TreeError),
    /// Wrapped [`CowError`] for lower-level CoW errors.
    Cow(CowError),
    /// Wrapped [`IntentLogError`] for intent-log failures.
    IntentLog(IntentLogError),
    /// Wrapped [`IntentOpCodecError`] for intent-log payload codec errors.
    IntentOpCodec(IntentOpCodecError),
}

impl FsError {
    /// Returns `true` if this error represents an underlying [`BlockIoError`]
    /// or a permanently failed volume.
    pub const fn is_io_error(&self) -> bool {
        match self {
            Self::Io(_) | Self::VolumeFailed => true,
            Self::Txg(err) => err.is_io_error(),
            Self::Dir(err) => dir_error_is_io(err),
            Self::ObjSet(err) => objset_error_is_io(err),
            Self::Tree(TreeError::Io(_)) => true,
            Self::Cow(CowError::Io(_) | CowError::Tree(TreeError::Io(_))) => true,
            Self::IntentLog(err) => intent_log_error_is_io(err),
            _ => false,
        }
    }

    /// Returns `true` if the pool had too few free blocks, including when a
    /// [`TxgError`] wraps that failure.
    pub const fn is_no_space(&self) -> bool {
        match self {
            Self::NoSpace => true,
            Self::Txg(err) => err.is_no_space(),
            _ => false,
        }
    }
}

const fn intent_log_error_is_io(err: &IntentLogError) -> bool {
    match err {
        IntentLogError::Io(_) | IntentLogError::VolumeFailed => true,
        IntentLogError::Txg(txg) => txg.is_io_error(),
        _ => false,
    }
}

const fn objset_error_is_io(err: &ObjSetError) -> bool {
    matches!(
        err,
        ObjSetError::Io(_)
            | ObjSetError::Tree(TreeError::Io(_))
            | ObjSetError::Cow(CowError::Io(_) | CowError::Tree(TreeError::Io(_)))
    )
}

const fn dir_error_is_io(err: &DirError) -> bool {
    match err {
        DirError::Io(_) | DirError::Tree(TreeError::Io(_)) => true,
        DirError::Cow(CowError::Io(_) | CowError::Tree(TreeError::Io(_))) => true,
        DirError::ObjSet(inner) => objset_error_is_io(inner),
        _ => false,
    }
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("no such file or directory"),
            Self::AlreadyExists => f.write_str("file exists"),
            Self::NotDirectory => f.write_str("not a directory"),
            Self::IsDirectory => f.write_str("is a directory"),
            Self::DirectoryLink => f.write_str("hard link not allowed for directory"),
            Self::DirectoryNotEmpty => f.write_str("directory not empty"),
            Self::InvalidArgument => f.write_str("invalid argument"),
            Self::NameTooLong => f.write_str("file name or path too long"),
            Self::TooManySymlinks => f.write_str("too many levels of symbolic links"),
            Self::Exit => f.write_str("a symbolic link leads out of the file system"),
            Self::StaleHandle => f.write_str("stale object handle"),
            Self::NoSpace => f.write_str("no space left on device"),
            Self::OutOfMemory => f.write_str("not enough free heap"),
            Self::VolumeFailed => f.write_str("volume is permanently failed"),
            Self::Io(err) => write!(f, "filesystem I/O error: {err}"),
            Self::Txg(err) => write!(f, "filesystem TXG error: {err}"),
            Self::Dir(err) => write!(f, "filesystem directory error: {err}"),
            Self::ObjSet(err) => write!(f, "filesystem ObjSet error: {err}"),
            Self::Tree(err) => write!(f, "filesystem tree error: {err}"),
            Self::Cow(err) => write!(f, "filesystem CoW error: {err}"),
            Self::IntentLog(err) => write!(f, "filesystem intent-log error: {err}"),
            Self::IntentOpCodec(err) => write!(f, "filesystem intent-op codec error: {err}"),
        }
    }
}

impl core::error::Error for FsError {}

impl From<BlockIoError> for FsError {
    #[inline]
    fn from(err: BlockIoError) -> Self {
        match err {
            BlockIoError::VolumeFailed => Self::VolumeFailed,
            other => Self::Io(other),
        }
    }
}

impl From<ObjSetError> for FsError {
    fn from(err: ObjSetError) -> Self {
        match err {
            ObjSetError::ObjectNotFound(_) => Self::NotFound,
            ObjSetError::StaleGeneration { .. } => Self::StaleHandle,
            ObjSetError::RootDirNotDirectory(_) => Self::NotDirectory,
            ObjSetError::NoSpace => Self::NoSpace,
            ObjSetError::Io(io) => Self::from(io),
            ObjSetError::Tree(TreeError::Io(io)) => Self::from(io),
            ObjSetError::Cow(cow) => Self::from(cow),
            other => Self::ObjSet(other),
        }
    }
}

impl From<TreeError> for FsError {
    fn from(err: TreeError) -> Self {
        match err {
            TreeError::Io(io) => Self::from(io),
            other => Self::Tree(other),
        }
    }
}

impl From<CowError> for FsError {
    fn from(err: CowError) -> Self {
        match err {
            CowError::NoSpace => Self::NoSpace,
            CowError::SizeOutOfRange(_) => Self::InvalidArgument,
            CowError::Io(io) => Self::from(io),
            CowError::Tree(TreeError::Io(io)) => Self::from(io),
            other => Self::Cow(other),
        }
    }
}

impl From<DirError> for FsError {
    fn from(err: DirError) -> Self {
        match err {
            DirError::NotFound => Self::NotFound,
            DirError::AlreadyExists => Self::AlreadyExists,
            DirError::NotDirectory(_) => Self::NotDirectory,
            DirError::IsDirectory(_) => Self::IsDirectory,
            DirError::DirectoryNotEmpty(_) => Self::DirectoryNotEmpty,
            DirError::InvalidName | DirError::InvalidCycle => Self::InvalidArgument,
            DirError::TypeMismatch {
                expected: DirEntryKind::Directory,
                ..
            } => Self::NotDirectory,
            DirError::TypeMismatch {
                found: DirEntryKind::Directory,
                ..
            } => Self::IsDirectory,
            DirError::TypeMismatch { .. } => Self::InvalidArgument,
            DirError::NoSpace => Self::NoSpace,
            DirError::Io(io) => Self::from(io),
            DirError::ObjSet(obj) => Self::from(obj),
            DirError::Tree(tree) => Self::from(tree),
            DirError::Cow(cow) => Self::from(cow),
            other => Self::Dir(other),
        }
    }
}

impl From<TxgError> for FsError {
    fn from(err: TxgError) -> Self {
        match err {
            TxgError::VolumeFailed => Self::VolumeFailed,
            TxgError::Alloc(AllocError::NoSpace { .. }) => Self::NoSpace,
            TxgError::Alloc(AllocError::Io(io)) => Self::from(io),
            TxgError::Uberblock(UberblockError::Io(io)) => Self::from(io),
            TxgError::ObjSet(obj) => Self::from(obj),
            TxgError::Io(io) => Self::from(io),
            TxgError::Tree(tree) => Self::from(tree),
            TxgError::Cow(cow) => Self::from(cow),
            other => Self::Txg(other),
        }
    }
}

impl From<IntentLogError> for FsError {
    fn from(err: IntentLogError) -> Self {
        match err {
            IntentLogError::VolumeFailed => Self::VolumeFailed,
            IntentLogError::Io(io) => Self::from(io),
            IntentLogError::Txg(txg) => Self::from(txg),
            other => Self::IntentLog(other),
        }
    }
}

impl From<IntentOpCodecError> for FsError {
    #[inline]
    fn from(err: IntentOpCodecError) -> Self {
        Self::IntentOpCodec(err)
    }
}

fn map_checkpoint_to_fs_error(err: CheckpointError) -> FsError {
    match err {
        CheckpointError::Txg(txg) => FsError::from(txg),
        CheckpointError::OutOfMemory => FsError::OutOfMemory,
        CheckpointError::IntentLog(log) => FsError::from(log),
        CheckpointError::Hold(crate::holds::HoldError::Release(
            crate::release::ReleaseError::Alloc(AllocError::Io(io)),
        ))
        | CheckpointError::Release(crate::release::ReleaseError::Alloc(AllocError::Io(io))) => {
            FsError::from(io)
        }
        CheckpointError::Hold(crate::holds::HoldError::Release(
            crate::release::ReleaseError::Alloc(AllocError::NoSpace { .. }),
        ))
        | CheckpointError::Release(crate::release::ReleaseError::Alloc(AllocError::NoSpace {
            ..
        })) => FsError::NoSpace,
        CheckpointError::Codec(_)
        | CheckpointError::BlkPtr(_)
        | CheckpointError::NoCommittedUberblock
        | CheckpointError::StepNotAttached
        | CheckpointError::StepAlreadyAttached
        | CheckpointError::RingFull
        | CheckpointError::RingEmpty
        | CheckpointError::RingCorrupt
        | CheckpointError::RingBufferTooSmall { .. }
        | CheckpointError::Hold(_)
        | CheckpointError::Release(_) => FsError::InvalidArgument,
    }
}

struct SplitPath<'a> {
    parent_path: &'a [u8],
    leaf: Option<&'a [u8]>,
    trailing_slash: bool,
}

fn validate_path_bytes(path: &[u8]) -> Result<bool, FsError> {
    if path.is_empty() {
        return Err(FsError::NotFound);
    }
    if path.len() > MAX_PATH_LEN {
        return Err(FsError::NameTooLong);
    }
    if path.contains(&0) {
        return Err(FsError::InvalidArgument);
    }
    Ok(path[path.len() - 1] == b'/')
}

/// Checks a symbolic link target as Linux does: not empty, shorter than
/// [`MAX_PATH_LEN`], and without NUL bytes.
pub(crate) fn validate_symlink_target(target: &[u8]) -> Result<(), FsError> {
    if target.len() == MAX_PATH_LEN {
        return Err(FsError::NameTooLong);
    }
    validate_path_bytes(target).map(|_| ())
}

fn validate_component(name: &[u8]) -> Result<(), FsError> {
    if name.len() > MAX_DIR_NAME_LEN {
        return Err(FsError::NameTooLong);
    }
    dir::validate_entry_name(name).map_err(|_| FsError::InvalidArgument)
}

fn split_parent_and_leaf(path: &[u8]) -> Result<SplitPath<'_>, FsError> {
    let trailing_slash = validate_path_bytes(path)?;
    let mut end = path.len();
    while end > 0 && path[end - 1] == b'/' {
        end -= 1;
    }
    if end == 0 {
        return Ok(SplitPath {
            parent_path: b"/",
            leaf: None,
            trailing_slash: true,
        });
    }
    let trimmed = &path[..end];
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(pos) => {
            let parent_path = if pos == 0 { b"/" } else { &trimmed[..pos] };
            let leaf = &trimmed[pos + 1..];
            if leaf.len() > MAX_DIR_NAME_LEN {
                return Err(FsError::NameTooLong);
            }
            Ok(SplitPath {
                parent_path,
                leaf: Some(leaf),
                trailing_slash,
            })
        }
        None => {
            if trimmed.len() > MAX_DIR_NAME_LEN {
                return Err(FsError::NameTooLong);
            }
            Ok(SplitPath {
                parent_path: b".",
                leaf: Some(trimmed),
                trailing_slash,
            })
        }
    }
}

/// A name in a directory.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FilePlace {
    pub dir: ObjHandle,
    pub name: Vec<u8>,
}

impl FilePlace {
    fn new(dir: ObjHandle, name: &[u8]) -> Self {
        Self {
            dir,
            name: name.to_vec(),
        }
    }
}

/// A change to the names of a file or directory. [`FsOps::take_name_changes`] returns them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameChange {
    /// The new file `file` got its first name.
    Created {
        place: FilePlace,
        file: ObjHandle,
        kind: DirEntryKind,
    },
    /// The file `file` got a further name.
    Linked {
        place: FilePlace,
        file: ObjHandle,
        kind: DirEntryKind,
    },
    /// The name was deleted. A directory is gone then, and other files are if they have no other
    /// name and [`SnapFs::keep_unlinked`] is off.
    Removed {
        place: FilePlace,
        file: ObjHandle,
        kind: DirEntryKind,
    },
    /// The file has the name `to` instead of `from`. The file `replaced` had that name before,
    /// and lost it as in [`Self::Removed`].
    Moved {
        from: FilePlace,
        to: FilePlace,
        file: ObjHandle,
        kind: DirEntryKind,
        replaced: Option<ObjHandle>,
    },
}

/// The end of a path walk.
struct Walk {
    /// The object the path names. Its name is empty if it is `start`.
    target: DirEntry,
    /// The directory that has `target`, unless that is `start`.
    dir: Option<ObjHandle>,
    /// Names of the directories between `start` and `target`.
    parents: Vec<Vec<u8>>,
    start: WalkStart,
}

/// What the names of a [`Walk`] are relative to.
enum WalkStart {
    Root,
    /// The directory this many levels above the base of the walk.
    AboveBase(usize),
}

enum WalkEnd {
    Found(Walk),
    /// The path goes on at this absolute path. A symbolic link led to one of [`EXIT_NAMES`], or
    /// out of a directory below it.
    Exit(Vec<u8>),
}

/// The most directories that a walk goes down from where it started. Only symbolic
/// links can lead further: a path of [`MAX_PATH_LEN`] bytes has no more names.
const MAX_WALK_DEPTH: usize = MAX_PATH_LEN / 2;

/// The names that a walk still has to look up: the unread rest of its path, and of
/// the target of each symbolic link on the way.
///
/// Holds them as text with the position of the next name, because links can lead to
/// each other with some 80,000 names in all.
struct PendingNames(Vec<(Vec<u8>, usize)>);

impl PendingNames {
    /// Puts the names of `path` before the others.
    fn push(&mut self, path: Vec<u8>) {
        self.0.push((path, 0));
        self.skip_slashes();
    }

    /// Removes the next name and returns it.
    fn pop(&mut self) -> Option<Vec<u8>> {
        let (path, start) = self.0.last_mut()?;
        let rest = &path[*start..];
        let len = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
        let name = rest[..len].to_vec();
        *start += len;
        self.skip_slashes();
        Some(name)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Goes on to the start of the next name, and drops the texts without one.
    fn skip_slashes(&mut self) {
        while let Some((path, start)) = self.0.last_mut() {
            if let Some(slashes) = path[*start..].iter().position(|&b| b != b'/') {
                *start += slashes;
                return;
            }
            self.0.pop();
        }
    }
}

fn walk_path<F: FsOps + ?Sized>(
    fs: &mut F,
    base: ObjHandle,
    path: &[u8],
    follow_final: bool,
) -> Result<Walk, FsError> {
    match walk(fs, base, path, follow_final, fs.reports_exits())? {
        WalkEnd::Found(walk) => Ok(walk),
        WalkEnd::Exit(_) => Err(FsError::Exit),
    }
}

/// Returns which of the directories [`EXIT_NAMES`] a walk has come to, which `stack` is about.
fn exit_dir<F: FsOps + ?Sized>(
    fs: &mut F,
    stack: &[DirEntry],
) -> Result<Option<&'static [u8]>, FsError> {
    let root = fs.root();
    match stack {
        [top, dir] if top.handle == root => {
            Ok(EXIT_NAMES.into_iter().find(|name| *name == dir.name))
        }
        [dir] if dir.handle != root => {
            for name in EXIT_NAMES {
                match fs.lookup_at(root, name) {
                    Ok(entry) if entry.handle == dir.handle => return Ok(Some(name)),
                    Ok(_) | Err(FsError::NotFound) => {}
                    Err(err) => return Err(err),
                }
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

fn walk<F: FsOps + ?Sized>(
    fs: &mut F,
    base: ObjHandle,
    path: &[u8],
    follow_final: bool,
    stop_at_exit: bool,
) -> Result<WalkEnd, FsError> {
    let mut trailing_slash = validate_path_bytes(path)?;
    let absolute = path[0] == b'/';
    let root = fs.root();
    let start = if absolute { root } else { base };
    let mut start_is_root = absolute || base.id == root.id;

    let start_attr = fs.getattr(start)?;
    let start_kind =
        DirEntryKind::from_object_type(start_attr.obj_type).ok_or(FsError::InvalidArgument)?;

    let mut stack = vec![DirEntry {
        name: Vec::new(),
        handle: start,
        kind: start_kind,
    }];
    let mut pending = PendingNames(Vec::new());
    pending.push(path.to_vec());
    let mut symlink_depth = 0usize;
    let mut levels_up = 0usize;

    while let Some(comp) = pending.pop() {
        let is_last = pending.is_empty();
        let current_kind = stack.last().map(|e| e.kind).unwrap_or(start_kind);
        if current_kind != DirEntryKind::Directory {
            return Err(FsError::NotDirectory);
        }
        if comp == b"." {
            continue;
        }
        if comp == b".." {
            if stack.len() > 1 {
                stack.pop();
            } else if !start_is_root {
                // Above the directory the walk started from.
                let parent = fs.parent_dir(stack[0].handle)?;
                start_is_root = parent.id == root.id;
                stack[0].handle = parent;
                levels_up += 1;
            }
            continue;
        }
        if comp.len() > MAX_DIR_NAME_LEN {
            return Err(FsError::NameTooLong);
        }
        let parent_handle = stack.last().map(|e| e.handle).unwrap_or(start);
        let left_through = if !stop_at_exit || symlink_depth == 0 {
            None
        } else if parent_handle == root && EXIT_NAMES.contains(&comp.as_slice()) {
            Some(Vec::new())
        } else {
            exit_dir(fs, &stack)?.map(|name| [b"/", name].concat())
        };
        if let Some(mut exit) = left_through {
            exit.push(b'/');
            exit.extend_from_slice(&comp);
            while let Some(name) = pending.pop() {
                exit.push(b'/');
                exit.extend_from_slice(&name);
                if exit.len() > MAX_PATH_LEN {
                    return Err(FsError::NameTooLong);
                }
            }
            if trailing_slash {
                exit.push(b'/');
            }
            return Ok(WalkEnd::Exit(exit));
        }
        let next = fs.lookup_at(parent_handle, &comp)?;
        if next.kind == DirEntryKind::Symlink && (follow_final || !is_last || trailing_slash) {
            symlink_depth += 1;
            if symlink_depth > MAX_SYMLINK_DEPTH {
                return Err(FsError::TooManySymlinks);
            }
            let target = fs.readlink(next.handle)?;
            let target_trailing = validate_path_bytes(&target)?;
            if target[0] == b'/' {
                stack.clear();
                stack.push(DirEntry {
                    name: Vec::new(),
                    handle: root,
                    kind: DirEntryKind::Directory,
                });
                start_is_root = true;
            }
            if is_last && target_trailing {
                trailing_slash = true;
            }
            pending.push(target);
            continue;
        }
        if stack.len() > MAX_WALK_DEPTH {
            return Err(FsError::NameTooLong);
        }
        stack.push(next);
    }

    if stop_at_exit && symlink_depth > 0 {
        if let Some(name) = exit_dir(fs, &stack)? {
            return Ok(WalkEnd::Exit([b"/", name].concat()));
        }
    }
    let target = stack.pop().ok_or(FsError::NotFound)?;
    if trailing_slash && target.kind != DirEntryKind::Directory {
        return Err(FsError::NotDirectory);
    }
    Ok(WalkEnd::Found(Walk {
        target,
        dir: stack.last().map(|e| e.handle),
        parents: stack.into_iter().skip(1).map(|e| e.name).collect(),
        start: if start_is_root {
            WalkStart::Root
        } else {
            WalkStart::AboveBase(levels_up)
        },
    }))
}

/// Value-passing filesystem surface over a single mounted SnapFS dataset.
///
/// Consumed by `linux-abi` (`LX06`) without exposing [`BlockIo`] or internal
/// CoW types. All path-based helpers (`stat_path`, `create_path`, `mkdir_path`,
/// `unlink_path`, `rmdir_path`, `rename_path`) are provided directly on the
/// trait with strict POSIX traversal rules.
pub trait FsOps {
    /// Returns the mounted dataset's root directory handle.
    fn root(&self) -> ObjHandle;

    /// Looks up a single direct child entry named `name` in directory `parent`.
    fn lookup_at(&mut self, parent: ObjHandle, name: &[u8]) -> Result<DirEntry, FsError>;

    /// Resolves `path` from the dataset root directory.
    ///
    /// Handles repeated `/`, `.`, `..` (clamped at `/`), and trailing `/`
    /// (requiring the resolved target to be a directory).
    fn lookup_path(&mut self, path: &[u8]) -> Result<DirEntry, FsError> {
        let root = self.root();
        self.lookup_path_at(root, path)
    }

    /// Resolves `path` starting at `base` (or the dataset root if `path` starts
    /// with `/`), following symbolic links up to [`MAX_SYMLINK_DEPTH`].
    ///
    /// Components are resolved strictly left-to-right. `..` may go above `base`
    /// and stays at `/` once there. Exceeding [`MAX_SYMLINK_DEPTH`] returns
    /// [`FsError::TooManySymlinks`].
    fn lookup_path_at(&mut self, base: ObjHandle, path: &[u8]) -> Result<DirEntry, FsError> {
        Ok(walk_path(self, base, path, true)?.target)
    }

    /// Resolves `path` starting at `base` (or root if leading `/`), following
    /// intermediate symlinks up to [`MAX_SYMLINK_DEPTH`] but NOT following a
    /// final symlink component unless `path` ends with `/`.
    fn lookup_path_at_nofollow(
        &mut self,
        base: ObjHandle,
        path: &[u8],
    ) -> Result<DirEntry, FsError> {
        Ok(walk_path(self, base, path, false)?.target)
    }

    /// Like [`Self::lookup_path_at`], or [`Self::lookup_path_at_nofollow`] if not
    /// `follow_final`, and also returns the directory that has the name of the result.
    ///
    /// That is `None` if the path has no name for the result, such as `.` and `/`. Only a
    /// directory can be found that way, and [`Self::dir_place`] finds its name.
    fn lookup_place_at(
        &mut self,
        base: ObjHandle,
        path: &[u8],
        follow_final: bool,
    ) -> Result<(DirEntry, Option<FilePlace>), FsError> {
        let walk = walk_path(self, base, path, follow_final)?;
        let place = walk.dir.map(|dir| FilePlace::new(dir, &walk.target.name));
        Ok((walk.target, place))
    }

    /// Like [`Self::lookup_path_at`], and also returns the absolute path of the
    /// result, without `.`, `..` or symbolic links. `base_path` is that path for
    /// `base`.
    fn lookup_real_path(
        &mut self,
        base: ObjHandle,
        base_path: &[u8],
        path: &[u8],
    ) -> Result<(DirEntry, Vec<u8>), FsError> {
        let walk = walk_path(self, base, path, true)?;
        let mut names: Vec<&[u8]> = Vec::new();
        if let WalkStart::AboveBase(levels) = walk.start {
            names.extend(base_path.split(|&b| b == b'/').filter(|c| !c.is_empty()));
            names.truncate(names.len().saturating_sub(levels));
        }
        names.extend(walk.parents.iter().map(Vec::as_slice));
        if !walk.target.name.is_empty() {
            names.push(&walk.target.name);
        }
        let mut real = Vec::new();
        for name in &names {
            real.push(b'/');
            real.extend_from_slice(name);
        }
        if real.is_empty() {
            real.push(b'/');
        }
        if real.len() > MAX_PATH_LEN {
            return Err(FsError::NameTooLong);
        }
        Ok((walk.target, real))
    }

    /// Returns `true` if lookups fail with [`FsError::Exit`] at a symbolic link that leads to one
    /// of [`EXIT_NAMES`]. Otherwise they go on with the files that SnapFS has there.
    fn reports_exits(&self) -> bool {
        false
    }

    /// Changes [`Self::reports_exits`], if this file system can.
    fn report_exits(&mut self, _report: bool) {}

    /// Returns where `path` goes on if a symbolic link on it leads to one of [`EXIT_NAMES`]: an
    /// absolute path, which begins there. Follows a link at the end only if `follow_final`.
    fn find_exit(
        &mut self,
        base: ObjHandle,
        path: &[u8],
        follow_final: bool,
    ) -> Result<Option<Vec<u8>>, FsError> {
        Ok(match walk(self, base, path, follow_final, true)? {
            WalkEnd::Found(_) => None,
            WalkEnd::Exit(exit) => Some(exit),
        })
    }

    /// Returns the directory that directory `dir` is in, which is what `..`
    /// means there. The parent of the root directory is the root itself.
    fn parent_dir(&mut self, dir: ObjHandle) -> Result<ObjHandle, FsError>;

    /// Returns the name of directory `dir` and the directory it is in, or `None` for the root
    /// directory. Reads the directory it is in up to that name.
    fn dir_place(&mut self, dir: ObjHandle) -> Result<Option<FilePlace>, FsError> {
        let parent = self.parent_dir(dir)?;
        if parent == dir {
            return Ok(None);
        }
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = self.readdir(parent, cursor.as_deref(), DIR_PATH_PAGE)?;
            if let Some(entry) = page.entries.into_iter().find(|e| e.handle == dir) {
                return Ok(Some(FilePlace {
                    dir: parent,
                    name: entry.name,
                }));
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                return Err(FsError::NotFound);
            }
        }
    }

    /// Returns the absolute path of directory `dir`.
    ///
    /// Reads each directory above `dir` up to its name, so this is for the case
    /// that no path is known or that a directory on it was renamed. A path longer
    /// than [`MAX_PATH_LEN`] gives [`FsError::NameTooLong`].
    fn dir_path(&mut self, dir: ObjHandle) -> Result<Vec<u8>, FsError> {
        let mut names: Vec<Vec<u8>> = Vec::new();
        let mut len = 0;
        let mut child = dir;
        while let Some(place) = self.dir_place(child)? {
            len += 1 + place.name.len();
            if len > MAX_PATH_LEN {
                return Err(FsError::NameTooLong);
            }
            names.push(place.name);
            child = place.dir;
        }
        if names.is_empty() {
            return Ok(vec![b'/']);
        }
        let mut path = Vec::new();
        for name in names.iter().rev() {
            path.push(b'/');
            path.extend_from_slice(name);
        }
        Ok(path)
    }

    /// Reads the raw target bytes of symbolic link `handle`.
    fn readlink(&mut self, handle: ObjHandle) -> Result<Vec<u8>, FsError> {
        let _ = handle;
        Err(FsError::InvalidArgument)
    }

    /// Returns metadata attributes for the live object identified by `handle`.
    fn getattr(&mut self, handle: ObjHandle) -> Result<FileAttr, FsError>;

    /// Updates mutable metadata fields on the live object identified by `handle`.
    fn setattr(&mut self, handle: ObjHandle, attr: SetAttr) -> Result<FileAttr, FsError>;

    /// Reads up to `buf.len()` bytes from regular file `handle` starting at
    /// `offset`, returning the number of bytes copied (`0` at or past EOF).
    fn read(&mut self, handle: ObjHandle, offset: u64, buf: &mut [u8]) -> Result<usize, FsError>;

    /// Says that `len` bytes of a regular file from `offset` on will be read next, so that they can
    /// come from the device together.
    ///
    /// Reports no errors, because the read will.
    fn will_read(&mut self, handle: ObjHandle, offset: u64, len: u64) {
        let _ = (handle, offset, len);
    }

    /// Writes `data` to regular file `handle` starting at `offset` (creating
    /// sparse zeros across any gap past old EOF), returning `data.len()`.
    fn write(
        &mut self,
        handle: ObjHandle,
        offset: u64,
        data: &[u8],
        now_ns: u64,
    ) -> Result<usize, FsError>;

    /// Truncates or extends regular file `handle` to `new_size` bytes.
    ///
    /// Cutting off a large part takes several steps. If one fails, or the machine
    /// stops in between, the file is left with a size between the old and the new.
    fn truncate(&mut self, handle: ObjHandle, new_size: u64, now_ns: u64) -> Result<(), FsError>;

    /// Creates a new regular file named `name` inside directory `parent`.
    fn create(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        meta: CreateAttrs,
    ) -> Result<ObjHandle, FsError>;

    /// Creates a new empty subdirectory named `name` inside directory `parent`.
    fn mkdir(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        meta: CreateAttrs,
    ) -> Result<ObjHandle, FsError>;

    /// Creates a symbolic link named `name` inside directory `parent` that points
    /// to the path `target`, which does not have to exist.
    fn symlink(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        target: &[u8],
        meta: CreateAttrs,
    ) -> Result<ObjHandle, FsError>;

    /// Gives the file or symbolic link `handle` the additional name `name` inside
    /// directory `parent`. Fails with [`FsError::NotFound`] if it has no name left.
    fn link(
        &mut self,
        handle: ObjHandle,
        parent: ObjHandle,
        name: &[u8],
        now_ns: u64,
    ) -> Result<(), FsError>;

    /// Removes a non-directory entry named `name` from `parent`, freeing the
    /// target object when its `nlink` drops to zero.
    fn unlink(&mut self, parent: ObjHandle, name: &[u8], now_ns: u64) -> Result<(), FsError>;

    /// Removes an empty subdirectory named `name` from `parent` and frees it.
    fn rmdir(&mut self, parent: ObjHandle, name: &[u8], now_ns: u64) -> Result<(), FsError>;

    /// Atomically renames `(src_dir, src_name)` to `(dst_dir, dst_name)` with
    /// POSIX replacement semantics.
    fn rename(
        &mut self,
        src_dir: ObjHandle,
        src_name: &[u8],
        dst_dir: ObjHandle,
        dst_name: &[u8],
        now_ns: u64,
    ) -> Result<(), FsError>;

    /// Starts or stops collecting changes for [`Self::take_name_changes`].
    fn collect_name_changes(&mut self, _on: bool) {}

    /// Returns the changes to names since the last time, in order. Someone who collects them has
    /// to call this often enough that there are never many.
    fn take_name_changes(&mut self) -> Vec<NameChange> {
        Vec::new()
    }

    /// Returns up to `max_entries` sorted directory entries strictly after
    /// `cursor` (pass `None` to start from the first entry).
    fn readdir(
        &mut self,
        dir: ObjHandle,
        cursor: Option<&[u8]>,
        max_entries: usize,
    ) -> Result<ReaddirPage, FsError>;

    /// Persists prior mutations durably for `handle` via the intent log
    /// (coalescing extents and appending a contiguous sequence-numbered group),
    /// forcing a four-phase TXG commit when an entry exceeds half the ring,
    /// when the ring is full, or when no session `log_key` is committed yet.
    ///
    /// Returns [`TxgCommitResult`] with `wrote_uberblock == false` when durable
    /// via the intent log (or clean no-op) and `wrote_uberblock == true` when
    /// a TXG commit executed.
    fn fsync(&mut self, handle: ObjHandle, now_ns: u64) -> Result<TxgCommitResult, FsError>;

    /// Commits all pending dataset mutations as a durable TXG (no-op if clean).
    fn sync(&mut self, now_ns: u64) -> Result<TxgCommitResult, FsError>;

    /// Returns how many blocks new data can take before operations fail with
    /// [`FsError::NoSpace`]. Metadata counts too.
    fn free_blocks(&self) -> u64 {
        u64::MAX
    }

    /// Keeps `blocks` free for data that the caller will write later, instead of the
    /// number it gave before. Other operations then fail with [`FsError::NoSpace`]
    /// sooner. Before the caller writes that data, it lowers the number.
    ///
    /// Fails with [`FsError::NoSpace`] if there are not that many, and then the old
    /// number still holds.
    fn hold_space(&mut self, _blocks: u64) -> Result<(), FsError> {
        Ok(())
    }

    /// Like [`Self::hold_space`], but if there are not that many, blocks that become
    /// free later count too.
    fn set_held_space(&mut self, _blocks: u64) {}

    /// Resolves `path` from the dataset root and returns its attributes.
    fn stat_path(&mut self, path: &[u8]) -> Result<FileAttr, FsError> {
        let entry = self.lookup_path(path)?;
        self.getattr(entry.handle)
    }

    /// Creates a new regular file at `path` (resolved from root).
    fn create_path(&mut self, path: &[u8], meta: CreateAttrs) -> Result<ObjHandle, FsError> {
        let split = split_parent_and_leaf(path)?;
        if split.trailing_slash {
            return Err(FsError::IsDirectory);
        }
        let leaf = split.leaf.ok_or(FsError::IsDirectory)?;
        if leaf == b"." || leaf == b".." {
            return Err(FsError::IsDirectory);
        }
        let parent = self.lookup_path(split.parent_path)?;
        if parent.kind != DirEntryKind::Directory {
            return Err(FsError::NotDirectory);
        }
        self.create(parent.handle, leaf, meta)
    }

    /// Creates a new empty directory at `path` (resolved from root).
    fn mkdir_path(&mut self, path: &[u8], meta: CreateAttrs) -> Result<ObjHandle, FsError> {
        let split = split_parent_and_leaf(path)?;
        let leaf = split.leaf.ok_or(FsError::AlreadyExists)?;
        if leaf == b"." || leaf == b".." {
            return Err(FsError::AlreadyExists);
        }
        let parent = self.lookup_path(split.parent_path)?;
        if parent.kind != DirEntryKind::Directory {
            return Err(FsError::NotDirectory);
        }
        self.mkdir(parent.handle, leaf, meta)
    }

    /// Unlinks a non-directory entry at `path` (resolved from root).
    fn unlink_path(&mut self, path: &[u8], now_ns: u64) -> Result<(), FsError> {
        let split = split_parent_and_leaf(path)?;
        let leaf = split.leaf.ok_or(FsError::IsDirectory)?;
        if leaf == b"." || leaf == b".." {
            return Err(FsError::IsDirectory);
        }
        let parent = self.lookup_path(split.parent_path)?;
        if parent.kind != DirEntryKind::Directory {
            return Err(FsError::NotDirectory);
        }
        if split.trailing_slash {
            let entry = self.lookup_at(parent.handle, leaf)?;
            return if entry.kind == DirEntryKind::Directory {
                Err(FsError::IsDirectory)
            } else {
                Err(FsError::NotDirectory)
            };
        }
        self.unlink(parent.handle, leaf, now_ns)
    }

    /// Removes an empty directory at `path` (resolved from root).
    fn rmdir_path(&mut self, path: &[u8], now_ns: u64) -> Result<(), FsError> {
        let split = split_parent_and_leaf(path)?;
        let leaf = split.leaf.ok_or(FsError::InvalidArgument)?;
        if leaf == b"." || leaf == b".." {
            return Err(FsError::InvalidArgument);
        }
        let parent = self.lookup_path(split.parent_path)?;
        if parent.kind != DirEntryKind::Directory {
            return Err(FsError::NotDirectory);
        }
        self.rmdir(parent.handle, leaf, now_ns)
    }

    /// Atomically renames `src_path` to `dst_path` (both resolved from root).
    fn rename_path(
        &mut self,
        src_path: &[u8],
        dst_path: &[u8],
        now_ns: u64,
    ) -> Result<(), FsError> {
        let src_split = split_parent_and_leaf(src_path)?;
        let dst_split = split_parent_and_leaf(dst_path)?;
        let src_leaf = src_split.leaf.ok_or(FsError::InvalidArgument)?;
        let dst_leaf = dst_split.leaf.ok_or(FsError::InvalidArgument)?;
        if src_leaf == b"." || src_leaf == b".." || dst_leaf == b"." || dst_leaf == b".." {
            return Err(FsError::InvalidArgument);
        }
        let src_parent = self.lookup_path(src_split.parent_path)?;
        if src_parent.kind != DirEntryKind::Directory {
            return Err(FsError::NotDirectory);
        }
        let dst_parent = self.lookup_path(dst_split.parent_path)?;
        if dst_parent.kind != DirEntryKind::Directory {
            return Err(FsError::NotDirectory);
        }
        if src_split.trailing_slash || dst_split.trailing_slash {
            let src_entry = self.lookup_at(src_parent.handle, src_leaf)?;
            if src_entry.kind != DirEntryKind::Directory {
                return Err(FsError::NotDirectory);
            }
        }
        self.rename(
            src_parent.handle,
            src_leaf,
            dst_parent.handle,
            dst_leaf,
            now_ns,
        )
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PostDirStep {
    CommitDeltas,
    TouchParent,
    TouchDst,
    FreeRemoved,
}

/// Mounted single-dataset SnapFS instance implementing [`FsOps`] over a
/// [`Pool`], [`IntentLogWriter`], and [`BlockIo`] device `D`.
pub struct SnapFs<D: BlockIo> {
    pool: Pool,
    io: D,
    writer: IntentLogWriter,
    root_handle: ObjHandle,
    try_lz4: bool,
    auto_drain_deferred_frees: bool,
    coalesce_max_bytes: usize,
    pending_log_ops: Vec<IntentOp>,
    /// Intent-log bytes `pending_log_ops` would need, before coalescing.
    pending_log_bytes: usize,
    /// `true` when a mutation in the open TXG is in neither the intent log nor
    /// `pending_log_ops`, so only a full TXG commit can make it durable.
    needs_txg_commit: bool,
    /// `true` when `pool.is_dirty()` reflects only mutations already durable in
    /// the intent log (so a repeated clean `fsync` is a zero-I/O no-op).
    log_covers_dirty: bool,
    last_fsync_summary: Option<GroupAppendSummary>,
    last_replay_stop_reason: Option<ReplayStopReason>,
    checkpoint_step: Option<CheckpointStep>,
    /// `true` when a [`CheckpointStep`] outside this instance may have active
    /// holds, so that draining freed blocks could recycle one they still need.
    /// Has no effect while a step is attached, as that is then the only one.
    external_holds: bool,
    pending_revokes: Vec<hv_abi::snap_ctrl::SnapRevoke>,
    /// Live objects with `nlink == 0`, which [`Self::reap_unlinked`] frees.
    unlinked: UnlinkedObjects,
    /// See [`Self::can_reap_again`].
    reap_waits_for_heap: bool,
    /// See [`Self::keep_unlinked`].
    keep_unlinked: bool,
    reports_exits: bool,
    /// Blocks that only the caller of [`FsOps::hold_space`] may use up.
    held_blocks: u64,
    dir_parents: DirParents,
    /// See [`FsOps::take_name_changes`]. `None` while no one wants them.
    name_changes: Option<Vec<NameChange>>,
    /// See [`Self::set_heap_check`].
    heap_has_room: HeapCheck,
    /// See [`Self::start_read`].
    background: BackgroundReads,
    #[cfg(test)]
    inject_post_dir_fault: Option<(PostDirStep, FsError)>,
}

impl<D: BlockIo> fmt::Debug for SnapFs<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapFs")
            .field("pool", &self.pool)
            .field("writer", &self.writer)
            .field("root_handle", &self.root_handle)
            .field("try_lz4", &self.try_lz4)
            .field("auto_drain_deferred_frees", &self.auto_drain_deferred_frees)
            .field("coalesce_max_bytes", &self.coalesce_max_bytes)
            .field("pending_log_ops_len", &self.pending_log_ops.len())
            .field("pending_log_bytes", &self.pending_log_bytes)
            .field("needs_txg_commit", &self.needs_txg_commit)
            .field("log_covers_dirty", &self.log_covers_dirty)
            .field("external_holds", &self.external_holds)
            .field("last_replay_stop_reason", &self.last_replay_stop_reason)
            .finish()
    }
}

impl<D: BlockIo> SnapFs<D> {
    /// Formats a new empty SnapFS dataset over `io`, allocates its root
    /// directory (`nlink = 2`, mode [`DEFAULT_ROOT_MODE`]), zeroes and flushes
    /// the intent-log ring, and durably commits TXG 1 with non-zero `log_key`.
    pub fn format(
        mut io: D,
        layout: PoolLayout,
        log_key: [u8; 32],
        cache_capacity: usize,
        now_ns: u64,
        try_lz4: bool,
    ) -> Result<Self, FsError> {
        let mut pool = Pool::new_empty(layout, log_key, cache_capacity)?;
        let root_handle = pool.alloc_object(
            &mut io,
            ObjectType::Directory,
            DEFAULT_ROOT_MODE,
            0,
            0,
            now_ns,
        )?;
        let mut root_dnode = pool.get_dnode_checked(&mut io, root_handle)?;
        root_dnode.nlink = 2;
        pool.update_dnode(&mut io, root_handle, root_dnode)?;
        pool.set_root_dir(&mut io, root_handle)?;
        let mut writer = IntentLogWriter::new(layout, 0, 0)?;
        writer.rotate_and_commit_log_key(&mut pool, &mut io, log_key, now_ns, try_lz4)?;
        Ok(Self {
            pool,
            io,
            writer,
            root_handle,
            try_lz4,
            auto_drain_deferred_frees: true,
            coalesce_max_bytes: COALESCE_MAX_EXTENT_BYTES,
            pending_log_ops: Vec::new(),
            pending_log_bytes: 0,
            needs_txg_commit: false,
            log_covers_dirty: false,
            last_fsync_summary: None,
            last_replay_stop_reason: None,
            checkpoint_step: None,
            external_holds: false,
            pending_revokes: Vec::new(),
            unlinked: UnlinkedObjects::default(),
            keep_unlinked: false,
            reports_exits: false,
            held_blocks: 0,
            dir_parents: DirParents::default(),
            name_changes: None,
            heap_has_room: |_, _| true,
            reap_waits_for_heap: false,
            background: BackgroundReads::default(),
            #[cfg(test)]
            inject_post_dir_fault: None,
        })
    }

    /// Opens an existing SnapFS dataset from the newest valid uberblock and
    /// replays the valid contiguous intent-log prefix via
    /// [`replay_intent_log`] (`FS18`).
    ///
    /// Returns `Ok(None)` when no valid uberblock exists and `min_txg` permits
    /// it. Rejects datasets whose `root_dir_id` is unset or does not refer to a
    /// live directory.
    ///
    /// Per §6.4, the session `log_key` is **not** marked committed on `open`:
    /// reads immediately observe all replayed operations, and subsequent
    /// `fsync` calls force a full TXG commit until [`Self::rotate_log_key`]
    /// commits a fresh session key (or use [`Self::open_with_session_key`]).
    pub fn open(
        mut io: D,
        layout: PoolLayout,
        min_txg: Option<Txg>,
        cache_capacity: usize,
        try_lz4: bool,
    ) -> Result<Option<Self>, FsError> {
        let Some(mut pool) = Pool::open(&mut io, layout, min_txg, cache_capacity)? else {
            return Ok(None);
        };
        let root_id = pool.objset().root_dir_id();
        if root_id.is_meta_dnode() {
            return Err(FsError::NotDirectory);
        }
        let root_dnode = pool.read_dnode_unchecked(&mut io, root_id)?;
        if root_dnode.is_free() {
            return Err(FsError::NotFound);
        }
        if root_dnode.obj_type != ObjectType::Directory {
            return Err(FsError::NotDirectory);
        }
        let root_handle = ObjHandle::new(root_id, root_dnode.generation);
        let ub = pool
            .last_uberblock()
            .cloned()
            .ok_or(FsError::InvalidArgument)?;
        let replay = replay_intent_log(&mut io, &layout, &ub)?;
        let stop_reason = replay.stop_reason;
        let had_records = !replay.is_empty();
        let writer = replay.into_writer(layout)?;

        let mut fs = Self {
            pool,
            io,
            writer,
            root_handle,
            try_lz4,
            auto_drain_deferred_frees: true,
            coalesce_max_bytes: COALESCE_MAX_EXTENT_BYTES,
            pending_log_ops: Vec::new(),
            pending_log_bytes: 0,
            needs_txg_commit: false,
            log_covers_dirty: had_records,
            last_fsync_summary: None,
            last_replay_stop_reason: Some(stop_reason),
            checkpoint_step: None,
            external_holds: false,
            pending_revokes: Vec::new(),
            unlinked: UnlinkedObjects::default(),
            keep_unlinked: false,
            reports_exits: false,
            held_blocks: 0,
            dir_parents: DirParents::default(),
            name_changes: None,
            heap_has_room: |_, _| true,
            reap_waits_for_heap: false,
            background: BackgroundReads::default(),
            #[cfg(test)]
            inject_post_dir_fault: None,
        };
        fs.unlinked.extend(fs.pool.find_unlinked(&mut fs.io)?);
        for rec in &replay.records {
            let op = decode_intent_op(rec.kind, &rec.payload)?;
            fs.apply_replayed_op(op)?;
        }
        Ok(Some(fs))
    }

    /// Opens an existing SnapFS dataset, replays valid intent-log records via
    /// [`Self::open`], checkpoints any replayed state into a durable TXG, and
    /// zeroes/flushes the ring before committing a fresh per-session
    /// `session_log_key` (§6.4).
    pub fn open_with_session_key(
        io: D,
        layout: PoolLayout,
        min_txg: Option<Txg>,
        session_log_key: [u8; 32],
        cache_capacity: usize,
        try_lz4: bool,
        now_ns: u64,
    ) -> Result<Option<Self>, FsError> {
        let Some(mut fs) = Self::open(io, layout, min_txg, cache_capacity, try_lz4)? else {
            return Ok(None);
        };
        fs.recover_unlinked(now_ns)?;
        fs.rotate_log_key(session_log_key, now_ns)?;
        Ok(Some(fs))
    }

    /// Checkpoints any pending or uncheckpointed intent-log records into a
    /// durable TXG, zeroes and flushes the free ring, and commits `new_key` in
    /// the uberblock to enable intent-log appends for this session (§6.4).
    pub fn rotate_log_key(&mut self, new_key: [u8; 32], now_ns: u64) -> Result<Uberblock, FsError> {
        self.pool.ensure_clean().map_err(FsError::from)?;
        if !self.pending_log_ops.is_empty()
            || self.writer.has_uncheckpointed_records()
            || self.pool.is_dirty()
        {
            self.checkpoint_and_sync(now_ns, false)?;
        }
        let ub = self
            .writer
            .rotate_and_commit_log_key(&mut self.pool, &mut self.io, new_key, now_ns, self.try_lz4)
            .map_err(|e| self.latch_if_intent_io(e))?;
        Ok(ub)
    }

    /// Returns the underlying pool's current health state.
    #[inline]
    pub const fn volume_state(&self) -> VolumeState {
        self.pool.state()
    }

    /// Returns an immutable reference to the [`IntentLogWriter`].
    #[inline]
    pub const fn log_writer(&self) -> &IntentLogWriter {
        &self.writer
    }

    /// Returns the configured maximum coalesced write extent in bytes
    /// (default [`COALESCE_MAX_EXTENT_BYTES`], 256 KiB).
    #[inline]
    pub const fn coalesce_max_bytes(&self) -> usize {
        self.coalesce_max_bytes
    }

    /// Sets the target upper bound for coalesced write extents in bytes.
    #[inline]
    pub fn set_coalesce_max_bytes(&mut self, max_bytes: usize) {
        self.coalesce_max_bytes = max_bytes.max(1);
    }

    /// Returns the number of operations queued for the next intent-log `fsync`.
    ///
    /// Zero does not mean the filesystem is clean: operations are not queued
    /// without a committed session key or past [`MAX_PENDING_LOG_BYTES`], and
    /// the next `fsync` then commits the TXG instead.
    #[inline]
    pub fn pending_log_ops_len(&self) -> usize {
        self.pending_log_ops.len()
    }

    /// Returns the [`GroupAppendSummary`] from the most recent intent-log
    /// `fsync` append, if any.
    #[inline]
    pub const fn last_fsync_summary(&self) -> Option<&GroupAppendSummary> {
        self.last_fsync_summary.as_ref()
    }

    /// Returns the [`ReplayStopReason`] recorded by [`Self::open`], if opened
    /// from disk.
    #[inline]
    pub const fn last_replay_stop_reason(&self) -> Option<ReplayStopReason> {
        self.last_replay_stop_reason
    }

    /// Returns whether `fsync`/`sync` automatically drain unprotected
    /// prior-TXG `TxgCommitResult::freed` blocks back into `allocatable`.
    #[inline]
    pub const fn auto_drain_deferred_frees(&self) -> bool {
        self.auto_drain_deferred_frees
    }

    /// Configures automatic deferred-free draining after durable commits.
    ///
    /// `FS12` callers managing send holds should disable this and route
    /// `TxgCommitResult::freed` through `release(bp, freeing_txg)`. Without an
    /// attached [`CheckpointStep`] they must then also call `fsync` or `sync`
    /// often enough to bound the open TXG, because
    /// [`MAX_UNCOMMITTED_TXG_BYTES`] no longer commits it for them.
    ///
    /// Enabling it also states that no [`CheckpointStep`] outside this instance
    /// has active holds, so mutations may commit an oversized TXG again.
    #[inline]
    pub fn set_auto_drain_deferred_frees(&mut self, enabled: bool) {
        self.auto_drain_deferred_frees = enabled;
        if enabled {
            self.external_holds = false;
        }
    }

    /// Returns whether LZ4 compression is attempted for new data blocks.
    #[inline]
    pub const fn try_lz4(&self) -> bool {
        self.try_lz4
    }

    /// Updates whether LZ4 compression is attempted for new data blocks.
    #[inline]
    pub fn set_try_lz4(&mut self, try_lz4: bool) {
        self.try_lz4 = try_lz4;
    }

    /// Sets how this instance finds out how much of the heap is free. Without it, there is
    /// always room.
    ///
    /// A failed allocation would stop the agent kernel. An operation therefore checks that there
    /// is room for what it may need, and for the next TXG commit after it. If there isn't, it
    /// first commits the open TXG, which releases most of what this instance holds, and then
    /// fails with [`FsError::OutOfMemory`].
    pub fn set_heap_check(&mut self, check: HeapCheck) {
        self.heap_has_room = check;
    }

    /// Returns what the next TXG commit needs of the heap: the largest block, and everything
    /// together. This is an upper bound.
    pub fn commit_heap(&self) -> (usize, usize) {
        let state = self.pool.uncommitted_bytes();
        // A commit copies the lists of free extents, and merges the freed blocks into them.
        let extents = self.pool.allocator().on_disk_free_extents().len();
        let block = state.max(32 * extents).max(MIN_HEAP_BLOCK);
        (block, 2 * state + 96 * extents + MIN_HEAP_BLOCK)
    }

    /// Returns about how much of the heap [`Self::release_heap`] would release.
    pub fn releasable_heap(&self) -> usize {
        self.pool.uncommitted_bytes() + self.pending_log_bytes
    }

    /// Commits the open TXG to release heap. Does nothing if there is no room for the commit, or
    /// if [`Self::caller_routes_frees`].
    pub fn release_heap(&mut self, now_ns: u64) -> Result<(), FsError> {
        if !self.pending_log_ops.is_empty() {
            self.drop_log_queue();
        }
        if self.pool.uncommitted_bytes() == 0 || self.caller_routes_frees() {
            return Ok(());
        }
        match self.checkpoint_and_sync(now_ns, false) {
            Err(err) if !err.is_no_space() && err != FsError::OutOfMemory => Err(err),
            _ => Ok(()),
        }
    }

    /// Returns an immutable reference to the underlying [`Pool`].
    #[inline]
    pub const fn pool(&self) -> &Pool {
        &self.pool
    }

    /// Returns a mutable reference to the underlying [`Pool`].
    #[inline]
    pub fn pool_mut(&mut self) -> &mut Pool {
        &mut self.pool
    }

    /// Returns an immutable reference to the underlying [`BlockIo`] device.
    #[inline]
    pub const fn io(&self) -> &D {
        &self.io
    }

    /// Returns a mutable reference to the underlying [`BlockIo`] device.
    #[inline]
    pub fn io_mut(&mut self) -> &mut D {
        &mut self.io
    }

    /// Consumes this [`SnapFs`] and returns its `(Pool, BlockIo)` parts.
    #[inline]
    pub fn into_parts(self) -> (Pool, D) {
        (self.pool, self.io)
    }

    /// Attaches a [`CheckpointStep`] so non-doorbell commits (`fsync`, `sync`,
    /// mutations that commit an oversized TXG, and the checkpoint commit
    /// preceding `rotate_log_key`) route freed blocks through active send holds
    /// and enforce `hold_reserve_blocks` instead of auto-draining, and mutating
    /// `FsOps` calls reclaim holds on `NoSpace` (§6.3 step 4).
    ///
    /// Note: `IntentLogWriter::rotate_and_commit_log_key` commits its new
    /// session key directly through `pool.commit_txg` (it does not route freed
    /// metadata blocks through the attached step).
    ///
    /// Freed blocks are checked against the attached step only, so no other step
    /// may have active holds. A caller that used an external step with
    /// [`Self::checkpoint_for_send_with_step`] must attach that same step.
    pub fn attach_checkpoint_step(&mut self, step: CheckpointStep) {
        self.checkpoint_step = Some(step);
    }

    /// Detaches and returns the attached [`CheckpointStep`], if any.
    ///
    /// **Caution:** Detaching while active holds or deferred frees remain
    /// leaves those blocks in `on_disk_free \ allocatable` until remount unless
    /// released first via [`CheckpointStep::drop_all_on_restart`] (or until the
    /// returned step is re-attached / drained).
    ///
    /// If the step has active holds, mutations stop committing an oversized TXG,
    /// as described for [`Self::checkpoint_for_send_with_step`].
    pub fn detach_checkpoint_step(&mut self) -> Option<CheckpointStep> {
        let step = self.checkpoint_step.take()?;
        self.external_holds = !step.holds().is_empty();
        Some(step)
    }

    /// Returns an immutable reference to the attached [`CheckpointStep`], if any.
    #[inline]
    pub const fn checkpoint_step(&self) -> Option<&CheckpointStep> {
        self.checkpoint_step.as_ref()
    }

    /// Drains any [`hv_abi::snap_ctrl::SnapRevoke`] notices emitted by
    /// non-doorbell commits (`fsync`, `sync`), write-path `NoSpace` reclaim, or
    /// failed commit retries after hold revocation.
    pub fn take_pending_revokes(&mut self) -> Vec<hv_abi::snap_ctrl::SnapRevoke> {
        let mut out = core::mem::take(&mut self.pending_revokes);
        if let Some(step) = self.checkpoint_step.as_mut() {
            out.extend(step.take_pending_revokes());
        }
        out
    }

    /// Runs the intent-log-aware checkpoint commit for Partition-0 streaming
    /// (`FS22` / §6.3) using the attached [`CheckpointStep`].
    ///
    /// Executes `IntentLogWriter::prepare_checkpoint` -> pre-validated TXG
    /// commit (looping `NoSpace` reclaim across active holds until commit
    /// succeeds or holds are exhausted) -> `IntentLogWriter::confirm_checkpoint`
    /// -> hold placement + `SnapAck` encoding -> free routing &
    /// `hold_reserve_blocks` enforcement, and clears `pending_log_ops` /
    /// `log_covers_dirty`.
    pub fn checkpoint_for_send(
        &mut self,
        now_ns: u64,
        force: bool,
    ) -> Result<CheckpointAck, CheckpointError> {
        let mut step = self
            .checkpoint_step
            .take()
            .ok_or(CheckpointError::StepNotAttached)?;
        let res = self.checkpoint_with(&mut step, now_ns, force);
        self.checkpoint_step = Some(step);
        res
    }

    /// Runs [`Self::checkpoint_for_send`] with an externally owned
    /// [`CheckpointStep`].
    ///
    /// Fails with [`CheckpointError::StepAlreadyAttached`], without committing or
    /// placing a hold, while a step is attached. Later commits would route freed
    /// blocks through that one only and could reuse blocks that `step` holds.
    ///
    /// **Caveat:** Until `step` is attached via [`Self::attach_checkpoint_step`],
    /// subsequent non-doorbell commits (`fsync`, `sync`) still obey
    /// `auto_drain_deferred_frees` and will not route frees into `step`.
    ///
    /// Mutations never make such a commit on their own while `step` may have
    /// active holds: once this has placed one, they stop committing an oversized
    /// TXG until the step is attached or
    /// [`Self::set_auto_drain_deferred_frees`] turns draining back on. Until
    /// then the open TXG grows with every change.
    pub fn checkpoint_for_send_with_step(
        &mut self,
        step: &mut CheckpointStep,
        now_ns: u64,
        force: bool,
    ) -> Result<CheckpointAck, CheckpointError> {
        if self.checkpoint_step.is_some() {
            return Err(CheckpointError::StepAlreadyAttached);
        }
        let res = self.checkpoint_with(step, now_ns, force);
        self.external_holds |= !step.holds().is_empty();
        res
    }

    fn checkpoint_with(
        &mut self,
        step: &mut CheckpointStep,
        now_ns: u64,
        force: bool,
    ) -> Result<CheckpointAck, CheckpointError> {
        if self.pool.state() == VolumeState::Failed {
            return Err(CheckpointError::Txg(TxgError::VolumeFailed));
        }
        if step.should_skip_before_commit(&self.pool, force)? {
            let ack = hv_abi::snap_ctrl::SnapAck::skipped(*step.lineage_id());
            let wire = ack.encode()?;
            return Ok(CheckpointAck::Skipped { ack, wire });
        }
        if self.make_room_for_commit().is_err() {
            return Err(CheckpointError::OutOfMemory);
        }
        if let Err(err) = self.writer.prepare_checkpoint(&mut self.pool) {
            if matches!(err, IntentLogError::Io(_) | IntentLogError::VolumeFailed) {
                self.pool.fail_volume();
            }
            return Err(CheckpointError::IntentLog(err));
        }
        let ack =
            step.commit_and_hold(&mut self.pool, &mut self.io, now_ns, self.try_lz4, force)?;
        if let CheckpointAck::Committed { ref commit, .. } = ack {
            if commit.wrote_uberblock {
                if let Some(ref ub) = commit.uberblock {
                    if let Err(err) = self.writer.confirm_checkpoint(ub) {
                        if matches!(err, IntentLogError::Io(_) | IntentLogError::VolumeFailed) {
                            self.pool.fail_volume();
                        }
                        return Err(CheckpointError::IntentLog(err));
                    }
                }
                self.clear_pending_log();
                self.log_covers_dirty = false;
            }
        }
        Ok(ack)
    }

    /// Drains all pending `SnapRelease` entries from a **private copy** of
    /// `SNAP_CTRL_P2G_DATA` first, then calls [`Self::checkpoint_for_send`]
    /// only when `checkpoint_tick` is `true` (§6.3 step 2).
    pub fn handle_snap_doorbell(
        &mut self,
        p2g_data: &[u8],
        p2g_head: u32,
        p2g_tail: &mut u32,
        checkpoint_tick: bool,
        now_ns: u64,
        force: bool,
    ) -> Result<DoorbellResult, CheckpointError> {
        let mut step = self
            .checkpoint_step
            .take()
            .ok_or(CheckpointError::StepNotAttached)?;
        let res = (|| {
            let (releases, decode_errors) =
                step.drain_p2g_releases(&mut self.pool, p2g_data, p2g_head, p2g_tail)?;
            let ack = if checkpoint_tick {
                Some(self.checkpoint_with(&mut step, now_ns, force)?)
            } else {
                None
            };
            Ok(DoorbellResult {
                releases,
                decode_errors,
                ack,
            })
        })();
        self.checkpoint_step = Some(step);
        res
    }

    #[inline]
    fn latch_if_io(&mut self, err: FsError) -> FsError {
        if err.is_io_error() {
            self.pool.fail_volume();
        }
        err
    }

    #[inline]
    fn latch_if_intent_io(&mut self, err: IntentLogError) -> FsError {
        let fs_err = FsError::from(err);
        self.latch_if_io(fs_err)
    }

    /// Fails unless the heap has room for `bytes` in blocks of up to `block` bytes, and for the
    /// next TXG commit after that.
    fn check_heap(&self, block: usize, bytes: usize) -> Result<(), FsError> {
        let (commit_block, commit_bytes) = self.commit_heap();
        let total = commit_bytes + bytes + HEAP_MARGIN;
        if (self.heap_has_room)(commit_block.max(block), total) {
            Ok(())
        } else {
            Err(FsError::OutOfMemory)
        }
    }

    /// Fails unless the heap has room for the next TXG commit. The queue for `fsync` makes way
    /// for it, as the commit replaces it.
    fn make_room_for_commit(&mut self) -> Result<(), FsError> {
        let (block, bytes) = self.commit_heap();
        if !(self.heap_has_room)(block, bytes) && !self.pending_log_ops.is_empty() {
            self.drop_log_queue();
        }
        if (self.heap_has_room)(block, bytes) {
            Ok(())
        } else {
            Err(FsError::OutOfMemory)
        }
    }

    /// Checks that the heap has room for a mutation that frees up to `freed_blocks` blocks.
    fn check_heap_for_mutation(&self, freed_blocks: u64) -> Result<(), FsError> {
        // A list that grows is copied to one of twice the size.
        let lists = self.pool.uncommitted_bytes() + freed_blocks as usize * size_of::<BlkPtr>();
        let block = (2 * lists).min(MAX_UNCOMMITTED_TXG_BYTES);
        // It also takes a copy of the lists of free extents, to undo a mutation that fails.
        let extents = self.pool.allocator().on_disk_free_extents().len();
        self.check_heap(block, 2 * block + 64 * extents + MIN_HEAP_BLOCK)
    }

    /// Checks that the heap has room to change all of `dirs` in one mutation.
    fn check_heap_to_change_dirs(&mut self, dirs: &[ObjHandle]) -> Result<(), FsError> {
        let mut size = 0;
        for &dir in dirs {
            // One entry can come in addition.
            size += self.read_checked_mut(dir)?.size as usize + dir::MAX_DIR_ENTRY_LEN;
        }
        // The old and the new contents are in memory, in one block each.
        self.check_heap(size, 2 * size)
    }

    /// Queues a completed mutation for the next `fsync`. `data_len` is what it
    /// needs in the log besides metadata, that is, file data or a link target.
    ///
    /// Without a committed session key, or once the queue would need more than
    /// [`MAX_PENDING_LOG_BYTES`] of log or too much of the heap, drops the queue
    /// without building `op` and leaves durability to a full TXG commit. Later
    /// operations are not queued either until that commit, because logging them
    /// alone would lose the dropped ones.
    fn record_intent_op(&mut self, data_len: usize, op: impl FnOnce() -> IntentOp) {
        self.log_covers_dirty = false;
        if !self.needs_txg_commit && self.writer.is_key_committed() {
            // Other metadata always fits in one block, names included.
            let bytes = record_len_blocks(WRITE_OP_HEADER_LEN.saturating_add(data_len))
                .ok()
                .and_then(|blocks| (blocks as usize).checked_mul(BLOCK_SIZE))
                .and_then(|len| len.checked_add(self.pending_log_bytes))
                .filter(|&total| total <= MAX_PENDING_LOG_BYTES)
                // `fsync` makes two more copies.
                .filter(|&total| self.check_heap(total, data_len + 2 * total).is_ok());
            if let Some(bytes) = bytes {
                self.pending_log_ops.push(op());
                self.pending_log_bytes = bytes;
                return;
            }
        }
        self.drop_log_queue();
    }

    /// Empties the `fsync` queue, and leaves durability to a full TXG commit.
    fn drop_log_queue(&mut self) {
        self.clear_pending_log();
        self.needs_txg_commit = true;
    }

    /// Empties the `fsync` queue once its operations are durable or a TXG commit
    /// has been made responsible for them.
    #[inline]
    fn clear_pending_log(&mut self) {
        self.pending_log_ops.clear();
        self.pending_log_bytes = 0;
        self.needs_txg_commit = false;
    }

    /// Returns `true` if the caller routes [`TxgCommitResult::freed`] itself or has
    /// holds in its own [`CheckpointStep`]. Mutations then make no commit of their
    /// own, because they have no result to hand the freed blocks back in.
    fn caller_routes_frees(&self) -> bool {
        self.checkpoint_step.is_none() && (self.external_holds || !self.auto_drain_deferred_frees)
    }

    /// Commits the open TXG if it holds `limit` bytes of uncommitted state or more,
    /// or if free space is low and the commit gives some back. Does nothing if
    /// [`Self::caller_routes_frees`].
    ///
    /// Having no space or no heap for the commit is not an error here: the TXG stays
    /// open, and `fsync` or `sync` reports it. Every other error is returned.
    fn commit_oversized_txg(&mut self, now_ns: u64, limit: usize) -> Result<(), FsError> {
        if self.caller_routes_frees() {
            return Ok(());
        }
        let given_back = self.pool.pending_freed().len() as u64 + self.pool.objset().flush_blocks();
        let is_low = given_back >= MIN_BLOCKS_FOR_COMMIT && self.pool.headroom() < LOW_SPACE_BLOCKS;
        if !is_low && self.pool.uncommitted_bytes() < limit {
            return Ok(());
        }
        match self.checkpoint_and_sync(now_ns, false) {
            Err(err) if !err.is_no_space() && err != FsError::OutOfMemory => Err(err),
            _ => Ok(()),
        }
    }

    /// Returns how many blocks the next step of freeing `handle` may free, after
    /// committing the open TXG early if the object needs more than one step. All
    /// that a step frees goes into one list, which must not grow as far as the
    /// lists for other mutations do together.
    ///
    /// A step also writes a few blocks. Where there may be no space for them, a
    /// file that is not too large is freed at once, which takes none.
    fn prepare_shrink(&mut self, handle: ObjHandle, now_ns: u64) -> Result<u64, FsError> {
        let used_blocks = self.read_checked_mut(handle)?.used_blocks;
        if self.caller_routes_frees() {
            return Ok(RECLAIM_STEP_BLOCKS);
        }
        let first_step = used_blocks.min(RECLAIM_STEP_BLOCKS);
        if self.check_heap_for_mutation(first_step).is_err() {
            self.release_heap(now_ns)?;
            if self.check_heap_for_mutation(first_step).is_err() {
                self.check_heap_for_mutation(used_blocks.min(SMALL_RECLAIM_STEP_BLOCKS))?;
                return Ok(SMALL_RECLAIM_STEP_BLOCKS);
            }
        }
        if used_blocks <= RECLAIM_STEP_BLOCKS {
            return Ok(RECLAIM_STEP_BLOCKS);
        }
        let limit = MAX_UNCOMMITTED_TXG_BYTES / 2;
        self.commit_oversized_txg(now_ns, limit)?;
        if self.pool.uncommitted_bytes() >= limit {
            return Err(FsError::NoSpace);
        }
        let freed = used_blocks + self.pool.pending_freed().len() as u64;
        if freed <= MAX_RECLAIM_AT_ONCE_BLOCKS && self.pool.headroom() < RECLAIM_STEP_HEADROOM {
            self.check_heap_for_mutation(freed)?;
            return Ok(used_blocks);
        }
        Ok(RECLAIM_STEP_BLOCKS)
    }

    /// Returns the size to cut `dnode` to in the next step towards `new_size`, so
    /// that the step frees no more than about `max_blocks`.
    fn shrink_step(
        &mut self,
        dnode: &Dnode,
        new_size: u64,
        max_blocks: u64,
    ) -> Result<u64, FsError> {
        if dnode.used_blocks <= max_blocks || new_size >= dnode.size {
            return Ok(new_size);
        }
        let (_objset, cache, layout) = self.pool.split_dir_read();
        let tail = find_tail(&mut self.io, cache, layout, dnode, max_blocks)
            .map_err(|e| self.latch_if_io(FsError::from(e)))?;
        Ok(new_size.max(tail * BLOCK_SIZE as u64))
    }

    /// Executes a mutating filesystem operation transactionally against a
    /// pre-operation [`Pool`] snapshot. Callers queue the matching [`IntentOp`]
    /// with [`Self::record_intent_op`] only after this succeeds.
    ///
    /// On [`FsError::NoSpace`] while a [`CheckpointStep`] with active holds is
    /// attached, rolls back the failed attempt, reclaims holds oldest-to-newest
    /// with `SnapRevokeReason::AllocatorPressure` (buffering notices in
    /// `pending_revokes`), and retries in a bounded loop (§6.3 step 4).
    ///
    /// Any non-I/O error restores `objset`, `allocator`, `pending_allocated`,
    /// `pending_freed`, and `metadata_dirty` atomically so no partial namespace
    /// or allocation mutation can leak into a later `fsync`. Any I/O error
    /// permanently latches [`VolumeState::Failed`].
    ///
    /// An oversized open TXG is committed first, so memory use stays bounded
    /// without an `fsync`. So is any TXG if there is too little heap for the
    /// operation, which then fails with [`FsError::OutOfMemory`] if that was not enough.
    ///
    /// An operation that uses space fails with [`FsError::NoSpace`] rather than
    /// leave less than `least_headroom` for others, or 0 if it unlinks an object
    /// whose blocks will be freed. It must not be negative: if there was no space
    /// for the next commit, which gives freed blocks back, the volume would be stuck.
    fn run_atomic<T>(
        &mut self,
        now_ns: u64,
        least_headroom: i64,
        mut f: impl FnMut(&mut Self) -> Result<T, FsError>,
    ) -> Result<T, FsError> {
        self.ensure_mut_clean()?;
        self.commit_oversized_txg(now_ns, MAX_UNCOMMITTED_TXG_BYTES)?;
        let mut can_release_heap = true;
        if self.check_heap_for_mutation(0).is_err() {
            can_release_heap = false;
            self.release_heap(now_ns)?;
            self.check_heap_for_mutation(0)?;
        }
        loop {
            let snap = self.pool.txn_snapshot();
            self.unlinked.start_changes();
            let before = self.pool.headroom();
            let held = self.held_blocks;
            let result = f(self).and_then(|val| {
                let least = if self.unlinked.has_new() || least_headroom == 0 {
                    0
                } else {
                    least_headroom.saturating_add_unsigned(held)
                };
                let after = self.pool.headroom();
                if after < before && after < least {
                    return Err(FsError::NoSpace);
                }
                Ok(val)
            });
            match result {
                Ok(val) => return Ok(val),
                Err(err) => {
                    if err.is_io_error() {
                        self.pool.fail_volume();
                        return Err(err);
                    }
                    self.pool.restore_txn_snapshot(snap);
                    self.unlinked.undo_changes();
                    if err == FsError::OutOfMemory && can_release_heap {
                        can_release_heap = false;
                        self.release_heap(now_ns)?;
                        continue;
                    }
                    if err == FsError::NoSpace
                        && self
                            .checkpoint_step
                            .as_ref()
                            .is_some_and(|s| !s.holds().is_empty())
                    {
                        let mut step = self.checkpoint_step.take().expect("checked Some");
                        let reclaim_res = step.reclaim_for_no_space(&mut self.pool);
                        self.checkpoint_step = Some(step);
                        match reclaim_res {
                            Ok(newly_revoked) if !newly_revoked.is_empty() => {
                                self.pending_revokes.extend(newly_revoked);
                                continue;
                            }
                            Ok(_) => return Err(err),
                            Err(reclaim_err) => {
                                let fs_err = map_checkpoint_to_fs_error(reclaim_err);
                                return Err(self.latch_if_io(fs_err));
                            }
                        }
                    }
                    return Err(err);
                }
            }
        }
    }

    #[cfg(test)]
    #[inline]
    fn check_post_dir_fault(&mut self, step: PostDirStep) -> Result<(), FsError> {
        if matches!(self.inject_post_dir_fault, Some((target, _)) if target == step) {
            if let Some((_, err)) = self.inject_post_dir_fault.take() {
                return Err(err);
            }
        }
        Ok(())
    }

    #[cfg(not(test))]
    #[inline]
    fn check_post_dir_fault(&mut self, _step: PostDirStep) -> Result<(), FsError> {
        Ok(())
    }

    fn commit_dir_deltas(
        &mut self,
        allocated: Vec<BlkPtr>,
        freed: Vec<BlkPtr>,
    ) -> Result<(), FsError> {
        self.check_post_dir_fault(PostDirStep::CommitDeltas)?;
        self.pool
            .record_cow_deltas(allocated, freed)
            .map_err(|e| self.latch_if_io(FsError::from(e)))
    }

    #[inline]
    fn map_dir_failure(&mut self, failure: DirFailure) -> FsError {
        let err = FsError::from(failure.error);
        self.latch_if_io(err)
    }

    fn ensure_mut_clean(&self) -> Result<(), FsError> {
        self.pool.ensure_clean().map_err(FsError::from)?;
        self.pool.ensure_txg_writable().map_err(FsError::from)?;
        Ok(())
    }

    fn read_checked(&mut self, handle: ObjHandle) -> Result<Dnode, FsError> {
        self.pool
            .get_dnode_checked(&mut self.io, handle)
            .map_err(FsError::from)
    }

    fn read_checked_mut(&mut self, handle: ObjHandle) -> Result<Dnode, FsError> {
        self.pool
            .get_dnode_checked(&mut self.io, handle)
            .map_err(|e| self.latch_if_io(FsError::from(e)))
    }

    fn read_block_raw(
        &mut self,
        dnode: &Dnode,
        block_idx: u64,
        out: &mut [u8; BLOCK_SIZE],
    ) -> Result<(), FsError> {
        let (_objset, cache, layout) = self.pool.split_dir_read();
        read_object_block(&mut self.io, cache, layout, dnode, block_idx, out).map_err(FsError::from)
    }

    /// Starts to read the blocks that [`FsOps::read`] of this part of a file needs, in the
    /// background. Takes just the first [`MAX_BACKGROUND_BLOCKS`] of them.
    ///
    /// Returns the blocks that are being read now. Once [`Self::finish_reads`] has returned all of
    /// them, this call may find the next ones, because only an indirect block says where others
    /// are. If it returns none, the read has nothing to wait for, or the device can't do that in
    /// the background, or the heap is nearly full. Each caller that waits needs memory for that.
    pub fn start_read(&mut self, handle: ObjHandle, offset: u64, len: u64) -> Vec<BlockId> {
        let Ok(dnode) = self.read_checked(handle) else {
            return Vec::new();
        };
        if dnode.obj_type != ObjectType::FileData || self.check_heap(0, HEAP_MARGIN).is_err() {
            return Vec::new();
        }
        let (_objset, cache, layout) = self.pool.split_dir_read();
        let first = offset / BLOCK_SIZE as u64;
        let end = (offset.saturating_add(len).min(dnode.size)).div_ceil(BLOCK_SIZE as u64);
        let limit = MAX_BACKGROUND_BLOCKS.min(cache.capacity().div_ceil(4)) as u64;
        let blocks = first..end.min(first.saturating_add(limit));
        // If the device is that fast, go on with the next level of the tree at once.
        for _ in 0..dnode.nlevels {
            self.background.finish(&mut self.io, cache);
            let Ok(missing) = missing_blocks(cache, layout, &dnode, blocks.clone()) else {
                break;
            };
            let mut reading = self.background.start(&mut self.io, &missing);
            if reading.is_empty() {
                break;
            }
            self.background.finish(&mut self.io, cache);
            reading.retain(|&block| self.background.is_reading(block));
            if !reading.is_empty() {
                return reading;
            }
        }
        Vec::new()
    }

    /// Takes what the device has read because of [`Self::start_read`], and returns which blocks
    /// that were, also those that it could not read.
    pub fn finish_reads(&mut self) -> Vec<BlockId> {
        let (_objset, cache, _layout) = self.pool.split_dir_read();
        self.background.finish(&mut self.io, cache);
        self.background.take_finished()
    }

    /// Asks the device for an event when it has read more blocks for [`Self::start_read`]. Returns
    /// `true` if it has already, so that there may be no event.
    pub fn watch_reads(&mut self) -> bool {
        self.background.watch(&mut self.io)
    }

    /// Like [`prefetch_object_blocks`]. Does nothing if the heap is nearly full, because the read
    /// needs less memory without that.
    fn prefetch(&mut self, dnode: &Dnode, blocks: Range<u64>) -> u64 {
        let bytes = MAX_PREFETCH_BLOCKS * BLOCK_SIZE;
        if self.check_heap(bytes, bytes + HEAP_MARGIN).is_err() {
            return blocks.end;
        }
        let (_objset, cache, layout) = self.pool.split_dir_read();
        prefetch_object_blocks(&mut self.io, cache, layout, dnode, blocks)
    }

    fn touch_dir_timestamps(
        &mut self,
        handle: ObjHandle,
        nlink_delta: i32,
        now_ns: u64,
    ) -> Result<(), FsError> {
        let mut dnode = self.read_checked_mut(handle)?;
        if nlink_delta > 0 {
            dnode.nlink = dnode.nlink.saturating_add(nlink_delta as u32);
        } else if nlink_delta < 0 {
            dnode.nlink = dnode.nlink.saturating_sub(nlink_delta.unsigned_abs());
        }
        dnode.mtime_ns = now_ns;
        dnode.ctime_ns = now_ns;
        self.pool
            .update_dnode(&mut self.io, handle, dnode)
            .map_err(|e| self.latch_if_io(FsError::from(e)))
    }

    fn create_entry_inner(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        kind: DirEntryKind,
        meta: CreateAttrs,
        expected_handle: Option<ObjHandle>,
    ) -> Result<ObjHandle, FsError> {
        validate_component(name)?;

        let parent_dnode = self.read_checked_mut(parent)?;
        if parent_dnode.obj_type != ObjectType::Directory {
            return Err(FsError::NotDirectory);
        }
        self.check_heap_to_change_dirs(&[parent])?;

        // Check existence before allocating so EEXIST never wastes an object ID
        // or advances `next_generation`.
        let existing = {
            let (objset, cache, layout) = self.pool.split_dir_read();
            dir::lookup(objset, parent, name, &mut self.io, cache, layout)
        }
        .map_err(|e| self.latch_if_io(FsError::from(e)))?;
        if existing.is_some() {
            return Err(FsError::AlreadyExists);
        }

        let target = match expected_handle {
            None => self
                .pool
                .alloc_object(
                    &mut self.io,
                    kind.to_object_type(),
                    meta.mode,
                    meta.uid,
                    meta.gid,
                    meta.now_ns,
                )
                .map_err(|e| self.latch_if_io(FsError::from(e)))?,
            Some(expected) => {
                // The slot was free when this was logged, so an unlinked object
                // still in it had been freed by then.
                if let Some(old) = self.unlinked.in_slot(expected.id) {
                    self.free_unlinked(old)?;
                }
                self.pool
                    .alloc_object_at(
                        &mut self.io,
                        expected,
                        kind.to_object_type(),
                        meta.mode,
                        meta.uid,
                        meta.gid,
                        meta.now_ns,
                    )
                    .map_err(|e| {
                        let fs_err = FsError::from(e);
                        if fs_err.is_io_error() {
                            self.latch_if_io(fs_err)
                        } else {
                            FsError::InvalidArgument
                        }
                    })?
            }
        };

        if kind == DirEntryKind::Directory {
            let mut dir_dnode = self.read_checked_mut(target)?;
            dir_dnode.nlink = 2;
            self.pool
                .update_dnode(&mut self.io, target, dir_dnode)
                .map_err(|e| self.latch_if_io(FsError::from(e)))?;
        }

        let dir_res = {
            let try_lz4 = self.try_lz4;
            let (objset, mut ctx) = self.pool.split_cow_mut(&mut self.io, try_lz4);
            dir::create(objset, parent, name, target, kind, &mut ctx)
        };
        let commit = match dir_res {
            Ok(c) => c,
            Err(failure) => return Err(self.map_dir_failure(failure)),
        };

        self.commit_dir_deltas(commit.allocated, commit.freed)?;
        self.check_post_dir_fault(PostDirStep::TouchParent)?;
        let nlink_delta = if kind == DirEntryKind::Directory {
            1
        } else {
            0
        };
        self.touch_dir_timestamps(parent, nlink_delta, meta.now_ns)?;
        Ok(target)
    }

    fn create_entry_object(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        kind: DirEntryKind,
        meta: CreateAttrs,
    ) -> Result<ObjHandle, FsError> {
        let target = self.run_atomic(meta.now_ns, RESERVED_BLOCKS, |this| {
            this.create_entry_inner(parent, name, kind, meta, None)
        })?;
        self.record_intent_op(0, || IntentOp::Create {
            parent,
            name: name.to_vec(),
            is_dir: kind == DirEntryKind::Directory,
            meta,
            expected_handle: target,
        });
        self.note_name_change(|| NameChange::Created {
            place: FilePlace::new(parent, name),
            file: target,
            kind,
        });
        Ok(target)
    }

    fn symlink_inner(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        target: &[u8],
        meta: CreateAttrs,
        expected_handle: Option<ObjHandle>,
    ) -> Result<ObjHandle, FsError> {
        validate_symlink_target(target)?;
        let kind = DirEntryKind::Symlink;
        let handle = self.create_entry_inner(parent, name, kind, meta, expected_handle)?;
        let mut block = Box::new([0u8; BLOCK_SIZE]);
        block[..target.len()].copy_from_slice(target);
        let size = Some(target.len() as u64);
        self.pool
            .write_object_block(&mut self.io, handle, 0, &block, size, self.try_lz4)
            .map_err(|e| self.latch_if_io(FsError::from(e)))?;
        Ok(handle)
    }

    fn link_inner(
        &mut self,
        handle: ObjHandle,
        parent: ObjHandle,
        name: &[u8],
        now_ns: u64,
    ) -> Result<DirEntryKind, FsError> {
        validate_component(name)?;
        let mut dnode = self.read_checked_mut(handle)?;
        let kind =
            DirEntryKind::from_object_type(dnode.obj_type).ok_or(FsError::InvalidArgument)?;
        let refused = match kind {
            DirEntryKind::Directory => Some(FsError::DirectoryLink),
            _ if dnode.nlink == 0 => Some(FsError::NotFound),
            _ => None,
        };
        if let Some(err) = refused {
            // A name that is taken comes first, as on Linux.
            return Err(match self.lookup_at(parent, name) {
                Ok(_) => FsError::AlreadyExists,
                Err(FsError::NotFound) => err,
                Err(lookup_err) => lookup_err,
            });
        }
        self.check_heap_to_change_dirs(&[parent])?;
        let dir_res = {
            let try_lz4 = self.try_lz4;
            let (objset, mut ctx) = self.pool.split_cow_mut(&mut self.io, try_lz4);
            dir::create(objset, parent, name, handle, kind, &mut ctx)
        };
        let commit = match dir_res {
            Ok(c) => c,
            Err(failure) => return Err(self.map_dir_failure(failure)),
        };
        self.commit_dir_deltas(commit.allocated, commit.freed)?;
        self.check_post_dir_fault(PostDirStep::TouchParent)?;
        self.touch_dir_timestamps(parent, 0, now_ns)?;

        dnode.nlink = dnode.nlink.checked_add(1).ok_or(FsError::InvalidArgument)?;
        dnode.ctime_ns = now_ns;
        self.pool
            .update_dnode(&mut self.io, handle, dnode)
            .map_err(|e| self.latch_if_io(FsError::from(e)))?;
        Ok(kind)
    }

    fn setattr_inner(&mut self, handle: ObjHandle, attr: SetAttr) -> Result<FileAttr, FsError> {
        let mut dnode = self.read_checked_mut(handle)?;
        if let Some(mode) = attr.mode {
            dnode.mode = mode;
        }
        if let Some(uid) = attr.uid {
            dnode.uid = uid;
        }
        if let Some(gid) = attr.gid {
            dnode.gid = gid;
        }
        if let Some(flags) = attr.flags {
            dnode.flags = flags;
        }
        if let Some(atime_ns) = attr.atime_ns {
            dnode.atime_ns = atime_ns;
        }
        if let Some(mtime_ns) = attr.mtime_ns {
            dnode.mtime_ns = mtime_ns;
        }
        if let Some(ctime_ns) = attr.ctime_ns {
            dnode.ctime_ns = ctime_ns;
        }
        self.pool
            .update_dnode(&mut self.io, handle, dnode)
            .map_err(|e| self.latch_if_io(FsError::from(e)))?;
        Ok(FileAttr::from_dnode(handle.id, &dnode))
    }

    fn write_inner(
        &mut self,
        handle: ObjHandle,
        offset: u64,
        data: &[u8],
        now_ns: u64,
    ) -> Result<usize, FsError> {
        let dnode = self.read_checked_mut(handle)?;
        match dnode.obj_type {
            ObjectType::FileData => {}
            ObjectType::Directory => return Err(FsError::IsDirectory),
            _ => return Err(FsError::InvalidArgument),
        }
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(FsError::InvalidArgument)?;
        if end > MAX_FILE_SIZE {
            return Err(FsError::InvalidArgument);
        }

        let start_blk = offset / BLOCK_SIZE as u64;
        let start_off = (offset % BLOCK_SIZE as u64) as usize;
        let last_blk = (end - 1) / BLOCK_SIZE as u64;
        let eof_blk = dnode.size / BLOCK_SIZE as u64;
        let eof_off = (dnode.size % BLOCK_SIZE as u64) as usize;
        let max_span_blocks = max_blocks_for_nlevels(dnode.nlevels).unwrap_or(0);

        let mut head_buf: Option<Box<[u8; BLOCK_SIZE]>> = None;
        let mut tail_buf: Option<Box<[u8; BLOCK_SIZE]>> = None;
        let mut data_pos = 0usize;

        // First block: read-modify-write if unaligned or shorter than a full block.
        let first_is_partial = start_off != 0 || data.len() < BLOCK_SIZE;
        let first_entry = if first_is_partial {
            let chunk = (BLOCK_SIZE - start_off).min(data.len());
            let mut blk = Box::new([0u8; BLOCK_SIZE]);
            if !dnode.root_bp.is_hole()
                && start_blk < max_span_blocks
                && start_blk * BLOCK_SIZE as u64 <= dnode.size
            {
                if let Err(err) = self.read_block_raw(&dnode, start_blk, &mut blk) {
                    return Err(self.latch_if_io(err));
                }
                if start_blk == eof_blk && eof_off < start_off {
                    blk[eof_off..start_off].fill(0);
                }
            }
            blk[start_off..start_off + chunk].copy_from_slice(&data[..chunk]);
            data_pos = chunk;
            head_buf = Some(blk);
            Some(start_blk)
        } else {
            None
        };

        // Middle full 4 KiB blocks borrow directly from `data` with zero copy.
        let mut middle_refs: Vec<(u64, &[u8; BLOCK_SIZE])> = Vec::new();
        let mut cur_blk = if first_entry.is_some() {
            start_blk + 1
        } else {
            start_blk
        };
        while data.len() - data_pos >= BLOCK_SIZE {
            let slice: &[u8; BLOCK_SIZE] = data[data_pos..data_pos + BLOCK_SIZE]
                .try_into()
                .map_err(|_| FsError::InvalidArgument)?;
            middle_refs.push((cur_blk, slice));
            data_pos += BLOCK_SIZE;
            cur_blk += 1;
        }

        // Last block: read-modify-write if trailing bytes are shorter than a full block.
        let tail_rem = data.len() - data_pos;
        if tail_rem > 0 {
            debug_assert_eq!(cur_blk, last_blk);
            let mut blk = Box::new([0u8; BLOCK_SIZE]);
            if !dnode.root_bp.is_hole()
                && last_blk < max_span_blocks
                && last_blk * BLOCK_SIZE as u64 <= dnode.size
            {
                if let Err(err) = self.read_block_raw(&dnode, last_blk, &mut blk) {
                    return Err(self.latch_if_io(err));
                }
                if last_blk == eof_blk && eof_off < BLOCK_SIZE {
                    blk[eof_off..].fill(0);
                }
            }
            blk[..tail_rem].copy_from_slice(&data[data_pos..]);
            tail_buf = Some(blk);
        }

        let mut writes: Vec<(u64, &[u8; BLOCK_SIZE])> = Vec::with_capacity(
            usize::from(head_buf.is_some()) + middle_refs.len() + usize::from(tail_buf.is_some()),
        );
        if let (Some(idx), Some(ref blk)) = (first_entry, &head_buf) {
            writes.push((idx, blk));
        }
        writes.extend_from_slice(&middle_refs);
        if let Some(ref blk) = tail_buf {
            writes.push((last_blk, blk));
        }

        let new_size = (end > dnode.size).then_some(end);
        self.pool
            .write_object_blocks(&mut self.io, handle, &writes, new_size, self.try_lz4)
            .map_err(|e| self.latch_if_io(FsError::from(e)))?;

        let mut updated = self.read_checked_mut(handle)?;
        updated.mtime_ns = now_ns;
        updated.ctime_ns = now_ns;
        self.pool
            .update_dnode(&mut self.io, handle, updated)
            .map_err(|e| self.latch_if_io(FsError::from(e)))?;

        Ok(data.len())
    }

    fn truncate_inner(
        &mut self,
        handle: ObjHandle,
        new_size: u64,
        now_ns: u64,
    ) -> Result<(), FsError> {
        let dnode = self.read_checked_mut(handle)?;
        match dnode.obj_type {
            ObjectType::FileData => {}
            ObjectType::Directory => return Err(FsError::IsDirectory),
            _ => return Err(FsError::InvalidArgument),
        }
        if new_size > MAX_FILE_SIZE {
            return Err(FsError::InvalidArgument);
        }
        self.pool
            .truncate_object(&mut self.io, handle, new_size, self.try_lz4)
            .map_err(|e| self.latch_if_io(FsError::from(e)))?;

        let mut updated = self.read_checked_mut(handle)?;
        updated.mtime_ns = now_ns;
        updated.ctime_ns = now_ns;
        self.pool
            .update_dnode(&mut self.io, handle, updated)
            .map_err(|e| self.latch_if_io(FsError::from(e)))?;
        Ok(())
    }

    /// Notes a change to names for the caller of [`FsOps::collect_name_changes`].
    fn note_name_change(&mut self, change: impl FnOnce() -> NameChange) {
        if let Some(changes) = &mut self.name_changes {
            changes.push(change());
        }
    }

    /// Returns the entry that it removed.
    fn unlink_inner(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        now_ns: u64,
    ) -> Result<DirEntry, FsError> {
        validate_component(name)?;
        self.check_heap_to_change_dirs(&[parent])?;
        let res = {
            let try_lz4 = self.try_lz4;
            let (objset, mut ctx) = self.pool.split_cow_mut(&mut self.io, try_lz4);
            dir::unlink(objset, parent, name, &mut ctx)
        };
        let commit = match res {
            Ok(c) => c,
            Err(failure) => return Err(self.map_dir_failure(failure)),
        };
        self.commit_dir_deltas(commit.allocated, commit.freed)?;
        self.check_post_dir_fault(PostDirStep::TouchParent)?;
        self.touch_dir_timestamps(parent, 0, now_ns)?;
        self.drop_link(commit.removed.handle, now_ns)?;
        Ok(commit.removed)
    }

    /// Returns the entry that it removed.
    fn rmdir_inner(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        now_ns: u64,
    ) -> Result<DirEntry, FsError> {
        validate_component(name)?;
        self.check_heap_to_change_dirs(&[parent])?;
        let res = {
            let try_lz4 = self.try_lz4;
            let (objset, mut ctx) = self.pool.split_cow_mut(&mut self.io, try_lz4);
            dir::rmdir(objset, parent, name, &mut ctx)
        };
        let commit = match res {
            Ok(c) => c,
            Err(failure) => return Err(self.map_dir_failure(failure)),
        };
        self.commit_dir_deltas(commit.allocated, commit.freed)?;
        self.check_post_dir_fault(PostDirStep::TouchParent)?;
        self.touch_dir_timestamps(parent, -1, now_ns)?;
        self.check_post_dir_fault(PostDirStep::FreeRemoved)?;
        self.pool
            .free_object(&mut self.io, commit.removed.handle)
            .map_err(|e| self.latch_if_io(FsError::from(e)))?;
        Ok(commit.removed)
    }

    /// Returns the entry that moved and the one it replaced, or `None` if the rename changed
    /// nothing.
    fn rename_inner(
        &mut self,
        src_dir: ObjHandle,
        src_name: &[u8],
        dst_dir: ObjHandle,
        dst_name: &[u8],
        now_ns: u64,
    ) -> Result<Option<(DirEntry, Option<DirEntry>)>, FsError> {
        validate_component(src_name)?;
        validate_component(dst_name)?;

        let is_same_dir = src_dir.id == dst_dir.id;
        let dirs = [src_dir, dst_dir];
        self.check_heap_to_change_dirs(&dirs[usize::from(is_same_dir)..])?;
        let src_entry = {
            let (objset, cache, layout) = self.pool.split_dir_read();
            dir::lookup(objset, src_dir, src_name, &mut self.io, cache, layout)
        }
        .map_err(|e| self.latch_if_io(FsError::from(e)))?
        .ok_or(FsError::NotFound)?;
        if src_entry.kind == DirEntryKind::Directory
            && !is_same_dir
            && self.is_inside(dst_dir, src_entry.handle)?
        {
            return Err(FsError::InvalidArgument);
        }

        let res = {
            let try_lz4 = self.try_lz4;
            let (objset, mut ctx) = self.pool.split_cow_mut(&mut self.io, try_lz4);
            dir::rename(objset, src_dir, src_name, dst_dir, dst_name, &mut ctx)
        };
        let commit = match res {
            Ok(c) => c,
            Err(failure) => return Err(self.map_dir_failure(failure)),
        };

        let is_noop = (src_dir.id == dst_dir.id && src_name == dst_name)
            || (commit.replaced.is_none()
                && commit.allocated.is_empty()
                && commit.freed.is_empty());
        if is_noop {
            return Ok(None);
        }

        self.commit_dir_deltas(commit.allocated, commit.freed)?;

        let moved_dir = src_entry.kind == DirEntryKind::Directory;
        let replaced_dir = commit
            .replaced
            .as_ref()
            .is_some_and(|e| e.kind == DirEntryKind::Directory);

        if src_dir.id == dst_dir.id {
            let delta = if replaced_dir { -1 } else { 0 };
            self.check_post_dir_fault(PostDirStep::TouchParent)?;
            self.touch_dir_timestamps(src_dir, delta, now_ns)?;
        } else {
            let src_delta = if moved_dir { -1 } else { 0 };
            let dst_delta = match (moved_dir, replaced_dir) {
                (true, false) => 1,
                _ => 0,
            };
            self.check_post_dir_fault(PostDirStep::TouchParent)?;
            self.touch_dir_timestamps(src_dir, src_delta, now_ns)?;
            self.check_post_dir_fault(PostDirStep::TouchDst)?;
            self.touch_dir_timestamps(dst_dir, dst_delta, now_ns)?;
        }

        if let Some(old) = &commit.replaced {
            self.drop_link(old.handle, now_ns)?;
        }
        Ok(Some((src_entry, commit.replaced)))
    }

    /// Returns `true` if directory `dir` is `ancestor` or somewhere below it.
    ///
    /// Goes up from `dir`, which needs no list of directories however many there are below
    /// `ancestor`.
    fn is_inside(&mut self, mut dir: ObjHandle, ancestor: ObjHandle) -> Result<bool, FsError> {
        // In a damaged volume, the way up can be a loop.
        for _ in 0..self.pool.objset().object_count() {
            if dir == ancestor {
                return Ok(true);
            }
            if dir == self.root_handle {
                return Ok(false);
            }
            dir = self.parent_dir(dir).map_err(|e| self.latch_if_io(e))?;
        }
        Err(FsError::InvalidArgument)
    }

    /// Searches for the directory that `dir` is in, and remembers it.
    ///
    /// Looks at every directory in the object set instead of walking down the
    /// tree. That needs no list of directories still to visit, however many
    /// there are, and ends even if a damaged volume has directories in a loop.
    fn find_parent_dir(&mut self, dir: ObjHandle) -> Result<ObjHandle, FsError> {
        let (objset, cache, layout) = self.pool.split_dir_read();
        for id in 1..objset.next_object_id().min(MAX_OBJECT_COUNT) {
            let id = ObjectId::new(id);
            let Some(dnode) = objset.read_dnode(id, &mut self.io, cache, layout)? else {
                continue;
            };
            if dnode.obj_type != ObjectType::Directory {
                continue;
            }
            let parent = ObjHandle::new(id, dnode.generation);
            if dir::holds(objset, parent, dir, &mut self.io, cache, layout)? {
                self.dir_parents.record(dir, parent);
                return Ok(parent);
            }
        }
        Err(FsError::NotFound)
    }

    fn apply_replayed_op(&mut self, op: IntentOp) -> Result<(), FsError> {
        match op {
            IntentOp::Write {
                handle,
                offset,
                data,
                now_ns,
            } => {
                self.write_inner(handle, offset, &data, now_ns)?;
            }
            IntentOp::Truncate {
                handle,
                new_size,
                now_ns,
            } => {
                self.truncate_inner(handle, new_size, now_ns)?;
            }
            IntentOp::Create {
                parent,
                name,
                is_dir,
                meta,
                expected_handle,
            } => {
                let kind = if is_dir {
                    DirEntryKind::Directory
                } else {
                    DirEntryKind::FileData
                };
                let created =
                    self.create_entry_inner(parent, &name, kind, meta, Some(expected_handle))?;
                if created != expected_handle {
                    return Err(FsError::InvalidArgument);
                }
            }
            IntentOp::Unlink {
                parent,
                name,
                is_rmdir,
                now_ns,
            } => {
                if is_rmdir {
                    self.rmdir_inner(parent, &name, now_ns)?;
                } else {
                    self.unlink_inner(parent, &name, now_ns)?;
                }
            }
            IntentOp::Rename {
                src_dir,
                src_name,
                dst_dir,
                dst_name,
                now_ns,
            } => {
                let moved = self.rename_inner(src_dir, &src_name, dst_dir, &dst_name, now_ns)?;
                // The next rename may have looked up where this directory was.
                if let Some((moved, _)) = moved {
                    self.dir_parents.record(moved.handle, dst_dir);
                }
            }
            IntentOp::SetAttr { handle, attr } => {
                self.setattr_inner(handle, attr)?;
            }
            IntentOp::Symlink {
                parent,
                name,
                target,
                meta,
                expected_handle,
            } => {
                self.symlink_inner(parent, &name, &target, meta, Some(expected_handle))?;
            }
            IntentOp::Link {
                handle,
                parent,
                name,
                now_ns,
            } => {
                self.link_inner(handle, parent, &name, now_ns)?;
            }
        }
        Ok(())
    }

    /// Removes one name of `handle`. An object whose last name is gone is only
    /// recorded in `unlinked`, because freeing it may take several commits.
    fn drop_link(&mut self, handle: ObjHandle, now_ns: u64) -> Result<(), FsError> {
        self.check_post_dir_fault(PostDirStep::FreeRemoved)?;
        let mut dnode = self.read_checked_mut(handle)?;
        if dnode.obj_type == ObjectType::Directory {
            // An empty directory has no blocks.
            return self
                .pool
                .free_object(&mut self.io, handle)
                .map_err(|e| self.latch_if_io(FsError::from(e)));
        }
        dnode.nlink = dnode.nlink.saturating_sub(1);
        dnode.ctime_ns = now_ns;
        self.pool
            .update_dnode(&mut self.io, handle, dnode)
            .map_err(|e| self.latch_if_io(FsError::from(e)))?;
        if dnode.nlink == 0 {
            self.unlinked.insert(handle);
        }
        Ok(())
    }

    /// Makes `unlink` and `rename` keep the files that lose their last name, for
    /// a caller that has open files. They can still be used through their handles
    /// until [`Self::reap_unlinked`] frees them. By default they are freed at once.
    pub fn keep_unlinked(&mut self) {
        self.keep_unlinked = true;
    }

    /// Returns `true` if there are objects for [`Self::reap_unlinked`] to free.
    pub fn has_unlinked(&self) -> bool {
        !self.unlinked.is_empty()
    }

    fn reap_unless_kept(&mut self, now_ns: u64) -> Result<(), FsError> {
        if self.keep_unlinked {
            return Ok(());
        }
        self.reap_unlinked(now_ns, |_| {})
    }

    /// Frees every object that no directory names any more, except those in use.
    /// `mark_used` has to call the function that it gets with each object in use. It
    /// may do so more than once, and with others too.
    ///
    /// Large objects are freed in steps of [`RECLAIM_STEP_BLOCKS`], and the open
    /// TXG is committed between steps as for any other mutation. After a crash the
    /// next mount finds what is left through the object set's `unlinked_count`.
    ///
    /// An object that cannot be freed for lack of space or heap is tried again by
    /// the next call, which every `unlink` and `rename` leads to. See also
    /// [`Self::can_reap_again`]. Any other error is returned, and the object is then
    /// left alone until the next mount, so that one damaged object does not fail
    /// every later `unlink`.
    pub fn reap_unlinked(
        &mut self,
        now_ns: u64,
        mark_used: impl FnOnce(&mut dyn FnMut(ObjHandle)),
    ) -> Result<(), FsError> {
        self.unlinked.clear_marks();
        mark_used(&mut |handle| self.unlinked.mark_used(handle));
        self.reap_waits_for_heap = false;
        let mut last = None;
        while let Some(handle) = self.unlinked.next_unused(last) {
            match self.reap_object(handle, now_ns) {
                Err(FsError::OutOfMemory) => self.reap_waits_for_heap = true,
                Err(err) if !err.is_no_space() => {
                    self.unlinked.remove(handle);
                    return Err(err);
                }
                _ => {}
            }
            last = Some(handle);
        }
        Ok(())
    }

    /// Returns `true` if the last [`Self::reap_unlinked`] could not free an object
    /// for lack of heap, and there is enough for any object now.
    pub fn can_reap_again(&self) -> bool {
        self.reap_waits_for_heap
            && (self.check_heap_for_mutation(MAX_RECLAIM_AT_ONCE_BLOCKS)).is_ok()
    }

    /// Frees the unlinked objects that a crash left behind, and commits so that
    /// their blocks can be used again.
    ///
    /// Every writable mount needs this once. [`Self::open_with_session_key`] does
    /// it, and after [`Self::open`] it is up to the caller. A damaged object or a
    /// lack of space does not fail it, because the rest of the volume is intact.
    pub fn recover_unlinked(&mut self, now_ns: u64) -> Result<(), FsError> {
        if self.unlinked.is_empty() {
            return Ok(());
        }
        while let Err(err) = self.reap_unlinked(now_ns, |_| {}) {
            if err.is_io_error() {
                return Err(err);
            }
        }
        match self.sync(now_ns) {
            Err(err) if !err.is_no_space() => Err(err),
            _ => Ok(()),
        }
    }

    fn reap_object(&mut self, handle: ObjHandle, now_ns: u64) -> Result<(), FsError> {
        loop {
            let max_blocks = self.prepare_shrink(handle, now_ns)?;
            if self.run_atomic(now_ns, 0, |this| this.reap_step(handle, max_blocks))? {
                return Ok(());
            }
        }
    }

    /// Frees up to `max_blocks` of an unlinked object, from its end. Returns `true`
    /// once the object itself is free.
    fn reap_step(&mut self, handle: ObjHandle, max_blocks: u64) -> Result<bool, FsError> {
        let dnode = self.read_checked_mut(handle)?;
        let next_size = self.shrink_step(&dnode, 0, max_blocks)?;
        if next_size == 0 {
            self.free_unlinked(handle)?;
            return Ok(true);
        }
        self.pool
            .truncate_object(&mut self.io, handle, next_size, self.try_lz4)
            .map_err(|e| self.latch_if_io(FsError::from(e)))?;
        Ok(false)
    }

    fn free_unlinked(&mut self, handle: ObjHandle) -> Result<(), FsError> {
        self.pool
            .free_object(&mut self.io, handle)
            .map_err(|e| self.latch_if_io(FsError::from(e)))?;
        self.unlinked.remove(handle);
        Ok(())
    }

    #[inline]
    fn noop_commit_result(&self) -> TxgCommitResult {
        TxgCommitResult {
            committed_txg: self.pool.committed_txg(),
            uberblock: self.pool.last_uberblock().cloned(),
            allocated: Vec::new(),
            freed: Vec::new(),
            snapshot_deadlist_candidates: Vec::new(),
            used_blocks: self.pool.used_blocks(),
            wrote_uberblock: false,
        }
    }

    fn checkpoint_and_sync(
        &mut self,
        now_ns: u64,
        clear_ring: bool,
    ) -> Result<TxgCommitResult, FsError> {
        self.pool.ensure_clean().map_err(FsError::from)?;
        self.make_room_for_commit()?;
        self.writer
            .prepare_checkpoint(&mut self.pool)
            .map_err(|e| self.latch_if_intent_io(e))?;
        let (res, mut revokes) = if let Some(mut step) = self.checkpoint_step.take() {
            let commit_res = step.commit_txg_with_reclaim(
                &mut self.pool,
                &mut self.io,
                now_ns,
                self.try_lz4,
                false,
            );
            self.checkpoint_step = Some(step);
            match commit_res {
                Ok(pair) => pair,
                Err(err) => {
                    let fs_err = map_checkpoint_to_fs_error(err);
                    return Err(self.latch_if_io(fs_err));
                }
            }
        } else {
            let c = self
                .pool
                .commit_txg(&mut self.io, now_ns, self.try_lz4, false)
                .map_err(|e| self.latch_if_io(FsError::from(e)))?;
            (c, Vec::new())
        };
        if res.wrote_uberblock {
            if let Some(ref ub) = res.uberblock {
                self.writer
                    .confirm_checkpoint(ub)
                    .map_err(|e| self.latch_if_intent_io(e))?;
            }
            if let Some(mut step) = self.checkpoint_step.take() {
                let route_res = step.route_commit(&res, &mut self.pool);
                self.checkpoint_step = Some(step);
                match route_res {
                    Ok(r) => revokes.extend(r),
                    Err(err) => {
                        let fs_err = map_checkpoint_to_fs_error(err);
                        return Err(self.latch_if_io(fs_err));
                    }
                }
            } else if self.auto_drain_deferred_frees && !res.freed.is_empty() {
                self.pool
                    .drain_deferred_frees(&res.freed)
                    .map_err(|e| self.latch_if_io(FsError::from(e)))?;
            }
            if !revokes.is_empty() {
                self.pending_revokes.extend(revokes);
            }
            if clear_ring {
                self.writer
                    .zero_free_ring(&mut self.pool, &mut self.io)
                    .map_err(|e| self.latch_if_intent_io(e))?;
            }
        } else if clear_ring && !self.writer.has_uncheckpointed_records() {
            self.writer
                .zero_free_ring(&mut self.pool, &mut self.io)
                .map_err(|e| self.latch_if_intent_io(e))?;
        }
        self.clear_pending_log();
        self.log_covers_dirty = false;
        Ok(res)
    }

    fn fsync_via_intent_log(
        &mut self,
        handle: ObjHandle,
        now_ns: u64,
    ) -> Result<TxgCommitResult, FsError> {
        self.pool.ensure_clean().map_err(FsError::from)?;
        let _ = self.read_checked_mut(handle)?;

        if self.pending_log_ops.is_empty() {
            if !self.pool.is_dirty() || self.log_covers_dirty {
                return Ok(self.noop_commit_result());
            }
            // Changes that were never queued, or were dropped from the queue.
            return self.checkpoint_and_sync(now_ns, false);
        }

        // §6.4: never append new intent-log records under an uncommitted old
        // session key (e.g., opened with `SnapFs::open` before rotating keys).
        if !self.writer.is_key_committed() {
            return self.checkpoint_and_sync(now_ns, false);
        }

        let queued = self.pending_log_bytes;
        if self.check_heap(queued, 2 * queued).is_err() {
            self.drop_log_queue();
            return self.checkpoint_and_sync(now_ns, false);
        }

        let max_log_record_bytes = self
            .writer
            .max_log_record_bytes()
            .ok_or(FsError::IntentLog(IntentLogError::RecordTooLarge))?;
        let eff_max = effective_coalesce_max_bytes(self.coalesce_max_bytes, max_log_record_bytes);
        // Replace the queue rather than keep both, so that at most three copies of
        // its data (queue, payloads, ring buffer) are in memory at once.
        self.pending_log_ops = coalesce_intent_ops(&self.pending_log_ops, eff_max);
        if self.pending_log_ops.is_empty() {
            self.clear_pending_log();
            return Ok(self.noop_commit_result());
        }

        let mut payloads = Vec::with_capacity(self.pending_log_ops.len());
        for op in &self.pending_log_ops {
            payloads.push(encode_intent_op(op)?);
        }
        let entries: Vec<LogAppendEntry<'_>> = self
            .pending_log_ops
            .iter()
            .zip(payloads.iter())
            .map(|(op, payload)| LogAppendEntry::new(op.record_kind(), payload.as_slice()))
            .collect();

        let txg = self.pool.curr_txg();
        match self
            .writer
            .append_group(&mut self.pool, &mut self.io, txg, &entries)
        {
            Ok(AppendOutcome::Empty) => {
                self.clear_pending_log();
                Ok(self.noop_commit_result())
            }
            Ok(AppendOutcome::Appended(summary)) => {
                self.clear_pending_log();
                self.log_covers_dirty = true;
                self.last_fsync_summary = Some(summary);
                Ok(self.noop_commit_result())
            }
            Ok(AppendOutcome::BypassRequired { .. }) => {
                // Record exceeds half the ring: commit via full TXG (§6.4 / FS17).
                self.checkpoint_and_sync(now_ns, false)
            }
            Err(IntentLogError::LogRingFull { .. }) => {
                // Ring is full (or slot reuse blocked by durable watermark):
                // force a TXG commit advancing the watermark, clear the now-free
                // ring, and return with zero sequence gaps.
                self.checkpoint_and_sync(now_ns, true)
            }
            Err(err) => Err(self.latch_if_intent_io(err)),
        }
    }
}

impl<D: BlockIo> FsOps for SnapFs<D> {
    fn reports_exits(&self) -> bool {
        self.reports_exits
    }

    fn report_exits(&mut self, report: bool) {
        self.reports_exits = report;
    }

    fn free_blocks(&self) -> u64 {
        let kept = RESERVED_BLOCKS.saturating_add_unsigned(self.held_blocks);
        u64::try_from(self.pool.headroom().saturating_sub(kept)).unwrap_or(0)
    }

    fn hold_space(&mut self, blocks: u64) -> Result<(), FsError> {
        let more = blocks.saturating_sub(self.held_blocks);
        if more > self.free_blocks() {
            return Err(FsError::NoSpace);
        }
        self.held_blocks = blocks;
        Ok(())
    }

    fn collect_name_changes(&mut self, on: bool) {
        self.name_changes = on.then(Vec::new);
    }

    fn take_name_changes(&mut self) -> Vec<NameChange> {
        self.name_changes
            .as_mut()
            .map(mem::take)
            .unwrap_or_default()
    }

    fn set_held_space(&mut self, blocks: u64) {
        self.held_blocks = blocks;
    }

    #[inline]
    fn root(&self) -> ObjHandle {
        self.root_handle
    }

    fn lookup_at(&mut self, parent: ObjHandle, name: &[u8]) -> Result<DirEntry, FsError> {
        validate_component(name)?;
        let found = {
            let (objset, cache, layout) = self.pool.split_dir_read();
            dir::lookup(objset, parent, name, &mut self.io, cache, layout)
        }
        .map_err(FsError::from)?;
        let entry = found.ok_or(FsError::NotFound)?;
        if entry.kind == DirEntryKind::Directory {
            self.dir_parents.record(entry.handle, parent);
        }
        Ok(entry)
    }

    fn parent_dir(&mut self, dir: ObjHandle) -> Result<ObjHandle, FsError> {
        if self.read_checked(dir)?.obj_type != ObjectType::Directory {
            return Err(FsError::NotDirectory);
        }
        if dir == self.root_handle {
            return Ok(dir);
        }
        match self.dir_parents.get(dir) {
            Some(parent) => Ok(parent),
            None => self.find_parent_dir(dir),
        }
    }

    fn readlink(&mut self, handle: ObjHandle) -> Result<Vec<u8>, FsError> {
        let dnode = self.read_checked(handle)?;
        if dnode.obj_type != ObjectType::Symlink {
            return Err(FsError::InvalidArgument);
        }
        if dnode.size == 0 || dnode.size > MAX_PATH_LEN as u64 {
            return Err(FsError::InvalidArgument);
        }
        let target_len = dnode.size as usize;
        let max_span_blocks = max_blocks_for_nlevels(dnode.nlevels).unwrap_or(0);
        let mut out = vec![0u8; target_len];
        let mut block_buf = Box::new([0u8; BLOCK_SIZE]);
        let mut copied = 0usize;

        while copied < target_len {
            let block_idx = (copied / BLOCK_SIZE) as u64;
            let in_block = copied % BLOCK_SIZE;
            let chunk = (BLOCK_SIZE - in_block).min(target_len - copied);
            if dnode.root_bp.is_hole() || block_idx >= max_span_blocks {
                out[copied..copied + chunk].fill(0);
            } else {
                self.read_block_raw(&dnode, block_idx, &mut block_buf)?;
                out[copied..copied + chunk].copy_from_slice(&block_buf[in_block..in_block + chunk]);
            }
            copied += chunk;
        }
        Ok(out)
    }

    fn getattr(&mut self, handle: ObjHandle) -> Result<FileAttr, FsError> {
        let dnode = self.read_checked(handle)?;
        Ok(FileAttr::from_dnode(handle.id, &dnode))
    }

    fn setattr(&mut self, handle: ObjHandle, attr: SetAttr) -> Result<FileAttr, FsError> {
        let now_ns = attr
            .ctime_ns
            .or_else(|| self.pool.last_uberblock().map(|ub| ub.timestamp_ns))
            .unwrap_or(0);
        let out = self.run_atomic(now_ns, RESERVED_BLOCKS, |this| {
            this.setattr_inner(handle, attr)
        })?;
        self.record_intent_op(0, || IntentOp::SetAttr { handle, attr });
        Ok(out)
    }

    fn read(&mut self, handle: ObjHandle, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        let dnode = self.read_checked(handle)?;
        match dnode.obj_type {
            ObjectType::FileData => {}
            ObjectType::Directory => return Err(FsError::IsDirectory),
            _ => return Err(FsError::InvalidArgument),
        }
        if buf.is_empty() || offset >= dnode.size {
            return Ok(0);
        }

        let remaining = (dnode.size - offset).min(buf.len() as u64) as usize;
        let max_span_blocks = max_blocks_for_nlevels(dnode.nlevels).unwrap_or(0);
        let mut block_buf = Box::new([0u8; BLOCK_SIZE]);
        let mut copied = 0usize;
        let mut prefetched_to = 0;

        while copied < remaining {
            let cur_off = offset + copied as u64;
            let block_idx = cur_off / BLOCK_SIZE as u64;
            let in_block = (cur_off % BLOCK_SIZE as u64) as usize;
            let chunk = (BLOCK_SIZE - in_block).min(remaining - copied);

            if dnode.root_bp.is_hole() || block_idx >= max_span_blocks {
                buf[copied..copied + chunk].fill(0);
            } else {
                if block_idx >= prefetched_to {
                    let end = (offset + remaining as u64).div_ceil(BLOCK_SIZE as u64);
                    prefetched_to = self.prefetch(&dnode, block_idx..end);
                }
                self.read_block_raw(&dnode, block_idx, &mut block_buf)?;
                buf[copied..copied + chunk].copy_from_slice(&block_buf[in_block..in_block + chunk]);
            }
            copied += chunk;
        }

        Ok(copied)
    }

    fn will_read(&mut self, handle: ObjHandle, offset: u64, len: u64) {
        let Ok(dnode) = self.read_checked(handle) else {
            return;
        };
        if dnode.obj_type == ObjectType::FileData {
            let end = offset.saturating_add(len).min(dnode.size);
            let blocks = offset / BLOCK_SIZE as u64..end.div_ceil(BLOCK_SIZE as u64);
            self.prefetch(&dnode, blocks);
        }
    }

    fn write(
        &mut self,
        handle: ObjHandle,
        offset: u64,
        data: &[u8],
        now_ns: u64,
    ) -> Result<usize, FsError> {
        let written = self.run_atomic(now_ns, RESERVED_BLOCKS, |this| {
            this.write_inner(handle, offset, data, now_ns)
        })?;
        if written > 0 {
            self.record_intent_op(data.len(), || IntentOp::Write {
                handle,
                offset,
                data: data.to_vec(),
                now_ns,
            });
        }
        Ok(written)
    }

    fn truncate(&mut self, handle: ObjHandle, new_size: u64, now_ns: u64) -> Result<(), FsError> {
        loop {
            let max_blocks = self.prepare_shrink(handle, now_ns)?;
            let shrinks = new_size < self.read_checked_mut(handle)?.size;
            let least_headroom = if shrinks { 0 } else { RESERVED_BLOCKS };
            let size = self.run_atomic(now_ns, least_headroom, |this| {
                let dnode = this.read_checked_mut(handle)?;
                let size = this.shrink_step(&dnode, new_size, max_blocks)?;
                this.truncate_inner(handle, size, now_ns)?;
                Ok(size)
            })?;
            self.record_intent_op(0, || IntentOp::Truncate {
                handle,
                new_size: size,
                now_ns,
            });
            if size == new_size {
                return Ok(());
            }
        }
    }

    fn create(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        meta: CreateAttrs,
    ) -> Result<ObjHandle, FsError> {
        self.create_entry_object(parent, name, DirEntryKind::FileData, meta)
    }

    fn mkdir(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        meta: CreateAttrs,
    ) -> Result<ObjHandle, FsError> {
        let dir = self.create_entry_object(parent, name, DirEntryKind::Directory, meta)?;
        self.dir_parents.record(dir, parent);
        Ok(dir)
    }

    fn symlink(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        target: &[u8],
        meta: CreateAttrs,
    ) -> Result<ObjHandle, FsError> {
        let handle = self.run_atomic(meta.now_ns, RESERVED_BLOCKS, |this| {
            this.symlink_inner(parent, name, target, meta, None)
        })?;
        let payload_len = SYMLINK_OP_HEADER_LEN + name.len() + target.len();
        self.record_intent_op(payload_len, || IntentOp::Symlink {
            parent,
            name: name.to_vec(),
            target: target.to_vec(),
            meta,
            expected_handle: handle,
        });
        self.note_name_change(|| NameChange::Created {
            place: FilePlace::new(parent, name),
            file: handle,
            kind: DirEntryKind::Symlink,
        });
        Ok(handle)
    }

    fn link(
        &mut self,
        handle: ObjHandle,
        parent: ObjHandle,
        name: &[u8],
        now_ns: u64,
    ) -> Result<(), FsError> {
        let kind = self.run_atomic(now_ns, RESERVED_BLOCKS, |this| {
            this.link_inner(handle, parent, name, now_ns)
        })?;
        self.record_intent_op(0, || IntentOp::Link {
            handle,
            parent,
            name: name.to_vec(),
            now_ns,
        });
        self.note_name_change(|| NameChange::Linked {
            place: FilePlace::new(parent, name),
            file: handle,
            kind,
        });
        Ok(())
    }

    fn unlink(&mut self, parent: ObjHandle, name: &[u8], now_ns: u64) -> Result<(), FsError> {
        let removed = self.run_atomic(now_ns, 0, |this| this.unlink_inner(parent, name, now_ns))?;
        self.record_intent_op(0, || IntentOp::Unlink {
            parent,
            name: name.to_vec(),
            is_rmdir: false,
            now_ns,
        });
        self.note_name_change(|| NameChange::Removed {
            place: FilePlace::new(parent, name),
            file: removed.handle,
            kind: removed.kind,
        });
        self.reap_unless_kept(now_ns)
    }

    fn rmdir(&mut self, parent: ObjHandle, name: &[u8], now_ns: u64) -> Result<(), FsError> {
        let removed = self.run_atomic(now_ns, 0, |this| this.rmdir_inner(parent, name, now_ns))?;
        self.record_intent_op(0, || IntentOp::Unlink {
            parent,
            name: name.to_vec(),
            is_rmdir: true,
            now_ns,
        });
        self.note_name_change(|| NameChange::Removed {
            place: FilePlace::new(parent, name),
            file: removed.handle,
            kind: removed.kind,
        });
        Ok(())
    }

    fn rename(
        &mut self,
        src_dir: ObjHandle,
        src_name: &[u8],
        dst_dir: ObjHandle,
        dst_name: &[u8],
        now_ns: u64,
    ) -> Result<(), FsError> {
        let moved = self.run_atomic(now_ns, RESERVED_BLOCKS, |this| {
            this.rename_inner(src_dir, src_name, dst_dir, dst_name, now_ns)
        })?;
        if let Some((moved, replaced)) = moved {
            if moved.kind == DirEntryKind::Directory {
                self.dir_parents.record(moved.handle, dst_dir);
            }
            self.record_intent_op(0, || IntentOp::Rename {
                src_dir,
                src_name: src_name.to_vec(),
                dst_dir,
                dst_name: dst_name.to_vec(),
                now_ns,
            });
            self.note_name_change(|| NameChange::Moved {
                from: FilePlace::new(src_dir, src_name),
                to: FilePlace::new(dst_dir, dst_name),
                file: moved.handle,
                kind: moved.kind,
                replaced: replaced.map(|old| old.handle),
            });
        }
        self.reap_unless_kept(now_ns)
    }

    fn readdir(
        &mut self,
        dir: ObjHandle,
        cursor: Option<&[u8]>,
        max_entries: usize,
    ) -> Result<ReaddirPage, FsError> {
        let (objset, cache, layout) = self.pool.split_dir_read();
        dir::readdir(
            objset,
            dir,
            cursor,
            max_entries,
            &mut self.io,
            cache,
            layout,
        )
        .map_err(FsError::from)
    }

    fn fsync(&mut self, handle: ObjHandle, now_ns: u64) -> Result<TxgCommitResult, FsError> {
        self.fsync_via_intent_log(handle, now_ns)
    }

    fn sync(&mut self, now_ns: u64) -> Result<TxgCommitResult, FsError> {
        self.checkpoint_and_sync(now_ns, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_io::{validate_block_range, ReadDone};
    use alloc::format;
    use alloc::vec;

    /// In-memory `BlockIo` separating volatile pending writes from durable
    /// storage until `flush()` succeeds, with fault injection support.
    #[derive(Clone)]
    struct FaultMemIo {
        durable: Vec<[u8; BLOCK_SIZE]>,
        pending: Vec<(crate::types::BlockId, [u8; BLOCK_SIZE])>,
        write_count: usize,
        flush_count: usize,
        fail_next_write: bool,
        fail_next_flush: bool,
        fail_write_at: Option<usize>,
        fail_read_block: Option<crate::types::BlockId>,
        /// Number of blocks of every read request.
        reads: Vec<usize>,
        /// Number of blocks of every read in the background, if the device has such reads.
        background: Option<Vec<usize>>,
        /// Those that have not ended yet. They end when `ends_reads` is set.
        reading: Vec<(BlockId, usize)>,
        ends_reads: bool,
    }

    impl FaultMemIo {
        fn new(total_blocks: u64) -> Self {
            Self {
                durable: vec![[0u8; BLOCK_SIZE]; total_blocks as usize],
                pending: Vec::new(),
                write_count: 0,
                flush_count: 0,
                fail_next_write: false,
                fail_next_flush: false,
                fail_write_at: None,
                fail_read_block: None,
                reads: Vec::new(),
                background: None,
                reading: Vec::new(),
                ends_reads: false,
            }
        }

        fn simulate_power_loss(&mut self) {
            self.pending.clear();
        }

        fn clear_faults(&mut self) {
            self.fail_next_write = false;
            self.fail_next_flush = false;
            self.fail_write_at = None;
            self.fail_read_block = None;
        }

        fn read_visible(&self, block: crate::types::BlockId) -> [u8; BLOCK_SIZE] {
            for &(b, ref data) in self.pending.iter().rev() {
                if b == block {
                    return *data;
                }
            }
            self.durable[block.get() as usize]
        }
    }

    impl BlockIo for FaultMemIo {
        fn num_blocks(&self) -> u64 {
            self.durable.len() as u64
        }

        fn read_blocks(
            &mut self,
            start: crate::types::BlockId,
            buf: &mut [u8],
        ) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            self.reads.push(count);
            for i in 0..count {
                let blk = crate::types::BlockId::new(start.get() + i as u64);
                if self.fail_read_block == Some(blk) {
                    return Err(BlockIoError::IoError);
                }
                let data = self.read_visible(blk);
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(&data);
            }
            Ok(())
        }

        fn write_blocks(
            &mut self,
            start: crate::types::BlockId,
            buf: &[u8],
        ) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let idx = self.write_count;
            self.write_count += 1;
            if self.fail_next_write || self.fail_write_at == Some(idx) {
                self.fail_next_write = false;
                return Err(BlockIoError::IoError);
            }
            for i in 0..count {
                let blk = crate::types::BlockId::new(start.get() + i as u64);
                let mut data = [0u8; BLOCK_SIZE];
                data.copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
                self.pending.push((blk, data));
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            self.flush_count += 1;
            if self.fail_next_flush {
                self.fail_next_flush = false;
                return Err(BlockIoError::IoError);
            }
            for (blk, data) in self.pending.drain(..) {
                self.durable[blk.get() as usize] = data;
            }
            Ok(())
        }

        fn start_read(&mut self, start: BlockId, count: usize) -> usize {
            let count = count.min(16);
            let has_slot = self.reading.len() < 4;
            let Some(background) = self.background.as_mut().filter(|_| has_slot) else {
                return 0;
            };
            background.push(count);
            self.reading.push((start, count));
            count
        }

        fn finish_reads(&mut self, done: &mut ReadDone<'_>) {
            while let Some((start, count)) = self.reading.pop_if(|_| self.ends_reads) {
                for i in 0..count as u64 {
                    let block = BlockId::new(start.get() + i);
                    let failed = self.fail_read_block == Some(block);
                    let data = self.read_visible(block);
                    let result = if failed {
                        Err(BlockIoError::IoError)
                    } else {
                        Ok(&data)
                    };
                    done(block, result);
                }
            }
        }

        fn watch_reads(&mut self) -> bool {
            self.ends_reads && !self.reading.is_empty()
        }
    }

    fn test_layout() -> PoolLayout {
        // 32 primary + 8 log + 256 data + 32 mirror = 328 blocks.
        PoolLayout::new(328, 8).unwrap()
    }

    fn mount_fresh(try_lz4: bool) -> SnapFs<FaultMemIo> {
        let layout = test_layout();
        let io = FaultMemIo::new(layout.total_blocks());
        SnapFs::format(io, layout, [0x42; 32], 32, 1_000, try_lz4).unwrap()
    }

    fn file_meta(now_ns: u64) -> CreateAttrs {
        CreateAttrs::new(0o100_644, 1000, 1000, now_ns)
    }

    fn dir_meta(now_ns: u64) -> CreateAttrs {
        CreateAttrs::new(0o040_755, 1000, 1000, now_ns)
    }

    #[test]
    fn format_open_and_root_attributes() {
        let fs = mount_fresh(false);
        assert_eq!(fs.volume_state(), VolumeState::Clean);
        let root = fs.root();
        let (pool, io) = fs.into_parts();
        assert_eq!(pool.committed_txg(), Txg::new(1));

        let mut reopened = SnapFs::open(io, test_layout(), None, 32, false)
            .unwrap()
            .expect("formatted volume must reopen");
        assert_eq!(reopened.root(), root);
        let attr = reopened.getattr(root).unwrap();
        assert_eq!(attr.obj_type, ObjectType::Directory);
        assert_eq!(attr.mode, DEFAULT_ROOT_MODE);
        assert_eq!(attr.nlink, 2);
        assert_eq!(attr.size, 0);

        // Unformatted device returns Ok(None).
        let empty = FaultMemIo::new(test_layout().total_blocks());
        assert!(SnapFs::open(empty, test_layout(), None, 8, false)
            .unwrap()
            .is_none());
    }

    /// A volume with a file of `blocks` blocks, with no zeros in any of them, and
    /// with nothing in the cache. The device can read in the background.
    fn cold_file(blocks: usize) -> (SnapFs<FaultMemIo>, ObjHandle) {
        let mut fs = mount_fresh(false);
        let file = fs.create_path(b"/f", file_meta(1)).unwrap();
        let data: Vec<u8> = (1..=blocks).flat_map(|i| [i as u8; BLOCK_SIZE]).collect();
        for (i, part) in data.chunks(16 * BLOCK_SIZE).enumerate() {
            fs.write(file, (i * 16 * BLOCK_SIZE) as u64, part, 2)
                .unwrap();
        }
        fs.sync(3).unwrap();
        let (_, mut io) = fs.into_parts();
        io.background = Some(Vec::new());
        let fs = SnapFs::open(io, test_layout(), None, 256, false);
        let mut fs = fs.unwrap().unwrap();
        assert_eq!(fs.lookup_path(b"/f").unwrap().handle, file);
        fs.io.reads.clear();
        (fs, file)
    }

    fn end_reads(fs: &mut SnapFs<FaultMemIo>) -> Vec<BlockId> {
        assert_eq!(fs.finish_reads(), []);
        assert!(!fs.watch_reads());
        fs.io.ends_reads = true;
        assert!(fs.watch_reads());
        let mut blocks = fs.finish_reads();
        fs.io.ends_reads = false;
        assert!(!fs.watch_reads());
        blocks.sort_unstable();
        blocks
    }

    #[test]
    fn a_read_finds_what_was_read_in_the_background() {
        let (mut fs, file) = cold_file(100);
        let len = 100 * BLOCK_SIZE as u64;
        // The root of the tree comes first, then what is below it, then the file's blocks.
        let mut found = Vec::new();
        loop {
            let blocks = fs.start_read(file, 5, len);
            if blocks.is_empty() {
                break;
            }
            // Another thread that needs them waits for the same reads.
            assert_eq!(fs.start_read(file, 0, 1).len(), 1);
            found.push(blocks.len());
            assert_eq!(end_reads(&mut fs), blocks);
        }
        assert_eq!(found, [1, 1, MAX_BACKGROUND_BLOCKS]);
        assert_eq!(fs.io.background, Some(vec![1, 1, 16, 16, 16, 16]));

        let mut data = vec![0; MAX_BACKGROUND_BLOCKS * BLOCK_SIZE];
        assert_eq!(fs.read(file, 0, &mut data), Ok(data.len()));
        assert!((data.chunks(BLOCK_SIZE).enumerate())
            .all(|(i, block)| block == [i as u8 + 1; BLOCK_SIZE]));
        assert_eq!(fs.io.reads, []);
    }

    #[test]
    fn the_background_reads_of_a_fast_device_need_no_wait() {
        let (mut fs, file) = cold_file(20);
        fs.io.ends_reads = true;
        assert_eq!(fs.start_read(file, 0, u64::MAX), []);
        let mut data = vec![0; 20 * BLOCK_SIZE];
        assert_eq!(fs.read(file, 0, &mut data), Ok(data.len()));
        assert_eq!(fs.io.reads, []);
        // Whoever waited for one of them hears about it.
        assert!(fs.watch_reads());
        assert_eq!(fs.finish_reads().len(), 21);
        assert!(!fs.watch_reads());
    }

    #[test]
    fn some_reads_have_no_background_part() {
        let (mut fs, file) = cold_file(3);
        let root = fs.root();
        let end = 3 * BLOCK_SIZE as u64;
        assert_eq!(fs.start_read(root, 0, 1), []);
        assert_eq!(fs.start_read(file, 0, 0), []);
        assert_eq!(fs.start_read(file, end, 1), []);
        assert_eq!(fs.start_read(file, u64::MAX, u64::MAX), []);
        let sparse = fs.create_path(b"/sparse", file_meta(1)).unwrap();
        fs.truncate(sparse, end, 2).unwrap();
        assert_eq!(fs.start_read(sparse, 0, end), []);
        assert_eq!(fs.io.background, Some(Vec::new()));
        // Without such a device, all reads are like that.
        fs.io.background = None;
        assert_eq!(fs.start_read(file, 0, end), []);
    }

    #[test]
    fn with_a_full_heap_a_read_takes_one_block_at_a_time() {
        let (mut fs, file) = cold_file(8);
        fs.set_heap_check(|_, _| false);
        assert_eq!(fs.start_read(file, 0, u64::MAX), []);
        assert_eq!(fs.io.background, Some(Vec::new()));
        let mut data = vec![0; 8 * BLOCK_SIZE];
        assert_eq!(fs.read(file, 0, &mut data), Ok(data.len()));
        assert!((data.chunks(BLOCK_SIZE).enumerate())
            .all(|(i, block)| block == [i as u8 + 1; BLOCK_SIZE]));
        assert!(fs.io.reads.iter().all(|&count| count == 1));

        let (mut fs, file) = cold_file(8);
        assert_eq!(fs.read(file, 0, &mut data), Ok(data.len()));
        assert!(fs.io.reads.contains(&8));
    }

    #[test]
    fn the_read_itself_reports_what_the_background_could_not_read() {
        let (mut fs, file) = cold_file(3);
        let root = fs.start_read(file, 0, 1);
        assert_eq!(end_reads(&mut fs), root);
        let blocks = fs.start_read(file, 0, 3 * BLOCK_SIZE as u64);
        assert_eq!(blocks.len(), 3);
        // The blocks can be in any order on the device.
        let holds = |i| (blocks.iter()).find(|b| fs.io.durable[b.get() as usize][0] == i);
        let (failed, corrupt) = (*holds(1).unwrap(), *holds(3).unwrap());
        fs.io.fail_read_block = Some(failed);
        fs.io.durable[corrupt.get() as usize][7] ^= 1;
        assert_eq!(end_reads(&mut fs), blocks);

        let mut data = [0; BLOCK_SIZE];
        let mut read = |fs: &mut SnapFs<_>, i| fs.read(file, i * BLOCK_SIZE as u64, &mut data);
        assert!(read(&mut fs, 0).is_err());
        assert_eq!(read(&mut fs, 1), Ok(BLOCK_SIZE));
        assert!(read(&mut fs, 2).is_err());
        fs.io.clear_faults();
        assert_eq!(read(&mut fs, 0), Ok(BLOCK_SIZE));
    }

    #[test]
    fn a_background_read_may_come_after_its_blocks_got_other_contents() {
        let (mut fs, file) = cold_file(8);
        let root = fs.start_read(file, 0, 1);
        assert_eq!(end_reads(&mut fs), root);
        let old = fs.start_read(file, 0, 8 * BLOCK_SIZE as u64);
        // New versions of the file take all the blocks in turn.
        let mut last = [0; BLOCK_SIZE];
        for round in 1..=60 {
            last = [round; BLOCK_SIZE];
            for i in 0..8 {
                fs.write(file, i * BLOCK_SIZE as u64, &last, 9).unwrap();
            }
            fs.sync(10).unwrap();
        }
        assert_eq!(end_reads(&mut fs), old);
        for i in 0..8 {
            let mut data = [0; BLOCK_SIZE];
            fs.read(file, i * BLOCK_SIZE as u64, &mut data).unwrap();
            assert_eq!(data, last);
        }
    }

    #[test]
    fn the_parent_of_a_directory_follows_renames() {
        let mut fs = mount_fresh(false);
        let root = fs.root();
        let a = fs.mkdir_path(b"/a", dir_meta(1)).unwrap();
        let b = fs.mkdir_path(b"/b", dir_meta(2)).unwrap();
        let sub = fs.mkdir_path(b"/a/sub", dir_meta(3)).unwrap();
        let file = fs.create_path(b"/a/f", file_meta(4)).unwrap();
        assert_eq!(fs.parent_dir(root), Ok(root));
        assert_eq!(fs.parent_dir(sub), Ok(a));
        assert_eq!(fs.parent_dir(file), Err(FsError::NotDirectory));

        fs.rename_path(b"/a/sub", b"/a/sub2", 5).unwrap();
        assert_eq!(fs.parent_dir(sub), Ok(a));
        fs.rename_path(b"/a/sub2", b"/b/sub", 6).unwrap();
        assert_eq!(fs.parent_dir(sub), Ok(b));
        assert_eq!(fs.lookup_path_at(sub, b"../../a").unwrap().handle, a);

        // A rename that fails moves nothing.
        assert!(fs.rename_path(b"/b", b"/b/sub/b", 7).is_err());
        assert_eq!(fs.parent_dir(b), Ok(root));

        fs.rmdir_path(b"/b/sub", 8).unwrap();
        assert_eq!(fs.parent_dir(sub), Err(FsError::NotFound));
        assert_eq!(fs.lookup_path_at(sub, b".."), Err(FsError::NotFound));
    }

    #[test]
    fn a_directory_has_a_path_up_to_the_longest_one() {
        let mut fs = mount_fresh(false);
        let mut dir = fs.root();
        // Each level adds 256 bytes.
        let name = [b'n'; MAX_DIR_NAME_LEN];
        for _ in 0..MAX_PATH_LEN / (MAX_DIR_NAME_LEN + 1) {
            dir = fs.mkdir(dir, &name, dir_meta(1)).unwrap();
        }
        let path = fs.dir_path(dir).unwrap();
        assert_eq!(path.len(), MAX_PATH_LEN);
        assert_eq!(fs.lookup_path(&path).unwrap().handle, dir);
        let below = fs.mkdir(dir, b"d", dir_meta(1)).unwrap();
        assert_eq!(fs.dir_path(below), Err(FsError::NameTooLong));
    }

    #[test]
    fn name_changes_are_collected_on_request() {
        let mut fs = mount_fresh(false);
        let root = fs.root();
        fs.mkdir_path(b"/before", dir_meta(1)).unwrap();
        assert_eq!(fs.take_name_changes(), []);

        fs.collect_name_changes(true);
        let at = |dir, name: &[u8]| FilePlace::new(dir, name);
        let dir = fs.mkdir_path(b"/dir", dir_meta(2)).unwrap();
        let file = fs.create_path(b"/dir/f", file_meta(3)).unwrap();
        let link = fs.symlink(dir, b"l", b"f", file_meta(4)).unwrap();
        fs.link(file, root, b"g", 5).unwrap();
        // These fail or change nothing.
        assert!(fs.create_path(b"/dir/f", file_meta(6)).is_err());
        assert!(fs.rmdir_path(b"/dir", 6).is_err());
        assert!(fs.unlink_path(b"/none", 6).is_err());
        fs.rename_path(b"/g", b"/g", 6).unwrap();
        fs.rename_path(b"/g", b"/dir/f", 6).unwrap();
        let (file_kind, dir_kind) = (DirEntryKind::FileData, DirEntryKind::Directory);
        let want = [
            NameChange::Created {
                place: at(root, b"dir"),
                file: dir,
                kind: dir_kind,
            },
            NameChange::Created {
                place: at(dir, b"f"),
                file,
                kind: file_kind,
            },
            NameChange::Created {
                place: at(dir, b"l"),
                file: link,
                kind: DirEntryKind::Symlink,
            },
            NameChange::Linked {
                place: at(root, b"g"),
                file,
                kind: file_kind,
            },
        ];
        assert_eq!(fs.take_name_changes(), want);
        assert_eq!(fs.take_name_changes(), []);

        fs.rename_path(b"/dir/f", b"/dir/l", 7).unwrap();
        fs.unlink_path(b"/dir/l", 8).unwrap();
        fs.rmdir_path(b"/dir", 9).unwrap();
        let want = [
            NameChange::Moved {
                from: at(dir, b"f"),
                to: at(dir, b"l"),
                file,
                kind: file_kind,
                replaced: Some(link),
            },
            NameChange::Removed {
                place: at(dir, b"l"),
                file,
                kind: file_kind,
            },
            NameChange::Removed {
                place: at(root, b"dir"),
                file: dir,
                kind: dir_kind,
            },
        ];
        assert_eq!(fs.take_name_changes(), want);
        fs.collect_name_changes(false);
        fs.unlink_path(b"/g", 10).unwrap();
        assert_eq!(fs.take_name_changes(), []);
    }

    #[test]
    fn lookups_tell_where_the_result_is() {
        let mut fs = mount_fresh(false);
        let root = fs.root();
        let a = fs.mkdir_path(b"/a", dir_meta(1)).unwrap();
        let b = fs.mkdir_path(b"/a/b", dir_meta(2)).unwrap();
        fs.create_path(b"/a/b/f", file_meta(3)).unwrap();
        fs.symlink(root, b"link", b"a/b/f", file_meta(4)).unwrap();
        let mut place = |base, path: &[u8], follow| {
            let place = fs.lookup_place_at(base, path, follow).unwrap().1?;
            Some((place.dir, place.name))
        };
        let f = Some((b, b"f".to_vec()));
        assert_eq!(place(root, b"/a/b/f", true), f);
        assert_eq!(place(b, b"../b/./f", true), f);
        assert_eq!(place(root, b"link", true), f);
        assert_eq!(place(root, b"link", false), Some((root, b"link".to_vec())));
        assert_eq!(place(root, b"a/b/.", true), Some((a, b"b".to_vec())));
        for path in [&b"."[..], b"..", b"/", b"../../a/.."] {
            assert_eq!(place(b, path, true), None);
        }
        let named = |dir, name: &[u8]| Ok(Some(FilePlace::new(dir, name)));
        assert_eq!(fs.dir_place(b), named(a, b"b"));
        assert_eq!(fs.dir_place(root), Ok(None));
    }

    #[test]
    fn a_forgotten_parent_is_searched_for() {
        let layout = PoolLayout::new(8192, 64).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x42; 32], 32, 1_000, false).unwrap();
        for i in 0..300 {
            fs.mkdir_path(format!("/d{i:03}").as_bytes(), dir_meta(1))
                .unwrap();
        }
        // The search also passes objects that are gone, not directories, or
        // not written to the volume yet.
        fs.rmdir_path(b"/d100", 2).unwrap();
        let top = fs.lookup_path(b"/d270").unwrap().handle;
        let mid = fs.mkdir_path(b"/d270/mid", dir_meta(2)).unwrap();
        fs.sync(3).unwrap();
        fs.create_path(b"/d270/f", file_meta(3)).unwrap();
        let low = fs.mkdir_path(b"/d270/mid/low", dir_meta(4)).unwrap();

        for (dir, parent) in [(low, mid), (mid, top), (top, fs.root())] {
            fs.dir_parents = DirParents::default();
            assert_eq!(fs.parent_dir(dir), Ok(parent));
            assert_eq!(fs.dir_parents.get(dir), Some(parent));
        }

        fs.dir_parents = DirParents::default();
        let found = fs.lookup_path_at(low, b"../../f").unwrap();
        assert_eq!(found.kind, DirEntryKind::FileData);
    }

    #[test]
    fn path_traversal_dots_slashes_and_errors() {
        let mut fs = mount_fresh(false);
        let d_a = fs.mkdir_path(b"/a/", dir_meta(10)).unwrap();
        let d_b = fs.mkdir_path(b"/a//b///", dir_meta(11)).unwrap();
        let f_c = fs.create_path(b"/a/b/c.txt", file_meta(12)).unwrap();

        let root = fs.root();

        // Root, repeated slashes, `.`, `..`, clamping at root.
        assert_eq!(fs.lookup_path(b"/").unwrap().handle, fs.root());
        assert_eq!(fs.lookup_path(b"///").unwrap().handle, fs.root());
        assert_eq!(fs.lookup_path(b"/.").unwrap().handle, fs.root());
        assert_eq!(fs.lookup_path(b"/../../..").unwrap().handle, fs.root());
        assert_eq!(fs.lookup_path(b"/a/b/../../a/./b/").unwrap().handle, d_b);
        assert_eq!(fs.lookup_path(b"/a/b/../../a/b/c.txt").unwrap().handle, f_c);
        assert_eq!(fs.lookup_path(b"a/b/c.txt").unwrap().handle, f_c);
        assert_eq!(fs.lookup_path(b"/../../a").unwrap().handle, d_a);
        assert_eq!(fs.lookup_path_at(d_a, b"b/../b/c.txt").unwrap().handle, f_c);
        assert_eq!(fs.lookup_path_at(d_b, b"/a").unwrap().handle, d_a);

        // Going above the starting directory, and past the root.
        assert_eq!(fs.lookup_path_at(d_b, b"..").unwrap().handle, d_a);
        assert_eq!(fs.lookup_path_at(d_b, b"../b/c.txt").unwrap().handle, f_c);
        assert_eq!(fs.lookup_path_at(d_b, b"../../..").unwrap().handle, root);
        assert_eq!(fs.lookup_path_at(d_b, b"../../../a").unwrap().handle, d_a);
        assert_eq!(
            fs.lookup_path_at(d_b, b"../missing"),
            Err(FsError::NotFound)
        );
        assert_eq!(fs.lookup_path_at(f_c, b"."), Err(FsError::NotDirectory));

        // Trailing slashes on non-directories -> ENOTDIR; missing -> ENOENT.
        assert_eq!(fs.lookup_path(b"/a/b/c.txt/"), Err(FsError::NotDirectory));
        assert_eq!(fs.lookup_path(b"/a/b/c.txt/."), Err(FsError::NotDirectory));
        assert_eq!(fs.lookup_path(b"/a/b/c.txt/.."), Err(FsError::NotDirectory));
        assert_eq!(
            fs.lookup_path(b"/a/b/c.txt/child"),
            Err(FsError::NotDirectory)
        );
        assert_eq!(fs.lookup_path(b"/a/missing/.."), Err(FsError::NotFound));
        assert_eq!(fs.lookup_path(b"/a/missing/"), Err(FsError::NotFound));
        assert_eq!(fs.lookup_path(b""), Err(FsError::NotFound));

        // Invalid syntax / NUL / length limits.
        assert_eq!(fs.lookup_path(b"/a\0b"), Err(FsError::InvalidArgument));
        let too_long_comp = vec![b'x'; MAX_DIR_NAME_LEN + 1];
        assert_eq!(fs.lookup_path(&too_long_comp), Err(FsError::NameTooLong));
        let too_long_path = vec![b'a'; MAX_PATH_LEN + 1];
        assert_eq!(fs.lookup_path(&too_long_path), Err(FsError::NameTooLong));

        // Mutating path edge cases.
        assert_eq!(
            fs.create_path(b"/a/newfile/", file_meta(13)),
            Err(FsError::IsDirectory)
        );
        assert_eq!(
            fs.create_path(b"/", file_meta(13)),
            Err(FsError::IsDirectory)
        );
        assert_eq!(
            fs.create_path(b"/a/.", file_meta(13)),
            Err(FsError::IsDirectory)
        );
        assert_eq!(
            fs.create_path(b"/a/b/c.txt/child", file_meta(13)),
            Err(FsError::NotDirectory)
        );
        assert_eq!(
            fs.mkdir_path(b"/", dir_meta(13)),
            Err(FsError::AlreadyExists)
        );
        assert_eq!(
            fs.mkdir_path(b"/a/..", dir_meta(13)),
            Err(FsError::AlreadyExists)
        );
        assert_eq!(
            fs.mkdir_path(b"/a/b", dir_meta(13)),
            Err(FsError::AlreadyExists)
        );
        assert_eq!(
            fs.unlink_path(b"/a/b/c.txt/", 14),
            Err(FsError::NotDirectory)
        );
        assert_eq!(fs.unlink_path(b"/a/b/", 14), Err(FsError::IsDirectory));
        assert_eq!(fs.unlink_path(b"/a/b", 14), Err(FsError::IsDirectory));
        assert_eq!(fs.unlink_path(b"/", 14), Err(FsError::IsDirectory));
        assert_eq!(fs.rmdir_path(b"/", 14), Err(FsError::InvalidArgument));
        assert_eq!(fs.rmdir_path(b"/a/.", 14), Err(FsError::InvalidArgument));
        assert_eq!(fs.rmdir_path(b"/a/b/c.txt", 14), Err(FsError::NotDirectory));
        assert_eq!(fs.rmdir_path(b"/a/b", 14), Err(FsError::DirectoryNotEmpty));
        assert_eq!(
            fs.rename_path(b"/a/b/c.txt/", b"/a/moved", 15),
            Err(FsError::NotDirectory)
        );
        assert_eq!(
            fs.rename_path(b"/", b"/other", 15),
            Err(FsError::InvalidArgument)
        );
        assert_eq!(
            fs.rename_path(b"/a/b", b"/a/b/..", 15),
            Err(FsError::InvalidArgument)
        );
    }

    #[test]
    fn dir_ops_nlink_rename_cycle_and_readdir() {
        let mut fs = mount_fresh(false);
        let root = fs.root();
        assert_eq!(fs.getattr(root).unwrap().nlink, 2);

        let d1 = fs.mkdir_path(b"/d1", dir_meta(100)).unwrap();
        let d2 = fs.mkdir_path(b"/d2", dir_meta(101)).unwrap();
        let d1_sub = fs.mkdir_path(b"/d1/sub", dir_meta(102)).unwrap();
        assert_eq!(fs.getattr(root).unwrap().nlink, 4);
        assert_eq!(fs.getattr(d1).unwrap().nlink, 3);
        assert_eq!(fs.getattr(d2).unwrap().nlink, 2);

        let f1 = fs.create_path(b"/d1/f1", file_meta(103)).unwrap();
        let f2 = fs.create_path(b"/d2/f2", file_meta(104)).unwrap();
        fs.write(f1, 0, b"hello-f1", 105).unwrap();
        fs.write(f2, 0, b"hello-f2", 106).unwrap();

        // Duplicate create must not bump generation or allocate.
        let gen_before = fs.pool().objset().next_generation();
        assert_eq!(
            fs.create(d1, b"f1", file_meta(107)),
            Err(FsError::AlreadyExists)
        );
        assert_eq!(fs.pool().objset().next_generation(), gen_before);

        // Self-rename is a no-op.
        let mtime_before = fs.getattr(d1).unwrap().mtime_ns;
        fs.rename(d1, b"f1", d1, b"f1", 999).unwrap();
        assert_eq!(fs.getattr(d1).unwrap().mtime_ns, mtime_before);

        // Incompatible rename replacements & cycles.
        assert_eq!(
            fs.rename(d1, b"sub", d2, b"f2", 110),
            Err(FsError::NotDirectory)
        );
        assert_eq!(
            fs.rename(d2, b"f2", d1, b"sub", 110),
            Err(FsError::IsDirectory)
        );
        assert_eq!(
            fs.rename(root, b"d1", d1_sub, b"loop", 110),
            Err(FsError::InvalidArgument)
        );
        assert_eq!(
            fs.rename(root, b"d2", root, b"d1", 110),
            Err(FsError::DirectoryNotEmpty)
        );

        // Rename over existing file frees the replaced file.
        fs.rename_path(b"/d1/f1", b"/d2/f2", 120).unwrap();
        assert_eq!(fs.lookup_path(b"/d1/f1"), Err(FsError::NotFound));
        assert_eq!(fs.lookup_path(b"/d2/f2").unwrap().handle, f1);
        assert_eq!(fs.getattr(f2), Err(FsError::NotFound));
        let mut buf = [0u8; 16];
        let n = fs.read(f1, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello-f1");

        // Rename empty dir over existing empty dir frees target and keeps dst nlink balanced.
        let d3 = fs.mkdir_path(b"/d2/empty_dst", dir_meta(121)).unwrap();
        assert_eq!(fs.getattr(d2).unwrap().nlink, 3);
        fs.rename_path(b"/d1/sub", b"/d2/empty_dst", 122).unwrap();
        assert_eq!(fs.getattr(d3), Err(FsError::NotFound));
        assert_eq!(fs.getattr(d1).unwrap().nlink, 2);
        assert_eq!(fs.getattr(d2).unwrap().nlink, 3);
        assert_eq!(fs.lookup_path(b"/d2/empty_dst").unwrap().handle, d1_sub);

        // Same-dir rename over existing empty dir frees target and decrements nlink.
        let same_a = fs.mkdir_path(b"/d2/same_a", dir_meta(123)).unwrap();
        let same_b = fs.mkdir_path(b"/d2/same_b", dir_meta(124)).unwrap();
        assert_eq!(fs.getattr(d2).unwrap().nlink, 5);
        fs.rename(d2, b"same_a", d2, b"same_b", 125).unwrap();
        assert_eq!(fs.getattr(same_b), Err(FsError::NotFound));
        assert_eq!(fs.lookup_path(b"/d2/same_b").unwrap().handle, same_a);
        assert_eq!(fs.getattr(d2).unwrap().nlink, 4);

        // Readdir pagination across sorted entries.
        let mut names = Vec::new();
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = fs.readdir(d2, cursor.as_deref(), 1).unwrap();
            for entry in page.entries {
                names.push(entry.name);
            }
            match page.next_cursor {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        assert_eq!(
            names,
            vec![b"empty_dst".to_vec(), b"f2".to_vec(), b"same_b".to_vec()]
        );

        // Unlink file, rmdir empty dirs, verify root nlink restored.
        fs.unlink_path(b"/d2/f2", 130).unwrap();
        assert_eq!(fs.getattr(f1), Err(FsError::NotFound));
        fs.rmdir_path(b"/d2/same_b", 130).unwrap();
        assert_eq!(fs.getattr(same_a), Err(FsError::NotFound));
        fs.rmdir_path(b"/d2/empty_dst", 131).unwrap();
        assert_eq!(fs.getattr(d1_sub), Err(FsError::NotFound));
        fs.rmdir_path(b"/d1", 132).unwrap();
        fs.rmdir_path(b"/d2", 133).unwrap();
        assert_eq!(fs.getattr(root).unwrap().nlink, 2);
        assert_eq!(fs.readdir(root, None, 16).unwrap().entries.len(), 0);
    }

    #[test]
    fn a_large_read_needs_few_requests() {
        let mut fs = mount_fresh(false);
        let f = fs.create_path(b"/data.bin", file_meta(10)).unwrap();
        let data: Vec<u8> = (0..BLOCK_SIZE * 40).map(|i| (i % 253) as u8).collect();
        fs.write(f, 0, &data, 20).unwrap();
        fs.sync(30).unwrap();
        let (_, io) = fs.into_parts();
        let mut fs = SnapFs::open(io, test_layout(), None, 128, false)
            .unwrap()
            .unwrap();
        let f = fs.lookup_path(b"/data.bin").unwrap().handle;

        fs.io_mut().reads.clear();
        let mut out = vec![0; BLOCK_SIZE * 40 - 200];
        assert_eq!(fs.read(f, 100, &mut out).unwrap(), out.len());
        assert_eq!(out, data[100..data.len() - 100]);
        // Two requests would do for the 40 blocks if all of them were neighbors on the device.
        assert!(fs.io().reads.len() <= 5, "{:?}", fs.io().reads);

        // What is in the cache is not read again, and neither is anything past the end.
        fs.io_mut().reads.clear();
        fs.will_read(f, 0, u64::MAX);
        fs.will_read(f, u64::MAX, 1);
        assert_eq!(fs.io().reads, []);
    }

    #[test]
    fn read_write_truncate_multiblock_and_sparse_holes() {
        let mut fs = mount_fresh(true);
        let f = fs.create_path(b"/data.bin", file_meta(10)).unwrap();

        // Write across 3 blocks with unaligned start & end.
        let payload_len = BLOCK_SIZE * 2 + 777;
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 37 + 13) & 0xFF) as u8)
            .collect();
        let start_off = 500u64;
        assert_eq!(fs.write(f, start_off, &payload, 20).unwrap(), payload_len);
        assert_eq!(fs.getattr(f).unwrap().size, start_off + payload_len as u64);

        // Read back verifying leading sparse hole zeros and exact payload.
        let mut out = vec![0xAAu8; start_off as usize + payload_len + 128];
        let read_n = fs.read(f, 0, &mut out).unwrap();
        assert_eq!(read_n, start_off as usize + payload_len);
        assert!(out[..start_off as usize].iter().all(|&b| b == 0));
        assert_eq!(&out[start_off as usize..read_n], payload.as_slice());

        // Read past EOF returns 0.
        assert_eq!(
            fs.read(f, start_off + payload_len as u64, &mut out)
                .unwrap(),
            0
        );

        // Sparse-extending write past fan-out-64 boundary (block 65 => nlevels = 3).
        let far_off = BLOCK_SIZE as u64 * 65 + 123;
        assert_eq!(fs.write(f, far_off, b"tail-marker", 30).unwrap(), 11);
        assert_eq!(fs.getattr(f).unwrap().size, far_off + 11);
        let mut hole_check = vec![0xFFu8; BLOCK_SIZE * 4];
        assert_eq!(
            fs.read(f, BLOCK_SIZE as u64 * 3, &mut hole_check).unwrap(),
            BLOCK_SIZE * 4
        );
        assert!(hole_check.iter().all(|&b| b == 0));
        let mut marker = [0u8; 32];
        assert_eq!(fs.read(f, far_off, &mut marker).unwrap(), 11);
        assert_eq!(&marker[..11], b"tail-marker");
        assert_eq!(fs.pool.get_dnode_checked(&mut fs.io, f).unwrap().nlevels, 3);

        // Truncate down into middle of block 1, collapsing back to nlevels = 2 (blocks 0..=1).
        let trunc_len = BLOCK_SIZE as u64 + 100;
        fs.truncate(f, trunc_len, 40).unwrap();
        assert_eq!(fs.pool.get_dnode_checked(&mut fs.io, f).unwrap().nlevels, 2);
        assert_eq!(fs.getattr(f).unwrap().size, trunc_len);
        let mut after_trunc = vec![0u8; trunc_len as usize];
        assert_eq!(fs.read(f, 0, &mut after_trunc).unwrap(), trunc_len as usize);
        assert!(after_trunc[..start_off as usize].iter().all(|&b| b == 0));
        assert_eq!(
            &after_trunc[start_off as usize..],
            &payload[..(trunc_len - start_off) as usize]
        );

        // Extend back past old EOF: bytes past `trunc_len` must read as zeros.
        let ext_len = BLOCK_SIZE as u64 * 3;
        fs.truncate(f, ext_len, 50).unwrap();
        let mut ext_tail = vec![0xEEu8; BLOCK_SIZE];
        assert_eq!(fs.read(f, trunc_len, &mut ext_tail).unwrap(), BLOCK_SIZE);
        assert!(ext_tail.iter().all(|&b| b == 0));

        // Directory read/write/truncate rejected with EISDIR.
        let root = fs.root();
        assert_eq!(fs.read(root, 0, &mut marker), Err(FsError::IsDirectory));
        assert_eq!(fs.write(root, 0, b"x", 60), Err(FsError::IsDirectory));
        assert_eq!(fs.truncate(root, 0, 60), Err(FsError::IsDirectory));
        // Empty write is a no-op returning 0.
        assert_eq!(fs.write(f, 0, &[], 70).unwrap(), 0);

        // Truncate to 0 clears all blocks and collapses to nlevels = 1.
        fs.truncate(f, 0, 80).unwrap();
        assert_eq!(fs.pool.get_dnode_checked(&mut fs.io, f).unwrap().nlevels, 1);
        assert_eq!(fs.getattr(f).unwrap().size, 0);
        assert_eq!(fs.read(f, 0, &mut marker).unwrap(), 0);

        // Overflowing offset + len -> EINVAL.
        assert_eq!(
            fs.write(f, u64::MAX - 2, b"abcd", 90),
            Err(FsError::InvalidArgument)
        );
    }

    #[test]
    fn setattr_updates_metadata_and_rejects_stale_handles() {
        let mut fs = mount_fresh(false);
        let f = fs.create_path(b"/meta", file_meta(10)).unwrap();
        let updated = fs
            .setattr(
                f,
                SetAttr {
                    mode: Some(0o100_600),
                    uid: Some(42),
                    gid: Some(99),
                    flags: Some(7),
                    atime_ns: Some(11),
                    mtime_ns: Some(22),
                    ctime_ns: Some(33),
                },
            )
            .unwrap();
        assert_eq!(updated.mode, 0o100_600);
        assert_eq!(updated.uid, 42);
        assert_eq!(updated.gid, 99);
        assert_eq!(updated.flags, 7);
        assert_eq!(updated.atime_ns, 11);
        assert_eq!(updated.mtime_ns, 22);
        assert_eq!(updated.ctime_ns, 33);

        // Free and reuse object slot -> old handle rejected as StaleHandle.
        fs.unlink_path(b"/meta", 40).unwrap();
        assert_eq!(fs.getattr(f), Err(FsError::NotFound));
        let f2 = fs.create_path(b"/meta2", file_meta(50)).unwrap();
        assert_eq!(f2.id, f.id);
        assert_ne!(f2.generation, f.generation);
        assert_eq!(fs.getattr(f), Err(FsError::StaleHandle));
        assert_eq!(fs.write(f, 0, b"nope", 60), Err(FsError::StaleHandle));
    }

    #[test]
    fn fsync_commits_durable_state_surviving_power_loss_and_reopen() {
        let mut fs = mount_fresh(true);
        let f = fs.create_path(b"/persist.txt", file_meta(100)).unwrap();
        fs.write(f, 0, b"v1-durable", 101).unwrap();
        let res1 = fs.fsync(f, 200).unwrap();
        assert!(!res1.wrote_uberblock);
        assert_eq!(res1.committed_txg, Txg::new(1));
        let summary = fs.last_fsync_summary().expect("logged group append");
        assert_eq!(summary.first_seq, 0);
        assert_eq!(summary.last_seq, 1);

        // Clean fsync is a zero-I/O no-op (does not append or write uberblock).
        let flushes_before = fs.io().flush_count;
        let res_noop = fs.fsync(f, 201).unwrap();
        assert!(!res_noop.wrote_uberblock);
        assert_eq!(res_noop.committed_txg, Txg::new(1));
        assert_eq!(fs.io().flush_count, flushes_before);
        assert_eq!(fs.log_writer().next_seq(), 2);

        // Unsynced overwrite + new file are lost on power loss; v1 survives via intent log replay.
        fs.write(f, 0, b"v2-unsynced!", 202).unwrap();
        fs.create_path(b"/lost.txt", file_meta(203)).unwrap();
        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();

        let mut reopened = SnapFs::open(io, test_layout(), None, 32, true)
            .unwrap()
            .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::EndOfLog)
        );
        assert_eq!(reopened.lookup_path(b"/lost.txt"), Err(FsError::NotFound));
        let rf = reopened.lookup_path(b"/persist.txt").unwrap().handle;
        let mut buf = [0u8; 32];
        let n = reopened.read(rf, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"v1-durable");

        // Repeated large overwrite + fsync cycles bypass into TXG commits and reclaim freed blocks.
        let big = vec![0x5Au8; BLOCK_SIZE * 4];
        for i in 0..20u64 {
            let mut blk = big.clone();
            blk[0] = i as u8;
            reopened.write(rf, 0, &blk, 300 + i).unwrap();
            let c = reopened.fsync(rf, 400 + i).unwrap();
            assert!(c.wrote_uberblock);
        }
        let mut check = vec![0u8; BLOCK_SIZE * 4];
        assert_eq!(reopened.read(rf, 0, &mut check).unwrap(), BLOCK_SIZE * 4);
        assert_eq!(check[0], 19);
    }

    #[test]
    fn io_error_poisons_volume_permanently_and_preserves_last_commit() {
        let mut fs = mount_fresh(false);
        let f = fs.create_path(b"/safe.txt", file_meta(10)).unwrap();
        fs.write(f, 0, b"good-data", 11).unwrap();
        fs.fsync(f, 12).unwrap();

        // Inject write I/O error during a subsequent write.
        fs.io_mut().fail_next_write = true;
        let err = fs.write(f, 0, b"corrupt-write", 20).unwrap_err();
        assert!(err.is_io_error());
        assert_eq!(fs.volume_state(), VolumeState::Failed);

        // Even after clearing device faults, volume remains permanently poisoned.
        fs.io_mut().clear_faults();
        assert_eq!(
            fs.write(f, 0, b"after-fail", 21),
            Err(FsError::VolumeFailed)
        );
        assert_eq!(
            fs.create_path(b"/after", file_meta(22)),
            Err(FsError::VolumeFailed)
        );
        assert_eq!(fs.fsync(f, 23), Err(FsError::VolumeFailed));

        // Reopening from disk recovers the last durable TXG cleanly.
        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut recovered = SnapFs::open(io, test_layout(), None, 32, false)
            .unwrap()
            .unwrap();
        assert_eq!(recovered.volume_state(), VolumeState::Clean);
        let rf = recovered.lookup_path(b"/safe.txt").unwrap().handle;
        let mut buf = [0u8; 16];
        let n = recovered.read(rf, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"good-data");

        // Flush error during fsync also poisons volume permanently.
        recovered.write(rf, 0, b"pending-flush", 30).unwrap();
        recovered.io_mut().fail_next_flush = true;
        let ferr = recovered.fsync(rf, 31).unwrap_err();
        assert!(ferr.is_io_error());
        assert_eq!(recovered.volume_state(), VolumeState::Failed);
        recovered.io_mut().clear_faults();
        assert_eq!(recovered.sync(32), Err(FsError::VolumeFailed));

        let (_pool2, mut io2) = recovered.into_parts();
        io2.simulate_power_loss();
        let mut recovered2 = SnapFs::open(io2, test_layout(), None, 32, false)
            .unwrap()
            .unwrap();
        let rf2 = recovered2.lookup_path(b"/safe.txt").unwrap().handle;
        let n2 = recovered2.read(rf2, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n2], b"good-data");
    }

    #[test]
    fn fs_error_display_and_io_classification() {
        let cases = [
            (FsError::NotFound, false),
            (FsError::AlreadyExists, false),
            (FsError::NotDirectory, false),
            (FsError::IsDirectory, false),
            (FsError::DirectoryNotEmpty, false),
            (FsError::InvalidArgument, false),
            (FsError::NameTooLong, false),
            (FsError::StaleHandle, false),
            (FsError::NoSpace, false),
            (FsError::VolumeFailed, true),
            (FsError::Io(BlockIoError::IoError), true),
            (FsError::Dir(DirError::Io(BlockIoError::IoError)), true),
            (FsError::Dir(DirError::NotFound), false),
            (
                FsError::ObjSet(ObjSetError::Cow(CowError::Tree(TreeError::Io(
                    BlockIoError::IoError,
                )))),
                true,
            ),
        ];
        for (err, expect_io) in cases {
            assert_eq!(
                err.is_io_error(),
                expect_io,
                "unexpected is_io_error for {err:?}"
            );
            assert!(!format!("{err}").is_empty());
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct PoolStateSnap {
        allocatable: u64,
        on_disk_free: u64,
        pending_allocated: Vec<BlkPtr>,
        pending_freed: Vec<BlkPtr>,
        object_count: u64,
        next_generation: u64,
        next_object_id: u64,
        root_attr: FileAttr,
    }

    fn snap_state(fs: &mut SnapFs<FaultMemIo>) -> PoolStateSnap {
        let root = fs.root();
        let root_attr = fs.getattr(root).unwrap();
        PoolStateSnap {
            allocatable: fs.pool().allocator().allocatable_blocks(),
            on_disk_free: fs.pool().allocator().on_disk_free_blocks(),
            pending_allocated: fs.pool().pending_allocated().to_vec(),
            pending_freed: fs.pool().pending_freed().to_vec(),
            object_count: fs.pool().objset().object_count(),
            next_generation: fs.pool().objset().next_generation(),
            next_object_id: fs.pool().objset().next_object_id(),
            root_attr,
        }
    }

    fn assert_clean_and_unchanged(
        fs: &mut SnapFs<FaultMemIo>,
        before: &PoolStateSnap,
        label: &str,
    ) {
        assert_eq!(
            fs.volume_state(),
            VolumeState::Clean,
            "{label}: volume state"
        );
        let after = snap_state(fs);
        assert_eq!(&after, before, "{label}: pool state changed after error");
        let sync_res = fs.sync(999_999).unwrap();
        assert!(
            !sync_res.wrote_uberblock,
            "{label}: failed op left dirty state committed by sync"
        );
    }

    #[test]
    fn dir_mutation_post_dir_fault_rolls_back_atomically() {
        let mut fs = mount_fresh(false);
        let d1 = fs.mkdir_path(b"/d1", dir_meta(10)).unwrap();
        let d2 = fs.mkdir_path(b"/d2", dir_meta(11)).unwrap();
        let empty_dir = fs.mkdir_path(b"/d1/empty", dir_meta(12)).unwrap();
        let f_src = fs.create_path(b"/d1/src", file_meta(13)).unwrap();
        let f_dst = fs.create_path(b"/d2/dst", file_meta(14)).unwrap();
        fs.write(f_src, 0, b"src-bytes", 15).unwrap();
        fs.write(f_dst, 0, b"dst-bytes", 16).unwrap();
        fs.sync(20).unwrap();

        // 1. create: CommitDeltas & TouchParent
        for step in [PostDirStep::CommitDeltas, PostDirStep::TouchParent] {
            let before = snap_state(&mut fs);
            let d1_before = fs.getattr(d1).unwrap();
            fs.inject_post_dir_fault = Some((step, FsError::NoSpace));
            assert_eq!(
                fs.create(d1, b"new_file", file_meta(100)),
                Err(FsError::NoSpace)
            );
            assert_eq!(fs.lookup_path(b"/d1/new_file"), Err(FsError::NotFound));
            assert_eq!(fs.getattr(d1).unwrap(), d1_before);
            assert_clean_and_unchanged(&mut fs, &before, &format!("create/{step:?}"));
        }

        // 2. mkdir: CommitDeltas & TouchParent
        for step in [PostDirStep::CommitDeltas, PostDirStep::TouchParent] {
            let before = snap_state(&mut fs);
            let d1_before = fs.getattr(d1).unwrap();
            fs.inject_post_dir_fault = Some((step, FsError::NoSpace));
            assert_eq!(
                fs.mkdir(d1, b"new_dir", dir_meta(101)),
                Err(FsError::NoSpace)
            );
            assert_eq!(fs.lookup_path(b"/d1/new_dir"), Err(FsError::NotFound));
            assert_eq!(fs.getattr(d1).unwrap(), d1_before);
            assert_clean_and_unchanged(&mut fs, &before, &format!("mkdir/{step:?}"));
        }

        // 3. unlink: CommitDeltas, TouchParent, FreeRemoved
        for step in [
            PostDirStep::CommitDeltas,
            PostDirStep::TouchParent,
            PostDirStep::FreeRemoved,
        ] {
            let before = snap_state(&mut fs);
            let d1_before = fs.getattr(d1).unwrap();
            let f_before = fs.getattr(f_src).unwrap();
            fs.inject_post_dir_fault = Some((step, FsError::NoSpace));
            assert_eq!(fs.unlink(d1, b"src", 102), Err(FsError::NoSpace));
            assert_eq!(fs.lookup_path(b"/d1/src").unwrap().handle, f_src);
            assert_eq!(fs.getattr(d1).unwrap(), d1_before);
            assert_eq!(fs.getattr(f_src).unwrap(), f_before);
            assert_clean_and_unchanged(&mut fs, &before, &format!("unlink/{step:?}"));
        }

        // 4. rmdir: CommitDeltas, TouchParent, FreeRemoved
        for step in [
            PostDirStep::CommitDeltas,
            PostDirStep::TouchParent,
            PostDirStep::FreeRemoved,
        ] {
            let before = snap_state(&mut fs);
            let d1_before = fs.getattr(d1).unwrap();
            let empty_before = fs.getattr(empty_dir).unwrap();
            fs.inject_post_dir_fault = Some((step, FsError::NoSpace));
            assert_eq!(fs.rmdir(d1, b"empty", 103), Err(FsError::NoSpace));
            assert_eq!(fs.lookup_path(b"/d1/empty").unwrap().handle, empty_dir);
            assert_eq!(fs.getattr(d1).unwrap(), d1_before);
            assert_eq!(fs.getattr(empty_dir).unwrap(), empty_before);
            assert_clean_and_unchanged(&mut fs, &before, &format!("rmdir/{step:?}"));
        }

        // 5. cross-dir rename over existing file: CommitDeltas, TouchParent, TouchDst, FreeRemoved
        for step in [
            PostDirStep::CommitDeltas,
            PostDirStep::TouchParent,
            PostDirStep::TouchDst,
            PostDirStep::FreeRemoved,
        ] {
            let before = snap_state(&mut fs);
            let d1_before = fs.getattr(d1).unwrap();
            let d2_before = fs.getattr(d2).unwrap();
            let dst_before = fs.getattr(f_dst).unwrap();
            fs.inject_post_dir_fault = Some((step, FsError::NoSpace));
            assert_eq!(
                fs.rename(d1, b"src", d2, b"dst", 104),
                Err(FsError::NoSpace)
            );
            assert_eq!(fs.lookup_path(b"/d1/src").unwrap().handle, f_src);
            assert_eq!(fs.lookup_path(b"/d2/dst").unwrap().handle, f_dst);
            assert_eq!(fs.getattr(d1).unwrap(), d1_before);
            assert_eq!(fs.getattr(d2).unwrap(), d2_before);
            assert_eq!(fs.getattr(f_dst).unwrap(), dst_before);
            assert_clean_and_unchanged(&mut fs, &before, &format!("rename/{step:?}"));
        }

        // Verify a real subsequent rename + fsync still succeeds cleanly.
        fs.rename(d1, b"src", d2, b"dst", 105).unwrap();
        assert_eq!(fs.lookup_path(b"/d1/src"), Err(FsError::NotFound));
        assert_eq!(fs.lookup_path(b"/d2/dst").unwrap().handle, f_src);
        assert_eq!(fs.getattr(f_dst), Err(FsError::NotFound));
        assert!(fs.sync(106).unwrap().wrote_uberblock);
    }

    #[test]
    fn real_nospace_during_dir_and_file_ops_rolls_back_cleanly() {
        // Minimal data region (64 blocks) so natural ENOSPC is hit quickly.
        let layout = PoolLayout::new(136, 8).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x77; 32], 16, 10, false).unwrap();
        let filler = fs.create_path(b"/filler", file_meta(11)).unwrap();

        // Fill data region leaving zero blocks for further writes/dirs.
        let mut written_blocks = 0u64;
        loop {
            let mut blk = vec![0xA5u8; BLOCK_SIZE];
            blk[0] = (written_blocks & 0xFF) as u8;
            match fs.write(filler, written_blocks * BLOCK_SIZE as u64, &blk, 12) {
                Ok(_) => written_blocks += 1,
                Err(FsError::NoSpace) => break,
                Err(other) => panic!("unexpected error filling pool: {other:?}"),
            }
        }
        assert!(written_blocks > 0);
        assert_eq!(fs.volume_state(), VolumeState::Clean);

        // Creating a file when only 1 block remains (tree growth needed 2) uses it.
        // Loop until `allocatable_blocks() == 0` so the next create/mkdir hits ENOSPC.
        let mut extra = 0u64;
        while fs.pool().allocator().allocatable_blocks() > 0 {
            let name = format!("pad_{extra}");
            match fs.create(fs.root(), name.as_bytes(), file_meta(15 + extra)) {
                Ok(_) => extra += 1,
                Err(FsError::NoSpace) => break,
                Err(other) => panic!("unexpected error draining pool: {other:?}"),
            }
        }
        assert_eq!(fs.volume_state(), VolumeState::Clean);

        let before = snap_state(&mut fs);
        assert_eq!(
            fs.create_path(b"/overflow_file", file_meta(20)),
            Err(FsError::NoSpace)
        );
        assert_eq!(fs.lookup_path(b"/overflow_file"), Err(FsError::NotFound));
        assert_eq!(
            fs.mkdir_path(b"/overflow_dir", dir_meta(21)),
            Err(FsError::NoSpace)
        );
        assert_eq!(fs.lookup_path(b"/overflow_dir"), Err(FsError::NotFound));
        assert_eq!(fs.volume_state(), VolumeState::Clean);
        assert_eq!(snap_state(&mut fs), before);
    }

    #[test]
    fn io_error_in_run_atomic_poisons_volume_instead_of_rolling_back() {
        let mut fs = mount_fresh(false);
        let root = fs.root();
        fs.inject_post_dir_fault =
            Some((PostDirStep::TouchParent, FsError::Io(BlockIoError::IoError)));
        let err = fs.create(root, b"boom", file_meta(50)).unwrap_err();
        assert!(err.is_io_error());
        assert_eq!(fs.volume_state(), VolumeState::Failed);
        assert_eq!(fs.sync(51), Err(FsError::VolumeFailed));
    }

    #[test]
    fn fsync_meta_dnode_read_io_error_poisons_volume() {
        let mut fs = mount_fresh(false);
        let root = fs.root();
        let meta_blk = fs.pool().objset().meta_dnode().root_bp.offset_blocks;
        assert!(!meta_blk.is_hole());
        fs.pool_mut().cache_mut().clear_unpinned();
        fs.io_mut().fail_read_block = Some(meta_blk);
        let err = fs.fsync(root, 60).unwrap_err();
        assert!(err.is_io_error());
        assert_eq!(fs.volume_state(), VolumeState::Failed);
        fs.io_mut().clear_faults();
        assert_eq!(fs.sync(61), Err(FsError::VolumeFailed));
    }

    #[test]
    fn fsync_coalesces_64k_to_256k_group_commit_with_no_sequence_gaps() {
        // 32 primary + 256 log (1 MiB, half = 512 KiB) + 480 data + 32 mirror = 800 blocks.
        let layout = PoolLayout::new(800, 256).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x51; 32], 64, 1_000, false).unwrap();

        let f = fs.create_path(b"/big.bin", file_meta(10)).unwrap();
        // 80 sequential 4 KiB writes = 320 KiB -> coalesces into [256 KiB, 64 KiB].
        for i in 0..80u64 {
            let blk = vec![(i & 0xFF) as u8; BLOCK_SIZE];
            fs.write(f, i * BLOCK_SIZE as u64, &blk, 20 + i).unwrap();
        }
        assert_eq!(fs.pending_log_ops_len(), 81);

        let flushes_before = fs.io().flush_count;
        let res1 = fs.fsync(f, 200).unwrap();
        assert!(!res1.wrote_uberblock);
        assert_eq!(res1.committed_txg, Txg::new(1));
        assert_eq!(fs.io().flush_count - flushes_before, 1);

        let s1 = fs.last_fsync_summary().unwrap().clone();
        // seq 0 = Create, seq 1 = 256 KiB Write, seq 2 = 64 KiB Write.
        assert_eq!(s1.first_seq, 0);
        assert_eq!(s1.last_seq, 2);
        assert_eq!(s1.records.len(), 3);
        assert_eq!(s1.records[0].seq, 0);
        assert_eq!(s1.records[1].seq, 1);
        assert_eq!(s1.records[2].seq, 2);
        // 256 KiB + header = 65 blocks; 64 KiB + header = 17 blocks.
        assert_eq!(s1.records[1].len_blocks, 65);
        assert_eq!(s1.records[2].len_blocks, 17);
        assert_eq!(fs.log_writer().next_seq(), 3);

        // 16 more sequential 4 KiB writes = 64 KiB -> coalesces into 1 record at seq 3.
        for i in 80..96u64 {
            let blk = vec![(i & 0xFF) as u8; BLOCK_SIZE];
            fs.write(f, i * BLOCK_SIZE as u64, &blk, 300 + i).unwrap();
        }
        let flushes_before2 = fs.io().flush_count;
        let res2 = fs.fsync(f, 400).unwrap();
        assert!(!res2.wrote_uberblock);
        assert_eq!(fs.io().flush_count - flushes_before2, 1);
        let s2 = fs.last_fsync_summary().unwrap().clone();
        assert_eq!(s2.first_seq, 3);
        assert_eq!(s2.last_seq, 3);
        assert_eq!(s2.records[0].len_blocks, 17);
        assert_eq!(fs.log_writer().next_seq(), 4);

        // Crash and reopen with a fresh session key -> all 96 blocks recovered intact.
        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut reopened =
            SnapFs::open_with_session_key(io, layout, None, [0x99; 32], 64, false, 500)
                .unwrap()
                .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::EndOfLog)
        );
        assert!(reopened.log_writer().is_key_committed());
        assert_eq!(reopened.log_writer().next_seq(), 4);

        let rf = reopened.lookup_path(b"/big.bin").unwrap().handle;
        let mut read_buf = vec![0u8; 96 * BLOCK_SIZE];
        assert_eq!(
            reopened.read(rf, 0, &mut read_buf).unwrap(),
            96 * BLOCK_SIZE
        );
        for i in 0..96usize {
            assert!(
                read_buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]
                    .iter()
                    .all(|&b| b == (i as u8)),
                "mismatch in block {i}"
            );
        }
    }

    #[test]
    fn fsync_tiny_ring_forces_txg_commit_and_clears_ring_without_gaps() {
        let layout = test_layout(); // 8 log blocks.
        let mut fs = mount_fresh(false);
        let root = fs.root();

        // 4 rounds of Create + Write (2 blocks each) completely fill the 8-block ring.
        let mut handles = Vec::new();
        for i in 0..4u64 {
            let name = format!("f{i}");
            let h = fs.create(root, name.as_bytes(), file_meta(10 + i)).unwrap();
            let data = vec![0x10 + i as u8; 100];
            fs.write(h, 0, &data, 20 + i).unwrap();
            let res = fs.fsync(h, 30 + i).unwrap();
            assert!(!res.wrote_uberblock, "round {i} should fit in intent log");
            assert_eq!(fs.log_writer().next_seq(), (i + 1) * 2);
            handles.push(h);
        }
        assert_eq!(fs.log_writer().used_blocks(), 8);
        assert_eq!(fs.log_writer().free_blocks(), 0);

        // Round 5 overflows the ring -> forces TXG commit advancing watermark to seq 8 and clears ring.
        let f4 = fs.create(root, b"f4", file_meta(50)).unwrap();
        fs.write(f4, 0, &[0x54u8; 100], 51).unwrap();
        let forced = fs.fsync(f4, 52).unwrap();
        assert!(forced.wrote_uberblock);
        assert_eq!(forced.committed_txg, Txg::new(2));
        assert_eq!(forced.uberblock.as_ref().unwrap().log_replay_from, 8);
        assert_eq!(fs.log_writer().used_blocks(), 0);
        assert_eq!(fs.log_writer().free_blocks(), 8);
        assert_eq!(fs.log_writer().next_seq(), 8);

        // Next write appends cleanly onto the cleared ring at seq 8 (zero sequence gaps).
        fs.write(f4, 100, &[0x65u8; 50], 60).unwrap();
        let after = fs.fsync(f4, 61).unwrap();
        assert!(!after.wrote_uberblock);
        let s = fs.last_fsync_summary().unwrap();
        assert_eq!(s.first_seq, 8);
        assert_eq!(s.last_seq, 8);
        assert_eq!(fs.log_writer().next_seq(), 9);

        // Crash and reopen -> clean EndOfLog replay recovers post-checkpoint append plus all TXG 2 files.
        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut reopened = SnapFs::open(io, layout, None, 32, false).unwrap().unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::EndOfLog)
        );
        for i in 0..4u64 {
            let name = format!("/f{i}");
            let h = reopened.lookup_path(name.as_bytes()).unwrap().handle;
            let mut buf = [0u8; 100];
            assert_eq!(reopened.read(h, 0, &mut buf).unwrap(), 100);
            assert!(buf.iter().all(|&b| b == 0x10 + i as u8));
        }
        let rf4 = reopened.lookup_path(b"/f4").unwrap().handle;
        let mut buf4 = [0u8; 150];
        assert_eq!(reopened.read(rf4, 0, &mut buf4).unwrap(), 150);
        assert!(buf4[..100].iter().all(|&b| b == 0x54));
        assert!(buf4[100..].iter().all(|&b| b == 0x65));
    }

    #[test]
    fn fsync_large_write_exceeding_half_ring_bypasses_to_txg_commit() {
        let layout = test_layout(); // 8 blocks = 32 KiB, half ring = 16 KiB.
        let mut fs = mount_fresh(false);
        let f = fs.create_path(b"/large.bin", file_meta(10)).unwrap();
        fs.write(f, 0, b"small-prefix", 11).unwrap();
        let r1 = fs.fsync(f, 12).unwrap();
        assert!(!r1.wrote_uberblock);
        assert_eq!(fs.log_writer().next_seq(), 2);

        // 16 KiB payload + 101 B header overhead > 16 KiB half ring -> BypassRequired -> TXG commit.
        let big = vec![0x7Au8; 4 * BLOCK_SIZE];
        fs.write(f, 16, &big, 20).unwrap();
        let r2 = fs.fsync(f, 21).unwrap();
        assert!(r2.wrote_uberblock);
        assert_eq!(r2.committed_txg, Txg::new(2));
        assert_eq!(fs.log_writer().used_blocks(), 0);
        assert_eq!(fs.log_writer().free_blocks(), 8);
        assert_eq!(fs.log_writer().next_seq(), 2);

        // Crash and reopen verifies both the small logged prefix and the bypassed 16 KiB write.
        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut reopened = SnapFs::open(io, layout, None, 32, false).unwrap().unwrap();
        let rf = reopened.lookup_path(b"/large.bin").unwrap().handle;
        let mut check = vec![0u8; 16 + big.len()];
        assert_eq!(reopened.read(rf, 0, &mut check).unwrap(), check.len());
        assert_eq!(&check[..12], b"small-prefix");
        assert_eq!(&check[12..16], &[0u8; 4]);
        assert_eq!(&check[16..], big.as_slice());
    }

    #[test]
    fn ops_without_session_key_are_not_queued_and_fsync_commits_them() {
        let layout = test_layout();
        let (_pool, io) = mount_fresh(false).into_parts();
        let mut fs = SnapFs::open(io, layout, None, 32, false).unwrap().unwrap();
        assert!(!fs.log_writer().is_key_committed());

        let f = fs.create_path(b"/f", file_meta(10)).unwrap();
        fs.write(f, 0, b"kept", 11).unwrap();
        assert_eq!(fs.pending_log_ops_len(), 0);
        assert!(fs.fsync(f, 12).unwrap().wrote_uberblock);
        // Nothing changed since, so another `fsync` is free.
        let writes = fs.io().write_count;
        assert!(!fs.fsync(f, 13).unwrap().wrote_uberblock);
        assert_eq!(fs.io().write_count, writes);

        // Unqueued changes also survive a key rotation, which starts a new log.
        fs.write(f, 4, b" too", 14).unwrap();
        fs.rotate_log_key([0x66; 32], 15).unwrap();
        fs.setattr(
            f,
            SetAttr {
                mode: Some(0o100_600),
                ..SetAttr::default()
            },
        )
        .unwrap();
        assert_eq!(fs.pending_log_ops_len(), 1);
        assert!(!fs.fsync(f, 16).unwrap().wrote_uberblock);

        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut reopened = SnapFs::open(io, layout, None, 32, false).unwrap().unwrap();
        let mut buf = [0u8; 16];
        let n = reopened.read(f, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"kept too");
        assert_eq!(reopened.getattr(f).unwrap().mode, 0o100_600);
    }

    #[test]
    fn oversized_fsync_queue_is_dropped_and_next_fsync_commits_everything() {
        const CHUNK: usize = 64 * 1024;
        // 32 primary + 512 log (2 MiB) + 1024 data + 32 mirror = 1600 blocks.
        let layout = PoolLayout::new(1600, 512).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x3C; 32], 64, 1_000, false).unwrap();
        let big = fs.create_path(b"/big", file_meta(10)).unwrap();
        let small = fs.create_path(b"/small", file_meta(11)).unwrap();
        assert!(!fs.fsync(small, 12).unwrap().wrote_uberblock);

        // Each 64 KiB write needs 17 log blocks with its header, so 15 fit in 1 MiB.
        let chunk = |i: usize| vec![i as u8 + 1; CHUNK];
        for i in 0..15 {
            fs.write(big, (i * CHUNK) as u64, &chunk(i), 20).unwrap();
        }
        assert_eq!(fs.pending_log_ops_len(), 15);
        assert!(fs.pending_log_bytes <= MAX_PENDING_LOG_BYTES);
        fs.write(big, (15 * CHUNK) as u64, &chunk(15), 20).unwrap();
        assert_eq!(fs.pending_log_ops_len(), 0);

        // A later small write must not be logged without the dropped ones.
        fs.write(small, 0, b"small", 21).unwrap();
        assert_eq!(fs.pending_log_ops_len(), 0);
        assert!(fs.fsync(small, 22).unwrap().wrote_uberblock);

        // The commit covers everything, so the log is in use again.
        fs.write(small, 5, b" logged", 23).unwrap();
        assert_eq!(fs.pending_log_ops_len(), 1);
        assert!(!fs.fsync(small, 24).unwrap().wrote_uberblock);

        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut reopened = SnapFs::open(io, layout, None, 64, false).unwrap().unwrap();
        let mut buf = vec![0u8; CHUNK];
        for i in 0..16 {
            let n = reopened.read(big, (i * CHUNK) as u64, &mut buf).unwrap();
            assert_eq!(n, CHUNK);
            assert!(buf == chunk(i), "chunk {i} lost");
        }
        let n = reopened.read(small, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"small logged");
    }

    /// Overwrites one block with an increasing counter until `stop` returns true.
    fn overwrite_until(
        fs: &mut SnapFs<FaultMemIo>,
        f: ObjHandle,
        mut stop: impl FnMut(&SnapFs<FaultMemIo>, u64) -> bool,
    ) -> Result<(), FsError> {
        for i in 1u64.. {
            fs.write(f, 0, &i.to_le_bytes(), 100 + i)?;
            if stop(fs, i) {
                break;
            }
        }
        Ok(())
    }

    /// Volume whose data region holds more overwrites than one TXG may keep open.
    fn mount_for_oversized_txg() -> (SnapFs<FaultMemIo>, PoolLayout, ObjHandle) {
        let layout = PoolLayout::new(6072, 8).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x2D; 32], 32, 1_000, false).unwrap();
        let f = fs.create_path(b"/f", file_meta(10)).unwrap();
        fs.sync(11).unwrap();
        (fs, layout, f)
    }

    #[test]
    fn oversized_open_txg_commits_between_operations_without_fsync() {
        let (mut fs, layout, f) = mount_for_oversized_txg();
        let start = fs.pool().committed_txg();
        let mut last = 0;
        let mut most = 0;
        overwrite_until(&mut fs, f, |fs, i| {
            last = i;
            most = most.max(fs.pool().uncommitted_bytes());
            fs.pool().committed_txg() > start
        })
        .unwrap();
        assert!(most >= MAX_UNCOMMITTED_TXG_BYTES);
        assert!(most < MAX_UNCOMMITTED_TXG_BYTES + 1024);
        assert!(fs.pool().uncommitted_bytes() < 1024);

        // The commit ran before write `last`, so exactly the earlier ones survive.
        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut reopened = SnapFs::open(io, layout, None, 32, false).unwrap().unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(reopened.read(f, 0, &mut buf).unwrap(), 8);
        assert_eq!(u64::from_le_bytes(buf), last - 1);
    }

    #[test]
    fn oversized_open_txg_commit_failures() {
        let over =
            |fs: &SnapFs<FaultMemIo>, _| fs.pool().uncommitted_bytes() >= MAX_UNCOMMITTED_TXG_BYTES;

        // An I/O error fails the operation and latches the volume.
        let (mut fs, _, f) = mount_for_oversized_txg();
        overwrite_until(&mut fs, f, over).unwrap();
        fs.io_mut().fail_next_write = true;
        assert_eq!(
            fs.write(f, 0, b"x", 9_000),
            Err(FsError::Io(BlockIoError::IoError))
        );
        assert_eq!(fs.volume_state(), VolumeState::Failed);

        // So does any other error except having no space, here from a log writer
        // that belongs to a different layout.
        let (mut fs, _, f) = mount_for_oversized_txg();
        overwrite_until(&mut fs, f, over).unwrap();
        fs.writer = IntentLogWriter::new(PoolLayout::new(6072, 16).unwrap(), 0, 0).unwrap();
        assert_eq!(
            fs.write(f, 0, b"x", 9_000),
            Err(FsError::IntentLog(IntentLogError::LayoutMismatch))
        );

        // Callers that route freed blocks themselves keep control of commits.
        let (mut fs, _, f) = mount_for_oversized_txg();
        fs.set_auto_drain_deferred_frees(false);
        let start = fs.pool().committed_txg();
        assert_eq!(
            overwrite_until(&mut fs, f, |_, _| false),
            Err(FsError::NoSpace)
        );
        assert_eq!(fs.pool().committed_txg(), start);
        assert!(fs.pool().uncommitted_bytes() > MAX_UNCOMMITTED_TXG_BYTES);

        // With no space for the commit, an operation that needs none still works,
        // and `sync` is what reports the error.
        fs.pool_mut().take_space(0);
        fs.set_auto_drain_deferred_frees(true);
        let mode = SetAttr {
            mode: Some(0o100_600),
            ..SetAttr::default()
        };
        assert_eq!(fs.setattr(f, mode).unwrap().mode, 0o100_600);
        assert_eq!(fs.pool().committed_txg(), start);
        assert_eq!(fs.sync(9_001), Err(FsError::NoSpace));
        assert_eq!(fs.volume_state(), VolumeState::Clean);
    }

    #[test]
    fn replayed_unlinks_are_reaped_or_make_way_for_a_reused_object() {
        let layout = PoolLayout::new(1600, 512).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x3C; 32], 64, 1_000, false).unwrap();
        let mut files = Vec::new();
        for path in [&b"/a"[..], b"/b", b"/c"] {
            let f = fs.create_path(path, file_meta(10)).unwrap();
            fs.write(f, 0, path, 11).unwrap();
            files.push(f);
        }
        fs.sync(12).unwrap();

        // `/d` reuses the slot of `/a`; the slot of `/b` stays free.
        fs.unlink_path(b"/a", 13).unwrap();
        let d = fs.create_path(b"/d", file_meta(14)).unwrap();
        assert_eq!(d.id, files[0].id);
        fs.write(d, 0, b"new", 15).unwrap();
        fs.rename_path(b"/c", b"/b", 16).unwrap();
        assert_eq!(fs.pool().objset().unlinked_count(), 0);
        let objects = fs.pool().objset().object_count();
        assert!(!fs.fsync(d, 17).unwrap().wrote_uberblock);

        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut fs = SnapFs::open(io, layout, None, 64, false).unwrap().unwrap();
        for (path, want) in [(&b"/d"[..], &b"new"[..]), (b"/b", b"/c")] {
            let f = fs.lookup_path(path).unwrap().handle;
            let mut buf = [0u8; 8];
            let n = fs.read(f, 0, &mut buf).unwrap();
            assert_eq!(&buf[..n], want);
        }
        assert_eq!(fs.lookup_path(b"/a"), Err(FsError::NotFound));

        // Nothing has been freed for `/b` yet, which is what `recover_unlinked` is for.
        assert_eq!(fs.pool().objset().unlinked_count(), 1);
        assert_eq!(fs.getattr(files[1]).unwrap().nlink, 0);
        fs.recover_unlinked(18).unwrap();
        assert!(!fs.pool().is_dirty());
        assert_eq!(fs.getattr(files[1]), Err(FsError::NotFound));
        assert_eq!(fs.pool().objset().unlinked_count(), 0);
        assert_eq!(fs.pool().objset().object_count(), objects);
    }

    #[test]
    fn files_that_could_not_be_freed_for_lack_of_heap_are_tried_again() {
        let layout = PoolLayout::new(1600, 512).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x3C; 32], 64, 1_000, false).unwrap();
        fs.keep_unlinked();
        let files = [&b"/a"[..], b"/b"].map(|path| {
            let file = fs.create_path(path, file_meta(10)).unwrap();
            fs.write(file, 0, &[7; 64 * BLOCK_SIZE], 11).unwrap();
            file
        });
        fs.sync(12).unwrap();
        for path in [&b"/a"[..], b"/b"] {
            fs.unlink_path(path, 13).unwrap();
        }
        fs.sync(14).unwrap();
        let free = fs.pool().headroom();

        fs.set_heap_check(|_, total| total <= 256 * 1024);
        fs.reap_unlinked(15, |_| {}).unwrap();
        for file in files {
            assert_eq!(fs.getattr(file).unwrap().used_blocks, 65);
        }
        assert!(!fs.can_reap_again());
        fs.set_heap_check(|_, _| true);
        assert!(fs.can_reap_again());
        fs.reap_unlinked(16, |_| {}).unwrap();
        assert!(!fs.has_unlinked() && !fs.can_reap_again());
        for file in files {
            assert_eq!(fs.getattr(file), Err(FsError::NotFound));
        }
        fs.sync(17).unwrap();
        assert!(fs.pool().headroom() >= free + 128);
    }

    #[test]
    fn kept_files_stay_usable_until_they_are_reaped_and_replay_the_same_way() {
        let layout = PoolLayout::new(1600, 512).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x3C; 32], 64, 1_000, false).unwrap();
        fs.keep_unlinked();
        let a = fs.create_path(b"/a", file_meta(10)).unwrap();
        let b = fs.create_path(b"/b", file_meta(10)).unwrap();
        fs.write(a, 0, b"first", 11).unwrap();
        fs.sync(12).unwrap();

        // Everything but a new name still works on a file without one.
        fs.unlink_path(b"/a", 13).unwrap();
        fs.rename_path(b"/b", b"/b2", 13).unwrap();
        assert!(fs.has_unlinked());
        fs.write(a, 0, b"second", 14).unwrap();
        fs.truncate(a, 3, 15).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(fs.read(a, 0, &mut buf), Ok(3));
        assert_eq!(&buf[..3], b"sec");
        assert_eq!(fs.getattr(a).unwrap().nlink, 0);
        assert_eq!(fs.link(a, fs.root(), b"again", 16), Err(FsError::NotFound));

        // Only a file that is not in use is freed, and its slot is then free too.
        let c = fs.create_path(b"/c", file_meta(17)).unwrap();
        assert_ne!(c.id, a.id);
        fs.reap_unlinked(18, |mark| [a, b, a].into_iter().for_each(mark))
            .unwrap();
        assert!(fs.has_unlinked());
        fs.fsync(a, 18).unwrap();
        fs.reap_unlinked(19, |mark| mark(b)).unwrap();
        assert!(!fs.has_unlinked());
        assert_eq!(fs.getattr(a), Err(FsError::NotFound));
        let d = fs.create_path(b"/d", file_meta(20)).unwrap();
        assert_eq!(d.id, a.id);
        fs.write(d, 0, b"new", 21).unwrap();
        assert!(!fs.fsync(d, 22).unwrap().wrote_uberblock);

        // The log has the writes to `a` after its `unlink`, but not when it was freed.
        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut fs = SnapFs::open(io, layout, None, 64, false).unwrap().unwrap();
        for (path, file, size) in [(&b"/b2"[..], b, 0), (b"/c", c, 0), (b"/d", d, 3)] {
            assert_eq!(fs.lookup_path(path).unwrap().handle, file);
            assert_eq!(fs.getattr(file).unwrap().size, size);
        }
        assert_eq!(fs.lookup_path(b"/a"), Err(FsError::NotFound));
        assert!(!fs.has_unlinked());
    }

    /// Makes a synced volume with an empty `/small` and with `/big`, `blocks` long.
    fn mount_with_big_file(total_blocks: u64, blocks: u64) -> (SnapFs<FaultMemIo>, PoolLayout) {
        let layout = PoolLayout::new(total_blocks, 8).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x2D; 32], 32, 1_000, false).unwrap();
        let big = fs.create_path(b"/big", file_meta(10)).unwrap();
        fs.create_path(b"/small", file_meta(10)).unwrap();
        let chunk = vec![1u8; 128 * BLOCK_SIZE];
        for first in (0..blocks).step_by(128) {
            let len = (blocks - first).min(128) as usize * BLOCK_SIZE;
            fs.write(big, first * BLOCK_SIZE as u64, &chunk[..len], 11)
                .unwrap();
        }
        fs.sync(12).unwrap();
        (fs, layout)
    }

    #[test]
    fn a_large_file_is_freed_with_little_space_left() {
        type Shrink = fn(&mut SnapFs<FaultMemIo>, ObjHandle) -> Result<(), FsError>;
        // The fewest free blocks that are enough for a file which is freed at once
        // and for a larger one. `Pool::commit_txg` needs 3, a changed directory 1,
        // and a cut up to 3 for the indirect blocks above it.
        let cases: [(Shrink, u64, [u64; 2]); 6] = [
            (|fs, _| fs.unlink_path(b"/big", 13), 0, [4, 7]),
            (|fs, _| fs.rename_path(b"/small", b"/big", 13), 0, [4, 7]),
            (|fs, big| fs.truncate(big, 0, 13), 0, [3, 6]),
            (|fs, big| fs.truncate(big, 8 << 20, 13), 2048, [5, 6]),
            (
                |fs, big| fs.truncate(big, (8 << 20) + 4096, 13),
                2049,
                [6, 7],
            ),
            (|fs, big| fs.truncate(big, (8 << 20) + 1, 13), 2049, [7, 8]),
        ];
        for (size, blocks) in [(0, 5_888), (1, 12_288)] {
            let (fs, layout) = mount_with_big_file(14_000, blocks);
            let (_pool, io) = fs.into_parts();
            for (i, (shrink, keep, least)) in cases.into_iter().enumerate() {
                for free in (4..=24).chain([32, 48, 64, 80]) {
                    let what = alloc::format!("{blocks} blocks, case {i}, {free} free");
                    let mut copy = FaultMemIo::new(0);
                    copy.durable.clone_from(&io.durable);
                    let mut fs = SnapFs::open(copy, layout, None, 32, false)
                        .unwrap()
                        .unwrap();
                    let big = fs.lookup_path(b"/big").unwrap().handle;
                    fs.pool_mut().take_space(free);
                    let used = fs.pool().used_blocks();
                    let done = shrink(&mut fs, big);
                    // Even where there is too little space, commits still work.
                    fs.sync(14).unwrap_or_else(|e| panic!("{what}: {e}"));
                    if free >= least[size] {
                        done.unwrap_or_else(|e| panic!("{what}: {e}"));
                        let freed = used - fs.pool().used_blocks();
                        assert!(freed >= blocks - keep, "{what}: {freed} freed");
                    }
                }
            }
        }
    }

    #[test]
    fn a_volume_that_was_filled_up_can_be_emptied_again() {
        // Appends of `len` bytes to one file, with a `sync` after every `sync_every`.
        for (len, sync_every) in [
            (64 << 10, 1),
            (64 << 10, 7),
            (64 << 10, usize::MAX),
            (20_000, 3),
            (4096, 50),
            (1 << 20, 2),
        ] {
            for total_blocks in [3_000, 3_001, 3_002, 3_003, 18_000] {
                if total_blocks == 18_000 && len < 64 << 10 {
                    continue;
                }
                let layout = PoolLayout::new(total_blocks, 8).unwrap();
                let io = FaultMemIo::new(layout.total_blocks());
                let mut fs = SnapFs::format(io, layout, [0x2D; 32], 32, 1_000, false).unwrap();
                let log = fs.create_path(b"/log", file_meta(10)).unwrap();
                fs.sync(11).unwrap();
                let used = fs.pool().used_blocks();
                let data = vec![1u8; len];
                for i in 0.. {
                    match fs.write(log, (i * len) as u64, &data, 12) {
                        Ok(_) => {}
                        Err(FsError::NoSpace) => break,
                        Err(err) => panic!("{err}"),
                    }
                    if i % sync_every == sync_every - 1 {
                        fs.sync(13).unwrap();
                    }
                }
                // Little is left unused, and what was written can be committed.
                assert!(fs.pool().headroom() < 300, "{}", fs.pool().headroom());
                fs.sync(14).unwrap();
                fs.unlink_path(b"/log", 15).unwrap();
                fs.sync(16).unwrap();
                assert!(fs.pool().used_blocks() <= used);
            }
        }
    }

    #[test]
    fn a_volume_full_of_small_files_can_be_emptied_again() {
        let layout = PoolLayout::new(3_000, 8).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x2D; 32], 32, 1_000, false).unwrap();
        let root = fs.root();
        let used = fs.pool().used_blocks();
        let mut count = 0u32;
        loop {
            let name = alloc::format!("{count}");
            let made = fs.create(root, name.as_bytes(), file_meta(10));
            match made.and_then(|f| fs.write(f, 0, &[1; 100], 11)) {
                Ok(_) => count += 1,
                Err(FsError::NoSpace) => break,
                Err(err) => panic!("{err}"),
            }
        }
        assert!(count > 2_500, "{count}");
        for i in 0..count {
            let name = alloc::format!("{i}");
            fs.unlink(root, name.as_bytes(), 12).unwrap();
        }
        fs.sync(13).unwrap();
        assert!(fs.pool().used_blocks() < used + 100);
    }

    #[test]
    fn empty_files_can_be_changed_and_deleted_on_a_full_volume() {
        let layout = PoolLayout::new(1_500, 8).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x2D; 32], 32, 1_000, false).unwrap();
        let root = fs.root();
        let dir = fs.mkdir(root, b"dir", file_meta(10)).unwrap();
        // The object of each file in `dir` is in a block of its own, so changes to them write
        // many blocks and free none before the commit.
        let name = |i: usize| alloc::format!("{i}").into_bytes();
        let mut files = Vec::new();
        for i in 0..80 * crate::dnode::DNODES_PER_BLOCK {
            let parent = if i % crate::dnode::DNODES_PER_BLOCK == 0 {
                dir
            } else {
                root
            };
            let file = fs.create(parent, &name(i), file_meta(10)).unwrap();
            if parent == dir {
                files.push((i, file));
            }
        }
        let log = fs.create_path(b"/log", file_meta(10)).unwrap();
        let mut end = 0;
        while fs.write(log, end, &[1; BLOCK_SIZE], 11).is_ok() {
            end += BLOCK_SIZE as u64;
        }

        for &(i, file) in &files {
            match fs.truncate(file, 1 << 30, 12) {
                Ok(()) | Err(FsError::NoSpace) => {}
                Err(err) => panic!("{err}"),
            }
            assert!(fs.pool().headroom() >= RESERVED_BLOCKS, "file {i}");
        }
        // Commits in between make a little space enough for all of them.
        fs.truncate(log, end - 16 * BLOCK_SIZE as u64, 13).unwrap();
        fs.sync(13).unwrap();
        for &(_, file) in &files {
            fs.truncate(file, 1 << 29, 13).unwrap();
        }
        for &(i, _) in &files {
            fs.unlink(dir, &name(i), 14).unwrap();
            assert!(fs.pool().headroom() >= 0, "file {i}");
        }
        fs.sync(15).unwrap();
        fs.unlink_path(b"/log", 16).unwrap();
        fs.sync(17).unwrap();
        assert!(fs.pool().used_blocks() < 150, "{}", fs.pool().used_blocks());
    }

    #[test]
    fn deleting_a_fragmented_file_leaves_space_for_the_commit() {
        let layout = PoolLayout::new(4_000, 8).unwrap();
        let (mut freed, mut kept) = (0, 0);
        // Each freed block is an extent of its own. An allocation tree block holds 254.
        for blocks in 240..=256 {
            let io = FaultMemIo::new(layout.total_blocks());
            let mut fs = SnapFs::format(io, layout, [0x2D; 32], 32, 1_000, false).unwrap();
            // Their objects are in another block than the one of the root directory.
            for i in 0..crate::dnode::DNODES_PER_BLOCK {
                let path = alloc::format!("/{i}").into_bytes();
                fs.create_path(&path, file_meta(10)).unwrap();
            }
            let files = [&b"/a"[..], b"/b"].map(|p| fs.create_path(p, file_meta(10)).unwrap());
            for i in 0..blocks {
                for file in files {
                    fs.write_inner(file, i * BLOCK_SIZE as u64, &[1; BLOCK_SIZE], 11)
                        .unwrap();
                }
            }
            fs.sync(12).unwrap();
            let (_pool, io) = fs.into_parts();
            for free in 0..=12 {
                let mut copy = FaultMemIo::new(0);
                copy.durable.clone_from(&io.durable);
                let mut fs = SnapFs::open(copy, layout, None, 32, false)
                    .unwrap()
                    .unwrap();
                fs.pool_mut().take_space(free);
                let _ = fs.unlink_path(b"/a", 13);
                match fs.unlinked.len() {
                    0 => freed += 1,
                    _ => kept += 1,
                }
                fs.sync(14)
                    .unwrap_or_else(|e| panic!("{blocks} blocks, {free} free: {e}"));
            }
        }
        assert!(freed > 0 && kept > 0, "{freed} {kept}");
    }

    #[test]
    fn a_commit_works_if_there_is_headroom() {
        let layout = PoolLayout::new(1_500, 8).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x2D; 32], 32, 1_000, false).unwrap();
        let path = |i: usize| alloc::format!("/{i}").into_bytes();
        for i in 0..128 {
            fs.create_path(&path(i), file_meta(10)).unwrap();
        }
        fs.sync(11).unwrap();
        // Spread the blocks that the commit below replaces.
        for i in (0..128).step_by(16) {
            let file = fs.lookup_path(&path(i)).unwrap().handle;
            fs.truncate(file, 1 << 20, 11).unwrap();
            fs.sync(11).unwrap();
        }
        let (_pool, io) = fs.into_parts();
        let mut least = i64::MAX;
        // An allocation tree block holds 254 extents. Around that many, each block that the
        // commit replaces can make the tree larger.
        for extents in 235..=256 {
            for free in 8..=20 {
                let mut copy = FaultMemIo::new(0);
                copy.durable.clone_from(&io.durable);
                let mut fs = SnapFs::open(copy, layout, None, 32, false)
                    .unwrap()
                    .unwrap();
                let taken = fs.pool_mut().take_space(0);
                // At the end of the volume, none of them is next to a replaced block.
                let (rest, run) = taken.split_at(taken.len() - free);
                fs.pool_mut()
                    .with_allocator_mut(|allocator| {
                        for &block in run {
                            allocator.free_immediate(block).unwrap();
                        }
                        for &block in rest.iter().rev().skip(1).step_by(2).take(extents) {
                            allocator.mark_on_disk_free(block).unwrap();
                        }
                    })
                    .unwrap();
                for i in (0..128).step_by(16) {
                    let file = fs.lookup_path(&path(i)).unwrap().handle;
                    fs.truncate_inner(file, 1 << 21, 12).unwrap();
                }
                let headroom = fs.pool().headroom();
                if headroom >= 0 {
                    least = least.min(headroom);
                    fs.sync(13)
                        .unwrap_or_else(|e| panic!("{extents} extents, {free} free: {e}"));
                }
            }
        }
        assert_eq!(least, 0);
    }

    #[test]
    fn held_space_stays_free_for_the_caller() {
        let layout = PoolLayout::new(200, 8).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x2D; 32], 32, 1_000, false).unwrap();
        let root = fs.root();
        let held = fs.create(root, b"held", file_meta(1)).unwrap();
        let other = fs.create(root, b"other", file_meta(1)).unwrap();
        let free = fs.free_blocks();
        assert_eq!(fs.hold_space(free + 1), Err(FsError::NoSpace));
        fs.hold_space(50).unwrap();
        assert_eq!(fs.free_blocks(), free - 50);
        // What does not fit leaves the old number.
        assert_eq!(fs.hold_space(free + 1), Err(FsError::NoSpace));
        assert_eq!(fs.free_blocks(), free - 50);

        let block = [1u8; BLOCK_SIZE];
        let write = |fs: &mut SnapFs<_>, file, count: u64| {
            (0..count).find_map(|i| fs.write(file, i * BLOCK_SIZE as u64, &block, 2).err())
        };
        assert_eq!(write(&mut fs, other, 200), Some(FsError::NoSpace));
        assert!(fs.free_blocks() < 10, "{}", fs.free_blocks());

        // The caller can write that much, and then a file can still be removed.
        fs.hold_space(0).unwrap();
        assert_eq!(write(&mut fs, held, 45), None);
        fs.hold_space(3).unwrap();
        fs.unlink(root, b"other", 3).unwrap();
        fs.sync(4).unwrap();
        assert!(fs.free_blocks() > 40);
    }

    #[test]
    fn unlinked_file_that_cannot_be_freed_is_kept_for_the_next_unlink() {
        // Too large to be freed at once.
        let blocks = MAX_RECLAIM_AT_ONCE_BLOCKS + 160;
        let (mut fs, _) = mount_with_big_file(8_000, blocks);
        let big = fs.lookup_path(b"/big").unwrap().handle;
        let used = fs.pool().used_blocks();

        // Leave no space for both the new indirect blocks of a step and the commit
        // after it. Nothing is cut off then, and commits still work.
        let held = fs.pool_mut().take_space(4);
        assert_eq!(fs.truncate(big, 0, 13), Err(FsError::NoSpace));
        assert_eq!(fs.getattr(big).unwrap().size, blocks * BLOCK_SIZE as u64);
        fs.unlink_path(b"/big", 13).unwrap();
        assert_eq!(fs.lookup_path(b"/big"), Err(FsError::NotFound));
        assert_eq!(fs.getattr(big).unwrap().nlink, 0);
        fs.sync(14).unwrap();

        // With space again, removing any other file also frees this one.
        fs.pool_mut()
            .with_allocator_mut(|alloc| {
                for extent in held {
                    alloc.free_immediate(extent).unwrap();
                }
            })
            .unwrap();
        fs.unlink_path(b"/small", 15).unwrap();
        assert_eq!(fs.getattr(big), Err(FsError::NotFound));
        fs.sync(16).unwrap();
        assert!(fs.pool().used_blocks() < used - blocks);
    }

    fn link_meta(now_ns: u64) -> CreateAttrs {
        CreateAttrs::new(0o120_777, 1000, 1000, now_ns)
    }

    #[test]
    fn hard_links_share_one_object_until_the_last_name_is_gone() {
        let mut fs = mount_fresh(false);
        let root = fs.root();
        let d = fs.mkdir_path(b"/d", dir_meta(10)).unwrap();
        let f = fs.create_path(b"/f", file_meta(10)).unwrap();
        fs.write(f, 0, b"shared", 10).unwrap();

        fs.link(f, d, b"g", 11).unwrap();
        let attr = fs.getattr(f).unwrap();
        assert_eq!((attr.nlink, attr.ctime_ns, attr.mtime_ns), (2, 11, 10));
        assert_eq!(fs.getattr(d).unwrap().mtime_ns, 11);
        assert_eq!(fs.lookup_path(b"/d/g").unwrap().handle, f);

        // Errors change nothing.
        for (handle, parent, name, err) in [
            (f, d, &b"g"[..], FsError::AlreadyExists),
            (f, f, b"x", FsError::NotDirectory),
            (d, root, b"x", FsError::DirectoryLink),
            (d, root, b"f", FsError::AlreadyExists),
            (d, f, b"x", FsError::NotDirectory),
            (f, d, b"a/b", FsError::InvalidArgument),
            (f, d, &[b'n'; 256], FsError::NameTooLong),
        ] {
            assert_eq!(fs.link(handle, parent, name, 12), Err(err));
        }
        assert_eq!(fs.getattr(f).unwrap(), attr);
        assert_eq!(fs.readdir(root, None, 10).unwrap().entries.len(), 2);

        // Renaming one name of an object to another one does nothing.
        fs.rename_path(b"/f", b"/d/g", 13).unwrap();
        assert_eq!(fs.getattr(f).unwrap().nlink, 2);
        assert_eq!(fs.lookup_path(b"/f").unwrap().handle, f);

        fs.unlink_path(b"/f", 14).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(fs.read(f, 0, &mut buf).unwrap(), 6);
        assert_eq!(fs.getattr(f).unwrap().nlink, 1);
        fs.create_path(b"/h", file_meta(15)).unwrap();
        fs.rename_path(b"/h", b"/d/g", 16).unwrap();
        assert_eq!(fs.getattr(f), Err(FsError::NotFound));
        assert_eq!(fs.link(f, d, b"again", 17), Err(FsError::NotFound));
    }

    #[test]
    fn unlinked_objects_cannot_be_linked_again() {
        let mut fs = mount_fresh(false);
        let f = fs.create_path(b"/f", file_meta(10)).unwrap();
        fs.run_atomic(11, 0, |this| this.unlink_inner(this.root(), b"f", 11))
            .unwrap();
        assert_eq!(fs.getattr(f).unwrap().nlink, 0);
        assert_eq!(fs.link(f, fs.root(), b"g", 12), Err(FsError::NotFound));
    }

    #[test]
    fn links_leave_the_reserved_space_free() {
        type Add = fn(&mut SnapFs<FaultMemIo>, ObjHandle, &[u8]) -> Result<(), FsError>;
        let add_link: Add = |fs, file, name| fs.link(file, fs.root(), name, 12);
        let add_symlink: Add = |fs, _, name| {
            fs.symlink(fs.root(), name, b"target", link_meta(12))
                .map(|_| ())
        };
        for add in [add_link, add_symlink] {
            let layout = PoolLayout::new(1_500, 8).unwrap();
            let io = FaultMemIo::new(layout.total_blocks());
            let mut fs = SnapFs::format(io, layout, [0x2D; 32], 32, 1_000, false).unwrap();
            let file = fs.create_path(b"/f", file_meta(10)).unwrap();
            while fs.pool().headroom() > RESERVED_BLOCKS + 8 {
                let end = fs.getattr(file).unwrap().size;
                fs.write(file, end, &[1; BLOCK_SIZE], 11).unwrap();
            }
            // Names this long fill a block of the directory after a few links.
            let mut names = (0..).map(|i| alloc::format!("{i:0>250}").into_bytes());
            let err = loop {
                if let Err(err) = add(&mut fs, file, &names.next().unwrap()) {
                    break err;
                }
            };
            assert_eq!(err, FsError::NoSpace);
            assert!(fs.pool().headroom() >= RESERVED_BLOCKS);
        }
    }

    #[test]
    fn a_walk_goes_down_as_far_as_a_path_without_links_can() {
        let layout = PoolLayout::new(8_000, 8).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x2D; 32], 64, 1_000, false).unwrap();
        let mut dirs = vec![fs.root()];
        for _ in 0..=MAX_WALK_DEPTH {
            let dir = fs.mkdir(dirs[dirs.len() - 1], b"d", dir_meta(1)).unwrap();
            dirs.push(dir);
        }
        // `/far` ends in the link `on`, which goes on by itself.
        let half = MAX_WALK_DEPTH / 2;
        let far = [b"d/".repeat(half).as_slice(), b"on"].concat();
        fs.symlink(dirs[0], b"far", &far, link_meta(1)).unwrap();
        for (levels, found) in [(half, true), (half + 1, false)] {
            let target = b"d/".repeat(levels);
            fs.symlink(dirs[half], b"on", &target, link_meta(1))
                .unwrap();
            let got = fs.lookup_path(b"/far").map(|entry| entry.handle);
            let want = match found {
                true => Ok(dirs[MAX_WALK_DEPTH]),
                false => Err(FsError::NameTooLong),
            };
            assert_eq!(got, want);
            fs.unlink(dirs[half], b"on", 2).unwrap();
        }
        // From further down, the same names lead further.
        let deepest = dirs[MAX_WALK_DEPTH + 1];
        assert_eq!(
            fs.lookup_path_at(dirs[1], &b"d/".repeat(MAX_WALK_DEPTH))
                .unwrap()
                .handle,
            deepest
        );
    }

    #[test]
    fn symlinks_are_created_followed_linked_and_removed() {
        let mut fs = mount_fresh(false);
        let root = fs.root();
        let f = fs.create_path(b"/f", file_meta(10)).unwrap();
        let used = fs.pool().used_blocks();
        let l = fs.symlink(root, b"l", b"f", link_meta(11)).unwrap();
        let attr = fs.getattr(l).unwrap();
        assert_eq!(attr.obj_type, ObjectType::Symlink);
        assert_eq!((attr.mode, attr.size, attr.nlink), (0o120_777, 1, 1));
        assert_eq!(fs.readlink(l).unwrap(), b"f");
        assert_eq!(fs.lookup_path(b"/l").unwrap().handle, f);
        assert_eq!(fs.lookup_path_at_nofollow(root, b"/l").unwrap().handle, l);

        // The target does not have to exist, and only its form is checked.
        let long = vec![b't'; MAX_PATH_LEN - 1];
        let dangling = fs.symlink(root, b"dangling", &long, link_meta(12)).unwrap();
        assert_eq!(fs.readlink(dangling).unwrap(), long);
        let too_long = vec![b't'; MAX_PATH_LEN];
        for (name, target, err) in [
            (&b"l"[..], &b"f"[..], FsError::AlreadyExists),
            (b"x", b"", FsError::NotFound),
            (b"x", b"a\0b", FsError::InvalidArgument),
            (b"x", &too_long, FsError::NameTooLong),
        ] {
            let got = fs.symlink(root, name, target, link_meta(13));
            assert_eq!(got, Err(err));
        }

        // A hard link to a symbolic link names the link, not the file.
        fs.link(l, root, b"m", 14).unwrap();
        assert_eq!(fs.getattr(l).unwrap().nlink, 2);
        for path in [&b"/l"[..], b"/m", b"/dangling"] {
            fs.unlink_path(path, 15).unwrap();
        }
        assert_eq!(fs.getattr(l), Err(FsError::NotFound));
        assert_eq!(fs.getattr(f).unwrap().nlink, 1);
        fs.sync(16).unwrap();
        assert!(fs.pool().used_blocks() <= used + 1);
    }

    #[test]
    fn links_out_of_the_file_system_are_found_and_reported() {
        let mut fs = mount_fresh(false);
        let root = fs.root();
        let sub = fs.mkdir(root, b"sub", dir_meta(10)).unwrap();
        fs.mkdir(root, b"dev", dir_meta(10)).unwrap();
        let shm = fs.create_path(b"/dev/f", file_meta(10)).unwrap();
        for (name, target) in [
            (&b"null"[..], &b"/dev/null"[..]),
            (b"rel", b"../dev/./x/../null"),
            (b"twice", b"/sub/null"),
            (b"proc", b"/proc"),
            (b"inside", b"/sub"),
            (b"own", b"dev"),
            (b"loop", b"loop"),
        ] {
            fs.symlink(sub, name, target, link_meta(11)).unwrap();
        }
        // SnapFS has files in `/dev` too, and links between them.
        let dev = fs.lookup_path(b"/dev").unwrap().handle;
        let below = fs.mkdir(dev, b"below", dir_meta(10)).unwrap();
        for (dir, name, target) in [
            (dev, &b"to-null"[..], &b"null"[..]),
            (below, b"up", b".."),
            (below, b"here", b"up/below/f"),
            (below, b"root", b"../.."),
        ] {
            fs.symlink(dir, name, target, link_meta(11)).unwrap();
        }
        let found = |exit: &[u8]| Ok(Some(exit.to_vec()));
        for (base, path, follow, want) in [
            (root, &b"/sub/null"[..], true, found(b"/dev/null")),
            (root, b"sub/null", false, Ok(None)),
            (root, b"sub/null/", false, found(b"/dev/null/")),
            (sub, b"rel", true, found(b"/dev/./x/../null")),
            (sub, b"twice", true, found(b"/dev/null")),
            (sub, b"proc/self/exe", false, found(b"/proc/self/exe")),
            (sub, b"proc/../f", true, found(b"/proc/../f")),
            (sub, b"inside/proc", true, found(b"/proc")),
            (root, b"/dev/to-null", true, found(b"/dev/null")),
            (root, b"/dev/to-null", false, Ok(None)),
            (root, b"dev/below/up/x/y/", true, found(b"/dev/x/y/")),
            (root, b"/dev/below/up/", false, found(b"/dev")),
            (
                root,
                b"/dev/below/up/below/..",
                false,
                found(b"/dev/below/.."),
            ),
            (below, b"up", true, found(b"/dev")),
            (below, b"up", false, Ok(None)),
            (below, b"up/x", false, found(b"/dev/x")),
            (below, b"here", true, found(b"/dev/below/f")),
            (below, b"up/../sub", true, Ok(None)),
            (below, b"root/sub", true, Ok(None)),
            (below, b"root/dev", true, found(b"/dev")),
            // Only a link leads out, and only to the names in the root directory.
            (root, b"/dev/f", true, Ok(None)),
            (sub, b"../dev/f", true, Ok(None)),
            (sub, b"own", true, Err(FsError::NotFound)),
            (sub, b"loop", true, Err(FsError::TooManySymlinks)),
            (sub, b"missing", true, Err(FsError::NotFound)),
        ] {
            assert_eq!(fs.find_exit(base, path, follow), want, "{path:?}");
        }

        // Lookups go on in SnapFS, or report the exit.
        fs.symlink(sub, b"f", b"/dev/f", link_meta(12)).unwrap();
        assert_eq!(fs.lookup_path(b"/sub/f").unwrap().handle, shm);
        fs.report_exits(true);
        assert_eq!(fs.lookup_path(b"/sub/f"), Err(FsError::Exit));
        assert_eq!(fs.unlink_path(b"/sub/proc/x", 13), Err(FsError::Exit));
        assert_eq!(fs.lookup_path(b"/dev/f").unwrap().handle, shm);
        fs.unlink_path(b"/sub/f", 13).unwrap();
        fs.report_exits(false);
        assert_eq!(fs.lookup_path(b"/sub/f"), Err(FsError::NotFound));
    }

    #[test]
    fn real_paths_have_no_links_or_dots() {
        let mut fs = mount_fresh(false);
        let dir_meta = CreateAttrs::new(0o040_755, 0, 0, 1);
        let root = fs.root();
        let a = fs.mkdir_path(b"/a", dir_meta).unwrap();
        let b = fs.mkdir_path(b"/a/b", dir_meta).unwrap();
        fs.create_path(b"/a/b/f", CreateAttrs::new(0o100_644, 0, 0, 1))
            .unwrap();
        for (name, target) in [
            (b"abs", b"/a/b".as_slice()),
            (b"rel", b"a/./b/../b/f"),
            (b"top", b"/"),
        ] {
            fs.symlink(root, name, target, link_meta(1)).unwrap();
        }
        fs.symlink(b, b"up", b"../../rel", link_meta(1)).unwrap();

        for (base, base_path, path, real) in [
            (root, b"/".as_slice(), b"/".as_slice(), b"/".as_slice()),
            (root, b"/", b".", b"/"),
            (root, b"/", b"abs//f", b"/a/b/f"),
            (root, b"/", b"/rel", b"/a/b/f"),
            (root, b"/", b"abs/top", b""),
            (b, b"/a/b", b".", b"/a/b"),
            (b, b"/a/b", b"f", b"/a/b/f"),
            (b, b"/a/b", b"..", b"/a"),
            (b, b"/a/b", b"../b/f", b"/a/b/f"),
            (b, b"/a/b", b"../../../a", b"/a"),
            (b, b"/a/b", b"up", b"/a/b/f"),
            (b, b"/a/b", b"/top/a", b"/a"),
        ] {
            let found = fs.lookup_real_path(base, base_path, path);
            if real.is_empty() {
                assert_eq!(found, Err(FsError::NotFound));
                continue;
            }
            let (entry, found) = found.unwrap();
            assert_eq!(found, real, "{}", path.escape_ascii());
            assert_eq!(entry.handle, fs.lookup_path(real).unwrap().handle);
        }

        // The base path is only used as far as the walk stays below it.
        let (entry, real) = fs.lookup_real_path(b, b"/known/as", b"..").unwrap();
        assert_eq!((entry.handle, real.as_slice()), (a, b"/known".as_slice()));

        let deep = [b"/".as_slice(), &[b'd'; MAX_PATH_LEN - 1]].concat();
        assert_eq!(
            fs.lookup_real_path(b, &deep, b"f"),
            Err(FsError::NameTooLong)
        );
    }

    #[test]
    fn links_survive_fsync_through_the_intent_log() {
        let layout = PoolLayout::new(1600, 512).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x3C; 32], 64, 1_000, false).unwrap();
        let root = fs.root();
        let f = fs.create_path(b"/f", file_meta(10)).unwrap();
        fs.sync(11).unwrap();

        // The longest target and name need a second log block.
        let target = vec![b't'; MAX_PATH_LEN - 1];
        let name = [b'n'; MAX_DIR_NAME_LEN];
        let long = fs.symlink(root, &name, &target, link_meta(12)).unwrap();
        assert_eq!(fs.pending_log_bytes, 2 * BLOCK_SIZE);
        let l = fs.symlink(root, b"l", b"g", link_meta(13)).unwrap();
        fs.link(f, root, b"g", 14).unwrap();
        fs.link(l, root, b"m", 15).unwrap();
        fs.unlink_path(b"/f", 16).unwrap();
        assert!(!fs.fsync(f, 17).unwrap().wrote_uberblock);
        let want = [f, l, long].map(|h| fs.getattr(h).unwrap());

        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut fs = SnapFs::open(io, layout, None, 64, false).unwrap().unwrap();
        assert_eq!([f, l, long].map(|h| fs.getattr(h).unwrap()), want);
        assert_eq!((want[0].nlink, want[1].nlink), (1, 2));
        assert_eq!(fs.lookup_path(b"/l").unwrap().handle, f);
        assert_eq!(fs.lookup_path_at_nofollow(root, b"/m").unwrap().handle, l);
        assert_eq!(fs.readlink(long).unwrap(), target);
        assert_eq!(fs.lookup_path(b"/f"), Err(FsError::NotFound));
    }

    #[test]
    fn a_damaged_unlinked_file_fails_neither_a_mount_nor_later_unlinks() {
        let layout = PoolLayout::new(1600, 8).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x5A; 32], 32, 1_000, false).unwrap();
        let bad = fs.create_path(b"/bad", file_meta(10)).unwrap();
        fs.write(bad, 0, &[1u8; 3 * BLOCK_SIZE], 11).unwrap();
        for path in [&b"/a"[..], b"/b"] {
            fs.create_path(path, file_meta(10)).unwrap();
        }
        fs.sync(12).unwrap();
        let indirect = fs.read_checked(bad).unwrap().root_bp.offset_blocks;
        let (_pool, mut io) = fs.into_parts();
        io.durable[indirect.get() as usize].fill(0xEE);

        let mut fs = SnapFs::open(io, layout, None, 32, false).unwrap().unwrap();
        assert!(matches!(
            fs.unlink_path(b"/bad", 13),
            Err(FsError::ObjSet(_) | FsError::Cow(_) | FsError::Tree(_))
        ));
        assert_eq!(fs.lookup_path(b"/bad"), Err(FsError::NotFound));
        fs.unlink_path(b"/a", 14).unwrap();
        fs.sync(15).unwrap();
        assert_eq!(fs.pool().objset().unlinked_count(), 1);

        let (_pool, io) = fs.into_parts();
        let mut fs = SnapFs::open_with_session_key(io, layout, None, [7; 32], 32, false, 16)
            .unwrap()
            .unwrap();
        fs.unlink_path(b"/b", 17).unwrap();
        assert_eq!(fs.volume_state(), VolumeState::Clean);
    }

    /// Makes `/sparse`, 64 GiB long, with a run of blocks at the start, then
    /// single blocks 16 MiB apart, and one block at the very end.
    fn mount_with_sparse_file() -> (SnapFs<FaultMemIo>, ObjHandle) {
        let layout = PoolLayout::new(16_384, 8).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x66; 32], 64, 1_000, false).unwrap();
        let f = fs.create_path(b"/sparse", file_meta(10)).unwrap();
        let run = vec![1u8; (RECLAIM_STEP_BLOCKS as usize + 300) * BLOCK_SIZE];
        fs.write(f, 0, &run, 11).unwrap();
        for i in 1..=1_000u64 {
            fs.write(f, i * (16 << 20), b"x", 12).unwrap();
        }
        fs.truncate(f, MAX_FILE_SIZE, 13).unwrap();
        fs.write(f, MAX_FILE_SIZE - 1, b"x", 14).unwrap();
        fs.sync(15).unwrap();
        (fs, f)
    }

    #[test]
    fn sparse_files_shrink_in_as_few_steps_as_their_blocks_need() {
        let (mut fs, f) = mount_with_sparse_file();
        let used = fs.getattr(f).unwrap().used_blocks;
        assert!(used > 2 * RECLAIM_STEP_BLOCKS, "{used}");

        // A cut also rewrites the indirect blocks above it.
        let slack = u64::from(MAX_NLEVELS);
        let mut steps = 0;
        loop {
            let dnode = fs.read_checked(f).unwrap();
            let size = fs.shrink_step(&dnode, 0, RECLAIM_STEP_BLOCKS).unwrap();
            fs.truncate_inner(f, size, 20).unwrap();
            let left = fs.getattr(f).unwrap().used_blocks;
            let freed = dnode.used_blocks - left;
            assert!(freed <= RECLAIM_STEP_BLOCKS, "{freed}");
            steps += 1;
            if size == 0 {
                break;
            }
            assert!(freed >= RECLAIM_STEP_BLOCKS - slack, "{freed}");
        }
        assert!(steps <= used / (RECLAIM_STEP_BLOCKS - slack) + 1, "{steps}");
        assert_eq!(fs.getattr(f).unwrap().used_blocks, 0);
    }

    #[test]
    fn sparse_files_are_truncated_and_unlinked_completely() {
        let (mut fs, f) = mount_with_sparse_file();
        let keep = 32 << 20;
        fs.truncate(f, keep + 1, 20).unwrap();
        let attr = fs.getattr(f).unwrap();
        assert_eq!(attr.size, keep + 1);
        let mut byte = [0u8; 2];
        assert_eq!(fs.read(f, keep, &mut byte).unwrap(), 1);
        assert_eq!(byte[0], b'x');
        // The run at the start, two single blocks, and the blocks above them.
        assert!(attr.used_blocks < RECLAIM_STEP_BLOCKS + 300 + 60);

        fs.unlink_path(b"/sparse", 21).unwrap();
        fs.sync(22).unwrap();
        assert_eq!(fs.getattr(f), Err(FsError::NotFound));
        assert!(fs.pool().used_blocks() < 60, "{}", fs.pool().used_blocks());
    }

    #[test]
    fn external_checkpoint_is_rejected_while_a_step_is_attached() {
        let (mut fs, _, f) = mount_for_oversized_txg();
        let attached = CheckpointStep::for_pool_with_nonce([7; 16], fs.pool(), 7, false);
        let mut external = CheckpointStep::for_pool_with_nonce([7; 16], fs.pool(), 8, false);
        fs.attach_checkpoint_step(attached);
        fs.write(f, 0, b"unsynced", 40).unwrap();

        // Nothing is written, not even with a dirty pool and `force`.
        let txg = fs.pool().committed_txg();
        fs.io_mut().fail_next_write = true;
        assert!(matches!(
            fs.checkpoint_for_send_with_step(&mut external, 50, true),
            Err(CheckpointError::StepAlreadyAttached)
        ));
        assert!(fs.io().fail_next_write);
        fs.io_mut().fail_next_write = false;
        assert_eq!(fs.pool().committed_txg(), txg);
        assert!(fs.pool().is_dirty());
        assert!(external.holds().is_empty());

        // The attached step still works, and detaching it allows the external one.
        assert!(!fs.checkpoint_for_send(60, true).unwrap().is_skipped());
        let mut detached = fs.detach_checkpoint_step().unwrap();
        detached.drop_all_on_restart(fs.pool_mut()).unwrap();
        fs.checkpoint_for_send_with_step(&mut external, 70, true)
            .unwrap();
        assert_eq!(external.holds().active_hold_count(), 1);
    }

    #[test]
    fn oversized_open_txg_never_recycles_externally_held_root() {
        use hv_abi::snap_ctrl::{SnapRelease, SnapReleaseOutcome};

        // The hold is outside `SnapFs` either because the caller always owned the
        // step, or because it detached the step while the hold was active.
        for detach in [false, true] {
            let (mut fs, _, f) = mount_for_oversized_txg();
            let mut step = CheckpointStep::for_pool([7; 16], fs.pool(), false);
            let ack = if detach {
                fs.attach_checkpoint_step(step);
                let ack = fs.checkpoint_for_send(50, true).unwrap();
                step = fs.detach_checkpoint_step().unwrap();
                ack
            } else {
                fs.checkpoint_for_send_with_step(&mut step, 50, true)
                    .unwrap()
            };
            let CheckpointAck::Committed {
                hold_id, root_bp, ..
            } = ack
            else {
                panic!("expected a committed checkpoint");
            };
            let root = root_bp.offset_blocks;
            let held = fs.io().read_visible(root);
            let txg = fs.pool().committed_txg();

            // Mutations past the limit must not commit, which would free the root
            // without asking the hold.
            let mut extra = 0;
            overwrite_until(&mut fs, f, |fs, _| {
                extra += u32::from(fs.pool().uncommitted_bytes() >= MAX_UNCOMMITTED_TXG_BYTES);
                extra == 20 || fs.pool().committed_txg() > txg
            })
            .unwrap();
            assert_eq!(fs.pool().committed_txg(), txg, "detach={detach}");
            assert!(!fs.pool().allocator().is_allocatable(root));

            // With the step attached they commit again, and the hold keeps the root.
            fs.attach_checkpoint_step(step);
            fs.write(f, 0, b"attached", 9_000).unwrap();
            assert!(fs.pool().committed_txg() > txg);
            assert!(!fs.pool().allocator().is_allocatable(root));
            assert_eq!(fs.io().read_visible(root), held);

            // Releasing the hold frees it.
            let mut step = fs.detach_checkpoint_step().unwrap();
            let release = SnapRelease {
                outcome: SnapReleaseOutcome::Staged,
                hold_id,
            };
            step.apply_snap_release(release, fs.pool_mut()).unwrap();
            assert!(fs.pool().allocator().is_allocatable(root));

            // Two ways to say that no hold is left, so commits may resume.
            if detach {
                fs.attach_checkpoint_step(step);
                fs.detach_checkpoint_step().unwrap();
            } else {
                fs.set_auto_drain_deferred_frees(true);
            }
            let txg = fs.pool().committed_txg();
            overwrite_until(&mut fs, f, |fs, i| {
                fs.pool().committed_txg() > txg || i > 5_000
            })
            .unwrap();
            assert!(fs.pool().committed_txg() > txg);
        }
    }

    #[test]
    fn crash_reopen_replays_every_acked_write_and_metadata_op_via_fs18() {
        let layout = PoolLayout::new(384, 64).unwrap();
        let io = FaultMemIo::new(layout.total_blocks());
        let mut fs = SnapFs::format(io, layout, [0x33; 32], 64, 1_000, false).unwrap();

        let dir = fs.mkdir_path(b"/dir", dir_meta(10)).unwrap();
        let olddir = fs.mkdir_path(b"/olddir", dir_meta(11)).unwrap();
        let a = fs.create_path(b"/a", file_meta(12)).unwrap();
        let temp = fs.create_path(b"/temp", file_meta(13)).unwrap();
        fs.write(a, 0, b"0123456789ABCDEF", 14).unwrap();
        fs.write(a, 4, b"WXYZ", 15).unwrap(); // overlapping overwrite -> "0123WXYZ89ABCDEF"
        fs.truncate(a, 12, 16).unwrap(); // "0123WXYZ89AB"
        fs.setattr(
            a,
            SetAttr {
                mode: Some(0o100_600),
                uid: Some(7),
                gid: Some(8),
                flags: Some(3),
                atime_ns: Some(101),
                mtime_ns: Some(102),
                ctime_ns: Some(103),
            },
        )
        .unwrap();
        fs.rename_path(b"/a", b"/dir/moved", 17).unwrap();
        fs.unlink_path(b"/temp", 18).unwrap();
        fs.rmdir_path(b"/olddir", 19).unwrap();
        let _ = olddir;
        let _ = temp;

        let res = fs.fsync(dir, 20).unwrap();
        assert!(!res.wrote_uberblock);

        // Unsynced mutations must NOT appear after crash/reopen.
        fs.create_path(b"/unsynced", file_meta(21)).unwrap();
        fs.write(a, 0, b"LOST", 22).unwrap();

        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut reopened = SnapFs::open(io, layout, None, 64, false).unwrap().unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::EndOfLog)
        );
        assert!(!reopened.log_writer().is_key_committed());
        assert_eq!(reopened.lookup_path(b"/unsynced"), Err(FsError::NotFound));
        assert_eq!(reopened.lookup_path(b"/a"), Err(FsError::NotFound));
        assert_eq!(reopened.lookup_path(b"/temp"), Err(FsError::NotFound));
        assert_eq!(reopened.lookup_path(b"/olddir"), Err(FsError::NotFound));

        let moved = reopened.lookup_path(b"/dir/moved").unwrap().handle;
        let attr = reopened.getattr(moved).unwrap();
        assert_eq!(attr.size, 12);
        assert_eq!(attr.mode, 0o100_600);
        assert_eq!(attr.uid, 7);
        assert_eq!(attr.gid, 8);
        assert_eq!(attr.flags, 3);
        assert_eq!(attr.atime_ns, 101);
        assert_eq!(attr.mtime_ns, 102);
        assert_eq!(attr.ctime_ns, 103);
        let mut buf = [0u8; 16];
        let n = reopened.read(moved, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"0123WXYZ89AB");
        assert_eq!(reopened.getattr(reopened.root()).unwrap().nlink, 3);

        // Without rotating the session key, fsync forces a TXG commit rather than reusing old key.
        reopened.write(moved, 0, b"TX", 30).unwrap();
        let r_commit = reopened.fsync(moved, 31).unwrap();
        assert!(r_commit.wrote_uberblock);
        assert_eq!(r_commit.committed_txg, Txg::new(2));

        // Rotating the session key re-enables intent-log appends under the fresh key.
        reopened.rotate_log_key([0x77; 32], 40).unwrap();
        assert!(reopened.log_writer().is_key_committed());
        reopened.write(moved, 2, b"OK", 41).unwrap();
        let r_log = reopened.fsync(moved, 42).unwrap();
        assert!(!r_log.wrote_uberblock);
    }

    #[test]
    fn fsync_intent_log_write_and_flush_faults_return_eio_and_latch_volume_failed() {
        let layout = test_layout();

        // A. Intent-log write failure returns EIO, latches VolumeState::Failed, no seq advance.
        let mut fs = mount_fresh(false);
        let f = fs.create_path(b"/a.txt", file_meta(10)).unwrap();
        fs.write(f, 0, b"durable-v1", 11).unwrap();
        assert!(!fs.fsync(f, 12).unwrap().wrote_uberblock);
        let seq_before = fs.log_writer().next_seq();

        fs.write(f, 0, b"failed-v2!", 20).unwrap();
        fs.io_mut().fail_next_write = true;
        let err = fs.fsync(f, 21).unwrap_err();
        assert!(matches!(err, FsError::Io(BlockIoError::IoError)));
        assert_eq!(fs.volume_state(), VolumeState::Failed);
        assert_eq!(fs.log_writer().next_seq(), seq_before);
        assert_eq!(fs.pending_log_ops_len(), 1);
        fs.io_mut().clear_faults();
        assert_eq!(fs.write(f, 0, b"blocked", 22), Err(FsError::VolumeFailed));
        assert_eq!(fs.fsync(f, 23), Err(FsError::VolumeFailed));
        assert_eq!(fs.sync(24), Err(FsError::VolumeFailed));

        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut rec = SnapFs::open(io, layout, None, 32, false).unwrap().unwrap();
        let rf = rec.lookup_path(b"/a.txt").unwrap().handle;
        let mut buf = [0u8; 16];
        let n = rec.read(rf, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"durable-v1");

        // B. Intent-log flush failure returns EIO, latches VolumeState::Failed, no seq advance.
        let mut fs2 = mount_fresh(false);
        let f2 = fs2.create_path(b"/b.txt", file_meta(10)).unwrap();
        fs2.write(f2, 0, b"durable-b1", 11).unwrap();
        assert!(!fs2.fsync(f2, 12).unwrap().wrote_uberblock);
        let seq_before2 = fs2.log_writer().next_seq();

        fs2.write(f2, 0, b"failed-b2!", 20).unwrap();
        fs2.io_mut().fail_next_flush = true;
        let ferr = fs2.fsync(f2, 21).unwrap_err();
        assert!(matches!(ferr, FsError::Io(BlockIoError::IoError)));
        assert_eq!(fs2.volume_state(), VolumeState::Failed);
        assert_eq!(fs2.log_writer().next_seq(), seq_before2);
        fs2.io_mut().clear_faults();
        assert_eq!(fs2.fsync(f2, 22), Err(FsError::VolumeFailed));

        let (_pool2, mut io2) = fs2.into_parts();
        io2.simulate_power_loss();
        let mut rec2 = SnapFs::open(io2, layout, None, 32, false).unwrap().unwrap();
        let rf2 = rec2.lookup_path(b"/b.txt").unwrap().handle;
        let n2 = rec2.read(rf2, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n2], b"durable-b1");

        // C. Key-rotation ring-zero failure returns EIO and latches VolumeState::Failed.
        let mut fs3 = mount_fresh(false);
        fs3.io_mut().fail_next_write = true;
        let rerr = fs3.rotate_log_key([0x88; 32], 50).unwrap_err();
        assert!(matches!(rerr, FsError::Io(BlockIoError::IoError)));
        assert_eq!(fs3.volume_state(), VolumeState::Failed);
        fs3.io_mut().clear_faults();
        assert_eq!(fs3.sync(51), Err(FsError::VolumeFailed));

        // D. Forced TXG commit ring-zero failure after LogRingFull returns EIO and latches Failed,
        //    while already-committed uberblock preserves every write on reopen.
        let mut fs4 = mount_fresh(false);
        let root4 = fs4.root();
        for i in 0..4u64 {
            let name = format!("r{i}");
            let h = fs4
                .create(root4, name.as_bytes(), file_meta(10 + i))
                .unwrap();
            fs4.write(h, 0, &[0x30 + i as u8; 32], 20 + i).unwrap();
            assert!(!fs4.fsync(h, 30 + i).unwrap().wrote_uberblock);
        }
        let r4 = fs4.create(root4, b"r4", file_meta(50)).unwrap();
        fs4.write(r4, 0, b"after-full", 51).unwrap();
        // Inject write fault after commit writes (tree + 2 UB writes) to hit `zero_free_ring`.
        let writes_now = fs4.io().write_count;
        // Try failing the final ring-zero write by counting: find it deterministically by checking
        // a commit + zeroing on a clean copy.
        let mut probe_fs = {
            let mut p = mount_fresh(false);
            let pr = p.root();
            for i in 0..4u64 {
                let name = format!("r{i}");
                let h = p.create(pr, name.as_bytes(), file_meta(10 + i)).unwrap();
                p.write(h, 0, &[0x30 + i as u8; 32], 20 + i).unwrap();
                p.fsync(h, 30 + i).unwrap();
            }
            let pr4 = p.create(pr, b"r4", file_meta(50)).unwrap();
            p.write(pr4, 0, b"after-full", 51).unwrap();
            p
        };
        let probe_before = probe_fs.io().write_count;
        let pr4 = probe_fs.lookup_path(b"/r4").unwrap().handle;
        probe_fs.fsync(pr4, 52).unwrap();
        let total_forced_writes = probe_fs.io().write_count - probe_before;
        let ring_zero_write_idx = writes_now + total_forced_writes - 1;

        fs4.io_mut().fail_write_at = Some(ring_zero_write_idx);
        let zerr = fs4.fsync(r4, 52).unwrap_err();
        assert!(matches!(zerr, FsError::Io(BlockIoError::IoError)));
        assert_eq!(fs4.volume_state(), VolumeState::Failed);
        fs4.io_mut().clear_faults();
        assert_eq!(fs4.fsync(r4, 53), Err(FsError::VolumeFailed));

        let (_pool4, mut io4) = fs4.into_parts();
        io4.simulate_power_loss();
        let mut rec4 = SnapFs::open(io4, layout, None, 32, false).unwrap().unwrap();
        let rr4 = rec4.lookup_path(b"/r4").unwrap().handle;
        let n4 = rec4.read(rr4, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n4], b"after-full");
    }

    #[test]
    fn fs30_intent_log_create_replay_honors_expected_handle() {
        // Exact 7-op repro from Fable review 7930852809:
        // create a, b, c -> unlink a -> sync -> unlink c -> create d -> fsync(d) -> crash -> open.
        let layout = test_layout();
        let mut fs = mount_fresh(false);
        let root = fs.root();
        let a = fs.create(root, b"a", file_meta(10)).unwrap();
        let b = fs.create(root, b"b", file_meta(11)).unwrap();
        let c = fs.create(root, b"c", file_meta(12)).unwrap();
        assert_eq!((a.id.get(), b.id.get(), c.id.get()), (2, 3, 4));
        fs.write(b, 0, b"keep-b", 13).unwrap();

        fs.unlink(root, b"a", 14).unwrap();
        fs.sync(15).unwrap();

        fs.unlink(root, b"c", 16).unwrap();
        let d = fs.create(root, b"d", file_meta(17)).unwrap();
        assert_eq!(d.id, a.id, "live allocator reuses lowest freed slot (id 2)");
        fs.write(d, 0, b"hello-d", 18).unwrap();
        let res = fs.fsync(d, 19).unwrap();
        assert!(
            !res.wrote_uberblock,
            "repro relies on intent-log append without checkpoint"
        );

        let (_pool, mut io) = fs.into_parts();
        io.simulate_power_loss();
        let mut reopened = SnapFs::open(io, layout, None, 32, false)
            .expect("volume must mount cleanly after replaying Create with expected_handle")
            .expect("valid uberblock");

        let rb = reopened.lookup_at(root, b"b").unwrap().handle;
        let rd = reopened.lookup_at(root, b"d").unwrap().handle;
        assert_eq!(rb, b);
        assert_eq!(rd, d);
        let mut buf = [0u8; 32];
        let nb = reopened.read(rb, 0, &mut buf).unwrap();
        assert_eq!(&buf[..nb], b"keep-b");
        let nd = reopened.read(rd, 0, &mut buf).unwrap();
        assert_eq!(&buf[..nd], b"hello-d");
    }
}
