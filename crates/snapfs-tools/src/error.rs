//! Error types for `snapfs-tools`.

use std::fmt;
use std::path::PathBuf;

use snapfs_core::{
    AllocError, BlkPtrError, BlockId, BlockIoError, CodecError, CowError, DeadlistError, DirError,
    DnodeError, FsError, ObjSetError, ObjectId, TreeError, TxgError, UberblockError,
};

/// Unified error type returned by `snapfs-tools` library and CLI operations.
#[derive(Debug)]
pub enum ToolsError {
    /// Refused to overwrite an existing image file without `--force`.
    ImageAlreadyExists(PathBuf),
    /// Image path is not a regular file (for example, a directory).
    NotARegularFile(PathBuf),
    /// Image file size is not a multiple of the 4 KiB SnapFS block size.
    MisalignedImageSize {
        /// Path to the image file.
        path: PathBuf,
        /// Observed byte length.
        len: u64,
    },
    /// Image file is smaller than the minimum valid SnapFS volume size.
    ImageTooSmall {
        /// Path to the image file.
        path: PathBuf,
        /// Observed byte length.
        len: u64,
        /// Minimum required byte length.
        min_bytes: u64,
    },
    /// Underlying read or write returned fewer bytes than requested.
    ShortIo {
        /// Operation label (`"read"` or `"write"`).
        op: &'static str,
        /// Expected byte count.
        expected: usize,
        /// Actual byte count transferred.
        actual: usize,
    },
    /// Attempted to write to a read-only block device.
    ReadOnly,
    /// Source directory path does not exist or is not a directory.
    NotADirectory(PathBuf),
    /// Encountered a special host filesystem entry (FIFO, socket, device).
    SpecialFile {
        /// Path to the unsupported entry.
        path: PathBuf,
        /// Human-readable file kind.
        kind: &'static str,
    },
    /// Host filename is not valid as a canonical SnapFS directory entry name.
    InvalidEntryName {
        /// Path to the offending entry.
        path: PathBuf,
        /// Underlying directory name validation error.
        reason: DirError,
    },
    /// File or symlink target exceeds SnapFS maximum addressable size.
    FileTooLarge {
        /// Path to the offending entry.
        path: PathBuf,
        /// Observed byte length.
        size: u64,
    },
    /// Output image path lies inside the source directory being imaged.
    SelfIngestion {
        /// Canonical source directory path.
        src_dir: PathBuf,
        /// Resolved output image path.
        image: PathBuf,
    },
    /// File I/O error with associated host path context.
    IoWithPath {
        /// Host path involved in the failing operation.
        path: PathBuf,
        /// Underlying I/O error.
        error: std::io::Error,
    },
    /// Invalid `--size` argument specification.
    InvalidSizeSpec(String),
    /// Invalid CLI flag or positional arguments.
    Cli(String),
    /// No valid uberblock was found in either primary or mirror ring.
    NoValidUberblock,
    /// Valid uberblock layout did not match the expected layout or image size.
    UberblockLayoutMismatch {
        /// Description of the mismatch.
        reason: String,
    },
    /// An object or dnode violated SnapFS structural invariants.
    InvalidObject {
        /// Offending object identifier.
        id: ObjectId,
        /// Human-readable reason.
        reason: String,
    },
    /// A physical block is referenced more than once inside a single tree or
    /// across disjoint trees (such as `alloc_tree` and dataset blocks).
    DoubleAllocatedBlock {
        /// Duplicate block ID.
        block: BlockId,
        /// First owner description.
        existing: String,
        /// Second owner description.
        found: String,
    },
    /// A live block also appears inside the `on_disk_free` extent tree.
    BlockOverlapWithFree {
        /// Overlapping block ID.
        block: BlockId,
        /// Live owner description.
        owner: String,
    },
    /// Total live blocks plus free blocks does not equal `layout.data_blocks()`.
    BlockConservationMismatch {
        /// Total blocks in the pool data region.
        data_blocks: u64,
        /// Distinct live blocks accounted across metadata, dataset, and snapshots.
        live_blocks: u64,
        /// Total free blocks reported by `alloc_tree`.
        free_blocks: u64,
    },
    /// Object tree height `nlevels` is not canonical for its highest non-hole block.
    NonCanonicalHeight {
        /// Offending object ID.
        id: ObjectId,
        /// Recorded `dnode.nlevels`.
        nlevels: u8,
        /// Expected canonical `nlevels`.
        expected: u8,
    },
    /// Object `dnode.used_blocks` disagrees with the actual non-hole block count.
    UsedBlocksMismatch {
        /// Offending object ID.
        id: ObjectId,
        /// Recorded `dnode.used_blocks`.
        dnode_used: u64,
        /// Actual count of non-hole leaf and indirect blocks.
        actual_used: u64,
    },
    /// An indirect block contains only hole pointers (non-canonical).
    AllHoleIndirect {
        /// Offending object ID.
        id: ObjectId,
        /// Physical block ID of the indirect block.
        block: BlockId,
        /// Indirect block level (`>= 1`).
        level: u8,
    },
    /// Trailing bytes past `dnode.size % BLOCK_SIZE` in the final leaf block are nonzero.
    NonZeroTailPadding {
        /// Offending object ID.
        id: ObjectId,
        /// Logical block index of the final block.
        block_idx: u64,
    },
    /// Directory or entry `nlink` violates tree consistency.
    LinkCountMismatch {
        /// Normalized SnapFS path.
        path: String,
        /// Expected hard-link count.
        expected: u32,
        /// Observed hard-link count.
        found: u32,
    },
    /// `ObjSetRoot::object_count` disagrees with reachable live objects.
    ObjectCountMismatch {
        /// Count recorded in `ObjSetRoot`.
        header: u64,
        /// Count of live objects reachable from `root_dir_id` or unlinked.
        reachable: u64,
    },
    /// `ObjSetRoot::unlinked_count` disagrees with the live objects whose link
    /// count is 0.
    UnlinkedCountMismatch {
        /// Count recorded in `ObjSetRoot`.
        header: u64,
        /// Count of live objects with `nlink == 0`.
        found: u64,
    },
    /// One or more live dnode slots in `meta_dnode` are unreachable from root
    /// although their link count is not 0.
    UnreachableObjects {
        /// Number of orphaned live dnode slots.
        count: usize,
        /// First orphaned object ID encountered.
        first_id: ObjectId,
    },
    /// `--compare` detected a mismatch between the image and host directory.
    CompareMismatch(String),
    /// Standard host filesystem I/O error.
    Io(std::io::Error),
    /// Wrapped [`BlockIoError`].
    BlockIo(BlockIoError),
    /// Wrapped [`FsError`].
    Fs(FsError),
    /// Wrapped [`TxgError`].
    Txg(TxgError),
    /// Wrapped [`ObjSetError`].
    ObjSet(ObjSetError),
    /// Wrapped [`DirError`].
    Dir(DirError),
    /// Wrapped [`CowError`].
    Cow(CowError),
    /// Wrapped [`TreeError`].
    Tree(TreeError),
    /// Wrapped [`AllocError`].
    Alloc(AllocError),
    /// Wrapped [`UberblockError`].
    Uberblock(UberblockError),
    /// Wrapped [`BlkPtrError`].
    BlkPtr(BlkPtrError),
    /// Wrapped [`CodecError`].
    Codec(CodecError),
    /// Wrapped [`DnodeError`].
    Dnode(DnodeError),
    /// Wrapped [`DeadlistError`].
    Deadlist(DeadlistError),
}

impl fmt::Display for ToolsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ImageAlreadyExists(p) => {
                write!(
                    f,
                    "image file already exists: {} (pass --force to overwrite)",
                    p.display()
                )
            }
            Self::NotARegularFile(p) => {
                write!(f, "path is not a regular file: {}", p.display())
            }
            Self::MisalignedImageSize { path, len } => write!(
                f,
                "image {} has size {len} bytes, which is not a multiple of 4096",
                path.display()
            ),
            Self::ImageTooSmall {
                path,
                len,
                min_bytes,
            } => write!(
                f,
                "image {} is too small ({len} bytes; minimum {min_bytes} bytes)",
                path.display()
            ),
            Self::ShortIo {
                op,
                expected,
                actual,
            } => write!(f, "short {op}: expected {expected} bytes, got {actual}"),
            Self::ReadOnly => f.write_str("attempted to write to a read-only block device"),
            Self::NotADirectory(p) => {
                write!(f, "source path is not a directory: {}", p.display())
            }
            Self::SpecialFile { path, kind } => {
                write!(f, "unsupported special file ({kind}): {}", path.display())
            }
            Self::InvalidEntryName { path, reason } => {
                write!(
                    f,
                    "invalid directory entry name at {}: {reason}",
                    path.display()
                )
            }
            Self::FileTooLarge { path, size } => {
                write!(
                    f,
                    "file exceeds maximum SnapFS size ({size} bytes): {}",
                    path.display()
                )
            }
            Self::SelfIngestion { src_dir, image } => write!(
                f,
                "output image {} cannot be inside source directory {}",
                image.display(),
                src_dir.display()
            ),
            Self::IoWithPath { path, error } => {
                write!(f, "I/O error at {}: {error}", path.display())
            }
            Self::InvalidSizeSpec(s) => write!(f, "invalid size specification: {s}"),
            Self::Cli(msg) => f.write_str(msg),
            Self::NoValidUberblock => {
                f.write_str("no valid uberblock found in primary or mirror ring")
            }
            Self::UberblockLayoutMismatch { reason } => {
                write!(f, "uberblock layout mismatch: {reason}")
            }
            Self::InvalidObject { id, reason } => {
                write!(f, "invalid object {}: {reason}", id.get())
            }
            Self::DoubleAllocatedBlock {
                block,
                existing,
                found,
            } => write!(
                f,
                "double-allocated block {}: already owned by {existing}, also referenced by {found}",
                block.get()
            ),
            Self::BlockOverlapWithFree { block, owner } => write!(
                f,
                "block {} owned by {owner} is also marked free in alloc_tree",
                block.get()
            ),
            Self::BlockConservationMismatch {
                data_blocks,
                live_blocks,
                free_blocks,
            } => write!(
                f,
                "block conservation failed: live ({live_blocks}) + free ({free_blocks}) != data_blocks ({data_blocks})"
            ),
            Self::NonCanonicalHeight {
                id,
                nlevels,
                expected,
            } => write!(
                f,
                "object {} has non-canonical nlevels {nlevels} (expected {expected})",
                id.get()
            ),
            Self::UsedBlocksMismatch {
                id,
                dnode_used,
                actual_used,
            } => write!(
                f,
                "object {} used_blocks mismatch: dnode reports {dnode_used}, tree has {actual_used}",
                id.get()
            ),
            Self::AllHoleIndirect { id, block, level } => write!(
                f,
                "object {} has all-hole indirect block {} at level {level}",
                id.get(),
                block.get()
            ),
            Self::NonZeroTailPadding { id, block_idx } => write!(
                f,
                "object {} has nonzero tail padding in block {block_idx}",
                id.get()
            ),
            Self::LinkCountMismatch {
                path,
                expected,
                found,
            } => write!(
                f,
                "nlink mismatch at {path}: expected {expected}, found {found}"
            ),
            Self::ObjectCountMismatch { header, reachable } => write!(
                f,
                "ObjSetRoot object_count mismatch: header reports {header}, reachable live objects = {reachable}"
            ),
            Self::UnlinkedCountMismatch { header, found } => write!(
                f,
                "ObjSetRoot unlinked_count mismatch: header reports {header}, live objects with nlink 0 = {found}"
            ),
            Self::UnreachableObjects { count, first_id } => write!(
                f,
                "found {count} unreachable live object(s) in meta_dnode (first: {})",
                first_id.get()
            ),
            Self::CompareMismatch(msg) => write!(f, "directory comparison mismatch: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::BlockIo(err) => write!(f, "block I/O error: {err}"),
            Self::Fs(err) => write!(f, "filesystem error: {err}"),
            Self::Txg(err) => write!(f, "TXG error: {err}"),
            Self::ObjSet(err) => write!(f, "ObjSet error: {err}"),
            Self::Dir(err) => write!(f, "directory error: {err}"),
            Self::Cow(err) => write!(f, "CoW error: {err}"),
            Self::Tree(err) => write!(f, "tree error: {err}"),
            Self::Alloc(err) => write!(f, "allocator error: {err}"),
            Self::Uberblock(err) => write!(f, "uberblock error: {err}"),
            Self::BlkPtr(err) => write!(f, "BlkPtr error: {err}"),
            Self::Codec(err) => write!(f, "codec error: {err}"),
            Self::Dnode(err) => write!(f, "dnode error: {err}"),
            Self::Deadlist(err) => write!(f, "deadlist error: {err}"),
        }
    }
}

impl std::error::Error for ToolsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::IoWithPath { error, .. } => Some(error),
            Self::Fs(err) => Some(err),
            Self::Txg(err) => Some(err),
            Self::ObjSet(err) => Some(err),
            Self::Dir(err) => Some(err),
            Self::Cow(err) => Some(err),
            Self::Tree(err) => Some(err),
            Self::Alloc(err) => Some(err),
            Self::Dnode(err) => Some(err),
            Self::Deadlist(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ToolsError {
    #[inline]
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<BlockIoError> for ToolsError {
    #[inline]
    fn from(err: BlockIoError) -> Self {
        Self::BlockIo(err)
    }
}

impl From<FsError> for ToolsError {
    #[inline]
    fn from(err: FsError) -> Self {
        Self::Fs(err)
    }
}

impl From<TxgError> for ToolsError {
    #[inline]
    fn from(err: TxgError) -> Self {
        Self::Txg(err)
    }
}

impl From<ObjSetError> for ToolsError {
    #[inline]
    fn from(err: ObjSetError) -> Self {
        Self::ObjSet(err)
    }
}

impl From<DirError> for ToolsError {
    #[inline]
    fn from(err: DirError) -> Self {
        Self::Dir(err)
    }
}

impl From<CowError> for ToolsError {
    #[inline]
    fn from(err: CowError) -> Self {
        Self::Cow(err)
    }
}

impl From<TreeError> for ToolsError {
    #[inline]
    fn from(err: TreeError) -> Self {
        Self::Tree(err)
    }
}

impl From<AllocError> for ToolsError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

impl From<UberblockError> for ToolsError {
    #[inline]
    fn from(err: UberblockError) -> Self {
        Self::Uberblock(err)
    }
}

impl From<BlkPtrError> for ToolsError {
    #[inline]
    fn from(err: BlkPtrError) -> Self {
        Self::BlkPtr(err)
    }
}

impl From<CodecError> for ToolsError {
    #[inline]
    fn from(err: CodecError) -> Self {
        Self::Codec(err)
    }
}

impl From<DnodeError> for ToolsError {
    #[inline]
    fn from(err: DnodeError) -> Self {
        Self::Dnode(err)
    }
}

impl From<DeadlistError> for ToolsError {
    #[inline]
    fn from(err: DeadlistError) -> Self {
        Self::Deadlist(err)
    }
}
