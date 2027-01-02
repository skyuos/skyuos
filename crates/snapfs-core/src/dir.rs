//! Canonical on-disk directory objects (`SKYUDR01`) with deterministic
//! sorted encoding and POSIX entry operations (`docs/skyuos-design.md` §6.1).
//!
//! ## On-Disk Format
//!
//! A directory is an [`ObjectType::Directory`] dnode storing a contiguous
//! little-endian byte stream of length `dnode.size`:
//!
//! - **Empty directory (`0` entries):** `dnode.size == 0`,
//!   `dnode.nlevels == 1`, and `dnode.root_bp == BlkPtr::hole()`.
//! - **Non-empty directory (`entry_count >= 1`):**
//!   - 32-byte header at offset `0`: `magic = *b"SKYUDR01"`,
//!     `version = 1u32 LE`, `entry_count: u32 LE` (`>= 1`), and 16 zero
//!     reserved bytes.
//!   - `entry_count` variable-length records immediately following with zero
//!     inter-entry padding:
//!     `object_id: u64 LE` (`>= 1`), `generation: u64 LE` (`>= 1`),
//!     `entry_type: u8` (`2 = FileData`, `3 = Directory`, `4 = Symlink`),
//!     `name_len: u8` (`1..=255`), 6 zero reserved bytes, and `name_len` raw
//!     POSIX bytes (no `'/'`, no `'\0'`, not `"."`, not `".."`).
//!   - Strictly ascending raw byte lexicographical order
//!     (`prev.name < curr.name`), rejecting duplicates and unsorted records.
//!   - Exact `dnode.size == 32 + sum(24 + name_len)` and strictly zero tail
//!     bytes `[dnode.size % 4096 .. 4096]` in the final 4 KiB block.
//!
//! Because [`ObjectType::Directory`] leaf blocks are encoded with
//! [`crate::codec::encode_data_block`] (`DOMAIN_LEAF`), identical sets of
//! `(name, object_id, generation, entry_type)` entries produce bit-for-bit
//! identical blocks, canonical `size` and `nlevels`, and identical
//! `logical_blake3` digests regardless of insertion, deletion, or rename order.
//!
//! ## Caller Contract
//!
//! - This module manages directory *entries* (`name -> (ObjHandle, kind)`)
//!   only. Callers (`FS14`) own inode `nlink` updates, directory timestamps
//!   (`mtime_ns` / `ctime_ns`), and freeing orphaned objects via
//!   [`ObjSet::free_object`] after [`unlink`], [`rmdir`], or replacing
//!   [`rename`].
//! - All mutating operations stage updated directory dnodes into [`ObjSet`]
//!   without calling `ObjSet::flush` or `BlockIo::flush`. On any error,
//!   [`DirFailure`] returns every block allocated prior to (or at) the error
//!   so `FS11` / `FS12` can roll them back without leaking space.
//! - Callers of [`rename`] must not move a directory below itself. [`rename`]
//!   only rejects moving it directly into itself.
//! - `entry.generation` is stored inside the directory leaf bytes hashed by
//!   `DOMAIN_LEAF` (unlike `Dnode::generation`, which is excluded from
//!   `DOMAIN_DNODE_BLOCK`) and is replayed verbatim by `send`/`recv` `WRITE`
//!   records (§6.3).

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, Range};

use crate::blkptr::{BlkPtr, BlkPtrError};
use crate::cow::{
    canonical_nlevels, cow_truncate, cow_write_blocks, BlockAllocator, CowCtx, CowError, CowFailure,
};
use crate::dnode::{Dnode, DnodeError, MAX_NLEVELS};
use crate::objset::{ObjHandle, ObjSet, ObjSetError};
use crate::tree::{read_object_block, TreeError};
use crate::types::{BlockIoError, ObjectId, BLOCK_SIZE};
use crate::uberblock::{ObjectType, PoolLayout};

/// Magic bytes identifying a canonical SnapFS directory stream.
pub const DIR_MAGIC: [u8; 8] = *b"SKYUDR01";

/// On-disk directory stream format version.
pub const DIR_VERSION: u32 = 1;

/// Byte length of the directory header (`32` bytes).
pub const DIR_HEADER_LEN: usize = 32;

/// Fixed byte length of each directory entry header before `name` (`24` bytes).
pub const DIR_ENTRY_HEADER_LEN: usize = 24;

/// Most bytes that one entry takes in a directory.
pub(crate) const MAX_DIR_ENTRY_LEN: usize = DIR_ENTRY_HEADER_LEN + MAX_DIR_NAME_LEN;

/// Maximum valid POSIX filename length in bytes (`255`).
pub const MAX_DIR_NAME_LEN: usize = 255;

/// Maximum logical byte size addressable by a directory dnode (`64 GiB`).
pub(crate) const MAX_DIR_BYTES: u64 = (1u64 << (6 * (MAX_NLEVELS - 1) as u32)) * BLOCK_SIZE as u64;

const HDR_MAGIC_RANGE: Range<usize> = 0..8;
const HDR_VERSION_RANGE: Range<usize> = 8..12;
const HDR_ENTRY_COUNT_RANGE: Range<usize> = 12..16;
const HDR_RESERVED_RANGE: Range<usize> = 16..32;

const ENT_OBJECT_ID_RANGE: Range<usize> = 0..8;
const ENT_GENERATION_RANGE: Range<usize> = 8..16;
const ENT_TYPE_OFFSET: usize = 16;
const ENT_NAME_LEN_OFFSET: usize = 17;
const ENT_RESERVED_RANGE: Range<usize> = 18..24;

/// Directory entry type tag matching user [`ObjectType`] values.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DirEntryKind {
    /// Regular file ([`ObjectType::FileData`]).
    FileData = 2,
    /// Subdirectory ([`ObjectType::Directory`]).
    Directory = 3,
    /// Symbolic link ([`ObjectType::Symlink`]).
    Symlink = 4,
}

impl DirEntryKind {
    /// Returns the raw on-disk `entry_type` byte.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a raw on-disk `entry_type` byte.
    #[inline]
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            2 => Some(Self::FileData),
            3 => Some(Self::Directory),
            4 => Some(Self::Symlink),
            _ => None,
        }
    }

    /// Converts this entry kind to its corresponding [`ObjectType`].
    #[inline]
    pub const fn to_object_type(self) -> ObjectType {
        match self {
            Self::FileData => ObjectType::FileData,
            Self::Directory => ObjectType::Directory,
            Self::Symlink => ObjectType::Symlink,
        }
    }

    /// Converts a user [`ObjectType`] to its corresponding [`DirEntryKind`].
    #[inline]
    pub const fn from_object_type(ty: ObjectType) -> Option<Self> {
        match ty {
            ObjectType::FileData => Some(Self::FileData),
            ObjectType::Directory => Some(Self::Directory),
            ObjectType::Symlink => Some(Self::Symlink),
            _ => None,
        }
    }
}

/// A single validated entry stored inside a directory object.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DirEntry {
    /// Raw POSIX entry name (`1..=255` bytes, no `'/'`, no `'\0'`, not `"."` or `".."`).
    pub name: Vec<u8>,
    /// Generation-tagged handle of the target object.
    pub handle: ObjHandle,
    /// Target object kind matching the target dnode's [`ObjectType`].
    pub kind: DirEntryKind,
}

impl DirEntry {
    fn as_ref(&self) -> EntryRef<'_> {
        EntryRef {
            name: &self.name,
            handle: self.handle,
            kind: self.kind,
        }
    }

    /// Constructs a new [`DirEntry`] after validating its fields.
    pub fn new(name: Vec<u8>, handle: ObjHandle, kind: DirEntryKind) -> Result<Self, DirError> {
        let entry = Self { name, handle, kind };
        entry.validate()?;
        Ok(entry)
    }

    /// Validates entry name, non-meta `ObjectId`, and nonzero generation.
    pub fn validate(&self) -> Result<(), DirError> {
        validate_entry_name(&self.name)?;
        if self.handle.id.is_meta_dnode() {
            return Err(DirError::InvalidObjectId(self.handle.id));
        }
        if self.handle.generation == 0 {
            return Err(DirError::InvalidGeneration(self.handle.generation));
        }
        Ok(())
    }
}

/// One deterministic sorted page returned by [`readdir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaddirPage {
    /// Directory entries in strictly ascending raw-byte name order.
    pub entries: Vec<DirEntry>,
    /// Opaque key cursor to pass to the next [`readdir`] call, or `None` when
    /// the end of the directory has been reached.
    pub next_cursor: Option<Vec<u8>>,
}

/// Outcome of a successful [`create`] operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirCommit {
    /// Updated directory [`Dnode`] staged into [`ObjSet`].
    pub dnode: Dnode,
    /// Old non-hole directory blocks replaced or collapsed, for `release` (`FS12`).
    pub freed: Vec<BlkPtr>,
    /// Newly allocated non-hole directory blocks.
    pub allocated: Vec<BlkPtr>,
}

/// Outcome of a successful [`unlink`] or [`rmdir`] operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlinkCommit {
    /// Directory entry that was removed.
    pub removed: DirEntry,
    /// Updated directory [`Dnode`] staged into [`ObjSet`].
    pub dnode: Dnode,
    /// Old non-hole directory blocks replaced or collapsed, for `release` (`FS12`).
    pub freed: Vec<BlkPtr>,
    /// Newly allocated non-hole directory blocks.
    pub allocated: Vec<BlkPtr>,
}

/// Outcome of a successful [`rename`] operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenameCommit {
    /// Existing destination entry overwritten by the rename, if any.
    pub replaced: Option<DirEntry>,
    /// Old non-hole directory blocks replaced or collapsed, for `release` (`FS12`).
    pub freed: Vec<BlkPtr>,
    /// Newly allocated non-hole directory blocks.
    pub allocated: Vec<BlkPtr>,
}

/// Errors returned by directory encoding, validation, and entry operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DirError {
    /// Entry name was empty, longer than `255` bytes, contained `'/'` or
    /// `'\0'`, or equaled `"."` or `".."`.
    InvalidName,
    /// Referenced parent or target object was not a directory.
    NotDirectory(ObjectId),
    /// [`unlink`] was called on a directory entry (use [`rmdir`]).
    IsDirectory(ObjectId),
    /// Attempted to create an entry whose name already exists.
    AlreadyExists,
    /// Referenced entry name does not exist in the directory.
    NotFound,
    /// Attempted to [`rmdir`] or overwrite a non-empty directory.
    DirectoryNotEmpty(ObjectId),
    /// [`rename`] attempted to replace a directory with a non-directory or vice versa.
    TypeMismatch {
        /// Kind of the source entry being moved.
        expected: DirEntryKind,
        /// Incompatible kind of the existing destination entry.
        found: DirEntryKind,
    },
    /// [`rename`] attempted to move a directory into itself or one of its descendants.
    InvalidCycle,
    /// Target object's dnode type did not match the supplied [`DirEntryKind`].
    TargetTypeMismatch {
        /// Target object ID.
        id: ObjectId,
        /// Expected object type implied by `kind`.
        expected: ObjectType,
        /// Actual object type stored in the target dnode.
        found: ObjectType,
    },
    /// Directory header magic did not equal [`DIR_MAGIC`].
    InvalidMagic([u8; 8]),
    /// Directory header version did not equal [`DIR_VERSION`].
    UnsupportedVersion(u32),
    /// One or more reserved bytes in the header or an entry record were nonzero.
    NonZeroReservedBytes,
    /// One or more unused tail bytes past `dnode.size` in the final block were nonzero.
    NonZeroTrailingPadding,
    /// Directory entry carried an unknown `entry_type` byte.
    InvalidEntryType(u8),
    /// Directory entry referenced reserved [`ObjectId::META_DNODE`] (`0`).
    InvalidObjectId(ObjectId),
    /// Directory entry carried `generation == 0`.
    InvalidGeneration(u64),
    /// Encoded directory header declared `entry_count == 0` (must use `size == 0` and hole root).
    EmptyHeader,
    /// Directory `size` or `root_bp` did not match the canonical encoded length.
    NonCanonicalSize {
        /// Expected canonical size in bytes.
        expected: u64,
        /// Actual size recorded in `dnode.size`.
        found: u64,
    },
    /// Decoded entries were unsorted or contained a duplicate name.
    UnsortedOrDuplicateEntry,
    /// Directory byte stream ended mid-header or mid-entry.
    TruncatedData,
    /// Entry count exceeded `u32::MAX`.
    EntryCountOverflow,
    /// Encoded byte size exceeded the maximum addressable directory size (64 GiB).
    SizeOverflow,
    /// Block allocator ran out of free space.
    NoSpace,
    /// Underlying [`crate::block_io::BlockIo`] error.
    Io(BlockIoError),
    /// Underlying [`ObjSet`] error.
    ObjSet(ObjSetError),
    /// Underlying verified tree traversal error.
    Tree(TreeError),
    /// Underlying CoW mutation error.
    Cow(CowError),
    /// Underlying [`Dnode`] error.
    Dnode(DnodeError),
    /// Underlying [`BlkPtr`] error.
    BlkPtr(BlkPtrError),
}

impl fmt::Display for DirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => f.write_str("invalid POSIX directory entry name"),
            Self::NotDirectory(id) => write!(f, "object {} is not a directory", id.get()),
            Self::IsDirectory(id) => write!(
                f,
                "object {} is a directory; use rmdir instead of unlink",
                id.get()
            ),
            Self::AlreadyExists => f.write_str("directory entry already exists"),
            Self::NotFound => f.write_str("directory entry not found"),
            Self::DirectoryNotEmpty(id) => write!(f, "directory {} is not empty", id.get()),
            Self::TypeMismatch { expected, found } => write!(
                f,
                "incompatible directory entry types: cannot replace {found:?} with {expected:?}"
            ),
            Self::InvalidCycle => {
                f.write_str("cannot rename directory into itself or one of its descendants")
            }
            Self::TargetTypeMismatch {
                id,
                expected,
                found,
            } => write!(
                f,
                "target object {} type mismatch: expected {expected:?}, found {found:?}",
                id.get()
            ),
            Self::InvalidMagic(m) => write!(f, "invalid directory magic: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported directory version: {v}"),
            Self::NonZeroReservedBytes => f.write_str("nonzero reserved bytes in directory"),
            Self::NonZeroTrailingPadding => {
                f.write_str("nonzero trailing padding past directory EOF")
            }
            Self::InvalidEntryType(tag) => write!(f, "invalid directory entry_type: {tag}"),
            Self::InvalidObjectId(id) => {
                write!(f, "invalid directory entry object_id: {}", id.get())
            }
            Self::InvalidGeneration(g) => write!(f, "invalid directory entry generation: {g}"),
            Self::EmptyHeader => f.write_str(
                "empty directory must have size 0 and hole root_bp, not SKYUDR01 header",
            ),
            Self::NonCanonicalSize { expected, found } => write!(
                f,
                "non-canonical directory size: expected {expected}, found {found}"
            ),
            Self::UnsortedOrDuplicateEntry => {
                f.write_str("directory entries must be strictly sorted with no duplicates")
            }
            Self::TruncatedData => f.write_str("truncated directory data stream"),
            Self::EntryCountOverflow => f.write_str("directory entry count exceeds u32::MAX"),
            Self::SizeOverflow => f.write_str("directory byte size exceeds maximum object size"),
            Self::NoSpace => f.write_str("no free space available in pool"),
            Self::Io(err) => write!(f, "directory I/O error: {err}"),
            Self::ObjSet(err) => write!(f, "directory ObjSet error: {err}"),
            Self::Tree(err) => write!(f, "directory tree error: {err}"),
            Self::Cow(err) => write!(f, "directory CoW error: {err}"),
            Self::Dnode(err) => write!(f, "directory dnode error: {err}"),
            Self::BlkPtr(err) => write!(f, "directory BlkPtr error: {err}"),
        }
    }
}

impl core::error::Error for DirError {}

impl From<BlockIoError> for DirError {
    #[inline]
    fn from(err: BlockIoError) -> Self {
        Self::Io(err)
    }
}

impl From<ObjSetError> for DirError {
    #[inline]
    fn from(err: ObjSetError) -> Self {
        Self::ObjSet(err)
    }
}

impl From<TreeError> for DirError {
    #[inline]
    fn from(err: TreeError) -> Self {
        Self::Tree(err)
    }
}

impl From<CowError> for DirError {
    #[inline]
    fn from(err: CowError) -> Self {
        match err {
            CowError::NoSpace => Self::NoSpace,
            other => Self::Cow(other),
        }
    }
}

impl From<DnodeError> for DirError {
    #[inline]
    fn from(err: DnodeError) -> Self {
        Self::Dnode(err)
    }
}

impl From<BlkPtrError> for DirError {
    #[inline]
    fn from(err: BlkPtrError) -> Self {
        Self::BlkPtr(err)
    }
}

/// Failure returned by mutating directory operations, carrying every block
/// allocated before (or at) the failure so `FS11` / `FS12` can roll them back
/// without leaking space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirFailure {
    /// Root cause of the failure.
    pub error: DirError,
    /// Blocks allocated prior to (or at) the failure, including any block whose
    /// `write_blocks` call returned an error.
    pub allocated: Vec<BlkPtr>,
}

impl Deref for DirFailure {
    type Target = DirError;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.error
    }
}

impl fmt::Display for DirFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.allocated.is_empty() {
            write!(f, "{}", self.error)
        } else {
            write!(
                f,
                "{} ({} block(s) allocated before failure require rollback)",
                self.error,
                self.allocated.len()
            )
        }
    }
}

impl core::error::Error for DirFailure {}

impl From<DirError> for DirFailure {
    #[inline]
    fn from(error: DirError) -> Self {
        Self {
            error,
            allocated: Vec::new(),
        }
    }
}

impl From<ObjSetError> for DirFailure {
    #[inline]
    fn from(error: ObjSetError) -> Self {
        Self {
            error: DirError::ObjSet(error),
            allocated: Vec::new(),
        }
    }
}

impl From<CowFailure> for DirFailure {
    #[inline]
    fn from(failure: CowFailure) -> Self {
        Self {
            error: DirError::from(failure.error),
            allocated: failure.allocated,
        }
    }
}

/// Validates a POSIX directory entry name.
///
/// Rejects empty names, names longer than [`MAX_DIR_NAME_LEN`] (`255`) bytes,
/// names containing `'/'` or `'\0'`, and the reserved names `"."` and `".."`.
#[inline]
pub fn validate_entry_name(name: &[u8]) -> Result<(), DirError> {
    if name.is_empty() || name.len() > MAX_DIR_NAME_LEN {
        return Err(DirError::InvalidName);
    }
    if name == b"." || name == b".." {
        return Err(DirError::InvalidName);
    }
    if name.iter().any(|&b| b == b'/' || b == 0) {
        return Err(DirError::InvalidName);
    }
    Ok(())
}

/// Encodes `entries` into their canonical `SKYUDR01` byte representation.
///
/// Returns an empty `Vec` when `entries` is empty. Strictly requires
/// `entries` to already be sorted ascending by raw `name` bytes with no
/// duplicates so non-canonical caller ordering fails loudly.
pub fn encode_dir_entries(entries: &[DirEntry]) -> Result<Vec<u8>, DirError> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }

    let entry_count = u32::try_from(entries.len()).map_err(|_| DirError::EntryCountOverflow)?;
    let mut total_len = DIR_HEADER_LEN as u64;
    let mut prev_name: Option<&[u8]> = None;

    for entry in entries {
        entry.validate()?;
        if let Some(prev) = prev_name {
            if prev >= entry.name.as_slice() {
                return Err(DirError::UnsortedOrDuplicateEntry);
            }
        }
        prev_name = Some(entry.name.as_slice());

        let rec_len = (DIR_ENTRY_HEADER_LEN + entry.name.len()) as u64;
        total_len = total_len
            .checked_add(rec_len)
            .ok_or(DirError::SizeOverflow)?;
        if total_len > MAX_DIR_BYTES {
            return Err(DirError::SizeOverflow);
        }
    }

    let cap = usize::try_from(total_len).map_err(|_| DirError::SizeOverflow)?;
    let mut out = Vec::with_capacity(cap);

    out.extend_from_slice(&encode_dir_header(entry_count));
    for entry in entries {
        entry.as_ref().encode_into(&mut out);
    }

    debug_assert_eq!(out.len(), cap);
    Ok(out)
}

fn encode_dir_header(entry_count: u32) -> [u8; DIR_HEADER_LEN] {
    let mut hdr = [0u8; DIR_HEADER_LEN];
    hdr[HDR_MAGIC_RANGE].copy_from_slice(&DIR_MAGIC);
    hdr[HDR_VERSION_RANGE].copy_from_slice(&DIR_VERSION.to_le_bytes());
    hdr[HDR_ENTRY_COUNT_RANGE].copy_from_slice(&entry_count.to_le_bytes());
    hdr
}

/// Strictly decodes and validates a canonical `SKYUDR01` byte stream.
///
/// An empty slice decodes to an empty `Vec`. Non-empty slices must begin with
/// a valid header (`entry_count >= 1`), contain strictly ascending unique
/// entries with valid names/types/IDs/generations and zero reserved bytes, and
/// consume `bytes` with zero trailing bytes.
pub fn decode_dir_entries(bytes: &[u8]) -> Result<Vec<DirEntry>, DirError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let header = bytes.get(..DIR_HEADER_LEN).ok_or(DirError::TruncatedData)?;
    let entry_count = parse_dir_header(header)? as usize;
    let most = (bytes.len() - DIR_HEADER_LEN) / DIR_ENTRY_HEADER_LEN;
    let mut entries = Vec::with_capacity(entry_count.min(most));
    visit_encoded(bytes, |_, entry| entries.push(entry.to_entry()))?;
    Ok(entries)
}

/// Checks the contents of a directory as [`decode_dir_entries`] does, and calls `visit` with the
/// position and the value of each entry in order.
fn visit_encoded<'a>(
    bytes: &'a [u8],
    mut visit: impl FnMut(Range<usize>, EntryRef<'a>),
) -> Result<(), DirError> {
    if bytes.is_empty() {
        return Ok(());
    }
    let header = bytes.get(..DIR_HEADER_LEN).ok_or(DirError::TruncatedData)?;
    let mut pos = DIR_HEADER_LEN;
    let mut last_name: &[u8] = &[];
    for _ in 0..parse_dir_header(header)? {
        let entry = EntryRef::parse(&bytes[pos..])?;
        if last_name >= entry.name {
            return Err(DirError::UnsortedOrDuplicateEntry);
        }
        last_name = entry.name;
        let end = pos + entry.encoded_len();
        visit(pos..end, entry);
        pos = end;
    }
    if pos != bytes.len() {
        return Err(DirError::NonCanonicalSize {
            expected: pos as u64,
            found: bytes.len() as u64,
        });
    }
    Ok(())
}

/// Looks up `name` in the contents of a directory, all of which it checks. Returns where the entry
/// is, or where it would have to be added, which is an empty range.
fn find_encoded<'a>(
    bytes: &'a [u8],
    name: &[u8],
) -> Result<(Range<usize>, Option<EntryRef<'a>>), DirError> {
    let end = bytes.len().max(DIR_HEADER_LEN);
    let mut found = (end..end, None);
    let mut is_past = false;
    visit_encoded(bytes, |range, entry| {
        if !is_past && entry.name >= name {
            is_past = true;
            found = if entry.name == name {
                (range, Some(entry))
            } else {
                (range.start..range.start, None)
            };
        }
    })?;
    Ok(found)
}

/// Returns the contents `bytes` of a directory with changes. Each change replaces the entry at a
/// position from [`find_encoded`], or none, by another entry, or none.
///
/// This works on the encoded entries, so that it takes no more memory than the result. Decoded,
/// the entries of a large directory would take several times as much.
fn change_encoded(
    bytes: &[u8],
    mut changes: [Option<(Range<usize>, Option<EntryRef<'_>>)>; 2],
) -> Result<Vec<u8>, DirError> {
    // An entry added right before one that goes comes first.
    changes.sort_by_key(|change| change.as_ref().map(|(at, _)| (at.start, at.end)));
    let mut count = match bytes.get(..DIR_HEADER_LEN) {
        Some(header) => u64::from(parse_dir_header(header)?),
        None => 0,
    };
    let mut len = bytes.len().max(DIR_HEADER_LEN);
    for (at, entry) in changes.iter().flatten() {
        count = count + u64::from(entry.is_some()) - u64::from(!at.is_empty());
        len = len + entry.as_ref().map_or(0, EntryRef::encoded_len) - at.len();
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let count = u32::try_from(count).map_err(|_| DirError::EntryCountOverflow)?;
    if len as u64 > MAX_DIR_BYTES {
        return Err(DirError::SizeOverflow);
    }
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&encode_dir_header(count));
    let mut pos = DIR_HEADER_LEN;
    for (at, entry) in changes.iter().flatten() {
        out.extend_from_slice(bytes.get(pos..at.start).unwrap_or_default());
        if let Some(entry) = entry {
            entry.encode_into(&mut out);
        }
        pos = at.end;
    }
    out.extend_from_slice(bytes.get(pos..).unwrap_or_default());
    debug_assert_eq!(out.len(), len);
    Ok(out)
}

fn parse_entry_header(rec: &[u8]) -> Result<(ObjHandle, DirEntryKind, usize), DirError> {
    if rec[ENT_RESERVED_RANGE].iter().any(|&b| b != 0) {
        return Err(DirError::NonZeroReservedBytes);
    }

    let object_id = ObjectId::new(read_u64_le(&rec[ENT_OBJECT_ID_RANGE]));
    if object_id.is_meta_dnode() {
        return Err(DirError::InvalidObjectId(object_id));
    }

    let generation = read_u64_le(&rec[ENT_GENERATION_RANGE]);
    if generation == 0 {
        return Err(DirError::InvalidGeneration(generation));
    }

    let raw_kind = rec[ENT_TYPE_OFFSET];
    let kind = DirEntryKind::from_u8(raw_kind).ok_or(DirError::InvalidEntryType(raw_kind))?;

    let name_len = rec[ENT_NAME_LEN_OFFSET] as usize;
    if name_len == 0 {
        return Err(DirError::InvalidName);
    }

    Ok((ObjHandle::new(object_id, generation), kind, name_len))
}

/// Error returned by [`StreamingDirDecoder::feed_block`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum StreamingDirError<E> {
    /// Directory format or canonical-ordering validation failed.
    Dir(DirError),
    /// Caller callback returned an error.
    Callback(E),
}

impl<E> From<DirError> for StreamingDirError<E> {
    #[inline]
    fn from(err: DirError) -> Self {
        Self::Dir(err)
    }
}

/// Strictly O(1) inline streaming decoder for `SKYUDR01` directory objects.
///
/// Holds no heap allocations (`carry` + `prev_name` live inline in ~600 bytes),
/// validates entry headers before waiting for name bytes, and enforces exact
/// `decode_dir_entries` semantics across arbitrary 4 KiB block boundaries.
pub(crate) struct StreamingDirDecoder {
    total_size: u64,
    bytes_consumed: u64,
    entry_count: u32,
    entries_seen: u32,
    header_parsed: bool,
    carry: [u8; DIR_ENTRY_HEADER_LEN + MAX_DIR_NAME_LEN],
    carry_len: usize,
    prev_name: [u8; MAX_DIR_NAME_LEN],
    prev_name_len: usize,
    has_prev: bool,
}

impl StreamingDirDecoder {
    pub(crate) fn new(total_size: u64) -> Result<Self, DirError> {
        if total_size > MAX_DIR_BYTES {
            return Err(DirError::SizeOverflow);
        }
        if total_size > 0 && total_size < DIR_HEADER_LEN as u64 {
            return Err(DirError::TruncatedData);
        }
        Ok(Self {
            total_size,
            bytes_consumed: 0,
            entry_count: 0,
            entries_seen: 0,
            header_parsed: false,
            carry: [0u8; DIR_ENTRY_HEADER_LEN + MAX_DIR_NAME_LEN],
            carry_len: 0,
            prev_name: [0u8; MAX_DIR_NAME_LEN],
            prev_name_len: 0,
            has_prev: false,
        })
    }

    pub(crate) fn feed_block<E>(
        &mut self,
        blk: &[u8; BLOCK_SIZE],
        valid_len: usize,
        is_last_block: bool,
        mut on_entry: impl FnMut(ObjHandle, DirEntryKind) -> Result<(), E>,
    ) -> Result<(), StreamingDirError<E>> {
        if valid_len > BLOCK_SIZE {
            return Err(DirError::TruncatedData.into());
        }
        if is_last_block && valid_len < BLOCK_SIZE && blk[valid_len..].iter().any(|&b| b != 0) {
            return Err(DirError::NonZeroTrailingPadding.into());
        }
        let data = &blk[..valid_len];
        let mut offset = 0usize;

        if !self.header_parsed {
            if self.total_size == 0 {
                if valid_len != 0 {
                    return Err(DirError::NonCanonicalSize {
                        expected: 0,
                        found: self.total_size,
                    }
                    .into());
                }
                return Ok(());
            }
            if data.len() < DIR_HEADER_LEN {
                return Err(DirError::TruncatedData.into());
            }
            let entry_count = parse_dir_header(&data[..DIR_HEADER_LEN])?;
            let min_size = (DIR_HEADER_LEN as u64).saturating_add(
                u64::from(entry_count).saturating_mul((DIR_ENTRY_HEADER_LEN + 1) as u64),
            );
            let max_size = (DIR_HEADER_LEN as u64).saturating_add(
                u64::from(entry_count)
                    .saturating_mul((DIR_ENTRY_HEADER_LEN + MAX_DIR_NAME_LEN) as u64),
            );
            if self.total_size < min_size {
                return Err(DirError::TruncatedData.into());
            }
            if self.total_size > max_size {
                return Err(DirError::NonCanonicalSize {
                    expected: max_size,
                    found: self.total_size,
                }
                .into());
            }
            self.entry_count = entry_count;
            self.header_parsed = true;
            self.bytes_consumed = DIR_HEADER_LEN as u64;
            offset = DIR_HEADER_LEN;
        }

        while offset < data.len() {
            if self.entries_seen == self.entry_count {
                return Err(DirError::NonCanonicalSize {
                    expected: self.bytes_consumed,
                    found: self.total_size,
                }
                .into());
            }

            let (handle, kind, rec_len, name_buf) = if self.carry_len > 0 {
                if self.carry_len < DIR_ENTRY_HEADER_LEN {
                    let need = DIR_ENTRY_HEADER_LEN - self.carry_len;
                    let take = need.min(data.len() - offset);
                    self.carry[self.carry_len..self.carry_len + take]
                        .copy_from_slice(&data[offset..offset + take]);
                    self.carry_len += take;
                    offset += take;
                    if self.carry_len < DIR_ENTRY_HEADER_LEN {
                        return Ok(());
                    }
                }
                // Validate the 24-byte header before waiting for name bytes so
                // zeroed sparse hole blocks fail immediately.
                let (handle, kind, name_len) =
                    parse_entry_header(&self.carry[..DIR_ENTRY_HEADER_LEN])?;
                let rec_len = DIR_ENTRY_HEADER_LEN + name_len;
                if self.carry_len < rec_len {
                    let need = rec_len - self.carry_len;
                    let take = need.min(data.len() - offset);
                    self.carry[self.carry_len..self.carry_len + take]
                        .copy_from_slice(&data[offset..offset + take]);
                    self.carry_len += take;
                    offset += take;
                    if self.carry_len < rec_len {
                        return Ok(());
                    }
                }
                self.carry_len = 0;
                (
                    handle,
                    kind,
                    rec_len,
                    &self.carry[DIR_ENTRY_HEADER_LEN..rec_len],
                )
            } else {
                let rem = &data[offset..];
                if rem.len() < DIR_ENTRY_HEADER_LEN {
                    self.carry[..rem.len()].copy_from_slice(rem);
                    self.carry_len = rem.len();
                    return Ok(());
                }
                let (handle, kind, name_len) = parse_entry_header(&rem[..DIR_ENTRY_HEADER_LEN])?;
                let rec_len = DIR_ENTRY_HEADER_LEN + name_len;
                if rem.len() < rec_len {
                    self.carry[..rem.len()].copy_from_slice(rem);
                    self.carry_len = rem.len();
                    return Ok(());
                }
                offset += rec_len;
                (handle, kind, rec_len, &rem[DIR_ENTRY_HEADER_LEN..rec_len])
            };

            validate_entry_name(name_buf)?;
            if self.has_prev && &self.prev_name[..self.prev_name_len] >= name_buf {
                return Err(DirError::UnsortedOrDuplicateEntry.into());
            }
            self.prev_name[..name_buf.len()].copy_from_slice(name_buf);
            self.prev_name_len = name_buf.len();
            self.has_prev = true;
            self.entries_seen += 1;
            self.bytes_consumed = self.bytes_consumed.saturating_add(rec_len as u64);

            on_entry(handle, kind).map_err(StreamingDirError::Callback)?;
        }

        Ok(())
    }

    pub(crate) fn finish(self) -> Result<u32, DirError> {
        if self.total_size == 0 {
            return Ok(0);
        }
        if !self.header_parsed || self.entries_seen < self.entry_count {
            return Err(DirError::TruncatedData);
        }
        if self.carry_len != 0 || self.bytes_consumed != self.total_size {
            return Err(DirError::NonCanonicalSize {
                expected: self.bytes_consumed,
                found: self.total_size,
            });
        }
        Ok(self.entries_seen)
    }
}

/// Returns `true` if `dir_handle` is a live empty directory (`0` entries).
pub fn is_empty<D: crate::block_io::BlockIo>(
    objset: &ObjSet,
    dir_handle: ObjHandle,
    io: &mut D,
    cache: &mut crate::cache::BlockCache,
    layout: &PoolLayout,
) -> Result<bool, DirError> {
    let dnode = get_dir_dnode(objset, dir_handle, io, cache, layout)?;
    is_empty_dnode(&dnode, io, cache, layout)
}

/// Looks up `name` in `dir_handle`, returning `Ok(Some(entry))` if present or
/// `Ok(None)` if absent.
pub fn lookup<D: crate::block_io::BlockIo>(
    objset: &ObjSet,
    dir_handle: ObjHandle,
    name: &[u8],
    io: &mut D,
    cache: &mut crate::cache::BlockCache,
    layout: &PoolLayout,
) -> Result<Option<DirEntry>, DirError> {
    validate_entry_name(name)?;
    let dnode = get_dir_dnode(objset, dir_handle, io, cache, layout)?;
    if dnode.size == 0 && dnode.root_bp.is_hole() {
        return Ok(None);
    }
    let mut found = None;
    visit_entries(&dnode, io, cache, layout, |entry| {
        if entry.name == name {
            found = Some(entry.to_entry());
        }
        // The names are in order.
        entry.name < name
    })?;
    Ok(found)
}

/// Inserts a new `(name, target_handle, kind)` entry into `dir_handle`.
///
/// Rejects invalid names, stale handles, non-directory parents, target type
/// mismatches, and duplicate names ([`DirError::AlreadyExists`]).
pub fn create<D: crate::block_io::BlockIo, A: BlockAllocator>(
    objset: &mut ObjSet,
    dir_handle: ObjHandle,
    name: &[u8],
    target_handle: ObjHandle,
    kind: DirEntryKind,
    ctx: &mut CowCtx<'_, D, A>,
) -> Result<DirCommit, DirFailure> {
    validate_entry_name(name)?;
    if target_handle.id.is_meta_dnode() {
        return Err(DirError::InvalidObjectId(target_handle.id).into());
    }
    if target_handle.generation == 0 {
        return Err(DirError::InvalidGeneration(target_handle.generation).into());
    }

    let dir_dnode = get_dir_dnode(objset, dir_handle, ctx.io, ctx.cache, ctx.layout)?;
    let target_dnode = objset.get_dnode_checked(target_handle, ctx.io, ctx.cache, ctx.layout)?;
    let expected_type = kind.to_object_type();
    if target_dnode.obj_type != expected_type {
        return Err(DirError::TargetTypeMismatch {
            id: target_handle.id,
            expected: expected_type,
            found: target_dnode.obj_type,
        }
        .into());
    }

    let old_bytes = read_dir_bytes(&dir_dnode, ctx.io, ctx.cache, ctx.layout)?;
    let (at, found) = find_encoded(&old_bytes, name)?;
    if found.is_some() {
        return Err(DirError::AlreadyExists.into());
    }
    let added = EntryRef {
        name,
        handle: target_handle,
        kind,
    };
    let new_bytes = change_encoded(&old_bytes, [Some((at, Some(added))), None])?;
    let commit = persist_dir_bytes(&dir_dnode, &old_bytes, &new_bytes, ctx)?;
    if let Err(err) = objset.update_dnode(dir_handle, commit.dnode, ctx.io, ctx.cache, ctx.layout) {
        return Err(DirFailure {
            error: err.into(),
            allocated: commit.allocated,
        });
    }

    Ok(commit)
}

/// Removes a non-directory entry named `name` from `dir_handle`.
///
/// Rejects invalid names, missing entries ([`DirError::NotFound`]), and
/// directory entries ([`DirError::IsDirectory`]; use [`rmdir`] to remove an
/// empty directory).
pub fn unlink<D: crate::block_io::BlockIo, A: BlockAllocator>(
    objset: &mut ObjSet,
    dir_handle: ObjHandle,
    name: &[u8],
    ctx: &mut CowCtx<'_, D, A>,
) -> Result<UnlinkCommit, DirFailure> {
    validate_entry_name(name)?;
    let dir_dnode = get_dir_dnode(objset, dir_handle, ctx.io, ctx.cache, ctx.layout)?;
    let old_bytes = read_dir_bytes(&dir_dnode, ctx.io, ctx.cache, ctx.layout)?;
    let (at, found) = find_encoded(&old_bytes, name)?;
    let removed = found.ok_or(DirError::NotFound)?.to_entry();
    if removed.kind == DirEntryKind::Directory {
        return Err(DirError::IsDirectory(removed.handle.id).into());
    }
    let new_bytes = change_encoded(&old_bytes, [Some((at, None)), None])?;
    let commit = persist_dir_bytes(&dir_dnode, &old_bytes, &new_bytes, ctx)?;
    if let Err(err) = objset.update_dnode(dir_handle, commit.dnode, ctx.io, ctx.cache, ctx.layout) {
        return Err(DirFailure {
            error: err.into(),
            allocated: commit.allocated,
        });
    }

    Ok(UnlinkCommit {
        removed,
        dnode: commit.dnode,
        freed: commit.freed,
        allocated: commit.allocated,
    })
}

/// Removes an empty subdirectory entry named `name` from `dir_handle`.
///
/// Rejects invalid names, missing entries ([`DirError::NotFound`]),
/// non-directory targets ([`DirError::NotDirectory`]), and non-empty
/// directories ([`DirError::DirectoryNotEmpty`]).
pub fn rmdir<D: crate::block_io::BlockIo, A: BlockAllocator>(
    objset: &mut ObjSet,
    dir_handle: ObjHandle,
    name: &[u8],
    ctx: &mut CowCtx<'_, D, A>,
) -> Result<UnlinkCommit, DirFailure> {
    validate_entry_name(name)?;
    let dir_dnode = get_dir_dnode(objset, dir_handle, ctx.io, ctx.cache, ctx.layout)?;
    let old_bytes = read_dir_bytes(&dir_dnode, ctx.io, ctx.cache, ctx.layout)?;
    let (at, found) = find_encoded(&old_bytes, name)?;
    let removed = found.ok_or(DirError::NotFound)?.to_entry();
    if removed.kind != DirEntryKind::Directory {
        return Err(DirError::NotDirectory(removed.handle.id).into());
    }
    if !is_empty(objset, removed.handle, ctx.io, ctx.cache, ctx.layout)? {
        return Err(DirError::DirectoryNotEmpty(removed.handle.id).into());
    }
    let new_bytes = change_encoded(&old_bytes, [Some((at, None)), None])?;
    let commit = persist_dir_bytes(&dir_dnode, &old_bytes, &new_bytes, ctx)?;
    if let Err(err) = objset.update_dnode(dir_handle, commit.dnode, ctx.io, ctx.cache, ctx.layout) {
        return Err(DirFailure {
            error: err.into(),
            allocated: commit.allocated,
        });
    }

    Ok(UnlinkCommit {
        removed,
        dnode: commit.dnode,
        freed: commit.freed,
        allocated: commit.allocated,
    })
}

/// Atomically renames `(src_dir, src_name)` to `(dst_dir, dst_name)` with
/// POSIX replacement semantics.
///
/// - Rejects invalid names, non-directory parents, stale handles, and missing
///   `src_name` ([`DirError::NotFound`]).
/// - Self-rename (`src_dir.id == dst_dir.id && src_name == dst_name`) verifies
///   `src_name` exists and returns a no-op commit.
/// - Replacing an existing destination enforces matching directory vs
///   non-directory kinds ([`DirError::TypeMismatch`]) and emptiness for a
///   replaced directory ([`DirError::DirectoryNotEmpty`]).
/// - Moving a directory into itself is rejected with [`DirError::InvalidCycle`]. The caller
///   has to check that it is not moved below itself either.
/// - On cross-directory failure after one directory's CoW write completes,
///   all allocated blocks from both directories are returned in
///   [`DirFailure::allocated`] and [`ObjSet`] staging remains unchanged.
pub fn rename<D: crate::block_io::BlockIo, A: BlockAllocator>(
    objset: &mut ObjSet,
    src_dir: ObjHandle,
    src_name: &[u8],
    dst_dir: ObjHandle,
    dst_name: &[u8],
    ctx: &mut CowCtx<'_, D, A>,
) -> Result<RenameCommit, DirFailure> {
    validate_entry_name(src_name)?;
    validate_entry_name(dst_name)?;

    let src_dnode = get_dir_dnode(objset, src_dir, ctx.io, ctx.cache, ctx.layout)?;
    let same_dir = src_dir.id == dst_dir.id;
    let dst_dnode = if same_dir {
        if src_dir.generation != dst_dir.generation {
            return Err(DirError::ObjSet(ObjSetError::StaleGeneration {
                id: dst_dir.id,
                expected: dst_dir.generation,
                found: src_dnode.generation,
            })
            .into());
        }
        src_dnode
    } else {
        get_dir_dnode(objset, dst_dir, ctx.io, ctx.cache, ctx.layout)?
    };

    let no_change = || RenameCommit {
        replaced: None,
        freed: Vec::new(),
        allocated: Vec::new(),
    };
    let old_src_bytes = read_dir_bytes(&src_dnode, ctx.io, ctx.cache, ctx.layout)?;
    let (src_at, moving) = find_encoded(&old_src_bytes, src_name)?;
    let moving = moving.ok_or(DirError::NotFound)?;
    if same_dir && src_name == dst_name {
        return Ok(no_change());
    }
    if !same_dir && moving.kind == DirEntryKind::Directory && moving.handle.id == dst_dir.id {
        return Err(DirError::InvalidCycle.into());
    }

    let other_dst_bytes = if same_dir {
        None
    } else {
        Some(read_dir_bytes(&dst_dnode, ctx.io, ctx.cache, ctx.layout)?)
    };
    let old_dst_bytes = other_dst_bytes.as_ref().unwrap_or(&old_src_bytes);
    let (dst_at, existing) = find_encoded(old_dst_bytes, dst_name)?;
    if let Some(existing) = &existing {
        if existing.handle == moving.handle && existing.kind == moving.kind {
            return Ok(no_change());
        }
        check_replace_compat(objset, &moving, existing, ctx.io, ctx.cache, ctx.layout)?;
    }
    let replaced = existing.map(EntryRef::to_entry);
    let moved = EntryRef {
        name: dst_name,
        ..moving
    };
    let (removal, arrival) = ((src_at, None), (dst_at, Some(moved)));

    if same_dir {
        let new_bytes = change_encoded(&old_src_bytes, [Some(removal), Some(arrival)])?;
        let commit = persist_dir_bytes(&src_dnode, &old_src_bytes, &new_bytes, ctx)?;
        if let Err(err) = objset.update_dnode(src_dir, commit.dnode, ctx.io, ctx.cache, ctx.layout)
        {
            return Err(DirFailure {
                error: err.into(),
                allocated: commit.allocated,
            });
        }

        return Ok(RenameCommit {
            replaced,
            freed: commit.freed,
            allocated: commit.allocated,
        });
    }

    let new_src_bytes = change_encoded(&old_src_bytes, [Some(removal), None])?;
    let new_dst_bytes = change_encoded(old_dst_bytes, [Some(arrival), None])?;

    let dst_commit = persist_dir_bytes(&dst_dnode, old_dst_bytes, &new_dst_bytes, ctx)?;
    let src_commit = match persist_dir_bytes(&src_dnode, &old_src_bytes, &new_src_bytes, ctx) {
        Ok(c) => c,
        Err(mut failure) => {
            let mut allocated = dst_commit.allocated;
            allocated.append(&mut failure.allocated);
            return Err(DirFailure {
                error: failure.error,
                allocated,
            });
        }
    };

    let mut allocated = dst_commit.allocated;
    allocated.extend(src_commit.allocated);
    let mut freed = dst_commit.freed;
    freed.extend(src_commit.freed);

    if let Err(err) = objset.update_dnode(dst_dir, dst_commit.dnode, ctx.io, ctx.cache, ctx.layout)
    {
        return Err(DirFailure {
            error: err.into(),
            allocated,
        });
    }
    if let Err(err) = objset.update_dnode(src_dir, src_commit.dnode, ctx.io, ctx.cache, ctx.layout)
    {
        // Restore previous destination dnode in memory so both slots stay consistent.
        let _ = objset.update_dnode(dst_dir, dst_dnode, ctx.io, ctx.cache, ctx.layout);
        return Err(DirFailure {
            error: err.into(),
            allocated,
        });
    }

    Ok(RenameCommit {
        replaced,
        freed,
        allocated,
    })
}

/// Returns up to `max_entries` sorted entries strictly after `cursor`.
///
/// Pass `cursor = None` to start from the first entry, then pass
/// `page.next_cursor.as_deref()` on subsequent calls until `page.next_cursor`
/// is `None`.
pub fn readdir<D: crate::block_io::BlockIo>(
    objset: &ObjSet,
    dir_handle: ObjHandle,
    cursor: Option<&[u8]>,
    max_entries: usize,
    io: &mut D,
    cache: &mut crate::cache::BlockCache,
    layout: &PoolLayout,
) -> Result<ReaddirPage, DirError> {
    let dnode = get_dir_dnode(objset, dir_handle, io, cache, layout)?;
    if max_entries == 0 || (dnode.size == 0 && dnode.root_bp.is_hole()) {
        if dnode.size == 0 && !dnode.root_bp.is_hole() {
            return Err(DirError::NonCanonicalSize {
                expected: 0,
                found: dnode.size,
            });
        }
        return Ok(ReaddirPage {
            entries: Vec::new(),
            next_cursor: None,
        });
    }

    let mut entries: Vec<DirEntry> = Vec::new();
    let mut has_more = false;
    visit_entries(&dnode, io, cache, layout, |entry| {
        if cursor.is_none_or(|last| entry.name > last) {
            has_more = entries.len() == max_entries;
            if !has_more {
                entries.push(entry.to_entry());
            }
        }
        !has_more
    })?;
    let last = entries.last().filter(|_| has_more);
    Ok(ReaddirPage {
        next_cursor: last.map(|entry| entry.name.clone()),
        entries,
    })
}

/// Returns whether directory `dir_handle` has an entry for `child`.
pub(crate) fn holds<D: crate::block_io::BlockIo>(
    objset: &ObjSet,
    dir_handle: ObjHandle,
    child: ObjHandle,
    io: &mut D,
    cache: &mut crate::cache::BlockCache,
    layout: &PoolLayout,
) -> Result<bool, DirError> {
    let dnode = get_dir_dnode(objset, dir_handle, io, cache, layout)?;
    let mut found = false;
    visit_entries(&dnode, io, cache, layout, |entry| {
        found = entry.handle == child;
        !found
    })?;
    Ok(found)
}

fn check_replace_compat<D: crate::block_io::BlockIo>(
    objset: &ObjSet,
    src: &EntryRef<'_>,
    dst: &EntryRef<'_>,
    io: &mut D,
    cache: &mut crate::cache::BlockCache,
    layout: &PoolLayout,
) -> Result<(), DirError> {
    let src_is_dir = src.kind == DirEntryKind::Directory;
    let dst_is_dir = dst.kind == DirEntryKind::Directory;
    if src_is_dir != dst_is_dir {
        return Err(DirError::TypeMismatch {
            expected: src.kind,
            found: dst.kind,
        });
    }
    if dst_is_dir && !is_empty(objset, dst.handle, io, cache, layout)? {
        return Err(DirError::DirectoryNotEmpty(dst.handle.id));
    }
    Ok(())
}

fn get_dir_dnode<D: crate::block_io::BlockIo>(
    objset: &ObjSet,
    handle: ObjHandle,
    io: &mut D,
    cache: &mut crate::cache::BlockCache,
    layout: &PoolLayout,
) -> Result<Dnode, DirError> {
    let dnode = objset.get_dnode_checked(handle, io, cache, layout)?;
    if dnode.obj_type != ObjectType::Directory {
        return Err(DirError::NotDirectory(handle.id));
    }
    Ok(dnode)
}

fn is_empty_dnode<D: crate::block_io::BlockIo>(
    dnode: &Dnode,
    io: &mut D,
    cache: &mut crate::cache::BlockCache,
    layout: &PoolLayout,
) -> Result<bool, DirError> {
    if dnode.size == 0 {
        if !dnode.root_bp.is_hole() {
            return Err(DirError::NonCanonicalSize {
                expected: 0,
                found: dnode.size,
            });
        }
        return Ok(true);
    }
    if dnode.size < DIR_HEADER_LEN as u64 {
        return Err(DirError::TruncatedData);
    }
    let mut block0 = [0u8; BLOCK_SIZE];
    read_object_block(io, cache, layout, dnode, 0, &mut block0)?;
    let _entry_count = parse_dir_header(&block0[..DIR_HEADER_LEN])?;
    Ok(false)
}

fn parse_dir_header(hdr: &[u8]) -> Result<u32, DirError> {
    let magic: [u8; 8] = hdr[HDR_MAGIC_RANGE]
        .try_into()
        .expect("HDR_MAGIC_RANGE has length 8");
    if magic != DIR_MAGIC {
        return Err(DirError::InvalidMagic(magic));
    }

    let version = read_u32_le(&hdr[HDR_VERSION_RANGE]);
    if version != DIR_VERSION {
        return Err(DirError::UnsupportedVersion(version));
    }

    if hdr[HDR_RESERVED_RANGE].iter().any(|&b| b != 0) {
        return Err(DirError::NonZeroReservedBytes);
    }

    let entry_count = read_u32_le(&hdr[HDR_ENTRY_COUNT_RANGE]);
    if entry_count == 0 {
        return Err(DirError::EmptyHeader);
    }
    Ok(entry_count)
}

/// A [`DirEntry`] whose name is somewhere else, such as in the contents of its directory.
#[derive(Clone, Copy)]
struct EntryRef<'a> {
    name: &'a [u8],
    handle: ObjHandle,
    kind: DirEntryKind,
}

impl<'a> EntryRef<'a> {
    /// Decodes and checks the entry that `bytes` starts with.
    fn parse(bytes: &'a [u8]) -> Result<Self, DirError> {
        let header = bytes.get(..DIR_ENTRY_HEADER_LEN);
        let (handle, kind, name_len) = parse_entry_header(header.ok_or(DirError::TruncatedData)?)?;
        let name = bytes.get(DIR_ENTRY_HEADER_LEN..DIR_ENTRY_HEADER_LEN + name_len);
        let name = name.ok_or(DirError::TruncatedData)?;
        validate_entry_name(name)?;
        Ok(Self { name, handle, kind })
    }

    const fn encoded_len(&self) -> usize {
        DIR_ENTRY_HEADER_LEN + self.name.len()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        let mut rec = [0u8; DIR_ENTRY_HEADER_LEN];
        rec[ENT_OBJECT_ID_RANGE].copy_from_slice(&self.handle.id.get().to_le_bytes());
        rec[ENT_GENERATION_RANGE].copy_from_slice(&self.handle.generation.to_le_bytes());
        rec[ENT_TYPE_OFFSET] = self.kind.as_u8();
        rec[ENT_NAME_LEN_OFFSET] = self.name.len() as u8;
        out.extend_from_slice(&rec);
        out.extend_from_slice(self.name);
    }

    fn to_entry(self) -> DirEntry {
        DirEntry {
            name: self.name.to_vec(),
            handle: self.handle,
            kind: self.kind,
        }
    }
}

/// Calls `visit` for the entries of a directory in order, until it returns `false`.
///
/// Reads one block at a time. So unlike [`read_dir_bytes`], it needs no more memory for a large
/// directory than for a small one.
fn visit_entries<D: crate::block_io::BlockIo>(
    dnode: &Dnode,
    io: &mut D,
    cache: &mut crate::cache::BlockCache,
    layout: &PoolLayout,
    mut visit: impl FnMut(EntryRef<'_>) -> bool,
) -> Result<(), DirError> {
    if is_empty_dnode(dnode, io, cache, layout)? {
        return Ok(());
    }
    if dnode.size > MAX_DIR_BYTES {
        return Err(DirError::SizeOverflow);
    }
    // The part of the directory in `bytes[start..end]` was read but not visited.
    let mut bytes = vec![0u8; MAX_DIR_ENTRY_LEN + BLOCK_SIZE];
    let [mut start, mut end] = [0, 0];
    let mut blocks = 0u64;
    let mut block = [0u8; BLOCK_SIZE];
    let mut left = dnode.size as usize;
    let mut last_name = Vec::with_capacity(MAX_DIR_NAME_LEN);
    let mut entries = None;
    loop {
        if end - start < MAX_DIR_ENTRY_LEN && left > 0 {
            bytes.copy_within(start..end, 0);
            (start, end) = (0, end - start);
            read_object_block(io, cache, layout, dnode, blocks, &mut block)?;
            let len = left.min(BLOCK_SIZE);
            if block[len..].iter().any(|&byte| byte != 0) {
                return Err(DirError::NonZeroTrailingPadding);
            }
            bytes[end..end + len].copy_from_slice(&block[..len]);
            (blocks, end, left) = (blocks + 1, end + len, left - len);
        }
        let unread = &bytes[start..end];
        let Some(count) = entries else {
            // `is_empty_dnode` has checked that there is a header.
            entries = Some(parse_dir_header(&unread[..DIR_HEADER_LEN])?);
            start += DIR_HEADER_LEN;
            continue;
        };
        if count == 0 {
            if !unread.is_empty() {
                let found = dnode.size;
                let expected = found - (unread.len() + left) as u64;
                return Err(DirError::NonCanonicalSize { expected, found });
            }
            return Ok(());
        }
        let entry = EntryRef::parse(unread)?;
        if last_name.as_slice() >= entry.name {
            return Err(DirError::UnsortedOrDuplicateEntry);
        }
        if !visit(entry) {
            return Ok(());
        }
        last_name.clear();
        last_name.extend_from_slice(entry.name);
        entries = Some(count - 1);
        start += entry.encoded_len();
    }
}

/// Reads the contents of a directory. [`find_encoded`] checks them.
fn read_dir_bytes<D: crate::block_io::BlockIo>(
    dnode: &Dnode,
    io: &mut D,
    cache: &mut crate::cache::BlockCache,
    layout: &PoolLayout,
) -> Result<Vec<u8>, DirError> {
    if dnode.size == 0 {
        if !dnode.root_bp.is_hole() {
            return Err(DirError::NonCanonicalSize {
                expected: 0,
                found: dnode.size,
            });
        }
        return Ok(Vec::new());
    }
    if dnode.size > MAX_DIR_BYTES {
        return Err(DirError::SizeOverflow);
    }
    if dnode.size < DIR_HEADER_LEN as u64 {
        return Err(DirError::TruncatedData);
    }

    let size = usize::try_from(dnode.size).map_err(|_| DirError::SizeOverflow)?;
    let num_blocks = dnode.size.div_ceil(BLOCK_SIZE as u64);
    let mut raw = Vec::with_capacity(size);
    let mut blk = [0u8; BLOCK_SIZE];

    for block_idx in 0..num_blocks {
        read_object_block(io, cache, layout, dnode, block_idx, &mut blk)?;
        let remaining = size - raw.len();
        if remaining >= BLOCK_SIZE {
            raw.extend_from_slice(&blk);
        } else {
            if blk[remaining..].iter().any(|&b| b != 0) {
                return Err(DirError::NonZeroTrailingPadding);
            }
            raw.extend_from_slice(&blk[..remaining]);
        }
    }

    Ok(raw)
}

fn persist_dir_bytes<D: crate::block_io::BlockIo, A: BlockAllocator>(
    dir_dnode: &Dnode,
    old_bytes: &[u8],
    new_bytes: &[u8],
    ctx: &mut CowCtx<'_, D, A>,
) -> Result<DirCommit, DirFailure> {
    if new_bytes.is_empty() {
        let trunc = cow_truncate(dir_dnode, 0, ctx)?;
        return Ok(DirCommit {
            dnode: trunc.dnode,
            freed: trunc.freed,
            allocated: trunc.allocated,
        });
    }

    let old_size = dir_dnode.size;
    let new_size = new_bytes.len() as u64;
    let old_num_blocks = old_size.div_ceil(BLOCK_SIZE as u64);
    let new_num_blocks = new_size.div_ceil(BLOCK_SIZE as u64);

    // The blocks that have changed, without a copy of them: if an entry is added at the start, that
    // is all of them.
    let (blocks, rest) = new_bytes.as_chunks::<BLOCK_SIZE>();
    let mut last_block = [0u8; BLOCK_SIZE];
    last_block[..rest.len()].copy_from_slice(rest);
    let last_block = (!rest.is_empty()).then_some(&last_block);
    let new_blocks = (0u64..).zip(blocks.iter().chain(last_block));
    let mut write_refs: Vec<(u64, &[u8; BLOCK_SIZE])> = Vec::with_capacity(new_num_blocks as usize);
    write_refs.extend(new_blocks.filter(|&(block_idx, block)| {
        let old = old_bytes.get(block_idx as usize * BLOCK_SIZE..);
        let old = old.unwrap_or_default();
        let (data, padding) = block.split_at(old.len().min(BLOCK_SIZE));
        block_idx >= old_num_blocks
            || data != &old[..data.len()]
            || padding.iter().any(|&byte| byte != 0)
    }));

    if new_size >= old_size {
        let new_size_opt = (new_size > old_size).then_some(new_size);
        let commit = cow_write_blocks(dir_dnode, &write_refs, new_size_opt, ctx)?;
        return Ok(DirCommit {
            dnode: commit.dnode,
            freed: commit.freed,
            allocated: commit.allocated,
        });
    }

    // Shrinking: collapse tree height first when crossing an indirect-level
    // boundary so `cow_write_blocks` does not allocate a throwaway upper node.
    let mut allocated = Vec::new();
    let mut freed = Vec::new();
    let mut cur_dnode = *dir_dnode;

    let target_nlevels = canonical_nlevels(Some(new_num_blocks - 1));
    if new_num_blocks < old_num_blocks && target_nlevels < cur_dnode.nlevels {
        let aligned_size = new_num_blocks * BLOCK_SIZE as u64;
        let pre_trunc = cow_truncate(&cur_dnode, aligned_size, ctx)?;
        allocated.extend(pre_trunc.allocated);
        freed.extend(pre_trunc.freed);
        cur_dnode = pre_trunc.dnode;
    }

    if !write_refs.is_empty() {
        match cow_write_blocks(&cur_dnode, &write_refs, None, ctx) {
            Ok(write_commit) => {
                allocated.extend(write_commit.allocated);
                freed.extend(write_commit.freed);
                cur_dnode = write_commit.dnode;
            }
            Err(mut failure) => {
                allocated.append(&mut failure.allocated);
                return Err(DirFailure {
                    error: failure.error.into(),
                    allocated,
                });
            }
        }
    }

    if new_size < cur_dnode.size {
        match cow_truncate(&cur_dnode, new_size, ctx) {
            Ok(trunc_commit) => {
                allocated.extend(trunc_commit.allocated);
                freed.extend(trunc_commit.freed);
                cur_dnode = trunc_commit.dnode;
            }
            Err(mut failure) => {
                allocated.append(&mut failure.allocated);
                return Err(DirFailure {
                    error: failure.error.into(),
                    allocated,
                });
            }
        }
    }

    Ok(DirCommit {
        dnode: cur_dnode,
        freed,
        allocated,
    })
}

#[inline]
fn read_u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[inline]
fn read_u64_le(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::ToString;

    use super::*;
    use crate::block_io::{validate_block_range, BlockIo};
    use crate::cache::BlockCache;
    use crate::cow::BlockAllocError;
    use crate::types::{BlockId, Txg};
    use crate::uberblock::DEFAULT_LOG_BLOCKS;

    struct MemIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        fail_write_after: Option<usize>,
        writes: usize,
    }

    impl MemIo {
        fn new(num_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; num_blocks as usize],
                fail_write_after: None,
                writes: 0,
            }
        }
    }

    impl BlockIo for MemIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let base = start.get() as usize;
            for i in 0..count {
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(&self.blocks[base + i]);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            if let Some(limit) = self.fail_write_after {
                if self.writes >= limit {
                    return Err(BlockIoError::IoError);
                }
            }
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let base = start.get() as usize;
            for i in 0..count {
                self.blocks[base + i].copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
            self.writes += 1;
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    struct BumpAlloc {
        next: u64,
        end: u64,
    }

    impl BumpAlloc {
        fn new(layout: &PoolLayout) -> Self {
            Self {
                next: layout.data_start().get(),
                end: layout.data_end().get(),
            }
        }
    }

    impl BlockAllocator for BumpAlloc {
        fn alloc_block(&mut self) -> Result<BlockId, BlockAllocError> {
            if self.next >= self.end {
                return Err(BlockAllocError::NoSpace);
            }
            let id = BlockId::new(self.next);
            self.next += 1;
            Ok(id)
        }
    }

    struct Env {
        layout: PoolLayout,
        io: MemIo,
        cache: BlockCache,
        alloc: BumpAlloc,
        objset: ObjSet,
    }

    impl Env {
        fn new(data_blocks: u64) -> Self {
            let total = 32 + DEFAULT_LOG_BLOCKS + data_blocks + 32;
            let layout = PoolLayout::new(total, DEFAULT_LOG_BLOCKS).unwrap();
            let io = MemIo::new(layout.total_blocks());
            let cache = BlockCache::new(64).unwrap();
            let alloc = BumpAlloc::new(&layout);
            Self {
                layout,
                io,
                cache,
                alloc,
                objset: ObjSet::empty(),
            }
        }

        fn alloc_obj(&mut self, obj_type: ObjectType) -> ObjHandle {
            self.objset
                .alloc_object(
                    obj_type,
                    0o644,
                    0,
                    0,
                    0,
                    &mut self.io,
                    &mut self.cache,
                    &self.layout,
                )
                .unwrap()
        }

        fn is_empty(&mut self, dir: ObjHandle) -> Result<bool, DirError> {
            is_empty(
                &self.objset,
                dir,
                &mut self.io,
                &mut self.cache,
                &self.layout,
            )
        }

        fn lookup(&mut self, dir: ObjHandle, name: &[u8]) -> Result<Option<DirEntry>, DirError> {
            lookup(
                &self.objset,
                dir,
                name,
                &mut self.io,
                &mut self.cache,
                &self.layout,
            )
        }

        fn readdir(
            &mut self,
            dir: ObjHandle,
            cursor: Option<&[u8]>,
            max_entries: usize,
        ) -> Result<ReaddirPage, DirError> {
            readdir(
                &self.objset,
                dir,
                cursor,
                max_entries,
                &mut self.io,
                &mut self.cache,
                &self.layout,
            )
        }

        fn create(
            &mut self,
            dir: ObjHandle,
            name: &[u8],
            target: ObjHandle,
            kind: DirEntryKind,
            txg: u64,
        ) -> Result<DirCommit, DirFailure> {
            let mut ctx = CowCtx::new(
                &self.layout,
                Txg::new(txg),
                false,
                &mut self.io,
                &mut self.cache,
                &mut self.alloc,
            );
            create(&mut self.objset, dir, name, target, kind, &mut ctx)
        }

        fn unlink(
            &mut self,
            dir: ObjHandle,
            name: &[u8],
            txg: u64,
        ) -> Result<UnlinkCommit, DirFailure> {
            let mut ctx = CowCtx::new(
                &self.layout,
                Txg::new(txg),
                false,
                &mut self.io,
                &mut self.cache,
                &mut self.alloc,
            );
            unlink(&mut self.objset, dir, name, &mut ctx)
        }

        fn rmdir(
            &mut self,
            dir: ObjHandle,
            name: &[u8],
            txg: u64,
        ) -> Result<UnlinkCommit, DirFailure> {
            let mut ctx = CowCtx::new(
                &self.layout,
                Txg::new(txg),
                false,
                &mut self.io,
                &mut self.cache,
                &mut self.alloc,
            );
            rmdir(&mut self.objset, dir, name, &mut ctx)
        }

        fn rename(
            &mut self,
            src_dir: ObjHandle,
            src_name: &[u8],
            dst_dir: ObjHandle,
            dst_name: &[u8],
            txg: u64,
        ) -> Result<RenameCommit, DirFailure> {
            let mut ctx = CowCtx::new(
                &self.layout,
                Txg::new(txg),
                false,
                &mut self.io,
                &mut self.cache,
                &mut self.alloc,
            );
            rename(
                &mut self.objset,
                src_dir,
                src_name,
                dst_dir,
                dst_name,
                &mut ctx,
            )
        }

        fn dnode(&mut self, handle: ObjHandle) -> Dnode {
            self.objset
                .get_dnode_checked(handle, &mut self.io, &mut self.cache, &self.layout)
                .unwrap()
        }

        fn read_dir_block(&mut self, dnode: &Dnode, block_idx: u64) -> [u8; BLOCK_SIZE] {
            let mut buf = [0u8; BLOCK_SIZE];
            read_object_block(
                &mut self.io,
                &mut self.cache,
                &self.layout,
                dnode,
                block_idx,
                &mut buf,
            )
            .unwrap();
            buf
        }
    }

    #[test]
    fn posix_name_validation_rules() {
        assert_eq!(validate_entry_name(b"hello.txt"), Ok(()));
        assert_eq!(validate_entry_name(b".hidden"), Ok(()));
        assert_eq!(validate_entry_name(b"..."), Ok(()));
        assert_eq!(validate_entry_name(&[0xFF; MAX_DIR_NAME_LEN]), Ok(()));

        assert_eq!(validate_entry_name(b""), Err(DirError::InvalidName));
        assert_eq!(validate_entry_name(b"."), Err(DirError::InvalidName));
        assert_eq!(validate_entry_name(b".."), Err(DirError::InvalidName));
        assert_eq!(validate_entry_name(b"a/b"), Err(DirError::InvalidName));
        assert_eq!(validate_entry_name(b"/"), Err(DirError::InvalidName));
        assert_eq!(validate_entry_name(b"a\0b"), Err(DirError::InvalidName));
        assert_eq!(
            validate_entry_name(&[b'a'; MAX_DIR_NAME_LEN + 1]),
            Err(DirError::InvalidName)
        );
    }

    #[test]
    fn encode_decode_round_trip_and_strict_rejections() {
        assert_eq!(encode_dir_entries(&[]).unwrap(), Vec::<u8>::new());
        assert_eq!(decode_dir_entries(&[]).unwrap(), Vec::<DirEntry>::new());

        let e1 = DirEntry::new(
            b"alpha".to_vec(),
            ObjHandle::new(ObjectId::new(2), 10),
            DirEntryKind::FileData,
        )
        .unwrap();
        let e2 = DirEntry::new(
            b"beta".to_vec(),
            ObjHandle::new(ObjectId::new(3), 11),
            DirEntryKind::Directory,
        )
        .unwrap();
        let e3 = DirEntry::new(
            b"gamma".to_vec(),
            ObjHandle::new(ObjectId::new(4), 12),
            DirEntryKind::Symlink,
        )
        .unwrap();

        let bytes = encode_dir_entries(&[e1.clone(), e2.clone(), e3.clone()]).unwrap();
        assert_eq!(&bytes[0..8], &DIR_MAGIC);
        assert_eq!(read_u32_le(&bytes[8..12]), DIR_VERSION);
        assert_eq!(read_u32_le(&bytes[12..16]), 3);
        assert_eq!(
            bytes.len(),
            DIR_HEADER_LEN + 3 * DIR_ENTRY_HEADER_LEN + 5 + 4 + 5
        );
        assert_eq!(
            decode_dir_entries(&bytes).unwrap(),
            vec![e1.clone(), e2.clone(), e3.clone()]
        );

        // Unsorted or duplicate rejected on encode.
        assert_eq!(
            encode_dir_entries(&[e2.clone(), e1.clone()]),
            Err(DirError::UnsortedOrDuplicateEntry)
        );
        assert_eq!(
            encode_dir_entries(&[e1.clone(), e1.clone()]),
            Err(DirError::UnsortedOrDuplicateEntry)
        );

        // Corrupt magic, version, empty entry_count, reserved bytes.
        let mut bad = bytes.clone();
        bad[0] ^= 1;
        assert!(matches!(
            decode_dir_entries(&bad),
            Err(DirError::InvalidMagic(_))
        ));

        let mut bad = bytes.clone();
        bad[8] = 2;
        assert_eq!(
            decode_dir_entries(&bad),
            Err(DirError::UnsupportedVersion(2))
        );

        let mut bad = bytes.clone();
        bad[12..16].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(decode_dir_entries(&bad), Err(DirError::EmptyHeader));

        let mut bad = bytes.clone();
        bad[20] = 1;
        assert_eq!(
            decode_dir_entries(&bad),
            Err(DirError::NonZeroReservedBytes)
        );

        // Corrupt entry reserved byte, object_id 0, generation 0, unknown type.
        let mut bad = bytes.clone();
        bad[DIR_HEADER_LEN + 19] = 0xAA;
        assert_eq!(
            decode_dir_entries(&bad),
            Err(DirError::NonZeroReservedBytes)
        );

        let mut bad = bytes.clone();
        bad[DIR_HEADER_LEN..DIR_HEADER_LEN + 8].fill(0);
        assert_eq!(
            decode_dir_entries(&bad),
            Err(DirError::InvalidObjectId(ObjectId::META_DNODE))
        );

        let mut bad = bytes.clone();
        bad[DIR_HEADER_LEN + 8..DIR_HEADER_LEN + 16].fill(0);
        assert_eq!(
            decode_dir_entries(&bad),
            Err(DirError::InvalidGeneration(0))
        );

        let mut bad = bytes.clone();
        bad[DIR_HEADER_LEN + ENT_TYPE_OFFSET] = 7;
        assert_eq!(decode_dir_entries(&bad), Err(DirError::InvalidEntryType(7)));

        // Trailing garbage rejected.
        let mut bad = bytes.clone();
        bad.push(0);
        assert!(matches!(
            decode_dir_entries(&bad),
            Err(DirError::NonCanonicalSize { .. })
        ));

        // Truncated header & record rejected.
        assert_eq!(
            decode_dir_entries(&bytes[..10]),
            Err(DirError::TruncatedData)
        );
        assert_eq!(
            decode_dir_entries(&bytes[..bytes.len() - 1]),
            Err(DirError::TruncatedData)
        );

        // Unsorted / duplicate raw bytes rejected on decode.
        let mut bad = encode_dir_entries(&[e1, e2]).unwrap();
        let first_name_off = DIR_HEADER_LEN + DIR_ENTRY_HEADER_LEN;
        bad[first_name_off..first_name_off + 5].copy_from_slice(b"zeta!");
        assert_eq!(
            decode_dir_entries(&bad),
            Err(DirError::UnsortedOrDuplicateEntry)
        );
    }

    #[test]
    fn lookup_create_unlink_rmdir_lifecycle_and_errors() {
        let mut env = Env::new(512);
        let root = env.alloc_obj(ObjectType::Directory);
        let file = env.alloc_obj(ObjectType::FileData);
        let sym = env.alloc_obj(ObjectType::Symlink);
        let sub = env.alloc_obj(ObjectType::Directory);
        let inner = env.alloc_obj(ObjectType::FileData);

        assert!(env.is_empty(root).unwrap());
        assert_eq!(env.lookup(root, b"missing").unwrap(), None);

        // Non-directory parent rejected.
        assert_eq!(env.lookup(file, b"a"), Err(DirError::NotDirectory(file.id)));

        // Target type mismatch rejected.
        assert_eq!(
            env.create(root, b"f", file, DirEntryKind::Directory, 1)
                .unwrap_err()
                .error,
            DirError::TargetTypeMismatch {
                id: file.id,
                expected: ObjectType::Directory,
                found: ObjectType::FileData,
            }
        );

        // Stale generation handle rejected.
        let stale = ObjHandle::new(file.id, file.generation + 99);
        assert!(matches!(
            env.create(root, b"f", stale, DirEntryKind::FileData, 1)
                .unwrap_err()
                .error,
            DirError::ObjSet(ObjSetError::StaleGeneration { .. })
        ));

        // Create entries.
        env.create(root, b"file", file, DirEntryKind::FileData, 1)
            .unwrap();
        env.create(root, b"sym", sym, DirEntryKind::Symlink, 1)
            .unwrap();
        env.create(root, b"sub", sub, DirEntryKind::Directory, 1)
            .unwrap();
        assert!(!env.is_empty(root).unwrap());

        // Duplicate rejected.
        assert_eq!(
            env.create(root, b"file", file, DirEntryKind::FileData, 1)
                .unwrap_err()
                .error,
            DirError::AlreadyExists
        );

        // Invalid names rejected.
        for bad in [&b""[..], b".", b"..", b"a/b", b"a\0b"] {
            assert_eq!(
                env.create(root, bad, file, DirEntryKind::FileData, 1)
                    .unwrap_err()
                    .error,
                DirError::InvalidName
            );
        }

        // Lookup finds each entry.
        let found = env.lookup(root, b"file").unwrap().unwrap();
        assert_eq!(found.handle, file);
        assert_eq!(found.kind, DirEntryKind::FileData);

        // unlink rejects missing & directory; rmdir rejects non-directory & non-empty dir.
        assert_eq!(
            env.unlink(root, b"nope", 1).unwrap_err().error,
            DirError::NotFound
        );
        assert_eq!(
            env.unlink(root, b"sub", 1).unwrap_err().error,
            DirError::IsDirectory(sub.id)
        );
        assert_eq!(
            env.rmdir(root, b"file", 1).unwrap_err().error,
            DirError::NotDirectory(file.id)
        );

        env.create(sub, b"inner", inner, DirEntryKind::FileData, 1)
            .unwrap();
        assert_eq!(
            env.rmdir(root, b"sub", 1).unwrap_err().error,
            DirError::DirectoryNotEmpty(sub.id)
        );

        // Empty sub, then remove everything and confirm root collapses to canonical empty hole.
        env.unlink(sub, b"inner", 2).unwrap();
        assert!(env.is_empty(sub).unwrap());
        let rm_sub = env.rmdir(root, b"sub", 2).unwrap();
        assert_eq!(rm_sub.removed.handle, sub);
        env.unlink(root, b"sym", 2).unwrap();
        let last = env.unlink(root, b"file", 2).unwrap();
        assert_eq!(last.dnode.size, 0);
        assert_eq!(last.dnode.nlevels, 1);
        assert!(last.dnode.root_bp.is_hole());
        assert!(env.is_empty(root).unwrap());
    }

    #[test]
    fn rename_same_dir_cross_dir_replace_and_cycle_checks() {
        let mut env = Env::new(512);
        let dir_a = env.alloc_obj(ObjectType::Directory);
        let dir_b = env.alloc_obj(ObjectType::Directory);
        let f1 = env.alloc_obj(ObjectType::FileData);
        let f2 = env.alloc_obj(ObjectType::FileData);
        let d_empty = env.alloc_obj(ObjectType::Directory);
        let d_full = env.alloc_obj(ObjectType::Directory);
        let d_child = env.alloc_obj(ObjectType::Directory);
        let nested_f = env.alloc_obj(ObjectType::FileData);

        env.create(dir_a, b"f1", f1, DirEntryKind::FileData, 1)
            .unwrap();
        env.create(dir_a, b"f2", f2, DirEntryKind::FileData, 1)
            .unwrap();
        env.create(dir_a, b"d_empty", d_empty, DirEntryKind::Directory, 1)
            .unwrap();
        env.create(dir_a, b"d_full", d_full, DirEntryKind::Directory, 1)
            .unwrap();
        env.create(d_full, b"child", d_child, DirEntryKind::Directory, 1)
            .unwrap();
        env.create(d_child, b"leaf", nested_f, DirEntryKind::FileData, 1)
            .unwrap();

        // Self-rename existing is no-op; missing fails with NotFound.
        let noop = env.rename(dir_a, b"f1", dir_a, b"f1", 1).unwrap();
        assert!(noop.replaced.is_none());
        assert!(noop.allocated.is_empty());
        assert_eq!(
            env.rename(dir_a, b"nope", dir_a, b"nope", 1)
                .unwrap_err()
                .error,
            DirError::NotFound
        );

        // Incompatible file <-> dir replacement rejected.
        assert_eq!(
            env.rename(dir_a, b"f1", dir_a, b"d_empty", 1)
                .unwrap_err()
                .error,
            DirError::TypeMismatch {
                expected: DirEntryKind::FileData,
                found: DirEntryKind::Directory,
            }
        );
        assert_eq!(
            env.rename(dir_a, b"d_empty", dir_a, b"f1", 1)
                .unwrap_err()
                .error,
            DirError::TypeMismatch {
                expected: DirEntryKind::Directory,
                found: DirEntryKind::FileData,
            }
        );

        // Replacing non-empty dir rejected.
        assert_eq!(
            env.rename(dir_a, b"d_empty", dir_a, b"d_full", 1)
                .unwrap_err()
                .error,
            DirError::DirectoryNotEmpty(d_full.id)
        );

        // Direct self-parenting and descendant cycle rejected.
        assert_eq!(
            env.rename(dir_a, b"d_full", d_full, b"self", 1)
                .unwrap_err()
                .error,
            DirError::InvalidCycle
        );

        // Same-dir file -> file overwrite returns replaced entry.
        let r1 = env.rename(dir_a, b"f1", dir_a, b"f2", 2).unwrap();
        assert_eq!(r1.replaced.unwrap().handle, f2);
        assert_eq!(env.lookup(dir_a, b"f1").unwrap(), None);
        assert_eq!(env.lookup(dir_a, b"f2").unwrap().unwrap().handle, f1);

        // Cross-dir move file into dir_b, then empty dir replacing empty dir.
        let r2 = env.rename(dir_a, b"f2", dir_b, b"moved", 2).unwrap();
        assert!(r2.replaced.is_none());
        assert_eq!(env.lookup(dir_a, b"f2").unwrap(), None);
        assert_eq!(env.lookup(dir_b, b"moved").unwrap().unwrap().handle, f1);

        let d_other_empty = env.alloc_obj(ObjectType::Directory);
        env.create(
            dir_b,
            b"target_dir",
            d_other_empty,
            DirEntryKind::Directory,
            2,
        )
        .unwrap();
        let r3 = env
            .rename(dir_a, b"d_empty", dir_b, b"target_dir", 2)
            .unwrap();
        assert_eq!(r3.replaced.unwrap().handle, d_other_empty);
        assert_eq!(
            env.lookup(dir_b, b"target_dir").unwrap().unwrap().handle,
            d_empty
        );

        // Cross-dir rename failing on the second directory write forwards all
        // allocated blocks and leaves both directories untouched.
        env.io.fail_write_after = Some(env.io.writes + 1);
        let failure = env.rename(dir_b, b"moved", dir_a, b"back", 3).unwrap_err();
        assert_eq!(
            failure.error,
            DirError::Cow(CowError::Io(BlockIoError::IoError))
        );
        assert!(failure.allocated.len() >= 2);
        env.io.fail_write_after = None;
        assert_eq!(env.lookup(dir_b, b"moved").unwrap().unwrap().handle, f1);
        assert_eq!(env.lookup(dir_a, b"back").unwrap(), None);
    }

    #[test]
    fn multiblock_growth_shrink_and_readdir_pagination() {
        let mut env = Env::new(4096);
        let dir = env.alloc_obj(ObjectType::Directory);
        let mut names = Vec::new();
        let mut objs = Vec::new();

        // 150 entries with ~20-byte names => ~6.5 KiB (> 4 KiB multi-block).
        let count = 150usize;
        for i in 0..count {
            let name = format!("entry_{i:03}_payload_nm").into_bytes();
            let obj = env.alloc_obj(ObjectType::FileData);
            env.create(dir, &name, obj, DirEntryKind::FileData, 1)
                .unwrap();
            names.push(name);
            objs.push(obj);
        }

        let dnode = env.dnode(dir);
        assert!(dnode.size > BLOCK_SIZE as u64);
        assert!(dnode.nlevels >= 2);

        // Paginate with readdir (page size 37) and verify strict sorted order.
        let mut collected = Vec::new();
        let mut cursor: Option<Vec<u8>> = None;
        let mut pages = 0usize;
        loop {
            let page = env.readdir(dir, cursor.as_deref(), 37).unwrap();
            pages += 1;
            collected.extend(page.entries);
            match page.next_cursor {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        assert_eq!(pages, 5); // ceil(150 / 37) = 5
        assert_eq!(collected.len(), count);
        for (i, entry) in collected.iter().enumerate() {
            assert_eq!(entry.name, names[i]);
            assert_eq!(entry.handle, objs[i]);
        }

        // max_entries == 0 returns empty page with None cursor.
        let empty_page = env.readdir(dir, None, 0).unwrap();
        assert!(empty_page.entries.is_empty());
        assert!(empty_page.next_cursor.is_none());

        // Shrink back below 1 block (remove 140 entries) -> collapses back to nlevels == 1.
        for name in &names[10..] {
            env.unlink(dir, name, 2).unwrap();
        }
        let shrunk = env.dnode(dir);
        assert!(shrunk.size < BLOCK_SIZE as u64);
        assert_eq!(shrunk.nlevels, 1);

        let tail_page = env.readdir(dir, None, 100).unwrap();
        assert_eq!(tail_page.entries.len(), 10);
        assert!(tail_page.next_cursor.is_none());
    }

    #[test]
    fn order_independent_canonical_blocks_and_logical_digest() {
        let mut env = Env::new(4096);
        let d_fwd = env.alloc_obj(ObjectType::Directory);
        let d_rev = env.alloc_obj(ObjectType::Directory);
        let d_shuf = env.alloc_obj(ObjectType::Directory);

        let count = 120usize;
        let mut items = Vec::with_capacity(count);
        for i in 0..count {
            let name = format!("file_{i:03}_long_canonical_name").into_bytes();
            let h = env.alloc_obj(ObjectType::FileData);
            items.push((name, h));
        }

        for (name, h) in &items {
            env.create(d_fwd, name, *h, DirEntryKind::FileData, 1)
                .unwrap();
        }
        for (name, h) in items.iter().rev() {
            env.create(d_rev, name, *h, DirEntryKind::FileData, 2)
                .unwrap();
        }
        // Deterministic pseudo-permutation.
        for step in 0..count {
            let idx = (step * 47 + 13) % count;
            let (name, h) = &items[idx];
            env.create(d_shuf, name, *h, DirEntryKind::FileData, 3)
                .unwrap();
        }

        let dn_fwd = env.dnode(d_fwd);
        let dn_rev = env.dnode(d_rev);
        let dn_shuf = env.dnode(d_shuf);

        assert_eq!(dn_fwd.size, dn_rev.size);
        assert_eq!(dn_fwd.size, dn_shuf.size);
        assert_eq!(dn_fwd.nlevels, dn_rev.nlevels);
        assert_eq!(dn_fwd.nlevels, dn_shuf.nlevels);
        assert_eq!(dn_fwd.root_bp.logical_blake3, dn_rev.root_bp.logical_blake3);
        assert_eq!(
            dn_fwd.root_bp.logical_blake3,
            dn_shuf.root_bp.logical_blake3
        );
        assert!(dn_fwd.nlevels >= 2);

        // Verify every single 4 KiB leaf block is bit-for-bit identical.
        let num_blocks = dn_fwd.size.div_ceil(BLOCK_SIZE as u64);
        assert!(num_blocks >= 2);
        for block_idx in 0..num_blocks {
            let b_fwd = env.read_dir_block(&dn_fwd, block_idx);
            let b_rev = env.read_dir_block(&dn_rev, block_idx);
            let b_shuf = env.read_dir_block(&dn_shuf, block_idx);
            assert_eq!(b_fwd, b_rev, "block {block_idx} differs fwd vs rev");
            assert_eq!(b_fwd, b_shuf, "block {block_idx} differs fwd vs shuf");
        }
    }

    #[test]
    fn rejects_nonzero_trailing_padding_and_forwards_allocated_on_io_failure() {
        let mut env = Env::new(256);
        let dir = env.alloc_obj(ObjectType::Directory);
        let file = env.alloc_obj(ObjectType::FileData);
        env.create(dir, b"alpha", file, DirEntryKind::FileData, 1)
            .unwrap();

        // Fail the next write and confirm partial allocation is surfaced.
        let file2 = env.alloc_obj(ObjectType::FileData);
        env.io.fail_write_after = Some(env.io.writes);
        let failure = env
            .create(dir, b"beta", file2, DirEntryKind::FileData, 2)
            .unwrap_err();
        assert_eq!(
            failure.error,
            DirError::Cow(CowError::Io(BlockIoError::IoError))
        );
        assert!(!failure.allocated.is_empty());
        assert!(failure.to_string().contains("rollback"));
        env.io.fail_write_after = None;

        // Corrupt trailing padding byte past dnode.size and re-read without cache.
        let dnode = env.dnode(dir);
        let blk_id = dnode.root_bp.offset_blocks.get() as usize;
        env.io.blocks[blk_id][dnode.size as usize + 5] = 0x42;
        // Update stored phys_blake3 so we test the directory padding check, not digest failure.
        let new_phys = crate::codec::phys_blake3_128(&env.io.blocks[blk_id]);
        let mut tampered_dn = dnode;
        tampered_dn.root_bp.phys_blake3 = new_phys;
        env.objset
            .update_dnode(dir, tampered_dn, &mut env.io, &mut env.cache, &env.layout)
            .unwrap();
        env.cache.invalidate(dnode.root_bp.offset_blocks).unwrap();

        assert_eq!(
            env.lookup(dir, b"alpha"),
            Err(DirError::NonZeroTrailingPadding)
        );
    }

    #[test]
    fn dir_error_display_and_error_trait() {
        let err: &dyn core::error::Error = &DirError::InvalidName;
        assert!(!err.to_string().is_empty());
        assert!(!DirError::InvalidCycle.to_string().is_empty());
        assert!(!DirError::AlreadyExists.to_string().is_empty());
        assert!(!DirError::DirectoryNotEmpty(ObjectId::new(5))
            .to_string()
            .is_empty());
    }

    fn feed_all_blocks(
        encoded: &[u8],
        pad_nonzero: bool,
    ) -> Result<Vec<(ObjHandle, DirEntryKind)>, DirError> {
        let mut dec = StreamingDirDecoder::new(encoded.len() as u64)?;
        let mut out = Vec::new();
        let nblocks = encoded.len().div_ceil(BLOCK_SIZE);
        for blk_idx in 0..nblocks {
            let start = blk_idx * BLOCK_SIZE;
            let end = (start + BLOCK_SIZE).min(encoded.len());
            let valid_len = end - start;
            let is_last = blk_idx + 1 == nblocks;
            let mut blk = [0u8; BLOCK_SIZE];
            blk[..valid_len].copy_from_slice(&encoded[start..end]);
            if is_last && pad_nonzero && valid_len < BLOCK_SIZE {
                blk[BLOCK_SIZE - 1] = 0xAA;
            }
            dec.feed_block::<()>(&blk, valid_len, is_last, |h, k| {
                out.push((h, k));
                Ok(())
            })
            .map_err(|e| match e {
                StreamingDirError::Dir(d) => d,
                StreamingDirError::Callback(()) => unreachable!(),
            })?;
        }
        let count = dec.finish()?;
        assert_eq!(count as usize, out.len());
        Ok(out)
    }

    #[test]
    fn streaming_dir_decoder_matches_batch_across_boundary_splits() {
        // Build sorted entries whose records split across 4 KiB boundaries inside:
        // (1) the 24-byte entry header, (2) the entry name, and (3) exact boundary.
        let mut entries = Vec::new();
        for i in 0u32..40 {
            let mut name = vec![b'a'; 120];
            let suffix = alloc::format!("{i:04}");
            name.extend_from_slice(suffix.as_bytes());
            entries.push(
                DirEntry::new(
                    name,
                    ObjHandle::new(ObjectId::new(10 + u64::from(i)), 1 + u64::from(i)),
                    DirEntryKind::FileData,
                )
                .unwrap(),
            );
        }
        let encoded = encode_dir_entries(&entries).unwrap();
        assert!(encoded.len() > BLOCK_SIZE);

        let expected: Vec<_> = decode_dir_entries(&encoded)
            .unwrap()
            .into_iter()
            .map(|e| (e.handle, e.kind))
            .collect();
        let actual = feed_all_blocks(&encoded, false).unwrap();
        assert_eq!(actual, expected);

        // Exact block boundary test: construct last name so total length == BLOCK_SIZE.
        let mut exact_entries = Vec::new();
        let mut cur = DIR_HEADER_LEN;
        let mut idx = 0u64;
        while cur + DIR_ENTRY_HEADER_LEN + 200 <= BLOCK_SIZE {
            let name = alloc::format!("e{idx:03}_{}", "x".repeat(150)).into_bytes();
            cur += DIR_ENTRY_HEADER_LEN + name.len();
            exact_entries.push(
                DirEntry::new(
                    name,
                    ObjHandle::new(ObjectId::new(100 + idx), 1),
                    DirEntryKind::FileData,
                )
                .unwrap(),
            );
            idx += 1;
        }
        let rem = BLOCK_SIZE - cur - DIR_ENTRY_HEADER_LEN;
        let last_name = alloc::format!("z{:0>width$}", 0, width = rem - 1).into_bytes();
        assert_eq!(last_name.len(), rem);
        exact_entries.push(
            DirEntry::new(
                last_name,
                ObjHandle::new(ObjectId::new(200), 1),
                DirEntryKind::FileData,
            )
            .unwrap(),
        );
        let exact_enc = encode_dir_entries(&exact_entries).unwrap();
        assert_eq!(exact_enc.len(), BLOCK_SIZE);
        let exact_expected: Vec<_> = decode_dir_entries(&exact_enc)
            .unwrap()
            .into_iter()
            .map(|e| (e.handle, e.kind))
            .collect();
        assert_eq!(feed_all_blocks(&exact_enc, false).unwrap(), exact_expected);

        // Non-zero trailing padding rejected.
        assert_eq!(
            feed_all_blocks(&encoded, true),
            Err(DirError::NonZeroTrailingPadding)
        );

        // Entry-header split right across block 0 -> block 1 boundary.
        let mut split_entries = Vec::new();
        let mut used = DIR_HEADER_LEN;
        let mut k = 0u64;
        while used < BLOCK_SIZE - 10 {
            let left = (BLOCK_SIZE - 10) - used;
            let name_len = (left - DIR_ENTRY_HEADER_LEN).min(MAX_DIR_NAME_LEN);
            let name = alloc::format!("p{k:02}_{}", "b".repeat(name_len - 4)).into_bytes();
            used += DIR_ENTRY_HEADER_LEN + name.len();
            split_entries.push(
                DirEntry::new(
                    name,
                    ObjHandle::new(ObjectId::new(300 + k), 2),
                    DirEntryKind::FileData,
                )
                .unwrap(),
            );
            k += 1;
            if left <= DIR_ENTRY_HEADER_LEN + MAX_DIR_NAME_LEN {
                break;
            }
        }
        split_entries.push(
            DirEntry::new(
                b"z_split_across_boundary_name".to_vec(),
                ObjHandle::new(ObjectId::new(400), 3),
                DirEntryKind::Symlink,
            )
            .unwrap(),
        );
        let split_enc = encode_dir_entries(&split_entries).unwrap();
        let split_expected: Vec<_> = decode_dir_entries(&split_enc)
            .unwrap()
            .into_iter()
            .map(|e| (e.handle, e.kind))
            .collect();
        assert_eq!(feed_all_blocks(&split_enc, false).unwrap(), split_expected);

        // Error parity: unsorted/duplicate, truncated, trailing garbage.
        let mut dup_enc = encode_dir_entries(&entries[..2]).unwrap();
        let name0 = entries[0].name.as_slice();
        let pos1 = DIR_HEADER_LEN + DIR_ENTRY_HEADER_LEN + name0.len() + DIR_ENTRY_HEADER_LEN;
        dup_enc[pos1..pos1 + name0.len()].copy_from_slice(name0);
        assert_eq!(
            feed_all_blocks(&dup_enc, false),
            Err(DirError::UnsortedOrDuplicateEntry)
        );
        assert_eq!(
            feed_all_blocks(&encoded[..encoded.len() - 5], false),
            Err(DirError::TruncatedData)
        );
        let mut trailing = encoded.clone();
        trailing.push(0x01);
        assert!(matches!(
            feed_all_blocks(&trailing, false),
            Err(DirError::NonCanonicalSize { .. })
        ));
    }

    #[test]
    fn streaming_dir_decoder_rejects_invalid_entry_names() {
        for bad_name in [b"a/b".as_slice(), b"a\0b", b".", b".."] {
            let total_size = DIR_HEADER_LEN + DIR_ENTRY_HEADER_LEN + bad_name.len();
            let mut blk = [0u8; BLOCK_SIZE];
            blk[0..8].copy_from_slice(&DIR_MAGIC);
            blk[8..12].copy_from_slice(&DIR_VERSION.to_le_bytes());
            blk[12..16].copy_from_slice(&1u32.to_le_bytes());
            let off = DIR_HEADER_LEN;
            blk[off..off + 8].copy_from_slice(&10u64.to_le_bytes());
            blk[off + 8..off + 16].copy_from_slice(&1u64.to_le_bytes());
            blk[off + 16] = DirEntryKind::FileData.as_u8();
            blk[off + 17] = bad_name.len() as u8;
            blk[off + DIR_ENTRY_HEADER_LEN..off + DIR_ENTRY_HEADER_LEN + bad_name.len()]
                .copy_from_slice(bad_name);

            assert_eq!(
                decode_dir_entries(&blk[..total_size]),
                Err(DirError::InvalidName),
                "batch decoder should reject {bad_name:?}"
            );
            let mut dec = StreamingDirDecoder::new(total_size as u64).unwrap();
            let err = dec
                .feed_block(&blk, total_size, true, |_, _| Ok::<(), ()>(()))
                .unwrap_err();
            assert_eq!(
                err,
                StreamingDirError::Dir(DirError::InvalidName),
                "streaming decoder should reject {bad_name:?}"
            );
        }
    }

    /// Renames between all pairs of names in all small directories, and compares the results with
    /// those of a sorted map.
    #[test]
    fn changes_of_encoded_entries_match_a_map() {
        use alloc::collections::BTreeMap;
        let handle = |i: u64| ObjHandle {
            id: ObjectId::new(i + 1),
            generation: 1,
        };
        // Names of different lengths, one of them the start of another.
        let names: [&[u8]; 5] = [b"a", b"ab", b"b", b"longer name", b"z"];
        let encode = |map: &BTreeMap<&[u8], ObjHandle>| {
            let entries: Vec<DirEntry> = map
                .iter()
                .map(|(name, &handle)| {
                    DirEntry::new(name.to_vec(), handle, DirEntryKind::FileData).unwrap()
                })
                .collect();
            encode_dir_entries(&entries).unwrap()
        };
        for present in 0..1u64 << names.len() {
            let mut map = BTreeMap::new();
            for (i, &name) in (0..).zip(&names) {
                if present & (1 << i) != 0 {
                    map.insert(name, handle(i));
                }
            }
            let bytes = encode(&map);
            for from in names {
                let (from_at, found) = find_encoded(&bytes, from).unwrap();
                assert_eq!(found.map(|e| e.handle), map.get(from).copied());
                let Some(entry) = found else {
                    assert!(from_at.is_empty());
                    let added = EntryRef {
                        name: from,
                        handle: handle(9),
                        kind: DirEntryKind::FileData,
                    };
                    let added = change_encoded(&bytes, [Some((from_at, Some(added))), None]);
                    let mut expected = map.clone();
                    expected.insert(from, handle(9));
                    assert_eq!(added.unwrap(), encode(&expected));
                    continue;
                };
                let removed = change_encoded(&bytes, [Some((from_at.clone(), None)), None]);
                let mut without = map.clone();
                without.remove(from);
                assert_eq!(removed.unwrap(), encode(&without));
                for to in names.into_iter().filter(|&to| to != from) {
                    let (to_at, _) = find_encoded(&bytes, to).unwrap();
                    let moved = EntryRef { name: to, ..entry };
                    let changes = [Some((from_at.clone(), None)), Some((to_at, Some(moved)))];
                    let mut expected = without.clone();
                    expected.insert(to, entry.handle);
                    assert_eq!(change_encoded(&bytes, changes).unwrap(), encode(&expected));
                }
            }
        }
    }
}
