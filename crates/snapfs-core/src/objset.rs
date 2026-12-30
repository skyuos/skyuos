//! Object-set root (`SKYUOS01`), meta-dnode object table, and generation-checked
//! object allocation/free (`docs/skyuos-design.md` §§6.1, 6.3).
//!
//! ## Structure
//!
//! - [`ObjSetRoot`] is a self-verifying 4 KiB block (`ObjectType::ObjSetRoot`,
//!   `level = 0`, magic `*b"SKYUOS01"`, trailing `BLAKE3-256` checksum) holding
//!   the pool's meta-dnode ([`ObjectId::META_DNODE`]), the optional root
//!   directory ID, and allocation counters.
//! - The meta-dnode stores the array of fixed-size 256-byte [`Dnode`] records
//!   indexed by [`ObjectId`] (`DNODES_PER_BLOCK = 16` slots per 4 KiB leaf
//!   block). Slot `0` in block `0` is always canonical [`Dnode::free()`]; the
//!   meta-dnode's own [`Dnode`] lives directly in [`ObjSetRoot::meta_dnode`].
//! - All-free dnode blocks encode as sparse holes, and freeing high objects
//!   shrinks `meta_dnode.size` and collapses the tree to canonical height via
//!   `FS08` (`cow_write_blocks` / `cow_truncate`).
//!
//! ## Generation Numbers & Stale Handles
//!
//! [`Dnode::free()`] requires canonical all-zero bytes (including
//! `generation == 0`) on disk. To reject stale handles reliably even across
//! free-and-reuse cycles within the same TXG or after reopening from disk,
//! [`ObjSetRoot`] tracks a strictly monotonic `next_generation: u64` counter
//! (starting at `1`). Every [`ObjSet::alloc_object`] assigns a unique
//! generation (failing with [`ObjSetError::GenerationOverflow`] instead of
//! wrapping), and checked operations reject mismatched generations with
//! [`ObjSetError::StaleGeneration`].
//!
//! `next_object_id`, `next_generation`, and `object_count` are pool-local and
//! excluded from [`DOMAIN_OBJSET_ROOT`] so two pools with identical logical
//! dataset state compute identical logical digests (§§6.1, 6.3).
//!
//! ## Dirty-Slot Staging & Flush Semantics
//!
//! Mutations stage into an in-memory dirty map without altering the last
//! committed [`ObjSetRoot`]. [`ObjSet::flush`] applies all dirty dnode slots in
//! a single CoW pass over the meta-dnode, writes a new [`ObjSetRoot`] block
//! **without** calling `BlockIo::flush` (`FS11` owns flush ordering), and
//! returns [`ObjSetFailure`] carrying every block allocated before any error so
//! callers can roll back without leaking space.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, Range};

use crate::blkptr::{BlkPtr, BlkPtrError, BLKPTRS_PER_INDIRECT, BLKPTR_LEN};
use crate::block_io::BlockIo;
use crate::cache::{BlockCache, BlockProvenance, CacheError};
use crate::codec::{encode_with_logical, CodecError, EncodedBlock, DOMAIN_OBJSET_ROOT};
use crate::cow::{
    cow_punch_hole, cow_truncate, cow_write_blocks, BlockAllocError, BlockAllocator, CowCtx,
    CowError, CowFailure,
};
use crate::dnode::{
    decode_dnode_block, encode_dnode_block, max_blocks_for_nlevels, Dnode, DnodeError,
    DNODES_PER_BLOCK, DNODE_LEN, LOGICAL_DNODE_PROJECTION_LEN, MAX_NLEVELS,
};
use crate::tree::{read_object_block, read_verified_block, TreeError};
use crate::types::{BlockId, BlockIoError, ObjectId, Txg, BLOCK_SIZE};
use crate::uberblock::{ObjectType, PoolLayout};

/// Magic header bytes identifying a SnapFS [`ObjSetRoot`] block.
pub const OBJSET_ROOT_MAGIC: [u8; 8] = *b"SKYUOS01";

/// On-disk [`ObjSetRoot`] format version.
pub const OBJSET_ROOT_VERSION: u32 = 1;

/// Encoded byte length of an [`ObjSetRoot`] block (`4096`).
pub const OBJSET_ROOT_LEN: usize = BLOCK_SIZE;

/// Byte offset of the trailing BLAKE3-256 checksum in an encoded [`ObjSetRoot`].
pub const OBJSET_ROOT_CHECKSUM_OFFSET: usize = 4064;

/// Length in bytes of the trailing BLAKE3-256 [`ObjSetRoot`] checksum.
pub const OBJSET_ROOT_CHECKSUM_LEN: usize = 32;

/// Maximum number of logical 4 KiB blocks addressable by the meta-dnode.
pub const MAX_META_DNODE_BLOCKS: u64 = 1u64 << (6 * (MAX_NLEVELS - 1) as u32);

/// Maximum logical byte size of the meta-dnode (`64 GiB`).
pub const MAX_META_DNODE_BYTES: u64 = MAX_META_DNODE_BLOCKS * BLOCK_SIZE as u64;

/// Exclusive upper bound on addressable [`ObjectId`] slots in the meta-dnode
/// (`64^(MAX_NLEVELS - 1) * DNODES_PER_BLOCK = 268,435,456`).
pub const MAX_OBJECT_COUNT: u64 = MAX_META_DNODE_BLOCKS * DNODES_PER_BLOCK as u64;

/// Maximum number of free slots cached per lazy on-disk scan step.
const FREE_SCAN_BATCH_LIMIT: usize = 64;

const MAGIC_RANGE: Range<usize> = 0..8;
const VERSION_RANGE: Range<usize> = 8..12;
const FLAGS_RANGE: Range<usize> = 12..16;
const ROOT_DIR_ID_RANGE: Range<usize> = 16..24;
const NEXT_OBJECT_ID_RANGE: Range<usize> = 24..32;
const NEXT_GENERATION_RANGE: Range<usize> = 32..40;
const OBJECT_COUNT_RANGE: Range<usize> = 40..48;
const UNLINKED_COUNT_RANGE: Range<usize> = 48..56;
const RESERVED0_RANGE: Range<usize> = 56..64;
const META_DNODE_RANGE: Range<usize> = 64..(64 + DNODE_LEN);
const RESERVED1_RANGE: Range<usize> = (64 + DNODE_LEN)..OBJSET_ROOT_CHECKSUM_OFFSET;
const CHECKSUM_RANGE: Range<usize> = OBJSET_ROOT_CHECKSUM_OFFSET..OBJSET_ROOT_LEN;

/// Generation-tagged handle uniquely identifying one live object instance.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjHandle {
    /// Object ID slot in the meta-dnode (`>= 1` for regular objects).
    pub id: ObjectId,
    /// Strictly monotonic generation assigned when this object was allocated.
    pub generation: u64,
}

impl ObjHandle {
    /// Constructs a new [`ObjHandle`].
    #[inline]
    pub const fn new(id: ObjectId, generation: u64) -> Self {
        Self { id, generation }
    }
}

/// On-disk 4 KiB object-set root block (`SKYUOS01`).
///
/// Byte layout (little-endian, zero `unsafe`):
///
/// | Offset | Size | Field | Encoding |
/// | :--- | :--- | :--- | :--- |
/// | 0 | 8 | `magic` | `*b"SKYUOS01"` |
/// | 8 | 4 | `version` | `u32` LE (`1`) |
/// | 12 | 4 | `flags` | `u32` LE (must be `0`) |
/// | 16 | 8 | `root_dir_id` | `u64` LE (`0` = unset) |
/// | 24 | 8 | `next_object_id` | `u64` LE (`>= 1`, excluded from logical digest) |
/// | 32 | 8 | `next_generation` | `u64` LE (`>= 1`, excluded from logical digest) |
/// | 40 | 8 | `object_count` | `u64` LE (excluded from logical digest) |
/// | 48 | 16 | `reserved0` | zero |
/// | 64 | 256 | `meta_dnode` | encoded [`Dnode`] (`obj_type == MetaDnode`) |
/// | 320 | 3744 | `reserved1` | zero |
/// | 4064 | 32 | `checksum` | `BLAKE3-256(bytes[0..4064])` |
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ObjSetRoot {
    /// Format flags (must be `0` in version 1).
    pub flags: u32,
    /// Dataset root directory object ID (`ObjectId(0)` if unset).
    pub root_dir_id: ObjectId,
    /// Cursor hint for fresh object allocation (`>= 1`, pool-local).
    pub next_object_id: u64,
    /// Strictly monotonic object generation counter (`>= 1`, pool-local).
    pub next_generation: u64,
    /// Number of live non-meta objects (pool-local accounting counter).
    pub object_count: u64,
    /// Number of live objects with `nlink == 0`, which no directory names any
    /// more and which still have to be freed (pool-local accounting counter).
    pub unlinked_count: u64,
    /// Root dnode describing the dnode array (`ObjectType::MetaDnode`).
    pub meta_dnode: Dnode,
}

impl Default for ObjSetRoot {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl ObjSetRoot {
    /// Returns an empty canonical [`ObjSetRoot`] with no allocated objects.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            flags: 0,
            root_dir_id: ObjectId::META_DNODE,
            next_object_id: 1,
            next_generation: 1,
            object_count: 0,
            unlinked_count: 0,
            meta_dnode: Dnode {
                obj_type: ObjectType::MetaDnode,
                nlevels: 1,
                mode: 0,
                size: 0,
                generation: 0,
                uid: 0,
                gid: 0,
                nlink: 0,
                flags: 0,
                atime_ns: 0,
                mtime_ns: 0,
                ctime_ns: 0,
                root_bp: BlkPtr::hole(),
                used_blocks: 0,
            },
        }
    }

    /// Validates structural invariants of this [`ObjSetRoot`].
    pub fn validate(&self) -> Result<(), ObjSetError> {
        if self.flags != 0 {
            return Err(ObjSetError::InvalidFlags(self.flags));
        }
        if self.next_object_id == 0 {
            return Err(ObjSetError::InvalidNextObjectId(self.next_object_id));
        }
        if self.next_generation == 0 {
            return Err(ObjSetError::InvalidNextGeneration(self.next_generation));
        }
        self.meta_dnode.validate()?;
        if self.meta_dnode.obj_type != ObjectType::MetaDnode {
            return Err(ObjSetError::InvalidMetaDnodeType(self.meta_dnode.obj_type));
        }
        if self.meta_dnode.size > MAX_META_DNODE_BYTES {
            return Err(ObjSetError::MetaDnodeSizeOutOfRange(self.meta_dnode.size));
        }
        if self.meta_dnode.root_bp.is_hole() && self.meta_dnode.nlevels != 1 {
            return Err(ObjSetError::NonCanonicalMetaDnodeRoot {
                nlevels: self.meta_dnode.nlevels,
            });
        }
        Ok(())
    }

    /// Encodes this [`ObjSetRoot`] into canonical 4 KiB little-endian format
    /// with its trailing `BLAKE3-256` checksum.
    ///
    /// On error, `out` is left unmodified.
    pub fn encode(&self, out: &mut [u8; OBJSET_ROOT_LEN]) -> Result<(), ObjSetError> {
        self.validate()?;

        let mut meta_bytes = [0u8; DNODE_LEN];
        self.meta_dnode.encode(&mut meta_bytes)?;

        out[MAGIC_RANGE].copy_from_slice(&OBJSET_ROOT_MAGIC);
        out[VERSION_RANGE].copy_from_slice(&OBJSET_ROOT_VERSION.to_le_bytes());
        out[FLAGS_RANGE].copy_from_slice(&self.flags.to_le_bytes());
        out[ROOT_DIR_ID_RANGE].copy_from_slice(&self.root_dir_id.get().to_le_bytes());
        out[NEXT_OBJECT_ID_RANGE].copy_from_slice(&self.next_object_id.to_le_bytes());
        out[NEXT_GENERATION_RANGE].copy_from_slice(&self.next_generation.to_le_bytes());
        out[OBJECT_COUNT_RANGE].copy_from_slice(&self.object_count.to_le_bytes());
        out[UNLINKED_COUNT_RANGE].copy_from_slice(&self.unlinked_count.to_le_bytes());
        out[RESERVED0_RANGE].fill(0);
        out[META_DNODE_RANGE].copy_from_slice(&meta_bytes);
        out[RESERVED1_RANGE].fill(0);

        let digest = blake3::hash(&out[..OBJSET_ROOT_CHECKSUM_OFFSET]);
        out[CHECKSUM_RANGE].copy_from_slice(digest.as_bytes());
        Ok(())
    }

    /// Encodes this [`ObjSetRoot`] and returns a 4 KiB array.
    pub fn to_bytes(&self) -> Result<[u8; OBJSET_ROOT_LEN], ObjSetError> {
        let mut buf = [0u8; OBJSET_ROOT_LEN];
        self.encode(&mut buf)?;
        Ok(buf)
    }

    /// Decodes and strictly validates an [`ObjSetRoot`] from 4 KiB bytes.
    pub fn decode(src: &[u8; OBJSET_ROOT_LEN]) -> Result<Self, ObjSetError> {
        let magic: [u8; 8] = src[MAGIC_RANGE]
            .try_into()
            .expect("MAGIC_RANGE has length 8");
        if magic != OBJSET_ROOT_MAGIC {
            return Err(ObjSetError::InvalidMagic(magic));
        }

        let version = read_u32_le(&src[VERSION_RANGE]);
        if version != OBJSET_ROOT_VERSION {
            return Err(ObjSetError::UnsupportedVersion(version));
        }

        let expected = blake3::hash(&src[..OBJSET_ROOT_CHECKSUM_OFFSET]);
        if src[CHECKSUM_RANGE] != *expected.as_bytes() {
            return Err(ObjSetError::ChecksumMismatch);
        }

        if src[RESERVED0_RANGE].iter().any(|&b| b != 0)
            || src[RESERVED1_RANGE].iter().any(|&b| b != 0)
        {
            return Err(ObjSetError::NonZeroReservedBytes);
        }

        let flags = read_u32_le(&src[FLAGS_RANGE]);
        if flags != 0 {
            return Err(ObjSetError::InvalidFlags(flags));
        }

        let meta_dnode = Dnode::decode_from_slice(&src[META_DNODE_RANGE])?;

        let root = Self {
            flags,
            root_dir_id: ObjectId::new(read_u64_le(&src[ROOT_DIR_ID_RANGE])),
            next_object_id: read_u64_le(&src[NEXT_OBJECT_ID_RANGE]),
            next_generation: read_u64_le(&src[NEXT_GENERATION_RANGE]),
            object_count: read_u64_le(&src[OBJECT_COUNT_RANGE]),
            unlinked_count: read_u64_le(&src[UNLINKED_COUNT_RANGE]),
            meta_dnode,
        };
        root.validate()?;
        Ok(root)
    }

    /// Computes the placement- and generation-independent logical BLAKE3-128
    /// digest of this [`ObjSetRoot`] under [`DOMAIN_OBJSET_ROOT`].
    ///
    /// Includes `flags`, `root_dir_id`, and `meta_dnode`'s 72-byte logical
    /// projection; excludes pool-local `next_object_id`, `next_generation`,
    /// `object_count`, `unlinked_count`, `meta_dnode.generation`,
    /// `meta_dnode.used_blocks`, and all physical `BlkPtr` fields (§§6.1, 6.3).
    pub fn logical_blake3(&self) -> Result<[u8; 16], ObjSetError> {
        self.validate()?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_OBJSET_ROOT);
        hasher.update(&self.flags.to_le_bytes());
        hasher.update(&self.root_dir_id.get().to_le_bytes());
        hash_dnode_logical_projection(&mut hasher, &self.meta_dnode);

        let hash = hasher.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&hash.as_bytes()[..16]);
        Ok(out)
    }
}

/// Errors returned by [`ObjSetRoot`] and [`ObjSet`] operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ObjSetError {
    /// Block header magic did not equal [`OBJSET_ROOT_MAGIC`].
    InvalidMagic([u8; 8]),
    /// Format version did not equal [`OBJSET_ROOT_VERSION`].
    UnsupportedVersion(u32),
    /// Nonzero reserved flag bits in [`ObjSetRoot::flags`].
    InvalidFlags(u32),
    /// One or more reserved bytes (`[48..64]` or `[320..4064]`) were nonzero.
    NonZeroReservedBytes,
    /// Trailing `BLAKE3-256` checksum mismatch.
    ChecksumMismatch,
    /// `ObjSetRoot::logical_blake3` did not match the pointer's `logical_blake3`.
    LogicalDigestMismatch,
    /// `next_object_id` was `0`.
    InvalidNextObjectId(u64),
    /// `next_generation` was `0`.
    InvalidNextGeneration(u64),
    /// `meta_dnode.obj_type` was not [`ObjectType::MetaDnode`].
    InvalidMetaDnodeType(ObjectType),
    /// `meta_dnode.root_bp` was a hole with `nlevels != 1`.
    NonCanonicalMetaDnodeRoot {
        /// Invalid height found on an empty meta-dnode.
        nlevels: u8,
    },
    /// `meta_dnode.size` exceeded [`MAX_META_DNODE_BYTES`].
    MetaDnodeSizeOutOfRange(u64),
    /// Attempted to allocate, overwrite, or free reserved [`ObjectId::META_DNODE`] (`0`).
    MetaDnodeReserved,
    /// Object type is not permitted for regular objects in the object set
    /// (allowed: `FileData`, `Directory`, `Symlink`).
    InvalidObjectType(ObjectType),
    /// Referenced object ID is unallocated / free.
    ObjectNotFound(ObjectId),
    /// Handle generation did not match the live object's generation.
    StaleGeneration {
        /// Object slot ID.
        id: ObjectId,
        /// Generation presented by the caller.
        expected: u64,
        /// Generation currently stored for the object.
        found: u64,
    },
    /// Attempted to change an existing object's `obj_type` during update.
    ObjectTypeMismatch {
        /// Object slot ID.
        id: ObjectId,
        /// Existing object type.
        expected: ObjectType,
        /// Replacement object type supplied by caller.
        found: ObjectType,
    },
    /// Attempted to set a non-directory object as `root_dir_id`.
    RootDirNotDirectory(ObjectId),
    /// All [`MAX_OBJECT_COUNT`] object slots are allocated (or `u64` overflow).
    ObjectIdOverflow,
    /// `next_generation` reached `u64::MAX` and cannot be incremented safely.
    GenerationOverflow,
    /// Live object counter overflowed `u64`.
    ObjectCountOverflow,
    /// Live object counter underflowed `u64`.
    ObjectCountUnderflow,
    /// Non-hole `ObjSetRoot` pointer had `level != 0`.
    UnexpectedRootLevel {
        /// Expected level (`0`).
        expected: u8,
        /// Actual pointer level.
        found: u8,
    },
    /// Non-hole `ObjSetRoot` pointer had `obj_type != ObjectType::ObjSetRoot`.
    UnexpectedRootObjectType {
        /// Expected object type (`ObjSetRoot`).
        expected: ObjectType,
        /// Actual raw object type byte.
        found: u8,
    },
    /// Non-hole block pointer addressed a block outside `[data_start, data_end)`.
    OutOfDataRegion(BlockId),
    /// `curr_txg` was strictly older than an existing block's `birth_txg`.
    BirthTxgRegression {
        /// Existing block `birth_txg`.
        existing: Txg,
        /// Active `curr_txg`.
        curr_txg: Txg,
    },
    /// Child `birth_txg` exceeded its parent's `birth_txg`.
    ChildBirthTxgAfterParent {
        /// Parent block `birth_txg`.
        parent: Txg,
        /// Child block `birth_txg`.
        child: Txg,
    },
    /// Block allocator ran out of free space.
    NoSpace,
    /// Allocator returned [`BlockId::HOLE`] or a block outside `[data_start, data_end)`.
    InvalidAllocation(BlockId),
    /// Underlying [`BlockIo`] error.
    Io(BlockIoError),
    /// Block verification or compression error.
    Codec(CodecError),
    /// Block pointer validation or codec error.
    BlkPtr(BlkPtrError),
    /// Dnode validation or codec error.
    Dnode(DnodeError),
    /// Block cache error.
    Cache(CacheError),
    /// Verified tree traversal error.
    Tree(TreeError),
    /// Copy-on-Write tree mutation error.
    Cow(CowError),
}

impl fmt::Display for ObjSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "invalid ObjSetRoot magic: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported ObjSetRoot version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid ObjSetRoot flags: {fl:#x}"),
            Self::NonZeroReservedBytes => f.write_str("nonzero reserved bytes in ObjSetRoot"),
            Self::ChecksumMismatch => f.write_str("ObjSetRoot checksum mismatch"),
            Self::LogicalDigestMismatch => f.write_str("ObjSetRoot logical digest mismatch"),
            Self::InvalidNextObjectId(id) => write!(f, "invalid ObjSetRoot next_object_id: {id}"),
            Self::InvalidNextGeneration(g) => {
                write!(f, "invalid ObjSetRoot next_generation: {g}")
            }
            Self::InvalidMetaDnodeType(ty) => {
                write!(f, "ObjSetRoot meta_dnode must be MetaDnode, found {ty:?}")
            }
            Self::NonCanonicalMetaDnodeRoot { nlevels } => write!(
                f,
                "empty meta_dnode must have canonical nlevels == 1, found {nlevels}"
            ),
            Self::MetaDnodeSizeOutOfRange(sz) => {
                write!(f, "meta_dnode size out of range: {sz}")
            }
            Self::MetaDnodeReserved => f.write_str("ObjectId(0) is reserved for the meta-dnode"),
            Self::InvalidObjectType(ty) => {
                write!(f, "object type {ty:?} is not allowed in the object set")
            }
            Self::ObjectNotFound(id) => write!(f, "object {} is not allocated", id.get()),
            Self::StaleGeneration {
                id,
                expected,
                found,
            } => write!(
                f,
                "stale generation for object {}: handle has {expected}, current is {found}",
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
            Self::RootDirNotDirectory(id) => {
                write!(
                    f,
                    "object {} cannot be root_dir (not a directory)",
                    id.get()
                )
            }
            Self::ObjectIdOverflow => f.write_str("no free object IDs remain in meta-dnode"),
            Self::GenerationOverflow => f.write_str("object generation counter exhausted"),
            Self::ObjectCountOverflow => f.write_str("object_count overflow"),
            Self::ObjectCountUnderflow => f.write_str("object_count underflow"),
            Self::UnexpectedRootLevel { expected, found } => write!(
                f,
                "ObjSetRoot BlkPtr level mismatch: expected {expected}, found {found}"
            ),
            Self::UnexpectedRootObjectType { expected, found } => write!(
                f,
                "ObjSetRoot BlkPtr obj_type mismatch: expected {expected:?}, found {found}"
            ),
            Self::OutOfDataRegion(block) => {
                write!(f, "BlkPtr offset {} is outside data region", block.get())
            }
            Self::BirthTxgRegression { existing, curr_txg } => write!(
                f,
                "curr_txg {} is older than existing birth_txg {}",
                curr_txg.get(),
                existing.get()
            ),
            Self::ChildBirthTxgAfterParent { parent, child } => write!(
                f,
                "child birth_txg {} exceeds parent birth_txg {}",
                child.get(),
                parent.get()
            ),
            Self::NoSpace => f.write_str("no free space available in pool"),
            Self::InvalidAllocation(block) => {
                write!(f, "allocator returned invalid data block: {}", block.get())
            }
            Self::Io(err) => write!(f, "ObjSet I/O error: {err}"),
            Self::Codec(err) => write!(f, "ObjSet codec error: {err}"),
            Self::BlkPtr(err) => write!(f, "ObjSet BlkPtr error: {err}"),
            Self::Dnode(err) => write!(f, "ObjSet dnode error: {err}"),
            Self::Cache(err) => write!(f, "ObjSet cache error: {err}"),
            Self::Tree(err) => write!(f, "ObjSet tree error: {err}"),
            Self::Cow(err) => write!(f, "ObjSet CoW error: {err}"),
        }
    }
}

impl core::error::Error for ObjSetError {}

impl From<BlockIoError> for ObjSetError {
    #[inline]
    fn from(err: BlockIoError) -> Self {
        Self::Io(err)
    }
}

impl From<BlockAllocError> for ObjSetError {
    #[inline]
    fn from(err: BlockAllocError) -> Self {
        match err {
            BlockAllocError::NoSpace => Self::NoSpace,
            BlockAllocError::Io(io) => Self::Io(io),
        }
    }
}

impl From<CodecError> for ObjSetError {
    #[inline]
    fn from(err: CodecError) -> Self {
        Self::Codec(err)
    }
}

impl From<BlkPtrError> for ObjSetError {
    #[inline]
    fn from(err: BlkPtrError) -> Self {
        Self::BlkPtr(err)
    }
}

impl From<DnodeError> for ObjSetError {
    #[inline]
    fn from(err: DnodeError) -> Self {
        Self::Dnode(err)
    }
}

impl From<CacheError> for ObjSetError {
    #[inline]
    fn from(err: CacheError) -> Self {
        Self::Cache(err)
    }
}

impl From<TreeError> for ObjSetError {
    #[inline]
    fn from(err: TreeError) -> Self {
        Self::Tree(err)
    }
}

impl From<CowError> for ObjSetError {
    #[inline]
    fn from(err: CowError) -> Self {
        Self::Cow(err)
    }
}

/// Failure returned by [`ObjSet::flush`], carrying all blocks allocated before
/// (or at) the failure so `FS11` can roll them back without leaking space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjSetFailure {
    /// Root cause of the failure.
    pub error: ObjSetError,
    /// Blocks allocated before (or at) the failure, including any block whose
    /// `write_blocks` call returned an error.
    pub allocated: Vec<BlkPtr>,
}

impl Deref for ObjSetFailure {
    type Target = ObjSetError;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.error
    }
}

impl fmt::Display for ObjSetFailure {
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

impl core::error::Error for ObjSetFailure {}

impl From<ObjSetError> for ObjSetFailure {
    #[inline]
    fn from(error: ObjSetError) -> Self {
        Self {
            error,
            allocated: Vec::new(),
        }
    }
}

impl From<CowFailure> for ObjSetFailure {
    #[inline]
    fn from(failure: CowFailure) -> Self {
        Self {
            error: ObjSetError::Cow(failure.error),
            allocated: failure.allocated,
        }
    }
}

/// Outcome of a successful [`ObjSet::flush`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjSetCommit {
    /// Pointer to the newly written [`ObjSetRoot`] block.
    pub root_bp: BlkPtr,
    /// Committed [`ObjSetRoot`] matching `root_bp`.
    pub root: ObjSetRoot,
    /// Replaced or collapsed meta-dnode blocks and old `ObjSetRoot` block to
    /// pass to `release` (`FS12`).
    pub freed: Vec<BlkPtr>,
    /// Newly allocated meta-dnode blocks and new `ObjSetRoot` block.
    pub allocated: Vec<BlkPtr>,
}

/// Attribute fields carried by [`StreamRecord::Object`](crate::StreamRecord::Object)
/// and preserved verbatim in the dnode's logical digest projection.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct DnodeAttrs {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub flags: u32,
    pub atime_ns: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
}

impl DnodeAttrs {
    #[inline]
    pub const fn zero() -> Self {
        Self {
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 0,
            flags: 0,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
        }
    }

    #[inline]
    pub const fn from_dnode(dnode: &Dnode) -> Self {
        Self {
            mode: dnode.mode,
            uid: dnode.uid,
            gid: dnode.gid,
            nlink: dnode.nlink,
            flags: dnode.flags,
            atime_ns: dnode.atime_ns,
            mtime_ns: dnode.mtime_ns,
            ctime_ns: dnode.ctime_ns,
        }
    }

    #[inline]
    pub fn apply_to(&self, dnode: &mut Dnode) {
        dnode.mode = self.mode;
        dnode.uid = self.uid;
        dnode.gid = self.gid;
        dnode.nlink = self.nlink;
        dnode.flags = self.flags;
        dnode.atime_ns = self.atime_ns;
        dnode.mtime_ns = self.mtime_ns;
        dnode.ctime_ns = self.ctime_ns;
    }
}

/// Active object set managing the [`ObjSetRoot`], meta-dnode object array,
/// generation-checked handles, and uncommitted dirty slot staging.
#[derive(Clone, Debug)]
pub struct ObjSet {
    root: ObjSetRoot,
    root_bp: BlkPtr,
    dirty_slots: BTreeMap<ObjectId, Dnode>,
    free_ids: BTreeSet<ObjectId>,
    free_scan_cursor: u64,
    free_scan_done: bool,
    pending_root_dir_id: ObjectId,
    pending_next_object_id: u64,
    pending_next_generation: u64,
    pending_object_count: u64,
    pending_unlinked_count: u64,
    pending_meta_attrs: DnodeAttrs,
}

impl Default for ObjSet {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl ObjSet {
    /// Creates an empty in-memory [`ObjSet`] with no allocated objects and
    /// `root_bp == BlkPtr::hole()`.
    #[inline]
    pub fn empty() -> Self {
        let root = ObjSetRoot::empty();
        Self {
            pending_root_dir_id: root.root_dir_id,
            pending_next_object_id: root.next_object_id,
            pending_next_generation: root.next_generation,
            pending_object_count: root.object_count,
            pending_unlinked_count: root.unlinked_count,
            pending_meta_attrs: DnodeAttrs::from_dnode(&root.meta_dnode),
            root,
            root_bp: BlkPtr::hole(),
            dirty_slots: BTreeMap::new(),
            free_ids: BTreeSet::new(),
            free_scan_cursor: 1,
            free_scan_done: true,
        }
    }

    /// Opens an [`ObjSet`] from a verified `ObjSetRoot` block pointer.
    ///
    /// A sparse hole `root_bp` returns [`Self::empty`]. Non-hole pointers must
    /// lie inside `[data_start, data_end)`, have `level == 0`, have
    /// `obj_type == ObjectType::ObjSetRoot`, pass `phys_blake3` verification,
    /// pass [`ObjSetRoot::decode`], match `root_bp.logical_blake3`, and have a
    /// valid `meta_dnode.root_bp` with `birth_txg <= root_bp.birth_txg`.
    pub fn open<D: BlockIo>(
        root_bp: &BlkPtr,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<Self, ObjSetError> {
        if root_bp.is_hole() {
            return Ok(Self::empty());
        }

        let mut bp_bytes = [0u8; BLKPTR_LEN];
        root_bp.encode(&mut bp_bytes)?;
        if !layout.is_data_block(root_bp.offset_blocks) {
            return Err(ObjSetError::OutOfDataRegion(root_bp.offset_blocks));
        }
        if root_bp.level != 0 {
            return Err(ObjSetError::UnexpectedRootLevel {
                expected: 0,
                found: root_bp.level,
            });
        }
        if root_bp.obj_type != ObjectType::ObjSetRoot.as_u8() {
            return Err(ObjSetError::UnexpectedRootObjectType {
                expected: ObjectType::ObjSetRoot,
                found: root_bp.obj_type,
            });
        }

        let mut plain = [0u8; BLOCK_SIZE];
        let mut scratch = [0u8; BLOCK_SIZE];
        read_verified_block(io, cache, layout, root_bp, &mut plain, &mut scratch)?;

        let root = ObjSetRoot::decode(&plain)?;
        if root.logical_blake3()? != root_bp.logical_blake3 {
            return Err(ObjSetError::LogicalDigestMismatch);
        }

        if !root.meta_dnode.root_bp.is_hole() {
            if !layout.is_data_block(root.meta_dnode.root_bp.offset_blocks) {
                return Err(ObjSetError::OutOfDataRegion(
                    root.meta_dnode.root_bp.offset_blocks,
                ));
            }
            if root.meta_dnode.root_bp.birth_txg > root_bp.birth_txg {
                return Err(ObjSetError::ChildBirthTxgAfterParent {
                    parent: root_bp.birth_txg,
                    child: root.meta_dnode.root_bp.birth_txg,
                });
            }
        }

        Ok(Self {
            pending_root_dir_id: root.root_dir_id,
            pending_next_object_id: root.next_object_id,
            pending_next_generation: root.next_generation,
            pending_object_count: root.object_count,
            pending_unlinked_count: root.unlinked_count,
            pending_meta_attrs: DnodeAttrs::from_dnode(&root.meta_dnode),
            root,
            root_bp: *root_bp,
            dirty_slots: BTreeMap::new(),
            free_ids: BTreeSet::new(),
            free_scan_cursor: 1,
            free_scan_done: root.next_object_id <= 1,
        })
    }

    /// Returns the last committed or opened [`ObjSetRoot`].
    #[inline]
    pub const fn root(&self) -> &ObjSetRoot {
        &self.root
    }

    /// Returns the last committed or opened `ObjSetRoot` [`BlkPtr`].
    #[inline]
    pub const fn root_bp(&self) -> &BlkPtr {
        &self.root_bp
    }

    /// Returns the last committed or opened meta-dnode descriptor.
    #[inline]
    pub const fn meta_dnode(&self) -> &Dnode {
        &self.root.meta_dnode
    }

    /// Returns the current (possibly staged) root directory object ID.
    #[inline]
    pub const fn root_dir_id(&self) -> ObjectId {
        self.pending_root_dir_id
    }

    /// Returns the current (possibly staged) live user-object count.
    #[inline]
    pub const fn object_count(&self) -> u64 {
        self.pending_object_count
    }

    /// Returns the current (possibly staged) number of live objects with
    /// `nlink == 0`.
    #[inline]
    pub const fn unlinked_count(&self) -> u64 {
        self.pending_unlinked_count
    }

    /// Returns the current (possibly staged) fresh-object cursor hint.
    #[inline]
    pub const fn next_object_id(&self) -> u64 {
        self.pending_next_object_id
    }

    /// Returns the current (possibly staged) monotonic generation counter.
    #[inline]
    pub const fn next_generation(&self) -> u64 {
        self.pending_next_generation
    }

    /// Returns the number of staged dirty dnode slots waiting to flush.
    #[inline]
    pub fn dirty_count(&self) -> usize {
        self.dirty_slots.len()
    }

    /// Returns the most blocks that [`Self::flush`] allocates for the staged dnodes: the
    /// blocks they are in, all the indirect blocks above, and the root.
    pub fn flush_blocks(&self) -> u64 {
        let mut dirty = 0;
        let mut last = None;
        for id in self.dirty_slots.keys() {
            let block = id.get() / DNODES_PER_BLOCK as u64;
            if last.replace(block) != Some(block) {
                dirty += 1;
            }
        }
        let mut width = self
            .pending_next_object_id
            .div_ceil(DNODES_PER_BLOCK as u64);
        let mut total = 1 + dirty;
        while width > 1 {
            width = width.div_ceil(BLKPTRS_PER_INDIRECT as u64);
            total += width.min(dirty);
        }
        total
    }

    /// Returns `true` if any staged dnode or root metadata change awaits [`Self::flush`].
    #[inline]
    pub fn has_dirty(&self) -> bool {
        !self.dirty_slots.is_empty()
            || self.pending_root_dir_id != self.root.root_dir_id
            || self.pending_next_object_id != self.root.next_object_id
            || self.pending_next_generation != self.root.next_generation
            || self.pending_object_count != self.root.object_count
            || self.pending_unlinked_count != self.root.unlinked_count
            || self.pending_meta_attrs != DnodeAttrs::from_dnode(&self.root.meta_dnode)
    }

    /// Discards all uncommitted staged mutations and resets pending metadata
    /// back to the last committed or opened [`ObjSetRoot`].
    pub fn discard_dirty(&mut self) {
        self.dirty_slots.clear();
        self.free_ids.clear();
        self.free_scan_cursor = 1;
        self.free_scan_done = self.root.next_object_id <= 1;
        self.pending_root_dir_id = self.root.root_dir_id;
        self.pending_next_object_id = self.root.next_object_id;
        self.pending_next_generation = self.root.next_generation;
        self.pending_object_count = self.root.object_count;
        self.pending_unlinked_count = self.root.unlinked_count;
        self.pending_meta_attrs = DnodeAttrs::from_dnode(&self.root.meta_dnode);
    }

    /// Reads the current (staged or on-disk) [`Dnode`] for `id`, returning
    /// `Ok(None)` if the slot is free or beyond the meta-dnode's span.
    ///
    /// Rejects [`ObjectId::META_DNODE`] with [`ObjSetError::MetaDnodeReserved`].
    pub fn read_dnode<D: BlockIo>(
        &self,
        id: ObjectId,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<Option<Dnode>, ObjSetError> {
        if id.is_meta_dnode() {
            return Err(ObjSetError::MetaDnodeReserved);
        }
        if id.get() >= MAX_OBJECT_COUNT {
            return Ok(None);
        }
        if let Some(&staged) = self.dirty_slots.get(&id) {
            return Ok((!staged.is_free()).then_some(staged));
        }
        if self.root.meta_dnode.root_bp.is_hole() {
            return Ok(None);
        }

        let block_idx = id.get() / DNODES_PER_BLOCK as u64;
        let slot_idx = (id.get() % DNODES_PER_BLOCK as u64) as usize;
        let mut block = [0u8; BLOCK_SIZE];
        read_object_block(
            io,
            cache,
            layout,
            &self.root.meta_dnode,
            block_idx,
            &mut block,
        )?;
        let dnodes = decode_dnode_block(&block)?;
        let dnode = dnodes[slot_idx];
        Ok((!dnode.is_free()).then_some(dnode))
    }

    /// Reads the live [`Dnode`] for `id`, failing with [`ObjSetError::ObjectNotFound`]
    /// if the slot is free.
    pub fn get_dnode<D: BlockIo>(
        &self,
        id: ObjectId,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<Dnode, ObjSetError> {
        self.read_dnode(id, io, cache, layout)?
            .ok_or(ObjSetError::ObjectNotFound(id))
    }

    /// Reads the live [`Dnode`] identified by `handle`, rejecting stale or
    /// mismatched generations with [`ObjSetError::StaleGeneration`].
    pub fn get_dnode_checked<D: BlockIo>(
        &self,
        handle: ObjHandle,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<Dnode, ObjSetError> {
        let dnode = self.get_dnode(handle.id, io, cache, layout)?;
        if dnode.generation != handle.generation {
            return Err(ObjSetError::StaleGeneration {
                id: handle.id,
                expected: handle.generation,
                found: dnode.generation,
            });
        }
        Ok(dnode)
    }

    /// Allocates a new user object of type `obj_type` (`FileData`, `Directory`,
    /// or `Symlink`), reusing a free slot when available or extending the
    /// meta-dnode array.
    #[allow(clippy::too_many_arguments)]
    pub fn alloc_object<D: BlockIo>(
        &mut self,
        obj_type: ObjectType,
        mode: u32,
        uid: u32,
        gid: u32,
        now_ns: u64,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<ObjHandle, ObjSetError> {
        if !is_user_object_type(obj_type) {
            return Err(ObjSetError::InvalidObjectType(obj_type));
        }

        let generation = self.pending_next_generation;
        let next_generation = generation
            .checked_add(1)
            .ok_or(ObjSetError::GenerationOverflow)?;
        let next_count = self
            .pending_object_count
            .checked_add(1)
            .ok_or(ObjSetError::ObjectCountOverflow)?;

        if self.free_ids.is_empty() && !self.free_scan_done {
            self.scan_for_free_slots(io, cache, layout)?;
        }

        let (id, new_next_id) = if let Some(reused) = self.free_ids.pop_first() {
            debug_assert!(!reused.is_meta_dnode());
            (reused, self.pending_next_object_id)
        } else {
            if self.pending_next_object_id >= MAX_OBJECT_COUNT {
                return Err(ObjSetError::ObjectIdOverflow);
            }
            let fresh = ObjectId::new(self.pending_next_object_id);
            let next_id = self
                .pending_next_object_id
                .checked_add(1)
                .ok_or(ObjSetError::ObjectIdOverflow)?;
            (fresh, next_id)
        };

        let dnode = Dnode {
            obj_type,
            nlevels: 1,
            mode,
            size: 0,
            generation,
            uid,
            gid,
            nlink: 1,
            flags: 0,
            atime_ns: now_ns,
            mtime_ns: now_ns,
            ctime_ns: now_ns,
            root_bp: BlkPtr::hole(),
            used_blocks: 0,
        };
        dnode.validate()?;

        self.dirty_slots.insert(id, dnode);
        self.pending_next_object_id = new_next_id;
        self.pending_next_generation = next_generation;
        self.pending_object_count = next_count;

        Ok(ObjHandle::new(id, generation))
    }

    /// Allocates a new user object at the exact `expected` [`ObjHandle`] during
    /// intent-log `Create` replay so live free-list reuse order never diverges
    /// from post-crash replay (`FS30`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn alloc_object_at<D: BlockIo>(
        &mut self,
        expected: ObjHandle,
        obj_type: ObjectType,
        mode: u32,
        uid: u32,
        gid: u32,
        now_ns: u64,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<ObjHandle, ObjSetError> {
        if expected.id.is_meta_dnode() {
            return Err(ObjSetError::MetaDnodeReserved);
        }
        if expected.id.get() >= MAX_OBJECT_COUNT {
            return Err(ObjSetError::ObjectIdOverflow);
        }
        if !is_user_object_type(obj_type) {
            return Err(ObjSetError::InvalidObjectType(obj_type));
        }
        if expected.generation != self.pending_next_generation {
            return Err(ObjSetError::StaleGeneration {
                id: expected.id,
                expected: expected.generation,
                found: self.pending_next_generation,
            });
        }
        if expected.id.get() > self.pending_next_object_id {
            return Err(ObjSetError::ObjectIdOverflow);
        }

        let next_generation = expected
            .generation
            .checked_add(1)
            .ok_or(ObjSetError::GenerationOverflow)?;
        let next_count = self
            .pending_object_count
            .checked_add(1)
            .ok_or(ObjSetError::ObjectCountOverflow)?;

        let new_next_id = if expected.id.get() < self.pending_next_object_id {
            if let Some(existing) = self.read_dnode(expected.id, io, cache, layout)? {
                return Err(ObjSetError::StaleGeneration {
                    id: expected.id,
                    expected: expected.generation,
                    found: existing.generation,
                });
            }
            self.pending_next_object_id
        } else {
            self.pending_next_object_id
                .checked_add(1)
                .ok_or(ObjSetError::ObjectIdOverflow)?
        };

        let dnode = Dnode {
            obj_type,
            nlevels: 1,
            mode,
            size: 0,
            generation: expected.generation,
            uid,
            gid,
            nlink: 1,
            flags: 0,
            atime_ns: now_ns,
            mtime_ns: now_ns,
            ctime_ns: now_ns,
            root_bp: BlkPtr::hole(),
            used_blocks: 0,
        };
        dnode.validate()?;

        self.dirty_slots.insert(expected.id, dnode);
        self.free_ids.remove(&expected.id);
        self.pending_next_object_id = new_next_id;
        self.pending_next_generation = next_generation;
        self.pending_object_count = next_count;

        Ok(expected)
    }

    /// Stages an updated [`Dnode`] for the live object identified by `handle`.
    ///
    /// Rejects [`ObjectId::META_DNODE`], free replacements (use
    /// [`Self::free_object`]), invalid dnodes, stale generations, and
    /// `obj_type` changes.
    pub fn update_dnode<D: BlockIo>(
        &mut self,
        handle: ObjHandle,
        dnode: Dnode,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<(), ObjSetError> {
        if handle.id.is_meta_dnode() {
            return Err(ObjSetError::MetaDnodeReserved);
        }
        if !is_user_object_type(dnode.obj_type) {
            return Err(ObjSetError::InvalidObjectType(dnode.obj_type));
        }
        dnode.validate()?;
        if dnode.generation != handle.generation {
            return Err(ObjSetError::StaleGeneration {
                id: handle.id,
                expected: handle.generation,
                found: dnode.generation,
            });
        }

        let current = self.get_dnode_checked(handle, io, cache, layout)?;
        if current.obj_type != dnode.obj_type {
            return Err(ObjSetError::ObjectTypeMismatch {
                id: handle.id,
                expected: current.obj_type,
                found: dnode.obj_type,
            });
        }

        match (current.nlink, dnode.nlink) {
            (1.., 0) => self.pending_unlinked_count += 1,
            (0, 1..) => self.forget_unlinked(),
            _ => {}
        }
        self.dirty_slots.insert(handle.id, dnode);
        Ok(())
    }

    /// Lowers `unlinked_count` for an object that is freed or linked again. The
    /// count from disk is only a hint, so a wrong one must not cause an underflow.
    fn forget_unlinked(&mut self) {
        self.pending_unlinked_count = self.pending_unlinked_count.saturating_sub(1);
    }

    /// Returns the live objects with `nlink == 0`, reading the dnodes only while
    /// `unlinked_count` says that some are still to be found.
    pub(crate) fn find_unlinked<D: BlockIo>(
        &self,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<Vec<ObjHandle>, ObjSetError> {
        let mut found = Vec::new();
        let limit = self.pending_next_object_id.min(MAX_OBJECT_COUNT);
        let mut block = [0u8; BLOCK_SIZE];
        for block_idx in 0..limit.div_ceil(DNODES_PER_BLOCK as u64) {
            if found.len() as u64 >= self.pending_unlinked_count {
                break;
            }
            let mut dnodes = [Dnode::free(); DNODES_PER_BLOCK];
            if !self.root.meta_dnode.root_bp.is_hole() {
                let meta = &self.root.meta_dnode;
                read_object_block(io, cache, layout, meta, block_idx, &mut block)?;
                dnodes = decode_dnode_block(&block)?;
            }
            for (id, on_disk) in (block_idx * DNODES_PER_BLOCK as u64..).zip(&dnodes) {
                let id = ObjectId::new(id);
                let dnode = self.dirty_slots.get(&id).unwrap_or(on_disk);
                if !dnode.is_free() && dnode.nlink == 0 {
                    found.push(ObjHandle::new(id, dnode.generation));
                }
            }
        }
        Ok(found)
    }

    /// Returns the pending monotonic `next_generation` counter.
    #[inline]
    pub const fn pending_next_generation(&self) -> u64 {
        self.pending_next_generation
    }

    /// Synchronizes a live user object's `generation` field during `recv` so
    /// incoming directory entries referencing `(id, entry.generation)` remain
    /// valid handles after commit. Advances `pending_next_generation` past
    /// `generation` without altering `logical_blake3` (`DOMAIN_DNODE_BLOCK`
    /// excludes `Dnode::generation`).
    pub(crate) fn sync_dnode_generation<D: BlockIo>(
        &mut self,
        id: ObjectId,
        generation: u64,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<(), ObjSetError> {
        if id.is_meta_dnode() {
            return Err(ObjSetError::MetaDnodeReserved);
        }
        if generation == 0 {
            return Err(ObjSetError::InvalidNextGeneration(0));
        }
        let Some(mut dnode) = self.read_dnode(id, io, cache, layout)? else {
            return Err(ObjSetError::ObjectNotFound(id));
        };
        if dnode.generation != generation {
            dnode.generation = generation;
            self.dirty_slots.insert(id, dnode);
        }
        let next = generation.saturating_add(1);
        if next > self.pending_next_generation {
            self.pending_next_generation = next;
        }
        Ok(())
    }

    /// Sets the dataset root directory ID to a live [`ObjectType::Directory`]
    /// handle.
    pub fn set_root_dir<D: BlockIo>(
        &mut self,
        handle: ObjHandle,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<(), ObjSetError> {
        let dnode = self.get_dnode_checked(handle, io, cache, layout)?;
        if dnode.obj_type != ObjectType::Directory {
            return Err(ObjSetError::RootDirNotDirectory(handle.id));
        }
        self.pending_root_dir_id = handle.id;
        Ok(())
    }

    /// Frees the live object identified by `handle`, stages its slot as
    /// canonical [`Dnode::free()`], and returns all non-hole subtree [`BlkPtr`]s
    /// (leaves and indirect blocks) so callers can pass them to `release`
    /// (`FS12`).
    ///
    /// Rejects [`ObjectId::META_DNODE`], unallocated objects, and stale
    /// generations. On error, object-set state is left unchanged.
    pub fn free_object<D: BlockIo, A: BlockAllocator>(
        &mut self,
        handle: ObjHandle,
        ctx: &mut CowCtx<'_, D, A>,
    ) -> Result<Vec<BlkPtr>, ObjSetError> {
        let current = self.get_dnode_checked(handle, ctx.io, ctx.cache, ctx.layout)?;
        let next_count = self
            .pending_object_count
            .checked_sub(1)
            .ok_or(ObjSetError::ObjectCountUnderflow)?;

        let freed = if current.root_bp.is_hole() {
            Vec::new()
        } else {
            let span = max_blocks_for_nlevels(current.nlevels)?;
            let commit = cow_punch_hole(&current, 0, span, ctx).map_err(|f| f.error)?;
            debug_assert!(commit.allocated.is_empty());
            commit.freed
        };

        self.dirty_slots.insert(handle.id, Dnode::free());
        self.free_ids.insert(handle.id);
        self.pending_object_count = next_count;
        if current.nlink == 0 {
            self.forget_unlinked();
        }
        if self.pending_root_dir_id == handle.id {
            self.pending_root_dir_id = ObjectId::META_DNODE;
        }
        Ok(freed)
    }

    /// Flushes all staged dnode mutations and root metadata in a single CoW
    /// pass over the meta-dnode, writes a new [`ObjSetRoot`] block (without
    /// calling `BlockIo::flush`), and commits the new root in memory on success.
    ///
    /// On error, `self` remains at its previous committed state and the
    /// returned [`ObjSetFailure`] carries every block allocated prior to (or
    /// at) the failure for rollback.
    pub fn flush<D: BlockIo, A: BlockAllocator>(
        &mut self,
        ctx: &mut CowCtx<'_, D, A>,
    ) -> Result<ObjSetCommit, ObjSetFailure> {
        if !self.has_dirty() && !self.root_bp.is_hole() {
            return Ok(ObjSetCommit {
                root_bp: self.root_bp,
                root: self.root,
                freed: Vec::new(),
                allocated: Vec::new(),
            });
        }

        if !self.root_bp.is_hole() && ctx.curr_txg < self.root_bp.birth_txg {
            return Err(ObjSetError::BirthTxgRegression {
                existing: self.root_bp.birth_txg,
                curr_txg: ctx.curr_txg,
            }
            .into());
        }

        let mut freed = Vec::new();
        let mut allocated = Vec::new();
        let mut next_meta_dnode = self.root.meta_dnode;

        if !self.dirty_slots.is_empty() {
            // Group dirty slots by meta-dnode leaf block index so each touched
            // leaf block is read, updated, and encoded exactly once.
            let mut by_block: BTreeMap<u64, Vec<(usize, Dnode)>> = BTreeMap::new();
            for (&id, &dnode) in &self.dirty_slots {
                debug_assert!(!id.is_meta_dnode());
                let block_idx = id.get() / DNODES_PER_BLOCK as u64;
                let slot_idx = (id.get() % DNODES_PER_BLOCK as u64) as usize;
                by_block
                    .entry(block_idx)
                    .or_default()
                    .push((slot_idx, dnode));
            }

            let mut block_bufs: Vec<(u64, [u8; BLOCK_SIZE])> = Vec::with_capacity(by_block.len());
            let mut max_non_zero_block: Option<u64> = None;

            for (block_idx, updates) in by_block {
                let mut plain = [0u8; BLOCK_SIZE];
                if !self.root.meta_dnode.root_bp.is_hole() {
                    if let Err(err) = read_object_block(
                        ctx.io,
                        ctx.cache,
                        ctx.layout,
                        &self.root.meta_dnode,
                        block_idx,
                        &mut plain,
                    ) {
                        return Err(ObjSetFailure {
                            error: err.into(),
                            allocated,
                        });
                    }
                }
                let mut dnodes = match decode_dnode_block(&plain) {
                    Ok(d) => d,
                    Err(err) => {
                        return Err(ObjSetFailure {
                            error: err.into(),
                            allocated,
                        });
                    }
                };
                for (slot_idx, dnode) in updates {
                    if block_idx == 0 && slot_idx == 0 {
                        return Err(ObjSetError::MetaDnodeReserved.into());
                    }
                    dnodes[slot_idx] = dnode;
                }
                if block_idx == 0 {
                    dnodes[0] = Dnode::free();
                }
                if let Err(err) = encode_dnode_block(&dnodes, &mut plain) {
                    return Err(ObjSetFailure {
                        error: err.into(),
                        allocated,
                    });
                }
                if dnodes.iter().any(|d| !d.is_free()) {
                    max_non_zero_block =
                        Some(max_non_zero_block.map_or(block_idx, |m| m.max(block_idx)));
                }
                block_bufs.push((block_idx, plain));
            }

            let write_refs: Vec<(u64, &[u8; BLOCK_SIZE])> =
                block_bufs.iter().map(|(idx, buf)| (*idx, buf)).collect();

            let required_size = match max_non_zero_block {
                Some(max_idx) => match max_idx
                    .checked_add(1)
                    .and_then(|n| n.checked_mul(BLOCK_SIZE as u64))
                {
                    Some(sz) => Some(sz.max(next_meta_dnode.size)),
                    None => {
                        return Err(ObjSetFailure {
                            error: ObjSetError::MetaDnodeSizeOutOfRange(u64::MAX),
                            allocated,
                        });
                    }
                },
                None => None,
            };

            let write_commit = cow_write_blocks(&next_meta_dnode, &write_refs, required_size, ctx)?;
            freed.extend(write_commit.freed);
            allocated.extend(write_commit.allocated);
            next_meta_dnode = write_commit.dnode;

            // Shrink meta_dnode.size if trailing block(s) collapsed to sparse holes.
            let desired_size = match find_highest_non_hole_block(&next_meta_dnode, ctx) {
                Ok(Some(hi)) => match hi
                    .checked_add(1)
                    .and_then(|n| n.checked_mul(BLOCK_SIZE as u64))
                {
                    Some(sz) => sz,
                    None => {
                        return Err(ObjSetFailure {
                            error: ObjSetError::MetaDnodeSizeOutOfRange(u64::MAX),
                            allocated,
                        });
                    }
                },
                Ok(None) => 0,
                Err(error) => return Err(ObjSetFailure { error, allocated }),
            };

            if desired_size < next_meta_dnode.size {
                // `cow_write_blocks` already collapses `nlevels` to canonical
                // height regardless of `required_size`, and `desired_size`
                // covers every remaining non-hole leaf block, so this truncate
                // only lowers `meta_dnode.size` without allocating or freeing
                // any ephemeral intermediate block.
                match cow_truncate(&next_meta_dnode, desired_size, ctx) {
                    Ok(trunc_commit) => {
                        debug_assert!(trunc_commit.allocated.is_empty());
                        debug_assert!(trunc_commit.freed.iter().all(|fp| allocated
                            .iter()
                            .all(|ap| ap.offset_blocks != fp.offset_blocks)));
                        freed.extend(trunc_commit.freed);
                        allocated.extend(trunc_commit.allocated);
                        next_meta_dnode = trunc_commit.dnode;
                    }
                    Err(mut failure) => {
                        allocated.append(&mut failure.allocated);
                        return Err(ObjSetFailure {
                            error: failure.error.into(),
                            allocated,
                        });
                    }
                }
            }
        }

        if !next_meta_dnode.root_bp.is_hole() && ctx.curr_txg < next_meta_dnode.root_bp.birth_txg {
            return Err(ObjSetFailure {
                error: ObjSetError::BirthTxgRegression {
                    existing: next_meta_dnode.root_bp.birth_txg,
                    curr_txg: ctx.curr_txg,
                },
                allocated,
            });
        }

        // When the object set is completely empty and its meta-dnode has
        // collapsed to a sparse hole, reset `next_object_id` back to `1` so
        // slot IDs are immediately reused without scanning. `next_generation`
        // remains strictly monotonic so stale handles can never collide.
        let collapsed_empty = next_meta_dnode.root_bp.is_hole() && self.pending_object_count == 0;
        let committed_next_object_id = if collapsed_empty {
            1
        } else {
            self.pending_next_object_id
        };

        self.pending_meta_attrs.apply_to(&mut next_meta_dnode);

        let new_root = ObjSetRoot {
            flags: 0,
            root_dir_id: self.pending_root_dir_id,
            next_object_id: committed_next_object_id,
            next_generation: self.pending_next_generation,
            object_count: self.pending_object_count,
            unlinked_count: self.pending_unlinked_count,
            meta_dnode: next_meta_dnode,
        };

        let root_bytes = match new_root.to_bytes() {
            Ok(b) => b,
            Err(error) => return Err(ObjSetFailure { error, allocated }),
        };
        let logical_blake3 = match new_root.logical_blake3() {
            Ok(d) => d,
            Err(error) => return Err(ObjSetFailure { error, allocated }),
        };
        let encoded = encode_with_logical(&root_bytes, logical_blake3, ctx.try_lz4);
        let EncodedBlock::Stored {
            compression,
            phys_len_sectors,
            phys_bytes,
            phys_blake3,
            ..
        } = encoded
        else {
            return Err(ObjSetFailure {
                error: ObjSetError::InvalidMagic([0u8; 8]),
                allocated,
            });
        };

        let block_id = match ctx.alloc.alloc_block() {
            Ok(id) => id,
            Err(err) => {
                return Err(ObjSetFailure {
                    error: err.into(),
                    allocated,
                });
            }
        };
        if block_id.is_hole() || !ctx.layout.is_data_block(block_id) {
            return Err(ObjSetFailure {
                error: ObjSetError::InvalidAllocation(block_id),
                allocated,
            });
        }

        let new_root_bp = BlkPtr {
            offset_blocks: block_id,
            birth_txg: ctx.curr_txg,
            phys_len_sectors,
            compression,
            level: 0,
            obj_type: ObjectType::ObjSetRoot.as_u8(),
            phys_blake3,
            logical_blake3,
        };
        let mut bp_tmp = [0u8; BLKPTR_LEN];
        if let Err(err) = new_root_bp.encode(&mut bp_tmp) {
            return Err(ObjSetFailure {
                error: err.into(),
                allocated,
            });
        }

        // Record before write_blocks so any I/O error still exposes this block for rollback.
        allocated.push(new_root_bp);
        if let Err(err) = ctx.io.write_blocks(block_id, &phys_bytes) {
            return Err(ObjSetFailure {
                error: err.into(),
                allocated,
            });
        }

        let provenance = BlockProvenance::from_blkptr(&new_root_bp);
        match ctx
            .cache
            .insert_verified(block_id, &root_bytes, provenance, None)
        {
            Ok(_) | Err(CacheError::NeedsWriteback(_)) | Err(CacheError::CacheFullAllPinned) => {}
            Err(err) => {
                return Err(ObjSetFailure {
                    error: err.into(),
                    allocated,
                });
            }
        }

        if !self.root_bp.is_hole() {
            freed.push(self.root_bp);
        }

        self.root = new_root;
        self.root_bp = new_root_bp;
        self.dirty_slots.clear();
        if collapsed_empty {
            self.pending_next_object_id = 1;
            self.free_ids.clear();
        }
        self.free_scan_cursor = 1;
        self.free_scan_done = self.root.next_object_id <= 1;

        Ok(ObjSetCommit {
            root_bp: new_root_bp,
            root: new_root,
            freed,
            allocated,
        })
    }

    /// Lazily scans previously committed meta-dnode blocks for free slots
    /// strictly below `pending_next_object_id` so freed slots are reused across
    /// reopen cycles without paying an O(N) scan during [`Self::open`].
    fn scan_for_free_slots<D: BlockIo>(
        &mut self,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<(), ObjSetError> {
        let limit = self.pending_next_object_id.min(MAX_OBJECT_COUNT);
        if self.free_scan_cursor >= limit {
            self.free_scan_done = true;
            return Ok(());
        }

        let mut block = [0u8; BLOCK_SIZE];
        let mut cursor = self.free_scan_cursor;
        let mut cached_block_idx: Option<u64> = None;
        let mut dnodes = [Dnode::free(); DNODES_PER_BLOCK];

        while cursor < limit && self.free_ids.len() < FREE_SCAN_BATCH_LIMIT {
            let block_idx = cursor / DNODES_PER_BLOCK as u64;
            let slot_idx = (cursor % DNODES_PER_BLOCK as u64) as usize;

            if cached_block_idx != Some(block_idx) {
                if self.root.meta_dnode.root_bp.is_hole() {
                    dnodes = [Dnode::free(); DNODES_PER_BLOCK];
                } else {
                    read_object_block(
                        io,
                        cache,
                        layout,
                        &self.root.meta_dnode,
                        block_idx,
                        &mut block,
                    )?;
                    dnodes = decode_dnode_block(&block)?;
                }
                cached_block_idx = Some(block_idx);
            }

            let id = ObjectId::new(cursor);
            if !self.dirty_slots.contains_key(&id) && dnodes[slot_idx].is_free() {
                self.free_ids.insert(id);
            }
            cursor += 1;
        }

        self.free_scan_cursor = cursor;
        if cursor >= limit {
            self.free_scan_done = true;
        }
        Ok(())
    }

    /// Stages updated metadata attributes for the meta-dnode (`OBJECT` with
    /// `id == ObjectId::META_DNODE`).
    #[inline]
    pub(crate) fn set_meta_dnode_attrs(&mut self, attrs: DnodeAttrs) {
        self.pending_meta_attrs = attrs;
    }

    /// Sets `pending_root_dir_id` to `ObjectId::META_DNODE` (unset) or to a
    /// verified live [`ObjectType::Directory`] object ID.
    pub(crate) fn set_root_dir_id_checked<D: BlockIo>(
        &mut self,
        id: ObjectId,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<(), ObjSetError> {
        if id.is_meta_dnode() {
            self.pending_root_dir_id = ObjectId::META_DNODE;
            return Ok(());
        }
        let dnode = self.get_dnode(id, io, cache, layout)?;
        if dnode.obj_type != ObjectType::Directory {
            return Err(ObjSetError::RootDirNotDirectory(id));
        }
        self.pending_root_dir_id = id;
        Ok(())
    }

    /// Creates a new user object in the exact free slot `id` with a fresh
    /// strictly monotonic generation number (used by `recv` for `replace: true`).
    ///
    /// Callers must free any previously live object in `id` before invoking
    /// this method.
    pub(crate) fn create_object_at(
        &mut self,
        id: ObjectId,
        obj_type: ObjectType,
        attrs: DnodeAttrs,
        size: u64,
    ) -> Result<ObjHandle, ObjSetError> {
        if id.is_meta_dnode() {
            return Err(ObjSetError::MetaDnodeReserved);
        }
        if id.get() >= MAX_OBJECT_COUNT {
            return Err(ObjSetError::ObjectIdOverflow);
        }
        if !is_user_object_type(obj_type) {
            return Err(ObjSetError::InvalidObjectType(obj_type));
        }

        let generation = self.pending_next_generation;
        let next_generation = generation
            .checked_add(1)
            .ok_or(ObjSetError::GenerationOverflow)?;
        let next_count = self
            .pending_object_count
            .checked_add(1)
            .ok_or(ObjSetError::ObjectCountOverflow)?;
        let next_obj_id = id
            .get()
            .checked_add(1)
            .ok_or(ObjSetError::ObjectIdOverflow)?
            .max(self.pending_next_object_id);

        let mut dnode = Dnode {
            obj_type,
            nlevels: 1,
            mode: 0,
            size,
            generation,
            uid: 0,
            gid: 0,
            nlink: 0,
            flags: 0,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            root_bp: BlkPtr::hole(),
            used_blocks: 0,
        };
        attrs.apply_to(&mut dnode);
        dnode.validate()?;

        self.dirty_slots.insert(id, dnode);
        self.free_ids.remove(&id);
        self.pending_next_object_id = next_obj_id;
        self.pending_next_generation = next_generation;
        self.pending_object_count = next_count;
        if dnode.nlink == 0 {
            self.pending_unlinked_count += 1;
        }
        Ok(ObjHandle::new(id, generation))
    }

    /// Returns all live user [`ObjectId`]s within `[start, end_exclusive)` in
    /// strictly ascending order, consulting both staged `dirty_slots` and the
    /// committed on-disk meta-dnode while pruning sparse hole and out-of-range
    /// subtrees.
    pub(crate) fn live_object_ids_in_range<D: BlockIo>(
        &self,
        start: u64,
        end_exclusive: u64,
        io: &mut D,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> Result<Vec<ObjectId>, ObjSetError> {
        let lo = start.max(1);
        let hi = end_exclusive.min(MAX_OBJECT_COUNT);
        if lo >= hi {
            return Ok(Vec::new());
        }

        let mut ids = BTreeSet::new();
        let start_block = lo / DNODES_PER_BLOCK as u64;
        let end_block = hi.div_ceil(DNODES_PER_BLOCK as u64);

        if !self.root.meta_dnode.root_bp.is_hole() {
            let meta = &self.root.meta_dnode;
            meta.validate()?;
            let span = max_blocks_for_nlevels(meta.nlevels)?;
            let clamped_end_block = end_block.min(span);
            if start_block < clamped_end_block {
                let mut stack: Vec<(u8, u64, BlkPtr)> = Vec::new();
                stack.push((meta.nlevels - 1, 0, meta.root_bp));

                let mut buf = alloc::boxed::Box::new([0u8; BLOCK_SIZE]);
                let mut scratch = alloc::boxed::Box::new([0u8; BLOCK_SIZE]);
                let expected_type = ObjectType::MetaDnode.as_u8();

                while let Some((level, base_block, bp)) = stack.pop() {
                    if bp.is_hole() {
                        continue;
                    }
                    if !layout.is_data_block(bp.offset_blocks) {
                        return Err(ObjSetError::OutOfDataRegion(bp.offset_blocks));
                    }
                    if bp.level != level {
                        return Err(ObjSetError::Tree(TreeError::UnexpectedLevel {
                            expected: level,
                            found: bp.level,
                        }));
                    }
                    if bp.obj_type != expected_type {
                        return Err(ObjSetError::Tree(TreeError::UnexpectedObjectType {
                            expected: expected_type,
                            found: bp.obj_type,
                        }));
                    }

                    let parent_txg = bp.birth_txg;
                    read_verified_block(io, cache, layout, &bp, &mut buf, &mut scratch)?;

                    if level == 0 {
                        let dnodes = decode_dnode_block(&buf)?;
                        let base_id = base_block
                            .checked_mul(DNODES_PER_BLOCK as u64)
                            .ok_or(ObjSetError::ObjectIdOverflow)?;
                        for (slot_idx, dnode) in dnodes.iter().enumerate() {
                            let raw_id = base_id + slot_idx as u64;
                            if raw_id < lo || raw_id >= hi {
                                continue;
                            }
                            let id = ObjectId::new(raw_id);
                            if !self.dirty_slots.contains_key(&id) && !dnode.is_free() {
                                ids.insert(id);
                            }
                        }
                    } else {
                        let child_span = 1u64 << (6 * (level - 1) as u32);
                        let (slots, _) = buf.as_chunks::<BLKPTR_LEN>();
                        // Push in reverse so pops visit blocks in ascending order.
                        for (slot_idx, slot_bytes) in slots.iter().enumerate().rev() {
                            let child_base = base_block + (slot_idx as u64) * child_span;
                            let child_end = child_base.saturating_add(child_span);
                            if child_end <= start_block || child_base >= clamped_end_block {
                                continue;
                            }
                            let child = BlkPtr::decode(slot_bytes)?;
                            if child.is_hole() {
                                continue;
                            }
                            if child.birth_txg > parent_txg {
                                return Err(ObjSetError::ChildBirthTxgAfterParent {
                                    parent: parent_txg,
                                    child: child.birth_txg,
                                });
                            }
                            stack.push((level - 1, child_base, child));
                        }
                    }
                }
            }
        }

        for (&id, &dnode) in self.dirty_slots.range(ObjectId::new(lo)..ObjectId::new(hi)) {
            if !dnode.is_free() {
                ids.insert(id);
            }
        }

        Ok(ids.into_iter().collect())
    }
}

/// Walks the rightmost non-hole path of `meta_dnode` in at most
/// `meta_dnode.nlevels - 1` indirect reads (zero leaf reads) to determine the
/// highest non-hole leaf block index.
fn find_highest_non_hole_block<D: BlockIo, A: BlockAllocator>(
    meta_dnode: &Dnode,
    ctx: &mut CowCtx<'_, D, A>,
) -> Result<Option<u64>, ObjSetError> {
    if meta_dnode.root_bp.is_hole() {
        return Ok(None);
    }

    let mut bp = meta_dnode.root_bp;
    let mut base = 0u64;
    let mut indirect = [0u8; BLOCK_SIZE];
    let mut scratch = [0u8; BLOCK_SIZE];
    let expected_type = ObjectType::MetaDnode.as_u8();

    for level in (1..meta_dnode.nlevels).rev() {
        if bp.is_hole() {
            return Ok(None);
        }
        if !ctx.layout.is_data_block(bp.offset_blocks) {
            return Err(ObjSetError::OutOfDataRegion(bp.offset_blocks));
        }
        if bp.level != level {
            return Err(ObjSetError::Tree(TreeError::UnexpectedLevel {
                expected: level,
                found: bp.level,
            }));
        }
        if bp.obj_type != expected_type {
            return Err(ObjSetError::Tree(TreeError::UnexpectedObjectType {
                expected: expected_type,
                found: bp.obj_type,
            }));
        }

        let parent_txg = bp.birth_txg;
        read_verified_block(
            ctx.io,
            ctx.cache,
            ctx.layout,
            &bp,
            &mut indirect,
            &mut scratch,
        )?;
        let (slots, _) = indirect.as_chunks::<BLKPTR_LEN>();

        let mut next: Option<(usize, BlkPtr)> = None;
        for (slot_idx, slot_bytes) in slots.iter().enumerate().rev() {
            let child = BlkPtr::decode(slot_bytes)?;
            if !child.is_hole() {
                if child.birth_txg > parent_txg {
                    return Err(ObjSetError::ChildBirthTxgAfterParent {
                        parent: parent_txg,
                        child: child.birth_txg,
                    });
                }
                next = Some((slot_idx, child));
                break;
            }
        }

        let Some((slot_idx, child)) = next else {
            return Ok(None);
        };
        let child_span = 1u64 << (6 * (level - 1) as u32);
        base += (slot_idx as u64) * child_span;
        bp = child;
    }

    if bp.is_hole() {
        Ok(None)
    } else {
        debug_assert_eq!(bp.level, 0);
        const { assert!(BLKPTRS_PER_INDIRECT == 64) };
        Ok(Some(base))
    }
}

#[inline]
const fn is_user_object_type(obj_type: ObjectType) -> bool {
    matches!(
        obj_type,
        ObjectType::FileData | ObjectType::Directory | ObjectType::Symlink
    )
}

fn hash_dnode_logical_projection(hasher: &mut blake3::Hasher, dnode: &Dnode) {
    if dnode.is_free() {
        hasher.update(&[0u8; LOGICAL_DNODE_PROJECTION_LEN]);
        return;
    }
    hasher.update(&[dnode.obj_type.as_u8(), dnode.nlevels]);
    hasher.update(&dnode.mode.to_le_bytes());
    hasher.update(&dnode.size.to_le_bytes());
    hasher.update(&dnode.uid.to_le_bytes());
    hasher.update(&dnode.gid.to_le_bytes());
    hasher.update(&dnode.nlink.to_le_bytes());
    hasher.update(&dnode.flags.to_le_bytes());
    hasher.update(&dnode.atime_ns.to_le_bytes());
    hasher.update(&dnode.mtime_ns.to_le_bytes());
    hasher.update(&dnode.ctime_ns.to_le_bytes());
    if dnode.root_bp.is_hole() {
        hasher.update(&[0u8; 18]);
    } else {
        let mut proj = [0u8; 18];
        proj[0] = dnode.root_bp.level;
        proj[1] = dnode.root_bp.obj_type;
        proj[2..].copy_from_slice(&dnode.root_bp.logical_blake3);
        hasher.update(&proj);
    }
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
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::blkptr::Compression;
    use crate::block_io::validate_block_range;
    use crate::cow::cow_write_block;
    use crate::uberblock::DEFAULT_LOG_BLOCKS;

    struct MemIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        fail_write_after: Option<usize>,
        writes: usize,
        flushes: usize,
    }

    impl MemIo {
        fn new(num_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; num_blocks as usize],
                fail_write_after: None,
                writes: 0,
                flushes: 0,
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
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            if let Some(limit) = self.fail_write_after {
                if self.writes >= limit {
                    return Err(BlockIoError::IoError);
                }
            }
            let base = start.get() as usize;
            for i in 0..count {
                self.blocks[base + i].copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
            self.writes += count;
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            self.flushes += 1;
            Ok(())
        }
    }

    struct BumpAlloc {
        next: u64,
        end: u64,
        allocated: Vec<BlockId>,
    }

    impl BumpAlloc {
        fn new(layout: &PoolLayout) -> Self {
            Self {
                next: layout.data_start().get(),
                end: layout.data_end().get(),
                allocated: Vec::new(),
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
            self.allocated.push(id);
            Ok(id)
        }
    }

    fn make_layout(data_blocks: u64) -> PoolLayout {
        PoolLayout::new(
            32 + DEFAULT_LOG_BLOCKS + data_blocks + 32,
            DEFAULT_LOG_BLOCKS,
        )
        .unwrap()
    }

    fn pattern_block(tag: u8) -> [u8; BLOCK_SIZE] {
        let mut buf = [tag; BLOCK_SIZE];
        buf[0] = tag.wrapping_add(1);
        buf[BLOCK_SIZE - 1] = tag.wrapping_add(2);
        buf
    }

    #[test]
    fn objset_root_constants_round_trip_and_validation() {
        assert_eq!(OBJSET_ROOT_LEN, BLOCK_SIZE);
        assert_eq!(
            OBJSET_ROOT_CHECKSUM_OFFSET + OBJSET_ROOT_CHECKSUM_LEN,
            BLOCK_SIZE
        );
        assert_eq!(MAX_OBJECT_COUNT, 16_777_216 * 16);

        let empty = ObjSetRoot::empty();
        let mut buf = [0xFFu8; OBJSET_ROOT_LEN];
        empty.encode(&mut buf).unwrap();
        assert_eq!(&buf[MAGIC_RANGE], &OBJSET_ROOT_MAGIC);
        assert_eq!(&buf[UNLINKED_COUNT_RANGE], &[0u8; 8]);
        assert_eq!(&buf[RESERVED0_RANGE], &[0u8; 8]);
        assert_eq!(&buf[RESERVED1_RANGE], &[0u8; 3744]);
        assert_eq!(ObjSetRoot::decode(&buf), Ok(empty));

        // `unlinked_count` is stored but, like `object_count`, not in the digest.
        let counted = ObjSetRoot {
            unlinked_count: 0x0102_0304_0506_0708,
            ..empty
        };
        let counted_bytes = counted.to_bytes().unwrap();
        assert_eq!(counted_bytes[48..56], [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(ObjSetRoot::decode(&counted_bytes), Ok(counted));
        assert_eq!(counted.logical_blake3(), empty.logical_blake3());

        // Bad magic.
        let mut bad_magic = buf;
        bad_magic[0] ^= 1;
        assert_eq!(
            ObjSetRoot::decode(&bad_magic),
            Err(ObjSetError::InvalidMagic(*b"RKYUOS01"))
        );

        // Bad version.
        let mut bad_ver = buf;
        bad_ver[VERSION_RANGE].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            ObjSetRoot::decode(&bad_ver),
            Err(ObjSetError::UnsupportedVersion(2))
        );

        // Bad checksum (flip bit in payload).
        let mut bad_cksum = buf;
        bad_cksum[50] ^= 0x01;
        assert_eq!(
            ObjSetRoot::decode(&bad_cksum),
            Err(ObjSetError::ChecksumMismatch)
        );

        // Nonzero reserved byte with recomputed checksum rejected.
        let mut bad_res = buf;
        bad_res[56] = 0xAA;
        let h = blake3::hash(&bad_res[..OBJSET_ROOT_CHECKSUM_OFFSET]);
        bad_res[CHECKSUM_RANGE].copy_from_slice(h.as_bytes());
        assert_eq!(
            ObjSetRoot::decode(&bad_res),
            Err(ObjSetError::NonZeroReservedBytes)
        );

        let mut bad_res1 = buf;
        bad_res1[4000] = 0x55;
        let h = blake3::hash(&bad_res1[..OBJSET_ROOT_CHECKSUM_OFFSET]);
        bad_res1[CHECKSUM_RANGE].copy_from_slice(h.as_bytes());
        assert_eq!(
            ObjSetRoot::decode(&bad_res1),
            Err(ObjSetError::NonZeroReservedBytes)
        );

        // Nonzero flags rejected on encode and decode.
        let mut bad_flags = empty;
        bad_flags.flags = 1;
        assert_eq!(bad_flags.to_bytes(), Err(ObjSetError::InvalidFlags(1)));
        let mut bad_flags_wire = buf;
        bad_flags_wire[FLAGS_RANGE].copy_from_slice(&1u32.to_le_bytes());
        let h = blake3::hash(&bad_flags_wire[..OBJSET_ROOT_CHECKSUM_OFFSET]);
        bad_flags_wire[CHECKSUM_RANGE].copy_from_slice(h.as_bytes());
        assert_eq!(
            ObjSetRoot::decode(&bad_flags_wire),
            Err(ObjSetError::InvalidFlags(1))
        );

        // Invalid next_object_id / next_generation.
        let mut bad_next_id = empty;
        bad_next_id.next_object_id = 0;
        assert_eq!(
            bad_next_id.to_bytes(),
            Err(ObjSetError::InvalidNextObjectId(0))
        );
        let mut bad_next_gen = empty;
        bad_next_gen.next_generation = 0;
        assert_eq!(
            bad_next_gen.to_bytes(),
            Err(ObjSetError::InvalidNextGeneration(0))
        );

        // Wrong meta_dnode obj_type.
        let mut bad_meta_type = empty;
        bad_meta_type.meta_dnode.obj_type = ObjectType::FileData;
        assert_eq!(
            bad_meta_type.to_bytes(),
            Err(ObjSetError::InvalidMetaDnodeType(ObjectType::FileData))
        );

        // Non-canonical empty meta_dnode (hole root with nlevels != 1).
        let mut bad_nlevels = empty;
        bad_nlevels.meta_dnode.nlevels = 2;
        assert_eq!(
            bad_nlevels.to_bytes(),
            Err(ObjSetError::NonCanonicalMetaDnodeRoot { nlevels: 2 })
        );

        // Meta-dnode size exceeding MAX_META_DNODE_BYTES.
        let mut bad_size = empty;
        bad_size.meta_dnode.size = MAX_META_DNODE_BYTES + 1;
        assert_eq!(
            bad_size.to_bytes(),
            Err(ObjSetError::MetaDnodeSizeOutOfRange(
                MAX_META_DNODE_BYTES + 1
            ))
        );

        // Logical digest ignores pool-local counters and meta_dnode generation/used_blocks.
        let base_digest = empty.logical_blake3().unwrap();
        let mut local_diff = empty;
        local_diff.next_object_id = 999;
        local_diff.next_generation = 888;
        local_diff.object_count = 77;
        local_diff.meta_dnode.generation = 66;
        local_diff.meta_dnode.used_blocks = 55;
        assert_eq!(local_diff.logical_blake3().unwrap(), base_digest);

        let mut dir_diff = empty;
        dir_diff.root_dir_id = ObjectId::new(1);
        assert_ne!(dir_diff.logical_blake3().unwrap(), base_digest);
    }

    #[test]
    fn meta_dnode_object_zero_is_reserved() {
        let layout = make_layout(128);
        let mut io = MemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(16).unwrap();
        let mut alloc = BumpAlloc::new(&layout);
        let mut os = ObjSet::empty();

        assert_eq!(
            os.read_dnode(ObjectId::META_DNODE, &mut io, &mut cache, &layout),
            Err(ObjSetError::MetaDnodeReserved)
        );
        assert_eq!(
            os.get_dnode(ObjectId::META_DNODE, &mut io, &mut cache, &layout),
            Err(ObjSetError::MetaDnodeReserved)
        );
        assert_eq!(
            os.get_dnode_checked(
                ObjHandle::new(ObjectId::META_DNODE, 0),
                &mut io,
                &mut cache,
                &layout
            ),
            Err(ObjSetError::MetaDnodeReserved)
        );

        let mut ctx = CowCtx::new(&layout, Txg::new(1), true, &mut io, &mut cache, &mut alloc);
        assert_eq!(
            os.free_object(ObjHandle::new(ObjectId::META_DNODE, 0), &mut ctx),
            Err(ObjSetError::MetaDnodeReserved)
        );
        assert_eq!(
            os.update_dnode(
                ObjHandle::new(ObjectId::META_DNODE, 0),
                *os.meta_dnode(),
                ctx.io,
                ctx.cache,
                ctx.layout
            ),
            Err(ObjSetError::MetaDnodeReserved)
        );

        // Non-user object types rejected on alloc_object.
        for bad_ty in [
            ObjectType::None,
            ObjectType::MetaDnode,
            ObjectType::AllocTree,
            ObjectType::Deadlist,
            ObjectType::ObjSetRoot,
        ] {
            assert_eq!(
                os.alloc_object(bad_ty, 0, 0, 0, 0, ctx.io, ctx.cache, ctx.layout),
                Err(ObjSetError::InvalidObjectType(bad_ty))
            );
        }
    }

    #[test]
    fn allocate_update_free_lifecycle_and_generation_checks() {
        let layout = make_layout(256);
        let mut io = MemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(32).unwrap();
        let mut alloc = BumpAlloc::new(&layout);
        let mut os = ObjSet::empty();

        // Allocate root directory and a regular file.
        let dir = os
            .alloc_object(
                ObjectType::Directory,
                0o755,
                100,
                200,
                10,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!(dir.id, ObjectId::new(1));
        assert_eq!(dir.generation, 1);

        let file = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                100,
                200,
                11,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!(file.id, ObjectId::new(2));
        assert_eq!(file.generation, 2);

        os.set_root_dir(dir, &mut io, &mut cache, &layout).unwrap();
        assert_eq!(
            os.set_root_dir(file, &mut io, &mut cache, &layout),
            Err(ObjSetError::RootDirNotDirectory(file.id))
        );

        // Flush TXG 1 (must NOT call BlockIo::flush).
        let commit1 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), true, &mut io, &mut cache, &mut alloc);
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(io.flushes, 0);
        assert_eq!(commit1.root.object_count, 2);
        assert_eq!(commit1.root.root_dir_id, dir.id);

        // Reopen from disk and verify contents.
        let mut fresh_cache = BlockCache::new(32).unwrap();
        let mut os2 = ObjSet::open(&commit1.root_bp, &mut io, &mut fresh_cache, &layout).unwrap();
        assert_eq!(os2.object_count(), 2);
        assert_eq!(os2.root_dir_id(), dir.id);

        // Free file (ObjectId 2) in TXG 2 and flush.
        let commit2 = {
            let mut ctx = CowCtx::new(
                &layout,
                Txg::new(2),
                true,
                &mut io,
                &mut fresh_cache,
                &mut alloc,
            );
            let freed_data = os2.free_object(file, &mut ctx).unwrap();
            assert!(freed_data.is_empty());
            // Double-free rejected cleanly.
            assert_eq!(
                os2.free_object(file, &mut ctx),
                Err(ObjSetError::ObjectNotFound(file.id))
            );
            os2.flush(&mut ctx).unwrap()
        };
        assert_eq!(commit2.root.object_count, 1);

        // Reopen again; allocating should lazily discover & reuse slot 2 with a NEW generation!
        let mut os3 = ObjSet::open(&commit2.root_bp, &mut io, &mut fresh_cache, &layout).unwrap();
        let reused = os3
            .alloc_object(
                ObjectType::Symlink,
                0o777,
                0,
                0,
                20,
                &mut io,
                &mut fresh_cache,
                &layout,
            )
            .unwrap();
        assert_eq!(reused.id, ObjectId::new(2));
        assert!(reused.generation > file.generation);

        // Old handle for slot 2 is rejected as stale on read, update, and free.
        assert_eq!(
            os3.get_dnode_checked(file, &mut io, &mut fresh_cache, &layout),
            Err(ObjSetError::StaleGeneration {
                id: file.id,
                expected: file.generation,
                found: reused.generation,
            })
        );
        let stale_dnode = os3
            .get_dnode_checked(reused, &mut io, &mut fresh_cache, &layout)
            .unwrap();
        assert_eq!(
            os3.update_dnode(file, stale_dnode, &mut io, &mut fresh_cache, &layout),
            Err(ObjSetError::StaleGeneration {
                id: file.id,
                expected: file.generation,
                found: reused.generation,
            })
        );
        {
            let mut ctx = CowCtx::new(
                &layout,
                Txg::new(3),
                true,
                &mut io,
                &mut fresh_cache,
                &mut alloc,
            );
            assert_eq!(
                os3.free_object(file, &mut ctx),
                Err(ObjSetError::StaleGeneration {
                    id: file.id,
                    expected: file.generation,
                    found: reused.generation,
                })
            );
        }

        // Changing object type on update_dnode is rejected.
        let mut wrong_type = stale_dnode;
        wrong_type.obj_type = ObjectType::FileData;
        wrong_type.root_bp = BlkPtr::hole();
        assert_eq!(
            os3.update_dnode(reused, wrong_type, &mut io, &mut fresh_cache, &layout),
            Err(ObjSetError::ObjectTypeMismatch {
                id: reused.id,
                expected: ObjectType::Symlink,
                found: ObjectType::FileData,
            })
        );

        // Generation overflow is rejected without wrapping.
        os3.pending_next_generation = u64::MAX;
        assert_eq!(
            os3.alloc_object(
                ObjectType::FileData,
                0o600,
                0,
                0,
                30,
                &mut io,
                &mut fresh_cache,
                &layout
            ),
            Err(ObjSetError::GenerationOverflow)
        );
    }

    #[test]
    fn free_object_returns_exact_data_and_indirect_blkptrs() {
        let layout = make_layout(512);
        let mut io = MemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(64).unwrap();
        let mut alloc = BumpAlloc::new(&layout);
        let mut os = ObjSet::empty();

        let h = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                0,
                0,
                1,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();

        let mut expected_ptrs: BTreeMap<BlockId, BlkPtr> = BTreeMap::new();
        let mut ctx = CowCtx::new(&layout, Txg::new(1), true, &mut io, &mut cache, &mut alloc);
        let d0 = os
            .get_dnode_checked(h, ctx.io, ctx.cache, ctx.layout)
            .unwrap();

        // Write block 0 and block 64 to force a 3-level tree (root L2 -> L1s -> leaves).
        let b0 = pattern_block(0x11);
        let c1 = cow_write_block(&d0, 0, &b0, Some(BLOCK_SIZE as u64), &mut ctx).unwrap();
        let b64 = pattern_block(0x64);
        let c2 =
            cow_write_block(&c1.dnode, 64, &b64, Some(65 * BLOCK_SIZE as u64), &mut ctx).unwrap();
        assert_eq!(c2.dnode.nlevels, 3);

        // Live blocks = all allocated minus anything freed during growth.
        for bp in c1.allocated.iter().chain(c2.allocated.iter()) {
            expected_ptrs.insert(bp.offset_blocks, *bp);
        }
        for bp in c1.freed.iter().chain(c2.freed.iter()) {
            expected_ptrs.remove(&bp.offset_blocks);
        }

        os.update_dnode(h, c2.dnode, ctx.io, ctx.cache, ctx.layout)
            .unwrap();
        let _ = os.flush(&mut ctx).unwrap();

        // Free in TXG 2 and verify exact BlkPtr set returned.
        let mut ctx2 = CowCtx::new(&layout, Txg::new(2), true, &mut io, &mut cache, &mut alloc);
        let freed = os.free_object(h, &mut ctx2).unwrap();
        let freed_map: BTreeMap<BlockId, BlkPtr> =
            freed.into_iter().map(|bp| (bp.offset_blocks, bp)).collect();
        assert_eq!(freed_map, expected_ptrs);
        assert!(freed_map.len() >= 5); // 2 leaves + 2 L1 indirects + 1 L2 root

        let commit = os.flush(&mut ctx2).unwrap();
        assert_eq!(commit.root.object_count, 0);
        // With all objects freed, meta_dnode collapses cleanly back to a sparse hole.
        assert!(commit.root.meta_dnode.root_bp.is_hole());
        assert_eq!(commit.root.meta_dnode.nlevels, 1);
        assert_eq!(commit.root.meta_dnode.size, 0);
    }

    #[test]
    fn multi_block_meta_dnode_growth_and_collapse() {
        let layout = make_layout(512);
        let mut io = MemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(64).unwrap();
        let mut alloc = BumpAlloc::new(&layout);
        let mut os = ObjSet::empty();

        // Allocate 40 objects (> 2 full dnode blocks of 16 -> 3 blocks, nlevels = 2).
        let mut handles = Vec::new();
        for i in 0..40u64 {
            let h = os
                .alloc_object(
                    ObjectType::FileData,
                    0o644,
                    i as u32,
                    0,
                    i,
                    &mut io,
                    &mut cache,
                    &layout,
                )
                .unwrap();
            handles.push(h);
        }

        let commit1 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), true, &mut io, &mut cache, &mut alloc);
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(commit1.root.object_count, 40);
        assert_eq!(commit1.root.meta_dnode.nlevels, 2);
        assert_eq!(commit1.root.meta_dnode.size, 3 * BLOCK_SIZE as u64);

        // Reopen and verify every single object survived round-trip.
        let mut os2 = ObjSet::open(&commit1.root_bp, &mut io, &mut cache, &layout).unwrap();
        for (i, &h) in handles.iter().enumerate() {
            let d = os2
                .get_dnode_checked(h, &mut io, &mut cache, &layout)
                .unwrap();
            assert_eq!(d.uid, i as u32);
        }

        // Free objects in blocks 1 and 2 (ObjectIds 16..=40), leaving only block 0 live.
        let commit2 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(2), true, &mut io, &mut cache, &mut alloc);
            for &h in &handles[15..] {
                os2.free_object(h, &mut ctx).unwrap();
            }
            os2.flush(&mut ctx).unwrap()
        };
        assert_eq!(commit2.root.object_count, 15);
        assert_eq!(commit2.root.meta_dnode.nlevels, 1);
        assert_eq!(commit2.root.meta_dnode.size, BLOCK_SIZE as u64);
        assert!(!commit2.freed.is_empty());

        // Compare logical digest against a brand-new ObjSet that only allocated 1..=15.
        let mut os_ref = ObjSet::empty();
        for i in 0..15u64 {
            os_ref
                .alloc_object(
                    ObjectType::FileData,
                    0o644,
                    i as u32,
                    0,
                    i,
                    &mut io,
                    &mut cache,
                    &layout,
                )
                .unwrap();
        }
        let commit_ref = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), true, &mut io, &mut cache, &mut alloc);
            os_ref.flush(&mut ctx).unwrap()
        };
        // Different physical layout & TXG & generation counters, SAME logical digest!
        assert_ne!(
            commit2.root_bp.offset_blocks,
            commit_ref.root_bp.offset_blocks
        );
        assert_eq!(
            commit2.root_bp.logical_blake3,
            commit_ref.root_bp.logical_blake3
        );
    }

    #[test]
    fn flush_failure_forwards_allocated_blocks_and_preserves_committed_root() {
        let layout = make_layout(128);
        let mut io = MemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(16).unwrap();
        let mut alloc = BumpAlloc::new(&layout);
        let mut os = ObjSet::empty();

        // Commit TXG 1 cleanly.
        let h1 = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                1,
                1,
                1,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        let commit1 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), true, &mut io, &mut cache, &mut alloc);
            os.flush(&mut ctx).unwrap()
        };

        // Stage object 20 (block 1) so TXG 2 allocates meta-dnode leaf + indirect + root.
        os.pending_next_object_id = 20;
        let _h20 = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                20,
                20,
                2,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();

        // Fail the 2nd write during TXG 2 flush.
        io.fail_write_after = Some(io.writes + 1);
        let failure = {
            let mut ctx = CowCtx::new(&layout, Txg::new(2), true, &mut io, &mut cache, &mut alloc);
            os.flush(&mut ctx).unwrap_err()
        };
        assert_eq!(failure.error, ObjSetError::Io(BlockIoError::IoError));
        assert!(failure.allocated.len() >= 2);
        // Committed root must remain intact at TXG 1.
        assert_eq!(*os.root_bp(), commit1.root_bp);
        assert_eq!(os.root().object_count, 1);

        // Discard dirty and verify old root still opens cleanly.
        os.discard_dirty();
        assert!(!os.has_dirty());
        io.fail_write_after = None;
        let reopened = ObjSet::open(&commit1.root_bp, &mut io, &mut cache, &layout).unwrap();
        assert!(reopened
            .get_dnode_checked(h1, &mut io, &mut cache, &layout)
            .is_ok());

        // Also check OutOfDataRegion and LogicalDigestMismatch on open.
        let mut bad_bp = commit1.root_bp;
        bad_bp.offset_blocks = BlockId::new(1);
        assert_eq!(
            ObjSet::open(&bad_bp, &mut io, &mut cache, &layout).unwrap_err(),
            ObjSetError::OutOfDataRegion(BlockId::new(1))
        );
        let mut bad_level = commit1.root_bp;
        bad_level.level = 1;
        assert_eq!(
            ObjSet::open(&bad_level, &mut io, &mut cache, &layout).unwrap_err(),
            ObjSetError::UnexpectedRootLevel {
                expected: 0,
                found: 1
            }
        );
        let mut bad_type = commit1.root_bp;
        bad_type.obj_type = ObjectType::FileData.as_u8();
        assert_eq!(
            ObjSet::open(&bad_type, &mut io, &mut cache, &layout).unwrap_err(),
            ObjSetError::UnexpectedRootObjectType {
                expected: ObjectType::ObjSetRoot,
                found: ObjectType::FileData.as_u8(),
            }
        );

        // Wrong logical_blake3 with valid phys_blake3 (uncompressed test block).
        let mut raw_root = ObjSetRoot::empty().to_bytes().unwrap();
        let block_id = alloc.alloc_block().unwrap();
        io.write_blocks(block_id, &raw_root).unwrap();
        let phys_digest = crate::codec::phys_blake3_128(&raw_root);
        let bad_logical_bp = BlkPtr {
            offset_blocks: block_id,
            birth_txg: Txg::new(5),
            phys_len_sectors: 8,
            compression: Compression::None,
            level: 0,
            obj_type: ObjectType::ObjSetRoot.as_u8(),
            phys_blake3: phys_digest,
            logical_blake3: [0xAB; 16],
        };
        assert_eq!(
            ObjSet::open(&bad_logical_bp, &mut io, &mut cache, &layout).unwrap_err(),
            ObjSetError::LogicalDigestMismatch
        );
        raw_root.fill(0);
    }

    #[test]
    fn meta_dnode_logical_digest_ignores_child_generation_and_used_blocks() {
        let layout = make_layout(128);
        let mut io = MemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(16).unwrap();
        let mut alloc = BumpAlloc::new(&layout);

        let mut os_a = ObjSet::empty();
        let ha = os_a
            .alloc_object(
                ObjectType::FileData,
                0o644,
                0,
                0,
                1,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        let ca = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), false, &mut io, &mut cache, &mut alloc);
            os_a.flush(&mut ctx).unwrap()
        };

        // Allocate and free one dummy object before allocating the identical object in os_b
        // so generation is strictly larger (2 vs 1), while logical state is identical.
        let mut os_b = ObjSet::empty();
        let tmp = os_b
            .alloc_object(
                ObjectType::FileData,
                0o644,
                0,
                0,
                1,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        let cb = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), false, &mut io, &mut cache, &mut alloc);
            os_b.free_object(tmp, &mut ctx).unwrap();
            let hb = os_b
                .alloc_object(
                    ObjectType::FileData,
                    0o644,
                    0,
                    0,
                    1,
                    ctx.io,
                    ctx.cache,
                    ctx.layout,
                )
                .unwrap();
            assert_eq!(hb.id, ha.id);
            assert_ne!(hb.generation, ha.generation);
            os_b.flush(&mut ctx).unwrap()
        };

        assert_ne!(ca.root_bp.phys_blake3, cb.root_bp.phys_blake3);
        assert_eq!(ca.root_bp.logical_blake3, cb.root_bp.logical_blake3);
        assert_eq!(
            ca.root.meta_dnode.root_bp.logical_blake3,
            cb.root.meta_dnode.root_bp.logical_blake3
        );
    }

    #[test]
    fn multi_level_meta_dnode_nlevels_3_and_object_id_overflow() {
        let layout = make_layout(256);
        let mut io = MemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(32).unwrap();
        let mut alloc = BumpAlloc::new(&layout);
        let mut os = ObjSet::empty();

        // Object 1 lives in block 0; object 1024 lives in block 64 (forces nlevels = 3).
        let h1 = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                1,
                0,
                1,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        os.pending_next_object_id = 64 * DNODES_PER_BLOCK as u64;
        let h1024 = os
            .alloc_object(
                ObjectType::Directory,
                0o755,
                2,
                0,
                2,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!(h1024.id, ObjectId::new(1024));

        let commit1 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), true, &mut io, &mut cache, &mut alloc);
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(commit1.root.meta_dnode.nlevels, 3);
        assert_eq!(commit1.root.meta_dnode.size, 65 * BLOCK_SIZE as u64);

        // Reading a hole slot between block 0 and block 64 returns None cleanly.
        assert_eq!(
            os.read_dnode(ObjectId::new(500), &mut io, &mut cache, &layout)
                .unwrap(),
            None
        );
        assert_eq!(
            os.get_dnode_checked(h1024, &mut io, &mut cache, &layout)
                .unwrap()
                .obj_type,
            ObjectType::Directory
        );

        // Freeing object 1024 collapses meta_dnode from nlevels 3 -> 1 and shrinks size -> 4096.
        let commit2 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(2), true, &mut io, &mut cache, &mut alloc);
            os.free_object(h1024, &mut ctx).unwrap();
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(commit2.root.meta_dnode.nlevels, 1);
        assert_eq!(commit2.root.meta_dnode.size, BLOCK_SIZE as u64);
        assert!(os
            .get_dnode_checked(h1, &mut io, &mut cache, &layout)
            .is_ok());

        // ObjectIdOverflow rejected cleanly when exhausted.
        os.pending_next_object_id = MAX_OBJECT_COUNT;
        os.free_ids.clear();
        os.free_scan_done = true;
        assert_eq!(
            os.alloc_object(
                ObjectType::FileData,
                0o644,
                0,
                0,
                3,
                &mut io,
                &mut cache,
                &layout
            ),
            Err(ObjSetError::ObjectIdOverflow)
        );
    }

    #[test]
    fn emptied_objset_reuses_slot_one_after_flush_reopen_and_at_max_object_id() {
        let layout = make_layout(256);
        let mut io = MemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(32).unwrap();
        let mut alloc = BumpAlloc::new(&layout);
        let mut os = ObjSet::empty();

        // Allocate objects 1 and 2, flush, then free both and flush to empty.
        let h1 = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                1,
                0,
                1,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        let h2 = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                2,
                0,
                2,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        let c1 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), false, &mut io, &mut cache, &mut alloc);
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(c1.root.object_count, 2);

        let c_empty = {
            let mut ctx = CowCtx::new(&layout, Txg::new(2), false, &mut io, &mut cache, &mut alloc);
            os.free_object(h1, &mut ctx).unwrap();
            os.free_object(h2, &mut ctx).unwrap();
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(c_empty.root.object_count, 0);
        assert!(c_empty.root.meta_dnode.root_bp.is_hole());
        assert_eq!(c_empty.root.next_object_id, 1);
        assert!(c_empty.root.next_generation > h2.generation);

        // Reopen, allocate, verify slot 1 is reused with a strictly newer generation.
        let mut reopened = ObjSet::open(&c_empty.root_bp, &mut io, &mut cache, &layout).unwrap();
        let h_new = reopened
            .alloc_object(
                ObjectType::Directory,
                0o755,
                0,
                0,
                3,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!(h_new.id, ObjectId::new(1));
        assert!(h_new.generation > h2.generation);

        // discard_dirty on an emptied root must still allow reusing slot 1.
        reopened.discard_dirty();
        let h_after_discard = reopened
            .alloc_object(
                ObjectType::FileData,
                0o600,
                0,
                0,
                4,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!(h_after_discard.id, ObjectId::new(1));
        assert!(h_after_discard.generation > h2.generation);

        // Open a legacy/synthetic empty root whose next_object_id == MAX_OBJECT_COUNT
        // and meta_dnode.root_bp is a hole: free_scan_done must stay false so slot 1
        // is recovered without hitting ObjectIdOverflow.
        let mut max_root = ObjSetRoot::empty();
        max_root.next_object_id = MAX_OBJECT_COUNT;
        max_root.next_generation = 42;
        let max_bytes = max_root.to_bytes().unwrap();
        let max_block = alloc.alloc_block().unwrap();
        io.write_blocks(max_block, &max_bytes).unwrap();
        let max_bp = BlkPtr {
            offset_blocks: max_block,
            birth_txg: Txg::new(5),
            phys_len_sectors: 8,
            compression: Compression::None,
            level: 0,
            obj_type: ObjectType::ObjSetRoot.as_u8(),
            phys_blake3: crate::codec::phys_blake3_128(&max_bytes),
            logical_blake3: max_root.logical_blake3().unwrap(),
        };

        let mut os_max = ObjSet::open(&max_bp, &mut io, &mut cache, &layout).unwrap();
        let h_recovered = os_max
            .alloc_object(
                ObjectType::FileData,
                0o644,
                0,
                0,
                5,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!(h_recovered.id, ObjectId::new(1));
        assert_eq!(h_recovered.generation, 42);
    }

    #[test]
    fn height_collapse_commit_allocated_and_freed_are_disjoint() {
        fn assert_disjoint(commit: &ObjSetCommit) {
            let alloc_ids: BTreeSet<BlockId> =
                commit.allocated.iter().map(|bp| bp.offset_blocks).collect();
            let freed_ids: BTreeSet<BlockId> =
                commit.freed.iter().map(|bp| bp.offset_blocks).collect();
            let overlap: Vec<BlockId> = alloc_ids.intersection(&freed_ids).copied().collect();
            assert!(
                overlap.is_empty(),
                "expected allocated and freed to be disjoint, found overlap: {overlap:?}"
            );
        }

        let layout = make_layout(512);
        let mut io = MemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(64).unwrap();
        let mut alloc = BumpAlloc::new(&layout);
        let mut os = ObjSet::empty();

        // Build nlevels = 2 (object 1 in block 0, object 16 in block 1).
        let h1 = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                1,
                0,
                1,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        os.pending_next_object_id = DNODES_PER_BLOCK as u64;
        let h16 = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                16,
                0,
                2,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        let c1 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), false, &mut io, &mut cache, &mut alloc);
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(c1.root.meta_dnode.nlevels, 2);
        assert_disjoint(&c1);

        // Collapse 2 -> 1 while ALSO modifying block 0 in the same flush.
        let c2 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(2), false, &mut io, &mut cache, &mut alloc);
            let mut d1 = os
                .get_dnode_checked(h1, ctx.io, ctx.cache, ctx.layout)
                .unwrap();
            d1.uid = 99;
            os.update_dnode(h1, d1, ctx.io, ctx.cache, ctx.layout)
                .unwrap();
            os.free_object(h16, &mut ctx).unwrap();
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(c2.root.meta_dnode.nlevels, 1);
        assert_eq!(c2.root.meta_dnode.size, BLOCK_SIZE as u64);
        assert_disjoint(&c2);

        // Grow to nlevels = 3 (object 1 in block 0, object 16 in block 1, object 1024 in block 64).
        os.free_ids.clear();
        os.free_scan_done = true;
        os.pending_next_object_id = DNODES_PER_BLOCK as u64;
        let h16b = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                16,
                0,
                3,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!(h16b.id, ObjectId::new(16));
        os.free_ids.clear();
        os.free_scan_done = true;
        os.pending_next_object_id = 64 * DNODES_PER_BLOCK as u64;
        let h1024 = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                1024,
                0,
                4,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!(h1024.id, ObjectId::new(1024));
        let c3 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(3), false, &mut io, &mut cache, &mut alloc);
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(c3.root.meta_dnode.nlevels, 3);
        assert_disjoint(&c3);

        // Collapse 3 -> 2 while modifying block 0 in the same flush.
        let c4 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(4), false, &mut io, &mut cache, &mut alloc);
            let mut d1 = os
                .get_dnode_checked(h1, ctx.io, ctx.cache, ctx.layout)
                .unwrap();
            d1.uid = 100;
            os.update_dnode(h1, d1, ctx.io, ctx.cache, ctx.layout)
                .unwrap();
            os.free_object(h1024, &mut ctx).unwrap();
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(c4.root.meta_dnode.nlevels, 2);
        assert_eq!(c4.root.meta_dnode.size, 2 * BLOCK_SIZE as u64);
        assert_disjoint(&c4);

        // Grow back to 3 and collapse 3 -> 1 directly while modifying block 0.
        os.free_ids.clear();
        os.free_scan_done = true;
        os.pending_next_object_id = 64 * DNODES_PER_BLOCK as u64;
        let h1024b = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                1024,
                0,
                5,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!(h1024b.id, ObjectId::new(1024));
        let c5 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(5), false, &mut io, &mut cache, &mut alloc);
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(c5.root.meta_dnode.nlevels, 3);
        let c6 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(6), false, &mut io, &mut cache, &mut alloc);
            let mut d1 = os
                .get_dnode_checked(h1, ctx.io, ctx.cache, ctx.layout)
                .unwrap();
            d1.uid = 101;
            os.update_dnode(h1, d1, ctx.io, ctx.cache, ctx.layout)
                .unwrap();
            os.free_object(h16b, &mut ctx).unwrap();
            os.free_object(h1024b, &mut ctx).unwrap();
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(c6.root.meta_dnode.nlevels, 1);
        assert_eq!(c6.root.meta_dnode.size, BLOCK_SIZE as u64);
        assert_disjoint(&c6);

        // Collapse 3 -> hole (all objects freed in a single flush).
        os.free_ids.clear();
        os.free_scan_done = true;
        os.pending_next_object_id = 64 * DNODES_PER_BLOCK as u64;
        let h1024c = os
            .alloc_object(
                ObjectType::FileData,
                0o644,
                1024,
                0,
                6,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!(h1024c.id, ObjectId::new(1024));
        let c7 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(7), false, &mut io, &mut cache, &mut alloc);
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(c7.root.meta_dnode.nlevels, 3);
        let c8 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(8), false, &mut io, &mut cache, &mut alloc);
            os.free_object(h1, &mut ctx).unwrap();
            os.free_object(h1024c, &mut ctx).unwrap();
            os.flush(&mut ctx).unwrap()
        };
        assert!(c8.root.meta_dnode.root_bp.is_hole());
        assert_eq!(c8.root.meta_dnode.size, 0);
        assert_eq!(c8.root.next_object_id, 1);
        assert_disjoint(&c8);
    }

    #[test]
    fn error_display_smoke() {
        let errs = [
            ObjSetError::InvalidMagic(*b"XXXXXXXX"),
            ObjSetError::UnsupportedVersion(9),
            ObjSetError::InvalidFlags(3),
            ObjSetError::NonZeroReservedBytes,
            ObjSetError::ChecksumMismatch,
            ObjSetError::LogicalDigestMismatch,
            ObjSetError::InvalidNextObjectId(0),
            ObjSetError::InvalidNextGeneration(0),
            ObjSetError::InvalidMetaDnodeType(ObjectType::FileData),
            ObjSetError::NonCanonicalMetaDnodeRoot { nlevels: 2 },
            ObjSetError::MetaDnodeSizeOutOfRange(1),
            ObjSetError::MetaDnodeReserved,
            ObjSetError::InvalidObjectType(ObjectType::None),
            ObjSetError::ObjectNotFound(ObjectId::new(7)),
            ObjSetError::StaleGeneration {
                id: ObjectId::new(2),
                expected: 1,
                found: 3,
            },
            ObjSetError::ObjectTypeMismatch {
                id: ObjectId::new(2),
                expected: ObjectType::FileData,
                found: ObjectType::Directory,
            },
            ObjSetError::RootDirNotDirectory(ObjectId::new(3)),
            ObjSetError::ObjectIdOverflow,
            ObjSetError::GenerationOverflow,
            ObjSetError::ObjectCountOverflow,
            ObjSetError::ObjectCountUnderflow,
            ObjSetError::UnexpectedRootLevel {
                expected: 0,
                found: 1,
            },
            ObjSetError::UnexpectedRootObjectType {
                expected: ObjectType::ObjSetRoot,
                found: 2,
            },
            ObjSetError::OutOfDataRegion(BlockId::new(1)),
            ObjSetError::BirthTxgRegression {
                existing: Txg::new(5),
                curr_txg: Txg::new(4),
            },
            ObjSetError::ChildBirthTxgAfterParent {
                parent: Txg::new(4),
                child: Txg::new(5),
            },
            ObjSetError::NoSpace,
            ObjSetError::InvalidAllocation(BlockId::HOLE),
        ];
        for e in errs {
            assert!(!alloc::format!("{e}").is_empty());
        }
        let f = ObjSetFailure {
            error: ObjSetError::NoSpace,
            allocated: vec![BlkPtr::hole()],
        };
        assert!(alloc::format!("{f}").contains("1 block(s)"));
    }

    #[test]
    fn unlinked_count_follows_nlink_and_finds_objects_after_reopen() {
        let layout = make_layout(128);
        let mut io = MemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(16).unwrap();
        let mut alloc = BumpAlloc::new(&layout);
        let mut os = ObjSet::empty();
        let set_nlink = |os: &mut ObjSet, h, nlink, io: &mut MemIo, cache: &mut BlockCache| {
            let mut dnode = os.get_dnode_checked(h, io, cache, &layout).unwrap();
            dnode.nlink = nlink;
            os.update_dnode(h, dnode, io, cache, &layout).unwrap();
            os.unlinked_count()
        };
        // More than two blocks of dnodes.
        let handles: Vec<ObjHandle> = (0..40)
            .map(|i| {
                let ty = ObjectType::FileData;
                os.alloc_object(ty, 0o100_644, 0, 0, i, &mut io, &mut cache, &layout)
                    .unwrap()
            })
            .collect();
        for (h, nlink, count) in [(3, 0, 1), (3, 0, 1), (37, 0, 2), (3, 2, 1), (20, 0, 2)] {
            let got = set_nlink(&mut os, handles[h], nlink, &mut io, &mut cache);
            assert_eq!(got, count);
        }
        let found = os.find_unlinked(&mut io, &mut cache, &layout).unwrap();
        assert_eq!(found, [handles[20], handles[37]]);

        let mut ctx = CowCtx::new(&layout, Txg::new(1), false, &mut io, &mut cache, &mut alloc);
        let commit = os.flush(&mut ctx).unwrap();
        assert_eq!(commit.root.unlinked_count, 2);
        let mut os = ObjSet::open(&commit.root_bp, &mut io, &mut cache, &layout).unwrap();
        // Staged changes count as well as committed ones.
        set_nlink(&mut os, handles[39], 0, &mut io, &mut cache);
        let mut ctx = CowCtx::new(&layout, Txg::new(2), false, &mut io, &mut cache, &mut alloc);
        os.free_object(handles[20], &mut ctx).unwrap();
        assert_eq!(os.unlinked_count(), 2);
        let found = os.find_unlinked(&mut io, &mut cache, &layout).unwrap();
        assert_eq!(found, [handles[37], handles[39]]);
        os.discard_dirty();
        assert_eq!(os.unlinked_count(), 2);
    }

    #[test]
    fn alloc_object_at_validates_and_reuses_exact_slot() {
        let layout = make_layout(128);
        let mut io = MemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(16).unwrap();
        let mut alloc = BumpAlloc::new(&layout);
        let mut os = ObjSet::empty();

        // Allocate h1, h2, h3 -> free h1 so slot 1 is a hole below next_object_id.
        let h1 = os
            .alloc_object(
                ObjectType::FileData,
                0o100_644,
                0,
                0,
                1,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        let h2 = os
            .alloc_object(
                ObjectType::FileData,
                0o100_644,
                0,
                0,
                2,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        let h3 = os
            .alloc_object(
                ObjectType::FileData,
                0o100_644,
                0,
                0,
                3,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!((h1.id.get(), h2.id.get(), h3.id.get()), (1, 2, 3));
        {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), false, &mut io, &mut cache, &mut alloc);
            os.free_object(h1, &mut ctx).unwrap();
        }
        // Flush and reopen so free_ids starts empty and free_scan_done is false.
        let commit = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), false, &mut io, &mut cache, &mut alloc);
            os.flush(&mut ctx).unwrap()
        };
        let mut reopened = ObjSet::open(&commit.root_bp, &mut io, &mut cache, &layout).unwrap();
        let expected_gen = reopened.root().next_generation;

        // Reserved meta-dnode slot rejected.
        assert_eq!(
            reopened.alloc_object_at(
                ObjHandle::new(ObjectId::META_DNODE, expected_gen),
                ObjectType::FileData,
                0o100_644,
                0,
                0,
                10,
                &mut io,
                &mut cache,
                &layout,
            ),
            Err(ObjSetError::MetaDnodeReserved)
        );
        // Occupied slot rejected.
        assert!(matches!(
            reopened.alloc_object_at(
                ObjHandle::new(h2.id, expected_gen),
                ObjectType::FileData,
                0o100_644,
                0,
                0,
                10,
                &mut io,
                &mut cache,
                &layout,
            ),
            Err(ObjSetError::StaleGeneration { id, .. }) if id == h2.id
        ));
        // Wrong generation rejected.
        assert!(matches!(
            reopened.alloc_object_at(
                ObjHandle::new(h1.id, expected_gen + 1),
                ObjectType::FileData,
                0o100_644,
                0,
                0,
                10,
                &mut io,
                &mut cache,
                &layout,
            ),
            Err(ObjSetError::StaleGeneration { id, .. }) if id == h1.id
        ));
        // Out-of-range ID (> next_object_id) rejected.
        assert_eq!(
            reopened.alloc_object_at(
                ObjHandle::new(ObjectId::new(99), expected_gen),
                ObjectType::FileData,
                0o100_644,
                0,
                0,
                10,
                &mut io,
                &mut cache,
                &layout,
            ),
            Err(ObjSetError::ObjectIdOverflow)
        );

        // Exact reuse of freed low slot succeeds and removes it from free_ids so
        // a subsequent alloc_object cannot hand out the same slot.
        let reused = reopened
            .alloc_object_at(
                ObjHandle::new(h1.id, expected_gen),
                ObjectType::FileData,
                0o100_644,
                0,
                0,
                11,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!(reused, ObjHandle::new(h1.id, expected_gen));

        // Tail extension at pending_next_object_id also succeeds.
        let tail_id = ObjectId::new(reopened.root().next_object_id);
        let tail = reopened
            .alloc_object_at(
                ObjHandle::new(tail_id, expected_gen + 1),
                ObjectType::FileData,
                0o100_644,
                0,
                0,
                12,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_eq!(tail.id, tail_id);

        // Subsequent normal alloc_object must NOT return h1.id or tail_id.
        let next = reopened
            .alloc_object(
                ObjectType::FileData,
                0o100_644,
                0,
                0,
                13,
                &mut io,
                &mut cache,
                &layout,
            )
            .unwrap();
        assert_ne!(next.id, h1.id);
        assert_ne!(next.id, tail_id);
    }
}
