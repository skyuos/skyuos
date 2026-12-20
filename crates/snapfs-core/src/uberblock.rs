//! Pool region layout, 4096-byte uberblock ring codec, and recovery scanner
//! (`docs/skyuos-design.md` §§6.1, 6.2, 6.4).

use core::fmt;

use crate::blkptr::{BlkPtr, BlkPtrError, BLKPTR_LEN};
use crate::block_io::BlockIo;
use crate::types::{BlockId, BlockIoError, Txg, BLOCK_SIZE};

/// Number of 4 KiB slots in each uberblock ring (primary and mirror).
pub const UBERBLOCK_RING_SLOTS: u64 = 32;

/// Default intent log length in 4 KiB blocks (8 MiB).
pub const DEFAULT_LOG_BLOCKS: u64 = 2048;

/// Minimum allowed intent log length in 4 KiB blocks (supports tiny-ring wrap fixtures).
pub const MIN_LOG_BLOCKS: u64 = 4;

/// Minimum allowed CoW data region length in 4 KiB blocks.
pub const MIN_DATA_BLOCKS: u64 = 64;

/// Magic header bytes identifying a SnapFS uberblock.
pub const UBERBLOCK_MAGIC: [u8; 8] = *b"SKYUUB01";

/// On-disk uberblock format version.
pub const UBERBLOCK_VERSION: u32 = 1;

/// Maximum number of durable user snapshots recorded in an uberblock.
pub const MAX_SNAPSHOTS: usize = 16;

/// Encoded byte length of a single [`SnapshotSlot`].
pub const SNAPSHOT_SLOT_LEN: usize = 192;

/// Maximum UTF-8 byte length of a snapshot name inside a [`SnapshotSlot`].
pub const SNAPSHOT_NAME_MAX: usize = 40;

/// Byte offset of the trailing BLAKE3-256 checksum in an encoded uberblock.
pub const UBERBLOCK_CHECKSUM_OFFSET: usize = 4064;

/// Length in bytes of the trailing BLAKE3-256 uberblock checksum.
pub const UBERBLOCK_CHECKSUM_LEN: usize = 32;

const SLOT_SNAP_ID_RANGE: core::ops::Range<usize> = 0..8;
const SLOT_TXG_RANGE: core::ops::Range<usize> = 8..16;
const SLOT_NAME_LEN_RANGE: core::ops::Range<usize> = 16..18;
const SLOT_RESERVED_RANGE: core::ops::Range<usize> = 18..24;
const SLOT_NAME_RANGE: core::ops::Range<usize> = 24..64;
const SLOT_ROOT_BP_RANGE: core::ops::Range<usize> = 64..128;
const SLOT_DEADLIST_BP_RANGE: core::ops::Range<usize> = 128..192;

const UB_MAGIC_RANGE: core::ops::Range<usize> = 0..8;
const UB_VERSION_RANGE: core::ops::Range<usize> = 8..12;
const UB_RESERVED0_RANGE: core::ops::Range<usize> = 12..16;
const UB_TXG_RANGE: core::ops::Range<usize> = 16..24;
const UB_TIMESTAMP_NS_RANGE: core::ops::Range<usize> = 24..32;
const UB_TOTAL_BLOCKS_RANGE: core::ops::Range<usize> = 32..40;
const UB_LOG_START_RANGE: core::ops::Range<usize> = 40..48;
const UB_LOG_NUM_RANGE: core::ops::Range<usize> = 48..56;
const UB_LOG_REPLAY_FROM_RANGE: core::ops::Range<usize> = 56..64;
const UB_LOG_HEAD_BLOCK_RANGE: core::ops::Range<usize> = 64..72;
const UB_LOG_KEY_RANGE: core::ops::Range<usize> = 72..104;
const UB_ROOT_BP_RANGE: core::ops::Range<usize> = 104..168;
const UB_ALLOC_TREE_BP_RANGE: core::ops::Range<usize> = 168..232;
const UB_SNAPSHOT_COUNT_RANGE: core::ops::Range<usize> = 232..236;
const UB_RESERVED1_RANGE: core::ops::Range<usize> = 236..240;
const UB_SNAPSHOTS_START: usize = 240;
const UB_SNAPSHOTS_END: usize = UB_SNAPSHOTS_START + MAX_SNAPSHOTS * SNAPSHOT_SLOT_LEN;
const UB_TAIL_RESERVED_RANGE: core::ops::Range<usize> = UB_SNAPSHOTS_END..UBERBLOCK_CHECKSUM_OFFSET;
const UB_CHECKSUM_RANGE: core::ops::Range<usize> = UBERBLOCK_CHECKSUM_OFFSET..BLOCK_SIZE;

/// Object type tags stored in `BlkPtr::obj_type` and dnode headers.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObjectType {
    /// Unused / free slot or sparse hole (`0`).
    #[default]
    None = 0,
    /// Object set meta-dnode holding the dnode array (`1`).
    MetaDnode = 1,
    /// Regular file data (`2`).
    FileData = 2,
    /// Directory object (`3`).
    Directory = 3,
    /// Symbolic link (`4`).
    Symlink = 4,
    /// Pool allocator free-extent tree (`5`).
    AllocTree = 5,
    /// Snapshot deadlist (`6`).
    Deadlist = 6,
    /// Object-set root block (`7`).
    ObjSetRoot = 7,
}

impl ObjectType {
    /// Converts a raw byte tag into an [`ObjectType`], returning `None` if unknown.
    #[inline]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::None),
            1 => Some(Self::MetaDnode),
            2 => Some(Self::FileData),
            3 => Some(Self::Directory),
            4 => Some(Self::Symlink),
            5 => Some(Self::AllocTree),
            6 => Some(Self::Deadlist),
            7 => Some(Self::ObjSetRoot),
            _ => None,
        }
    }

    /// Returns the raw on-disk byte tag for this object type.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Errors produced when validating, encoding, decoding, or scanning uberblocks
/// and pool layouts.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SnapshotError {
    /// Active snapshot slot had `snap_id == 0`.
    InvalidSnapId(u64),
    /// Active snapshot slot had `txg == 0`.
    InvalidTxg(Txg),
    /// Active snapshot slot had `name_len == 0` or `name_len > SNAPSHOT_NAME_MAX`.
    InvalidNameLen(u16),
    /// Trailing bytes `name[name_len..40]` were nonzero.
    NonZeroNamePadding,
    /// Snapshot name bytes were not valid UTF-8.
    InvalidUtf8,
    /// One or more reserved bytes (`[18..24]`) were nonzero.
    InvalidReservedBytes,
    /// Embedded `root_bp` or `deadlist_bp` failed [`BlkPtr`] validation.
    BlkPtr(BlkPtrError),
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSnapId(id) => write!(f, "invalid snapshot id: {id}"),
            Self::InvalidTxg(txg) => write!(f, "invalid snapshot txg: {}", txg.get()),
            Self::InvalidNameLen(len) => write!(f, "invalid snapshot name length: {len}"),
            Self::NonZeroNamePadding => f.write_str("nonzero trailing bytes in snapshot name"),
            Self::InvalidUtf8 => f.write_str("snapshot name is not valid UTF-8"),
            Self::InvalidReservedBytes => f.write_str("nonzero reserved bytes in SnapshotSlot"),
            Self::BlkPtr(err) => write!(f, "invalid BlkPtr in SnapshotSlot: {err}"),
        }
    }
}

/// Errors produced when validating, encoding, decoding, writing, or opening
/// an [`Uberblock`] or [`PoolLayout`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum UberblockError {
    /// `log_blocks` was smaller than [`MIN_LOG_BLOCKS`].
    InvalidLogBlocks(u64),
    /// `total_blocks` was too small to hold both rings, the intent log, and
    /// [`MIN_DATA_BLOCKS`] of data space.
    VolumeTooSmall { total_blocks: u64, min_blocks: u64 },
    /// Computing region boundaries overflowed `u64`.
    LayoutOverflow,
    /// Uberblock layout fields did not match the expected [`PoolLayout`].
    LayoutMismatch,
    /// Uberblock magic did not equal [`UBERBLOCK_MAGIC`].
    BadMagic([u8; 8]),
    /// Uberblock version did not equal [`UBERBLOCK_VERSION`].
    UnsupportedVersion(u32),
    /// Trailing BLAKE3-256 checksum did not match `bytes[0..4064]`.
    ChecksumMismatch,
    /// One or more reserved bytes (`[12..16]`, `[236..240]`, or `[3312..4064]`) were nonzero.
    InvalidReservedBytes,
    /// Uberblock TXG was `0`.
    InvalidTxg(Txg),
    /// `log_start_block` did not equal [`UBERBLOCK_RING_SLOTS`] (`32`).
    InvalidLogStartBlock(u64),
    /// `log_head_block` was not strictly less than `log_num_blocks`.
    InvalidLogHeadBlock { head: u64, log_blocks: u64 },
    /// `snapshot_count` exceeded [`MAX_SNAPSHOTS`].
    InvalidSnapshotCount(u32),
    /// An active snapshot slot failed validation.
    InvalidSnapshotSlot { index: usize, error: SnapshotError },
    /// Active snapshot slots were not strictly ascending by `txg`.
    SnapshotsNotSorted {
        index: usize,
        prev: Txg,
        current: Txg,
    },
    /// An active snapshot slot had `snap.txg > ub.txg`.
    SnapshotAfterUberblock {
        index: usize,
        snap_txg: Txg,
        ub_txg: Txg,
    },
    /// Two active snapshot slots shared the same `snap_id`.
    DuplicateSnapshotId { index: usize, snap_id: u64 },
    /// An inactive snapshot slot (`index >= snapshot_count`) was not all zeros.
    NonZeroUnusedSnapshotSlot(usize),
    /// Newest valid uberblock had a TXG strictly less than the requested `min_txg`.
    RewindRejected { found: Txg, min_txg: Txg },
    /// Non-hole embedded `BlkPtr` pointed outside `[data_start, data_end)`.
    BlkPtrOutOfDataRegion { block: BlockId },
    /// Non-hole embedded `BlkPtr` had a `birth_txg` exceeding its allowed upper bound.
    BlkPtrFutureBirthTxg { birth_txg: Txg, max_txg: Txg },
    /// Embedded `root_bp` or `alloc_tree_bp` failed [`BlkPtr`] validation.
    BlkPtr(BlkPtrError),
    /// Underlying [`BlockIo`] operation failed.
    Io(BlockIoError),
}

impl fmt::Display for UberblockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLogBlocks(n) => {
                write!(f, "log_blocks {n} is below minimum {MIN_LOG_BLOCKS}")
            }
            Self::VolumeTooSmall {
                total_blocks,
                min_blocks,
            } => write!(
                f,
                "volume too small: {total_blocks} blocks (minimum {min_blocks})"
            ),
            Self::LayoutOverflow => f.write_str("pool layout calculation overflowed u64"),
            Self::LayoutMismatch => f.write_str("uberblock layout does not match pool layout"),
            Self::BadMagic(magic) => write!(f, "bad uberblock magic: {magic:?}"),
            Self::UnsupportedVersion(ver) => write!(f, "unsupported uberblock version: {ver}"),
            Self::ChecksumMismatch => f.write_str("uberblock BLAKE3-256 checksum mismatch"),
            Self::InvalidReservedBytes => f.write_str("nonzero reserved bytes in uberblock"),
            Self::InvalidTxg(txg) => write!(f, "invalid uberblock txg: {}", txg.get()),
            Self::InvalidLogStartBlock(start) => {
                write!(
                    f,
                    "invalid log_start_block {start} (expected {UBERBLOCK_RING_SLOTS})"
                )
            }
            Self::InvalidLogHeadBlock { head, log_blocks } => {
                write!(
                    f,
                    "log_head_block {head} out of range for log_num_blocks {log_blocks}"
                )
            }
            Self::InvalidSnapshotCount(count) => {
                write!(f, "snapshot_count {count} exceeds maximum {MAX_SNAPSHOTS}")
            }
            Self::InvalidSnapshotSlot { index, error } => {
                write!(f, "invalid snapshot slot {index}: {error}")
            }
            Self::SnapshotsNotSorted {
                index,
                prev,
                current,
            } => write!(
                f,
                "snapshot slot {index} txg {} not strictly greater than previous {}",
                current.get(),
                prev.get()
            ),
            Self::SnapshotAfterUberblock {
                index,
                snap_txg,
                ub_txg,
            } => write!(
                f,
                "snapshot slot {index} txg {} exceeds uberblock txg {}",
                snap_txg.get(),
                ub_txg.get()
            ),
            Self::DuplicateSnapshotId { index, snap_id } => {
                write!(f, "duplicate snapshot id {snap_id} at slot {index}")
            }
            Self::NonZeroUnusedSnapshotSlot(index) => {
                write!(f, "unused snapshot slot {index} is not all zeros")
            }
            Self::RewindRejected { found, min_txg } => write!(
                f,
                "uberblock rewind rejected: found txg {}, required >= {}",
                found.get(),
                min_txg.get()
            ),
            Self::BlkPtrOutOfDataRegion { block } => write!(
                f,
                "embedded BlkPtr offset {} is outside data region",
                block.get()
            ),
            Self::BlkPtrFutureBirthTxg { birth_txg, max_txg } => write!(
                f,
                "embedded BlkPtr birth_txg {} exceeds bound {}",
                birth_txg.get(),
                max_txg.get()
            ),
            Self::BlkPtr(err) => write!(f, "invalid BlkPtr in uberblock: {err}"),
            Self::Io(err) => write!(f, "uberblock block I/O error: {err}"),
        }
    }
}

impl From<BlockIoError> for UberblockError {
    #[inline]
    fn from(err: BlockIoError) -> Self {
        Self::Io(err)
    }
}

/// Physical 4 KiB block-region layout for a single-device SnapFS volume.
///
/// Regions are contiguous and non-overlapping:
/// - Primary uberblock ring: `[0, 32)`
/// - Circular intent log: `[32, 32 + log_blocks)`
/// - CoW data region: `[32 + log_blocks, total_blocks - 32)`
/// - Mirror uberblock ring: `[total_blocks - 32, total_blocks)`
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PoolLayout {
    total_blocks: u64,
    log_blocks: u64,
}

impl PoolLayout {
    /// Validates and constructs a [`PoolLayout`] for a volume of `total_blocks`
    /// with an intent log of `log_blocks`.
    ///
    /// `log_blocks` is configurable so tiny-ring wrap fixtures (e.g. 8 blocks)
    /// can reuse the exact same layout and recovery logic as production 8 MiB
    /// ([`DEFAULT_LOG_BLOCKS`]) logs.
    pub const fn new(total_blocks: u64, log_blocks: u64) -> Result<Self, UberblockError> {
        if log_blocks < MIN_LOG_BLOCKS {
            return Err(UberblockError::InvalidLogBlocks(log_blocks));
        }
        let rings = UBERBLOCK_RING_SLOTS * 2;
        let with_log = match rings.checked_add(log_blocks) {
            Some(v) => v,
            None => return Err(UberblockError::LayoutOverflow),
        };
        let min_blocks = match with_log.checked_add(MIN_DATA_BLOCKS) {
            Some(v) => v,
            None => return Err(UberblockError::LayoutOverflow),
        };
        if total_blocks < min_blocks {
            return Err(UberblockError::VolumeTooSmall {
                total_blocks,
                min_blocks,
            });
        }
        Ok(Self {
            total_blocks,
            log_blocks,
        })
    }

    /// Total volume capacity in 4 KiB blocks.
    #[inline]
    pub const fn total_blocks(self) -> u64 {
        self.total_blocks
    }

    /// Intent log length in 4 KiB blocks.
    #[inline]
    pub const fn log_blocks(self) -> u64 {
        self.log_blocks
    }

    /// Starting block of the primary uberblock ring (`0`).
    #[inline]
    pub const fn primary_ub_start(self) -> BlockId {
        BlockId::new(0)
    }

    /// Starting block of the mirror uberblock ring (`total_blocks - 32`).
    #[inline]
    pub const fn mirror_ub_start(self) -> BlockId {
        BlockId::new(self.total_blocks - UBERBLOCK_RING_SLOTS)
    }

    /// Primary uberblock ring block holding `txg` (`txg % 32`).
    #[inline]
    pub const fn primary_ub_block(self, txg: Txg) -> BlockId {
        BlockId::new(txg.get() % UBERBLOCK_RING_SLOTS)
    }

    /// Mirror uberblock ring block holding `txg` (`total_blocks - 32 + txg % 32`).
    #[inline]
    pub const fn mirror_ub_block(self, txg: Txg) -> BlockId {
        BlockId::new(self.mirror_ub_start().get() + (txg.get() % UBERBLOCK_RING_SLOTS))
    }

    /// Inclusive start block of the circular intent log (`32`).
    #[inline]
    pub const fn log_start(self) -> BlockId {
        BlockId::new(UBERBLOCK_RING_SLOTS)
    }

    /// Exclusive end block of the circular intent log (`32 + log_blocks`).
    #[inline]
    pub const fn log_end(self) -> BlockId {
        BlockId::new(UBERBLOCK_RING_SLOTS + self.log_blocks)
    }

    /// Inclusive start block of the CoW data region (`32 + log_blocks`).
    #[inline]
    pub const fn data_start(self) -> BlockId {
        self.log_end()
    }

    /// Exclusive end block of the CoW data region (`total_blocks - 32`).
    #[inline]
    pub const fn data_end(self) -> BlockId {
        self.mirror_ub_start()
    }

    /// Number of 4 KiB blocks in the CoW data region.
    #[inline]
    pub const fn data_blocks(self) -> u64 {
        self.data_end().get() - self.data_start().get()
    }

    /// Returns `true` if `block` falls within `[data_start(), data_end())`.
    #[inline]
    pub const fn is_data_block(self, block: BlockId) -> bool {
        let b = block.get();
        b >= self.data_start().get() && b < self.data_end().get()
    }
}

/// 192-byte durable snapshot entry embedded in an [`Uberblock`].
///
/// Inactive slots MUST be all zeros on disk.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SnapshotSlot {
    /// Nonzero unique snapshot identifier (`>= 1` when active).
    pub snap_id: u64,
    /// Transaction group at which the snapshot was taken (`>= 1` when active).
    pub txg: Txg,
    /// Valid UTF-8 byte length in `name` (`1..=40` when active).
    pub name_len: u16,
    /// UTF-8 snapshot name, zero-padded in `name[name_len..40]`.
    pub name: [u8; SNAPSHOT_NAME_MAX],
    /// Immutable root block pointer of the snapshot's object set.
    pub root_bp: BlkPtr,
    /// Root block pointer of the snapshot's deadlist (`BlkPtr::hole()` if empty).
    pub deadlist_bp: BlkPtr,
}

impl Default for SnapshotSlot {
    fn default() -> Self {
        Self::empty()
    }
}

impl SnapshotSlot {
    /// Returns the canonical all-zero inactive snapshot slot.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            snap_id: 0,
            txg: Txg::ZERO,
            name_len: 0,
            name: [0; SNAPSHOT_NAME_MAX],
            root_bp: BlkPtr::hole(),
            deadlist_bp: BlkPtr::hole(),
        }
    }

    /// Constructs a validated active snapshot slot.
    pub fn new(
        snap_id: u64,
        txg: Txg,
        name: &str,
        root_bp: BlkPtr,
        deadlist_bp: BlkPtr,
    ) -> Result<Self, SnapshotError> {
        if snap_id == 0 {
            return Err(SnapshotError::InvalidSnapId(snap_id));
        }
        if txg.get() == 0 {
            return Err(SnapshotError::InvalidTxg(txg));
        }
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > SNAPSHOT_NAME_MAX {
            let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
            return Err(SnapshotError::InvalidNameLen(len));
        }
        let mut padded = [0u8; SNAPSHOT_NAME_MAX];
        padded[..bytes.len()].copy_from_slice(bytes);
        let slot = Self {
            snap_id,
            txg,
            name_len: bytes.len() as u16,
            name: padded,
            root_bp,
            deadlist_bp,
        };
        slot.validate_active()?;
        Ok(slot)
    }

    /// Returns the active snapshot name as a UTF-8 string slice.
    pub fn name_str(&self) -> Result<&str, SnapshotError> {
        let len = self.name_len as usize;
        if len == 0 || len > SNAPSHOT_NAME_MAX {
            return Err(SnapshotError::InvalidNameLen(self.name_len));
        }
        core::str::from_utf8(&self.name[..len]).map_err(|_| SnapshotError::InvalidUtf8)
    }

    /// Validates all active-slot invariants without modifying `self`.
    pub fn validate_active(&self) -> Result<(), SnapshotError> {
        if self.snap_id == 0 {
            return Err(SnapshotError::InvalidSnapId(self.snap_id));
        }
        if self.txg.get() == 0 {
            return Err(SnapshotError::InvalidTxg(self.txg));
        }
        let len = self.name_len as usize;
        if len == 0 || len > SNAPSHOT_NAME_MAX {
            return Err(SnapshotError::InvalidNameLen(self.name_len));
        }
        if self.name[len..].iter().any(|&b| b != 0) {
            return Err(SnapshotError::NonZeroNamePadding);
        }
        if core::str::from_utf8(&self.name[..len]).is_err() {
            return Err(SnapshotError::InvalidUtf8);
        }
        let mut tmp = [0u8; BLKPTR_LEN];
        self.root_bp
            .encode(&mut tmp)
            .map_err(SnapshotError::BlkPtr)?;
        self.deadlist_bp
            .encode(&mut tmp)
            .map_err(SnapshotError::BlkPtr)?;
        Ok(())
    }

    /// Encodes an active [`SnapshotSlot`] into canonical 192-byte little-endian format.
    ///
    /// On error, `out` is left unmodified.
    pub fn encode(&self, out: &mut [u8; SNAPSHOT_SLOT_LEN]) -> Result<(), SnapshotError> {
        self.validate_active()?;

        let mut root_bytes = [0u8; BLKPTR_LEN];
        self.root_bp
            .encode(&mut root_bytes)
            .map_err(SnapshotError::BlkPtr)?;
        let mut deadlist_bytes = [0u8; BLKPTR_LEN];
        self.deadlist_bp
            .encode(&mut deadlist_bytes)
            .map_err(SnapshotError::BlkPtr)?;

        out[SLOT_SNAP_ID_RANGE].copy_from_slice(&self.snap_id.to_le_bytes());
        out[SLOT_TXG_RANGE].copy_from_slice(&self.txg.get().to_le_bytes());
        out[SLOT_NAME_LEN_RANGE].copy_from_slice(&self.name_len.to_le_bytes());
        out[SLOT_RESERVED_RANGE].fill(0);
        out[SLOT_NAME_RANGE].copy_from_slice(&self.name);
        out[SLOT_ROOT_BP_RANGE].copy_from_slice(&root_bytes);
        out[SLOT_DEADLIST_BP_RANGE].copy_from_slice(&deadlist_bytes);
        Ok(())
    }

    /// Decodes an active [`SnapshotSlot`] from canonical 192-byte little-endian format.
    pub fn decode(src: &[u8; SNAPSHOT_SLOT_LEN]) -> Result<Self, SnapshotError> {
        if src[SLOT_RESERVED_RANGE] != [0u8; 6] {
            return Err(SnapshotError::InvalidReservedBytes);
        }
        let snap_id = u64::from_le_bytes([
            src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
        ]);
        let txg = Txg::new(u64::from_le_bytes([
            src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
        ]));
        let name_len = u16::from_le_bytes([src[16], src[17]]);
        if snap_id == 0 {
            return Err(SnapshotError::InvalidSnapId(snap_id));
        }
        if txg.get() == 0 {
            return Err(SnapshotError::InvalidTxg(txg));
        }
        let len = name_len as usize;
        if len == 0 || len > SNAPSHOT_NAME_MAX {
            return Err(SnapshotError::InvalidNameLen(name_len));
        }
        let mut name = [0u8; SNAPSHOT_NAME_MAX];
        name.copy_from_slice(&src[SLOT_NAME_RANGE]);
        if name[len..].iter().any(|&b| b != 0) {
            return Err(SnapshotError::NonZeroNamePadding);
        }
        if core::str::from_utf8(&name[..len]).is_err() {
            return Err(SnapshotError::InvalidUtf8);
        }

        let root_bp =
            BlkPtr::decode_from_slice(&src[SLOT_ROOT_BP_RANGE]).map_err(SnapshotError::BlkPtr)?;
        let deadlist_bp = BlkPtr::decode_from_slice(&src[SLOT_DEADLIST_BP_RANGE])
            .map_err(SnapshotError::BlkPtr)?;

        Ok(Self {
            snap_id,
            txg,
            name_len,
            name,
            root_bp,
            deadlist_bp,
        })
    }
}

/// 4096-byte SnapFS uberblock header stored in the primary and mirror rings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uberblock {
    /// Committed transaction group number (`>= 1`).
    pub txg: Txg,
    /// Commit timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Total volume capacity in 4 KiB blocks.
    pub total_blocks: u64,
    /// Starting block of the circular intent log (must equal `32`).
    pub log_start_block: u64,
    /// Number of 4 KiB blocks in the circular intent log (`>= MIN_LOG_BLOCKS`).
    pub log_num_blocks: u64,
    /// First intent-log sequence number not yet reflected in `root_bp` ($W_t$).
    pub log_replay_from: u64,
    /// Ring-relative block offset (`< log_num_blocks`) where record `log_replay_from` begins.
    pub log_head_block: u64,
    /// Per-session secret 256-bit key used for keyed BLAKE3-128 intent-log MACs.
    pub log_key: [u8; 32],
    /// Root block pointer of the active dataset object set.
    pub root_bp: BlkPtr,
    /// Root block pointer of the pool `alloc_tree`.
    pub alloc_tree_bp: BlkPtr,
    /// Number of active entries in `snapshots` (`0..=MAX_SNAPSHOTS`).
    pub snapshot_count: u32,
    /// Durable user snapshots; active slots are strictly ascending by `txg` and
    /// unused slots are all zero.
    pub snapshots: [SnapshotSlot; MAX_SNAPSHOTS],
}

impl Uberblock {
    /// Constructs a new empty-snapshot uberblock matching `layout`.
    pub const fn new(
        txg: Txg,
        timestamp_ns: u64,
        layout: PoolLayout,
        log_key: [u8; 32],
        root_bp: BlkPtr,
        alloc_tree_bp: BlkPtr,
    ) -> Self {
        Self {
            txg,
            timestamp_ns,
            total_blocks: layout.total_blocks(),
            log_start_block: layout.log_start().get(),
            log_num_blocks: layout.log_blocks(),
            log_replay_from: 0,
            log_head_block: 0,
            log_key,
            root_bp,
            alloc_tree_bp,
            snapshot_count: 0,
            snapshots: [SnapshotSlot::empty(); MAX_SNAPSHOTS],
        }
    }

    /// Returns the active snapshot slice (`&self.snapshots[..self.snapshot_count]`).
    #[inline]
    pub fn active_snapshots(&self) -> &[SnapshotSlot] {
        let count = (self.snapshot_count as usize).min(MAX_SNAPSHOTS);
        &self.snapshots[..count]
    }

    /// Returns the validated [`PoolLayout`] implied by this uberblock.
    pub fn layout(&self) -> Result<PoolLayout, UberblockError> {
        if self.log_start_block != UBERBLOCK_RING_SLOTS {
            return Err(UberblockError::InvalidLogStartBlock(self.log_start_block));
        }
        PoolLayout::new(self.total_blocks, self.log_num_blocks)
    }

    /// Validates all uberblock invariants, including layout, log head bounds,
    /// embedded block pointers, snapshot ordering, ID uniqueness, and zeroed
    /// unused snapshot slots.
    pub fn validate(&self) -> Result<(), UberblockError> {
        if self.txg.get() == 0 {
            return Err(UberblockError::InvalidTxg(self.txg));
        }
        let layout = self.layout()?;
        if self.log_head_block >= self.log_num_blocks {
            return Err(UberblockError::InvalidLogHeadBlock {
                head: self.log_head_block,
                log_blocks: self.log_num_blocks,
            });
        }
        let mut bp_tmp = [0u8; BLKPTR_LEN];
        self.root_bp
            .encode(&mut bp_tmp)
            .map_err(UberblockError::BlkPtr)?;
        self.alloc_tree_bp
            .encode(&mut bp_tmp)
            .map_err(UberblockError::BlkPtr)?;
        validate_embedded_bp(layout, &self.root_bp, self.txg)?;
        validate_embedded_bp(layout, &self.alloc_tree_bp, self.txg)?;

        let count = self.snapshot_count as usize;
        if count > MAX_SNAPSHOTS {
            return Err(UberblockError::InvalidSnapshotCount(self.snapshot_count));
        }
        for i in 0..count {
            let slot = &self.snapshots[i];
            slot.validate_active()
                .map_err(|error| UberblockError::InvalidSnapshotSlot { index: i, error })?;
            if slot.txg > self.txg {
                return Err(UberblockError::SnapshotAfterUberblock {
                    index: i,
                    snap_txg: slot.txg,
                    ub_txg: self.txg,
                });
            }
            validate_embedded_bp(layout, &slot.root_bp, slot.txg)?;
            validate_embedded_bp(layout, &slot.deadlist_bp, self.txg)?;
            if i > 0 {
                let prev = self.snapshots[i - 1].txg;
                if slot.txg <= prev {
                    return Err(UberblockError::SnapshotsNotSorted {
                        index: i,
                        prev,
                        current: slot.txg,
                    });
                }
            }
            if self.snapshots[..i]
                .iter()
                .any(|prev| prev.snap_id == slot.snap_id)
            {
                return Err(UberblockError::DuplicateSnapshotId {
                    index: i,
                    snap_id: slot.snap_id,
                });
            }
        }
        let empty = SnapshotSlot::empty();
        for (i, slot) in self.snapshots.iter().enumerate().skip(count) {
            if *slot != empty {
                return Err(UberblockError::NonZeroUnusedSnapshotSlot(i));
            }
        }
        Ok(())
    }

    /// Encodes this uberblock into canonical 4096-byte little-endian format
    /// with a trailing BLAKE3-256 checksum over `out[0..4064]`.
    ///
    /// On error, `out` is left unmodified.
    pub fn encode(&self, out: &mut [u8; BLOCK_SIZE]) -> Result<(), UberblockError> {
        self.validate()?;

        let mut root_bytes = [0u8; BLKPTR_LEN];
        self.root_bp
            .encode(&mut root_bytes)
            .map_err(UberblockError::BlkPtr)?;
        let mut alloc_bytes = [0u8; BLKPTR_LEN];
        self.alloc_tree_bp
            .encode(&mut alloc_bytes)
            .map_err(UberblockError::BlkPtr)?;

        let count = self.snapshot_count as usize;
        let mut snap_buf = [0u8; MAX_SNAPSHOTS * SNAPSHOT_SLOT_LEN];
        let (slot_chunks, _) = snap_buf.as_chunks_mut::<SNAPSHOT_SLOT_LEN>();
        for (i, (slot, slot_out)) in self.snapshots[..count]
            .iter()
            .zip(slot_chunks.iter_mut())
            .enumerate()
        {
            slot.encode(slot_out)
                .map_err(|error| UberblockError::InvalidSnapshotSlot { index: i, error })?;
        }

        out[UB_MAGIC_RANGE].copy_from_slice(&UBERBLOCK_MAGIC);
        out[UB_VERSION_RANGE].copy_from_slice(&UBERBLOCK_VERSION.to_le_bytes());
        out[UB_RESERVED0_RANGE].fill(0);
        out[UB_TXG_RANGE].copy_from_slice(&self.txg.get().to_le_bytes());
        out[UB_TIMESTAMP_NS_RANGE].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        out[UB_TOTAL_BLOCKS_RANGE].copy_from_slice(&self.total_blocks.to_le_bytes());
        out[UB_LOG_START_RANGE].copy_from_slice(&self.log_start_block.to_le_bytes());
        out[UB_LOG_NUM_RANGE].copy_from_slice(&self.log_num_blocks.to_le_bytes());
        out[UB_LOG_REPLAY_FROM_RANGE].copy_from_slice(&self.log_replay_from.to_le_bytes());
        out[UB_LOG_HEAD_BLOCK_RANGE].copy_from_slice(&self.log_head_block.to_le_bytes());
        out[UB_LOG_KEY_RANGE].copy_from_slice(&self.log_key);
        out[UB_ROOT_BP_RANGE].copy_from_slice(&root_bytes);
        out[UB_ALLOC_TREE_BP_RANGE].copy_from_slice(&alloc_bytes);
        out[UB_SNAPSHOT_COUNT_RANGE].copy_from_slice(&self.snapshot_count.to_le_bytes());
        out[UB_RESERVED1_RANGE].fill(0);
        out[UB_SNAPSHOTS_START..UB_SNAPSHOTS_END].copy_from_slice(&snap_buf);
        out[UB_TAIL_RESERVED_RANGE].fill(0);

        let checksum = compute_uberblock_checksum(&out[..UBERBLOCK_CHECKSUM_OFFSET]);
        out[UB_CHECKSUM_RANGE].copy_from_slice(&checksum);
        Ok(())
    }

    /// Decodes and validates a 4096-byte little-endian uberblock.
    ///
    /// Verifies magic, version, BLAKE3-256 checksum, zeroed reserved regions,
    /// layout bounds, `log_head_block`, embedded `BlkPtr`s, snapshot ordering,
    /// unique `snap_id`s, and all-zero unused snapshot slots.
    pub fn decode(src: &[u8; BLOCK_SIZE]) -> Result<Self, UberblockError> {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&src[UB_MAGIC_RANGE]);
        if magic != UBERBLOCK_MAGIC {
            return Err(UberblockError::BadMagic(magic));
        }
        let version = read_u32_le(src, UB_VERSION_RANGE.start);
        if version != UBERBLOCK_VERSION {
            return Err(UberblockError::UnsupportedVersion(version));
        }
        let expected_checksum = compute_uberblock_checksum(&src[..UBERBLOCK_CHECKSUM_OFFSET]);
        if src[UB_CHECKSUM_RANGE] != expected_checksum {
            return Err(UberblockError::ChecksumMismatch);
        }
        if src[UB_RESERVED0_RANGE] != [0u8; 4]
            || src[UB_RESERVED1_RANGE] != [0u8; 4]
            || src[UB_TAIL_RESERVED_RANGE].iter().any(|&b| b != 0)
        {
            return Err(UberblockError::InvalidReservedBytes);
        }

        let txg = Txg::new(read_u64_le(src, UB_TXG_RANGE.start));
        let timestamp_ns = read_u64_le(src, UB_TIMESTAMP_NS_RANGE.start);
        let total_blocks = read_u64_le(src, UB_TOTAL_BLOCKS_RANGE.start);
        let log_start_block = read_u64_le(src, UB_LOG_START_RANGE.start);
        let log_num_blocks = read_u64_le(src, UB_LOG_NUM_RANGE.start);
        let log_replay_from = read_u64_le(src, UB_LOG_REPLAY_FROM_RANGE.start);
        let log_head_block = read_u64_le(src, UB_LOG_HEAD_BLOCK_RANGE.start);

        let mut log_key = [0u8; 32];
        log_key.copy_from_slice(&src[UB_LOG_KEY_RANGE]);

        let root_bp =
            BlkPtr::decode_from_slice(&src[UB_ROOT_BP_RANGE]).map_err(UberblockError::BlkPtr)?;
        let alloc_tree_bp = BlkPtr::decode_from_slice(&src[UB_ALLOC_TREE_BP_RANGE])
            .map_err(UberblockError::BlkPtr)?;

        let snapshot_count = read_u32_le(src, UB_SNAPSHOT_COUNT_RANGE.start);
        let count = snapshot_count as usize;
        if count > MAX_SNAPSHOTS {
            return Err(UberblockError::InvalidSnapshotCount(snapshot_count));
        }

        let mut snapshots = [SnapshotSlot::empty(); MAX_SNAPSHOTS];
        let (slot_chunks, _) =
            src[UB_SNAPSHOTS_START..UB_SNAPSHOTS_END].as_chunks::<SNAPSHOT_SLOT_LEN>();
        for (i, (slot_out, raw)) in snapshots.iter_mut().zip(slot_chunks.iter()).enumerate() {
            if i < count {
                *slot_out = SnapshotSlot::decode(raw)
                    .map_err(|error| UberblockError::InvalidSnapshotSlot { index: i, error })?;
            } else if raw.iter().any(|&b| b != 0) {
                return Err(UberblockError::NonZeroUnusedSnapshotSlot(i));
            }
        }

        let ub = Self {
            txg,
            timestamp_ns,
            total_blocks,
            log_start_block,
            log_num_blocks,
            log_replay_from,
            log_head_block,
            log_key,
            root_bp,
            alloc_tree_bp,
            snapshot_count,
            snapshots,
        };
        ub.validate()?;
        Ok(ub)
    }

    /// Returns `true` if this uberblock's layout fields match `layout`.
    #[inline]
    pub const fn matches_layout(&self, layout: PoolLayout) -> bool {
        self.total_blocks == layout.total_blocks()
            && self.log_start_block == layout.log_start().get()
            && self.log_num_blocks == layout.log_blocks()
    }
}

/// Encodes `ub` and writes it to slot `ub.txg % 32` in both the primary and
/// mirror uberblock rings.
///
/// This function deliberately does **not** call [`BlockIo::flush`]; callers
/// (e.g. `FS11` TXG commit) enforce the `tree blocks -> FLUSH -> uberblock -> FLUSH`
/// durability ordering.
pub fn write_uberblock_slot(
    io: &mut impl BlockIo,
    layout: PoolLayout,
    ub: &Uberblock,
) -> Result<(), UberblockError> {
    if io.num_blocks() != layout.total_blocks() {
        return Err(UberblockError::LayoutMismatch);
    }
    if !ub.matches_layout(layout) {
        return Err(UberblockError::LayoutMismatch);
    }
    let mut buf = [0u8; BLOCK_SIZE];
    ub.encode(&mut buf)?;
    io.write_blocks(layout.primary_ub_block(ub.txg), &buf)?;
    io.write_blocks(layout.mirror_ub_block(ub.txg), &buf)?;
    Ok(())
}

/// Scans all 64 slots across the primary and mirror uberblock rings and returns
/// the valid uberblock with the strictly highest `txg`, together with the block
/// ID where it was read.
///
/// Requires `io.num_blocks() == layout.total_blocks()` before issuing any I/O.
/// Slots with bad magic, version, checksum, reserved bytes, invalid fields,
/// mismatched [`PoolLayout`], or wrong ring slot index (`slot != txg % 32`) are
/// skipped. If `min_txg` is `Some(m)` and either the newest valid uberblock has
/// `txg < m` or no valid uberblock is found (when `m > Txg::ZERO`), returns
/// [`UberblockError::RewindRejected`] without rewinding.
pub fn open_newest_uberblock(
    io: &mut impl BlockIo,
    layout: PoolLayout,
    min_txg: Option<Txg>,
) -> Result<Option<(Uberblock, BlockId)>, UberblockError> {
    if io.num_blocks() != layout.total_blocks() {
        return Err(UberblockError::LayoutMismatch);
    }
    let mut buf = [0u8; BLOCK_SIZE];
    let mut best: Option<(Uberblock, BlockId)> = None;

    let ring_starts = [layout.primary_ub_start(), layout.mirror_ub_start()];
    for ring_start in ring_starts {
        for slot in 0..UBERBLOCK_RING_SLOTS {
            let block_id = BlockId::new(ring_start.get() + slot);
            io.read_blocks(block_id, &mut buf)?;

            let Ok(ub) = Uberblock::decode(&buf) else {
                continue;
            };
            if !ub.matches_layout(layout) {
                continue;
            }
            if ub.txg.get() % UBERBLOCK_RING_SLOTS != slot {
                continue;
            }
            let is_newer = match &best {
                None => true,
                Some((cur, _)) => ub.txg > cur.txg,
            };
            if is_newer {
                best = Some((ub, block_id));
            }
        }
    }

    if let Some(required) = min_txg {
        let found = best.as_ref().map_or(Txg::ZERO, |(ub, _)| ub.txg);
        if found < required {
            return Err(UberblockError::RewindRejected {
                found,
                min_txg: required,
            });
        }
    }
    Ok(best)
}

#[inline]
fn validate_embedded_bp(
    layout: PoolLayout,
    bp: &BlkPtr,
    max_txg: Txg,
) -> Result<(), UberblockError> {
    if bp.is_hole() {
        return Ok(());
    }
    if !layout.is_data_block(bp.offset_blocks) {
        return Err(UberblockError::BlkPtrOutOfDataRegion {
            block: bp.offset_blocks,
        });
    }
    if bp.birth_txg > max_txg {
        return Err(UberblockError::BlkPtrFutureBirthTxg {
            birth_txg: bp.birth_txg,
            max_txg,
        });
    }
    Ok(())
}

#[inline]
fn compute_uberblock_checksum(prefix: &[u8]) -> [u8; UBERBLOCK_CHECKSUM_LEN] {
    *blake3::hash(prefix).as_bytes()
}

#[inline]
fn read_u32_le(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
fn read_u64_le(src: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        src[off],
        src[off + 1],
        src[off + 2],
        src[off + 3],
        src[off + 4],
        src[off + 5],
        src[off + 6],
        src[off + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blkptr::Compression;
    use crate::block_io::validate_block_range;

    fn sample_bp(offset: u64, txg: u64, obj_type: ObjectType, seed: u8) -> BlkPtr {
        BlkPtr {
            offset_blocks: BlockId::new(offset),
            birth_txg: Txg::new(txg),
            phys_len_sectors: 8,
            compression: Compression::None,
            level: 0,
            obj_type: obj_type.as_u8(),
            phys_blake3: [seed; 16],
            logical_blake3: [seed.wrapping_add(1); 16],
        }
    }

    fn sample_layout() -> PoolLayout {
        PoolLayout::new(256, 8).unwrap()
    }

    fn sample_ub(layout: PoolLayout, txg: u64) -> Uberblock {
        let mut ub = Uberblock::new(
            Txg::new(txg),
            1_700_000_000_000 + txg,
            layout,
            [0x42; 32],
            sample_bp(layout.data_start().get(), txg, ObjectType::ObjSetRoot, 0x10),
            sample_bp(
                layout.data_start().get() + 1,
                txg,
                ObjectType::AllocTree,
                0x20,
            ),
        );
        ub.log_replay_from = 7;
        ub.log_head_block = 3;
        ub
    }

    fn recompute_checksum(buf: &mut [u8; BLOCK_SIZE]) {
        let csum = compute_uberblock_checksum(&buf[..UBERBLOCK_CHECKSUM_OFFSET]);
        buf[UB_CHECKSUM_RANGE].copy_from_slice(&csum);
    }

    struct MemBlockIo {
        total_blocks: u64,
        slots: [[u8; BLOCK_SIZE]; (UBERBLOCK_RING_SLOTS * 2) as usize],
        reads: u64,
        writes: u64,
        flushes: u64,
    }

    impl MemBlockIo {
        fn new(total_blocks: u64) -> Self {
            Self {
                total_blocks,
                slots: [[0u8; BLOCK_SIZE]; (UBERBLOCK_RING_SLOTS * 2) as usize],
                reads: 0,
                writes: 0,
                flushes: 0,
            }
        }

        fn slot_index(&self, block: BlockId) -> usize {
            let b = block.get();
            if b < UBERBLOCK_RING_SLOTS {
                b as usize
            } else {
                let mirror_start = self.total_blocks - UBERBLOCK_RING_SLOTS;
                assert!(
                    b >= mirror_start && b < self.total_blocks,
                    "unexpected block access {b} outside uberblock rings"
                );
                (UBERBLOCK_RING_SLOTS + (b - mirror_start)) as usize
            }
        }

        fn corrupt_byte(&mut self, block: BlockId, offset: usize, xor: u8) {
            let idx = self.slot_index(block);
            self.slots[idx][offset] ^= xor;
        }
    }

    impl BlockIo for MemBlockIo {
        fn num_blocks(&self) -> u64 {
            self.total_blocks
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            self.reads += 1;
            let count = validate_block_range(self.num_blocks(), start, buf.len())?;
            assert_eq!(count, 1);
            let idx = self.slot_index(start);
            buf.copy_from_slice(&self.slots[idx]);
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            self.writes += 1;
            let count = validate_block_range(self.num_blocks(), start, buf.len())?;
            assert_eq!(count, 1);
            let idx = self.slot_index(start);
            self.slots[idx].copy_from_slice(buf);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn layout_validation_and_regions() {
        let tiny = PoolLayout::new(136, 8).unwrap();
        assert_eq!(tiny.primary_ub_start(), BlockId::new(0));
        assert_eq!(tiny.log_start(), BlockId::new(32));
        assert_eq!(tiny.log_end(), BlockId::new(40));
        assert_eq!(tiny.data_start(), BlockId::new(40));
        assert_eq!(tiny.data_end(), BlockId::new(104));
        assert_eq!(tiny.data_blocks(), MIN_DATA_BLOCKS);
        assert_eq!(tiny.mirror_ub_start(), BlockId::new(104));
        assert_eq!(tiny.primary_ub_block(Txg::new(35)), BlockId::new(3));
        assert_eq!(tiny.mirror_ub_block(Txg::new(35)), BlockId::new(107));
        assert!(!tiny.is_data_block(BlockId::HOLE));
        assert!(!tiny.is_data_block(BlockId::new(39)));
        assert!(tiny.is_data_block(BlockId::new(40)));
        assert!(tiny.is_data_block(BlockId::new(103)));
        assert!(!tiny.is_data_block(BlockId::new(104)));

        // Production 8 MiB log default
        let prod = PoolLayout::new(4096, DEFAULT_LOG_BLOCKS).unwrap();
        assert_eq!(prod.log_start(), BlockId::new(32));
        assert_eq!(prod.log_end(), BlockId::new(2080));
        assert_eq!(prod.data_start(), BlockId::new(2080));
        assert_eq!(prod.data_end(), BlockId::new(4064));

        // Rejects too-small log, too-small volume, and overflow
        assert_eq!(
            PoolLayout::new(256, MIN_LOG_BLOCKS - 1),
            Err(UberblockError::InvalidLogBlocks(3))
        );
        assert_eq!(
            PoolLayout::new(135, 8),
            Err(UberblockError::VolumeTooSmall {
                total_blocks: 135,
                min_blocks: 136,
            })
        );
        assert_eq!(
            PoolLayout::new(u64::MAX, u64::MAX - 10),
            Err(UberblockError::LayoutOverflow)
        );
    }

    #[test]
    fn round_trip_without_and_with_snapshots() {
        let layout = sample_layout();
        let ub0 = sample_ub(layout, 10);
        let mut buf = [0xAAu8; BLOCK_SIZE];
        ub0.encode(&mut buf).unwrap();
        assert_eq!(&buf[UB_MAGIC_RANGE], &UBERBLOCK_MAGIC);
        assert_eq!(&buf[UB_RESERVED0_RANGE], &[0; 4]);
        assert_eq!(&buf[UB_RESERVED1_RANGE], &[0; 4]);
        assert!(buf[UB_TAIL_RESERVED_RANGE].iter().all(|&b| b == 0));
        let decoded0 = Uberblock::decode(&buf).unwrap();
        assert_eq!(decoded0, ub0);
        assert!(decoded0.active_snapshots().is_empty());

        let mut ub = sample_ub(layout, 50);
        ub.snapshots[0] = SnapshotSlot::new(
            1,
            Txg::new(12),
            "snap-alpha",
            sample_bp(50, 12, ObjectType::ObjSetRoot, 0x31),
            BlkPtr::hole(),
        )
        .unwrap();
        ub.snapshots[1] = SnapshotSlot::new(
            7,
            Txg::new(50),
            "snap-beta-max-len",
            sample_bp(60, 50, ObjectType::ObjSetRoot, 0x41),
            sample_bp(61, 50, ObjectType::Deadlist, 0x51),
        )
        .unwrap();
        ub.snapshot_count = 2;

        ub.encode(&mut buf).unwrap();
        let decoded = Uberblock::decode(&buf).unwrap();
        assert_eq!(decoded, ub);
        assert_eq!(decoded.active_snapshots().len(), 2);
        assert_eq!(decoded.active_snapshots()[0].name_str(), Ok("snap-alpha"));
        assert_eq!(
            decoded.active_snapshots()[1].name_str(),
            Ok("snap-beta-max-len")
        );
    }

    #[test]
    fn rejects_invalid_header_checksum_and_reserved_bytes() {
        let layout = sample_layout();
        let ub = sample_ub(layout, 5);
        let mut valid = [0u8; BLOCK_SIZE];
        ub.encode(&mut valid).unwrap();

        // Bad magic
        let mut bad = valid;
        bad[0] ^= 0x01;
        assert!(matches!(
            Uberblock::decode(&bad),
            Err(UberblockError::BadMagic(_))
        ));

        // Bad version
        let mut bad = valid;
        bad[UB_VERSION_RANGE].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            Uberblock::decode(&bad),
            Err(UberblockError::UnsupportedVersion(2))
        );

        // Bad checksum (payload flip without updating digest)
        let mut bad = valid;
        bad[20] ^= 0x80;
        assert_eq!(
            Uberblock::decode(&bad),
            Err(UberblockError::ChecksumMismatch)
        );

        // Nonzero reserved0, reserved1, tail reserved (with valid checksum)
        for off in [12usize, 15, 236, 239, 3312, 4063] {
            let mut bad = valid;
            bad[off] = 0x01;
            recompute_checksum(&mut bad);
            assert_eq!(
                Uberblock::decode(&bad),
                Err(UberblockError::InvalidReservedBytes),
                "expected InvalidReservedBytes at offset {off}"
            );
        }

        // log_head_block >= log_num_blocks
        let mut bad = valid;
        bad[UB_LOG_HEAD_BLOCK_RANGE].copy_from_slice(&layout.log_blocks().to_le_bytes());
        recompute_checksum(&mut bad);
        assert_eq!(
            Uberblock::decode(&bad),
            Err(UberblockError::InvalidLogHeadBlock {
                head: 8,
                log_blocks: 8,
            })
        );

        // Non-canonical log_start_block
        let mut bad = valid;
        bad[UB_LOG_START_RANGE].copy_from_slice(&33u64.to_le_bytes());
        recompute_checksum(&mut bad);
        assert_eq!(
            Uberblock::decode(&bad),
            Err(UberblockError::InvalidLogStartBlock(33))
        );
    }

    #[test]
    fn rejects_invalid_snapshot_tables_and_unused_slots() {
        let layout = sample_layout();
        let snap1 = SnapshotSlot::new(
            1,
            Txg::new(10),
            "s1",
            sample_bp(50, 10, ObjectType::ObjSetRoot, 1),
            BlkPtr::hole(),
        )
        .unwrap();
        let snap2 = SnapshotSlot::new(
            2,
            Txg::new(20),
            "s2",
            sample_bp(51, 20, ObjectType::ObjSetRoot, 2),
            BlkPtr::hole(),
        )
        .unwrap();

        // Unsorted snapshots (same txg and descending txg)
        let mut ub = sample_ub(layout, 25);
        ub.snapshots[0] = snap2;
        ub.snapshots[1] = snap1;
        ub.snapshot_count = 2;
        let mut out = [0xEEu8; BLOCK_SIZE];
        assert_eq!(
            ub.encode(&mut out),
            Err(UberblockError::SnapshotsNotSorted {
                index: 1,
                prev: Txg::new(20),
                current: Txg::new(10),
            })
        );
        assert_eq!(out, [0xEEu8; BLOCK_SIZE]);

        let mut dup_txg = sample_ub(layout, 25);
        let mut snap2_same_txg = snap2;
        snap2_same_txg.txg = Txg::new(10);
        snap2_same_txg.root_bp.birth_txg = Txg::new(10);
        dup_txg.snapshots[0] = snap1;
        dup_txg.snapshots[1] = snap2_same_txg;
        dup_txg.snapshot_count = 2;
        assert_eq!(
            dup_txg.encode(&mut out),
            Err(UberblockError::SnapshotsNotSorted {
                index: 1,
                prev: Txg::new(10),
                current: Txg::new(10),
            })
        );

        // snap.txg > ub.txg
        let mut future = sample_ub(layout, 15);
        future.snapshots[0] = snap2;
        future.snapshot_count = 1;
        assert_eq!(
            future.encode(&mut out),
            Err(UberblockError::SnapshotAfterUberblock {
                index: 0,
                snap_txg: Txg::new(20),
                ub_txg: Txg::new(15),
            })
        );

        // Duplicate snap_id
        let mut dup_id = sample_ub(layout, 25);
        let mut snap2_same_id = snap2;
        snap2_same_id.snap_id = snap1.snap_id;
        dup_id.snapshots[0] = snap1;
        dup_id.snapshots[1] = snap2_same_id;
        dup_id.snapshot_count = 2;
        assert_eq!(
            dup_id.encode(&mut out),
            Err(UberblockError::DuplicateSnapshotId {
                index: 1,
                snap_id: 1,
            })
        );

        // Nonzero unused snapshot slot on both encode and decode
        let mut dirty_unused = sample_ub(layout, 25);
        dirty_unused.snapshots[0] = snap1;
        dirty_unused.snapshot_count = 1;
        let mut encoded = [0u8; BLOCK_SIZE];
        dirty_unused.encode(&mut encoded).unwrap();
        let slot1_off = UB_SNAPSHOTS_START + SNAPSHOT_SLOT_LEN;
        encoded[slot1_off + 5] = 0x01;
        recompute_checksum(&mut encoded);
        assert_eq!(
            Uberblock::decode(&encoded),
            Err(UberblockError::NonZeroUnusedSnapshotSlot(1))
        );

        dirty_unused.snapshots[1] = snap2;
        assert_eq!(
            dirty_unused.encode(&mut out),
            Err(UberblockError::NonZeroUnusedSnapshotSlot(1))
        );

        // Snapshot slot reserved bytes, name padding, and invalid UTF-8
        let mut valid_snap_bytes = [0u8; SNAPSHOT_SLOT_LEN];
        snap1.encode(&mut valid_snap_bytes).unwrap();
        let mut bad_res = valid_snap_bytes;
        bad_res[18] = 0x01;
        assert_eq!(
            SnapshotSlot::decode(&bad_res),
            Err(SnapshotError::InvalidReservedBytes)
        );
        let mut bad_pad = valid_snap_bytes;
        bad_pad[24 + 39] = 0x41;
        assert_eq!(
            SnapshotSlot::decode(&bad_pad),
            Err(SnapshotError::NonZeroNamePadding)
        );
        let mut bad_utf8 = valid_snap_bytes;
        bad_utf8[24] = 0xFF;
        assert_eq!(
            SnapshotSlot::decode(&bad_utf8),
            Err(SnapshotError::InvalidUtf8)
        );
    }

    #[test]
    fn ring_write_scan_corruption_wrap_and_rewind_rejection() {
        let layout = sample_layout();
        let mut dev = MemBlockIo::new(layout.total_blocks());

        // Empty volume returns None
        assert_eq!(open_newest_uberblock(&mut dev, layout, None), Ok(None));

        // Write past 32-slot wrap boundary on tiny 8-block log layout
        for txg in 1u64..=40 {
            let ub = sample_ub(layout, txg);
            write_uberblock_slot(&mut dev, layout, &ub).unwrap();
        }
        // write_uberblock_slot must not flush itself.
        assert_eq!(dev.flushes, 0);

        let (best, best_blk) = open_newest_uberblock(&mut dev, layout, None)
            .unwrap()
            .unwrap();
        assert_eq!(best.txg, Txg::new(40));
        assert_eq!(best_blk, layout.primary_ub_block(Txg::new(40)));

        // Corrupt primary slot 40: mirror slot 40 must still recover TXG 40.
        dev.corrupt_byte(layout.primary_ub_block(Txg::new(40)), 25, 0xFF);
        let (best, best_blk) = open_newest_uberblock(&mut dev, layout, None)
            .unwrap()
            .unwrap();
        assert_eq!(best.txg, Txg::new(40));
        assert_eq!(best_blk, layout.mirror_ub_block(Txg::new(40)));

        // Corrupt mirror slot 40 too: falls back to newest valid TXG 39.
        dev.corrupt_byte(layout.mirror_ub_block(Txg::new(40)), 0, 0xFF);
        let (best, _) = open_newest_uberblock(&mut dev, layout, None)
            .unwrap()
            .unwrap();
        assert_eq!(best.txg, Txg::new(39));

        // A valid uberblock placed in the wrong ring slot (slot != txg % 32) is ignored.
        let mut misplaced_buf = [0u8; BLOCK_SIZE];
        sample_ub(layout, 99).encode(&mut misplaced_buf).unwrap();
        dev.write_blocks(BlockId::new(5), &misplaced_buf).unwrap();
        let (best, _) = open_newest_uberblock(&mut dev, layout, None)
            .unwrap()
            .unwrap();
        assert_eq!(best.txg, Txg::new(39));

        // Rewind guard rejects TXG 39 when min_txg is 40.
        assert_eq!(
            open_newest_uberblock(&mut dev, layout, Some(Txg::new(40))),
            Err(UberblockError::RewindRejected {
                found: Txg::new(39),
                min_txg: Txg::new(40),
            })
        );
        // Accepting min_txg == found succeeds.
        assert!(open_newest_uberblock(&mut dev, layout, Some(Txg::new(39)))
            .unwrap()
            .is_some());

        // Mismatched layout is skipped by open_newest_uberblock.
        let other_layout = PoolLayout::new(256, 16).unwrap();
        assert_eq!(
            open_newest_uberblock(&mut dev, other_layout, None),
            Ok(None)
        );
        assert_eq!(
            write_uberblock_slot(&mut dev, other_layout, &sample_ub(layout, 41)),
            Err(UberblockError::LayoutMismatch)
        );
    }

    #[test]
    fn object_type_round_trip() {
        let all = [
            ObjectType::None,
            ObjectType::MetaDnode,
            ObjectType::FileData,
            ObjectType::Directory,
            ObjectType::Symlink,
            ObjectType::AllocTree,
            ObjectType::Deadlist,
            ObjectType::ObjSetRoot,
        ];
        for (idx, ty) in all.iter().enumerate() {
            assert_eq!(ty.as_u8(), idx as u8);
            assert_eq!(ObjectType::from_u8(idx as u8), Some(*ty));
        }
        assert_eq!(ObjectType::from_u8(8), None);
    }

    #[test]
    fn device_capacity_mismatch_performs_no_io() {
        let layout = sample_layout(); // total_blocks = 256
        let ub = sample_ub(layout, 10);

        for dev_blocks in [200u64, 512u64] {
            let mut dev = MemBlockIo::new(dev_blocks);
            assert_eq!(
                write_uberblock_slot(&mut dev, layout, &ub),
                Err(UberblockError::LayoutMismatch)
            );
            assert_eq!(
                open_newest_uberblock(&mut dev, layout, None),
                Err(UberblockError::LayoutMismatch)
            );
            assert_eq!(
                open_newest_uberblock(&mut dev, layout, Some(Txg::new(1))),
                Err(UberblockError::LayoutMismatch)
            );
            assert_eq!(
                dev.reads, 0,
                "expected zero reads for dev_blocks={dev_blocks}"
            );
            assert_eq!(
                dev.writes, 0,
                "expected zero writes for dev_blocks={dev_blocks}"
            );
            assert_eq!(dev.flushes, 0);
        }
    }

    #[test]
    fn rejects_embedded_blkptr_outside_data_region() {
        let layout = sample_layout(); // data: [40, 224), mirror: [224, 256)
        let bad_blocks = [
            layout.log_end().get() - 1,     // last intent-log block (39)
            layout.mirror_ub_start().get(), // first mirror block (224)
            layout.total_blocks(),          // exclusive end (256)
        ];

        let mut base = sample_ub(layout, 50);
        base.snapshots[0] = SnapshotSlot::new(
            1,
            Txg::new(20),
            "snap-bounds",
            sample_bp(50, 20, ObjectType::ObjSetRoot, 0x11),
            sample_bp(51, 30, ObjectType::Deadlist, 0x22),
        )
        .unwrap();
        base.snapshot_count = 1;
        let mut valid_bytes = [0u8; BLOCK_SIZE];
        base.encode(&mut valid_bytes).unwrap();
        assert_eq!(Uberblock::decode(&valid_bytes), Ok(base.clone()));

        let slot0_root_off = UB_SNAPSHOTS_START + SLOT_ROOT_BP_RANGE.start;
        let slot0_dl_off = UB_SNAPSHOTS_START + SLOT_DEADLIST_BP_RANGE.start;
        let mut out = [0xCCu8; BLOCK_SIZE];

        for bad_blk in bad_blocks {
            // root_bp
            let mut ub = base.clone();
            ub.root_bp.offset_blocks = BlockId::new(bad_blk);
            assert_eq!(
                ub.encode(&mut out),
                Err(UberblockError::BlkPtrOutOfDataRegion {
                    block: BlockId::new(bad_blk)
                })
            );
            let mut raw = valid_bytes;
            raw[UB_ROOT_BP_RANGE.start..UB_ROOT_BP_RANGE.start + 8]
                .copy_from_slice(&bad_blk.to_le_bytes());
            recompute_checksum(&mut raw);
            assert_eq!(
                Uberblock::decode(&raw),
                Err(UberblockError::BlkPtrOutOfDataRegion {
                    block: BlockId::new(bad_blk)
                })
            );

            // alloc_tree_bp
            let mut ub = base.clone();
            ub.alloc_tree_bp.offset_blocks = BlockId::new(bad_blk);
            assert_eq!(
                ub.encode(&mut out),
                Err(UberblockError::BlkPtrOutOfDataRegion {
                    block: BlockId::new(bad_blk)
                })
            );
            let mut raw = valid_bytes;
            raw[UB_ALLOC_TREE_BP_RANGE.start..UB_ALLOC_TREE_BP_RANGE.start + 8]
                .copy_from_slice(&bad_blk.to_le_bytes());
            recompute_checksum(&mut raw);
            assert_eq!(
                Uberblock::decode(&raw),
                Err(UberblockError::BlkPtrOutOfDataRegion {
                    block: BlockId::new(bad_blk)
                })
            );

            // snapshot root_bp
            let mut ub = base.clone();
            ub.snapshots[0].root_bp.offset_blocks = BlockId::new(bad_blk);
            assert_eq!(
                ub.encode(&mut out),
                Err(UberblockError::BlkPtrOutOfDataRegion {
                    block: BlockId::new(bad_blk)
                })
            );
            let mut raw = valid_bytes;
            raw[slot0_root_off..slot0_root_off + 8].copy_from_slice(&bad_blk.to_le_bytes());
            recompute_checksum(&mut raw);
            assert_eq!(
                Uberblock::decode(&raw),
                Err(UberblockError::BlkPtrOutOfDataRegion {
                    block: BlockId::new(bad_blk)
                })
            );

            // snapshot deadlist_bp
            let mut ub = base.clone();
            ub.snapshots[0].deadlist_bp.offset_blocks = BlockId::new(bad_blk);
            assert_eq!(
                ub.encode(&mut out),
                Err(UberblockError::BlkPtrOutOfDataRegion {
                    block: BlockId::new(bad_blk)
                })
            );
            let mut raw = valid_bytes;
            raw[slot0_dl_off..slot0_dl_off + 8].copy_from_slice(&bad_blk.to_le_bytes());
            recompute_checksum(&mut raw);
            assert_eq!(
                Uberblock::decode(&raw),
                Err(UberblockError::BlkPtrOutOfDataRegion {
                    block: BlockId::new(bad_blk)
                })
            );
        }
        assert_eq!(out, [0xCCu8; BLOCK_SIZE]);
    }

    #[test]
    fn rejects_embedded_blkptr_future_birth_txg() {
        let layout = sample_layout();
        let mut base = sample_ub(layout, 50);
        // deadlist_bp born in TXG 45 (> snap.txg 20, <= ub.txg 50) must be accepted.
        base.snapshots[0] = SnapshotSlot::new(
            1,
            Txg::new(20),
            "snap-birth",
            sample_bp(50, 20, ObjectType::ObjSetRoot, 0x11),
            sample_bp(51, 45, ObjectType::Deadlist, 0x22),
        )
        .unwrap();
        base.snapshot_count = 1;
        let mut valid_bytes = [0u8; BLOCK_SIZE];
        base.encode(&mut valid_bytes).unwrap();
        assert_eq!(Uberblock::decode(&valid_bytes), Ok(base.clone()));

        let slot0_root_birth_off = UB_SNAPSHOTS_START + SLOT_ROOT_BP_RANGE.start + 8;
        let slot0_dl_birth_off = UB_SNAPSHOTS_START + SLOT_DEADLIST_BP_RANGE.start + 8;
        let mut out = [0xDDu8; BLOCK_SIZE];

        // root_bp.birth_txg > ub.txg
        let mut ub = base.clone();
        ub.root_bp.birth_txg = Txg::new(51);
        assert_eq!(
            ub.encode(&mut out),
            Err(UberblockError::BlkPtrFutureBirthTxg {
                birth_txg: Txg::new(51),
                max_txg: Txg::new(50),
            })
        );
        let mut raw = valid_bytes;
        raw[UB_ROOT_BP_RANGE.start + 8..UB_ROOT_BP_RANGE.start + 16]
            .copy_from_slice(&51u64.to_le_bytes());
        recompute_checksum(&mut raw);
        assert_eq!(
            Uberblock::decode(&raw),
            Err(UberblockError::BlkPtrFutureBirthTxg {
                birth_txg: Txg::new(51),
                max_txg: Txg::new(50),
            })
        );

        // alloc_tree_bp.birth_txg > ub.txg
        let mut ub = base.clone();
        ub.alloc_tree_bp.birth_txg = Txg::new(51);
        assert_eq!(
            ub.encode(&mut out),
            Err(UberblockError::BlkPtrFutureBirthTxg {
                birth_txg: Txg::new(51),
                max_txg: Txg::new(50),
            })
        );
        let mut raw = valid_bytes;
        raw[UB_ALLOC_TREE_BP_RANGE.start + 8..UB_ALLOC_TREE_BP_RANGE.start + 16]
            .copy_from_slice(&51u64.to_le_bytes());
        recompute_checksum(&mut raw);
        assert_eq!(
            Uberblock::decode(&raw),
            Err(UberblockError::BlkPtrFutureBirthTxg {
                birth_txg: Txg::new(51),
                max_txg: Txg::new(50),
            })
        );

        // slot.root_bp.birth_txg > slot.txg (even though <= ub.txg!)
        let mut ub = base.clone();
        ub.snapshots[0].root_bp.birth_txg = Txg::new(21);
        assert_eq!(
            ub.encode(&mut out),
            Err(UberblockError::BlkPtrFutureBirthTxg {
                birth_txg: Txg::new(21),
                max_txg: Txg::new(20),
            })
        );
        let mut raw = valid_bytes;
        raw[slot0_root_birth_off..slot0_root_birth_off + 8].copy_from_slice(&21u64.to_le_bytes());
        recompute_checksum(&mut raw);
        assert_eq!(
            Uberblock::decode(&raw),
            Err(UberblockError::BlkPtrFutureBirthTxg {
                birth_txg: Txg::new(21),
                max_txg: Txg::new(20),
            })
        );

        // slot.deadlist_bp.birth_txg > ub.txg
        let mut ub = base.clone();
        ub.snapshots[0].deadlist_bp.birth_txg = Txg::new(51);
        assert_eq!(
            ub.encode(&mut out),
            Err(UberblockError::BlkPtrFutureBirthTxg {
                birth_txg: Txg::new(51),
                max_txg: Txg::new(50),
            })
        );
        let mut raw = valid_bytes;
        raw[slot0_dl_birth_off..slot0_dl_birth_off + 8].copy_from_slice(&51u64.to_le_bytes());
        recompute_checksum(&mut raw);
        assert_eq!(
            Uberblock::decode(&raw),
            Err(UberblockError::BlkPtrFutureBirthTxg {
                birth_txg: Txg::new(51),
                max_txg: Txg::new(50),
            })
        );
        assert_eq!(out, [0xDDu8; BLOCK_SIZE]);
    }

    #[test]
    fn total_ring_corruption_fails_closed_under_min_txg() {
        let layout = sample_layout();
        let mut dev = MemBlockIo::new(layout.total_blocks());

        // All 64 slots zeroed
        assert_eq!(open_newest_uberblock(&mut dev, layout, None), Ok(None));
        assert_eq!(
            open_newest_uberblock(&mut dev, layout, Some(Txg::ZERO)),
            Ok(None)
        );
        assert_eq!(
            open_newest_uberblock(&mut dev, layout, Some(Txg::new(40))),
            Err(UberblockError::RewindRejected {
                found: Txg::ZERO,
                min_txg: Txg::new(40),
            })
        );

        // All 64 slots populated with corrupted bytes
        for slot in 0..UBERBLOCK_RING_SLOTS {
            dev.corrupt_byte(BlockId::new(slot), 0, 0xA5);
            dev.corrupt_byte(BlockId::new(layout.mirror_ub_start().get() + slot), 0, 0x5A);
        }
        assert_eq!(
            open_newest_uberblock(&mut dev, layout, Some(Txg::new(40))),
            Err(UberblockError::RewindRejected {
                found: Txg::ZERO,
                min_txg: Txg::new(40),
            })
        );
    }
}
