//! 256-byte little-endian `Dnode` codec and logical digest projection
//! (`docs/skyuos-design.md` §6.1).
//!
//! Each 4 KiB dnode block holds exactly [`DNODES_PER_BLOCK`] (`16`) fixed-size
//! 256-byte dnodes with no block header. All serialization is explicit
//! byte-by-byte little-endian with zero `unsafe` code.

use core::fmt;
use core::ops::Range;

use crate::blkptr::{BlkPtr, BlkPtrError, BLKPTR_LEN};
use crate::codec::{DOMAIN_DNODE_BLOCK, LOGICAL_PTR_PROJECTION_LEN};
use crate::types::BLOCK_SIZE;
use crate::uberblock::ObjectType;

/// Encoded size of one `Dnode` in bytes.
pub const DNODE_LEN: usize = 256;

/// Number of [`Dnode`] entries per 4 KiB dnode block (`4096 / 256 = 16`).
pub const DNODES_PER_BLOCK: usize = BLOCK_SIZE / DNODE_LEN;

/// Maximum supported tree height (`nlevels`) for a non-free dnode.
///
/// With fan-out 64, a tree of height `nlevels` addresses `64^(nlevels - 1)`
/// 4 KiB blocks. `MAX_NLEVELS = 5` covers `64^4 = 16,777,216` blocks (64 GiB).
pub const MAX_NLEVELS: u8 = 5;

/// Number of bytes in a single dnode's logical digest projection.
///
/// Layout: `obj_type` (1) + `nlevels` (1) + `mode` (4) + `size` (8) + `uid` (4)
/// + `gid` (4) + `nlink` (4) + `flags` (4) + `atime_ns` (8) + `mtime_ns` (8)
/// + `ctime_ns` (8) + `root_bp` projection (18) = 72 bytes.
///
/// `generation` and `used_blocks` are intentionally excluded per §6.1.
pub const LOGICAL_DNODE_PROJECTION_LEN: usize =
    1 + 1 + 4 + 8 + 16 + 24 + LOGICAL_PTR_PROJECTION_LEN;

const OBJ_TYPE_OFFSET: usize = 0;
const NLEVELS_OFFSET: usize = 1;
const RESERVED0_RANGE: Range<usize> = 2..4;
const MODE_RANGE: Range<usize> = 4..8;
const SIZE_RANGE: Range<usize> = 8..16;
const GENERATION_RANGE: Range<usize> = 16..24;
const UID_RANGE: Range<usize> = 24..28;
const GID_RANGE: Range<usize> = 28..32;
const NLINK_RANGE: Range<usize> = 32..36;
const FLAGS_RANGE: Range<usize> = 36..40;
const ATIME_NS_RANGE: Range<usize> = 40..48;
const MTIME_NS_RANGE: Range<usize> = 48..56;
const CTIME_NS_RANGE: Range<usize> = 56..64;
const ROOT_BP_RANGE: Range<usize> = 64..128;
const USED_BLOCKS_RANGE: Range<usize> = 128..136;
const RESERVED1_RANGE: Range<usize> = 136..256;

/// Errors produced when validating, encoding, or decoding a [`Dnode`] or dnode block.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DnodeError {
    /// Raw `obj_type` byte did not match any known [`ObjectType`] tag.
    UnknownObjectType(u8),
    /// `nlevels` was invalid (`!= 0` for `None`/free, or not in `1..=MAX_NLEVELS`
    /// for non-free dnodes, or `> MAX_NLEVELS` in [`max_blocks_for_nlevels`]).
    InvalidNlevels(u8),
    /// One or more reserved bytes (`[2..4]` or `[136..256]`) were nonzero.
    NonZeroReservedBytes,
    /// A `Free` (`ObjectType::None`) dnode contained nonzero metadata or a
    /// non-hole `root_bp`.
    NonCanonicalFreeDnode,
    /// Non-hole `root_bp.level` did not equal `dnode.nlevels - 1`.
    RootLevelMismatch {
        /// Expected root block pointer level (`nlevels - 1`).
        expected: u8,
        /// Actual level found in `root_bp`.
        found: u8,
    },
    /// Non-hole `root_bp.obj_type` did not match `dnode.obj_type`.
    RootObjectTypeMismatch {
        /// Expected object type from the dnode header.
        expected: ObjectType,
        /// Actual raw object type byte found in `root_bp`.
        found: u8,
    },
    /// Embedded `root_bp` failed [`BlkPtr`] validation or codec.
    BlkPtr(BlkPtrError),
    /// Input or output slice length did not equal [`DNODE_LEN`] (`256`).
    InvalidSliceLen(usize),
}

impl fmt::Display for DnodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownObjectType(tag) => write!(f, "unknown dnode object type: {tag}"),
            Self::InvalidNlevels(nlevels) => write!(f, "invalid dnode nlevels: {nlevels}"),
            Self::NonZeroReservedBytes => f.write_str("nonzero reserved bytes in dnode"),
            Self::NonCanonicalFreeDnode => {
                f.write_str("free dnode must be canonical (all zero fields and hole root_bp)")
            }
            Self::RootLevelMismatch { expected, found } => write!(
                f,
                "dnode root_bp level mismatch: expected {expected}, found {found}"
            ),
            Self::RootObjectTypeMismatch { expected, found } => write!(
                f,
                "dnode root_bp obj_type mismatch: expected {expected:?}, found {found}"
            ),
            Self::BlkPtr(err) => write!(f, "invalid dnode root_bp: {err}"),
            Self::InvalidSliceLen(len) => write!(
                f,
                "invalid dnode slice length: expected {DNODE_LEN}, got {len}"
            ),
        }
    }
}

impl core::error::Error for DnodeError {}

impl From<BlkPtrError> for DnodeError {
    #[inline]
    fn from(err: BlkPtrError) -> Self {
        Self::BlkPtr(err)
    }
}

/// On-disk 256-byte SnapFS dnode descriptor.
///
/// Byte layout (little-endian, zero `unsafe`):
///
/// | Offset | Size | Field | Encoding |
/// | :--- | :--- | :--- | :--- |
/// | 0 | 1 | `obj_type` | `u8` ([`ObjectType`]; `0 = None`/free) |
/// | 1 | 1 | `nlevels` | `u8` (`0` iff free; `1..=5` otherwise) |
/// | 2 | 2 | reserved0 | zero |
/// | 4 | 4 | `mode` | `u32` LE |
/// | 8 | 8 | `size` | `u64` LE |
/// | 16 | 8 | `generation` | `u64` LE (excluded from logical digest) |
/// | 24 | 4 | `uid` | `u32` LE |
/// | 28 | 4 | `gid` | `u32` LE |
/// | 32 | 4 | `nlink` | `u32` LE |
/// | 36 | 4 | `flags` | `u32` LE |
/// | 40 | 8 | `atime_ns` | `u64` LE |
/// | 48 | 8 | `mtime_ns` | `u64` LE |
/// | 56 | 8 | `ctime_ns` | `u64` LE |
/// | 64 | 64 | `root_bp` | encoded [`BlkPtr`] |
/// | 128 | 8 | `used_blocks` | `u64` LE (excluded from logical digest) |
/// | 136 | 120 | reserved1 | zero |
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Dnode {
    /// Object type (`ObjectType::None` indicates a free dnode slot).
    pub obj_type: ObjectType,
    /// Height of this object's fan-out-64 tree (`0` iff free, else `1..=MAX_NLEVELS`).
    pub nlevels: u8,
    /// POSIX file mode / type bits.
    pub mode: u32,
    /// Logical size in bytes.
    pub size: u64,
    /// Object creation / reuse generation (local TXG; excluded from logical digest).
    pub generation: u64,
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
    /// Root block pointer of this object's tree (`BlkPtr::hole()` if empty).
    pub root_bp: BlkPtr,
    /// Physical space accounting in blocks (excluded from logical digest).
    pub used_blocks: u64,
}

impl Default for Dnode {
    #[inline]
    fn default() -> Self {
        Self::free()
    }
}

impl Dnode {
    /// Returns the canonical all-zero free dnode (`ObjectType::None`).
    #[inline]
    pub const fn free() -> Self {
        Self {
            obj_type: ObjectType::None,
            nlevels: 0,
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
        }
    }

    /// Returns `true` if this dnode slot is free (`ObjectType::None`).
    #[inline]
    pub const fn is_free(&self) -> bool {
        matches!(self.obj_type, ObjectType::None)
    }

    /// Validates all structural invariants of this dnode without modifying `self`.
    pub fn validate(&self) -> Result<(), DnodeError> {
        if self.obj_type == ObjectType::None {
            if self.nlevels != 0 {
                return Err(DnodeError::InvalidNlevels(self.nlevels));
            }
            if *self != Self::free() {
                return Err(DnodeError::NonCanonicalFreeDnode);
            }
            return Ok(());
        }

        if self.nlevels == 0 || self.nlevels > MAX_NLEVELS {
            return Err(DnodeError::InvalidNlevels(self.nlevels));
        }

        let mut bp_tmp = [0u8; BLKPTR_LEN];
        self.root_bp.encode(&mut bp_tmp)?;

        if !self.root_bp.is_hole() {
            let expected_level = self.nlevels - 1;
            if self.root_bp.level != expected_level {
                return Err(DnodeError::RootLevelMismatch {
                    expected: expected_level,
                    found: self.root_bp.level,
                });
            }
            if self.root_bp.obj_type != self.obj_type.as_u8() {
                return Err(DnodeError::RootObjectTypeMismatch {
                    expected: self.obj_type,
                    found: self.root_bp.obj_type,
                });
            }
        }

        Ok(())
    }

    /// Encodes this dnode into canonical 256-byte little-endian format.
    ///
    /// On error, `out` is left unmodified.
    pub fn encode(&self, out: &mut [u8; DNODE_LEN]) -> Result<(), DnodeError> {
        self.validate()?;

        let mut root_bytes = [0u8; BLKPTR_LEN];
        self.root_bp.encode(&mut root_bytes)?;

        out[OBJ_TYPE_OFFSET] = self.obj_type.as_u8();
        out[NLEVELS_OFFSET] = self.nlevels;
        out[RESERVED0_RANGE].fill(0);
        out[MODE_RANGE].copy_from_slice(&self.mode.to_le_bytes());
        out[SIZE_RANGE].copy_from_slice(&self.size.to_le_bytes());
        out[GENERATION_RANGE].copy_from_slice(&self.generation.to_le_bytes());
        out[UID_RANGE].copy_from_slice(&self.uid.to_le_bytes());
        out[GID_RANGE].copy_from_slice(&self.gid.to_le_bytes());
        out[NLINK_RANGE].copy_from_slice(&self.nlink.to_le_bytes());
        out[FLAGS_RANGE].copy_from_slice(&self.flags.to_le_bytes());
        out[ATIME_NS_RANGE].copy_from_slice(&self.atime_ns.to_le_bytes());
        out[MTIME_NS_RANGE].copy_from_slice(&self.mtime_ns.to_le_bytes());
        out[CTIME_NS_RANGE].copy_from_slice(&self.ctime_ns.to_le_bytes());
        out[ROOT_BP_RANGE].copy_from_slice(&root_bytes);
        out[USED_BLOCKS_RANGE].copy_from_slice(&self.used_blocks.to_le_bytes());
        out[RESERVED1_RANGE].fill(0);
        Ok(())
    }

    /// Encodes this dnode and returns the 256-byte little-endian array.
    pub fn to_bytes(&self) -> Result<[u8; DNODE_LEN], DnodeError> {
        let mut buf = [0u8; DNODE_LEN];
        self.encode(&mut buf)?;
        Ok(buf)
    }

    /// Decodes and validates a dnode from its canonical 256-byte little-endian representation.
    pub fn decode(src: &[u8; DNODE_LEN]) -> Result<Self, DnodeError> {
        if src[RESERVED0_RANGE].iter().any(|&b| b != 0)
            || src[RESERVED1_RANGE].iter().any(|&b| b != 0)
        {
            return Err(DnodeError::NonZeroReservedBytes);
        }

        let obj_type = ObjectType::from_u8(src[OBJ_TYPE_OFFSET])
            .ok_or(DnodeError::UnknownObjectType(src[OBJ_TYPE_OFFSET]))?;
        let nlevels = src[NLEVELS_OFFSET];

        let root_bp = BlkPtr::decode_from_slice(&src[ROOT_BP_RANGE])?;

        let dnode = Self {
            obj_type,
            nlevels,
            mode: read_u32_le(&src[MODE_RANGE]),
            size: read_u64_le(&src[SIZE_RANGE]),
            generation: read_u64_le(&src[GENERATION_RANGE]),
            uid: read_u32_le(&src[UID_RANGE]),
            gid: read_u32_le(&src[GID_RANGE]),
            nlink: read_u32_le(&src[NLINK_RANGE]),
            flags: read_u32_le(&src[FLAGS_RANGE]),
            atime_ns: read_u64_le(&src[ATIME_NS_RANGE]),
            mtime_ns: read_u64_le(&src[MTIME_NS_RANGE]),
            ctime_ns: read_u64_le(&src[CTIME_NS_RANGE]),
            root_bp,
            used_blocks: read_u64_le(&src[USED_BLOCKS_RANGE]),
        };
        dnode.validate()?;
        Ok(dnode)
    }

    /// Encodes this dnode into a byte slice of length exactly [`DNODE_LEN`].
    pub fn encode_into_slice(&self, out: &mut [u8]) -> Result<(), DnodeError> {
        let len = out.len();
        let arr: &mut [u8; DNODE_LEN] = out
            .try_into()
            .map_err(|_| DnodeError::InvalidSliceLen(len))?;
        self.encode(arr)
    }

    /// Decodes a dnode from a byte slice of length exactly [`DNODE_LEN`].
    pub fn decode_from_slice(src: &[u8]) -> Result<Self, DnodeError> {
        let arr: &[u8; DNODE_LEN] = src
            .try_into()
            .map_err(|_| DnodeError::InvalidSliceLen(src.len()))?;
        Self::decode(arr)
    }
}

/// Returns the maximum number of 4 KiB logical blocks addressable by a tree of
/// height `nlevels`: `0` for `nlevels == 0`, and `64^(nlevels - 1)` for
/// `1..=MAX_NLEVELS`.
pub const fn max_blocks_for_nlevels(nlevels: u8) -> Result<u64, DnodeError> {
    if nlevels == 0 {
        return Ok(0);
    }
    if nlevels > MAX_NLEVELS {
        return Err(DnodeError::InvalidNlevels(nlevels));
    }
    Ok(1u64 << (6 * (nlevels - 1) as u32))
}

/// Computes the placement- and generation-independent logical BLAKE3-128 digest
/// over a 4 KiB dnode block using [`DOMAIN_DNODE_BLOCK`].
///
/// Each dnode projects to 72 bytes:
/// - Free dnodes (`ObjectType::None`) project to 72 zero bytes.
/// - Non-free dnodes project `obj_type`, `nlevels`, `mode`, `size`, `uid`, `gid`,
///   `nlink`, `flags`, `atime_ns`, `mtime_ns`, `ctime_ns` (all integer fields in
///   little-endian), followed by `(root_bp.level, root_bp.obj_type,
///   root_bp.logical_blake3)` (or 18 zero bytes if `root_bp.is_hole()`).
///
/// `generation`, `used_blocks`, `offset_blocks`, `birth_txg`,
/// `phys_len_sectors`, `compression`, and `phys_blake3` are excluded per §6.1.
pub fn logical_blake3_dnode_block(
    dnodes: &[Dnode; DNODES_PER_BLOCK],
) -> Result<[u8; 16], DnodeError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_DNODE_BLOCK);

    for dnode in dnodes {
        dnode.validate()?;
        if dnode.is_free() {
            hasher.update(&[0u8; LOGICAL_DNODE_PROJECTION_LEN]);
            continue;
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
            hasher.update(&[0u8; LOGICAL_PTR_PROJECTION_LEN]);
        } else {
            let mut proj = [0u8; LOGICAL_PTR_PROJECTION_LEN];
            proj[0] = dnode.root_bp.level;
            proj[1] = dnode.root_bp.obj_type;
            proj[2..].copy_from_slice(&dnode.root_bp.logical_blake3);
            hasher.update(&proj);
        }
    }

    let hash = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash.as_bytes()[..16]);
    Ok(out)
}

/// Validates and encodes [`DNODES_PER_BLOCK`] (`16`) dnodes into a 4 KiB block.
///
/// Validates all entries before modifying `out`, so `out` stays untouched on error.
pub fn encode_dnode_block(
    dnodes: &[Dnode; DNODES_PER_BLOCK],
    out: &mut [u8; BLOCK_SIZE],
) -> Result<(), DnodeError> {
    for dnode in dnodes {
        dnode.validate()?;
    }

    let (slots, _) = out.as_chunks_mut::<DNODE_LEN>();
    for (dnode, slot) in dnodes.iter().zip(slots.iter_mut()) {
        dnode.encode(slot)?;
    }
    Ok(())
}

/// Decodes and validates [`DNODES_PER_BLOCK`] (`16`) dnodes from a 4 KiB block.
pub fn decode_dnode_block(src: &[u8; BLOCK_SIZE]) -> Result<[Dnode; DNODES_PER_BLOCK], DnodeError> {
    let (slots, _) = src.as_chunks::<DNODE_LEN>();
    let mut out = [Dnode::free(); DNODES_PER_BLOCK];
    for (slot, dst) in slots.iter().zip(out.iter_mut()) {
        *dst = Dnode::decode(slot)?;
    }
    Ok(out)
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
    use super::*;
    use crate::blkptr::Compression;
    use crate::types::{BlockId, Txg};

    fn sample_bp(level: u8, obj_type: ObjectType) -> BlkPtr {
        BlkPtr {
            offset_blocks: BlockId::new(2080),
            birth_txg: Txg::new(42),
            phys_len_sectors: 8,
            compression: Compression::None,
            level,
            obj_type: obj_type.as_u8(),
            phys_blake3: [0x11; 16],
            logical_blake3: [0x22; 16],
        }
    }

    fn sample_dnode(obj_type: ObjectType, nlevels: u8, root_bp: BlkPtr) -> Dnode {
        Dnode {
            obj_type,
            nlevels,
            mode: 0o100_644,
            size: 12_345,
            generation: 100,
            uid: 1000,
            gid: 1001,
            nlink: 2,
            flags: 0x05,
            atime_ns: 1_700_000_000_000_000_001,
            mtime_ns: 1_700_000_000_000_000_002,
            ctime_ns: 1_700_000_000_000_000_003,
            root_bp,
            used_blocks: 7,
        }
    }

    #[test]
    fn constants_match_spec() {
        assert_eq!(DNODE_LEN, 256);
        assert_eq!(DNODES_PER_BLOCK, 16);
        assert_eq!(DNODES_PER_BLOCK * DNODE_LEN, BLOCK_SIZE);
        assert_eq!(MAX_NLEVELS, 5);
        assert_eq!(LOGICAL_DNODE_PROJECTION_LEN, 72);
    }

    #[test]
    fn free_dnode_round_trip_and_canonical_enforcement() {
        let free = Dnode::free();
        assert!(free.is_free());
        assert_eq!(free, Dnode::default());

        let bytes = free.to_bytes().unwrap();
        assert_eq!(bytes, [0u8; DNODE_LEN]);
        assert_eq!(Dnode::decode(&bytes), Ok(free));

        // Nonzero nlevels on free dnode rejected.
        let mut bad = free;
        bad.nlevels = 1;
        assert_eq!(bad.to_bytes(), Err(DnodeError::InvalidNlevels(1)));
        let mut raw = [0u8; DNODE_LEN];
        raw[1] = 1;
        assert_eq!(Dnode::decode(&raw), Err(DnodeError::InvalidNlevels(1)));

        // Non-hole root_bp on free dnode rejected.
        let mut bad_bp = free;
        bad_bp.root_bp = sample_bp(0, ObjectType::FileData);
        assert_eq!(bad_bp.to_bytes(), Err(DnodeError::NonCanonicalFreeDnode));

        // Every metadata field being nonzero on a free dnode is rejected.
        let mut bad_meta = free;
        bad_meta.size = 1;
        assert_eq!(bad_meta.to_bytes(), Err(DnodeError::NonCanonicalFreeDnode));
        let mut bad_gen = free;
        bad_gen.generation = 1;
        assert_eq!(bad_gen.to_bytes(), Err(DnodeError::NonCanonicalFreeDnode));
        let mut bad_used = free;
        bad_used.used_blocks = 1;
        assert_eq!(bad_used.to_bytes(), Err(DnodeError::NonCanonicalFreeDnode));
    }

    #[test]
    fn dnode_encode_decode_round_trip_and_dirty_buffer_zeroing() {
        let dnode = sample_dnode(ObjectType::FileData, 3, sample_bp(2, ObjectType::FileData));
        assert!(!dnode.is_free());

        let mut buf = [0xFFu8; DNODE_LEN];
        dnode.encode(&mut buf).unwrap();
        assert_eq!(&buf[RESERVED0_RANGE], &[0u8; 2]);
        assert_eq!(&buf[RESERVED1_RANGE], &[0u8; 120]);

        let decoded = Dnode::decode(&buf).unwrap();
        assert_eq!(decoded, dnode);

        // Slice helpers check exact length.
        let mut slice_buf = [0u8; DNODE_LEN];
        dnode.encode_into_slice(&mut slice_buf).unwrap();
        assert_eq!(slice_buf, buf);
        assert_eq!(Dnode::decode_from_slice(&slice_buf), Ok(dnode));
        assert_eq!(
            Dnode::decode_from_slice(&slice_buf[..DNODE_LEN - 1]),
            Err(DnodeError::InvalidSliceLen(DNODE_LEN - 1))
        );
    }

    #[test]
    fn rejects_every_nonzero_reserved_byte() {
        let dnode = sample_dnode(
            ObjectType::Directory,
            1,
            sample_bp(0, ObjectType::Directory),
        );
        let encoded = dnode.to_bytes().unwrap();

        for idx in RESERVED0_RANGE.chain(RESERVED1_RANGE) {
            let mut corrupted = encoded;
            corrupted[idx] = 0x01;
            assert_eq!(
                Dnode::decode(&corrupted),
                Err(DnodeError::NonZeroReservedBytes),
                "expected rejection for reserved byte at offset {idx}"
            );
        }
    }

    #[test]
    fn rejects_unknown_obj_type_invalid_nlevels_and_root_mismatches() {
        let valid = sample_dnode(ObjectType::FileData, 2, sample_bp(1, ObjectType::FileData));
        let mut bytes = valid.to_bytes().unwrap();
        bytes[OBJ_TYPE_OFFSET] = 8;
        assert_eq!(Dnode::decode(&bytes), Err(DnodeError::UnknownObjectType(8)));

        // Non-free dnode with nlevels == 0 or > MAX_NLEVELS rejected.
        for bad_nlevels in [0u8, MAX_NLEVELS + 1, u8::MAX] {
            let mut d = valid;
            d.nlevels = bad_nlevels;
            let mut out = [0xAAu8; DNODE_LEN];
            assert_eq!(
                d.encode(&mut out),
                Err(DnodeError::InvalidNlevels(bad_nlevels))
            );
            assert_eq!(out, [0xAAu8; DNODE_LEN]);
        }

        // Non-hole root_bp.level != nlevels - 1 rejected.
        let mut bad_level = valid;
        bad_level.root_bp.level = 0;
        assert_eq!(
            bad_level.to_bytes(),
            Err(DnodeError::RootLevelMismatch {
                expected: 1,
                found: 0
            })
        );

        // Non-hole root_bp.obj_type != dnode.obj_type rejected.
        let mut bad_type = valid;
        bad_type.root_bp.obj_type = ObjectType::Directory.as_u8();
        assert_eq!(
            bad_type.to_bytes(),
            Err(DnodeError::RootObjectTypeMismatch {
                expected: ObjectType::FileData,
                found: ObjectType::Directory.as_u8(),
            })
        );

        // Hole root_bp is allowed for any valid non-free dnode.
        let empty_file = sample_dnode(ObjectType::FileData, 1, BlkPtr::hole());
        let encoded = empty_file.to_bytes().unwrap();
        assert_eq!(Dnode::decode(&encoded), Ok(empty_file));
    }

    #[test]
    fn max_blocks_for_nlevels_matches_fanout_64() {
        assert_eq!(max_blocks_for_nlevels(0), Ok(0));
        assert_eq!(max_blocks_for_nlevels(1), Ok(1));
        assert_eq!(max_blocks_for_nlevels(2), Ok(64));
        assert_eq!(max_blocks_for_nlevels(3), Ok(4_096));
        assert_eq!(max_blocks_for_nlevels(4), Ok(262_144));
        assert_eq!(max_blocks_for_nlevels(5), Ok(16_777_216));
        assert_eq!(
            max_blocks_for_nlevels(6),
            Err(DnodeError::InvalidNlevels(6))
        );
    }

    #[test]
    fn dnode_block_round_trip_and_atomic_encode_error() {
        let mut dnodes = [Dnode::free(); DNODES_PER_BLOCK];
        dnodes[0] = sample_dnode(
            ObjectType::MetaDnode,
            1,
            sample_bp(0, ObjectType::MetaDnode),
        );
        dnodes[3] = sample_dnode(ObjectType::FileData, 2, BlkPtr::hole());
        dnodes[15] = sample_dnode(ObjectType::Symlink, 1, sample_bp(0, ObjectType::Symlink));

        let mut block = [0xEEu8; BLOCK_SIZE];
        encode_dnode_block(&dnodes, &mut block).unwrap();
        let decoded = decode_dnode_block(&block).unwrap();
        assert_eq!(decoded, dnodes);

        // Failing entry must leave `out` unmodified.
        dnodes[10].obj_type = ObjectType::FileData;
        dnodes[10].nlevels = 0;
        let mut untouched = [0x5Au8; BLOCK_SIZE];
        assert_eq!(
            encode_dnode_block(&dnodes, &mut untouched),
            Err(DnodeError::InvalidNlevels(0))
        );
        assert_eq!(untouched, [0x5Au8; BLOCK_SIZE]);
    }

    #[test]
    fn logical_digest_excludes_physical_fields_and_generation_and_used_blocks() {
        let mut a = [Dnode::free(); DNODES_PER_BLOCK];
        a[1] = sample_dnode(ObjectType::FileData, 2, sample_bp(1, ObjectType::FileData));
        let d_a = logical_blake3_dnode_block(&a).unwrap();

        // Mutate every excluded field: generation, used_blocks, offset_blocks,
        // birth_txg, phys_len_sectors, compression, phys_blake3.
        let mut b = a;
        b[1].generation = 999_999;
        b[1].used_blocks = 123_456;
        b[1].root_bp.offset_blocks = BlockId::new(9_999);
        b[1].root_bp.birth_txg = Txg::new(888);
        b[1].root_bp.phys_len_sectors = 3;
        b[1].root_bp.compression = Compression::Lz4;
        b[1].root_bp.phys_blake3 = [0xFE; 16];
        assert_eq!(logical_blake3_dnode_block(&b).unwrap(), d_a);

        // Mutating any logical field must change the digest.
        let mutations: [fn(&mut Dnode); 10] = [
            |d| d.mode ^= 1,
            |d| d.size += 1,
            |d| d.uid += 1,
            |d| d.gid += 1,
            |d| d.nlink += 1,
            |d| d.flags ^= 1,
            |d| d.atime_ns += 1,
            |d| d.mtime_ns += 1,
            |d| d.ctime_ns += 1,
            |d| d.root_bp.logical_blake3[0] ^= 0x01,
        ];
        for (i, mutate) in mutations.iter().enumerate() {
            let mut c = a;
            mutate(&mut c[1]);
            assert_ne!(
                logical_blake3_dnode_block(&c).unwrap(),
                d_a,
                "mutation {i} should change logical digest"
            );
        }

        // Changing obj_type / nlevels (with matching root_bp) changes the digest.
        let mut d_type = a;
        d_type[1].obj_type = ObjectType::Directory;
        d_type[1].root_bp.obj_type = ObjectType::Directory.as_u8();
        assert_ne!(logical_blake3_dnode_block(&d_type).unwrap(), d_a);

        let mut d_lvl = a;
        d_lvl[1].nlevels = 3;
        d_lvl[1].root_bp.level = 2;
        assert_ne!(logical_blake3_dnode_block(&d_lvl).unwrap(), d_a);

        // Hole vs non-hole root_bp changes the digest.
        let mut d_hole = a;
        d_hole[1].root_bp = BlkPtr::hole();
        assert_ne!(logical_blake3_dnode_block(&d_hole).unwrap(), d_a);
    }
}
