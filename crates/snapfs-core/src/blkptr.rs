//! 64-byte little-endian `BlkPtr` codec (`docs/skyuos-design.md` §6.1).

use core::fmt;

use crate::types::{BlockId, Txg, BLOCK_SIZE, SECTORS_PER_BLOCK};

/// Encoded size of one `BlkPtr` in bytes.
///
/// A 4 KiB indirect block holds exactly [`BLKPTRS_PER_INDIRECT`] pointers with no header.
pub const BLKPTR_LEN: usize = 64;

/// Number of [`BlkPtr`] entries per 4 KiB indirect block (`4096 / 64 = 64`).
pub const BLKPTRS_PER_INDIRECT: usize = BLOCK_SIZE / BLKPTR_LEN;

/// Maximum valid physical length in 512-byte sectors for a single 4 KiB block.
pub const MAX_PHYS_LEN_SECTORS: u16 = SECTORS_PER_BLOCK as u16;

/// Maximum valid tree level (3-bit field: `0..=7`, where `0` is a leaf).
pub const MAX_LEVEL: u8 = 7;

/// Bit mask for the compression field in `flags` (bits `0..=1`).
pub const FLAG_COMPRESSION_MASK: u16 = 0x0003;

/// Bit shift for the 3-bit tree level field in `flags` (bits `2..=4`).
pub const FLAG_LEVEL_SHIFT: u32 = 2;

/// Bit mask for the 3-bit tree level field in `flags` (bits `2..=4`).
pub const FLAG_LEVEL_MASK: u16 = 0x001C;

/// Bit mask for undefined/reserved bits in `flags` (bits `5..=7`, must be `0`).
pub const FLAG_RESERVED_MASK: u16 = 0x00E0;

/// Bit shift for the 8-bit object type field in `flags` (bits `8..=15`).
pub const FLAG_OBJ_TYPE_SHIFT: u32 = 8;

const OFFSET_BLOCKS_START: usize = 0;
const BIRTH_TXG_START: usize = 8;
const PHYS_LEN_START: usize = 16;
const FLAGS_START: usize = 18;
const RESERVED_LOW_RANGE: core::ops::Range<usize> = 20..24;
const PHYS_BLAKE3_RANGE: core::ops::Range<usize> = 24..40;
const LOGICAL_BLAKE3_RANGE: core::ops::Range<usize> = 40..56;
const RESERVED_HIGH_RANGE: core::ops::Range<usize> = 56..64;

/// Compression algorithm encoded in bits `0..=1` of `BlkPtr::flags`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Compression {
    /// Uncompressed payload (`0`).
    #[default]
    None = 0,
    /// LZ4-compressed payload (`1`).
    Lz4 = 1,
}

impl Compression {
    /// Decodes a compression algorithm from raw flag bits (`0..=3`).
    pub const fn from_bits(bits: u8) -> Result<Self, BlkPtrError> {
        match bits {
            0 => Ok(Self::None),
            1 => Ok(Self::Lz4),
            other => Err(BlkPtrError::InvalidCompression(other)),
        }
    }

    /// Returns the 2-bit on-disk encoding for this compression algorithm.
    #[inline]
    pub const fn to_bits(self) -> u8 {
        self as u8
    }
}

/// Errors produced when validating, encoding, or decoding a [`BlkPtr`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum BlkPtrError {
    /// One or more reserved bytes (`[20..24]` or `[56..64]`) were nonzero.
    InvalidReservedBytes,
    /// Compression bits (`flags` bits `0..=1`) contained an unsupported value (`2` or `3`).
    InvalidCompression(u8),
    /// Undefined `flags` bits (`bits 5..=7`) were nonzero.
    InvalidFlags(u16),
    /// Tree level exceeded [`MAX_LEVEL`] (`7`).
    InvalidLevel(u8),
    /// `phys_len_sectors` exceeded [`MAX_PHYS_LEN_SECTORS`] (`8`), was `0` for a non-hole,
    /// or was nonzero for a sparse hole.
    InvalidPhysLen(u16),
    /// Input or output slice length did not equal [`BLKPTR_LEN`] (`64`).
    InvalidSliceLen(usize),
}

impl fmt::Display for BlkPtrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidReservedBytes => f.write_str("nonzero reserved bytes in BlkPtr"),
            Self::InvalidCompression(bits) => {
                write!(f, "invalid BlkPtr compression bits: {bits}")
            }
            Self::InvalidFlags(flags) => write!(f, "invalid reserved BlkPtr flags: {flags:#06x}"),
            Self::InvalidLevel(level) => write!(f, "invalid BlkPtr tree level: {level}"),
            Self::InvalidPhysLen(len) => {
                write!(f, "invalid BlkPtr phys_len_sectors: {len}")
            }
            Self::InvalidSliceLen(len) => {
                write!(
                    f,
                    "invalid BlkPtr slice length: expected {BLKPTR_LEN}, got {len}"
                )
            }
        }
    }
}

/// SnapFS 64-byte block pointer.
///
/// The in-memory representation uses typed fields to prevent invalid compression
/// values; on-disk serialization is always explicit little-endian byte-by-byte
/// matching `docs/skyuos-design.md` §6.1:
///
/// | Offset | Size | Field | Encoding |
/// | :--- | :--- | :--- | :--- |
/// | 0 | 8 | `offset_blocks` | `u64` LE |
/// | 8 | 8 | `birth_txg` | `u64` LE |
/// | 16 | 2 | `phys_len_sectors` | `u16` LE (`1..=8`, or `0` for hole) |
/// | 18 | 2 | `flags` | `u16` LE (bits 0..=1 comp, 2..=4 level, 5..=7 zero, 8..=15 obj_type) |
/// | 20 | 4 | reserved | zero |
/// | 24 | 16 | `phys_blake3` | raw bytes |
/// | 40 | 16 | `logical_blake3` | raw bytes |
/// | 56 | 8 | reserved | zero |
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BlkPtr {
    /// 4 KiB logical block offset (`BlockId::HOLE` / `0` for a sparse hole).
    pub offset_blocks: BlockId,
    /// TXG in which this block was allocated (max of subtree).
    pub birth_txg: Txg,
    /// Compressed physical length in 512-byte sectors (`1..=8` for allocated blocks, `0` for hole).
    pub phys_len_sectors: u16,
    /// Compression algorithm stored in `flags` bits `0..=1`.
    pub compression: Compression,
    /// Tree level stored in `flags` bits `2..=4` (`0` = leaf, max `7`).
    pub level: u8,
    /// Object type stored in `flags` bits `8..=15`.
    pub obj_type: u8,
    /// 128-bit truncated BLAKE3 digest of the stored (physical) payload.
    pub phys_blake3: [u8; 16],
    /// 128-bit truncated BLAKE3 digest of the logical projection.
    pub logical_blake3: [u8; 16],
}

impl BlkPtr {
    /// Returns the canonical all-zero sparse hole block pointer.
    #[inline]
    pub const fn hole() -> Self {
        Self {
            offset_blocks: BlockId::HOLE,
            birth_txg: Txg::ZERO,
            phys_len_sectors: 0,
            compression: Compression::None,
            level: 0,
            obj_type: 0,
            phys_blake3: [0; 16],
            logical_blake3: [0; 16],
        }
    }

    /// Returns `true` if this block pointer represents a sparse hole (`offset_blocks == 0`).
    #[inline]
    pub const fn is_hole(&self) -> bool {
        self.offset_blocks.is_hole()
    }

    /// Packs `compression`, `level`, and `obj_type` into the 16-bit `flags` field.
    pub const fn encode_flags(&self) -> Result<u16, BlkPtrError> {
        if self.level > MAX_LEVEL {
            return Err(BlkPtrError::InvalidLevel(self.level));
        }
        let comp = self.compression.to_bits() as u16;
        let level = (self.level as u16) << FLAG_LEVEL_SHIFT;
        let obj_type = (self.obj_type as u16) << FLAG_OBJ_TYPE_SHIFT;
        Ok(comp | level | obj_type)
    }

    /// Unpacks and validates `(compression, level, obj_type)` from a raw 16-bit `flags` field.
    pub const fn decode_flags(flags: u16) -> Result<(Compression, u8, u8), BlkPtrError> {
        if (flags & FLAG_RESERVED_MASK) != 0 {
            return Err(BlkPtrError::InvalidFlags(flags));
        }
        let comp_bits = (flags & FLAG_COMPRESSION_MASK) as u8;
        let compression = match Compression::from_bits(comp_bits) {
            Ok(c) => c,
            Err(e) => return Err(e),
        };
        let level = ((flags & FLAG_LEVEL_MASK) >> FLAG_LEVEL_SHIFT) as u8;
        let obj_type = (flags >> FLAG_OBJ_TYPE_SHIFT) as u8;
        Ok((compression, level, obj_type))
    }

    /// Encodes this `BlkPtr` into `out` in canonical 64-byte little-endian format.
    ///
    /// Reserved bytes (`[20..24]` and `[56..64]`) are always zeroed. On error, `out`
    /// is left unmodified.
    pub fn encode(&self, out: &mut [u8; BLKPTR_LEN]) -> Result<(), BlkPtrError> {
        validate_phys_len(self.offset_blocks, self.phys_len_sectors)?;
        let flags = self.encode_flags()?;

        let offset_bytes = self.offset_blocks.get().to_le_bytes();
        let txg_bytes = self.birth_txg.get().to_le_bytes();
        let len_bytes = self.phys_len_sectors.to_le_bytes();
        let flag_bytes = flags.to_le_bytes();

        out[OFFSET_BLOCKS_START..OFFSET_BLOCKS_START + 8].copy_from_slice(&offset_bytes);
        out[BIRTH_TXG_START..BIRTH_TXG_START + 8].copy_from_slice(&txg_bytes);
        out[PHYS_LEN_START..PHYS_LEN_START + 2].copy_from_slice(&len_bytes);
        out[FLAGS_START..FLAGS_START + 2].copy_from_slice(&flag_bytes);
        out[RESERVED_LOW_RANGE].fill(0);
        out[PHYS_BLAKE3_RANGE].copy_from_slice(&self.phys_blake3);
        out[LOGICAL_BLAKE3_RANGE].copy_from_slice(&self.logical_blake3);
        out[RESERVED_HIGH_RANGE].fill(0);
        Ok(())
    }

    /// Encodes this `BlkPtr` and returns the 64-byte little-endian array.
    pub fn to_bytes(&self) -> Result<[u8; BLKPTR_LEN], BlkPtrError> {
        let mut buf = [0u8; BLKPTR_LEN];
        self.encode(&mut buf)?;
        Ok(buf)
    }

    /// Decodes a `BlkPtr` from its canonical 64-byte little-endian representation.
    ///
    /// Rejects nonzero reserved bytes, undefined `flags` bits, invalid compression
    /// values, `phys_len_sectors > 8`, `phys_len_sectors == 0` on non-hole pointers,
    /// and nonzero `phys_len_sectors` on hole pointers.
    pub fn decode(src: &[u8; BLKPTR_LEN]) -> Result<Self, BlkPtrError> {
        if src[RESERVED_LOW_RANGE] != [0u8; 4] || src[RESERVED_HIGH_RANGE] != [0u8; 8] {
            return Err(BlkPtrError::InvalidReservedBytes);
        }

        let offset_blocks = BlockId::new(u64::from_le_bytes([
            src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
        ]));
        let birth_txg = Txg::new(u64::from_le_bytes([
            src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
        ]));
        let phys_len_sectors = u16::from_le_bytes([src[16], src[17]]);
        let flags = u16::from_le_bytes([src[18], src[19]]);

        let (compression, level, obj_type) = Self::decode_flags(flags)?;
        validate_phys_len(offset_blocks, phys_len_sectors)?;

        let mut phys_blake3 = [0u8; 16];
        phys_blake3.copy_from_slice(&src[PHYS_BLAKE3_RANGE]);
        let mut logical_blake3 = [0u8; 16];
        logical_blake3.copy_from_slice(&src[LOGICAL_BLAKE3_RANGE]);

        Ok(Self {
            offset_blocks,
            birth_txg,
            phys_len_sectors,
            compression,
            level,
            obj_type,
            phys_blake3,
            logical_blake3,
        })
    }

    /// Encodes this `BlkPtr` into a byte slice of length exactly [`BLKPTR_LEN`].
    pub fn encode_into_slice(&self, out: &mut [u8]) -> Result<(), BlkPtrError> {
        let len = out.len();
        let array: &mut [u8; BLKPTR_LEN] = out
            .try_into()
            .map_err(|_| BlkPtrError::InvalidSliceLen(len))?;
        self.encode(array)
    }

    /// Decodes a `BlkPtr` from a byte slice of length exactly [`BLKPTR_LEN`].
    pub fn decode_from_slice(src: &[u8]) -> Result<Self, BlkPtrError> {
        let array: &[u8; BLKPTR_LEN] = src
            .try_into()
            .map_err(|_| BlkPtrError::InvalidSliceLen(src.len()))?;
        Self::decode(array)
    }
}

const fn validate_phys_len(
    offset_blocks: BlockId,
    phys_len_sectors: u16,
) -> Result<(), BlkPtrError> {
    if phys_len_sectors > MAX_PHYS_LEN_SECTORS {
        return Err(BlkPtrError::InvalidPhysLen(phys_len_sectors));
    }
    if offset_blocks.is_hole() && phys_len_sectors != 0 {
        return Err(BlkPtrError::InvalidPhysLen(phys_len_sectors));
    }
    if !offset_blocks.is_hole() && phys_len_sectors == 0 {
        return Err(BlkPtrError::InvalidPhysLen(phys_len_sectors));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact 64-byte test vector from `docs/skyuos-design.md` §6.1.
    const SPEC_VECTOR: [u8; BLKPTR_LEN] = [
        0x20, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x08, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    fn spec_blkptr() -> BlkPtr {
        BlkPtr {
            offset_blocks: BlockId::new(2080),
            birth_txg: Txg::new(101),
            phys_len_sectors: 8,
            compression: Compression::Lz4,
            level: 0,
            obj_type: 2,
            phys_blake3: [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ],
            logical_blake3: [
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
                0x1e, 0x1f,
            ],
        }
    }

    #[test]
    fn constants_match_design() {
        assert_eq!(BLKPTR_LEN, 64);
        assert_eq!(BLKPTRS_PER_INDIRECT, 64);
        assert_eq!(BLKPTRS_PER_INDIRECT * BLKPTR_LEN, BLOCK_SIZE);
    }

    #[test]
    fn spec_vector_encode_and_decode() {
        let bp = spec_blkptr();
        assert!(!bp.is_hole());
        assert_eq!(bp.encode_flags(), Ok(0x0201));

        let encoded = bp.to_bytes().unwrap();
        assert_eq!(encoded, SPEC_VECTOR);

        // Encoding into a dirty buffer must zero reserved bytes.
        let mut dirty = [0xFFu8; BLKPTR_LEN];
        bp.encode(&mut dirty).unwrap();
        assert_eq!(dirty, SPEC_VECTOR);

        let decoded = BlkPtr::decode(&SPEC_VECTOR).unwrap();
        assert_eq!(decoded, bp);
    }

    #[test]
    fn hole_round_trip() {
        let hole = BlkPtr::hole();
        assert!(hole.is_hole());
        assert_eq!(hole, BlkPtr::default());

        let bytes = hole.to_bytes().unwrap();
        assert_eq!(bytes, [0u8; BLKPTR_LEN]);

        let decoded = BlkPtr::decode(&bytes).unwrap();
        assert_eq!(decoded, hole);
        assert!(decoded.is_hole());
    }

    #[test]
    fn rejects_every_nonzero_reserved_byte() {
        for idx in (20..24).chain(56..64) {
            let mut bytes = SPEC_VECTOR;
            bytes[idx] = 0x01;
            assert_eq!(
                BlkPtr::decode(&bytes),
                Err(BlkPtrError::InvalidReservedBytes),
                "expected rejection for reserved byte at offset {idx}"
            );
        }
    }

    #[test]
    fn rejects_undefined_flag_bits() {
        for bit in 5..=7 {
            let bad_flags = 0x0201u16 | (1u16 << bit);
            let mut bytes = SPEC_VECTOR;
            bytes[18..20].copy_from_slice(&bad_flags.to_le_bytes());
            assert_eq!(
                BlkPtr::decode(&bytes),
                Err(BlkPtrError::InvalidFlags(bad_flags)),
                "expected rejection for undefined flag bit {bit}"
            );
        }
    }

    #[test]
    fn rejects_invalid_compression_values() {
        for comp in [2u8, 3u8] {
            assert_eq!(
                Compression::from_bits(comp),
                Err(BlkPtrError::InvalidCompression(comp))
            );
            let bad_flags = (0x0200u16) | (comp as u16);
            let mut bytes = SPEC_VECTOR;
            bytes[18..20].copy_from_slice(&bad_flags.to_le_bytes());
            assert_eq!(
                BlkPtr::decode(&bytes),
                Err(BlkPtrError::InvalidCompression(comp))
            );
        }
    }

    #[test]
    fn rejects_invalid_level_on_encode() {
        let mut bp = spec_blkptr();
        bp.level = MAX_LEVEL;
        let encoded = bp.to_bytes().unwrap();
        assert_eq!(BlkPtr::decode(&encoded).unwrap().level, MAX_LEVEL);

        bp.level = 8;
        let mut out = [0xAAu8; BLKPTR_LEN];
        assert_eq!(bp.encode(&mut out), Err(BlkPtrError::InvalidLevel(8)));
        assert_eq!(out, [0xAAu8; BLKPTR_LEN]);
    }

    #[test]
    fn rejects_invalid_phys_len_sectors() {
        // phys_len_sectors > 8 rejected for both decode and encode.
        for bad_len in [9u16, u16::MAX] {
            let mut bytes = SPEC_VECTOR;
            bytes[16..18].copy_from_slice(&bad_len.to_le_bytes());
            assert_eq!(
                BlkPtr::decode(&bytes),
                Err(BlkPtrError::InvalidPhysLen(bad_len))
            );

            let mut bp = spec_blkptr();
            bp.phys_len_sectors = bad_len;
            assert_eq!(bp.to_bytes(), Err(BlkPtrError::InvalidPhysLen(bad_len)));
        }

        // phys_len_sectors == 0 rejected for non-hole pointers.
        let mut bytes = SPEC_VECTOR;
        bytes[16..18].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(BlkPtr::decode(&bytes), Err(BlkPtrError::InvalidPhysLen(0)));

        let mut bp = spec_blkptr();
        bp.phys_len_sectors = 0;
        let mut out = [0x55u8; BLKPTR_LEN];
        assert_eq!(bp.encode(&mut out), Err(BlkPtrError::InvalidPhysLen(0)));
        assert_eq!(out, [0x55u8; BLKPTR_LEN]);

        // Nonzero phys_len_sectors (1..=8) rejected for sparse hole pointers.
        for bad_len in 1..=MAX_PHYS_LEN_SECTORS {
            let mut bytes = [0u8; BLKPTR_LEN];
            bytes[16..18].copy_from_slice(&bad_len.to_le_bytes());
            assert_eq!(
                BlkPtr::decode(&bytes),
                Err(BlkPtrError::InvalidPhysLen(bad_len))
            );

            let mut hole = BlkPtr::hole();
            hole.phys_len_sectors = bad_len;
            let mut out = [0x33u8; BLKPTR_LEN];
            assert_eq!(
                hole.encode(&mut out),
                Err(BlkPtrError::InvalidPhysLen(bad_len))
            );
            assert_eq!(out, [0x33u8; BLKPTR_LEN]);
        }
    }

    #[test]
    fn flags_round_trip_all_boundaries() {
        let bp = BlkPtr {
            offset_blocks: BlockId::new(u64::MAX),
            birth_txg: Txg::new(u64::MAX),
            phys_len_sectors: 1,
            compression: Compression::None,
            level: MAX_LEVEL,
            obj_type: u8::MAX,
            phys_blake3: [0xAB; 16],
            logical_blake3: [0xCD; 16],
        };
        let bytes = bp.to_bytes().unwrap();
        assert_eq!(BlkPtr::decode(&bytes), Ok(bp));
        assert_eq!(bp.encode_flags(), Ok(0xFF1C));
    }

    #[test]
    fn slice_helpers_validate_length() {
        let bp = spec_blkptr();
        let mut buf = [0u8; BLKPTR_LEN];
        bp.encode_into_slice(&mut buf).unwrap();
        assert_eq!(buf, SPEC_VECTOR);
        assert_eq!(BlkPtr::decode_from_slice(&buf), Ok(bp));

        let mut short = [0u8; BLKPTR_LEN - 1];
        assert_eq!(
            bp.encode_into_slice(&mut short),
            Err(BlkPtrError::InvalidSliceLen(BLKPTR_LEN - 1))
        );
        assert_eq!(
            BlkPtr::decode_from_slice(&short),
            Err(BlkPtrError::InvalidSliceLen(BLKPTR_LEN - 1))
        );

        let long = [0u8; BLKPTR_LEN + 1];
        assert_eq!(
            BlkPtr::decode_from_slice(&long),
            Err(BlkPtrError::InvalidSliceLen(BLKPTR_LEN + 1))
        );
    }
}
