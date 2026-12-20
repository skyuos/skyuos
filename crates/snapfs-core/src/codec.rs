//! Physical/logical BLAKE3-128 digests, LZ4 block compression, and zero-hole
//! encoding for SnapFS (`docs/skyuos-design.md` §6.1).
//!
//! ## Physical vs. Logical Digests
//!
//! - [`phys_blake3_128`] computes the plain truncated BLAKE3-128 (first 16 bytes
//!   of BLAKE3-256) over the exact stored byte payload written to disk,
//!   including any zero sector padding up to `phys_len_sectors * SECTOR_SIZE`.
//!   It authenticates placement and encoding as well as content.
//! - Logical digests are domain-separated BLAKE3-128 hashes over a block's
//!   placement-independent logical projection:
//!   - [`DOMAIN_LEAF`] for uncompressed leaf data blocks ([`logical_blake3_leaf`]).
//!   - [`DOMAIN_PTR_BLOCK`] for indirect blocks ([`logical_blake3_ptr_entries`]).
//!   - [`DOMAIN_DNODE_BLOCK`] for dnode blocks.
//!   - [`DOMAIN_OBJSET_ROOT`] for object-set roots.
//!
//! ## LZ4 On-Disk Payload Format
//!
//! When LZ4 compression strictly saves at least one 512-byte sector
//! (`1 <= phys_len_sectors < SECTORS_PER_BLOCK`), the stored payload uses a
//! 2-byte little-endian compressed length prefix followed by the raw LZ4 block
//! bytes and zero padding to the next sector boundary:
//!
//! ```text
//! [comp_len_lo, comp_len_hi, compressed_bytes[0..comp_len], 0x00...]
//! ```
//!
//! Using an explicit `comp_len` prefix keeps decompression unambiguous in the
//! presence of trailing sector zero-padding. On decode, [`decode_block`]
//! verifies `phys_blake3` **before** touching or decompressing the payload, and
//! rejects nonzero trailing padding bytes even if `phys_blake3` matches.
//!
//! ## `BlockIo` 4 KiB Buffer vs. Hashed Sector Prefix
//!
//! [`BlockIo`](crate::BlockIo) transfers whole 4 KiB ([`BLOCK_SIZE`]) blocks,
//! whereas a compressed block's `phys_blake3` covers only its
//! `phys_len_sectors * SECTOR_SIZE` prefix:
//!
//! - Write [`EncodedBlock::io_block`] (the full zero-padded 4 KiB buffer) to
//!   `BlockIo::write_blocks`. Do **not** pass [`EncodedBlock::stored_bytes`]
//!   directly to `BlockIo::write_blocks`, as a sub-4 KiB prefix fails with
//!   [`BlockIoError::UnalignedLength`](crate::BlockIoError::UnalignedLength).
//! - Read a full 4 KiB block from `BlockIo::read_blocks`, then decode with
//!   [`decode_from_io_block`], which checks that trailing bytes past
//!   `phys_len_sectors * SECTOR_SIZE` are zero and passes only the exact sector
//!   prefix to [`decode_block`]. (Passing a 4 KiB buffer for a compressed block
//!   directly to [`decode_block`] returns [`CodecError::InvalidStoredLength`].)

use core::fmt;

use crate::blkptr::{
    BlkPtr, BlkPtrError, Compression, BLKPTRS_PER_INDIRECT, BLKPTR_LEN, MAX_PHYS_LEN_SECTORS,
};
use crate::types::{BLOCK_SIZE, SECTORS_PER_BLOCK, SECTOR_SIZE};

/// Domain separation tag for leaf data block logical digests.
pub const DOMAIN_LEAF: &[u8] = b"snapfs/logical/leaf/v1\0";

/// Domain separation tag for indirect pointer block logical digests.
pub const DOMAIN_PTR_BLOCK: &[u8] = b"snapfs/logical/ptr/v1\0";

/// Domain separation tag for dnode block logical digests.
pub const DOMAIN_DNODE_BLOCK: &[u8] = b"snapfs/logical/dnode/v1\0";

/// Domain separation tag for object-set root logical digests.
pub const DOMAIN_OBJSET_ROOT: &[u8] = b"snapfs/logical/objset/v1\0";

/// Size in bytes of the little-endian compressed length header for LZ4 blocks.
pub const LZ4_LEN_PREFIX: usize = 2;

/// Maximum total stored bytes for an LZ4 block so it strictly saves at least
/// one 512-byte sector compared to an uncompressed 4 KiB block (`7 * 512 = 3584`).
pub const MAX_LZ4_STORED_BYTES: usize = (SECTORS_PER_BLOCK - 1) * SECTOR_SIZE;

/// Maximum raw LZ4 compressed byte count that fits within
/// [`MAX_LZ4_STORED_BYTES`] after the 2-byte length header (`3582`).
pub const MAX_LZ4_COMPRESSED_BYTES: usize = MAX_LZ4_STORED_BYTES - LZ4_LEN_PREFIX;

/// Size in bytes of a single projected `BlkPtr` entry (`level`, `obj_type`,
/// and 16-byte `logical_blake3`).
pub const LOGICAL_PTR_PROJECTION_LEN: usize = 1 + 1 + 16;

/// Result of encoding a 4 KiB logical SnapFS block for on-disk storage.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum EncodedBlock {
    /// All-zero leaf block or all-hole indirect block; caller stores [`BlkPtr::hole()`].
    Hole,
    /// Allocated block payload ready to be written to disk.
    ///
    /// Only `&phys_bytes[..phys_len_sectors as usize * SECTOR_SIZE]` is written
    /// to disk and covered by `phys_blake3`.
    Stored {
        /// Compression algorithm used for `phys_bytes`.
        compression: Compression,
        /// Physical length in 512-byte sectors (`1..=8`).
        phys_len_sectors: u16,
        /// Buffer holding the stored payload in its prefix (zero-padded past
        /// `phys_len_sectors * SECTOR_SIZE`).
        phys_bytes: [u8; BLOCK_SIZE],
        /// Truncated BLAKE3-128 digest over `&phys_bytes[..phys_len_sectors * SECTOR_SIZE]`.
        phys_blake3: [u8; 16],
        /// Domain-separated BLAKE3-128 digest over the block's logical projection.
        logical_blake3: [u8; 16],
    },
}

impl EncodedBlock {
    /// Returns the exact hashed sector-aligned prefix
    /// (`phys_len_sectors * SECTOR_SIZE` bytes) covered by `phys_blake3` for
    /// [`EncodedBlock::Stored`], or `None` for [`EncodedBlock::Hole`].
    ///
    /// For compressed blocks this slice is shorter than [`BLOCK_SIZE`] and must
    /// **not** be passed directly to [`BlockIo::write_blocks`](crate::BlockIo::write_blocks);
    /// use [`Self::io_block`] for 4 KiB `BlockIo` writes.
    #[inline]
    pub fn stored_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Hole => None,
            Self::Stored {
                phys_len_sectors,
                phys_bytes,
                ..
            } => {
                let len = (*phys_len_sectors as usize).saturating_mul(SECTOR_SIZE);
                phys_bytes.get(..len)
            }
        }
    }

    /// Returns the full zero-padded 4 KiB ([`BLOCK_SIZE`]) buffer suitable for
    /// [`BlockIo::write_blocks`](crate::BlockIo::write_blocks), or `None` for
    /// [`EncodedBlock::Hole`].
    ///
    /// Bytes past `phys_len_sectors * SECTOR_SIZE` are guaranteed to be zero.
    /// When reading the block back from `BlockIo::read_blocks`, pass the 4 KiB
    /// buffer to [`decode_from_io_block`] (or slice `&block[..phys_len_sectors * SECTOR_SIZE]`
    /// before calling [`decode_block`]).
    #[inline]
    pub fn io_block(&self) -> Option<&[u8; BLOCK_SIZE]> {
        match self {
            Self::Hole => None,
            Self::Stored { phys_bytes, .. } => Some(phys_bytes),
        }
    }
}

/// Errors returned by [`decode_block`] and [`decode_from_io_block`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CodecError {
    /// `bp.phys_len_sectors` was not in `1..=8` (including `0` for a hole).
    PhysLengthOutOfRange(u16),
    /// Stored byte slice length did not equal `bp.phys_len_sectors * SECTOR_SIZE`
    /// (or [`BLOCK_SIZE`] for [`Compression::None`]).
    InvalidStoredLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length supplied.
        actual: usize,
    },
    /// `phys_blake3_128(stored)` did not match `bp.phys_blake3`.
    DigestMismatch,
    /// LZ4 header or compressed stream was invalid or failed to decompress.
    DecompressFailed,
    /// Trailing zero padding after the compressed payload (or after
    /// `phys_len_sectors * SECTOR_SIZE` in a 4 KiB `BlockIo` buffer) was nonzero.
    NonZeroPadding,
    /// Decompressed byte length did not equal [`BLOCK_SIZE`] (`4096`).
    InvalidDecodedLength(usize),
    /// Block pointer requested a compression algorithm unsupported by this decoder.
    UnsupportedCompression(Compression),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PhysLengthOutOfRange(len) => {
                write!(f, "physical length out of range: {len} sectors")
            }
            Self::InvalidStoredLength { expected, actual } => {
                write!(
                    f,
                    "invalid stored byte length: expected {expected}, got {actual}"
                )
            }
            Self::DigestMismatch => f.write_str("physical BLAKE3-128 digest mismatch"),
            Self::DecompressFailed => f.write_str("LZ4 decompression failed"),
            Self::NonZeroPadding => f.write_str("nonzero trailing padding in stored block"),
            Self::InvalidDecodedLength(len) => {
                write!(
                    f,
                    "invalid decoded block length: expected {BLOCK_SIZE}, got {len}"
                )
            }
            Self::UnsupportedCompression(comp) => {
                write!(f, "unsupported compression algorithm: {comp:?}")
            }
        }
    }
}

/// Truncates a 32-byte BLAKE3 hash to its first 16 bytes (BLAKE3-128).
#[inline]
fn truncate_128(hash: blake3::Hash) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash.as_bytes()[..16]);
    out
}

/// Computes the physical BLAKE3-128 digest over the exact stored bytes.
///
/// The input must be the exact sector-aligned slice written to disk
/// (`phys_len_sectors * SECTOR_SIZE`), including any trailing zero padding.
#[inline]
pub fn phys_blake3_128(stored_bytes: &[u8]) -> [u8; 16] {
    truncate_128(blake3::hash(stored_bytes))
}

/// Computes a domain-separated BLAKE3-128 digest over `domain || payload`.
#[inline]
pub fn logical_blake3_with_domain(domain: &[u8], payload: &[u8]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    truncate_128(hasher.finalize())
}

/// Computes the logical BLAKE3-128 digest for an uncompressed 4 KiB leaf data block.
#[inline]
pub fn logical_blake3_leaf(plain: &[u8; BLOCK_SIZE]) -> [u8; 16] {
    logical_blake3_with_domain(DOMAIN_LEAF, plain)
}

/// Computes the placement-independent logical BLAKE3-128 digest over a slice of
/// embedded [`BlkPtr`] entries under the given `domain`.
///
/// Each entry projects to 18 bytes:
/// - If `bp.is_hole()`: 18 zero bytes (`[0u8; 18]`).
/// - Otherwise: `[bp.level, bp.obj_type]` followed by `bp.logical_blake3`.
///
/// `offset_blocks`, `birth_txg`, `phys_len_sectors`, `compression`, and
/// `phys_blake3` are excluded so identical logical trees hash identically
/// regardless of physical placement.
pub fn logical_blake3_ptr_entries(domain: &[u8], entries: &[BlkPtr]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    for bp in entries {
        if bp.is_hole() {
            hasher.update(&[0u8; LOGICAL_PTR_PROJECTION_LEN]);
        } else {
            let mut proj = [0u8; LOGICAL_PTR_PROJECTION_LEN];
            proj[0] = bp.level;
            proj[1] = bp.obj_type;
            proj[2..].copy_from_slice(&bp.logical_blake3);
            hasher.update(&proj);
        }
    }
    truncate_128(hasher.finalize())
}

/// Returns `true` if every byte in `block` is `0`.
#[inline]
pub fn is_all_zero_block(block: &[u8; BLOCK_SIZE]) -> bool {
    block.iter().all(|&b| b == 0)
}

/// Encodes a 4 KiB plaintext leaf data block.
///
/// - If `plain` is all zeros, returns [`EncodedBlock::Hole`].
/// - If `try_lz4` is `true` and LZ4 compression (with its 2-byte LE length
///   prefix) fits in fewer than [`SECTORS_PER_BLOCK`] (8) 512-byte sectors,
///   returns [`EncodedBlock::Stored`] with [`Compression::Lz4`].
/// - Otherwise stores `plain` uncompressed with [`Compression::None`] and
///   `phys_len_sectors = 8`.
///
/// **Performance note:** the pinned `lz4_flex` 0.11.7 `compress_into`
/// allocates a zeroed boxed 4,096-entry `u16` hash table (`HashTable4KU16`,
/// 8 KiB via `alloc`) on every call, including for incompressible blocks.
/// Measure this cost in benchmarks before enabling compression by default;
/// reusable per-worker compressor state can be evaluated if it dominates.
pub fn encode_data_block(plain: &[u8; BLOCK_SIZE], try_lz4: bool) -> EncodedBlock {
    if is_all_zero_block(plain) {
        return EncodedBlock::Hole;
    }
    let logical_blake3 = logical_blake3_leaf(plain);
    encode_with_logical(plain, logical_blake3, try_lz4)
}

/// Validates, serializes into `plain_out`, digests, and optionally compresses a
/// 4 KiB indirect block holding [`BLKPTRS_PER_INDIRECT`] (64) [`BlkPtr`] entries.
///
/// Callers that also cache the plaintext indirect block (e.g., CoW tree writes)
/// can reuse `plain_out` instead of encoding all 64 pointers a second time.
/// Returns [`EncodedBlock::Hole`] if every entry is a valid sparse hole (in
/// which case `plain_out` is all zeros). On error, `plain_out` may be partially
/// written.
pub fn encode_indirect_block_into(
    ptrs: &[BlkPtr; BLKPTRS_PER_INDIRECT],
    try_lz4: bool,
    plain_out: &mut [u8; BLOCK_SIZE],
) -> Result<EncodedBlock, BlkPtrError> {
    let mut all_holes = true;

    for (i, bp) in ptrs.iter().enumerate() {
        let start = i * BLKPTR_LEN;
        let slot: &mut [u8; BLKPTR_LEN] = (&mut plain_out[start..start + BLKPTR_LEN])
            .try_into()
            .expect("BLOCK_SIZE is an exact multiple of BLKPTR_LEN");
        bp.encode(slot)?;
        if !bp.is_hole() {
            all_holes = false;
        }
    }

    if all_holes {
        return Ok(EncodedBlock::Hole);
    }

    let logical_blake3 = logical_blake3_ptr_entries(DOMAIN_PTR_BLOCK, ptrs);
    Ok(encode_with_logical(plain_out, logical_blake3, try_lz4))
}

/// Validates, serializes, digests, and optionally compresses a 4 KiB indirect
/// block holding [`BLKPTRS_PER_INDIRECT`] (64) [`BlkPtr`] entries.
///
/// Returns [`EncodedBlock::Hole`] if every entry is a valid sparse hole.
pub fn encode_indirect_block(
    ptrs: &[BlkPtr; BLKPTRS_PER_INDIRECT],
    try_lz4: bool,
) -> Result<EncodedBlock, BlkPtrError> {
    let mut plain = [0u8; BLOCK_SIZE];
    encode_indirect_block_into(ptrs, try_lz4, &mut plain)
}

/// Worst-case LZ4 output buffer size required by `lz4_flex::block::compress_into`.
const LZ4_SCRATCH_LEN: usize = lz4_flex::block::get_maximum_output_size(BLOCK_SIZE);

pub(crate) fn encode_with_logical(
    plain: &[u8; BLOCK_SIZE],
    logical_blake3: [u8; 16],
    try_lz4: bool,
) -> EncodedBlock {
    if try_lz4 {
        let mut scratch = [0u8; LZ4_SCRATCH_LEN];
        if let Ok(comp_len) = lz4_flex::block::compress_into(plain, &mut scratch) {
            if comp_len > 0 && comp_len <= MAX_LZ4_COMPRESSED_BYTES && comp_len <= u16::MAX as usize
            {
                let total_len = LZ4_LEN_PREFIX + comp_len;
                let sectors = total_len.div_ceil(SECTOR_SIZE);
                if (1..SECTORS_PER_BLOCK).contains(&sectors) {
                    let mut phys_bytes = [0u8; BLOCK_SIZE];
                    let len_prefix = (comp_len as u16).to_le_bytes();
                    phys_bytes[..LZ4_LEN_PREFIX].copy_from_slice(&len_prefix);
                    phys_bytes[LZ4_LEN_PREFIX..total_len].copy_from_slice(&scratch[..comp_len]);
                    let stored_len = sectors * SECTOR_SIZE;
                    let phys_blake3 = phys_blake3_128(&phys_bytes[..stored_len]);
                    return EncodedBlock::Stored {
                        compression: Compression::Lz4,
                        phys_len_sectors: sectors as u16,
                        phys_bytes,
                        phys_blake3,
                        logical_blake3,
                    };
                }
            }
        }
    }

    let phys_blake3 = phys_blake3_128(plain);
    EncodedBlock::Stored {
        compression: Compression::None,
        phys_len_sectors: MAX_PHYS_LEN_SECTORS,
        phys_bytes: *plain,
        phys_blake3,
        logical_blake3,
    }
}

/// Verifies and decodes a stored block payload described by `bp` into `out`.
///
/// Verification order (fail closed):
/// 1. `bp.phys_len_sectors` must be in `1..=8`.
/// 2. `stored.len()` must equal `bp.phys_len_sectors * SECTOR_SIZE`.
/// 3. `phys_blake3_128(stored)` must equal `bp.phys_blake3` **before** any copy
///    or decompression.
/// 4. For [`Compression::None`], `stored.len()` must equal [`BLOCK_SIZE`].
/// 5. For [`Compression::Lz4`], reads the 2-byte LE `comp_len`, validates
///    `comp_len > 0` and `2 + comp_len <= stored.len()`, confirms every trailing
///    padding byte after `2 + comp_len` is `0`, and decompresses into exactly
///    [`BLOCK_SIZE`] bytes.
///
/// On error, the contents of `out` should be treated as unspecified (and on
/// steps 1–3, `out` is not modified).
pub fn decode_block(
    stored: &[u8],
    bp: &BlkPtr,
    out: &mut [u8; BLOCK_SIZE],
) -> Result<(), CodecError> {
    if bp.phys_len_sectors == 0 || bp.phys_len_sectors > MAX_PHYS_LEN_SECTORS {
        return Err(CodecError::PhysLengthOutOfRange(bp.phys_len_sectors));
    }

    let expected_len = bp.phys_len_sectors as usize * SECTOR_SIZE;
    if stored.len() != expected_len {
        return Err(CodecError::InvalidStoredLength {
            expected: expected_len,
            actual: stored.len(),
        });
    }

    if phys_blake3_128(stored) != bp.phys_blake3 {
        return Err(CodecError::DigestMismatch);
    }

    decode_verified_prefix(stored, bp, out)
}

fn decode_verified_prefix(
    stored: &[u8],
    bp: &BlkPtr,
    out: &mut [u8; BLOCK_SIZE],
) -> Result<(), CodecError> {
    match bp.compression {
        Compression::None => {
            if stored.len() != BLOCK_SIZE {
                return Err(CodecError::InvalidStoredLength {
                    expected: BLOCK_SIZE,
                    actual: stored.len(),
                });
            }
            out.copy_from_slice(stored);
            Ok(())
        }
        Compression::Lz4 => {
            if stored.len() < LZ4_LEN_PREFIX {
                return Err(CodecError::DecompressFailed);
            }
            let comp_len = u16::from_le_bytes([stored[0], stored[1]]) as usize;
            if comp_len == 0 {
                return Err(CodecError::DecompressFailed);
            }
            let comp_end = LZ4_LEN_PREFIX
                .checked_add(comp_len)
                .ok_or(CodecError::DecompressFailed)?;
            if comp_end > stored.len() {
                return Err(CodecError::DecompressFailed);
            }
            if stored[comp_end..].iter().any(|&b| b != 0) {
                return Err(CodecError::NonZeroPadding);
            }

            let decoded_len =
                lz4_flex::block::decompress_into(&stored[LZ4_LEN_PREFIX..comp_end], out)
                    .map_err(|_| CodecError::DecompressFailed)?;
            if decoded_len != BLOCK_SIZE {
                return Err(CodecError::InvalidDecodedLength(decoded_len));
            }
            Ok(())
        }
    }
}

/// Decodes a block from a full 4 KiB ([`BLOCK_SIZE`]) buffer returned by
/// [`BlockIo::read_blocks`](crate::BlockIo::read_blocks).
///
/// Verification order (fail closed):
/// 1. `bp.phys_len_sectors` must be in `1..=8`.
/// 2. `phys_blake3_128(&block[..stored_len])` must equal `bp.phys_blake3`
///    **before** inspecting the unhashed tail (so overwritten blocks, e.g. on
///    a revoked send hold per §6.3, consistently report
///    [`CodecError::DigestMismatch`]).
/// 3. Every trailing byte past `stored_len = bp.phys_len_sectors * SECTOR_SIZE`
///    must be `0` (matching [`EncodedBlock::io_block`]).
/// 4. Decompresses or copies the verified prefix into `out`.
///
/// On error, `out` is left unmodified if validation fails before
/// decompression.
pub fn decode_from_io_block(
    block: &[u8; BLOCK_SIZE],
    bp: &BlkPtr,
    out: &mut [u8; BLOCK_SIZE],
) -> Result<(), CodecError> {
    if bp.phys_len_sectors == 0 || bp.phys_len_sectors > MAX_PHYS_LEN_SECTORS {
        return Err(CodecError::PhysLengthOutOfRange(bp.phys_len_sectors));
    }

    let stored_len = bp.phys_len_sectors as usize * SECTOR_SIZE;
    let stored = &block[..stored_len];
    if phys_blake3_128(stored) != bp.phys_blake3 {
        return Err(CodecError::DigestMismatch);
    }
    if block[stored_len..].iter().any(|&b| b != 0) {
        return Err(CodecError::NonZeroPadding);
    }

    decode_verified_prefix(stored, bp, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{BlockId, Txg};

    fn make_blkptr(
        offset: u64,
        txg: u64,
        compression: Compression,
        phys_len_sectors: u16,
        phys_blake3: [u8; 16],
        logical_blake3: [u8; 16],
    ) -> BlkPtr {
        BlkPtr {
            offset_blocks: BlockId::new(offset),
            birth_txg: Txg::new(txg),
            phys_len_sectors,
            compression,
            level: 0,
            obj_type: 1,
            phys_blake3,
            logical_blake3,
        }
    }

    /// Deterministic SplitMix64 generator producing incompressible pseudo-random bytes.
    fn fill_incompressible(buf: &mut [u8; BLOCK_SIZE], mut state: u64) {
        let (chunks, _) = buf.as_chunks_mut::<8>();
        for chunk in chunks {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            *chunk = z.to_le_bytes();
        }
    }

    #[test]
    fn phys_blake3_128_matches_blake3_256_prefix() {
        // Known BLAKE3-256("") prefix (first 16 bytes):
        // af1349b9f5f9a1a6a0404dea36dcc949
        const EMPTY_PREFIX: [u8; 16] = [
            0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc,
            0xc9, 0x49,
        ];
        assert_eq!(phys_blake3_128(&[]), EMPTY_PREFIX);
    }

    #[test]
    fn all_zero_data_block_encodes_as_hole() {
        let zeros = [0u8; BLOCK_SIZE];
        assert!(is_all_zero_block(&zeros));
        assert_eq!(encode_data_block(&zeros, true), EncodedBlock::Hole);
        assert_eq!(encode_data_block(&zeros, false), EncodedBlock::Hole);
        assert_eq!(EncodedBlock::Hole.stored_bytes(), None);
    }

    #[test]
    fn compressible_block_uses_lz4_and_round_trips() {
        let mut plain = [0x5Au8; BLOCK_SIZE];
        plain[100] = 0x11;
        plain[2048] = 0x22;
        assert!(!is_all_zero_block(&plain));

        let encoded = encode_data_block(&plain, true);
        let EncodedBlock::Stored {
            compression,
            phys_len_sectors,
            phys_bytes,
            phys_blake3,
            logical_blake3,
        } = encoded
        else {
            panic!("expected EncodedBlock::Stored");
        };

        assert_eq!(compression, Compression::Lz4);
        assert!((1..SECTORS_PER_BLOCK as u16).contains(&phys_len_sectors));
        let stored_len = phys_len_sectors as usize * SECTOR_SIZE;
        let stored = &phys_bytes[..stored_len];
        assert_eq!(phys_blake3, phys_blake3_128(stored));
        assert_eq!(logical_blake3, logical_blake3_leaf(&plain));

        let comp_len = u16::from_le_bytes([stored[0], stored[1]]) as usize;
        assert!(comp_len > 0);
        assert!(LZ4_LEN_PREFIX + comp_len <= stored_len);
        assert!(stored[LZ4_LEN_PREFIX + comp_len..].iter().all(|&b| b == 0));

        let bp = make_blkptr(
            2080,
            10,
            compression,
            phys_len_sectors,
            phys_blake3,
            logical_blake3,
        );
        let mut decoded = [0xFFu8; BLOCK_SIZE];
        decode_block(stored, &bp, &mut decoded).unwrap();
        assert_eq!(decoded, plain);
    }

    #[test]
    fn incompressible_block_falls_back_to_none_and_round_trips() {
        let mut plain = [0u8; BLOCK_SIZE];
        fill_incompressible(&mut plain, 0xDEAD_BEEF_CAFE_BABE);

        let encoded = encode_data_block(&plain, true);
        let EncodedBlock::Stored {
            compression,
            phys_len_sectors,
            phys_bytes,
            phys_blake3,
            logical_blake3,
        } = encoded
        else {
            panic!("expected EncodedBlock::Stored");
        };

        assert_eq!(compression, Compression::None);
        assert_eq!(phys_len_sectors, MAX_PHYS_LEN_SECTORS);
        assert_eq!(phys_bytes, plain);
        assert_eq!(phys_blake3, phys_blake3_128(&plain));
        assert_eq!(logical_blake3, logical_blake3_leaf(&plain));

        let bp = make_blkptr(
            2081,
            10,
            compression,
            phys_len_sectors,
            phys_blake3,
            logical_blake3,
        );
        let mut decoded = [0u8; BLOCK_SIZE];
        decode_block(&phys_bytes, &bp, &mut decoded).unwrap();
        assert_eq!(decoded, plain);
    }

    #[test]
    fn try_lz4_false_stores_uncompressed() {
        let plain = [0x42u8; BLOCK_SIZE];
        let encoded = encode_data_block(&plain, false);
        match encoded {
            EncodedBlock::Stored {
                compression,
                phys_len_sectors,
                phys_bytes,
                ..
            } => {
                assert_eq!(compression, Compression::None);
                assert_eq!(phys_len_sectors, MAX_PHYS_LEN_SECTORS);
                assert_eq!(phys_bytes, plain);
            }
            EncodedBlock::Hole => panic!("expected Stored"),
        }
    }

    #[test]
    fn flipping_any_stored_bit_fails_with_digest_mismatch() {
        let plain = [0xA5u8; BLOCK_SIZE];
        let encoded = encode_data_block(&plain, true);
        let EncodedBlock::Stored {
            compression,
            phys_len_sectors,
            phys_bytes,
            phys_blake3,
            logical_blake3,
        } = encoded
        else {
            panic!("expected Stored");
        };

        assert_eq!(compression, Compression::Lz4);
        let stored_len = phys_len_sectors as usize * SECTOR_SIZE;
        let bp = make_blkptr(
            2082,
            11,
            compression,
            phys_len_sectors,
            phys_blake3,
            logical_blake3,
        );

        // Test header, compressed body, and trailing sector padding byte flips.
        for idx in 0..stored_len {
            let mut corrupted = phys_bytes;
            corrupted[idx] ^= 0x01;
            let mut out = [0xCCu8; BLOCK_SIZE];
            assert_eq!(
                decode_block(&corrupted[..stored_len], &bp, &mut out),
                Err(CodecError::DigestMismatch),
                "flip at offset {idx} should fail digest verification"
            );
            // Output buffer must remain untouched on digest failure.
            assert_eq!(out, [0xCCu8; BLOCK_SIZE]);
        }
    }

    #[test]
    fn nonzero_trailing_padding_rejected_even_with_valid_digest() {
        let plain = [0x77u8; BLOCK_SIZE];
        let encoded = encode_data_block(&plain, true);
        let EncodedBlock::Stored {
            compression,
            phys_len_sectors,
            mut phys_bytes,
            logical_blake3,
            ..
        } = encoded
        else {
            panic!("expected Stored");
        };

        assert_eq!(compression, Compression::Lz4);
        let stored_len = phys_len_sectors as usize * SECTOR_SIZE;
        let comp_len = u16::from_le_bytes([phys_bytes[0], phys_bytes[1]]) as usize;
        let pad_start = LZ4_LEN_PREFIX + comp_len;
        assert!(
            pad_start < stored_len,
            "test expects non-empty trailing padding"
        );

        // Corrupt the last padding byte and recompute phys_blake3.
        phys_bytes[stored_len - 1] = 0x01;
        let new_phys = phys_blake3_128(&phys_bytes[..stored_len]);
        let bp = make_blkptr(
            2083,
            12,
            compression,
            phys_len_sectors,
            new_phys,
            logical_blake3,
        );

        let mut out = [0u8; BLOCK_SIZE];
        assert_eq!(
            decode_block(&phys_bytes[..stored_len], &bp, &mut out),
            Err(CodecError::NonZeroPadding)
        );
    }

    #[test]
    fn invalid_lz4_headers_rejected_even_with_valid_digest() {
        let plain = [0x33u8; BLOCK_SIZE];
        let encoded = encode_data_block(&plain, true);
        let EncodedBlock::Stored {
            compression,
            phys_len_sectors,
            phys_bytes,
            logical_blake3,
            ..
        } = encoded
        else {
            panic!("expected Stored");
        };
        let stored_len = phys_len_sectors as usize * SECTOR_SIZE;

        // Zero compressed length.
        let mut zero_len = phys_bytes;
        zero_len[0..2].copy_from_slice(&0u16.to_le_bytes());
        let bp_zero = make_blkptr(
            2084,
            12,
            compression,
            phys_len_sectors,
            phys_blake3_128(&zero_len[..stored_len]),
            logical_blake3,
        );
        let mut out = [0u8; BLOCK_SIZE];
        assert_eq!(
            decode_block(&zero_len[..stored_len], &bp_zero, &mut out),
            Err(CodecError::DecompressFailed)
        );

        // Compressed length exceeding stored slice.
        let mut huge_len = phys_bytes;
        huge_len[0..2].copy_from_slice(&((stored_len as u16) - 1).to_le_bytes());
        let bp_huge = make_blkptr(
            2085,
            12,
            compression,
            phys_len_sectors,
            phys_blake3_128(&huge_len[..stored_len]),
            logical_blake3,
        );
        assert_eq!(
            decode_block(&huge_len[..stored_len], &bp_huge, &mut out),
            Err(CodecError::DecompressFailed)
        );
    }

    #[test]
    fn decode_rejects_bad_lengths() {
        let plain = [0x12u8; BLOCK_SIZE];
        let digest = phys_blake3_128(&plain);
        let mut out = [0u8; BLOCK_SIZE];

        // Hole / zero sectors.
        let bp_zero = BlkPtr::hole();
        assert_eq!(
            decode_block(&[], &bp_zero, &mut out),
            Err(CodecError::PhysLengthOutOfRange(0))
        );

        // Sectors > 8.
        let bp_big = make_blkptr(2086, 1, Compression::None, 9, digest, [0; 16]);
        assert_eq!(
            decode_block(&plain, &bp_big, &mut out),
            Err(CodecError::PhysLengthOutOfRange(9))
        );

        // Mismatched slice length.
        let bp_ok = make_blkptr(2086, 1, Compression::None, 8, digest, [0; 16]);
        assert_eq!(
            decode_block(&plain[..SECTOR_SIZE], &bp_ok, &mut out),
            Err(CodecError::InvalidStoredLength {
                expected: BLOCK_SIZE,
                actual: SECTOR_SIZE,
            })
        );

        // Compression::None with fewer than 8 sectors.
        let short = [0u8; SECTOR_SIZE];
        let bp_short_none = make_blkptr(
            2086,
            1,
            Compression::None,
            1,
            phys_blake3_128(&short),
            [0; 16],
        );
        assert_eq!(
            decode_block(&short, &bp_short_none, &mut out),
            Err(CodecError::InvalidStoredLength {
                expected: BLOCK_SIZE,
                actual: SECTOR_SIZE,
            })
        );
    }

    #[test]
    fn logical_digest_domain_separation() {
        let payload = [0xABu8; 64];
        let d_leaf = logical_blake3_with_domain(DOMAIN_LEAF, &payload);
        let d_ptr = logical_blake3_with_domain(DOMAIN_PTR_BLOCK, &payload);
        let d_dnode = logical_blake3_with_domain(DOMAIN_DNODE_BLOCK, &payload);
        let d_objset = logical_blake3_with_domain(DOMAIN_OBJSET_ROOT, &payload);

        let all = [d_leaf, d_ptr, d_dnode, d_objset];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j], "domains {i} and {j} collided");
            }
        }
    }

    #[test]
    fn indirect_block_logical_digest_is_placement_independent() {
        let mut ptrs_a = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        let mut ptrs_b = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];

        // Entry 0: same logical identity, completely different placement/encoding.
        ptrs_a[0] = BlkPtr {
            offset_blocks: BlockId::new(2080),
            birth_txg: Txg::new(10),
            phys_len_sectors: 2,
            compression: Compression::Lz4,
            level: 0,
            obj_type: 2,
            phys_blake3: [0x11; 16],
            logical_blake3: [0xAA; 16],
        };
        ptrs_b[0] = BlkPtr {
            offset_blocks: BlockId::new(9999),
            birth_txg: Txg::new(500),
            phys_len_sectors: 8,
            compression: Compression::None,
            level: 0,
            obj_type: 2,
            phys_blake3: [0x22; 16],
            logical_blake3: [0xAA; 16],
        };

        // Entry 7: another non-hole pointer with different placement/birth TXG.
        ptrs_a[7] = BlkPtr {
            offset_blocks: BlockId::new(3000),
            birth_txg: Txg::new(12),
            phys_len_sectors: 5,
            compression: Compression::Lz4,
            level: 1,
            obj_type: 4,
            phys_blake3: [0x33; 16],
            logical_blake3: [0xBB; 16],
        };
        ptrs_b[7] = BlkPtr {
            offset_blocks: BlockId::new(4000),
            birth_txg: Txg::new(999),
            phys_len_sectors: 8,
            compression: Compression::None,
            level: 1,
            obj_type: 4,
            phys_blake3: [0x44; 16],
            logical_blake3: [0xBB; 16],
        };

        let enc_a = encode_indirect_block(&ptrs_a, true).unwrap();
        let enc_b = encode_indirect_block(&ptrs_b, true).unwrap();

        let (
            EncodedBlock::Stored {
                compression: comp_a,
                phys_len_sectors: len_a,
                phys_bytes: bytes_a,
                phys_blake3: phys_a,
                logical_blake3: log_a,
            },
            EncodedBlock::Stored {
                phys_blake3: phys_b,
                logical_blake3: log_b,
                ..
            },
        ) = (enc_a, enc_b)
        else {
            panic!("expected Stored indirect blocks");
        };

        assert_eq!(log_a, log_b);
        assert_ne!(phys_a, phys_b);

        // Verify round-trip decoding of indirect block A.
        let bp_a = make_blkptr(5000, 12, comp_a, len_a, phys_a, log_a);
        let stored_len_a = len_a as usize * SECTOR_SIZE;
        let mut raw_a = [0u8; BLOCK_SIZE];
        decode_block(&bytes_a[..stored_len_a], &bp_a, &mut raw_a).unwrap();
        let decoded_0 = BlkPtr::decode_from_slice(&raw_a[0..BLKPTR_LEN]).unwrap();
        let decoded_7 = BlkPtr::decode_from_slice(&raw_a[7 * BLKPTR_LEN..8 * BLKPTR_LEN]).unwrap();
        assert_eq!(decoded_0, ptrs_a[0]);
        assert_eq!(decoded_7, ptrs_a[7]);
    }

    #[test]
    fn all_hole_indirect_block_encodes_as_hole() {
        let holes = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        assert_eq!(encode_indirect_block(&holes, true), Ok(EncodedBlock::Hole));
        assert_eq!(encode_indirect_block(&holes, false), Ok(EncodedBlock::Hole));
    }

    #[test]
    fn indirect_block_rejects_invalid_blkptr() {
        let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        ptrs[0].level = 8; // > MAX_LEVEL (7)
        assert_eq!(
            encode_indirect_block(&ptrs, true),
            Err(BlkPtrError::InvalidLevel(8))
        );
    }

    #[test]
    fn hole_vs_non_hole_projection_differs() {
        // A hole projects to 18 zero bytes, even if non-offset fields were nonzero.
        let hole = BlkPtr::hole();
        let mut dirty_hole = BlkPtr::hole();
        dirty_hole.level = 3;
        dirty_hole.obj_type = 9;
        dirty_hole.logical_blake3 = [0xEE; 16];

        assert_eq!(
            logical_blake3_ptr_entries(DOMAIN_PTR_BLOCK, &[hole]),
            logical_blake3_ptr_entries(DOMAIN_PTR_BLOCK, &[dirty_hole])
        );

        // A non-hole with level=0, obj_type=0, logical_blake3=[0;16] ALSO projects to
        // zeros for that slot, while changing level/obj_type/digest changes the projection.
        let non_hole = BlkPtr {
            offset_blocks: BlockId::new(2080),
            birth_txg: Txg::new(1),
            phys_len_sectors: 1,
            compression: Compression::None,
            level: 0,
            obj_type: 1,
            phys_blake3: [0; 16],
            logical_blake3: [0; 16],
        };
        assert_ne!(
            logical_blake3_ptr_entries(DOMAIN_PTR_BLOCK, &[hole]),
            logical_blake3_ptr_entries(DOMAIN_PTR_BLOCK, &[non_hole])
        );

        // Changing level changes logical digest (canonical tree height sensitivity).
        let mut higher_level = non_hole;
        higher_level.level = 1;
        assert_ne!(
            logical_blake3_ptr_entries(DOMAIN_PTR_BLOCK, &[non_hole]),
            logical_blake3_ptr_entries(DOMAIN_PTR_BLOCK, &[higher_level])
        );
    }

    #[test]
    fn codec_error_display_is_non_empty() {
        let errs = [
            CodecError::PhysLengthOutOfRange(0),
            CodecError::InvalidStoredLength {
                expected: BLOCK_SIZE,
                actual: SECTOR_SIZE,
            },
            CodecError::DigestMismatch,
            CodecError::DecompressFailed,
            CodecError::NonZeroPadding,
            CodecError::InvalidDecodedLength(12),
            CodecError::UnsupportedCompression(Compression::Lz4),
        ];
        for err in errs {
            let mut buf = [0u8; 96];
            let mut writer = FixedBufWriter {
                buf: &mut buf,
                len: 0,
            };
            core::fmt::write(&mut writer, format_args!("{err}")).unwrap();
            assert!(writer.len > 0);
        }
    }

    struct DummyBlockDev<const N: usize> {
        blocks: [[u8; BLOCK_SIZE]; N],
        flushed: bool,
    }

    impl<const N: usize> DummyBlockDev<N> {
        fn new() -> Self {
            Self {
                blocks: [[0u8; BLOCK_SIZE]; N],
                flushed: false,
            }
        }
    }

    impl<const N: usize> crate::BlockIo for DummyBlockDev<N> {
        fn num_blocks(&self) -> u64 {
            N as u64
        }

        fn read_blocks(
            &mut self,
            start: BlockId,
            buf: &mut [u8],
        ) -> Result<(), crate::BlockIoError> {
            let count = crate::validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let start_idx = start.get() as usize;
            for i in 0..count {
                let dst = &mut buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE];
                dst.copy_from_slice(&self.blocks[start_idx + i]);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), crate::BlockIoError> {
            let count = crate::validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let start_idx = start.get() as usize;
            for i in 0..count {
                let src = &buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE];
                self.blocks[start_idx + i].copy_from_slice(src);
            }
            self.flushed = false;
            Ok(())
        }

        fn flush(&mut self) -> Result<(), crate::BlockIoError> {
            self.flushed = true;
            Ok(())
        }
    }

    #[test]
    fn block_io_compressed_round_trip_and_tail_validation() {
        use crate::{BlockIo, BlockIoError};

        assert_eq!(EncodedBlock::Hole.io_block(), None);

        let plain = [42u8; BLOCK_SIZE];
        let encoded = encode_data_block(&plain, true);
        let (compression, phys_len_sectors, phys_blake3, logical_blake3) = match &encoded {
            EncodedBlock::Stored {
                compression,
                phys_len_sectors,
                phys_blake3,
                logical_blake3,
                ..
            } => (
                *compression,
                *phys_len_sectors,
                *phys_blake3,
                *logical_blake3,
            ),
            EncodedBlock::Hole => panic!("expected Stored"),
        };
        assert_eq!(compression, Compression::Lz4);
        assert!(phys_len_sectors < MAX_PHYS_LEN_SECTORS);

        let bp = make_blkptr(
            1,
            7,
            compression,
            phys_len_sectors,
            phys_blake3,
            logical_blake3,
        );
        let mut dev = DummyBlockDev::<4>::new();

        // Passing the sub-4 KiB hashed prefix directly to BlockIo fails with UnalignedLength.
        let stored_prefix = encoded.stored_bytes().unwrap();
        assert!(stored_prefix.len() < BLOCK_SIZE);
        assert_eq!(
            dev.write_blocks(bp.offset_blocks, stored_prefix),
            Err(BlockIoError::UnalignedLength)
        );

        // Writing the full zero-padded 4 KiB io_block succeeds.
        let io_buf = encoded.io_block().unwrap();
        dev.write_blocks(bp.offset_blocks, io_buf).unwrap();
        dev.flush().unwrap();
        assert!(dev.flushed);

        // Reading back a full 4 KiB block and passing it straight to decode_block fails.
        let mut read_buf = [0u8; BLOCK_SIZE];
        dev.read_blocks(bp.offset_blocks, &mut read_buf).unwrap();
        let mut decoded = [0xEEu8; BLOCK_SIZE];
        assert_eq!(
            decode_block(&read_buf, &bp, &mut decoded),
            Err(CodecError::InvalidStoredLength {
                expected: phys_len_sectors as usize * SECTOR_SIZE,
                actual: BLOCK_SIZE,
            })
        );

        // decode_from_io_block validates the zero tail and decodes the sector prefix cleanly.
        decode_from_io_block(&read_buf, &bp, &mut decoded).unwrap();
        assert_eq!(decoded, plain);

        // Corrupting both the hashed prefix and the unhashed tail must report DigestMismatch.
        let mut overwritten = read_buf;
        overwritten[0] ^= 0x01;
        overwritten[BLOCK_SIZE - 1] = 0x01;
        let mut untouched = [0xCCu8; BLOCK_SIZE];
        assert_eq!(
            decode_from_io_block(&overwritten, &bp, &mut untouched),
            Err(CodecError::DigestMismatch)
        );
        assert_eq!(untouched, [0xCCu8; BLOCK_SIZE]);

        // Nonzero byte in only the unused 4 KiB tail (valid prefix digest) fails with NonZeroPadding.
        let mut dirty_tail = read_buf;
        dirty_tail[BLOCK_SIZE - 1] = 0x01;
        assert_eq!(
            decode_from_io_block(&dirty_tail, &bp, &mut untouched),
            Err(CodecError::NonZeroPadding)
        );
        assert_eq!(untouched, [0xCCu8; BLOCK_SIZE]);

        // Hole BlkPtr is rejected cleanly.
        assert_eq!(
            decode_from_io_block(&read_buf, &BlkPtr::hole(), &mut untouched),
            Err(CodecError::PhysLengthOutOfRange(0))
        );
    }

    struct FixedBufWriter<'a> {
        buf: &'a mut [u8],
        len: usize,
    }

    impl core::fmt::Write for FixedBufWriter<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let end = self.len.checked_add(bytes.len()).ok_or(core::fmt::Error)?;
            if end > self.buf.len() {
                return Err(core::fmt::Error);
            }
            self.buf[self.len..end].copy_from_slice(bytes);
            self.len = end;
            Ok(())
        }
    }
}
