//! Core constants, strongly typed identifiers, and I/O errors for SnapFS.

use core::fmt;

/// Logical SnapFS block size in bytes (4 KiB).
pub const BLOCK_SIZE: usize = 4096;

/// Physical sector size in bytes (512 B).
pub const SECTOR_SIZE: usize = 512;

/// Number of 512-byte sectors per 4 KiB logical block.
pub const SECTORS_PER_BLOCK: usize = BLOCK_SIZE / SECTOR_SIZE;

/// 4 KiB logical block offset on a SnapFS volume.
///
/// Block `0` is reserved as the sparse hole sentinel in block pointers
/// (see `docs/skyuos-design.md` §6.1).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId(pub u64);

impl BlockId {
    /// Sentinel value representing a sparse hole in a block pointer.
    pub const HOLE: Self = Self(0);

    /// Creates a new `BlockId` from a 4 KiB logical block offset.
    #[inline]
    pub const fn new(block: u64) -> Self {
        Self(block)
    }

    /// Returns the raw 4 KiB block offset.
    #[inline]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns `true` if this block identifier is the sparse hole sentinel.
    #[inline]
    pub const fn is_hole(self) -> bool {
        self.0 == Self::HOLE.0
    }

    /// Converts this 4 KiB block offset to a 512-byte sector offset,
    /// returning `None` on overflow.
    #[inline]
    pub const fn to_sector_offset(self) -> Option<u64> {
        self.0.checked_mul(SECTORS_PER_BLOCK as u64)
    }

    /// Converts this 4 KiB block offset to a byte offset,
    /// returning `None` on overflow.
    #[inline]
    pub const fn to_byte_offset(self) -> Option<u64> {
        self.0.checked_mul(BLOCK_SIZE as u64)
    }

    /// Adds `blocks` to this offset, returning `None` on overflow.
    #[inline]
    pub const fn checked_add(self, blocks: u64) -> Option<Self> {
        match self.0.checked_add(blocks) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Subtracts `blocks` from this offset, returning `None` on underflow.
    #[inline]
    pub const fn checked_sub(self, blocks: u64) -> Option<Self> {
        match self.0.checked_sub(blocks) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

/// Monotonic Transaction Group (TXG) identifier.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Txg(pub u64);

impl Txg {
    /// Initial zero TXG before any committed transaction group.
    pub const ZERO: Self = Self(0);

    /// Creates a new `Txg` from a raw transaction group number.
    #[inline]
    pub const fn new(txg: u64) -> Self {
        Self(txg)
    }

    /// Returns the raw transaction group number.
    #[inline]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns the next transaction group number, or `None` on `u64` overflow.
    #[inline]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

/// Object identifier within a SnapFS object set.
///
/// Object `0` is reserved for the meta-dnode holding the dnode array.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId(pub u64);

impl ObjectId {
    /// Reserved object ID for the object set's meta-dnode.
    pub const META_DNODE: Self = Self(0);

    /// Creates a new `ObjectId` from a raw identifier.
    #[inline]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// Returns the raw object identifier.
    #[inline]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns `true` if this is the reserved meta-dnode object ID.
    #[inline]
    pub const fn is_meta_dnode(self) -> bool {
        self.0 == Self::META_DNODE.0
    }

    /// Returns the next object ID, or `None` on `u64` overflow.
    #[inline]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

/// Errors returned by [`BlockIo`](crate::BlockIo) operations and tracked by
/// the sans-I/O state machine.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum BlockIoError {
    /// Underlying device reported an I/O error.
    IoError,
    /// Requested block range exceeds the volume capacity or overflows `u64`.
    OutOfBounds,
    /// Buffer length is not a multiple of [`BLOCK_SIZE`].
    UnalignedLength,
    /// Request attempted to transfer zero blocks or an unsupported count.
    InvalidBlockCount,
    /// Volume has entered a sticky failed state after a prior write/flush error.
    VolumeFailed,
    /// Operation is not supported by this backend.
    NotSupported,
}

impl fmt::Display for BlockIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::IoError => "block I/O error",
            Self::OutOfBounds => "block range out of bounds",
            Self::UnalignedLength => "buffer length not aligned to 4 KiB block size",
            Self::InvalidBlockCount => "invalid block count",
            Self::VolumeFailed => "volume failed",
            Self::NotSupported => "operation not supported",
        };
        f.write_str(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_constants_match_design() {
        assert_eq!(BLOCK_SIZE, 4096);
        assert_eq!(SECTOR_SIZE, 512);
        assert_eq!(SECTORS_PER_BLOCK, 8);
        assert_eq!(SECTORS_PER_BLOCK * SECTOR_SIZE, BLOCK_SIZE);
    }

    #[test]
    fn block_id_semantics_and_checked_math() {
        assert!(BlockId::HOLE.is_hole());
        assert_eq!(BlockId::HOLE.get(), 0);
        assert_eq!(BlockId::default(), BlockId::HOLE);

        let b = BlockId::new(2080);
        assert!(!b.is_hole());
        assert_eq!(b.to_sector_offset(), Some(2080 * 8));
        assert_eq!(b.to_byte_offset(), Some(2080 * 4096));
        assert_eq!(b.checked_add(16), Some(BlockId::new(2096)));
        assert_eq!(b.checked_sub(80), Some(BlockId::new(2000)));
        assert_eq!(b.checked_sub(2081), None);

        let max = BlockId::new(u64::MAX);
        assert_eq!(max.to_sector_offset(), None);
        assert_eq!(max.to_byte_offset(), None);
        assert_eq!(max.checked_add(1), None);
        assert!(BlockId::new(1) < BlockId::new(2));
    }

    #[test]
    fn txg_and_object_id_semantics() {
        assert_eq!(Txg::ZERO.get(), 0);
        assert_eq!(Txg::default(), Txg::ZERO);
        assert_eq!(Txg::ZERO.next(), Some(Txg::new(1)));
        assert_eq!(Txg::new(u64::MAX).next(), None);
        assert!(Txg::new(100) < Txg::new(101));

        assert!(ObjectId::META_DNODE.is_meta_dnode());
        assert_eq!(ObjectId::default(), ObjectId::META_DNODE);
        assert!(!ObjectId::new(1).is_meta_dnode());
        assert_eq!(ObjectId::META_DNODE.next(), Some(ObjectId::new(1)));
        assert_eq!(ObjectId::new(u64::MAX).next(), None);
    }

    #[test]
    fn block_io_error_display_is_non_empty() {
        let errs = [
            BlockIoError::IoError,
            BlockIoError::OutOfBounds,
            BlockIoError::UnalignedLength,
            BlockIoError::InvalidBlockCount,
            BlockIoError::VolumeFailed,
            BlockIoError::NotSupported,
        ];
        for err in errs {
            let mut buf = [0u8; 64];
            let mut writer = FixedBufWriter {
                buf: &mut buf,
                len: 0,
            };
            core::fmt::write(&mut writer, format_args!("{err}")).unwrap();
            assert!(writer.len > 0);
        }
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
