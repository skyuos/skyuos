//! Abstract 4 KiB block-device trait and batched request types.

use crate::types::{BlockId, BlockIoError, BLOCK_SIZE};

/// A single contiguous read request within a batched read operation.
#[derive(Debug)]
pub struct ReadRequest<'a> {
    /// Starting 4 KiB logical block offset on the volume.
    pub start: BlockId,
    /// Destination buffer whose length must be a non-zero multiple of [`BLOCK_SIZE`].
    pub buf: &'a mut [u8],
}

/// A single contiguous write request within a batched write operation.
#[derive(Copy, Clone, Debug)]
pub struct WriteRequest<'a> {
    /// Starting 4 KiB logical block offset on the volume.
    pub start: BlockId,
    /// Source buffer whose length must be a non-zero multiple of [`BLOCK_SIZE`].
    pub buf: &'a [u8],
}

/// Validates that `byte_len` is a non-zero multiple of [`BLOCK_SIZE`] and that
/// `[start, start + count)` lies within `total_blocks`.
///
/// Returns the number of 4 KiB blocks covered by the request.
pub fn validate_block_range(
    total_blocks: u64,
    start: BlockId,
    byte_len: usize,
) -> Result<u64, BlockIoError> {
    if byte_len == 0 {
        return Err(BlockIoError::InvalidBlockCount);
    }
    if !byte_len.is_multiple_of(BLOCK_SIZE) {
        return Err(BlockIoError::UnalignedLength);
    }
    let count = (byte_len / BLOCK_SIZE) as u64;
    let end = start
        .get()
        .checked_add(count)
        .ok_or(BlockIoError::OutOfBounds)?;
    if end > total_blocks {
        return Err(BlockIoError::OutOfBounds);
    }
    Ok(count)
}

/// What [`BlockIo::finish_reads`] calls with each block.
pub type ReadDone<'a> = dyn FnMut(BlockId, Result<&[u8; BLOCK_SIZE], BlockIoError>) + 'a;

/// Synchronous, object-safe 4 KiB block device interface.
///
/// Shared between `no_std` guest drivers (`virtio-guest`) and `std` host
/// harnesses (`snapfs-sim`, `snapfs-tools`).
pub trait BlockIo {
    /// Total capacity of the volume in 4 KiB logical blocks.
    fn num_blocks(&self) -> u64;

    /// Reads `buf.len() / BLOCK_SIZE` contiguous blocks starting at `start`.
    ///
    /// Implementations must reject zero-length buffers with
    /// [`BlockIoError::InvalidBlockCount`], unaligned lengths with
    /// [`BlockIoError::UnalignedLength`], and out-of-bounds ranges with
    /// [`BlockIoError::OutOfBounds`].
    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError>;

    /// Writes `buf.len() / BLOCK_SIZE` contiguous blocks starting at `start`.
    ///
    /// Data is not guaranteed to be durable until a subsequent [`Self::flush`]
    /// succeeds. The write may still be in progress when this returns. Then reads and writes of
    /// these blocks wait for it, and if it fails, all later writes and flushes do too.
    /// Implementations must validate alignment and bounds identically to
    /// [`Self::read_blocks`].
    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError>;

    /// Flushes all prior writes to durable storage.
    fn flush(&mut self) -> Result<(), BlockIoError>;

    /// Executes a batch of read requests in order.
    ///
    /// Drivers may override this to coalesce or pipeline reads; the default
    /// implementation dispatches each request to [`Self::read_blocks`].
    /// An empty slice is a no-op returning `Ok(())`.
    fn read_batch(&mut self, reqs: &mut [ReadRequest<'_>]) -> Result<(), BlockIoError> {
        for req in reqs {
            self.read_blocks(req.start, req.buf)?;
        }
        Ok(())
    }

    /// Executes a batch of write requests in order.
    ///
    /// Drivers may override this to coalesce or pipeline writes; the default
    /// implementation dispatches each request to [`Self::write_blocks`].
    /// An empty slice is a no-op returning `Ok(())`.
    fn write_batch(&mut self, reqs: &[WriteRequest<'_>]) -> Result<(), BlockIoError> {
        for req in reqs {
            self.write_blocks(req.start, req.buf)?;
        }
        Ok(())
    }

    /// Starts to read up to `count` blocks from `start` on in the background, and returns how
    /// many it reads. [`Self::finish_reads`] hands them over. Other calls don't wait for them.
    ///
    /// Returns 0 if the device can't do that now, or never, as by default.
    fn start_read(&mut self, start: BlockId, count: usize) -> usize {
        let _ = (start, count);
        0
    }

    /// Calls `done` with each block that reads of [`Self::start_read`] have read since the last
    /// call.
    fn finish_reads(&mut self, done: &mut ReadDone<'_>) {
        let _ = done;
    }

    /// Asks the device for an event when it ends the next read of [`Self::start_read`]. Returns
    /// `true` if one has ended already, so that there may be no event.
    fn watch_reads(&mut self) -> bool {
        false
    }
}

impl<T: BlockIo + ?Sized> BlockIo for &mut T {
    #[inline]
    fn num_blocks(&self) -> u64 {
        (**self).num_blocks()
    }

    #[inline]
    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        (**self).read_blocks(start, buf)
    }

    #[inline]
    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        (**self).write_blocks(start, buf)
    }

    #[inline]
    fn flush(&mut self) -> Result<(), BlockIoError> {
        (**self).flush()
    }

    #[inline]
    fn read_batch(&mut self, reqs: &mut [ReadRequest<'_>]) -> Result<(), BlockIoError> {
        (**self).read_batch(reqs)
    }

    #[inline]
    fn write_batch(&mut self, reqs: &[WriteRequest<'_>]) -> Result<(), BlockIoError> {
        (**self).write_batch(reqs)
    }

    #[inline]
    fn start_read(&mut self, start: BlockId, count: usize) -> usize {
        (**self).start_read(start, count)
    }

    #[inline]
    fn finish_reads(&mut self, done: &mut ReadDone<'_>) {
        (**self).finish_reads(done);
    }

    #[inline]
    fn watch_reads(&mut self) -> bool {
        (**self).watch_reads()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_BLOCKS: usize = 4;

    struct DummyBlockIo {
        storage: [u8; TEST_BLOCKS * BLOCK_SIZE],
        flushes: u64,
        fail_next: Option<BlockIoError>,
    }

    impl DummyBlockIo {
        fn new() -> Self {
            Self {
                storage: [0u8; TEST_BLOCKS * BLOCK_SIZE],
                flushes: 0,
                fail_next: None,
            }
        }

        fn maybe_fail(&mut self) -> Result<(), BlockIoError> {
            match self.fail_next.take() {
                Some(err) => Err(err),
                None => Ok(()),
            }
        }
    }

    impl BlockIo for DummyBlockIo {
        fn num_blocks(&self) -> u64 {
            TEST_BLOCKS as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            self.maybe_fail()?;
            let _count = validate_block_range(self.num_blocks(), start, buf.len())?;
            let off = (start.get() as usize) * BLOCK_SIZE;
            buf.copy_from_slice(&self.storage[off..off + buf.len()]);
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            self.maybe_fail()?;
            let _count = validate_block_range(self.num_blocks(), start, buf.len())?;
            let off = (start.get() as usize) * BLOCK_SIZE;
            self.storage[off..off + buf.len()].copy_from_slice(buf);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            self.maybe_fail()?;
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn read_write_flush_roundtrip() {
        let mut dev = DummyBlockIo::new();
        let mut wbuf = [0u8; BLOCK_SIZE * 2];
        wbuf[0] = 0xAA;
        wbuf[BLOCK_SIZE - 1] = 0x55;
        wbuf[BLOCK_SIZE] = 0xCC;
        wbuf[BLOCK_SIZE * 2 - 1] = 0x33;

        dev.write_blocks(BlockId::new(1), &wbuf).unwrap();
        dev.flush().unwrap();
        assert_eq!(dev.flushes, 1);

        let mut rbuf = [0u8; BLOCK_SIZE * 2];
        dev.read_blocks(BlockId::new(1), &mut rbuf).unwrap();
        assert_eq!(rbuf, wbuf);
    }

    #[test]
    fn validates_alignment_count_and_bounds() {
        let mut dev = DummyBlockIo::new();
        let mut empty = [];
        assert_eq!(
            dev.read_blocks(BlockId::new(0), &mut empty),
            Err(BlockIoError::InvalidBlockCount)
        );
        assert_eq!(
            dev.write_blocks(BlockId::new(0), &empty),
            Err(BlockIoError::InvalidBlockCount)
        );

        let mut unaligned = [0u8; BLOCK_SIZE + 1];
        assert_eq!(
            dev.read_blocks(BlockId::new(0), &mut unaligned),
            Err(BlockIoError::UnalignedLength)
        );
        assert_eq!(
            dev.write_blocks(BlockId::new(0), &unaligned),
            Err(BlockIoError::UnalignedLength)
        );

        let mut two_blocks = [0u8; BLOCK_SIZE * 2];
        assert_eq!(
            dev.read_blocks(BlockId::new(3), &mut two_blocks),
            Err(BlockIoError::OutOfBounds)
        );
        assert_eq!(
            dev.write_blocks(BlockId::new(3), &two_blocks),
            Err(BlockIoError::OutOfBounds)
        );

        // Overflow on start + count must report OutOfBounds instead of wrapping.
        let mut one_block = [0u8; BLOCK_SIZE];
        assert_eq!(
            dev.read_blocks(BlockId::new(u64::MAX), &mut one_block),
            Err(BlockIoError::OutOfBounds)
        );
        assert_eq!(
            validate_block_range(TEST_BLOCKS as u64, BlockId::new(2), BLOCK_SIZE * 2),
            Ok(2)
        );
    }

    #[test]
    fn batch_operations_and_object_safety() {
        let mut dev = DummyBlockIo::new();
        let b0 = [0x11u8; BLOCK_SIZE];
        let b3 = [0x44u8; BLOCK_SIZE];

        // Exercise BlockIo through a trait object to guarantee dyn-compatibility.
        let dyn_dev: &mut dyn BlockIo = &mut dev;
        assert_eq!(dyn_dev.num_blocks(), TEST_BLOCKS as u64);

        dyn_dev.write_batch(&[]).unwrap();
        dyn_dev.read_batch(&mut []).unwrap();

        let writes = [
            WriteRequest {
                start: BlockId::new(0),
                buf: &b0,
            },
            WriteRequest {
                start: BlockId::new(3),
                buf: &b3,
            },
        ];
        dyn_dev.write_batch(&writes).unwrap();
        dyn_dev.flush().unwrap();

        let mut r0 = [0u8; BLOCK_SIZE];
        let mut r3 = [0u8; BLOCK_SIZE];
        let mut reads = [
            ReadRequest {
                start: BlockId::new(0),
                buf: &mut r0,
            },
            ReadRequest {
                start: BlockId::new(3),
                buf: &mut r3,
            },
        ];
        dyn_dev.read_batch(&mut reads).unwrap();
        assert_eq!(r0, b0);
        assert_eq!(r3, b3);
    }

    #[test]
    fn errors_propagate_through_batch_and_flush() {
        let mut dev = DummyBlockIo::new();
        let b0 = [0xABu8; BLOCK_SIZE];
        dev.fail_next = Some(BlockIoError::IoError);

        let writes = [WriteRequest {
            start: BlockId::new(0),
            buf: &b0,
        }];
        assert_eq!(dev.write_batch(&writes), Err(BlockIoError::IoError));

        dev.fail_next = Some(BlockIoError::VolumeFailed);
        assert_eq!(dev.flush(), Err(BlockIoError::VolumeFailed));
        assert_eq!(dev.flushes, 0);
    }

    #[test]
    fn mut_ref_forwarding_impl_works() {
        fn write_one<D: BlockIo>(mut dev: D, start: BlockId, byte: u8) {
            let buf = [byte; BLOCK_SIZE];
            dev.write_blocks(start, &buf).unwrap();
            dev.flush().unwrap();
        }

        let mut dev = DummyBlockIo::new();
        write_one(&mut dev, BlockId::new(2), 0x7E);
        let mut r = [0u8; BLOCK_SIZE];
        dev.read_blocks(BlockId::new(2), &mut r).unwrap();
        assert_eq!(r, [0x7E; BLOCK_SIZE]);
        assert_eq!(dev.flushes, 1);
    }
}
