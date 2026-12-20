//! Raw pointer-backed shared DMA arena and bounce-staging views for Partition 0.
//!
//! Each agent partition's `[STATIC_DMA_ARENA]` is mapped read-write into
//! Partition 0 while the agent executes concurrently on another core. All
//! accesses use atomic primitives (`AtomicU8` / `AtomicU16` / `AtomicU32`)
//! rather than constructing `&[u8]` or `&mut [u8]` references to shared memory,
//! avoiding data-race undefined behavior.

use core::sync::atomic::{fence, AtomicU16, AtomicU32, AtomicU8, Ordering};

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::STATIC_DMA_ARENA_SIZE;

/// Raw pointer-backed view of an untyped shared memory region.
///
/// Enforces strict bounds (`off + len <= self.len`) and natural alignment
/// checks before every atomic memory access.
struct RawSharedRegion {
    base: *mut u8,
    len: usize,
}

impl RawSharedRegion {
    /// # Safety
    ///
    /// Same preconditions as [`RawArenaView::new`] (with `max_len` enforced).
    unsafe fn new(base: *mut u8, len: usize, max_len: usize) -> Result<Self, FrameError> {
        if base.is_null() || len > max_len || len > isize::MAX as usize {
            return Err(FrameError::InvalidRange);
        }
        if !(base as usize).is_multiple_of(4) {
            return Err(FrameError::Unaligned);
        }
        Ok(Self { base, len })
    }

    fn check_bounds(&self, off: usize, len: usize) -> Result<(), FrameError> {
        let end = off.checked_add(len).ok_or(FrameError::OutOfBounds)?;
        if end > self.len {
            return Err(FrameError::OutOfBounds);
        }
        Ok(())
    }
}

impl UntypedSliceOps for RawSharedRegion {
    fn len(&self) -> usize {
        self.len
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        self.check_bounds(off, dst.len())?;
        for (i, slot) in dst.iter_mut().enumerate() {
            // SAFETY: `check_bounds` verified `off + i < self.len <= isize::MAX`,
            // so `base.add(off + i)` stays within the mapped region. `AtomicU8`
            // avoids UB under concurrent writes.
            let byte = unsafe {
                let ptr = self.base.add(off + i);
                AtomicU8::from_ptr(ptr).load(Ordering::Relaxed)
            };
            *slot = byte;
        }
        Ok(())
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        self.check_bounds(off, src.len())?;
        for (i, &byte) in src.iter().enumerate() {
            // SAFETY: `check_bounds` verified `off + i < self.len <= isize::MAX`,
            // so `base.add(off + i)` stays within the mapped region. `AtomicU8`
            // avoids UB under concurrent reads/writes.
            unsafe {
                let ptr = self.base.add(off + i);
                AtomicU8::from_ptr(ptr).store(byte, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        if !off.is_multiple_of(2) {
            return Err(FrameError::Unaligned);
        }
        self.check_bounds(off, 2)?;
        // SAFETY: `base` is 4-byte aligned, `off` is 2-byte aligned, and
        // `check_bounds` verified `[off, off + 2)` is in bounds.
        let val = unsafe {
            let ptr = self.base.add(off).cast::<u16>();
            AtomicU16::from_ptr(ptr).load(Ordering::Acquire)
        };
        Ok(u16::from_le(val))
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        if !off.is_multiple_of(2) {
            return Err(FrameError::Unaligned);
        }
        self.check_bounds(off, 2)?;
        // SAFETY: `base` is 4-byte aligned, `off` is 2-byte aligned, and
        // `check_bounds` verified `[off, off + 2)` is in bounds.
        unsafe {
            let ptr = self.base.add(off).cast::<u16>();
            AtomicU16::from_ptr(ptr).store(val.to_le(), Ordering::Release);
        }
        Ok(())
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        if !off.is_multiple_of(4) {
            return Err(FrameError::Unaligned);
        }
        self.check_bounds(off, 4)?;
        // SAFETY: `base` is 4-byte aligned, `off` is 4-byte aligned, and
        // `check_bounds` verified `[off, off + 4)` is in bounds.
        let val = unsafe {
            let ptr = self.base.add(off).cast::<u32>();
            AtomicU32::from_ptr(ptr).load(Ordering::Acquire)
        };
        Ok(u32::from_le(val))
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        if !off.is_multiple_of(4) {
            return Err(FrameError::Unaligned);
        }
        self.check_bounds(off, 4)?;
        // SAFETY: `base` is 4-byte aligned, `off` is 4-byte aligned, and
        // `check_bounds` verified `[off, off + 4)` is in bounds.
        unsafe {
            let ptr = self.base.add(off).cast::<u32>();
            AtomicU32::from_ptr(ptr).store(val.to_le(), Ordering::Release);
        }
        Ok(())
    }

    fn fence_seq_cst(&self) {
        fence(Ordering::SeqCst);
    }
}

/// Raw pointer-backed view of an agent partition's `[STATIC_DMA_ARENA]`.
///
/// Enforces strict bounds (`off + len <= self.len <= STATIC_DMA_ARENA_SIZE`) and
/// natural alignment checks before every memory access.
pub struct RawArenaView {
    inner: RawSharedRegion,
}

impl RawArenaView {
    /// Creates a new [`RawArenaView`] covering `[base, base + len)`.
    ///
    /// Returns [`FrameError::InvalidRange`] if `base` is null, `len` exceeds
    /// [`STATIC_DMA_ARENA_SIZE`], or `len` exceeds `isize::MAX`. Returns
    /// [`FrameError::Unaligned`] if `base` is not 4-byte aligned.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that:
    /// - `[base, base + len)` points to valid, mapped, writable DMA arena memory
    ///   for the entire lifetime of this `RawArenaView`.
    /// - The region is not simultaneously accessed through non-atomic Rust
    ///   references (`&[u8]` / `&mut [u8]`).
    pub unsafe fn new(base: *mut u8, len: usize) -> Result<Self, FrameError> {
        // SAFETY: Forwarded from caller.
        let inner = unsafe { RawSharedRegion::new(base, len, STATIC_DMA_ARENA_SIZE)? };
        Ok(Self { inner })
    }
}

impl UntypedSliceOps for RawArenaView {
    fn len(&self) -> usize {
        self.inner.len()
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        self.inner.read_bytes(off, dst)
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        self.inner.write_bytes(off, src)
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        self.inner.load_u16_acquire(off)
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        self.inner.store_u16_release(off, val)
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        self.inner.load_u32_acquire(off)
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        self.inner.store_u32_release(off, val)
    }

    fn fence_seq_cst(&self) {
        self.inner.fence_seq_cst();
    }
}

/// Raw pointer-backed view of Partition 0's dedicated untyped bounce-staging
/// region (`BounceIoDesc::buf_gpa` buffers shared asynchronously with `cvm-hv`).
///
/// Unlike [`RawArenaView`], the staging region is not capped at
/// [`STATIC_DMA_ARENA_SIZE`] (only `len > 0` and `len <= isize::MAX`).
pub struct RawBounceStagingView {
    inner: RawSharedRegion,
}

impl RawBounceStagingView {
    /// Creates a new [`RawBounceStagingView`] covering `[base, base + len)`.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that:
    /// - `[base, base + len)` is dedicated, mapped, writable untyped memory
    ///   disjoint from Rust stack, heap, code, and static data for the entire
    ///   lifetime of this view.
    /// - The region is not simultaneously accessed through non-atomic Rust
    ///   references (`&[u8]` / `&mut [u8]`).
    pub unsafe fn new(base: *mut u8, len: usize) -> Result<Self, FrameError> {
        if len == 0 {
            return Err(FrameError::InvalidRange);
        }
        // SAFETY: Forwarded from caller.
        let inner = unsafe { RawSharedRegion::new(base, len, isize::MAX as usize)? };
        Ok(Self { inner })
    }
}

impl UntypedSliceOps for RawBounceStagingView {
    fn len(&self) -> usize {
        self.inner.len()
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        self.inner.read_bytes(off, dst)
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        self.inner.write_bytes(off, src)
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        self.inner.load_u16_acquire(off)
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        self.inner.store_u16_release(off, val)
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        self.inner.load_u32_acquire(off)
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        self.inner.store_u32_release(off, val)
    }

    fn fence_seq_cst(&self) {
        self.inner.fence_seq_cst();
    }
}
