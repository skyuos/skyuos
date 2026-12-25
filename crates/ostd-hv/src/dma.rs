//! Bounds-checked shared-memory access to `[STATIC_DMA_ARENA]` and snapshot
//! control `G2P` ring publishing (`ostd-hv`).
//!
//! DMA memory is concurrently accessed by Partition 0 and `cvm-hv`. To avoid
//! Rust aliasing/data-race UB, [`OstdDmaRegion`] never materializes `&[u8]` or
//! `&mut [u8]` references to backing memory; every access goes through
//! `AtomicU8`, `AtomicU16`, or `AtomicU32` raw-pointer operations.
//!
//! # Same-Width Atomic Requirement
//!
//! Under Rust's atomic memory model, unsynchronized mixed-width concurrent
//! accesses that overlap a write are undefined behavior even when all accesses
//! are atomic. Callers sharing DMA memory across Partition 0, `cvm-hv`, or
//! threads must ensure every field is accessed using the same atomic width
//! (for example, `u16` for virtio ring indices/flags, `u32` for snapshot ring
//! cursors, and `u8` for data payload buffers).

#[cfg(not(target_endian = "little"))]
compile_error!("ostd-hv requires a little-endian target");

use core::mem::offset_of;
use core::sync::atomic::{fence, AtomicU16, AtomicU32, AtomicU8, Ordering};

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, SnapAck, SnapCtrlRingHeader, SNAP_CTRL_G2P_RING,
    SNAP_CTRL_G2P_SLOTS, STATIC_DMA_ARENA_SIZE, VIRTIO_BLK_DATA, VIRTIO_BLK_RING,
    VIRTIO_NET_RX_DATA, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA, VIRTIO_NET_TX_RING,
};

use crate::layout::GpaSplit;

/// Byte offset of `SnapCtrlRingHeader::head` inside `[STATIC_DMA_ARENA]`.
pub const G2P_HEAD_OFF: usize = SNAP_CTRL_G2P_RING.offset + offset_of!(SnapCtrlRingHeader, head);

/// Byte offset of `SnapCtrlRingHeader::tail` inside `[STATIC_DMA_ARENA]`.
pub const G2P_TAIL_OFF: usize = SNAP_CTRL_G2P_RING.offset + offset_of!(SnapCtrlRingHeader, tail);

/// Handle to a partition's `[STATIC_DMA_ARENA]` implementing [`UntypedSliceOps`].
///
/// Intentionally neither `Copy` nor `Clone` so scoped constructors such as
/// [`OstdDmaRegion::with_atomic_slice`] cannot allow the handle to escape the
/// lifetime of its backing storage.
#[derive(Debug)]
pub struct OstdDmaRegion {
    base: *mut u8,
    len: usize,
}

impl OstdDmaRegion {
    /// Constructs an [`OstdDmaRegion`] from a raw base pointer and byte length.
    ///
    /// Validates that `base` is non-null, 4-byte aligned (so checked 2-byte and
    /// 4-byte offsets satisfy `AtomicU16`/`AtomicU32` alignment requirements),
    /// non-wrapping, and `len <= STATIC_DMA_ARENA_SIZE`.
    ///
    /// # Safety
    ///
    /// - `[base, base + len)` must point to valid, mapped, readable and writable
    ///   memory for the entire lifetime of the returned [`OstdDmaRegion`].
    /// - Concurrent accesses by other cores, Partition 0, or `cvm-hv` must not
    ///   create conflicting non-atomic Rust references (`&[u8]` or `&mut [u8]`)
    ///   and must obey the **same-width atomic requirement**: no unsynchronized
    ///   partially overlapping accesses of different widths (e.g., byte loads
    ///   racing against `u16`/`u32` atomic stores).
    pub unsafe fn from_raw_parts(base: *mut u8, len: usize) -> Result<Self, FrameError> {
        if base.is_null() {
            return Err(FrameError::InvalidRange);
        }
        let addr = base as usize;
        if !addr.is_multiple_of(core::mem::align_of::<u32>()) {
            return Err(FrameError::Unaligned);
        }
        if len > STATIC_DMA_ARENA_SIZE || len > isize::MAX as usize {
            return Err(FrameError::InvalidRange);
        }
        if addr.checked_add(len).is_none() {
            return Err(FrameError::InvalidRange);
        }
        Ok(Self { base, len })
    }

    /// Constructs an [`OstdDmaRegion`] spanning the validated `[STATIC_DMA_ARENA]`
    /// reported in `split`.
    ///
    /// # Safety
    ///
    /// Must be called inside the guest kernel ASID where `[STATIC_DMA_ARENA]`
    /// is identity-mapped (`VA == GPA`) at `split.dma_arena()`, and the mapping
    /// must remain valid for the lifetime of the returned [`OstdDmaRegion`].
    /// Concurrent accesses from Partition 0 / `cvm-hv` must follow the
    /// same-width atomic access rules documented on [`Self::from_raw_parts`].
    pub unsafe fn from_gpa_split(split: &GpaSplit) -> Result<Self, FrameError> {
        let (base_gpa, len_u64) = split.dma_arena();
        if len_u64 != STATIC_DMA_ARENA_SIZE as u64 {
            return Err(FrameError::InvalidRange);
        }
        let base_addr = usize::try_from(base_gpa).map_err(|_| FrameError::InvalidRange)?;
        let len = usize::try_from(len_u64).map_err(|_| FrameError::InvalidRange)?;
        let base = core::ptr::with_exposed_provenance_mut(base_addr);
        // SAFETY: Caller guarantees the identity-mapped DMA arena satisfies
        // all `from_raw_parts` preconditions including same-width atomics.
        unsafe { Self::from_raw_parts(base, len) }
    }

    /// Safe scoped constructor for host tests and harnesses backed by an
    /// exclusively borrowed `AtomicU8` slice.
    ///
    /// Taking `&mut [AtomicU8]` guarantees no caller alias can perform
    /// conflicting mixed-width atomic byte accesses while `f` uses `u16`/`u32`
    /// operations on the same bytes.
    ///
    /// Returns [`FrameError::Unaligned`] if `buf` is not 4-byte aligned, or
    /// [`FrameError::InvalidRange`] if `buf.len() > STATIC_DMA_ARENA_SIZE`.
    /// Because [`OstdDmaRegion`] is neither `Copy` nor `Clone`, it cannot
    /// escape `f`.
    ///
    /// ```compile_fail
    /// use core::sync::atomic::{AtomicU8, Ordering};
    /// use frame_api::UntypedSliceOps;
    /// use ostd_hv::OstdDmaRegion;
    ///
    /// #[repr(C, align(4))]
    /// struct Aligned([AtomicU8; 8]);
    ///
    /// const ZERO: AtomicU8 = AtomicU8::new(0);
    /// let mut buf = Aligned([ZERO; 8]);
    /// let alias: &[AtomicU8] = &buf.0;
    /// let _ = OstdDmaRegion::with_atomic_slice(&mut buf.0, |dma| {
    ///     let _ = dma.store_u32_release(0, 0x1234_5678);
    ///     let _ = alias[0].load(Ordering::Relaxed);
    /// });
    /// ```
    pub fn with_atomic_slice<R>(
        buf: &mut [AtomicU8],
        f: impl FnOnce(&Self) -> R,
    ) -> Result<R, FrameError> {
        let len = buf.len();
        let base = buf.as_mut_ptr().cast::<u8>();
        // SAFETY: `&mut [AtomicU8]` gives exclusive access for the duration of
        // `f`, ruling out conflicting mixed-width aliases. `OstdDmaRegion` is
        // neither `Copy` nor `Clone`, so it cannot outlive `buf`.
        let region = unsafe { Self::from_raw_parts(base, len) }?;
        Ok(f(&region))
    }

    #[inline]
    fn checked_range(&self, off: usize, len: usize) -> Result<(), FrameError> {
        let end = off.checked_add(len).ok_or(FrameError::OutOfBounds)?;
        if end > self.len {
            return Err(FrameError::OutOfBounds);
        }
        Ok(())
    }

    /// Consumes this [`OstdDmaRegion`] and splits it into two non-`Copy`,
    /// non-`Clone`, byte-disjoint arena handles:
    /// - [`OstdUserDmaRegion`]: permits all arena ranges strictly disjoint from
    ///   [`VIRTIO_BLK_RING`] and [`VIRTIO_BLK_DATA`] (`CONSOLE_RING`,
    ///   `SNAP_CTRL_QUEUE`, `MMU_BATCH_STAGING`, etc.).
    /// - [`OstdBlkDmaRegion`]: permits ONLY ranges fully contained inside
    ///   [`VIRTIO_BLK_RING`] or [`VIRTIO_BLK_DATA`].
    pub const fn into_blk_split(self) -> (OstdUserDmaRegion, OstdBlkDmaRegion) {
        let base = self.base;
        let len = self.len;
        (
            OstdUserDmaRegion {
                base,
                len,
                forbid_net: false,
            },
            OstdBlkDmaRegion { base, len },
        )
    }

    /// Consumes this [`OstdDmaRegion`] and splits it into three non-`Copy`,
    /// non-`Clone`, byte-disjoint arena handles:
    /// - [`OstdUserDmaRegion`]: rejects ranges overlapping `VIRTIO_BLK_*` and `VIRTIO_NET_*`.
    /// - [`OstdBlkDmaRegion`]: permits ONLY `VIRTIO_BLK_RING` and `VIRTIO_BLK_DATA`.
    /// - [`OstdNetDmaRegion`]: permits ONLY `VIRTIO_NET_{RX,TX}_{RING,DATA}`.
    pub const fn into_blk_net_split(
        self,
    ) -> (OstdUserDmaRegion, OstdBlkDmaRegion, OstdNetDmaRegion) {
        let base = self.base;
        let len = self.len;
        (
            OstdUserDmaRegion {
                base,
                len,
                forbid_net: true,
            },
            OstdBlkDmaRegion { base, len },
            OstdNetDmaRegion { base, len },
        )
    }
}

/// Non-block subset of `[STATIC_DMA_ARENA]` produced by
/// [`OstdDmaRegion::into_blk_split`] or [`OstdDmaRegion::into_blk_net_split`].
///
/// Uses arena-absolute offsets and strictly rejects any access overlapping
/// [`VIRTIO_BLK_RING`] or [`VIRTIO_BLK_DATA`] (and [`VIRTIO_NET_RX_RING`],
/// [`VIRTIO_NET_TX_RING`], [`VIRTIO_NET_RX_DATA`], [`VIRTIO_NET_TX_DATA`] when
/// split via `into_blk_net_split`) with [`FrameError::OutOfBounds`].
#[derive(Debug)]
pub struct OstdUserDmaRegion {
    base: *mut u8,
    len: usize,
    forbid_net: bool,
}

impl OstdUserDmaRegion {
    #[inline]
    fn checked_range(&self, off: usize, len: usize) -> Result<(), FrameError> {
        let end = off.checked_add(len).ok_or(FrameError::OutOfBounds)?;
        if end > self.len {
            return Err(FrameError::OutOfBounds);
        }
        if overlaps_blk_regions(off, end) {
            return Err(FrameError::OutOfBounds);
        }
        if self.forbid_net && overlaps_net_regions(off, end) {
            return Err(FrameError::OutOfBounds);
        }
        Ok(())
    }
}

/// `virtio-blk`-exclusive subset of `[STATIC_DMA_ARENA]` produced by
/// [`OstdDmaRegion::into_blk_split`] or [`OstdDmaRegion::into_blk_net_split`].
///
/// Uses arena-absolute offsets and strictly permits ONLY ranges fully contained
/// within [`VIRTIO_BLK_RING`] or [`VIRTIO_BLK_DATA`].
#[derive(Debug)]
pub struct OstdBlkDmaRegion {
    base: *mut u8,
    len: usize,
}

impl OstdBlkDmaRegion {
    #[inline]
    fn checked_range(&self, off: usize, len: usize) -> Result<(), FrameError> {
        let end = off.checked_add(len).ok_or(FrameError::OutOfBounds)?;
        if end > self.len {
            return Err(FrameError::OutOfBounds);
        }
        if !within_blk_regions(off, len) {
            return Err(FrameError::OutOfBounds);
        }
        Ok(())
    }
}

/// `virtio-net`-exclusive subset of `[STATIC_DMA_ARENA]` produced by
/// [`OstdDmaRegion::into_blk_net_split`].
///
/// Uses arena-absolute offsets and strictly permits ONLY ranges fully contained
/// within [`VIRTIO_NET_RX_RING`], [`VIRTIO_NET_TX_RING`], [`VIRTIO_NET_RX_DATA`],
/// or [`VIRTIO_NET_TX_DATA`].
#[derive(Debug)]
pub struct OstdNetDmaRegion {
    base: *mut u8,
    len: usize,
}

impl OstdNetDmaRegion {
    #[inline]
    fn checked_range(&self, off: usize, len: usize) -> Result<(), FrameError> {
        let end = off.checked_add(len).ok_or(FrameError::OutOfBounds)?;
        if end > self.len {
            return Err(FrameError::OutOfBounds);
        }
        if !within_net_regions(off, len) {
            return Err(FrameError::OutOfBounds);
        }
        Ok(())
    }
}

#[inline]
const fn within_blk_regions(off: usize, len: usize) -> bool {
    VIRTIO_BLK_RING.contains_range(off, len) || VIRTIO_BLK_DATA.contains_range(off, len)
}

#[inline]
const fn within_net_regions(off: usize, len: usize) -> bool {
    VIRTIO_NET_RX_RING.contains_range(off, len)
        || VIRTIO_NET_TX_RING.contains_range(off, len)
        || VIRTIO_NET_RX_DATA.contains_range(off, len)
        || VIRTIO_NET_TX_DATA.contains_range(off, len)
}

#[inline]
const fn overlaps_blk_regions(start: usize, end: usize) -> bool {
    if start == end {
        // Reject zero-length probes strictly inside either virtio-blk region.
        let in_ring = start >= VIRTIO_BLK_RING.offset && start < VIRTIO_BLK_RING.end();
        let in_data = start >= VIRTIO_BLK_DATA.offset && start < VIRTIO_BLK_DATA.end();
        in_ring || in_data
    } else {
        let ring = start < VIRTIO_BLK_RING.end() && VIRTIO_BLK_RING.offset < end;
        let data = start < VIRTIO_BLK_DATA.end() && VIRTIO_BLK_DATA.offset < end;
        ring || data
    }
}

#[inline]
const fn overlaps_net_regions(start: usize, end: usize) -> bool {
    if start == end {
        (start >= VIRTIO_NET_RX_RING.offset && start < VIRTIO_NET_RX_RING.end())
            || (start >= VIRTIO_NET_TX_RING.offset && start < VIRTIO_NET_TX_RING.end())
            || (start >= VIRTIO_NET_RX_DATA.offset && start < VIRTIO_NET_RX_DATA.end())
            || (start >= VIRTIO_NET_TX_DATA.offset && start < VIRTIO_NET_TX_DATA.end())
    } else {
        (start < VIRTIO_NET_RX_RING.end() && VIRTIO_NET_RX_RING.offset < end)
            || (start < VIRTIO_NET_TX_RING.end() && VIRTIO_NET_TX_RING.offset < end)
            || (start < VIRTIO_NET_RX_DATA.end() && VIRTIO_NET_RX_DATA.offset < end)
            || (start < VIRTIO_NET_TX_DATA.end() && VIRTIO_NET_TX_DATA.offset < end)
    }
}

/// Shared same-width atomic accessors for a validated `(base, off, len)`.
///
/// # Safety
///
/// Caller must ensure `base` is valid, 4-byte aligned, `[off, off + len)` is
/// within the backing allocation, and concurrent accesses obey same-width
/// atomic rules.
#[inline]
unsafe fn read_bytes_raw(base: *mut u8, off: usize, dst: &mut [u8]) {
    for (i, slot) in dst.iter_mut().enumerate() {
        // SAFETY: Caller guarantees `base` is valid and `off + i < len`.
        let ptr = unsafe { base.add(off + i) };
        // SAFETY: Backing memory is valid for same-width relaxed atomic byte reads.
        *slot = unsafe { AtomicU8::from_ptr(ptr) }.load(Ordering::Relaxed);
    }
}

#[inline]
unsafe fn write_bytes_raw(base: *mut u8, off: usize, src: &[u8]) {
    for (i, &byte) in src.iter().enumerate() {
        // SAFETY: Caller guarantees `base` is valid and `off + i < len`.
        let ptr = unsafe { base.add(off + i) };
        // SAFETY: Backing memory is valid for same-width relaxed atomic byte writes.
        unsafe { AtomicU8::from_ptr(ptr) }.store(byte, Ordering::Relaxed);
    }
}

#[inline]
unsafe fn load_u16_raw(base: *mut u8, off: usize) -> u16 {
    // SAFETY: Caller guarantees `base` is 4-byte aligned, `off` is 2-byte aligned, and range is in bounds.
    let ptr = unsafe { base.add(off) }.cast::<u16>();
    // SAFETY: `ptr` is aligned and valid for same-width acquire atomic u16 loads.
    let val = unsafe { AtomicU16::from_ptr(ptr) }.load(Ordering::Acquire);
    u16::from_le(val)
}

#[inline]
unsafe fn store_u16_raw(base: *mut u8, off: usize, val: u16) {
    // SAFETY: Caller guarantees `base` is 4-byte aligned, `off` is 2-byte aligned, and range is in bounds.
    let ptr = unsafe { base.add(off) }.cast::<u16>();
    // SAFETY: `ptr` is aligned and valid for same-width release atomic u16 stores.
    unsafe { AtomicU16::from_ptr(ptr) }.store(val.to_le(), Ordering::Release);
}

#[inline]
unsafe fn load_u32_raw(base: *mut u8, off: usize) -> u32 {
    // SAFETY: Caller guarantees `base` and `off` are 4-byte aligned and range is in bounds.
    let ptr = unsafe { base.add(off) }.cast::<u32>();
    // SAFETY: `ptr` is aligned and valid for same-width acquire atomic u32 loads.
    let val = unsafe { AtomicU32::from_ptr(ptr) }.load(Ordering::Acquire);
    u32::from_le(val)
}

#[inline]
unsafe fn store_u32_raw(base: *mut u8, off: usize, val: u32) {
    // SAFETY: Caller guarantees `base` and `off` are 4-byte aligned and range is in bounds.
    let ptr = unsafe { base.add(off) }.cast::<u32>();
    // SAFETY: `ptr` is aligned and valid for same-width release atomic u32 stores.
    unsafe { AtomicU32::from_ptr(ptr) }.store(val.to_le(), Ordering::Release);
}

impl UntypedSliceOps for OstdDmaRegion {
    fn len(&self) -> usize {
        self.len
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        self.checked_range(off, dst.len())?;
        // SAFETY: `checked_range` guarantees `[off, off + dst.len())` is in bounds.
        unsafe { read_bytes_raw(self.base, off, dst) };
        Ok(())
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        self.checked_range(off, src.len())?;
        // SAFETY: `checked_range` guarantees `[off, off + src.len())` is in bounds.
        unsafe { write_bytes_raw(self.base, off, src) };
        Ok(())
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u16>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u16>())?;
        // SAFETY: `base` is 4-byte aligned, `off` is 2-byte aligned, and range is in bounds.
        Ok(unsafe { load_u16_raw(self.base, off) })
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u16>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u16>())?;
        // SAFETY: `base` is 4-byte aligned, `off` is 2-byte aligned, and range is in bounds.
        unsafe { store_u16_raw(self.base, off, val) };
        Ok(())
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u32>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u32>())?;
        // SAFETY: `base` and `off` are 4-byte aligned, and range is in bounds.
        Ok(unsafe { load_u32_raw(self.base, off) })
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u32>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u32>())?;
        // SAFETY: `base` and `off` are 4-byte aligned, and range is in bounds.
        unsafe { store_u32_raw(self.base, off, val) };
        Ok(())
    }

    fn fence_seq_cst(&self) {
        fence(Ordering::SeqCst);
    }
}

impl UntypedSliceOps for OstdUserDmaRegion {
    fn len(&self) -> usize {
        self.len
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        self.checked_range(off, dst.len())?;
        // SAFETY: `checked_range` guarantees bounds and disjointness from virtio-blk.
        unsafe { read_bytes_raw(self.base, off, dst) };
        Ok(())
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        self.checked_range(off, src.len())?;
        // SAFETY: `checked_range` guarantees bounds and disjointness from virtio-blk.
        unsafe { write_bytes_raw(self.base, off, src) };
        Ok(())
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u16>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u16>())?;
        // SAFETY: `base` is 4-byte aligned, `off` is 2-byte aligned, disjoint, in bounds.
        Ok(unsafe { load_u16_raw(self.base, off) })
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u16>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u16>())?;
        // SAFETY: `base` is 4-byte aligned, `off` is 2-byte aligned, disjoint, in bounds.
        unsafe { store_u16_raw(self.base, off, val) };
        Ok(())
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u32>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u32>())?;
        // SAFETY: `base` and `off` are 4-byte aligned, disjoint, in bounds.
        Ok(unsafe { load_u32_raw(self.base, off) })
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u32>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u32>())?;
        // SAFETY: `base` and `off` are 4-byte aligned, disjoint, in bounds.
        unsafe { store_u32_raw(self.base, off, val) };
        Ok(())
    }

    fn fence_seq_cst(&self) {
        fence(Ordering::SeqCst);
    }
}

impl UntypedSliceOps for OstdBlkDmaRegion {
    fn len(&self) -> usize {
        self.len
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        self.checked_range(off, dst.len())?;
        // SAFETY: `checked_range` guarantees bounds strictly within virtio-blk regions.
        unsafe { read_bytes_raw(self.base, off, dst) };
        Ok(())
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        self.checked_range(off, src.len())?;
        // SAFETY: `checked_range` guarantees bounds strictly within virtio-blk regions.
        unsafe { write_bytes_raw(self.base, off, src) };
        Ok(())
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u16>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u16>())?;
        // SAFETY: `base` is 4-byte aligned, `off` is 2-byte aligned, within virtio-blk.
        Ok(unsafe { load_u16_raw(self.base, off) })
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u16>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u16>())?;
        // SAFETY: `base` is 4-byte aligned, `off` is 2-byte aligned, within virtio-blk.
        unsafe { store_u16_raw(self.base, off, val) };
        Ok(())
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u32>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u32>())?;
        // SAFETY: `base` and `off` are 4-byte aligned, within virtio-blk.
        Ok(unsafe { load_u32_raw(self.base, off) })
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u32>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u32>())?;
        // SAFETY: `base` and `off` are 4-byte aligned, within virtio-blk.
        unsafe { store_u32_raw(self.base, off, val) };
        Ok(())
    }

    fn fence_seq_cst(&self) {
        fence(Ordering::SeqCst);
    }
}

impl UntypedSliceOps for OstdNetDmaRegion {
    fn len(&self) -> usize {
        self.len
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        self.checked_range(off, dst.len())?;
        // SAFETY: `checked_range` guarantees bounds strictly within virtio-net regions.
        unsafe { read_bytes_raw(self.base, off, dst) };
        Ok(())
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        self.checked_range(off, src.len())?;
        // SAFETY: `checked_range` guarantees bounds strictly within virtio-net regions.
        unsafe { write_bytes_raw(self.base, off, src) };
        Ok(())
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u16>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u16>())?;
        // SAFETY: `base` is 4-byte aligned, `off` is 2-byte aligned, within virtio-net.
        Ok(unsafe { load_u16_raw(self.base, off) })
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u16>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u16>())?;
        // SAFETY: `base` is 4-byte aligned, `off` is 2-byte aligned, within virtio-net.
        unsafe { store_u16_raw(self.base, off, val) };
        Ok(())
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u32>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u32>())?;
        // SAFETY: `base` and `off` are 4-byte aligned, within virtio-net.
        Ok(unsafe { load_u32_raw(self.base, off) })
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        if !off.is_multiple_of(core::mem::align_of::<u32>()) {
            return Err(FrameError::Unaligned);
        }
        self.checked_range(off, core::mem::size_of::<u32>())?;
        // SAFETY: `base` and `off` are 4-byte aligned, within virtio-net.
        unsafe { store_u32_raw(self.base, off, val) };
        Ok(())
    }

    fn fence_seq_cst(&self) {
        fence(Ordering::SeqCst);
    }
}

/// Encodes `ack` and appends it to [`SNAP_CTRL_G2P_RING`], returning the slot's
/// DMA arena byte offset (`ack_dma_off`) for
/// [`crate::hypercalls::hv_snap_commit_ack`].
///
/// This ring is single-producer (the guest agent kernel); callers must not
/// invoke `write_snap_ack` concurrently from multiple producers.
///
/// [`SnapCtrlRingHeader`] at `SNAP_CTRL_G2P_RING.offset` is the single source
/// of truth for cursor state (no shadow cursor):
/// 1. Encode `ack` (`SnapAck::encode`), returning [`FrameError::InvalidRecord`]
///    on invalid payload.
/// 2. `Acquire`-load `tail` (`+4`) and `head` (`+0`) from [`SNAP_CTRL_G2P_RING`].
/// 3. Verify `head.wrapping_sub(tail) < SNAP_CTRL_G2P_SLOTS as u32`; if full or
///    if occupancy is invalid (including hostile `tail > head`), return
///    [`FrameError::InvalidState`] without modifying the ring.
/// 4. Write the 128-byte encoded `SnapAck` at `snap_ctrl_g2p_slot_offset(head)`.
/// 5. `Release`-store `head.wrapping_add(1)` to `SNAP_CTRL_G2P_RING.offset`.
pub fn write_snap_ack<D: UntypedSliceOps + ?Sized>(
    dma: &D,
    ack: &SnapAck,
) -> Result<u32, FrameError> {
    let encoded = ack.encode()?;
    let tail = dma.load_u32_acquire(G2P_TAIL_OFF)?;
    let head = dma.load_u32_acquire(G2P_HEAD_OFF)?;
    if head.wrapping_sub(tail) >= SNAP_CTRL_G2P_SLOTS as u32 {
        return Err(FrameError::InvalidState);
    }
    let slot_off = snap_ctrl_g2p_slot_offset(head);
    let ack_dma_off = u32::try_from(slot_off).map_err(|_| FrameError::OutOfBounds)?;
    dma.write_bytes(slot_off, &encoded)?;
    dma.store_u32_release(G2P_HEAD_OFF, head.wrapping_add(1))?;
    Ok(ack_dma_off)
}

#[cfg(test)]
pub(crate) mod test_util {
    extern crate std;

    use core::sync::atomic::AtomicU8;

    /// 4-byte-aligned backing buffer for unit tests covering the full
    /// `SNAP_CTRL_G2P_RING` (`0x1000..0x3000`).
    #[repr(C, align(4))]
    pub(crate) struct AlignedBuf<const N: usize>(pub(crate) [AtomicU8; N]);

    impl<const N: usize> AlignedBuf<N> {
        pub(crate) fn zeroed() -> std::boxed::Box<Self> {
            #[allow(clippy::declare_interior_mutable_const)]
            const ZERO: AtomicU8 = AtomicU8::new(0);
            std::boxed::Box::new(Self([ZERO; N]))
        }

        pub(crate) fn as_mut_slice(&mut self) -> &mut [AtomicU8] {
            &mut self.0
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec;

    use hv_abi::{SNAP_ACK_LEN, SNAP_CTRL_G2P_SLOT_SIZE};

    use crate::layout::test_helpers::valid_boot_info;

    use super::test_util::AlignedBuf;
    use super::*;

    fn sample_ack(txg: u64, hold_id: u64) -> SnapAck {
        let mut root = [0u8; 64];
        root[0] = (txg & 0xFF) as u8;
        root[63] = (hold_id & 0xFF) as u8;
        SnapAck::committed([0x5A; 16], txg, hold_id, root)
    }

    #[test]
    fn from_raw_parts_and_gpa_split_validate_invariants() {
        let mut buf = AlignedBuf::<64>::zeroed();
        let ptr = buf.as_mut_slice().as_mut_ptr().cast::<u8>();

        assert_eq!(
            unsafe { OstdDmaRegion::from_raw_parts(core::ptr::null_mut(), 64) }.unwrap_err(),
            FrameError::InvalidRange
        );
        assert_eq!(
            unsafe { OstdDmaRegion::from_raw_parts(ptr.add(1), 16) }.unwrap_err(),
            FrameError::Unaligned
        );
        assert_eq!(
            unsafe { OstdDmaRegion::from_raw_parts(ptr, STATIC_DMA_ARENA_SIZE + 1) }.unwrap_err(),
            FrameError::InvalidRange
        );
        let ok = unsafe { OstdDmaRegion::from_raw_parts(ptr, 64) }.unwrap();
        assert_eq!(ok.len(), 64);
        assert!(!ok.is_empty());

        // `from_gpa_split` constructs a 16 MiB region from a validated `GpaSplit`
        // (do not dereference the simulated GPA on the host).
        let split = GpaSplit::from_boot_info(&valid_boot_info()).unwrap();
        let from_split = unsafe { OstdDmaRegion::from_gpa_split(&split) }.unwrap();
        assert_eq!(from_split.len(), STATIC_DMA_ARENA_SIZE);
        assert_eq!(from_split.base as u64, split.dma_arena().0);
    }

    #[test]
    fn dma_region_bytes_and_atomics_round_trip_and_check_bounds() {
        let mut buf = AlignedBuf::<64>::zeroed();
        OstdDmaRegion::with_atomic_slice(buf.as_mut_slice(), |dma| {
            // Byte read/write and bounds checks.
            let payload = [0x11, 0x22, 0x33, 0x44, 0x55];
            assert_eq!(dma.write_bytes(4, &payload), Ok(()));
            let mut out = [0u8; 5];
            assert_eq!(dma.read_bytes(4, &mut out), Ok(()));
            assert_eq!(out, payload);

            // Zero-length at exact end succeeds; past end fails.
            assert_eq!(dma.read_bytes(64, &mut []), Ok(()));
            assert_eq!(dma.write_bytes(64, &[]), Ok(()));
            assert_eq!(dma.read_bytes(65, &mut []), Err(FrameError::OutOfBounds));
            assert_eq!(dma.write_bytes(60, &payload), Err(FrameError::OutOfBounds));
            let mut sentinel = [0xCC; 5];
            assert_eq!(
                dma.read_bytes(usize::MAX, &mut sentinel),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(sentinel, [0xCC; 5]);

            // Atomic u16 LE round-trip and alignment/bounds checks.
            assert_eq!(dma.store_u16_release(16, 0xBEEF), Ok(()));
            assert_eq!(dma.load_u16_acquire(16), Ok(0xBEEF));
            let mut raw2 = [0u8; 2];
            dma.read_bytes(16, &mut raw2).unwrap();
            assert_eq!(raw2, 0xBEEFu16.to_le_bytes());
            assert_eq!(dma.load_u16_acquire(17), Err(FrameError::Unaligned));
            assert_eq!(dma.store_u16_release(17, 1), Err(FrameError::Unaligned));
            assert_eq!(dma.load_u16_acquire(64), Err(FrameError::OutOfBounds));
            assert_eq!(dma.store_u16_release(64, 1), Err(FrameError::OutOfBounds));

            // Atomic u32 LE round-trip and alignment/bounds checks.
            assert_eq!(dma.store_u32_release(24, 0x1234_5678), Ok(()));
            assert_eq!(dma.load_u32_acquire(24), Ok(0x1234_5678));
            let mut raw4 = [0u8; 4];
            dma.read_bytes(24, &mut raw4).unwrap();
            assert_eq!(raw4, 0x1234_5678u32.to_le_bytes());
            assert_eq!(dma.load_u32_acquire(26), Err(FrameError::Unaligned));
            assert_eq!(dma.store_u32_release(26, 1), Err(FrameError::Unaligned));
            assert_eq!(dma.load_u32_acquire(62), Err(FrameError::Unaligned));
            assert_eq!(dma.load_u32_acquire(64), Err(FrameError::OutOfBounds));
            assert_eq!(dma.store_u32_release(64, 1), Err(FrameError::OutOfBounds));
            assert_eq!(
                dma.load_u32_acquire(usize::MAX - 3),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(
                dma.load_u32_acquire(usize::MAX - 1),
                Err(FrameError::Unaligned)
            );

            // SeqCst fence executes cleanly.
            dma.fence_seq_cst();
        })
        .unwrap();

        // Unaligned slice rejected by with_atomic_slice.
        let unaligned = &mut buf.as_mut_slice()[1..];
        assert!(OstdDmaRegion::with_atomic_slice(unaligned, |_| ()).is_err());
    }

    #[test]
    fn write_snap_ack_publishes_slots_rejects_full_hostile_tail_and_wraps_u32() {
        let mut buf = AlignedBuf::<0x4000>::zeroed();
        OstdDmaRegion::with_atomic_slice(buf.as_mut_slice(), |dma| {
            // Fill all 32 slots.
            for i in 0..SNAP_CTRL_G2P_SLOTS as u32 {
                let ack = sample_ack(i as u64 + 1, i as u64 + 100);
                let off = write_snap_ack(dma, &ack).expect("slot fits");
                assert_eq!(off as usize, snap_ctrl_g2p_slot_offset(i));
                assert_eq!(dma.load_u32_acquire(G2P_HEAD_OFF), Ok(i + 1));

                let mut raw = [0u8; SNAP_ACK_LEN];
                dma.read_bytes(off as usize, &mut raw).unwrap();
                assert_eq!(SnapAck::decode(&raw), Ok(ack));
            }

            // 33rd write rejected without advancing head or overwriting slot 0.
            let extra = sample_ack(999, 999);
            assert_eq!(write_snap_ack(dma, &extra), Err(FrameError::InvalidState));
            assert_eq!(
                dma.load_u32_acquire(G2P_HEAD_OFF),
                Ok(SNAP_CTRL_G2P_SLOTS as u32)
            );
            let mut slot0 = [0u8; SNAP_ACK_LEN];
            dma.read_bytes(snap_ctrl_g2p_slot_offset(0), &mut slot0)
                .unwrap();
            assert_eq!(SnapAck::decode(&slot0), Ok(sample_ack(1, 100)));

            // Impossible occupancy (head - tail > 32) rejected without mutation.
            dma.store_u32_release(G2P_HEAD_OFF, (SNAP_CTRL_G2P_SLOTS as u32) + 1)
                .unwrap();
            assert_eq!(write_snap_ack(dma, &extra), Err(FrameError::InvalidState));
            assert_eq!(
                dma.load_u32_acquire(G2P_HEAD_OFF),
                Ok((SNAP_CTRL_G2P_SLOTS as u32) + 1)
            );

            // Hostile `tail > head` (non-wrapping ahead cursor) rejected without mutation.
            dma.store_u32_release(G2P_HEAD_OFF, 5).unwrap();
            dma.store_u32_release(G2P_TAIL_OFF, 6).unwrap();
            assert_eq!(write_snap_ack(dma, &extra), Err(FrameError::InvalidState));
            assert_eq!(dma.load_u32_acquire(G2P_HEAD_OFF), Ok(5));
            assert_eq!(dma.load_u32_acquire(G2P_TAIL_OFF), Ok(6));

            // Invalid Skipped payload rejected before touching ring cursors.
            let mut bad_skipped = SnapAck::skipped([0x11; 16]);
            bad_skipped.txg = 7;
            dma.store_u32_release(G2P_TAIL_OFF, 0).unwrap();
            dma.store_u32_release(G2P_HEAD_OFF, 0).unwrap();
            assert_eq!(
                write_snap_ack(dma, &bad_skipped),
                Err(FrameError::InvalidRecord)
            );
            assert_eq!(dma.load_u32_acquire(G2P_HEAD_OFF), Ok(0));

            // Wraparound across u32::MAX -> 0.
            let start = u32::MAX - 1;
            dma.store_u32_release(G2P_TAIL_OFF, start).unwrap();
            dma.store_u32_release(G2P_HEAD_OFF, start).unwrap();
            for step in 0..4u32 {
                let expected_idx = start.wrapping_add(step);
                let ack = sample_ack(500 + step as u64, 600 + step as u64);
                let off = write_snap_ack(dma, &ack).expect("wrap slot fits");
                assert_eq!(off as usize, snap_ctrl_g2p_slot_offset(expected_idx));
                assert_eq!(off as usize % SNAP_CTRL_G2P_SLOT_SIZE, 0);
                assert_eq!(
                    dma.load_u32_acquire(G2P_HEAD_OFF),
                    Ok(expected_idx.wrapping_add(1))
                );
                let mut raw = [0u8; SNAP_ACK_LEN];
                dma.read_bytes(off as usize, &mut raw).unwrap();
                assert_eq!(SnapAck::decode(&raw), Ok(ack));
            }
        })
        .unwrap();

        // Undersized region fails with OutOfBounds.
        let mut tiny = AlignedBuf::<0x100>::zeroed();
        OstdDmaRegion::with_atomic_slice(tiny.as_mut_slice(), |dma| {
            assert_eq!(
                write_snap_ack(dma, &sample_ack(1, 1)),
                Err(FrameError::OutOfBounds)
            );
        })
        .unwrap();

        // Aligned zero-length slice succeeds with len == 0; dangling align-1 empty Vec is Unaligned.
        assert_eq!(
            OstdDmaRegion::with_atomic_slice(&mut tiny.as_mut_slice()[..0], |dma| dma.len()),
            Ok(0)
        );
        let mut empty = vec![];
        assert_eq!(
            OstdDmaRegion::with_atomic_slice(&mut empty, |dma| dma.len()),
            Err(FrameError::Unaligned)
        );
    }

    #[test]
    fn into_blk_split_enforces_strict_byte_disjointness() {
        use hv_abi::{CONSOLE_RING, MMU_BATCH_STAGING};

        let mut buf = vec![0u32; STATIC_DMA_ARENA_SIZE / 4];
        let full = unsafe {
            OstdDmaRegion::from_raw_parts(buf.as_mut_ptr().cast::<u8>(), STATIC_DMA_ARENA_SIZE)
        }
        .unwrap();
        let (user_dma, blk_dma) = full.into_blk_split();

        // OstdBlkDmaRegion permits ONLY VIRTIO_BLK_RING and VIRTIO_BLK_DATA.
        blk_dma
            .write_bytes(VIRTIO_BLK_RING.offset, b"ring")
            .unwrap();
        blk_dma
            .write_bytes(VIRTIO_BLK_DATA.offset, b"data")
            .unwrap();
        let mut r = [0u8; 4];
        blk_dma.read_bytes(VIRTIO_BLK_RING.offset, &mut r).unwrap();
        assert_eq!(&r, b"ring");
        blk_dma.read_bytes(VIRTIO_BLK_DATA.offset, &mut r).unwrap();
        assert_eq!(&r, b"data");

        // Block region rejects CONSOLE_RING, SNAP_CTRL_QUEUE, MMU_BATCH_STAGING, and crossing edges.
        assert_eq!(
            blk_dma.write_bytes(CONSOLE_RING.offset, b"x"),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            blk_dma.load_u32_acquire(SNAP_CTRL_G2P_RING.offset),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            blk_dma.store_u32_release(MMU_BATCH_STAGING.offset, 1),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            blk_dma.read_bytes(VIRTIO_BLK_RING.offset - 2, &mut r),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            blk_dma.read_bytes(VIRTIO_BLK_RING.end() - 2, &mut r),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            blk_dma.read_bytes(VIRTIO_BLK_DATA.end() - 2, &mut r),
            Err(FrameError::OutOfBounds)
        );

        // OstdUserDmaRegion permits CONSOLE_RING, SNAP_CTRL_QUEUE, MMU_BATCH_STAGING.
        user_dma.write_bytes(CONSOLE_RING.offset, b"cons").unwrap();
        user_dma
            .store_u32_release(SNAP_CTRL_G2P_RING.offset, 0x1234_5678)
            .unwrap();
        user_dma
            .store_u16_release(MMU_BATCH_STAGING.offset, 0xABCD)
            .unwrap();
        user_dma.read_bytes(CONSOLE_RING.offset, &mut r).unwrap();
        assert_eq!(&r, b"cons");
        assert_eq!(
            user_dma.load_u32_acquire(SNAP_CTRL_G2P_RING.offset),
            Ok(0x1234_5678)
        );
        assert_eq!(
            user_dma.load_u16_acquire(MMU_BATCH_STAGING.offset),
            Ok(0xABCD)
        );

        // User region strictly rejects VIRTIO_BLK_RING, VIRTIO_BLK_DATA, and overlapping spans.
        assert_eq!(
            user_dma.read_bytes(VIRTIO_BLK_RING.offset, &mut r),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            user_dma.write_bytes(VIRTIO_BLK_DATA.offset, b"bad!"),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            user_dma.load_u32_acquire(VIRTIO_BLK_RING.offset),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            user_dma.store_u16_release(VIRTIO_BLK_DATA.offset, 7),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            user_dma.read_bytes(VIRTIO_BLK_RING.offset - 2, &mut r),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            user_dma.read_bytes(VIRTIO_BLK_DATA.offset - 2, &mut r),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            user_dma.read_bytes(VIRTIO_BLK_RING.end() - 2, &mut r),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            user_dma.read_bytes(VIRTIO_BLK_DATA.end() - 2, &mut r),
            Err(FrameError::OutOfBounds)
        );
        // Zero-length probe inside virtio-blk region is also rejected.
        assert_eq!(
            user_dma.read_bytes(VIRTIO_BLK_RING.offset, &mut []),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            user_dma.read_bytes(VIRTIO_BLK_DATA.offset, &mut []),
            Err(FrameError::OutOfBounds)
        );
        // Exact-edge single-byte probes: first byte of ring, last byte of data, arena upper bound.
        let mut one = [0u8; 1];
        blk_dma
            .write_bytes(VIRTIO_BLK_RING.offset, &[0xA1])
            .unwrap();
        blk_dma
            .read_bytes(VIRTIO_BLK_RING.offset, &mut one)
            .unwrap();
        assert_eq!(one, [0xA1]);
        blk_dma
            .write_bytes(VIRTIO_BLK_DATA.end() - 1, &[0xB2])
            .unwrap();
        blk_dma
            .read_bytes(VIRTIO_BLK_DATA.end() - 1, &mut one)
            .unwrap();
        assert_eq!(one, [0xB2]);
        assert_eq!(
            user_dma.read_bytes(VIRTIO_BLK_RING.offset, &mut one),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            user_dma.read_bytes(VIRTIO_BLK_DATA.end() - 1, &mut one),
            Err(FrameError::OutOfBounds)
        );
        // Byte immediately before ring and immediately after data belong to user_dma, not blk_dma.
        user_dma
            .write_bytes(VIRTIO_BLK_RING.offset - 1, &[0xC3])
            .unwrap();
        assert_eq!(
            blk_dma.read_bytes(VIRTIO_BLK_RING.offset - 1, &mut one),
            Err(FrameError::OutOfBounds)
        );
        if VIRTIO_BLK_DATA.end() < STATIC_DMA_ARENA_SIZE {
            user_dma
                .write_bytes(VIRTIO_BLK_DATA.end(), &[0xD4])
                .unwrap();
            assert_eq!(
                blk_dma.read_bytes(VIRTIO_BLK_DATA.end(), &mut one),
                Err(FrameError::OutOfBounds)
            );
        }
        // Arena upper bound rejected by both halves.
        assert_eq!(
            user_dma.read_bytes(STATIC_DMA_ARENA_SIZE, &mut one),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            blk_dma.read_bytes(STATIC_DMA_ARENA_SIZE, &mut one),
            Err(FrameError::OutOfBounds)
        );
        // Zero-length probe at exact exclusive end is allowed on user_dma.
        assert_eq!(user_dma.read_bytes(VIRTIO_BLK_RING.end(), &mut []), Ok(()));
    }

    #[test]
    fn into_blk_net_split_enforces_strict_byte_disjointness() {
        use hv_abi::{CONSOLE_RING, MMU_BATCH_STAGING};

        let mut buf = vec![0u32; STATIC_DMA_ARENA_SIZE / 4];
        let full = unsafe {
            OstdDmaRegion::from_raw_parts(buf.as_mut_ptr().cast::<u8>(), STATIC_DMA_ARENA_SIZE)
        }
        .unwrap();
        let (user_dma, blk_dma, net_dma) = full.into_blk_net_split();
        let mut r = [0u8; 4];
        let mut one = [0u8; 1];

        // OstdNetDmaRegion permits all four VIRTIO_NET_{RX,TX}_{RING,DATA} regions.
        for reg in [
            VIRTIO_NET_RX_RING,
            VIRTIO_NET_TX_RING,
            VIRTIO_NET_RX_DATA,
            VIRTIO_NET_TX_DATA,
        ] {
            net_dma.write_bytes(reg.offset, b"net!").unwrap();
            net_dma.read_bytes(reg.offset, &mut r).unwrap();
            assert_eq!(&r, b"net!");
            // Exact last byte permitted.
            net_dma.write_bytes(reg.end() - 1, &[0x5A]).unwrap();
            net_dma.read_bytes(reg.end() - 1, &mut one).unwrap();
            assert_eq!(one, [0x5A]);
            // Crossing boundaries rejected.
            assert_eq!(
                net_dma.read_bytes(reg.offset - 2, &mut r),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(
                net_dma.read_bytes(reg.end() - 2, &mut r),
                Err(FrameError::OutOfBounds)
            );
            // User and blk handles strictly reject every net region (including 0-len interior probes).
            assert_eq!(
                user_dma.read_bytes(reg.offset, &mut r),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(
                user_dma.write_bytes(reg.end() - 1, &[1]),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(
                user_dma.read_bytes(reg.offset, &mut []),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(
                blk_dma.read_bytes(reg.offset, &mut r),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(
                blk_dma.write_bytes(reg.end() - 1, &[1]),
                Err(FrameError::OutOfBounds)
            );
        }

        // Net region strictly rejects user/control and virtio-blk regions.
        for reg in [
            CONSOLE_RING,
            SNAP_CTRL_G2P_RING,
            MMU_BATCH_STAGING,
            VIRTIO_BLK_RING,
            VIRTIO_BLK_DATA,
        ] {
            assert_eq!(
                net_dma.read_bytes(reg.offset, &mut one),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(
                net_dma.write_bytes(reg.offset, &[0xAA]),
                Err(FrameError::OutOfBounds)
            );
        }
        // Arena upper bound rejected.
        assert_eq!(
            net_dma.read_bytes(STATIC_DMA_ARENA_SIZE, &mut one),
            Err(FrameError::OutOfBounds)
        );
        // Valid non-blk/non-net regions remain accessible via user_dma, and blk regions via blk_dma.
        user_dma.write_bytes(CONSOLE_RING.offset, b"ok!").unwrap();
        blk_dma.write_bytes(VIRTIO_BLK_RING.offset, b"blk").unwrap();
        // VIRTIO_NET_RX_RING.end() touches the adjacent TX ring and must be rejected;
        // a zero-length probe at the exact exclusive end of VIRTIO_NET_TX_DATA is allowed.
        assert_eq!(
            user_dma.read_bytes(VIRTIO_NET_RX_RING.end(), &mut []),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            user_dma.read_bytes(VIRTIO_NET_TX_DATA.end(), &mut []),
            Ok(())
        );
    }
}
