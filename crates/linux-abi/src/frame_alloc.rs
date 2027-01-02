//! Reference-counted 4 KiB page frame allocator for `[USER_AND_CACHE_UNTYPED]`.

use alloc::vec::Vec;
use core::fmt;

use frame_api::{FrameError, VmSpaceOps};
use hv_abi::PAGE_SIZE;

use crate::file_mmap::FileCacheKey;
use crate::file_pages::FilePages;

/// A page-aligned guest physical address identifying a 4 KiB frame in `[USER_AND_CACHE_UNTYPED]`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageFrame(u64);

impl PageFrame {
    /// Wraps a guest physical address if it is [`PAGE_SIZE`]-aligned.
    pub const fn new(gpa: u64) -> Result<Self, FrameError> {
        if gpa.is_multiple_of(PAGE_SIZE) {
            Ok(Self(gpa))
        } else {
            Err(FrameError::Unaligned)
        }
    }

    /// Returns the guest physical address of the start of this 4 KiB page frame.
    pub const fn gpa(self) -> u64 {
        self.0
    }
}

impl From<PageFrame> for u64 {
    fn from(frame: PageFrame) -> Self {
        frame.0
    }
}

impl fmt::Display for PageFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:016x}", self.0)
    }
}

/// `O(1)` free-list allocator with per-page reference counts over `[base_gpa, base_gpa + len)`.
///
/// Manages 4 KiB pages in the `[USER_AND_CACHE_UNTYPED]` guest physical memory segment
/// (design §4.2). Every operation validates alignment, bounds, and reference-count state
/// without panicking.
///
/// It also owns the clean pages of files that stay in memory. When no page is free, an allocation
/// takes one of them that no process has mapped.
#[derive(Debug)]
pub struct FrameAllocator {
    base_gpa: u64,
    end_gpa: u64,
    ref_counts: Vec<u32>,
    free_list: Vec<usize>,
    pub(crate) file_pages: FilePages,
}

impl FrameAllocator {
    /// Creates an allocator managing 4 KiB pages over `[base_gpa, base_gpa + len)`.
    ///
    /// Rejects unaligned `base_gpa` or `len` with [`FrameError::Unaligned`], empty or
    /// overflowing ranges (or ranges whose page count does not fit in `usize`) with
    /// [`FrameError::InvalidRange`], and metadata allocation failure with
    /// [`FrameError::NoMemory`].
    pub fn new(base_gpa: u64, len: u64) -> Result<Self, FrameError> {
        if !base_gpa.is_multiple_of(PAGE_SIZE) || !len.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        if len == 0 {
            return Err(FrameError::InvalidRange);
        }
        let end_gpa = base_gpa.checked_add(len).ok_or(FrameError::InvalidRange)?;
        let total_pages = usize::try_from(len / PAGE_SIZE).map_err(|_| FrameError::InvalidRange)?;

        let mut ref_counts = Vec::new();
        ref_counts
            .try_reserve_exact(total_pages)
            .map_err(|_| FrameError::NoMemory)?;
        ref_counts.resize(total_pages, 0);

        let mut free_list = Vec::new();
        free_list
            .try_reserve_exact(total_pages)
            .map_err(|_| FrameError::NoMemory)?;
        // Push in reverse so initial allocations hand out pages in ascending GPA order.
        free_list.extend((0..total_pages).rev());

        Ok(Self {
            base_gpa,
            end_gpa,
            ref_counts,
            free_list,
            file_pages: FilePages::default(),
        })
    }

    /// Creates an allocator covering [`VmSpaceOps::untyped_ram_range`].
    pub fn from_vm_space<S: VmSpaceOps>(space: &S) -> Result<Self, FrameError> {
        let (base_gpa, len) = space.untyped_ram_range();
        Self::new(base_gpa, len)
    }

    /// Returns the inclusive base GPA of the managed region.
    pub const fn base_gpa(&self) -> u64 {
        self.base_gpa
    }

    /// Returns the exclusive end GPA (`base_gpa + len`) of the managed region.
    pub const fn end_gpa(&self) -> u64 {
        self.end_gpa
    }

    /// Returns the total size of the managed region in bytes.
    pub const fn len_bytes(&self) -> u64 {
        self.end_gpa - self.base_gpa
    }

    /// Returns the total number of 4 KiB pages managed by this allocator.
    pub fn total_pages(&self) -> usize {
        self.ref_counts.len()
    }

    /// Returns the number of currently free 4 KiB pages.
    pub fn free_pages(&self) -> usize {
        self.free_list.len()
    }

    /// Returns the number of clean file pages in memory.
    pub fn cached_pages(&self) -> usize {
        self.file_pages.len()
    }

    /// Returns how many pages allocations can get: the free ones, and clean file pages that no
    /// process has mapped.
    pub fn available_pages(&self) -> usize {
        let cached = self.file_pages.iter();
        let unmapped = cached.filter(|(_, frame)| self.ref_count(frame.gpa()) == Ok(1));
        self.free_pages() + unmapped.count()
    }

    /// Returns the number of currently allocated 4 KiB pages (`ref_count >= 1`).
    pub fn used_pages(&self) -> usize {
        self.total_pages().saturating_sub(self.free_pages())
    }

    /// Returns `true` if `gpa` is [`PAGE_SIZE`]-aligned and lies within this allocator's range.
    pub fn contains(&self, gpa: u64) -> bool {
        self.gpa_to_index(gpa).is_ok()
    }

    /// Returns the current reference count of the page at `gpa` (`0` if free).
    pub fn ref_count(&self, gpa: u64) -> Result<u32, FrameError> {
        let idx = self.gpa_to_index(gpa)?;
        self.ref_counts
            .get(idx)
            .copied()
            .ok_or(FrameError::OutOfBounds)
    }

    /// Returns `true` if the page at `gpa` is currently allocated (`ref_count >= 1`).
    pub fn is_allocated(&self, gpa: u64) -> Result<bool, FrameError> {
        Ok(self.ref_count(gpa)? > 0)
    }

    /// Allocates one uninitialized 4 KiB page frame with reference count `1`.
    ///
    /// If no page is free, this takes back a clean file page that no process has mapped. The frame
    /// then still has the old data, so a caller that can't use it has to release it with
    /// [`Self::dec_ref_and_scrub`]. Returns [`FrameError::NoMemory`] if there is none either.
    pub fn alloc(&mut self) -> Result<PageFrame, FrameError> {
        if self.free_list.is_empty() {
            return match self.take_unmapped_file_page() {
                // The reference of the file page goes to the caller.
                Some((_, frame)) => Ok(frame),
                None => Err(FrameError::NoMemory),
            };
        }
        let idx = self.free_list.pop().ok_or(FrameError::NoMemory)?;
        let frame = self.index_to_frame(idx)?;
        let Some(rc) = self.ref_counts.get_mut(idx) else {
            return Err(FrameError::InvalidState);
        };
        if *rc != 0 {
            return Err(FrameError::InvalidState);
        }
        *rc = 1;
        Ok(frame)
    }

    /// Allocates one 4 KiB page frame with reference count `1` and zeroes it via
    /// [`VmSpaceOps::zero_untyped_page`].
    ///
    /// If zeroing fails, a frame from the free list goes back there. One that still has the data of
    /// a file page stays allocated, so that nobody else gets the data.
    pub fn alloc_zeroed<S: VmSpaceOps>(&mut self, space: &mut S) -> Result<PageFrame, FrameError> {
        let was_free = !self.free_list.is_empty();
        let frame = self.alloc()?;
        if let Err(err) = space.zero_untyped_page(frame.gpa()) {
            if was_free {
                let _ = self.dec_ref(frame.gpa());
            }
            return Err(err);
        }
        Ok(frame)
    }

    /// Removes a clean file page that no process has mapped from [`Self::file_pages`]. The caller
    /// gets its reference to the frame.
    pub(crate) fn take_unmapped_file_page(&mut self) -> Option<(FileCacheKey, PageFrame)> {
        let (base_gpa, ref_counts) = (self.base_gpa, &self.ref_counts);
        self.file_pages.take_unmapped(|frame| {
            let idx = usize::try_from((frame.gpa() - base_gpa) / PAGE_SIZE);
            idx.is_ok_and(|idx| ref_counts.get(idx) == Some(&1))
        })
    }

    /// Increments the reference count of an already-allocated page at `gpa`.
    ///
    /// Returns the updated reference count. Rejects free pages and `u32::MAX` overflow with
    /// [`FrameError::InvalidState`].
    pub fn inc_ref(&mut self, gpa: u64) -> Result<u32, FrameError> {
        let idx = self.gpa_to_index(gpa)?;
        let rc = self
            .ref_counts
            .get_mut(idx)
            .ok_or(FrameError::OutOfBounds)?;
        if *rc == 0 {
            return Err(FrameError::InvalidState);
        }
        let next = rc.checked_add(1).ok_or(FrameError::InvalidState)?;
        *rc = next;
        Ok(next)
    }

    /// Decrements the reference count of an allocated page at `gpa`.
    ///
    /// Returns `Ok(true)` if the reference count reached `0` and the page was returned to the
    /// free list, or `Ok(false)` if references remain. Rejects already-free pages (double-free)
    /// with [`FrameError::InvalidState`].
    pub fn dec_ref(&mut self, gpa: u64) -> Result<bool, FrameError> {
        let idx = self.gpa_to_index(gpa)?;
        let rc = self
            .ref_counts
            .get_mut(idx)
            .ok_or(FrameError::OutOfBounds)?;
        if *rc == 0 {
            return Err(FrameError::InvalidState);
        }
        if *rc == 1 {
            if self.free_list.len() >= self.free_list.capacity() {
                return Err(FrameError::InvalidState);
            }
            *rc = 0;
            self.free_list.push(idx);
            Ok(true)
        } else {
            *rc -= 1;
            Ok(false)
        }
    }

    /// Decrements the reference count of `gpa`, zero-filling the page before returning it to
    /// the free list when the last reference is dropped.
    ///
    /// If scrubbing fails on the final reference, the page remains allocated (refcount `1`) so
    /// unzeroed data cannot be reissued to another process.
    pub fn dec_ref_and_scrub<S: VmSpaceOps>(
        &mut self,
        gpa: u64,
        space: &mut S,
    ) -> Result<bool, FrameError> {
        let idx = self.gpa_to_index(gpa)?;
        let current = self
            .ref_counts
            .get(idx)
            .copied()
            .ok_or(FrameError::OutOfBounds)?;
        if current == 0 {
            return Err(FrameError::InvalidState);
        }
        if current == 1 {
            space.zero_untyped_page(gpa)?;
        }
        self.dec_ref(gpa)
    }

    /// Zero-fills the 4 KiB page at `gpa` after verifying it belongs to this allocator.
    pub fn scrub_page<S: VmSpaceOps>(&self, gpa: u64, space: &mut S) -> Result<(), FrameError> {
        let _idx = self.gpa_to_index(gpa)?;
        space.zero_untyped_page(gpa)
    }

    fn gpa_to_index(&self, gpa: u64) -> Result<usize, FrameError> {
        if !gpa.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        if gpa < self.base_gpa || gpa >= self.end_gpa {
            return Err(FrameError::OutOfBounds);
        }
        let rel = gpa - self.base_gpa;
        usize::try_from(rel / PAGE_SIZE).map_err(|_| FrameError::OutOfBounds)
    }

    fn index_to_frame(&self, idx: usize) -> Result<PageFrame, FrameError> {
        let off = (idx as u64)
            .checked_mul(PAGE_SIZE)
            .ok_or(FrameError::OutOfBounds)?;
        let gpa = self
            .base_gpa
            .checked_add(off)
            .ok_or(FrameError::OutOfBounds)?;
        if gpa >= self.end_gpa {
            return Err(FrameError::OutOfBounds);
        }
        Ok(PageFrame(gpa))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::string::ToString;
    use std::vec;

    use frame_api::{VerifiedFrame, VmSpaceOps};
    use frame_mock::MockFrame;
    use hv_abi::{MmuOp, MmuProgress, ProtFlags, UserExitInfo, UserRegs};
    use snapfs_core::{ObjHandle, ObjectId};

    use super::*;
    use crate::file_mmap::FileStamp;

    struct FailingZeroSpace {
        base: u64,
        len: u64,
        fail_zero: bool,
        zero_calls: usize,
    }

    impl FailingZeroSpace {
        fn new(base: u64, len: u64, fail_zero: bool) -> Self {
            Self {
                base,
                len,
                fail_zero,
                zero_calls: 0,
            }
        }
    }

    impl VmSpaceOps for FailingZeroSpace {
        fn untyped_ram_range(&self) -> (u64, u64) {
            (self.base, self.len)
        }

        fn map_untyped(
            &mut self,
            _asid: u16,
            _vaddr: u64,
            _gpa: u64,
            _prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            Err(FrameError::InvalidState)
        }

        fn map_batch(&mut self, _asid: u16, _ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
            Err(FrameError::InvalidState)
        }

        fn unmap(&mut self, _asid: u16, _vaddr: u64, _len: u64) -> Result<MmuProgress, FrameError> {
            Err(FrameError::InvalidState)
        }

        fn protect(
            &mut self,
            _asid: u16,
            _vaddr: u64,
            _gpa: u64,
            _prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            Err(FrameError::InvalidState)
        }

        fn run_user(
            &mut self,
            _asid: u16,
            _regs: &mut UserRegs,
        ) -> Result<UserExitInfo, FrameError> {
            Err(FrameError::InvalidState)
        }

        fn copy_from_user(
            &self,
            _asid: u16,
            _user_vaddr: u64,
            _dst: &mut [u8],
        ) -> Result<(), FrameError> {
            Err(FrameError::InvalidState)
        }

        fn copy_to_user(
            &mut self,
            _asid: u16,
            _user_vaddr: u64,
            _src: &[u8],
        ) -> Result<(), FrameError> {
            Err(FrameError::InvalidState)
        }

        fn read_untyped(&self, _gpa: u64, _dst: &mut [u8]) -> Result<(), FrameError> {
            Err(FrameError::InvalidState)
        }

        fn write_untyped(&mut self, _gpa: u64, _src: &[u8]) -> Result<(), FrameError> {
            Err(FrameError::InvalidState)
        }

        fn zero_untyped_page(&mut self, _gpa: u64) -> Result<(), FrameError> {
            self.zero_calls += 1;
            if self.fail_zero {
                Err(FrameError::Fault)
            } else {
                Ok(())
            }
        }

        fn copy_untyped_page(&mut self, _src_gpa: u64, _dst_gpa: u64) -> Result<(), FrameError> {
            Err(FrameError::InvalidState)
        }
    }

    #[test]
    fn page_frame_validates_alignment_and_formats() {
        assert_eq!(PageFrame::new(PAGE_SIZE + 1), Err(FrameError::Unaligned));
        let frame = PageFrame::new(0x2000_0000).unwrap();
        assert_eq!(frame.gpa(), 0x2000_0000);
        assert_eq!(u64::from(frame), 0x2000_0000);
        assert_eq!(frame.to_string(), "0x0000000020000000");
    }

    #[test]
    fn init_validation_rejects_bad_ranges() {
        // Unaligned base or length.
        assert_eq!(
            FrameAllocator::new(0x1001, PAGE_SIZE).unwrap_err(),
            FrameError::Unaligned
        );
        assert_eq!(
            FrameAllocator::new(0x2000, PAGE_SIZE + 1).unwrap_err(),
            FrameError::Unaligned
        );
        // Empty region.
        assert_eq!(
            FrameAllocator::new(0x2000, 0).unwrap_err(),
            FrameError::InvalidRange
        );
        // Overflowing and near-max ranges.
        assert_eq!(
            FrameAllocator::new(u64::MAX - PAGE_SIZE + 1, PAGE_SIZE).unwrap_err(),
            FrameError::InvalidRange
        );
        assert_eq!(
            FrameAllocator::new(0xFFFF_FFFF_FFFF_E000, 3 * PAGE_SIZE).unwrap_err(),
            FrameError::InvalidRange
        );

        let alloc = FrameAllocator::new(0x0200_0000, 4 * PAGE_SIZE).unwrap();
        assert_eq!(alloc.base_gpa(), 0x0200_0000);
        assert_eq!(alloc.end_gpa(), 0x0200_0000 + 4 * PAGE_SIZE);
        assert_eq!(alloc.len_bytes(), 4 * PAGE_SIZE);
        assert_eq!(alloc.total_pages(), 4);
        assert_eq!(alloc.free_pages(), 4);
        assert_eq!(alloc.used_pages(), 0);
        assert!(alloc.contains(0x0200_0000));
        assert!(!alloc.contains(0x0200_0001));
        assert!(!alloc.contains(0x0200_0000 + 4 * PAGE_SIZE));
    }

    #[test]
    fn alloc_until_oom_and_reclaim_in_lifo_order() {
        let base = 0x10_0000;
        let mut alloc = FrameAllocator::new(base, 3 * PAGE_SIZE).unwrap();

        let p0 = alloc.alloc().unwrap();
        let p1 = alloc.alloc().unwrap();
        let p2 = alloc.alloc().unwrap();
        assert_eq!(p0.gpa(), base);
        assert_eq!(p1.gpa(), base + PAGE_SIZE);
        assert_eq!(p2.gpa(), base + 2 * PAGE_SIZE);
        assert_eq!(alloc.free_pages(), 0);
        assert_eq!(alloc.used_pages(), 3);
        assert_eq!(alloc.alloc(), Err(FrameError::NoMemory));

        // Free p1 and re-allocate it immediately.
        assert_eq!(alloc.dec_ref(p1.gpa()), Ok(true));
        assert_eq!(alloc.free_pages(), 1);
        assert_eq!(alloc.used_pages(), 2);
        assert_eq!(alloc.ref_count(p1.gpa()), Ok(0));
        assert_eq!(alloc.is_allocated(p1.gpa()), Ok(false));

        let reused = alloc.alloc().unwrap();
        assert_eq!(reused, p1);
        assert_eq!(alloc.ref_count(reused.gpa()), Ok(1));
        assert_eq!(alloc.is_allocated(reused.gpa()), Ok(true));
    }

    #[test]
    fn refcount_lifecycle_double_free_and_overflow() {
        let base = 0x40_0000;
        let mut alloc = FrameAllocator::new(base, 2 * PAGE_SIZE).unwrap();
        let p0 = alloc.alloc().unwrap();
        let p1_gpa = base + PAGE_SIZE;

        // inc_ref on free page is rejected.
        assert_eq!(alloc.inc_ref(p1_gpa), Err(FrameError::InvalidState));
        assert_eq!(alloc.dec_ref(p1_gpa), Err(FrameError::InvalidState));

        // Shared ownership: 1 -> 2 -> 1 (stays allocated) -> 0 (freed).
        assert_eq!(alloc.inc_ref(p0.gpa()), Ok(2));
        assert_eq!(alloc.ref_count(p0.gpa()), Ok(2));
        assert_eq!(alloc.dec_ref(p0.gpa()), Ok(false));
        assert_eq!(alloc.ref_count(p0.gpa()), Ok(1));
        assert_eq!(alloc.used_pages(), 1);
        assert_eq!(alloc.dec_ref(p0.gpa()), Ok(true));
        assert_eq!(alloc.ref_count(p0.gpa()), Ok(0));
        assert_eq!(alloc.used_pages(), 0);

        // Double-free is rejected.
        assert_eq!(alloc.dec_ref(p0.gpa()), Err(FrameError::InvalidState));

        // Reallocate and verify refcount overflow is rejected without corrupting count.
        let p_again = alloc.alloc().unwrap();
        let idx = alloc.gpa_to_index(p_again.gpa()).unwrap();
        alloc.ref_counts[idx] = u32::MAX;
        assert_eq!(alloc.inc_ref(p_again.gpa()), Err(FrameError::InvalidState));
        assert_eq!(alloc.ref_count(p_again.gpa()), Ok(u32::MAX));
    }

    #[test]
    fn rejects_out_of_range_and_unaligned_gpas() {
        let base = 0x80_0000;
        let end = base + 2 * PAGE_SIZE;
        let mut alloc = FrameAllocator::new(base, 2 * PAGE_SIZE).unwrap();

        for bad in [base - PAGE_SIZE, end, end + PAGE_SIZE, 0, u64::MAX - 0xFFF] {
            assert_eq!(alloc.ref_count(bad), Err(FrameError::OutOfBounds));
            assert_eq!(alloc.is_allocated(bad), Err(FrameError::OutOfBounds));
            assert_eq!(alloc.inc_ref(bad), Err(FrameError::OutOfBounds));
            assert_eq!(alloc.dec_ref(bad), Err(FrameError::OutOfBounds));
        }

        for unaligned in [base + 1, base + 512, end + 8] {
            assert_eq!(alloc.ref_count(unaligned), Err(FrameError::Unaligned));
            assert_eq!(alloc.is_allocated(unaligned), Err(FrameError::Unaligned));
            assert_eq!(alloc.inc_ref(unaligned), Err(FrameError::Unaligned));
            assert_eq!(alloc.dec_ref(unaligned), Err(FrameError::Unaligned));
        }
    }

    #[test]
    fn alloc_zeroed_rolls_back_and_dec_ref_and_scrub_fails_closed() {
        let base = 0x10_0000;
        let mut alloc = FrameAllocator::new(base, 2 * PAGE_SIZE).unwrap();
        let mut bad_space = FailingZeroSpace::new(base, 2 * PAGE_SIZE, true);

        // alloc_zeroed failure rolls the frame back to the free list.
        assert_eq!(alloc.alloc_zeroed(&mut bad_space), Err(FrameError::Fault));
        assert_eq!(alloc.free_pages(), 2);
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(alloc.ref_count(base), Ok(0));

        // But a page that still has the data of a file never gets there.
        let pages = [alloc.alloc().unwrap(), alloc.alloc().unwrap()];
        let key = FileCacheKey {
            handle: ObjHandle::new(ObjectId::new(7), 1),
            page_index: 0,
        };
        assert!(alloc.file_pages.insert(key, pages[1], FileStamp::default()));
        assert_eq!(alloc.alloc_zeroed(&mut bad_space), Err(FrameError::Fault));
        assert_eq!(alloc.free_pages(), 0);
        assert_eq!(alloc.cached_pages(), 0);
        assert_eq!(alloc.ref_count(pages[1].gpa()), Ok(1));
        for page in pages.into_iter().rev() {
            assert_eq!(alloc.dec_ref(page.gpa()), Ok(true));
        }

        // dec_ref_and_scrub does not scrub when refcount > 1.
        let frame = alloc.alloc().unwrap();
        assert_eq!(alloc.inc_ref(frame.gpa()), Ok(2));
        bad_space.zero_calls = 0;
        assert_eq!(
            alloc.dec_ref_and_scrub(frame.gpa(), &mut bad_space),
            Ok(false)
        );
        assert_eq!(bad_space.zero_calls, 0);
        assert_eq!(alloc.ref_count(frame.gpa()), Ok(1));

        // dec_ref_and_scrub keeps the frame allocated if scrubbing fails on the last ref.
        assert_eq!(
            alloc.dec_ref_and_scrub(frame.gpa(), &mut bad_space),
            Err(FrameError::Fault)
        );
        assert_eq!(bad_space.zero_calls, 1);
        assert_eq!(alloc.ref_count(frame.gpa()), Ok(1));
        assert_eq!(alloc.used_pages(), 1);
        assert_eq!(alloc.free_pages(), 1);

        // Explicit scrub checks bounds and succeeds when space permits.
        let mut ok_space = FailingZeroSpace::new(base, 2 * PAGE_SIZE, false);
        assert_eq!(
            alloc.scrub_page(base - PAGE_SIZE, &mut ok_space),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            alloc.scrub_page(base + 4, &mut ok_space),
            Err(FrameError::Unaligned)
        );
        assert_eq!(alloc.scrub_page(frame.gpa(), &mut ok_space), Ok(()));
        assert_eq!(
            alloc.dec_ref_and_scrub(frame.gpa(), &mut ok_space),
            Ok(true)
        );
        assert_eq!(alloc.used_pages(), 0);
    }

    #[test]
    fn integrates_with_mock_frame_untyped_ram_and_zeroes_stale_bytes() {
        let mut frame = MockFrame::default();
        let mut alloc = FrameAllocator::from_vm_space(frame.user_space()).unwrap();
        let (ram_base, ram_len) = frame.user_space().untyped_ram_range();
        assert_eq!(alloc.base_gpa(), ram_base);
        assert_eq!(alloc.total_pages() as u64, ram_len / PAGE_SIZE);

        // Dirty the first page before allocating it with alloc_zeroed.
        let dirty = vec![0xA5u8; PAGE_SIZE as usize];
        frame
            .user_space_mut()
            .write_untyped(ram_base, &dirty)
            .unwrap();

        let p0 = alloc.alloc_zeroed(frame.user_space_mut()).unwrap();
        assert_eq!(p0.gpa(), ram_base);
        let mut read_back = vec![0xFFu8; PAGE_SIZE as usize];
        frame
            .user_space()
            .read_untyped(p0.gpa(), &mut read_back)
            .unwrap();
        assert!(read_back.iter().all(|&b| b == 0));

        // Dirty again and verify dec_ref_and_scrub clears it before reuse.
        frame
            .user_space_mut()
            .write_untyped(p0.gpa(), &dirty)
            .unwrap();
        assert_eq!(
            alloc.dec_ref_and_scrub(p0.gpa(), frame.user_space_mut()),
            Ok(true)
        );
        frame
            .user_space()
            .read_untyped(p0.gpa(), &mut read_back)
            .unwrap();
        assert!(read_back.iter().all(|&b| b == 0));
    }
}
