//! User virtual memory area (`VmMapping`) management with resumable `MmuBatch` updates.
//!
//! Implements `mmap`, `munmap`, `mprotect`, and `brk` over [`VmSpaceOps`] and
//! [`FrameAllocator`] under `#![no_std]` and `#![forbid(unsafe_code)]`.
//!
//! Because x86-64 present leaf PTEs are always hardware-readable, [`VmSpaceOps`] rejects
//! [`ProtFlags::NONE`]. [`VmMapSet`] represents anonymous `PROT_NONE` reservations lazily with
//! zero allocated physical frames and zero page-table frames (using an empty `pages` vector to
//! represent all-[`PageSlot::DemandZero`] slots without heap overhead). A subsequent `mprotect`
//! granting read/write/exec splits out the promoted subrange as demand-zero, and the first valid
//! fault allocates and maps backing frames on demand. Existing present frames demoted to
//! `PROT_NONE` via `mprotect` are retained unmapped so they can be remapped without data loss.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::mem::size_of;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};
use core::sync::atomic::{AtomicU64, Ordering};

use frame_api::{FrameError, VmSpaceOps};
use hv_abi::{HvStatus, MmuOp, ProtFlags, MMU_WORK_BUDGET, PAGE_SIZE, USER_VA_LIMIT};
use snapfs_core::{FilePlace, ObjHandle};

use crate::errno::Errno;
use crate::file_mmap::{FileCacheKey, FileMmapBacking};
use crate::frame_alloc::{FrameAllocator, PageFrame};
use crate::futex_rseq::FutexKey;
use crate::heap::HeapRoom;
use crate::task::is_valid_user_asid;

/// Minimum allowed user mapping virtual address (64 KiB, preventing NULL-page mappings).
pub const USER_MMAP_MIN: u64 = 0x0001_0000;

/// Default starting address for unhinted `mmap` placement searches (1 GiB).
pub const DEFAULT_MMAP_BASE: u64 = 0x4000_0000;

/// Maximum number of distinct VMAs allowed in a single address space.
pub const MAX_VMAS_PER_AS: usize = 4096;

/// Linux x86-64 `mmap` flags (`<asm-generic/mman-common.h>` / `<bits/mman-linux.h>`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MmapFlags(u32);

impl MmapFlags {
    /// Share changes with other mappings (`MAP_SHARED`).
    pub const SHARED: Self = Self(0x01);
    /// Create a private copy-on-write mapping (`MAP_PRIVATE`).
    pub const PRIVATE: Self = Self(0x02);
    /// Place the mapping at the exact requested address, replacing any overlap (`MAP_FIXED`).
    pub const FIXED: Self = Self(0x10);
    /// Mapping is not backed by any file and is zero-initialized (`MAP_ANONYMOUS`).
    pub const ANONYMOUS: Self = Self(0x20);
    /// Legacy ignored flag (`MAP_DENYWRITE`).
    pub const DENYWRITE: Self = Self(0x0800);
    /// Do not reserve swap space (`MAP_NORESERVE`).
    pub const NORESERVE: Self = Self(0x4000);
    /// Populate (prefault) page tables for a mapping (`MAP_POPULATE`, accepted as hint).
    pub const POPULATE: Self = Self(0x8000);
    /// Allocation is suitable for a process or thread stack (`MAP_STACK`, accepted as hint).
    pub const STACK: Self = Self(0x2_0000);
    /// Like [`Self::FIXED`], but fail with [`Errno::EEXIST`] instead of replacing overlaps
    /// (`MAP_FIXED_NOREPLACE`).
    pub const FIXED_NOREPLACE: Self = Self(0x10_0000);

    const ALL_KNOWN: u32 = Self::SHARED.0
        | Self::PRIVATE.0
        | Self::FIXED.0
        | Self::ANONYMOUS.0
        | Self::DENYWRITE.0
        | Self::NORESERVE.0
        | Self::POPULATE.0
        | Self::STACK.0
        | Self::FIXED_NOREPLACE.0;

    /// Constructs [`MmapFlags`] if no unknown bits are set.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !Self::ALL_KNOWN) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns the raw Linux `mmap` flag bitmask.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the bitwise union of `self` and `other`.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the bitwise intersection of `self` and `other`.
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl BitOr for MmapFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for MmapFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for MmapFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for MmapFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Per-page backing state inside a [`VmMapping`].
///
/// Tracks whether a virtual page is lazily unbacked (`DemandZero`) or backed by an owning
/// [`PageFrame`] accounted in [`FrameAllocator`] (`Present`), together with its per-page
/// copy-on-write state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSlot {
    /// Not yet faulted in; first valid access allocates a zeroed 4 KiB frame.
    DemandZero,
    /// Backed by an allocated 4 KiB frame accounted in [`FrameAllocator`].
    Present {
        /// Backing guest physical frame handle.
        frame: PageFrame,
        /// When `true`, the hardware PTE omits `WRITE` so the next write triggers CoW.
        cow: bool,
    },
}

impl PageSlot {
    /// Returns the backing [`PageFrame`] if this slot is [`Self::Present`].
    pub const fn frame(self) -> Option<PageFrame> {
        match self {
            Self::DemandZero => None,
            Self::Present { frame, .. } => Some(frame),
        }
    }

    /// Returns `true` if this slot is backed by an allocated frame.
    pub const fn is_present(self) -> bool {
        matches!(self, Self::Present { .. })
    }

    /// Returns `true` if this slot is lazily unbacked (`DemandZero`).
    pub const fn is_demand_zero(self) -> bool {
        matches!(self, Self::DemandZero)
    }

    /// Returns `true` if this slot is present and write-protected for copy-on-write.
    pub const fn is_cow(self) -> bool {
        matches!(self, Self::Present { cow: true, .. })
    }
}

/// Computes the hardware leaf PTE permissions for a page with logical VMA protection `vma_prot`
/// and per-page CoW flag `cow`.
///
/// - When `vma_prot == ProtFlags::NONE`, returns `ProtFlags::NONE` (PTE remains unmapped).
/// - When `cow == true`, strips `ProtFlags::WRITE`; if `vma_prot` was write-only (stripping
///   `WRITE` yields `NONE`), returns `ProtFlags::READ` so the leaf PTE stays present and traps
///   writes for CoW (every present x86-64 leaf is hardware-readable).
/// - Enforces strict hardware W^X (`HV08`): when `cow == false` and both `WRITE` and `EXEC` are
///   set (e.g. V8 JIT pages), defaults the leaf PTE to `RW` (NX). Instruction fetches fault and
///   flip the leaf to `RX` (and subsequent writes flip back to `RW`) in `page_fault.rs`.
pub(crate) const fn effective_pte_prot(vma_prot: ProtFlags, cow: bool) -> ProtFlags {
    let raw = vma_prot.bits();
    if raw == ProtFlags::NONE.bits() {
        return vma_prot;
    }
    let adjusted = if cow {
        let stripped = raw & !ProtFlags::WRITE.bits();
        if stripped == 0 {
            ProtFlags::READ.bits()
        } else {
            stripped
        }
    } else if (raw & ProtFlags::WRITE.bits()) != 0 && (raw & ProtFlags::EXEC.bits()) != 0 {
        raw & !ProtFlags::EXEC.bits()
    } else {
        raw
    };
    match ProtFlags::from_bits(adjusted) {
        Some(p) => p,
        None => ProtFlags::READ,
    }
}

static NEXT_SHARED_ANON_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct SharedAnonInner {
    backing_id: u64,
    next_slice_id: u64,
    /// Maps live `slice_id -> (obj_start_page, obj_end_page)` (half-open).
    slices: BTreeMap<u64, (u64, u64)>,
    /// Lazily materialized pages keyed by `obj_page`. Each entry holds 1 `FrameAllocator` ref.
    frames: BTreeMap<u64, PageFrame>,
}

/// Shared lazy backing object for `MAP_SHARED | MAP_ANONYMOUS` VMAs.
///
/// Tracks per-VMA slices so `PROT_NONE` reservations of arbitrary virtual size fork in O(1) with
/// zero frame or `Vec<PageSlot>` allocation, and lazily materialized pages remain shared across
/// `fork` even if a child exits before the parent faults the page.
#[derive(Debug)]
pub(crate) struct SharedAnonBacking {
    inner: Rc<RefCell<SharedAnonInner>>,
    pub(crate) obj_start_page: u64,
    pub(crate) slice_id: u64,
}

impl PartialEq for SharedAnonBacking {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.inner, &other.inner)
            && self.obj_start_page == other.obj_start_page
            && self.slice_id == other.slice_id
    }
}

impl Eq for SharedAnonBacking {}

impl SharedAnonBacking {
    pub(crate) fn new(page_count: u64) -> Self {
        let mut slices = BTreeMap::new();
        slices.insert(1, (0, page_count));
        let backing_id = NEXT_SHARED_ANON_ID.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: Rc::new(RefCell::new(SharedAnonInner {
                backing_id,
                next_slice_id: 2,
                slices,
                frames: BTreeMap::new(),
            })),
            obj_start_page: 0,
            slice_id: 1,
        }
    }

    pub(crate) fn backing_id(&self) -> u64 {
        self.inner.borrow().backing_id
    }

    pub(crate) fn is_contiguous_with(&self, left_pages: u64, right: &Self) -> bool {
        Rc::ptr_eq(&self.inner, &right.inner)
            && self.obj_start_page.checked_add(left_pages) == Some(right.obj_start_page)
    }

    /// Merges `right` into `self` after checking [`Self::is_contiguous_with`], updating
    /// `inner.slices` so no frames leak or get scrubbed prematurely.
    pub(crate) fn merge_with_right(&self, left_pages: u64, right: &Self, right_pages: u64) {
        let new_end = self
            .obj_start_page
            .saturating_add(left_pages)
            .saturating_add(right_pages);
        let mut inner = self.inner.borrow_mut();
        if self.slice_id != 0 {
            inner
                .slices
                .insert(self.slice_id, (self.obj_start_page, new_end));
        }
        if right.slice_id != 0 && right.slice_id != self.slice_id {
            inner.slices.remove(&right.slice_id);
        }
    }

    pub(crate) fn fork_slice(&self, page_count: u64) -> Self {
        let mut inner = self.inner.borrow_mut();
        let id = inner.next_slice_id;
        inner.next_slice_id = inner.next_slice_id.wrapping_add(1).max(1);
        inner
            .slices
            .insert(id, (self.obj_start_page, self.obj_start_page + page_count));
        Self {
            inner: Rc::clone(&self.inner),
            obj_start_page: self.obj_start_page,
            slice_id: id,
        }
    }

    pub(crate) fn sub_slice(&self, offset_pages: u64, page_count: u64) -> Self {
        let start = self.obj_start_page + offset_pages;
        let mut inner = self.inner.borrow_mut();
        let id = inner.next_slice_id;
        inner.next_slice_id = inner.next_slice_id.wrapping_add(1).max(1);
        inner.slices.insert(id, (start, start + page_count));
        Self {
            inner: Rc::clone(&self.inner),
            obj_start_page: start,
            slice_id: id,
        }
    }

    pub(crate) fn clone_handle(&self) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
            obj_start_page: self.obj_start_page,
            slice_id: self.slice_id,
        }
    }

    pub(crate) fn remove_slice(&self) {
        if self.slice_id != 0 {
            self.inner.borrow_mut().slices.remove(&self.slice_id);
        }
    }

    pub(crate) fn detached(&self) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
            obj_start_page: self.obj_start_page,
            slice_id: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn slice_count(&self) -> usize {
        self.inner.borrow().slices.len()
    }

    pub(crate) fn get_frame(&self, obj_page: u64) -> Option<PageFrame> {
        self.inner.borrow().frames.get(&obj_page).copied()
    }

    pub(crate) fn insert_frame(&self, obj_page: u64, frame: PageFrame) {
        self.inner.borrow_mut().frames.insert(obj_page, frame);
    }

    /// Frees up to [`MMU_WORK_BUDGET`] frames in `start_obj..end_obj` that no slice in
    /// `inner.slices` covers any longer.
    ///
    /// Returns the page to go on from, or `None` if there are no more such frames. A frame that
    /// can't be scrubbed stays allocated, and its error is returned as well.
    pub(crate) fn scrub_uncovered_in_range<S: VmSpaceOps>(
        &self,
        start_obj: u64,
        end_obj: u64,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> (Option<u64>, Result<(), Errno>) {
        let mut inner = self.inner.borrow_mut();
        let SharedAnonInner { slices, frames, .. } = &mut *inner;
        let mut next = start_obj;
        let mut first_err = Ok(());
        for _ in 0..MMU_WORK_BUDGET {
            let is_covered =
                |page: u64| (slices.values()).any(|&(start, end)| (start..end).contains(&page));
            let mut left = frames.range(next..end_obj);
            let Some((&page, &frame)) = left.find(|(&page, _)| !is_covered(page)) else {
                return (None, first_err);
            };
            frames.remove(&page);
            next = page + 1;
            let res = alloc.dec_ref_and_scrub(frame.gpa(), space);
            first_err = first_err.and(res.map(|_| ()).map_err(Errno::from));
        }
        (Some(next), first_err)
    }

    /// Frees all frames in `start_obj..end_obj` that no slice covers any longer.
    fn scrub_all_uncovered<S: VmSpaceOps>(
        &self,
        start_obj: u64,
        end_obj: u64,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<(), Errno> {
        let mut first_err = Ok(());
        let mut next = Some(start_obj);
        while let Some(start) = next {
            let (rest, res) = self.scrub_uncovered_in_range(start, end_obj, space, alloc);
            first_err = first_err.and(res);
            next = rest;
        }
        first_err
    }
}

/// A contiguous, page-aligned user virtual memory area and its backing page slots.
///
/// Deliberately does **not** implement [`Clone`] because its [`PageSlot::Present`] entries own
/// [`PageFrame`] references counted by [`FrameAllocator`]; duplicating a `VmMapping` without
/// incrementing refcounts would allow double-freeing or scrubbing another mapping's backing page.
///
/// ```compile_fail
/// use linux_abi::VmMapping;
///
/// fn must_not_clone<T: Clone>() {}
/// must_not_clone::<VmMapping>();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct VmMapping {
    /// Inclusive page-aligned start virtual address (`>= USER_MMAP_MIN`).
    pub start: u64,
    /// Exclusive page-aligned end virtual address (`start < end <= USER_VA_LIMIT`).
    pub end: u64,
    /// Logical protection flags (`ProtFlags::NONE` leaves backing frames unmapped).
    pub prot: ProtFlags,
    /// Normalized mapping flags stored on the VMA (e.g., `MAP_PRIVATE | MAP_ANONYMOUS`).
    pub flags: MmapFlags,
    /// The mapped file (`None` for anonymous mappings). Offset always corresponds to `self.start`.
    pub file_backing: Option<FileMmapBacking>,
    /// The name that the mapped file was opened by. It follows renames, and stays the same if that
    /// name is deleted.
    pub(crate) file_place: Option<Rc<FilePlace>>,
    /// Optional lazy shared backing object for `MAP_SHARED | MAP_ANONYMOUS` mappings.
    pub(crate) shared_anon: Option<SharedAnonBacking>,
    /// Per-page backing slots indexed by `(va - start) / PAGE_SIZE`.
    pub pages: Vec<PageSlot>,
}

impl VmMapping {
    /// Returns the virtual byte length of this mapping (`end - start`).
    pub const fn len(&self) -> u64 {
        self.end - self.start
    }

    /// Returns `true` if this mapping spans zero bytes.
    pub const fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Returns `true` for a `MAP_SHARED` mapping of a file.
    pub fn is_shared_file(&self) -> bool {
        self.file_backing.is_some() && self.flags.contains(MmapFlags::SHARED)
    }

    /// Returns `true` if this is a sparse anonymous reservation whose `pages` vector is empty,
    /// representing all-[`PageSlot::DemandZero`] slots with zero physical/heap allocation.
    pub fn is_sparse(&self) -> bool {
        self.pages.is_empty() && self.start < self.end && self.file_backing.is_none()
    }

    /// Returns the total number of 4 KiB virtual pages covered by this mapping (including
    /// [`PageSlot::DemandZero`] and sparse reservation slots).
    pub fn page_count(&self) -> usize {
        if self.is_sparse() {
            ((self.end - self.start) / PAGE_SIZE) as usize
        } else {
            self.pages.len()
        }
    }

    /// Returns the number of [`PageSlot::Present`] backing frames owned by this mapping.
    pub fn allocated_page_count(&self) -> usize {
        if self.is_sparse() {
            0
        } else {
            self.pages.iter().filter(|slot| slot.is_present()).count()
        }
    }

    /// Returns `true` if `va` falls within `[start, end)`.
    pub const fn contains(&self, va: u64) -> bool {
        va >= self.start && va < self.end
    }

    /// Returns `true` if `[start, end)` overlaps `[self.start, self.end)`.
    pub const fn overlaps(&self, start: u64, end: u64) -> bool {
        self.start < end && start < self.end
    }

    /// Returns `true` if VMA logical protection permits hardware mappings (`prot != ProtFlags::NONE`).
    pub const fn is_mapped(&self) -> bool {
        self.prot.bits() != ProtFlags::NONE.bits()
    }

    /// Returns the [`PageSlot`] for the page containing `va`, if `va` is in range.
    pub fn page_slot(&self, va: u64) -> Option<PageSlot> {
        if !self.contains(va) {
            return None;
        }
        if self.is_sparse() {
            return Some(PageSlot::DemandZero);
        }
        let idx = usize::try_from((va - self.start) / PAGE_SIZE).ok()?;
        self.pages.get(idx).copied()
    }

    /// Returns the backing [`PageFrame`] for the page containing `va`, if `va` is in range and
    /// faulted in ([`PageSlot::Present`]).
    pub fn page_frame(&self, va: u64) -> Option<PageFrame> {
        self.page_slot(va).and_then(PageSlot::frame)
    }

    fn has_present_in_range(&self, start: u64, end: u64) -> bool {
        if self.is_sparse() {
            return false;
        }
        let sub_start = self.start.max(start);
        let sub_end = self.end.min(end);
        if sub_start >= sub_end {
            return false;
        }
        let first_idx = ((sub_start - self.start) / PAGE_SIZE) as usize;
        let last_idx = ((sub_end - self.start) / PAGE_SIZE) as usize;
        self.pages
            .get(first_idx..last_idx)
            .is_some_and(|slice| slice.iter().any(|slot| slot.is_present()))
    }

    /// Returns how many pages there are from the start of the mapping to `va`, which is in it or
    /// at its end.
    const fn pages_before(&self, va: u64) -> usize {
        ((va - self.start) / PAGE_SIZE) as usize
    }

    /// Returns how many pages are present in the part of `start..end` that this mapping covers.
    fn present_pages_in(&self, start: u64, end: u64) -> usize {
        if self.is_sparse() {
            return 0;
        }
        let first = self.pages_before(start.clamp(self.start, self.end));
        let last = self.pages_before(end.clamp(self.start, self.end));
        let slots = self.pages[first..last].iter();
        slots.filter(|slot| slot.is_present()).count()
    }

    /// Gives a sparse mapping a page list.
    fn make_dense(&mut self, heap: HeapRoom) -> Result<(), Errno> {
        let count = self.pages_before(self.end);
        let bytes = count.saturating_mul(size_of::<PageSlot>());
        heap.check_for_paging(bytes, bytes)?;
        let reserved = self.pages.try_reserve_exact(count);
        reserved.map_err(|_| Errno::ENOMEM)?;
        self.pages.resize(count, PageSlot::DemandZero);
        Ok(())
    }

    /// Gives most of the page list back if at least half of it is unused. Leaves it if the heap is
    /// too full to make a shorter one.
    fn give_back_slots(&mut self, heap: HeapRoom) {
        let bytes = self.pages.len() * size_of::<PageSlot>();
        if self.pages.capacity() / 2 >= self.pages.len()
            && heap.check_for_paging(bytes, bytes).is_ok()
        {
            self.pages.shrink_to_fit();
        }
    }

    /// Cuts the mapping in two at `at`, which is a page inside it, and returns the second part.
    ///
    /// The larger part keeps the page list, and the smaller one gets a new list of its own length.
    /// So the lists don't get much longer in all, however often a mapping is cut.
    fn split_off(&mut self, at: u64, heap: HeapRoom) -> Self {
        let first_pages = self.pages_before(at);
        let all_pages = self.pages_before(self.end);
        let pages = if self.is_sparse() {
            Vec::new()
        } else if first_pages < all_pages - first_pages {
            let first = self.pages[..first_pages].to_vec();
            self.pages.drain(..first_pages);
            self.give_back_slots(heap);
            core::mem::replace(&mut self.pages, first)
        } else {
            let second = self.pages.split_off(first_pages);
            self.give_back_slots(heap);
            second
        };
        let file_backing = self.file_backing.map(|b| {
            debug_assert!(b.checked_advance(at - self.start).is_some());
            b.checked_advance(at - self.start).unwrap_or(b)
        });
        let second_pages = all_pages - first_pages;
        let shared_anon = self.shared_anon.as_ref();
        let shared_anon = shared_anon.map(|b| b.sub_slice(first_pages as u64, second_pages as u64));
        let second = Self {
            start: at,
            end: self.end,
            prot: self.prot,
            flags: self.flags,
            file_backing,
            file_place: self.file_place.clone(),
            shared_anon,
            pages,
        };
        self.narrow_shared_anon(0, first_pages);
        self.end = at;
        second
    }

    /// Takes the pages from `at` on, which is inside the mapping, out of it.
    fn truncate(&mut self, at: u64, heap: HeapRoom) {
        let pages = self.pages_before(at);
        self.pages.truncate(pages);
        self.give_back_slots(heap);
        self.narrow_shared_anon(0, pages);
        self.end = at;
    }

    /// Takes the pages before `at`, which is inside the mapping, out of it.
    fn drop_front(&mut self, at: u64, heap: HeapRoom) {
        let dropped = self.pages_before(at);
        let left = self.pages_before(self.end) - dropped;
        if !self.is_sparse() {
            self.pages.drain(..dropped);
            self.give_back_slots(heap);
        }
        let backing = self.file_backing;
        self.file_backing = backing.and_then(|b| b.checked_advance(at - self.start));
        self.narrow_shared_anon(dropped, left);
        self.start = at;
    }

    /// Keeps only `pages` pages from page `first` on of the shared memory.
    fn narrow_shared_anon(&mut self, first: usize, pages: usize) {
        if let Some(old) = self.shared_anon.take() {
            self.shared_anon = Some(old.sub_slice(first as u64, pages as u64));
            old.remove_slice();
        }
    }
}

/// Most bytes of the heap that a page in the page tables takes. `agent-kernel` has a copy of them in
/// a tree, whose nodes can be half empty.
const PAGE_TABLE_HEAP: usize = 80;

/// Bytes of the heap that it takes to map a new page, besides its slot in the page list.
pub(crate) const NEW_PAGE_HEAP: usize =
    size_of::<PageFrame>() + size_of::<MmuOp>() + PAGE_TABLE_HEAP;

/// Most bytes of the heap that one entry of `VmMapSet::mappings` takes, with its share of the
/// tree and what it refers to. Nodes of the tree can be half empty.
const MAPPING_HEAP: usize = 2 * size_of::<(u64, VmMapping)>() + 128;

/// Active hardware W^X permission mode for a logical `RWX` page (`HV08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RwxPageMode {
    /// Page PTE is currently mapped writable + NX (`RW`).
    Write,
    /// Page PTE is currently mapped readable + executable (`RX`).
    Exec,
}

/// Non-overlapping set of user [`VmMapping`]s and program break (`brk`) state for one ASID.
///
/// Deliberately does **not** implement [`Clone`] because its VMAs hold owning [`PageFrame`]
/// handles counted by [`FrameAllocator`]; shallow-cloning would duplicate those handles without
/// incrementing refcounts.
///
/// ```compile_fail
/// use linux_abi::VmMapSet;
///
/// fn clone_vmas(vmas: &VmMapSet) -> VmMapSet {
///     vmas.clone()
/// }
/// ```
#[derive(Debug)]
pub struct VmMapSet {
    /// Sorted by `mapping.start`; entries are strictly non-overlapping and page-aligned.
    mappings: BTreeMap<u64, VmMapping>,
    /// Start address for unhinted `mmap` searches (page-aligned, within `[USER_MMAP_MIN, USER_VA_LIMIT)`).
    mmap_base: u64,
    /// Page-aligned base of the program break region (`0` when unconfigured).
    brk_base: u64,
    /// Current program break (may be unaligned; `0` when unconfigured).
    brk_cur: u64,
    /// Active W^X hardware mode for logical `RWX` pages in this address space.
    rwx_modes: BTreeMap<u64, RwxPageMode>,
    /// Most recent `(rip, page_va)` W^X toggle fault in this address space.
    last_rwx_fault: Option<(u64, u64)>,
    /// Pages of shared file mappings that the kernel has made writable without access to
    /// [`crate::shared_files::SharedFilePages`], which has to know.
    changed_file_pages: Vec<FileCacheKey>,
    /// What `execve` has put on the stack.
    initial_stack: InitialStack,
    /// What [`Self::program`] returns.
    program: Option<Program>,
    /// What [`Self::is_dumpable`] returns.
    dumpable: bool,
    /// What [`Self::exec_serial`] returns.
    exec_serial: u64,
    /// How much of the kernel heap is free. Copies for child processes inherit it.
    heap: HeapRoom,
}

/// Where `execve` has put the strings for a program on its stack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InitialStack {
    /// The stack pointer that the program starts with.
    pub pointer: u64,
    /// Start of the arguments. Each ends with a NUL byte, and there is nothing between them.
    pub args_start: u64,
    /// Start of the environment, right behind the arguments.
    pub env_start: u64,
    /// End of the environment.
    pub env_end: u64,
}

impl Default for VmMapSet {
    fn default() -> Self {
        Self::new()
    }
}

/// The program that an address space was made for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub file: ObjHandle,
    /// The name that it was started by. It follows renames, and stays the same if that name is
    /// deleted. `None` if the file was opened without one.
    pub place: Option<FilePlace>,
}

/// Saved per-page state used to roll back failed `MAP_FIXED` or `mprotect` updates.
#[derive(Clone, Copy, Debug)]
struct SavedPageState {
    va: u64,
    old_gpa: u64,
    old_eff_prot: ProtFlags,
    new_eff_prot: ProtFlags,
}

pub(crate) const fn align_up_page(val: u64) -> Option<u64> {
    let rem = val & (PAGE_SIZE - 1);
    if rem == 0 {
        Some(val)
    } else {
        val.checked_add(PAGE_SIZE - rem)
    }
}

pub(crate) const fn align_down_page(val: u64) -> u64 {
    val & !(PAGE_SIZE - 1)
}

fn release_new_pages(alloc: &mut FrameAllocator, pages: &[PageFrame]) {
    for &frame in pages {
        let _ = alloc.dec_ref(frame.gpa());
    }
}

fn release_and_scrub_slots<S: VmSpaceOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    slots: &[PageSlot],
) -> Result<(), Errno> {
    let mut first_err: Option<Errno> = None;
    for &slot in slots {
        if let PageSlot::Present { frame, .. } = slot {
            if let Err(err) = alloc.dec_ref_and_scrub(frame.gpa(), space) {
                if first_err.is_none() {
                    first_err = Some(Errno::from(err));
                }
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn frames_to_slots(frames: &[PageFrame], cow: bool) -> Result<Vec<PageSlot>, Errno> {
    let mut slots = Vec::new();
    slots
        .try_reserve_exact(frames.len())
        .map_err(|_| Errno::ENOMEM)?;
    for &frame in frames {
        slots.push(PageSlot::Present { frame, cow });
    }
    Ok(slots)
}

pub(crate) fn unmap_applied_ops<S: VmSpaceOps>(space: &mut S, asid: u16, ops: &[MmuOp]) {
    let mut buf = [MmuOp::unmap(0); MMU_WORK_BUDGET as usize];
    let mut idx = 0usize;
    while idx < ops.len() {
        let count = (ops.len() - idx).min(buf.len());
        for (slot, op) in buf[..count].iter_mut().zip(&ops[idx..idx + count]) {
            *slot = MmuOp::unmap(op.vaddr);
        }
        let _ = run_map_batch_resumable(space, asid, &buf[..count]);
        idx += count;
    }
}

/// Executes `ops` through [`VmSpaceOps::map_batch`] in chunks of at most [`MMU_WORK_BUDGET`]
/// (64), resuming from [`hv_abi::MmuProgress::done`] until all ops complete or an error stops
/// progress.
///
/// Returns `(applied_count, result)` where ops `[0, applied_count)` have been applied and
/// TLB-invalidated.
pub(crate) fn run_map_batch_resumable<S: VmSpaceOps>(
    space: &mut S,
    asid: u16,
    ops: &[MmuOp],
) -> (usize, Result<(), FrameError>) {
    let max_chunk = MMU_WORK_BUDGET as usize;
    let mut applied = 0usize;

    while applied < ops.len() {
        let chunk_end = (applied + max_chunk).min(ops.len());
        let chunk = &ops[applied..chunk_end];
        match space.map_batch(asid, chunk) {
            Ok(progress) => {
                let done = progress.done as usize;
                if done > chunk.len() {
                    return (applied, Err(FrameError::InvalidState));
                }
                applied += done;
                match progress.status_code() {
                    Ok(HvStatus::Ok) => {
                        if done == 0 {
                            return (applied, Err(FrameError::InvalidState));
                        }
                    }
                    Ok(status) => {
                        return (applied, Err(FrameError::from(status)));
                    }
                    Err(_) => {
                        return (applied, Err(FrameError::InvalidState));
                    }
                }
            }
            Err(err) => return (applied, Err(err)),
        }
    }

    (applied, Ok(()))
}

/// Unmaps `[start, start + len)` through [`VmSpaceOps::unmap`], resuming from
/// [`hv_abi::MmuProgress::resume_vaddr`] until the entire range is unmapped or an error occurs.
///
/// Returns `(unmapped_end, result)` where `[start, unmapped_end)` is guaranteed unmapped and
/// TLB-invalidated.
fn run_unmap_resumable<S: VmSpaceOps>(
    space: &mut S,
    asid: u16,
    start: u64,
    len: u64,
) -> (u64, Result<(), FrameError>) {
    let Some(end) = start.checked_add(len) else {
        return (start, Err(FrameError::InvalidRange));
    };
    let mut cur = start;

    while cur < end {
        match space.unmap(asid, cur, end - cur) {
            Ok(progress) => {
                let next = progress.resume_vaddr;
                match progress.status_code() {
                    Ok(HvStatus::Ok) => {
                        if next <= cur || next > end || !next.is_multiple_of(PAGE_SIZE) {
                            return (cur, Err(FrameError::InvalidState));
                        }
                        cur = next;
                    }
                    Ok(status) => {
                        if next >= cur && next <= end && next.is_multiple_of(PAGE_SIZE) {
                            cur = next;
                        }
                        return (cur, Err(FrameError::from(status)));
                    }
                    Err(_) => return (cur, Err(FrameError::InvalidState)),
                }
            }
            Err(err) => return (cur, Err(err)),
        }
    }

    (cur, Ok(()))
}

fn alloc_zeroed_pages<S: VmSpaceOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    page_count: usize,
) -> Result<Vec<PageFrame>, Errno> {
    let mut pages = Vec::new();
    pages
        .try_reserve_exact(page_count)
        .map_err(|_| Errno::ENOMEM)?;
    for _ in 0..page_count {
        match alloc.alloc_zeroed(space) {
            Ok(frame) => pages.push(frame),
            Err(err) => {
                release_new_pages(alloc, &pages);
                return Err(Errno::from(err));
            }
        }
    }
    Ok(pages)
}

fn build_map_ops(start: u64, pages: &[PageFrame], prot: ProtFlags) -> Result<Vec<MmuOp>, Errno> {
    let mut ops = Vec::new();
    ops.try_reserve_exact(pages.len())
        .map_err(|_| Errno::ENOMEM)?;
    for (i, &frame) in pages.iter().enumerate() {
        let off = (i as u64).checked_mul(PAGE_SIZE).ok_or(Errno::ENOMEM)?;
        let va = start.checked_add(off).ok_or(Errno::ENOMEM)?;
        ops.push(MmuOp::map(va, frame.gpa(), prot));
    }
    Ok(ops)
}

impl VmMapSet {
    /// Creates an empty [`VmMapSet`] with no configured `brk` region.
    pub fn new() -> Self {
        Self {
            mappings: BTreeMap::new(),
            mmap_base: DEFAULT_MMAP_BASE,
            brk_base: 0,
            brk_cur: 0,
            rwx_modes: BTreeMap::new(),
            last_rwx_fault: None,
            changed_file_pages: Vec::new(),
            initial_stack: InitialStack::default(),
            program: None,
            dumpable: true,
            exec_serial: 0,
            heap: HeapRoom::default(),
        }
    }

    /// Returns what tells this set how much of the kernel heap is free.
    pub const fn heap(&self) -> HeapRoom {
        self.heap
    }

    /// Sets what [`Self::heap`] returns.
    pub fn set_heap(&mut self, heap: HeapRoom) {
        self.heap = heap;
    }

    /// Fails unless the heap has room for a list of `pages` page slots, and for other lists with
    /// `bytes` in all.
    fn check_heap_for_pages(&self, pages: usize, bytes: usize) -> Result<(), Errno> {
        let slots = pages.saturating_mul(size_of::<PageSlot>());
        let total = slots.saturating_add(bytes);
        self.heap.check_for_paging(slots.max(bytes), total)
    }

    /// Like [`Self::check_heap_for_pages`], for a new mapping from `start` to `end`.
    ///
    /// `slots` is the length of its page list, and `bytes` what other lists need. If `is_fixed`,
    /// it takes the place of the mappings that are there.
    fn check_heap_for_mmap(
        &self,
        start: u64,
        end: u64,
        slots: usize,
        mut bytes: usize,
        is_fixed: bool,
    ) -> Result<(), Errno> {
        if is_fixed {
            // Lists to unmap the present pages, and to map them again after an error.
            let present = self.overlapping(start, end);
            let present: usize = present.map(|vma| vma.present_pages_in(start, end)).sum();
            bytes += present * (size_of::<SavedPageState>() + 2 * size_of::<MmuOp>());
            bytes += self.slots_to_cut(start, end) * size_of::<PageSlot>();
        }
        self.check_heap_for_pages(slots, bytes)
    }

    /// Fails unless the heap has room to change the protection of `start..end` to `prot`.
    fn check_heap_for_mprotect(&self, start: u64, end: u64, prot: ProtFlags) -> Result<(), Errno> {
        let [mut slots, mut present] = [0; 2];
        for vma in self.overlapping(start, end).filter(|vma| vma.prot != prot) {
            present += vma.present_pages_in(start, end);
            if vma.start < start || vma.end > end {
                slots += vma.pages.len();
            }
        }
        // Lists to change the page tables, and to undo that after an error.
        let lists = present * (2 * size_of::<MmuOp>() + size_of::<SavedPageState>());
        self.check_heap_for_pages(slots, lists)
    }

    /// Returns the length of the new page list that it takes to unmap `start..end`. That is not 0
    /// only if the range is in the middle of a mapping, which makes two of it.
    fn slots_to_cut(&self, start: u64, end: u64) -> usize {
        let vma = self.find(start);
        let vma = vma.filter(|vma| vma.start < start && vma.end > end && !vma.is_sparse());
        vma.map_or(0, |vma| {
            let before = vma.pages_before(end);
            before.min(vma.pages_before(vma.end) - before)
        })
    }

    /// Returns the program that runs here, which `/proc/<pid>/exe` leads to.
    pub const fn program(&self) -> Option<&Program> {
        self.program.as_ref()
    }

    /// Sets what [`Self::program`] returns, and the name of its mappings.
    pub fn set_program(&mut self, program: Program) {
        if let Some(place) = &program.place {
            self.name_mappings(program.file, place);
        }
        self.program = Some(program);
    }

    /// Returns `true` if other processes of the same user may look at this memory.
    /// `PR_SET_DUMPABLE` changes that, and so do calls that change the effective user or group.
    pub const fn is_dumpable(&self) -> bool {
        self.dumpable
    }

    /// Sets what [`Self::is_dumpable`] returns.
    pub fn set_dumpable(&mut self, dumpable: bool) {
        self.dumpable = dumpable;
    }

    /// Returns a number that changes with each `execve`. A child has the one of its parent.
    pub const fn exec_serial(&self) -> u64 {
        self.exec_serial
    }

    /// Sets what [`Self::exec_serial`] returns.
    pub fn set_exec_serial(&mut self, serial: u64) {
        self.exec_serial = serial;
    }

    /// Makes the program and the mappings that know `file` as `from` use its new name `to`.
    pub(crate) fn follow_rename(&mut self, file: ObjHandle, from: &FilePlace, to: &FilePlace) {
        if let Some(program) = &mut self.program {
            if program.file == file && program.place.as_ref() == Some(from) {
                program.place = Some(to.clone());
            }
        }
        let mut new_place = None;
        for vma in self.mappings_of(file) {
            if vma.file_place.as_deref() == Some(from) {
                let place = new_place.get_or_insert_with(|| Rc::new(to.clone()));
                vma.file_place = Some(Rc::clone(place));
            }
        }
    }

    /// Gives the mappings of `file` that `execve` has made the name `place`.
    pub(crate) fn name_mappings(&mut self, file: ObjHandle, place: &FilePlace) {
        let place = Rc::new(place.clone());
        for vma in self.mappings_of(file) {
            vma.file_place = Some(Rc::clone(&place));
        }
    }

    fn mappings_of(&mut self, file: ObjHandle) -> impl Iterator<Item = &mut VmMapping> {
        let of_file = move |vma: &&mut VmMapping| {
            let backing = vma.file_backing.as_ref();
            backing.is_some_and(|backing| backing.handle == file)
        };
        self.mappings.values_mut().filter(of_file)
    }

    /// Returns what `execve` has put on the stack.
    pub const fn initial_stack(&self) -> InitialStack {
        self.initial_stack
    }

    /// Sets what [`Self::initial_stack`] returns.
    pub fn set_initial_stack(&mut self, stack: InitialStack) {
        self.initial_stack = stack;
    }

    /// Returns `(backing_id, obj_offset_bytes)` when `va` lies within a `MAP_SHARED | MAP_ANONYMOUS`
    /// VMA, used for cross-process futex keying.
    pub fn shared_anon_futex_key(&self, va: u64) -> Option<(u64, u64)> {
        let vma = self.find(va)?;
        let backing = vma.shared_anon.as_ref()?;
        let obj_offset = backing
            .obj_start_page
            .checked_mul(PAGE_SIZE)?
            .checked_add(va - vma.start)?;
        Some((backing.backing_id(), obj_offset))
    }

    /// Returns the key of the futex at `va` for calls without `FUTEX_PRIVATE_FLAG`, or `None` if
    /// other processes can't share that memory.
    pub fn shared_futex_key(&self, va: u64) -> Option<FutexKey> {
        if let Some((backing_id, offset)) = self.shared_anon_futex_key(va) {
            return Some(FutexKey::shared_anon(backing_id, offset));
        }
        let vma = self.find(va)?;
        let backing = vma.file_backing.filter(|_| vma.is_shared_file())?;
        // Only a mapped file has waiters, and its ID is not used again while it is mapped.
        Some(FutexKey::shared(
            backing.handle.id.0,
            backing.offset.checked_add(va - vma.start)?,
        ))
    }

    /// Returns the tracked hardware W^X mode for logical `RWX` page `page_va`, if any.
    ///
    /// This is the mode that the last W^X fault has set. A write after a fork also changes the
    /// page's rights, but not this mode.
    pub fn rwx_mode(&self, page_va: u64) -> Option<RwxPageMode> {
        self.rwx_modes.get(&page_va).copied()
    }

    /// Returns the most recent `(rip, page_va)` W^X toggle fault recorded in this address space.
    pub const fn last_rwx_fault(&self) -> Option<(u64, u64)> {
        self.last_rwx_fault
    }

    /// Updates tracked hardware W^X mode and last fault metadata for `page_va`.
    pub fn set_rwx_state(&mut self, page_va: u64, mode: RwxPageMode, rip: Option<u64>) {
        self.rwx_modes.insert(page_va, mode);
        if let Some(r) = rip {
            self.last_rwx_fault = Some((r, page_va));
        }
    }

    fn clear_rwx_range(&mut self, start: u64, end: u64) {
        self.rwx_modes.retain(|&va, _| va < start || va >= end);
        if let Some((_, p)) = self.last_rwx_fault {
            if p >= start && p < end {
                self.last_rwx_fault = None;
            }
        }
    }

    fn check_vma_count_for_new(&self) -> Result<(), Errno> {
        if self.mappings.len() >= MAX_VMAS_PER_AS {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }

    fn check_vma_count_for_fixed(&self, start: u64, end: u64) -> Result<(), Errno> {
        // Replacing `[start, end)` removes every fully covered VMA, splits a single enclosing
        // VMA into two (+1 net before inserting the new VMA, so +2 total), or trims edges.
        let mut net: isize = 1; // the newly inserted VMA itself
        for vma in self.mappings.values() {
            if vma.end <= start {
                continue;
            }
            if vma.start >= end {
                break;
            }
            if vma.start >= start && vma.end <= end {
                net -= 1;
            } else if vma.start < start && vma.end > end {
                net += 1;
            }
        }
        let projected = (self.mappings.len() as isize).saturating_add(net);
        if projected > MAX_VMAS_PER_AS as isize {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }

    fn check_vma_count_for_munmap(&self, start: u64, end: u64) -> Result<(), Errno> {
        let mut net: isize = 0;
        for vma in self.mappings.values() {
            if vma.end <= start {
                continue;
            }
            if vma.start >= end {
                break;
            }
            if vma.start >= start && vma.end <= end {
                net -= 1;
            } else if vma.start < start && vma.end > end {
                net += 1;
            }
        }
        let projected = (self.mappings.len() as isize).saturating_add(net);
        if projected > MAX_VMAS_PER_AS as isize {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }

    fn check_vma_count_for_mprotect(
        &self,
        start: u64,
        end: u64,
        new_prot: ProtFlags,
    ) -> Result<(), Errno> {
        let mut extra: isize = 0;
        for vma in self.mappings.values() {
            if vma.end <= start {
                continue;
            }
            if vma.start >= end {
                break;
            }
            if vma.prot == new_prot {
                continue;
            }
            let has_left = vma.start < start;
            let has_right = vma.end > end;
            if has_left && has_right {
                extra += 2;
            } else if has_left || has_right {
                extra += 1;
            }
        }
        let projected = (self.mappings.len() as isize).saturating_add(extra);
        if projected > MAX_VMAS_PER_AS as isize {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }

    /// Creates an empty [`VmMapSet`] with a page-aligned program break base in
    /// `[USER_MMAP_MIN, USER_VA_LIMIT)`.
    pub fn with_brk(brk_base: u64) -> Result<Self, Errno> {
        let mut set = Self::new();
        set.set_brk_base(brk_base)?;
        Ok(set)
    }

    /// Configures the initial page-aligned program break base (`brk_base == brk_cur`).
    ///
    /// Must be page-aligned and lie in `[USER_MMAP_MIN, USER_VA_LIMIT)`.
    pub fn set_brk_base(&mut self, brk_base: u64) -> Result<(), Errno> {
        if !brk_base.is_multiple_of(PAGE_SIZE)
            || !(USER_MMAP_MIN..USER_VA_LIMIT).contains(&brk_base)
        {
            return Err(Errno::EINVAL);
        }
        self.brk_base = brk_base;
        self.brk_cur = brk_base;
        Ok(())
    }

    /// Returns the configured program break base (`0` if unconfigured).
    pub const fn brk_base(&self) -> u64 {
        self.brk_base
    }

    /// Returns the current program break (`0` if unconfigured).
    pub const fn brk_current(&self) -> u64 {
        self.brk_cur
    }

    /// Returns the number of VMA entries tracked in this set.
    pub fn len(&self) -> usize {
        self.mappings.len()
    }

    /// Returns `true` if no VMAs are currently mapped.
    pub fn is_empty(&self) -> bool {
        self.mappings.is_empty()
    }

    /// Returns the total number of 4 KiB virtual pages across all VMAs (including `PROT_NONE` and
    /// [`PageSlot::DemandZero`] slots).
    pub fn total_pages(&self) -> usize {
        self.mappings.values().map(VmMapping::page_count).sum()
    }

    /// Returns the total number of [`PageSlot::Present`] backing frames owned across all VMAs.
    pub fn allocated_pages(&self) -> usize {
        self.mappings
            .values()
            .map(VmMapping::allocated_page_count)
            .sum()
    }

    /// Looks up a VMA by its exact start address.
    pub fn get(&self, start: u64) -> Option<&VmMapping> {
        self.mappings.get(&start)
    }

    /// Returns the VMA containing `va`, if any.
    pub fn find(&self, va: u64) -> Option<&VmMapping> {
        let (_, vma) = self.mappings.range(..=va).next_back()?;
        if vma.contains(va) {
            Some(vma)
        } else {
            None
        }
    }

    /// Returns `(vma.prot, vma.flags, slot)` for the page containing `va`, if covered by a VMA.
    pub fn page_slot(&self, va: u64) -> Option<(ProtFlags, MmapFlags, PageSlot)> {
        let vma = self.find(va)?;
        let slot = vma.page_slot(va)?;
        Some((vma.prot, vma.flags, slot))
    }

    /// Materializes a sparse anonymous VMA's `pages` vector as all [`PageSlot::DemandZero`] so a
    /// subsequent [`Self::set_page_slot_unchecked`] call can store a [`PageSlot::Present`] frame
    /// without allocating after a hardware PTE update.
    pub(crate) fn ensure_dense_slot(&mut self, va: u64) -> Result<(), Errno> {
        let (_, vma) = self
            .mappings
            .range_mut(..=va)
            .next_back()
            .ok_or(Errno::EFAULT)?;
        if !vma.contains(va) {
            return Err(Errno::EFAULT);
        }
        if vma.is_sparse() {
            vma.make_dense(self.heap)?;
        }
        Ok(())
    }

    /// Updates a single page slot in place without adjusting [`FrameAllocator`] refcounts or PTEs.
    ///
    /// Callers (`crate::page_fault`) must call [`Self::ensure_dense_slot`] before mapping a frame
    /// on a sparse VMA and keep `FrameAllocator` refcounts and hardware PTEs synchronized.
    pub(crate) fn set_page_slot_unchecked(&mut self, va: u64, slot: PageSlot) -> Result<(), Errno> {
        let (_, vma) = self
            .mappings
            .range_mut(..=va)
            .next_back()
            .ok_or(Errno::EFAULT)?;
        if !vma.contains(va) {
            return Err(Errno::EFAULT);
        }
        if vma.is_sparse() {
            if slot == PageSlot::DemandZero {
                return Ok(());
            }
            vma.make_dense(self.heap)?;
        }
        let idx = usize::try_from((va - vma.start) / PAGE_SIZE).map_err(|_| Errno::EFAULT)?;
        let target = vma.pages.get_mut(idx).ok_or(Errno::EFAULT)?;
        *target = slot;
        Ok(())
    }

    /// Inserts a validated, non-overlapping [`VmMapping`] directly into this set without touching
    /// hardware PTEs (used by `crate::execve` to stage a new address space before atomic commit).
    pub(crate) fn insert_prepared_vma(&mut self, vma: VmMapping) -> Result<(), Errno> {
        if !vma.start.is_multiple_of(PAGE_SIZE)
            || !vma.end.is_multiple_of(PAGE_SIZE)
            || vma.start < USER_MMAP_MIN
            || vma.end > USER_VA_LIMIT
            || vma.start >= vma.end
        {
            return Err(Errno::EINVAL);
        }
        let expected_pages =
            usize::try_from((vma.end - vma.start) / PAGE_SIZE).map_err(|_| Errno::ENOMEM)?;
        if vma.pages.len() != expected_pages && !vma.is_sparse() {
            return Err(Errno::EINVAL);
        }
        if self.has_overlap(vma.start, vma.end) {
            return Err(Errno::EEXIST);
        }
        self.mappings.insert(vma.start, vma);
        Ok(())
    }

    /// Collects `MmuOp::map` entries for every present page in every mapped VMA (used by
    /// `crate::execve` for bounded `MmuBatch` pre-population and same-ASID rollback).
    pub(crate) fn collect_all_mapped_ops(&self) -> Result<Vec<MmuOp>, Errno> {
        // Sparse mappings have no slots.
        let mapped = || self.mappings.values().filter(|vma| vma.is_mapped());
        let slots = mapped().flat_map(|vma| &vma.pages);
        let count = slots.filter(|slot| slot.is_present()).count();
        let bytes = count * size_of::<MmuOp>();
        self.heap.check_for_paging(bytes, bytes)?;
        let mut ops = Vec::new();
        ops.try_reserve_exact(count).map_err(|_| Errno::ENOMEM)?;
        for vma in mapped() {
            for (idx, slot) in vma.pages.iter().enumerate() {
                if let PageSlot::Present { frame, cow } = *slot {
                    let va = vma.start + (idx as u64) * PAGE_SIZE;
                    let eff = effective_pte_prot(vma.prot, cow);
                    ops.push(MmuOp::map(va, frame.gpa(), eff));
                }
            }
        }
        Ok(ops)
    }

    /// Releases and scrubs every [`PageSlot::Present`] frame owned by this set without issuing
    /// `unmap` hypercalls (used after a staged set is discarded or its PTEs were already replaced).
    pub(crate) fn release_all_frames_and_scrub<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<(), Errno> {
        let mut first_err: Option<Errno> = None;
        let mappings = core::mem::take(&mut self.mappings);
        for vma in mappings.into_values() {
            if let Err(err) = release_and_scrub_slots(space, alloc, &vma.pages) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        self.brk_base = 0;
        self.brk_cur = 0;
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Iterates over all VMAs in ascending virtual address order.
    pub fn iter(&self) -> impl Iterator<Item = &VmMapping> {
        self.mappings.values()
    }

    /// Creates a private anonymous mapping in user `asid` backed by zeroed frames from `alloc`.
    ///
    /// Supports [`MmapFlags::PRIVATE`] | [`MmapFlags::ANONYMOUS`], optional [`MmapFlags::FIXED`]
    /// or [`MmapFlags::FIXED_NOREPLACE`], hinted placement, and unhinted placement within
    /// `[USER_MMAP_MIN, USER_VA_LIMIT)`.
    ///
    /// Page-table updates are staged through [`VmSpaceOps::map_batch`] in chunks of at most
    /// [`MMU_WORK_BUDGET`] (64) ops with [`hv_abi::MmuProgress`] resume loops. On any allocation
    /// or page-table quota error, already-applied PTE changes are rolled back, newly allocated
    /// frames are released, displaced VMA metadata is left untouched, and [`Errno::ENOMEM`] is
    /// returned.
    #[allow(clippy::too_many_arguments)]
    pub fn mmap<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        asid: u16,
        hint: u64,
        len: u64,
        prot: ProtFlags,
        flags: MmapFlags,
    ) -> Result<u64, Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let aligned_len = align_up_page(len).ok_or(Errno::ENOMEM)?;
        if aligned_len >= USER_VA_LIMIT {
            return Err(Errno::ENOMEM);
        }
        let page_count = usize::try_from(aligned_len / PAGE_SIZE).map_err(|_| Errno::ENOMEM)?;

        // Validate flag bits: anonymous MAP_PRIVATE or MAP_SHARED.
        let is_shared = flags.contains(MmapFlags::SHARED);
        let is_private = flags.contains(MmapFlags::PRIVATE);
        if is_shared == is_private || !flags.contains(MmapFlags::ANONYMOUS) {
            return Err(Errno::EINVAL);
        }
        // Validate protection bits defensively via `ProtFlags::from_bits`.
        let prot = ProtFlags::from_bits(prot.bits()).ok_or(Errno::EINVAL)?;

        let is_fixed_noreplace = flags.contains(MmapFlags::FIXED_NOREPLACE);
        let is_fixed = flags.contains(MmapFlags::FIXED) && !is_fixed_noreplace;

        let (start, end) = if is_fixed || is_fixed_noreplace {
            if !hint.is_multiple_of(PAGE_SIZE) || hint < USER_MMAP_MIN {
                return Err(Errno::EINVAL);
            }
            let end = hint.checked_add(aligned_len).ok_or(Errno::ENOMEM)?;
            if end > USER_VA_LIMIT {
                return Err(Errno::ENOMEM);
            }
            if is_fixed_noreplace && self.has_overlap(hint, end) {
                return Err(Errno::EEXIST);
            }
            (hint, end)
        } else {
            self.choose_unfixed_range(hint, aligned_len)?
        };

        if is_fixed {
            self.check_vma_count_for_fixed(start, end)?;
        } else {
            self.check_vma_count_for_new()?;
        }
        let new_slots = if prot == ProtFlags::NONE {
            0
        } else {
            page_count
        };
        let lists = new_slots * NEW_PAGE_HEAP;
        self.check_heap_for_mmap(start, end, new_slots, lists, is_fixed)?;

        let stored_flags = if is_shared {
            MmapFlags::SHARED | MmapFlags::ANONYMOUS
        } else {
            MmapFlags::PRIVATE | MmapFlags::ANONYMOUS
        };
        let new_slots = if prot == ProtFlags::NONE {
            // Lazy PROT_NONE reservation: zero physical frames, zero PT frames, zero slot-array heap.
            if is_fixed {
                let saved = self.collect_mapped_pages_in_range(start, end)?;
                if !saved.is_empty() {
                    let mut unmap_ops = Vec::new();
                    unmap_ops
                        .try_reserve_exact(saved.len())
                        .map_err(|_| Errno::ENOMEM)?;
                    for entry in &saved {
                        unmap_ops.push(MmuOp::unmap(entry.va));
                    }
                    let (applied, res) = run_map_batch_resumable(space, asid, &unmap_ops);
                    if let Err(err) = res {
                        let _ = self.restore_saved_pages(space, asid, &saved[..applied]);
                        return Err(Errno::from(err));
                    }
                }
            }
            Vec::new()
        } else {
            let new_pages = alloc_zeroed_pages(space, alloc, page_count)?;
            let slots = match frames_to_slots(&new_pages, false) {
                Ok(slots) => slots,
                Err(err) => {
                    release_new_pages(alloc, &new_pages);
                    return Err(err);
                }
            };
            let map_ops = match build_map_ops(start, &new_pages, prot) {
                Ok(ops) => ops,
                Err(err) => {
                    release_new_pages(alloc, &new_pages);
                    return Err(err);
                }
            };
            let (applied, res) = run_map_batch_resumable(space, asid, &map_ops);
            if let Err(err) = res {
                // Roll back only the applied prefix: restore displaced present PTEs in place (zero
                // new PT frames required) and unmap newly created PTEs.
                if applied > 0 {
                    if is_fixed {
                        let rollback_ops = self.build_mmap_rollback_ops(start, applied);
                        if let Ok(ops) = rollback_ops {
                            let _ = run_map_batch_resumable(space, asid, &ops);
                        }
                    } else {
                        let rollback_len = (applied as u64) * PAGE_SIZE;
                        let _ = run_unmap_resumable(space, asid, start, rollback_len);
                    }
                }
                release_new_pages(alloc, &new_pages);
                return Err(Errno::from(err));
            }
            slots
        };

        // Page-table update succeeded; displace any overlapping VMAs (for `MAP_FIXED`) and insert.
        // If scrubbing a displaced frame fails, `dec_ref_and_scrub` keeps that frame allocated at
        // refcount 1 (fail-closed) while the already-installed new mapping remains valid.
        if is_fixed {
            let _ = self.remove_range_metadata_and_scrub(space, alloc, start, end);
        }

        let shared_anon = if stored_flags.contains(MmapFlags::SHARED) {
            Some(SharedAnonBacking::new(page_count as u64))
        } else {
            None
        };
        self.mappings.insert(
            start,
            VmMapping {
                start,
                end,
                prot,
                flags: stored_flags,
                file_backing: None,
                file_place: None,
                shared_anon,
                pages: new_slots,
            },
        );
        self.coalesce_touching(start, end);

        Ok(start)
    }

    /// Creates a lazy demand-zero private anonymous mapping without allocating physical frames or
    /// page-table frames up front.
    ///
    /// Each slot is initialized to [`PageSlot::DemandZero`] (or kept sparse with an empty `pages`
    /// vector when `prot == ProtFlags::NONE`) and is materialized on first valid access by
    /// [`crate::page_fault::resolve_page_fault`] (or [`Self::handle_page_fault`]).
    /// For [`MmapFlags::FIXED`], any displaced mapped pages in `[start, end)` are unmapped and
    /// scrubbed before inserting the new VMA (rolling back unmaps on error).
    #[allow(clippy::too_many_arguments)]
    pub fn mmap_demand_zero<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        asid: u16,
        hint: u64,
        len: u64,
        prot: ProtFlags,
        flags: MmapFlags,
    ) -> Result<u64, Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let aligned_len = align_up_page(len).ok_or(Errno::ENOMEM)?;
        if aligned_len >= USER_VA_LIMIT {
            return Err(Errno::ENOMEM);
        }
        let page_count = usize::try_from(aligned_len / PAGE_SIZE).map_err(|_| Errno::ENOMEM)?;

        if !flags.contains(MmapFlags::PRIVATE)
            || !flags.contains(MmapFlags::ANONYMOUS)
            || flags.contains(MmapFlags::SHARED)
        {
            return Err(Errno::EINVAL);
        }
        let prot = ProtFlags::from_bits(prot.bits()).ok_or(Errno::EINVAL)?;

        let is_fixed_noreplace = flags.contains(MmapFlags::FIXED_NOREPLACE);
        let is_fixed = flags.contains(MmapFlags::FIXED) && !is_fixed_noreplace;

        let (start, end) = if is_fixed || is_fixed_noreplace {
            if !hint.is_multiple_of(PAGE_SIZE) || hint < USER_MMAP_MIN {
                return Err(Errno::EINVAL);
            }
            let end = hint.checked_add(aligned_len).ok_or(Errno::ENOMEM)?;
            if end > USER_VA_LIMIT {
                return Err(Errno::ENOMEM);
            }
            if is_fixed_noreplace && self.has_overlap(hint, end) {
                return Err(Errno::EEXIST);
            }
            (hint, end)
        } else {
            self.choose_unfixed_range(hint, aligned_len)?
        };

        if is_fixed {
            self.check_vma_count_for_fixed(start, end)?;
        } else {
            self.check_vma_count_for_new()?;
        }

        let new_slots = if prot == ProtFlags::NONE {
            0
        } else {
            page_count
        };
        self.check_heap_for_mmap(start, end, new_slots, 0, is_fixed)?;

        let slots = if prot == ProtFlags::NONE {
            Vec::new()
        } else {
            let mut s = Vec::new();
            s.try_reserve_exact(page_count).map_err(|_| Errno::ENOMEM)?;
            s.resize(page_count, PageSlot::DemandZero);
            s
        };

        if is_fixed {
            let saved = self.collect_mapped_pages_in_range(start, end)?;
            if !saved.is_empty() {
                let mut unmap_ops = Vec::new();
                unmap_ops
                    .try_reserve_exact(saved.len())
                    .map_err(|_| Errno::ENOMEM)?;
                for entry in &saved {
                    unmap_ops.push(MmuOp::unmap(entry.va));
                }
                let (applied, res) = run_map_batch_resumable(space, asid, &unmap_ops);
                if let Err(err) = res {
                    let _ = self.restore_saved_pages(space, asid, &saved[..applied]);
                    return Err(Errno::from(err));
                }
            }
            let _ = self.remove_range_metadata_and_scrub(space, alloc, start, end);
        }

        self.mappings.insert(
            start,
            VmMapping {
                start,
                end,
                prot,
                flags: MmapFlags::PRIVATE | MmapFlags::ANONYMOUS,
                file_backing: None,
                file_place: None,
                shared_anon: None,
                pages: slots,
            },
        );
        self.coalesce_touching(start, end);
        Ok(start)
    }

    /// Reserves a lazy `MAP_PRIVATE` file-backed VMA without allocating physical or PT frames.
    ///
    /// Called by [`crate::file_mmap::mmap_file`] after validating `fd`, `offset`, and `flags`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mmap_file_reserved<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        asid: u16,
        hint: u64,
        aligned_len: u64,
        prot: ProtFlags,
        flags: MmapFlags,
        backing: FileMmapBacking,
        place: Option<FilePlace>,
    ) -> Result<u64, Errno> {
        let page_count = usize::try_from(aligned_len / PAGE_SIZE).map_err(|_| Errno::ENOMEM)?;
        let is_fixed_noreplace = flags.contains(MmapFlags::FIXED_NOREPLACE);
        let is_fixed = flags.contains(MmapFlags::FIXED) && !is_fixed_noreplace;

        let (start, end) = if is_fixed || is_fixed_noreplace {
            if !hint.is_multiple_of(PAGE_SIZE) || hint < USER_MMAP_MIN {
                return Err(Errno::EINVAL);
            }
            let end = hint.checked_add(aligned_len).ok_or(Errno::ENOMEM)?;
            if end > USER_VA_LIMIT {
                return Err(Errno::ENOMEM);
            }
            if is_fixed_noreplace && self.has_overlap(hint, end) {
                return Err(Errno::EEXIST);
            }
            (hint, end)
        } else {
            self.choose_unfixed_range(hint, aligned_len)?
        };

        if is_fixed {
            self.check_vma_count_for_fixed(start, end)?;
        } else {
            self.check_vma_count_for_new()?;
        }

        self.check_heap_for_mmap(start, end, page_count, 0, is_fixed)?;
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(page_count)
            .map_err(|_| Errno::ENOMEM)?;
        slots.resize(page_count, PageSlot::DemandZero);

        if is_fixed {
            let saved = self.collect_mapped_pages_in_range(start, end)?;
            if !saved.is_empty() {
                let mut unmap_ops = Vec::new();
                unmap_ops
                    .try_reserve_exact(saved.len())
                    .map_err(|_| Errno::ENOMEM)?;
                for entry in &saved {
                    unmap_ops.push(MmuOp::unmap(entry.va));
                }
                let (applied, res) = run_map_batch_resumable(space, asid, &unmap_ops);
                if let Err(err) = res {
                    let _ = self.restore_saved_pages(space, asid, &saved[..applied]);
                    return Err(Errno::from(err));
                }
            }
            let _ = self.remove_range_metadata_and_scrub(space, alloc, start, end);
        }

        self.mappings.insert(
            start,
            VmMapping {
                start,
                end,
                prot,
                flags: backing.flags,
                file_backing: Some(backing),
                file_place: place.map(Rc::new),
                shared_anon: None,
                pages: slots,
            },
        );
        self.coalesce_touching(start, end);
        Ok(start)
    }

    /// Unmaps `[addr, align_up(addr + len))` in user `asid` and releases backing frames.
    ///
    /// Unmaps mapped sub-ranges via [`VmSpaceOps::unmap`] with [`hv_abi::MmuProgress`] resume
    /// loops, then trims/splits/removes overlapping VMA metadata and calls
    /// [`FrameAllocator::dec_ref_and_scrub`] on freed pages. Unmapped holes within valid bounds
    /// are ignored (matching Linux `munmap`).
    ///
    /// Takes next to no heap, except to cut a mapping in two. That is refused with
    /// [`Errno::ENOMEM`] if too little is free.
    pub fn munmap<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        asid: u16,
        addr: u64,
        len: u64,
    ) -> Result<(), Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        if !addr.is_multiple_of(PAGE_SIZE) || len == 0 {
            return Err(Errno::EINVAL);
        }
        let aligned_len = align_up_page(len).ok_or(Errno::EINVAL)?;
        let end = addr.checked_add(aligned_len).ok_or(Errno::EINVAL)?;
        if addr >= USER_VA_LIMIT || end > USER_VA_LIMIT {
            return Err(Errno::EINVAL);
        }

        self.check_vma_count_for_munmap(addr, end)?;
        let slots = self.slots_to_cut(addr, end);
        if slots > 0 {
            self.check_heap_for_pages(slots, 0)?;
        }

        let mut first_err: Option<Errno> = None;
        let mut next = addr;
        while let Some(vma) = self.first_overlapping(next, end) {
            let (sub_start, sub_end) = (vma.start.max(addr), vma.end.min(end));
            let is_mapped = vma.is_mapped() && vma.has_present_in_range(sub_start, sub_end);
            next = sub_end;
            let mut freed_end = sub_end;
            if is_mapped {
                let (unmapped_end, res) =
                    run_unmap_resumable(space, asid, sub_start, sub_end - sub_start);
                if let Err(err) = res {
                    freed_end = unmapped_end;
                    if first_err.is_none() {
                        first_err = Some(Errno::from(err));
                    }
                }
            }
            if freed_end > sub_start {
                if let Err(err) =
                    self.remove_range_metadata_and_scrub(space, alloc, sub_start, freed_end)
                {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
            if first_err.is_some() && freed_end < sub_end {
                break;
            }
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Updates protection flags on `[addr, align_up(addr + len))` in user `asid`.
    ///
    /// Returns [`Errno::ENOMEM`] if any page in the requested range is not covered by a VMA
    /// (matching Linux `mprotect`). Updates are staged through [`VmSpaceOps::map_batch`] in
    /// chunks of at most [`MMU_WORK_BUDGET`] (64) ops with [`hv_abi::MmuProgress`] resume loops:
    /// - `PROT_NONE -> non-NONE` issues `MmuOp::map` with the retained backing frames.
    /// - `non-NONE -> PROT_NONE` issues `MmuOp::unmap` while retaining the backing frames.
    /// - `non-NONE -> non-NONE` issues `MmuOp::protect`.
    ///
    /// On failure, already-applied PTE updates are rolled back so VMAs and page tables remain
    /// consistent.
    pub fn mprotect<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        asid: u16,
        addr: u64,
        len: u64,
        prot: ProtFlags,
    ) -> Result<(), Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        if !addr.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        let prot = ProtFlags::from_bits(prot.bits()).ok_or(Errno::EINVAL)?;
        if len == 0 {
            return Ok(());
        }
        let aligned_len = align_up_page(len).ok_or(Errno::ENOMEM)?;
        let end = addr.checked_add(aligned_len).ok_or(Errno::ENOMEM)?;
        if end > USER_VA_LIMIT {
            return Err(Errno::ENOMEM);
        }

        // Verify complete VMA coverage across `[addr, end)` before staging any MMU operations.
        self.verify_covered(addr, end)?;
        self.check_vma_count_for_mprotect(addr, end, prot)?;
        self.check_heap_for_mprotect(addr, end, prot)?;
        if prot.contains(ProtFlags::WRITE) {
            for vma in self.mappings.values() {
                if vma.end <= addr {
                    continue;
                }
                if vma.start >= end {
                    break;
                }
                if vma.is_shared_file() && !vma.file_backing.is_some_and(|b| b.may_write) {
                    return Err(Errno::EACCES);
                }
            }
        }

        let mut ops = Vec::new();
        let mut saved = Vec::new();
        self.collect_mprotect_ops(addr, end, prot, &mut ops, &mut saved)?;

        if !ops.is_empty() {
            let (applied, res) = run_map_batch_resumable(space, asid, &ops);
            if let Err(err) = res {
                if applied > 0 {
                    let (r_applied, r_res) =
                        self.rollback_mprotect_ops(space, asid, &saved[..applied], prot);
                    if r_res.is_err() && r_applied < applied {
                        // Partial unrecoverable rollback: keep metadata synchronized with the pages
                        // whose PTEs were left in `prot`.
                        for entry in &saved[r_applied..applied] {
                            self.apply_mprotect_metadata(entry.va, entry.va + PAGE_SIZE, prot);
                        }
                    }
                }
                return Err(Errno::from(err));
            }
        }

        self.apply_mprotect_metadata(addr, end, prot);
        if !(prot.contains(ProtFlags::WRITE) && prot.contains(ProtFlags::EXEC)) {
            self.clear_rwx_range(addr, end);
        }
        Ok(())
    }

    /// Queries or adjusts the program break (`brk`) in user `asid`.
    ///
    /// - `new_brk == 0` returns the current break without side effects.
    /// - Values below `brk_base`, at or above [`USER_VA_LIMIT`], or growth colliding with an
    ///   existing VMA are refused with the current break returned unchanged (Linux `brk(2)`).
    /// - Growth allocates zeroed pages via [`FrameAllocator::alloc_zeroed`] and maps them via
    ///   resumable `MmuBatch` updates, rolling back cleanly and returning [`Errno::ENOMEM`] on
    ///   frame, heap or page-table quota exhaustion (leaving the current break unchanged).
    /// - Shrinking unmaps and scrubs freed tail pages via [`Self::munmap`].
    pub fn brk<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        asid: u16,
        new_brk: u64,
    ) -> Result<u64, Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        if new_brk == 0 {
            return Ok(self.brk_cur);
        }
        if self.brk_base == 0 {
            return Ok(0);
        }
        if new_brk < self.brk_base || new_brk >= USER_VA_LIMIT {
            return Ok(self.brk_cur);
        }

        let old_page_end = align_up_page(self.brk_cur).ok_or(Errno::ENOMEM)?;
        let new_page_end = align_up_page(new_brk).ok_or(Errno::ENOMEM)?;

        if new_page_end == old_page_end {
            self.brk_cur = new_brk;
            return Ok(self.brk_cur);
        }

        if new_page_end > old_page_end {
            if self.has_overlap(old_page_end, new_page_end) {
                return Ok(self.brk_cur);
            }
            let page_count = usize::try_from((new_page_end - old_page_end) / PAGE_SIZE)
                .map_err(|_| Errno::ENOMEM)?;
            let prot = ProtFlags::READ.union(ProtFlags::WRITE);
            self.check_heap_for_pages(page_count, page_count * NEW_PAGE_HEAP)?;
            let new_pages = alloc_zeroed_pages(space, alloc, page_count)?;
            let new_slots = match frames_to_slots(&new_pages, false) {
                Ok(slots) => slots,
                Err(err) => {
                    release_new_pages(alloc, &new_pages);
                    return Err(err);
                }
            };
            let map_ops = match build_map_ops(old_page_end, &new_pages, prot) {
                Ok(ops) => ops,
                Err(err) => {
                    release_new_pages(alloc, &new_pages);
                    return Err(err);
                }
            };

            let (applied, res) = run_map_batch_resumable(space, asid, &map_ops);
            if let Err(err) = res {
                if applied > 0 {
                    let rollback_len = (applied as u64) * PAGE_SIZE;
                    let _ = run_unmap_resumable(space, asid, old_page_end, rollback_len);
                }
                release_new_pages(alloc, &new_pages);
                return Err(Errno::from(err));
            }

            self.mappings.insert(
                old_page_end,
                VmMapping {
                    start: old_page_end,
                    end: new_page_end,
                    prot,
                    flags: MmapFlags::PRIVATE | MmapFlags::ANONYMOUS,
                    file_backing: None,
                    file_place: None,
                    shared_anon: None,
                    pages: new_slots,
                },
            );
            self.coalesce_touching(old_page_end, new_page_end);
            self.brk_cur = new_brk;
            Ok(self.brk_cur)
        } else {
            self.munmap(
                space,
                alloc,
                asid,
                new_page_end,
                old_page_end - new_page_end,
            )?;
            self.brk_cur = new_brk;
            Ok(self.brk_cur)
        }
    }

    /// Resolves a demand-zero or copy-on-write page fault in `asid`.
    ///
    /// Delegates to [`crate::page_fault::resolve_page_fault`].
    pub fn handle_page_fault<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        asid: u16,
        fault_addr: u64,
        error_code: u64,
    ) -> Result<crate::page_fault::PageFaultOutcome, Errno> {
        crate::page_fault::resolve_page_fault(space, alloc, self, asid, fault_addr, error_code)
    }

    /// Marks all [`PageSlot::Present`] pages in `[addr, align_up(addr + len))` as copy-on-write
    /// and strips hardware write permission from their leaf PTEs in `asid`.
    ///
    /// Requires complete VMA coverage across `[addr, end)` (returning [`Errno::ENOMEM`] otherwise).
    /// [`PageSlot::DemandZero`] slots are left untouched. On error, any already-applied PTE updates
    /// are rolled back in place and VMA metadata remains unchanged.
    pub fn mark_cow_range<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        asid: u16,
        addr: u64,
        len: u64,
    ) -> Result<(), Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        if !addr.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(());
        }
        let aligned_len = align_up_page(len).ok_or(Errno::ENOMEM)?;
        let end = addr.checked_add(aligned_len).ok_or(Errno::ENOMEM)?;
        if end > USER_VA_LIMIT {
            return Err(Errno::ENOMEM);
        }

        self.verify_covered(addr, end)?;

        let present = self.overlapping(addr, end);
        let present: usize = present.map(|vma| vma.present_pages_in(addr, end)).sum();
        self.check_heap_for_pages(0, present * 2 * size_of::<MmuOp>())?;

        let mut ops = Vec::new();
        let mut rollback = Vec::new();
        for list in [&mut ops, &mut rollback] {
            list.try_reserve_exact(present).map_err(|_| Errno::ENOMEM)?;
        }
        for vma in self.overlapping(addr, end) {
            if !vma.is_mapped() || vma.is_sparse() {
                continue;
            }
            let sub_start = vma.start.max(addr);
            let sub_end = vma.end.min(end);
            let first_idx = ((sub_start - vma.start) / PAGE_SIZE) as usize;
            let count = ((sub_end - sub_start) / PAGE_SIZE) as usize;
            for i in 0..count {
                let Some(&PageSlot::Present { frame, cow: false }) = vma.pages.get(first_idx + i)
                else {
                    continue;
                };
                let old_eff = effective_pte_prot(vma.prot, false);
                let new_eff = effective_pte_prot(vma.prot, true);
                if old_eff != new_eff {
                    let va = sub_start + (i as u64) * PAGE_SIZE;
                    ops.push(MmuOp::protect(va, frame.gpa(), new_eff));
                    rollback.push(MmuOp::protect(va, frame.gpa(), old_eff));
                }
            }
        }

        if !ops.is_empty() {
            let (applied, res) = run_map_batch_resumable(space, asid, &ops);
            if let Err(err) = res {
                if applied > 0 {
                    let _ = run_map_batch_resumable(space, asid, &rollback[..applied]);
                }
                return Err(Errno::from(err));
            }
        }

        let first = self
            .first_overlapping(addr, end)
            .map_or(end, |vma| vma.start);
        for vma in self.mappings.range_mut(first..end).map(|(_, vma)| vma) {
            if vma.is_sparse() {
                continue;
            }
            let sub_start = vma.start.max(addr);
            let sub_end = vma.end.min(end);
            let first_idx = ((sub_start - vma.start) / PAGE_SIZE) as usize;
            let count = ((sub_end - sub_start) / PAGE_SIZE) as usize;
            for slot in &mut vma.pages[first_idx..first_idx + count] {
                if let PageSlot::Present { cow, .. } = slot {
                    *cow = true;
                }
            }
        }
        Ok(())
    }

    /// Releases and scrubs anonymous (or `MAP_PRIVATE` file-backed) present pages in
    /// `[addr, align_up(addr + len))`, resetting them to [`PageSlot::DemandZero`] so future
    /// accesses fault in fresh zero (or reloaded file) pages (`madvise(MADV_DONTNEED)`).
    pub fn madvise_dontneed<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        asid: u16,
        addr: u64,
        len: u64,
    ) -> Result<(), Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        if !addr.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(());
        }
        let aligned_len = align_up_page(len).ok_or(Errno::EINVAL)?;
        let end = addr.checked_add(aligned_len).ok_or(Errno::ENOMEM)?;
        if addr >= USER_VA_LIMIT || end > USER_VA_LIMIT {
            return Err(Errno::ENOMEM);
        }
        self.verify_covered(addr, end)?;

        let mut first_err: Option<Errno> = None;
        let mut next = addr;
        while let Some(vma) = self.first_overlapping(next, end) {
            let (sub_start, sub_end) = (vma.start.max(addr), vma.end.min(end));
            let is_mapped = vma.is_mapped() && vma.has_present_in_range(sub_start, sub_end);
            let key = vma.start;
            next = sub_end;
            if vma.is_sparse() || vma.flags.contains(MmapFlags::SHARED) {
                continue;
            }
            let mut cleared_end = sub_end;
            if is_mapped {
                let (unmapped_end, res) =
                    run_unmap_resumable(space, asid, sub_start, sub_end - sub_start);
                if let Err(err) = res {
                    cleared_end = unmapped_end;
                    if first_err.is_none() {
                        first_err = Some(Errno::from(err));
                    }
                }
            }
            if cleared_end > sub_start {
                if let Some(vma) = self.mappings.get_mut(&key) {
                    let first_idx = ((sub_start - vma.start) / PAGE_SIZE) as usize;
                    let last_idx = ((cleared_end - vma.start) / PAGE_SIZE) as usize;
                    if let Err(err) =
                        release_and_scrub_slots(space, alloc, &vma.pages[first_idx..last_idx])
                    {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    } else {
                        for slot in &mut vma.pages[first_idx..last_idx] {
                            *slot = PageSlot::DemandZero;
                        }
                        if vma.file_backing.is_none()
                            && vma.pages.iter().all(|slot| slot.is_demand_zero())
                        {
                            vma.pages = Vec::new();
                        }
                    }
                }
            }
            if first_err.is_some() && cleared_end < sub_end {
                break;
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Notes that a page of a shared file mapping is writable now. See `changed_file_pages`.
    pub(crate) fn note_changed_file_page(&mut self, va: u64) {
        let key = self
            .find(va)
            .and_then(|vma| vma.file_backing?.page_key(va - vma.start));
        self.changed_file_pages.extend(key);
    }

    /// Returns the pages noted since the last call.
    pub(crate) fn take_changed_file_pages(&mut self) -> Vec<FileCacheKey> {
        core::mem::take(&mut self.changed_file_pages)
    }

    /// Moves the notes on changed pages here from mappings that go away.
    pub(crate) fn take_notes_of(&mut self, old: &mut Self) {
        self.changed_file_pages.append(&mut old.changed_file_pages);
    }

    /// Takes the write access to the pages of `file` away in all shared mappings of it, so that
    /// the next write to one of them is a page fault.
    pub(crate) fn protect_shared_file<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        asid: u16,
        file: ObjHandle,
    ) -> Result<(), Errno> {
        for vma in self.shared_mappings_of(file) {
            let prot = effective_pte_prot(vma.prot, true);
            let is_mapped = vma.is_mapped();
            for (i, slots) in vma.pages.chunks_mut(MMU_WORK_BUDGET as usize).enumerate() {
                let chunk_va = vma.start + (i as u64) * u64::from(MMU_WORK_BUDGET) * PAGE_SIZE;
                let mut ops = [MmuOp::unmap(0); MMU_WORK_BUDGET as usize];
                let mut count = 0;
                for (slot, va) in slots.iter().zip((chunk_va..).step_by(PAGE_SIZE as usize)) {
                    if let PageSlot::Present { frame, cow: false } = slot {
                        ops[count] = MmuOp::protect(va, frame.gpa(), prot);
                        count += 1;
                    }
                }
                if is_mapped {
                    let (_, res) = run_map_batch_resumable(space, asid, &ops[..count]);
                    res.map_err(Errno::from)?;
                }
                for slot in slots {
                    if let PageSlot::Present { cow, .. } = slot {
                        *cow = true;
                    }
                }
            }
        }
        Ok(())
    }

    /// Unmaps the pages of `file` from page `first` on in all shared mappings of it, except those
    /// for which `stays` returns `true`. The next access to one of them is a page fault.
    pub(crate) fn unmap_shared_file<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        asid: u16,
        file: ObjHandle,
        first: u64,
        stays: impl Fn(u64) -> bool,
    ) -> Result<(), Errno> {
        for vma in self.shared_mappings_of(file) {
            let map_first = vma.file_backing.map_or(0, |b| b.offset / PAGE_SIZE);
            let mut next = usize::try_from(first.saturating_sub(map_first)).unwrap_or(usize::MAX);
            while next < vma.pages.len() {
                let start = next;
                let mut pages = start..vma.pages.len();
                let end = pages.find(|&i| stays(map_first + i as u64));
                let end = end.unwrap_or(vma.pages.len());
                next = end + 1;
                let slots = &mut vma.pages[start..end];
                if !slots.iter().any(|slot| slot.is_present()) {
                    continue;
                }
                if vma.prot != ProtFlags::NONE {
                    let va = vma.start + start as u64 * PAGE_SIZE;
                    let len = slots.len() as u64 * PAGE_SIZE;
                    let (_, res) = run_unmap_resumable(space, asid, va, len);
                    res.map_err(Errno::from)?;
                }
                release_and_scrub_slots(space, alloc, slots)?;
                slots.fill(PageSlot::DemandZero);
            }
        }
        Ok(())
    }

    fn shared_mappings_of(&mut self, file: ObjHandle) -> impl Iterator<Item = &mut VmMapping> {
        self.mappings.values_mut().filter(move |vma| {
            vma.is_shared_file() && vma.file_backing.is_some_and(|b| b.handle == file)
        })
    }

    /// Returns what [`Self::share_cow_into`] needs of the heap: the largest block, and everything
    /// together. This is an upper bound.
    fn copy_heap(&self) -> (usize, usize) {
        let [mut slots, mut most_slots, mut present] = [0; 3];
        for vma in self.mappings.values() {
            present += vma.allocated_page_count();
            slots += vma.pages.len();
            most_slots = most_slots.max(vma.pages.len());
        }
        let slot_bytes = size_of::<PageSlot>();
        let op_bytes = size_of::<MmuOp>();
        // One entry for each frame in a tree of reference counts, whose nodes can be half empty.
        let count_bytes = 2 * size_of::<(u64, u32)>() + 8;
        let total = self.mappings.len() * MAPPING_HEAP
            + slots * slot_bytes
            + present * (3 * op_bytes + count_bytes + PAGE_TABLE_HEAP);
        let block = (most_slots * slot_bytes).max(present * op_bytes);
        (block, total)
    }

    /// Shares all VMAs from `self` (`src_asid`) into an empty `dst` (`dst_asid`) with
    /// copy-on-write semantics (design §3.2: one resumable `MmuBatch` stream per ASID).
    ///
    /// - [`PageSlot::DemandZero`] slots (and sparse reservations) are copied with no frame
    ///   allocation or PTE updates.
    /// - [`PageSlot::Present`] slots have their [`FrameAllocator`] reference counts incremented
    ///   and are marked `cow = true` in both `self` and `dst`, including currently read-only or
    ///   `PROT_NONE` slots so subsequent `mprotect` to writable cannot expose shared frames.
    /// - On any validation, refcount-overflow, heap, or PT quota failure, all applied PTE updates
    ///   in both ASIDs are rolled back and neither `self`, `dst`, nor `alloc` is mutated.
    pub fn share_cow_into<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        src_asid: u16,
        dst_asid: u16,
        dst: &mut Self,
    ) -> Result<(), Errno> {
        if !is_valid_user_asid(src_asid) || !is_valid_user_asid(dst_asid) || src_asid == dst_asid {
            return Err(Errno::EINVAL);
        }
        if !dst.is_empty() {
            return Err(Errno::EINVAL);
        }

        dst.heap = self.heap;
        let (block, bytes) = self.copy_heap();
        self.heap.check_for_paging(block, bytes)?;

        // Pre-validate flags, refcount headroom (including duplicate GPAs), and pre-build all
        // child mappings and MMU op buffers before touching hardware page tables or refcounts.
        let mut pending_incs: BTreeMap<u64, u32> = BTreeMap::new();
        let mut forked_slices: Vec<SharedAnonBacking> = Vec::new();
        let mut src_ops = Vec::new();
        let mut src_rollback = Vec::new();
        let mut dst_ops = Vec::new();
        let present = self.mappings.values().filter(|vma| vma.is_mapped());
        let present = present.map(VmMapping::allocated_page_count).sum();
        for ops in [&mut src_ops, &mut src_rollback, &mut dst_ops] {
            ops.try_reserve_exact(present).map_err(|_| Errno::ENOMEM)?;
        }
        let mut child_mappings: BTreeMap<u64, VmMapping> = BTreeMap::new();
        let rollback_slices = |slices: Vec<SharedAnonBacking>| {
            for s in slices {
                s.remove_slice();
            }
        };

        for (&start, vma) in &self.mappings {
            let is_shared = vma.flags.contains(MmapFlags::SHARED);
            let page_count = (vma.end - vma.start) / PAGE_SIZE;
            let child_shared_anon = vma.shared_anon.as_ref().map(|b| {
                let s = b.fork_slice(page_count);
                forked_slices.push(s.clone_handle());
                s
            });
            let has_present = vma
                .pages
                .iter()
                .any(|s| matches!(s, PageSlot::Present { .. }));
            if vma.is_sparse() || (vma.file_backing.is_none() && !has_present) {
                child_mappings.insert(
                    start,
                    VmMapping {
                        start: vma.start,
                        end: vma.end,
                        prot: vma.prot,
                        flags: vma.flags,
                        file_backing: vma.file_backing,
                        file_place: vma.file_place.clone(),
                        shared_anon: child_shared_anon,
                        pages: Vec::new(),
                    },
                );
                continue;
            }
            let mut child_pages = Vec::new();
            if child_pages.try_reserve_exact(vma.pages.len()).is_err() {
                rollback_slices(forked_slices);
                return Err(Errno::ENOMEM);
            }

            for (i, &slot) in vma.pages.iter().enumerate() {
                match slot {
                    PageSlot::DemandZero => child_pages.push(PageSlot::DemandZero),
                    PageSlot::Present { frame, cow } => {
                        let gpa = frame.gpa();
                        let rc = match alloc.ref_count(gpa) {
                            Ok(r) => r,
                            Err(err) => {
                                rollback_slices(forked_slices);
                                return Err(Errno::from(err));
                            }
                        };
                        if rc == 0 {
                            rollback_slices(forked_slices);
                            return Err(Errno::EAGAIN);
                        }
                        let pending = pending_incs.get(&gpa).copied().unwrap_or(0);
                        let Some(next_pending) = pending.checked_add(1) else {
                            rollback_slices(forked_slices);
                            return Err(Errno::EAGAIN);
                        };
                        if rc.checked_add(next_pending).is_none() {
                            rollback_slices(forked_slices);
                            return Err(Errno::EAGAIN);
                        }
                        pending_incs.insert(gpa, next_pending);

                        if vma.is_mapped() {
                            let va = vma.start + (i as u64) * PAGE_SIZE;
                            let old_eff = effective_pte_prot(vma.prot, cow);
                            let shared_eff = effective_pte_prot(vma.prot, cow || !is_shared);
                            if !is_shared && old_eff != shared_eff {
                                src_ops.push(MmuOp::protect(va, gpa, shared_eff));
                                src_rollback.push(MmuOp::protect(va, gpa, old_eff));
                            }
                            dst_ops.push(MmuOp::map(va, gpa, shared_eff));
                        }

                        child_pages.push(PageSlot::Present {
                            frame,
                            cow: cow || !is_shared,
                        });
                    }
                }
            }

            child_mappings.insert(
                start,
                VmMapping {
                    start: vma.start,
                    end: vma.end,
                    prot: vma.prot,
                    flags: vma.flags,
                    file_backing: vma.file_backing,
                    file_place: vma.file_place.clone(),
                    shared_anon: child_shared_anon,
                    pages: child_pages,
                },
            );
        }

        if !src_ops.is_empty() {
            let (applied, res) = run_map_batch_resumable(space, src_asid, &src_ops);
            if let Err(err) = res {
                if applied > 0 {
                    let _ = run_map_batch_resumable(space, src_asid, &src_rollback[..applied]);
                }
                rollback_slices(forked_slices);
                return Err(Errno::from(err));
            }
        }

        if !dst_ops.is_empty() {
            let (applied, res) = run_map_batch_resumable(space, dst_asid, &dst_ops);
            if let Err(err) = res {
                if applied > 0 {
                    unmap_applied_ops(space, dst_asid, &dst_ops[..applied]);
                }
                if !src_rollback.is_empty() {
                    let _ = run_map_batch_resumable(space, src_asid, &src_rollback);
                }
                rollback_slices(forked_slices);
                return Err(Errno::from(err));
            }
        }

        // Both ASID batches succeeded and headroom was pre-verified; commit refcounts and metadata.
        for (gpa, count) in pending_incs {
            for _ in 0..count {
                let _ = alloc.inc_ref(gpa);
            }
        }
        for vma in self.mappings.values_mut() {
            if vma.flags.contains(MmapFlags::SHARED) {
                continue;
            }
            for slot in &mut vma.pages {
                if let PageSlot::Present { cow, .. } = slot {
                    *cow = true;
                }
            }
        }

        dst.mappings = child_mappings;
        dst.mmap_base = self.mmap_base;
        dst.brk_base = self.brk_base;
        dst.brk_cur = self.brk_cur;
        dst.initial_stack = self.initial_stack;
        dst.program.clone_from(&self.program);
        dst.dumpable = self.dumpable;
        dst.exec_serial = self.exec_serial;
        Ok(())
    }

    /// Unmaps every mapped VMA in `asid` and releases/scrubs all [`PageSlot::Present`] frames.
    ///
    /// Resets `brk_base` and `brk_cur` to `0` once all VMAs are removed. Returns the first error
    /// encountered (if any) after tearing down as much as possible cleanly.
    pub fn teardown<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        asid: u16,
    ) -> Result<(), Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        let mut first_err: Option<Errno> = None;
        let mut next = 0;
        while let Some(vma) = self.first_overlapping(next, USER_VA_LIMIT) {
            let (start, end) = (vma.start, vma.end);
            next = end;
            if let Err(err) = self.munmap(space, alloc, asid, start, end - start) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        if self.mappings.is_empty() {
            self.brk_base = 0;
            self.brk_cur = 0;
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Advances address-space teardown by at most one bounded step (`<= MMU_WORK_BUDGET` = 64
    /// pages / work units).
    ///
    /// Returns `Ok(true)` once all VMAs have been removed and `brk_base`/`brk_cur` reset to `0`,
    /// or `Ok(false)` when additional calls are needed to finish tearing down the remaining pages.
    /// Each call issues at most one [`VmSpaceOps::unmap`] call spanning at most
    /// [`MMU_WORK_BUDGET`] pages and scrubs at most [`MMU_WORK_BUDGET`] backing frames.
    ///
    /// Goes from the last page to the first. So the page lists only get shorter, and this works
    /// without free heap.
    pub fn teardown_step<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        asid: u16,
    ) -> Result<bool, Errno> {
        if !is_valid_user_asid(asid) {
            return Err(Errno::EINVAL);
        }
        let Some((&vma_start, vma)) = self.mappings.last_key_value() else {
            self.brk_base = 0;
            self.brk_cur = 0;
            return Ok(true);
        };

        // Sparse reservations own zero PTEs and zero per-VMA Present slots. If backed by a lazy
        // SharedAnonBacking, detach its slice and scrub up to MMU_WORK_BUDGET uncovered frames per
        // step before removing the VMA.
        if vma.is_sparse() {
            if let Some(ref backing) = vma.shared_anon {
                let obj_start = backing.obj_start_page;
                let obj_end = obj_start + ((vma.end - vma.start) / PAGE_SIZE);
                let detached = backing.detached();
                backing.remove_slice();
                let (rest, res) =
                    detached.scrub_uncovered_in_range(obj_start, obj_end, space, alloc);
                if rest.is_some() {
                    if let Some(v) = self.mappings.get_mut(&vma_start) {
                        v.shared_anon = Some(detached);
                    }
                }
                res?;
                if rest.is_some() {
                    return Ok(false);
                }
            }
            let _ = self.mappings.remove(&vma_start);
            if self.mappings.is_empty() {
                self.brk_base = 0;
                self.brk_cur = 0;
            }
            return Ok(self.mappings.is_empty());
        }

        let max_step_bytes = (MMU_WORK_BUDGET as u64) * PAGE_SIZE;
        let step_end = vma.end;
        let start = step_end.saturating_sub(max_step_bytes).max(vma_start);
        let mapped = vma.is_mapped() && vma.has_present_in_range(start, step_end);

        let mut freed_end = step_end;
        let mut first_err: Option<Errno> = None;

        if mapped {
            match space.unmap(asid, start, step_end - start) {
                Ok(progress) => {
                    let next = progress.resume_vaddr;
                    match progress.status_code() {
                        Ok(HvStatus::Ok) => {
                            if next <= start || next > step_end || !next.is_multiple_of(PAGE_SIZE) {
                                return Err(Errno::EAGAIN);
                            }
                            freed_end = next;
                        }
                        Ok(status) => {
                            freed_end = if next >= start
                                && next <= step_end
                                && next.is_multiple_of(PAGE_SIZE)
                            {
                                next
                            } else {
                                start
                            };
                            first_err = Some(Errno::from(status));
                        }
                        Err(_) => return Err(Errno::EAGAIN),
                    }
                }
                Err(err) => return Err(Errno::from(err)),
            }
        }

        if freed_end > start {
            if let Err(err) = self.remove_range_metadata_and_scrub(space, alloc, start, freed_end) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }

        if self.mappings.is_empty() {
            self.brk_base = 0;
            self.brk_cur = 0;
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(self.mappings.is_empty())
    }

    fn has_overlap(&self, start: u64, end: u64) -> bool {
        if let Some((_, prev)) = self.mappings.range(..start).next_back() {
            if prev.overlaps(start, end) {
                return true;
            }
        }
        if let Some((_, next)) = self.mappings.range(start..end).next() {
            if next.overlaps(start, end) {
                return true;
            }
        }
        false
    }

    fn choose_unfixed_range(&self, hint: u64, aligned_len: u64) -> Result<(u64, u64), Errno> {
        if hint != 0 {
            let candidate = align_down_page(hint);
            if candidate >= USER_MMAP_MIN {
                if let Some(end) = candidate.checked_add(aligned_len) {
                    if end <= USER_VA_LIMIT && !self.has_overlap(candidate, end) {
                        return Ok((candidate, end));
                    }
                }
            }
        }

        if let Some(range) = self.find_free_range(self.mmap_base, USER_VA_LIMIT, aligned_len) {
            return Ok(range);
        }
        if let Some(range) = self.find_free_range(USER_MMAP_MIN, self.mmap_base, aligned_len) {
            return Ok(range);
        }
        Err(Errno::ENOMEM)
    }

    fn find_free_range(&self, search_start: u64, search_end: u64, len: u64) -> Option<(u64, u64)> {
        let mut cursor = search_start.max(USER_MMAP_MIN);
        if cursor >= search_end {
            return None;
        }

        // Skip any VMA that starts before `cursor` but extends into `[cursor, search_end)`.
        if let Some((_, prev)) = self.mappings.range(..cursor).next_back() {
            if prev.end > cursor {
                cursor = prev.end;
            }
        }
        if cursor >= search_end {
            return None;
        }

        for (_, vma) in self.mappings.range(cursor..search_end) {
            let candidate_end = cursor.checked_add(len)?;
            if candidate_end <= vma.start {
                return Some((cursor, candidate_end));
            }
            if vma.end > cursor {
                cursor = vma.end;
            }
            if cursor >= search_end {
                return None;
            }
        }

        let candidate_end = cursor.checked_add(len)?;
        if candidate_end <= search_end {
            Some((cursor, candidate_end))
        } else {
            None
        }
    }

    /// Returns the first mapping that has pages in `start..end`.
    fn first_overlapping(&self, start: u64, end: u64) -> Option<&VmMapping> {
        self.overlapping(start, end).next()
    }

    /// Returns the mappings that have pages in `start..end`, in order. An empty range has none,
    /// also in the middle of a mapping.
    fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = &VmMapping> {
        let before = self.mappings.range(..start).next_back();
        let before = before.filter(|(_, vma)| start < end && vma.overlaps(start, end));
        let first = before.map_or(start, |(&key, _)| key);
        let mappings = self.mappings.range(first..end.max(first));
        mappings.map(|(_, vma)| vma)
    }

    fn lookup_mapped_page(&self, va: u64) -> Option<(u64, ProtFlags)> {
        let vma = self.find(va)?;
        if !vma.is_mapped() {
            return None;
        }
        match vma.page_slot(va)? {
            PageSlot::DemandZero => None,
            PageSlot::Present { frame, cow } => {
                Some((frame.gpa(), effective_pte_prot(vma.prot, cow)))
            }
        }
    }

    fn collect_mapped_pages_in_range(
        &self,
        start: u64,
        end: u64,
    ) -> Result<Vec<SavedPageState>, Errno> {
        let mut saved = Vec::new();
        for vma in self.overlapping(start, end) {
            if !vma.is_mapped() {
                continue;
            }
            let sub_start = vma.start.max(start);
            let sub_end = vma.end.min(end);
            let count =
                usize::try_from((sub_end - sub_start) / PAGE_SIZE).map_err(|_| Errno::ENOMEM)?;
            let present = vma.present_pages_in(sub_start, sub_end);
            saved.try_reserve(present).map_err(|_| Errno::ENOMEM)?;
            let first_idx = ((sub_start - vma.start) / PAGE_SIZE) as usize;
            for i in 0..count {
                let va = sub_start + (i as u64) * PAGE_SIZE;
                if let Some(&PageSlot::Present { frame, cow }) = vma.pages.get(first_idx + i) {
                    let old_eff = effective_pte_prot(vma.prot, cow);
                    saved.push(SavedPageState {
                        va,
                        old_gpa: frame.gpa(),
                        old_eff_prot: old_eff,
                        new_eff_prot: ProtFlags::NONE,
                    });
                }
            }
        }
        Ok(saved)
    }

    fn build_mmap_rollback_ops(&self, start: u64, applied: usize) -> Result<Vec<MmuOp>, Errno> {
        let mut ops = Vec::new();
        ops.try_reserve_exact(applied).map_err(|_| Errno::ENOMEM)?;
        for i in 0..applied {
            let va = start + (i as u64) * PAGE_SIZE;
            if let Some((old_gpa, old_prot)) = self.lookup_mapped_page(va) {
                ops.push(MmuOp::map(va, old_gpa, old_prot));
            } else {
                ops.push(MmuOp::unmap(va));
            }
        }
        Ok(ops)
    }

    fn restore_saved_pages<S: VmSpaceOps>(
        &self,
        space: &mut S,
        asid: u16,
        saved: &[SavedPageState],
    ) -> (usize, Result<(), FrameError>) {
        let mut ops = Vec::new();
        if ops.try_reserve_exact(saved.len()).is_err() {
            return (0, Err(FrameError::NoMemory));
        }
        for entry in saved {
            ops.push(MmuOp::map(entry.va, entry.old_gpa, entry.old_eff_prot));
        }
        run_map_batch_resumable(space, asid, &ops)
    }

    fn remove_range_metadata_and_scrub<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        start: u64,
        end: u64,
    ) -> Result<(), Errno> {
        self.clear_rwx_range(start, end);
        let mut first_err = Ok(());
        let mut next = start;
        while let Some(vma) = self.first_overlapping(next, end) {
            let (key, vma_end) = (vma.start, vma.end);
            let (cut_start, cut_end) = (key.max(start), vma_end.min(end));
            next = cut_end;
            let advanced = vma.file_backing.map(|b| b.checked_advance(cut_end - key));
            if cut_end < vma_end && advanced == Some(None) {
                first_err = first_err.and(Err(Errno::EOVERFLOW));
                continue;
            }
            let Some(mut vma) = self.mappings.remove(&key) else {
                continue;
            };
            let (first, last) = (vma.pages_before(cut_start), vma.pages_before(cut_end));
            if !vma.is_sparse() {
                let res = release_and_scrub_slots(space, alloc, &vma.pages[first..last]);
                first_err = first_err.and(res);
            }
            let old_shared = vma.shared_anon.as_ref().map(SharedAnonBacking::detached);

            if cut_start > key {
                if cut_end < vma_end {
                    let behind = vma.split_off(cut_end, self.heap);
                    self.mappings.insert(cut_end, behind);
                }
                vma.truncate(cut_start, self.heap);
                self.mappings.insert(key, vma);
            } else if cut_end < vma_end {
                vma.drop_front(cut_end, self.heap);
                self.mappings.insert(cut_end, vma);
            } else if let Some(shared) = vma.shared_anon {
                shared.remove_slice();
            }

            if let Some(shared) = old_shared {
                let obj_start = shared.obj_start_page + first as u64;
                let obj_end = shared.obj_start_page + last as u64;
                let res = shared.scrub_all_uncovered(obj_start, obj_end, space, alloc);
                first_err = first_err.and(res);
            }
        }
        first_err
    }

    pub(crate) fn verify_covered(&self, start: u64, end: u64) -> Result<(), Errno> {
        let mut cursor = start;
        for vma in self.overlapping(start, end) {
            if vma.start > cursor {
                return Err(Errno::ENOMEM);
            }
            cursor = vma.end.min(end);
            if cursor >= end {
                return Ok(());
            }
        }
        Err(Errno::ENOMEM)
    }

    fn collect_mprotect_ops(
        &self,
        start: u64,
        end: u64,
        new_prot: ProtFlags,
        ops: &mut Vec<MmuOp>,
        saved: &mut Vec<SavedPageState>,
    ) -> Result<(), Errno> {
        for vma in self.overlapping(start, end) {
            if vma.prot == new_prot || vma.is_sparse() {
                continue;
            }
            let sub_start = vma.start.max(start);
            let sub_end = vma.end.min(end);
            let count =
                usize::try_from((sub_end - sub_start) / PAGE_SIZE).map_err(|_| Errno::ENOMEM)?;
            let present = vma.present_pages_in(sub_start, sub_end);
            ops.try_reserve(present).map_err(|_| Errno::ENOMEM)?;
            saved.try_reserve(present).map_err(|_| Errno::ENOMEM)?;

            let first_idx = ((sub_start - vma.start) / PAGE_SIZE) as usize;
            for i in 0..count {
                let va = sub_start + (i as u64) * PAGE_SIZE;
                let Some(&slot) = vma.pages.get(first_idx + i) else {
                    return Err(Errno::ENOMEM);
                };
                let PageSlot::Present { frame, cow } = slot else {
                    // DemandZero slots have no installed PTE yet; metadata update alone suffices.
                    continue;
                };
                let old_eff = effective_pte_prot(vma.prot, cow);
                let new_eff = effective_pte_prot(new_prot, cow);
                if old_eff == new_eff {
                    // CoW pages stay write-protected across READ <-> READ|WRITE transitions.
                    continue;
                }
                let op = if old_eff == ProtFlags::NONE {
                    MmuOp::map(va, frame.gpa(), new_eff)
                } else if new_eff == ProtFlags::NONE {
                    MmuOp::unmap(va)
                } else {
                    MmuOp::protect(va, frame.gpa(), new_eff)
                };
                ops.push(op);
                saved.push(SavedPageState {
                    va,
                    old_gpa: frame.gpa(),
                    old_eff_prot: old_eff,
                    new_eff_prot: new_eff,
                });
            }
        }
        Ok(())
    }

    fn rollback_mprotect_ops<S: VmSpaceOps>(
        &self,
        space: &mut S,
        asid: u16,
        applied: &[SavedPageState],
        _attempted_prot: ProtFlags,
    ) -> (usize, Result<(), FrameError>) {
        let mut ops = Vec::new();
        if ops.try_reserve_exact(applied.len()).is_err() {
            return (0, Err(FrameError::NoMemory));
        }
        for entry in applied {
            let op = if entry.old_eff_prot == ProtFlags::NONE {
                MmuOp::unmap(entry.va)
            } else if entry.new_eff_prot == ProtFlags::NONE {
                MmuOp::map(entry.va, entry.old_gpa, entry.old_eff_prot)
            } else {
                MmuOp::protect(entry.va, entry.old_gpa, entry.old_eff_prot)
            };
            ops.push(op);
        }
        run_map_batch_resumable(space, asid, &ops)
    }

    fn apply_mprotect_metadata(&mut self, start: u64, end: u64, new_prot: ProtFlags) {
        let mut next = start;
        while let Some(vma) = self.first_overlapping(next, end) {
            let (key, vma_end) = (vma.start, vma.end);
            next = vma_end;
            let Some(vma) = self.mappings.get_mut(&key) else {
                continue;
            };
            if vma.prot == new_prot {
                continue;
            }
            let behind = (vma_end > end).then(|| vma.split_off(end, self.heap));
            let middle = (key < start).then(|| vma.split_off(start, self.heap));
            if let Some(mut middle) = middle {
                middle.prot = new_prot;
                self.mappings.insert(start, middle);
            } else {
                vma.prot = new_prot;
            }
            if let Some(behind) = behind {
                self.mappings.insert(end, behind);
            }
        }
        self.coalesce_touching(start, end);
    }

    /// Makes room in the page list of the mapping at `start` for those of the mapping at `next`.
    fn reserve_to_merge(&mut self, start: u64, next: u64) -> Result<(), Errno> {
        let added = self.mappings.get(&next).map_or(0, |vma| vma.pages.len());
        let Some(vma) = self.mappings.get_mut(&start) else {
            return Ok(());
        };
        if vma.pages.capacity() - vma.pages.len() >= added {
            return Ok(());
        }
        let new_capacity = (vma.pages.len() + added).max(2 * vma.pages.capacity());
        let bytes = new_capacity * size_of::<PageSlot>();
        self.heap.check_for_paging(bytes, bytes)?;
        let reserved = vma.pages.try_reserve(added);
        reserved.map_err(|_| Errno::ENOMEM)
    }

    fn coalesce_touching(&mut self, start: u64, end: u64) {
        // Merge any adjacent VMAs whose boundaries touch or lie within `[start, end]`.
        let mut cursor_key = self
            .mappings
            .range(..start)
            .next_back()
            .map(|(&k, _)| k)
            .or_else(|| self.mappings.range(start..=end).next().map(|(&k, _)| k));

        while let Some(cur_start) = cursor_key {
            let Some(cur) = self.mappings.get(&cur_start) else {
                break;
            };
            let cur_end = cur.end;
            let cur_prot = cur.prot;
            let cur_flags = cur.flags;
            let cur_len = cur.len();
            let cur_backing = cur.file_backing;
            let cur_place = &cur.file_place;
            let cur_sparse = cur.is_sparse();
            let cur_shared_anon = cur.shared_anon.as_ref();

            let can_merge = self.mappings.get(&cur_end).is_some_and(|next| {
                let backing_ok = match (cur_backing, next.file_backing) {
                    (None, None) => true,
                    (Some(left), Some(right)) => left.is_contiguous_with(cur_len, right),
                    _ => false,
                };
                let shared_anon_ok = match (cur_shared_anon, next.shared_anon.as_ref()) {
                    (None, None) => true,
                    (Some(left), Some(right)) => {
                        left.is_contiguous_with(cur_len / PAGE_SIZE, right)
                    }
                    _ => false,
                };
                next.start == cur_end
                    && next.prot == cur_prot
                    && next.file_place == *cur_place
                    && next.flags == cur_flags
                    && next.is_sparse() == cur_sparse
                    && shared_anon_ok
                    && backing_ok
            });

            // Two mappings do as well as one if there is no heap to merge them.
            if can_merge && self.reserve_to_merge(cur_start, cur_end).is_ok() {
                if let (Some(mut cur_vma), Some(next_vma)) = (
                    self.mappings.remove(&cur_start),
                    self.mappings.remove(&cur_end),
                ) {
                    let left_pages = cur_vma.len() / PAGE_SIZE;
                    let right_pages = next_vma.len() / PAGE_SIZE;
                    if let (Some(left_s), Some(right_s)) =
                        (cur_vma.shared_anon.as_ref(), next_vma.shared_anon.as_ref())
                    {
                        left_s.merge_with_right(left_pages, right_s, right_pages);
                    }
                    cur_vma.end = next_vma.end;
                    if !cur_sparse {
                        cur_vma.pages.extend(next_vma.pages);
                    }
                    self.mappings.insert(cur_start, cur_vma);
                    continue;
                }
            }

            if cur_end > end {
                break;
            }
            cursor_key = self.mappings.range(cur_end..=end).next().map(|(&k, _)| k);
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec::Vec;

    use frame_api::{VerifiedFrame, VmSpaceOps};
    use frame_mock::{MockConfig, MockFrame, MockUserSpace};
    use hv_abi::{HvStatus, MmuOp, MmuProgress, UserExitInfo, UserRegs};

    use super::*;

    const ASID: u16 = 1;
    const RW: ProtFlags = ProtFlags::READ.union(ProtFlags::WRITE);
    const RX: ProtFlags = ProtFlags::READ.union(ProtFlags::EXEC);
    const ANON_PRIV: MmapFlags = MmapFlags::PRIVATE.union(MmapFlags::ANONYMOUS);

    /// Wrapper around [`MockUserSpace`] that records call sizes and can inject mid-batch errors
    /// or cap batch progress below 64 to exercise `MmuProgress` resume loops.
    struct SpyVmSpace {
        inner: MockUserSpace,
        max_batch_step: usize,
        max_unmap_pages: u64,
        batch_call_lens: Vec<usize>,
        unmap_call_lens: Vec<u64>,
        fail_batch_at_call: Option<(usize, usize, HvStatus)>,
        batch_calls: usize,
    }

    impl SpyVmSpace {
        fn new(ram_bytes: u64, pt_quota_frames: u32) -> Self {
            let frame = MockFrame::new(MockConfig {
                user_untyped_len: ram_bytes,
                pt_quota_frames,
                ..MockConfig::default()
            });
            let (base, len) = frame.user_space().untyped_ram_range();
            Self {
                inner: MockUserSpace::new(base, len as usize, pt_quota_frames),
                max_batch_step: MMU_WORK_BUDGET as usize,
                max_unmap_pages: MMU_WORK_BUDGET as u64,
                batch_call_lens: Vec::new(),
                unmap_call_lens: Vec::new(),
                fail_batch_at_call: None,
                batch_calls: 0,
            }
        }
    }

    impl VmSpaceOps for SpyVmSpace {
        fn untyped_ram_range(&self) -> (u64, u64) {
            self.inner.untyped_ram_range()
        }

        fn map_untyped(
            &mut self,
            asid: u16,
            vaddr: u64,
            gpa: u64,
            prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            self.inner.map_untyped(asid, vaddr, gpa, prot)
        }

        fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
            assert!(
                ops.len() <= MMU_WORK_BUDGET as usize,
                "caller must stage <= 64 ops per map_batch call"
            );
            self.batch_call_lens.push(ops.len());
            let call_idx = self.batch_calls;
            self.batch_calls += 1;

            if let Some((target_call, prefix_done, status)) = self.fail_batch_at_call {
                if call_idx == target_call {
                    let applied = prefix_done.min(ops.len());
                    let p = if applied > 0 {
                        self.inner.map_batch(asid, &ops[..applied])?
                    } else {
                        MmuProgress {
                            done: 0,
                            status: HvStatus::Ok.as_u32(),
                            resume_vaddr: 0,
                        }
                    };
                    if p.status_code() != Ok(HvStatus::Ok) {
                        return Ok(p);
                    }
                    return Ok(MmuProgress {
                        done: p.done,
                        status: status.as_u32(),
                        resume_vaddr: 0,
                    });
                }
            }

            let step = ops.len().min(self.max_batch_step);
            self.inner.map_batch(asid, &ops[..step])
        }

        fn unmap(&mut self, asid: u16, vaddr: u64, len: u64) -> Result<MmuProgress, FrameError> {
            self.unmap_call_lens.push(len);
            let step_len = len.min(self.max_unmap_pages * PAGE_SIZE);
            self.inner.unmap(asid, vaddr, step_len)
        }

        fn protect(
            &mut self,
            asid: u16,
            vaddr: u64,
            gpa: u64,
            prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            self.inner.protect(asid, vaddr, gpa, prot)
        }

        fn run_user(&mut self, asid: u16, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
            self.inner.run_user(asid, regs)
        }

        fn copy_from_user(
            &self,
            asid: u16,
            user_vaddr: u64,
            dst: &mut [u8],
        ) -> Result<(), FrameError> {
            self.inner.copy_from_user(asid, user_vaddr, dst)
        }

        fn copy_to_user(
            &mut self,
            asid: u16,
            user_vaddr: u64,
            src: &[u8],
        ) -> Result<(), FrameError> {
            self.inner.copy_to_user(asid, user_vaddr, src)
        }

        fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
            self.inner.read_untyped(gpa, dst)
        }

        fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
            self.inner.write_untyped(gpa, src)
        }

        fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
            self.inner.zero_untyped_page(gpa)
        }

        fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError> {
            self.inner.copy_untyped_page(src_gpa, dst_gpa)
        }
    }

    fn setup() -> (MockFrame, FrameAllocator, VmMapSet) {
        let frame = MockFrame::default();
        let alloc = FrameAllocator::from_vm_space(frame.user_space()).unwrap();
        let vmas = VmMapSet::new();
        (frame, alloc, vmas)
    }

    fn verify_all_pages_allocated(alloc: &FrameAllocator, vmas: &VmMapSet) {
        assert_eq!(alloc.used_pages(), vmas.allocated_pages());
        for vma in vmas.iter() {
            for &slot in &vma.pages {
                if let PageSlot::Present { frame, .. } = slot {
                    assert_eq!(alloc.ref_count(frame.gpa()), Ok(1));
                }
            }
        }
    }

    #[test]
    fn mmap_anon_rw_ro_rx_hint_and_validation() {
        let (mut frame, mut alloc, mut vmas) = setup();
        let vm = frame.user_space_mut();

        // RW mapping with automatic unhinted placement.
        let rw_addr = vmas
            .mmap(vm, &mut alloc, ASID, 0, 2 * PAGE_SIZE + 17, RW, ANON_PRIV)
            .unwrap();
        assert_eq!(rw_addr, DEFAULT_MMAP_BASE);
        let vma = vmas.find(rw_addr).unwrap();
        assert_eq!(vma.len(), 3 * PAGE_SIZE);
        assert_eq!(vma.prot, RW);
        vm.copy_to_user(ASID, rw_addr, b"hello").unwrap();
        let mut buf = [0u8; 5];
        vm.copy_from_user(ASID, rw_addr, &mut buf).unwrap();
        assert_eq!(&buf, b"hello");

        // RO mapping is readable and rejects writes.
        let ro_addr = vmas
            .mmap(
                vm,
                &mut alloc,
                ASID,
                0,
                PAGE_SIZE,
                ProtFlags::READ,
                ANON_PRIV,
            )
            .unwrap();
        assert_eq!(ro_addr, DEFAULT_MMAP_BASE + 3 * PAGE_SIZE);
        vm.copy_from_user(ASID, ro_addr, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 5]);
        assert_eq!(vm.copy_to_user(ASID, ro_addr, b"x"), Err(FrameError::Fault));

        // RX mapping with explicit free hint.
        let rx_hint = 0x5000_0000;
        let rx_addr = vmas
            .mmap(vm, &mut alloc, ASID, rx_hint, PAGE_SIZE, RX, ANON_PRIV)
            .unwrap();
        assert_eq!(rx_addr, rx_hint);
        assert_eq!(vmas.find(rx_addr).unwrap().prot, RX);
        assert_eq!(vm.copy_to_user(ASID, rx_addr, b"x"), Err(FrameError::Fault));

        // Validation rejections leave state untouched.
        assert_eq!(
            vmas.mmap(vm, &mut alloc, 0, 0, PAGE_SIZE, RW, ANON_PRIV),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            vmas.mmap(vm, &mut alloc, ASID, 0, 0, RW, ANON_PRIV),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            vmas.mmap(vm, &mut alloc, ASID, 0, u64::MAX, RW, ANON_PRIV),
            Err(Errno::ENOMEM)
        );
        assert_eq!(
            vmas.mmap(vm, &mut alloc, ASID, 0, USER_VA_LIMIT, RW, ANON_PRIV),
            Err(Errno::ENOMEM)
        );
        assert!(vmas
            .mmap(
                vm,
                &mut alloc,
                ASID,
                0,
                PAGE_SIZE,
                RW,
                MmapFlags::SHARED | MmapFlags::ANONYMOUS
            )
            .is_ok());
        assert_eq!(
            vmas.mmap(
                vm,
                &mut alloc,
                ASID,
                0,
                PAGE_SIZE,
                RW,
                MmapFlags::SHARED | MmapFlags::PRIVATE | MmapFlags::ANONYMOUS
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            vmas.mmap(vm, &mut alloc, ASID, 0, PAGE_SIZE, RW, MmapFlags::PRIVATE),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            vmas.mmap(
                vm,
                &mut alloc,
                ASID,
                0x2000_0001,
                PAGE_SIZE,
                RW,
                ANON_PRIV | MmapFlags::FIXED
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            vmas.mmap(
                vm,
                &mut alloc,
                ASID,
                0x1000,
                PAGE_SIZE,
                RW,
                ANON_PRIV | MmapFlags::FIXED
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            vmas.mmap(
                vm,
                &mut alloc,
                ASID,
                USER_VA_LIMIT - PAGE_SIZE,
                2 * PAGE_SIZE,
                RW,
                ANON_PRIV | MmapFlags::FIXED
            ),
            Err(Errno::ENOMEM)
        );

        verify_all_pages_allocated(&alloc, &vmas);
    }

    #[test]
    fn mmap_fixed_noreplace_and_overlap_splitting() {
        let (mut frame, mut alloc, mut vmas) = setup();
        let vm = frame.user_space_mut();
        let base = 0x2000_0000;

        let addr = vmas
            .mmap(
                vm,
                &mut alloc,
                ASID,
                base,
                5 * PAGE_SIZE,
                RW,
                ANON_PRIV | MmapFlags::FIXED,
            )
            .unwrap();
        assert_eq!(addr, base);
        for i in 0..5u64 {
            vm.copy_to_user(ASID, base + i * PAGE_SIZE, &[i as u8 + 1])
                .unwrap();
        }
        let old_mid_gpa = vmas
            .find(base + 2 * PAGE_SIZE)
            .unwrap()
            .page_frame(base + 2 * PAGE_SIZE)
            .unwrap()
            .gpa();

        // MAP_FIXED_NOREPLACE rejects overlap with EEXIST without mutating anything.
        assert_eq!(
            vmas.mmap(
                vm,
                &mut alloc,
                ASID,
                base + PAGE_SIZE,
                2 * PAGE_SIZE,
                ProtFlags::READ,
                ANON_PRIV | MmapFlags::FIXED_NOREPLACE,
            ),
            Err(Errno::EEXIST)
        );
        assert_eq!(vmas.len(), 1);
        assert_eq!(alloc.used_pages(), 5);

        // MAP_FIXED over the middle splits [0..5) into [0..2) RW, [2..3) RO, [3..5) RW.
        let mid = base + 2 * PAGE_SIZE;
        vmas.mmap(
            vm,
            &mut alloc,
            ASID,
            mid,
            PAGE_SIZE,
            ProtFlags::READ,
            ANON_PRIV | MmapFlags::FIXED,
        )
        .unwrap();
        assert_eq!(vmas.len(), 3);
        assert_eq!(vmas.find(mid).unwrap().prot, ProtFlags::READ);
        let new_mid_gpa = vmas.find(mid).unwrap().page_frame(mid).unwrap().gpa();
        assert_ne!(new_mid_gpa, old_mid_gpa);
        // Replaced frame must be freed and zero-scrubbed.
        assert_eq!(alloc.ref_count(old_mid_gpa), Ok(0));
        let mut scrubbed = [0xFFu8; 4];
        vm.read_untyped(old_mid_gpa, &mut scrubbed).unwrap();
        assert_eq!(scrubbed, [0u8; 4]);

        // New middle page is zeroed while flanking pages keep their data.
        let mut b = [0xFFu8; 1];
        vm.copy_from_user(ASID, mid, &mut b).unwrap();
        assert_eq!(b, [0]);
        vm.copy_from_user(ASID, base, &mut b).unwrap();
        assert_eq!(b, [1]);
        vm.copy_from_user(ASID, base + 4 * PAGE_SIZE, &mut b)
            .unwrap();
        assert_eq!(b, [5]);

        // MAP_FIXED with PROT_NONE unmaps the overlapped region while retaining its frame.
        let none_va = base + PAGE_SIZE;
        vmas.mmap(
            vm,
            &mut alloc,
            ASID,
            none_va,
            PAGE_SIZE,
            ProtFlags::NONE,
            ANON_PRIV | MmapFlags::FIXED,
        )
        .unwrap();
        assert_eq!(
            vm.copy_from_user(ASID, none_va, &mut b),
            Err(FrameError::Fault)
        );
        assert_eq!(vmas.find(none_va).unwrap().prot, ProtFlags::NONE);
        verify_all_pages_allocated(&alloc, &vmas);
    }

    #[test]
    fn munmap_handles_full_head_tail_middle_split_and_multi_vma() {
        let (mut frame, mut alloc, mut vmas) = setup();
        let vm = frame.user_space_mut();
        let base = 0x3000_0000;

        vmas.mmap(
            vm,
            &mut alloc,
            ASID,
            base,
            6 * PAGE_SIZE,
            RW,
            ANON_PRIV | MmapFlags::FIXED,
        )
        .unwrap();
        let gpas: Vec<u64> = (0..6u64)
            .map(|i| {
                vmas.find(base + i * PAGE_SIZE)
                    .unwrap()
                    .page_frame(base + i * PAGE_SIZE)
                    .unwrap()
                    .gpa()
            })
            .collect();

        // Bump refcount on page 2 to verify shared frame stays alive after munmap.
        assert_eq!(alloc.inc_ref(gpas[2]), Ok(2));

        // Middle split: unmap pages [2..4).
        vmas.munmap(vm, &mut alloc, ASID, base + 2 * PAGE_SIZE, 2 * PAGE_SIZE)
            .unwrap();
        assert_eq!(vmas.len(), 2);
        assert_eq!(alloc.ref_count(gpas[2]), Ok(1)); // shared frame retained
        assert_eq!(alloc.ref_count(gpas[3]), Ok(0)); // exclusive frame freed

        // Head trim: unmap page 0.
        vmas.munmap(vm, &mut alloc, ASID, base, PAGE_SIZE).unwrap();
        assert_eq!(alloc.ref_count(gpas[0]), Ok(0));
        assert!(vmas.find(base).is_none());
        assert!(vmas.find(base + PAGE_SIZE).is_some());

        // Tail trim: unmap page 5.
        vmas.munmap(vm, &mut alloc, ASID, base + 5 * PAGE_SIZE, PAGE_SIZE)
            .unwrap();
        assert_eq!(alloc.ref_count(gpas[5]), Ok(0));
        assert!(vmas.find(base + 5 * PAGE_SIZE).is_none());
        assert!(vmas.find(base + 4 * PAGE_SIZE).is_some());

        // Multi-VMA spanning munmap removes both remaining VMAs ([1..2) and [4..5)) plus the hole.
        vmas.munmap(vm, &mut alloc, ASID, base, 6 * PAGE_SIZE)
            .unwrap();
        assert!(vmas.is_empty());
        assert_eq!(alloc.ref_count(gpas[1]), Ok(0));
        assert_eq!(alloc.ref_count(gpas[4]), Ok(0));
        // Only the externally referenced gpas[2] remains allocated.
        assert_eq!(alloc.used_pages(), 1);
        assert_eq!(alloc.dec_ref(gpas[2]), Ok(true));
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.pt_frames_used(), 0);

        // Unaligned / zero-length / out-of-range rejections.
        assert_eq!(
            vmas.munmap(vm, &mut alloc, ASID, base + 1, PAGE_SIZE),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            vmas.munmap(vm, &mut alloc, ASID, base, 0),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            vmas.munmap(
                vm,
                &mut alloc,
                ASID,
                USER_VA_LIMIT - PAGE_SIZE,
                2 * PAGE_SIZE
            ),
            Err(Errno::EINVAL)
        );
        // Unmapped valid range is a no-op.
        assert_eq!(vmas.munmap(vm, &mut alloc, ASID, base, PAGE_SIZE), Ok(()));
    }

    /// A mapping that is cut again and again must not leave long page lists behind.
    #[test]
    fn page_lists_stay_short_when_mappings_are_cut() {
        const PAGES: u64 = 1024;
        let (mut frame, mut alloc, mut vmas) = setup();
        let space = frame.user_space_mut();
        let base = USER_MMAP_MIN + 0x10_0000;
        let fixed = ANON_PRIV.union(MmapFlags::FIXED);
        let len = PAGES * PAGE_SIZE;
        let slots = |vmas: &VmMapSet| -> [usize; 2] {
            let lists = || vmas.mappings.values().map(|vma| &vma.pages);
            [
                lists().map(Vec::len).sum(),
                lists().map(Vec::capacity).sum(),
            ]
        };
        // From the start, from the end, and in the middle of what is left.
        let orders: [&dyn Fn(u64) -> u64; 3] =
            [&|i| i, &|i| PAGES - 1 - i, &|i| (2 * i + 1) * PAGES / 64];
        for order in orders {
            vmas.mmap(space, &mut alloc, ASID, base, len, RW, fixed)
                .unwrap();
            for i in 0..32 {
                let prot = [ProtFlags::READ, ProtFlags::NONE][i as usize % 2];
                let va = base + order(i) * PAGE_SIZE;
                vmas.mprotect(space, ASID, va, PAGE_SIZE, prot).unwrap();
            }
            let [used, all] = slots(&vmas);
            assert_eq!(used, PAGES as usize);
            assert!(all <= 2 * used, "{all}");
            // Only the first page stays.
            let rest = [base + PAGE_SIZE, len - PAGE_SIZE];
            vmas.munmap(space, &mut alloc, ASID, rest[0], rest[1])
                .unwrap();
            assert_eq!(slots(&vmas), [1, 1]);
            vmas.munmap(space, &mut alloc, ASID, base, PAGE_SIZE)
                .unwrap();
        }
    }

    /// `slots_to_cut` counts on this.
    #[test]
    fn a_cut_copies_the_shorter_part_of_the_page_list() {
        for pages in [7, 8] {
            for cut in 1..pages {
                let (mut frame, mut alloc, mut vmas) = setup();
                let space = frame.user_space_mut();
                let base = USER_MMAP_MIN + 0x10_0000;
                let fixed = ANON_PRIV.union(MmapFlags::FIXED);
                let len = pages * PAGE_SIZE;
                vmas.mmap(space, &mut alloc, ASID, base, len, RW, fixed)
                    .unwrap();
                let at = base + cut * PAGE_SIZE;
                let copied = vmas.slots_to_cut(at - 1, at) as u64;
                assert_eq!(copied, cut.min(pages - cut));
                let first = vmas.mappings.get_mut(&base).unwrap();
                let list = first.pages.as_ptr();
                let second = first.split_off(at, HeapRoom::UNLIMITED);
                let parts = [&first.pages, &second.pages];
                assert_eq!(parts.map(|part| part.len() as u64), [cut, pages - cut]);
                // A list that keeps its place was not copied, unless it was shortened.
                let larger = parts[usize::from(cut < pages - cut)];
                let is_short = larger.len() * 2 <= pages as usize;
                assert!(larger.as_ptr() == list || is_short, "{pages}, {cut}");
            }
        }
    }

    #[test]
    fn both_parts_of_a_cut_mapping_keep_their_pages() {
        let (mut frame, mut alloc, mut vmas) = setup();
        let space = frame.user_space_mut();
        let base = USER_MMAP_MIN + 0x10_0000;
        let fixed = ANON_PRIV.union(MmapFlags::FIXED);
        for cut in 1..8 {
            for hole in [0, 1] {
                let len = 8 * PAGE_SIZE;
                vmas.mmap(space, &mut alloc, ASID, base, len, RW, fixed)
                    .unwrap();
                let at = base + cut * PAGE_SIZE;
                let frames: Vec<_> = (0..8)
                    .map(|i| {
                        vmas.find(base + i * PAGE_SIZE)
                            .unwrap()
                            .page_slot(base + i * PAGE_SIZE)
                    })
                    .collect();
                if hole == 1 {
                    vmas.munmap(space, &mut alloc, ASID, at, PAGE_SIZE).unwrap();
                } else {
                    vmas.mprotect(space, ASID, at, PAGE_SIZE, RX).unwrap();
                }
                for (i, slot) in (0..8).zip(frames) {
                    let va = base + i * PAGE_SIZE;
                    let found = vmas.find(va).map(|vma| vma.page_slot(va));
                    let expected = (hole == 0 || i != cut).then_some(slot);
                    assert_eq!(found, expected, "cut {cut}, hole {hole}, page {i}");
                }
                vmas.munmap(space, &mut alloc, ASID, base, len).unwrap();
            }
        }
    }

    #[test]
    fn mprotect_splits_coalesces_handles_prot_none_and_rejects_unmapped() {
        let (mut frame, mut alloc, mut vmas) = setup();
        let vm = frame.user_space_mut();
        let base = 0x2400_0000;

        vmas.mmap(
            vm,
            &mut alloc,
            ASID,
            base,
            4 * PAGE_SIZE,
            RW,
            ANON_PRIV | MmapFlags::FIXED,
        )
        .unwrap();
        vm.copy_to_user(ASID, base + PAGE_SIZE, b"keep").unwrap();

        // Middle partial update RW -> RO splits into 3 VMAs.
        vmas.mprotect(vm, ASID, base + PAGE_SIZE, 2 * PAGE_SIZE, ProtFlags::READ)
            .unwrap();
        assert_eq!(vmas.len(), 3);
        assert_eq!(
            vm.copy_to_user(ASID, base + PAGE_SIZE, b"nope"),
            Err(FrameError::Fault)
        );
        let mut buf = [0u8; 4];
        vm.copy_from_user(ASID, base + PAGE_SIZE, &mut buf).unwrap();
        assert_eq!(&buf, b"keep");

        // Transition RO -> PROT_NONE unmaps PTEs while keeping backing frames alive.
        vmas.mprotect(vm, ASID, base + PAGE_SIZE, 2 * PAGE_SIZE, ProtFlags::NONE)
            .unwrap();
        assert_eq!(
            vm.copy_from_user(ASID, base + PAGE_SIZE, &mut buf),
            Err(FrameError::Fault)
        );
        assert_eq!(alloc.used_pages(), 4);

        // Transition PROT_NONE -> RW remaps the retained frames with preserved contents and coalesces!
        vmas.mprotect(vm, ASID, base + PAGE_SIZE, 2 * PAGE_SIZE, RW)
            .unwrap();
        assert_eq!(vmas.len(), 1);
        vm.copy_from_user(ASID, base + PAGE_SIZE, &mut buf).unwrap();
        assert_eq!(&buf, b"keep");
        vm.copy_to_user(ASID, base + PAGE_SIZE, b"okay").unwrap();

        // Unmapped hole or tail returns ENOMEM per Linux spec without mutating metadata.
        assert_eq!(
            vmas.mprotect(
                vm,
                ASID,
                base + 3 * PAGE_SIZE,
                2 * PAGE_SIZE,
                ProtFlags::READ
            ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(
            vmas.mprotect(vm, ASID, base - PAGE_SIZE, 2 * PAGE_SIZE, ProtFlags::READ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(vmas.find(base + 3 * PAGE_SIZE).unwrap().prot, RW);
        // Zero-length aligned mprotect is a no-op.
        assert_eq!(vmas.mprotect(vm, ASID, base, 0, ProtFlags::READ), Ok(()));
        // Unaligned addr is rejected.
        assert_eq!(
            vmas.mprotect(vm, ASID, base + 8, PAGE_SIZE, ProtFlags::READ),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn brk_query_grow_shrink_and_collision_refusal() {
        let (mut frame, mut alloc, mut vmas) = setup();
        let vm = frame.user_space_mut();
        let brk_base = 0x0100_0000;
        vmas.set_brk_base(brk_base).unwrap();

        // brk(0) queries current break without allocating.
        assert_eq!(vmas.brk(vm, &mut alloc, ASID, 0), Ok(brk_base));
        assert_eq!(alloc.used_pages(), 0);

        // Grow within first page allocates exactly one page.
        assert_eq!(
            vmas.brk(vm, &mut alloc, ASID, brk_base + 128),
            Ok(brk_base + 128)
        );
        assert_eq!(alloc.used_pages(), 1);
        vm.copy_to_user(ASID, brk_base, b"heap").unwrap();

        // Further growth within the same page allocates zero extra pages.
        assert_eq!(
            vmas.brk(vm, &mut alloc, ASID, brk_base + 2048),
            Ok(brk_base + 2048)
        );
        assert_eq!(alloc.used_pages(), 1);

        // Grow across multiple pages.
        let grown = brk_base + 3 * PAGE_SIZE + 64;
        assert_eq!(vmas.brk(vm, &mut alloc, ASID, grown), Ok(grown));
        assert_eq!(alloc.used_pages(), 4);
        assert_eq!(vmas.len(), 1); // coalesced into one VMA

        // Place a blocking VMA ahead of the heap and verify collision leaves brk unchanged.
        let blocker = brk_base + 6 * PAGE_SIZE;
        vmas.mmap(
            vm,
            &mut alloc,
            ASID,
            blocker,
            PAGE_SIZE,
            RW,
            ANON_PRIV | MmapFlags::FIXED,
        )
        .unwrap();
        assert_eq!(
            vmas.brk(vm, &mut alloc, ASID, blocker + PAGE_SIZE),
            Ok(grown)
        );
        assert_eq!(vmas.brk_current(), grown);

        // Refuse growth below base or >= USER_VA_LIMIT.
        assert_eq!(vmas.brk(vm, &mut alloc, ASID, brk_base - 1), Ok(grown));
        assert_eq!(vmas.brk(vm, &mut alloc, ASID, USER_VA_LIMIT), Ok(grown));

        // Shrink tail frees the dropped pages while preserving lower heap data.
        let shrunk = brk_base + PAGE_SIZE;
        assert_eq!(vmas.brk(vm, &mut alloc, ASID, shrunk), Ok(shrunk));
        assert_eq!(alloc.used_pages(), 2); // 1 heap page + 1 blocker page
        let mut buf = [0u8; 4];
        vm.copy_from_user(ASID, brk_base, &mut buf).unwrap();
        assert_eq!(&buf, b"heap");
        assert_eq!(
            vm.copy_from_user(ASID, brk_base + 2 * PAGE_SIZE, &mut buf),
            Err(FrameError::Fault)
        );
        verify_all_pages_allocated(&alloc, &vmas);
    }

    #[test]
    fn multi_batch_mmu_progress_resume_over_64_pages() {
        let mut vm = SpyVmSpace::new(4 * 1024 * 1024, 256);
        // Force partial progress within each batch so both chunking and `done` resume execute.
        vm.max_batch_step = 30;
        vm.max_unmap_pages = 25;
        let mut alloc = FrameAllocator::from_vm_space(&vm).unwrap();
        let mut vmas = VmMapSet::new();

        let num_pages = 150u64;
        let len = num_pages * PAGE_SIZE;
        let addr = vmas
            .mmap(&mut vm, &mut alloc, ASID, 0, len, RW, ANON_PRIV)
            .unwrap();
        assert!(vm.batch_call_lens.len() >= 5);
        assert!(vm
            .batch_call_lens
            .iter()
            .all(|&n| n <= MMU_WORK_BUDGET as usize));
        assert_eq!(alloc.used_pages(), num_pages as usize);

        // Spot-check pages across batch boundaries.
        for idx in [0u64, 29, 30, 63, 64, 149] {
            let va = addr + idx * PAGE_SIZE;
            vm.copy_to_user(ASID, va, &[idx as u8]).unwrap();
        }

        // Multi-batch mprotect RW -> RO -> PROT_NONE -> RW.
        vm.batch_call_lens.clear();
        vmas.mprotect(&mut vm, ASID, addr, len, ProtFlags::READ)
            .unwrap();
        assert!(vm.batch_call_lens.len() >= 5);
        assert_eq!(
            vm.copy_to_user(ASID, addr + 149 * PAGE_SIZE, &[0xFF]),
            Err(FrameError::Fault)
        );

        vmas.mprotect(&mut vm, ASID, addr, len, ProtFlags::NONE)
            .unwrap();
        let mut b = [0u8; 1];
        assert_eq!(
            vm.copy_from_user(ASID, addr + 64 * PAGE_SIZE, &mut b),
            Err(FrameError::Fault)
        );
        vmas.mprotect(&mut vm, ASID, addr, len, RW).unwrap();
        vm.copy_from_user(ASID, addr + 64 * PAGE_SIZE, &mut b)
            .unwrap();
        assert_eq!(b, [64]);

        // Multi-batch munmap resumes from `resume_vaddr`.
        vm.unmap_call_lens.clear();
        vmas.munmap(&mut vm, &mut alloc, ASID, addr, len).unwrap();
        assert!(vm.unmap_call_lens.len() >= 6);
        assert!(vmas.is_empty());
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.inner.pt_frames_used(), 0);
    }

    #[test]
    fn quota_exhaustion_rolls_back_mmap_map_fixed_mprotect_and_brk() {
        // 1. Fresh mmap spanning two 2 MiB PD buckets with quota=4:
        //    first bucket allocates PML4+PDPT+PD+PT (4 frames), second bucket needs 1 more PT -> Enomem.
        let mut frame = MockFrame::with_pt_quota(4);
        let mut alloc = FrameAllocator::from_vm_space(frame.user_space()).unwrap();
        let mut vmas = VmMapSet::new();
        let vm = frame.user_space_mut();
        let boundary = 0x4020_0000 - 2 * PAGE_SIZE; // crosses a 2 MiB boundary

        assert_eq!(
            vmas.mmap(
                vm,
                &mut alloc,
                ASID,
                boundary,
                4 * PAGE_SIZE,
                RW,
                ANON_PRIV | MmapFlags::FIXED
            ),
            Err(Errno::ENOMEM)
        );
        assert!(vmas.is_empty());
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.pt_frames_used(), 0);

        // 2. Existing mapping + MAP_FIXED spanning into a new PT bucket that hits quota:
        //    old mapping must remain intact with original data and zero leaked frames.
        vmas.mmap(
            vm,
            &mut alloc,
            ASID,
            boundary,
            2 * PAGE_SIZE,
            RW,
            ANON_PRIV | MmapFlags::FIXED,
        )
        .unwrap();
        assert_eq!(vm.pt_frames_used(), 4);
        vm.copy_to_user(ASID, boundary, b"orig").unwrap();
        let orig_gpa = vmas
            .find(boundary)
            .unwrap()
            .page_frame(boundary)
            .unwrap()
            .gpa();

        assert_eq!(
            vmas.mmap(
                vm,
                &mut alloc,
                ASID,
                boundary,
                4 * PAGE_SIZE,
                ProtFlags::READ,
                ANON_PRIV | MmapFlags::FIXED
            ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(vmas.len(), 1);
        assert_eq!(vmas.find(boundary).unwrap().len(), 2 * PAGE_SIZE);
        assert_eq!(vmas.find(boundary).unwrap().prot, RW);
        assert_eq!(
            vmas.find(boundary)
                .unwrap()
                .page_frame(boundary)
                .unwrap()
                .gpa(),
            orig_gpa
        );
        let mut buf = [0u8; 4];
        vm.copy_from_user(ASID, boundary, &mut buf).unwrap();
        assert_eq!(&buf, b"orig");
        assert_eq!(alloc.used_pages(), 2);
        assert_eq!(vm.pt_frames_used(), 4);

        // 3. brk growth hitting quota exhaustion rolls back cleanly leaving brk unchanged.
        let brk_base = boundary + 2 * PAGE_SIZE; // starts right at the unallocatable 2 MiB boundary
        vmas.set_brk_base(brk_base).unwrap();
        assert_eq!(
            vmas.brk(vm, &mut alloc, ASID, brk_base + 2 * PAGE_SIZE),
            Err(Errno::ENOMEM)
        );
        assert_eq!(vmas.brk_current(), brk_base);
        assert_eq!(alloc.used_pages(), 2);
        assert_eq!(vm.pt_frames_used(), 4);

        // 4. mprotect partial batch failure rolls back already-applied protections cleanly.
        let mut spy = SpyVmSpace::new(2 * 1024 * 1024, 64);
        let mut s_alloc = FrameAllocator::from_vm_space(&spy).unwrap();
        let mut s_vmas = VmMapSet::new();
        let addr = s_vmas
            .mmap(
                &mut spy,
                &mut s_alloc,
                ASID,
                0,
                10 * PAGE_SIZE,
                RW,
                ANON_PRIV,
            )
            .unwrap();
        spy.batch_calls = 0;
        spy.fail_batch_at_call = Some((0, 4, HvStatus::Enomem));
        assert_eq!(
            s_vmas.mprotect(&mut spy, ASID, addr, 10 * PAGE_SIZE, ProtFlags::READ),
            Err(Errno::ENOMEM)
        );
        spy.fail_batch_at_call = None;
        assert_eq!(s_vmas.find(addr).unwrap().prot, RW);
        // Every page must still be writable after rollback.
        for i in 0..10u64 {
            spy.copy_to_user(ASID, addr + i * PAGE_SIZE, &[0x42])
                .unwrap();
        }
        verify_all_pages_allocated(&s_alloc, &s_vmas);

        // 5. Lazy PROT_NONE reservation uses 0 frames/PT frames; promoting via mprotect stays lazy
        //    and hitting real PT quota exhaustion on first fault rolls back cleanly.
        let mut none_frame = MockFrame::with_pt_quota(3);
        let mut none_alloc = FrameAllocator::from_vm_space(none_frame.user_space()).unwrap();
        let mut none_vmas = VmMapSet::new();
        let none_vm = none_frame.user_space_mut();
        none_vmas
            .mmap(
                none_vm,
                &mut none_alloc,
                ASID,
                boundary,
                4 * PAGE_SIZE,
                ProtFlags::NONE,
                ANON_PRIV | MmapFlags::FIXED,
            )
            .unwrap();
        assert_eq!(none_vm.pt_frames_used(), 0);
        assert_eq!(none_alloc.used_pages(), 0);
        assert!(none_vmas.find(boundary).unwrap().is_sparse());
        assert_eq!(
            none_vmas.mprotect(none_vm, ASID, boundary, 4 * PAGE_SIZE, RW),
            Ok(())
        );
        assert_eq!(none_vmas.find(boundary).unwrap().prot, RW);
        assert_eq!(none_vm.pt_frames_used(), 0);
        assert_eq!(none_alloc.used_pages(), 0);
        assert_eq!(
            none_vmas.handle_page_fault(
                none_vm,
                &mut none_alloc,
                ASID,
                boundary,
                crate::page_fault::PF_ERR_USER | crate::page_fault::PF_ERR_WRITE,
            ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(none_alloc.used_pages(), 0);
        let mut none_buf = [0u8; 1];
        assert_eq!(
            none_vm.copy_from_user(ASID, boundary, &mut none_buf),
            Err(FrameError::Fault)
        );

        // 6. FrameAllocator OOM during mmap leaves state untouched.
        let mut tiny_frame = MockFrame::new(MockConfig {
            user_untyped_len: 3 * PAGE_SIZE,
            ..MockConfig::default()
        });
        let mut tiny_alloc = FrameAllocator::from_vm_space(tiny_frame.user_space()).unwrap();
        let mut tiny_vmas = VmMapSet::new();
        assert_eq!(
            tiny_vmas.mmap(
                tiny_frame.user_space_mut(),
                &mut tiny_alloc,
                ASID,
                0,
                4 * PAGE_SIZE,
                RW,
                ANON_PRIV
            ),
            Err(Errno::ENOMEM)
        );
        assert!(tiny_vmas.is_empty());
        assert_eq!(tiny_alloc.used_pages(), 0);
        assert_eq!(tiny_frame.user_space().pt_frames_used(), 0);
    }

    #[test]
    fn mmap_hint_fallback_wrap_around_and_non_progress_guard() {
        let (mut frame, mut alloc, mut vmas) = setup();
        let vm = frame.user_space_mut();
        let base = DEFAULT_MMAP_BASE;

        vmas.mmap(
            vm,
            &mut alloc,
            ASID,
            base,
            2 * PAGE_SIZE,
            RW,
            ANON_PRIV | MmapFlags::FIXED,
        )
        .unwrap();
        // Conflicting non-fixed hint falls back cleanly to the first free range after the conflict.
        let next = vmas
            .mmap(vm, &mut alloc, ASID, base, PAGE_SIZE, RW, ANON_PRIV)
            .unwrap();
        assert_eq!(next, base + 2 * PAGE_SIZE);

        // MAP_FIXED | MAP_FIXED_NOREPLACE respects NOREPLACE and returns EEXIST on overlap.
        assert_eq!(
            vmas.mmap(
                vm,
                &mut alloc,
                ASID,
                base,
                PAGE_SIZE,
                RW,
                ANON_PRIV | MmapFlags::FIXED | MmapFlags::FIXED_NOREPLACE,
            ),
            Err(Errno::EEXIST)
        );

        // When `[DEFAULT_MMAP_BASE, USER_VA_LIMIT)` is fully occupied, unhinted mmap wraps down to
        // `USER_MMAP_MIN`.
        let mut wrap_vmas = VmMapSet::new();
        wrap_vmas.mappings.insert(
            DEFAULT_MMAP_BASE,
            VmMapping {
                start: DEFAULT_MMAP_BASE,
                end: USER_VA_LIMIT,
                prot: ProtFlags::NONE,
                flags: ANON_PRIV,
                file_backing: None,
                file_place: None,
                shared_anon: None,
                pages: Vec::new(),
            },
        );
        let wrapped = wrap_vmas
            .mmap(vm, &mut alloc, ASID, 0, PAGE_SIZE, RW, ANON_PRIV)
            .unwrap();
        assert_eq!(wrapped, USER_MMAP_MIN);
        wrap_vmas.mappings.remove(&DEFAULT_MMAP_BASE);
        assert_eq!(
            alloc.used_pages(),
            vmas.total_pages() + wrap_vmas.total_pages()
        );
        assert_eq!(wrap_vmas.find(USER_MMAP_MIN).unwrap().len(), PAGE_SIZE);

        // Guard against a broken frame returning Ok with zero progress.
        struct StallingVm {
            inner: MockUserSpace,
        }
        impl VmSpaceOps for StallingVm {
            fn untyped_ram_range(&self) -> (u64, u64) {
                self.inner.untyped_ram_range()
            }
            fn map_untyped(
                &mut self,
                asid: u16,
                vaddr: u64,
                gpa: u64,
                prot: ProtFlags,
            ) -> Result<MmuProgress, FrameError> {
                self.inner.map_untyped(asid, vaddr, gpa, prot)
            }
            fn map_batch(&mut self, _asid: u16, _ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
                Ok(MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                })
            }
            fn unmap(
                &mut self,
                _asid: u16,
                vaddr: u64,
                _len: u64,
            ) -> Result<MmuProgress, FrameError> {
                Ok(MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: vaddr,
                })
            }
            fn protect(
                &mut self,
                asid: u16,
                vaddr: u64,
                gpa: u64,
                prot: ProtFlags,
            ) -> Result<MmuProgress, FrameError> {
                self.inner.protect(asid, vaddr, gpa, prot)
            }
            fn run_user(
                &mut self,
                asid: u16,
                regs: &mut UserRegs,
            ) -> Result<UserExitInfo, FrameError> {
                self.inner.run_user(asid, regs)
            }
            fn copy_from_user(&self, asid: u16, va: u64, dst: &mut [u8]) -> Result<(), FrameError> {
                self.inner.copy_from_user(asid, va, dst)
            }
            fn copy_to_user(&mut self, asid: u16, va: u64, src: &[u8]) -> Result<(), FrameError> {
                self.inner.copy_to_user(asid, va, src)
            }
            fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
                self.inner.read_untyped(gpa, dst)
            }
            fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
                self.inner.write_untyped(gpa, src)
            }
            fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
                self.inner.zero_untyped_page(gpa)
            }
            fn copy_untyped_page(&mut self, src: u64, dst: u64) -> Result<(), FrameError> {
                self.inner.copy_untyped_page(src, dst)
            }
        }
        let (ram_base, ram_len) = vm.untyped_ram_range();
        let mut stall = StallingVm {
            inner: MockUserSpace::new(ram_base, ram_len as usize, 16),
        };
        assert_eq!(
            run_map_batch_resumable(&mut stall, ASID, &[MmuOp::unmap(USER_MMAP_MIN)]),
            (0, Err(FrameError::InvalidState))
        );
        assert_eq!(
            run_unmap_resumable(&mut stall, ASID, USER_MMAP_MIN, PAGE_SIZE),
            (USER_MMAP_MIN, Err(FrameError::InvalidState))
        );

        // Unaligned `resume_vaddr` must be rejected (Ok) or ignored (non-Ok) so cursors stay aligned.
        struct UnalignedUnmapVm {
            status: HvStatus,
        }
        impl VmSpaceOps for UnalignedUnmapVm {
            fn untyped_ram_range(&self) -> (u64, u64) {
                (0, 0)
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
            fn unmap(
                &mut self,
                _asid: u16,
                vaddr: u64,
                _len: u64,
            ) -> Result<MmuProgress, FrameError> {
                Ok(MmuProgress {
                    done: 0,
                    status: self.status.as_u32(),
                    resume_vaddr: vaddr + 128,
                })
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
                _va: u64,
                _dst: &mut [u8],
            ) -> Result<(), FrameError> {
                Err(FrameError::InvalidState)
            }
            fn copy_to_user(
                &mut self,
                _asid: u16,
                _va: u64,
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
                Err(FrameError::InvalidState)
            }
            fn copy_untyped_page(&mut self, _src: u64, _dst: u64) -> Result<(), FrameError> {
                Err(FrameError::InvalidState)
            }
        }
        assert_eq!(
            run_unmap_resumable(
                &mut UnalignedUnmapVm {
                    status: HvStatus::Ok
                },
                ASID,
                USER_MMAP_MIN,
                2 * PAGE_SIZE
            ),
            (USER_MMAP_MIN, Err(FrameError::InvalidState))
        );
        assert_eq!(
            run_unmap_resumable(
                &mut UnalignedUnmapVm {
                    status: HvStatus::Enomem
                },
                ASID,
                USER_MMAP_MIN,
                2 * PAGE_SIZE
            ),
            (USER_MMAP_MIN, Err(FrameError::NoMemory))
        );

        // `find_free_range` must return `None` without panicking when `prev.end > search_end`.
        let mut span_vmas = VmMapSet::new();
        span_vmas.mappings.insert(
            USER_MMAP_MIN,
            VmMapping {
                start: USER_MMAP_MIN,
                end: DEFAULT_MMAP_BASE + 4 * PAGE_SIZE,
                prot: ProtFlags::NONE,
                flags: ANON_PRIV,
                file_backing: None,
                file_place: None,
                shared_anon: None,
                pages: Vec::new(),
            },
        );
        assert_eq!(
            span_vmas.find_free_range(USER_MMAP_MIN + PAGE_SIZE, DEFAULT_MMAP_BASE, PAGE_SIZE),
            None
        );
    }

    #[test]
    fn shared_anon_fork_materialization_rolls_back_on_dst_batch_enomem() {
        use std::cell::Cell;
        struct EnomemAfterOneDstMap {
            inner: MockUserSpace,
            dst_asid: u16,
            dst_maps_seen: Cell<usize>,
        }
        impl VmSpaceOps for EnomemAfterOneDstMap {
            fn untyped_ram_range(&self) -> (u64, u64) {
                self.inner.untyped_ram_range()
            }
            fn map_untyped(
                &mut self,
                asid: u16,
                vaddr: u64,
                gpa: u64,
                prot: ProtFlags,
            ) -> Result<MmuProgress, FrameError> {
                self.inner.map_untyped(asid, vaddr, gpa, prot)
            }
            fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
                if asid == self.dst_asid {
                    let seen = self.dst_maps_seen.get();
                    if seen == 0 && !ops.is_empty() {
                        let _ = self.inner.map_batch(asid, &ops[..1])?;
                        self.dst_maps_seen.set(1);
                        return Ok(MmuProgress {
                            done: 1,
                            resume_vaddr: ops[0].vaddr + PAGE_SIZE,
                            status: HvStatus::Enomem as u32,
                        });
                    }
                    return Ok(MmuProgress {
                        done: 0,
                        resume_vaddr: 0,
                        status: HvStatus::Enomem as u32,
                    });
                }
                self.inner.map_batch(asid, ops)
            }
            fn unmap(
                &mut self,
                asid: u16,
                vaddr: u64,
                len: u64,
            ) -> Result<MmuProgress, FrameError> {
                self.inner.unmap(asid, vaddr, len)
            }
            fn protect(
                &mut self,
                asid: u16,
                vaddr: u64,
                len: u64,
                prot: ProtFlags,
            ) -> Result<MmuProgress, FrameError> {
                self.inner.protect(asid, vaddr, len, prot)
            }
            fn run_user(
                &mut self,
                asid: u16,
                regs: &mut UserRegs,
            ) -> Result<UserExitInfo, FrameError> {
                self.inner.run_user(asid, regs)
            }
            fn copy_from_user(&self, asid: u16, va: u64, dst: &mut [u8]) -> Result<(), FrameError> {
                self.inner.copy_from_user(asid, va, dst)
            }
            fn copy_to_user(&mut self, asid: u16, va: u64, src: &[u8]) -> Result<(), FrameError> {
                self.inner.copy_to_user(asid, va, src)
            }
            fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
                self.inner.read_untyped(gpa, dst)
            }
            fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
                self.inner.write_untyped(gpa, src)
            }
            fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
                self.inner.zero_untyped_page(gpa)
            }
            fn copy_untyped_page(&mut self, src: u64, dst: u64) -> Result<(), FrameError> {
                self.inner.copy_untyped_page(src, dst)
            }
        }

        let (base, len) = (0x2000_0000u64, 64 * PAGE_SIZE);
        let mut alloc = FrameAllocator::new(base, len).unwrap();
        let mut space = EnomemAfterOneDstMap {
            inner: MockUserSpace::new(base, len as usize, 64),
            dst_asid: 2,
            dst_maps_seen: Cell::new(0),
        };
        let mut parent = VmMapSet::new();
        let shared_anon =
            MmapFlags::from_bits(MmapFlags::SHARED.bits() | MmapFlags::ANONYMOUS.bits()).unwrap();
        let addr = parent
            .mmap(
                &mut space,
                &mut alloc,
                ASID,
                0,
                2 * PAGE_SIZE,
                ProtFlags::NONE,
                shared_anon,
            )
            .unwrap();
        parent
            .mprotect(
                &mut space,
                ASID,
                addr,
                2 * PAGE_SIZE,
                ProtFlags::from_bits(ProtFlags::READ.bits() | ProtFlags::WRITE.bits()).unwrap(),
            )
            .unwrap();
        // Fault only page 0 before fork.
        assert!(matches!(
            parent
                .handle_page_fault(&mut space, &mut alloc, ASID, addr, 0x6)
                .unwrap(),
            crate::PageFaultOutcome::DemandZero { .. }
        ));
        let free_before = alloc.free_pages();
        let p0_before = parent.mappings.get(&addr).unwrap().pages[0];
        assert!(matches!(p0_before, PageSlot::Present { .. }));
        assert!(matches!(
            parent.mappings.get(&addr).unwrap().pages[1],
            PageSlot::DemandZero
        ));

        let mut child = VmMapSet::new();
        assert_eq!(
            parent.share_cow_into(&mut space, &mut alloc, ASID, 2, &mut child),
            Err(Errno::ENOMEM)
        );
        assert!(child.is_empty());
        assert_eq!(alloc.free_pages(), free_before);
        let vma = parent.mappings.get(&addr).unwrap();
        assert_eq!(vma.pages[0], p0_before);
        assert!(matches!(vma.pages[1], PageSlot::DemandZero));
        assert_eq!(vma.shared_anon.as_ref().unwrap().slice_count(), 1);
        // Page 1 must remain unmapped in parent after rollback.
        let mut tmp = [0u8; 4];
        assert!(space
            .copy_from_user(ASID, addr + PAGE_SIZE, &mut tmp)
            .is_err());
    }

    #[test]
    fn sparse_shared_anon_fork_shares_backing_in_both_orders() {
        let (base, len) = (0x2000_0000u64, 64 * PAGE_SIZE);
        let mut alloc = FrameAllocator::new(base, len).unwrap();
        let mut space = MockUserSpace::new(base, len as usize, 64);
        let free_start = alloc.free_pages();
        let shared_anon =
            MmapFlags::from_bits(MmapFlags::SHARED.bits() | MmapFlags::ANONYMOUS.bits()).unwrap();
        let rw = ProtFlags::from_bits(ProtFlags::READ.bits() | ProtFlags::WRITE.bits()).unwrap();

        // Order 1: mmap(PROT_NONE, MAP_SHARED_ANON) -> fork() -> mprotect(RW) in both -> child faults & writes 99 -> child exits -> parent faults & reads 99.
        let mut parent = VmMapSet::new();
        let addr = parent
            .mmap(
                &mut space,
                &mut alloc,
                1,
                0,
                PAGE_SIZE,
                ProtFlags::NONE,
                shared_anon,
            )
            .unwrap();
        assert!(parent.mappings.get(&addr).unwrap().is_sparse());
        let mut child = VmMapSet::new();
        parent
            .share_cow_into(&mut space, &mut alloc, 1, 2, &mut child)
            .unwrap();
        assert_eq!(alloc.free_pages(), free_start);
        parent.mprotect(&mut space, 1, addr, PAGE_SIZE, rw).unwrap();
        child.mprotect(&mut space, 2, addr, PAGE_SIZE, rw).unwrap();
        assert!(matches!(
            child
                .handle_page_fault(&mut space, &mut alloc, 2, addr, 0x6)
                .unwrap(),
            crate::PageFaultOutcome::DemandZero { .. }
        ));
        space.copy_to_user(2, addr, &99u32.to_le_bytes()).unwrap();
        // Child exits BEFORE parent faults!
        while !child.teardown_step(&mut space, &mut alloc, 2).unwrap() {}
        assert!(matches!(
            parent
                .handle_page_fault(&mut space, &mut alloc, 1, addr, 0x4)
                .unwrap(),
            crate::PageFaultOutcome::DemandZero { .. }
        ));
        let mut buf = [0u8; 4];
        space.copy_from_user(1, addr, &mut buf).unwrap();
        assert_eq!(u32::from_le_bytes(buf), 99);

        // Order 2: mmap(PROT_NONE, MAP_SHARED_ANON) -> mprotect(RW) -> fork() (0 faults) -> child faults & writes 77 -> parent faults & reads 77.
        let addr2 = parent
            .mmap(
                &mut space,
                &mut alloc,
                1,
                0,
                PAGE_SIZE,
                ProtFlags::NONE,
                shared_anon,
            )
            .unwrap();
        parent
            .mprotect(&mut space, 1, addr2, PAGE_SIZE, rw)
            .unwrap();
        let mut child2 = VmMapSet::new();
        parent
            .share_cow_into(&mut space, &mut alloc, 1, 3, &mut child2)
            .unwrap();
        assert!(matches!(
            child2
                .handle_page_fault(&mut space, &mut alloc, 3, addr2, 0x6)
                .unwrap(),
            crate::PageFaultOutcome::DemandZero { .. }
        ));
        space.copy_to_user(3, addr2, &77u32.to_le_bytes()).unwrap();
        while !child2.teardown_step(&mut space, &mut alloc, 3).unwrap() {}
        assert!(matches!(
            parent
                .handle_page_fault(&mut space, &mut alloc, 1, addr2, 0x4)
                .unwrap(),
            crate::PageFaultOutcome::DemandZero { .. }
        ));
        space.copy_from_user(1, addr2, &mut buf).unwrap();
        assert_eq!(u32::from_le_bytes(buf), 77);

        while !parent.teardown_step(&mut space, &mut alloc, 1).unwrap() {}
        assert_eq!(alloc.free_pages(), free_start);
    }

    #[test]
    fn sparse_shared_anon_map_untyped_zero_progress_rolls_back() {
        struct ZeroProgressMapUntyped {
            inner: MockUserSpace,
        }
        impl VmSpaceOps for ZeroProgressMapUntyped {
            fn untyped_ram_range(&self) -> (u64, u64) {
                self.inner.untyped_ram_range()
            }
            fn map_untyped(
                &mut self,
                _asid: u16,
                vaddr: u64,
                _gpa: u64,
                _prot: ProtFlags,
            ) -> Result<MmuProgress, FrameError> {
                Ok(MmuProgress {
                    done: 0,
                    resume_vaddr: vaddr,
                    status: HvStatus::Enomem as u32,
                })
            }
            fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
                self.inner.map_batch(asid, ops)
            }
            fn unmap(
                &mut self,
                asid: u16,
                vaddr: u64,
                len: u64,
            ) -> Result<MmuProgress, FrameError> {
                self.inner.unmap(asid, vaddr, len)
            }
            fn protect(
                &mut self,
                asid: u16,
                vaddr: u64,
                len: u64,
                prot: ProtFlags,
            ) -> Result<MmuProgress, FrameError> {
                self.inner.protect(asid, vaddr, len, prot)
            }
            fn run_user(
                &mut self,
                asid: u16,
                regs: &mut UserRegs,
            ) -> Result<UserExitInfo, FrameError> {
                self.inner.run_user(asid, regs)
            }
            fn copy_from_user(&self, asid: u16, va: u64, dst: &mut [u8]) -> Result<(), FrameError> {
                self.inner.copy_from_user(asid, va, dst)
            }
            fn copy_to_user(&mut self, asid: u16, va: u64, src: &[u8]) -> Result<(), FrameError> {
                self.inner.copy_to_user(asid, va, src)
            }
            fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
                self.inner.read_untyped(gpa, dst)
            }
            fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
                self.inner.write_untyped(gpa, src)
            }
            fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
                self.inner.zero_untyped_page(gpa)
            }
            fn copy_untyped_page(&mut self, src: u64, dst: u64) -> Result<(), FrameError> {
                self.inner.copy_untyped_page(src, dst)
            }
        }

        let (base, len) = (0x2000_0000u64, 64 * PAGE_SIZE);
        let mut alloc = FrameAllocator::new(base, len).unwrap();
        let mut space = ZeroProgressMapUntyped {
            inner: MockUserSpace::new(base, len as usize, 64),
        };
        let shared_anon =
            MmapFlags::from_bits(MmapFlags::SHARED.bits() | MmapFlags::ANONYMOUS.bits()).unwrap();
        let rw = ProtFlags::from_bits(ProtFlags::READ.bits() | ProtFlags::WRITE.bits()).unwrap();
        let mut parent = VmMapSet::new();
        let addr = parent
            .mmap(
                &mut space,
                &mut alloc,
                ASID,
                0,
                PAGE_SIZE,
                ProtFlags::NONE,
                shared_anon,
            )
            .unwrap();
        parent
            .mprotect(&mut space, ASID, addr, PAGE_SIZE, rw)
            .unwrap();
        let free_before = alloc.free_pages();
        // Lazy fork succeeds in O(1) with zero frame allocation.
        let mut child = VmMapSet::new();
        parent
            .share_cow_into(&mut space, &mut alloc, ASID, 2, &mut child)
            .unwrap();
        assert_eq!(alloc.free_pages(), free_before);
        // Zero-progress on map_untyped during demand fault rolls back cleanly.
        assert_eq!(
            parent.handle_page_fault(&mut space, &mut alloc, ASID, addr, 0x6),
            Err(Errno::ENOMEM)
        );
        assert_eq!(alloc.free_pages(), free_before);
        assert!(matches!(
            parent.mappings.get(&addr).unwrap().pages[0],
            PageSlot::DemandZero
        ));
    }

    #[test]
    fn shared_anon_1gib_prot_none_fork_child_exit_then_parent_fault() {
        let (base, len) = (0x2000_0000u64, 64 * PAGE_SIZE);
        let mut alloc = FrameAllocator::new(base, len).unwrap();
        let mut space = MockUserSpace::new(base, len as usize, 64);
        let free_start = alloc.free_pages();
        let one_gib = 1024u64 * 1024 * 1024;
        let shared_anon =
            MmapFlags::from_bits(MmapFlags::SHARED.bits() | MmapFlags::ANONYMOUS.bits()).unwrap();
        let rw = ProtFlags::from_bits(ProtFlags::READ.bits() | ProtFlags::WRITE.bits()).unwrap();

        let mut parent = VmMapSet::new();
        let addr = parent
            .mmap(
                &mut space,
                &mut alloc,
                1,
                0,
                one_gib,
                ProtFlags::NONE,
                shared_anon,
            )
            .unwrap();
        assert!(parent.mappings.get(&addr).unwrap().is_sparse());
        assert_eq!(alloc.free_pages(), free_start);

        let mut child = VmMapSet::new();
        parent
            .share_cow_into(&mut space, &mut alloc, 1, 2, &mut child)
            .unwrap();
        assert_eq!(alloc.free_pages(), free_start);

        // Promote only the first 4 KiB page in both processes.
        parent.mprotect(&mut space, 1, addr, PAGE_SIZE, rw).unwrap();
        child.mprotect(&mut space, 2, addr, PAGE_SIZE, rw).unwrap();
        assert!(matches!(
            child
                .handle_page_fault(&mut space, &mut alloc, 2, addr, 0x6)
                .unwrap(),
            crate::PageFaultOutcome::DemandZero { .. }
        ));
        space.copy_to_user(2, addr, &77u32.to_le_bytes()).unwrap();

        // Child exits and tears down completely BEFORE parent faults that page.
        while !child.teardown_step(&mut space, &mut alloc, 2).unwrap() {}
        // Shared backing still holds the frame so parent sees 77.
        assert!(matches!(
            parent
                .handle_page_fault(&mut space, &mut alloc, 1, addr, 0x4)
                .unwrap(),
            crate::PageFaultOutcome::DemandZero { .. }
        ));
        let mut buf = [0u8; 4];
        space.copy_from_user(1, addr, &mut buf).unwrap();
        assert_eq!(u32::from_le_bytes(buf), 77);

        // Parent tears down completely: every single frame must be reclaimed.
        while !parent.teardown_step(&mut space, &mut alloc, 1).unwrap() {}
        assert_eq!(alloc.free_pages(), free_start);
    }

    #[test]
    fn shared_anon_coalesce_after_mprotect_preserves_slices_and_frames() {
        let mut frame = MockFrame::default();
        let mut alloc = FrameAllocator::from_vm_space(frame.user_space()).unwrap();
        let free_start = alloc.free_pages();
        let space = frame.user_space_mut();
        let mut vmas = VmMapSet::new();

        let addr = vmas
            .mmap(
                space,
                &mut alloc,
                ASID,
                0,
                3 * PAGE_SIZE,
                RW,
                MmapFlags::SHARED | MmapFlags::ANONYMOUS,
            )
            .unwrap();
        let backing_id = vmas.shared_anon_futex_key(addr).unwrap().0;
        assert_eq!(vmas.len(), 1);
        assert_eq!(
            vmas.find(addr)
                .unwrap()
                .shared_anon
                .as_ref()
                .unwrap()
                .slice_count(),
            1
        );

        // Split into 3 VMAs via mprotect on middle page.
        vmas.mprotect(space, ASID, addr + PAGE_SIZE, PAGE_SIZE, ProtFlags::READ)
            .unwrap();
        assert_eq!(vmas.len(), 3);
        assert_eq!(
            vmas.find(addr)
                .unwrap()
                .shared_anon
                .as_ref()
                .unwrap()
                .slice_count(),
            3
        );
        // Same backing_id across all 3 split VMAs with contiguous obj offsets.
        assert_eq!(
            vmas.shared_anon_futex_key(addr + PAGE_SIZE),
            Some((backing_id, PAGE_SIZE))
        );
        assert_eq!(
            vmas.shared_anon_futex_key(addr + 2 * PAGE_SIZE),
            Some((backing_id, 2 * PAGE_SIZE))
        );

        // Restore middle page to RW -> all 3 coalesce back into 1 VMA and 1 slice!
        vmas.mprotect(space, ASID, addr + PAGE_SIZE, PAGE_SIZE, RW)
            .unwrap();
        assert_eq!(vmas.len(), 1);
        assert_eq!(
            vmas.find(addr)
                .unwrap()
                .shared_anon
                .as_ref()
                .unwrap()
                .slice_count(),
            1
        );

        // Teardown reclaims every frame cleanly.
        while !vmas.teardown_step(space, &mut alloc, ASID).unwrap() {}
        assert_eq!(alloc.free_pages(), free_start);
    }

    #[test]
    fn max_vmas_per_as_enforced_on_mmap_mprotect_and_munmap() {
        let mut frame = MockFrame::default();
        let mut alloc = FrameAllocator::from_vm_space(frame.user_space()).unwrap();
        let space = frame.user_space_mut();
        let mut vmas = VmMapSet::new();

        // Populate MAX_VMAS_PER_AS distinct non-adjacent PROT_NONE VMAs (zero physical frames).
        for i in 0..MAX_VMAS_PER_AS {
            let va = USER_MMAP_MIN + (i as u64) * 2 * PAGE_SIZE;
            vmas.mmap(
                space,
                &mut alloc,
                ASID,
                va,
                PAGE_SIZE,
                ProtFlags::NONE,
                MmapFlags::PRIVATE | MmapFlags::ANONYMOUS | MmapFlags::FIXED,
            )
            .unwrap();
        }
        assert_eq!(vmas.len(), MAX_VMAS_PER_AS);

        // Extra mmap fails with ENOMEM.
        assert_eq!(
            vmas.mmap(
                space,
                &mut alloc,
                ASID,
                0,
                PAGE_SIZE,
                ProtFlags::NONE,
                ANON_PRIV,
            ),
            Err(Errno::ENOMEM)
        );

        // Remove last VMA, replace with a 3-page VMA (count == MAX_VMAS_PER_AS).
        let last_va = USER_MMAP_MIN + ((MAX_VMAS_PER_AS - 1) as u64) * 2 * PAGE_SIZE;
        vmas.munmap(space, &mut alloc, ASID, last_va, PAGE_SIZE)
            .unwrap();
        vmas.mmap(
            space,
            &mut alloc,
            ASID,
            last_va,
            3 * PAGE_SIZE,
            ProtFlags::NONE,
            MmapFlags::PRIVATE | MmapFlags::ANONYMOUS | MmapFlags::FIXED,
        )
        .unwrap();
        assert_eq!(vmas.len(), MAX_VMAS_PER_AS);

        // Splitting via mprotect on middle page (+2 VMAs) fails with ENOMEM.
        assert_eq!(
            vmas.mprotect(space, ASID, last_va + PAGE_SIZE, PAGE_SIZE, ProtFlags::READ),
            Err(Errno::ENOMEM)
        );

        // Splitting via munmap on middle page (+1 VMA) fails with ENOMEM.
        assert_eq!(
            vmas.munmap(space, &mut alloc, ASID, last_va + PAGE_SIZE, PAGE_SIZE),
            Err(Errno::ENOMEM)
        );
        assert_eq!(vmas.len(), MAX_VMAS_PER_AS);
    }
}
