//! Minimal `#![no_std]` single-vCPU bump + coalescing free-list [`GlobalAlloc`]
//! over a bounded page-aligned static `.bss` heap (`ostd-hv`).
//!
//! Designed for the single-vCPU `ASID 0` `agent-kernel` binary so `alloc`
//! collections used by `linux-abi`, `snapfs-core`, and `virtio-guest` operate
//! inside a bounded static memory budget without dynamic kernel paging.
//!
//! # Soundness
//!
//! - All allocations lie strictly within the statically reserved `N`-byte
//!   page-aligned buffer (`self.buf`), with checked arithmetic preventing
//!   overflows past `N`.
//! - An [`AtomicBool`] re-entrancy guard prevents aliasing mutable access to
//!   `self.state` and `self.buf` even if an allocator call occurs re-entrantly
//!   (e.g., from a panic path or concurrent core). Contended `alloc` fails
//!   closed by returning `null_mut()`; contended `dealloc` leaks the block
//!   rather than causing undefined behavior.
//! - Freed blocks are inserted in ascending address order and coalesced with
//!   adjacent free blocks to bound fragmentation across long-running workloads.
//! - Every returned pointer is at least `align_of::<FreeBlock>()`-aligned and
//!   aligned to `layout.align()`.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::mem::{align_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

/// Default static heap size for `agent-kernel` (4 MiB).
///
/// With `agent-kernel.ld` linking at `0x20_0000` (2 MiB), a 4 MiB heap keeps
/// the entire kernel image + `.bss` well inside a 16 MiB `[KERNEL_TYPED_MEM]`
/// region with room for the kernel stack and `BootInfo` / `VcpuSharedState`.
pub const DEFAULT_AGENT_HEAP_SIZE: usize = 4 * 1024 * 1024;

#[repr(C)]
struct FreeBlock {
    size: usize,
    next: *mut FreeBlock,
}

const MIN_BLOCK_SIZE: usize = size_of::<FreeBlock>();
const MIN_BLOCK_ALIGN: usize = align_of::<FreeBlock>();

const _: () = {
    assert!(MIN_BLOCK_SIZE >= 16 || size_of::<usize>() < 8);
    assert!(MIN_BLOCK_ALIGN.is_power_of_two());
};

struct AllocatorState {
    cursor: usize,
    free_head: *mut FreeBlock,
    allocated_bytes: usize,
}

impl AllocatorState {
    const fn new() -> Self {
        Self {
            cursor: 0,
            free_head: ptr::null_mut(),
            allocated_bytes: 0,
        }
    }
}

/// Bounded page-aligned bump + address-ordered coalescing free-list allocator.
///
/// Intended as a `#[global_allocator]` static in bare-metal single-vCPU `ASID 0`
/// guest kernels (such as `agent-kernel`).
#[repr(C, align(4096))]
pub struct BumpFreeListAllocator<const N: usize> {
    buf: UnsafeCell<[u8; N]>,
    state: UnsafeCell<AllocatorState>,
    in_use: AtomicBool,
}

// SAFETY: Access to both `self.buf` (allocator-owned unallocated/free bytes) and
// `self.state` is serialized exclusively by `self.in_use` (`Acquire` on enter,
// `Release` on exit). Returned live allocations are disjoint from each other
// and from the free list / unallocated bump tail.
unsafe impl<const N: usize> Sync for BumpFreeListAllocator<N> {}

impl<const N: usize> Default for BumpFreeListAllocator<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> BumpFreeListAllocator<N> {
    /// Creates an empty allocator backed by an `N`-byte zero-initialized buffer.
    pub const fn new() -> Self {
        Self {
            buf: UnsafeCell::new([0u8; N]),
            state: UnsafeCell::new(AllocatorState::new()),
            in_use: AtomicBool::new(false),
        }
    }

    /// Returns the total static heap capacity in bytes (`N`).
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns the current number of live allocated bytes (rounded up to block granularity),
    /// or `None` if the allocator is currently in use.
    pub fn allocated_bytes(&self) -> Option<usize> {
        let _guard = AllocGuard::try_acquire(&self.in_use)?;
        // SAFETY: Exclusive access is guaranteed by `_guard`.
        let state = unsafe { &*self.state.get() };
        Some(state.allocated_bytes)
    }

    /// Returns the high-water bump offset in bytes, or `None` if the allocator is in use.
    pub fn bump_cursor(&self) -> Option<usize> {
        let _guard = AllocGuard::try_acquire(&self.in_use)?;
        // SAFETY: Exclusive access is guaranteed by `_guard`.
        let state = unsafe { &*self.state.get() };
        Some(state.cursor)
    }

    /// Returns the number of coalesced free-list nodes, or `None` if the allocator is in use.
    pub fn free_list_len(&self) -> Option<usize> {
        let _guard = AllocGuard::try_acquire(&self.in_use)?;
        // SAFETY: Exclusive access is guaranteed by `_guard`.
        let state = unsafe { &*self.state.get() };
        let mut count = 0usize;
        let mut cur = state.free_head;
        while !cur.is_null() {
            count += 1;
            // SAFETY: Every node on `free_head` is a valid, aligned `FreeBlock` inside `self.buf`.
            cur = unsafe { (*cur).next };
        }
        Some(count)
    }

    /// Returns `true` if the free blocks of at least `block` bytes have `total` bytes together.
    ///
    /// `total` alone would not say much: a heap can have a lot of free memory, but only in
    /// small pieces.
    pub fn has_room(&self, block: usize, total: usize) -> bool {
        let Some(_guard) = AllocGuard::try_acquire(&self.in_use) else {
            return false;
        };
        // SAFETY: Exclusive access is guaranteed by `_guard`.
        let state = unsafe { &*self.state.get() };
        let mut found = 0usize;
        let mut add = |size: usize| {
            if size >= block {
                found += size;
            }
            found >= total
        };
        // The end of the heap comes first: as long as it is large, the list need not be read.
        let mut is_enough = add(N - state.cursor);
        let mut cur = state.free_head;
        while !is_enough && !cur.is_null() {
            // SAFETY: Every node on `free_head` is a valid, aligned `FreeBlock` inside `self.buf`.
            let (size, next) = unsafe { ((*cur).size, (*cur).next) };
            is_enough = add(size);
            cur = next;
        }
        is_enough
    }

    /// Inserts `[ptr, ptr + size)` into the address-ordered free list and coalesces
    /// with adjacent preceding/following free blocks.
    ///
    /// # Safety
    ///
    /// - Caller must hold exclusive access to `state` (via `AllocGuard`).
    /// - `ptr` must be `MIN_BLOCK_ALIGN`-aligned, lie within `[buf_base, buf_base + N)`,
    ///   have `size >= MIN_BLOCK_SIZE`, `size % MIN_BLOCK_ALIGN == 0`, and
    ///   `ptr + size <= buf_base + N`.
    /// - `[ptr, ptr + size)` must not overlap any live allocation or existing free node.
    unsafe fn insert_free_block(state: &mut AllocatorState, ptr: *mut u8, size: usize) {
        let new_addr = ptr as usize;
        let Some(new_end) = new_addr.checked_add(size) else {
            return;
        };

        let mut prev: *mut FreeBlock = ptr::null_mut();
        let mut cur = state.free_head;
        while !cur.is_null() && (cur as usize) < new_addr {
            prev = cur;
            // SAFETY: `cur` is a valid node in `state.free_head`.
            cur = unsafe { (*cur).next };
        }

        // Write the new FreeBlock node into the freed memory.
        let new_node = ptr.cast::<FreeBlock>();
        // SAFETY: Caller guarantees alignment, bounds, and exclusivity.
        unsafe {
            new_node.write(FreeBlock { size, next: cur });
        }

        // Coalesce with the following block if contiguous.
        if !cur.is_null() && new_end == cur as usize {
            // SAFETY: `cur` is a valid free node disjoint from `new_node`.
            unsafe {
                let next_size = (*cur).size;
                let next_next = (*cur).next;
                if let Some(merged) = (*new_node).size.checked_add(next_size) {
                    (*new_node).size = merged;
                    (*new_node).next = next_next;
                }
            }
        }

        // Link from `prev` (or `free_head`), coalescing with `prev` if contiguous.
        if prev.is_null() {
            state.free_head = new_node;
        } else {
            // SAFETY: `prev` is a valid free node strictly before `new_node`.
            unsafe {
                let prev_end = (prev as usize).checked_add((*prev).size);
                if prev_end == Some(new_addr) {
                    if let Some(merged) = (*prev).size.checked_add((*new_node).size) {
                        (*prev).size = merged;
                        (*prev).next = (*new_node).next;
                        return;
                    }
                }
                (*prev).next = new_node;
            }
        }
    }
}

struct AllocGuard<'a>(&'a AtomicBool);

impl<'a> AllocGuard<'a> {
    fn try_acquire(flag: &'a AtomicBool) -> Option<Self> {
        if flag.swap(true, Ordering::Acquire) {
            None
        } else {
            Some(Self(flag))
        }
    }
}

impl Drop for AllocGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[inline]
const fn normalized_block_size(size: usize) -> Option<usize> {
    let clamped = if size < MIN_BLOCK_SIZE {
        MIN_BLOCK_SIZE
    } else {
        size
    };
    round_up(clamped, MIN_BLOCK_SIZE)
}

#[inline]
const fn normalized_align(align: usize) -> usize {
    if align < MIN_BLOCK_SIZE {
        MIN_BLOCK_SIZE
    } else {
        align
    }
}

#[inline]
const fn round_up(val: usize, align: usize) -> Option<usize> {
    let mask = align.wrapping_sub(1);
    match val.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

// SAFETY: Implements `GlobalAlloc` over `self.buf` with `AllocGuard` serialization,
// strict alignment/bounds checks, and non-overlapping free-list / bump regions.
unsafe impl<const N: usize> GlobalAlloc for BumpFreeListAllocator<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return ptr::null_mut();
        }
        let align = normalized_align(layout.align());
        if !align.is_power_of_two() {
            return ptr::null_mut();
        }
        let Some(alloc_size) = normalized_block_size(layout.size()) else {
            return ptr::null_mut();
        };

        let Some(_guard) = AllocGuard::try_acquire(&self.in_use) else {
            return ptr::null_mut();
        };
        // SAFETY: Exclusive access is guaranteed by `_guard`.
        let state = unsafe { &mut *self.state.get() };
        let base_ptr = self.buf.get().cast::<u8>();
        let base_addr = base_ptr as usize;

        // 1. First-fit search in the address-ordered coalesced free list.
        let mut prev: *mut FreeBlock = ptr::null_mut();
        let mut cur = state.free_head;
        while !cur.is_null() {
            // SAFETY: `cur` is a valid aligned `FreeBlock` inside `self.buf`.
            let (blk_size, blk_next) = unsafe { ((*cur).size, (*cur).next) };
            let blk_addr = cur as usize;
            let Some(aligned_addr) = round_up(blk_addr, align) else {
                prev = cur;
                cur = blk_next;
                continue;
            };
            let pad = aligned_addr - blk_addr;
            // If there is front alignment padding, it must be large enough to hold a
            // FreeBlock node so we never lose track of those bytes.
            if pad != 0 && pad < MIN_BLOCK_SIZE {
                let Some(next_aligned) = aligned_addr.checked_add(align) else {
                    prev = cur;
                    cur = blk_next;
                    continue;
                };
                let alt_pad = next_aligned - blk_addr;
                if let Some(needed) = alt_pad.checked_add(alloc_size) {
                    if needed <= blk_size {
                        let out_ptr = base_ptr.wrapping_add(next_aligned - base_addr);
                        // Shrink `cur` to cover `[blk_addr, next_aligned)`.
                        // SAFETY: `alt_pad >= MIN_BLOCK_SIZE` and `cur` is exclusively owned.
                        unsafe {
                            (*cur).size = alt_pad;
                        }
                        let tail_size = blk_size - needed;
                        if tail_size >= MIN_BLOCK_SIZE {
                            let tail_ptr = out_ptr.wrapping_add(alloc_size);
                            // SAFETY: Tail lies inside `cur` and is disjoint from the allocation.
                            unsafe {
                                Self::insert_free_block(state, tail_ptr, tail_size);
                            }
                            state.allocated_bytes =
                                state.allocated_bytes.saturating_add(alloc_size);
                        } else {
                            // Fold unusable trailing slack into the allocation bookkeeping.
                            state.allocated_bytes =
                                state.allocated_bytes.saturating_add(alloc_size + tail_size);
                        }
                        return out_ptr;
                    }
                }
                prev = cur;
                cur = blk_next;
                continue;
            }

            if let Some(needed) = pad.checked_add(alloc_size) {
                if needed <= blk_size {
                    let out_ptr = base_ptr.wrapping_add(aligned_addr - base_addr);
                    let tail_size = blk_size - needed;
                    if pad == 0 {
                        // Consume head of `cur`.
                        if tail_size >= MIN_BLOCK_SIZE {
                            let tail_node = out_ptr.wrapping_add(alloc_size).cast::<FreeBlock>();
                            // SAFETY: Tail starts at aligned offset inside `cur`.
                            unsafe {
                                tail_node.write(FreeBlock {
                                    size: tail_size,
                                    next: blk_next,
                                });
                            }
                            if prev.is_null() {
                                state.free_head = tail_node;
                            } else {
                                // SAFETY: `prev` is a valid free node.
                                unsafe {
                                    (*prev).next = tail_node;
                                }
                            }
                            state.allocated_bytes =
                                state.allocated_bytes.saturating_add(alloc_size);
                        } else {
                            if prev.is_null() {
                                state.free_head = blk_next;
                            } else {
                                // SAFETY: `prev` is a valid free node.
                                unsafe {
                                    (*prev).next = blk_next;
                                }
                            }
                            state.allocated_bytes =
                                state.allocated_bytes.saturating_add(alloc_size + tail_size);
                        }
                    } else {
                        // Keep `[blk_addr, aligned_addr)` in `cur`.
                        // SAFETY: `pad >= MIN_BLOCK_SIZE`.
                        unsafe {
                            (*cur).size = pad;
                        }
                        if tail_size >= MIN_BLOCK_SIZE {
                            let tail_ptr = out_ptr.wrapping_add(alloc_size);
                            // SAFETY: Tail lies inside `cur` and is disjoint from the allocation.
                            unsafe {
                                Self::insert_free_block(state, tail_ptr, tail_size);
                            }
                            state.allocated_bytes =
                                state.allocated_bytes.saturating_add(alloc_size);
                        } else {
                            state.allocated_bytes =
                                state.allocated_bytes.saturating_add(alloc_size + tail_size);
                        }
                    }
                    return out_ptr;
                }
            }

            prev = cur;
            cur = blk_next;
        }

        // 2. Bump allocate from the unallocated tail `[state.cursor, N)`.
        let cur_addr = match base_addr.checked_add(state.cursor) {
            Some(a) => a,
            None => return ptr::null_mut(),
        };
        let Some(mut aligned_addr) = round_up(cur_addr, align) else {
            return ptr::null_mut();
        };
        let mut pad = aligned_addr - cur_addr;
        if pad != 0 && pad < MIN_BLOCK_SIZE {
            let Some(next_aligned) = aligned_addr.checked_add(align) else {
                return ptr::null_mut();
            };
            aligned_addr = next_aligned;
            pad = aligned_addr - cur_addr;
        }
        let rel_start = aligned_addr - base_addr;
        let Some(rel_end) = rel_start.checked_add(alloc_size) else {
            return ptr::null_mut();
        };
        if rel_end > N {
            return ptr::null_mut();
        }

        if pad >= MIN_BLOCK_SIZE {
            let pad_ptr = base_ptr.wrapping_add(state.cursor);
            // SAFETY: `[state.cursor, state.cursor + pad)` is unallocated and aligned.
            unsafe {
                Self::insert_free_block(state, pad_ptr, pad);
            }
        }
        state.cursor = rel_end;
        state.allocated_bytes = state.allocated_bytes.saturating_add(alloc_size);
        base_ptr.wrapping_add(rel_start)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            return;
        }
        let Some(alloc_size) = normalized_block_size(layout.size()) else {
            return;
        };
        let Some(_guard) = AllocGuard::try_acquire(&self.in_use) else {
            // Fail safe against re-entrancy by leaking rather than corrupting free list.
            return;
        };
        let base_addr = self.buf.get().cast::<u8>() as usize;
        let addr = ptr as usize;
        if !addr.is_multiple_of(MIN_BLOCK_ALIGN) {
            return;
        }
        let Some(rel) = addr.checked_sub(base_addr) else {
            return;
        };
        let Some(rel_end) = rel.checked_add(alloc_size) else {
            return;
        };
        // SAFETY: Exclusive access is guaranteed by `_guard`.
        let state = unsafe { &mut *self.state.get() };
        if rel_end > state.cursor || rel_end > N {
            return;
        }
        // SAFETY: Caller guarantees `ptr` and `layout` came from a live allocation.
        unsafe {
            Self::insert_free_block(state, ptr, alloc_size);
        }
        state.allocated_bytes = state.allocated_bytes.saturating_sub(alloc_size);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    #[test]
    fn alloc_dealloc_coalesces_and_reuses_memory() {
        let heap = BumpFreeListAllocator::<16_384>::new();
        assert_eq!(heap.capacity(), 16_384);
        assert_eq!(heap.allocated_bytes(), Some(0));
        assert_eq!(heap.free_list_len(), Some(0));

        let l64 = Layout::from_size_align(64, 8).unwrap();
        unsafe {
            let a = heap.alloc(l64);
            let b = heap.alloc(l64);
            let c = heap.alloc(l64);
            assert!(!a.is_null() && !b.is_null() && !c.is_null());
            assert_eq!(heap.allocated_bytes(), Some(192));
            assert_eq!(heap.bump_cursor(), Some(192));

            // Free in middle-first order so final free coalesces all three into one block.
            heap.dealloc(b, l64);
            assert_eq!(heap.free_list_len(), Some(1));
            heap.dealloc(a, l64);
            assert_eq!(heap.free_list_len(), Some(1));
            heap.dealloc(c, l64);
            assert_eq!(heap.free_list_len(), Some(1));
            assert_eq!(heap.allocated_bytes(), Some(0));

            // Re-allocating the merged 192-byte region must reuse the free list without bumping.
            let l192 = Layout::from_size_align(192, 8).unwrap();
            let merged = heap.alloc(l192);
            assert_eq!(merged, a);
            assert_eq!(heap.bump_cursor(), Some(192));
            assert_eq!(heap.free_list_len(), Some(0));
            heap.dealloc(merged, l192);
        }
    }

    #[test]
    fn has_room_counts_only_large_enough_blocks() {
        let heap = BumpFreeListAllocator::<1024>::new();
        assert!(heap.has_room(1024, 1024));
        assert!(!heap.has_room(1025, 1) && !heap.has_room(1, 1025));
        assert!(heap.has_room(2048, 0), "nothing always fits");

        let layout = Layout::from_size_align(128, 8).unwrap();
        // SAFETY: each block is freed once, with the layout it was allocated with.
        unsafe {
            let blocks: Vec<*mut u8> = (0..7).map(|_| heap.alloc(layout)).collect();
            assert!(blocks.iter().all(|block| !block.is_null()));
            // Only the end of the heap is left.
            assert!(heap.has_room(128, 128));
            assert!(!heap.has_room(128, 129) && !heap.has_room(129, 1));

            // Three free blocks that don't touch each other, and the end.
            for i in [0, 2, 4] {
                heap.dealloc(blocks[i], layout);
            }
            assert!(heap.has_room(128, 4 * 128));
            assert!(!heap.has_room(128, 4 * 128 + 1) && !heap.has_room(129, 1));

            // This joins all three, and the end is too small to count with them.
            heap.dealloc(blocks[1], layout);
            heap.dealloc(blocks[3], layout);
            assert!(heap.has_room(5 * 128, 5 * 128));
            assert!(!heap.has_room(129, 5 * 128 + 1));
            assert!(heap.has_room(128, 6 * 128));

            heap.dealloc(blocks[5], layout);
            heap.dealloc(blocks[6], layout);
        }
    }

    #[test]
    fn alignment_and_oom_are_handled_safely() {
        let heap = BumpFreeListAllocator::<8192>::new();
        unsafe {
            // Unaligned tiny alloc followed by 4096-aligned alloc preserves alignment padding.
            let small = Layout::from_size_align(1, 1).unwrap();
            let p1 = heap.alloc(small);
            assert!(!p1.is_null());
            assert_eq!((p1 as usize) % MIN_BLOCK_ALIGN, 0);

            let page = Layout::from_size_align(4096, 4096).unwrap();
            let p_page = heap.alloc(page);
            assert!(!p_page.is_null());
            assert_eq!((p_page as usize) % 4096, 0);

            // Alignment gap before `p_page` was recycled onto the free list.
            assert!(heap.free_list_len().unwrap() >= 1);

            // Request exceeding remaining capacity fails with null_mut().
            let huge = Layout::from_size_align(8192, 8).unwrap();
            assert!(heap.alloc(huge).is_null());

            // Zero-sized allocation returns null_mut() cleanly.
            let zero = Layout::from_size_align(0, 8).unwrap();
            assert!(heap.alloc(zero).is_null());

            // Freeing and reusing aligned chunks succeeds repeatedly.
            heap.dealloc(p_page, page);
            heap.dealloc(p1, small);

            let mut ptrs = Vec::new();
            let l128 = Layout::from_size_align(128, 16).unwrap();
            for _ in 0..16 {
                let p = heap.alloc(l128);
                assert!(!p.is_null());
                assert_eq!((p as usize) % 16, 0);
                ptrs.push(p);
            }
            for p in ptrs {
                heap.dealloc(p, l128);
            }
            assert_eq!(heap.free_list_len(), Some(1));
        }
    }

    #[test]
    fn sub_block_alignment_rounds_cleanly_without_leaking_slack() {
        // Rounding both size and align to MIN_BLOCK_SIZE (16) ensures (24, 8)
        // allocations round to 32 bytes with zero permanent 8-byte slack.
        let heap = BumpFreeListAllocator::<4096>::new();
        let l32 = Layout::from_size_align(32, 8).unwrap();
        let l24 = Layout::from_size_align(24, 8).unwrap();
        unsafe {
            let p = heap.alloc(l32);
            assert!(!p.is_null());
            assert_eq!((p as usize) % MIN_BLOCK_SIZE, 0);
            heap.dealloc(p, l32);
            assert_eq!(heap.free_list_len(), Some(1));

            let q = heap.alloc(l24);
            assert_eq!(q, p);
            assert_eq!(heap.free_list_len(), Some(0));
            assert_eq!(heap.allocated_bytes(), Some(32));
            heap.dealloc(q, l24);
            assert_eq!(heap.allocated_bytes(), Some(0));
            assert_eq!(heap.free_list_len(), Some(1));

            // Repeated (24, 8) pair allocates contiguously, frees, and coalesces completely.
            let r1 = heap.alloc(l24);
            let r2 = heap.alloc(l24);
            assert_eq!(r1, p);
            assert_eq!(r2, r1.add(32));
            assert_eq!(heap.allocated_bytes(), Some(64));
            assert_eq!(heap.bump_cursor(), Some(64));
            heap.dealloc(r1, l24);
            heap.dealloc(r2, l24);
            assert_eq!(heap.allocated_bytes(), Some(0));
            assert_eq!(heap.free_list_len(), Some(1));
        }
    }

    #[test]
    fn reentrant_guard_fails_closed() {
        let heap = BumpFreeListAllocator::<4096>::new();
        let l32 = Layout::from_size_align(32, 8).unwrap();
        let _held = AllocGuard::try_acquire(&heap.in_use).unwrap();
        unsafe {
            assert!(heap.alloc(l32).is_null());
        }
        assert_eq!(heap.allocated_bytes(), None);
        assert_eq!(heap.bump_cursor(), None);
        assert_eq!(heap.free_list_len(), None);
    }

    #[test]
    fn exact_oom_and_invalid_dealloc_boundaries() {
        let heap = BumpFreeListAllocator::<128>::new();
        let l64 = Layout::from_size_align(64, 16).unwrap();
        let l16 = Layout::from_size_align(16, 16).unwrap();
        unsafe {
            let a = heap.alloc(l64);
            let b = heap.alloc(l64);
            assert!(!a.is_null() && !b.is_null());
            assert_eq!(heap.allocated_bytes(), Some(128));
            assert!(heap.alloc(l16).is_null());
            heap.dealloc(core::ptr::null_mut(), l16);
            heap.dealloc(a, Layout::from_size_align(0, 1).unwrap());
            let mut outside = 0u64;
            heap.dealloc((&mut outside as *mut u64).cast::<u8>(), l16);
            assert_eq!(heap.allocated_bytes(), Some(128));
            heap.dealloc(a, l64);
            heap.dealloc(b, l64);
            assert_eq!(heap.allocated_bytes(), Some(0));
            assert_eq!(heap.free_list_len(), Some(1));
            let c = heap.alloc(Layout::from_size_align(128, 16).unwrap());
            assert_eq!(c, a);
        }
    }
}
