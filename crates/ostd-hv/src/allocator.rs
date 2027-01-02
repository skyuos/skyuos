//! The heap of the agent kernel: a [`GlobalAlloc`] over a static buffer.
//!
//! [`KernelHeap`] sorts free blocks by size into lists, and a bitmap shows which lists have
//! blocks. So freeing always takes the same short time however many free blocks there are, and so
//! does allocating, unless the heap is almost full. Then it looks at all blocks that could be
//! large enough before it fails.
//!
//! - The heap consists of granules of 16 bytes. Sizes and alignments are rounded up to them, so
//!   memory between two allocations always has room for a free block.
//! - A free block stores its links and its size in itself. Two bitmaps at the start of the buffer
//!   show where free blocks begin and end. With them, a block that is freed finds the free blocks
//!   next to it and joins them. Allocated blocks need no header.
//! - Blocks in the list of a size can be a bit smaller than that size. An allocation looks only at
//!   the first few blocks there, and then takes one from the next lists, where all are large enough.
//! - Memory that was never used, or whose blocks were all freed again, is above `top`. It is used
//!   only when that finds no free block.
//! - Callers on other vCPUs wait for the lock. Nothing in here allocates while it holds the lock,
//!   because that would wait forever.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

/// Default size of the agent kernel's heap (4 MiB).
///
/// `agent-kernel.ld` links the kernel at 2 MiB. With this heap, its image and `.bss` fit well into
/// 16 MiB of typed memory, with room for the stack, `BootInfo` and `VcpuSharedState`.
pub const DEFAULT_AGENT_HEAP_SIZE: usize = 4 * 1024 * 1024;

/// The unit of sizes and addresses in the heap, in bytes.
const GRANULE: usize = 16;

/// Ends a list. No block starts at granule 0, because the bitmaps are there.
const NONE: u32 = 0;

/// Lists for each power of two, so that blocks in the same list differ by less than 1/16.
const CLASSES: usize = 16;
const CLASS_BITS: u32 = CLASSES.trailing_zeros();
/// Enough for blocks of up to `u32::MAX` granules.
const LEVELS: usize = (u32::BITS - CLASS_BITS + 1) as usize;

/// The list of blocks with `granules` granules: the smallest 16 sizes have one each.
const fn class_of(granules: u32) -> (usize, usize) {
    if granules < CLASSES as u32 {
        return (0, granules as usize);
    }
    let shift = granules.ilog2() - CLASS_BITS;
    let class = (granules >> shift) as usize % CLASSES;
    (shift as usize + 1, class)
}

/// The first list in which every block has at least `granules` granules.
const fn class_that_fits(granules: u32) -> (usize, usize) {
    if granules < CLASSES as u32 {
        return class_of(granules);
    }
    let round_up = (1 << (granules.ilog2() - CLASS_BITS)) - 1;
    class_of(granules.saturating_add(round_up))
}

/// Free lists and counters, in granules from the start of the buffer.
struct State {
    /// Bit `l` is set if `classes[l]` is not 0.
    levels: u32,
    /// Bit `c` of `classes[l]` is set if `heads[l][c]` has a block.
    classes: [u16; LEVELS],
    heads: [[u32; CLASSES]; LEVELS],
    /// Everything from here on is free and in no list. 0 before the first allocation.
    top: u32,
    /// The highest `top` so far.
    peak: u32,
    allocated: u32,
}

/// A heap of `N` bytes, for a `#[global_allocator]` static.
#[repr(C, align(4096))]
pub struct KernelHeap<const N: usize> {
    buf: UnsafeCell<[u8; N]>,
    state: UnsafeCell<State>,
    locked: AtomicBool,
}

// SAFETY: only the holder of the lock uses `state` and the parts of `buf` that are not allocated,
// and allocations don't overlap.
unsafe impl<const N: usize> Sync for KernelHeap<N> {}

impl<const N: usize> Default for KernelHeap<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> KernelHeap<N> {
    const GRANULES: u32 = {
        assert!(N.is_multiple_of(GRANULE) && N / GRANULE <= u32::MAX as usize);
        (N / GRANULE) as u32
    };

    /// Length of each bitmap, in 64-bit words.
    const BITMAP_WORDS: usize = (N / GRANULE).div_ceil(64);

    /// The first granule after the two bitmaps.
    const FIRST: u32 = {
        let first = (2 * Self::BITMAP_WORDS * size_of::<u64>()).div_ceil(GRANULE);
        assert!(first < N / GRANULE, "the heap is too small");
        first as u32
    };

    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: UnsafeCell::new([0; N]),
            state: UnsafeCell::new(State {
                levels: 0,
                classes: [0; LEVELS],
                heads: [[NONE; CLASSES]; LEVELS],
                top: 0,
                peak: 0,
                allocated: 0,
            }),
            locked: AtomicBool::new(false),
        }
    }

    /// Size of the heap in bytes, with its bitmaps.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Bytes in allocations, each rounded up to 16 bytes.
    #[must_use]
    pub fn allocated_bytes(&self) -> usize {
        self.lock().allocated as usize * GRANULE
    }

    /// The most bytes that the heap has needed so far, with its bitmaps and with gaps between
    /// allocations.
    #[must_use]
    pub fn peak_bytes(&self) -> usize {
        self.lock().peak as usize * GRANULE
    }

    /// Returns `true` if the free blocks of at least `block` bytes have `total` bytes together.
    ///
    /// `total` alone would not say much: a heap can have a lot of free memory, but only in
    /// small pieces.
    #[must_use]
    pub fn has_room(&self, block: usize, total: usize) -> bool {
        let heap = self.lock();
        let mut missing = total;
        let mut is_enough = |granules: u32| {
            let size = granules as usize * GRANULE;
            if size >= block {
                missing = missing.saturating_sub(size);
            }
            missing == 0
        };
        // The end of the heap comes first: as long as it is large, no list has to be read.
        if is_enough(Self::GRANULES - heap.top) {
            return true;
        }
        let granules = u32::try_from(block.div_ceil(GRANULE)).unwrap_or(u32::MAX);
        let (level, class) = class_of(granules);
        let lists = &heap.heads.as_flattened()[level * CLASSES + class..];
        for &head in lists.iter().rev() {
            let mut block = head;
            while block != NONE {
                // SAFETY: `block` is in a list.
                let (next, size) = unsafe { (heap.read(block, NEXT), heap.read(block, SIZE)) };
                if is_enough(size) {
                    return true;
                }
                block = next;
            }
        }
        false
    }

    fn lock(&self) -> Locked<'_, N> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        let mut heap = Locked(self);
        heap.top = heap.top.max(Self::FIRST);
        heap
    }
}

/// The heap while its lock is held.
struct Locked<'a, const N: usize>(&'a KernelHeap<N>);

impl<const N: usize> Drop for Locked<'_, N> {
    fn drop(&mut self) {
        self.0.locked.store(false, Ordering::Release);
    }
}

impl<const N: usize> Deref for Locked<'_, N> {
    type Target = State;

    fn deref(&self) -> &State {
        // SAFETY: only the holder of the lock uses `state`, and `self` is borrowed.
        unsafe { &*self.0.state.get() }
    }
}

impl<const N: usize> DerefMut for Locked<'_, N> {
    fn deref_mut(&mut self) -> &mut State {
        // SAFETY: only the holder of the lock uses `state`, and `self` is borrowed mutably.
        unsafe { &mut *self.0.state.get() }
    }
}

const WORDS_PER_GRANULE: usize = GRANULE / size_of::<u32>();

// 32-bit words in the first granule of a free block.
const NEXT: usize = 0;
const PREV: usize = 1;
const SIZE: usize = 2;
/// The size again, in the last granule of a free block. That may be the same granule.
const SIZE_AT_END: usize = 3;

/// How many blocks of the same size class an allocation looks at before it takes a larger one.
const MAX_TRIES: usize = 4;

#[derive(Clone, Copy)]
enum Edge {
    Start = 0,
    End = 1,
}

impl<const N: usize> Locked<'_, N> {
    fn base(&self) -> *mut u8 {
        self.0.buf.get().cast()
    }

    /// Pointer to a word of granule `granule`.
    fn word(&self, granule: u32, word: usize) -> *mut u32 {
        assert!(granule < KernelHeap::<N>::GRANULES && word < WORDS_PER_GRANULE);
        let offset = granule as usize * WORDS_PER_GRANULE + word;
        self.base().cast::<u32>().wrapping_add(offset)
    }

    /// Reads a word of a free block.
    ///
    /// # Safety
    ///
    /// Granule `granule` must belong to a free block.
    unsafe fn read(&self, granule: u32, word: usize) -> u32 {
        // SAFETY: `word` returns an aligned pointer into the buffer, and only the holder of the
        // lock uses free memory.
        unsafe { self.word(granule, word).read() }
    }

    /// Writes a word of a free block.
    ///
    /// # Safety
    ///
    /// Granule `granule` must belong to a free block.
    unsafe fn write(&mut self, granule: u32, word: usize, value: u32) {
        // SAFETY: as in `read`.
        unsafe { self.word(granule, word).write(value) }
    }

    fn bitmap_word(&self, edge: Edge, granule: u32) -> (*mut u64, u64) {
        let index = granule as usize / 64;
        assert!(index < KernelHeap::<N>::BITMAP_WORDS);
        let offset = edge as usize * KernelHeap::<N>::BITMAP_WORDS + index;
        let word = self.base().cast::<u64>().wrapping_add(offset);
        (word, 1 << (granule % 64))
    }

    /// Whether a free block starts or ends with `granule`.
    fn is_edge(&self, edge: Edge, granule: u32) -> bool {
        let (word, bit) = self.bitmap_word(edge, granule);
        // SAFETY: the bitmaps are at the start of the buffer, where no allocation is, and only the
        // holder of the lock uses them.
        unsafe { word.read() & bit != 0 }
    }

    fn set_edge(&mut self, edge: Edge, granule: u32, is_edge: bool) {
        let (word, bit) = self.bitmap_word(edge, granule);
        // SAFETY: as in `is_edge`.
        unsafe {
            let others = word.read() & !bit;
            word.write(if is_edge { others | bit } else { others });
        }
    }

    /// Puts the granules from `start` on into the list for their size.
    ///
    /// # Safety
    ///
    /// The granules must be below `top`, free and in no list, and `size` must not be 0.
    unsafe fn insert(&mut self, start: u32, size: u32) {
        let (level, class) = class_of(size);
        let next = self.heads[level][class];
        // SAFETY: the caller guarantees that the block is free, and `next` is a block in a list.
        unsafe {
            self.write(start, NEXT, next);
            self.write(start, PREV, NONE);
            self.write(start, SIZE, size);
            self.write(start + size - 1, SIZE_AT_END, size);
            if next != NONE {
                self.write(next, PREV, start);
            }
        }
        self.set_edge(Edge::Start, start, true);
        self.set_edge(Edge::End, start + size - 1, true);
        self.heads[level][class] = start;
        self.classes[level] |= 1 << class;
        self.levels |= 1 << level;
    }

    /// Takes the free block at `start` out of its list and returns its size.
    ///
    /// # Safety
    ///
    /// A block in a list must start at `start`.
    unsafe fn remove(&mut self, start: u32) -> u32 {
        // SAFETY: the caller guarantees that this is a free block, and so are its neighbors in the
        // list.
        let (size, next, prev) = unsafe {
            let next = self.read(start, NEXT);
            let prev = self.read(start, PREV);
            if next != NONE {
                self.write(next, PREV, prev);
            }
            if prev != NONE {
                self.write(prev, NEXT, next);
            }
            (self.read(start, SIZE), next, prev)
        };
        self.set_edge(Edge::Start, start, false);
        self.set_edge(Edge::End, start + size - 1, false);
        if prev == NONE {
            let (level, class) = class_of(size);
            self.heads[level][class] = next;
            if next == NONE {
                self.classes[level] &= !(1 << class);
                if self.classes[level] == 0 {
                    self.levels &= !(1 << level);
                }
            }
        }
        size
    }

    /// Frees granules, and joins them with the free memory on both sides.
    ///
    /// # Safety
    ///
    /// The granules must be below `top`, in use by nobody and in no list, and `size` must not be 0.
    unsafe fn free(&mut self, mut start: u32, mut size: u32) {
        if start > KernelHeap::<N>::FIRST && self.is_edge(Edge::End, start - 1) {
            // SAFETY: a free block ends right before `start`, and its last word is its size.
            unsafe {
                start -= self.read(start - 1, SIZE_AT_END);
                size += self.remove(start);
            }
        }
        let end = start + size;
        if end == self.top {
            self.top = start;
            return;
        }
        if self.is_edge(Edge::Start, end) {
            // SAFETY: a free block starts at `end`.
            size += unsafe { self.remove(end) };
        }
        // SAFETY: the caller guarantees that the granules are free, and the blocks joined to them
        // were just removed from their lists. No free block ends at `top`, so this one doesn't.
        unsafe { self.insert(start, size) };
    }

    /// The first granule from `start` on whose address is a multiple of `align`.
    fn align_up(&self, start: u32, align: usize) -> Option<u32> {
        let base = self.base() as usize;
        let addr = base + start as usize * GRANULE;
        let aligned = addr.checked_next_multiple_of(align)?;
        u32::try_from((aligned - base) / GRANULE).ok()
    }

    /// Returns a free block for `size` granules with this alignment, in bytes. It may miss some.
    fn find(&self, size: u32, align: usize) -> Option<u32> {
        // If these blocks were left alone, holes of one size would pile up.
        let (level, class) = class_of(size);
        let same_size = self.heads[level][class];
        if let Some(block) = self.find_in_list(same_size, size, align, MAX_TRIES) {
            return Some(block);
        }
        let align = u32::try_from(align / GRANULE).ok()?;
        let (level, class) = class_that_fits(size.checked_add(align - 1)?);
        let classes = self.classes.get(level)? & (u16::MAX << class);
        if classes != 0 {
            return Some(self.heads[level][classes.trailing_zeros() as usize]);
        }
        let levels = self.levels & u32::MAX.checked_shl(level as u32 + 1).unwrap_or(0);
        let level = levels.trailing_zeros() as usize;
        let classes = self.classes.get(level)?;
        Some(self.heads[level][classes.trailing_zeros() as usize])
    }

    /// Like [`Self::find`], but looks at every block that could be large enough.
    fn find_slowly(&self, size: u32, align: usize) -> Option<u32> {
        let (level, class) = class_of(size);
        let mut lists = self.heads.as_flattened()[level * CLASSES + class..].iter();
        lists.find_map(|&head| self.find_in_list(head, size, align, usize::MAX))
    }

    /// Returns the first block that is large enough, among the first `max_tries` of a list.
    fn find_in_list(&self, head: u32, size: u32, align: usize, max_tries: usize) -> Option<u32> {
        let mut block = head;
        for _ in 0..max_tries {
            if block == NONE {
                break;
            }
            // SAFETY: `block` is in a list.
            let (next, block_size) = unsafe { (self.read(block, NEXT), self.read(block, SIZE)) };
            let end = self
                .align_up(block, align)
                .and_then(|start| start.checked_add(size));
            if end.is_some_and(|end| end <= block + block_size) {
                return Some(block);
            }
            block = next;
        }
        None
    }

    fn allocate(&mut self, size: u32, align: usize) -> Option<u32> {
        let (block, end) = match self.find(size, align) {
            // SAFETY: `find` returns blocks that are in a list.
            Some(block) => (block, block + unsafe { self.remove(block) }),
            None => {
                let start = self.align_up(self.top, align)?;
                let end = start.checked_add(size);
                match end.filter(|&end| end <= KernelHeap::<N>::GRANULES) {
                    Some(end) => {
                        self.peak = self.peak.max(end);
                        (core::mem::replace(&mut self.top, end), end)
                    }
                    None => {
                        let block = self.find_slowly(size, align)?;
                        // SAFETY: as above.
                        (block, block + unsafe { self.remove(block) })
                    }
                }
            }
        };
        let start = self.align_up(block, align)?;
        // SAFETY: nobody uses the rest of the block on either side, and it is in no list.
        unsafe {
            if start > block {
                self.free(block, start - block);
            }
            if start + size < end {
                self.free(start + size, end - (start + size));
            }
        }
        self.allocated += size;
        Some(start)
    }
}

/// Size in granules of an allocation of `bytes` bytes.
const fn granules(bytes: usize) -> Option<u32> {
    let granules = bytes.div_ceil(GRANULE);
    if bytes == 0 || granules > u32::MAX as usize {
        return None;
    }
    Some(granules as u32)
}

// SAFETY: `allocate` returns memory that is in the buffer, aligned and not in use, and nobody gets
// it again before `dealloc`.
unsafe impl<const N: usize> GlobalAlloc for KernelHeap<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(GRANULE);
        granules(layout.size())
            .and_then(|size| self.lock().allocate(size, align))
            .map_or(ptr::null_mut(), |start| {
                let base = self.buf.get().cast::<u8>();
                base.wrapping_add(start as usize * GRANULE)
            })
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let Some(size) = granules(layout.size()) else {
            return;
        };
        let offset = (ptr as usize).wrapping_sub(self.buf.get() as usize);
        debug_assert!(offset < N);
        let mut heap = self.lock();
        heap.allocated -= size;
        // SAFETY: the caller guarantees that `alloc` returned `ptr` for this layout, and that
        // nobody uses it any more.
        unsafe { heap.free((offset / GRANULE) as u32, size) };
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    use super::*;

    impl<const N: usize> KernelHeap<N> {
        /// Checks that lists, bitmaps and block sizes agree, and returns the free blocks.
        fn free_blocks(&self) -> BTreeMap<u32, u32> {
            let heap = self.lock();
            let mut blocks = BTreeMap::new();
            for (list, &head) in heap.heads.as_flattened().iter().enumerate() {
                let (level, class) = (list / CLASSES, list % CLASSES);
                assert_eq!(heap.classes[level] & (1 << class) != 0, head != NONE);
                let (mut prev, mut block) = (NONE, head);
                while block != NONE {
                    let size = unsafe { heap.read(block, SIZE) };
                    assert_eq!(class_of(size), (level, class));
                    assert_eq!(unsafe { heap.read(block, PREV) }, prev);
                    assert_eq!(unsafe { heap.read(block + size - 1, SIZE_AT_END) }, size);
                    blocks.insert(block, size);
                    (prev, block) = (block, unsafe { heap.read(block, NEXT) });
                }
            }
            for level in 0..LEVELS {
                assert_eq!(heap.levels & (1 << level) != 0, heap.classes[level] != 0);
            }
            let starts = (0..Self::GRANULES).filter(|&g| heap.is_edge(Edge::Start, g));
            assert!(starts.eq(blocks.keys().copied()));
            let ends = (0..Self::GRANULES).filter(|&g| heap.is_edge(Edge::End, g));
            assert!(ends.eq(blocks.iter().map(|(start, size)| start + size - 1)));
            // Free blocks touch neither each other nor the unused end of the heap.
            let mut last = 0;
            for (&start, &size) in &blocks {
                assert!(start > last);
                last = start + size;
            }
            assert!(blocks.is_empty() || last < heap.top);
            blocks
        }
    }

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    #[test]
    fn classes_are_ordered_and_rounding_up_finds_large_enough_blocks() {
        let mut sizes: Vec<u32> = (1..5000).chain([u32::MAX]).collect();
        for bit in 12..32 {
            let size = 1u32 << bit;
            sizes.extend([size - 1, size, size + 1, size + size / 2]);
        }
        sizes.sort_unstable();
        let mut last = (0, 0);
        for size in sizes {
            let class = class_of(size);
            assert!(class >= last && class.0 < LEVELS);
            last = class;
            let fits = class_that_fits(size);
            assert!(fits == class || class_of(size - 1) == class);
        }
    }

    #[test]
    fn neighbors_join_in_any_order() {
        let orders = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in orders {
            let heap = KernelHeap::<16_384>::new();
            let l = layout(64, 8);
            unsafe {
                let blocks = [heap.alloc(l), heap.alloc(l), heap.alloc(l)];
                let end = heap.alloc(l);
                assert_eq!(heap.allocated_bytes(), 256);
                for i in order {
                    heap.dealloc(blocks[i], l);
                    heap.free_blocks();
                }
                assert_eq!(heap.free_blocks().values().collect::<Vec<_>>(), [&12]);
                // All of it is usable for a larger allocation.
                assert_eq!(heap.alloc(layout(192, 8)), blocks[0]);
                heap.dealloc(blocks[0], layout(192, 8));
                heap.dealloc(end, l);
            }
            assert_eq!(heap.allocated_bytes(), 0);
            assert!(heap.free_blocks().is_empty());
        }
    }

    #[test]
    fn the_whole_heap_is_usable() {
        let heap = KernelHeap::<8192>::new();
        // The bitmaps need 2 bits for each of the 512 granules.
        let all = layout(8192 - 128, 16);
        unsafe {
            assert!(heap.alloc(layout(8192 - 127, 1)).is_null());
            let p = heap.alloc(all);
            assert!(!p.is_null());
            assert!(heap.alloc(layout(1, 1)).is_null());
            heap.dealloc(p, all);

            let small = layout(16, 16);
            let blocks: Vec<_> = (0..504).map(|_| heap.alloc(small)).collect();
            assert!(blocks.iter().all(|p| !p.is_null()));
            assert!(heap.alloc(small).is_null());
            for p in blocks {
                heap.dealloc(p, small);
            }
            let p = heap.alloc(all);
            assert!(!p.is_null());
            assert!(heap.alloc(layout(0, 1)).is_null());
        }
    }

    #[test]
    fn has_room_counts_only_large_enough_blocks() {
        let heap = KernelHeap::<1024>::new();
        // The bitmaps take 16 bytes.
        assert!(heap.has_room(1008, 1008));
        assert!(!heap.has_room(1009, 1) && !heap.has_room(1, 1009));
        assert!(heap.has_room(2048, 0), "nothing always fits");
        assert!(!heap.has_room(usize::MAX, 1) && !heap.has_room(1, usize::MAX));

        let l = layout(128, 8);
        // SAFETY: each block is freed once, with the layout it was allocated with.
        unsafe {
            let blocks: Vec<*mut u8> = (0..7).map(|_| heap.alloc(l)).collect();
            assert!(blocks.iter().all(|block| !block.is_null()));
            // Only the end of the heap is left.
            assert!(heap.has_room(112, 112));
            assert!(!heap.has_room(112, 113) && !heap.has_room(113, 1));

            // Three free blocks that don't touch each other, and the end.
            for i in [0, 2, 4] {
                heap.dealloc(blocks[i], l);
            }
            assert!(heap.has_room(128, 3 * 128) && !heap.has_room(128, 3 * 128 + 1));
            assert!(heap.has_room(112, 3 * 128 + 112) && !heap.has_room(112, 3 * 128 + 113));
            assert!(!heap.has_room(129, 1));

            // This joins all three.
            heap.dealloc(blocks[1], l);
            heap.dealloc(blocks[3], l);
            assert!(heap.has_room(5 * 128, 5 * 128) && !heap.has_room(5 * 128 + 1, 1));
            assert!(!heap.has_room(113, 5 * 128 + 1));

            heap.dealloc(blocks[5], l);
            heap.dealloc(blocks[6], l);
            assert!(heap.has_room(1008, 1008));
        }
    }

    /// Blocks in the same list differ in size.
    #[test]
    fn has_room_looks_at_the_size_of_blocks_in_the_first_list() {
        let heap = KernelHeap::<8192>::new();
        let sizes = [32 * 16, 33 * 16];
        assert_eq!(class_of(32), class_of(33));
        unsafe {
            let blocks = sizes.map(|size| {
                let block = heap.alloc(layout(size, 16));
                assert!(!heap.alloc(layout(16, 16)).is_null());
                block
            });
            assert!(!heap.allocate_rest().is_null());
            for (block, size) in blocks.into_iter().zip(sizes) {
                heap.dealloc(block, layout(size, 16));
            }
        }
        assert!(heap.has_room(32 * 16, 65 * 16) && !heap.has_room(32 * 16, 65 * 16 + 1));
        assert!(heap.has_room(33 * 16, 33 * 16) && !heap.has_room(33 * 16, 33 * 16 + 1));
        assert!(!heap.has_room(33 * 16 + 1, 1));
    }

    /// The fast search looks at the first blocks of this size class only, because all of them can be
    /// too small.
    #[test]
    fn a_block_of_just_the_right_size_is_found_when_memory_is_short() {
        let heap = KernelHeap::<8192>::new();
        unsafe {
            let size = layout(33 * 16, 16);
            let too_small = layout(32 * 16, 16);
            assert_eq!(class_of(32), class_of(33));
            assert_ne!(class_that_fits(33), class_of(33));
            // The last hole is the first one in the list, and blocks between them keep them apart.
            let holes = [size].into_iter().chain([too_small; MAX_TRIES]);
            let holes: Vec<_> = holes
                .map(|size| {
                    let hole = heap.alloc(size);
                    assert!(!heap.alloc(layout(16, 16)).is_null());
                    (hole, size)
                })
                .collect();
            assert!(!heap.allocate_rest().is_null());
            for &(hole, size) in &holes {
                heap.dealloc(hole, size);
            }
            let hole = holes[0].0;
            assert_eq!(heap.alloc(size), hole);
            heap.dealloc(hole, size);
            // An aligned allocation that fits only because of where the block is.
            let align = 1 << (hole as usize).trailing_zeros();
            assert_eq!(heap.alloc(layout(33 * 16, align)), hole);
        }
    }

    impl<const N: usize> KernelHeap<N> {
        fn allocate_rest(&self) -> *mut u8 {
            let size = (Self::GRANULES - self.lock().top) as usize * GRANULE;
            unsafe { self.alloc(layout(size, GRANULE)) }
        }
    }

    #[test]
    fn a_freed_block_is_used_again_for_the_same_size() {
        const LIVE: usize = 900;
        let large = layout(32 * 1024, 8);
        let mut random = Random(7);
        static HEAPS: [KernelHeap<{ 4 * 1024 * 1024 }>; 4] = [const { KernelHeap::new() }; 4];
        for (heap, size) in HEAPS.iter().zip([520, 808, 2000, 3488]) {
            let object = layout(size, 8);
            let alloc = || {
                let p = unsafe { heap.alloc(object) };
                assert!(!p.is_null(), "{size} bytes");
                p
            };
            let mut live: Vec<*mut u8> = (0..LIVE).map(|_| alloc()).collect();
            let peak = heap.peak_bytes();
            for _ in 0..20_000 {
                let slot = &mut live[random.below(LIVE)];
                let freed = core::mem::replace(slot, alloc());
                unsafe { heap.dealloc(freed, object) };
            }
            assert!(heap.peak_bytes() < peak + peak / 8, "{size} bytes");
            for _ in 0..8 {
                assert!(!unsafe { heap.alloc(large) }.is_null(), "{size} bytes");
            }
        }
    }

    /// A small generator, so that failures repeat.
    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 16) as usize % n
        }

        fn layout(&mut self) -> Layout {
            let bits = self.below(13);
            let size = 1 + self.below(1 << bits);
            let align = match self.below(20) {
                0 => 4096,
                1 => 1 << self.below(13),
                _ => 8,
            };
            layout(size, align)
        }
    }

    /// Allocates and frees at random, and checks that no allocation changes another one.
    fn churn<const N: usize>(heap: &KernelHeap<N>, seed: u64, steps: usize, check: bool) {
        let mut random = Random(seed);
        let mut live: Vec<(*mut u8, Layout, u8)> = Vec::new();
        for step in 0..steps {
            if live.is_empty() || random.below(100) < 52 {
                let l = random.layout();
                let p = unsafe { heap.alloc(l) };
                if !p.is_null() {
                    assert_eq!(p as usize % l.align(), 0);
                    let fill = (step as u8) ^ (seed as u8);
                    unsafe { p.write_bytes(fill, l.size()) };
                    live.push((p, l, fill));
                    continue;
                }
            }
            if !live.is_empty() {
                let (p, l, fill) = live.swap_remove(random.below(live.len()));
                let bytes = unsafe { core::slice::from_raw_parts(p, l.size()) };
                assert!(bytes.iter().all(|&b| b == fill));
                unsafe { heap.dealloc(p, l) };
            }
            if check && step % 16 == 0 {
                heap.free_blocks();
            }
        }
        for (p, l, _) in live {
            unsafe { heap.dealloc(p, l) };
        }
    }

    #[test]
    fn random_allocations_stay_apart() {
        static HEAP: KernelHeap<{ 128 * 1024 }> = KernelHeap::new();
        for seed in 1..=4 {
            churn(&HEAP, seed, 4000, true);
            assert_eq!(HEAP.allocated_bytes(), 0);
            assert!(HEAP.free_blocks().is_empty());
        }
    }

    #[test]
    fn threads_wait_for_each_other() {
        static HEAP: KernelHeap<{ 1024 * 1024 }> = KernelHeap::new();
        std::thread::scope(|s| {
            for seed in 1..=4 {
                s.spawn(move || churn(&HEAP, seed, 20_000, false));
            }
        });
        assert_eq!(HEAP.allocated_bytes(), 0);
        assert!(HEAP.free_blocks().is_empty());
        assert!(HEAP.peak_bytes() <= HEAP.capacity());
    }
}
