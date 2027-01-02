//! Changes of page tables while other cores run user code on them.
//!
//! A core may keep translations, and pointers to tables, in its TLB. Each entry to user code loads
//! `CR3` without `PCIDE`, which drops them. So before an entry changes that a core may have,
//! [`TablesInUse`] makes every other core that runs the changed ASID leave user mode.
//!
//! This has to come first. If a page replaced another one while a core is in user mode, the core
//! could write to the new page and still run code from the old one.
//!
//! All of this relies on one lock for the page tables. A core calls [`UserCores::enter`] with that
//! lock held. So either it enters after the change and sees it, or the one that makes the change
//! sees that the core is there. And nobody enters during a change.

use core::sync::atomic::{AtomicU64, Ordering};

use hv_abi::HvStatus;

use crate::page_table::{FrameId, PageTableMemory, PTE_PRESENT};

/// Shows which user ASID each core runs.
pub struct UserCores<const N: usize> {
    /// The partition and ASID in the lower half, or 0. The upper half changes with each call, so
    /// that a core that left and came back looks different.
    cores: [AtomicU64; N],
}

impl<const N: usize> Default for UserCores<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> UserCores<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cores: [const { AtomicU64::new(0) }; N],
        }
    }

    /// Shows that `core` is about to run `asid` of `partition`, which aren't both 0.
    ///
    /// The core must hold the lock of the page tables until it has read the root that it will use.
    /// From then on it must not wait for anything that another core does before it calls
    /// [`Self::leave`].
    pub fn enter(&self, core: usize, partition: u16, asid: u16) {
        self.set(core, user_id(partition, asid));
    }

    /// Shows that `core` has left user mode.
    pub fn leave(&self, core: usize) {
        self.set(core, 0);
    }

    fn set(&self, core: usize, user: u32) {
        // Only the core itself writes this.
        let round = (self.cores[core].load(Ordering::Relaxed) >> 32).wrapping_add(1);
        self.cores[core].store(round << 32 | u64::from(user), Ordering::Release);
    }

    /// Makes all cores except `this_core` leave `asid` of `partition`, and waits until they have.
    ///
    /// The caller must hold the lock of the page tables. `interrupt` must make a core leave user
    /// mode now, or as soon as it gets there.
    pub fn stop_others(
        &self,
        this_core: usize,
        partition: u16,
        asid: u16,
        mut interrupt: impl FnMut(usize),
    ) {
        let user = user_id(partition, asid);
        let seen = core::array::from_fn::<_, N, _>(|core| {
            let value = self.cores[core].load(Ordering::Acquire);
            let runs = core != this_core && value as u32 == user;
            runs.then(|| interrupt(core)).map(|()| value)
        });
        for (core, seen) in self.cores.iter().zip(seen) {
            while seen.is_some_and(|value| core.load(Ordering::Acquire) == value) {
                core::hint::spin_loop();
            }
        }
    }
}

const fn user_id(partition: u16, asid: u16) -> u32 {
    (partition as u32) << 16 | asid as u32
}

/// The page tables of one ASID during a call that changes them, while other cores may use them.
///
/// Whoever has this must hold the lock of the page tables.
pub struct TablesInUse<'a, M, F> {
    tables: &'a mut M,
    /// `None` when the other cores have left user mode. They can't come back before the call ends.
    stop_others: Option<F>,
}

impl<'a, M: PageTableMemory, F: FnOnce()> TablesInUse<'a, M, F> {
    /// `stop_others` must make all other cores leave the ASID, like [`UserCores::stop_others`]. It
    /// is called at most once, and not if the call only adds entries.
    pub fn new(tables: &'a mut M, stop_others: F) -> Self {
        Self {
            tables,
            stop_others: Some(stop_others),
        }
    }
}

impl<M: PageTableMemory, F: FnOnce()> PageTableMemory for TablesInUse<'_, M, F> {
    fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
        self.tables.alloc_zeroed_frame()
    }

    /// No entry may point to the frame any more. So no core has one in its TLB either.
    fn free_frame(&mut self, frame_hpa: FrameId) {
        self.tables.free_frame(frame_hpa);
    }

    fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
        self.tables.read_entry(table_hpa, index)
    }

    fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
        let old = self.read_entry(table_hpa, index);
        if old & PTE_PRESENT != 0 && old != entry {
            if let Some(stop_others) = self.stop_others.take() {
                stop_others();
            }
        }
        self.tables.write_entry(table_hpa, index, entry);
    }

    fn live_count(&self, table_hpa: FrameId) -> u16 {
        self.tables.live_count(table_hpa)
    }

    fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
        self.tables.set_live_count(table_hpa, count);
    }
}

/// The page-table frames that are not in use.
pub struct FramePool<const N: usize> {
    /// The first `free` of them can be used.
    frames: [u16; N],
    free: usize,
    in_use: [bool; N],
}

impl<const N: usize> Default for FramePool<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FramePool<N> {
    /// A pool with the frames `0..N`.
    #[must_use]
    pub const fn new() -> Self {
        assert!(N <= 1 << 16);
        let mut frames = [0; N];
        let mut i = 0;
        while i < N {
            frames[i] = (N - 1 - i) as u16;
            i += 1;
        }
        Self {
            frames,
            free: N,
            in_use: [false; N],
        }
    }

    /// Takes a frame.
    pub fn alloc(&mut self) -> Result<usize, HvStatus> {
        self.free = self.free.checked_sub(1).ok_or(HvStatus::Enomem)?;
        let frame = usize::from(self.frames[self.free]);
        self.in_use[frame] = true;
        Ok(frame)
    }

    /// Gives back a frame. No core may have it in its TLB any more.
    ///
    /// # Panics
    ///
    /// If the frame is not in use.
    pub fn free(&mut self, frame: usize) {
        assert!(self.in_use[frame], "double free of a page-table frame");
        self.in_use[frame] = false;
        self.frames[self.free] = frame as u16;
        self.free += 1;
    }

    /// Whether `frame` is in use.
    #[must_use]
    pub fn is_in_use(&self, frame: usize) -> bool {
        self.in_use[frame]
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::vec::Vec;

    use hv_abi::ProtFlags;

    use super::*;
    use crate::page_table::{PageTableRoot, PTE_ADDR_MASK};
    use crate::spin_lock::SpinLock;

    #[test]
    fn only_cores_with_the_same_user_are_interrupted() {
        let cores = UserCores::<6>::new();
        cores.enter(1, 1, 7);
        cores.enter(2, 1, 8);
        cores.enter(3, 2, 7);
        cores.enter(4, 1, 7);
        cores.leave(4);
        cores.enter(5, 1, 7);
        let mut interrupted = Vec::new();
        cores.stop_others(1, 1, 7, |core| {
            interrupted.push(core);
            cores.leave(core);
        });
        assert_eq!(interrupted, [5]);
    }

    #[test]
    fn a_core_that_came_back_is_not_waited_for() {
        let cores = UserCores::<2>::new();
        cores.enter(1, 1, 7);
        cores.stop_others(0, 1, 7, |core| {
            cores.leave(core);
            cores.enter(core, 1, 7);
        });
    }

    #[test]
    fn no_core_uses_a_table_after_it_was_freed() {
        const ROUNDS: usize = 2_000;
        // The "page table" says which frame holds the data. A frame that is free holds 0.
        let table = SpinLock::new(0);
        let frames = [const { AtomicUsize::new(0) }; 2];
        frames[0].store(1, Ordering::Relaxed);
        let cores = UserCores::<4>::new();
        let interrupts = [const { AtomicBool::new(false) }; 4];
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            for core in 1..4 {
                let (table, frames, cores) = (&table, &frames, &cores);
                let (interrupts, done) = (&interrupts, &done);
                s.spawn(move || {
                    while !done.load(Ordering::Relaxed) {
                        let frame = {
                            let table = table.lock();
                            cores.enter(core, 1, 7);
                            *table
                        };
                        while !interrupts[core].swap(false, Ordering::Relaxed)
                            && !done.load(Ordering::Relaxed)
                        {
                            assert_ne!(frames[frame].load(Ordering::Relaxed), 0);
                            std::thread::yield_now();
                        }
                        cores.leave(core);
                    }
                });
            }
            for _ in 0..ROUNDS {
                let mut table = table.lock();
                cores.stop_others(0, 1, 7, |core| {
                    interrupts[core].store(true, Ordering::Relaxed);
                });
                let old = *table;
                *table = 1 - old;
                frames[old].store(0, Ordering::Relaxed);
                frames[*table].store(1, Ordering::Relaxed);
            }
            done.store(true, Ordering::Relaxed);
        });
    }

    /// Page tables that the test can look at while they change.
    #[derive(Default)]
    struct Tables {
        frames: Cell<u64>,
        /// The entries that are present, by table and index.
        entries: RefCell<HashMap<(FrameId, usize), u64>>,
        live: RefCell<HashMap<FrameId, u16>>,
    }

    impl PageTableMemory for &Tables {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            self.frames.set(self.frames.get() + 1);
            Ok(self.frames.get() << 12)
        }

        fn free_frame(&mut self, frame_hpa: FrameId) {
            let entries = self.entries.borrow();
            assert!(
                entries.iter().all(|(&(table, _), &entry)| {
                    table != frame_hpa && entry & PTE_ADDR_MASK != frame_hpa
                }),
                "the freed table is still in use"
            );
        }

        fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
            let entries = self.entries.borrow();
            entries.get(&(table_hpa, index)).copied().unwrap_or(0)
        }

        fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
            let mut entries = self.entries.borrow_mut();
            if entry & PTE_PRESENT == 0 {
                entries.remove(&(table_hpa, index));
            } else {
                entries.insert((table_hpa, index), entry);
            }
        }

        fn live_count(&self, table_hpa: FrameId) -> u16 {
            self.live.borrow().get(&table_hpa).copied().unwrap_or(0)
        }

        fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
            self.live.borrow_mut().insert(table_hpa, count);
        }
    }

    /// Changes the tables, and returns how often that stops the other cores. Until then, they must
    /// find all entries that were there before.
    fn stops(
        tables: &Tables,
        change: impl FnOnce(&mut TablesInUse<'_, &Tables, &mut dyn FnMut()>),
    ) -> usize {
        let before = tables.entries.borrow().clone();
        let mut stops = 0;
        let mut stop_others = || {
            stops += 1;
            let now = tables.entries.borrow();
            assert!(before
                .iter()
                .all(|(place, entry)| now.get(place) == Some(entry)));
        };
        change(&mut TablesInUse::new(&mut &*tables, &mut stop_others));
        stops
    }

    #[test]
    fn the_other_cores_leave_before_an_entry_changes() {
        const RX: ProtFlags = ProtFlags::READ.union(ProtFlags::EXEC);
        const RW: ProtFlags = ProtFlags::READ.union(ProtFlags::WRITE);
        let tables = Tables::default();
        let root = (&tables).alloc_zeroed_frame().unwrap();
        let (a, b) = (0x1000, 0x4000_0000);

        // New entries don't matter to the other cores.
        let count = stops(&tables, |tables| {
            PageTableRoot::map_4k(tables, root, a, 0x10_0000, RX).unwrap();
            PageTableRoot::map_4k(tables, root, b, 0x20_0000, RX).unwrap();
        });
        assert_eq!(count, 0);

        // Another page or other rights do. The cores can't come back, so one stop is enough.
        let count = stops(&tables, |tables| {
            PageTableRoot::map_4k(tables, root, a, 0x30_0000, RW).unwrap();
            PageTableRoot::protect_4k(tables, root, b, RW).unwrap();
        });
        assert_eq!(count, 1);
        let count = stops(&tables, |tables| {
            PageTableRoot::protect_4k(tables, root, b, RW).unwrap();
        });
        assert_eq!(count, 0);

        // `free_frame` checks that no entry points to the tables any more.
        let count = stops(&tables, |tables| {
            PageTableRoot::unmap_4k(tables, root, a).unwrap();
            PageTableRoot::unmap_4k(tables, root, b).unwrap();
        });
        assert_eq!(count, 1);
        assert!(tables.entries.borrow().is_empty());
    }

    #[test]
    fn a_freed_frame_can_be_used_again() {
        let mut pool = FramePool::<4>::new();
        let frames: Vec<_> = (0..4).map(|_| pool.alloc().unwrap()).collect();
        assert_eq!(frames, [0, 1, 2, 3]);
        assert_eq!(pool.alloc(), Err(HvStatus::Enomem));
        pool.free(0);
        pool.free(2);
        assert!(pool.is_in_use(1) && !pool.is_in_use(2));
        let mut frames: Vec<_> = (0..2).map(|_| pool.alloc().unwrap()).collect();
        frames.sort_unstable();
        assert_eq!(frames, [0, 2]);
        assert_eq!(pool.alloc(), Err(HvStatus::Enomem));
    }

    #[test]
    #[should_panic(expected = "double free")]
    fn a_frame_is_freed_once() {
        let mut pool = FramePool::<2>::new();
        let frame = pool.alloc().unwrap();
        pool.free(frame);
        pool.free(frame);
    }
}
