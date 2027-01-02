//! Changes of page tables while other cores run user code on them.
//!
//! A core may keep translations, and pointers to tables, in its TLB. Each entry to user code loads
//! `CR3` without `PCIDE`, which drops them. So after a change, it is enough to make every other
//! core that runs the changed ASID leave user mode once.
//!
//! All of this relies on one lock for the page tables. A core calls [`UserCores::enter`] and
//! [`FramePool::free`] and friends with that lock held. So either it enters after the change and
//! sees it, or the one that makes the change sees that the core is there.

use core::sync::atomic::{AtomicU64, Ordering};

use hv_abi::HvStatus;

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

/// The page-table frames that are not in use.
///
/// Frames that are freed while the page tables change may still be in the TLB of another core. So
/// they can be used again only after [`Self::reuse_freed`].
pub struct FramePool<const N: usize> {
    /// First the frames that can be used, and after them those that have been freed.
    frames: [u16; N],
    free: usize,
    freed: usize,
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
            freed: 0,
            in_use: [false; N],
        }
    }

    /// Takes a frame.
    pub fn alloc(&mut self) -> Result<usize, HvStatus> {
        self.free = self.free.checked_sub(1).ok_or(HvStatus::Enomem)?;
        let frame = usize::from(self.frames[self.free]);
        // The last of the freed frames fills the gap.
        self.frames[self.free] = self.frames[self.free + self.freed];
        self.in_use[frame] = true;
        Ok(frame)
    }

    /// Gives back a frame, for use after [`Self::reuse_freed`].
    ///
    /// # Panics
    ///
    /// If the frame is not in use.
    pub fn free(&mut self, frame: usize) {
        assert!(self.in_use[frame], "double free of a page-table frame");
        self.in_use[frame] = false;
        self.frames[self.free + self.freed] = frame as u16;
        self.freed += 1;
    }

    /// Whether `frame` is in use.
    #[must_use]
    pub fn is_in_use(&self, frame: usize) -> bool {
        self.in_use[frame]
    }

    /// Lets the freed frames be used again. No core may have them in its TLB any more.
    pub fn reuse_freed(&mut self) {
        self.free += self.freed;
        self.freed = 0;
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::vec::Vec;

    use super::*;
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
                let old = *table;
                *table = 1 - old;
                frames[*table].store(1, Ordering::Relaxed);
                cores.stop_others(0, 1, 7, |core| {
                    interrupts[core].store(true, Ordering::Relaxed);
                });
                frames[old].store(0, Ordering::Relaxed);
            }
            done.store(true, Ordering::Relaxed);
        });
    }

    #[test]
    fn freed_frames_wait() {
        let mut pool = FramePool::<4>::new();
        let frames: Vec<_> = (0..3).map(|_| pool.alloc().unwrap()).collect();
        assert_eq!(frames, [0, 1, 2]);
        pool.free(0);
        pool.free(2);
        assert!(pool.is_in_use(1) && !pool.is_in_use(2));
        // One frame was never used, and then none is left.
        assert_eq!(pool.alloc(), Ok(3));
        assert_eq!(pool.alloc(), Err(HvStatus::Enomem));
        pool.free(3);
        pool.reuse_freed();
        let mut frames: Vec<_> = (0..3).map(|_| pool.alloc().unwrap()).collect();
        frames.sort_unstable();
        assert_eq!(frames, [0, 2, 3]);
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
