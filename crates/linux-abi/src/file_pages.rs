//! Clean pages of files that stay in memory until something else needs it.
//!
//! [`FrameAllocator`] owns them, so every allocation can take a page back when no free one is left.
//! [`crate::file_mmap::FilePageCache`] decides what gets in.
//!
//! [`FrameAllocator`]: crate::frame_alloc::FrameAllocator

use alloc::collections::{BTreeMap, VecDeque};

use crate::file_mmap::{FileCacheKey, FileStamp};
use crate::frame_alloc::PageFrame;

/// A page of a file. It holds one reference to its frame.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FilePage {
    pub(crate) frame: PageFrame,
    /// State of the file when the page was read.
    pub(crate) stamp: FileStamp,
    /// Whether someone asked for the page since [`FilePages::take_unmapped`] last looked at it.
    used: bool,
    /// Tells the page from earlier ones with the same key in [`FilePages::queue`].
    id: u64,
}

/// The pages by file and place.
#[derive(Debug, Default)]
pub(crate) struct FilePages {
    pages: BTreeMap<FileCacheKey, FilePage>,
    /// The order in which [`Self::take_unmapped`] looks at the pages. Also has pages that are gone.
    queue: VecDeque<(FileCacheKey, u64)>,
    next_id: u64,
}

impl FilePages {
    pub(crate) fn len(&self) -> usize {
        self.pages.len()
    }

    pub(crate) fn get(&self, key: FileCacheKey) -> Option<FilePage> {
        self.pages.get(&key).copied()
    }

    /// Like [`Self::get`], and keeps the page in memory for longer.
    pub(crate) fn touch(&mut self, key: FileCacheKey) -> Option<FilePage> {
        let page = self.pages.get_mut(&key)?;
        page.used = true;
        Some(*page)
    }

    /// Adds a page that is not there yet. Returns `false` if the kernel has no memory for that.
    #[must_use]
    pub(crate) fn insert(&mut self, key: FileCacheKey, frame: PageFrame, stamp: FileStamp) -> bool {
        if !self.reserve_in_queue() {
            return false;
        }
        let id = self.next_id;
        self.next_id += 1;
        let page = FilePage {
            frame,
            stamp,
            used: false,
            id,
        };
        let old = self.pages.insert(key, page);
        debug_assert!(old.is_none());
        self.queue.push_back((key, id));
        true
    }

    /// Makes space for one more page in the queue, but never for more than about 1.6 times the pages.
    /// Returns `false` if the kernel has no memory for that.
    fn reserve_in_queue(&mut self) -> bool {
        let len = self.queue.len();
        if len < self.queue.capacity() {
            return true;
        }
        let gone = len - self.pages.len();
        if gone > len / 5 {
            let pages = &self.pages;
            (self.queue).retain(|(key, id)| pages.get(key).is_some_and(|page| page.id == *id));
            return true;
        }
        self.queue.try_reserve_exact(64 + len / 4).is_ok()
    }

    /// Removes a page. The caller then owns its reference to the frame.
    pub(crate) fn remove(&mut self, key: FileCacheKey) -> Option<PageFrame> {
        self.pages.remove(&key).map(|page| page.frame)
    }

    /// Returns the first page of all.
    pub(crate) fn first(&self) -> Option<(FileCacheKey, PageFrame)> {
        let first = self.pages.first_key_value();
        first.map(|(&key, page)| (key, page.frame))
    }

    /// Returns the first of the pages from `first` to `last`, both included.
    pub(crate) fn first_between(
        &self,
        first: FileCacheKey,
        last: FileCacheKey,
    ) -> Option<(FileCacheKey, PageFrame)> {
        if first > last {
            return None;
        }
        let mut pages = self.pages.range(first..=last);
        pages.next().map(|(&key, page)| (key, page.frame))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (FileCacheKey, PageFrame)> + '_ {
        self.pages.iter().map(|(&key, page)| (key, page.frame))
    }

    /// Removes and returns a page that `is_unmapped` accepts and that nobody used lately.
    ///
    /// Goes through the pages in a circle. A page that was used since the last time, or that is
    /// mapped, gets to the end of the queue.
    pub(crate) fn take_unmapped(
        &mut self,
        is_unmapped: impl Fn(PageFrame) -> bool,
    ) -> Option<(FileCacheKey, PageFrame)> {
        // After one circle, no page counts as used any more.
        for _ in 0..2 * self.queue.len() {
            let (key, id) = self.queue.pop_front()?;
            let Some(page) = self.pages.get_mut(&key).filter(|page| page.id == id) else {
                continue;
            };
            if page.used || !is_unmapped(page.frame) {
                page.used = false;
                self.queue.push_back((key, id));
                continue;
            }
            let frame = page.frame;
            self.pages.remove(&key);
            return Some((key, frame));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use snapfs_core::{ObjHandle, ObjectId};

    use super::*;

    fn key(file: u64, page_index: u64) -> FileCacheKey {
        let handle = ObjHandle::new(ObjectId::new(file), 1);
        FileCacheKey { handle, page_index }
    }

    fn frame(number: u64) -> PageFrame {
        PageFrame::new(number * hv_abi::PAGE_SIZE).unwrap()
    }

    fn insert(pages: &mut FilePages, key: FileCacheKey, number: u64) {
        assert!(pages.insert(key, frame(number), FileStamp::default()));
    }

    #[test]
    fn takes_old_pages_first_but_spares_used_and_mapped_ones() {
        let mut pages = FilePages::default();
        for i in 0..5 {
            insert(&mut pages, key(2, i), i);
        }
        pages.touch(key(2, 0)).unwrap();
        let mapped = frame(1);

        let mut taken = Vec::new();
        while let Some((key, _)) = pages.take_unmapped(|frame| frame != mapped) {
            taken.push(key.page_index);
        }
        assert_eq!(taken, [2, 3, 4, 0]);
        assert_eq!(pages.len(), 1);
        assert!(pages.take_unmapped(|_| false).is_none());
        assert_eq!(pages.take_unmapped(|_| true), Some((key(2, 1), mapped)));
        assert!(pages.take_unmapped(|_| true).is_none());
    }

    #[test]
    fn a_page_that_came_back_has_a_new_place_in_the_queue() {
        let mut pages = FilePages::default();
        insert(&mut pages, key(2, 0), 0);
        insert(&mut pages, key(2, 1), 1);
        assert_eq!(pages.remove(key(2, 0)), Some(frame(0)));
        insert(&mut pages, key(2, 0), 7);
        assert_eq!(pages.take_unmapped(|_| true), Some((key(2, 1), frame(1))));
        assert_eq!(pages.take_unmapped(|_| true), Some((key(2, 0), frame(7))));
    }

    #[test]
    fn the_queue_does_not_grow_with_pages_that_are_gone() {
        let mut pages = FilePages::default();
        insert(&mut pages, key(2, 0), 0);
        for _ in 0..1000 {
            insert(&mut pages, key(3, 0), 1);
            pages.remove(key(3, 0)).unwrap();
        }
        assert!(pages.queue.len() < 100);
        assert_eq!(pages.take_unmapped(|_| true), Some((key(2, 0), frame(0))));
    }

    #[test]
    fn the_queue_takes_little_more_memory_than_its_pages_need() {
        const PAGES: u64 = 32_768;
        let mut pages = FilePages::default();
        for i in 0..4 * PAGES {
            if pages.len() as u64 == PAGES {
                pages.remove(key(2, i - PAGES / 2)).unwrap();
                pages.take_unmapped(|_| true).unwrap();
            }
            insert(&mut pages, key(2, i), i);
            let max = 64 + pages.len() * 8 / 5;
            assert!(pages.queue.capacity() <= max.max(128), "page {i}");
        }
        assert!(pages.queue.capacity() > PAGES as usize);
    }

    #[test]
    fn a_range_has_only_pages_of_its_file() {
        let mut pages = FilePages::default();
        for file in 2..5 {
            for i in 0..4 {
                insert(&mut pages, key(file, i), file * 10 + i);
            }
        }
        for i in 1..3 {
            let first = pages.first_between(key(3, i), key(3, 2));
            assert_eq!(first, Some((key(3, i), frame(30 + i))));
        }
        assert_eq!(pages.first_between(key(3, 4), key(3, u64::MAX)), None);
        assert_eq!(pages.first_between(key(3, 2), key(3, 1)), None);
    }
}
