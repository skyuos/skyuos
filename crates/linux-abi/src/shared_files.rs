//! Pages of files that processes map with `MAP_SHARED`.
//!
//! All these mappings of a file use the same frames, so each process sees at once what another
//! one writes. SnapFS has its own copy of the contents, which `read` and `write` use. So that a
//! call never uses an old copy, the kernel
//!
//! - saves the changed pages before a call that reads or changes the file
//!   ([`SharedFilePages::save`]), and
//! - loads the pages again that a call has changed ([`SharedFilePages::refresh`] and
//!   [`SharedFilePages::resize`]). If that fails, it unmaps them, and the next access loads them.
//!
//! A page is mapped without write access until a process writes to it. The fault marks the page as
//! changed, and saving it takes the write access away again. One vCPU at a time runs the kernel, so
//! if user code on another one writes to the page after that, its fault waits for the end of the
//! call, and the change isn't lost. Until the page is loaded again, it can read the old contents.
//!
//! Pages stay in memory while they are mapped, unless there are too many
//! ([`SharedFilePages::unload`]). Those that no process maps any more are saved and freed after the
//! call that unmapped them ([`SharedFilePages::release_unmapped`]).
//!
//! So a page that a process has used before may be gone when the kernel accesses it for the process.
//! Everything in [`crate::agent_kernel`] that does so loads it first.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::ops::{Bound, RangeInclusive};

use frame_api::VmSpaceOps;
use hv_abi::{MmuOp, ProtFlags, PAGE_SIZE};
use snapfs_core::{FsError, FsOps, ObjHandle, ObjectType, MAX_NLEVELS};

use crate::errno::Errno;
use crate::file_mmap::{
    alloc_page_scratch, compute_fault_around_window, read_file_page_zero_filled, FileCacheKey,
    FileFaultOutcome, FileMmapBacking, FilePageCache, FAULT_AROUND_PAGES,
};
use crate::frame_alloc::{FrameAllocator, PageFrame};
use crate::page_fault::check_single_mmu_progress;
use crate::process::ProcessTable;
use crate::vm_mappings::{effective_pte_prot, run_map_batch_resumable, PageSlot, VmMapSet};

/// Most pages that one write to SnapFS saves.
const SAVE_RUN_PAGES: usize = 16;

/// Levels of indirect blocks above the pages of the largest files.
const INDIRECT_LEVELS: u32 = MAX_NLEVELS as u32 - 1;

/// Blocks to hold for more than the pages and their indirect blocks. A save writes new copies of
/// indirect blocks and inodes that an earlier one wrote, and the old ones are free only after a
/// commit.
const SAVE_SLACK_BLOCKS: u64 = 32;

/// Most files for which a failed save is remembered.
const MAX_SAVE_ERRORS: usize = 64;

/// How many pages may be in memory. The kernel's heap has up to 200 bytes for each.
#[derive(Debug)]
pub(crate) struct Limits {
    /// With more, [`SharedFilePages::unload`] unmaps all that it can after the current step.
    pub(crate) loaded: usize,
    /// How many more there have to be than [`SharedFilePages::unload`] had to keep, before it is
    /// worth another try. A program needs that many to go on: an instruction can access several
    /// pages, and each of them can be loaded with others around it.
    pub(crate) step: usize,
    /// There are never more. One system call can load many, but it has to do with these.
    pub(crate) most: usize,
    /// Those that no process maps, but for which the disk has no space. More are lost.
    pub(crate) unsaved: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            loaded: 6144,
            step: 256,
            most: 8192,
            unsaved: 256,
        }
    }
}

/// The frames of all files with `MAP_SHARED` mappings. It owns one reference to each.
#[derive(Debug, Default)]
pub struct SharedFilePages {
    frames: BTreeMap<FileCacheKey, PageFrame>,
    /// Pages that may differ from what SnapFS has, and for which it keeps
    /// [`Self::blocks_to_save`] blocks free.
    changed: BTreeSet<FileCacheKey>,
    /// Indirect blocks above `changed`, at all levels.
    changed_indirect: u64,
    /// Other pages that may differ. The kernel wrote to them while the disk was full, so there may
    /// be no space to save them.
    without_space: BTreeSet<FileCacheKey>,
    /// Files that lost changes because saving them failed, until a process asks.
    errors: BTreeMap<ObjHandle, Errno>,
    /// How many pages the last [`Self::unload`] could not unmap, or 0 if that may have changed.
    kept: usize,
    pub(crate) limits: Limits,
    /// Page index at which the next [`Self::reload`] that gets there fails.
    #[cfg(test)]
    pub(crate) fail_reload_at: Option<u64>,
}

impl FileCacheKey {
    /// Returns `true` if `next` is the page behind this one in the same file.
    fn is_before(&self, next: Self) -> bool {
        self.handle == next.handle && self.page_index + 1 == next.page_index
    }
}

fn pages_of(file: ObjHandle, first: u64) -> RangeInclusive<FileCacheKey> {
    let key = |page_index| FileCacheKey {
        handle: file,
        page_index,
    };
    key(first)..=key(u64::MAX)
}

impl SharedFilePages {
    /// Returns `true` if a process has mapped a page of `file` and it is still in memory.
    #[cfg(test)]
    pub(crate) fn has_pages_of(&self, file: ObjHandle) -> bool {
        self.frames.range(pages_of(file, 0)).next().is_some()
    }

    /// Returns how many pages are in memory.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.frames.len()
    }

    /// Returns the frame of a page that is in memory.
    pub(crate) fn frame(&self, key: FileCacheKey) -> Option<PageFrame> {
        self.frames.get(&key).copied()
    }

    /// Returns the error with which changes to `file` were lost, once.
    pub(crate) fn take_error(&mut self, file: ObjHandle) -> Result<(), Errno> {
        self.errors.remove(&file).map_or(Ok(()), Err)
    }

    /// Returns how many indirect blocks above page `key` are above no page in `changed`.
    fn indirect_without_changes(&self, key: FileCacheKey) -> u64 {
        let has_changes = |level: &u32| {
            let last = (1 << (6 * level)) - 1;
            let page = |page_index| FileCacheKey { page_index, ..key };
            let pages = page(key.page_index & !last)..=page(key.page_index | last);
            self.changed.range(pages).next().is_some()
        };
        let level = (1..=INDIRECT_LEVELS).find(has_changes);
        u64::from(level.unwrap_or(INDIRECT_LEVELS + 1) - 1)
    }

    /// Returns how many blocks saving all of `changed` can take, in any order and with a commit
    /// whenever there is too little space.
    fn blocks_to_save(&self) -> u64 {
        if self.changed.is_empty() {
            return 0;
        }
        let pages = self.changed.len() as u64;
        // The blocks that a save frees also make the list of free extents longer.
        pages + self.changed_indirect + pages / 64 + SAVE_SLACK_BLOCKS
    }

    /// Adds a page to `changed`, or fails if SnapFS has no space for it.
    fn set_changed<F: FsOps>(&mut self, fs: &mut F, key: FileCacheKey) -> Result<(), Errno> {
        if self.changed.contains(&key) {
            return Ok(());
        }
        self.insert_changed(key);
        if let Err(err) = fs.hold_space(self.blocks_to_save()) {
            self.remove_changed(key);
            return Err(Errno::from(err));
        }
        self.without_space.remove(&key);
        Ok(())
    }

    fn insert_changed(&mut self, key: FileCacheKey) {
        self.changed_indirect += self.indirect_without_changes(key);
        self.changed.insert(key);
    }

    fn remove_changed(&mut self, key: FileCacheKey) {
        if self.changed.remove(&key) {
            self.changed_indirect -= self.indirect_without_changes(key);
        }
    }

    fn is_changed(&self, key: &FileCacheKey) -> bool {
        self.changed.contains(key) || self.without_space.contains(key)
    }

    /// Marks pages that the kernel has written to without access to SnapFS. Those that found no
    /// space before get another chance.
    fn collect_changed<F: FsOps>(&mut self, procs: &mut ProcessTable, fs: &mut F) {
        let mut pages = core::mem::take(&mut self.without_space);
        pages.extend(procs.take_changed_file_pages());
        for key in pages {
            if self.frames.contains_key(&key) && self.set_changed(fs, key).is_err() {
                self.without_space.insert(key);
            }
        }
    }

    /// Saves the changed pages of a file in SnapFS, or those of all files. `file` has the number
    /// of its pages that matter.
    pub(crate) fn save<S: VmSpaceOps, F: FsOps>(
        &mut self,
        procs: &mut ProcessTable,
        space: &mut S,
        fs: &mut F,
        now_ns: u64,
        file: Option<(ObjHandle, u64)>,
    ) -> Result<(), Errno> {
        if self.frames.is_empty() {
            return Ok(());
        }
        self.collect_changed(procs, fs);
        // Those with space first, so that the others can't take it.
        for has_space in [true, false] {
            let mut from = None;
            while let Some(run) = self.next_run(has_space, file, from) {
                let Some(&FileCacheKey { handle, .. }) = run.last() else {
                    break;
                };
                if from.is_none_or(|last: FileCacheKey| last.handle != handle) {
                    for (asid, vmas) in procs.addr_spaces_mut() {
                        vmas.protect_shared_file(space, asid, handle)?;
                    }
                }
                self.save_run(space, fs, now_ns, &run)?;
                from = run.last().copied();
            }
        }
        Ok(())
    }

    /// Returns the first changed pages behind `after` that follow each other, of all files or only
    /// of the first pages of `file`. `has_space` tells which of the two sets they are in.
    fn next_run(
        &self,
        has_space: bool,
        file: Option<(ObjHandle, u64)>,
        after: Option<FileCacheKey>,
    ) -> Option<Vec<FileCacheKey>> {
        let set = if has_space {
            &self.changed
        } else {
            &self.without_space
        };
        let after = match (after, file) {
            (Some(key), _) => Bound::Excluded(key),
            (None, Some((file, _))) => Bound::Included(*pages_of(file, 0).start()),
            (None, None) => Bound::Unbounded,
        };
        let mut run: Vec<FileCacheKey> = Vec::new();
        for &key in set.range((after, Bound::Unbounded)) {
            if file.is_some_and(|(file, pages)| file != key.handle || key.page_index >= pages)
                || run.len() == SAVE_RUN_PAGES
                || !run.last().is_none_or(|last| last.is_before(key))
            {
                break;
            }
            run.push(key);
        }
        (!run.is_empty()).then_some(run)
    }

    /// Writes a run of changed pages of a file to SnapFS. They are all in the same set.
    fn save_run<S: VmSpaceOps, F: FsOps>(
        &mut self,
        space: &S,
        fs: &mut F,
        now_ns: u64,
        run: &[FileCacheKey],
    ) -> Result<(), Errno> {
        let Some(&first) = run.first() else {
            return Ok(());
        };
        let size = fs.getattr(first.handle).map_err(Errno::from)?.size;
        let start = first.page_index.saturating_mul(PAGE_SIZE);
        let mut buf = Vec::new();
        buf.try_reserve_exact(run.len() * PAGE_SIZE as usize)
            .map_err(|_| Errno::ENOMEM)?;
        for key in run {
            let frame = self.frame(*key).ok_or(Errno::EIO)?;
            let at = buf.len();
            buf.resize(at + PAGE_SIZE as usize, 0);
            space
                .read_untyped(frame.gpa(), &mut buf[at..])
                .map_err(Errno::from)?;
        }
        // What a process writes behind the end of the file is not part of it.
        let len = size.saturating_sub(start).min(buf.len() as u64) as usize;

        let has_space = self.changed.contains(&first);
        if has_space {
            for &key in run {
                self.remove_changed(key);
            }
            // The space for this run is free to use now, and so is the slack until the next
            // commit.
            fs.set_held_space(self.changed.len() as u64);
        }
        let res = write_all(fs, first.handle, start, &buf[..len], now_ns);
        if res.is_ok() {
            self.kept = 0;
        }
        for &key in run {
            if !has_space && res.is_ok() {
                self.without_space.remove(&key);
            } else if has_space && res.is_err() {
                self.insert_changed(key);
            }
        }
        fs.set_held_space(self.blocks_to_save());
        res
    }

    /// Loads bytes `start..end` of `file` again where they are in memory, after a call changed
    /// them in SnapFS. Nothing else may have changed since the last [`Self::save`].
    ///
    /// The change can't be undone. So if there is not enough memory or SnapFS can't read the
    /// file, the pages are unmapped, and the next access to one of them loads it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn refresh<S: VmSpaceOps, F: FsOps>(
        &mut self,
        procs: &mut ProcessTable,
        space: &mut S,
        alloc: &mut FrameAllocator,
        fs: &mut F,
        file: ObjHandle,
        start: u64,
        end: u64,
    ) -> Result<(), Errno> {
        if start >= end || self.reload(space, fs, file, start, end).is_ok() {
            return Ok(());
        }
        self.unmap_from(procs, space, alloc, file, start / PAGE_SIZE, false)
    }

    fn reload<S: VmSpaceOps, F: FsOps>(
        &mut self,
        space: &mut S,
        fs: &mut F,
        file: ObjHandle,
        start: u64,
        end: u64,
    ) -> Result<(), Errno> {
        let last = (end - 1) / PAGE_SIZE;
        let is_old = |(key, _): &(&FileCacheKey, _)| key.page_index <= last;
        let pages = self.frames.range(pages_of(file, start / PAGE_SIZE));
        let mut pages = pages.take_while(is_old).peekable();
        if pages.peek().is_none() {
            return Ok(());
        }
        let mut scratch = alloc_page_scratch()?;
        for (key, frame) in pages {
            #[cfg(test)]
            if self.fail_reload_at == Some(key.page_index) {
                self.fail_reload_at = None;
                return Err(Errno::ENOMEM);
            }
            let offset = key.page_index * PAGE_SIZE;
            read_file_page_zero_filled(fs, file, offset, &mut scratch)?;
            space
                .write_untyped(frame.gpa(), &scratch)
                .map_err(Errno::from)?;
        }
        Ok(())
    }

    /// Returns `true` if so many pages are in memory that [`Self::unload`] should free them.
    ///
    /// If almost all of [`Limits::most`] can't be saved, that is never the case. Then processes get
    /// errors for the pages for which there is no room, which is better than to load and unload the
    /// same pages forever.
    pub(crate) fn are_too_many(&self) -> bool {
        let limit = match self.kept {
            0 => self.limits.loaded,
            kept => self.limits.loaded.max(kept + self.limits.step),
        };
        self.frames.len() > limit
    }

    /// Saves all pages, unmaps and frees them. The next access to one of them loads it. Pages with
    /// changes that can't be saved stay.
    pub(crate) fn unload<S: VmSpaceOps, F: FsOps>(
        &mut self,
        procs: &mut ProcessTable,
        space: &mut S,
        alloc: &mut FrameAllocator,
        fs: &mut F,
        now_ns: u64,
    ) -> Result<(), Errno> {
        let saved = self.save(procs, space, fs, now_ns, None);
        let mut next = self.frames.first_key_value().map(|(key, _)| key.handle);
        while let Some(file) = next {
            self.unmap_from(procs, space, alloc, file, 0, true)?;
            let behind = (Bound::Excluded(*pages_of(file, 0).end()), Bound::Unbounded);
            next = self.frames.range(behind).next().map(|(key, _)| key.handle);
        }
        self.kept = self.frames.len();
        saved
    }

    /// Unmaps the pages of `file` from page `first` on and frees them. With `keep_changed`, those
    /// that are not saved stay.
    #[allow(clippy::too_many_arguments)]
    fn unmap_from<S: VmSpaceOps>(
        &mut self,
        procs: &mut ProcessTable,
        space: &mut S,
        alloc: &mut FrameAllocator,
        file: ObjHandle,
        first: u64,
        keep_changed: bool,
    ) -> Result<(), Errno> {
        let stays = |pages: &Self, page_index| {
            let handle = file;
            keep_changed && pages.is_changed(&FileCacheKey { handle, page_index })
        };
        for (asid, vmas) in procs.addr_spaces_mut() {
            let stays = |page_index| stays(self, page_index);
            vmas.unmap_shared_file(space, alloc, asid, file, first, stays)?;
        }
        let mut from = first;
        while let Some((&key, _)) = self.frames.range(pages_of(file, from)).next() {
            if !stays(self, key.page_index) {
                self.remove(space, alloc, key)?;
            }
            from = key.page_index + 1;
        }
        Ok(())
    }

    /// Updates the mappings of `file` after its size was changed from `old_size` to `size`. Pages
    /// behind the new end are unmapped, so that an access to them is an error, as on Linux.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resize<S: VmSpaceOps, F: FsOps>(
        &mut self,
        procs: &mut ProcessTable,
        space: &mut S,
        alloc: &mut FrameAllocator,
        fs: &mut F,
        file: ObjHandle,
        old_size: u64,
        size: u64,
    ) -> Result<(), Errno> {
        let first = size.div_ceil(PAGE_SIZE);
        if self.frames.range(pages_of(file, first)).next().is_some() {
            self.unmap_from(procs, space, alloc, file, first, false)?;
            fs.set_held_space(self.blocks_to_save());
        }
        // Behind the old or the new end, the last page can have bytes that are not in the file.
        let end = size.min(old_size);
        let start = end / PAGE_SIZE * PAGE_SIZE;
        self.refresh(procs, space, alloc, fs, file, start, end)
    }

    fn remove<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        key: FileCacheKey,
    ) -> Result<(), Errno> {
        if self.is_changed(&key) {
            self.kept = 0;
        }
        self.remove_changed(key);
        self.without_space.remove(&key);
        if let Some(frame) = self.frames.remove(&key) {
            alloc
                .dec_ref_and_scrub(frame.gpa(), space)
                .map_err(Errno::from)?;
        }
        Ok(())
    }

    /// Saves and frees the pages that no process maps any more.
    ///
    /// Pages for which there is no space stay until there is some, up to [`Limits::unsaved`]. The
    /// program that changed them may be gone, so another failure is kept for the next
    /// [`Self::take_error`] of the file.
    pub(crate) fn release_unmapped<S: VmSpaceOps, F: FsOps>(
        &mut self,
        procs: &mut ProcessTable,
        space: &mut S,
        alloc: &mut FrameAllocator,
        fs: &mut F,
        now_ns: u64,
    ) {
        if self.frames.is_empty() {
            return;
        }
        self.collect_changed(procs, fs);
        let mut next = self.frames.first_key_value().map(|(&key, _)| key);
        while let Some(from) = next {
            let mut run: Vec<FileCacheKey> = Vec::new();
            next = None;
            for (&key, frame) in self.frames.range(from..) {
                if run.len() == SAVE_RUN_PAGES || !run.last().is_none_or(|last| last.is_before(key))
                {
                    next = Some(key);
                    break;
                }
                if alloc.ref_count(frame.gpa()) == Ok(1) {
                    run.push(key);
                }
            }
            self.save_and_free(space, alloc, fs, now_ns, &run);
        }
        fs.set_held_space(self.blocks_to_save());
    }

    /// Frees the pages of files that SnapFS doesn't have any more. No process has them mapped, but
    /// there was no space to save them.
    pub(crate) fn forget_deleted<S: VmSpaceOps, F: FsOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        fs: &mut F,
    ) {
        for has_space in [true, false] {
            let mut from = None;
            while let Some(run) = self.next_run(has_space, None, from) {
                from = run.last().copied();
                let file = run.first().map(|key| key.handle);
                if file.is_some_and(|file| fs.getattr(file) == Err(FsError::NotFound)) {
                    for key in run {
                        let _ = self.remove(space, alloc, key);
                    }
                }
            }
        }
        fs.set_held_space(self.blocks_to_save());
    }

    fn save_and_free<S: VmSpaceOps, F: FsOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        fs: &mut F,
        now_ns: u64,
        run: &[FileCacheKey],
    ) {
        let Some(file) = run.first().map(|key| key.handle) else {
            return;
        };
        let state = |pages: &Self, key: &_| (pages.changed.contains(key), pages.is_changed(key));
        let parts = run.chunk_by(|a, b| state(self, a) == state(self, b));
        let parts: Vec<&[FileCacheKey]> = parts.collect();
        let mut res = Ok(());
        for part in parts {
            if part.first().is_some_and(|key| self.is_changed(key)) {
                let saved = self.save_run(space, fs, now_ns, part);
                if saved == Err(Errno::ENOSPC) && self.without_space.len() <= self.limits.unsaved {
                    continue;
                }
                res = res.and(saved);
            }
            for &key in part {
                res = res.and(self.remove(space, alloc, key));
            }
        }
        if let Err(err) = res {
            if self.errors.len() >= MAX_SAVE_ERRORS {
                self.errors.pop_first();
            }
            self.errors.insert(file, err);
        }
    }
}

/// Writes `bytes` to a file. If there is too little space, it commits once, which frees the old
/// copies of blocks, and tries again.
fn write_all<F: FsOps>(
    fs: &mut F,
    file: ObjHandle,
    start: u64,
    bytes: &[u8],
    now_ns: u64,
) -> Result<(), Errno> {
    let mut done = 0;
    let mut has_committed = false;
    while done < bytes.len() {
        match fs.write(file, start + done as u64, &bytes[done..], now_ns) {
            Ok(0) => return Err(Errno::EIO),
            Ok(n) => {
                done += n;
                has_committed = false;
            }
            Err(FsError::NoSpace) if !has_committed => {
                fs.sync(now_ns).map_err(Errno::from)?;
                has_committed = true;
            }
            Err(err) => return Err(Errno::from(err)),
        }
    }
    Ok(())
}

/// Returns the frame of a page of a file, and loads it if it is not in memory. Then it adds the page
/// to `loaded`.
#[allow(clippy::too_many_arguments)]
fn load_page<S: VmSpaceOps, F: FsOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    cache: &mut FilePageCache,
    fs: &mut F,
    key: FileCacheKey,
    scratch: &mut [u8],
    loaded: &mut Vec<FileCacheKey>,
) -> Result<PageFrame, Errno> {
    if let Some(frame) = cache.shared.frame(key) {
        return Ok(frame);
    }
    if cache.shared.frames.len() >= cache.shared.limits.most {
        return Err(Errno::ENOMEM);
    }
    loaded.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
    let start = key.page_index * PAGE_SIZE;
    // A clean page would be out of date after the first change here, and the times of the file
    // don't always show that. While the shared page is there, no new clean one gets in.
    cache.invalidate_range(key.handle, start, PAGE_SIZE, space, alloc)?;
    read_file_page_zero_filled(fs, key.handle, start, scratch)?;
    let frame = alloc.alloc().map_err(Errno::from)?;
    if let Err(err) = space.write_untyped(frame.gpa(), scratch) {
        let _ = alloc.dec_ref_and_scrub(frame.gpa(), space);
        return Err(Errno::from(err));
    }
    cache.shared.frames.insert(key, frame);
    loaded.push(key);
    Ok(frame)
}

/// Resolves a page fault at `page_va` in a `MAP_SHARED` mapping of a file, which starts at
/// `vma_start`. The caller has checked that the mapping allows the access.
///
/// Fails with [`Errno::ENOSPC`] if SnapFS has no space to save the page later.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_shared_page_fault<S: VmSpaceOps, F: FsOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    cache: &mut FilePageCache,
    fs: &mut F,
    asid: u16,
    fault_addr: u64,
    page_va: u64,
    is_write: bool,
) -> Result<FileFaultOutcome, Errno> {
    let mut loaded = Vec::new();
    let res = map_shared_page(
        space,
        alloc,
        vmas,
        cache,
        fs,
        asid,
        fault_addr,
        page_va,
        is_write,
        &mut loaded,
    );
    // Pages that could not be mapped after all must not stay in memory. They have not changed.
    for key in loaded {
        let frame = cache.shared.frame(key);
        if frame.is_some_and(|frame| alloc.ref_count(frame.gpa()) == Ok(1)) {
            let _ = cache.shared.remove(space, alloc, key);
        }
    }
    if res.is_err() {
        fs.set_held_space(cache.shared.blocks_to_save());
    }
    res
}

/// Does the work of [`resolve_shared_page_fault`]. Adds the pages that it reads from SnapFS to
/// `loaded`. If it fails, some of them may not be mapped, and there may be too much space held.
#[allow(clippy::too_many_arguments)]
fn map_shared_page<S: VmSpaceOps, F: FsOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    cache: &mut FilePageCache,
    fs: &mut F,
    asid: u16,
    fault_addr: u64,
    page_va: u64,
    is_write: bool,
    loaded: &mut Vec<FileCacheKey>,
) -> Result<FileFaultOutcome, Errno> {
    let vma = vmas.find(page_va).ok_or(Errno::EFAULT)?;
    let (vma_start, vma_end, vma_prot) = (vma.start, vma.end, vma.prot);
    let backing = vma.file_backing.ok_or(Errno::EFAULT)?;
    let slot = vma.page_slot(page_va).ok_or(Errno::EFAULT)?;

    let attr = fs.getattr(backing.handle).map_err(Errno::from)?;
    if attr.obj_type != ObjectType::FileData {
        return Err(Errno::ENODEV);
    }
    let key_of = |va: u64| {
        let key = backing.page_key(va - vma_start)?;
        (key.page_index < attr.size.div_ceil(PAGE_SIZE)).then_some(key)
    };
    let Some(key) = key_of(page_va) else {
        return Ok(FileFaultOutcome::Sigbus {
            fault_addr,
            page_va,
        });
    };
    let mut scratch = alloc_page_scratch()?;

    if is_write {
        if matches!(slot, PageSlot::Present { cow: false, .. }) {
            return Err(Errno::EACCES);
        }
        let frame = match slot {
            PageSlot::Present { frame, .. } => frame,
            PageSlot::DemandZero => load_page(space, alloc, cache, fs, key, &mut scratch, loaded)?,
        };
        cache.shared.set_changed(fs, key)?;
        let prot = effective_pte_prot(vma_prot, false);
        if slot.is_present() {
            check_single_mmu_progress(space.protect(asid, page_va, frame.gpa(), prot))
                .map_err(Errno::from)?;
        } else {
            map_pages(space, alloc, vmas, asid, prot, false, &[(page_va, frame)])?;
        }
        vmas.set_page_slot_unchecked(page_va, PageSlot::Present { frame, cow: false })?;
        return Ok(FileFaultOutcome::SharedAccess { page_va, frame });
    }

    match slot {
        PageSlot::DemandZero => {}
        PageSlot::Present { cow: true, .. } => return Err(Errno::EACCES),
        PageSlot::Present { frame, cow: false } => {
            // To be executed, a page has to lose its write access (W^X).
            let prot = effective_pte_prot(vma_prot, true);
            check_single_mmu_progress(space.protect(asid, page_va, frame.gpa(), prot))
                .map_err(Errno::from)?;
            vmas.set_page_slot_unchecked(page_va, PageSlot::Present { frame, cow: true })?;
            return Ok(FileFaultOutcome::SharedAccess { page_va, frame });
        }
    }
    let cached = cache.shared.frame(key).is_some();
    let frame = load_page(space, alloc, cache, fs, key, &mut scratch, loaded)?;
    let mut pages = Vec::new();
    pages
        .try_reserve_exact(FAULT_AROUND_PAGES)
        .map_err(|_| Errno::ENOMEM)?;
    pages.push((page_va, frame));
    let (window_start, window_end) = compute_fault_around_window(page_va, vma_start, vma_end);
    let mut cache_hits = usize::from(cached);
    let mut skipped_resident = 0;
    for va in (window_start..window_end).step_by(PAGE_SIZE as usize) {
        if va == page_va {
            continue;
        }
        if vmas.page_slot(va).is_some_and(|(_, _, s)| s.is_present()) {
            skipped_resident += 1;
            continue;
        }
        let Some(key) = key_of(va) else { break };
        let cached = cache.shared.frame(key).is_some();
        if !cached && cache.shared.are_too_many() {
            break;
        }
        // The process gets an error for one of these pages only if it uses it.
        let Ok(frame) = load_page(space, alloc, cache, fs, key, &mut scratch, loaded) else {
            break;
        };
        cache_hits += usize::from(cached);
        pages.push((va, frame));
    }
    let prot = effective_pte_prot(vma_prot, true);
    if map_pages(space, alloc, vmas, asid, prot, true, &pages).is_err() {
        pages.truncate(1);
        map_pages(space, alloc, vmas, asid, prot, true, &pages)?;
    }
    Ok(FileFaultOutcome::FileReadFaultAround {
        page_va,
        window_start,
        window_end,
        mapped_pages: pages.len(),
        skipped_resident,
        cache_hits,
        cache_misses: pages.len().saturating_sub(cache_hits),
        batch_calls: 1,
    })
}

/// Maps `pages`, all or none of them.
fn map_pages<S: VmSpaceOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    asid: u16,
    prot: ProtFlags,
    cow: bool,
    pages: &[(u64, PageFrame)],
) -> Result<(), Errno> {
    let mut ops = [MmuOp::unmap(0); FAULT_AROUND_PAGES];
    let ops = ops.get_mut(..pages.len()).ok_or(Errno::EINVAL)?;
    for (op, (va, frame)) in ops.iter_mut().zip(pages) {
        *op = MmuOp::map(*va, frame.gpa(), prot);
    }
    let (applied, res) = run_map_batch_resumable(space, asid, ops);
    if let Err(err) = res {
        crate::vm_mappings::unmap_applied_ops(space, asid, &ops[..applied]);
        return Err(Errno::from(err));
    }
    for &(va, frame) in pages {
        alloc.inc_ref(frame.gpa()).map_err(Errno::from)?;
        vmas.set_page_slot_unchecked(va, PageSlot::Present { frame, cow })?;
    }
    Ok(())
}

impl FileMmapBacking {
    /// Returns the page of the file that is `byte_delta` bytes into the mapping.
    pub(crate) fn page_key(&self, byte_delta: u64) -> Option<FileCacheKey> {
        Some(FileCacheKey {
            handle: self.handle,
            page_index: self.offset.checked_add(byte_delta)? / PAGE_SIZE,
        })
    }
}
