//! Pages of files that processes map with `MAP_SHARED`.
//!
//! All these mappings of a file use the same frames, so each process sees at once what another
//! one writes. SnapFS has its own copy of the contents, which `read` and `write` use. The kernel
//! runs on one vCPU and doesn't switch tasks inside a system call, so the two agree if it
//!
//! - saves the changed pages before a call that reads or changes the file
//!   ([`SharedFilePages::save`]), and
//! - loads the pages again that a call has changed ([`SharedFilePages::refresh`] and
//!   [`SharedFilePages::resize`]). If that fails, it unmaps them, and the next access loads them.
//!
//! A page is mapped without write access until a process writes to it. The fault marks the page as
//! changed, and saving it takes the write access away again. Pages stay in memory while they are
//! mapped. Those that no process maps any more are saved and freed after the call that unmapped
//! them ([`SharedFilePages::release_unmapped`]).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::ops::RangeInclusive;

use frame_api::VmSpaceOps;
use hv_abi::{MmuOp, ProtFlags, PAGE_SIZE};
use snapfs_core::{FsOps, ObjHandle, ObjectType};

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

/// Pages of a file whose block pointers are in one indirect block.
const PAGES_PER_INDIRECT: u64 = 64;

/// Most files for which a failed save is remembered.
const MAX_SAVE_ERRORS: usize = 64;

/// The frames of all files with `MAP_SHARED` mappings. It owns one reference to each.
#[derive(Debug, Default)]
pub struct SharedFilePages {
    frames: BTreeMap<FileCacheKey, PageFrame>,
    /// Pages that may differ from what SnapFS has.
    changed: BTreeSet<FileCacheKey>,
    /// Indirect blocks that saving `changed` rewrites, not counting the levels above.
    changed_indirect: u64,
    /// Blocks that SnapFS keeps free for `changed`. They are too few if the kernel wrote to a page
    /// while the disk was full.
    held_blocks: u64,
    /// Files that lost changes because saving them failed, until a process asks.
    errors: BTreeMap<ObjHandle, Errno>,
    /// Page index at which the next [`Self::reload`] that gets there fails.
    #[cfg(test)]
    pub(crate) fail_reload_at: Option<u64>,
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
    pub(crate) fn has_pages_of(&self, file: ObjHandle) -> bool {
        self.frames.range(pages_of(file, 0)).next().is_some()
    }

    /// Returns the frame of a page that is in memory.
    pub(crate) fn frame(&self, key: FileCacheKey) -> Option<PageFrame> {
        self.frames.get(&key).copied()
    }

    /// Returns the error with which changes to `file` were lost, once.
    pub(crate) fn take_error(&mut self, file: ObjHandle) -> Result<(), Errno> {
        self.errors.remove(&file).map_or(Ok(()), Err)
    }

    fn indirect_has_changes(&self, key: FileCacheKey) -> bool {
        let first = key.page_index / PAGES_PER_INDIRECT * PAGES_PER_INDIRECT;
        let page = |page_index| FileCacheKey { page_index, ..key };
        let range = page(first)..=page(first + (PAGES_PER_INDIRECT - 1));
        self.changed.range(range).next().is_some()
    }

    /// Returns how many blocks saving all changed pages and `more` takes.
    fn blocks_to_save(&self, more: u64) -> u64 {
        // Two levels of indirect blocks. Those above that are few.
        let indirect = 2 * (self.changed_indirect + more);
        self.changed.len() as u64 + more + indirect
    }

    /// Has SnapFS keep enough free blocks for all changed pages and `more`.
    fn hold_space<F: FsOps>(&mut self, fs: &mut F, more: u64) -> Result<(), Errno> {
        self.hold_blocks(fs, self.blocks_to_save(more))
    }

    fn hold_blocks<F: FsOps>(&mut self, fs: &mut F, blocks: u64) -> Result<(), Errno> {
        fs.hold_space(blocks).map_err(Errno::from)?;
        self.held_blocks = blocks;
        Ok(())
    }

    fn set_changed(&mut self, key: FileCacheKey) {
        if !self.indirect_has_changes(key) {
            self.changed_indirect += 1;
        }
        self.changed.insert(key);
    }

    fn set_saved(&mut self, key: FileCacheKey) {
        if self.changed.remove(&key) && !self.indirect_has_changes(key) {
            self.changed_indirect -= 1;
        }
    }

    /// Marks pages that the kernel has written to without access to SnapFS, and holds space for
    /// them if there is any.
    fn collect_changed<F: FsOps>(&mut self, procs: &mut ProcessTable, fs: &mut F) {
        let before = self.changed.len();
        for key in procs.take_changed_file_pages() {
            if self.frames.contains_key(&key) {
                self.set_changed(key);
            }
        }
        if self.changed.len() > before {
            let _ = self.hold_space(fs, 0);
        }
    }

    /// Saves the changed pages of `file` in SnapFS, or those of all files.
    pub(crate) fn save<S: VmSpaceOps, F: FsOps>(
        &mut self,
        procs: &mut ProcessTable,
        space: &mut S,
        fs: &mut F,
        now_ns: u64,
        file: Option<ObjHandle>,
    ) -> Result<(), Errno> {
        if self.frames.is_empty() {
            return Ok(());
        }
        self.collect_changed(procs, fs);
        let mut next = match file {
            Some(file) => Some(file),
            None => self.changed.first().map(|key| key.handle),
        };
        while let Some(handle) = next {
            if self.changed.range(pages_of(handle, 0)).next().is_some() {
                for (asid, vmas) in procs.addr_spaces_mut() {
                    vmas.protect_shared_file(space, asid, handle)?;
                }
                let size = fs.getattr(handle).map_err(Errno::from)?.size;
                let mut first = 0;
                while let Some(run) = self.next_run(handle, first) {
                    first = run.last().map_or(u64::MAX, |key| key.page_index + 1);
                    self.save_run(space, fs, now_ns, size, &run)?;
                }
            }
            next = match file {
                Some(_) => None,
                None => self.changed.first().map(|key| key.handle),
            };
        }
        Ok(())
    }

    /// Returns the first changed pages of `file` from page `first` on that follow each other.
    fn next_run(&self, file: ObjHandle, first: u64) -> Option<Vec<FileCacheKey>> {
        let mut run: Vec<FileCacheKey> = Vec::new();
        for &key in self.changed.range(pages_of(file, first)) {
            let follows = |last: &FileCacheKey| last.page_index + 1 == key.page_index;
            if run.len() == SAVE_RUN_PAGES || !run.last().is_none_or(follows) {
                break;
            }
            run.push(key);
        }
        (!run.is_empty()).then_some(run)
    }

    /// Writes a run of changed pages of a file of `size` bytes to SnapFS.
    fn save_run<S: VmSpaceOps, F: FsOps>(
        &mut self,
        space: &S,
        fs: &mut F,
        now_ns: u64,
        size: u64,
        run: &[FileCacheKey],
    ) -> Result<(), Errno> {
        let Some(&first) = run.first() else {
            return Ok(());
        };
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

        let before = self.blocks_to_save(0);
        for &key in run {
            self.set_saved(key);
        }
        // The space for this run is free to use now. If there is too little for all changed pages,
        // the other ones lack it.
        let rest = self.blocks_to_save(0);
        let held = self.held_blocks.saturating_sub(before - rest).min(rest);
        let res = self.hold_blocks(fs, held).and_then(|()| {
            let mut done = 0;
            while done < len {
                match fs.write(first.handle, start + done as u64, &buf[done..len], now_ns) {
                    Ok(0) => return Err(Errno::EIO),
                    Ok(n) => done += n,
                    Err(err) => return Err(Errno::from(err)),
                }
            }
            Ok(())
        });
        if res.is_err() {
            for &key in run {
                self.set_changed(key);
            }
            let _ = self.hold_space(fs, 0);
        }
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
        self.unmap_from(procs, space, alloc, file, start / PAGE_SIZE)
    }

    fn reload<S: VmSpaceOps, F: FsOps>(
        &mut self,
        space: &mut S,
        fs: &mut F,
        file: ObjHandle,
        start: u64,
        end: u64,
    ) -> Result<(), Errno> {
        let mut scratch = alloc_page_scratch()?;
        let last = (end - 1) / PAGE_SIZE;
        for (key, frame) in self.frames.range(pages_of(file, start / PAGE_SIZE)) {
            if key.page_index > last {
                break;
            }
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

    /// Unmaps the pages of `file` from page `first` on, which are saved or not needed any more,
    /// and frees them.
    fn unmap_from<S: VmSpaceOps>(
        &mut self,
        procs: &mut ProcessTable,
        space: &mut S,
        alloc: &mut FrameAllocator,
        file: ObjHandle,
        first: u64,
    ) -> Result<(), Errno> {
        for (asid, vmas) in procs.addr_spaces_mut() {
            vmas.unmap_shared_file(space, alloc, asid, file, first)?;
        }
        while let Some((&key, _)) = self.frames.range(pages_of(file, first)).next() {
            self.remove(space, alloc, key)?;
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
            self.unmap_from(procs, space, alloc, file, first)?;
            let _ = self.hold_space(fs, 0);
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
        self.set_saved(key);
        if let Some(frame) = self.frames.remove(&key) {
            alloc
                .dec_ref_and_scrub(frame.gpa(), space)
                .map_err(Errno::from)?;
        }
        Ok(())
    }

    /// Saves and frees the pages that no process maps any more.
    ///
    /// The program that changed them may be gone, so a failure is kept for the next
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
                let follows = |last: &FileCacheKey| {
                    last.handle == key.handle && last.page_index + 1 == key.page_index
                };
                if run.len() == SAVE_RUN_PAGES || !run.last().is_none_or(follows) {
                    next = Some(key);
                    break;
                }
                if alloc.ref_count(frame.gpa()) == Ok(1) {
                    run.push(key);
                }
            }
            self.save_and_free(space, alloc, fs, now_ns, &run);
        }
        let _ = self.hold_space(fs, 0);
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
        let changed = |pages: &Self, key: &FileCacheKey| pages.changed.contains(key);
        let mut res = Ok(());
        if run.iter().any(|key| changed(self, key)) {
            let size = fs.getattr(file).map(|attr| attr.size);
            let same = |a: &_, b: &_| changed(self, a) == changed(self, b);
            let parts: Vec<&[FileCacheKey]> = run.chunk_by(same).collect();
            for part in parts {
                if part.first().is_some_and(|key| changed(self, key)) {
                    let saved = size
                        .map_err(Errno::from)
                        .and_then(|size| self.save_run(space, fs, now_ns, size, part));
                    res = res.and(saved);
                }
            }
        }
        for &key in run {
            res = res.and(self.remove(space, alloc, key));
        }
        if let Err(err) = res {
            if self.errors.len() >= MAX_SAVE_ERRORS {
                self.errors.pop_first();
            }
            self.errors.insert(file, err);
        }
    }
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
    loaded.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
    read_file_page_zero_filled(fs, key.handle, key.page_index * PAGE_SIZE, scratch)?;
    let frame = cache.alloc_frame_with_reclaim(space, alloc)?;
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
        let _ = cache.shared.hold_space(fs, 0);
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
        if !cache.shared.changed.contains(&key) {
            cache.shared.hold_space(fs, 1)?;
        }
        let frame = match slot {
            PageSlot::Present { frame, .. } => frame,
            PageSlot::DemandZero => load_page(space, alloc, cache, fs, key, &mut scratch, loaded)?,
        };
        let prot = effective_pte_prot(vma_prot, false);
        if slot.is_present() {
            check_single_mmu_progress(space.protect(asid, page_va, frame.gpa(), prot))
                .map_err(Errno::from)?;
        } else {
            map_pages(space, alloc, vmas, asid, prot, false, &[(page_va, frame)])?;
        }
        cache.shared.set_changed(key);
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
