//! File-backed `MAP_PRIVATE` mappings with bounded page cache and 16-page fault-around.
//!
//! Implements POSIX `MAP_PRIVATE` file `mmap` (design §5 & §7.1) over [`snapfs_core::FsOps`],
//! [`VmMapSet`], and [`FrameAllocator`] under `#![no_std]` and `#![forbid(unsafe_code)]`.
//!
//! # Key invariants
//!
//! - **Close independence:** [`FileMmapBacking`] snapshots the generation-tagged SnapFS
//!   [`ObjHandle`], file offset, and mapping flags so closing `fd` after `mmap` leaves the
//!   mapping valid.
//! - **Single-source-of-truth refcounts:** Every entry in [`FilePageCache`] owns exactly one
//!   [`FrameAllocator`] reference to its 4 KiB frame, and each [`PageSlot::Present`] entry in a
//!   [`crate::VmMapping`] owns one reference. Therefore:
//!   - `alloc.ref_count(gpa) == 1` means the cached page is unreferenced by any VMA and can be
//!     evicted. It stays in memory, because programs such as compilers run again and again. But
//!     [`FrameAllocator::alloc`] takes it back when no page is free, so idle file pages never
//!     starve other allocations.
//!   - `alloc.ref_count(gpa) >= 2` means at least one VMA maps the cached page, guaranteeing
//!     [`crate::page_fault::resolve_page_fault`] always takes the `CowCopied` path and never
//!     mutates the shared cache frame in place via `CowUpgraded`.
//! - **Freshness validation:** Each cached entry stores a metadata stamp (`size`, `mtime_ns`,
//!   `ctime_ns`). On every fault hit, stale unreferenced entries are evicted and reloaded, while
//!   stale referenced entries are bypassed so existing mappers keep their snapshot and new faults
//!   never observe stale bytes or stale zero-filled EOF tails.
//! - **16-page fault-around in one `MmuBatch`:** Read/exec faults align a window of up to
//!   [`FAULT_AROUND_PAGES`] (16) contiguous pages clamped strictly to the enclosing VMA, skip
//!   already-resident slots and pages beyond EOF, load missing pages through [`FilePageCache`],
//!   and install all ready pages read-only (`effective_pte_prot(vma_prot, true)`) in a single
//!   `VmSpaceOps::map_batch` call (resuming cleanly on partial `MmuProgress`, and retrying the
//!   faulting page alone if a speculative neighbor hits PT-quota `ENOMEM`).
//! - **EOF / `SIGBUS` / unlink:** Partial final pages are zero-filled to `PAGE_SIZE`; faulting on
//!   a whole page starting at or past EOF returns [`FileFaultOutcome::Sigbus`]. The agent kernel
//!   keeps an unlinked file until nothing maps it (`ProcessTable::files_in_use`). Without that,
//!   SnapFS frees it once `nlink == 0`, and unfaulted pages then return `Err(Errno::ENOENT)`.
//!   Callers should deliver `SIGBUS` for both [`FileFaultOutcome::Sigbus`] and fault-time
//!   `ENOENT`/`EIO`.

use alloc::vec::Vec;
use core::ops::RangeInclusive;

use frame_api::{FrameError, VmSpaceOps};
use hv_abi::{HvStatus, MmuOp, MmuProgress, ProtFlags, MMU_WORK_BUDGET, PAGE_SIZE, USER_VA_LIMIT};
use snapfs_core::{FileAttr, FsOps, ObjHandle, ObjectType};

use crate::errno::Errno;
use crate::fd_table::{FDTable, OfdKind};
use crate::frame_alloc::{FrameAllocator, PageFrame};
use crate::page_fault::{resolve_page_fault, PageFaultErrorCode, PageFaultOutcome};
use crate::shared_files::{resolve_shared_page_fault, SharedFilePages};
use crate::task::is_valid_user_asid;
use crate::vm_mappings::{
    align_down_page, align_up_page, effective_pte_prot, unmap_applied_ops, MmapFlags, PageSlot,
    VmMapSet,
};

/// Maximum contiguous 4 KiB pages populated in one fault-around `MmuBatch` (design §7.1).
pub const FAULT_AROUND_PAGES: usize = 16;

/// Linux x86-64 `SIGBUS` signal number delivered when faulting completely beyond EOF.
pub const SIGBUS: i32 = 7;

/// Default maximum number of 4 KiB frames retained in [`FilePageCache`].
pub const DEFAULT_FILE_PAGE_CACHE_CAPACITY: usize = 256;

const _: () = assert!(FAULT_AROUND_PAGES > 0);
const _: () = assert!(FAULT_AROUND_PAGES <= MMU_WORK_BUDGET as usize);

/// Immutable snapshot of a file-backed `MAP_PRIVATE` mapping stored on a [`crate::VmMapping`].
///
/// Captures the SnapFS [`ObjHandle`] directly so later `close(fd)` does not invalidate the
/// mapping (POSIX `mmap(2)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileMmapBacking {
    /// Generation-tagged SnapFS handle for the mapped regular file.
    pub handle: ObjHandle,
    /// Page-aligned byte offset into the file corresponding to `VmMapping::start`.
    pub offset: u64,
    /// Snapshot of normalized mapping flags at `mmap` time (e.g., [`MmapFlags::PRIVATE`]).
    pub flags: MmapFlags,
    /// `true` if `mprotect` may give a `MAP_SHARED` mapping write access: the file was open for
    /// writing at `mmap` time.
    pub may_write: bool,
    /// The [`crate::OpenFileDesc::lock_id`] of the open file if it was open for writing, or 0. The
    /// mapping keeps that open file in use, which decides when `inotify` reports its end.
    pub writer: u64,
}

impl FileMmapBacking {
    /// Returns a copy with `offset` advanced by `byte_delta` (used when splitting a VMA).
    ///
    /// Returns `None` if `byte_delta` is not [`PAGE_SIZE`]-aligned or `offset + byte_delta`
    /// overflows `u64`.
    pub const fn checked_advance(self, byte_delta: u64) -> Option<Self> {
        if !byte_delta.is_multiple_of(PAGE_SIZE) {
            return None;
        }
        match self.offset.checked_add(byte_delta) {
            Some(offset) => Some(Self {
                handle: self.handle,
                offset,
                flags: self.flags,
                may_write: self.may_write,
                writer: self.writer,
            }),
            None => None,
        }
    }

    /// Returns `true` if `other` seamlessly continues `self` immediately after `self_len` bytes.
    pub const fn is_contiguous_with(self, self_len: u64, other: Self) -> bool {
        if self.handle.id.0 != other.handle.id.0
            || self.handle.generation != other.handle.generation
            || self.flags.bits() != other.flags.bits()
            || self.may_write != other.may_write
            || self.writer != other.writer
        {
            return false;
        }
        match self.offset.checked_add(self_len) {
            Some(expected) => expected == other.offset,
            None => false,
        }
    }
}

/// Arguments passed to [`mmap_file`] (and unified `mmap` dispatch in `LX18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmapArgs {
    /// Requested virtual address (`0` for unhinted placement; exact for `FIXED`/`FIXED_NOREPLACE`).
    pub addr: u64,
    /// Mapping length in bytes (must be non-zero; rounded up to [`PAGE_SIZE`]).
    pub len: u64,
    /// Logical protection flags (`READ`, `WRITE`, `EXEC`, or `NONE`).
    pub prot: ProtFlags,
    /// Mapping flags (`PRIVATE`, optional `FIXED` / `FIXED_NOREPLACE`).
    pub flags: MmapFlags,
    /// Open file descriptor referencing a readable regular file.
    pub fd: i32,
    /// Page-aligned byte offset into the mapped file.
    pub offset: u64,
}

/// Lookup key identifying one 4 KiB page inside a SnapFS regular file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileCacheKey {
    /// Generation-tagged SnapFS file handle.
    pub handle: ObjHandle,
    /// Zero-based 4 KiB page index within the file (`file_offset / PAGE_SIZE`).
    pub page_index: u64,
}

/// Lifetime counters for [`FilePageCache`] activity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilePageCacheStats {
    /// Cache lookups served without calling `FsOps::read`.
    pub hits: u64,
    /// Cache lookups that missed and loaded from `FsOps::read`.
    pub misses: u64,
    /// Unreferenced entries evicted (or invalidated) from the cache.
    pub evictions: u64,
    /// Total bytes returned by `FsOps::read` while populating cache or private write pages.
    pub bytes_read: u64,
}

/// Metadata snapshot used to detect file writes or truncations affecting cached pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileStamp {
    size: u64,
    mtime_ns: u64,
    ctime_ns: u64,
}

impl FileStamp {
    pub(crate) const fn from_attr(attr: &FileAttr) -> Self {
        Self {
            size: attr.size,
            mtime_ns: attr.mtime_ns,
            ctime_ns: attr.ctime_ns,
        }
    }
}

/// Bounded, reference-counted cache of clean 4 KiB file pages backed by [`FrameAllocator`].
///
/// Each cached entry holds exactly one [`FrameAllocator`] reference. Entries with
/// `alloc.ref_count == 1` are unreferenced by any VMA and may be evicted and scrubbed cleanly;
/// entries with `alloc.ref_count >= 2` are actively mapped read-only in one or more VMAs.
///
/// The pages themselves are in [`FrameAllocator::file_pages`], so that an allocation can take one
/// back when no other page is free. This cache decides which pages get in, and checks that they
/// are fresh.
#[derive(Debug)]
pub struct FilePageCache {
    capacity: usize,
    stats: FilePageCacheStats,
    evict_skip_remaining: u32,
    /// Pages of files with `MAP_SHARED` mappings. They don't count towards `capacity`.
    pub(crate) shared: SharedFilePages,
}

impl Default for FilePageCache {
    fn default() -> Self {
        Self::new(DEFAULT_FILE_PAGE_CACHE_CAPACITY)
    }
}

impl FilePageCache {
    /// Creates an empty [`FilePageCache`] retaining at most `capacity` 4 KiB frames.
    ///
    /// A `capacity` of `0` acts as a pass-through (no frames are retained between faults).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            stats: FilePageCacheStats::default(),
            evict_skip_remaining: 0,
            shared: SharedFilePages::default(),
        }
    }

    /// Returns the maximum number of cached 4 KiB frames.
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns cumulative hit/miss/eviction/read counters.
    pub const fn stats(&self) -> FilePageCacheStats {
        self.stats
    }

    /// Notes that many pages may have lost their last mapping. So a full cache looks for one to
    /// evict again, also if it has just found none.
    pub(crate) fn pages_were_unmapped(&mut self) {
        self.evict_skip_remaining = 0;
    }

    /// Evicts and scrubs an entry that no VMA has mapped (`alloc.ref_count == 1`) and that was not
    /// used lately.
    ///
    /// Returns `Ok(None)` if there is no such entry. If scrubbing fails, the frame is lost, so that
    /// nobody can read its data.
    pub fn evict_one_unreferenced<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<Option<FileCacheKey>, Errno> {
        let Some((key, frame)) = alloc.take_unmapped_file_page() else {
            return Ok(None);
        };
        alloc
            .dec_ref_and_scrub(frame.gpa(), space)
            .map_err(Errno::from)?;
        self.stats.evictions = self.stats.evictions.saturating_add(1);
        Ok(Some(key))
    }

    /// Evicts and scrubs every cached entry not currently referenced by any VMA (`ref_count == 1`).
    #[cfg(test)]
    pub(crate) fn evict_unreferenced<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<usize, Errno> {
        let unmapped = |(_, frame): &(_, PageFrame)| alloc.ref_count(frame.gpa()) == Ok(1);
        let pages: Vec<_> = alloc.file_pages.iter().filter(unmapped).collect();
        for &(key, frame) in &pages {
            self.release_page(key, frame, space, alloc)?;
        }
        self.evict_skip_remaining = 0;
        Ok(pages.len())
    }

    /// Releases the cache's reference on every resident entry.
    ///
    /// Unreferenced entries (`ref_count == 1`) are scrubbed and freed immediately; entries still
    /// mapped by a VMA (`ref_count > 1`) have only the cache's reference decremented without
    /// scrubbing so active mappings remain intact.
    pub fn evict_all<S: VmSpaceOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<usize, Errno> {
        let mut released = 0;
        while let Some((key, frame)) = alloc.file_pages.first() {
            self.release_page(key, frame, space, alloc)?;
            released += 1;
        }
        Ok(released)
    }

    /// Invalidates all cached pages belonging to `handle` (e.g., after unlink or overwrite).
    ///
    /// Active VMA mappings retain their own frames untouched (`dec_ref_and_scrub` only scrubs on
    /// the final reference drop).
    pub fn invalidate_file<S: VmSpaceOps>(
        &mut self,
        handle: ObjHandle,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<usize, Errno> {
        self.invalidate_from_page(handle, 0, space, alloc)
    }

    /// Invalidates cached pages for `handle` with `page_index >= first_page` (e.g., on `truncate`).
    pub fn invalidate_from_page<S: VmSpaceOps>(
        &mut self,
        handle: ObjHandle,
        first_page: u64,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<usize, Errno> {
        self.release_pages(handle, first_page..=u64::MAX, space, alloc)
    }

    /// Invalidates cached pages for `handle` overlapping byte range `[offset, offset + len)`.
    ///
    /// Designed to be called from `write` / `pwrite64` / `writev` integration paths (`LX18`).
    /// Active VMA mappings keep their frames intact (`dec_ref_and_scrub` only scrubs on the final
    /// reference drop).
    pub fn invalidate_range<S: VmSpaceOps>(
        &mut self,
        handle: ObjHandle,
        offset: u64,
        len: u64,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<usize, Errno> {
        if len == 0 {
            return Ok(0);
        }
        let first_page = offset / PAGE_SIZE;
        let last_byte = offset.saturating_add(len - 1);
        let last_page = last_byte / PAGE_SIZE;
        self.release_pages(handle, first_page..=last_page, space, alloc)
    }

    /// Releases the cache's reference on these pages of a file, one by one, so that it needs no
    /// list of them. Returns how many there were.
    fn release_pages<S: VmSpaceOps>(
        &mut self,
        handle: ObjHandle,
        pages: RangeInclusive<u64>,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<usize, Errno> {
        let [first, last] =
            [*pages.start(), *pages.end()].map(|page_index| FileCacheKey { handle, page_index });
        let mut released = 0;
        while let Some((key, frame)) = alloc.file_pages.first_between(first, last) {
            self.release_page(key, frame, space, alloc)?;
            released += 1;
        }
        Ok(released)
    }

    /// Releases the cache's reference on one page.
    fn release_page<S: VmSpaceOps>(
        &mut self,
        key: FileCacheKey,
        frame: PageFrame,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<(), Errno> {
        alloc
            .dec_ref_and_scrub(frame.gpa(), space)
            .map_err(Errno::from)?;
        alloc.file_pages.remove(key);
        self.stats.evictions = self.stats.evictions.saturating_add(1);
        Ok(())
    }

    /// Reads a page of a file as processes see it, zero-filled behind the end of the file.
    ///
    /// Returns how many bytes of the file the page has.
    fn read_page<S: VmSpaceOps, F: FsOps>(
        &self,
        space: &S,
        fs: &mut F,
        key: FileCacheKey,
        dst: &mut [u8],
    ) -> Result<usize, Errno> {
        let read = read_file_page_zero_filled(fs, key.handle, key.page_index * PAGE_SIZE, dst)?;
        if let Some(frame) = self.shared.frame(key).filter(|_| read > 0) {
            space.read_untyped(frame.gpa(), dst).map_err(Errno::from)?;
        }
        Ok(read)
    }

    /// Looks up `key` and validates its metadata stamp against `stamp`.
    ///
    /// - If present and fresh: keeps it for longer and returns `Ok(Some(frame))`.
    /// - If present and stale with `ref_count == 1`: evicts & scrubs it immediately and returns
    ///   `Ok(None)` so the caller reloads fresh bytes from SnapFS.
    /// - If present and stale with `ref_count >= 2`: leaves the old entry intact for existing
    ///   mappers and returns `Ok(None)` so the caller loads fresh bytes bypassing the stale entry.
    fn lookup_matching<S: VmSpaceOps>(
        &mut self,
        key: FileCacheKey,
        stamp: FileStamp,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) -> Result<Option<(PageFrame, bool)>, Errno> {
        let Some(entry) = alloc.file_pages.touch(key) else {
            return Ok(None);
        };
        if entry.stamp == stamp {
            self.stats.hits = self.stats.hits.saturating_add(1);
            return Ok(Some((entry.frame, false)));
        }
        // Stale entry detected (file size, mtime, or ctime changed).
        if alloc.ref_count(entry.frame.gpa()) == Ok(1) {
            alloc
                .dec_ref_and_scrub(entry.frame.gpa(), space)
                .map_err(Errno::from)?;
            alloc.file_pages.remove(key);
            self.stats.evictions = self.stats.evictions.saturating_add(1);
            Ok(None)
        } else {
            // Existing VMA still owns a reference to the stale snapshot; bypass caching for the
            // new fault without disrupting the existing mapper.
            Ok(Some((entry.frame, true)))
        }
    }

    /// Loads `key` from the cache (when `stamp` matches) or from `fs.read` into a frame.
    ///
    /// Returns `Ok(None)` if reading at `key.page_index * PAGE_SIZE` yielded 0 bytes (at/past EOF).
    pub(crate) fn load_or_get_page<S: VmSpaceOps, F: FsOps>(
        &mut self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        fs: &mut F,
        key: FileCacheKey,
        stamp: FileStamp,
        scratch: &mut [u8],
    ) -> Result<Option<LoadedPage>, Errno> {
        let is_shared = self.shared.frame(key).is_some();
        let mut stale_referenced = false;
        if is_shared {
            // The shared page can be newer than what SnapFS and the cache have.
        } else if let Some((frame, is_stale_ref)) =
            self.lookup_matching(key, stamp, space, alloc)?
        {
            if !is_stale_ref {
                return Ok(Some(LoadedPage {
                    frame,
                    from_cache: true,
                    newly_cached: false,
                    bypass_cache: false,
                }));
            }
            stale_referenced = true;
        }

        if key.page_index.checked_mul(PAGE_SIZE).is_none() {
            return Ok(None);
        }

        let bytes_read = self.read_page(space, fs, key, scratch)?;
        if bytes_read == 0 {
            return Ok(None);
        }

        self.stats.misses = self.stats.misses.saturating_add(1);
        self.stats.bytes_read = self.stats.bytes_read.saturating_add(bytes_read as u64);

        let mut bypass_cache = self.capacity == 0 || stale_referenced || is_shared;
        if !bypass_cache && alloc.cached_pages() >= self.capacity {
            if self.evict_skip_remaining > 0 {
                self.evict_skip_remaining -= 1;
                bypass_cache = true;
            } else if self.evict_one_unreferenced(space, alloc)?.is_none() {
                if self.capacity > 256 {
                    self.evict_skip_remaining = 512;
                }
                bypass_cache = true;
            } else {
                self.evict_skip_remaining = 0;
            }
        } else if alloc.cached_pages() < self.capacity {
            self.evict_skip_remaining = 0;
        }

        let frame = alloc.alloc().map_err(Errno::from)?;
        if let Err(err) = space.write_untyped(frame.gpa(), scratch) {
            let _ = alloc.dec_ref_and_scrub(frame.gpa(), space);
            return Err(Errno::from(err));
        }

        let newly_cached = !bypass_cache && alloc.file_pages.insert(key, frame, stamp);
        bypass_cache = !newly_cached;

        Ok(Some(LoadedPage {
            frame,
            from_cache: false,
            newly_cached,
            bypass_cache,
        }))
    }

    pub(crate) fn discard_new_if_unreferenced<S: VmSpaceOps>(
        &mut self,
        key: FileCacheKey,
        space: &mut S,
        alloc: &mut FrameAllocator,
    ) {
        let Some(page) = alloc.file_pages.get(key) else {
            return;
        };
        if alloc.ref_count(page.frame.gpa()) == Ok(1)
            && alloc.dec_ref_and_scrub(page.frame.gpa(), space).is_ok()
        {
            alloc.file_pages.remove(key);
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct LoadedPage {
    pub(crate) frame: PageFrame,
    pub(crate) from_cache: bool,
    pub(crate) newly_cached: bool,
    pub(crate) bypass_cache: bool,
}

#[derive(Clone, Copy, Debug)]
struct StagedPage {
    va: u64,
    frame: PageFrame,
    key: FileCacheKey,
    newly_cached: bool,
    bypass_cache: bool,
}

/// Resolution produced by [`resolve_file_page_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileFaultOutcome {
    /// Anonymous fault delegated to `LX04` [`resolve_page_fault`].
    Anonymous(PageFaultOutcome),
    /// Read/exec fault on a `MAP_PRIVATE` file mapping mapped `mapped_pages`
    /// (`1..=FAULT_AROUND_PAGES`) read-only via `MmuBatch`.
    FileReadFaultAround {
        /// Page-aligned faulting virtual address.
        page_va: u64,
        /// Inclusive start of the fault-around window (clamped to the enclosing VMA).
        window_start: u64,
        /// Exclusive end of the fault-around window (clamped to the enclosing VMA).
        window_end: u64,
        /// Number of newly mapped pages installed by this fault.
        mapped_pages: usize,
        /// Number of pages in the window that were already resident and skipped.
        skipped_resident: usize,
        /// Number of newly mapped pages satisfied from [`FilePageCache`] without `FsOps::read`.
        cache_hits: usize,
        /// Number of newly mapped pages loaded via `FsOps::read`.
        cache_misses: usize,
        /// Number of `VmSpaceOps::map_batch` calls issued (`1` unless resumed on partial progress).
        batch_calls: usize,
    },
    /// Write fault on an already-present `MAP_PRIVATE | PROT_WRITE` file page triggered CoW.
    FileCowWrite(PageFaultOutcome),
    /// Write fault on a previously unmapped `MAP_PRIVATE | PROT_WRITE` file page populated a
    /// private writable copy without mutating [`FilePageCache`] or the underlying file.
    FileWriteAllocated {
        /// Page-aligned faulting virtual address.
        page_va: u64,
        /// Newly allocated private writable backing frame.
        frame: PageFrame,
        /// `true` if initial bytes were copied from [`FilePageCache`].
        from_cache: bool,
    },
    /// A page of a `MAP_SHARED` mapping got write access, or lost it to be executed.
    SharedAccess {
        /// Page-aligned faulting virtual address.
        page_va: u64,
        /// Frame that all shared mappings of the page use.
        frame: PageFrame,
    },
    /// Fault targeted a whole page completely beyond EOF (POSIX `SIGBUS`).
    Sigbus {
        /// Raw faulting virtual address.
        fault_addr: u64,
        /// Page-aligned faulting virtual address.
        page_va: u64,
    },
}

pub(crate) fn alloc_page_scratch() -> Result<Vec<u8>, Errno> {
    let page_len = PAGE_SIZE as usize;
    let mut buf = Vec::new();
    buf.try_reserve_exact(page_len).map_err(|_| Errno::ENOMEM)?;
    buf.resize(page_len, 0);
    Ok(buf)
}

/// Reads up to `PAGE_SIZE` bytes starting at `offset` into `dst`, zero-filling the tail.
///
/// Returns the number of bytes actually read from `fs` (`0` at/past EOF).
pub(crate) fn read_file_page_zero_filled<F: FsOps>(
    fs: &mut F,
    handle: ObjHandle,
    offset: u64,
    dst: &mut [u8],
) -> Result<usize, Errno> {
    let n = fs.read(handle, offset, dst).map_err(Errno::from)?;
    let clamped = n.min(dst.len());
    if clamped < dst.len() {
        dst[clamped..].fill(0);
    }
    Ok(clamped)
}

fn check_single_mmu_progress(res: Result<MmuProgress, FrameError>) -> Result<(), FrameError> {
    let progress = res?;
    match progress.status_code() {
        Ok(HvStatus::Ok) if progress.done == 1 => Ok(()),
        Ok(HvStatus::Ok) => Err(FrameError::InvalidState),
        Ok(status) => Err(FrameError::from(status)),
        Err(_) => Err(FrameError::InvalidState),
    }
}

/// Runs a `map_batch` loop for `ops` (expected `<= FAULT_AROUND_PAGES`), returning
/// `(applied_count, batch_calls, result)`.
fn run_fault_around_batch<S: VmSpaceOps>(
    space: &mut S,
    asid: u16,
    ops: &[MmuOp],
) -> (usize, usize, Result<(), FrameError>) {
    let mut applied = 0usize;
    let mut calls = 0usize;

    while applied < ops.len() {
        let chunk = &ops[applied..];
        calls += 1;
        match space.map_batch(asid, chunk) {
            Ok(progress) => {
                let done = progress.done as usize;
                if done > chunk.len() {
                    return (applied, calls, Err(FrameError::InvalidState));
                }
                applied += done;
                match progress.status_code() {
                    Ok(HvStatus::Ok) => {
                        if done == 0 {
                            return (applied, calls, Err(FrameError::InvalidState));
                        }
                    }
                    Ok(status) => return (applied, calls, Err(FrameError::from(status))),
                    Err(_) => return (applied, calls, Err(FrameError::InvalidState)),
                }
            }
            Err(err) => return (applied, calls, Err(err)),
        }
    }

    (applied, calls, Ok(()))
}

fn rollback_staged_pages<S: VmSpaceOps>(
    staged: &[StagedPage],
    cache: &mut FilePageCache,
    space: &mut S,
    alloc: &mut FrameAllocator,
) {
    for p in staged {
        if p.bypass_cache {
            let _ = alloc.dec_ref_and_scrub(p.frame.gpa(), space);
        } else {
            let _ = alloc.dec_ref(p.frame.gpa());
            if p.newly_cached {
                cache.discard_new_if_unreferenced(p.key, space, alloc);
            }
        }
    }
}

/// Computes the aligned fault-around window (up to [`FAULT_AROUND_PAGES`] contiguous pages)
/// strictly clamped to `[vma_start, vma_end)`.
///
/// Aligning relative to `vma_start` matches 64 KiB virtual alignment whenever `vma_start` is
/// 64 KiB-aligned, and still maps the full 16-page contiguous window for page-aligned VMAs.
pub const fn compute_fault_around_window(page_va: u64, vma_start: u64, vma_end: u64) -> (u64, u64) {
    let window_bytes = (FAULT_AROUND_PAGES as u64) * PAGE_SIZE;
    let rel = page_va.saturating_sub(vma_start);
    let win_start = vma_start.saturating_add((rel / window_bytes) * window_bytes);
    let win_end_unclamped = win_start.saturating_add(window_bytes);
    let win_end = if win_end_unclamped < vma_end {
        win_end_unclamped
    } else {
        vma_end
    };
    (win_start, win_end)
}

/// Returns the part of a file, as offset and length, that [`resolve_file_page_fault`] reads for a
/// fault at `fault_addr`. `None` if it finds the page in memory, or if the file is mapped shared.
pub(crate) fn file_range_to_read(
    vmas: &VmMapSet,
    alloc: &mut FrameAllocator,
    fault_addr: u64,
) -> Option<(ObjHandle, u64, u64)> {
    let page_va = fault_addr & !(PAGE_SIZE - 1);
    let vma = vmas.find(page_va)?;
    let backing = vma.file_backing?;
    if vma.is_shared_file() || vma.page_slot(page_va)?.is_present() {
        return None;
    }
    let offset_of = |va: u64| backing.offset.checked_add(va - vma.start);
    let key = FileCacheKey {
        handle: backing.handle,
        page_index: offset_of(page_va)? / PAGE_SIZE,
    };
    if alloc.file_pages.get(key).is_some() {
        return None;
    }
    let (start, end) = compute_fault_around_window(page_va, vma.start, vma.end);
    Some((backing.handle, offset_of(start)?, end - start))
}

/// Creates a lazy file mapping in user `asid` backed by a SnapFS regular file.
///
/// Validates:
/// - `asid` is a valid user ASID (`EINVAL`).
/// - `args.len > 0` (`EINVAL`) and page-rounded length fits below `USER_VA_LIMIT` (`ENOMEM`).
/// - `args.prot` contains only known [`ProtFlags`] bits (`EINVAL`).
/// - `args.flags` specifies either `MAP_PRIVATE` or `MAP_SHARED`, and omits `MAP_ANONYMOUS`
///   (`EINVAL`).
/// - `args.offset` is [`PAGE_SIZE`]-aligned (`EINVAL`) and `offset + aligned_len` does not
///   overflow `u64` (`EOVERFLOW`).
/// - `args.fd` is open (`EBADF`), refers to a regular file (`OfdKind::File`, else `ENODEV`), and
///   is readable (`O_RDONLY` or `O_RDWR`, else `EACCES`). For a writable `MAP_SHARED` mapping it
///   is also writable (`EACCES`).
///
/// No physical frames or page-table frames are allocated until the mapping faults. Closing
/// `args.fd` afterward does **not** invalidate the mapping.
pub fn mmap_file<S: VmSpaceOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    fds: &FDTable,
    asid: u16,
    args: &MmapArgs,
) -> Result<u64, Errno> {
    if !is_valid_user_asid(asid) {
        return Err(Errno::EINVAL);
    }
    if args.len == 0 {
        return Err(Errno::EINVAL);
    }
    let aligned_len = align_up_page(args.len).ok_or(Errno::ENOMEM)?;
    if aligned_len >= USER_VA_LIMIT {
        return Err(Errno::ENOMEM);
    }
    let prot = ProtFlags::from_bits(args.prot.bits()).ok_or(Errno::EINVAL)?;

    let is_shared = args.flags.contains(MmapFlags::SHARED);
    let is_private = args.flags.contains(MmapFlags::PRIVATE);
    if is_shared == is_private || args.flags.contains(MmapFlags::ANONYMOUS) {
        return Err(Errno::EINVAL);
    }

    if !args.offset.is_multiple_of(PAGE_SIZE) || args.offset > i64::MAX as u64 {
        return Err(Errno::EINVAL);
    }
    let end_off = args
        .offset
        .checked_add(aligned_len)
        .ok_or(Errno::EOVERFLOW)?;
    if end_off > i64::MAX as u64 {
        return Err(Errno::EOVERFLOW);
    }

    // Validate file descriptor refers to a readable regular file.
    let ofd = fds.get(args.fd)?;
    let handle = match ofd.kind {
        OfdKind::File(handle) => handle,
        _ => return Err(Errno::ENODEV),
    };
    if !ofd.flags().is_readable() {
        return Err(Errno::EACCES);
    }
    let may_write = ofd.flags().is_writable();
    if is_shared && prot.contains(ProtFlags::WRITE) && !may_write {
        return Err(Errno::EACCES);
    }

    let backing = FileMmapBacking {
        handle,
        offset: args.offset,
        flags: if is_shared {
            MmapFlags::SHARED
        } else {
            MmapFlags::PRIVATE
        },
        may_write,
        writer: if may_write { ofd.lock_id } else { 0 },
    };
    if may_write {
        ofd.set_mapped();
    }

    vmas.mmap_file_reserved(
        space,
        alloc,
        asid,
        args.addr,
        aligned_len,
        prot,
        args.flags,
        backing,
        ofd.place(),
    )
}

/// Resolves a page fault in `asid`, handling `MAP_PRIVATE` file mappings (with 16-page
/// fault-around and CoW) and delegating anonymous faults to `LX04` [`resolve_page_fault`].
#[allow(clippy::too_many_arguments)]
pub fn resolve_file_page_fault<S: VmSpaceOps, F: FsOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    cache: &mut FilePageCache,
    fs: &mut F,
    asid: u16,
    fault_addr: u64,
    error_code: u64,
) -> Result<FileFaultOutcome, Errno> {
    if !is_valid_user_asid(asid) {
        return Err(Errno::EINVAL);
    }

    let ec = PageFaultErrorCode::from_raw(error_code);
    if ec.is_reserved_bit() || fault_addr >= USER_VA_LIMIT {
        return Err(Errno::EFAULT);
    }

    let page_va = align_down_page(fault_addr);
    let Some(vma) = vmas.find(page_va) else {
        return Err(Errno::EFAULT);
    };
    let Some(backing) = vma.file_backing else {
        return resolve_page_fault(space, alloc, vmas, asid, fault_addr, error_code)
            .map(FileFaultOutcome::Anonymous);
    };

    let vma_start = vma.start;
    let vma_end = vma.end;
    let vma_prot = vma.prot;
    let slot = vma.page_slot(page_va).ok_or(Errno::EFAULT)?;

    // Validate logical VMA permissions before touching frames, cache, or SnapFS.
    if vma_prot == ProtFlags::NONE {
        return Err(Errno::EACCES);
    }
    if ec.is_instr_fetch() && !vma_prot.contains(ProtFlags::EXEC) {
        return Err(Errno::EACCES);
    }
    if ec.is_write() && !vma_prot.contains(ProtFlags::WRITE) {
        return Err(Errno::EACCES);
    }
    if !ec.is_write() && !ec.is_instr_fetch() && !vma_prot.contains(ProtFlags::READ) {
        return Err(Errno::EACCES);
    }

    let is_shared = vma.is_shared_file();
    if !slot.is_present() {
        // For the page tables and the lists of pages.
        vmas.heap().check_for_paging(0, 0)?;
    }

    if is_shared {
        if ec.is_present() != slot.is_present() {
            return Err(Errno::EFAULT);
        }
        let is_write = ec.is_write();
        return resolve_shared_page_fault(
            space, alloc, vmas, cache, fs, asid, fault_addr, page_va, is_write,
        );
    }

    if ec.is_write() {
        return handle_file_write_fault(
            space, alloc, vmas, cache, fs, asid, fault_addr, page_va, error_code, vma_start,
            vma_prot, backing, slot,
        );
    }

    // Read or instruction-fetch fault in a MAP_PRIVATE file mapping.
    if ec.is_present() {
        return Err(Errno::EACCES);
    }
    if slot.is_present() {
        return Err(Errno::EFAULT);
    }

    let attr = fs.getattr(backing.handle).map_err(Errno::from)?;
    if attr.obj_type != ObjectType::FileData {
        return Err(Errno::ENODEV);
    }
    let stamp = FileStamp::from_attr(&attr);
    let Some(fault_file_offset) = backing.offset.checked_add(page_va - vma_start) else {
        return Ok(FileFaultOutcome::Sigbus {
            fault_addr,
            page_va,
        });
    };
    if fault_file_offset >= attr.size {
        return Ok(FileFaultOutcome::Sigbus {
            fault_addr,
            page_va,
        });
    }

    let (window_start, window_end) = compute_fault_around_window(page_va, vma_start, vma_end);
    let ro_prot = effective_pte_prot(vma_prot, true);
    let mut scratch = alloc_page_scratch()?;

    let mut staged: Vec<StagedPage> = Vec::new();
    staged
        .try_reserve_exact(FAULT_AROUND_PAGES)
        .map_err(|_| Errno::ENOMEM)?;
    let mut skipped_resident = 0usize;
    let mut cache_hits = 0usize;
    let mut cache_misses = 0usize;

    // Stage the faulting page FIRST so tight RAM prioritizes the faulting access over
    // speculative fault-around neighbors.
    let fault_key = FileCacheKey {
        handle: backing.handle,
        page_index: fault_file_offset / PAGE_SIZE,
    };
    if alloc.file_pages.get(fault_key).is_none() {
        // Most neighbors are missing too then, so read the whole window at once.
        let from = (backing.offset).saturating_add(window_start - vma_start);
        fs.will_read(backing.handle, from, window_end - window_start);
    }
    let fault_loaded =
        match cache.load_or_get_page(space, alloc, fs, fault_key, stamp, &mut scratch)? {
            Some(loaded) => loaded,
            None => {
                return Ok(FileFaultOutcome::Sigbus {
                    fault_addr,
                    page_va,
                });
            }
        };
    if !fault_loaded.bypass_cache {
        if let Err(err) = alloc.inc_ref(fault_loaded.frame.gpa()) {
            if fault_loaded.newly_cached {
                cache.discard_new_if_unreferenced(fault_key, space, alloc);
            }
            return Err(Errno::from(err));
        }
    }
    let fault_from_cache = fault_loaded.from_cache;
    if fault_from_cache {
        cache_hits += 1;
    } else {
        cache_misses += 1;
    }
    staged.push(StagedPage {
        va: page_va,
        frame: fault_loaded.frame,
        key: fault_key,
        newly_cached: fault_loaded.newly_cached,
        bypass_cache: fault_loaded.bypass_cache,
    });

    // Gather remaining contiguous non-resident in-bounds pages in `[window_start, window_end)`.
    let mut cur_va = window_start;
    while cur_va < window_end {
        if cur_va == page_va {
            cur_va += PAGE_SIZE;
            continue;
        }
        let is_present = vmas
            .page_slot(cur_va)
            .is_some_and(|(_, _, s)| s.is_present());
        if is_present {
            skipped_resident += 1;
            cur_va += PAGE_SIZE;
            continue;
        }
        let Some(cur_file_offset) = backing.offset.checked_add(cur_va - vma_start) else {
            cur_va += PAGE_SIZE;
            continue;
        };
        if cur_file_offset >= attr.size {
            // Stop speculative read-ahead at EOF without failing the faulting page.
            cur_va += PAGE_SIZE;
            continue;
        }

        let key = FileCacheKey {
            handle: backing.handle,
            page_index: cur_file_offset / PAGE_SIZE,
        };
        match cache.load_or_get_page(space, alloc, fs, key, stamp, &mut scratch) {
            Ok(Some(loaded)) => {
                if !loaded.bypass_cache && alloc.inc_ref(loaded.frame.gpa()).is_err() {
                    if loaded.newly_cached {
                        cache.discard_new_if_unreferenced(key, space, alloc);
                    }
                    break;
                }
                if loaded.from_cache {
                    cache_hits += 1;
                } else {
                    cache_misses += 1;
                }
                staged.push(StagedPage {
                    va: cur_va,
                    frame: loaded.frame,
                    key,
                    newly_cached: loaded.newly_cached,
                    bypass_cache: loaded.bypass_cache,
                });
            }
            Ok(None) => {
                // Concurrent truncate or EOF boundary; skip speculatively.
            }
            Err(Errno::ENOMEM) => {
                // Memory pressure: map what we already staged (always includes `page_va`).
                break;
            }
            Err(_) => {
                // Defer speculative neighbor I/O errors until the process faults that page.
            }
        }

        cur_va += PAGE_SIZE;
    }

    // Sort ops by ascending virtual address for deterministic page-table installation.
    staged.sort_unstable_by_key(|p| p.va);

    let mut ops = [MmuOp::unmap(0); FAULT_AROUND_PAGES];
    let op_count = staged.len();
    for (op_slot, page) in ops[..op_count].iter_mut().zip(&staged) {
        *op_slot = MmuOp::map(page.va, page.frame.gpa(), ro_prot);
    }

    let (applied, batch_calls, res) = run_fault_around_batch(space, asid, &ops[..op_count]);
    if let Err(err) = res {
        if applied > 0 {
            unmap_applied_ops(space, asid, &ops[..applied]);
        }
        // If a speculative fault-around neighbor caused PT-quota / OOM exhaustion, retry mapping
        // ONLY the faulting page so the access itself still succeeds when its own PT fits.
        let is_oom = matches!(
            err,
            FrameError::Hypercall(HvStatus::Enomem) | FrameError::NoMemory
        );
        if is_oom && op_count > 1 {
            if let Some(fault_idx) = staged.iter().position(|p| p.va == page_va) {
                let fault_page = staged[fault_idx];
                let single_op = [MmuOp::map(fault_page.va, fault_page.frame.gpa(), ro_prot)];
                let (s_applied, s_calls, s_res) = run_fault_around_batch(space, asid, &single_op);
                if s_res.is_ok() && s_applied == 1 {
                    for (idx, page) in staged.iter().enumerate() {
                        if idx != fault_idx {
                            rollback_staged_pages(core::slice::from_ref(page), cache, space, alloc);
                        }
                    }
                    vmas.set_page_slot_unchecked(
                        fault_page.va,
                        PageSlot::Present {
                            frame: fault_page.frame,
                            cow: true,
                        },
                    )?;
                    return Ok(FileFaultOutcome::FileReadFaultAround {
                        page_va,
                        window_start,
                        window_end,
                        mapped_pages: 1,
                        skipped_resident,
                        cache_hits: usize::from(fault_from_cache),
                        cache_misses: usize::from(!fault_from_cache),
                        batch_calls: batch_calls + s_calls,
                    });
                }
                if s_applied > 0 {
                    unmap_applied_ops(space, asid, &single_op[..s_applied]);
                }
            }
        }
        rollback_staged_pages(&staged, cache, space, alloc);
        return Err(Errno::from(err));
    }

    for page in &staged {
        vmas.set_page_slot_unchecked(
            page.va,
            PageSlot::Present {
                frame: page.frame,
                cow: true,
            },
        )?;
    }

    Ok(FileFaultOutcome::FileReadFaultAround {
        page_va,
        window_start,
        window_end,
        mapped_pages: op_count,
        skipped_resident,
        cache_hits,
        cache_misses,
        batch_calls,
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_file_write_fault<S: VmSpaceOps, F: FsOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    cache: &mut FilePageCache,
    fs: &mut F,
    asid: u16,
    fault_addr: u64,
    page_va: u64,
    error_code: u64,
    vma_start: u64,
    vma_prot: ProtFlags,
    backing: FileMmapBacking,
    slot: PageSlot,
) -> Result<FileFaultOutcome, Errno> {
    match slot {
        PageSlot::Present { cow: true, .. } => {
            // Because `FilePageCache` owns 1 ref on every shared cache frame, `resolve_page_fault`
            // always sees `ref_count >= 2` and performs `CowCopied` without mutating the cache.
            resolve_page_fault(space, alloc, vmas, asid, fault_addr, error_code)
                .map(FileFaultOutcome::FileCowWrite)
        }
        PageSlot::Present { cow: false, .. } => {
            let ec = PageFaultErrorCode::from_raw(error_code);
            if ec.is_present() {
                Err(Errno::EACCES)
            } else {
                Err(Errno::EFAULT)
            }
        }
        PageSlot::DemandZero => {
            let ec = PageFaultErrorCode::from_raw(error_code);
            if ec.is_present() {
                return Err(Errno::EFAULT);
            }

            let attr = fs.getattr(backing.handle).map_err(Errno::from)?;
            if attr.obj_type != ObjectType::FileData {
                return Err(Errno::ENODEV);
            }
            let stamp = FileStamp::from_attr(&attr);
            let Some(page_file_offset) = backing.offset.checked_add(page_va - vma_start) else {
                return Ok(FileFaultOutcome::Sigbus {
                    fault_addr,
                    page_va,
                });
            };
            if page_file_offset >= attr.size {
                return Ok(FileFaultOutcome::Sigbus {
                    fault_addr,
                    page_va,
                });
            }

            let key = FileCacheKey {
                handle: backing.handle,
                page_index: page_file_offset / PAGE_SIZE,
            };

            let is_shared = cache.shared.frame(key).is_some();
            let cached_frame = match cache.lookup_matching(key, stamp, space, alloc)? {
                Some((frame, false)) if !is_shared => Some(frame),
                _ => None,
            };
            let from_cache = cached_frame.is_some();
            let (priv_frame, filled) = if let Some(cached_frame) = cached_frame {
                let priv_frame = alloc.alloc().map_err(Errno::from)?;
                // If no other page was left, this is the cached page itself, with its data.
                let copied = if priv_frame == cached_frame {
                    Ok(())
                } else {
                    space.copy_untyped_page(cached_frame.gpa(), priv_frame.gpa())
                };
                (priv_frame, copied)
            } else {
                let mut scratch = alloc_page_scratch()?;
                let bytes_read = cache.read_page(space, fs, key, &mut scratch)?;
                if bytes_read == 0 {
                    return Ok(FileFaultOutcome::Sigbus {
                        fault_addr,
                        page_va,
                    });
                }
                cache.stats.misses = cache.stats.misses.saturating_add(1);
                cache.stats.bytes_read = cache.stats.bytes_read.saturating_add(bytes_read as u64);
                let priv_frame = alloc.alloc().map_err(Errno::from)?;
                (priv_frame, space.write_untyped(priv_frame.gpa(), &scratch))
            };
            if let Err(err) = filled {
                let _ = alloc.dec_ref_and_scrub(priv_frame.gpa(), space);
                return Err(Errno::from(err));
            }

            let full_prot = effective_pte_prot(vma_prot, false);
            if let Err(err) = check_single_mmu_progress(space.map_untyped(
                asid,
                page_va,
                priv_frame.gpa(),
                full_prot,
            )) {
                let _ = alloc.dec_ref_and_scrub(priv_frame.gpa(), space);
                return Err(Errno::from(err));
            }

            vmas.set_page_slot_unchecked(
                page_va,
                PageSlot::Present {
                    frame: priv_frame,
                    cow: false,
                },
            )?;

            Ok(FileFaultOutcome::FileWriteAllocated {
                page_va,
                frame: priv_frame,
                from_cache,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::cell::Cell;
    use std::rc::Rc;
    use std::vec;
    use std::vec::Vec;

    use frame_api::{VerifiedFrame, VmSpaceOps};
    use frame_mock::{MockConfig, MockFrame, MockUserSpace};
    use hv_abi::{UserExitInfo, UserRegs};
    use snapfs_core::{BlockId, BlockIo, BlockIoError, PoolLayout, SnapFs, BLOCK_SIZE};

    use super::*;
    use crate::fd_table::{OpenFlags, O_DIRECTORY, O_RDONLY, O_RDWR, O_WRONLY};
    use crate::file_syscalls::{sys_openat, FsContext, AT_FDCWD};
    use crate::page_fault::{
        current_error_code, PF_ERR_INSTR_FETCH, PF_ERR_PRESENT, PF_ERR_USER, PF_ERR_WRITE,
    };
    use crate::task::{Task, TaskId};

    const ASID_A: u16 = 1;
    const ASID_B: u16 = 2;
    const RW: ProtFlags = ProtFlags::READ.union(ProtFlags::WRITE);
    const RX: ProtFlags = ProtFlags::READ.union(ProtFlags::EXEC);
    const ERR_READ_NP: u64 = PF_ERR_USER;
    const ERR_EXEC_NP: u64 = PF_ERR_INSTR_FETCH | PF_ERR_USER;
    const ERR_WRITE_NP: u64 = PF_ERR_WRITE | PF_ERR_USER;
    const ERR_WRITE_P: u64 = PF_ERR_PRESENT | PF_ERR_WRITE | PF_ERR_USER;

    const TEST_TOTAL_BLOCKS: u64 = 512;
    const TEST_LOG_BLOCKS: u64 = 32;
    const TEST_LOG_KEY: [u8; 32] = [0x5A; 32];

    struct MemBlockIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        /// Number of blocks of every read request.
        reads: Vec<usize>,
    }

    impl MemBlockIo {
        fn new(total_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; total_blocks as usize],
                reads: Vec::new(),
            }
        }
    }

    impl BlockIo for MemBlockIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = buf.len() / BLOCK_SIZE;
            self.reads.push(count);
            for i in 0..count {
                let idx = start.get() as usize + i;
                let blk = self.blocks.get(idx).ok_or(BlockIoError::IoError)?;
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(blk);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = buf.len() / BLOCK_SIZE;
            for i in 0..count {
                let idx = start.get() as usize + i;
                let blk = self.blocks.get_mut(idx).ok_or(BlockIoError::IoError)?;
                blk.copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    struct SpyVmSpace {
        inner: MockUserSpace,
        map_batch_calls: Rc<Cell<usize>>,
        last_batch_len: Rc<Cell<usize>>,
        total_batch_ops: Rc<Cell<usize>>,
        max_partial_ops: Option<usize>,
        fail_batch_with: Option<(usize, HvStatus)>,
    }

    impl SpyVmSpace {
        fn new(ram_bytes: u64, pt_quota: u32) -> Self {
            let frame = MockFrame::new(MockConfig {
                user_untyped_len: ram_bytes,
                pt_quota_frames: pt_quota,
                ..MockConfig::default()
            });
            let (base, len) = frame.user_space().untyped_ram_range();
            Self {
                inner: MockUserSpace::new(base, len as usize, pt_quota),
                map_batch_calls: Rc::new(Cell::new(0)),
                last_batch_len: Rc::new(Cell::new(0)),
                total_batch_ops: Rc::new(Cell::new(0)),
                max_partial_ops: None,
                fail_batch_with: None,
            }
        }

        fn reset_counters(&self) {
            self.map_batch_calls.set(0);
            self.last_batch_len.set(0);
            self.total_batch_ops.set(0);
        }

        fn batch_calls(&self) -> usize {
            self.map_batch_calls.get()
        }

        fn last_batch_len(&self) -> usize {
            self.last_batch_len.get()
        }

        fn pt_frames_used(&self) -> u32 {
            self.inner.pt_frames_used()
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
            self.map_batch_calls.set(self.map_batch_calls.get() + 1);
            self.last_batch_len.set(ops.len());
            self.total_batch_ops
                .set(self.total_batch_ops.get() + ops.len());

            if let Some((apply_n, status)) = self.fail_batch_with.take() {
                let n = apply_n.min(ops.len());
                if n > 0 {
                    let _ = self.inner.map_batch(asid, &ops[..n]);
                }
                return Ok(MmuProgress {
                    done: n as u32,
                    status: status.as_u32(),
                    resume_vaddr: 0,
                });
            }

            if let Some(limit) = self.max_partial_ops {
                if ops.len() > limit {
                    let p = self.inner.map_batch(asid, &ops[..limit])?;
                    return Ok(MmuProgress {
                        done: p.done,
                        status: HvStatus::Ok.as_u32(),
                        resume_vaddr: 0,
                    });
                }
            }

            self.inner.map_batch(asid, ops)
        }

        fn unmap(&mut self, asid: u16, vaddr: u64, len: u64) -> Result<MmuProgress, FrameError> {
            self.inner.unmap(asid, vaddr, len)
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

    struct Env {
        frame: MockFrame,
        vm: SpyVmSpace,
        alloc: FrameAllocator,
        fs: SnapFs<MemBlockIo>,
        fs_ctx: FsContext,
        fds: FDTable,
        task: Task,
        cache: FilePageCache,
    }

    impl Env {
        fn new(ram_pages: u64, pt_quota: u32, cache_cap: usize) -> Self {
            let layout = PoolLayout::new(TEST_TOTAL_BLOCKS, TEST_LOG_BLOCKS).unwrap();
            let io = MemBlockIo::new(TEST_TOTAL_BLOCKS);
            let fs = SnapFs::format(io, layout, TEST_LOG_KEY, 64, 1_000_000_000, false).unwrap();
            let fs_ctx = FsContext::from_fs(&fs);
            let frame = MockFrame::default();
            let vm = SpyVmSpace::new(ram_pages * PAGE_SIZE, pt_quota);
            let alloc = FrameAllocator::from_vm_space(&vm).unwrap();
            let tid = TaskId::new(1).unwrap();
            let task = Task::new(tid, tid, ASID_A, UserRegs::default()).unwrap();
            Self {
                frame,
                vm,
                alloc,
                fs,
                fs_ctx,
                fds: FDTable::default(),
                task,
                cache: FilePageCache::new(cache_cap),
            }
        }

        fn create_file(&mut self, name: &[u8], data: &[u8]) -> ObjHandle {
            let root = self.fs.root();
            let handle = self
                .fs
                .create(
                    root,
                    name,
                    snapfs_core::CreateAttrs::new(0o644, 0, 0, 1_000_000),
                )
                .unwrap();
            if !data.is_empty() {
                self.fs.write(handle, 0, data, 1_000_000).unwrap();
            }
            handle
        }

        fn open_path(&mut self, path: &[u8], flags: u32) -> i32 {
            let (ram_base, _) = self.frame.user_space().untyped_ram_range();
            let va = 0x1000_0000u64;
            let _ = self
                .frame
                .user_space_mut()
                .map_untyped(ASID_A, va, ram_base, RW);
            let mut nul = Vec::from(path);
            nul.push(0);
            self.frame
                .user_space_mut()
                .copy_to_user(ASID_A, va, &nul)
                .unwrap();
            sys_openat(
                &mut self.frame,
                &self.task,
                &mut self.fds,
                &mut self.fs,
                &mut self.fs_ctx,
                AT_FDCWD,
                va,
                flags,
                0o644,
            )
            .unwrap()
            .try_into()
            .unwrap()
        }
    }

    /// Unmaps a range and drops all pages that no mapping uses, so that tests can count frames.
    fn munmap_and_evict<S: VmSpaceOps>(
        space: &mut S,
        alloc: &mut FrameAllocator,
        vmas: &mut VmMapSet,
        cache: &mut FilePageCache,
        asid: u16,
        addr: u64,
        len: u64,
    ) -> Result<(), Errno> {
        vmas.munmap(space, alloc, asid, addr, len)?;
        cache.evict_unreferenced(space, alloc)?;
        Ok(())
    }

    fn patterned_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (((i / PAGE_SIZE as usize) * 31) ^ (i % 251)) as u8)
            .collect()
    }

    #[test]
    fn read_fault_maps_16_contiguous_pages_in_exactly_one_mmu_batch() {
        let mut env = Env::new(128, 64, 64);
        let data = patterned_bytes(20 * PAGE_SIZE as usize);
        env.create_file(b"big.bin", &data);
        let fd = env.open_path(b"big.bin", O_RDONLY);

        let mut vmas = VmMapSet::new();
        let base = 0x4000_0000u64;
        let va = mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: 20 * PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();
        assert_eq!(va, base);
        assert_eq!(env.alloc.used_pages(), 0);

        // Fault on page 5 inside the first 16-page window [0, 16).
        env.vm.reset_counters();
        let outcome = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base + 5 * PAGE_SIZE + 0x42,
            ERR_READ_NP,
        )
        .unwrap();

        assert_eq!(env.vm.batch_calls(), 1);
        assert_eq!(env.vm.last_batch_len(), FAULT_AROUND_PAGES);
        assert_eq!(
            outcome,
            FileFaultOutcome::FileReadFaultAround {
                page_va: base + 5 * PAGE_SIZE,
                window_start: base,
                window_end: base + (FAULT_AROUND_PAGES as u64) * PAGE_SIZE,
                mapped_pages: FAULT_AROUND_PAGES,
                skipped_resident: 0,
                cache_hits: 0,
                cache_misses: FAULT_AROUND_PAGES,
                batch_calls: 1,
            }
        );

        // Every one of the 16 mapped pages contains exact file bytes.
        let mut buf = vec![0u8; PAGE_SIZE as usize];
        for p in 0..FAULT_AROUND_PAGES {
            env.vm
                .copy_from_user(ASID_A, base + (p as u64) * PAGE_SIZE, &mut buf)
                .unwrap();
            let start = p * PAGE_SIZE as usize;
            assert_eq!(&buf[..], &data[start..start + PAGE_SIZE as usize]);
        }

        // Pages 16..20 remain unmapped until faulted; faulting page 16 maps only the 4 tail pages.
        assert!(vmas
            .page_slot(base + 16 * PAGE_SIZE)
            .unwrap()
            .2
            .is_demand_zero());
        env.vm.reset_counters();
        let tail = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base + 16 * PAGE_SIZE,
            ERR_READ_NP,
        )
        .unwrap();
        assert_eq!(env.vm.batch_calls(), 1);
        assert_eq!(env.vm.last_batch_len(), 4);
        assert!(matches!(
            tail,
            FileFaultOutcome::FileReadFaultAround {
                mapped_pages: 4,
                batch_calls: 1,
                ..
            }
        ));

        vmas.teardown(&mut env.vm, &mut env.alloc, ASID_A).unwrap();
        env.cache
            .evict_unreferenced(&mut env.vm, &mut env.alloc)
            .unwrap();
        assert_eq!(env.alloc.used_pages(), 0);
        assert_eq!(env.vm.pt_frames_used(), 0);
    }

    #[test]
    fn unmapped_pages_stay_until_an_allocation_needs_them() {
        let mut env = Env::new(40, 64, 64);
        let data = patterned_bytes(32 * PAGE_SIZE as usize);
        let handle = env.create_file(b"lib.so", &data);
        let fd = env.open_path(b"lib.so", O_RDONLY);
        let base = 0x4000_0000u64;
        let args = MmapArgs {
            addr: base,
            len: 32 * PAGE_SIZE,
            prot: ProtFlags::READ,
            flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
            fd,
            offset: 0,
        };
        let mut vmas = VmMapSet::new();
        let map_and_read = |env: &mut Env, vmas: &mut VmMapSet, pages: &[u64]| {
            mmap_file(&mut env.vm, &mut env.alloc, vmas, &env.fds, ASID_A, &args).unwrap();
            for page in pages {
                resolve_file_page_fault(
                    &mut env.vm,
                    &mut env.alloc,
                    vmas,
                    &mut env.cache,
                    &mut env.fs,
                    ASID_A,
                    base + page * PAGE_SIZE,
                    ERR_READ_NP,
                )
                .unwrap();
            }
        };

        // One process reads the whole file and unmaps it. The next one finds all pages.
        map_and_read(&mut env, &mut vmas, &[0, 16]);
        vmas.munmap(&mut env.vm, &mut env.alloc, ASID_A, base, args.len)
            .unwrap();
        assert_eq!(env.alloc.cached_pages(), 32);
        assert_eq!(env.alloc.free_pages(), 8);
        assert_eq!(env.alloc.available_pages(), 40);
        let misses = env.cache.stats().misses;
        map_and_read(&mut env, &mut vmas, &[0]);
        assert_eq!(env.cache.stats().misses, misses);
        assert_eq!(env.alloc.available_pages(), 8 + 16);

        // Allocations get the 8 free pages, and then the 16 that nobody has mapped.
        let mut frames = Vec::new();
        while let Ok(frame) = env.alloc.alloc_zeroed(&mut env.vm) {
            env.vm
                .write_untyped(frame.gpa(), &[0xEE; PAGE_SIZE as usize])
                .unwrap();
            frames.push(frame);
        }
        assert_eq!(frames.len(), 24);
        assert_eq!(env.alloc.cached_pages(), 16);
        let mut page = vec![0u8; PAGE_SIZE as usize];
        for i in 0..16 {
            env.vm
                .copy_from_user(ASID_A, base + i * PAGE_SIZE, &mut page)
                .unwrap();
            assert_eq!(page, data[(i * PAGE_SIZE) as usize..][..page.len()]);
        }

        // A write makes the pages of the file stale, mapped or not.
        for frame in frames {
            env.alloc
                .dec_ref_and_scrub(frame.gpa(), &mut env.vm)
                .unwrap();
        }
        vmas.munmap(&mut env.vm, &mut env.alloc, ASID_A, base, args.len)
            .unwrap();
        env.fs.write(handle, 0, b"new", 5_000_000).unwrap();
        map_and_read(&mut env, &mut vmas, &[0]);
        let mut start = [0; 4];
        env.vm.copy_from_user(ASID_A, base, &mut start).unwrap();
        assert_eq!(start, [b'n', b'e', b'w', data[3]]);
    }

    #[test]
    fn a_fault_reads_its_whole_window_with_one_request() {
        let mut env = Env::new(128, 64, 64);
        let data = patterned_bytes(40 * PAGE_SIZE as usize);
        env.create_file(b"lib.so", &data);
        env.fs.sync(2_000_000).unwrap();
        // Open the file system again, so that nothing is cached.
        let layout = PoolLayout::new(TEST_TOTAL_BLOCKS, TEST_LOG_BLOCKS).unwrap();
        let empty = MemBlockIo::new(TEST_TOTAL_BLOCKS);
        let empty = SnapFs::format(empty, layout, TEST_LOG_KEY, 64, 1, false).unwrap();
        let (_, io) = core::mem::replace(&mut env.fs, empty).into_parts();
        env.fs = SnapFs::open(io, layout, None, 64, false).unwrap().unwrap();

        let fd = env.open_path(b"lib.so", O_RDONLY);
        let mut vmas = VmMapSet::new();
        let base = 0x4000_0000u64;
        let args = MmapArgs {
            addr: base,
            len: 36 * PAGE_SIZE,
            prot: ProtFlags::READ,
            flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
            fd,
            // The window starts at page 20 of the file, and not at a page of its own number.
            offset: 4 * PAGE_SIZE,
        };
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &args,
        )
        .unwrap();

        env.fs.io_mut().reads.clear();
        resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base + 21 * PAGE_SIZE,
            ERR_READ_NP,
        )
        .unwrap();

        // All other requests are for single blocks of metadata.
        let large = env.fs.io().reads.iter().filter(|&&blocks| blocks > 1);
        assert!(large.eq(&[FAULT_AROUND_PAGES]), "{:?}", env.fs.io().reads);
        let small = env.fs.io().reads.len() - 1;
        assert!(small <= 3, "{:?}", env.fs.io().reads);
        let mut buf = vec![0u8; PAGE_SIZE as usize];
        for page in 16..32 {
            env.vm
                .copy_from_user(ASID_A, base + page * PAGE_SIZE, &mut buf)
                .unwrap();
            let start = ((page + 4) * PAGE_SIZE) as usize;
            assert_eq!(buf, data[start..start + PAGE_SIZE as usize]);
        }
    }

    #[test]
    fn fault_around_clamps_to_vma_bounds_skips_resident_and_resumes_partial_batch() {
        let mut env = Env::new(128, 64, 64);
        let data = patterned_bytes(24 * PAGE_SIZE as usize);
        env.create_file(b"clamp.bin", &data);
        let fd = env.open_path(b"clamp.bin", O_RDONLY);

        let mut vmas = VmMapSet::new();
        let vma_start = 0x4000_0000u64;
        // Map only 6 pages, starting at file offset 4 KiB; place an adjacent VMA right after.
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: vma_start,
                len: 6 * PAGE_SIZE,
                prot: RX,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: PAGE_SIZE,
            },
        )
        .unwrap();
        let adj_start = vma_start + 6 * PAGE_SIZE;
        vmas.mmap_demand_zero(
            &mut env.vm,
            &mut env.alloc,
            ASID_A,
            adj_start,
            4 * PAGE_SIZE,
            RW,
            MmapFlags::PRIVATE | MmapFlags::ANONYMOUS | MmapFlags::FIXED,
        )
        .unwrap();

        // Pre-populate page 2 directly via a write fault on a writable mapping or second mapping:
        // first make a writable file mapping elsewhere to warm page 3 in the cache, and directly
        // fault page 0..6 via partial batch resume (max 2 ops per hypercall).
        env.vm.max_partial_ops = Some(2);
        env.vm.reset_counters();
        let out = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            vma_start + PAGE_SIZE,
            ERR_EXEC_NP,
        )
        .unwrap();
        assert_eq!(
            out,
            FileFaultOutcome::FileReadFaultAround {
                page_va: vma_start + PAGE_SIZE,
                window_start: vma_start,
                window_end: adj_start,
                mapped_pages: 6,
                skipped_resident: 0,
                cache_hits: 0,
                cache_misses: 6,
                batch_calls: 3, // 2 + 2 + 2 resumed cleanly
            }
        );
        // Adjacent VMA was never touched!
        assert!(vmas.page_slot(adj_start).unwrap().2.is_demand_zero());

        // Verify file offset=4 KiB was honored on page 0.
        let mut page0 = vec![0u8; PAGE_SIZE as usize];
        env.vm
            .copy_from_user(ASID_A, vma_start, &mut page0)
            .unwrap();
        assert_eq!(
            &page0[..],
            &data[PAGE_SIZE as usize..2 * PAGE_SIZE as usize]
        );

        // Unmap pages 1 and 4, leaving 0, 2, 3, 5 resident.
        env.vm.max_partial_ops = None;
        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            ASID_A,
            vma_start + PAGE_SIZE,
            PAGE_SIZE,
        )
        .unwrap();
        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            ASID_A,
            vma_start + 4 * PAGE_SIZE,
            PAGE_SIZE,
        )
        .unwrap();

        // Faulting the unmapped hole must return EFAULT.
        assert_eq!(
            resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &mut env.cache,
                &mut env.fs,
                ASID_A,
                vma_start + PAGE_SIZE,
                ERR_READ_NP,
            ),
            Err(Errno::EFAULT)
        );

        // Re-map page 1 at its contiguous file offset (2 * PAGE_SIZE); `coalesce_touching` merges
        // it back with pages 0, 2, and 3 into one 4-page VMA where 0, 2, 3 are already resident.
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: vma_start + PAGE_SIZE,
                len: PAGE_SIZE,
                prot: RX,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 2 * PAGE_SIZE,
            },
        )
        .unwrap();

        env.vm.reset_counters();
        let out2 = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            vma_start + PAGE_SIZE,
            ERR_READ_NP,
        )
        .unwrap();
        assert_eq!(env.vm.batch_calls(), 1);
        assert_eq!(env.vm.last_batch_len(), 1);
        assert_eq!(
            out2,
            FileFaultOutcome::FileReadFaultAround {
                page_va: vma_start + PAGE_SIZE,
                window_start: vma_start,
                window_end: vma_start + 4 * PAGE_SIZE,
                mapped_pages: 1,
                skipped_resident: 3,
                cache_hits: 0, // munmap evicted unreferenced page 1 immediately (no double caching)
                cache_misses: 1,
                batch_calls: 1,
            }
        );

        // Also test skipping resident pages inside a single contiguous VMA:
        // create a 4-page file mapping, pre-populate page 2 via write fault (leaving 0,1,3 empty),
        // then read-fault page 0 and verify skipped_resident == 1 and mapped_pages == 3!
        let va2 = 0x5000_0000u64;
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: va2,
                len: 4 * PAGE_SIZE,
                prot: RW,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();
        let wf = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            va2 + 2 * PAGE_SIZE,
            ERR_WRITE_NP,
        )
        .unwrap();
        assert!(matches!(
            wf,
            FileFaultOutcome::FileWriteAllocated {
                from_cache: true,
                ..
            }
        ));

        env.vm.reset_counters();
        let rf = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            va2,
            ERR_READ_NP,
        )
        .unwrap();
        assert_eq!(env.vm.batch_calls(), 1);
        assert_eq!(env.vm.last_batch_len(), 3);
        assert_eq!(
            rf,
            FileFaultOutcome::FileReadFaultAround {
                page_va: va2,
                window_start: va2,
                window_end: va2 + 4 * PAGE_SIZE,
                mapped_pages: 3,
                skipped_resident: 1,
                cache_hits: 2, // pages 1 and 3 were already cached from the first mapping!
                cache_misses: 1, // page 0 (file offset 0) was loaded fresh!
                batch_calls: 1,
            }
        );

        vmas.teardown(&mut env.vm, &mut env.alloc, ASID_A).unwrap();
        env.cache
            .evict_unreferenced(&mut env.vm, &mut env.alloc)
            .unwrap();
        assert_eq!(env.alloc.used_pages(), 0);
    }

    #[test]
    fn map_private_write_triggers_cow_without_mutating_cache_other_mapping_or_file() {
        let mut env = Env::new(64, 32, 32);
        let original = patterned_bytes(4 * PAGE_SIZE as usize);
        let handle = env.create_file(b"cow.bin", &original);
        let fd = env.open_path(b"cow.bin", O_RDONLY);

        // Two separate MAP_PRIVATE | PROT_READ | PROT_WRITE mappings of the same file.
        let mut vmas_a = VmMapSet::new();
        let mut vmas_b = VmMapSet::new();
        let base_a = 0x4000_0000u64;
        let base_b = 0x4200_0000u64;

        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_a,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base_a,
                len: 4 * PAGE_SIZE,
                prot: RW,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_b,
            &env.fds,
            ASID_B,
            &MmapArgs {
                addr: base_b,
                len: 4 * PAGE_SIZE,
                prot: RW,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();

        // Read-fault both mappings -> they share the exact same read-only page-cache frames!
        resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_a,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base_a,
            ERR_READ_NP,
        )
        .unwrap();
        let out_b = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_b,
            &mut env.cache,
            &mut env.fs,
            ASID_B,
            base_b,
            ERR_READ_NP,
        )
        .unwrap();
        assert!(matches!(
            out_b,
            FileFaultOutcome::FileReadFaultAround {
                cache_hits: 4,
                cache_misses: 0,
                ..
            }
        ));

        let cached_frame = vmas_a.find(base_a).unwrap().page_frame(base_a).unwrap();
        assert_eq!(
            vmas_b.find(base_b).unwrap().page_frame(base_b).unwrap(),
            cached_frame
        );
        // 1 ref for cache + 1 ref for ASID_A + 1 ref for ASID_B = 3!
        assert_eq!(env.alloc.ref_count(cached_frame.gpa()), Ok(3));

        // Direct write must trap because read fault mapped PTEs read-only!
        assert_eq!(
            env.vm.copy_to_user(ASID_A, base_a, b"MUTATED"),
            Err(FrameError::Fault)
        );

        // Write fault on ASID_A triggers CoW copy!
        let cow = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_a,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base_a,
            ERR_WRITE_P,
        )
        .unwrap();
        let priv_frame = match cow {
            FileFaultOutcome::FileCowWrite(PageFaultOutcome::CowCopied {
                old_frame,
                new_frame,
                ..
            }) => {
                assert_eq!(old_frame, cached_frame);
                assert_ne!(new_frame, cached_frame);
                new_frame
            }
            other => panic!("expected CowCopied, got {other:?}"),
        };
        assert_eq!(env.alloc.ref_count(cached_frame.gpa()), Ok(2));
        assert_eq!(env.alloc.ref_count(priv_frame.gpa()), Ok(1));

        // Mutate private copy in ASID_A.
        env.vm
            .copy_to_user(ASID_A, base_a, b"PRIVATE-WRITE!")
            .unwrap();
        let mut check_a = [0u8; 14];
        let mut check_b = [0u8; 14];
        let mut check_fs = [0u8; 14];
        env.vm.copy_from_user(ASID_A, base_a, &mut check_a).unwrap();
        env.vm.copy_from_user(ASID_B, base_b, &mut check_b).unwrap();
        env.fs.read(handle, 0, &mut check_fs).unwrap();
        assert_eq!(&check_a, b"PRIVATE-WRITE!");
        assert_eq!(&check_b, &original[..14]);
        assert_eq!(&check_fs, &original[..14]);

        vmas_a
            .teardown(&mut env.vm, &mut env.alloc, ASID_A)
            .unwrap();
        vmas_b
            .teardown(&mut env.vm, &mut env.alloc, ASID_B)
            .unwrap();
        env.cache
            .evict_unreferenced(&mut env.vm, &mut env.alloc)
            .unwrap();
        assert_eq!(env.alloc.used_pages(), 0);
        assert_eq!(env.vm.pt_frames_used(), 0);
    }

    #[test]
    fn write_first_fault_populates_private_copy_without_mutating_cache_or_file() {
        let mut env = Env::new(32, 16, 16);
        let original = patterned_bytes(2 * PAGE_SIZE as usize);
        let handle = env.create_file(b"wfirst.bin", &original);
        let fd = env.open_path(b"wfirst.bin", O_RDONLY);

        let mut vmas = VmMapSet::new();
        let base = 0x4000_0000u64;
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: 2 * PAGE_SIZE,
                prot: RW,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();

        // First access is a write (DemandZero slot, uncached).
        let wf = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base,
            ERR_WRITE_NP,
        )
        .unwrap();
        assert!(matches!(
            wf,
            FileFaultOutcome::FileWriteAllocated {
                from_cache: false,
                ..
            }
        ));
        env.vm.copy_to_user(ASID_A, base, b"WRITTEN").unwrap();

        // Underlying file is completely unchanged!
        let mut fs_bytes = [0u8; 7];
        env.fs.read(handle, 0, &mut fs_bytes).unwrap();
        assert_eq!(&fs_bytes, &original[..7]);

        // Unmapping immediately frees and scrubs the private frame (no cache entry was created).
        assert!(env.alloc.cached_pages() == 0);
        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            ASID_A,
            base,
            2 * PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(env.alloc.used_pages(), 0);
    }

    #[test]
    fn close_fd_after_mmap_still_faults_and_reads_cleanly() {
        let mut env = Env::new(32, 16, 16);
        let data = patterned_bytes(2 * PAGE_SIZE as usize);
        env.create_file(b"closeme.bin", &data);
        let fd = env.open_path(b"closeme.bin", O_RDONLY);

        let mut vmas = VmMapSet::new();
        let base = 0x4000_0000u64;
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: 2 * PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();

        // Close fd BEFORE faulting any page!
        env.fds.close(fd).unwrap();
        assert!(env.fds.get(fd).is_err());

        let out = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base,
            ERR_READ_NP,
        )
        .unwrap();
        assert!(matches!(
            out,
            FileFaultOutcome::FileReadFaultAround {
                mapped_pages: 2,
                ..
            }
        ));

        let mut got = vec![0u8; data.len()];
        env.vm.copy_from_user(ASID_A, base, &mut got).unwrap();
        assert_eq!(got, data);

        vmas.teardown(&mut env.vm, &mut env.alloc, ASID_A).unwrap();
        env.cache
            .evict_unreferenced(&mut env.vm, &mut env.alloc)
            .unwrap();
        assert_eq!(env.alloc.used_pages(), 0);
    }

    #[test]
    fn eof_partial_page_zero_filled_and_whole_page_past_eof_returns_sigbus() {
        let mut env = Env::new(32, 16, 16);
        let file_len = PAGE_SIZE as usize + 500;
        let data = patterned_bytes(file_len);
        env.create_file(b"short.bin", &data);
        let fd = env.open_path(b"short.bin", O_RDONLY);

        let mut vmas = VmMapSet::new();
        let base = 0x4000_0000u64;
        // Map 4 pages (16 KiB) over a 4596-byte file.
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: 4 * PAGE_SIZE,
                prot: RW,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();

        // Fault page 0 -> maps ONLY pages 0 and 1 (stops before EOF pages 2 and 3, no SIGBUS!).
        let out = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base,
            ERR_READ_NP,
        )
        .unwrap();
        assert!(matches!(
            out,
            FileFaultOutcome::FileReadFaultAround {
                mapped_pages: 2,
                ..
            }
        ));

        // Partial page 1 has real bytes in [0..500) and strictly zeroes in [500..4096).
        let mut page1 = vec![0xFFu8; PAGE_SIZE as usize];
        env.vm
            .copy_from_user(ASID_A, base + PAGE_SIZE, &mut page1)
            .unwrap();
        assert_eq!(&page1[..500], &data[PAGE_SIZE as usize..]);
        assert!(page1[500..].iter().all(|&b| b == 0));

        // Read fault on whole page 2 (past EOF) -> SIGBUS!
        assert_eq!(
            resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &mut env.cache,
                &mut env.fs,
                ASID_A,
                base + 2 * PAGE_SIZE + 16,
                ERR_READ_NP,
            ),
            Ok(FileFaultOutcome::Sigbus {
                fault_addr: base + 2 * PAGE_SIZE + 16,
                page_va: base + 2 * PAGE_SIZE,
            })
        );

        // Write fault on whole page 3 (past EOF) -> SIGBUS!
        assert_eq!(
            resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &mut env.cache,
                &mut env.fs,
                ASID_A,
                base + 3 * PAGE_SIZE,
                ERR_WRITE_NP,
            ),
            Ok(FileFaultOutcome::Sigbus {
                fault_addr: base + 3 * PAGE_SIZE,
                page_va: base + 3 * PAGE_SIZE,
            })
        );

        vmas.teardown(&mut env.vm, &mut env.alloc, ASID_A).unwrap();
        env.cache
            .evict_unreferenced(&mut env.vm, &mut env.alloc)
            .unwrap();
        assert_eq!(env.alloc.used_pages(), 0);
    }

    #[test]
    fn mmap_file_rejects_bad_offset_fd_wronly_directory_and_flags() {
        let mut env = Env::new(16, 8, 8);
        env.create_file(b"ok.bin", b"hello");
        env.fs
            .mkdir(
                env.fs.root(),
                b"subdir",
                snapfs_core::CreateAttrs::new(0o755, 0, 0, 1_000_000),
            )
            .unwrap();

        let fd_ro = env.open_path(b"ok.bin", O_RDONLY);
        let fd_rw = env.open_path(b"ok.bin", O_RDWR);
        let fd_wo = env.open_path(b"ok.bin", O_WRONLY);
        let fd_dir = env.open_path(b"subdir", O_RDONLY | O_DIRECTORY);
        let fd_stdin = env
            .fds
            .alloc(
                crate::fd_table::OpenFileDesc::new(
                    OfdKind::Stdin,
                    OpenFlags::from_bits(O_RDONLY).unwrap(),
                ),
                crate::fd_table::FdFlags::EMPTY,
            )
            .unwrap();

        let mut vmas = VmMapSet::new();
        let base = 0x4000_0000u64;

        // Unaligned offset -> EINVAL.
        assert_eq!(
            mmap_file(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &env.fds,
                ASID_A,
                &MmapArgs {
                    addr: base,
                    len: PAGE_SIZE,
                    prot: ProtFlags::READ,
                    flags: MmapFlags::PRIVATE,
                    fd: fd_ro,
                    offset: 512,
                },
            ),
            Err(Errno::EINVAL)
        );
        // Read-only file-backed MAP_SHARED succeeds (used by ld.so / gconv cache).
        let shared_ro_va = mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::SHARED,
                fd: fd_ro,
                offset: 0,
            },
        )
        .unwrap();
        vmas.munmap(&mut env.vm, &mut env.alloc, ASID_A, shared_ro_va, PAGE_SIZE)
            .unwrap();
        // A writable MAP_SHARED mapping needs a descriptor that is open for writing.
        assert_eq!(
            mmap_file(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &env.fds,
                ASID_A,
                &MmapArgs {
                    addr: base + PAGE_SIZE,
                    len: PAGE_SIZE,
                    prot: ProtFlags::from_bits(ProtFlags::READ.bits() | ProtFlags::WRITE.bits())
                        .unwrap(),
                    flags: MmapFlags::SHARED,
                    fd: fd_ro,
                    offset: 0,
                },
            ),
            Err(Errno::EACCES)
        );
        // Overflowing positive offset + len past i64::MAX -> EOVERFLOW.
        assert_eq!(
            mmap_file(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &env.fds,
                ASID_A,
                &MmapArgs {
                    addr: base,
                    len: 2 * PAGE_SIZE,
                    prot: ProtFlags::READ,
                    flags: MmapFlags::PRIVATE,
                    fd: fd_ro,
                    offset: (i64::MAX as u64) & !(PAGE_SIZE - 1),
                },
            ),
            Err(Errno::EOVERFLOW)
        );
        // Offset >= 2^63 (negative off_t) -> EINVAL.
        assert_eq!(
            mmap_file(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &env.fds,
                ASID_A,
                &MmapArgs {
                    addr: base,
                    len: 2 * PAGE_SIZE,
                    prot: ProtFlags::READ,
                    flags: MmapFlags::PRIVATE,
                    fd: fd_ro,
                    offset: u64::MAX - PAGE_SIZE + 1,
                },
            ),
            Err(Errno::EINVAL)
        );
        // Invalid/negative fd -> EBADF.
        for bad_fd in [-1, 999] {
            assert_eq!(
                mmap_file(
                    &mut env.vm,
                    &mut env.alloc,
                    &mut vmas,
                    &env.fds,
                    ASID_A,
                    &MmapArgs {
                        addr: base,
                        len: PAGE_SIZE,
                        prot: ProtFlags::READ,
                        flags: MmapFlags::PRIVATE,
                        fd: bad_fd,
                        offset: 0,
                    },
                ),
                Err(Errno::EBADF)
            );
        }
        // O_WRONLY fd -> EACCES.
        assert_eq!(
            mmap_file(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &env.fds,
                ASID_A,
                &MmapArgs {
                    addr: base,
                    len: PAGE_SIZE,
                    prot: ProtFlags::READ,
                    flags: MmapFlags::PRIVATE,
                    fd: fd_wo,
                    offset: 0,
                },
            ),
            Err(Errno::EACCES)
        );
        // Directory fd & non-file fd -> ENODEV.
        for non_reg in [fd_dir, fd_stdin] {
            assert_eq!(
                mmap_file(
                    &mut env.vm,
                    &mut env.alloc,
                    &mut vmas,
                    &env.fds,
                    ASID_A,
                    &MmapArgs {
                        addr: base,
                        len: PAGE_SIZE,
                        prot: ProtFlags::READ,
                        flags: MmapFlags::PRIVATE,
                        fd: non_reg,
                        offset: 0,
                    },
                ),
                Err(Errno::ENODEV)
            );
        }
        // O_RDWR fd succeeds and MAP_FIXED_NOREPLACE rejects overlap with EEXIST.
        let va = mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: PAGE_SIZE,
                prot: RW,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED_NOREPLACE,
                fd: fd_rw,
                offset: 0,
            },
        )
        .unwrap();
        assert_eq!(va, base);
        assert_eq!(
            mmap_file(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &env.fds,
                ASID_A,
                &MmapArgs {
                    addr: base,
                    len: PAGE_SIZE,
                    prot: RW,
                    flags: MmapFlags::PRIVATE | MmapFlags::FIXED_NOREPLACE,
                    fd: fd_rw,
                    offset: 0,
                },
            ),
            Err(Errno::EEXIST)
        );
    }

    #[test]
    fn oom_and_pt_quota_exhaustion_return_enomem_with_zero_leaks() {
        // 1. Frame allocator exhausted completely -> ENOMEM, zero leaks.
        let mut env = Env::new(4, 16, 16);
        let data = patterned_bytes(6 * PAGE_SIZE as usize);
        env.create_file(b"oom.bin", &data);
        let fd = env.open_path(b"oom.bin", O_RDONLY);

        let mut vmas = VmMapSet::new();
        let base = 0x4000_0000u64;
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: 6 * PAGE_SIZE,
                prot: RW,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();

        let mut drained = Vec::new();
        while let Ok(f) = env.alloc.alloc() {
            drained.push(f);
        }
        assert_eq!(env.alloc.free_pages(), 0);
        assert_eq!(
            resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &mut env.cache,
                &mut env.fs,
                ASID_A,
                base,
                ERR_READ_NP,
            ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(env.alloc.cached_pages(), 0);
        assert_eq!(vmas.allocated_pages(), 0);

        for f in drained {
            assert_eq!(env.alloc.dec_ref(f.gpa()), Ok(true));
        }

        // 2. Page-table quota exhaustion mid-batch: when the speculative batch fails with ENOMEM
        //    on a multi-page fault, `resolve_file_page_fault` retries mapping ONLY the faulting
        //    page. When both batch and single-page retry hit ENOMEM, zero refs/cache entries leak.
        env.vm.fail_batch_with = Some((2, HvStatus::Enomem));
        let retry_ok = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base + 2 * PAGE_SIZE,
            ERR_READ_NP,
        )
        .unwrap();
        assert!(matches!(
            retry_ok,
            FileFaultOutcome::FileReadFaultAround {
                page_va,
                mapped_pages: 1,
                batch_calls: 2,
                ..
            } if page_va == base + 2 * PAGE_SIZE
        ));
        assert_eq!(env.alloc.cached_pages(), 1);
        assert_eq!(vmas.allocated_pages(), 1);
        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            ASID_A,
            base + 2 * PAGE_SIZE,
            PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(env.alloc.used_pages(), 0);
        assert_eq!(env.alloc.cached_pages(), 0);
        assert_eq!(vmas.allocated_pages(), 0);
        assert_eq!(env.vm.pt_frames_used(), 0);

        // 3. Re-map page 2 and tighten RAM to 1 frame: faulting page 3 still succeeds (does NOT
        //    fail on speculative neighbors), while remaining pages stay DemandZero!
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base + 2 * PAGE_SIZE,
                len: PAGE_SIZE,
                prot: RW,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 2 * PAGE_SIZE,
            },
        )
        .unwrap();
        let mut held = Vec::new();
        while env.alloc.free_pages() > 1 {
            held.push(env.alloc.alloc().unwrap());
        }
        let tight = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base + 3 * PAGE_SIZE,
            ERR_READ_NP,
        )
        .unwrap();
        assert!(matches!(
            tight,
            FileFaultOutcome::FileReadFaultAround {
                page_va,
                mapped_pages: 1,
                ..
            } if page_va == base + 3 * PAGE_SIZE
        ));
        assert_eq!(vmas.allocated_pages(), 1);

        vmas.teardown(&mut env.vm, &mut env.alloc, ASID_A).unwrap();
        env.cache
            .evict_unreferenced(&mut env.vm, &mut env.alloc)
            .unwrap();
        for f in held {
            assert_eq!(env.alloc.dec_ref(f.gpa()), Ok(true));
        }
        assert_eq!(env.alloc.used_pages(), 0);
    }

    #[test]
    fn a_full_cache_evicts_again_after_an_unmap() {
        const CACHED: u64 = 300;
        let mut env = Env::new(700, 16, CACHED as usize);
        env.create_file(b"full.bin", &patterned_bytes((CACHED * PAGE_SIZE) as usize));
        env.create_file(b"next.bin", &patterned_bytes(PAGE_SIZE as usize));
        let full = (env.open_path(b"full.bin", O_RDONLY), 0x4000_0000, CACHED);
        let next = (env.open_path(b"next.bin", O_RDONLY), 0x5000_0000, 1);
        let mut vmas = VmMapSet::new();
        let map_and_read = |env: &mut Env,
                            vmas: &mut VmMapSet,
                            (fd, addr, pages): (i32, u64, u64)| {
            let args = MmapArgs {
                addr,
                len: pages * PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            };
            let (vm, alloc) = (&mut env.vm, &mut env.alloc);
            mmap_file(vm, alloc, vmas, &env.fds, ASID_A, &args).unwrap();
            for page in 0..pages {
                let va = addr + page * PAGE_SIZE;
                if vmas.find(va).unwrap().page_frame(va).is_none() {
                    let (cache, fs) = (&mut env.cache, &mut env.fs);
                    resolve_file_page_fault(vm, alloc, vmas, cache, fs, ASID_A, va, ERR_READ_NP)
                        .unwrap();
                }
            }
        };

        map_and_read(&mut env, &mut vmas, full);
        assert_eq!(env.alloc.cached_pages(), CACHED as usize);
        // All pages are mapped, so this one doesn't fit, and the cache stops looking for a while.
        map_and_read(&mut env, &mut vmas, next);
        assert_eq!(env.cache.stats().evictions, 0);
        assert!(env.cache.evict_skip_remaining > 0);

        vmas.teardown(&mut env.vm, &mut env.alloc, ASID_A).unwrap();
        env.cache.pages_were_unmapped();
        map_and_read(&mut env, &mut vmas, next);
        assert_eq!(env.cache.stats().evictions, 1);
        assert_eq!(env.alloc.cached_pages(), CACHED as usize);
    }

    #[test]
    fn a_write_fault_can_take_the_last_page_which_is_the_one_it_copies() {
        let mut env = Env::new(8, 16, 16);
        let data = patterned_bytes(PAGE_SIZE as usize);
        env.create_file(b"last.bin", &data);
        let fd = env.open_path(b"last.bin", O_RDONLY);

        let mut vmas = VmMapSet::new();
        let base = 0x4000_0000u64;
        let args = MmapArgs {
            addr: base,
            len: PAGE_SIZE,
            prot: RW,
            flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
            fd,
            offset: 0,
        };
        let mut cached_gpa = None;
        for error_code in [ERR_READ_NP, ERR_WRITE_NP] {
            mmap_file(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &env.fds,
                ASID_A,
                &args,
            )
            .unwrap();
            let outcome = resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &mut env.cache,
                &mut env.fs,
                ASID_A,
                base,
                error_code,
            )
            .unwrap();
            if error_code == ERR_READ_NP {
                // The page is now in memory. Leave no other.
                let pages: Vec<_> = env.alloc.file_pages.iter().collect();
                cached_gpa = pages.first().map(|(_, frame)| frame.gpa());
                vmas.munmap(&mut env.vm, &mut env.alloc, ASID_A, base, args.len)
                    .unwrap();
                while env.alloc.free_pages() > 0 {
                    env.alloc.alloc().unwrap();
                }
                assert_eq!(env.alloc.available_pages(), 1);
                continue;
            }
            let FileFaultOutcome::FileWriteAllocated {
                frame, from_cache, ..
            } = outcome
            else {
                panic!("{outcome:?}");
            };
            assert!(from_cache);
            assert_eq!(env.alloc.ref_count(frame.gpa()), Ok(1));
            assert_eq!(Some(frame.gpa()), cached_gpa);
            assert_eq!(env.alloc.cached_pages(), 0);
            let mut page = vec![0; PAGE_SIZE as usize];
            env.vm.read_untyped(frame.gpa(), &mut page).unwrap();
            assert_eq!(page, data);
        }
    }

    #[test]
    fn munmap_and_split_release_page_cache_and_private_refs_cleanly() {
        let mut env = Env::new(32, 16, 16);
        let data = patterned_bytes(6 * PAGE_SIZE as usize);
        let handle = env.create_file(b"split.bin", &data);
        let fd = env.open_path(b"split.bin", O_RDONLY);

        let mut vmas = VmMapSet::new();
        let base = 0x4000_0000u64;
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: 6 * PAGE_SIZE,
                prot: RW,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();

        // Fault all 6 pages into cache (ref_count == 2 each).
        resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base,
            ERR_READ_NP,
        )
        .unwrap();
        assert_eq!(env.alloc.cached_pages(), 6);

        // CoW-write page 2 -> private frame (ref_count == 1), cache frame drops to 1.
        let cow = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base + 2 * PAGE_SIZE,
            ERR_WRITE_P,
        )
        .unwrap();
        let priv_frame = match cow {
            FileFaultOutcome::FileCowWrite(PageFaultOutcome::CowCopied { new_frame, .. }) => {
                new_frame
            }
            other => panic!("unexpected outcome: {other:?}"),
        };
        let key2 = FileCacheKey {
            handle,
            page_index: 2,
        };
        let key3 = FileCacheKey {
            handle,
            page_index: 3,
        };
        let page2 = env.alloc.file_pages.get(key2).unwrap();
        assert_eq!(env.alloc.ref_count(page2.frame.gpa()), Ok(1));
        assert_eq!(env.alloc.ref_count(priv_frame.gpa()), Ok(1));

        // Middle-split munmap of pages [2, 4):
        // - private frame on page 2 is immediately freed & scrubbed (`ref_count == 0`)
        // - unreferenced clean cache frames on pages 2 and 3 are immediately evicted & scrubbed
        // - right split VMA at `base + 4 * PAGE_SIZE` has file offset `4 * PAGE_SIZE`!
        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            ASID_A,
            base + 2 * PAGE_SIZE,
            2 * PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(env.alloc.ref_count(priv_frame.gpa()), Ok(0));
        assert!(env.alloc.file_pages.get(key2).is_none());
        assert!(env.alloc.file_pages.get(key3).is_none());
        assert_eq!(env.alloc.cached_pages(), 4);
        let right_vma = vmas.find(base + 4 * PAGE_SIZE).unwrap();
        assert_eq!(right_vma.file_backing.unwrap().offset, 4 * PAGE_SIZE);

        // mprotect split preserves file offset too.
        vmas.mprotect(
            &mut env.vm,
            ASID_A,
            base + 5 * PAGE_SIZE,
            PAGE_SIZE,
            ProtFlags::READ,
        )
        .unwrap();
        assert_eq!(
            vmas.find(base + 5 * PAGE_SIZE)
                .unwrap()
                .file_backing
                .unwrap()
                .offset,
            5 * PAGE_SIZE
        );

        // Direct teardown leaves clean entries at ref_count == 1 until explicit eviction.
        vmas.teardown(&mut env.vm, &mut env.alloc, ASID_A).unwrap();
        assert_eq!(env.alloc.used_pages(), 4);
        assert_eq!(
            env.cache
                .evict_unreferenced(&mut env.vm, &mut env.alloc)
                .unwrap(),
            4
        );
        assert!(env.alloc.cached_pages() == 0);
        assert_eq!(env.alloc.used_pages(), 0);
        assert_eq!(env.vm.pt_frames_used(), 0);
    }

    #[test]
    fn munmap_write_remmap_and_truncate_never_serve_stale_data() {
        let mut env = Env::new(64, 32, 32);
        let initial = vec![0xAAu8; PAGE_SIZE as usize + 100];
        let handle = env.create_file(b"fresh.bin", &initial);
        let fd = env.open_path(b"fresh.bin", O_RDONLY);

        let mut vmas = VmMapSet::new();
        let base = 0x4000_0000u64;
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: 2 * PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();
        resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base,
            ERR_READ_NP,
        )
        .unwrap();
        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            ASID_A,
            base,
            2 * PAGE_SIZE,
        )
        .unwrap();
        assert!(env.alloc.cached_pages() == 0);
        assert_eq!(env.alloc.used_pages(), 0);

        // Overwrite with two full pages of 0xBB at the exact same timestamp (repro from review).
        let updated = vec![0xBBu8; 2 * PAGE_SIZE as usize];
        env.fs.write(handle, 0, &updated, 1_000_000).unwrap();

        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: 2 * PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();
        resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base,
            ERR_READ_NP,
        )
        .unwrap();
        let mut p0 = [0u8; 16];
        let mut p1_tail = [0u8; 16];
        env.vm.copy_from_user(ASID_A, base, &mut p0).unwrap();
        env.vm
            .copy_from_user(ASID_A, base + PAGE_SIZE + 200, &mut p1_tail)
            .unwrap();
        assert!(p0.iter().all(|&b| b == 0xBB));
        assert!(p1_tail.iter().all(|&b| b == 0xBB));

        // Now shrink via truncate while ASID_A still maps the file: FileStamp detects the new size
        // so a new mapping in ASID_B sees zero-filled tail after new EOF and SIGBUS on page 1.
        env.fs.truncate(handle, 128, 2_000_000).unwrap();
        let mut vmas_b = VmMapSet::new();
        let base_b = 0x4200_0000u64;
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_b,
            &env.fds,
            ASID_B,
            &MmapArgs {
                addr: base_b,
                len: 2 * PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();
        let out_b = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_b,
            &mut env.cache,
            &mut env.fs,
            ASID_B,
            base_b,
            ERR_READ_NP,
        )
        .unwrap();
        assert!(matches!(
            out_b,
            FileFaultOutcome::FileReadFaultAround {
                mapped_pages: 1,
                cache_hits: 0,
                cache_misses: 1,
                ..
            }
        ));
        let mut b_tail = [0xFFu8; 64];
        env.vm
            .copy_from_user(ASID_B, base_b + 128, &mut b_tail)
            .unwrap();
        assert!(b_tail.iter().all(|&b| b == 0));
        assert!(matches!(
            resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas_b,
                &mut env.cache,
                &mut env.fs,
                ASID_B,
                base_b + PAGE_SIZE,
                ERR_READ_NP,
            ),
            Ok(FileFaultOutcome::Sigbus { .. })
        ));

        // Explicit invalidate_range works cleanly too.
        let _ = env
            .cache
            .invalidate_range(handle, 0, PAGE_SIZE, &mut env.vm, &mut env.alloc)
            .unwrap();
        vmas.teardown(&mut env.vm, &mut env.alloc, ASID_A).unwrap();
        vmas_b
            .teardown(&mut env.vm, &mut env.alloc, ASID_B)
            .unwrap();
        env.cache
            .evict_unreferenced(&mut env.vm, &mut env.alloc)
            .unwrap();
        assert_eq!(env.alloc.used_pages(), 0);
    }

    #[test]
    fn speculative_neighbor_pt_quota_enomem_retries_fault_page_only() {
        // 4 PT frames suffice for PML4 + PDPT + PD + PT0 covering 0x401F_8000..0x4020_0000,
        // while straddling 0x4020_0000 into PT1 requires a 5th PT frame -> ENOMEM on full batch.
        let mut env = Env::new(64, 4, 32);
        let data = patterned_bytes(16 * PAGE_SIZE as usize);
        env.create_file(b"straddle.bin", &data);
        let fd = env.open_path(b"straddle.bin", O_RDONLY);

        let mut vmas = VmMapSet::new();
        let base = 0x401F_8000u64;
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: 16 * PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();

        let out = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base,
            ERR_READ_NP,
        )
        .unwrap();
        assert!(matches!(
            out,
            FileFaultOutcome::FileReadFaultAround {
                page_va,
                mapped_pages: 1,
                cache_misses: 1,
                batch_calls: 2,
                ..
            } if page_va == base
        ));
        let mut got = vec![0u8; PAGE_SIZE as usize];
        env.vm.copy_from_user(ASID_A, base, &mut got).unwrap();
        assert_eq!(&got[..], &data[..PAGE_SIZE as usize]);
        assert_eq!(vmas.allocated_pages(), 1);
        assert_eq!(env.alloc.cached_pages(), 1);

        // Faulting page 8 (across the 2 MiB boundary) fails cleanly with ENOMEM and zero leaks.
        assert_eq!(
            resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &mut env.cache,
                &mut env.fs,
                ASID_A,
                base + 8 * PAGE_SIZE,
                ERR_READ_NP,
            ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(vmas.allocated_pages(), 1);
        assert_eq!(env.alloc.cached_pages(), 1);

        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            ASID_A,
            base,
            16 * PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(env.alloc.used_pages(), 0);
        assert_eq!(env.alloc.cached_pages(), 0);
        assert_eq!(env.vm.pt_frames_used(), 0);
    }

    #[test]
    fn unlink_after_mmap_returns_enoent_for_unfaulted_and_preserves_resident() {
        let mut env = Env::new(32, 16, 16);
        let data = patterned_bytes(18 * PAGE_SIZE as usize);
        env.create_file(b"gone.bin", &data);
        let fd = env.open_path(b"gone.bin", O_RDONLY);

        let mut vmas = VmMapSet::new();
        let base = 0x4000_0000u64;
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: 18 * PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();

        // Fault first 16 pages (pages 0..16 resident; pages 16..18 still DemandZero).
        resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base,
            ERR_READ_NP,
        )
        .unwrap();

        // Unlink removes the SnapFS object at nlink == 0.
        let root = env.fs.root();
        env.fs.unlink(root, b"gone.bin", 2_000_000).unwrap();

        // Already-resident page 0 stays readable until unmapped.
        let mut p0 = vec![0u8; PAGE_SIZE as usize];
        env.vm.copy_from_user(ASID_A, base, &mut p0).unwrap();
        assert_eq!(&p0[..], &data[..PAGE_SIZE as usize]);

        // Unfaulted page 16 returns ENOENT (pinned contract for LX18 -> SIGBUS translation).
        assert_eq!(
            resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &mut env.cache,
                &mut env.fs,
                ASID_A,
                base + 16 * PAGE_SIZE,
                ERR_READ_NP,
            ),
            Err(Errno::ENOENT)
        );

        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            ASID_A,
            base,
            18 * PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(env.alloc.used_pages(), 0);
        assert!(env.alloc.cached_pages() == 0);
    }

    #[test]
    fn fork_zero_cap_pinned_mprotect_exec_and_high_offset_checks() {
        let mut env = Env::new(32, 16, 1); // cache capacity = 1
        let data = patterned_bytes(2 * PAGE_SIZE as usize);
        env.create_file(b"misc.bin", &data);
        let fd = env.open_path(b"misc.bin", O_RDONLY);

        let mut vmas_a = VmMapSet::new();
        let base = 0x4000_0000u64;

        // offset > i64::MAX rejected with EINVAL.
        assert_eq!(
            mmap_file(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas_a,
                &env.fds,
                ASID_A,
                &MmapArgs {
                    addr: base,
                    len: PAGE_SIZE,
                    prot: ProtFlags::READ,
                    flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                    fd,
                    offset: (i64::MAX as u64) + 1,
                },
            ),
            Err(Errno::EINVAL)
        );

        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_a,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base,
                len: 2 * PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();

        // Exec fault on non-EXEC VMA returns EACCES.
        assert_eq!(
            resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas_a,
                &mut env.cache,
                &mut env.fs,
                ASID_A,
                base,
                ERR_EXEC_NP,
            ),
            Err(Errno::EACCES)
        );

        // Cache capacity is 1: page 0 is cached (pinned), page 1 bypasses cache cleanly.
        resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_a,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base,
            ERR_READ_NP,
        )
        .unwrap();
        assert_eq!(env.alloc.cached_pages(), 1);
        assert_eq!(vmas_a.allocated_pages(), 2);

        // mprotect R -> RW keeps CoW intact.
        vmas_a
            .mprotect(&mut env.vm, ASID_A, base, 2 * PAGE_SIZE, RW)
            .unwrap();
        assert_eq!(
            env.vm.copy_to_user(ASID_A, base, b"no"),
            Err(FrameError::Fault)
        );

        // Fork (share_cow_into) preserves file_backing and isolates parent vs child writes.
        let mut vmas_b = VmMapSet::new();
        vmas_a
            .share_cow_into(&mut env.vm, &mut env.alloc, ASID_A, ASID_B, &mut vmas_b)
            .unwrap();
        assert_eq!(
            vmas_b.find(base).unwrap().file_backing,
            vmas_a.find(base).unwrap().file_backing
        );
        resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_a,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base,
            ERR_WRITE_P,
        )
        .unwrap();
        env.vm.copy_to_user(ASID_A, base, b"PARENT").unwrap();
        let mut child_bytes = [0u8; 6];
        env.vm
            .copy_from_user(ASID_B, base, &mut child_bytes)
            .unwrap();
        assert_eq!(&child_bytes, &data[..6]);

        // capacity == 0 pass-through works cleanly.
        env.cache.evict_all(&mut env.vm, &mut env.alloc).unwrap();
        let mut zero_cache = FilePageCache::new(0);
        let mut vmas_z = VmMapSet::new();
        let base_z = 0x4400_0000u64;
        mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_z,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: base_z,
                len: PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();
        resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_z,
            &mut zero_cache,
            &mut env.fs,
            ASID_A,
            base_z,
            ERR_READ_NP,
        )
        .unwrap();
        assert_eq!(env.alloc.cached_pages(), 0);

        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_z,
            &mut zero_cache,
            ASID_A,
            base_z,
            PAGE_SIZE,
        )
        .unwrap();
        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_a,
            &mut env.cache,
            ASID_A,
            base,
            2 * PAGE_SIZE,
        )
        .unwrap();
        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas_b,
            &mut env.cache,
            ASID_B,
            base,
            2 * PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(env.alloc.used_pages(), 0);
        assert!(env.alloc.cached_pages() == 0);
        assert_eq!(env.vm.pt_frames_used(), 0);
    }

    #[test]
    fn sigbus_audit_partial_tail_fault_around_and_truncate_boundaries() {
        let mut env = Env::new(32, 16, 16);
        let size = PAGE_SIZE + 123;
        let data: Vec<u8> = (0..size as usize).map(|i| ((i * 7) & 0xFF) as u8).collect();
        let handle = env.create_file(b"tail.bin", &data);
        let fd = env.open_path(b"tail.bin", O_RDONLY);
        let mut vmas = VmMapSet::new();

        // Map 4 pages (pages 0=full, 1=partial tail, 2 & 3=past EOF).
        let base = mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: 0,
                len: 4 * PAGE_SIZE,
                prot: ProtFlags::READ.union(ProtFlags::WRITE),
                flags: MmapFlags::PRIVATE,
                fd,
                offset: 0,
            },
        )
        .unwrap();

        // Read fault on page 0 maps ONLY pages 0 and 1 (fault-around stops cleanly at EOF; no SIGBUS).
        let out = resolve_file_page_fault(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            &mut env.fs,
            ASID_A,
            base,
            ERR_READ_NP,
        )
        .unwrap();
        assert!(matches!(
            out,
            FileFaultOutcome::FileReadFaultAround {
                mapped_pages: 2,
                ..
            }
        ));
        // Tail bytes after EOF inside partial page 1 are zero-filled.
        let mut tail = [0xAAu8; 32];
        env.vm
            .copy_from_user(ASID_A, base + PAGE_SIZE + 123, &mut tail)
            .unwrap();
        assert_eq!(tail, [0u8; 32]);

        // Read and write faults on whole pages beyond EOF return Sigbus.
        assert!(matches!(
            resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &mut env.cache,
                &mut env.fs,
                ASID_A,
                base + 2 * PAGE_SIZE,
                ERR_READ_NP,
            )
            .unwrap(),
            FileFaultOutcome::Sigbus { .. }
        ));
        assert!(matches!(
            resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &mut env.cache,
                &mut env.fs,
                ASID_A,
                base + 3 * PAGE_SIZE,
                ERR_WRITE_NP,
            )
            .unwrap(),
            FileFaultOutcome::Sigbus { .. }
        ));

        // Truncate file to 1 byte, unmap/remap, verify page 0 still maps while page 1 now yields Sigbus.
        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            ASID_A,
            base,
            4 * PAGE_SIZE,
        )
        .unwrap();
        env.fs.truncate(handle, 1, 100).unwrap();
        env.cache
            .invalidate_from_page(handle, 0, &mut env.vm, &mut env.alloc)
            .unwrap();

        let base2 = mmap_file(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &env.fds,
            ASID_A,
            &MmapArgs {
                addr: 0,
                len: 2 * PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE,
                fd,
                offset: 0,
            },
        )
        .unwrap();
        assert!(matches!(
            resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &mut env.cache,
                &mut env.fs,
                ASID_A,
                base2,
                ERR_READ_NP,
            )
            .unwrap(),
            FileFaultOutcome::FileReadFaultAround {
                mapped_pages: 1,
                ..
            }
        ));
        assert!(matches!(
            resolve_file_page_fault(
                &mut env.vm,
                &mut env.alloc,
                &mut vmas,
                &mut env.cache,
                &mut env.fs,
                ASID_A,
                base2 + PAGE_SIZE,
                ERR_READ_NP,
            )
            .unwrap(),
            FileFaultOutcome::Sigbus { .. }
        ));
        munmap_and_evict(
            &mut env.vm,
            &mut env.alloc,
            &mut vmas,
            &mut env.cache,
            ASID_A,
            base2,
            2 * PAGE_SIZE,
        )
        .unwrap();
    }

    #[test]
    fn two_cpus_can_write_to_a_new_page_of_an_executable_file_mapping() {
        for flags in [MmapFlags::PRIVATE, MmapFlags::SHARED] {
            let mut env = Env::new(64, 64, 16);
            env.create_file(b"code", &[7; PAGE_SIZE as usize]);
            let args = MmapArgs {
                addr: 0,
                len: PAGE_SIZE,
                prot: RW.union(ProtFlags::EXEC),
                flags,
                fd: env.open_path(b"/code", O_RDWR),
                offset: 0,
            };
            let (vm, alloc, mut vmas) = (&mut env.vm, &mut env.alloc, VmMapSet::new());
            let va = mmap_file(vm, alloc, &mut vmas, &env.fds, ASID_A, &args).unwrap();
            // Returns whether there was something to do.
            let mut fault = |error_code| {
                let error_code = current_error_code(&vmas, va, error_code)?;
                let (cache, fs) = (&mut env.cache, &mut env.fs);
                resolve_file_page_fault(vm, alloc, &mut vmas, cache, fs, ASID_A, va, error_code)
                    .unwrap();
                Some(error_code)
            };
            assert_eq!(fault(ERR_WRITE_NP), Some(ERR_WRITE_NP));
            assert_eq!(fault(ERR_WRITE_NP), None);
            if flags == MmapFlags::SHARED {
                const ERR_EXEC_P: u64 = ERR_EXEC_NP | PF_ERR_PRESENT;
                const ERR_WRITE_P: u64 = ERR_WRITE_NP | PF_ERR_PRESENT;
                for error_code in [ERR_EXEC_P, ERR_WRITE_P, ERR_EXEC_P] {
                    assert_eq!(fault(error_code), Some(error_code));
                    assert_eq!(fault(error_code), None);
                }
            }
        }
    }
}
