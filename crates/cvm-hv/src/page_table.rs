//! Host-testable four-level x86-64 page-table management (`HV03-page-table-core`).
//!
//! All paging logic in this module is pure, `#![no_std]`, and forbids `unsafe` code by
//! abstracting backing table storage behind [`PageTableMemory`]. Host unit tests supply an
//! in-memory frame map, while bare-metal `cvm-hv` (`HV04`–`HV13`) supplies direct-mapped
//! physical frames from the static page-table pool.
//!
//! # Protection semantics (`ProtFlags`)
//!
//! On x86-64 hardware without EPT/MBEC, every leaf entry with [`PTE_PRESENT`] set is
//! readable. Accordingly:
//! - [`ProtFlags::NONE`] is rejected with [`HvStatus::Einval`] on `map_4k`, `protect_4k`,
//!   and `map_static_2m`; callers remove mappings with `unmap_4k` or `unmap_range_bounded`.
//!   In the guest, `linux-abi`'s `VmMapping` layer implements `mprotect(PROT_NONE)` by
//!   issuing `MmuUnmap` while retaining the backing GPA in guest VMA metadata so a later
//!   `mprotect(PROT_READ | ...)` remaps it.
//! - [`ProtFlags::WRITE`] controls [`PTE_WRITABLE`].
//! - Absence of [`ProtFlags::EXEC`] sets [`PTE_NX`].

#![forbid(unsafe_code)]

use hv_abi::{
    HvStatus, MmuProgress, ProtFlags, LARGE_PAGE_SIZE, MMU_WORK_BUDGET, PAGE_SIZE, USER_VA_LIMIT,
};

/// 4 KiB-aligned host physical frame address.
pub type FrameId = u64;

/// Number of 64-bit entries in each x86-64 page-table level (PML4, PDPT, PD, PT).
pub const ENTRIES_PER_TABLE: usize = 512;

/// Virtual-address span covered by a single PML4 entry (512 GiB).
pub const PML4_SPAN: u64 = 1u64 << 39;

/// Virtual-address span covered by a single PDPT entry (1 GiB).
pub const PDPT_SPAN: u64 = 1u64 << 30;

/// Virtual-address span covered by a single PD entry (2 MiB).
pub const PD_SPAN: u64 = LARGE_PAGE_SIZE;

/// Virtual-address span covered by a single PT entry (4 KiB).
pub const PT_SPAN: u64 = PAGE_SIZE;

/// Bit mask selecting one 9-bit page-table index (`0..512`).
const PTE_INDEX_MASK: u64 = 0x1FF;

/// PTE bit 0: entry is present in memory.
pub const PTE_PRESENT: u64 = 1 << 0;

/// PTE bit 1: writes are permitted to the mapped region.
pub const PTE_WRITABLE: u64 = 1 << 1;

/// PTE bit 2: user-mode (`CPL3`) accesses are permitted.
pub const PTE_USER: u64 = 1 << 2;

/// PTE bit 3: page-level write-through caching.
pub const PTE_WRITE_THROUGH: u64 = 1 << 3;

/// PTE bit 4: page-level cache disable.
pub const PTE_CACHE_DISABLE: u64 = 1 << 4;

/// PTE bit 5: entry was accessed by hardware translation.
pub const PTE_ACCESSED: u64 = 1 << 5;

/// PTE bit 6: leaf page was written by hardware (dirty).
pub const PTE_DIRTY: u64 = 1 << 6;

/// PTE bit 7: page size (`PS`). Marks a 2 MiB leaf in a PD (or 1 GiB leaf in a PDPT).
pub const PTE_HUGE: u64 = 1 << 7;

/// PTE bit 8: global translation (not flushed on `CR3` reload).
pub const PTE_GLOBAL: u64 = 1 << 8;

/// PTE bit 63: no-execute (`NX` / `XD`).
pub const PTE_NX: u64 = 1 << 63;

/// Bit mask extracting the 4 KiB-aligned 52-bit physical frame address (bits `12..52`).
pub const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Returns `true` if `addr` is 4 KiB-aligned and fits within bits `12..52`.
#[must_use]
pub const fn is_valid_phys_4k(addr: u64) -> bool {
    (addr & !PTE_ADDR_MASK) == 0
}

/// Returns `true` if `addr` is 2 MiB-aligned and fits within bits `21..52`.
#[must_use]
pub const fn is_valid_phys_2m(addr: u64) -> bool {
    (addr & (LARGE_PAGE_SIZE - 1)) == 0 && (addr & !PTE_ADDR_MASK) == 0
}

/// Returns `true` if `vaddr` is a canonical x86-64 48-bit linear address.
#[must_use]
pub const fn is_canonical_va(vaddr: u64) -> bool {
    (((vaddr as i64) << 16) >> 16) as u64 == vaddr
}

/// Returns `true` if `vaddr` is 4 KiB-aligned and strictly below [`USER_VA_LIMIT`].
#[must_use]
pub const fn is_valid_user_va_4k(vaddr: u64) -> bool {
    (vaddr & (PAGE_SIZE - 1)) == 0 && vaddr < USER_VA_LIMIT
}

/// Returns the level-4 (PML4) index (`0..512`) for `vaddr`.
#[must_use]
pub const fn pml4_index(vaddr: u64) -> usize {
    ((vaddr >> 39) & PTE_INDEX_MASK) as usize
}

/// Returns the level-3 (PDPT) index (`0..512`) for `vaddr`.
#[must_use]
pub const fn pdpt_index(vaddr: u64) -> usize {
    ((vaddr >> 30) & PTE_INDEX_MASK) as usize
}

/// Returns the level-2 (PD) index (`0..512`) for `vaddr`.
#[must_use]
pub const fn pd_index(vaddr: u64) -> usize {
    ((vaddr >> 21) & PTE_INDEX_MASK) as usize
}

/// Returns the level-1 (PT) index (`0..512`) for `vaddr`.
#[must_use]
pub const fn pt_index(vaddr: u64) -> usize {
    ((vaddr >> 12) & PTE_INDEX_MASK) as usize
}

/// Encodes a 4 KiB user leaf PTE (`PRESENT | USER`, `WRITABLE` iff `WRITE`, `NX` iff `!EXEC`).
///
/// Callers must validate `is_valid_phys_4k(hpa)` and `prot != ProtFlags::NONE`.
#[must_use]
pub const fn encode_user_leaf_4k(hpa: u64, prot: ProtFlags) -> u64 {
    let mut entry = (hpa & PTE_ADDR_MASK) | PTE_PRESENT | PTE_USER;
    if prot.contains(ProtFlags::WRITE) {
        entry |= PTE_WRITABLE;
    }
    if !prot.contains(ProtFlags::EXEC) {
        entry |= PTE_NX;
    }
    entry
}

/// Encodes a 2 MiB static leaf PDE (`PRESENT | HUGE`, optional `USER`, `WRITABLE` iff `WRITE`,
/// `NX` iff `!EXEC`).
///
/// Callers must validate `is_valid_phys_2m(hpa)` and `prot != ProtFlags::NONE`.
#[must_use]
pub const fn encode_static_leaf_2m(hpa: u64, prot: ProtFlags, user: bool) -> u64 {
    let mut entry = (hpa & PTE_ADDR_MASK) | PTE_PRESENT | PTE_HUGE;
    if user {
        entry |= PTE_USER;
    }
    if prot.contains(ProtFlags::WRITE) {
        entry |= PTE_WRITABLE;
    }
    if !prot.contains(ProtFlags::EXEC) {
        entry |= PTE_NX;
    }
    entry
}

/// Encodes an intermediate table pointer (`PRESENT | WRITABLE`, optional `USER`, never `NX`
/// or `HUGE`).
///
/// Callers must validate `is_valid_phys_4k(table_hpa)`.
#[must_use]
pub const fn encode_intermediate(table_hpa: u64, user: bool) -> u64 {
    let mut entry = (table_hpa & PTE_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE;
    if user {
        entry |= PTE_USER;
    }
    entry
}

/// Typed wrapper around a raw 64-bit x86-64 page-table entry.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PageTableEntry(pub u64);

impl PageTableEntry {
    /// Non-present zero entry.
    pub const EMPTY: Self = Self(0);

    /// Returns the raw 64-bit entry bits.
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` if [`PTE_PRESENT`] is set.
    #[must_use]
    pub const fn is_present(self) -> bool {
        (self.0 & PTE_PRESENT) != 0
    }

    /// Returns `true` if [`PTE_WRITABLE`] is set.
    #[must_use]
    pub const fn is_writable(self) -> bool {
        (self.0 & PTE_WRITABLE) != 0
    }

    /// Returns `true` if [`PTE_USER`] is set.
    #[must_use]
    pub const fn is_user(self) -> bool {
        (self.0 & PTE_USER) != 0
    }

    /// Returns `true` if [`PTE_HUGE`] is set.
    #[must_use]
    pub const fn is_huge(self) -> bool {
        (self.0 & PTE_HUGE) != 0
    }

    /// Returns `true` if [`PTE_NX`] is set.
    #[must_use]
    pub const fn is_nx(self) -> bool {
        (self.0 & PTE_NX) != 0
    }

    /// Returns the physical address masked by [`PTE_ADDR_MASK`].
    #[must_use]
    pub const fn addr(self) -> u64 {
        self.0 & PTE_ADDR_MASK
    }

    /// Returns all non-address flag bits (`self.0 & !PTE_ADDR_MASK`).
    #[must_use]
    pub const fn flags(self) -> u64 {
        self.0 & !PTE_ADDR_MASK
    }

    /// Encodes a 4 KiB user leaf entry.
    #[must_use]
    pub const fn user_leaf_4k(hpa: u64, prot: ProtFlags) -> Self {
        Self(encode_user_leaf_4k(hpa, prot))
    }

    /// Encodes a 2 MiB static leaf entry.
    #[must_use]
    pub const fn static_leaf_2m(hpa: u64, prot: ProtFlags, user: bool) -> Self {
        Self(encode_static_leaf_2m(hpa, prot, user))
    }

    /// Encodes an intermediate table pointer entry.
    #[must_use]
    pub const fn intermediate(table_hpa: u64, user: bool) -> Self {
        Self(encode_intermediate(table_hpa, user))
    }
}

/// Abstract backing frame storage for four-level x86-64 page tables.
pub trait PageTableMemory {
    /// Allocates a 4 KiB-aligned, zero-initialized frame and returns its HPA.
    ///
    /// Returns [`HvStatus::Enomem`] when the backing pool or caller quota is exhausted.
    fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus>;

    /// Releases a previously allocated frame back to the backing pool.
    fn free_frame(&mut self, frame_hpa: FrameId);

    /// Reads the 64-bit entry at `index` (`0..512`) inside the table at `table_hpa`.
    fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64;

    /// Writes `entry` to `index` (`0..512`) inside the table at `table_hpa`.
    fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64);

    /// Returns the number of present entries (`0..=512`) currently stored in `table_hpa`.
    ///
    /// Newly allocated zeroed frames must start with a live count of `0`. Keeping this
    /// metadata out of architectural PTEs lets unmap reclamation run in O(1) time with
    /// zero extra `read_entry` scans, honoring the §3.2 work bound.
    fn live_count(&self, table_hpa: FrameId) -> u16;

    /// Updates the stored count of present entries (`0..=512`) for `table_hpa`.
    fn set_live_count(&mut self, table_hpa: FrameId, count: u16);
}

/// Per-address-space or per-partition page-table frame quota.
///
/// Tracks `used_frames` against `limit_frames`. Charging fails with [`HvStatus::Enomem`]
/// when the limit is reached, and crediting saturates at zero so `used_frames` never
/// underflows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtQuota {
    used_frames: usize,
    limit_frames: usize,
}

impl PtQuota {
    /// Creates a new quota with `used_frames = 0` and maximum `limit_frames`.
    #[must_use]
    pub const fn new(limit_frames: usize) -> Self {
        Self {
            used_frames: 0,
            limit_frames,
        }
    }

    /// Creates a quota initialized with `used_frames`, returning `None` if `used_frames > limit_frames`.
    #[must_use]
    pub const fn with_used(used_frames: usize, limit_frames: usize) -> Option<Self> {
        if used_frames <= limit_frames {
            Some(Self {
                used_frames,
                limit_frames,
            })
        } else {
            None
        }
    }

    /// Returns the number of frames currently charged.
    #[must_use]
    pub const fn used_frames(&self) -> usize {
        self.used_frames
    }

    /// Returns the maximum number of frames permitted.
    #[must_use]
    pub const fn limit_frames(&self) -> usize {
        self.limit_frames
    }

    /// Returns the remaining frame allowance (`limit_frames - used_frames`).
    #[must_use]
    pub const fn remaining_frames(&self) -> usize {
        self.limit_frames.saturating_sub(self.used_frames)
    }

    /// Charges one intermediate table frame, returning [`HvStatus::Enomem`] if full.
    pub fn charge(&mut self) -> Result<(), HvStatus> {
        if self.used_frames >= self.limit_frames {
            return Err(HvStatus::Enomem);
        }
        self.used_frames += 1;
        Ok(())
    }

    /// Credits one freed intermediate table frame, saturating at zero.
    pub fn credit(&mut self) {
        self.used_frames = self.used_frames.saturating_sub(1);
    }
}

/// [`PageTableMemory`] adapter that charges allocations and credits frees against a [`PtQuota`].
///
/// If the underlying backend fails to allocate, the quota charge is rolled back immediately.
pub struct QuotaTrackedMem<'a, M: PageTableMemory> {
    inner: &'a mut M,
    quota: &'a mut PtQuota,
}

impl<'a, M: PageTableMemory> QuotaTrackedMem<'a, M> {
    /// Wraps `inner` with accounting charged to `quota`.
    pub fn new(inner: &'a mut M, quota: &'a mut PtQuota) -> Self {
        Self { inner, quota }
    }
}

impl<M: PageTableMemory> PageTableMemory for QuotaTrackedMem<'_, M> {
    fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
        self.quota.charge()?;
        match self.inner.alloc_zeroed_frame() {
            Ok(frame) => Ok(frame),
            Err(err) => {
                self.quota.credit();
                Err(err)
            }
        }
    }

    fn free_frame(&mut self, frame_hpa: FrameId) {
        self.inner.free_frame(frame_hpa);
        self.quota.credit();
    }

    fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
        self.inner.read_entry(table_hpa, index)
    }

    fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
        self.inner.write_entry(table_hpa, index, entry);
    }

    fn live_count(&self, table_hpa: FrameId) -> u16 {
        self.inner.live_count(table_hpa)
    }

    fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
        self.inner.set_live_count(table_hpa, count);
    }
}

/// Increments a table's live-entry count on an absent-to-present transition.
fn inc_live<M: PageTableMemory>(mem: &mut M, table_hpa: FrameId) {
    let count = mem.live_count(table_hpa);
    debug_assert!(usize::from(count) < ENTRIES_PER_TABLE);
    mem.set_live_count(table_hpa, count.saturating_add(1));
}

/// Decrements a table's live-entry count on a present-to-absent transition, returning the new count.
fn dec_live<M: PageTableMemory>(mem: &mut M, table_hpa: FrameId) -> u16 {
    let count = mem.live_count(table_hpa);
    debug_assert!(count > 0);
    let next = count.saturating_sub(1);
    mem.set_live_count(table_hpa, next);
    next
}

/// Computes the next `span`-aligned address strictly greater than `vaddr` (saturating at `u64::MAX`).
const fn next_boundary(vaddr: u64, span: u64) -> u64 {
    debug_assert!(span.is_power_of_two());
    (vaddr & !(span - 1)).saturating_add(span)
}

/// Updates only `PTE_WRITABLE` and `PTE_NX` in an existing leaf PTE, preserving all other bits.
const fn apply_prot_bits(entry: u64, prot: ProtFlags) -> u64 {
    let mut updated = entry & !(PTE_WRITABLE | PTE_NX);
    if prot.contains(ProtFlags::WRITE) {
        updated |= PTE_WRITABLE;
    }
    if !prot.contains(ProtFlags::EXEC) {
        updated |= PTE_NX;
    }
    updated
}

/// Checks that `mem.alloc_zeroed_frame()` produced a valid 4 KiB-aligned HPA, freeing it if not.
fn alloc_checked_table<M: PageTableMemory>(mem: &mut M) -> Result<FrameId, HvStatus> {
    let frame = mem.alloc_zeroed_frame()?;
    if !is_valid_phys_4k(frame) {
        mem.free_frame(frame);
        return Err(HvStatus::Einval);
    }
    Ok(frame)
}

/// Stateless operations on a four-level x86-64 page-table root.
pub struct PageTableRoot;

impl PageTableRoot {
    /// Maps a single 4 KiB user leaf `vaddr -> hpa` with `prot`.
    ///
    /// Allocates up to three intermediate tables (`PDPT`, `PD`, `PT`) with `USER = 1`.
    /// On any error (including [`HvStatus::Enomem`] quota exhaustion or encountering a
    /// 2 MiB `HUGE` leaf or supervisor-only entry), any newly allocated intermediate tables
    /// are freed before returning so no frames leak and `root_hpa` remains untouched.
    ///
    /// Returns `Ok(true)` on install or replace to indicate the caller must invalidate the
    /// target ASID's TLB entry.
    ///
    /// Rejects [`ProtFlags::NONE`] with [`HvStatus::Einval`]: on x86-64 every present leaf
    /// is hardware-readable, so `linux-abi`'s `VmMapping` layer implements
    /// `mprotect(PROT_NONE)` via `MmuUnmap` while retaining the backing GPA in guest VMA
    /// metadata so a later `mprotect(PROT_READ | ...)` remaps it.
    pub fn map_4k<M: PageTableMemory>(
        mem: &mut M,
        root_hpa: FrameId,
        vaddr: u64,
        hpa: u64,
        prot: ProtFlags,
    ) -> Result<bool, HvStatus> {
        if !is_valid_phys_4k(root_hpa)
            || !is_valid_user_va_4k(vaddr)
            || !is_valid_phys_4k(hpa)
            || prot == ProtFlags::NONE
        {
            return Err(HvStatus::Einval);
        }

        let i4 = pml4_index(vaddr);
        let i3 = pdpt_index(vaddr);
        let i2 = pd_index(vaddr);
        let i1 = pt_index(vaddr);

        let pml4e = PageTableEntry(mem.read_entry(root_hpa, i4));
        let (pdpt_hpa, alloc_pdpt) = if pml4e.is_present() {
            if !pml4e.is_user() || pml4e.is_huge() {
                return Err(HvStatus::Einval);
            }
            (pml4e.addr(), false)
        } else {
            (alloc_checked_table(mem)?, true)
        };

        let (pd_hpa, alloc_pd) = if alloc_pdpt {
            match alloc_checked_table(mem) {
                Ok(frame) => (frame, true),
                Err(err) => {
                    mem.free_frame(pdpt_hpa);
                    return Err(err);
                }
            }
        } else {
            let pdpte = PageTableEntry(mem.read_entry(pdpt_hpa, i3));
            if pdpte.is_present() {
                if !pdpte.is_user() || pdpte.is_huge() {
                    return Err(HvStatus::Einval);
                }
                (pdpte.addr(), false)
            } else {
                (alloc_checked_table(mem)?, true)
            }
        };

        let (pt_hpa, alloc_pt) = if alloc_pd {
            match alloc_checked_table(mem) {
                Ok(frame) => (frame, true),
                Err(err) => {
                    mem.free_frame(pd_hpa);
                    if alloc_pdpt {
                        mem.free_frame(pdpt_hpa);
                    }
                    return Err(err);
                }
            }
        } else {
            let pde = PageTableEntry(mem.read_entry(pd_hpa, i2));
            if pde.is_present() {
                if !pde.is_user() || pde.is_huge() {
                    return Err(HvStatus::Einval);
                }
                (pde.addr(), false)
            } else {
                (alloc_checked_table(mem)?, true)
            }
        };

        let leaf_was_present = if alloc_pt {
            false
        } else {
            let existing = PageTableEntry(mem.read_entry(pt_hpa, i1));
            if existing.is_present() && !existing.is_user() {
                return Err(HvStatus::Einval);
            }
            existing.is_present()
        };

        // Link bottom-up so no parent ever exposes a partially initialized child table.
        mem.write_entry(pt_hpa, i1, encode_user_leaf_4k(hpa, prot));
        if !leaf_was_present {
            inc_live(mem, pt_hpa);
        }
        if alloc_pt {
            mem.write_entry(pd_hpa, i2, encode_intermediate(pt_hpa, true));
            inc_live(mem, pd_hpa);
        }
        if alloc_pd {
            mem.write_entry(pdpt_hpa, i3, encode_intermediate(pd_hpa, true));
            inc_live(mem, pdpt_hpa);
        }
        if alloc_pdpt {
            mem.write_entry(root_hpa, i4, encode_intermediate(pdpt_hpa, true));
            inc_live(mem, root_hpa);
        }

        Ok(true)
    }

    /// Updates the `WRITABLE` and `NX` bits of an existing 4 KiB user leaf without changing
    /// its physical address or hardware accessed/dirty flags.
    ///
    /// Returns [`HvStatus::Einval`] if `vaddr` is invalid, `prot` is [`ProtFlags::NONE`], or
    /// the walk encounters an absent entry, a huge leaf, or a supervisor-only entry.
    /// Returns `Ok(true)` if the entry changed and requires TLB invalidation, or `Ok(false)`
    /// if the protection bits already matched.
    ///
    /// [`ProtFlags::NONE`] is rejected because every present leaf on x86-64 is
    /// hardware-readable; `linux-abi`'s `VmMapping` layer implements `mprotect(PROT_NONE)`
    /// by issuing `MmuUnmap` while retaining the backing GPA in guest VMA metadata so a
    /// later `mprotect(PROT_READ | ...)` remaps it.
    pub fn protect_4k<M: PageTableMemory>(
        mem: &mut M,
        root_hpa: FrameId,
        vaddr: u64,
        prot: ProtFlags,
    ) -> Result<bool, HvStatus> {
        if !is_valid_phys_4k(root_hpa) || !is_valid_user_va_4k(vaddr) || prot == ProtFlags::NONE {
            return Err(HvStatus::Einval);
        }

        let pml4e = PageTableEntry(mem.read_entry(root_hpa, pml4_index(vaddr)));
        if !pml4e.is_present() || !pml4e.is_user() || pml4e.is_huge() {
            return Err(HvStatus::Einval);
        }
        let pdpt_hpa = pml4e.addr();

        let pdpte = PageTableEntry(mem.read_entry(pdpt_hpa, pdpt_index(vaddr)));
        if !pdpte.is_present() || !pdpte.is_user() || pdpte.is_huge() {
            return Err(HvStatus::Einval);
        }
        let pd_hpa = pdpte.addr();

        let pde = PageTableEntry(mem.read_entry(pd_hpa, pd_index(vaddr)));
        if !pde.is_present() || !pde.is_user() || pde.is_huge() {
            return Err(HvStatus::Einval);
        }
        let pt_hpa = pde.addr();

        let pt_idx = pt_index(vaddr);
        let old_pte = PageTableEntry(mem.read_entry(pt_hpa, pt_idx));
        if !old_pte.is_present() || !old_pte.is_user() {
            return Err(HvStatus::Einval);
        }

        let new_bits = apply_prot_bits(old_pte.bits(), prot);
        if new_bits == old_pte.bits() {
            return Ok(false);
        }
        mem.write_entry(pt_hpa, pt_idx, new_bits);
        Ok(true)
    }

    /// Unmaps a single 4 KiB user leaf at `vaddr`, reclaiming any `PT`, `PD`, or `PDPT`
    /// frames that become completely empty.
    ///
    /// Returns `Ok(true)` if a present leaf was removed (TLB invalidation required), or
    /// `Ok(false)` if no mapping existed at `vaddr`. Returns [`HvStatus::Einval`] if `vaddr`
    /// or `root_hpa` is invalid or if the walk encounters a huge or supervisor-only entry.
    pub fn unmap_4k<M: PageTableMemory>(
        mem: &mut M,
        root_hpa: FrameId,
        vaddr: u64,
    ) -> Result<bool, HvStatus> {
        if !is_valid_phys_4k(root_hpa) || !is_valid_user_va_4k(vaddr) {
            return Err(HvStatus::Einval);
        }

        let i4 = pml4_index(vaddr);
        let i3 = pdpt_index(vaddr);
        let i2 = pd_index(vaddr);
        let i1 = pt_index(vaddr);

        let pml4e = PageTableEntry(mem.read_entry(root_hpa, i4));
        if !pml4e.is_present() {
            return Ok(false);
        }
        if !pml4e.is_user() || pml4e.is_huge() {
            return Err(HvStatus::Einval);
        }
        let pdpt_hpa = pml4e.addr();

        let pdpte = PageTableEntry(mem.read_entry(pdpt_hpa, i3));
        if !pdpte.is_present() {
            return Ok(false);
        }
        if !pdpte.is_user() || pdpte.is_huge() {
            return Err(HvStatus::Einval);
        }
        let pd_hpa = pdpte.addr();

        let pde = PageTableEntry(mem.read_entry(pd_hpa, i2));
        if !pde.is_present() {
            return Ok(false);
        }
        if !pde.is_user() || pde.is_huge() {
            return Err(HvStatus::Einval);
        }
        let pt_hpa = pde.addr();

        let pte = PageTableEntry(mem.read_entry(pt_hpa, i1));
        if !pte.is_present() {
            return Ok(false);
        }
        if !pte.is_user() {
            return Err(HvStatus::Einval);
        }

        mem.write_entry(pt_hpa, i1, 0);

        // Unlink each empty table from its parent in O(1) before releasing its frame.
        if dec_live(mem, pt_hpa) == 0 {
            mem.write_entry(pd_hpa, i2, 0);
            mem.free_frame(pt_hpa);
            if dec_live(mem, pd_hpa) == 0 {
                mem.write_entry(pdpt_hpa, i3, 0);
                mem.free_frame(pd_hpa);
                if dec_live(mem, pdpt_hpa) == 0 {
                    mem.write_entry(root_hpa, i4, 0);
                    mem.free_frame(pdpt_hpa);
                    let _ = dec_live(mem, root_hpa);
                }
            }
        }

        Ok(true)
    }

    /// Unmaps user range `[start_vaddr, start_vaddr + len)` front to back, spending at most
    /// `budget.min(MMU_WORK_BUDGET)` work units.
    ///
    /// Work-unit accounting (design §3.2):
    /// - 1 unit per absent upper-level entry (`PML4E`, `PDPTE`, `PDE`) skipped as a whole.
    /// - 1 unit per 4 KiB leaf PTE slot examined (present or absent).
    ///
    /// Empty `PT`, `PD`, and `PDPT` frames are unlinked and freed as soon as they become
    /// empty. On pre-scan validation failure, returns
    /// `MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 }`.
    /// On success, `resume_vaddr == start_vaddr + len` when complete or `< start_vaddr + len`
    /// when the work budget is exhausted.
    #[must_use]
    pub fn unmap_range_bounded<M: PageTableMemory>(
        mem: &mut M,
        root_hpa: FrameId,
        start_vaddr: u64,
        len: u64,
        budget: u32,
    ) -> MmuProgress {
        let pre_scan_einval = MmuProgress {
            done: 0,
            status: HvStatus::Einval.as_u32(),
            resume_vaddr: 0,
        };

        if !is_valid_phys_4k(root_hpa)
            || (start_vaddr & (PAGE_SIZE - 1)) != 0
            || (len & (PAGE_SIZE - 1)) != 0
            || start_vaddr >= USER_VA_LIMIT
        {
            return pre_scan_einval;
        }
        let Some(end_vaddr) = start_vaddr.checked_add(len) else {
            return pre_scan_einval;
        };
        if end_vaddr > USER_VA_LIMIT {
            return pre_scan_einval;
        }

        let max_units = budget.min(MMU_WORK_BUDGET);
        let mut vaddr = start_vaddr;
        let mut spent: u32 = 0;

        while vaddr < end_vaddr && spent < max_units {
            let i4 = pml4_index(vaddr);
            let pml4e = PageTableEntry(mem.read_entry(root_hpa, i4));
            if !pml4e.is_present() {
                spent += 1;
                vaddr = next_boundary(vaddr, PML4_SPAN).min(end_vaddr);
                continue;
            }
            if !pml4e.is_user() || pml4e.is_huge() {
                return MmuProgress {
                    done: 0,
                    status: HvStatus::Einval.as_u32(),
                    resume_vaddr: vaddr,
                };
            }
            let pdpt_hpa = pml4e.addr();
            let mut pdpt_emptied = false;
            let mut mid_error = false;

            while vaddr < end_vaddr && spent < max_units && pml4_index(vaddr) == i4 && !mid_error {
                let i3 = pdpt_index(vaddr);
                let pdpte = PageTableEntry(mem.read_entry(pdpt_hpa, i3));
                if !pdpte.is_present() {
                    spent += 1;
                    vaddr = next_boundary(vaddr, PDPT_SPAN).min(end_vaddr);
                    continue;
                }
                if !pdpte.is_user() || pdpte.is_huge() {
                    mid_error = true;
                    break;
                }
                let pd_hpa = pdpte.addr();
                let mut pd_emptied = false;

                while vaddr < end_vaddr
                    && spent < max_units
                    && pml4_index(vaddr) == i4
                    && pdpt_index(vaddr) == i3
                    && !mid_error
                {
                    let i2 = pd_index(vaddr);
                    let pde = PageTableEntry(mem.read_entry(pd_hpa, i2));
                    if !pde.is_present() {
                        spent += 1;
                        vaddr = next_boundary(vaddr, PD_SPAN).min(end_vaddr);
                        continue;
                    }
                    if !pde.is_user() || pde.is_huge() {
                        mid_error = true;
                        break;
                    }
                    let pt_hpa = pde.addr();
                    let mut pt_emptied = false;

                    while vaddr < end_vaddr
                        && spent < max_units
                        && pml4_index(vaddr) == i4
                        && pdpt_index(vaddr) == i3
                        && pd_index(vaddr) == i2
                    {
                        let i1 = pt_index(vaddr);
                        let pte = PageTableEntry(mem.read_entry(pt_hpa, i1));
                        if pte.is_present() && !pte.is_user() {
                            mid_error = true;
                            break;
                        }
                        spent += 1;
                        if pte.is_present() {
                            mem.write_entry(pt_hpa, i1, 0);
                            if dec_live(mem, pt_hpa) == 0 {
                                pt_emptied = true;
                            }
                        }
                        vaddr += PAGE_SIZE;
                    }

                    if pt_emptied {
                        mem.write_entry(pd_hpa, i2, 0);
                        mem.free_frame(pt_hpa);
                        if dec_live(mem, pd_hpa) == 0 {
                            pd_emptied = true;
                        }
                    }
                }

                if pd_emptied {
                    mem.write_entry(pdpt_hpa, i3, 0);
                    mem.free_frame(pd_hpa);
                    if dec_live(mem, pdpt_hpa) == 0 {
                        pdpt_emptied = true;
                    }
                }
            }

            if pdpt_emptied {
                mem.write_entry(root_hpa, i4, 0);
                mem.free_frame(pdpt_hpa);
                let _ = dec_live(mem, root_hpa);
            }

            if mid_error {
                return MmuProgress {
                    done: 0,
                    status: HvStatus::Einval.as_u32(),
                    resume_vaddr: vaddr,
                };
            }
        }

        MmuProgress {
            done: 0,
            status: HvStatus::Ok.as_u32(),
            resume_vaddr: vaddr,
        }
    }

    /// Installs a static 2 MiB huge-page leaf at `vaddr -> hpa` with `prot` and `user`.
    ///
    /// Requires 2 MiB-aligned canonical `vaddr` (strictly below [`USER_VA_LIMIT`] when
    /// `user == true`), 2 MiB-aligned 52-bit `hpa`, and non-empty `prot`. Allocates `PDPT`
    /// and `PD` frames as needed, rolling them back on failure. Rejects overwriting an
    /// existing non-huge `PT` pointer or any privilege-level mismatch (`PTE_USER != user`)
    /// at the `PML4E`, `PDPTE`, or existing 2 MiB leaf with [`HvStatus::Einval`].
    pub fn map_static_2m<M: PageTableMemory>(
        mem: &mut M,
        root_hpa: FrameId,
        vaddr: u64,
        hpa: u64,
        prot: ProtFlags,
        user: bool,
    ) -> Result<(), HvStatus> {
        if !is_valid_phys_4k(root_hpa)
            || (vaddr & (LARGE_PAGE_SIZE - 1)) != 0
            || !is_canonical_va(vaddr)
            || (user && vaddr >= USER_VA_LIMIT)
            || !is_valid_phys_2m(hpa)
            || prot == ProtFlags::NONE
        {
            return Err(HvStatus::Einval);
        }

        let i4 = pml4_index(vaddr);
        let i3 = pdpt_index(vaddr);
        let i2 = pd_index(vaddr);

        let pml4e = PageTableEntry(mem.read_entry(root_hpa, i4));
        let (pdpt_hpa, alloc_pdpt) = if pml4e.is_present() {
            if pml4e.is_huge() || pml4e.is_user() != user {
                return Err(HvStatus::Einval);
            }
            (pml4e.addr(), false)
        } else {
            (alloc_checked_table(mem)?, true)
        };

        let (pd_hpa, alloc_pd) = if alloc_pdpt {
            match alloc_checked_table(mem) {
                Ok(frame) => (frame, true),
                Err(err) => {
                    mem.free_frame(pdpt_hpa);
                    return Err(err);
                }
            }
        } else {
            let pdpte = PageTableEntry(mem.read_entry(pdpt_hpa, i3));
            if pdpte.is_present() {
                if pdpte.is_huge() || pdpte.is_user() != user {
                    return Err(HvStatus::Einval);
                }
                (pdpte.addr(), false)
            } else {
                (alloc_checked_table(mem)?, true)
            }
        };

        let slot_was_present = if alloc_pd {
            false
        } else {
            let existing = PageTableEntry(mem.read_entry(pd_hpa, i2));
            if existing.is_present() && (!existing.is_huge() || existing.is_user() != user) {
                return Err(HvStatus::Einval);
            }
            existing.is_present()
        };

        mem.write_entry(pd_hpa, i2, encode_static_leaf_2m(hpa, prot, user));
        if !slot_was_present {
            inc_live(mem, pd_hpa);
        }
        if alloc_pd {
            mem.write_entry(pdpt_hpa, i3, encode_intermediate(pd_hpa, user));
            inc_live(mem, pdpt_hpa);
        }
        if alloc_pdpt {
            mem.write_entry(root_hpa, i4, encode_intermediate(pdpt_hpa, user));
            inc_live(mem, root_hpa);
        }

        Ok(())
    }

    /// Walks the four-level table rooted at `root_hpa` for `vaddr`, returning
    /// `Some((phys_addr, leaf_flags))` for present 4 KiB and 2 MiB leaves.
    #[must_use]
    pub fn translate<M: PageTableMemory>(
        mem: &M,
        root_hpa: FrameId,
        vaddr: u64,
    ) -> Option<(u64, u64)> {
        if !is_valid_phys_4k(root_hpa) || !is_canonical_va(vaddr) {
            return None;
        }

        let pml4e = PageTableEntry(mem.read_entry(root_hpa, pml4_index(vaddr)));
        if !pml4e.is_present() || pml4e.is_huge() {
            return None;
        }

        let pdpte = PageTableEntry(mem.read_entry(pml4e.addr(), pdpt_index(vaddr)));
        if !pdpte.is_present() || pdpte.is_huge() {
            return None;
        }

        let pde = PageTableEntry(mem.read_entry(pdpte.addr(), pd_index(vaddr)));
        if !pde.is_present() {
            return None;
        }
        if pde.is_huge() {
            let base = pde.addr() & !(LARGE_PAGE_SIZE - 1);
            let offset = vaddr & (LARGE_PAGE_SIZE - 1);
            return Some((base | offset, pde.flags()));
        }

        let pte = PageTableEntry(mem.read_entry(pde.addr(), pt_index(vaddr)));
        if !pte.is_present() {
            return None;
        }
        let base = pte.addr();
        let offset = vaddr & (PAGE_SIZE - 1);
        Some((base | offset, pte.flags()))
    }

    /// Returns `true` if `table_hpa` holds zero present entries (O(1) via [`PageTableMemory::live_count`]).
    #[must_use]
    pub fn is_table_empty<M: PageTableMemory>(mem: &M, table_hpa: FrameId) -> bool {
        mem.live_count(table_hpa) == 0
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::cell::RefCell;
    use std::collections::BTreeMap;

    use super::*;

    /// In-memory [`PageTableMemory`] enforcing frame liveness, a [`PtQuota`], per-table
    /// live-entry metadata, and per-frame `read_entry` counters.
    struct MockPtMem {
        frames: BTreeMap<FrameId, [u64; ENTRIES_PER_TABLE]>,
        live_counts: BTreeMap<FrameId, u16>,
        read_counts: RefCell<BTreeMap<FrameId, usize>>,
        next_hpa: FrameId,
        alloc_count: usize,
        free_count: usize,
        quota: PtQuota,
    }

    impl MockPtMem {
        fn new(limit_frames: usize) -> Self {
            Self {
                frames: BTreeMap::new(),
                live_counts: BTreeMap::new(),
                read_counts: RefCell::new(BTreeMap::new()),
                next_hpa: 0x10_0000,
                alloc_count: 0,
                free_count: 0,
                quota: PtQuota::new(limit_frames),
            }
        }

        /// Allocates a root PML4 frame outside the intermediate-table quota.
        fn alloc_root(&mut self) -> FrameId {
            let hpa = self.next_hpa;
            self.next_hpa += PAGE_SIZE;
            assert!(self.frames.insert(hpa, [0u64; ENTRIES_PER_TABLE]).is_none());
            assert!(self.live_counts.insert(hpa, 0).is_none());
            hpa
        }

        fn used_frames(&self) -> usize {
            self.quota.used_frames()
        }

        fn reset_read_counts(&self) {
            self.read_counts.borrow_mut().clear();
        }

        fn read_count(&self, frame_hpa: FrameId) -> usize {
            self.read_counts
                .borrow()
                .get(&frame_hpa)
                .copied()
                .unwrap_or(0)
        }

        fn total_reads(&self) -> usize {
            self.read_counts.borrow().values().sum()
        }

        /// Test-only 512-entry invariant check verifying `live_count` matches actual present PTEs.
        fn assert_live_counts_exact(&self) {
            for (&hpa, entries) in &self.frames {
                let actual = entries.iter().filter(|&&e| (e & PTE_PRESENT) != 0).count() as u16;
                let tracked = self.live_counts[&hpa];
                assert_eq!(
                    tracked, actual,
                    "live_count mismatch on frame {hpa:#x}: tracked={tracked}, actual={actual}"
                );
            }
        }
    }

    impl PageTableMemory for MockPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            self.quota.charge()?;
            let hpa = self.next_hpa;
            self.next_hpa += PAGE_SIZE;
            self.alloc_count += 1;
            assert!(self.frames.insert(hpa, [0u64; ENTRIES_PER_TABLE]).is_none());
            assert!(self.live_counts.insert(hpa, 0).is_none());
            Ok(hpa)
        }

        fn free_frame(&mut self, frame_hpa: FrameId) {
            let live = self
                .live_counts
                .remove(&frame_hpa)
                .unwrap_or_else(|| panic!("double free or unknown frame {frame_hpa:#x}"));
            assert_eq!(
                live, 0,
                "freed non-empty frame {frame_hpa:#x} (live={live})"
            );
            assert!(
                self.frames.remove(&frame_hpa).is_some(),
                "double free or unknown frame {frame_hpa:#x}"
            );
            self.free_count += 1;
            self.quota.credit();
        }

        fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
            assert!(index < ENTRIES_PER_TABLE);
            *self.read_counts.borrow_mut().entry(table_hpa).or_insert(0) += 1;
            self.frames
                .get(&table_hpa)
                .unwrap_or_else(|| panic!("read from unknown frame {table_hpa:#x}"))[index]
        }

        fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
            assert!(index < ENTRIES_PER_TABLE);
            self.frames
                .get_mut(&table_hpa)
                .unwrap_or_else(|| panic!("write to unknown frame {table_hpa:#x}"))[index] = entry;
        }

        fn live_count(&self, table_hpa: FrameId) -> u16 {
            *self
                .live_counts
                .get(&table_hpa)
                .unwrap_or_else(|| panic!("live_count on unknown frame {table_hpa:#x}"))
        }

        fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
            assert!(usize::from(count) <= ENTRIES_PER_TABLE);
            *self
                .live_counts
                .get_mut(&table_hpa)
                .unwrap_or_else(|| panic!("set_live_count on unknown frame {table_hpa:#x}")) =
                count;
        }
    }

    #[test]
    fn va_indices_and_pte_encodings() {
        let va = (1u64 << 39) | (2u64 << 30) | (3u64 << 21) | (4u64 << 12) | 0x567;
        assert_eq!(pml4_index(va), 1);
        assert_eq!(pdpt_index(va), 2);
        assert_eq!(pd_index(va), 3);
        assert_eq!(pt_index(va), 4);

        let r = PageTableEntry(encode_user_leaf_4k(0x2000, ProtFlags::READ));
        assert_eq!(r.addr(), 0x2000);
        assert!(r.is_present() && r.is_user() && !r.is_writable() && r.is_nx() && !r.is_huge());

        let rw = PageTableEntry(encode_user_leaf_4k(
            0x3000,
            ProtFlags::READ.union(ProtFlags::WRITE),
        ));
        assert!(rw.is_present() && rw.is_user() && rw.is_writable() && rw.is_nx());

        let rx = PageTableEntry(encode_user_leaf_4k(
            0x4000,
            ProtFlags::READ.union(ProtFlags::EXEC),
        ));
        assert!(rx.is_present() && rx.is_user() && !rx.is_writable() && !rx.is_nx());

        let k2m = PageTableEntry(encode_static_leaf_2m(
            0x40_0000,
            ProtFlags::READ.union(ProtFlags::EXEC),
            false,
        ));
        assert!(
            k2m.is_present()
                && k2m.is_huge()
                && !k2m.is_user()
                && !k2m.is_writable()
                && !k2m.is_nx()
        );

        let u2m = PageTableEntry(encode_static_leaf_2m(
            0x60_0000,
            ProtFlags::READ.union(ProtFlags::WRITE),
            true,
        ));
        assert!(
            u2m.is_present() && u2m.is_huge() && u2m.is_user() && u2m.is_writable() && u2m.is_nx()
        );

        let inter_k = PageTableEntry(encode_intermediate(0x5000, false));
        assert!(
            inter_k.is_present()
                && inter_k.is_writable()
                && !inter_k.is_user()
                && !inter_k.is_nx()
                && !inter_k.is_huge()
        );
        let inter_u = PageTableEntry(encode_intermediate(0x5000, true));
        assert!(
            inter_u.is_present()
                && inter_u.is_writable()
                && inter_u.is_user()
                && !inter_u.is_nx()
                && !inter_u.is_huge()
        );

        assert_eq!(PTE_WRITE_THROUGH, 1 << 3);
        assert_eq!(PTE_CACHE_DISABLE, 1 << 4);
        assert_eq!(PTE_ACCESSED, 1 << 5);
        assert_eq!(PTE_DIRTY, 1 << 6);
        assert_eq!(PTE_GLOBAL, 1 << 8);
        assert_eq!(PTE_ADDR_MASK, 0x000F_FFFF_FFFF_F000);
    }

    #[test]
    fn map_translate_protect_unmap_round_trip_reclaims_all_tables() {
        let mut mem = MockPtMem::new(16);
        let root = mem.alloc_root();
        let va = 0x0000_0000_0040_1000;
        let hpa = 0x0000_0000_0200_0000;

        assert!(PageTableRoot::is_table_empty(&mem, root));
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, va, hpa, ProtFlags::READ),
            Ok(true)
        );
        assert_eq!(mem.used_frames(), 3);
        assert!(!PageTableRoot::is_table_empty(&mem, root));

        // Verify translation including intra-page offset.
        let (pa, flags) = PageTableRoot::translate(&mem, root, va + 0x123).unwrap();
        assert_eq!(pa, hpa + 0x123);
        assert_eq!(flags, PTE_PRESENT | PTE_USER | PTE_NX);

        // Simulate hardware accessed/dirty bits; protect_4k preserves them.
        let pdpt = mem.read_entry(root, pml4_index(va)) & PTE_ADDR_MASK;
        let pd = mem.read_entry(pdpt, pdpt_index(va)) & PTE_ADDR_MASK;
        let pt = mem.read_entry(pd, pd_index(va)) & PTE_ADDR_MASK;
        let old = mem.read_entry(pt, pt_index(va));
        mem.write_entry(pt, pt_index(va), old | PTE_ACCESSED | PTE_DIRTY);

        assert_eq!(
            PageTableRoot::protect_4k(&mut mem, root, va, ProtFlags::READ.union(ProtFlags::WRITE)),
            Ok(true)
        );
        assert_eq!(
            PageTableRoot::protect_4k(&mut mem, root, va, ProtFlags::READ.union(ProtFlags::WRITE)),
            Ok(false)
        );
        let (pa2, flags2) = PageTableRoot::translate(&mem, root, va).unwrap();
        assert_eq!(pa2, hpa);
        assert_eq!(
            flags2,
            PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX | PTE_ACCESSED | PTE_DIRTY
        );

        // Replace existing leaf without allocating extra intermediate frames.
        let hpa2 = 0x0000_0000_0300_0000;
        assert_eq!(
            PageTableRoot::map_4k(
                &mut mem,
                root,
                va,
                hpa2,
                ProtFlags::READ.union(ProtFlags::EXEC)
            ),
            Ok(true)
        );
        assert_eq!(mem.used_frames(), 3);
        let (pa3, flags3) = PageTableRoot::translate(&mem, root, va).unwrap();
        assert_eq!(pa3, hpa2);
        assert_eq!(flags3, PTE_PRESENT | PTE_USER);

        // Unmap frees PT, PD, and PDPT back to zero usage.
        assert_eq!(PageTableRoot::unmap_4k(&mut mem, root, va), Ok(true));
        assert_eq!(mem.used_frames(), 0);
        assert_eq!(mem.alloc_count, mem.free_count);
        assert!(PageTableRoot::is_table_empty(&mem, root));
        assert_eq!(PageTableRoot::translate(&mem, root, va), None);
        assert_eq!(PageTableRoot::unmap_4k(&mut mem, root, va), Ok(false));
    }

    #[test]
    fn rejects_invalid_addresses_prot_none_and_huge_collisions() {
        let mut mem = MockPtMem::new(16);
        let root = mem.alloc_root();
        let hpa = 0x0000_0000_0200_0000;

        // Invalid root alignment.
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root | 1, 0x1000, hpa, ProtFlags::READ),
            Err(HvStatus::Einval)
        );
        // vaddr >= USER_VA_LIMIT (both boundary and upper-half canonical VA).
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, USER_VA_LIMIT, hpa, ProtFlags::READ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0xFFFF_8000_0000_0000, hpa, ProtFlags::READ),
            Err(HvStatus::Einval)
        );
        // Unaligned vaddr and hpa, and >52-bit hpa.
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0x1001, hpa, ProtFlags::READ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0x1000, hpa | 0x8, ProtFlags::READ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0x1000, 1u64 << 52, ProtFlags::READ),
            Err(HvStatus::Einval)
        );
        // ProtFlags::NONE rejected across map_4k, protect_4k, map_static_2m.
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0x1000, hpa, ProtFlags::NONE),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            PageTableRoot::protect_4k(&mut mem, root, 0x1000, ProtFlags::NONE),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            PageTableRoot::map_static_2m(&mut mem, root, 0x20_0000, hpa, ProtFlags::NONE, true),
            Err(HvStatus::Einval)
        );
        // protect_4k on absent entry.
        assert_eq!(
            PageTableRoot::protect_4k(&mut mem, root, 0x1000, ProtFlags::READ),
            Err(HvStatus::Einval)
        );
        assert_eq!(mem.used_frames(), 0);

        // Install a 2 MiB user leaf; 4 KiB ops must reject hitting it.
        assert_eq!(
            PageTableRoot::map_static_2m(&mut mem, root, 0x20_0000, hpa, ProtFlags::READ, true),
            Ok(())
        );
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0x20_1000, hpa + 0x1000, ProtFlags::READ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            PageTableRoot::protect_4k(&mut mem, root, 0x20_1000, ProtFlags::READ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            PageTableRoot::unmap_4k(&mut mem, root, 0x20_1000),
            Err(HvStatus::Einval)
        );

        // Install a 4 KiB mapping at 0x40_0000; map_static_2m must reject overwriting PT pointer.
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0x40_0000, hpa, ProtFlags::READ),
            Ok(true)
        );
        assert_eq!(
            PageTableRoot::map_static_2m(&mut mem, root, 0x40_0000, hpa, ProtFlags::READ, true),
            Err(HvStatus::Einval)
        );

        // Supervisor-only 2 MiB leaf and parent cannot be traversed by user ops.
        let sup_va = 0x60_0000;
        let sup_root = mem.alloc_root();
        assert_eq!(
            PageTableRoot::map_static_2m(&mut mem, sup_root, sup_va, hpa, ProtFlags::READ, false),
            Ok(())
        );
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, sup_root, sup_va, hpa, ProtFlags::READ),
            Err(HvStatus::Einval)
        );
        // Ensure map_static_2m with user = true rejects descending into a supervisor-only parent.
        assert_eq!(
            PageTableRoot::map_static_2m(&mut mem, sup_root, 0x80_0000, hpa, ProtFlags::READ, true),
            Err(HvStatus::Einval)
        );

        // Supervisor-only 4 KiB leaf inside a user subtree is rejected by map_4k/protect_4k/unmap_4k.
        let sup_leaf_va = 0x40_1000;
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, sup_leaf_va, hpa, ProtFlags::READ),
            Ok(true)
        );
        let pdpt = mem.read_entry(root, pml4_index(sup_leaf_va)) & PTE_ADDR_MASK;
        let pd = mem.read_entry(pdpt, pdpt_index(sup_leaf_va)) & PTE_ADDR_MASK;
        let pt = mem.read_entry(pd, pd_index(sup_leaf_va)) & PTE_ADDR_MASK;
        let old_pte = mem.read_entry(pt, pt_index(sup_leaf_va));
        mem.write_entry(pt, pt_index(sup_leaf_va), old_pte & !PTE_USER);
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, sup_leaf_va, hpa, ProtFlags::READ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            PageTableRoot::protect_4k(
                &mut mem,
                root,
                sup_leaf_va,
                ProtFlags::READ.union(ProtFlags::WRITE)
            ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            PageTableRoot::unmap_4k(&mut mem, root, sup_leaf_va),
            Err(HvStatus::Einval)
        );
    }

    #[test]
    fn quota_exhaustion_rolls_back_and_recovers_after_unmap() {
        // Limit = 2: first map_4k needs 3 intermediate tables (PDPT, PD, PT) -> Enomem + rollback.
        let mut mem = MockPtMem::new(2);
        let root = mem.alloc_root();
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0x1000, 0x2000_0000, ProtFlags::READ),
            Err(HvStatus::Enomem)
        );
        assert_eq!(mem.used_frames(), 0);
        assert_eq!(mem.alloc_count, 2);
        assert_eq!(mem.free_count, 2);
        assert!(PageTableRoot::is_table_empty(&mem, root));

        // Limit = 4: map in region 0 uses 3 frames (PDPT, PD, PT); region 1 adds 1 PT (used = 4);
        // region 2 fails with Enomem without leaking.
        let mut mem = MockPtMem::new(4);
        let root = mem.alloc_root();
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0x0000_0000, 0x2000_0000, ProtFlags::READ),
            Ok(true)
        );
        assert_eq!(mem.used_frames(), 3);
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0x0020_0000, 0x2000_1000, ProtFlags::READ),
            Ok(true)
        );
        assert_eq!(mem.used_frames(), 4);
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0x0040_0000, 0x2000_2000, ProtFlags::READ),
            Err(HvStatus::Enomem)
        );
        assert_eq!(mem.used_frames(), 4);

        // Also verify rollback when PDPT exists but PD+PT exceed remaining quota (1 frame left).
        assert_eq!(
            PageTableRoot::unmap_4k(&mut mem, root, 0x0020_0000),
            Ok(true)
        );
        assert_eq!(mem.used_frames(), 3);
        // Different 1 GiB range needs PD + PT (2 frames), only 1 frame left -> PD rolled back.
        let before_allocs = mem.alloc_count;
        let before_frees = mem.free_count;
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0x4000_0000, 0x2000_3000, ProtFlags::READ),
            Err(HvStatus::Enomem)
        );
        assert_eq!(mem.used_frames(), 3);
        assert_eq!(mem.alloc_count - before_allocs, 1);
        assert_eq!(mem.free_count - before_frees, 1);

        // Same 1 GiB range only needs 1 PT -> now succeeds after unmapping region 1.
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0x0040_0000, 0x2000_2000, ProtFlags::READ),
            Ok(true)
        );
        assert_eq!(mem.used_frames(), 4);
    }

    #[test]
    fn unmap_range_bounded_dense_100_pages_respects_budget_and_reclaims() {
        let mut mem = MockPtMem::new(16);
        let root = mem.alloc_root();
        let start = 0x0040_0000u64;
        let pages = 100u64;

        for i in 0..pages {
            assert_eq!(
                PageTableRoot::map_4k(
                    &mut mem,
                    root,
                    start + i * PAGE_SIZE,
                    0x2000_0000 + i * PAGE_SIZE,
                    ProtFlags::READ.union(ProtFlags::WRITE),
                ),
                Ok(true)
            );
        }
        assert_eq!(mem.used_frames(), 3);

        // Even requesting budget > MMU_WORK_BUDGET clamps to MMU_WORK_BUDGET (64).
        let end = start + pages * PAGE_SIZE;
        let p1 = PageTableRoot::unmap_range_bounded(&mut mem, root, start, end - start, 200);
        let expected_resume = start + u64::from(MMU_WORK_BUDGET) * PAGE_SIZE;
        assert_eq!(
            p1,
            MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: expected_resume,
            }
        );
        for i in 0..u64::from(MMU_WORK_BUDGET) {
            assert_eq!(
                PageTableRoot::translate(&mem, root, start + i * PAGE_SIZE),
                None
            );
        }
        for i in u64::from(MMU_WORK_BUDGET)..pages {
            assert!(PageTableRoot::translate(&mem, root, start + i * PAGE_SIZE).is_some());
        }
        assert_eq!(mem.used_frames(), 3);

        // Resume to completion and confirm full table reclamation.
        let p2 = PageTableRoot::unmap_range_bounded(
            &mut mem,
            root,
            p1.resume_vaddr,
            end - p1.resume_vaddr,
            MMU_WORK_BUDGET,
        );
        assert_eq!(
            p2,
            MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: end,
            }
        );
        assert_eq!(mem.used_frames(), 0);
        assert_eq!(mem.alloc_count, mem.free_count);
        assert!(PageTableRoot::is_table_empty(&mem, root));
    }

    #[test]
    fn unmap_range_bounded_sparse_skips_absent_upper_levels() {
        let mut mem = MockPtMem::new(32);
        let root = mem.alloc_root();

        let va_a = 0x0000_0000_0000_0000u64; // PML4[0], PDPT[0], PD[0]
        let va_b = 0x0000_0100_0000_0000u64; // PML4[2], PDPT[0], PD[0] (1 TiB gap across PML4[1])
        let va_c = 0x0000_0100_C000_0000u64; // PML4[2], PDPT[3], PD[0] (2 absent PDPTEs)
        let va_d = 0x0000_0100_C080_0000u64; // PML4[2], PDPT[3], PD[4] (3 absent PDEs)

        for (i, &va) in [va_a, va_b, va_c, va_d].iter().enumerate() {
            assert_eq!(
                PageTableRoot::map_4k(
                    &mut mem,
                    root,
                    va,
                    0x2000_0000 + (i as u64) * PAGE_SIZE,
                    ProtFlags::READ,
                ),
                Ok(true)
            );
        }

        // Absent PML4[1] (512 GiB) skipped in 1 work unit.
        let p_pml4 = PageTableRoot::unmap_range_bounded(&mut mem, root, PML4_SPAN, PML4_SPAN, 1);
        assert_eq!(p_pml4.status_code(), Ok(HvStatus::Ok));
        assert_eq!(p_pml4.resume_vaddr, 2 * PML4_SPAN);

        // Two absent PDPTEs (2 GiB) skipped in 2 work units.
        let p_pdpt =
            PageTableRoot::unmap_range_bounded(&mut mem, root, va_b + PDPT_SPAN, 2 * PDPT_SPAN, 2);
        assert_eq!(p_pdpt.status_code(), Ok(HvStatus::Ok));
        assert_eq!(p_pdpt.resume_vaddr, va_c);

        // Three absent PDEs (6 MiB) skipped in 3 work units.
        let p_pd =
            PageTableRoot::unmap_range_bounded(&mut mem, root, va_c + PD_SPAN, 3 * PD_SPAN, 3);
        assert_eq!(p_pd.status_code(), Ok(HvStatus::Ok));
        assert_eq!(p_pd.resume_vaddr, va_d);

        // All four mapped pages remain untouched.
        for va in [va_a, va_b, va_c, va_d] {
            assert!(PageTableRoot::translate(&mem, root, va).is_some());
        }

        // Unmap the very last valid page below USER_VA_LIMIT.
        let last_va = USER_VA_LIMIT - PAGE_SIZE;
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, last_va, 0x3000_0000, ProtFlags::READ),
            Ok(true)
        );
        let p_last = PageTableRoot::unmap_range_bounded(&mut mem, root, last_va, PAGE_SIZE, 1);
        assert_eq!(
            p_last,
            MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: USER_VA_LIMIT,
            }
        );
        assert_eq!(PageTableRoot::translate(&mem, root, last_va), None);
    }

    #[test]
    fn unmap_range_bounded_prescan_einval_and_edge_cases() {
        let mut mem = MockPtMem::new(16);
        let root = mem.alloc_root();
        let einval = MmuProgress {
            done: 0,
            status: HvStatus::Einval.as_u32(),
            resume_vaddr: 0,
        };

        assert_eq!(
            PageTableRoot::unmap_range_bounded(&mut mem, root | 1, 0, PAGE_SIZE, 64),
            einval
        );
        assert_eq!(
            PageTableRoot::unmap_range_bounded(&mut mem, root, 0x100, PAGE_SIZE, 64),
            einval
        );
        assert_eq!(
            PageTableRoot::unmap_range_bounded(&mut mem, root, 0, 0x100, 64),
            einval
        );
        assert_eq!(
            PageTableRoot::unmap_range_bounded(&mut mem, root, USER_VA_LIMIT, 0, 64),
            einval
        );
        assert_eq!(
            PageTableRoot::unmap_range_bounded(
                &mut mem,
                root,
                USER_VA_LIMIT - PAGE_SIZE,
                2 * PAGE_SIZE,
                64
            ),
            einval
        );
        assert_eq!(
            PageTableRoot::unmap_range_bounded(&mut mem, root, PAGE_SIZE, u64::MAX - 0xFFF, 64),
            einval
        );

        // Zero-length valid call succeeds immediately at start_vaddr.
        assert_eq!(
            PageTableRoot::unmap_range_bounded(&mut mem, root, 0x4000, 0, 64),
            MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0x4000,
            }
        );

        // Zero-budget call makes no progress and returns start_vaddr.
        assert_eq!(
            PageTableRoot::unmap_range_bounded(&mut mem, root, 0x4000, PAGE_SIZE, 0),
            MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0x4000,
            }
        );
    }

    #[test]
    fn map_static_2m_kernel_and_user_translate_offsets() {
        let mut mem = MockPtMem::new(16);
        let root = mem.alloc_root();

        let kernel_va = 0xFFFF_FFFF_8020_0000u64;
        let kernel_hpa = 0x0000_0000_0020_0000u64;
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                root,
                kernel_va,
                kernel_hpa,
                ProtFlags::READ.union(ProtFlags::EXEC),
                false,
            ),
            Ok(())
        );
        for off in [0u64, 0x1234, LARGE_PAGE_SIZE - 8] {
            let (pa, flags) = PageTableRoot::translate(&mem, root, kernel_va + off).unwrap();
            assert_eq!(pa, kernel_hpa + off);
            assert_eq!(flags, PTE_PRESENT | PTE_HUGE);
        }

        let user_va = 0x0000_0000_0040_0000u64;
        let user_hpa = 0x0000_0000_0400_0000u64;
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                root,
                user_va,
                user_hpa,
                ProtFlags::READ.union(ProtFlags::WRITE),
                true,
            ),
            Ok(())
        );
        for off in [0u64, 0x5678, LARGE_PAGE_SIZE - 1] {
            let (pa, flags) = PageTableRoot::translate(&mem, root, user_va + off).unwrap();
            assert_eq!(pa, user_hpa + off);
            assert_eq!(
                flags,
                PTE_PRESENT | PTE_HUGE | PTE_USER | PTE_WRITABLE | PTE_NX
            );
        }

        // User 2 MiB leaf above USER_VA_LIMIT is rejected.
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                root,
                0xFFFF_8000_0000_0000,
                user_hpa,
                ProtFlags::READ,
                true,
            ),
            Err(HvStatus::Einval)
        );
        // Unaligned 2 MiB vaddr or hpa is rejected.
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                root,
                0x40_1000,
                user_hpa,
                ProtFlags::READ,
                true
            ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                root,
                0x60_0000,
                0x400_1000,
                ProtFlags::READ,
                true
            ),
            Err(HvStatus::Einval)
        );
    }

    #[test]
    fn quota_tracked_mem_and_saturating_credit() {
        let mut raw = MockPtMem::new(16);
        let root = raw.alloc_root();
        let mut quota = PtQuota::new(3);
        assert_eq!(quota.remaining_frames(), 3);
        quota.credit(); // saturates at zero
        assert_eq!(quota.used_frames(), 0);
        assert!(PtQuota::with_used(4, 3).is_none());
        assert_eq!(PtQuota::with_used(2, 3).unwrap().remaining_frames(), 1);

        {
            let mut tracked = QuotaTrackedMem::new(&mut raw, &mut quota);
            assert_eq!(
                PageTableRoot::map_4k(&mut tracked, root, 0x1000, 0x2000_0000, ProtFlags::READ),
                Ok(true)
            );
            assert_eq!(
                PageTableRoot::map_4k(&mut tracked, root, 0x20_1000, 0x2000_1000, ProtFlags::READ),
                Err(HvStatus::Enomem)
            );
        }
        assert_eq!(quota.used_frames(), 3);
        assert_eq!(quota.remaining_frames(), 0);

        {
            let mut tracked = QuotaTrackedMem::new(&mut raw, &mut quota);
            assert_eq!(
                PageTableRoot::unmap_4k(&mut tracked, root, 0x1000),
                Ok(true)
            );
        }
        assert_eq!(quota.used_frames(), 0);
        assert_eq!(raw.used_frames(), 0);
        assert_eq!(raw.alloc_count, raw.free_count);

        // Inner allocator failure rolls back QuotaTrackedMem charge.
        let mut exhausted = MockPtMem::new(0);
        let mut quota2 = PtQuota::new(4);
        {
            let mut tracked = QuotaTrackedMem::new(&mut exhausted, &mut quota2);
            assert_eq!(tracked.alloc_zeroed_frame(), Err(HvStatus::Enomem));
        }
        assert_eq!(quota2.used_frames(), 0);
    }

    #[test]
    fn unmap_reclamation_is_o1_and_replace_does_not_double_count() {
        let mut mem = MockPtMem::new(16);
        let root = mem.alloc_root();

        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0, 0x2000_0000, ProtFlags::READ),
            Ok(true)
        );
        let pdpt = mem.read_entry(root, 0) & PTE_ADDR_MASK;
        let pd = mem.read_entry(pdpt, 0) & PTE_ADDR_MASK;
        let pt = mem.read_entry(pd, 0) & PTE_ADDR_MASK;
        mem.assert_live_counts_exact();
        assert_eq!(mem.live_count(root), 1);
        assert_eq!(mem.live_count(pdpt), 1);
        assert_eq!(mem.live_count(pd), 1);
        assert_eq!(mem.live_count(pt), 1);

        // Replacing an existing 4 KiB leaf must not double-increment live_count.
        assert_eq!(
            PageTableRoot::map_4k(
                &mut mem,
                root,
                0,
                0x2000_1000,
                ProtFlags::READ.union(ProtFlags::WRITE)
            ),
            Ok(true)
        );
        assert_eq!(
            PageTableRoot::protect_4k(&mut mem, root, 0, ProtFlags::READ),
            Ok(true)
        );
        mem.assert_live_counts_exact();
        assert_eq!(mem.live_count(pt), 1);

        // Bounded unmap of 1 page with budget = 1 must read at most 1 entry per level.
        mem.reset_read_counts();
        let prog = PageTableRoot::unmap_range_bounded(&mut mem, root, 0, PAGE_SIZE, 1);
        assert_eq!(
            prog,
            MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: PAGE_SIZE,
            }
        );
        assert_eq!(mem.read_count(root), 1);
        assert_eq!(mem.read_count(pdpt), 1);
        assert_eq!(mem.read_count(pd), 1);
        assert_eq!(mem.read_count(pt), 1);
        assert_eq!(mem.total_reads(), 4);
        assert_eq!(mem.used_frames(), 0);
        assert_eq!(mem.alloc_count, mem.free_count);
        assert_eq!(mem.live_count(root), 0);
        mem.assert_live_counts_exact();

        // unmap_4k also performs at most 1 read per level when reclaiming all 3 tables.
        assert_eq!(
            PageTableRoot::map_4k(&mut mem, root, 0, 0x2000_2000, ProtFlags::READ),
            Ok(true)
        );
        let pdpt2 = mem.read_entry(root, 0) & PTE_ADDR_MASK;
        let pd2 = mem.read_entry(pdpt2, 0) & PTE_ADDR_MASK;
        let pt2 = mem.read_entry(pd2, 0) & PTE_ADDR_MASK;
        mem.reset_read_counts();
        assert_eq!(PageTableRoot::unmap_4k(&mut mem, root, 0), Ok(true));
        assert_eq!(mem.read_count(root), 1);
        assert_eq!(mem.read_count(pdpt2), 1);
        assert_eq!(mem.read_count(pd2), 1);
        assert_eq!(mem.read_count(pt2), 1);
        assert_eq!(mem.total_reads(), 4);
        assert_eq!(mem.used_frames(), 0);
        mem.assert_live_counts_exact();

        // Replacing an existing 2 MiB leaf must not double-increment live_count.
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                root,
                0x20_0000,
                0x200_0000,
                ProtFlags::READ,
                true
            ),
            Ok(())
        );
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                root,
                0x20_0000,
                0x400_0000,
                ProtFlags::READ.union(ProtFlags::EXEC),
                true
            ),
            Ok(())
        );
        mem.assert_live_counts_exact();
    }

    #[test]
    fn map_static_2m_rejects_privilege_mismatches() {
        let mut mem = MockPtMem::new(16);
        let root = mem.alloc_root();
        let hpa = 0x0000_0000_0200_0000u64;

        // PML4E mismatch: existing user PML4[0], attempt supervisor map at different 1 GiB slot.
        assert_eq!(
            PageTableRoot::map_static_2m(&mut mem, root, 0x0020_0000, hpa, ProtFlags::READ, true),
            Ok(())
        );
        assert_eq!(
            PageTableRoot::map_static_2m(&mut mem, root, 0x4000_0000, hpa, ProtFlags::READ, false),
            Err(HvStatus::Einval)
        );

        // PDPTE mismatch: user PML4[0] + supervisor PDPT[1] planted manually -> user map rejected.
        let pdpt = mem.read_entry(root, 0) & PTE_ADDR_MASK;
        let sup_pd = mem.alloc_zeroed_frame().unwrap();
        mem.write_entry(pdpt, 1, encode_intermediate(sup_pd, false));
        inc_live(&mut mem, pdpt);
        assert_eq!(
            PageTableRoot::map_static_2m(&mut mem, root, 0x4000_0000, hpa, ProtFlags::READ, true),
            Err(HvStatus::Einval)
        );

        // Also verify supervisor PML4E rejects user mapping.
        let sup_root = mem.alloc_root();
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                sup_root,
                0x0020_0000,
                hpa,
                ProtFlags::READ,
                false
            ),
            Ok(())
        );
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                sup_root,
                0x4000_0000,
                hpa,
                ProtFlags::READ,
                true
            ),
            Err(HvStatus::Einval)
        );

        // Existing user PDPTE rejects supervisor mapping in a different 2 MiB slot.
        let sup_pdpt = mem.read_entry(sup_root, 0) & PTE_ADDR_MASK;
        let user_pd = mem.alloc_zeroed_frame().unwrap();
        mem.write_entry(sup_pdpt, 1, encode_intermediate(user_pd, true));
        inc_live(&mut mem, sup_pdpt);
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                sup_root,
                0x4000_0000,
                hpa,
                ProtFlags::READ,
                false
            ),
            Err(HvStatus::Einval)
        );

        // 2 MiB leaf mismatch: user parents with a supervisor 2 MiB leaf planted manually.
        let user_pd0 = mem.read_entry(pdpt, 0) & PTE_ADDR_MASK;
        mem.write_entry(
            user_pd0,
            2,
            encode_static_leaf_2m(hpa, ProtFlags::READ, false),
        );
        inc_live(&mut mem, user_pd0);
        assert_eq!(
            PageTableRoot::map_static_2m(&mut mem, root, 0x0040_0000, hpa, ProtFlags::READ, true),
            Err(HvStatus::Einval)
        );

        // And supervisor parents with a user 2 MiB leaf planted manually.
        let sup_pd0 = mem.read_entry(sup_pdpt, 0) & PTE_ADDR_MASK;
        mem.write_entry(
            sup_pd0,
            2,
            encode_static_leaf_2m(hpa, ProtFlags::READ, true),
        );
        inc_live(&mut mem, sup_pd0);
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                sup_root,
                0x0040_0000,
                hpa,
                ProtFlags::READ,
                false
            ),
            Err(HvStatus::Einval)
        );

        mem.assert_live_counts_exact();
    }
}
