//! User address-space management implementing [`VmSpaceOps`] (`ostd-hv`).
//!
//! [`OstdUserSpace`] enforces:
//! - ASID bounds (`1..=hv_abi::MAX_USER_ASIDS`; kernel ASID `0` is always rejected),
//! - user virtual address alignment/bounds (`< hv_abi::USER_VA_LIMIT`),
//! - `[USER_AND_CACHE_UNTYPED]` GPA confinement for `map_untyped`, `map_batch`,
//!   `protect`, and all `*_untyped*` memory accessors,
//! - bounded `<= 64`-entry [`MmuOp`] staging inside [`MMU_BATCH_STAGING`]
//!   within `[STATIC_DMA_ARENA]` using `AtomicU32` raw-pointer writes (never
//!   creating `&mut [u8]` or `&mut [MmuOp]` aliases over shared memory),
//! - `VcpuSharedState::evt_masked` clearing across `HvCall::RunUserAsid` with
//!   unconditional restoration on return (including error paths), and
//! - copy-on-success semantics for [`UserRegs`] in `run_user`.
//!
//! # Bounded vs. Full-Range Helpers
//!
//! The [`VmSpaceOps::map_batch`] and [`VmSpaceOps::unmap`] trait methods match
//! the `frame-api` / `frame-mock` contract verbatim: each call executes at most
//! one bounded hypercall (`<= MMU_WORK_BUDGET` = 64 work units) and returns
//! [`MmuProgress`] so callers (`linux-abi`, `HV30`) observe partial progress and
//! resume explicitly. Callers that want automatic chunking and resumption across
//! arbitrarily large batches or ranges may use [`OstdUserSpace::map_batch_all`]
//! and [`OstdUserSpace::unmap_all`].
//!
//! # `copy_from_user` / `copy_to_user`
//!
//! Because the 8-hypercall agent ABI (`hv_abi::HvCall`) exposes no cross-ASID
//! memory copy hypercall and `ostd-hv` executes in `asid = 0` (`CPL3`) without
//! hardware visibility into user ASID `1..=63` page tables, [`OstdUserSpace`]
//! maintains a bounded, `#![no_std]` zero-heap permission-aware translation
//! table ([`USER_SHADOW_MAP_CAPACITY`] entries) mirroring only the **committed**
//! prefixes reported by `MmuProgress` on `map_untyped`, `map_batch` (and
//! `map_batch_all`), `protect`, and `unmap` (and `unmap_all`).
//!
//! Both copy methods validate `asid`, check `[user_vaddr, user_vaddr + len)`
//! against [`USER_VA_LIMIT`], verify every covered page is tracked with
//! `ProtFlags::READ` (for `copy_from_user`) or `ProtFlags::WRITE` (for
//! `copy_to_user`) and lies within `[USER_AND_CACHE_UNTYPED]` **before**
//! writing any byte, and copy page-by-page through `read_untyped` /
//! `write_untyped`. If more than [`USER_SHADOW_MAP_CAPACITY`] concurrent pages
//! are mapped, extra entries are dropped rather than failing `map_*` (updates
//! to already-tracked pages still apply in place and `unmap` always removes
//! matching entries), so `copy_from_user` / `copy_to_user` conservatively
//! return `Err(FrameError::Fault)` for untracked pages.

#[cfg(not(target_endian = "little"))]
compile_error!("ostd-hv requires a little-endian target");

use core::cell::UnsafeCell;
use core::mem::{align_of, offset_of, size_of};
use core::sync::atomic::{fence, AtomicU32, Ordering};

use frame_api::{FrameError, VmSpaceOps};
use hv_abi::{
    decode_mmu_op_flags, HvStatus, MmuOp, MmuOpKind, MmuProgress, ProtFlags, UserExitInfo,
    UserRegs, MAX_USER_ASIDS, MMU_BATCH_STAGING, MMU_BATCH_STAGING_CAPACITY, MMU_WORK_BUDGET,
    PAGE_SIZE, STATIC_DMA_ARENA_SIZE, USER_VA_LIMIT,
};

use crate::events_time::VcpuStateView;
use crate::hypercalls::{hv_mmu_batch, hv_mmu_map, hv_mmu_unmap, hv_run_user_asid};
use crate::layout::GpaSplit;
use crate::shared_copy::{copy_shared, read_shared, write_shared, zero_shared};

const MMU_OP_SIZE: usize = size_of::<MmuOp>();

/// Maximum number of active 4 KiB user page translations tracked inline by
/// [`OstdUserSpace`] (`#![no_std]`, zero heap) for `copy_from_user` /
/// `copy_to_user`.
pub const USER_SHADOW_MAP_CAPACITY: usize = 256;

/// Crate-private backing array capacity for [`ShadowMap`]. Shrunk strictly
/// under `#[cfg(kani)]` so CBMC checks the real `ShadowMap` / `copy_*_user`
/// paths without 256x unroll blowup; the re-exported public constant
/// [`USER_SHADOW_MAP_CAPACITY`] always remains `256`.
#[cfg(not(kani))]
const SHADOW_MAP_STORAGE_CAP: usize = USER_SHADOW_MAP_CAPACITY;
#[cfg(kani)]
const SHADOW_MAP_STORAGE_CAP: usize = 4;

const _: () = {
    assert!(size_of::<MmuOp>() == 24);
    assert!(align_of::<MmuOp>() == 8);
    assert!(offset_of!(MmuOp, vaddr) == 0);
    assert!(offset_of!(MmuOp, gpa) == 8);
    assert!(offset_of!(MmuOp, flags) == 16);
    assert!(offset_of!(MmuOp, pad) == 20);
    assert!(MMU_BATCH_STAGING_CAPACITY == MMU_WORK_BUDGET as usize);
    assert!(MMU_BATCH_STAGING_CAPACITY * MMU_OP_SIZE <= MMU_BATCH_STAGING.len);
    assert!(size_of::<ShadowEntry>() == 24);
    // Drift guards pinning constants mirrored in `verify/verus/ostd_hv_frame.rs`.
    assert!(PAGE_SIZE == 4096);
    assert!(hv_abi::LARGE_PAGE_SIZE == 2 * 1024 * 1024);
    assert!(STATIC_DMA_ARENA_SIZE == 16 * 1024 * 1024);
    assert!(USER_VA_LIMIT == (1u64 << 47));
    assert!(MAX_USER_ASIDS == 63);
    assert!(MMU_WORK_BUDGET == 64);
    assert!(MMU_BATCH_STAGING.offset == 0);
    assert!(MMU_BATCH_STAGING.len == 0x1000);
    assert!(MMU_BATCH_STAGING_CAPACITY == 64);
    assert!(size_of::<hv_abi::VcpuSharedState>() == 64);
    assert!(align_of::<hv_abi::VcpuSharedState>() == 64);
    assert!(USER_SHADOW_MAP_CAPACITY == 256);
    assert!(ProtFlags::NONE.bits() == 0);
    assert!(ProtFlags::READ.bits() == 1);
    assert!(ProtFlags::WRITE.bits() == 2);
    assert!(ProtFlags::EXEC.bits() == 4);
};

#[derive(Clone, Copy, Debug)]
struct ShadowEntry {
    vaddr: u64,
    gpa: u64,
    prot: ProtFlags,
    /// `0` marks an empty slot (`1..=MAX_USER_ASIDS` are active user mappings).
    asid: u16,
}

impl ShadowEntry {
    const EMPTY: Self = Self {
        vaddr: 0,
        gpa: 0,
        prot: ProtFlags::NONE,
        asid: 0,
    };
}

/// Fixed-capacity permission-aware `(asid, page_vaddr) -> (page_gpa, ProtFlags)`
/// translation cache updated strictly from committed `MmuProgress` prefixes.
#[derive(Debug)]
struct ShadowMap {
    entries: [ShadowEntry; SHADOW_MAP_STORAGE_CAP],
    len: usize,
}

impl ShadowMap {
    const fn new() -> Self {
        Self {
            entries: [ShadowEntry::EMPTY; SHADOW_MAP_STORAGE_CAP],
            len: 0,
        }
    }

    fn lookup(&self, asid: u16, page_vaddr: u64) -> Option<(u64, ProtFlags)> {
        if self.len == 0 {
            return None;
        }
        for entry in &self.entries {
            if entry.asid == asid && entry.vaddr == page_vaddr {
                return Some((entry.gpa, entry.prot));
            }
        }
        None
    }

    fn record_mapping(&mut self, asid: u16, page_vaddr: u64, gpa: u64, prot: ProtFlags) {
        let mut free_idx = None;
        for (idx, entry) in self.entries.iter_mut().enumerate() {
            if entry.asid == asid && entry.vaddr == page_vaddr {
                entry.gpa = gpa;
                entry.prot = prot;
                return;
            }
            if entry.asid == 0 && free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        if let Some(idx) = free_idx {
            self.entries[idx] = ShadowEntry {
                vaddr: page_vaddr,
                gpa,
                prot,
                asid,
            };
            self.len += 1;
        }
    }

    fn remove_page(&mut self, asid: u16, page_vaddr: u64) {
        if self.len == 0 {
            return;
        }
        for entry in &mut self.entries {
            if entry.asid == asid && entry.vaddr == page_vaddr {
                *entry = ShadowEntry::EMPTY;
                self.len -= 1;
                return;
            }
        }
    }

    fn remove_range(&mut self, asid: u16, start_va: u64, end_va: u64) {
        if self.len == 0 || end_va <= start_va {
            return;
        }
        for entry in &mut self.entries {
            if entry.asid == asid && entry.vaddr >= start_va && entry.vaddr < end_va {
                *entry = ShadowEntry::EMPTY;
                self.len -= 1;
            }
        }
    }

    fn apply_op(&mut self, asid: u16, op: &MmuOp) {
        let Ok((kind, prot)) = decode_mmu_op_flags(op.flags) else {
            return;
        };
        match kind {
            MmuOpKind::Map | MmuOpKind::Protect => {
                self.record_mapping(asid, op.vaddr, op.gpa, prot);
            }
            MmuOpKind::Unmap => {
                self.remove_page(asid, op.vaddr);
            }
        }
    }
}

/// RAII guard restoring `VcpuSharedState::evt_masked` to `true` when dropped.
struct EvtMaskGuard<'v, 'a> {
    state: &'v VcpuStateView<'a>,
    restore: bool,
}

impl Drop for EvtMaskGuard<'_, '_> {
    fn drop(&mut self) {
        if self.restore {
            self.state.set_evt_masked(true);
        }
    }
}

/// Handle to a partition's user-mode address spaces and `[USER_AND_CACHE_UNTYPED]`
/// backing memory, implementing [`VmSpaceOps`].
///
/// Intentionally neither `Copy` nor `Clone` so handles cannot duplicate exclusive
/// ownership of the `MMU_BATCH_STAGING` buffer or outlive their backing storage.
#[derive(Debug)]
pub struct OstdUserSpace<'a> {
    untyped_base_gpa: u64,
    untyped_base_va: *mut u8,
    untyped_len: usize,
    staging_base: *mut u8,
    staging_dma_off: u32,
    staging_cap: usize,
    vcpu_state: VcpuStateView<'a>,
    shadow: ShadowMap,
}

impl<'a> OstdUserSpace<'a> {
    /// Constructs an [`OstdUserSpace`] from validated raw pointers and bounds.
    ///
    /// Validates:
    /// - `untyped_base_va` is non-null and 4 KiB-aligned, `untyped_len` is nonzero,
    ///   4 KiB-aligned, `<= isize::MAX`, and non-wrapping;
    /// - `untyped_base_gpa` is 4 KiB-aligned and `untyped_base_gpa + untyped_len`
    ///   does not overflow `u64`;
    /// - `staging_base` is non-null and 4-byte aligned, `staging_cap` is in
    ///   `1..=MMU_BATCH_STAGING_CAPACITY`, `staging_dma_off` is 8-byte aligned,
    ///   and `[staging_dma_off, staging_dma_off + staging_cap * size_of::<MmuOp>())`
    ///   fits inside [`MMU_BATCH_STAGING`];
    /// - the `untyped` and `staging` VA ranges do not overlap.
    ///
    /// # Safety
    ///
    /// - `[untyped_base_va, untyped_base_va + untyped_len)` must point to valid,
    ///   mapped, readable and writable memory for lifetime `'a`, corresponding to
    ///   guest physical range `[untyped_base_gpa, untyped_base_gpa + untyped_len)`.
    /// - `[staging_base, staging_base + staging_cap * size_of::<MmuOp>())` must
    ///   point to valid, mapped, readable and writable memory for lifetime `'a`,
    ///   corresponding to `[STATIC_DMA_ARENA]` offset `staging_dma_off`.
    /// - Concurrent accesses must obey the same-width atomic requirement (no
    ///   conflicting non-atomic `&[u8]`/`&mut [u8]` references; `AtomicU8` for
    ///   `user_untyped` and `AtomicU32` for `MMU_BATCH_STAGING`).
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn from_raw_parts(
        untyped_base_gpa: u64,
        untyped_base_va: *mut u8,
        untyped_len: usize,
        staging_base: *mut u8,
        staging_dma_off: u32,
        staging_cap: usize,
        vcpu_state: VcpuStateView<'a>,
    ) -> Result<Self, FrameError> {
        let page_align = PAGE_SIZE as usize;
        if untyped_base_va.is_null() || staging_base.is_null() {
            return Err(FrameError::InvalidRange);
        }
        let u_va = untyped_base_va as usize;
        if !u_va.is_multiple_of(page_align) || !untyped_base_gpa.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        if untyped_len == 0
            || !untyped_len.is_multiple_of(page_align)
            || untyped_len > isize::MAX as usize
        {
            return Err(FrameError::InvalidRange);
        }
        let u_va_end = u_va
            .checked_add(untyped_len)
            .ok_or(FrameError::InvalidRange)?;
        if untyped_base_gpa.checked_add(untyped_len as u64).is_none() {
            return Err(FrameError::InvalidRange);
        }

        let s_va = staging_base as usize;
        if !s_va.is_multiple_of(align_of::<u32>())
            || !(staging_dma_off as usize).is_multiple_of(align_of::<MmuOp>())
        {
            return Err(FrameError::Unaligned);
        }
        if staging_cap == 0 || staging_cap > MMU_BATCH_STAGING_CAPACITY {
            return Err(FrameError::InvalidRange);
        }
        let staging_bytes = staging_cap
            .checked_mul(MMU_OP_SIZE)
            .ok_or(FrameError::InvalidRange)?;
        if !MMU_BATCH_STAGING.contains_range(staging_dma_off as usize, staging_bytes) {
            return Err(FrameError::InvalidRange);
        }
        let s_va_end = s_va
            .checked_add(staging_bytes)
            .ok_or(FrameError::InvalidRange)?;

        // Reject overlapping backing buffers.
        if u_va < s_va_end && s_va < u_va_end {
            return Err(FrameError::InvalidRange);
        }

        Ok(Self {
            untyped_base_gpa,
            untyped_base_va,
            untyped_len,
            staging_base,
            staging_dma_off,
            staging_cap,
            vcpu_state,
            shadow: ShadowMap::new(),
        })
    }

    /// Constructs an [`OstdUserSpace`] from a validated [`GpaSplit`] and
    /// [`VcpuStateView`].
    ///
    /// # Safety
    ///
    /// Must be called inside the guest kernel ASID where both
    /// `split.user_untyped()` and `split.dma_arena()` are identity-mapped
    /// (`VA == GPA`) and remain valid for lifetime `'a`, obeying the same-width
    /// atomic access contract of [`Self::from_raw_parts`].
    pub unsafe fn from_gpa_split(
        split: &GpaSplit,
        vcpu_state: VcpuStateView<'a>,
    ) -> Result<Self, FrameError> {
        let (u_base_gpa, u_len_u64) = split.user_untyped();
        let (_, d_len_u64) = split.dma_arena();
        if d_len_u64 != STATIC_DMA_ARENA_SIZE as u64 {
            return Err(FrameError::InvalidRange);
        }
        let staging_gpa = split
            .dma_off_to_gpa(MMU_BATCH_STAGING.offset, MMU_BATCH_STAGING.len)
            .ok_or(FrameError::InvalidRange)?;
        let staging_dma_off =
            u32::try_from(MMU_BATCH_STAGING.offset).map_err(|_| FrameError::InvalidRange)?;

        let u_va_addr = usize::try_from(u_base_gpa).map_err(|_| FrameError::InvalidRange)?;
        let u_len = usize::try_from(u_len_u64).map_err(|_| FrameError::InvalidRange)?;
        let s_va_addr = usize::try_from(staging_gpa).map_err(|_| FrameError::InvalidRange)?;

        let u_base_va = core::ptr::with_exposed_provenance_mut(u_va_addr);
        let s_base_va = core::ptr::with_exposed_provenance_mut(s_va_addr);

        // SAFETY: Caller guarantees the identity-mapped `user_untyped` and
        // `dma_arena` segments satisfy all `from_raw_parts` preconditions.
        unsafe {
            Self::from_raw_parts(
                u_base_gpa,
                u_base_va,
                u_len,
                s_base_va,
                staging_dma_off,
                MMU_BATCH_STAGING_CAPACITY,
                vcpu_state,
            )
        }
    }

    /// Returns the maximum number of [`MmuOp`] entries staged per `map_batch` call.
    pub const fn staging_capacity(&self) -> usize {
        self.staging_cap
    }

    /// Returns the `[STATIC_DMA_ARENA]` byte offset of the `MmuOp` staging buffer.
    pub const fn staging_dma_off(&self) -> u32 {
        self.staging_dma_off
    }

    #[inline]
    fn check_asid(asid: u16) -> Result<(), FrameError> {
        if asid == 0 || asid > MAX_USER_ASIDS {
            return Err(FrameError::InvalidAsid);
        }
        Ok(())
    }

    #[inline]
    fn check_user_vaddr_page(vaddr: u64) -> Result<(), FrameError> {
        if !vaddr.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        if vaddr >= USER_VA_LIMIT {
            return Err(FrameError::InvalidRange);
        }
        Ok(())
    }

    #[inline]
    fn check_user_range(user_vaddr: u64, len: usize) -> Result<u64, FrameError> {
        let end = user_vaddr
            .checked_add(len as u64)
            .ok_or(FrameError::InvalidRange)?;
        if end > USER_VA_LIMIT {
            return Err(FrameError::InvalidRange);
        }
        Ok(end)
    }

    #[inline]
    fn untyped_offset(&self, gpa: u64, len: usize) -> Result<usize, FrameError> {
        let rel = gpa
            .checked_sub(self.untyped_base_gpa)
            .ok_or(FrameError::OutOfBounds)?;
        let start = usize::try_from(rel).map_err(|_| FrameError::OutOfBounds)?;
        let end = start.checked_add(len).ok_or(FrameError::OutOfBounds)?;
        if end > self.untyped_len {
            return Err(FrameError::OutOfBounds);
        }
        Ok(start)
    }

    #[inline]
    fn check_untyped_page(&self, gpa: u64) -> Result<usize, FrameError> {
        if !gpa.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        self.untyped_offset(gpa, PAGE_SIZE as usize)
    }

    /// Validates a single [`MmuOp`] against ABI and `user_untyped` invariants.
    fn validate_mmu_op(&self, op: &MmuOp) -> bool {
        if op.validate().is_err() {
            return false;
        }
        let Ok((kind, prot)) = decode_mmu_op_flags(op.flags) else {
            return false;
        };
        match kind {
            MmuOpKind::Unmap => true,
            MmuOpKind::Map | MmuOpKind::Protect => {
                prot != ProtFlags::NONE && self.check_untyped_page(op.gpa).is_ok()
            }
        }
    }

    /// Writes `ops` into `MMU_BATCH_STAGING` via `AtomicU32` little-endian stores
    /// without materializing `&mut [u8]` or `&mut [MmuOp]` aliases.
    fn stage_ops(&mut self, ops: &[MmuOp]) -> Result<u16, FrameError> {
        if ops.len() > self.staging_cap {
            return Err(FrameError::InvalidRange);
        }
        for (idx, op) in ops.iter().enumerate() {
            let byte_off = idx * MMU_OP_SIZE;
            let words = [
                op.vaddr as u32,
                (op.vaddr >> 32) as u32,
                op.gpa as u32,
                (op.gpa >> 32) as u32,
                op.flags,
                op.pad,
            ];
            // SAFETY: `from_raw_parts` guarantees `staging_base` is 4-byte aligned
            // and has space for `staging_cap * MMU_OP_SIZE` bytes; `idx < staging_cap`
            // keeps all 6 word offsets aligned and strictly in bounds.
            unsafe {
                AtomicU32::from_ptr(self.staging_base.add(byte_off).cast::<u32>())
                    .store(words[0].to_le(), Ordering::Relaxed);
                AtomicU32::from_ptr(self.staging_base.add(byte_off + 4).cast::<u32>())
                    .store(words[1].to_le(), Ordering::Relaxed);
                AtomicU32::from_ptr(self.staging_base.add(byte_off + 8).cast::<u32>())
                    .store(words[2].to_le(), Ordering::Relaxed);
                AtomicU32::from_ptr(self.staging_base.add(byte_off + 12).cast::<u32>())
                    .store(words[3].to_le(), Ordering::Relaxed);
                AtomicU32::from_ptr(self.staging_base.add(byte_off + 16).cast::<u32>())
                    .store(words[4].to_le(), Ordering::Relaxed);
                AtomicU32::from_ptr(self.staging_base.add(byte_off + 20).cast::<u32>())
                    .store(words[5].to_le(), Ordering::Relaxed);
            }
        }
        // Ensure all staged `MmuOp` words are visible before the `MmuBatch` syscall.
        fence(Ordering::Release);
        u16::try_from(ops.len()).map_err(|_| FrameError::InvalidRange)
    }

    fn map_untyped_with(
        &mut self,
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: ProtFlags,
        mut call: impl FnMut(u16, u64, u64, ProtFlags) -> Result<MmuProgress, HvStatus>,
    ) -> Result<MmuProgress, FrameError> {
        Self::check_asid(asid)?;
        Self::check_user_vaddr_page(vaddr)?;
        if prot == ProtFlags::NONE {
            return Err(FrameError::InvalidRange);
        }
        self.check_untyped_page(gpa)?;
        let progress = call(asid, vaddr, gpa, prot).map_err(FrameError::from)?;
        if progress.done > 1 {
            return Err(FrameError::InvalidState);
        }
        if progress.done == 1 {
            self.shadow.record_mapping(asid, vaddr, gpa, prot);
        }
        Ok(progress)
    }

    fn map_batch_with(
        &mut self,
        asid: u16,
        ops: &[MmuOp],
        mut call: impl FnMut(u16, u32, u16) -> Result<MmuProgress, HvStatus>,
    ) -> Result<MmuProgress, FrameError> {
        Self::check_asid(asid)?;
        if ops.is_empty() {
            return Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            });
        }
        let count = ops.len().min(self.staging_cap);
        let mut valid_prefix = 0usize;
        while valid_prefix < count && self.validate_mmu_op(&ops[valid_prefix]) {
            valid_prefix += 1;
        }

        if valid_prefix == 0 {
            return Ok(MmuProgress {
                done: 0,
                status: HvStatus::Einval.as_u32(),
                resume_vaddr: 0,
            });
        }

        let staged_count = self.stage_ops(&ops[..valid_prefix])?;
        let progress = call(asid, self.staging_dma_off, staged_count).map_err(FrameError::from)?;
        let done = progress.done as usize;
        if done > valid_prefix {
            return Err(FrameError::InvalidState);
        }

        // Update the guest-side translation cache strictly for the committed prefix.
        for op in &ops[..done] {
            self.shadow.apply_op(asid, op);
        }

        // If a later entry in `ops[..count]` failed local validation and the valid
        // prefix completed with `Ok`, stop at `valid_prefix` with `HvStatus::Einval`
        // matching the `frame-api` / `cvm-hv` mid-batch error contract.
        if valid_prefix < count && progress.status == HvStatus::Ok.as_u32() && done == valid_prefix
        {
            return Ok(MmuProgress {
                done: progress.done,
                status: HvStatus::Einval.as_u32(),
                resume_vaddr: 0,
            });
        }
        Ok(progress)
    }

    fn map_batch_all_with(
        &mut self,
        asid: u16,
        ops: &[MmuOp],
        mut call: impl FnMut(u16, u32, u16) -> Result<MmuProgress, HvStatus>,
    ) -> Result<MmuProgress, FrameError> {
        Self::check_asid(asid)?;
        if ops.is_empty() {
            return Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            });
        }
        u32::try_from(ops.len()).map_err(|_| FrameError::InvalidRange)?;

        let mut total_done = 0usize;
        while total_done < ops.len() {
            let p = self.map_batch_with(asid, &ops[total_done..], &mut call)?;
            let step = p.done as usize;
            let remaining = ops.len() - total_done;
            if step > remaining {
                return Err(FrameError::InvalidState);
            }
            total_done += step;
            if p.status != HvStatus::Ok.as_u32() {
                return Ok(MmuProgress {
                    done: total_done as u32,
                    status: p.status,
                    resume_vaddr: 0,
                });
            }
            if step == 0 {
                return Err(FrameError::InvalidState);
            }
        }
        Ok(MmuProgress {
            done: total_done as u32,
            status: HvStatus::Ok.as_u32(),
            resume_vaddr: 0,
        })
    }

    fn unmap_with(
        &mut self,
        asid: u16,
        vaddr: u64,
        len: u64,
        mut call: impl FnMut(u16, u64, u64) -> Result<MmuProgress, HvStatus>,
    ) -> Result<MmuProgress, FrameError> {
        Self::check_asid(asid)?;
        if !vaddr.is_multiple_of(PAGE_SIZE) || !len.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        let end = vaddr.checked_add(len).ok_or(FrameError::InvalidRange)?;
        if end > USER_VA_LIMIT {
            return Err(FrameError::InvalidRange);
        }
        if len == 0 {
            return Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: vaddr,
            });
        }
        let progress = call(asid, vaddr, len).map_err(FrameError::from)?;
        if progress.status == HvStatus::Ok.as_u32()
            && (progress.resume_vaddr <= vaddr
                || progress.resume_vaddr > end
                || !progress.resume_vaddr.is_multiple_of(PAGE_SIZE))
        {
            return Err(FrameError::InvalidState);
        }
        // Non-Ok progress still removes `[vaddr, min(resume_vaddr, end))` conservatively
        // so any prefix unmapped before the error cannot remain usable by `copy_*_user`.
        if progress.resume_vaddr > vaddr {
            let committed_end = progress.resume_vaddr.min(end);
            self.shadow.remove_range(asid, vaddr, committed_end);
        }
        Ok(progress)
    }

    fn unmap_all_with(
        &mut self,
        asid: u16,
        vaddr: u64,
        len: u64,
        mut call: impl FnMut(u16, u64, u64) -> Result<MmuProgress, HvStatus>,
    ) -> Result<MmuProgress, FrameError> {
        Self::check_asid(asid)?;
        if !vaddr.is_multiple_of(PAGE_SIZE) || !len.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        let end = vaddr.checked_add(len).ok_or(FrameError::InvalidRange)?;
        if end > USER_VA_LIMIT {
            return Err(FrameError::InvalidRange);
        }
        if len == 0 {
            return Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: vaddr,
            });
        }

        let mut cur = vaddr;
        while cur < end {
            let p = self.unmap_with(asid, cur, end - cur, &mut call)?;
            if p.status != HvStatus::Ok.as_u32() {
                return Ok(p);
            }
            if p.resume_vaddr <= cur
                || p.resume_vaddr > end
                || !p.resume_vaddr.is_multiple_of(PAGE_SIZE)
            {
                return Err(FrameError::InvalidState);
            }
            cur = p.resume_vaddr;
        }
        Ok(MmuProgress {
            done: 0,
            status: HvStatus::Ok.as_u32(),
            resume_vaddr: end,
        })
    }

    fn protect_with(
        &mut self,
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: ProtFlags,
        mut call: impl FnMut(u16, u32, u16) -> Result<MmuProgress, HvStatus>,
    ) -> Result<MmuProgress, FrameError> {
        Self::check_asid(asid)?;
        Self::check_user_vaddr_page(vaddr)?;
        if prot == ProtFlags::NONE {
            return Err(FrameError::InvalidRange);
        }
        self.check_untyped_page(gpa)?;
        let op = [MmuOp::protect(vaddr, gpa, prot)];
        let staged_count = self.stage_ops(&op)?;
        let progress = call(asid, self.staging_dma_off, staged_count).map_err(FrameError::from)?;
        if progress.done > 1 {
            return Err(FrameError::InvalidState);
        }
        if progress.done == 1 {
            self.shadow.record_mapping(asid, vaddr, gpa, prot);
        }
        Ok(progress)
    }

    fn run_user_with(
        &mut self,
        asid: u16,
        regs: &mut UserRegs,
        run: impl FnOnce(u16, u64) -> Result<UserExitInfo, HvStatus>,
    ) -> Result<UserExitInfo, FrameError> {
        Self::check_asid(asid)?;
        let frame = UnsafeCell::new(*regs);
        let regs_gpa = frame.get() as u64;

        let was_masked = self.vcpu_state.evt_masked();
        if was_masked {
            self.vcpu_state.set_evt_masked(false);
        }
        let _guard = EvtMaskGuard {
            state: &self.vcpu_state,
            restore: was_masked,
        };

        let res = run(asid, regs_gpa);
        drop(_guard);

        match res {
            Ok(exit_info) => {
                // SAFETY: `run` has returned and no other reference to `frame` exists.
                *regs = unsafe { *frame.get() };
                Ok(exit_info)
            }
            Err(status) => Err(FrameError::from(status)),
        }
    }

    fn validate_user_copy_range(
        &self,
        asid: u16,
        user_vaddr: u64,
        len: usize,
        require_write: bool,
    ) -> Result<(), FrameError> {
        let end = Self::check_user_range(user_vaddr, len)?;
        if len == 0 {
            return Ok(());
        }
        let required = if require_write {
            ProtFlags::WRITE
        } else {
            ProtFlags::READ
        };
        let mut cur = user_vaddr;
        while cur < end {
            let page_va = cur & !(PAGE_SIZE - 1);
            let (page_gpa, prot) = self.shadow.lookup(asid, page_va).ok_or(FrameError::Fault)?;
            if !prot.contains(required) {
                return Err(FrameError::Fault);
            }
            let page_off = (cur - page_va) as usize;
            let chunk = ((PAGE_SIZE as usize) - page_off).min((end - cur) as usize);
            let gpa = page_gpa
                .checked_add(page_off as u64)
                .ok_or(FrameError::Fault)?;
            self.untyped_offset(gpa, chunk)
                .map_err(|_| FrameError::Fault)?;
            cur += chunk as u64;
        }
        Ok(())
    }

    /// Stores `new` in the aligned `u32` at `gpa` if it is `current`, in one atomic step for user
    /// code. Returns what was there before.
    pub fn compare_exchange_untyped(
        &mut self,
        gpa: u64,
        current: u32,
        new: u32,
    ) -> Result<u32, FrameError> {
        if !gpa.is_multiple_of(size_of::<u32>() as u64) {
            return Err(FrameError::InvalidRange);
        }
        let offset = self.untyped_offset(gpa, size_of::<u32>())?;
        // SAFETY: `untyped_offset` has checked that the word is in the mapped user memory, and it
        // is aligned. This kernel accesses that memory only with atomic operations or assembly.
        let word = unsafe { AtomicU32::from_ptr(self.untyped_base_va.add(offset).cast()) };
        let old = word.compare_exchange(current, new, Ordering::SeqCst, Ordering::SeqCst);
        Ok(old.unwrap_or_else(|old| old))
    }

    /// Stages arbitrarily large slices of [`MmuOp`] entries in `<= 64`-op chunks
    /// into [`MMU_BATCH_STAGING`], invoking `HvCall::MmuBatch` and resuming from
    /// [`MmuProgress::done`] until all entries complete or a stopping error occurs.
    ///
    /// Returns `Err(FrameError::InvalidState)` if the hypervisor reports
    /// `HvStatus::Ok` with `done == 0` or `done > chunk.len()`.
    pub fn map_batch_all(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
        self.map_batch_all_with(asid, ops, |a, off, cnt| {
            // SAFETY: `asid`, `off`, `cnt <= 64`, and staged `MmuOp` entries were
            // validated and published by `map_batch_with` / `stage_ops`.
            unsafe { hv_mmu_batch(a, off, cnt) }
        })
    }

    /// Unmaps `[vaddr, vaddr + len)` in user `asid` by repeatedly invoking
    /// `HvCall::MmuUnmap` and resuming from [`MmuProgress::resume_vaddr`] until
    /// `resume_vaddr == vaddr + len` or a stopping error occurs.
    ///
    /// Returns `Err(FrameError::InvalidState)` if the hypervisor reports
    /// `HvStatus::Ok` without strictly advancing `resume_vaddr` inside
    /// `(cur, vaddr + len]`.
    pub fn unmap_all(
        &mut self,
        asid: u16,
        vaddr: u64,
        len: u64,
    ) -> Result<MmuProgress, FrameError> {
        self.unmap_all_with(asid, vaddr, len, |a, va, l| {
            // SAFETY: `asid` is validated in `1..=MAX_USER_ASIDS` and `[va, va + l)`
            // is page-aligned within `USER_VA_LIMIT`.
            unsafe { hv_mmu_unmap(a, va, l) }
        })
    }
}

impl VmSpaceOps for OstdUserSpace<'_> {
    fn untyped_ram_range(&self) -> (u64, u64) {
        (self.untyped_base_gpa, self.untyped_len as u64)
    }

    fn map_untyped(
        &mut self,
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: ProtFlags,
    ) -> Result<MmuProgress, FrameError> {
        self.map_untyped_with(asid, vaddr, gpa, prot, |a, va, g, p| {
            // SAFETY: `asid`, `vaddr`, `gpa` (in `user_untyped`), and `prot != NONE`
            // are validated before invoking `hv_mmu_map`.
            unsafe { hv_mmu_map(a, va, g, p) }
        })
    }

    fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
        self.map_batch_with(asid, ops, |a, off, cnt| {
            // SAFETY: `asid`, `off`, `cnt <= 64`, and staged `MmuOp` entries were
            // validated and published by `map_batch_with` / `stage_ops`.
            unsafe { hv_mmu_batch(a, off, cnt) }
        })
    }

    fn unmap(&mut self, asid: u16, vaddr: u64, len: u64) -> Result<MmuProgress, FrameError> {
        self.unmap_with(asid, vaddr, len, |a, va, l| {
            // SAFETY: `asid` is validated in `1..=MAX_USER_ASIDS` and `[va, va + l)`
            // is page-aligned within `USER_VA_LIMIT`.
            unsafe { hv_mmu_unmap(a, va, l) }
        })
    }

    fn protect(
        &mut self,
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: ProtFlags,
    ) -> Result<MmuProgress, FrameError> {
        self.protect_with(asid, vaddr, gpa, prot, |a, off, cnt| {
            // SAFETY: `asid`, `vaddr`, `gpa` (in `user_untyped`), `prot != NONE`, and
            // the single staged `MmuOp::protect` entry are validated before the call.
            unsafe { hv_mmu_batch(a, off, cnt) }
        })
    }

    fn run_user(&mut self, asid: u16, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
        self.run_user_with(asid, regs, |a, regs_gpa| {
            // SAFETY: `regs_gpa` points to a live, aligned, exclusively owned 160-byte
            // `UserRegs` frame valid for the duration of `hv_run_user_asid`.
            unsafe { hv_run_user_asid(a, regs_gpa) }
        })
    }

    fn copy_from_user(&self, asid: u16, user_vaddr: u64, dst: &mut [u8]) -> Result<(), FrameError> {
        Self::check_asid(asid)?;
        self.validate_user_copy_range(asid, user_vaddr, dst.len(), false)?;
        if dst.is_empty() {
            return Ok(());
        }
        let end = user_vaddr + dst.len() as u64;
        let mut cur = user_vaddr;
        let mut pos = 0usize;
        while cur < end {
            let page_va = cur & !(PAGE_SIZE - 1);
            let (page_gpa, _) = self.shadow.lookup(asid, page_va).ok_or(FrameError::Fault)?;
            let page_off = (cur - page_va) as usize;
            let chunk = ((PAGE_SIZE as usize) - page_off).min((end - cur) as usize);
            let gpa = page_gpa
                .checked_add(page_off as u64)
                .ok_or(FrameError::Fault)?;
            self.read_untyped(gpa, &mut dst[pos..pos + chunk])?;
            cur += chunk as u64;
            pos += chunk;
        }
        Ok(())
    }

    fn copy_to_user(&mut self, asid: u16, user_vaddr: u64, src: &[u8]) -> Result<(), FrameError> {
        Self::check_asid(asid)?;
        self.validate_user_copy_range(asid, user_vaddr, src.len(), true)?;
        if src.is_empty() {
            return Ok(());
        }
        let end = user_vaddr + src.len() as u64;
        let mut cur = user_vaddr;
        let mut pos = 0usize;
        while cur < end {
            let page_va = cur & !(PAGE_SIZE - 1);
            let (page_gpa, _) = self.shadow.lookup(asid, page_va).ok_or(FrameError::Fault)?;
            let page_off = (cur - page_va) as usize;
            let chunk = ((PAGE_SIZE as usize) - page_off).min((end - cur) as usize);
            let gpa = page_gpa
                .checked_add(page_off as u64)
                .ok_or(FrameError::Fault)?;
            self.write_untyped(gpa, &src[pos..pos + chunk])?;
            cur += chunk as u64;
            pos += chunk;
        }
        Ok(())
    }

    fn compare_exchange_user(
        &mut self,
        asid: u16,
        user_vaddr: u64,
        current: u32,
        new: u32,
    ) -> Result<u32, FrameError> {
        Self::check_asid(asid)?;
        Self::check_user_range(user_vaddr, size_of::<u32>())?;
        let offset = user_vaddr % PAGE_SIZE;
        let page = self.shadow.lookup(asid, user_vaddr - offset);
        match page {
            Some((gpa, prot)) if prot.contains(ProtFlags::WRITE) => {
                self.compare_exchange_untyped(gpa + offset, current, new)
            }
            _ => Err(FrameError::Fault),
        }
    }

    fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
        let start = self.untyped_offset(gpa, dst.len())?;
        // SAFETY: `untyped_offset` guarantees `[start, start + dst.len())` lies inside
        // `self.untyped_len`, and `from_raw_parts` that the memory is readable and that no Rust
        // reference overlaps it.
        unsafe { read_shared(self.untyped_base_va.add(start), dst) };
        Ok(())
    }

    fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
        let start = self.untyped_offset(gpa, src.len())?;
        // SAFETY: `untyped_offset` guarantees `[start, start + src.len())` lies inside
        // `self.untyped_len`, and `from_raw_parts` that the memory is writable and that no Rust
        // reference overlaps it.
        unsafe { write_shared(self.untyped_base_va.add(start), src) };
        Ok(())
    }

    fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
        let start = self.check_untyped_page(gpa)?;
        // SAFETY: `check_untyped_page` guarantees `[start, start + PAGE_SIZE)` lies inside
        // `self.untyped_len`, and `from_raw_parts` that the memory is writable and that no Rust
        // reference overlaps it.
        unsafe { zero_shared(self.untyped_base_va.add(start), PAGE_SIZE as usize) };
        Ok(())
    }

    fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError> {
        let src = self.check_untyped_page(src_gpa)?;
        let dst = self.check_untyped_page(dst_gpa)?;
        if src == dst {
            return Ok(());
        }
        // SAFETY: `check_untyped_page` guarantees both 4 KiB pages lie strictly
        // inside `self.untyped_len`, and `src != dst` with page alignment ensures
        // they are disjoint.
        unsafe {
            copy_shared(
                self.untyped_base_va.add(src),
                self.untyped_base_va.add(dst),
                PAGE_SIZE as usize,
            );
        }
        Ok(())
    }
}

#[cfg(kani)]
#[path = "kani_harnesses.rs"]
mod kani_proofs;

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    use frame_api::UntypedSliceOps;
    use hv_abi::UserExitReason;

    use crate::dma::OstdDmaRegion;
    use crate::events_time::VcpuStateBacking;
    use crate::layout::test_helpers::valid_boot_info;

    use super::*;

    const TEST_UNTYPED_GPA: u64 = 0x0200_0000;
    const TEST_UNTYPED_PAGES: usize = 4;
    const TEST_UNTYPED_LEN: usize = TEST_UNTYPED_PAGES * PAGE_SIZE as usize;

    #[repr(C, align(4096))]
    struct PageAlignedBuf<const N: usize>([core::sync::atomic::AtomicU8; N]);

    impl<const N: usize> PageAlignedBuf<N> {
        fn zeroed() -> std::boxed::Box<Self> {
            #[allow(clippy::declare_interior_mutable_const)]
            const ZERO: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
            std::boxed::Box::new(Self([ZERO; N]))
        }

        fn as_mut_ptr(&mut self) -> *mut u8 {
            self.0.as_mut_ptr().cast::<u8>()
        }

        fn as_mut_slice(&mut self) -> &mut [core::sync::atomic::AtomicU8] {
            &mut self.0
        }
    }

    fn decode_staged_op(
        staging: &mut PageAlignedBuf<{ MMU_BATCH_STAGING.len }>,
        idx: usize,
    ) -> MmuOp {
        let mut raw = [0u8; MMU_OP_SIZE];
        OstdDmaRegion::with_atomic_slice(staging.as_mut_slice(), |dma| {
            dma.read_bytes(idx * MMU_OP_SIZE, &mut raw).unwrap();
        })
        .unwrap();
        MmuOp {
            vaddr: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            gpa: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            flags: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            pad: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
        }
    }

    fn with_test_userspace<R>(
        f: impl FnOnce(
            &mut OstdUserSpace<'_>,
            &mut PageAlignedBuf<{ MMU_BATCH_STAGING.len }>,
            &VcpuStateBacking,
        ) -> R,
    ) -> R {
        let mut untyped = PageAlignedBuf::<TEST_UNTYPED_LEN>::zeroed();
        let mut staging = PageAlignedBuf::<{ MMU_BATCH_STAGING.len }>::zeroed();
        let backing = VcpuStateBacking::new();
        let mut us = unsafe {
            OstdUserSpace::from_raw_parts(
                TEST_UNTYPED_GPA,
                untyped.as_mut_ptr(),
                TEST_UNTYPED_LEN,
                staging.as_mut_ptr(),
                MMU_BATCH_STAGING.offset as u32,
                MMU_BATCH_STAGING_CAPACITY,
                backing.view(),
            )
        }
        .expect("valid test OstdUserSpace");
        f(&mut us, &mut staging, &backing)
    }

    #[test]
    fn from_raw_parts_and_gpa_split_validate_invariants() {
        let mut untyped = PageAlignedBuf::<TEST_UNTYPED_LEN>::zeroed();
        let mut staging = PageAlignedBuf::<{ MMU_BATCH_STAGING.len }>::zeroed();
        let backing = VcpuStateBacking::new();
        let u_ptr = untyped.as_mut_ptr();
        let s_ptr = staging.as_mut_ptr();

        // Null pointers.
        assert_eq!(
            unsafe {
                OstdUserSpace::from_raw_parts(
                    TEST_UNTYPED_GPA,
                    core::ptr::null_mut(),
                    TEST_UNTYPED_LEN,
                    s_ptr,
                    0,
                    64,
                    backing.view(),
                )
            }
            .unwrap_err(),
            FrameError::InvalidRange
        );
        assert_eq!(
            unsafe {
                OstdUserSpace::from_raw_parts(
                    TEST_UNTYPED_GPA,
                    u_ptr,
                    TEST_UNTYPED_LEN,
                    core::ptr::null_mut(),
                    0,
                    64,
                    backing.view(),
                )
            }
            .unwrap_err(),
            FrameError::InvalidRange
        );

        // Misalignment checks.
        assert_eq!(
            unsafe {
                OstdUserSpace::from_raw_parts(
                    TEST_UNTYPED_GPA + 8,
                    u_ptr,
                    TEST_UNTYPED_LEN,
                    s_ptr,
                    0,
                    64,
                    backing.view(),
                )
            }
            .unwrap_err(),
            FrameError::Unaligned
        );
        assert_eq!(
            unsafe {
                OstdUserSpace::from_raw_parts(
                    TEST_UNTYPED_GPA,
                    u_ptr.add(8),
                    TEST_UNTYPED_LEN,
                    s_ptr,
                    0,
                    64,
                    backing.view(),
                )
            }
            .unwrap_err(),
            FrameError::Unaligned
        );
        assert_eq!(
            unsafe {
                OstdUserSpace::from_raw_parts(
                    TEST_UNTYPED_GPA,
                    u_ptr,
                    TEST_UNTYPED_LEN,
                    s_ptr.add(2),
                    0,
                    64,
                    backing.view(),
                )
            }
            .unwrap_err(),
            FrameError::Unaligned
        );
        assert_eq!(
            unsafe {
                OstdUserSpace::from_raw_parts(
                    TEST_UNTYPED_GPA,
                    u_ptr,
                    TEST_UNTYPED_LEN,
                    s_ptr,
                    4,
                    64,
                    backing.view(),
                )
            }
            .unwrap_err(),
            FrameError::Unaligned
        );

        // Capacity and MMU_BATCH_STAGING bounds checks.
        assert_eq!(
            unsafe {
                OstdUserSpace::from_raw_parts(
                    TEST_UNTYPED_GPA,
                    u_ptr,
                    TEST_UNTYPED_LEN,
                    s_ptr,
                    0,
                    0,
                    backing.view(),
                )
            }
            .unwrap_err(),
            FrameError::InvalidRange
        );
        assert_eq!(
            unsafe {
                OstdUserSpace::from_raw_parts(
                    TEST_UNTYPED_GPA,
                    u_ptr,
                    TEST_UNTYPED_LEN,
                    s_ptr,
                    0,
                    MMU_BATCH_STAGING_CAPACITY + 1,
                    backing.view(),
                )
            }
            .unwrap_err(),
            FrameError::InvalidRange
        );
        assert_eq!(
            unsafe {
                OstdUserSpace::from_raw_parts(
                    TEST_UNTYPED_GPA,
                    u_ptr,
                    TEST_UNTYPED_LEN,
                    s_ptr,
                    MMU_BATCH_STAGING.len as u32,
                    1,
                    backing.view(),
                )
            }
            .unwrap_err(),
            FrameError::InvalidRange
        );

        // Overlapping buffers rejected.
        assert_eq!(
            unsafe {
                OstdUserSpace::from_raw_parts(
                    TEST_UNTYPED_GPA,
                    u_ptr,
                    TEST_UNTYPED_LEN,
                    u_ptr,
                    0,
                    64,
                    backing.view(),
                )
            }
            .unwrap_err(),
            FrameError::InvalidRange
        );

        // Zero or unaligned untyped length rejected.
        assert_eq!(
            unsafe {
                OstdUserSpace::from_raw_parts(
                    TEST_UNTYPED_GPA,
                    u_ptr,
                    0,
                    s_ptr,
                    0,
                    64,
                    backing.view(),
                )
            }
            .unwrap_err(),
            FrameError::InvalidRange
        );
        assert_eq!(
            unsafe {
                OstdUserSpace::from_raw_parts(
                    TEST_UNTYPED_GPA,
                    u_ptr,
                    PAGE_SIZE as usize + 1,
                    s_ptr,
                    0,
                    64,
                    backing.view(),
                )
            }
            .unwrap_err(),
            FrameError::InvalidRange
        );

        // `from_gpa_split` constructs matching bounds (do not dereference simulated GPAs on host).
        let split = GpaSplit::from_boot_info(&valid_boot_info()).unwrap();
        let from_split = unsafe { OstdUserSpace::from_gpa_split(&split, backing.view()) }.unwrap();
        assert_eq!(from_split.untyped_ram_range(), split.user_untyped());
        assert_eq!(from_split.staging_capacity(), MMU_BATCH_STAGING_CAPACITY);
        assert_eq!(
            from_split.staging_dma_off(),
            MMU_BATCH_STAGING.offset as u32
        );
    }

    #[test]
    fn map_untyped_validates_asid_vaddr_gpa_and_prot() {
        with_test_userspace(|us, _staging, _backing| {
            let va = 0x40_0000;
            let gpa = TEST_UNTYPED_GPA;
            let ram_end = TEST_UNTYPED_GPA + TEST_UNTYPED_LEN as u64;

            assert_eq!(
                us.map_untyped(0, va, gpa, ProtFlags::READ),
                Err(FrameError::InvalidAsid)
            );
            assert_eq!(
                us.map_untyped(MAX_USER_ASIDS + 1, va, gpa, ProtFlags::READ),
                Err(FrameError::InvalidAsid)
            );
            assert_eq!(
                us.map_untyped(1, va + 8, gpa, ProtFlags::READ),
                Err(FrameError::Unaligned)
            );
            assert_eq!(
                us.map_untyped(1, USER_VA_LIMIT, gpa, ProtFlags::READ),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                us.map_untyped(1, va, gpa, ProtFlags::NONE),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                us.map_untyped(1, va, gpa + 8, ProtFlags::READ),
                Err(FrameError::Unaligned)
            );
            assert_eq!(
                us.map_untyped(1, va, gpa - PAGE_SIZE, ProtFlags::READ),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(
                us.map_untyped(1, va, ram_end, ProtFlags::READ),
                Err(FrameError::OutOfBounds)
            );

            let mut seen = None;
            let prog = us
                .map_untyped_with(
                    3,
                    va,
                    gpa + PAGE_SIZE,
                    ProtFlags::READ.union(ProtFlags::EXEC),
                    |a, v, g, p| {
                        seen = Some((a, v, g, p));
                        Ok(MmuProgress {
                            done: 1,
                            status: HvStatus::Ok.as_u32(),
                            resume_vaddr: 0,
                        })
                    },
                )
                .unwrap();
            assert_eq!(
                seen,
                Some((
                    3,
                    va,
                    gpa + PAGE_SIZE,
                    ProtFlags::READ.union(ProtFlags::EXEC)
                ))
            );
            assert_eq!(prog.done, 1);
            assert_eq!(prog.status_code(), Ok(HvStatus::Ok));

            // Progress error (Enomem) is returned as Ok(MmuProgress), transport error as Err(FrameError).
            let enomem = us
                .map_untyped_with(3, va, gpa, ProtFlags::READ, |_, _, _, _| {
                    Ok(MmuProgress {
                        done: 0,
                        status: HvStatus::Enomem.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            assert_eq!(enomem.status_code(), Ok(HvStatus::Enomem));
            assert_eq!(
                us.map_untyped_with(3, va, gpa, ProtFlags::READ, |_, _, _, _| {
                    Err(HvStatus::Eperm)
                }),
                Err(FrameError::Hypercall(HvStatus::Eperm))
            );
        });
    }

    #[test]
    fn map_batch_stages_in_arena_caps_at_64_and_resumes_over_64_ops() {
        with_test_userspace(|us, staging, _backing| {
            let va = 0x1000_0000;
            let gpa = TEST_UNTYPED_GPA;

            // Empty batch rejected for invalid ASID, no-op for valid ASID.
            assert_eq!(us.map_batch(0, &[]), Err(FrameError::InvalidAsid));
            assert_eq!(
                us.map_batch(1, &[]),
                Ok(MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                })
            );

            // Single trait `map_batch` call caps at 64 entries and stages exact MmuOp LE bytes.
            let ops_150: Vec<MmuOp> = (0..150u64)
                .map(|i| {
                    MmuOp::map(
                        va + i * PAGE_SIZE,
                        gpa + ((i as usize % TEST_UNTYPED_PAGES) as u64) * PAGE_SIZE,
                        ProtFlags::READ.union(ProtFlags::WRITE),
                    )
                })
                .collect();

            let mut single_calls = 0usize;
            let first = us
                .map_batch_with(2, &ops_150, |a, off, cnt| {
                    single_calls += 1;
                    assert_eq!(a, 2);
                    assert_eq!(off, MMU_BATCH_STAGING.offset as u32);
                    assert_eq!(cnt, 64);
                    Ok(MmuProgress {
                        done: u32::from(cnt),
                        status: HvStatus::Ok.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            assert_eq!(single_calls, 1);
            assert_eq!(first.done, 64);
            assert_eq!(decode_staged_op(staging, 0), ops_150[0]);
            assert_eq!(decode_staged_op(staging, 63), ops_150[63]);

            // `map_batch_all_with` chunks 150 ops into <= 64 and resumes from partial progress (40, 64, 46).
            let mut recorded_counts = Vec::new();
            let mut recorded_ops = Vec::new();
            let mut step_idx = 0usize;
            let full = us
                .map_batch_all_with(2, &ops_150, |a, off, cnt| {
                    assert_eq!(a, 2);
                    assert_eq!(off, MMU_BATCH_STAGING.offset as u32);
                    assert!(cnt as usize <= MMU_BATCH_STAGING_CAPACITY);
                    recorded_counts.push(cnt);
                    let done = if step_idx == 0 { 40 } else { u32::from(cnt) };
                    for i in 0..done as usize {
                        recorded_ops.push(decode_staged_op(staging, i));
                    }
                    step_idx += 1;
                    Ok(MmuProgress {
                        done,
                        status: HvStatus::Ok.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            assert_eq!(
                full,
                MmuProgress {
                    done: 150,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                }
            );
            assert_eq!(recorded_counts, vec![64, 64, 46]);
            assert_eq!(recorded_ops, ops_150);

            // Mid-batch invalid op at index 67 (chunk 2 offset 3) stops after applying [0, 67).
            let mut ops_bad = ops_150[..70].to_vec();
            ops_bad[67] = MmuOp::map(
                va + 67 * PAGE_SIZE,
                TEST_UNTYPED_GPA + TEST_UNTYPED_LEN as u64,
                ProtFlags::READ,
            );
            let mut bad_counts = Vec::new();
            let bad = us
                .map_batch_all_with(2, &ops_bad, |_, _, cnt| {
                    bad_counts.push(cnt);
                    Ok(MmuProgress {
                        done: u32::from(cnt),
                        status: HvStatus::Ok.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            assert_eq!(bad_counts, vec![64, 3]);
            assert_eq!(
                bad,
                MmuProgress {
                    done: 67,
                    status: HvStatus::Einval.as_u32(),
                    resume_vaddr: 0,
                }
            );

            // Invalid op at index 0 returns Einval without issuing a hypercall.
            let zero_valid = us
                .map_batch_with(2, &[MmuOp::map(va, gpa, ProtFlags::NONE)], |_, _, _| {
                    panic!("must not call hypervisor when valid_prefix == 0");
                })
                .unwrap();
            assert_eq!(
                zero_valid,
                MmuProgress {
                    done: 0,
                    status: HvStatus::Einval.as_u32(),
                    resume_vaddr: 0,
                }
            );

            // Mid-batch hypervisor Enomem stops immediately and preserves cumulative done.
            let mut call_no = 0usize;
            let oom = us
                .map_batch_all_with(2, &ops_150, |_, _, cnt| {
                    call_no += 1;
                    if call_no == 1 {
                        Ok(MmuProgress {
                            done: u32::from(cnt),
                            status: HvStatus::Ok.as_u32(),
                            resume_vaddr: 0,
                        })
                    } else {
                        Ok(MmuProgress {
                            done: 5,
                            status: HvStatus::Enomem.as_u32(),
                            resume_vaddr: 0,
                        })
                    }
                })
                .unwrap();
            assert_eq!(
                oom,
                MmuProgress {
                    done: 69,
                    status: HvStatus::Enomem.as_u32(),
                    resume_vaddr: 0,
                }
            );

            // Bogus progress (done > valid_prefix or zero progress on Ok) rejected as InvalidState.
            assert_eq!(
                us.map_batch_with(2, &ops_150[..4], |_, _, _| Ok(MmuProgress {
                    done: 5,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                })),
                Err(FrameError::InvalidState)
            );
            assert_eq!(
                us.map_batch_all_with(2, &ops_150[..4], |_, _, _| Ok(MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                })),
                Err(FrameError::InvalidState)
            );
        });
    }

    #[test]
    fn unmap_and_protect_validate_and_resume_partial_progress() {
        with_test_userspace(|us, staging, _backing| {
            let va = 0x2000_0000;
            let total = 100 * PAGE_SIZE;

            assert_eq!(us.unmap(0, va, PAGE_SIZE), Err(FrameError::InvalidAsid));
            assert_eq!(us.unmap(1, va + 1, PAGE_SIZE), Err(FrameError::Unaligned));
            assert_eq!(us.unmap(1, va, PAGE_SIZE + 1), Err(FrameError::Unaligned));
            assert_eq!(
                us.unmap(1, USER_VA_LIMIT, PAGE_SIZE),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                us.unmap(1, u64::MAX - PAGE_SIZE + 1, PAGE_SIZE),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                us.unmap(1, va, 0),
                Ok(MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: va,
                })
            );

            // Partial unmap resume loop (steps of 64 then 36 pages).
            let mut ranges = Vec::new();
            let res = us
                .unmap_all_with(4, va, total, |a, cur, rem| {
                    assert_eq!(a, 4);
                    ranges.push((cur, rem));
                    let step = rem.min(u64::from(MMU_WORK_BUDGET) * PAGE_SIZE);
                    Ok(MmuProgress {
                        done: 0,
                        status: HvStatus::Ok.as_u32(),
                        resume_vaddr: cur + step,
                    })
                })
                .unwrap();
            assert_eq!(
                ranges,
                vec![(va, 100 * PAGE_SIZE), (va + 64 * PAGE_SIZE, 36 * PAGE_SIZE)]
            );
            assert_eq!(
                res,
                MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: va + total,
                }
            );

            // Stopping error returns partial resume_vaddr verbatim.
            let stop = us
                .unmap_all_with(4, va, total, |_, cur, _| {
                    Ok(MmuProgress {
                        done: 0,
                        status: HvStatus::Einval.as_u32(),
                        resume_vaddr: cur + 2 * PAGE_SIZE,
                    })
                })
                .unwrap();
            assert_eq!(stop.status_code(), Ok(HvStatus::Einval));
            assert_eq!(stop.resume_vaddr, va + 2 * PAGE_SIZE);

            // Non-advancing or out-of-range cursor rejected as InvalidState.
            assert_eq!(
                us.unmap_all_with(4, va, total, |_, cur, _| Ok(MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: cur,
                })),
                Err(FrameError::InvalidState)
            );
            assert_eq!(
                us.unmap_all_with(4, va, total, |_, cur, rem| Ok(MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: cur + rem + PAGE_SIZE,
                })),
                Err(FrameError::InvalidState)
            );

            // Protect validation and staging.
            assert_eq!(
                us.protect(0, va, TEST_UNTYPED_GPA, ProtFlags::READ),
                Err(FrameError::InvalidAsid)
            );
            assert_eq!(
                us.protect(1, va, TEST_UNTYPED_GPA, ProtFlags::NONE),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                us.protect(
                    1,
                    va,
                    TEST_UNTYPED_GPA + TEST_UNTYPED_LEN as u64,
                    ProtFlags::READ
                ),
                Err(FrameError::OutOfBounds)
            );
            let p = us
                .protect_with(5, va, TEST_UNTYPED_GPA, ProtFlags::READ, |a, off, cnt| {
                    assert_eq!(a, 5);
                    assert_eq!(off, MMU_BATCH_STAGING.offset as u32);
                    assert_eq!(cnt, 1);
                    Ok(MmuProgress {
                        done: 1,
                        status: HvStatus::Ok.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            assert_eq!(p.done, 1);
            assert_eq!(
                decode_staged_op(staging, 0),
                MmuOp::protect(va, TEST_UNTYPED_GPA, ProtFlags::READ)
            );
        });
    }

    #[test]
    fn run_user_unmasks_and_restores_evt_masked_and_updates_regs_only_on_ok() {
        with_test_userspace(|us, _staging, backing| {
            let view = backing.view();
            let mut regs = UserRegs {
                rax: 0x1111,
                rip: 0x40_0000,
                rsp: 0x80_0000,
                ..UserRegs::default()
            };
            let saved = regs;

            assert_eq!(us.run_user(0, &mut regs), Err(FrameError::InvalidAsid));
            assert_eq!(regs, saved);

            // Masked on entry -> cleared during call -> restored on Ok, regs updated.
            view.set_evt_masked(true);
            let mut saw_masked = true;
            let exit = us
                .run_user_with(3, &mut regs, |asid, regs_gpa| {
                    assert_eq!(asid, 3);
                    saw_masked = view.evt_masked();
                    let ptr = regs_gpa as *mut UserRegs;
                    unsafe {
                        (*ptr).rax = 0x2222;
                        (*ptr).rip = 0x40_0002;
                    }
                    Ok(UserExitInfo {
                        reason: UserExitReason::Syscall as u32,
                        vector: 0,
                        fault_addr: 0,
                        error_code: 0,
                    })
                })
                .unwrap();
            assert!(!saw_masked);
            assert!(view.evt_masked());
            assert_eq!(exit.exit_reason(), Ok(UserExitReason::Syscall));
            assert_eq!(regs.rax, 0x2222);
            assert_eq!(regs.rip, 0x40_0002);

            // Masked on entry -> cleared during call -> restored on Err, regs untouched even if mutated.
            let before_err = regs;
            saw_masked = true;
            let err = us
                .run_user_with(3, &mut regs, |_, regs_gpa| {
                    saw_masked = view.evt_masked();
                    let ptr = regs_gpa as *mut UserRegs;
                    unsafe {
                        (*ptr).rax = 0xDEAD;
                    }
                    Err(HvStatus::Efault)
                })
                .unwrap_err();
            assert_eq!(err, FrameError::Fault);
            assert!(!saw_masked);
            assert!(view.evt_masked());
            assert_eq!(regs, before_err);

            // Unmasked on entry -> stays unmasked during and after call.
            view.set_evt_masked(false);
            let err = us
                .run_user_with(3, &mut regs, |_, _| {
                    assert!(!view.evt_masked());
                    Err(HvStatus::Ebusy)
                })
                .unwrap_err();
            assert_eq!(err, FrameError::Hypercall(HvStatus::Ebusy));
            assert!(!view.evt_masked());
        });
    }

    #[test]
    fn copy_from_to_user_validate_asid_and_user_va_limit_without_ub() {
        with_test_userspace(|us, _staging, _backing| {
            let mut dst = [0xAAu8; 16];
            assert_eq!(
                us.copy_from_user(0, 0x1000, &mut dst),
                Err(FrameError::InvalidAsid)
            );
            assert_eq!(
                us.copy_to_user(0, 0x1000, &dst),
                Err(FrameError::InvalidAsid)
            );
            assert_eq!(
                us.copy_from_user(MAX_USER_ASIDS + 1, 0x1000, &mut dst),
                Err(FrameError::InvalidAsid)
            );

            // Out-of-bounds / overflow against USER_VA_LIMIT.
            assert_eq!(
                us.copy_from_user(1, USER_VA_LIMIT, &mut dst),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                us.copy_from_user(1, USER_VA_LIMIT - 8, &mut dst),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                us.copy_from_user(1, u64::MAX, &mut dst),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                us.copy_to_user(1, USER_VA_LIMIT - 8, &dst),
                Err(FrameError::InvalidRange)
            );
            assert_eq!(
                us.copy_to_user(1, u64::MAX, &dst),
                Err(FrameError::InvalidRange)
            );

            // Zero-length in-bounds succeeds; nonzero in-bounds faults cleanly leaving dst intact.
            assert_eq!(us.copy_from_user(1, 0x1000, &mut []), Ok(()));
            assert_eq!(us.copy_to_user(1, 0x1000, &[]), Ok(()));
            assert_eq!(us.copy_from_user(1, USER_VA_LIMIT, &mut []), Ok(()));
            assert_eq!(
                us.copy_from_user(1, 0x1000, &mut dst),
                Err(FrameError::Fault)
            );
            assert_eq!(dst, [0xAAu8; 16]);
            assert_eq!(us.copy_to_user(1, 0x1000, &dst), Err(FrameError::Fault));
        });
    }

    #[test]
    fn untyped_accessors_round_trip_and_enforce_bounds_and_alignment() {
        with_test_userspace(|us, _staging, _backing| {
            let gpa0 = TEST_UNTYPED_GPA;
            let gpa1 = TEST_UNTYPED_GPA + PAGE_SIZE;
            let ram_end = TEST_UNTYPED_GPA + TEST_UNTYPED_LEN as u64;

            us.write_untyped(gpa0, &[0xFF; 64]).unwrap();
            us.zero_untyped_page(gpa0).unwrap();
            let mut buf = [0xAAu8; 64];
            us.read_untyped(gpa0, &mut buf).unwrap();
            assert_eq!(buf, [0u8; 64]);

            let payload: Vec<u8> = (0..128u8).map(|i| i.wrapping_mul(37) ^ 0x5A).collect();
            us.write_untyped(gpa0 + 33, &payload).unwrap();
            let mut out = vec![0u8; 128];
            us.read_untyped(gpa0 + 33, &mut out).unwrap();
            assert_eq!(out, payload);

            us.copy_untyped_page(gpa0, gpa1).unwrap();
            out.fill(0);
            us.read_untyped(gpa1 + 33, &mut out).unwrap();
            assert_eq!(out, payload);

            // Self-copy is a no-op.
            us.copy_untyped_page(gpa0, gpa0).unwrap();
            out.fill(0);
            us.read_untyped(gpa0 + 33, &mut out).unwrap();
            assert_eq!(out, payload);

            // Bounds and alignment rejections leave buffers untouched.
            let mut guard = [0xCCu8; 4];
            assert_eq!(
                us.read_untyped(gpa0 - 1, &mut guard),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(
                us.read_untyped(ram_end - 2, &mut guard),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(
                us.read_untyped(u64::MAX, &mut guard),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(guard, [0xCCu8; 4]);
            assert_eq!(
                us.write_untyped(ram_end - 2, &[1, 2, 3, 4]),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(us.zero_untyped_page(gpa0 + 1), Err(FrameError::Unaligned));
            assert_eq!(us.zero_untyped_page(ram_end), Err(FrameError::OutOfBounds));
            assert_eq!(
                us.copy_untyped_page(gpa0 + 8, gpa1),
                Err(FrameError::Unaligned)
            );
            assert_eq!(
                us.copy_untyped_page(gpa0, gpa1 + 8),
                Err(FrameError::Unaligned)
            );
            assert_eq!(
                us.copy_untyped_page(ram_end, gpa0),
                Err(FrameError::OutOfBounds)
            );
            assert_eq!(
                us.copy_untyped_page(gpa0, ram_end),
                Err(FrameError::OutOfBounds)
            );
        });
    }

    #[test]
    fn map_copy_protect_unmap_contract_round_trip() {
        with_test_userspace(|us, _staging, _backing| {
            let asid = 1;
            let va = 0x4000_0000;
            let gpa0 = TEST_UNTYPED_GPA;
            let gpa1 = TEST_UNTYPED_GPA + PAGE_SIZE;

            let p = us
                .map_untyped_with(
                    asid,
                    va,
                    gpa0,
                    ProtFlags::READ.union(ProtFlags::WRITE),
                    |_, _, _, _| {
                        Ok(MmuProgress {
                            done: 1,
                            status: HvStatus::Ok.as_u32(),
                            resume_vaddr: 0,
                        })
                    },
                )
                .unwrap();
            assert_eq!(p.done, 1);

            let payload: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(53) ^ 0x71);
            us.copy_to_user(asid, va + 17, &payload).unwrap();

            let mut readback = [0u8; 64];
            us.copy_from_user(asid, va + 17, &mut readback).unwrap();
            assert_eq!(readback, payload);

            // Downgrade to read-only via protect.
            let pp = us
                .protect_with(asid, va, gpa0, ProtFlags::READ, |_, _, cnt| {
                    assert_eq!(cnt, 1);
                    Ok(MmuProgress {
                        done: 1,
                        status: HvStatus::Ok.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            assert_eq!(pp.done, 1);

            readback.fill(0);
            us.copy_from_user(asid, va + 17, &mut readback).unwrap();
            assert_eq!(readback, payload);

            // Writes to RO page must fault without modifying backing memory.
            assert_eq!(
                us.copy_to_user(asid, va + 17, &[0xFF; 8]),
                Err(FrameError::Fault)
            );
            readback.fill(0);
            us.copy_from_user(asid, va + 17, &mut readback).unwrap();
            assert_eq!(readback, payload);

            // Rejected protect (unmapped VA / mismatched GPA) leaves shadow unchanged.
            let rej_unmapped = us
                .protect_with(asid, va + PAGE_SIZE, gpa1, ProtFlags::READ, |_, _, _| {
                    Ok(MmuProgress {
                        done: 0,
                        status: HvStatus::Einval.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            assert_eq!(rej_unmapped.status_code(), Ok(HvStatus::Einval));
            assert_eq!(
                us.copy_from_user(asid, va + PAGE_SIZE, &mut readback[..4]),
                Err(FrameError::Fault)
            );

            let rej_mismatch = us
                .protect_with(asid, va, gpa1, ProtFlags::READ, |_, _, _| {
                    Ok(MmuProgress {
                        done: 0,
                        status: HvStatus::Einval.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            assert_eq!(rej_mismatch.status_code(), Ok(HvStatus::Einval));
            us.copy_from_user(asid, va + 17, &mut readback).unwrap();
            assert_eq!(readback, payload);

            // Unmap removes translation so subsequent copy faults.
            let up = us
                .unmap_with(asid, va, PAGE_SIZE, |_, cur, len| {
                    Ok(MmuProgress {
                        done: 0,
                        status: HvStatus::Ok.as_u32(),
                        resume_vaddr: cur + len,
                    })
                })
                .unwrap();
            assert_eq!(up.resume_vaddr, va + PAGE_SIZE);
            assert_eq!(
                us.copy_from_user(asid, va + 17, &mut readback),
                Err(FrameError::Fault)
            );
        });
    }

    #[test]
    fn copy_cross_page_boundary_and_atomic_partial_fault() {
        with_test_userspace(|us, _staging, _backing| {
            let asid = 2;
            let va0 = 0x5000_0000;
            let va1 = va0 + PAGE_SIZE;
            let gpa0 = TEST_UNTYPED_GPA;
            let gpa1 = TEST_UNTYPED_GPA + PAGE_SIZE;
            let rw = ProtFlags::READ.union(ProtFlags::WRITE);

            let ok_map = |_, _, _, _| {
                Ok(MmuProgress {
                    done: 1,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                })
            };

            // Map page 0 RW; leave page 1 unmapped.
            us.map_untyped_with(asid, va0, gpa0, rw, ok_map).unwrap();
            let init = [0x12u8; 32];
            us.copy_to_user(asid, va0 + PAGE_SIZE - 16, &init[..16])
                .unwrap();

            // Cross-page write into unmapped page 1 faults without altering page 0.
            assert_eq!(
                us.copy_to_user(asid, va0 + PAGE_SIZE - 16, &[0xEE; 32]),
                Err(FrameError::Fault)
            );
            let mut verify0 = [0u8; 16];
            us.read_untyped(gpa0 + PAGE_SIZE - 16, &mut verify0)
                .unwrap();
            assert_eq!(verify0, [0x12u8; 16]);

            // Cross-page read faults without altering dst sentinel.
            let mut dst = [0xAAu8; 32];
            assert_eq!(
                us.copy_from_user(asid, va0 + PAGE_SIZE - 16, &mut dst),
                Err(FrameError::Fault)
            );
            assert_eq!(dst, [0xAAu8; 32]);

            // ASID isolation: another ASID cannot read asid=2's mapping.
            assert_eq!(
                us.copy_from_user(3, va0 + PAGE_SIZE - 16, &mut verify0),
                Err(FrameError::Fault)
            );

            // Map page 1 RO: cross-page read succeeds, cross-page write faults atomically.
            us.map_untyped_with(asid, va1, gpa1, ProtFlags::READ, ok_map)
                .unwrap();
            us.write_untyped(gpa1, &[0x34u8; 16]).unwrap();
            us.copy_from_user(asid, va0 + PAGE_SIZE - 16, &mut dst)
                .unwrap();
            assert_eq!(&dst[..16], &[0x12u8; 16]);
            assert_eq!(&dst[16..], &[0x34u8; 16]);
            assert_eq!(
                us.copy_to_user(asid, va0 + PAGE_SIZE - 16, &[0xFF; 32]),
                Err(FrameError::Fault)
            );
            us.read_untyped(gpa0 + PAGE_SIZE - 16, &mut verify0)
                .unwrap();
            assert_eq!(verify0, [0x12u8; 16]);

            // Upgrade page 1 to RW: cross-page write succeeds across both backing pages.
            us.protect_with(asid, va1, gpa1, rw, |_, _, _| {
                Ok(MmuProgress {
                    done: 1,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                })
            })
            .unwrap();
            let cross: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
            us.copy_to_user(asid, va0 + PAGE_SIZE - 16, &cross).unwrap();
            let mut back = [0u8; 32];
            us.copy_from_user(asid, va0 + PAGE_SIZE - 16, &mut back)
                .unwrap();
            assert_eq!(back, cross);

            // Exec-only page (no ProtFlags::READ) faults on copy_from_user.
            let va2 = va1 + PAGE_SIZE;
            us.map_untyped_with(
                asid,
                va2,
                TEST_UNTYPED_GPA + 2 * PAGE_SIZE,
                ProtFlags::EXEC,
                ok_map,
            )
            .unwrap();
            assert_eq!(
                us.copy_from_user(asid, va2, &mut verify0),
                Err(FrameError::Fault)
            );
        });
    }

    #[test]
    fn shadow_map_updates_only_committed_prefixes_and_handles_overflow() {
        with_test_userspace(|us, _staging, _backing| {
            let asid = 1;
            let va = 0x6000_0000;
            let gpa0 = TEST_UNTYPED_GPA;
            let gpa1 = TEST_UNTYPED_GPA + PAGE_SIZE;
            let rw = ProtFlags::READ.union(ProtFlags::WRITE);
            let mut buf = [0u8; 4];

            // Failed map_untyped (done=0 Enomem or transport Eio) must not track the page.
            let _ = us
                .map_untyped_with(asid, va, gpa0, rw, |_, _, _, _| {
                    Ok(MmuProgress {
                        done: 0,
                        status: HvStatus::Enomem.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            assert_eq!(
                us.copy_from_user(asid, va, &mut buf),
                Err(FrameError::Fault)
            );
            assert_eq!(
                us.map_untyped_with(asid, va, gpa0, rw, |_, _, _, _| Err(HvStatus::Eio)),
                Err(FrameError::Hypercall(HvStatus::Eio))
            );
            assert_eq!(
                us.copy_from_user(asid, va, &mut buf),
                Err(FrameError::Fault)
            );

            // Mid-batch local Einval at index 2 commits only [0, 2).
            let ops_bad = [
                MmuOp::map(va, gpa0, rw),
                MmuOp::map(va + PAGE_SIZE, gpa1, rw),
                MmuOp::map(USER_VA_LIMIT, gpa0, rw),
                MmuOp::map(va + 3 * PAGE_SIZE, gpa0, rw),
            ];
            let p = us
                .map_batch_with(asid, &ops_bad, |_, _, cnt| {
                    assert_eq!(cnt, 2);
                    Ok(MmuProgress {
                        done: 2,
                        status: HvStatus::Ok.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            assert_eq!(p.done, 2);
            assert_eq!(p.status_code(), Ok(HvStatus::Einval));
            us.copy_to_user(asid, va, &[1, 2, 3, 4]).unwrap();
            us.copy_to_user(asid, va + PAGE_SIZE, &[5, 6, 7, 8])
                .unwrap();
            assert_eq!(
                us.copy_from_user(asid, va + 2 * PAGE_SIZE, &mut buf),
                Err(FrameError::Fault)
            );
            assert_eq!(
                us.copy_from_user(asid, va + 3 * PAGE_SIZE, &mut buf),
                Err(FrameError::Fault)
            );

            // Mid-batch hypervisor Enomem at done=1 commits only index 0.
            let ops_oom = [
                MmuOp::map(va + 4 * PAGE_SIZE, gpa0, rw),
                MmuOp::map(va + 5 * PAGE_SIZE, gpa1, rw),
            ];
            let p = us
                .map_batch_with(asid, &ops_oom, |_, _, _| {
                    Ok(MmuProgress {
                        done: 1,
                        status: HvStatus::Enomem.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            assert_eq!(p.done, 1);
            assert_eq!(p.status_code(), Ok(HvStatus::Enomem));
            us.copy_from_user(asid, va + 4 * PAGE_SIZE, &mut buf)
                .unwrap();
            assert_eq!(buf, [1, 2, 3, 4]);
            assert_eq!(
                us.copy_from_user(asid, va + 5 * PAGE_SIZE, &mut buf),
                Err(FrameError::Fault)
            );

            // Batch Protect + Unmap updates shadow accordingly.
            let ops_mixed = [
                MmuOp::protect(va, gpa0, ProtFlags::READ),
                MmuOp::unmap(va + PAGE_SIZE),
            ];
            let p = us
                .map_batch_with(asid, &ops_mixed, |_, _, cnt| {
                    Ok(MmuProgress {
                        done: u32::from(cnt),
                        status: HvStatus::Ok.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            assert_eq!(p.done, 2);
            assert_eq!(us.copy_to_user(asid, va, &[9; 4]), Err(FrameError::Fault));
            assert_eq!(
                us.copy_from_user(asid, va + PAGE_SIZE, &mut buf),
                Err(FrameError::Fault)
            );

            // Transport error on map_batch leaves shadow unchanged.
            assert_eq!(
                us.map_batch_with(asid, &[MmuOp::unmap(va)], |_, _, _| Err(HvStatus::Eio)),
                Err(FrameError::Hypercall(HvStatus::Eio))
            );
            us.copy_from_user(asid, va, &mut buf).unwrap();
            assert_eq!(buf, [1, 2, 3, 4]);

            // `Ok` with non-advancing `resume_vaddr == vaddr` fails without removing shadow.
            assert_eq!(
                us.unmap_with(asid, va, 5 * PAGE_SIZE, |_, cur, _| Ok(MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: cur,
                })),
                Err(FrameError::InvalidState)
            );
            us.copy_from_user(asid, va, &mut buf).unwrap();
            assert_eq!(buf, [1, 2, 3, 4]);

            // Partial unmap removes only [vaddr, resume_vaddr); pre-scan Einval removes nothing.
            let _ = us
                .unmap_with(asid, va, 5 * PAGE_SIZE, |_, _, _| {
                    Ok(MmuProgress {
                        done: 0,
                        status: HvStatus::Einval.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            us.copy_from_user(asid, va, &mut buf).unwrap();
            let _ = us
                .unmap_with(asid, va, 5 * PAGE_SIZE, |_, cur, _| {
                    Ok(MmuProgress {
                        done: 0,
                        status: HvStatus::Ok.as_u32(),
                        resume_vaddr: cur + 2 * PAGE_SIZE,
                    })
                })
                .unwrap();
            assert_eq!(
                us.copy_from_user(asid, va, &mut buf),
                Err(FrameError::Fault)
            );
            us.copy_from_user(asid, va + 4 * PAGE_SIZE, &mut buf)
                .unwrap();

            // Overflow beyond USER_SHADOW_MAP_CAPACITY drops new entries conservatively,
            // keeps existing entries updatable, and frees slots on unmap.
            let base = 0x7000_0000;
            for i in 0..(USER_SHADOW_MAP_CAPACITY + 1) {
                let page_va = base + (i as u64) * PAGE_SIZE;
                us.map_untyped_with(asid, page_va, gpa0, rw, |_, _, _, _| {
                    Ok(MmuProgress {
                        done: 1,
                        status: HvStatus::Ok.as_u32(),
                        resume_vaddr: 0,
                    })
                })
                .unwrap();
            }
            let overflow_va = base + (USER_SHADOW_MAP_CAPACITY as u64) * PAGE_SIZE;
            assert_eq!(
                us.copy_from_user(asid, overflow_va, &mut buf),
                Err(FrameError::Fault)
            );
            // Existing tracked page still updates in place when full.
            us.protect_with(asid, base, gpa0, ProtFlags::READ, |_, _, _| {
                Ok(MmuProgress {
                    done: 1,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                })
            })
            .unwrap();
            assert_eq!(us.copy_to_user(asid, base, &[1; 4]), Err(FrameError::Fault));
            // Unmapping one tracked page frees a slot for the next mapping.
            us.unmap_with(asid, base, PAGE_SIZE, |_, cur, len| {
                Ok(MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: cur + len,
                })
            })
            .unwrap();
            us.map_untyped_with(asid, overflow_va, gpa0, rw, |_, _, _, _| {
                Ok(MmuProgress {
                    done: 1,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                })
            })
            .unwrap();
            us.copy_from_user(asid, overflow_va, &mut buf).unwrap();
        });
    }
}
