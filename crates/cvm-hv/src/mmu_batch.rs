//! `MmuUnmap` and `MmuBatch` hypercall handlers with the 64-unit work budget,
//! `MmuProgress` reporting, copy-before-validate staging, and single-`INVPCID`
//! invalidation (`HV13-mmu-unmap-batch`, design §3.2 & §3.3).
//!
//! This module is pure, `#![no_std]`, zero-heap, and forbids `unsafe` code.
//! It reuses `HV03` ([`PageTableRoot`]), `HV08` ([`AddressSpaceSet`]), and
//! `HV12` ([`validate_user_prot_bits`], [`TlbInvalidator`], [`InvpcidKind`],
//! [`InvpcidDescriptor`]).
//!
//! # Contract Notes (matching `hv-abi`, `frame-api`, `frame-mock`, and §3.2)
//!
//! - `MmuUnmap` returns `MmuProgress { done: 0, status, resume_vaddr }`, where
//!   `resume_vaddr` is the first unprocessed virtual address (`vaddr + len` when
//!   complete, or `0` on pre-scan `Einval`). `len == 0` succeeds as a no-op
//!   returning `resume_vaddr = vaddr` with zero `INVPCID`.
//! - `MmuBatch` returns `MmuProgress { done, status, resume_vaddr: 0 }`, where
//!   `done` is the length of the committed prefix `[0, done)`. `count == 0`
//!   succeeds as a no-op with zero DMA reads and zero `INVPCID`.
//! - Both calls issue **at most one** [`InvpcidKind::SingleContext`]
//!   invalidation for `asid` when at least one leaf PTE was modified/cleared
//!   (including when a call stops early after committing earlier changes), and
//!   zero otherwise. `SingleContext` invalidates both leaf TLB entries and
//!   paging-structure caches after intermediate `PT`/`PD`/`PDPT` frames are
//!   reclaimed back to the pool.

#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};

use hv_abi::{
    decode_mmu_op_flags, HvStatus, MmuOp, MmuOpKind, MmuProgress, KERNEL_ASID, MAX_USER_ASIDS,
    MMU_WORK_BUDGET, PAGE_SIZE, STATIC_DMA_ARENA_SIZE, USER_VA_LIMIT,
};

use crate::address_space::{AddressSpaceError, AddressSpaceSet};
use crate::mmu_map::{validate_user_prot_bits, InvpcidDescriptor, InvpcidKind, TlbInvalidator};
use crate::page_table::{
    is_valid_user_va_4k, FrameId, PageTableMemory, PageTableRoot, QuotaTrackedMem,
};
use crate::partition_map::PartitionKind;

const _: () = {
    assert!(size_of::<MmuOp>() == 24);
    assert!(align_of::<MmuOp>() == 8);
    assert!(MMU_WORK_BUDGET == 64);
    assert!((MMU_WORK_BUDGET as usize) * size_of::<MmuOp>() <= STATIC_DMA_ARENA_SIZE);
};

/// Decodes six little-endian `u32` words into an [`MmuOp`] matching
/// `ostd-hv`'s `AtomicU32` staging layout (`hv_abi::MmuOp`, 24 bytes).
#[must_use]
pub const fn decode_mmu_op_words(words: [u32; 6]) -> MmuOp {
    MmuOp {
        vaddr: (words[0] as u64) | ((words[1] as u64) << 32),
        gpa: (words[2] as u64) | ((words[3] as u64) << 32),
        flags: words[4],
        pad: words[5],
    }
}

/// Host-testable seam for single-pass copying of [`MmuOp`] entries out of an
/// agent partition's `[STATIC_DMA_ARENA]` into a private Ring-0 buffer.
///
/// Implementations reading live shared DMA memory on bare metal must perform
/// `AtomicU32` loads (matching `ostd-hv`'s `AtomicU32` staging writes) and
/// must never form `&[u8]` or `&[MmuOp]` references to shared memory.
pub trait DmaOpReader {
    /// Copies `dst.len()` little-endian [`MmuOp`] entries starting at byte
    /// offset `batch_dma_off` inside `[STATIC_DMA_ARENA]` into `dst` in a
    /// **single pass**.
    fn copy_mmu_ops(&mut self, batch_dma_off: u32, dst: &mut [MmuOp]) -> Result<(), HvStatus>;
}

/// [`PageTableMemory`] wrapper recording whether any entry was cleared to `0`.
///
/// Inside [`PageTableRoot::unmap_range_bounded`], `write_entry(_, _, 0)` runs
/// exclusively when clearing a present user leaf PTE and unlinking any
/// intermediate table emptied as a result. Therefore `cleared_any` is `true`
/// if and only if at least one present leaf mapping was removed.
struct ClearTrackingMem<'a, M: PageTableMemory> {
    inner: &'a mut M,
    cleared_any: bool,
}

impl<'a, M: PageTableMemory> ClearTrackingMem<'a, M> {
    fn new(inner: &'a mut M) -> Self {
        Self {
            inner,
            cleared_any: false,
        }
    }
}

impl<M: PageTableMemory> PageTableMemory for ClearTrackingMem<'_, M> {
    fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
        self.inner.alloc_zeroed_frame()
    }

    fn free_frame(&mut self, frame_hpa: FrameId) {
        self.inner.free_frame(frame_hpa);
    }

    fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
        self.inner.read_entry(table_hpa, index)
    }

    fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
        if entry == 0 {
            self.cleared_any = true;
        }
        self.inner.write_entry(table_hpa, index, entry);
    }

    fn live_count(&self, table_hpa: FrameId) -> u16 {
        self.inner.live_count(table_hpa)
    }

    fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
        self.inner.set_live_count(table_hpa, count);
    }
}

const fn map_address_space_err(err: AddressSpaceError) -> HvStatus {
    match err {
        AddressSpaceError::QuotaExhausted => HvStatus::Enomem,
        AddressSpaceError::PageTable(status) => status,
        AddressSpaceError::UnsupportedForPartition0 => HvStatus::Eperm,
        _ => HvStatus::Einval,
    }
}

pub(crate) const fn validate_batch_staging(
    batch_dma_off: u32,
    count: u16,
) -> Result<usize, HvStatus> {
    let count_usize = count as usize;
    if count_usize > MMU_WORK_BUDGET as usize {
        return Err(HvStatus::Einval);
    }
    let off = batch_dma_off as usize;
    if !off.is_multiple_of(align_of::<MmuOp>()) {
        return Err(HvStatus::Einval);
    }
    let Some(byte_len) = count_usize.checked_mul(size_of::<MmuOp>()) else {
        return Err(HvStatus::Einval);
    };
    let Some(end) = off.checked_add(byte_len) else {
        return Err(HvStatus::Einval);
    };
    if end > STATIC_DMA_ARENA_SIZE {
        return Err(HvStatus::Einval);
    }
    Ok(count_usize)
}

fn validate_agent_and_asid(
    space_set: &mut AddressSpaceSet,
    caller_partition_id: u16,
    asid: u16,
) -> Result<&mut crate::address_space::PartitionAddressSpace, HvStatus> {
    if caller_partition_id == 0 {
        return Err(HvStatus::Eperm);
    }
    let space = space_set
        .get_mut(caller_partition_id)
        .ok_or(HvStatus::Einval)?;
    if space.kind() != PartitionKind::Agent {
        return Err(HvStatus::Eperm);
    }
    if asid == KERNEL_ASID || asid > MAX_USER_ASIDS {
        return Err(HvStatus::Einval);
    }
    Ok(space)
}

/// Handles `HvCall::MmuUnmap` for `caller_partition_id` (design §3.2 & §3.3).
///
/// Enforces:
/// - Partition 0 (`caller_partition_id == 0` or [`PartitionKind::Partition0`])
///   is rejected with [`HvStatus::Eperm`].
/// - Uninitialized `caller_partition_id`, `asid == 0`, `asid > MAX_USER_ASIDS`,
///   misaligned `vaddr` or `len`, overflow, and `vaddr + len > USER_VA_LIMIT`
///   are rejected with [`HvStatus::Einval`] and zero `INVPCID`.
/// - `len == 0` returns `Ok(MmuProgress { done: 0, status: Ok, resume_vaddr: vaddr })`
///   with zero `INVPCID` (matching `HV03`, `frame-mock`, and `ostd-hv`).
/// - Spends at most [`MMU_WORK_BUDGET`] (64) work units via
///   [`PageTableRoot::unmap_range_bounded`], reclaiming empty intermediate
///   `PT`/`PD`/`PDPT` frames in O(1) back to the partition's `HV08` quota.
/// - Returns `MmuProgress { done: 0, status, resume_vaddr }` where
///   `resume_vaddr` is the first unprocessed virtual address (`vaddr + len` when
///   complete).
/// - If `asid` has no allocated root yet, returns `resume_vaddr = vaddr + len`
///   without allocating a root and with zero `INVPCID`.
/// - Issues **exactly one** [`InvpcidKind::SingleContext`] invalidation for
///   `asid` when at least one mapped leaf was cleared (including before
///   returning a mid-scan `Einval` if earlier leaves were removed), and zero
///   otherwise.
#[allow(clippy::too_many_arguments)]
pub fn mmu_unmap<M: PageTableMemory, T: TlbInvalidator>(
    space_set: &mut AddressSpaceSet,
    mem: &mut M,
    invalidator: &mut T,
    caller_partition_id: u16,
    asid: u16,
    vaddr: u64,
    len: u64,
) -> Result<MmuProgress, HvStatus> {
    let space = validate_agent_and_asid(space_set, caller_partition_id, asid)?;

    if !is_valid_user_va_4k(vaddr) || (len & (PAGE_SIZE - 1)) != 0 {
        return Err(HvStatus::Einval);
    }
    let end_vaddr = vaddr.checked_add(len).ok_or(HvStatus::Einval)?;
    if end_vaddr > USER_VA_LIMIT {
        return Err(HvStatus::Einval);
    }
    if len == 0 {
        return Ok(MmuProgress {
            done: 0,
            status: HvStatus::Ok.as_u32(),
            resume_vaddr: vaddr,
        });
    }

    let Some(root) = space.user_root(asid) else {
        return Ok(MmuProgress {
            done: 0,
            status: HvStatus::Ok.as_u32(),
            resume_vaddr: end_vaddr,
        });
    };

    let (progress, cleared_any) = {
        let mut tracking = ClearTrackingMem::new(mem);
        let progress = {
            let mut tracked = QuotaTrackedMem::new(&mut tracking, space.quota_mut());
            PageTableRoot::unmap_range_bounded(
                &mut tracked,
                root.root_hpa,
                vaddr,
                len,
                MMU_WORK_BUDGET,
            )
        };
        (progress, tracking.cleared_any)
    };

    if cleared_any {
        invalidator.invpcid(
            InvpcidKind::SingleContext,
            InvpcidDescriptor::for_context(asid),
        );
    }

    Ok(progress)
}

/// Calls [`mmu_unmap`] and formats pre-scan rejections into the §3.2
/// [`MmuProgress`] return record (`done = 0, resume_vaddr = 0`).
#[allow(clippy::too_many_arguments)]
pub fn mmu_unmap_progress<M: PageTableMemory, T: TlbInvalidator>(
    space_set: &mut AddressSpaceSet,
    mem: &mut M,
    invalidator: &mut T,
    caller_partition_id: u16,
    asid: u16,
    vaddr: u64,
    len: u64,
) -> MmuProgress {
    match mmu_unmap(
        space_set,
        mem,
        invalidator,
        caller_partition_id,
        asid,
        vaddr,
        len,
    ) {
        Ok(progress) => progress,
        Err(status) => MmuProgress {
            done: 0,
            status: status.as_u32(),
            resume_vaddr: 0,
        },
    }
}

/// Handles `HvCall::MmuBatch` for `caller_partition_id` (design §3.2 & §3.3).
///
/// Enforces:
/// - Partition 0 (`caller_partition_id == 0` or [`PartitionKind::Partition0`])
///   is rejected with [`HvStatus::Eperm`].
/// - Uninitialized `caller_partition_id`, `asid == 0`, `asid > MAX_USER_ASIDS`,
///   `count > MMU_WORK_BUDGET` (64), unaligned `batch_dma_off`, and ranges
///   overflowing or exiting `[0, STATIC_DMA_ARENA_SIZE)` are rejected with
///   [`HvStatus::Einval`] before any DMA read or `INVPCID`.
/// - `count == 0` succeeds immediately as a no-op returning
///   `MmuProgress { done: 0, status: Ok, resume_vaddr: 0 }` with zero DMA reads
///   and zero `INVPCID` (matching `frame-api`, `frame-mock`, and `ostd-hv`).
/// - **Copy-before-validate:** copies all `count` [`MmuOp`] entries into a
///   private Ring-0 stack buffer (`[MmuOp; 64]`) via `dma_reader` before
///   validating or executing any entry, preventing double-fetch TOCTOU races
///   against concurrent Partition 0 writes to `[STATIC_DMA_ARENA]`.
/// - Executes `ops[0..count]` strictly in order (`Map`, `Unmap`, `Protect`),
///   stopping immediately on the first failing op and returning
///   `Ok(MmuProgress { done: succeeded_prefix_len, status: err, resume_vaddr: 0 })`
///   with ops `[0..done]` committed and the failing and later ops untouched.
/// - `Map` and `Protect` enforce [`validate_user_prot_bits`] (no unknown bits,
///   no `ProtFlags::NONE`, no `W+X`), `[USER_AND_CACHE_UNTYPED]` confinement,
///   and `U/S = 1`. `Protect` additionally requires the existing 4 KiB leaf's
///   physical address to match `op.gpa` (matching `frame-api`/`frame-mock`).
/// - `Unmap` treats already-unmapped holes as clean no-ops and reclaims empty
///   intermediate `PT`/`PD`/`PDPT` frames in O(1).
/// - On `Enomem` or any error, partial intermediate allocations for the failing
///   op (and any lazily created user-ASID `PML4` root if no prior op committed)
///   are rolled back cleanly with zero leaked frames.
/// - Issues **exactly one** [`InvpcidKind::SingleContext`] invalidation for
///   `asid` when at least one leaf PTE changed (even when stopped early by a
///   mid-batch error), and zero otherwise.
#[allow(clippy::too_many_arguments)]
pub fn mmu_batch<M: PageTableMemory, D: DmaOpReader, T: TlbInvalidator>(
    space_set: &mut AddressSpaceSet,
    mem: &mut M,
    dma_reader: &mut D,
    invalidator: &mut T,
    caller_partition_id: u16,
    asid: u16,
    batch_dma_off: u32,
    count: u16,
) -> Result<MmuProgress, HvStatus> {
    let space = validate_agent_and_asid(space_set, caller_partition_id, asid)?;
    let count_usize = validate_batch_staging(batch_dma_off, count)?;

    if count_usize == 0 {
        return Ok(MmuProgress {
            done: 0,
            status: HvStatus::Ok.as_u32(),
            resume_vaddr: 0,
        });
    }

    // Copy-before-validate: snapshot all ops into private Ring-0 stack storage
    // once before validating or executing any entry. `dma_reader` is never
    // accessed again after this call.
    let mut staged = [MmuOp::unmap(0); MMU_WORK_BUDGET as usize];
    let ops = &mut staged[..count_usize];
    dma_reader.copy_mmu_ops(batch_dma_off, ops)?;

    let mut done: u32 = 0;
    let mut needs_invpcid = false;
    let mut stop_status = HvStatus::Ok;

    for op in ops.iter() {
        if let Err(err) = op.validate() {
            stop_status = err;
            break;
        }
        let (kind, prot) = match decode_mmu_op_flags(op.flags) {
            Ok(decoded) => decoded,
            Err(err) => {
                stop_status = err;
                break;
            }
        };

        let op_res = match kind {
            MmuOpKind::Map => execute_batch_map(space, mem, asid, op.vaddr, op.gpa, prot.bits()),
            MmuOpKind::Unmap => execute_batch_unmap(space, mem, asid, op.vaddr),
            MmuOpKind::Protect => {
                execute_batch_protect(space, mem, asid, op.vaddr, op.gpa, prot.bits())
            }
        };

        match op_res {
            Ok(changed) => {
                needs_invpcid |= changed;
                done += 1;
            }
            Err(err) => {
                stop_status = err;
                break;
            }
        }
    }

    if needs_invpcid {
        invalidator.invpcid(
            InvpcidKind::SingleContext,
            InvpcidDescriptor::for_context(asid),
        );
    }

    Ok(MmuProgress {
        done,
        status: stop_status.as_u32(),
        resume_vaddr: 0,
    })
}

/// Calls [`mmu_batch`] and formats pre-call rejections into the §3.2
/// [`MmuProgress`] return record (`done = 0, resume_vaddr = 0`).
#[allow(clippy::too_many_arguments)]
pub fn mmu_batch_progress<M: PageTableMemory, D: DmaOpReader, T: TlbInvalidator>(
    space_set: &mut AddressSpaceSet,
    mem: &mut M,
    dma_reader: &mut D,
    invalidator: &mut T,
    caller_partition_id: u16,
    asid: u16,
    batch_dma_off: u32,
    count: u16,
) -> MmuProgress {
    match mmu_batch(
        space_set,
        mem,
        dma_reader,
        invalidator,
        caller_partition_id,
        asid,
        batch_dma_off,
        count,
    ) {
        Ok(progress) => progress,
        Err(status) => MmuProgress {
            done: 0,
            status: status.as_u32(),
            resume_vaddr: 0,
        },
    }
}

fn execute_batch_map<M: PageTableMemory>(
    space: &mut crate::address_space::PartitionAddressSpace,
    mem: &mut M,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
) -> Result<bool, HvStatus> {
    let hpa = space.user_untyped_gpa_to_hpa(gpa).ok_or(HvStatus::Einval)?;
    let prot = validate_user_prot_bits(prot_bits)?;

    let (root_hpa, created_asid) = match space.user_root(asid) {
        Some(root) => (root.root_hpa, false),
        None => {
            let root = space
                .create_user_asid(mem, asid)
                .map_err(map_address_space_err)?;
            (root.root_hpa, true)
        }
    };

    let map_res = {
        let mut tracked = QuotaTrackedMem::new(mem, space.quota_mut());
        PageTableRoot::map_4k(&mut tracked, root_hpa, vaddr, hpa, prot)
    };

    match map_res {
        Ok(changed) => Ok(changed),
        Err(status) => {
            if created_asid {
                let _ = space.destroy_user_asid(mem, asid);
            }
            Err(status)
        }
    }
}

fn execute_batch_unmap<M: PageTableMemory>(
    space: &mut crate::address_space::PartitionAddressSpace,
    mem: &mut M,
    asid: u16,
    vaddr: u64,
) -> Result<bool, HvStatus> {
    let Some(root) = space.user_root(asid) else {
        return Ok(false);
    };
    let mut tracked = QuotaTrackedMem::new(mem, space.quota_mut());
    PageTableRoot::unmap_4k(&mut tracked, root.root_hpa, vaddr)
}

fn execute_batch_protect<M: PageTableMemory>(
    space: &mut crate::address_space::PartitionAddressSpace,
    mem: &mut M,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
) -> Result<bool, HvStatus> {
    let expected_hpa = space.user_untyped_gpa_to_hpa(gpa).ok_or(HvStatus::Einval)?;
    let prot = validate_user_prot_bits(prot_bits)?;
    let root = space.user_root(asid).ok_or(HvStatus::Einval)?;

    // Require an already-present 4 KiB user leaf mapped to `expected_hpa`
    // (matching `frame-api` / `frame-mock` `MmuOp::Protect` semantics).
    let (actual_hpa, _flags) =
        PageTableRoot::translate(mem, root.root_hpa, vaddr).ok_or(HvStatus::Einval)?;
    if actual_hpa != expected_hpa {
        return Err(HvStatus::Einval);
    }

    let mut tracked = QuotaTrackedMem::new(mem, space.quota_mut());
    PageTableRoot::protect_4k(&mut tracked, root.root_hpa, vaddr, prot)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::BTreeMap;
    use std::vec::Vec;

    use hv_abi::{ProtFlags, LARGE_PAGE_SIZE, MMU_BATCH_STAGING};

    use crate::address_space::split_code_data_prot;
    use crate::address_space::P0ProtLayout;
    use crate::entry_area::{build_entry_area_pdpt, EntryAreaFrames};
    use crate::mmu_map::mmu_map;
    use crate::page_table::{
        pd_index, pdpt_index, pml4_index, pt_index, ENTRIES_PER_TABLE, PTE_HUGE, PTE_NX,
        PTE_PRESENT, PTE_USER, PTE_WRITABLE,
    };
    use crate::partition_map::{
        HpaRange, PartitionSlice, PtFramePool, StaticPartitionMap, AGENT_DMA_ARENA_SIZE,
        AGENT_FIXED_KERNEL_MEM, MAX_PARTITIONS,
    };

    use super::*;

    const BASE_HPA: u64 = 0x2000_0000;
    const HV_RESERVED_SIZE: u64 = 8 * 1024 * 1024;
    const SWIOTLB_SIZE: u64 = 8 * 1024 * 1024;
    const PT_POOL_SIZE: u64 = 16 * 1024 * 1024;
    const P0_RAM_SIZE: u64 = 16 * 1024 * 1024;
    const AGENT_RAM_SIZE: u64 = 48 * 1024 * 1024;
    const AGENT_KERNEL_TYPED: u64 = AGENT_FIXED_KERNEL_MEM;
    const AGENT_DMA_OFFSET: u64 = AGENT_KERNEL_TYPED;
    const AGENT_UNTYPED_BASE: u64 = AGENT_DMA_OFFSET + AGENT_DMA_ARENA_SIZE;
    const TEST_QUOTA: usize = 64;
    const STAGING_OFF: u32 = MMU_BATCH_STAGING.offset as u32;

    struct TestPtMem {
        frames: BTreeMap<FrameId, [u64; ENTRIES_PER_TABLE]>,
        live_counts: BTreeMap<FrameId, u16>,
        next_hpa: FrameId,
        pool_limit: usize,
    }

    impl TestPtMem {
        fn new(base_hpa: FrameId, pool_limit: usize) -> Self {
            Self {
                frames: BTreeMap::new(),
                live_counts: BTreeMap::new(),
                next_hpa: base_hpa,
                pool_limit,
            }
        }

        fn live_frames(&self) -> usize {
            self.frames.len()
        }
    }

    impl PageTableMemory for TestPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            if self.frames.len() >= self.pool_limit {
                return Err(HvStatus::Enomem);
            }
            let hpa = self.next_hpa;
            self.next_hpa += PAGE_SIZE;
            self.frames.insert(hpa, [0u64; ENTRIES_PER_TABLE]);
            self.live_counts.insert(hpa, 0);
            Ok(hpa)
        }

        fn free_frame(&mut self, frame_hpa: FrameId) {
            assert!(
                self.frames.remove(&frame_hpa).is_some(),
                "double free of frame {frame_hpa:#x}"
            );
            self.live_counts.remove(&frame_hpa);
        }

        fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
            self.frames
                .get(&table_hpa)
                .unwrap_or_else(|| panic!("read_entry on unknown table {table_hpa:#x}"))[index]
        }

        fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
            self.frames
                .get_mut(&table_hpa)
                .unwrap_or_else(|| panic!("write_entry on unknown table {table_hpa:#x}"))[index] =
                entry;
        }

        fn live_count(&self, table_hpa: FrameId) -> u16 {
            *self
                .live_counts
                .get(&table_hpa)
                .unwrap_or_else(|| panic!("live_count on unknown table {table_hpa:#x}"))
        }

        fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
            *self
                .live_counts
                .get_mut(&table_hpa)
                .unwrap_or_else(|| panic!("set_live_count on unknown table {table_hpa:#x}")) =
                count;
        }
    }

    #[derive(Default)]
    struct RecordingInvpcid {
        calls: Vec<(InvpcidKind, InvpcidDescriptor)>,
    }

    impl RecordingInvpcid {
        fn count(&self) -> usize {
            self.calls.len()
        }

        fn take(&mut self) -> Vec<(InvpcidKind, InvpcidDescriptor)> {
            core::mem::take(&mut self.calls)
        }
    }

    impl TlbInvalidator for RecordingInvpcid {
        fn invpcid(&mut self, kind: InvpcidKind, desc: InvpcidDescriptor) {
            assert_eq!(desc.validate(kind), Ok(()), "invalid INVPCID descriptor");
            self.calls.push((kind, desc));
        }
    }

    struct MockDmaReader {
        bytes: Vec<u8>,
        read_calls: usize,
        mutate_after_first_read: Option<Vec<MmuOp>>,
    }

    impl MockDmaReader {
        fn with_ops(offset: usize, ops: &[MmuOp]) -> Self {
            let mut bytes = std::vec![0u8; STATIC_DMA_ARENA_SIZE];
            Self::encode_into(&mut bytes, offset, ops);
            Self {
                bytes,
                read_calls: 0,
                mutate_after_first_read: None,
            }
        }

        fn encode_into(bytes: &mut [u8], offset: usize, ops: &[MmuOp]) {
            for (i, op) in ops.iter().enumerate() {
                let base = offset + i * size_of::<MmuOp>();
                let words = [
                    op.vaddr as u32,
                    (op.vaddr >> 32) as u32,
                    op.gpa as u32,
                    (op.gpa >> 32) as u32,
                    op.flags,
                    op.pad,
                ];
                for (w, word) in words.into_iter().enumerate() {
                    bytes[base + w * 4..base + (w + 1) * 4].copy_from_slice(&word.to_le_bytes());
                }
            }
        }
    }

    impl DmaOpReader for MockDmaReader {
        fn copy_mmu_ops(&mut self, batch_dma_off: u32, dst: &mut [MmuOp]) -> Result<(), HvStatus> {
            self.read_calls += 1;
            let off = batch_dma_off as usize;
            let byte_len = dst
                .len()
                .checked_mul(size_of::<MmuOp>())
                .ok_or(HvStatus::Einval)?;
            let end = off.checked_add(byte_len).ok_or(HvStatus::Einval)?;
            if end > self.bytes.len() {
                return Err(HvStatus::Einval);
            }
            for (i, slot) in dst.iter_mut().enumerate() {
                let base = off + i * size_of::<MmuOp>();
                let mut words = [0u32; 6];
                for (w, word_slot) in words.iter_mut().enumerate() {
                    let mut raw = [0u8; 4];
                    raw.copy_from_slice(&self.bytes[base + w * 4..base + (w + 1) * 4]);
                    *word_slot = u32::from_le_bytes(raw);
                }
                *slot = decode_mmu_op_words(words);
            }
            if let Some(replacement) = self.mutate_after_first_read.take() {
                Self::encode_into(&mut self.bytes, off, &replacement);
            }
            Ok(())
        }
    }

    struct FailingDmaReader;

    impl DmaOpReader for FailingDmaReader {
        fn copy_mmu_ops(
            &mut self,
            _batch_dma_off: u32,
            _dst: &mut [MmuOp],
        ) -> Result<(), HvStatus> {
            Err(HvStatus::Efault)
        }
    }

    fn make_entry_area_pdpt(mem: &mut TestPtMem, seed: u64) -> FrameId {
        let mut cursor = 0x0040_0000 + seed * 0x0010_0000;
        let mut next = || {
            let f = cursor;
            cursor += PAGE_SIZE;
            f
        };
        let frames = EntryAreaFrames {
            trampoline_hpa: next(),
            gdt_tss_hpa: next(),
            idt_hpa: next(),
            meta_hpa: next(),
            syscall_stack_hpas: [next(), next(), next(), next()],
            ist_nmi_stack_hpas: [next(), next(), next(), next()],
            ist_db_stack_hpas: [next(), next(), next(), next()],
            ist_df_stack_hpas: [next(), next(), next(), next()],
            ist_mc_stack_hpas: [next(), next(), next(), next()],
            ist_vc_ve_stack_hpas: [next(), next(), next(), next()],
        };
        build_entry_area_pdpt(mem, &frames).expect("build entry area pdpt")
    }

    fn make_test_map(agent_quota: u32) -> StaticPartitionMap {
        let hv_reserved = HpaRange::new(BASE_HPA, HV_RESERVED_SIZE);
        let swiotlb = HpaRange::new(hv_reserved.end().unwrap(), SWIOTLB_SIZE);
        let pt_pool = PtFramePool::new(HpaRange::new(swiotlb.end().unwrap(), PT_POOL_SIZE));
        let p0_base = pt_pool.hpa.end().unwrap();
        let a1_base = p0_base + P0_RAM_SIZE;

        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(p0_base, P0_RAM_SIZE),
            dma_offset: 0,
            kernel_typed_len: 0,
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: TEST_QUOTA as u32,
        });
        partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(a1_base, AGENT_RAM_SIZE),
            dma_offset: AGENT_DMA_OFFSET,
            kernel_typed_len: AGENT_KERNEL_TYPED,
            core_id: 1,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: agent_quota,
        });

        let mut p0_worker_cores = [0u16; 8];
        p0_worker_cores[0] = 0;

        let map = StaticPartitionMap {
            hv_reserved,
            swiotlb,
            pt_pool,
            total_cores: 4,
            p0_worker_count: 1,
            p0_worker_cores,
            partition_count: 2,
            partitions,
        };
        map.validate().expect("test map must be valid");
        map
    }

    fn setup(
        agent_quota: u32,
    ) -> (
        StaticPartitionMap,
        TestPtMem,
        AddressSpaceSet,
        RecordingInvpcid,
    ) {
        let map = make_test_map(agent_quota);
        let mut mem = TestPtMem::new(map.pt_pool.hpa.base, 2048);
        let p0_pdpt = make_entry_area_pdpt(&mut mem, 0);
        let a1_pdpt = make_entry_area_pdpt(&mut mem, 1);

        let mut set = AddressSpaceSet::new();
        set.init_partition0(&mut mem, &map, &[p0_pdpt], P0ProtLayout::data_only())
            .expect("init p0");
        set.init_agent(&mut mem, &map, 1, a1_pdpt, |gpa| {
            split_code_data_prot(gpa, 4 * 1024 * 1024)
        })
        .expect("init agent 1");

        (map, mem, set, RecordingInvpcid::default())
    }

    fn map_pages(
        set: &mut AddressSpaceSet,
        mem: &mut TestPtMem,
        invl: &mut RecordingInvpcid,
        asid: u16,
        base_va: u64,
        count: u64,
    ) {
        for i in 0..count {
            mmu_map(
                set,
                mem,
                invl,
                1,
                asid,
                base_va + i * PAGE_SIZE,
                AGENT_UNTYPED_BASE + (i % 64) * PAGE_SIZE,
                ProtFlags::READ.union(ProtFlags::WRITE).bits(),
            )
            .expect("seed map");
        }
        invl.take();
    }

    #[test]
    fn decode_mmu_op_words_round_trips_all_fields() {
        let op = MmuOp::map(
            0x0000_7FFF_1234_5000,
            0x0000_0001_2345_6000,
            ProtFlags::READ,
        );
        let words = [
            op.vaddr as u32,
            (op.vaddr >> 32) as u32,
            op.gpa as u32,
            (op.gpa >> 32) as u32,
            op.flags,
            op.pad,
        ];
        assert_eq!(decode_mmu_op_words(words), op);
    }

    #[test]
    fn unmap_single_multi_and_reclaims_intermediate_tables() {
        let (map, mut mem, mut set, mut invl) = setup(TEST_QUOTA as u32);
        let va = 0x4000_0000u64;

        let baseline_used = set.get(1).unwrap().quota().used_frames();
        let baseline_frames = mem.live_frames();

        map_pages(&mut set, &mut mem, &mut invl, 1, va, 1);
        let root = set.get(1).unwrap().user_root(1).unwrap().root_hpa;
        // Fresh ASID holds PML4 + PDPT + PD + PT = 4 frames.
        assert_eq!(set.get(1).unwrap().quota().used_frames(), baseline_used + 4);

        let p =
            mmu_unmap(&mut set, &mut mem, &mut invl, 1, 1, va, PAGE_SIZE).expect("single unmap");
        assert_eq!(
            p,
            MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: va + PAGE_SIZE,
            }
        );
        assert_eq!(
            invl.take(),
            std::vec![(
                InvpcidKind::SingleContext,
                InvpcidDescriptor::for_context(1),
            )]
        );
        assert_eq!(PageTableRoot::translate(&mem, root, va), None);
        // PDPT + PD + PT reclaimed; only the empty user PML4 root remains.
        assert_eq!(set.get(1).unwrap().quota().used_frames(), baseline_used + 1);
        assert_eq!(mem.live_frames(), baseline_frames + 1);
        assert_eq!(mem.live_count(root), 1); // entry-area PML4[511]

        // Multi-page unmap with one INVPCID.
        map_pages(&mut set, &mut mem, &mut invl, 1, va, 8);
        assert_eq!(
            mmu_unmap(&mut set, &mut mem, &mut invl, 1, 1, va, 8 * PAGE_SIZE),
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: va + 8 * PAGE_SIZE,
            })
        );
        assert_eq!(
            invl.take(),
            std::vec![(
                InvpcidKind::SingleContext,
                InvpcidDescriptor::for_context(1),
            )]
        );
        for i in 0..8u64 {
            assert_eq!(
                PageTableRoot::translate(&mem, root, va + i * PAGE_SIZE),
                None
            );
        }
        assert_eq!(set.get(1).unwrap().quota().used_frames(), baseline_used + 1);
        assert_eq!(mem.live_frames(), baseline_frames + 1);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn unmap_over_64_pages_reports_partial_progress_and_resumes() {
        let (map, mut mem, mut set, mut invl) = setup(TEST_QUOTA as u32);
        let va = 0x4000_0000u64;
        let total_pages = 100u64;
        let end = va + total_pages * PAGE_SIZE;

        let baseline_used = set.get(1).unwrap().quota().used_frames();
        map_pages(&mut set, &mut mem, &mut invl, 2, va, total_pages);
        let root = set.get(1).unwrap().user_root(2).unwrap().root_hpa;

        // First call processes exactly 64 pages and issues exactly one SingleContext INVPCID.
        let p1 = mmu_unmap(
            &mut set,
            &mut mem,
            &mut invl,
            1,
            2,
            va,
            total_pages * PAGE_SIZE,
        )
        .expect("first unmap");
        assert_eq!(
            p1,
            MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: va + 64 * PAGE_SIZE,
            }
        );
        assert_eq!(
            invl.take(),
            std::vec![(
                InvpcidKind::SingleContext,
                InvpcidDescriptor::for_context(2),
            )]
        );
        assert_eq!(
            PageTableRoot::translate(&mem, root, va + 63 * PAGE_SIZE),
            None
        );
        assert!(PageTableRoot::translate(&mem, root, va + 64 * PAGE_SIZE).is_some());

        // Second call finishes remaining 36 pages, reclaims PT/PD/PDPT, issues one INVPCID.
        let p2 = mmu_unmap(
            &mut set,
            &mut mem,
            &mut invl,
            1,
            2,
            p1.resume_vaddr,
            end - p1.resume_vaddr,
        )
        .expect("resume unmap");
        assert_eq!(
            p2,
            MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: end,
            }
        );
        assert_eq!(
            invl.take(),
            std::vec![(
                InvpcidKind::SingleContext,
                InvpcidDescriptor::for_context(2),
            )]
        );
        assert_eq!(PageTableRoot::translate(&mem, root, end - PAGE_SIZE), None);
        assert_eq!(set.get(1).unwrap().quota().used_frames(), baseline_used + 1);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn unmap_sparse_holes_absent_asid_and_zero_len_issue_zero_invpcid() {
        let (map, mut mem, mut set, mut invl) = setup(TEST_QUOTA as u32);
        let va = 0x4000_0000u64;

        // Absent ASID does not allocate a root and issues zero INVPCID.
        assert_eq!(
            mmu_unmap(&mut set, &mut mem, &mut invl, 1, 7, va, 4 * PAGE_SIZE),
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: va + 4 * PAGE_SIZE,
            })
        );
        assert!(set.get(1).unwrap().user_root(7).is_none());
        assert_eq!(invl.count(), 0);

        // Zero-length unmap is a no-op returning resume_vaddr == vaddr.
        assert_eq!(
            mmu_unmap(&mut set, &mut mem, &mut invl, 1, 7, va, 0),
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: va,
            })
        );
        assert_eq!(invl.count(), 0);

        // Sparse range with only holes emits zero INVPCID, then hits the mapped leaf.
        map_pages(
            &mut set,
            &mut mem,
            &mut invl,
            3,
            va + 2 * LARGE_PAGE_SIZE,
            1,
        );
        assert_eq!(
            mmu_unmap(&mut set, &mut mem, &mut invl, 1, 3, va, 2 * LARGE_PAGE_SIZE),
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: va + 2 * LARGE_PAGE_SIZE,
            })
        );
        assert_eq!(invl.count(), 0);

        // Unmapping across an unmapped hole plus a mapped leaf emits one SingleContext INVPCID.
        assert_eq!(
            mmu_unmap(
                &mut set,
                &mut mem,
                &mut invl,
                1,
                3,
                va + 2 * LARGE_PAGE_SIZE - PAGE_SIZE,
                2 * PAGE_SIZE
            ),
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: va + 2 * LARGE_PAGE_SIZE + PAGE_SIZE,
            })
        );
        assert_eq!(invl.count(), 1);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn unmap_rejects_invalid_args_with_zero_invpcid_and_prescan_progress() {
        let (map, mut mem, mut set, mut invl) = setup(TEST_QUOTA as u32);
        let va = 0x1000u64;

        assert_eq!(
            mmu_unmap(&mut set, &mut mem, &mut invl, 0, 1, va, PAGE_SIZE),
            Err(HvStatus::Eperm)
        );
        assert_eq!(
            mmu_unmap(&mut set, &mut mem, &mut invl, 2, 1, va, PAGE_SIZE),
            Err(HvStatus::Einval)
        );
        for bad_asid in [0u16, MAX_USER_ASIDS + 1, u16::MAX] {
            assert_eq!(
                mmu_unmap(&mut set, &mut mem, &mut invl, 1, bad_asid, va, PAGE_SIZE),
                Err(HvStatus::Einval)
            );
        }
        assert_eq!(
            mmu_unmap(&mut set, &mut mem, &mut invl, 1, 1, va + 8, PAGE_SIZE),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            mmu_unmap(&mut set, &mut mem, &mut invl, 1, 1, va, PAGE_SIZE + 8),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            mmu_unmap(
                &mut set,
                &mut mem,
                &mut invl,
                1,
                1,
                USER_VA_LIMIT - PAGE_SIZE,
                2 * PAGE_SIZE
            ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            mmu_unmap(
                &mut set,
                &mut mem,
                &mut invl,
                1,
                1,
                u64::MAX - PAGE_SIZE + 1,
                PAGE_SIZE
            ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            mmu_unmap_progress(&mut set, &mut mem, &mut invl, 1, 0, va, PAGE_SIZE),
            MmuProgress {
                done: 0,
                status: HvStatus::Einval.as_u32(),
                resume_vaddr: 0,
            }
        );
        assert_eq!(invl.count(), 0);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn unmap_mid_scan_error_still_invalidates_earlier_cleared_leaf() {
        let (_map, mut mem, mut set, mut invl) = setup(TEST_QUOTA as u32);
        let va = 0x4000_0000u64;
        map_pages(&mut set, &mut mem, &mut invl, 4, va, 1);
        // Keep a third page in the same PT so page 0's removal does not free `pt_hpa`
        // before our synthetic supervisor entry at page 1 is inspected and restored.
        map_pages(&mut set, &mut mem, &mut invl, 4, va + 2 * PAGE_SIZE, 1);
        let root = set.get(1).unwrap().user_root(4).unwrap().root_hpa;

        let pdpt_hpa = mem.read_entry(root, pml4_index(va)) & !0xFFF;
        let pd_hpa = mem.read_entry(pdpt_hpa, pdpt_index(va)) & !0xFFF;
        let pt_hpa = mem.read_entry(pd_hpa, pd_index(va)) & !0xFFF;
        let pt_idx1 = pt_index(va + PAGE_SIZE);
        let orig_pte1 = mem.read_entry(pt_hpa, pt_idx1);
        mem.write_entry(pt_hpa, pt_idx1, 0x0020_0000 | PTE_PRESENT | PTE_WRITABLE);

        let p = mmu_unmap(&mut set, &mut mem, &mut invl, 1, 4, va, 2 * PAGE_SIZE)
            .expect("mid-scan einval progress");
        assert_eq!(
            p,
            MmuProgress {
                done: 0,
                status: HvStatus::Einval.as_u32(),
                resume_vaddr: va + PAGE_SIZE,
            }
        );
        assert_eq!(PageTableRoot::translate(&mem, root, va), None);
        assert!(PageTableRoot::translate(&mem, root, va + 2 * PAGE_SIZE).is_some());
        assert_eq!(
            invl.take(),
            std::vec![(
                InvpcidKind::SingleContext,
                InvpcidDescriptor::for_context(4),
            )]
        );

        // Restore synthetic entry before teardown.
        mem.write_entry(pt_hpa, pt_idx1, orig_pte1);
        set.destroy_all(&mut mem);
    }

    #[test]
    fn batch_mixed_map_protect_unmap_with_single_invpcid_and_quota_reclaim() {
        let (map, mut mem, mut set, mut invl) = setup(TEST_QUOTA as u32);
        let a1_base = map.partition(1).unwrap().hpa.base;
        let va0 = 0x2000_0000u64;
        let va1 = va0 + PAGE_SIZE;
        let va2 = 0x2020_0000u64; // separate PT
        let gpa0 = AGENT_UNTYPED_BASE;
        let gpa1 = AGENT_UNTYPED_BASE + PAGE_SIZE;
        let gpa2 = AGENT_UNTYPED_BASE + 2 * PAGE_SIZE;
        let rw = ProtFlags::READ.union(ProtFlags::WRITE);
        let rx = ProtFlags::READ.union(ProtFlags::EXEC);

        let baseline_used = set.get(1).unwrap().quota().used_frames();
        let ops = [
            MmuOp::map(va0, gpa0, rw),
            MmuOp::map(va1, gpa1, rw),
            MmuOp::map(va2, gpa2, rw),
            MmuOp::protect(va0, gpa0, rx),
            MmuOp::unmap(va2),             // frees va2's PT frame!
            MmuOp::unmap(va2 + PAGE_SIZE), // already-unmapped hole no-op
        ];
        let mut reader = MockDmaReader::with_ops(STAGING_OFF as usize, &ops);

        let p = mmu_batch(
            &mut set,
            &mut mem,
            &mut reader,
            &mut invl,
            1,
            1,
            STAGING_OFF,
            ops.len() as u16,
        )
        .expect("mixed batch");
        assert_eq!(
            p,
            MmuProgress {
                done: ops.len() as u32,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            }
        );
        assert_eq!(reader.read_calls, 1);
        assert_eq!(
            invl.take(),
            std::vec![(
                InvpcidKind::SingleContext,
                InvpcidDescriptor::for_context(1),
            )]
        );

        let root = set.get(1).unwrap().user_root(1).unwrap().root_hpa;
        let (pa0, flags0) = PageTableRoot::translate(&mem, root, va0).expect("va0 mapped");
        assert_eq!(pa0, a1_base + gpa0);
        assert_eq!(flags0 & PTE_WRITABLE, 0);
        assert_eq!(flags0 & PTE_NX, 0);
        assert_ne!(flags0 & PTE_USER, 0);

        let (pa1, flags1) = PageTableRoot::translate(&mem, root, va1).expect("va1 mapped");
        assert_eq!(pa1, a1_base + gpa1);
        assert_ne!(flags1 & PTE_WRITABLE, 0);
        assert_ne!(flags1 & PTE_NX, 0);

        assert_eq!(PageTableRoot::translate(&mem, root, va2), None);
        // Only PML4 + PDPT + PD + PT(va0/va1) remain; va2's PT was reclaimed.
        assert_eq!(set.get(1).unwrap().quota().used_frames(), baseline_used + 4);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn batch_copy_before_validate_ignores_concurrent_dma_mutation() {
        let (map, mut mem, mut set, mut invl) = setup(TEST_QUOTA as u32);
        let a1_base = map.partition(1).unwrap().hpa.base;
        let va0 = 0x3000_0000u64;
        let va1 = va0 + PAGE_SIZE;
        let gpa0 = AGENT_UNTYPED_BASE;
        let gpa1 = AGENT_UNTYPED_BASE + PAGE_SIZE;

        let initial_ops = [
            MmuOp::map(va0, gpa0, ProtFlags::READ),
            MmuOp::map(va1, gpa1, ProtFlags::READ),
        ];
        // Poison DMA buffer immediately after the single snapshot copy with invalid W+X ops.
        let wx = ProtFlags::WRITE.union(ProtFlags::EXEC);
        let mut reader = MockDmaReader::with_ops(STAGING_OFF as usize, &initial_ops);
        reader.mutate_after_first_read = Some(std::vec![
            MmuOp::map(USER_VA_LIMIT, 0, wx),
            MmuOp::map(USER_VA_LIMIT + PAGE_SIZE, 0, wx),
        ]);

        let p = mmu_batch(
            &mut set,
            &mut mem,
            &mut reader,
            &mut invl,
            1,
            2,
            STAGING_OFF,
            2,
        )
        .expect("snapshot batch");
        assert_eq!(
            p,
            MmuProgress {
                done: 2,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            }
        );
        assert_eq!(reader.read_calls, 1);
        assert_eq!(invl.count(), 1);
        let root = set.get(1).unwrap().user_root(2).unwrap().root_hpa;
        assert_eq!(
            PageTableRoot::translate(&mem, root, va0).map(|(pa, _)| pa),
            Some(a1_base + gpa0)
        );
        assert_eq!(
            PageTableRoot::translate(&mem, root, va1).map(|(pa, _)| pa),
            Some(a1_base + gpa1)
        );
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn batch_mid_stream_einval_and_protect_mismatch_keep_prefix_and_one_invpcid() {
        let (map, mut mem, mut set, mut invl) = setup(TEST_QUOTA as u32);
        let a1_base = map.partition(1).unwrap().hpa.base;
        let va = 0x5000_0000u64;
        let gpa0 = AGENT_UNTYPED_BASE;
        let gpa1 = AGENT_UNTYPED_BASE + PAGE_SIZE;

        // 1. Mid-batch W+X rejection leaves [0..2) committed and [3] untouched.
        let wx = ProtFlags::WRITE.union(ProtFlags::EXEC);
        let ops = [
            MmuOp::map(va, gpa0, ProtFlags::READ),
            MmuOp::map(va + PAGE_SIZE, gpa1, ProtFlags::READ),
            MmuOp::map(va + 2 * PAGE_SIZE, gpa0, wx),
            MmuOp::map(va + 3 * PAGE_SIZE, gpa0, ProtFlags::READ),
        ];
        let mut reader = MockDmaReader::with_ops(STAGING_OFF as usize, &ops);
        let p = mmu_batch(
            &mut set,
            &mut mem,
            &mut reader,
            &mut invl,
            1,
            3,
            STAGING_OFF,
            ops.len() as u16,
        )
        .expect("mid-batch einval");
        assert_eq!(
            p,
            MmuProgress {
                done: 2,
                status: HvStatus::Einval.as_u32(),
                resume_vaddr: 0,
            }
        );
        assert_eq!(
            invl.take(),
            std::vec![(
                InvpcidKind::SingleContext,
                InvpcidDescriptor::for_context(3),
            )]
        );
        let root = set.get(1).unwrap().user_root(3).unwrap().root_hpa;
        assert_eq!(
            PageTableRoot::translate(&mem, root, va).map(|(pa, _)| pa),
            Some(a1_base + gpa0)
        );
        assert_eq!(
            PageTableRoot::translate(&mem, root, va + PAGE_SIZE).map(|(pa, _)| pa),
            Some(a1_base + gpa1)
        );
        assert_eq!(
            PageTableRoot::translate(&mem, root, va + 2 * PAGE_SIZE),
            None
        );
        assert_eq!(
            PageTableRoot::translate(&mem, root, va + 3 * PAGE_SIZE),
            None
        );

        // 2. Protect with mismatched GPA stops at index 0 with zero INVPCID.
        let bad_protect = [MmuOp::protect(
            va,
            gpa1,
            ProtFlags::READ.union(ProtFlags::WRITE),
        )];
        let mut reader2 = MockDmaReader::with_ops(STAGING_OFF as usize, &bad_protect);
        assert_eq!(
            mmu_batch(
                &mut set,
                &mut mem,
                &mut reader2,
                &mut invl,
                1,
                3,
                STAGING_OFF,
                1
            ),
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Einval.as_u32(),
                resume_vaddr: 0,
            })
        );
        assert_eq!(invl.count(), 0);
        // Existing mapping stays read-only.
        let (_, flags) = PageTableRoot::translate(&mem, root, va).unwrap();
        assert_eq!(flags & PTE_WRITABLE, 0);

        // 3. Protect with matching GPA and identical prot is a no-op with zero INVPCID.
        let same_protect = [MmuOp::protect(va, gpa0, ProtFlags::READ)];
        let mut reader3 = MockDmaReader::with_ops(STAGING_OFF as usize, &same_protect);
        assert_eq!(
            mmu_batch(
                &mut set,
                &mut mem,
                &mut reader3,
                &mut invl,
                1,
                3,
                STAGING_OFF,
                1
            ),
            Ok(MmuProgress {
                done: 1,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            })
        );
        assert_eq!(invl.count(), 0);

        // 4. First op invalid on fresh ASID rolls back root and issues zero INVPCID.
        let baseline_used = set.get(1).unwrap().quota().used_frames();
        let bad_first = [MmuOp::map(va, AGENT_DMA_OFFSET, ProtFlags::READ)];
        let mut reader4 = MockDmaReader::with_ops(STAGING_OFF as usize, &bad_first);
        assert_eq!(
            mmu_batch(
                &mut set,
                &mut mem,
                &mut reader4,
                &mut invl,
                1,
                6,
                STAGING_OFF,
                1
            ),
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Einval.as_u32(),
                resume_vaddr: 0,
            })
        );
        assert!(set.get(1).unwrap().user_root(6).is_none());
        assert_eq!(set.get(1).unwrap().quota().used_frames(), baseline_used);
        assert_eq!(invl.count(), 0);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn batch_mid_stream_enomem_rolls_back_failing_op_and_commits_prefix() {
        let (_, mut probe_mem, mut probe_set, _) = setup(TEST_QUOTA as u32);
        let baseline = probe_set.get(1).unwrap().quota().used_frames();
        probe_set.destroy_all(&mut probe_mem);

        // Exact quota for 1st mapping (PML4 + PDPT + PD + PT = 4 frames) + 1 spare frame.
        // 2nd op in a separate PML4 slot needs 3 frames (PDPT + PD + PT), must roll back cleanly.
        let (map, mut mem, mut set, mut invl) = setup((baseline + 5) as u32);
        let ops = [
            MmuOp::map(0x1000, AGENT_UNTYPED_BASE, ProtFlags::READ),
            MmuOp::map(1u64 << 39, AGENT_UNTYPED_BASE + PAGE_SIZE, ProtFlags::READ),
            MmuOp::map(0x2000, AGENT_UNTYPED_BASE, ProtFlags::READ),
        ];
        let mut reader = MockDmaReader::with_ops(STAGING_OFF as usize, &ops);

        let p = mmu_batch(
            &mut set,
            &mut mem,
            &mut reader,
            &mut invl,
            1,
            1,
            STAGING_OFF,
            ops.len() as u16,
        )
        .expect("mid-batch enomem");
        assert_eq!(
            p,
            MmuProgress {
                done: 1,
                status: HvStatus::Enomem.as_u32(),
                resume_vaddr: 0,
            }
        );
        assert_eq!(invl.count(), 1);
        assert_eq!(set.get(1).unwrap().quota().used_frames(), baseline + 4);
        assert_eq!(set.get(1).unwrap().quota().remaining_frames(), 1);

        let root = set.get(1).unwrap().user_root(1).unwrap().root_hpa;
        assert!(PageTableRoot::translate(&mem, root, 0x1000).is_some());
        assert_eq!(PageTableRoot::translate(&mem, root, 1u64 << 39), None);
        assert_eq!(PageTableRoot::translate(&mem, root, 0x2000), None);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn batch_fresh_asid_enomem_rolls_back_root_with_zero_leak() {
        let (_, mut probe_mem, mut probe_set, _) = setup(TEST_QUOTA as u32);
        let baseline = probe_set.get(1).unwrap().quota().used_frames();
        probe_set.destroy_all(&mut probe_mem);

        let (map, mut mem, mut set, mut invl) = setup((baseline + 2) as u32);
        let frames_before = mem.live_frames();
        let ops = [MmuOp::map(0x1000, AGENT_UNTYPED_BASE, ProtFlags::READ)];
        let mut reader = MockDmaReader::with_ops(STAGING_OFF as usize, &ops);

        assert_eq!(
            mmu_batch(
                &mut set,
                &mut mem,
                &mut reader,
                &mut invl,
                1,
                5,
                STAGING_OFF,
                1
            ),
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Enomem.as_u32(),
                resume_vaddr: 0,
            })
        );
        assert!(set.get(1).unwrap().user_root(5).is_none());
        assert_eq!(set.get(1).unwrap().quota().used_frames(), baseline);
        assert_eq!(mem.live_frames(), frames_before);
        assert_eq!(invl.count(), 0);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn batch_rejects_bad_caller_asid_count_alignment_oob_and_dma_error() {
        let (map, mut mem, mut set, mut invl) = setup(TEST_QUOTA as u32);
        let ops = [MmuOp::map(0x1000, AGENT_UNTYPED_BASE, ProtFlags::READ)];
        let mut reader = MockDmaReader::with_ops(STAGING_OFF as usize, &ops);

        assert_eq!(
            mmu_batch(&mut set, &mut mem, &mut reader, &mut invl, 0, 1, 0, 1),
            Err(HvStatus::Eperm)
        );
        assert_eq!(
            mmu_batch(&mut set, &mut mem, &mut reader, &mut invl, 2, 1, 0, 1),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            mmu_batch(&mut set, &mut mem, &mut reader, &mut invl, 1, 0, 0, 1),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            mmu_batch(
                &mut set,
                &mut mem,
                &mut reader,
                &mut invl,
                1,
                MAX_USER_ASIDS + 1,
                0,
                1
            ),
            Err(HvStatus::Einval)
        );
        // count > 64 rejected without touching DMA.
        assert_eq!(
            mmu_batch(&mut set, &mut mem, &mut reader, &mut invl, 1, 1, 0, 65),
            Err(HvStatus::Einval)
        );
        // Unaligned staging offset.
        assert_eq!(
            mmu_batch(&mut set, &mut mem, &mut reader, &mut invl, 1, 1, 4, 1),
            Err(HvStatus::Einval)
        );
        // Out-of-bounds / overflowing staging offset.
        assert_eq!(
            mmu_batch(
                &mut set,
                &mut mem,
                &mut reader,
                &mut invl,
                1,
                1,
                (STATIC_DMA_ARENA_SIZE - 16) as u32,
                1
            ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            mmu_batch(
                &mut set,
                &mut mem,
                &mut reader,
                &mut invl,
                1,
                1,
                u32::MAX - 7,
                1
            ),
            Err(HvStatus::Einval)
        );
        assert_eq!(reader.read_calls, 0);

        // count == 0 is a no-op with zero DMA reads and zero INVPCID.
        assert_eq!(
            mmu_batch(&mut set, &mut mem, &mut reader, &mut invl, 1, 1, 0, 0),
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            })
        );
        assert_eq!(reader.read_calls, 0);

        // DMA read error propagates cleanly via mmu_batch_progress with zero INVPCID.
        let mut failing = FailingDmaReader;
        assert_eq!(
            mmu_batch_progress(&mut set, &mut mem, &mut failing, &mut invl, 1, 1, 0, 1),
            MmuProgress {
                done: 0,
                status: HvStatus::Efault.as_u32(),
                resume_vaddr: 0,
            }
        );
        assert_eq!(invl.count(), 0);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn batch_full_64_ops_succeeds_with_single_invpcid() {
        let (map, mut mem, mut set, mut invl) = setup(TEST_QUOTA as u32);
        let va = 0x6000_0000u64;
        let mut ops = [MmuOp::unmap(0); MMU_WORK_BUDGET as usize];
        for (i, slot) in ops.iter_mut().enumerate() {
            *slot = MmuOp::map(
                va + (i as u64) * PAGE_SIZE,
                AGENT_UNTYPED_BASE + (i as u64) * PAGE_SIZE,
                ProtFlags::READ,
            );
        }
        let mut reader = MockDmaReader::with_ops(STAGING_OFF as usize, &ops);

        assert_eq!(
            mmu_batch(
                &mut set,
                &mut mem,
                &mut reader,
                &mut invl,
                1,
                1,
                STAGING_OFF,
                MMU_WORK_BUDGET as u16
            ),
            Ok(MmuProgress {
                done: MMU_WORK_BUDGET,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            })
        );
        assert_eq!(reader.read_calls, 1);
        assert_eq!(invl.count(), 1);
        let root = set.get(1).unwrap().user_root(1).unwrap().root_hpa;
        assert!(PageTableRoot::translate(&mem, root, va).is_some());
        assert!(PageTableRoot::translate(&mem, root, va + 63 * PAGE_SIZE).is_some());
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn batch_unmap_stops_on_huge_entry_and_invalidates_earlier_ops() {
        let (_map, mut mem, mut set, mut invl) = setup(TEST_QUOTA as u32);
        let va = 0x4000_0000u64;
        map_pages(&mut set, &mut mem, &mut invl, 4, va, 1);
        let root = set.get(1).unwrap().user_root(4).unwrap().root_hpa;

        // Plant a huge user PML4E in a separate slot.
        let bad_va = 1u64 << 39;
        mem.write_entry(
            root,
            pml4_index(bad_va),
            0x0020_0000 | PTE_PRESENT | PTE_USER | PTE_HUGE | PTE_NX,
        );

        let ops = [MmuOp::unmap(va), MmuOp::unmap(bad_va)];
        let mut reader = MockDmaReader::with_ops(STAGING_OFF as usize, &ops);
        assert_eq!(
            mmu_batch(
                &mut set,
                &mut mem,
                &mut reader,
                &mut invl,
                1,
                4,
                STAGING_OFF,
                2
            ),
            Ok(MmuProgress {
                done: 1,
                status: HvStatus::Einval.as_u32(),
                resume_vaddr: 0,
            })
        );
        assert_eq!(PageTableRoot::translate(&mem, root, va), None);
        assert_eq!(invl.count(), 1);

        mem.write_entry(root, pml4_index(bad_va), 0);
        set.destroy_all(&mut mem);
    }
}
