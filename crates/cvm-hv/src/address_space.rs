//! Per-partition kernel, Partition 0 (per-worker), and user-ASID address spaces
//! (`HV08-partition-address-spaces`, design §3.3 & §7.3).
//!
//! This module is pure, `#![no_std]`, zero-heap, and forbids `unsafe` code.
//! It reuses `HV02` ([`crate::partition_map`]), `HV03` ([`crate::page_table`]),
//! and `HV04` ([`crate::entry_area`]) directly:
//!
//! - Backing storage and frame allocation use [`PageTableMemory`] wrapped in
//!   [`QuotaTrackedMem`] against each partition's [`PtQuota`]
//!   (`pt_quota_frames`).
//! - **Agent kernel-ASID root (`asid = 0`, `pcid = 0`)**:
//!   - Maps `[KERNEL_TYPED_MEM]` at `vaddr = gpa` with 4 KiB user leaves
//!     (`U/S = 1`) via [`PageTableRoot::map_4k`], enforcing W^X and supporting a
//!     code/data split via caller-supplied [`ProtFlags`] callback,
//!     [`split_code_data_prot`], or [`KernelTypedProtLayout`].
//!   - Maps `[STATIC_DMA_ARENA]` and `[USER_AND_CACHE_UNTYPED]` at `vaddr = gpa`
//!     with 2 MiB user leaves (`U/S = 1`, `RW`, `NX`) via
//!     [`PageTableRoot::map_static_2m`], verifying 2 MiB alignment.
//!   - Links physical core `c`'s supervisor-only entry-area `PDPT` at
//!     `PML4[511]` via [`link_entry_area`].
//! - **Partition 0 per-worker roots (`asid = 0`, `pcid = 0`)**:
//!   - Builds one `PML4` root per configured Partition 0 worker
//!     (`0..map.p0_worker_count`), each linked to that worker core's
//!     supervisor-only entry-area `PDPT` at `PML4[511]` and all charged to
//!     Partition 0's single [`PtQuota`] (§3.3).
//!   - Maps Partition 0's own slice `R_0` using [`P0ProtLayout`] (optional 4 KiB
//!     `R-X`/`R--`/`RW-` ELF prefix for `CPL3` entry in `HV09`, plus 2 MiB
//!     `U/S = 1`, `RW`, `NX` leaves for the remainder of `R_0`).
//!   - Maps every configured agent partition `k`'s `[STATIC_DMA_ARENA]`
//!     sub-slice `D_k` at [`p0_dma_window_va`]
//!     (`R_0.len + (k - 1) * AGENT_DMA_ARENA_SIZE`) with 2 MiB user leaves
//!     (`U/S = 1`, `RW`, `NX`).
//!   - Maps **zero** private agent frames (`[KERNEL_TYPED_MEM]` or
//!     `[USER_AND_CACHE_UNTYPED]`).
//! - **User-ASID roots (`1..=MAX_USER_ASIDS`, i.e., `1..=63`)**:
//!   - Allocates a fresh `PML4` root from the agent's [`PtQuota`] with explicit
//!     `pcid = asid` (rejecting `0`, `> MAX_USER_ASIDS`, and duplicate active
//!     ASIDs).
//!   - Links core `c`'s supervisor-only entry-area `PDPT` at `PML4[511]`.
//!   - Leaves the lower half `[0, USER_VA_LIMIT)` empty for `HV12` / `HV13`.
//!   - Tears down user mappings via [`PageTableRoot::unmap_range_bounded`]
//!     (O(1) per-table reclamation using `live_count`), unlinks `PML4[511]`
//!     without freeing the shared entry-area subtree, and frees the `PML4` root
//!     back to the partition quota.
//!
//! # PCID & TLB Flush Obligations
//!
//! PCIDs are **partition-local** (`0` for kernel/Partition 0 roots, `1..=63` for
//! user ASIDs) and therefore alias across partitions scheduled on the same
//! physical core and across destroyed/reused ASIDs:
//! - `HV10`/`HV11` **must** flush the TLB when switching between partitions
//!   (never setting `CR3` bit 63 no-flush across a partition boundary).
//! - `HV14` **must** execute `INVPCID` for the target PCID before freeing or
//!   reusing a destroyed user ASID.
//!
//! # Teardown Cost
//!
//! [`PartitionAddressSpace::destroy_user_asid`] and
//! [`PartitionAddressSpace::destroy_all`] can walk up to ~2,047 page-table
//! frames and are intended for partition lifecycle/reset paths; `HV13`/`HV14`
//! must not invoke full teardown synchronously on a bounded hypercall path
//! without preemption.
//!
//! # Ownership
//!
//! [`PartitionAddressSpace`] and [`AddressSpaceSet`] deliberately do **not**
//! implement `Clone` so page-table frame ownership cannot be duplicated.
//! [`PartitionAddressSpace::destroy_all`] consumes `self` by value, and
//! [`AddressSpaceSet::destroy_partition`] removes the slot before freeing.

#![forbid(unsafe_code)]

use core::num::NonZeroU64;

use hv_abi::{
    HvStatus, ProtFlags, LARGE_PAGE_SIZE, MAX_USER_ASIDS, MMU_WORK_BUDGET, PAGE_SIZE, USER_VA_LIMIT,
};

use crate::entry_area::{
    link_entry_area, verify_entry_area_invariants, EntryAreaError, ENTRY_AREA_PML4_INDEX,
};
use crate::page_table::{
    is_valid_phys_4k, FrameId, PageTableEntry, PageTableMemory, PageTableRoot, PtQuota,
    QuotaTrackedMem, ENTRIES_PER_TABLE, PDPT_SPAN, PD_SPAN, PML4_SPAN, PTE_ADDR_MASK, PT_SPAN,
};
use crate::partition_map::{
    HpaRange, PartitionKind, PartitionMapError, PartitionSlice, StaticPartitionMap,
    AGENT_DMA_ARENA_SIZE, MAX_AGENTS, MAX_P0_WORKERS, MAX_PARTITIONS,
};

/// Number of `PML4` slots spanning the user canonical lower half `[0, USER_VA_LIMIT)`.
pub const USER_PML4_ENTRIES: usize = (USER_VA_LIMIT / PML4_SPAN) as usize;

/// Number of user ASID slots per agent partition (`1..=MAX_USER_ASIDS`).
pub const USER_ASID_SLOTS: usize = MAX_USER_ASIDS as usize;

/// Returns the deterministic virtual address slot inside Partition 0's address
/// space reserved for agent `partition_id`'s `[STATIC_DMA_ARENA]` (`D_k`).
///
/// This is pure slot arithmetic keyed by `partition_id`
/// (`dma_window_base + (partition_id - 1) * AGENT_DMA_ARENA_SIZE`), so it
/// computes an address even for unconfigured gaps in sparse ID layouts. To
/// query only arenas that are actually mapped in a live Partition 0 address
/// space, use [`PartitionAddressSpace::p0_agent_dma_va`].
///
/// Returns `None` if `partition_id` is `0`, `> MAX_AGENTS`, `dma_window_base` is
/// not 2 MiB-aligned, or the window overflows or exceeds [`USER_VA_LIMIT`].
#[must_use]
pub const fn p0_dma_window_va(dma_window_base: u64, partition_id: u16) -> Option<u64> {
    if partition_id == 0
        || (partition_id as usize) > MAX_AGENTS
        || (dma_window_base & (LARGE_PAGE_SIZE - 1)) != 0
    {
        return None;
    }
    let Some(slot) = partition_id.checked_sub(1) else {
        return None;
    };
    let Some(offset) = (slot as u64).checked_mul(AGENT_DMA_ARENA_SIZE) else {
        return None;
    };
    let Some(va) = dma_window_base.checked_add(offset) else {
        return None;
    };
    let Some(end) = va.checked_add(AGENT_DMA_ARENA_SIZE) else {
        return None;
    };
    if end > USER_VA_LIMIT {
        return None;
    }
    Some(va)
}

/// Default two-way permission callback for `[KERNEL_TYPED_MEM]` splitting
/// `R-X` code (`gpa < text_end`) from `RW-` data (`gpa >= text_end`).
#[must_use]
pub const fn split_code_data_prot(gpa: u64, text_end: u64) -> ProtFlags {
    if gpa < text_end {
        ProtFlags::READ.union(ProtFlags::EXEC)
    } else {
        ProtFlags::READ.union(ProtFlags::WRITE)
    }
}

/// Three-way permission layout splitting `[KERNEL_TYPED_MEM]` into `R-X` `.text`,
/// `R--` `.rodata`, and `RW-` `.data`/`.bss`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelTypedProtLayout {
    /// Exclusive end GPA of the `R-X` `.text` region starting at GPA `0` (4 KiB-aligned).
    pub text_end: u64,
    /// Exclusive end GPA of the `R--` `.rodata` region starting at `text_end` (4 KiB-aligned).
    pub rodata_end: u64,
}

impl KernelTypedProtLayout {
    /// Validates alignment and ordering against `kernel_typed_len`.
    pub const fn validate(&self, kernel_typed_len: u64) -> Result<(), AddressSpaceError> {
        if (self.text_end & (PAGE_SIZE - 1)) != 0
            || (self.rodata_end & (PAGE_SIZE - 1)) != 0
            || self.text_end > self.rodata_end
            || self.rodata_end > kernel_typed_len
        {
            return Err(AddressSpaceError::InvalidAddress);
        }
        Ok(())
    }

    /// Returns the W^X [`ProtFlags`] for the 4 KiB page at `gpa` inside `[KERNEL_TYPED_MEM]`.
    #[must_use]
    pub const fn prot_for_gpa(&self, gpa: u64) -> ProtFlags {
        if gpa < self.text_end {
            ProtFlags::READ.union(ProtFlags::EXEC)
        } else if gpa < self.rodata_end {
            ProtFlags::READ
        } else {
            ProtFlags::READ.union(ProtFlags::WRITE)
        }
    }
}

/// W^X protection layout for Partition 0's own slice `R_0`.
///
/// Maps `[0, typed_len)` with 4 KiB user leaves (`R-X` `.text` in `[0, text_end)`,
/// `R--` `.rodata` in `[text_end, rodata_end)`, and `RW-` `.data`/`.bss` in
/// `[rodata_end, typed_len)`), and maps `[typed_len, R_0.len)` with 2 MiB `RW-`/`NX`
/// user leaves. All agent DMA arenas `D_k` are always mapped 2 MiB `RW-`/`NX`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct P0ProtLayout {
    /// Length of the 4 KiB-mapped prefix of `R_0` (2 MiB-aligned, `<= R_0.len`).
    pub typed_len: u64,
    /// Exclusive end GPA of `R-X` `.text` (4 KiB-aligned, `<= rodata_end`).
    pub text_end: u64,
    /// Exclusive end GPA of `R--` `.rodata` (4 KiB-aligned, `<= typed_len`).
    pub rodata_end: u64,
}

impl P0ProtLayout {
    /// Convenience layout mapping all of `R_0` with 2 MiB `RW-`/`NX` leaves.
    #[must_use]
    pub const fn data_only() -> Self {
        Self {
            typed_len: 0,
            text_end: 0,
            rodata_end: 0,
        }
    }

    /// Validates alignment and ordering against Partition 0's slice length `r0_len`.
    pub const fn validate(&self, r0_len: u64) -> Result<(), AddressSpaceError> {
        if (self.typed_len & (LARGE_PAGE_SIZE - 1)) != 0
            || (self.text_end & (PAGE_SIZE - 1)) != 0
            || (self.rodata_end & (PAGE_SIZE - 1)) != 0
            || self.text_end > self.rodata_end
            || self.rodata_end > self.typed_len
            || self.typed_len > r0_len
        {
            return Err(AddressSpaceError::InvalidAddress);
        }
        Ok(())
    }

    /// Returns the W^X [`ProtFlags`] for the 4 KiB page at `gpa` inside `[0, typed_len)`.
    #[must_use]
    pub const fn prot_for_gpa(&self, gpa: u64) -> ProtFlags {
        if gpa < self.text_end {
            ProtFlags::READ.union(ProtFlags::EXEC)
        } else if gpa < self.rodata_end {
            ProtFlags::READ
        } else {
            ProtFlags::READ.union(ProtFlags::WRITE)
        }
    }
}

/// Descriptor for one active `CR3` root belonging to a partition.
///
/// `pcid` is **partition-local** (`0` for kernel/Partition 0 roots, `1..=63` for
/// user ASIDs). `HV10`/`HV11` must flush the TLB when switching partitions on a
/// core, and `HV14` must execute `INVPCID` before reusing a destroyed user ASID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsidRoot {
    /// Partition-local ASID (`0` for kernel / Partition 0, `1..=MAX_USER_ASIDS` for user).
    pub asid: u16,
    /// Partition-local hardware PCID encoded in `CR3[11:0]` (`0` or `1..=63`).
    pub pcid: u16,
    /// 4 KiB-aligned physical address of the `PML4` root frame.
    pub root_hpa: FrameId,
}

impl AsidRoot {
    /// Returns the architectural `CR3` value combining `root_hpa` and `pcid`.
    #[must_use]
    pub const fn cr3_value(&self) -> u64 {
        (self.root_hpa & PTE_ADDR_MASK) | (self.pcid as u64)
    }
}

/// Error returned by address-space construction, user-ASID management, and teardown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressSpaceError {
    /// The supplied [`StaticPartitionMap`] failed validation.
    PartitionMap(PartitionMapError),
    /// Partition 0 is missing from the supplied [`StaticPartitionMap`].
    MissingPartition0,
    /// The requested partition ID is absent or is not an agent partition.
    InvalidAgentPartition { partition_id: u16 },
    /// The requested partition slot in [`AddressSpaceSet`] is already initialized.
    PartitionAlreadyInitialized { partition_id: u16 },
    /// `worker_entry_area_pdpts.len()` does not equal `map.p0_worker_count`, or
    /// contains duplicate/invalid `PDPT` frame addresses.
    InvalidWorkerEntryAreas { expected: usize, provided: usize },
    /// Per-partition `pt_quota_frames` or the backing page-table pool was exhausted.
    QuotaExhausted,
    /// A lower-level page-table operation returned a non-`Enomem` error.
    PageTable(HvStatus),
    /// An address or range is misaligned, null (`0`), overflows `u64`, or reaches
    /// or exceeds [`USER_VA_LIMIT`].
    InvalidAddress,
    /// A `[KERNEL_TYPED_MEM]` page requested [`ProtFlags::NONE`] or `W+X`.
    InvalidKernelProt { gpa: u64, prot: ProtFlags },
    /// A user ASID was `0` or exceeded [`MAX_USER_ASIDS`].
    InvalidAsid { asid: u16 },
    /// The requested user ASID is already active in this partition.
    AsidAlreadyActive { asid: u16 },
    /// The requested user ASID is not active in this partition.
    AsidNotActive { asid: u16 },
    /// User ASIDs are only supported on agent partitions, not Partition 0.
    UnsupportedForPartition0,
    /// Post-build verification failed an entry-area or isolation invariant.
    Isolation(IsolationError),
}

/// Error returned by [`verify_partition_isolation`], [`verify_static_root_isolation`],
/// and [`verify_root_isolation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsolationError {
    /// `root_hpa` is not a valid nonzero 4 KiB-aligned 52-bit physical frame address.
    InvalidRootAddress,
    /// `ENTRY_AREA_VA` failed [`verify_entry_area_invariants`].
    EntryArea(EntryAreaError),
    /// A present `PML4` entry exists at `pml4_index >= USER_PML4_ENTRIES` outside
    /// [`ENTRY_AREA_PML4_INDEX`].
    UpperHalfMapping { pml4_index: usize },
    /// A present lower-half intermediate or leaf entry is missing `U/S = 1`.
    MissingUserBit { vaddr: u64 },
    /// A `PML4E` or `PDPTE` unexpectedly has `PS = 1`.
    UnexpectedHugeUpperEntry { vaddr: u64 },
    /// A present leaf is both writable and executable (`W+X`).
    WritableExecutableLeaf { vaddr: u64 },
    /// A static 2 MiB DMA or untyped leaf is missing the `NX` bit.
    UnexpectedExecutableDataLeaf { vaddr: u64 },
    /// A static root used the wrong leaf size (`4 KiB` vs `2 MiB`) for `vaddr`.
    UnexpectedLeafSize { vaddr: u64, is_huge: bool },
    /// A static root mapped `vaddr` to an unexpected physical address.
    UnexpectedPhysicalMapping {
        partition_id: u16,
        vaddr: u64,
        expected_hpa: u64,
        actual_hpa: u64,
    },
    /// A present leaf resolves outside the partition's allowed physical range(s).
    UnauthorizedPhysicalFrame {
        partition_id: u16,
        vaddr: u64,
        hpa: u64,
        len: u64,
    },
    /// A present leaf overlaps `hv_reserved`, `swiotlb`, or `pt_pool`.
    AliasesForbiddenRegion {
        partition_id: u16,
        vaddr: u64,
        hpa: u64,
    },
    /// A Partition 0 leaf overlaps an agent partition's private memory outside `D_k`.
    AliasesAgentPrivateMemory { agent_id: u16, vaddr: u64, hpa: u64 },
    /// The address space refers to a partition missing from (or mismatched with) the map.
    UnknownPartition { partition_id: u16 },
    /// A required root (agent `asid = 0` or Partition 0 worker root) is missing.
    MissingKernelRoot {
        partition_id: u16,
        worker_idx: usize,
    },
    /// A root's `PML4[ENTRY_AREA_PML4_INDEX]` points at a valid entry-area `PDPT`
    /// that does not match the partition/worker core's configured `PDPT`.
    MismatchedEntryAreaPdpt {
        partition_id: u16,
        worker_idx: usize,
        expected_pdpt_hpa: FrameId,
        actual_pdpt_hpa: FrameId,
    },
}

/// Static-root expectations enforced by [`verify_static_root_isolation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaticRootExpectation {
    /// Agent `asid = 0`: 4 KiB leaves only in `[0, kernel_typed_len)`, 2 MiB leaves
    /// only in `[kernel_typed_len, R_k.len)`, exact `hpa = R_k.base + vaddr`,
    /// `NX` required on all 2 MiB leaves.
    AgentKernel,
    /// Partition 0 worker root: 4 KiB leaves only in `[0, r0_prot.typed_len)`, 2 MiB
    /// leaves in `[r0_prot.typed_len, R_0.len)` and mapped `D_k` windows, exact
    /// `hpa = expected(vaddr)`, `NX` required on all 2 MiB leaves.
    Partition0 {
        dma_window_base: u64,
        r0_prot: P0ProtLayout,
        mapped_agents_mask: u64,
    },
}

/// Owns all `CR3` roots and the page-table frame quota for one static partition.
///
/// - For agents (`partition_id >= 1`), `agent_root` holds `asid = 0` (`pcid = 0`)
///   and `user_roots` tracks up to [`MAX_USER_ASIDS`] (`63`) user ASIDs.
/// - For Partition 0 (`partition_id == 0`), `p0_worker_roots[0..p0_worker_count]`
///   holds one `asid = 0` root per worker core (each linked to its core's
///   entry-area `PDPT` at `PML4[511]`, all sharing Partition 0's single
///   [`PtQuota`]), and `user_roots` remains permanently empty.
///
/// This type intentionally does **not** implement `Clone`. Because
/// [`PageTableMemory`] is borrowed per operation rather than owned, callers must
/// explicitly reclaim frames via [`Self::destroy_user_asid`] or
/// [`Self::destroy_all`].
#[derive(Debug, PartialEq, Eq)]
pub struct PartitionAddressSpace {
    partition_id: u16,
    kind: PartitionKind,
    hpa: HpaRange,
    kernel_typed_len: u64,
    dma_offset: u64,
    p0_dma_window_base: u64,
    p0_mapped_agents_mask: u64,
    p0_prot_layout: P0ProtLayout,
    p0_worker_count: usize,
    p0_worker_roots: [Option<NonZeroU64>; MAX_P0_WORKERS],
    p0_worker_entry_pdpts: [Option<NonZeroU64>; MAX_P0_WORKERS],
    agent_entry_area_pdpt: Option<NonZeroU64>,
    agent_root: Option<NonZeroU64>,
    quota: PtQuota,
    user_roots: [Option<NonZeroU64>; USER_ASID_SLOTS],
}

impl PartitionAddressSpace {
    /// Builds an agent partition's kernel-ASID (`asid = 0`, `pcid = 0`) root.
    ///
    /// - Maps `[KERNEL_TYPED_MEM]` (`[0, slice.kernel_typed_len)`) with 4 KiB user
    ///   leaves (`U/S = 1`), using `prot_for_gpa(gpa)` (rejecting `NONE` and `W+X`).
    /// - Maps `[STATIC_DMA_ARENA]` and `[USER_AND_CACHE_UNTYPED]` with 2 MiB user
    ///   leaves (`U/S = 1`, `RW`, `NX`), enforcing 2 MiB alignment.
    /// - Links `entry_area_pdpt_hpa` at `PML4[511]` and verifies entry-area and
    ///   strict static isolation invariants.
    ///
    /// On any failure (including [`AddressSpaceError::QuotaExhausted`]), all newly
    /// allocated frames are reclaimed before returning so zero frames leak.
    pub fn new_agent<M, F>(
        mem: &mut M,
        map: &StaticPartitionMap,
        partition_id: u16,
        entry_area_pdpt_hpa: FrameId,
        prot_for_gpa: F,
    ) -> Result<Self, AddressSpaceError>
    where
        M: PageTableMemory,
        F: Fn(u64) -> ProtFlags,
    {
        map.validate().map_err(AddressSpaceError::PartitionMap)?;
        let slice = map
            .partition(partition_id)
            .copied()
            .filter(|p| p.kind == PartitionKind::Agent)
            .ok_or(AddressSpaceError::InvalidAgentPartition { partition_id })?;

        let ea_pdpt = validate_nonzero_frame(entry_area_pdpt_hpa)?;
        let mut quota = PtQuota::new(slice.pt_quota_frames as usize);
        let root_nz = {
            let mut tracked = QuotaTrackedMem::new(mem, &mut quota);
            build_agent_kernel_root(&mut tracked, &slice, ea_pdpt.get(), prot_for_gpa)?
        };

        let space = Self {
            partition_id: slice.partition_id,
            kind: PartitionKind::Agent,
            hpa: slice.hpa,
            kernel_typed_len: slice.kernel_typed_len,
            dma_offset: slice.dma_offset,
            p0_dma_window_base: 0,
            p0_mapped_agents_mask: 0,
            p0_prot_layout: P0ProtLayout::data_only(),
            p0_worker_count: 0,
            p0_worker_roots: [None; MAX_P0_WORKERS],
            p0_worker_entry_pdpts: [None; MAX_P0_WORKERS],
            agent_entry_area_pdpt: Some(ea_pdpt),
            agent_root: Some(root_nz),
            quota,
            user_roots: [None; USER_ASID_SLOTS],
        };

        if let Err(err) = verify_partition_isolation(mem, map, &space) {
            space.destroy_all(mem);
            return Err(AddressSpaceError::Isolation(err));
        }

        Ok(space)
    }

    /// Builds Partition 0's per-worker `asid = 0` roots (one per worker in
    /// `0..map.p0_worker_count`, each linked to its corresponding entry-area `PDPT`
    /// in `worker_entry_area_pdpts` and charged to Partition 0's single [`PtQuota`]).
    ///
    /// Each root maps `R_0` using `r0_prot` (optional 4 KiB W^X ELF prefix plus
    /// 2 MiB `RW-`/`NX` remainder) and every configured agent's `[STATIC_DMA_ARENA]`
    /// sub-slice `D_k` with 2 MiB user leaves (`U/S = 1`, `RW`, `NX`). Zero private
    /// agent frames are mapped.
    ///
    /// On any failure (including [`AddressSpaceError::QuotaExhausted`]), all newly
    /// allocated frames across all workers built so far are reclaimed before returning.
    pub fn new_partition0<M: PageTableMemory>(
        mem: &mut M,
        map: &StaticPartitionMap,
        worker_entry_area_pdpts: &[FrameId],
        r0_prot: P0ProtLayout,
    ) -> Result<Self, AddressSpaceError> {
        map.validate().map_err(AddressSpaceError::PartitionMap)?;
        let p0 = map
            .p0_slice()
            .copied()
            .ok_or(AddressSpaceError::MissingPartition0)?;
        r0_prot.validate(p0.hpa.len)?;

        if worker_entry_area_pdpts.len() != map.p0_worker_count {
            return Err(AddressSpaceError::InvalidWorkerEntryAreas {
                expected: map.p0_worker_count,
                provided: worker_entry_area_pdpts.len(),
            });
        }

        let mut p0_worker_entry_pdpts = [None; MAX_P0_WORKERS];
        for (idx, &pdpt) in worker_entry_area_pdpts.iter().enumerate() {
            let nz = validate_nonzero_frame(pdpt).map_err(|_| {
                AddressSpaceError::InvalidWorkerEntryAreas {
                    expected: map.p0_worker_count,
                    provided: worker_entry_area_pdpts.len(),
                }
            })?;
            if worker_entry_area_pdpts[..idx].contains(&pdpt) {
                return Err(AddressSpaceError::InvalidWorkerEntryAreas {
                    expected: map.p0_worker_count,
                    provided: worker_entry_area_pdpts.len(),
                });
            }
            p0_worker_entry_pdpts[idx] = Some(nz);
        }

        let dma_window_base = p0.hpa.len;
        if (dma_window_base & (LARGE_PAGE_SIZE - 1)) != 0 {
            return Err(AddressSpaceError::InvalidAddress);
        }

        let mapped_agents_mask = compute_mapped_agents_mask(map);
        let mut quota = PtQuota::new(p0.pt_quota_frames as usize);
        let mut p0_worker_roots = [None; MAX_P0_WORKERS];

        for worker_idx in 0..map.p0_worker_count {
            let ea_pdpt = match p0_worker_entry_pdpts[worker_idx] {
                Some(nz) => nz.get(),
                None => {
                    return Err(AddressSpaceError::InvalidWorkerEntryAreas {
                        expected: map.p0_worker_count,
                        provided: worker_entry_area_pdpts.len(),
                    });
                }
            };
            let built = {
                let mut tracked = QuotaTrackedMem::new(mem, &mut quota);
                build_partition0_root(&mut tracked, map, &p0, dma_window_base, r0_prot, ea_pdpt)
            };
            match built {
                Ok(root_nz) => {
                    p0_worker_roots[worker_idx] = Some(root_nz);
                }
                Err(err) => {
                    let mut tracked = QuotaTrackedMem::new(mem, &mut quota);
                    for prev in p0_worker_roots[..worker_idx].iter_mut() {
                        if let Some(prev_root) = prev.take() {
                            reclaim_and_free_root(&mut tracked, prev_root.get());
                        }
                    }
                    return Err(err);
                }
            }
        }

        let space = Self {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: p0.hpa,
            kernel_typed_len: 0,
            dma_offset: 0,
            p0_dma_window_base: dma_window_base,
            p0_mapped_agents_mask: mapped_agents_mask,
            p0_prot_layout: r0_prot,
            p0_worker_count: map.p0_worker_count,
            p0_worker_roots,
            p0_worker_entry_pdpts,
            agent_entry_area_pdpt: None,
            agent_root: None,
            quota,
            user_roots: [None; USER_ASID_SLOTS],
        };

        if let Err(err) = verify_partition_isolation(mem, map, &space) {
            space.destroy_all(mem);
            return Err(AddressSpaceError::Isolation(err));
        }

        Ok(space)
    }

    /// Returns this partition's static identifier (`0` for Partition 0, `1..=64` for agents).
    #[must_use]
    pub const fn partition_id(&self) -> u16 {
        self.partition_id
    }

    /// Returns this partition's role.
    #[must_use]
    pub const fn kind(&self) -> PartitionKind {
        self.kind
    }

    /// Returns the `asid = 0` (`pcid = 0`) root for `worker_idx`.
    ///
    /// - For agents, `worker_idx == 0` returns the agent's kernel-ASID root.
    /// - For Partition 0, `0..self.p0_worker_count()` returns that worker core's root.
    #[must_use]
    pub const fn kernel_root(&self, worker_idx: usize) -> Option<AsidRoot> {
        let root_opt = match self.kind {
            PartitionKind::Agent => {
                if worker_idx == 0 {
                    self.agent_root
                } else {
                    None
                }
            }
            PartitionKind::Partition0 => {
                if worker_idx < self.p0_worker_count {
                    self.p0_worker_roots[worker_idx]
                } else {
                    None
                }
            }
        };
        match root_opt {
            Some(nz) => Some(AsidRoot {
                asid: 0,
                pcid: 0,
                root_hpa: nz.get(),
            }),
            None => None,
        }
    }

    /// Convenience accessor returning an agent partition's `asid = 0` (`pcid = 0`) root,
    /// or `None` for Partition 0.
    #[must_use]
    pub const fn agent_kernel_root(&self) -> Option<AsidRoot> {
        match self.kind {
            PartitionKind::Agent => self.kernel_root(0),
            PartitionKind::Partition0 => None,
        }
    }

    /// Returns the number of Partition 0 worker roots (`0` for agent partitions).
    #[must_use]
    pub const fn p0_worker_count(&self) -> usize {
        match self.kind {
            PartitionKind::Partition0 => self.p0_worker_count,
            PartitionKind::Agent => 0,
        }
    }

    /// Returns the shared per-core entry-area `PDPT` frame linked at `PML4[511]` for
    /// `worker_idx` (or `worker_idx == 0` for agent partitions).
    #[must_use]
    pub const fn entry_area_pdpt_hpa(&self, worker_idx: usize) -> Option<FrameId> {
        let opt = match self.kind {
            PartitionKind::Agent => {
                if worker_idx == 0 {
                    self.agent_entry_area_pdpt
                } else {
                    None
                }
            }
            PartitionKind::Partition0 => {
                if worker_idx < self.p0_worker_count {
                    self.p0_worker_entry_pdpts[worker_idx]
                } else {
                    None
                }
            }
        };
        match opt {
            Some(nz) => Some(nz.get()),
            None => None,
        }
    }

    /// Returns the partition's current [`PtQuota`] accounting snapshot.
    #[must_use]
    pub const fn quota(&self) -> &PtQuota {
        &self.quota
    }

    /// Returns a mutable reference to the partition's [`PtQuota`] for crate-internal
    /// `HV12`/`HV13` user leaf mutations using [`QuotaTrackedMem`].
    #[allow(dead_code)]
    pub(crate) fn quota_mut(&mut self) -> &mut PtQuota {
        &mut self.quota
    }

    /// Returns this partition's static HPA slice for crate-internal checks.
    #[allow(dead_code)]
    #[must_use]
    pub(crate) const fn hpa_range(&self) -> HpaRange {
        self.hpa
    }

    /// Returns this partition's total guest RAM length in bytes.
    #[allow(dead_code)]
    #[must_use]
    pub(crate) const fn ram_len(&self) -> u64 {
        self.hpa.len
    }

    /// Validates that `gpa` is a 4 KiB-aligned page strictly inside this agent
    /// partition's `[USER_AND_CACHE_UNTYPED]` region (`gpa + PAGE_SIZE <= hpa.len`,
    /// disjoint from `[0, kernel_typed_len)` and `[dma_offset, dma_offset + AGENT_DMA_ARENA_SIZE)`),
    /// and returns the corresponding host physical address `hpa.base + gpa`.
    ///
    /// Returns `None` for Partition 0 or any misaligned, out-of-range, or non-untyped GPA.
    #[must_use]
    pub(crate) const fn user_untyped_gpa_to_hpa(&self, gpa: u64) -> Option<u64> {
        if !matches!(self.kind, PartitionKind::Agent) {
            return None;
        }
        if (gpa & (PAGE_SIZE - 1)) != 0 {
            return None;
        }
        let Some(page_end) = gpa.checked_add(PAGE_SIZE) else {
            return None;
        };
        if page_end > self.hpa.len {
            return None;
        }
        if gpa < self.kernel_typed_len {
            return None;
        }
        let Some(dma_end) = self.dma_offset.checked_add(AGENT_DMA_ARENA_SIZE) else {
            return None;
        };
        if gpa < dma_end && page_end > self.dma_offset {
            return None;
        }
        self.hpa.base.checked_add(gpa)
    }

    /// Returns Partition 0's configured `R_0` W^X protection layout, or `None` for agents.
    #[must_use]
    pub const fn p0_prot_layout(&self) -> Option<P0ProtLayout> {
        match self.kind {
            PartitionKind::Partition0 => Some(self.p0_prot_layout),
            PartitionKind::Agent => None,
        }
    }

    /// Returns the base VA of Partition 0's agent DMA window area, or `None` for agents.
    #[must_use]
    pub const fn p0_dma_window_base(&self) -> Option<u64> {
        match self.kind {
            PartitionKind::Partition0 => Some(self.p0_dma_window_base),
            PartitionKind::Agent => None,
        }
    }

    /// Returns the mapped virtual address inside Partition 0 for agent `agent_id`'s
    /// `[STATIC_DMA_ARENA]`, or `None` if called on an agent partition, if `agent_id`
    /// is out of range, or if `agent_id` is absent from the configured partition map
    /// (e.g., gap ID `2` in a sparse `[1, 3]` layout).
    #[must_use]
    pub const fn p0_agent_dma_va(&self, agent_id: u16) -> Option<u64> {
        if !matches!(self.kind, PartitionKind::Partition0) {
            return None;
        }
        if !is_agent_mapped(self.p0_mapped_agents_mask, agent_id) {
            return None;
        }
        p0_dma_window_va(self.p0_dma_window_base, agent_id)
    }

    /// Looks up an active user-ASID root (`1..=MAX_USER_ASIDS`).
    #[must_use]
    pub fn user_root(&self, asid: u16) -> Option<AsidRoot> {
        let slot = user_asid_slot(asid)?;
        let root_hpa = self.user_roots[slot]?.get();
        Some(AsidRoot {
            asid,
            pcid: asid,
            root_hpa,
        })
    }

    /// Returns the number of currently active user ASIDs (`0..=MAX_USER_ASIDS`).
    #[must_use]
    pub fn active_user_asids(&self) -> usize {
        self.user_roots.iter().filter(|slot| slot.is_some()).count()
    }

    /// Allocates a new empty user-ASID root (`1..=MAX_USER_ASIDS`) with
    /// partition-local `pcid = asid`, charging the `PML4` frame to this partition's
    /// quota and linking `PML4[511]` to the core's supervisor-only entry-area `PDPT`.
    ///
    /// Rejects Partition 0, `asid == 0`, `asid > MAX_USER_ASIDS`, duplicate active ASIDs,
    /// and quota exhaustion without leaking frames. `HV14` must invalidate the PCID
    /// with `INVPCID` before reusing a previously destroyed ASID.
    pub fn create_user_asid<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        asid: u16,
    ) -> Result<AsidRoot, AddressSpaceError> {
        if self.kind != PartitionKind::Agent {
            return Err(AddressSpaceError::UnsupportedForPartition0);
        }
        let slot = user_asid_slot(asid).ok_or(AddressSpaceError::InvalidAsid { asid })?;
        if self.user_roots[slot].is_some() {
            return Err(AddressSpaceError::AsidAlreadyActive { asid });
        }
        let ea_pdpt = self
            .agent_entry_area_pdpt
            .ok_or(AddressSpaceError::InvalidAddress)?
            .get();

        let mut tracked = QuotaTrackedMem::new(mem, &mut self.quota);
        let root_nz = alloc_nonzero_root(&mut tracked, ea_pdpt)?;
        let root_hpa = root_nz.get();

        if let Err(err) = link_entry_area(&mut tracked, root_hpa, ea_pdpt) {
            tracked.free_frame(root_hpa);
            return Err(map_pt_err(err));
        }

        if let Err(err) = verify_entry_area_invariants(&tracked, root_hpa) {
            unlink_entry_area(&mut tracked, root_hpa);
            tracked.free_frame(root_hpa);
            return Err(AddressSpaceError::Isolation(IsolationError::EntryArea(err)));
        }

        self.user_roots[slot] = Some(root_nz);
        Ok(AsidRoot {
            asid,
            pcid: asid,
            root_hpa,
        })
    }

    /// Tears down an active user-ASID root (`1..=MAX_USER_ASIDS`), reclaiming all lower-half
    /// 4 KiB leaf/intermediate tables via [`PageTableRoot::unmap_range_bounded`] (O(1)
    /// `live_count` reclamation) and returning the `PML4` frame to the partition quota.
    ///
    /// The shared per-core entry-area `PDPT` at `PML4[511]` is unlinked without being freed.
    /// Callers must issue `INVPCID` for `asid` before reusing it on bare metal (`HV14`).
    pub fn destroy_user_asid<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        asid: u16,
    ) -> Result<FrameId, AddressSpaceError> {
        if self.kind != PartitionKind::Agent {
            return Err(AddressSpaceError::UnsupportedForPartition0);
        }
        let slot = user_asid_slot(asid).ok_or(AddressSpaceError::InvalidAsid { asid })?;
        let root_hpa = self.user_roots[slot]
            .take()
            .ok_or(AddressSpaceError::AsidNotActive { asid })?
            .get();

        let mut tracked = QuotaTrackedMem::new(mem, &mut self.quota);
        reclaim_user_lower_half(&mut tracked, root_hpa);
        unlink_entry_area(&mut tracked, root_hpa);
        debug_assert_eq!(tracked.live_count(root_hpa), 0);
        tracked.free_frame(root_hpa);
        Ok(root_hpa)
    }

    /// Consumes this address space, destroying all active user-ASID roots and all
    /// kernel / Partition 0 worker roots and returning every charged page-table frame
    /// back to the partition quota.
    ///
    /// The shared per-core entry-area `PDPT` frames at `PML4[511]` are never freed.
    pub fn destroy_all<M: PageTableMemory>(mut self, mem: &mut M) {
        if self.kind == PartitionKind::Agent {
            for asid in 1..=MAX_USER_ASIDS {
                if self.user_root(asid).is_some() {
                    let _ = self.destroy_user_asid(mem, asid);
                }
            }
            if let Some(root_nz) = self.agent_root.take() {
                let mut tracked = QuotaTrackedMem::new(mem, &mut self.quota);
                reclaim_and_free_root(&mut tracked, root_nz.get());
            }
        } else {
            let mut tracked = QuotaTrackedMem::new(mem, &mut self.quota);
            for slot in &mut self.p0_worker_roots {
                if let Some(root_nz) = slot.take() {
                    reclaim_and_free_root(&mut tracked, root_nz.get());
                }
            }
        }
        debug_assert_eq!(self.quota.used_frames(), 0);
    }
}

/// Fixed-capacity table storing [`PartitionAddressSpace`] entries indexed directly
/// by `partition_id` (`0..MAX_PARTITIONS`), supporting sparse agent ID sets with
/// zero heap allocation.
///
/// Deliberately does **not** implement `Clone` so frame ownership remains unique.
#[derive(Debug, PartialEq, Eq)]
pub struct AddressSpaceSet {
    slots: [Option<PartitionAddressSpace>; MAX_PARTITIONS],
}

impl Default for AddressSpaceSet {
    fn default() -> Self {
        Self::new()
    }
}

impl AddressSpaceSet {
    /// Creates an empty [`AddressSpaceSet`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_PARTITIONS],
        }
    }

    /// Initializes Partition 0's per-worker roots in slot `0`.
    ///
    /// Returns [`AddressSpaceError::PartitionAlreadyInitialized`] if slot `0` is
    /// already occupied.
    pub fn init_partition0<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        map: &StaticPartitionMap,
        worker_entry_area_pdpts: &[FrameId],
        r0_prot: P0ProtLayout,
    ) -> Result<&mut PartitionAddressSpace, AddressSpaceError> {
        if self.slots[0].is_some() {
            return Err(AddressSpaceError::PartitionAlreadyInitialized { partition_id: 0 });
        }
        let space =
            PartitionAddressSpace::new_partition0(mem, map, worker_entry_area_pdpts, r0_prot)?;
        self.slots[0] = Some(space);
        self.slots[0]
            .as_mut()
            .ok_or(AddressSpaceError::MissingPartition0)
    }

    /// Initializes agent `partition_id`'s kernel-ASID root in slot `partition_id`.
    ///
    /// Works with sparse agent IDs (e.g., `[1, 3]`). Returns
    /// [`AddressSpaceError::PartitionAlreadyInitialized`] on duplicate initialization.
    pub fn init_agent<M, F>(
        &mut self,
        mem: &mut M,
        map: &StaticPartitionMap,
        partition_id: u16,
        entry_area_pdpt_hpa: FrameId,
        prot_for_gpa: F,
    ) -> Result<&mut PartitionAddressSpace, AddressSpaceError>
    where
        M: PageTableMemory,
        F: Fn(u64) -> ProtFlags,
    {
        let idx = usize::from(partition_id);
        if partition_id == 0 || idx >= MAX_PARTITIONS {
            return Err(AddressSpaceError::InvalidAgentPartition { partition_id });
        }
        if self.slots[idx].is_some() {
            return Err(AddressSpaceError::PartitionAlreadyInitialized { partition_id });
        }
        let space = PartitionAddressSpace::new_agent(
            mem,
            map,
            partition_id,
            entry_area_pdpt_hpa,
            prot_for_gpa,
        )?;
        self.slots[idx] = Some(space);
        self.slots[idx]
            .as_mut()
            .ok_or(AddressSpaceError::InvalidAgentPartition { partition_id })
    }

    /// Removes partition `partition_id` from its slot and destroys all of its roots,
    /// returning `true` if a partition was present and destroyed.
    pub fn destroy_partition<M: PageTableMemory>(
        &mut self,
        partition_id: u16,
        mem: &mut M,
    ) -> bool {
        let Some(slot) = self.slots.get_mut(usize::from(partition_id)) else {
            return false;
        };
        if let Some(space) = slot.take() {
            space.destroy_all(mem);
            true
        } else {
            false
        }
    }

    /// Returns a shared reference to partition `partition_id`'s address space.
    #[must_use]
    pub fn get(&self, partition_id: u16) -> Option<&PartitionAddressSpace> {
        self.slots.get(usize::from(partition_id))?.as_ref()
    }

    /// Returns a mutable reference to partition `partition_id`'s address space.
    pub fn get_mut(&mut self, partition_id: u16) -> Option<&mut PartitionAddressSpace> {
        self.slots.get_mut(usize::from(partition_id))?.as_mut()
    }

    /// Returns the number of initialized partitions (including Partition 0 if present).
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no partitions are initialized.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Verifies slot-index consistency and [`verify_partition_isolation`] on every
    /// initialized partition in this set.
    pub fn verify_all_isolation<M: PageTableMemory>(
        &self,
        mem: &M,
        map: &StaticPartitionMap,
    ) -> Result<(), IsolationError> {
        for (slot_idx, slot) in self.slots.iter().enumerate() {
            if let Some(space) = slot {
                if usize::from(space.partition_id()) != slot_idx {
                    return Err(IsolationError::UnknownPartition {
                        partition_id: space.partition_id(),
                    });
                }
                verify_partition_isolation(mem, map, space)?;
            }
        }
        Ok(())
    }

    /// Destroys every initialized partition address space and clears all slots.
    pub fn destroy_all<M: PageTableMemory>(&mut self, mem: &mut M) {
        for slot in &mut self.slots {
            if let Some(space) = slot.take() {
                space.destroy_all(mem);
            }
        }
    }
}

/// Verifies spatial isolation, `U/S = 1` lower-half confinement, upper-half cleanliness,
/// W^X, exact static-root `hpa == expected(vaddr)` / leaf-granularity rules, and
/// [`verify_entry_area_invariants`] for all kernel / worker roots and all active
/// user-ASID roots belonging to `space`.
pub fn verify_partition_isolation<M: PageTableMemory>(
    mem: &M,
    map: &StaticPartitionMap,
    space: &PartitionAddressSpace,
) -> Result<(), IsolationError> {
    let part = map
        .partition(space.partition_id)
        .filter(|p| p.kind == space.kind && p.hpa == space.hpa)
        .ok_or(IsolationError::UnknownPartition {
            partition_id: space.partition_id,
        })?;

    match space.kind {
        PartitionKind::Agent => {
            let root = space
                .agent_kernel_root()
                .ok_or(IsolationError::MissingKernelRoot {
                    partition_id: space.partition_id,
                    worker_idx: 0,
                })?;
            let expected_pdpt =
                space
                    .entry_area_pdpt_hpa(0)
                    .ok_or(IsolationError::MismatchedEntryAreaPdpt {
                        partition_id: space.partition_id,
                        worker_idx: 0,
                        expected_pdpt_hpa: 0,
                        actual_pdpt_hpa: PageTableEntry(
                            mem.read_entry(root.root_hpa, ENTRY_AREA_PML4_INDEX),
                        )
                        .addr(),
                    })?;
            verify_static_root_isolation(
                mem,
                map,
                part,
                root.root_hpa,
                StaticRootExpectation::AgentKernel,
            )?;
            verify_entry_area_pdpt_match(mem, space.partition_id, 0, root.root_hpa, expected_pdpt)?;
            for asid in 1..=MAX_USER_ASIDS {
                if let Some(user_root) = space.user_root(asid) {
                    verify_root_isolation(mem, map, part, user_root.root_hpa)?;
                    verify_entry_area_pdpt_match(
                        mem,
                        space.partition_id,
                        0,
                        user_root.root_hpa,
                        expected_pdpt,
                    )?;
                }
            }
        }
        PartitionKind::Partition0 => {
            if space.p0_worker_count != map.p0_worker_count {
                return Err(IsolationError::MissingKernelRoot {
                    partition_id: 0,
                    worker_idx: space.p0_worker_count,
                });
            }
            let expected = StaticRootExpectation::Partition0 {
                dma_window_base: space.p0_dma_window_base,
                r0_prot: space.p0_prot_layout,
                mapped_agents_mask: space.p0_mapped_agents_mask,
            };
            for worker_idx in 0..space.p0_worker_count {
                let root =
                    space
                        .kernel_root(worker_idx)
                        .ok_or(IsolationError::MissingKernelRoot {
                            partition_id: 0,
                            worker_idx,
                        })?;
                let expected_pdpt = space.entry_area_pdpt_hpa(worker_idx).ok_or(
                    IsolationError::MismatchedEntryAreaPdpt {
                        partition_id: 0,
                        worker_idx,
                        expected_pdpt_hpa: 0,
                        actual_pdpt_hpa: PageTableEntry(
                            mem.read_entry(root.root_hpa, ENTRY_AREA_PML4_INDEX),
                        )
                        .addr(),
                    },
                )?;
                verify_static_root_isolation(mem, map, part, root.root_hpa, expected)?;
                verify_entry_area_pdpt_match(mem, 0, worker_idx, root.root_hpa, expected_pdpt)?;
            }
        }
    }

    Ok(())
}

fn verify_entry_area_pdpt_match<M: PageTableMemory>(
    mem: &M,
    partition_id: u16,
    worker_idx: usize,
    root_hpa: FrameId,
    expected_pdpt_hpa: FrameId,
) -> Result<(), IsolationError> {
    let actual_pdpt_hpa = PageTableEntry(mem.read_entry(root_hpa, ENTRY_AREA_PML4_INDEX)).addr();
    if actual_pdpt_hpa != expected_pdpt_hpa {
        return Err(IsolationError::MismatchedEntryAreaPdpt {
            partition_id,
            worker_idx,
            expected_pdpt_hpa,
            actual_pdpt_hpa,
        });
    }
    Ok(())
}

/// Verifies isolation, W^X, exact static-root `hpa == expected(vaddr)`, leaf size
/// (`4 KiB` only inside the typed prefix, `2 MiB` everywhere else), and
/// `NX` on all 2 MiB DMA/untyped leaves for a static `asid = 0` or Partition 0 root.
pub fn verify_static_root_isolation<M: PageTableMemory>(
    mem: &M,
    map: &StaticPartitionMap,
    part: &PartitionSlice,
    root_hpa: FrameId,
    expectation: StaticRootExpectation,
) -> Result<(), IsolationError> {
    verify_root_with_expectation(mem, map, part, root_hpa, Some(expectation))
}

/// Verifies isolation, W^X, `U/S = 1`, upper-half cleanliness, and entry-area
/// invariants for any single `CR3` root belonging to `part` (e.g., user ASIDs).
pub fn verify_root_isolation<M: PageTableMemory>(
    mem: &M,
    map: &StaticPartitionMap,
    part: &PartitionSlice,
    root_hpa: FrameId,
) -> Result<(), IsolationError> {
    verify_root_with_expectation(mem, map, part, root_hpa, None)
}

fn verify_root_with_expectation<M: PageTableMemory>(
    mem: &M,
    map: &StaticPartitionMap,
    part: &PartitionSlice,
    root_hpa: FrameId,
    static_expectation: Option<StaticRootExpectation>,
) -> Result<(), IsolationError> {
    if root_hpa == 0 || !is_valid_phys_4k(root_hpa) {
        return Err(IsolationError::InvalidRootAddress);
    }

    verify_entry_area_invariants(mem, root_hpa).map_err(IsolationError::EntryArea)?;

    for i4 in USER_PML4_ENTRIES..ENTRIES_PER_TABLE {
        if i4 == ENTRY_AREA_PML4_INDEX {
            continue;
        }
        if PageTableEntry(mem.read_entry(root_hpa, i4)).is_present() {
            return Err(IsolationError::UpperHalfMapping { pml4_index: i4 });
        }
    }

    for i4 in 0..USER_PML4_ENTRIES {
        let pml4e = PageTableEntry(mem.read_entry(root_hpa, i4));
        if !pml4e.is_present() {
            continue;
        }
        let va4 = (i4 as u64) * PML4_SPAN;
        if !pml4e.is_user() {
            return Err(IsolationError::MissingUserBit { vaddr: va4 });
        }
        if pml4e.is_huge() {
            return Err(IsolationError::UnexpectedHugeUpperEntry { vaddr: va4 });
        }

        let pdpt_hpa = pml4e.addr();
        for i3 in 0..ENTRIES_PER_TABLE {
            let pdpte = PageTableEntry(mem.read_entry(pdpt_hpa, i3));
            if !pdpte.is_present() {
                continue;
            }
            let va3 = va4 + (i3 as u64) * PDPT_SPAN;
            if !pdpte.is_user() {
                return Err(IsolationError::MissingUserBit { vaddr: va3 });
            }
            if pdpte.is_huge() {
                return Err(IsolationError::UnexpectedHugeUpperEntry { vaddr: va3 });
            }

            let pd_hpa = pdpte.addr();
            for i2 in 0..ENTRIES_PER_TABLE {
                let pde = PageTableEntry(mem.read_entry(pd_hpa, i2));
                if !pde.is_present() {
                    continue;
                }
                let va2 = va3 + (i2 as u64) * PD_SPAN;
                if !pde.is_user() {
                    return Err(IsolationError::MissingUserBit { vaddr: va2 });
                }
                if pde.is_huge() {
                    let hpa = pde.addr() & !(LARGE_PAGE_SIZE - 1);
                    if pde.is_writable() && !pde.is_nx() {
                        return Err(IsolationError::WritableExecutableLeaf { vaddr: va2 });
                    }
                    verify_leaf_allowed(
                        map,
                        part,
                        va2,
                        hpa,
                        LARGE_PAGE_SIZE,
                        true,
                        pde.is_nx(),
                        static_expectation,
                    )?;
                    continue;
                }

                let pt_hpa = pde.addr();
                for i1 in 0..ENTRIES_PER_TABLE {
                    let pte = PageTableEntry(mem.read_entry(pt_hpa, i1));
                    if !pte.is_present() {
                        continue;
                    }
                    let va1 = va2 + (i1 as u64) * PT_SPAN;
                    if !pte.is_user() {
                        return Err(IsolationError::MissingUserBit { vaddr: va1 });
                    }
                    if pte.is_writable() && !pte.is_nx() {
                        return Err(IsolationError::WritableExecutableLeaf { vaddr: va1 });
                    }
                    verify_leaf_allowed(
                        map,
                        part,
                        va1,
                        pte.addr(),
                        PAGE_SIZE,
                        false,
                        pte.is_nx(),
                        static_expectation,
                    )?;
                }
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_leaf_allowed(
    map: &StaticPartitionMap,
    part: &PartitionSlice,
    vaddr: u64,
    hpa: u64,
    len: u64,
    is_huge: bool,
    is_nx: bool,
    static_expectation: Option<StaticRootExpectation>,
) -> Result<(), IsolationError> {
    let leaf = HpaRange::new(hpa, len);
    if leaf.end().is_none() {
        return Err(IsolationError::UnauthorizedPhysicalFrame {
            partition_id: part.partition_id,
            vaddr,
            hpa,
            len,
        });
    }

    if leaf.overlaps(&map.hv_reserved)
        || leaf.overlaps(&map.swiotlb)
        || leaf.overlaps(&map.pt_pool.hpa)
    {
        return Err(IsolationError::AliasesForbiddenRegion {
            partition_id: part.partition_id,
            vaddr,
            hpa,
        });
    }

    let limit = map.partition_count.min(MAX_PARTITIONS);
    match part.kind {
        PartitionKind::Agent => {
            if !part.hpa.contains_range(&leaf) {
                return Err(IsolationError::UnauthorizedPhysicalFrame {
                    partition_id: part.partition_id,
                    vaddr,
                    hpa,
                    len,
                });
            }
            for other in map.partitions[..limit].iter().flatten() {
                if other.partition_id != part.partition_id && leaf.overlaps(&other.hpa) {
                    return Err(IsolationError::UnauthorizedPhysicalFrame {
                        partition_id: part.partition_id,
                        vaddr,
                        hpa,
                        len,
                    });
                }
            }
            if matches!(static_expectation, Some(StaticRootExpectation::AgentKernel)) {
                let expected_huge = vaddr >= part.kernel_typed_len;
                if is_huge != expected_huge {
                    return Err(IsolationError::UnexpectedLeafSize { vaddr, is_huge });
                }
                if is_huge && !is_nx {
                    return Err(IsolationError::UnexpectedExecutableDataLeaf { vaddr });
                }
                let expected_hpa = part.hpa.base.checked_add(vaddr).ok_or(
                    IsolationError::UnauthorizedPhysicalFrame {
                        partition_id: part.partition_id,
                        vaddr,
                        hpa,
                        len,
                    },
                )?;
                if vaddr >= part.hpa.len || hpa != expected_hpa {
                    return Err(IsolationError::UnexpectedPhysicalMapping {
                        partition_id: part.partition_id,
                        vaddr,
                        expected_hpa,
                        actual_hpa: hpa,
                    });
                }
            }
            Ok(())
        }
        PartitionKind::Partition0 => {
            // Always verify allowed HPA set and reject private agent memory first.
            let in_r0 = part.hpa.contains_range(&leaf);
            let mut in_any_dma = false;
            if !in_r0 {
                for agent in map.partitions[..limit].iter().flatten() {
                    if agent.kind != PartitionKind::Agent {
                        continue;
                    }
                    if let Some(dma) = map.agent_dma_hpa(agent.partition_id) {
                        if dma.contains_range(&leaf) {
                            in_any_dma = true;
                            break;
                        }
                    }
                    if leaf.overlaps(&agent.hpa) {
                        return Err(IsolationError::AliasesAgentPrivateMemory {
                            agent_id: agent.partition_id,
                            vaddr,
                            hpa,
                        });
                    }
                }
                if !in_any_dma {
                    return Err(IsolationError::UnauthorizedPhysicalFrame {
                        partition_id: part.partition_id,
                        vaddr,
                        hpa,
                        len,
                    });
                }
            }

            if let Some(StaticRootExpectation::Partition0 {
                dma_window_base,
                r0_prot,
                mapped_agents_mask,
            }) = static_expectation
            {
                if vaddr < part.hpa.len {
                    let expected_huge = vaddr >= r0_prot.typed_len;
                    if is_huge != expected_huge {
                        return Err(IsolationError::UnexpectedLeafSize { vaddr, is_huge });
                    }
                    if is_huge && !is_nx {
                        return Err(IsolationError::UnexpectedExecutableDataLeaf { vaddr });
                    }
                    let expected_hpa = part.hpa.base.checked_add(vaddr).ok_or(
                        IsolationError::UnauthorizedPhysicalFrame {
                            partition_id: 0,
                            vaddr,
                            hpa,
                            len,
                        },
                    )?;
                    if hpa != expected_hpa {
                        return Err(IsolationError::UnexpectedPhysicalMapping {
                            partition_id: 0,
                            vaddr,
                            expected_hpa,
                            actual_hpa: hpa,
                        });
                    }
                } else {
                    if !is_huge {
                        return Err(IsolationError::UnexpectedLeafSize { vaddr, is_huge });
                    }
                    if !is_nx {
                        return Err(IsolationError::UnexpectedExecutableDataLeaf { vaddr });
                    }
                    let rel = vaddr.checked_sub(dma_window_base).ok_or(
                        IsolationError::UnauthorizedPhysicalFrame {
                            partition_id: 0,
                            vaddr,
                            hpa,
                            len,
                        },
                    )?;
                    let slot = rel / AGENT_DMA_ARENA_SIZE;
                    let agent_id_u64 = slot.saturating_add(1);
                    if agent_id_u64 > (MAX_AGENTS as u64) {
                        return Err(IsolationError::UnauthorizedPhysicalFrame {
                            partition_id: 0,
                            vaddr,
                            hpa,
                            len,
                        });
                    }
                    let agent_id = agent_id_u64 as u16;
                    if !is_agent_mapped(mapped_agents_mask, agent_id) {
                        return Err(IsolationError::UnauthorizedPhysicalFrame {
                            partition_id: 0,
                            vaddr,
                            hpa,
                            len,
                        });
                    }
                    let Some(dma_hpa) = map.agent_dma_hpa(agent_id) else {
                        return Err(IsolationError::UnauthorizedPhysicalFrame {
                            partition_id: 0,
                            vaddr,
                            hpa,
                            len,
                        });
                    };
                    let off_in_dma = rel % AGENT_DMA_ARENA_SIZE;
                    let expected_hpa = dma_hpa.base.checked_add(off_in_dma).ok_or(
                        IsolationError::UnauthorizedPhysicalFrame {
                            partition_id: 0,
                            vaddr,
                            hpa,
                            len,
                        },
                    )?;
                    if hpa != expected_hpa {
                        return Err(IsolationError::UnexpectedPhysicalMapping {
                            partition_id: 0,
                            vaddr,
                            expected_hpa,
                            actual_hpa: hpa,
                        });
                    }
                }
            }

            Ok(())
        }
    }
}

fn build_agent_kernel_root<M, F>(
    mem: &mut M,
    slice: &PartitionSlice,
    entry_area_pdpt_hpa: FrameId,
    prot_for_gpa: F,
) -> Result<NonZeroU64, AddressSpaceError>
where
    M: PageTableMemory,
    F: Fn(u64) -> ProtFlags,
{
    let root_nz = alloc_nonzero_root(mem, entry_area_pdpt_hpa)?;
    let root_hpa = root_nz.get();
    if let Err(err) = link_entry_area(mem, root_hpa, entry_area_pdpt_hpa) {
        mem.free_frame(root_hpa);
        return Err(map_pt_err(err));
    }

    let rw_nx = ProtFlags::READ.union(ProtFlags::WRITE);

    // 1. Map [KERNEL_TYPED_MEM] with 4 KiB user leaves (U/S = 1), enforcing W^X.
    if let Err(err) = map_typed_4k_range(
        mem,
        root_hpa,
        slice.hpa.base,
        slice.kernel_typed_len,
        prot_for_gpa,
    ) {
        reclaim_and_free_root(mem, root_hpa);
        return Err(err);
    }

    // 2. Map [STATIC_DMA_ARENA] with 2 MiB user leaves (U/S = 1, RW, NX).
    let dma_end = slice
        .dma_offset
        .checked_add(AGENT_DMA_ARENA_SIZE)
        .ok_or_else(|| {
            reclaim_and_free_root(mem, root_hpa);
            AddressSpaceError::InvalidAddress
        })?;
    if let Err(err) = map_identity_2m_range(
        mem,
        root_hpa,
        slice.hpa.base,
        slice.dma_offset,
        dma_end,
        rw_nx,
    ) {
        reclaim_and_free_root(mem, root_hpa);
        return Err(err);
    }

    // 3. Map [USER_AND_CACHE_UNTYPED] (both before and after DMA if dma_offset > kernel_typed_len)
    //    with 2 MiB user leaves (U/S = 1, RW, NX).
    if slice.dma_offset > slice.kernel_typed_len {
        if let Err(err) = map_identity_2m_range(
            mem,
            root_hpa,
            slice.hpa.base,
            slice.kernel_typed_len,
            slice.dma_offset,
            rw_nx,
        ) {
            reclaim_and_free_root(mem, root_hpa);
            return Err(err);
        }
    }
    if dma_end < slice.hpa.len {
        if let Err(err) =
            map_identity_2m_range(mem, root_hpa, slice.hpa.base, dma_end, slice.hpa.len, rw_nx)
        {
            reclaim_and_free_root(mem, root_hpa);
            return Err(err);
        }
    }

    Ok(root_nz)
}

fn build_partition0_root<M: PageTableMemory>(
    mem: &mut M,
    map: &StaticPartitionMap,
    p0: &PartitionSlice,
    dma_window_base: u64,
    r0_prot: P0ProtLayout,
    entry_area_pdpt_hpa: FrameId,
) -> Result<NonZeroU64, AddressSpaceError> {
    let root_nz = alloc_nonzero_root(mem, entry_area_pdpt_hpa)?;
    let root_hpa = root_nz.get();
    if let Err(err) = link_entry_area(mem, root_hpa, entry_area_pdpt_hpa) {
        mem.free_frame(root_hpa);
        return Err(map_pt_err(err));
    }

    let rw_nx = ProtFlags::READ.union(ProtFlags::WRITE);

    // 1. Map Partition 0's optional 4 KiB W^X ELF prefix [0, r0_prot.typed_len).
    if r0_prot.typed_len > 0 {
        if let Err(err) = map_typed_4k_range(mem, root_hpa, p0.hpa.base, r0_prot.typed_len, |gpa| {
            r0_prot.prot_for_gpa(gpa)
        }) {
            reclaim_and_free_root(mem, root_hpa);
            return Err(err);
        }
    }

    // 2. Map remainder of Partition 0's own slice R_0 with 2 MiB RW/NX user leaves.
    if r0_prot.typed_len < p0.hpa.len {
        if let Err(err) = map_identity_2m_range(
            mem,
            root_hpa,
            p0.hpa.base,
            r0_prot.typed_len,
            p0.hpa.len,
            rw_nx,
        ) {
            reclaim_and_free_root(mem, root_hpa);
            return Err(err);
        }
    }

    // 3. Map every agent partition k's [STATIC_DMA_ARENA] sub-slice D_k with 2 MiB RW/NX leaves.
    let limit = map.partition_count.min(MAX_PARTITIONS);
    for agent in map.partitions[..limit].iter().flatten() {
        if agent.kind != PartitionKind::Agent {
            continue;
        }
        let Some(dma_hpa) = map.agent_dma_hpa(agent.partition_id) else {
            reclaim_and_free_root(mem, root_hpa);
            return Err(AddressSpaceError::InvalidAgentPartition {
                partition_id: agent.partition_id,
            });
        };
        let Some(dma_va) = p0_dma_window_va(dma_window_base, agent.partition_id) else {
            reclaim_and_free_root(mem, root_hpa);
            return Err(AddressSpaceError::InvalidAddress);
        };
        if let Err(err) =
            map_linear_2m_range(mem, root_hpa, dma_va, dma_hpa.base, dma_hpa.len, rw_nx)
        {
            reclaim_and_free_root(mem, root_hpa);
            return Err(err);
        }
    }

    Ok(root_nz)
}

fn map_typed_4k_range<M, F>(
    mem: &mut M,
    root_hpa: FrameId,
    hpa_base: u64,
    len: u64,
    prot_for_gpa: F,
) -> Result<(), AddressSpaceError>
where
    M: PageTableMemory,
    F: Fn(u64) -> ProtFlags,
{
    if (len & (PAGE_SIZE - 1)) != 0 || len > USER_VA_LIMIT {
        return Err(AddressSpaceError::InvalidAddress);
    }
    let mut gpa = 0u64;
    while gpa < len {
        let prot = prot_for_gpa(gpa);
        if prot == ProtFlags::NONE
            || (prot.contains(ProtFlags::WRITE) && prot.contains(ProtFlags::EXEC))
        {
            return Err(AddressSpaceError::InvalidKernelProt { gpa, prot });
        }
        let hpa = hpa_base
            .checked_add(gpa)
            .ok_or(AddressSpaceError::InvalidAddress)?;
        PageTableRoot::map_4k(mem, root_hpa, gpa, hpa, prot).map_err(map_pt_err)?;
        gpa += PAGE_SIZE;
    }
    Ok(())
}

fn map_identity_2m_range<M: PageTableMemory>(
    mem: &mut M,
    root_hpa: FrameId,
    hpa_base: u64,
    start_gpa: u64,
    end_gpa: u64,
    prot: ProtFlags,
) -> Result<(), AddressSpaceError> {
    if start_gpa > end_gpa {
        return Err(AddressSpaceError::InvalidAddress);
    }
    let len = end_gpa - start_gpa;
    let phys_start = hpa_base
        .checked_add(start_gpa)
        .ok_or(AddressSpaceError::InvalidAddress)?;
    map_linear_2m_range(mem, root_hpa, start_gpa, phys_start, len, prot)
}

fn map_linear_2m_range<M: PageTableMemory>(
    mem: &mut M,
    root_hpa: FrameId,
    vaddr_start: u64,
    hpa_start: u64,
    len: u64,
    prot: ProtFlags,
) -> Result<(), AddressSpaceError> {
    if (vaddr_start & (LARGE_PAGE_SIZE - 1)) != 0
        || (hpa_start & (LARGE_PAGE_SIZE - 1)) != 0
        || (len & (LARGE_PAGE_SIZE - 1)) != 0
    {
        return Err(AddressSpaceError::InvalidAddress);
    }
    let vaddr_end = vaddr_start
        .checked_add(len)
        .ok_or(AddressSpaceError::InvalidAddress)?;
    if hpa_start.checked_add(len).is_none() || vaddr_end > USER_VA_LIMIT {
        return Err(AddressSpaceError::InvalidAddress);
    }

    let mut off = 0u64;
    while off < len {
        PageTableRoot::map_static_2m(
            mem,
            root_hpa,
            vaddr_start + off,
            hpa_start + off,
            prot,
            true,
        )
        .map_err(map_pt_err)?;
        off += LARGE_PAGE_SIZE;
    }
    Ok(())
}

fn validate_nonzero_frame(hpa: FrameId) -> Result<NonZeroU64, AddressSpaceError> {
    if !is_valid_phys_4k(hpa) {
        return Err(AddressSpaceError::InvalidAddress);
    }
    NonZeroU64::new(hpa).ok_or(AddressSpaceError::InvalidAddress)
}

fn alloc_nonzero_root<M: PageTableMemory>(
    mem: &mut M,
    entry_area_pdpt_hpa: FrameId,
) -> Result<NonZeroU64, AddressSpaceError> {
    if entry_area_pdpt_hpa == 0 || !is_valid_phys_4k(entry_area_pdpt_hpa) {
        return Err(AddressSpaceError::InvalidAddress);
    }
    let root_hpa = mem.alloc_zeroed_frame().map_err(map_pt_err)?;
    let Some(root_nz) = NonZeroU64::new(root_hpa) else {
        mem.free_frame(root_hpa);
        return Err(AddressSpaceError::InvalidAddress);
    };
    if !is_valid_phys_4k(root_hpa) || root_hpa == entry_area_pdpt_hpa {
        mem.free_frame(root_hpa);
        return Err(AddressSpaceError::InvalidAddress);
    }
    Ok(root_nz)
}

fn compute_mapped_agents_mask(map: &StaticPartitionMap) -> u64 {
    let limit = map.partition_count.min(MAX_PARTITIONS);
    let mut mask = 0u64;
    for part in map.partitions[..limit].iter().flatten() {
        if part.kind == PartitionKind::Agent
            && part.partition_id >= 1
            && (part.partition_id as usize) <= MAX_AGENTS
        {
            mask |= 1u64 << (part.partition_id - 1);
        }
    }
    mask
}

const fn is_agent_mapped(mask: u64, agent_id: u16) -> bool {
    if agent_id == 0 || (agent_id as usize) > MAX_AGENTS {
        return false;
    }
    (mask & (1u64 << (agent_id - 1))) != 0
}

const fn user_asid_slot(asid: u16) -> Option<usize> {
    if asid >= 1 && asid <= MAX_USER_ASIDS {
        Some((asid - 1) as usize)
    } else {
        None
    }
}

const fn map_pt_err(err: HvStatus) -> AddressSpaceError {
    match err {
        HvStatus::Enomem => AddressSpaceError::QuotaExhausted,
        other => AddressSpaceError::PageTable(other),
    }
}

fn unlink_entry_area<M: PageTableMemory>(mem: &mut M, root_hpa: FrameId) {
    let pml4e = PageTableEntry(mem.read_entry(root_hpa, ENTRY_AREA_PML4_INDEX));
    if pml4e.is_present() {
        mem.write_entry(root_hpa, ENTRY_AREA_PML4_INDEX, 0);
        let next = mem.live_count(root_hpa).saturating_sub(1);
        mem.set_live_count(root_hpa, next);
    }
}

fn reclaim_user_lower_half<M: PageTableMemory>(mem: &mut M, root_hpa: FrameId) {
    let has_entry_area =
        PageTableEntry(mem.read_entry(root_hpa, ENTRY_AREA_PML4_INDEX)).is_present();
    let target_live = u16::from(has_entry_area);
    let mut vaddr = 0u64;
    while vaddr < USER_VA_LIMIT && mem.live_count(root_hpa) > target_live {
        let progress = PageTableRoot::unmap_range_bounded(
            mem,
            root_hpa,
            vaddr,
            USER_VA_LIMIT - vaddr,
            MMU_WORK_BUDGET,
        );
        if progress.status != HvStatus::Ok.as_u32() || progress.resume_vaddr <= vaddr {
            reclaim_static_lower_half(mem, root_hpa);
            return;
        }
        vaddr = progress.resume_vaddr;
    }
}

fn reclaim_table_subtree<M: PageTableMemory>(mem: &mut M, table_hpa: FrameId, level: u8) {
    let entries = if level == 4 {
        USER_PML4_ENTRIES
    } else {
        ENTRIES_PER_TABLE
    };
    for idx in 0..entries {
        if mem.live_count(table_hpa) == 0 {
            break;
        }
        let entry = PageTableEntry(mem.read_entry(table_hpa, idx));
        if !entry.is_present() {
            continue;
        }
        if level > 1 && !entry.is_huge() {
            let child = entry.addr();
            reclaim_table_subtree(mem, child, level - 1);
            mem.free_frame(child);
        }
        mem.write_entry(table_hpa, idx, 0);
        let next = mem.live_count(table_hpa).saturating_sub(1);
        mem.set_live_count(table_hpa, next);
    }
}

fn reclaim_static_lower_half<M: PageTableMemory>(mem: &mut M, root_hpa: FrameId) {
    let has_entry_area =
        PageTableEntry(mem.read_entry(root_hpa, ENTRY_AREA_PML4_INDEX)).is_present();
    let target_live = u16::from(has_entry_area);
    if mem.live_count(root_hpa) <= target_live {
        return;
    }
    for i4 in 0..USER_PML4_ENTRIES {
        if mem.live_count(root_hpa) <= target_live {
            break;
        }
        let pml4e = PageTableEntry(mem.read_entry(root_hpa, i4));
        if !pml4e.is_present() {
            continue;
        }
        if !pml4e.is_huge() {
            let pdpt = pml4e.addr();
            reclaim_table_subtree(mem, pdpt, 3);
            mem.free_frame(pdpt);
        }
        mem.write_entry(root_hpa, i4, 0);
        let next = mem.live_count(root_hpa).saturating_sub(1);
        mem.set_live_count(root_hpa, next);
    }
}

fn reclaim_and_free_root<M: PageTableMemory>(mem: &mut M, root_hpa: FrameId) {
    reclaim_static_lower_half(mem, root_hpa);
    unlink_entry_area(mem, root_hpa);
    debug_assert_eq!(mem.live_count(root_hpa), 0);
    mem.free_frame(root_hpa);
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::BTreeMap;
    use std::vec::Vec;

    use crate::entry_area::{build_entry_area_pdpt, EntryAreaFrames, ENTRY_AREA_VA};
    use crate::page_table::{
        encode_static_leaf_2m, pd_index, pdpt_index, pml4_index, pt_index, PTE_HUGE, PTE_NX,
        PTE_USER, PTE_WRITABLE,
    };
    use crate::partition_map::{PtFramePool, AGENT_FIXED_KERNEL_MEM, P0_PT_QUOTA_FRAMES};

    use super::*;

    struct TestPtMem {
        frames: BTreeMap<FrameId, [u64; ENTRIES_PER_TABLE]>,
        live_counts: BTreeMap<FrameId, u16>,
        next_hpa: FrameId,
        pool_limit: usize,
        alloc_count: usize,
        free_count: usize,
    }

    impl TestPtMem {
        fn new(pool_limit: usize) -> Self {
            Self {
                frames: BTreeMap::new(),
                live_counts: BTreeMap::new(),
                next_hpa: 0x04A0_0000,
                pool_limit,
                alloc_count: 0,
                free_count: 0,
            }
        }

        fn live_frames(&self) -> usize {
            self.frames.len()
        }

        fn assert_live_counts_exact(&self) {
            for (&hpa, entries) in &self.frames {
                let actual = entries.iter().filter(|&&e| (e & 1) != 0).count() as u16;
                assert_eq!(
                    self.live_counts[&hpa], actual,
                    "live_count mismatch on frame {hpa:#x}"
                );
            }
        }
    }

    impl PageTableMemory for TestPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            if self.frames.len() >= self.pool_limit {
                return Err(HvStatus::Enomem);
            }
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
            assert!(self.frames.remove(&frame_hpa).is_some());
            self.free_count += 1;
        }

        fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
            assert!(index < ENTRIES_PER_TABLE);
            self.frames
                .get(&table_hpa)
                .unwrap_or_else(|| panic!("read unknown frame {table_hpa:#x}"))[index]
        }

        fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
            assert!(index < ENTRIES_PER_TABLE);
            self.frames
                .get_mut(&table_hpa)
                .unwrap_or_else(|| panic!("write unknown frame {table_hpa:#x}"))[index] = entry;
        }

        fn live_count(&self, table_hpa: FrameId) -> u16 {
            *self
                .live_counts
                .get(&table_hpa)
                .unwrap_or_else(|| panic!("live_count unknown frame {table_hpa:#x}"))
        }

        fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
            assert!(usize::from(count) <= ENTRIES_PER_TABLE);
            *self
                .live_counts
                .get_mut(&table_hpa)
                .unwrap_or_else(|| panic!("set_live_count unknown frame {table_hpa:#x}")) = count;
        }
    }

    fn sample_entry_area_frames(base: u64) -> EntryAreaFrames {
        let mut cursor = base;
        let mut next = || {
            let f = cursor;
            cursor += PAGE_SIZE;
            f
        };
        let trampoline_hpa = next();
        let gdt_tss_hpa = next();
        let idt_hpa = next();
        let meta_hpa = next();
        let mut stack = || [next(), next(), next(), next()];
        EntryAreaFrames {
            trampoline_hpa,
            gdt_tss_hpa,
            idt_hpa,
            meta_hpa,
            syscall_stack_hpas: stack(),
            ist_nmi_stack_hpas: stack(),
            ist_db_stack_hpas: stack(),
            ist_df_stack_hpas: stack(),
            ist_mc_stack_hpas: stack(),
            ist_vc_ve_stack_hpas: stack(),
        }
    }

    /// Valid map with sparse agent IDs `[1, 3]` (ID `2` intentionally absent)
    /// and a single Partition 0 worker core `0`.
    fn sparse_agent_map(
        agent_quota: u32,
        p0_quota: u32,
        kernel_typed_len: u64,
    ) -> StaticPartitionMap {
        let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;

        let agent_len = kernel_typed_len + AGENT_DMA_ARENA_SIZE + 4 * LARGE_PAGE_SIZE;
        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(0x0800_0000, 8 * LARGE_PAGE_SIZE), // 16 MiB R_0
            dma_offset: 0,
            kernel_typed_len: 0,
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: p0_quota,
        });
        partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(0x0A00_0000, agent_len),
            dma_offset: kernel_typed_len,
            kernel_typed_len,
            core_id: 1,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: agent_quota,
        });
        partitions[2] = Some(PartitionSlice {
            partition_id: 3,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(0x1000_0000, agent_len),
            dma_offset: kernel_typed_len,
            kernel_typed_len,
            core_id: 2,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: agent_quota,
        });

        let total_quota_bytes = ((p0_quota as u64) + 2 * (agent_quota as u64)) * PAGE_SIZE;
        let pool_len = total_quota_bytes.div_ceil(LARGE_PAGE_SIZE) * LARGE_PAGE_SIZE;

        StaticPartitionMap {
            hv_reserved: HpaRange::new(0x0020_0000, 4 * LARGE_PAGE_SIZE),
            swiotlb: HpaRange::new(0x00A0_0000, 4 * LARGE_PAGE_SIZE),
            pt_pool: PtFramePool::new(HpaRange::new(0x04A0_0000, pool_len)),
            p0_worker_cores,
            p0_worker_count: 1,
            total_cores: 4,
            partitions,
            partition_count: 3,
        }
    }

    /// Valid map with 2 Partition 0 worker cores (`0` and `1`) and agents `1` and `2`.
    fn two_worker_p0_map(p0_quota: u32) -> StaticPartitionMap {
        let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;
        p0_worker_cores[1] = 1;

        let agent_len = LARGE_PAGE_SIZE + AGENT_DMA_ARENA_SIZE + 2 * LARGE_PAGE_SIZE;
        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(0x0800_0000, 8 * LARGE_PAGE_SIZE), // 16 MiB R_0
            dma_offset: 0,
            kernel_typed_len: 0,
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: p0_quota,
        });
        partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(0x0A00_0000, agent_len),
            dma_offset: LARGE_PAGE_SIZE,
            kernel_typed_len: LARGE_PAGE_SIZE,
            core_id: 2,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 64,
        });
        partitions[2] = Some(PartitionSlice {
            partition_id: 2,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(0x0E00_0000, agent_len),
            dma_offset: LARGE_PAGE_SIZE,
            kernel_typed_len: LARGE_PAGE_SIZE,
            core_id: 3,
            vcpu_count: 1,
            p0_worker_id: 1,
            pt_quota_frames: 64,
        });

        let total_quota_bytes = ((p0_quota as u64) + 128) * PAGE_SIZE;
        let pool_len = total_quota_bytes.div_ceil(LARGE_PAGE_SIZE) * LARGE_PAGE_SIZE;

        StaticPartitionMap {
            hv_reserved: HpaRange::new(0x0020_0000, 4 * LARGE_PAGE_SIZE),
            swiotlb: HpaRange::new(0x00A0_0000, 4 * LARGE_PAGE_SIZE),
            pt_pool: PtFramePool::new(HpaRange::new(0x04A0_0000, pool_len)),
            p0_worker_cores,
            p0_worker_count: 2,
            total_cores: 4,
            partitions,
            partition_count: 3,
        }
    }

    #[test]
    fn agent_kernel_asid_16m_typed_mem_uses_8_leaf_pts_and_2m_rest() {
        let map = sparse_agent_map(2048, P0_PT_QUOTA_FRAMES, AGENT_FIXED_KERNEL_MEM);
        assert_eq!(map.validate(), Ok(()));

        let mut mem = TestPtMem::new(4096);
        let ea_pdpt = build_entry_area_pdpt(&mut mem, &sample_entry_area_frames(0x0030_0000))
            .expect("entry area build");
        assert_eq!(mem.live_frames(), 3);

        let layout = KernelTypedProtLayout {
            text_end: 4 * 1024 * 1024,
            rodata_end: 6 * 1024 * 1024,
        };
        assert_eq!(layout.validate(AGENT_FIXED_KERNEL_MEM), Ok(()));

        let space = PartitionAddressSpace::new_agent(&mut mem, &map, 1, ea_pdpt, |gpa| {
            layout.prot_for_gpa(gpa)
        })
        .expect("agent 1 kernel root");

        // 1 PML4 + 1 PDPT + 1 PD + 8 PT (for 16 MiB kernel typed mem) = 11 frames.
        assert_eq!(space.quota().used_frames(), 11);
        let kroot = space.agent_kernel_root().expect("agent kernel root");
        assert_eq!(kroot.asid, 0);
        assert_eq!(kroot.pcid, 0);
        assert_eq!(kroot.cr3_value(), kroot.root_hpa);
        assert_eq!(space.kernel_root(1), None);
        assert_eq!(space.entry_area_pdpt_hpa(0), Some(ea_pdpt));
        assert_eq!(mem.live_frames(), 3 + 11);

        let root = kroot.root_hpa;
        let agent1 = map.partition(1).expect("agent 1");

        let (hpa, flags) = PageTableRoot::translate(&mem, root, 0x0).expect("text mapped");
        assert_eq!(hpa, agent1.hpa.base);
        assert_eq!(
            flags & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER
        );

        let (hpa, flags) = PageTableRoot::translate(&mem, root, 4 * 1024 * 1024).expect("rodata");
        assert_eq!(hpa, agent1.hpa.base + 4 * 1024 * 1024);
        assert_eq!(
            flags & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_NX
        );

        let (hpa, flags) = PageTableRoot::translate(&mem, root, 6 * 1024 * 1024).expect("data");
        assert_eq!(hpa, agent1.hpa.base + 6 * 1024 * 1024);
        assert_eq!(
            flags & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_WRITABLE | PTE_NX
        );

        let dma_va = agent1.dma_offset;
        let (hpa, flags) = PageTableRoot::translate(&mem, root, dma_va).expect("dma mapped");
        assert_eq!(hpa, agent1.hpa.base + dma_va);
        assert_eq!(
            flags & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE
        );

        let untyped_va = dma_va + AGENT_DMA_ARENA_SIZE;
        let (hpa, flags) =
            PageTableRoot::translate(&mem, root, untyped_va).expect("untyped mapped");
        assert_eq!(hpa, agent1.hpa.base + untyped_va);
        assert_eq!(
            flags & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE
        );

        assert_eq!(verify_entry_area_invariants(&mem, root), Ok(()));
        let (_, ea_flags) = PageTableRoot::translate(&mem, root, ENTRY_AREA_VA).expect("ea");
        assert_eq!(ea_flags & PTE_USER, 0);

        assert_eq!(verify_partition_isolation(&mem, &map, &space), Ok(()));
        mem.assert_live_counts_exact();

        space.destroy_all(&mut mem);
        assert_eq!(mem.live_frames(), 3);
    }

    #[test]
    fn sparse_ids_partition0_maps_r0_and_d1_d3_and_strict_isolation_catches_corruptions() {
        let mut map = sparse_agent_map(64, 64, LARGE_PAGE_SIZE);
        if let Some(a3) = map.partitions[2].as_mut() {
            a3.dma_offset = LARGE_PAGE_SIZE * 2;
        }
        assert_eq!(map.validate(), Ok(()));

        let mut mem = TestPtMem::new(1024);
        let ea_pdpt = build_entry_area_pdpt(&mut mem, &sample_entry_area_frames(0x0030_0000))
            .expect("entry area build");

        let mut set = AddressSpaceSet::new();
        let p0_root = set
            .init_partition0(&mut mem, &map, &[ea_pdpt], P0ProtLayout::data_only())
            .expect("p0 init")
            .kernel_root(0)
            .expect("p0 worker 0 root");
        let a1_root = set
            .init_agent(&mut mem, &map, 1, ea_pdpt, |gpa| {
                split_code_data_prot(gpa, PAGE_SIZE * 16)
            })
            .expect("agent 1 init")
            .agent_kernel_root()
            .expect("a1 root");
        let a3_root = set
            .init_agent(&mut mem, &map, 3, ea_pdpt, |gpa| {
                split_code_data_prot(gpa, PAGE_SIZE * 16)
            })
            .expect("agent 3 init")
            .agent_kernel_root()
            .expect("a3 root");

        assert_eq!(set.len(), 3);
        assert!(set.get(2).is_none());
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));

        // Duplicate init uses dedicated error variant.
        assert_eq!(
            set.init_partition0(&mut mem, &map, &[ea_pdpt], P0ProtLayout::data_only())
                .err(),
            Some(AddressSpaceError::PartitionAlreadyInitialized { partition_id: 0 })
        );
        assert_eq!(
            set.init_agent(&mut mem, &map, 1, ea_pdpt, |_| ProtFlags::READ)
                .err(),
            Some(AddressSpaceError::PartitionAlreadyInitialized { partition_id: 1 })
        );

        // Verify agent 3's pre-DMA untyped gap is mapped 2 MiB RW- NX.
        let a3 = map.partition(3).expect("agent 3");
        let (gap_hpa, gap_flags) =
            PageTableRoot::translate(&mem, a3_root.root_hpa, LARGE_PAGE_SIZE).expect("gap mapped");
        assert_eq!(gap_hpa, a3.hpa.base + LARGE_PAGE_SIZE);
        assert_eq!(gap_flags & PTE_HUGE, PTE_HUGE);

        // Astra 4991109948: p0_agent_dma_va returns None for unconfigured gap ID 2.
        let p0_space = set.get(0).expect("p0 space");
        let p0_slice = map.p0_slice().expect("p0 slice");
        let p0_base = p0_space.p0_dma_window_base().expect("dma base");
        assert_eq!(p0_space.p0_agent_dma_va(0), None);
        assert_eq!(p0_space.p0_agent_dma_va(2), None);
        assert_eq!(p0_space.p0_agent_dma_va(65), None);

        let d1_va = p0_space.p0_agent_dma_va(1).expect("d1 mapped");
        let d1_hpa = map.agent_dma_hpa(1).expect("d1 hpa");
        let (hpa, flags) = PageTableRoot::translate(&mem, p0_root.root_hpa, 0).expect("R_0 mapped");
        assert_eq!(hpa, p0_slice.hpa.base);
        assert_eq!(
            flags & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE
        );
        let (hpa, flags) =
            PageTableRoot::translate(&mem, p0_root.root_hpa, d1_va).expect("D_1 mapped");
        assert_eq!(hpa, d1_hpa.base);
        assert_eq!(
            flags & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE
        );

        // Use pure arithmetic helper for negative translation check of gap ID 2.
        let d2_va = p0_dma_window_va(p0_base, 2).expect("d2 slot arithmetic");
        assert_eq!(
            PageTableRoot::translate(&mem, p0_root.root_hpa, d2_va),
            None
        );

        let d3_va = p0_space.p0_agent_dma_va(3).expect("d3 mapped");
        let d3_hpa = map.agent_dma_hpa(3).expect("d3 hpa");
        assert_eq!(
            PageTableRoot::translate(&mem, p0_root.root_hpa, d3_va).map(|(a, _)| a),
            Some(d3_hpa.base)
        );

        // Negative test 1: P0 D_1 window repointed at D_3 -> UnexpectedPhysicalMapping.
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                p0_root.root_hpa,
                d1_va,
                d3_hpa.base,
                ProtFlags::READ.union(ProtFlags::WRITE),
                true,
            ),
            Ok(())
        );
        assert_eq!(
            verify_partition_isolation(&mem, &map, p0_space),
            Err(IsolationError::UnexpectedPhysicalMapping {
                partition_id: 0,
                vaddr: d1_va,
                expected_hpa: d1_hpa.base,
                actual_hpa: d3_hpa.base,
            })
        );
        // Restore D_1.
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                p0_root.root_hpa,
                d1_va,
                d1_hpa.base,
                ProtFlags::READ.union(ProtFlags::WRITE),
                true,
            ),
            Ok(())
        );

        // Negative test 2: private agent frame mapped in P0 -> AliasesAgentPrivateMemory.
        let a1 = map.partition(1).expect("agent 1");
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                p0_root.root_hpa,
                d2_va,
                a1.hpa.base,
                ProtFlags::READ.union(ProtFlags::WRITE),
                true,
            ),
            Ok(())
        );
        assert_eq!(
            verify_partition_isolation(&mem, &map, p0_space),
            Err(IsolationError::AliasesAgentPrivateMemory {
                agent_id: 1,
                vaddr: d2_va,
                hpa: a1.hpa.base,
            })
        );

        // Negative test 3: W+X 2 MiB leaf planted in agent 1 root -> WritableExecutableLeaf.
        let a1_space = set.get(1).expect("agent 1 space");
        let a1_untyped_va = a1.dma_offset + AGENT_DMA_ARENA_SIZE;
        let a1_untyped_hpa = a1.hpa.base + a1_untyped_va;
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                a1_root.root_hpa,
                a1_untyped_va,
                a1_untyped_hpa,
                ProtFlags::READ
                    .union(ProtFlags::WRITE)
                    .union(ProtFlags::EXEC),
                true,
            ),
            Ok(())
        );
        assert_eq!(
            verify_partition_isolation(&mem, &map, a1_space),
            Err(IsolationError::WritableExecutableLeaf {
                vaddr: a1_untyped_va,
            })
        );

        // Negative test 4: RW alias of agent 1 kernel text at untyped GPA -> UnexpectedPhysicalMapping.
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                a1_root.root_hpa,
                a1_untyped_va,
                a1.hpa.base,
                ProtFlags::READ.union(ProtFlags::WRITE),
                true,
            ),
            Ok(())
        );
        assert_eq!(
            verify_partition_isolation(&mem, &map, a1_space),
            Err(IsolationError::UnexpectedPhysicalMapping {
                partition_id: 1,
                vaddr: a1_untyped_va,
                expected_hpa: a1_untyped_hpa,
                actual_hpa: a1.hpa.base,
            })
        );

        // Negative test 5: executable 2 MiB data leaf -> UnexpectedExecutableDataLeaf.
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                a1_root.root_hpa,
                a1_untyped_va,
                a1_untyped_hpa,
                ProtFlags::READ.union(ProtFlags::EXEC),
                true,
            ),
            Ok(())
        );
        assert_eq!(
            verify_partition_isolation(&mem, &map, a1_space),
            Err(IsolationError::UnexpectedExecutableDataLeaf {
                vaddr: a1_untyped_va,
            })
        );
        // Restore untyped leaf to RW/NX.
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                a1_root.root_hpa,
                a1_untyped_va,
                a1_untyped_hpa,
                ProtFlags::READ.union(ProtFlags::WRITE),
                true,
            ),
            Ok(())
        );

        // Negative test 6: cross-agent mapping -> UnauthorizedPhysicalFrame.
        assert_eq!(
            PageTableRoot::map_static_2m(
                &mut mem,
                a1_root.root_hpa,
                0x4000_0000,
                a3.hpa.base,
                ProtFlags::READ,
                true,
            ),
            Ok(())
        );
        assert_eq!(
            verify_partition_isolation(&mem, &map, a1_space),
            Err(IsolationError::UnauthorizedPhysicalFrame {
                partition_id: 1,
                vaddr: 0x4000_0000,
                hpa: a3.hpa.base,
                len: LARGE_PAGE_SIZE,
            })
        );

        // Negative test 7: wrong leaf size (4 KiB inside untyped region) -> UnexpectedLeafSize.
        let a3_pdpt = PageTableEntry(mem.read_entry(a3_root.root_hpa, pml4_index(0))).addr();
        let a3_pd = PageTableEntry(mem.read_entry(a3_pdpt, pdpt_index(0))).addr();
        let a3_untyped_va = a3.dma_offset + AGENT_DMA_ARENA_SIZE;
        let saved_pde = mem.read_entry(a3_pd, pd_index(a3_untyped_va));
        let fake_pt = mem.alloc_zeroed_frame().expect("fake pt");
        mem.write_entry(
            fake_pt,
            pt_index(a3_untyped_va),
            crate::page_table::encode_user_leaf_4k(
                a3.hpa.base + a3_untyped_va,
                ProtFlags::READ.union(ProtFlags::WRITE),
            ),
        );
        mem.set_live_count(fake_pt, 1);
        mem.write_entry(
            a3_pd,
            pd_index(a3_untyped_va),
            crate::page_table::encode_intermediate(fake_pt, true),
        );
        assert_eq!(
            verify_partition_isolation(&mem, &map, set.get(3).expect("agent 3")),
            Err(IsolationError::UnexpectedLeafSize {
                vaddr: a3_untyped_va,
                is_huge: false,
            })
        );
        mem.write_entry(a3_pd, pd_index(a3_untyped_va), saved_pde);
        mem.write_entry(fake_pt, pt_index(a3_untyped_va), 0);
        mem.set_live_count(fake_pt, 0);
        mem.free_frame(fake_pt);

        // Negative test 8: upper-half PML4 mapping outside ENTRY_AREA_PML4_INDEX.
        mem.write_entry(
            a3_root.root_hpa,
            300,
            encode_static_leaf_2m(a3.hpa.base, ProtFlags::READ, false),
        );
        mem.set_live_count(
            a3_root.root_hpa,
            mem.live_count(a3_root.root_hpa).saturating_add(1),
        );
        assert_eq!(
            verify_partition_isolation(&mem, &map, set.get(3).expect("agent 3")),
            Err(IsolationError::UpperHalfMapping { pml4_index: 300 })
        );
        mem.write_entry(a3_root.root_hpa, 300, 0);
        mem.set_live_count(
            a3_root.root_hpa,
            mem.live_count(a3_root.root_hpa).saturating_sub(1),
        );

        set.destroy_all(&mut mem);
        assert!(set.is_empty());
        assert_eq!(mem.live_frames(), 3);
    }

    #[test]
    fn partition0_two_workers_with_wx_r0_prefix_and_shared_quota() {
        let map = two_worker_p0_map(64);
        assert_eq!(map.validate(), Ok(()));

        let mut mem = TestPtMem::new(1024);
        let ea0 = build_entry_area_pdpt(&mut mem, &sample_entry_area_frames(0x0030_0000))
            .expect("core 0 entry area");
        let ea1 = build_entry_area_pdpt(&mut mem, &sample_entry_area_frames(0x0034_0000))
            .expect("core 1 entry area");
        assert_eq!(mem.live_frames(), 6);

        let r0_prot = P0ProtLayout {
            typed_len: LARGE_PAGE_SIZE,
            text_end: 512 * 1024,
            rodata_end: 1024 * 1024,
        };
        assert_eq!(r0_prot.validate(8 * LARGE_PAGE_SIZE), Ok(()));

        let p0 = PartitionAddressSpace::new_partition0(&mut mem, &map, &[ea0, ea1], r0_prot)
            .expect("two-worker p0");
        assert_eq!(p0.p0_worker_count(), 2);
        assert_eq!(p0.agent_kernel_root(), None);
        assert_eq!(p0.kernel_root(2), None);
        assert_eq!(p0.entry_area_pdpt_hpa(0), Some(ea0));
        assert_eq!(p0.entry_area_pdpt_hpa(1), Some(ea1));
        assert_eq!(p0.entry_area_pdpt_hpa(2), None);

        let r0 = p0.kernel_root(0).expect("worker 0 root").root_hpa;
        let r1 = p0.kernel_root(1).expect("worker 1 root").root_hpa;
        assert_ne!(r0, r1);

        // Each worker root: PML4 + PDPT + PD + 1 PT (for 2 MiB typed_len) = 4 frames; 2 * 4 = 8 total.
        assert_eq!(p0.quota().used_frames(), 8);
        assert_eq!(mem.live_frames(), 6 + 8);

        // Confirm each worker root links its own core's entry-area PDPT at PML4[511].
        let p0_ea0 = PageTableEntry(mem.read_entry(r0, ENTRY_AREA_PML4_INDEX)).addr();
        let p0_ea1 = PageTableEntry(mem.read_entry(r1, ENTRY_AREA_PML4_INDEX)).addr();
        assert_eq!(p0_ea0, ea0);
        assert_eq!(p0_ea1, ea1);

        // Confirm W^X 4 KiB leaves in R_0 prefix + 2 MiB RW/NX remainder & D_k.
        let p0_slice = map.p0_slice().expect("p0 slice");
        let (hpa, flags) = PageTableRoot::translate(&mem, r0, 0).expect("p0 text");
        assert_eq!(hpa, p0_slice.hpa.base);
        assert_eq!(
            flags & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER
        );
        let (_, ro_flags) = PageTableRoot::translate(&mem, r0, 512 * 1024).expect("p0 rodata");
        assert_eq!(
            ro_flags & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_NX
        );
        let (_, data_flags) = PageTableRoot::translate(&mem, r0, 1024 * 1024).expect("p0 data");
        assert_eq!(
            data_flags & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_WRITABLE | PTE_NX
        );
        let (_, rest_flags) = PageTableRoot::translate(&mem, r0, LARGE_PAGE_SIZE).expect("p0 2m");
        assert_eq!(
            rest_flags & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE
        );

        assert_eq!(verify_partition_isolation(&mem, &map, &p0), Ok(()));
        mem.assert_live_counts_exact();

        // Negative test: swapping worker 1's PML4[511] to core 0's valid entry-area PDPT
        // passes verify_entry_area_invariants but is caught by verify_partition_isolation.
        let saved_r1_ea = mem.read_entry(r1, ENTRY_AREA_PML4_INDEX);
        mem.write_entry(
            r1,
            ENTRY_AREA_PML4_INDEX,
            crate::page_table::encode_intermediate(ea0, false),
        );
        assert_eq!(verify_entry_area_invariants(&mem, r1), Ok(()));
        assert_eq!(
            verify_partition_isolation(&mem, &map, &p0),
            Err(IsolationError::MismatchedEntryAreaPdpt {
                partition_id: 0,
                worker_idx: 1,
                expected_pdpt_hpa: ea1,
                actual_pdpt_hpa: ea0,
            })
        );
        mem.write_entry(r1, ENTRY_AREA_PML4_INDEX, saved_r1_ea);
        assert_eq!(verify_partition_isolation(&mem, &map, &p0), Ok(()));

        // Rollback test: quota = 7 lets worker 0 succeed (4 frames) and fails worker 1 -> zero leak.
        let tight_map = two_worker_p0_map(7);
        assert_eq!(
            PartitionAddressSpace::new_partition0(&mut mem, &tight_map, &[ea0, ea1], r0_prot).err(),
            Some(AddressSpaceError::QuotaExhausted)
        );
        assert_eq!(mem.live_frames(), 6 + 8);

        // Wrong worker entry-area count rejected.
        assert_eq!(
            PartitionAddressSpace::new_partition0(&mut mem, &map, &[ea0], r0_prot).err(),
            Some(AddressSpaceError::InvalidWorkerEntryAreas {
                expected: 2,
                provided: 1,
            })
        );
        // Duplicate worker entry-area PDPT rejected.
        assert_eq!(
            PartitionAddressSpace::new_partition0(&mut mem, &map, &[ea0, ea0], r0_prot).err(),
            Some(AddressSpaceError::InvalidWorkerEntryAreas {
                expected: 2,
                provided: 2,
            })
        );

        p0.destroy_all(&mut mem);
        assert_eq!(mem.live_frames(), 6);
    }

    #[test]
    fn destroy_partition_removes_slot_and_allows_reinitialization() {
        let map = sparse_agent_map(64, 64, LARGE_PAGE_SIZE);
        let mut mem = TestPtMem::new(1024);
        let ea_pdpt = build_entry_area_pdpt(&mut mem, &sample_entry_area_frames(0x0030_0000))
            .expect("entry area build");
        assert_eq!(mem.live_frames(), 3);

        let mut set = AddressSpaceSet::new();
        assert!(!set.destroy_partition(1, &mut mem));

        let used_initial = set
            .init_agent(&mut mem, &map, 1, ea_pdpt, |gpa| {
                split_code_data_prot(gpa, PAGE_SIZE * 4)
            })
            .expect("init agent 1")
            .quota()
            .used_frames();
        assert_eq!(used_initial, 4);
        assert_eq!(mem.live_frames(), 3 + 4);

        // Destroy removes slot completely (Astra 4991109951).
        assert!(set.destroy_partition(1, &mut mem));
        assert!(set.get(1).is_none());
        assert_eq!(set.len(), 0);
        assert_eq!(mem.live_frames(), 3);
        mem.assert_live_counts_exact();

        // Reinitialize same partition ID cleanly.
        let used_reinit = set
            .init_agent(&mut mem, &map, 1, ea_pdpt, |gpa| {
                split_code_data_prot(gpa, PAGE_SIZE * 4)
            })
            .expect("reinit agent 1")
            .quota()
            .used_frames();
        assert_eq!(used_reinit, used_initial);
        assert_eq!(mem.live_frames(), 3 + 4);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));

        set.destroy_all(&mut mem);
        assert_eq!(mem.live_frames(), 3);
    }

    #[test]
    fn user_asids_1_to_63_create_reject_invalid_and_reclaim_populated_asid() {
        let map = sparse_agent_map(128, 32, LARGE_PAGE_SIZE);
        let mut mem = TestPtMem::new(1024);
        let ea_pdpt = build_entry_area_pdpt(&mut mem, &sample_entry_area_frames(0x0030_0000))
            .expect("entry area build");

        let mut space = PartitionAddressSpace::new_agent(&mut mem, &map, 1, ea_pdpt, |gpa| {
            split_code_data_prot(gpa, PAGE_SIZE)
        })
        .expect("agent 1");
        let base_used = space.quota().used_frames();
        assert_eq!(base_used, 4);

        assert_eq!(
            space.create_user_asid(&mut mem, 0),
            Err(AddressSpaceError::InvalidAsid { asid: 0 })
        );
        assert_eq!(
            space.create_user_asid(&mut mem, 64),
            Err(AddressSpaceError::InvalidAsid { asid: 64 })
        );
        assert_eq!(
            space.destroy_user_asid(&mut mem, 0),
            Err(AddressSpaceError::InvalidAsid { asid: 0 })
        );
        assert_eq!(
            space.destroy_user_asid(&mut mem, 64),
            Err(AddressSpaceError::InvalidAsid { asid: 64 })
        );
        assert_eq!(
            space.destroy_user_asid(&mut mem, 1),
            Err(AddressSpaceError::AsidNotActive { asid: 1 })
        );

        for asid in 1..=MAX_USER_ASIDS {
            let root = space.create_user_asid(&mut mem, asid).expect("create asid");
            assert_eq!(root.asid, asid);
            assert_eq!(root.pcid, asid);
            assert_eq!(root.cr3_value(), root.root_hpa | u64::from(asid));
            assert_eq!(verify_entry_area_invariants(&mem, root.root_hpa), Ok(()));
            assert_eq!(PageTableRoot::translate(&mem, root.root_hpa, 0x1000), None);
        }
        assert_eq!(space.active_user_asids(), 63);
        assert_eq!(space.quota().used_frames(), base_used + 63);

        assert_eq!(
            space.create_user_asid(&mut mem, 7),
            Err(AddressSpaceError::AsidAlreadyActive { asid: 7 })
        );

        // Populate ASID 7 across 4 disjoint PML4 subtrees and multiple leaves.
        let asid7 = space.user_root(7).expect("asid 7").root_hpa;
        let agent1 = map.partition(1).expect("agent 1");
        let leaf_hpa = agent1.hpa.base + agent1.dma_offset + AGENT_DMA_ARENA_SIZE;
        let test_vas = [
            0x4000,
            0x5000,
            0x20_0000,
            PML4_SPAN + 0x1000,
            100 * PML4_SPAN + 0x2000,
            USER_VA_LIMIT - PAGE_SIZE,
        ];
        {
            let mut tracked = QuotaTrackedMem::new(&mut mem, space.quota_mut());
            for (i, &va) in test_vas.iter().enumerate() {
                assert_eq!(
                    PageTableRoot::map_4k(
                        &mut tracked,
                        asid7,
                        va,
                        leaf_hpa + (i as u64) * PAGE_SIZE,
                        ProtFlags::READ,
                    ),
                    Ok(true)
                );
            }
        }
        // 4 PML4 subtrees -> 4 PDPT + 4 PD + 5 PT = 13 frames.
        assert_eq!(space.quota().used_frames(), base_used + 63 + 13);
        assert_eq!(verify_partition_isolation(&mem, &map, &space), Ok(()));

        assert_eq!(space.destroy_user_asid(&mut mem, 7), Ok(asid7));
        assert_eq!(space.quota().used_frames(), base_used + 62);
        assert!(space.user_root(7).is_none());

        for asid in 1..=MAX_USER_ASIDS {
            if asid != 7 {
                assert!(space.destroy_user_asid(&mut mem, asid).is_ok());
            }
        }
        assert_eq!(space.active_user_asids(), 0);
        assert_eq!(space.quota().used_frames(), base_used);
        mem.assert_live_counts_exact();

        let p0 = PartitionAddressSpace::new_partition0(
            &mut mem,
            &map,
            &[ea_pdpt],
            P0ProtLayout::data_only(),
        );
        let mut p0 = p0.expect("p0");
        assert_eq!(
            p0.create_user_asid(&mut mem, 1),
            Err(AddressSpaceError::UnsupportedForPartition0)
        );
        assert_eq!(
            p0.destroy_user_asid(&mut mem, 1),
            Err(AddressSpaceError::UnsupportedForPartition0)
        );

        p0.destroy_all(&mut mem);
        space.destroy_all(&mut mem);
        assert_eq!(mem.live_frames(), 3);
    }

    #[test]
    fn quota_exhaustion_and_midrange_invalid_prot_roll_back_zero_leaks() {
        let mut mem = TestPtMem::new(1024);
        let ea_pdpt = build_entry_area_pdpt(&mut mem, &sample_entry_area_frames(0x0030_0000))
            .expect("entry area build");
        assert_eq!(mem.live_frames(), 3);

        let small_quota_map = sparse_agent_map(3, 2, LARGE_PAGE_SIZE);
        assert_eq!(
            PartitionAddressSpace::new_agent(&mut mem, &small_quota_map, 1, ea_pdpt, |gpa| {
                split_code_data_prot(gpa, PAGE_SIZE)
            })
            .err(),
            Some(AddressSpaceError::QuotaExhausted)
        );
        assert_eq!(mem.live_frames(), 3);

        assert_eq!(
            PartitionAddressSpace::new_partition0(
                &mut mem,
                &small_quota_map,
                &[ea_pdpt],
                P0ProtLayout::data_only(),
            )
            .err(),
            Some(AddressSpaceError::QuotaExhausted)
        );
        assert_eq!(mem.live_frames(), 3);

        // Mid-range NONE and W+X callbacks roll back all already-installed pages.
        let ok_map = sparse_agent_map(16, 16, LARGE_PAGE_SIZE);
        let mid_gpa = 128 * PAGE_SIZE;
        assert_eq!(
            PartitionAddressSpace::new_agent(&mut mem, &ok_map, 1, ea_pdpt, |gpa| {
                if gpa == mid_gpa {
                    ProtFlags::READ
                        .union(ProtFlags::WRITE)
                        .union(ProtFlags::EXEC)
                } else {
                    ProtFlags::READ
                }
            })
            .err(),
            Some(AddressSpaceError::InvalidKernelProt {
                gpa: mid_gpa,
                prot: ProtFlags::READ
                    .union(ProtFlags::WRITE)
                    .union(ProtFlags::EXEC),
            })
        );
        assert_eq!(mem.live_frames(), 3);

        assert_eq!(
            PartitionAddressSpace::new_agent(&mut mem, &ok_map, 1, ea_pdpt, |gpa| {
                if gpa == mid_gpa {
                    ProtFlags::NONE
                } else {
                    ProtFlags::READ
                }
            })
            .err(),
            Some(AddressSpaceError::InvalidKernelProt {
                gpa: mid_gpa,
                prot: ProtFlags::NONE,
            })
        );
        assert_eq!(mem.live_frames(), 3);

        // Quota exhaustion on create_user_asid leaves active count and frames untouched.
        let exact_map = sparse_agent_map(4, 3, LARGE_PAGE_SIZE);
        let mut space = PartitionAddressSpace::new_agent(&mut mem, &exact_map, 1, ea_pdpt, |gpa| {
            split_code_data_prot(gpa, PAGE_SIZE)
        })
        .expect("exact agent quota");
        assert_eq!(space.quota().remaining_frames(), 0);
        let before = mem.live_frames();
        assert_eq!(
            space.create_user_asid(&mut mem, 1),
            Err(AddressSpaceError::QuotaExhausted)
        );
        assert_eq!(mem.live_frames(), before);
        assert_eq!(space.active_user_asids(), 0);

        space.destroy_all(&mut mem);
        assert_eq!(mem.live_frames(), 3);
        mem.assert_live_counts_exact();
    }

    #[test]
    fn reference_64_agent_layout_builds_verifies_and_tears_down_cleanly() {
        let map = StaticPartitionMap::reference_64_agent_layout(0x0010_0000_0000);
        assert_eq!(map.validate(), Ok(()));

        let mut mem = TestPtMem::new(200_000);
        let mut core_eas = Vec::with_capacity(map.total_cores as usize);
        for core in 0..(map.total_cores as u64) {
            let frames = sample_entry_area_frames(0x0030_0000 + core * 0x0004_0000);
            core_eas.push(build_entry_area_pdpt(&mut mem, &frames).expect("core entry area"));
        }
        let ea_frames_total = (map.total_cores as usize) * 3;
        assert_eq!(mem.live_frames(), ea_frames_total);

        let mut set = AddressSpaceSet::new();
        let p0_eas = [core_eas[0], core_eas[1]];
        set.init_partition0(&mut mem, &map, &p0_eas, P0ProtLayout::data_only())
            .expect("p0 init");

        for agent_id in 1..=MAX_AGENTS as u16 {
            let core_id = map.partition(agent_id).expect("agent").core_id as usize;
            set.init_agent(&mut mem, &map, agent_id, core_eas[core_id], |gpa| {
                split_code_data_prot(gpa, 2 * 1024 * 1024)
            })
            .expect("agent init");
        }

        assert_eq!(set.len(), 65);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        mem.assert_live_counts_exact();

        set.destroy_all(&mut mem);
        assert!(set.is_empty());
        assert_eq!(mem.live_frames(), ea_frames_total);
    }

    #[test]
    fn verify_all_isolation_rejects_slot_index_mismatch() {
        let map = sparse_agent_map(64, 64, LARGE_PAGE_SIZE);
        let mut mem = TestPtMem::new(1024);
        let ea_pdpt = build_entry_area_pdpt(&mut mem, &sample_entry_area_frames(0x0030_0000))
            .expect("entry area build");
        let agent1 = PartitionAddressSpace::new_agent(&mut mem, &map, 1, ea_pdpt, |gpa| {
            split_code_data_prot(gpa, PAGE_SIZE)
        })
        .expect("agent 1");

        let mut set = AddressSpaceSet::new();
        set.slots[2] = Some(agent1);
        assert_eq!(
            set.verify_all_isolation(&mem, &map),
            Err(IsolationError::UnknownPartition { partition_id: 1 })
        );

        set.destroy_all(&mut mem);
        assert_eq!(mem.live_frames(), 3);
    }

    #[test]
    fn verify_static_root_isolation_rejects_dma_window_base_underflow() {
        let map = two_worker_p0_map(64);
        let mut mem = TestPtMem::new(1024);
        let ea0 =
            build_entry_area_pdpt(&mut mem, &sample_entry_area_frames(0x0030_0000)).expect("ea0");
        let ea1 =
            build_entry_area_pdpt(&mut mem, &sample_entry_area_frames(0x0034_0000)).expect("ea1");
        let p0 = PartitionAddressSpace::new_partition0(
            &mut mem,
            &map,
            &[ea0, ea1],
            P0ProtLayout::data_only(),
        )
        .expect("p0 init");
        let p0_slice = map.p0_slice().expect("p0 slice");
        let r0 = p0.kernel_root(0).expect("worker 0").root_hpa;

        // Caller supplies a dma_window_base past R_0.len so the first mapped DMA leaf
        // at vaddr = R_0.len lies strictly below dma_window_base.
        let forged_base = p0_slice.hpa.len + AGENT_DMA_ARENA_SIZE;
        let expected = StaticRootExpectation::Partition0 {
            dma_window_base: forged_base,
            r0_prot: P0ProtLayout::data_only(),
            mapped_agents_mask: p0.p0_mapped_agents_mask,
        };
        assert_eq!(
            verify_static_root_isolation(&mem, &map, p0_slice, r0, expected),
            Err(IsolationError::UnauthorizedPhysicalFrame {
                partition_id: 0,
                vaddr: p0_slice.hpa.len,
                hpa: map.agent_dma_hpa(1).expect("agent 1 dma").base,
                len: LARGE_PAGE_SIZE,
            })
        );

        p0.destroy_all(&mut mem);
        assert_eq!(mem.live_frames(), 6);
    }
}
