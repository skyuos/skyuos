//! `MmuMap` hypercall handler with GPA/VA confinement, quota rollback, and
//! single-`INVPCID` invalidation (`HV12-mmu-map`, design §3.2 & §3.3).
//!
//! Host unit tests exercise [`mmu_map`] through the [`TlbInvalidator`] trait
//! seam without `unsafe`. Bare-metal `cvm-hv` plugs in `HardwareInvpcid`,
//! which is the only item in this module that executes `unsafe` inline assembly.

use hv_abi::{HvStatus, MmuProgress, ProtFlags, KERNEL_ASID, MAX_USER_ASIDS, USER_VA_LIMIT};

use crate::address_space::{AddressSpaceError, AddressSpaceSet};
use crate::page_table::{
    is_canonical_va, is_valid_user_va_4k, PageTableMemory, PageTableRoot, QuotaTrackedMem,
};
use crate::partition_map::PartitionKind;

/// Mask of the 12 architectural PCID bits in an [`InvpcidDescriptor`].
pub const PCID_MASK: u64 = 0x0FFF;

/// Architectural `INVPCID` invalidation type passed in the register operand
/// (Intel SDM Vol. 2A, `INVPCID`).
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InvpcidKind {
    /// Type 0: invalidate translations for a single linear address in one PCID.
    IndividualAddress = 0,
    /// Type 1: invalidate all non-global translations for a single PCID.
    SingleContext = 1,
    /// Type 2: invalidate all translations across all PCIDs (including global).
    AllContexts = 2,
    /// Type 3: invalidate all non-global translations across all PCIDs.
    AllContextsRetainGlobal = 3,
}

/// 16-byte architectural `INVPCID` memory operand descriptor (Intel SDM Vol. 2A).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InvpcidDescriptor {
    /// Target PCID in bits `11:0`; bits `63:12` must be `0`.
    pub pcid: u64,
    /// Target canonical linear address for [`InvpcidKind::IndividualAddress`];
    /// `0` for context-wide invalidations.
    pub vaddr: u64,
}

impl InvpcidDescriptor {
    /// Builds a descriptor targeting a single 4 KiB translation `(pcid, vaddr)`.
    #[must_use]
    pub const fn for_page(pcid: u16, vaddr: u64) -> Self {
        Self {
            pcid: pcid as u64,
            vaddr,
        }
    }

    /// Builds a descriptor targeting all non-global translations for `pcid`.
    #[must_use]
    pub const fn for_context(pcid: u16) -> Self {
        Self {
            pcid: pcid as u64,
            vaddr: 0,
        }
    }

    /// Validates that `pcid` fits in 12 bits and `vaddr` matches `kind`.
    pub const fn validate(&self, kind: InvpcidKind) -> Result<(), HvStatus> {
        if (self.pcid & !PCID_MASK) != 0 {
            return Err(HvStatus::Einval);
        }
        match kind {
            InvpcidKind::IndividualAddress => {
                if !is_canonical_va(self.vaddr) {
                    return Err(HvStatus::Einval);
                }
            }
            InvpcidKind::SingleContext
            | InvpcidKind::AllContexts
            | InvpcidKind::AllContextsRetainGlobal => {
                if self.vaddr != 0 {
                    return Err(HvStatus::Einval);
                }
            }
        }
        Ok(())
    }
}

/// Host-testable seam for architectural `INVPCID` TLB invalidations.
pub trait TlbInvalidator {
    /// Executes exactly one `INVPCID` invalidation for `(kind, desc)`.
    fn invpcid(&mut self, kind: InvpcidKind, desc: InvpcidDescriptor);
}

/// Bare-metal `INVPCID` executor issuing the x86-64 `invpcid` instruction.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[derive(Clone, Copy, Debug)]
pub struct HardwareInvpcid(());

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl HardwareInvpcid {
    /// Constructs a [`HardwareInvpcid`] token asserting that the CPU supports
    /// `INVPCID` and PCIDs are enabled when nonzero PCIDs are passed.
    ///
    /// # Safety
    ///
    /// Caller must execute at CPL0 on a CPU advertising
    /// `CPUID.(EAX=07H,ECX=0H):EBX[bit 10] == 1` (`INVPCID`), with `CR4.PCIDE == 1`
    /// whenever nonzero PCIDs (`1..=MAX_USER_ASIDS`) are invalidated.
    #[must_use]
    pub const unsafe fn new() -> Self {
        Self(())
    }

    /// Issues `invpcid kind, [desc]`.
    ///
    /// # Safety
    ///
    /// Caller must execute at CPL0 with `INVPCID` hardware support (`CR4.PCIDE == 1`
    /// for nonzero PCIDs) and supply a descriptor satisfying
    /// `desc.validate(kind).is_ok()`.
    #[inline]
    pub unsafe fn execute(kind: InvpcidKind, desc: InvpcidDescriptor) {
        let kind_val = kind as u64;
        // Safety: caller guarantees CPL0, INVPCID/PCIDE enablement, and valid `desc`.
        // `nomem` is intentionally omitted so LLVM cannot move `invpcid` across
        // page-table writes or elide the stack materialization of `desc`.
        unsafe {
            core::arch::asm!(
                "invpcid {kind}, [{desc}]",
                kind = in(reg) kind_val,
                desc = in(reg) &desc,
                options(nostack, preserves_flags),
            );
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl TlbInvalidator for HardwareInvpcid {
    #[inline]
    fn invpcid(&mut self, kind: InvpcidKind, desc: InvpcidDescriptor) {
        assert!(
            desc.validate(kind).is_ok(),
            "invalid INVPCID descriptor passed to HardwareInvpcid"
        );
        // Safety: `Self::new()` establishes CPL0 + INVPCID/PCIDE support, and the
        // assertion above guarantees descriptor validity.
        unsafe {
            Self::execute(kind, desc);
        }
    }
}

/// Validates raw user leaf protection bits for `MmuMap`.
///
/// Rejects:
/// - unknown bits outside `ProtFlags::READ | ProtFlags::WRITE | ProtFlags::EXEC`,
/// - [`ProtFlags::NONE`] (every present x86-64 leaf is hardware-readable; see
///   [`crate::page_table`]), and
/// - `W+X` (`WRITE | EXEC`), preserving `HV08`'s
///   [`crate::address_space::verify_root_isolation`] W^X invariant across all
///   user-ASID roots.
pub fn validate_user_prot_bits(prot_bits: u32) -> Result<ProtFlags, HvStatus> {
    let prot = ProtFlags::from_bits(prot_bits).ok_or(HvStatus::Einval)?;
    if prot == ProtFlags::NONE {
        return Err(HvStatus::Einval);
    }
    if prot.contains(ProtFlags::WRITE) && prot.contains(ProtFlags::EXEC) {
        return Err(HvStatus::Einval);
    }
    Ok(prot)
}

const fn map_address_space_err(err: AddressSpaceError) -> HvStatus {
    match err {
        AddressSpaceError::QuotaExhausted => HvStatus::Enomem,
        AddressSpaceError::PageTable(status) => status,
        AddressSpaceError::UnsupportedForPartition0 => HvStatus::Eperm,
        _ => HvStatus::Einval,
    }
}

/// Handles `HvCall::MmuMap` for `caller_partition_id` (design §3.2 & §3.3).
///
/// Enforces:
/// - Partition 0 (`caller_partition_id == 0` or [`PartitionKind::Partition0`])
///   is rejected with [`HvStatus::Eperm`].
/// - Uninitialized `caller_partition_id` is rejected with [`HvStatus::Einval`].
/// - `asid == 0` (immutable kernel ASID) and `asid > MAX_USER_ASIDS` are rejected
///   with [`HvStatus::Einval`].
/// - `vaddr` must be 4 KiB-aligned and strictly below [`USER_VA_LIMIT`]
///   (keeping the supervisor-only `HV04` entry area at `PML4[511]` untouchable).
/// - `gpa` must be 4 KiB-aligned, strictly below `ram_len`, and confined to the
///   calling agent's `[USER_AND_CACHE_UNTYPED]` region (excluding
///   `[KERNEL_TYPED_MEM]` and `[STATIC_DMA_ARENA]`).
/// - `prot_bits` must pass [`validate_user_prot_bits`] (no unknown bits, not
///   [`ProtFlags::NONE`], no `W+X`).
/// - Lazily creates the user-ASID `PML4` root (with `U/S = 0` entry area linked
///   at `PML4[511]`) if absent, and rolls it back cleanly if `map_4k` fails.
/// - Charges all allocated intermediate tables against the calling partition's
///   bounded [`crate::page_table::PtQuota`], returning [`HvStatus::Enomem`] with
///   zero leaked frames on exhaustion.
/// - Enforces `U/S = 1` on both the 4 KiB leaf and every newly allocated
///   intermediate table entry.
/// - Issues **exactly one** `INVPCID` ([`InvpcidKind::IndividualAddress`] for
///   `(asid, vaddr)`) on every successful call (including remap/overwrite) and
///   **zero** on any error.
///
/// On success, returns `Ok(MmuProgress { done: 1, status: 0, resume_vaddr: 0 })`.
#[allow(clippy::too_many_arguments)]
pub fn mmu_map<M: PageTableMemory, T: TlbInvalidator>(
    space_set: &mut AddressSpaceSet,
    mem: &mut M,
    invalidator: &mut T,
    caller_partition_id: u16,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
) -> Result<MmuProgress, HvStatus> {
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
    if !is_valid_user_va_4k(vaddr) || vaddr >= USER_VA_LIMIT {
        return Err(HvStatus::Einval);
    }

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
        Ok(_needs_invl) => {
            invalidator.invpcid(
                InvpcidKind::IndividualAddress,
                InvpcidDescriptor::for_page(asid, vaddr),
            );
            Ok(MmuProgress {
                done: 1,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            })
        }
        Err(status) => {
            if created_asid {
                let _ = space.destroy_user_asid(mem, asid);
            }
            Err(status)
        }
    }
}

/// Calls [`mmu_map`] and formats both success and failure into the §3.2
/// [`MmuProgress`] return record (`done = 1` on `Ok`, `done = 0` on error,
/// `resume_vaddr = 0`).
#[allow(clippy::too_many_arguments)]
pub fn mmu_map_progress<M: PageTableMemory, T: TlbInvalidator>(
    space_set: &mut AddressSpaceSet,
    mem: &mut M,
    invalidator: &mut T,
    caller_partition_id: u16,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
) -> MmuProgress {
    match mmu_map(
        space_set,
        mem,
        invalidator,
        caller_partition_id,
        asid,
        vaddr,
        gpa,
        prot_bits,
    ) {
        Ok(progress) => progress,
        Err(status) => MmuProgress {
            done: 0,
            status: status.as_u32(),
            resume_vaddr: 0,
        },
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::mem::{align_of, offset_of, size_of};
    use std::collections::BTreeMap;
    use std::vec::Vec;

    use hv_abi::{LARGE_PAGE_SIZE, PAGE_SIZE};

    use crate::address_space::{split_code_data_prot, verify_partition_isolation, P0ProtLayout};
    use crate::entry_area::{
        build_entry_area_pdpt, verify_entry_area_invariants, EntryAreaFrames,
        ENTRY_AREA_PML4_INDEX, ENTRY_AREA_VA,
    };
    use crate::page_table::{
        pd_index, pdpt_index, pml4_index, pt_index, FrameId, PageTableEntry, ENTRIES_PER_TABLE,
        PTE_HUGE, PTE_NX, PTE_PRESENT, PTE_USER, PTE_WRITABLE,
    };
    use crate::partition_map::{
        HpaRange, PartitionSlice, PtFramePool, StaticPartitionMap, AGENT_DMA_ARENA_SIZE,
        AGENT_FIXED_KERNEL_MEM, MAX_PARTITIONS,
    };

    use super::*;

    const BASE_HPA: u64 = 0x1000_0000;
    const HV_RESERVED_SIZE: u64 = 8 * 1024 * 1024;
    const SWIOTLB_SIZE: u64 = 8 * 1024 * 1024;
    const PT_POOL_SIZE: u64 = 16 * 1024 * 1024;
    const P0_RAM_SIZE: u64 = 16 * 1024 * 1024;
    const AGENT_RAM_SIZE: u64 = 48 * 1024 * 1024; // 16 MiB typed + 16 MiB DMA + 16 MiB untyped
    const AGENT_KERNEL_TYPED: u64 = AGENT_FIXED_KERNEL_MEM;
    const AGENT_DMA_OFFSET: u64 = AGENT_KERNEL_TYPED;
    const AGENT_UNTYPED_BASE: u64 = AGENT_DMA_OFFSET + AGENT_DMA_ARENA_SIZE;
    const AGENT_UNTYPED_LEN: u64 = AGENT_RAM_SIZE - AGENT_UNTYPED_BASE;
    const TEST_QUOTA: usize = 64;

    struct TestPtMem {
        frames: BTreeMap<FrameId, [u64; ENTRIES_PER_TABLE]>,
        live_counts: BTreeMap<FrameId, u16>,
        next_hpa: FrameId,
        pool_limit: usize,
        alloc_count: usize,
        free_count: usize,
    }

    impl TestPtMem {
        fn new(base_hpa: FrameId, pool_limit: usize) -> Self {
            Self {
                frames: BTreeMap::new(),
                live_counts: BTreeMap::new(),
                next_hpa: base_hpa,
                pool_limit,
                alloc_count: 0,
                free_count: 0,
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
            self.alloc_count += 1;
            Ok(hpa)
        }

        fn free_frame(&mut self, frame_hpa: FrameId) {
            let removed = self.frames.remove(&frame_hpa);
            assert!(removed.is_some(), "double free of frame {frame_hpa:#x}");
            self.live_counts.remove(&frame_hpa);
            self.free_count += 1;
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
            let slot = self
                .live_counts
                .get_mut(&table_hpa)
                .unwrap_or_else(|| panic!("set_live_count on unknown table {table_hpa:#x}"));
            *slot = count;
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

    fn make_entry_area_pdpt(mem: &mut TestPtMem, seed: u64) -> FrameId {
        let mut cursor = 0x0040_0000 + seed * 0x0010_0000;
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
        let frames = EntryAreaFrames {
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
        };
        build_entry_area_pdpt(mem, &frames).expect("build entry area pdpt")
    }

    fn make_test_map(dma_offset: u64, agent_quota: u32) -> StaticPartitionMap {
        let hv_reserved = HpaRange::new(BASE_HPA, HV_RESERVED_SIZE);
        let swiotlb = HpaRange::new(hv_reserved.end().unwrap(), SWIOTLB_SIZE);
        let pt_pool = PtFramePool::new(HpaRange::new(swiotlb.end().unwrap(), PT_POOL_SIZE));
        let p0_base = pt_pool.hpa.end().unwrap();
        let a1_base = p0_base + P0_RAM_SIZE;
        let a2_base = a1_base + AGENT_RAM_SIZE;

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
            dma_offset,
            kernel_typed_len: AGENT_KERNEL_TYPED,
            core_id: 1,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: agent_quota,
        });
        partitions[2] = Some(PartitionSlice {
            partition_id: 2,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(a2_base, AGENT_RAM_SIZE),
            dma_offset: AGENT_DMA_OFFSET,
            kernel_typed_len: AGENT_KERNEL_TYPED,
            core_id: 2,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: TEST_QUOTA as u32,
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
            partition_count: 3,
            partitions,
        };
        map.validate().expect("test map must be valid");
        map
    }

    fn setup(
        dma_offset: u64,
        agent_quota: u32,
    ) -> (
        StaticPartitionMap,
        TestPtMem,
        AddressSpaceSet,
        RecordingInvpcid,
        FrameId,
    ) {
        let map = make_test_map(dma_offset, agent_quota);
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

        (map, mem, set, RecordingInvpcid::default(), a1_pdpt)
    }

    fn walk_entries(mem: &TestPtMem, root_hpa: FrameId, vaddr: u64) -> [PageTableEntry; 4] {
        let pml4e = PageTableEntry(mem.read_entry(root_hpa, pml4_index(vaddr)));
        assert!(pml4e.is_present());
        let pdpte = PageTableEntry(mem.read_entry(pml4e.addr(), pdpt_index(vaddr)));
        assert!(pdpte.is_present());
        let pde = PageTableEntry(mem.read_entry(pdpte.addr(), pd_index(vaddr)));
        assert!(pde.is_present());
        let pte = PageTableEntry(mem.read_entry(pde.addr(), pt_index(vaddr)));
        assert!(pte.is_present());
        [pml4e, pdpte, pde, pte]
    }

    #[test]
    fn invpcid_descriptor_layout_and_validation() {
        assert_eq!(size_of::<InvpcidDescriptor>(), 16);
        assert_eq!(align_of::<InvpcidDescriptor>(), 16);
        assert_eq!(offset_of!(InvpcidDescriptor, pcid), 0);
        assert_eq!(offset_of!(InvpcidDescriptor, vaddr), 8);

        assert_eq!(
            InvpcidDescriptor::for_page(1, 0x4000).validate(InvpcidKind::IndividualAddress),
            Ok(())
        );
        assert_eq!(
            InvpcidDescriptor::for_page(0x0FFF, USER_VA_LIMIT - PAGE_SIZE)
                .validate(InvpcidKind::IndividualAddress),
            Ok(())
        );
        assert_eq!(
            InvpcidDescriptor::for_page(0x1000, 0x4000).validate(InvpcidKind::IndividualAddress),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            InvpcidDescriptor::for_page(1, 0x0000_8000_0000_0000)
                .validate(InvpcidKind::IndividualAddress),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            InvpcidDescriptor::for_context(7).validate(InvpcidKind::SingleContext),
            Ok(())
        );
        assert_eq!(
            InvpcidDescriptor::for_page(7, 0x1000).validate(InvpcidKind::SingleContext),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            InvpcidDescriptor::for_context(0).validate(InvpcidKind::AllContexts),
            Ok(())
        );
        assert_eq!(
            InvpcidDescriptor::for_context(0).validate(InvpcidKind::AllContextsRetainGlobal),
            Ok(())
        );
    }

    #[test]
    fn valid_maps_r_rw_rx_boundaries_and_user_bit_on_all_levels() {
        let (map, mut mem, mut set, mut invl, a1_pdpt) = setup(AGENT_DMA_OFFSET, TEST_QUOTA as u32);
        let a1_base = map.partition(1).unwrap().hpa.base;
        let rw = ProtFlags::READ.union(ProtFlags::WRITE);
        let rx = ProtFlags::READ.union(ProtFlags::EXEC);

        let cases = [
            (0u64, AGENT_UNTYPED_BASE, ProtFlags::READ, false, true),
            (0x4000, AGENT_UNTYPED_BASE + PAGE_SIZE, rw, true, true),
            (
                USER_VA_LIMIT - PAGE_SIZE,
                AGENT_RAM_SIZE - PAGE_SIZE,
                rx,
                false,
                false,
            ),
            (
                0x20_0000,
                AGENT_UNTYPED_BASE + 2 * PAGE_SIZE,
                ProtFlags::EXEC,
                false,
                false,
            ),
            (
                0x20_1000,
                AGENT_UNTYPED_BASE + 3 * PAGE_SIZE,
                ProtFlags::WRITE,
                true,
                true,
            ),
        ];

        for (vaddr, gpa, prot, expect_w, expect_nx) in cases {
            let p = mmu_map(&mut set, &mut mem, &mut invl, 1, 1, vaddr, gpa, prot.bits())
                .expect("valid map");
            assert_eq!(
                p,
                MmuProgress {
                    done: 1,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                }
            );
            assert_eq!(
                invl.take(),
                std::vec![(
                    InvpcidKind::IndividualAddress,
                    InvpcidDescriptor::for_page(1, vaddr),
                )]
            );

            let root = set.get(1).unwrap().user_root(1).unwrap().root_hpa;
            assert_eq!(
                PageTableRoot::translate(&mem, root, vaddr).map(|(pa, _)| pa),
                Some(a1_base + gpa)
            );
            let entries = walk_entries(&mem, root, vaddr);
            for entry in entries {
                assert!(entry.is_present());
                assert!(
                    entry.is_user(),
                    "U/S must be 1 on all levels for {vaddr:#x}"
                );
            }
            let leaf = entries[3];
            assert_eq!(leaf.addr(), a1_base + gpa);
            assert_eq!(leaf.is_writable(), expect_w);
            assert_eq!(leaf.is_nx(), expect_nx);
            assert!(!leaf.is_huge());

            // Entry-area PML4[511] remains untouched and supervisor-only.
            let ea_entry = PageTableEntry(mem.read_entry(root, ENTRY_AREA_PML4_INDEX));
            assert_eq!(ea_entry.addr(), a1_pdpt);
            assert!(!ea_entry.is_user());
            assert_eq!(verify_entry_area_invariants(&mem, root), Ok(()));
        }

        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        // Double-check kernel root was not modified.
        let kroot = set.get(1).unwrap().agent_kernel_root().unwrap().root_hpa;
        assert_eq!(
            PageTableRoot::translate(&mem, kroot, 0).map(|(pa, _)| pa),
            Some(a1_base)
        );
        set.destroy_all(&mut mem);
    }

    #[test]
    fn pre_dma_gap_is_mappable_while_kernel_and_dma_are_rejected() {
        let gap_dma_offset = AGENT_KERNEL_TYPED + LARGE_PAGE_SIZE;
        let (map, mut mem, mut set, mut invl, _) = setup(gap_dma_offset, TEST_QUOTA as u32);
        let a1_base = map.partition(1).unwrap().hpa.base;

        // First page of pre-DMA untyped gap succeeds.
        assert!(mmu_map(
            &mut set,
            &mut mem,
            &mut invl,
            1,
            2,
            0x1000,
            AGENT_KERNEL_TYPED,
            ProtFlags::READ.bits()
        )
        .is_ok());
        assert_eq!(invl.count(), 1);
        let root = set.get(1).unwrap().user_root(2).unwrap().root_hpa;
        assert_eq!(
            PageTableRoot::translate(&mem, root, 0x1000).map(|(pa, _)| pa),
            Some(a1_base + AGENT_KERNEL_TYPED)
        );
        invl.take();

        // DMA arena starting at gap_dma_offset is rejected (including its last page).
        for bad_gpa in [
            0u64,
            AGENT_KERNEL_TYPED - PAGE_SIZE,
            gap_dma_offset,
            gap_dma_offset + AGENT_DMA_ARENA_SIZE - PAGE_SIZE,
        ] {
            assert_eq!(
                mmu_map(
                    &mut set,
                    &mut mem,
                    &mut invl,
                    1,
                    2,
                    0x2000,
                    bad_gpa,
                    ProtFlags::READ.bits()
                ),
                Err(HvStatus::Einval)
            );
            assert_eq!(invl.count(), 0);
        }

        // First page immediately after DMA succeeds.
        assert!(mmu_map(
            &mut set,
            &mut mem,
            &mut invl,
            1,
            2,
            0x2000,
            gap_dma_offset + AGENT_DMA_ARENA_SIZE,
            ProtFlags::READ.bits()
        )
        .is_ok());
        assert_eq!(invl.count(), 1);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn rejects_invalid_caller_asid_vaddr_gpa_and_prot_with_zero_invpcid() {
        let (map, mut mem, mut set, mut invl, _) = setup(AGENT_DMA_OFFSET, TEST_QUOTA as u32);
        let used_before = set.get(1).unwrap().quota().used_frames();
        let frames_before = mem.live_frames();
        let good_gpa = AGENT_UNTYPED_BASE;
        let good_va = 0x1000u64;
        let r = ProtFlags::READ.bits();
        let wx = ProtFlags::WRITE.union(ProtFlags::EXEC).bits();
        let rwx = ProtFlags::READ
            .union(ProtFlags::WRITE)
            .union(ProtFlags::EXEC)
            .bits();

        // Caller checks.
        assert_eq!(
            mmu_map(&mut set, &mut mem, &mut invl, 0, 1, good_va, good_gpa, r),
            Err(HvStatus::Eperm)
        );
        assert_eq!(
            mmu_map(&mut set, &mut mem, &mut invl, 2, 1, good_va, good_gpa, r),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            mmu_map(&mut set, &mut mem, &mut invl, 99, 1, good_va, good_gpa, r),
            Err(HvStatus::Einval)
        );

        // ASID checks.
        for bad_asid in [0u16, MAX_USER_ASIDS + 1, u16::MAX] {
            assert_eq!(
                mmu_map(&mut set, &mut mem, &mut invl, 1, bad_asid, good_va, good_gpa, r),
                Err(HvStatus::Einval)
            );
        }

        // VA checks (alignment, limit, upper half, entry area).
        for bad_va in [
            1u64,
            0x1008,
            USER_VA_LIMIT - 1,
            USER_VA_LIMIT,
            USER_VA_LIMIT + PAGE_SIZE,
            0x0000_8000_0000_0000,
            ENTRY_AREA_VA,
            u64::MAX,
        ] {
            assert_eq!(
                mmu_map(&mut set, &mut mem, &mut invl, 1, 1, bad_va, good_gpa, r),
                Err(HvStatus::Einval),
                "bad_va={bad_va:#x}"
            );
        }

        // GPA checks (misaligned, kernel typed, DMA arena, >= ram_len, overflow).
        for bad_gpa in [
            0u64,
            AGENT_KERNEL_TYPED - PAGE_SIZE,
            AGENT_DMA_OFFSET,
            AGENT_DMA_OFFSET + AGENT_DMA_ARENA_SIZE - PAGE_SIZE,
            good_gpa + 8,
            AGENT_RAM_SIZE - 8,
            AGENT_RAM_SIZE,
            AGENT_RAM_SIZE + PAGE_SIZE,
            u64::MAX - PAGE_SIZE + 1,
            u64::MAX,
        ] {
            assert_eq!(
                mmu_map(&mut set, &mut mem, &mut invl, 1, 1, good_va, bad_gpa, r),
                Err(HvStatus::Einval),
                "bad_gpa={bad_gpa:#x}"
            );
        }

        // ProtFlags checks (empty, unknown bits, W+X, R+W+X).
        for bad_prot in [0u32, 1 << 3, 1 << 31, u32::MAX, wx, rwx] {
            assert_eq!(
                mmu_map(&mut set, &mut mem, &mut invl, 1, 1, good_va, good_gpa, bad_prot),
                Err(HvStatus::Einval),
                "bad_prot={bad_prot:#x}"
            );
        }

        assert_eq!(invl.count(), 0);
        assert_eq!(set.get(1).unwrap().active_user_asids(), 0);
        assert_eq!(set.get(1).unwrap().quota().used_frames(), used_before);
        assert_eq!(mem.live_frames(), frames_before);
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn quota_exhaustion_rolls_back_fresh_asid_and_all_intermediates() {
        // Compute baseline kernel-root frames used by agent 1 first.
        let (_, mut probe_mem, mut probe_set, _, _) = setup(AGENT_DMA_OFFSET, TEST_QUOTA as u32);
        let baseline = probe_set.get(1).unwrap().quota().used_frames();
        probe_set.destroy_all(&mut probe_mem);

        // extra = 0 (fails on PML4), 1 (fails on PDPT), 2 (fails on PD), 3 (fails on PT).
        for extra in 0..4usize {
            let (map, mut mem, mut set, mut invl, _) =
                setup(AGENT_DMA_OFFSET, (baseline + extra) as u32);
            let frames_before = mem.live_frames();
            let used_before = set.get(1).unwrap().quota().used_frames();
            assert_eq!(used_before, baseline);

            let res = mmu_map(
                &mut set,
                &mut mem,
                &mut invl,
                1,
                1,
                0x1000,
                AGENT_UNTYPED_BASE,
                ProtFlags::READ.bits(),
            );
            assert_eq!(res, Err(HvStatus::Enomem), "extra={extra}");
            assert_eq!(invl.count(), 0);
            assert!(
                set.get(1).unwrap().user_root(1).is_none(),
                "fresh ASID must be rolled back when extra={extra}"
            );
            assert_eq!(set.get(1).unwrap().quota().used_frames(), used_before);
            assert_eq!(mem.live_frames(), frames_before);
            assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
            set.destroy_all(&mut mem);
        }

        // Exact fit (extra = 4: PML4 + PDPT + PD + PT) succeeds!
        let (map, mut mem, mut set, mut invl, _) = setup(AGENT_DMA_OFFSET, (baseline + 4) as u32);
        assert!(mmu_map(
            &mut set,
            &mut mem,
            &mut invl,
            1,
            1,
            0x1000,
            AGENT_UNTYPED_BASE,
            ProtFlags::READ.bits()
        )
        .is_ok());
        assert_eq!(invl.count(), 1);
        assert_eq!(set.get(1).unwrap().quota().remaining_frames(), 0);

        // Second mapping in a different PML4 slot fails on ENOMEM without leaking
        // any new intermediate tables or disturbing the existing mapping.
        let frames_after_first = mem.live_frames();
        assert_eq!(
            mmu_map(
                &mut set,
                &mut mem,
                &mut invl,
                1,
                1,
                1u64 << 39,
                AGENT_UNTYPED_BASE + PAGE_SIZE,
                ProtFlags::READ.bits()
            ),
            Err(HvStatus::Enomem)
        );
        assert_eq!(invl.count(), 1);
        assert_eq!(mem.live_frames(), frames_after_first);
        assert_eq!(set.get(1).unwrap().quota().remaining_frames(), 0);
        assert!(set.get(1).unwrap().user_root(1).is_some());
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn quota_exhaustion_on_existing_asid_rolls_back_partial_pdpt_pd() {
        let (_, mut probe_mem, mut probe_set, _, _) = setup(AGENT_DMA_OFFSET, TEST_QUOTA as u32);
        let baseline = probe_set.get(1).unwrap().quota().used_frames();
        probe_set.destroy_all(&mut probe_mem);

        // Budget allows 1st mapping (4 frames) + 2 extra frames (PDPT + PD), failing on PT.
        let (map, mut mem, mut set, mut invl, _) = setup(AGENT_DMA_OFFSET, (baseline + 6) as u32);
        let gpa0 = AGENT_UNTYPED_BASE;
        let gpa1 = AGENT_UNTYPED_BASE + PAGE_SIZE;

        assert!(mmu_map(
            &mut set,
            &mut mem,
            &mut invl,
            1,
            3,
            0x1000,
            gpa0,
            ProtFlags::READ.bits()
        )
        .is_ok());
        assert_eq!(set.get(1).unwrap().quota().remaining_frames(), 2);
        let frames_before = mem.live_frames();
        let used_before = set.get(1).unwrap().quota().used_frames();

        assert_eq!(
            mmu_map(
                &mut set,
                &mut mem,
                &mut invl,
                1,
                3,
                1u64 << 39,
                gpa1,
                ProtFlags::READ.bits()
            ),
            Err(HvStatus::Enomem)
        );
        assert_eq!(invl.count(), 1);
        assert_eq!(mem.live_frames(), frames_before);
        assert_eq!(set.get(1).unwrap().quota().used_frames(), used_before);
        let root = set.get(1).unwrap().user_root(3).unwrap().root_hpa;
        // Second PML4 slot must still be absent after rollback.
        assert!(!PageTableEntry(mem.read_entry(root, pml4_index(1u64 << 39))).is_present());
        // First mapping remains intact.
        assert_eq!(
            PageTableRoot::translate(&mem, root, 0x1000).map(|(pa, _)| pa),
            Some(map.partition(1).unwrap().hpa.base + gpa0)
        );
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn remap_overwrite_updates_gpa_and_perms_with_single_invpcid_and_no_extra_frames() {
        let (map, mut mem, mut set, mut invl, _) = setup(AGENT_DMA_OFFSET, TEST_QUOTA as u32);
        let a1_base = map.partition(1).unwrap().hpa.base;
        let va = 0x40_0000u64;
        let gpa0 = AGENT_UNTYPED_BASE;
        let gpa1 = AGENT_UNTYPED_BASE + 4 * PAGE_SIZE;
        let rw = ProtFlags::READ.union(ProtFlags::WRITE);
        let rx = ProtFlags::READ.union(ProtFlags::EXEC);

        assert!(mmu_map(&mut set, &mut mem, &mut invl, 1, 5, va, gpa0, rw.bits()).is_ok());
        let used_after_first = set.get(1).unwrap().quota().used_frames();
        let frames_after_first = mem.live_frames();
        assert_eq!(invl.take().len(), 1);

        // Overwrite with new GPA and RX permissions.
        assert_eq!(
            mmu_map(&mut set, &mut mem, &mut invl, 1, 5, va, gpa1, rx.bits()),
            Ok(MmuProgress {
                done: 1,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            })
        );
        assert_eq!(
            invl.take(),
            std::vec![(
                InvpcidKind::IndividualAddress,
                InvpcidDescriptor::for_page(5, va),
            )]
        );
        assert_eq!(set.get(1).unwrap().quota().used_frames(), used_after_first);
        assert_eq!(mem.live_frames(), frames_after_first);

        let root = set.get(1).unwrap().user_root(5).unwrap().root_hpa;
        let entries = walk_entries(&mem, root, va);
        assert_eq!(entries[3].addr(), a1_base + gpa1);
        assert!(entries[3].is_user());
        assert!(!entries[3].is_writable());
        assert!(!entries[3].is_nx());
        assert_eq!(mem.live_count(entries[2].addr()), 1);

        assert_eq!(
            verify_partition_isolation(&mem, &map, set.get(1).unwrap()),
            Ok(())
        );
        set.destroy_all(&mut mem);
    }

    #[test]
    fn multiple_user_asids_and_mmu_map_progress_helper() {
        let (map, mut mem, mut set, mut invl, _) = setup(AGENT_DMA_OFFSET, TEST_QUOTA as u32);
        let a1_base = map.partition(1).unwrap().hpa.base;
        let va = 0x8000u64;
        let gpa1 = AGENT_UNTYPED_BASE;
        let gpa63 = AGENT_UNTYPED_BASE + (AGENT_UNTYPED_LEN - PAGE_SIZE);

        let p1 = mmu_map_progress(
            &mut set,
            &mut mem,
            &mut invl,
            1,
            1,
            va,
            gpa1,
            ProtFlags::READ.bits(),
        );
        let p63 = mmu_map_progress(
            &mut set,
            &mut mem,
            &mut invl,
            1,
            MAX_USER_ASIDS,
            va,
            gpa63,
            ProtFlags::READ.union(ProtFlags::WRITE).bits(),
        );
        let p_err = mmu_map_progress(
            &mut set,
            &mut mem,
            &mut invl,
            1,
            0,
            va,
            gpa1,
            ProtFlags::READ.bits(),
        );

        assert_eq!(
            p1,
            MmuProgress {
                done: 1,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            }
        );
        assert_eq!(
            p63,
            MmuProgress {
                done: 1,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            }
        );
        assert_eq!(
            p_err,
            MmuProgress {
                done: 0,
                status: HvStatus::Einval.as_u32(),
                resume_vaddr: 0,
            }
        );
        assert_eq!(
            invl.take(),
            std::vec![
                (
                    InvpcidKind::IndividualAddress,
                    InvpcidDescriptor::for_page(1, va),
                ),
                (
                    InvpcidKind::IndividualAddress,
                    InvpcidDescriptor::for_page(MAX_USER_ASIDS, va),
                ),
            ]
        );

        let root1 = set.get(1).unwrap().user_root(1).unwrap().root_hpa;
        let root63 = set
            .get(1)
            .unwrap()
            .user_root(MAX_USER_ASIDS)
            .unwrap()
            .root_hpa;
        assert_eq!(
            PageTableRoot::translate(&mem, root1, va).map(|(pa, _)| pa),
            Some(a1_base + gpa1)
        );
        assert_eq!(
            PageTableRoot::translate(&mem, root63, va).map(|(pa, _)| pa),
            Some(a1_base + gpa63)
        );
        assert_eq!(set.verify_all_isolation(&mem, &map), Ok(()));
        set.destroy_all(&mut mem);
    }

    #[test]
    fn rejects_supervisor_or_huge_collision_without_leak_or_invpcid() {
        let (_map, mut mem, mut set, mut invl, _) = setup(AGENT_DMA_OFFSET, TEST_QUOTA as u32);
        let root = set
            .get_mut(1)
            .unwrap()
            .create_user_asid(&mut mem, 4)
            .expect("create asid 4")
            .root_hpa;
        let frames_before = mem.live_frames();

        // Plant a supervisor-only PML4E at index 0.
        mem.write_entry(root, 0, 0x0020_0000 | PTE_PRESENT | PTE_WRITABLE);
        assert_eq!(
            mmu_map(
                &mut set,
                &mut mem,
                &mut invl,
                1,
                4,
                0x1000,
                AGENT_UNTYPED_BASE,
                ProtFlags::READ.bits()
            ),
            Err(HvStatus::Einval)
        );
        assert_eq!(invl.count(), 0);
        assert_eq!(mem.live_frames(), frames_before);

        // Plant a huge user PML4E at index 0.
        mem.write_entry(
            root,
            0,
            0x0020_0000 | PTE_PRESENT | PTE_USER | PTE_HUGE | PTE_NX,
        );
        assert_eq!(
            mmu_map(
                &mut set,
                &mut mem,
                &mut invl,
                1,
                4,
                0x1000,
                AGENT_UNTYPED_BASE,
                ProtFlags::READ.bits()
            ),
            Err(HvStatus::Einval)
        );
        assert_eq!(invl.count(), 0);
        assert_eq!(mem.live_frames(), frames_before);

        // Clear the synthetic entry before teardown.
        mem.write_entry(root, 0, 0);
        set.destroy_all(&mut mem);
    }
}
