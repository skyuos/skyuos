//! Bounded Kani proof harnesses for `cvm-hv` (`HV45-proof-swiotlb-kani`, design §3.3 & §4.3).
//!
//! Covers real production functions (no tautological clones, zero `BounceArena`
//! struct unwinding in CBMC):
//! - SEV-SNP `#VC` / GHCB handling (`snp.rs`, `#[cfg(feature = "tee")]`):
//!   - `decode_ghcb_msr_cpuid_resp` (bits `31:30` selector & `29:12` MBZ) and
//!     `encode_ghcb_msr_cpuid_req` round-trip
//!   - `decode_ghcb_msr_sev_info_resp` (bits `23:12` MBZ, C-bit, version range)
//!   - `verify_shared_range_against_validated_map` (strict `L0_SWIOTLB` confinement,
//!     overflow, alignment, disjointness from `hv_reserved`, `pt_pool`, `R_0`, `R_1`)
//!   - `SnpPageStateEntry::new` encoding bounds & round-trip
//!   - `decode_ioio_insn` & `decode_msr_insn` panic-freedom on symbolic bytes
//!   - `is_allowed_cpuid_leaf` (leaf `0xD` excluded)
//! - Shared RIP return validation (`exceptions.rs`):
//!   - `validate_advance_rip` (canonical VA + `< USER_VA_LIMIT` for `CPL3`)
//! - TDX `#VE` / `TDCALL` / `MapGPA` handling (`tdx.rs`):
//!   - `is_allowed_tdx_cpuid` (strictly `0x4000_0000..=0x4FFF_FFFF`)
//!   - `sanitize_vmcall_args` (rejects disallowed bits, zeroes all unexposed GPRs)
//!   - `validate_map_gpa_against_validated_map` (polarity, overflow, alignment,
//!     `L0_SWIOTLB` confinement)
//!   - `validate_pte_shared_bit_policy` (no shared intermediate entries, leaves confined)
//!   - `validate_private_page_table_tree` (`scan_pt_level` root & budget rejection bounds)
//! - Batch & `BounceArena` bounds (`mmu_batch.rs`, `bounce_io.rs`):
//!   - `decode_mmu_op_words` panic-freedom and exact field unpacking
//!   - `validate_batch_staging` `MMU_WORK_BUDGET` (`<= 64`), alignment, and arena bounds
//!   - `is_hpa_range_in_swiotlb` and `swiotlb_contains_pfn` overflow & containment safety
//!   - `validate_p0_bounce_buffer` bounds, `p0_rodata_end`, overflow, and disjointness
//!   - `bounce_extent_frames_needed` & `bounce_extent_byte_bounds` overflow/capacity safety
//!   - `kani_partition_map_is_valid` (`#[test]` non-vacuity check on `kani_partition_map()`)
//!
//! Proof harnesses compile strictly under `#[cfg(kani)]` so bare-metal builds are unaffected.

#[cfg(kani)]
use hv_abi::{HvStatus, MmuOp, MMU_WORK_BUDGET, PAGE_SIZE, STATIC_DMA_ARENA_SIZE, USER_VA_LIMIT};

#[cfg(kani)]
use crate::bounce_io::{
    bounce_extent_byte_bounds, bounce_extent_frames_needed, is_hpa_range_in_swiotlb,
    swiotlb_contains_pfn, validate_p0_bounce_buffer, BounceDirection, BounceIoError,
    SWIOTLB_FRAME_SIZE, SWIOTLB_MAX_FRAMES,
};
#[cfg(kani)]
use crate::exceptions::{validate_advance_rip, ExceptionOrigin};
#[cfg(kani)]
use crate::mmu_batch::decode_mmu_op_words;
#[cfg(kani)]
use crate::page_table::{is_canonical_va, PageTableMemory, PTE_ADDR_MASK, PTE_HUGE, PTE_PRESENT};
#[cfg(kani)]
use crate::partition_map::MAX_HPA_END;
use crate::partition_map::{
    HpaRange, PartitionKind, PartitionSlice, PtFramePool, StaticPartitionMap, AGENT_DMA_ARENA_SIZE,
    AGENT_FIXED_KERNEL_MEM, MAX_P0_WORKERS, MAX_PARTITIONS,
};
#[cfg(kani)]
use crate::tdx::{
    is_allowed_tdx_cpuid, is_valid_shared_gpa_bit, sanitize_vmcall_args,
    validate_map_gpa_against_validated_map, validate_private_page_table_tree,
    validate_pte_shared_bit_policy, TdcallArgs, TDVMCALL_ALLOWED_EXPOSE_MASK, TDVMCALL_REG_R10,
    TDVMCALL_REG_R11, TDVMCALL_REG_R12, TDVMCALL_REG_R13, TDVMCALL_REG_R14, TDVMCALL_REG_R15,
    TDVMCALL_REG_R8, TDVMCALL_REG_R9, TDVMCALL_REG_RBX, TDVMCALL_REG_RDI, TDVMCALL_REG_RDX,
    TDVMCALL_REG_RSI, TDX_GPAW_48, TDX_GPAW_52,
};

#[cfg(all(kani, feature = "tee"))]
use crate::snp::{
    decode_ghcb_msr_cpuid_resp, decode_ghcb_msr_sev_info_resp, decode_ioio_insn, decode_msr_insn,
    encode_ghcb_msr_cpuid_req, is_allowed_cpuid_leaf, verify_shared_range_against_validated_map,
    PscOp, PvalidatePageSize, SnpPageStateEntry, GHCB_MSR_CPUID_REQ, GHCB_MSR_CPUID_RESP,
    GHCB_MSR_INFO_MASK, GHCB_MSR_SEV_INFO_RESP, GHCB_PROTOCOL_VERSION_MAX,
    GHCB_PROTOCOL_VERSION_MIN,
};

/// Minimal valid 2-partition static map (`P0` + `R_1`) for fast bounded CBMC checks.
///
/// Layout (2 MiB-aligned, pairwise disjoint):
/// - `hv_reserved`: `0x0020_0000 .. 0x0040_0000` (2 MiB)
/// - `swiotlb`:     `0x0040_0000 .. 0x0060_0000` (2 MiB, 512 frames)
/// - `pt_pool`:     `0x0060_0000 .. 0x0080_0000` (2 MiB, 512 frames)
/// - `P0` (`R_0`):  `0x0080_0000 .. 0x00A0_0000` (2 MiB)
/// - `R_1` (agent): `0x0100_0000 .. 0x0320_0000` (34 MiB: 16 MiB kernel + 16 MiB DMA + 2 MiB user)
fn kani_partition_map() -> StaticPartitionMap {
    let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
    p0_worker_cores[0] = 0;
    let mut partitions: [Option<PartitionSlice>; MAX_PARTITIONS] = [const { None }; MAX_PARTITIONS];
    partitions[0] = Some(PartitionSlice {
        partition_id: 0,
        kind: PartitionKind::Partition0,
        hpa: HpaRange::new(0x0080_0000, 0x0020_0000),
        dma_offset: 0,
        kernel_typed_len: 0,
        core_id: 0,
        p0_worker_id: 0,
        pt_quota_frames: 64,
    });
    partitions[1] = Some(PartitionSlice {
        partition_id: 1,
        kind: PartitionKind::Agent,
        hpa: HpaRange::new(
            0x0100_0000,
            AGENT_FIXED_KERNEL_MEM + AGENT_DMA_ARENA_SIZE + hv_abi::LARGE_PAGE_SIZE,
        ),
        dma_offset: AGENT_FIXED_KERNEL_MEM,
        kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
        core_id: 1,
        p0_worker_id: 0,
        pt_quota_frames: 64,
    });
    StaticPartitionMap {
        hv_reserved: HpaRange::new(0x0020_0000, 0x0020_0000),
        swiotlb: HpaRange::new(0x0040_0000, 0x0020_0000),
        pt_pool: PtFramePool::new(HpaRange::new(0x0060_0000, 0x0020_0000)),
        p0_worker_cores,
        p0_worker_count: 1,
        total_cores: 2,
        partitions,
        partition_count: 2,
    }
}

#[cfg(test)]
mod tests {
    use super::kani_partition_map;

    #[test]
    fn kani_partition_map_is_valid() {
        let map = kani_partition_map();
        assert!(map.validate().is_ok());
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // ---------------------------------------------------------------------------
    // SEV-SNP #VC / GHCB harnesses
    // ---------------------------------------------------------------------------

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_decode_ghcb_msr_cpuid_resp() {
        let resp: u64 = kani::any();
        let expected_reg: u8 = kani::any();
        match decode_ghcb_msr_cpuid_resp(resp, expected_reg) {
            Ok(val) => {
                assert!((resp & GHCB_MSR_INFO_MASK) == GHCB_MSR_CPUID_RESP);
                // Bits 29:12 must be zero (MBZ).
                assert!(((resp >> 12) & 0x3_FFFF) == 0);
                assert!(expected_reg <= 3);
                assert!(((resp >> 30) & 0x3) == u64::from(expected_reg));
                assert!(val == (resp >> 32) as u32);
            }
            Err(_) => {
                let valid = (resp & GHCB_MSR_INFO_MASK) == GHCB_MSR_CPUID_RESP
                    && ((resp >> 12) & 0x3_FFFF) == 0
                    && expected_reg <= 3
                    && ((resp >> 30) & 0x3) == u64::from(expected_reg);
                assert!(!valid);
            }
        }

        let leaf: u32 = kani::any();
        let reg: u8 = kani::any();
        let req = encode_ghcb_msr_cpuid_req(leaf, reg);
        assert!((req & GHCB_MSR_INFO_MASK) == GHCB_MSR_CPUID_REQ);
        assert!(((req >> 12) & 0x3_FFFF) == 0);
        assert!(((req >> 30) & 0x3) == u64::from(reg & 0x3));
        assert!((req >> 32) == u64::from(leaf));
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_decode_ghcb_msr_sev_info_resp() {
        let resp: u64 = kani::any();
        let expected_c_bit: u8 = kani::any();
        if let Ok(info) = decode_ghcb_msr_sev_info_resp(resp, expected_c_bit) {
            assert!((resp & GHCB_MSR_INFO_MASK) == GHCB_MSR_SEV_INFO_RESP);
            assert!(((resp >> 12) & 0xFFF) == 0);
            assert!(info.c_bit_pos == expected_c_bit);
            assert!(info.min_version <= info.max_version);
            assert!(info.min_version <= GHCB_PROTOCOL_VERSION_MAX);
            assert!(info.max_version >= GHCB_PROTOCOL_VERSION_MIN);
            assert!(info.negotiated_version == GHCB_PROTOCOL_VERSION_MIN);
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_verify_shared_range_in_swiotlb() {
        let map = kani_partition_map();
        let base: u64 = kani::any();
        let len: u64 = kani::any();
        let range = HpaRange::new(base, len);
        if verify_shared_range_against_validated_map(range, &map, map.swiotlb).is_ok() {
            assert!(len > 0);
            let end = base.checked_add(len).expect("no overflow on Ok");
            assert!(end <= MAX_HPA_END);
            assert!((base & (PAGE_SIZE - 1)) == 0);
            assert!((len & (PAGE_SIZE - 1)) == 0);
            assert!(base >= map.swiotlb.base);
            assert!(end <= map.swiotlb.base + map.swiotlb.len);
            assert!(!range.overlaps(&map.hv_reserved));
            assert!(!range.overlaps(&map.pt_pool.hpa));
            assert!(!range.overlaps(&map.partitions[0].unwrap().hpa));
            assert!(!range.overlaps(&map.partitions[1].unwrap().hpa));
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_psc_entry_roundtrip_and_bounds() {
        let gpa: u64 = kani::any();
        let is_2m: bool = kani::any();
        let is_shared: bool = kani::any();
        let size = if is_2m {
            PvalidatePageSize::Size2M
        } else {
            PvalidatePageSize::Size4K
        };
        let op = if is_shared {
            PscOp::Shared
        } else {
            PscOp::Private
        };
        let align = size.byte_len();
        match SnpPageStateEntry::new(gpa, op, size) {
            Some(entry) => {
                assert!(gpa < MAX_HPA_END);
                assert!((gpa & (align - 1)) == 0);
                assert!(entry.cur_page() == 0);
                assert!((entry.0 >> 57) == 0);
                assert!((entry.gfn() << 12) == gpa);
                assert!(entry.op() == Some(op));
                assert!(entry.page_size() == size);
            }
            None => {
                assert!(gpa >= MAX_HPA_END || (gpa & (align - 1)) != 0);
            }
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_decode_ioio_no_panic() {
        let buf: [u8; 3] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let slice: &[u8] = match len {
            0 => &[],
            1 => &buf[..1],
            2 => &buf[..2],
            _ => &buf[..3],
        };
        if let Ok((_is_in, size, _port, insn_len)) = decode_ioio_insn(slice) {
            assert!(size == 1 || size == 2 || size == 4);
            assert!(insn_len >= 1 && insn_len <= len);
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_decode_msr_no_panic() {
        let buf: [u8; 2] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let slice: &[u8] = match len {
            0 => &[],
            1 => &buf[..1],
            _ => &buf[..2],
        };
        if let Ok((_is_write, insn_len)) = decode_msr_insn(slice) {
            assert!(insn_len == 2 && len >= 2);
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_is_allowed_cpuid_leaf() {
        let leaf: u32 = kani::any();
        let allowed = is_allowed_cpuid_leaf(leaf);
        // Leaf 0xD (XSAVE enumeration) must never exit to L0 via #VC.
        if leaf == 0x0000_000D {
            assert!(!allowed);
        }
    }

    // ---------------------------------------------------------------------------
    // Shared RIP return validation harness (SNP #VC & TDX #VE)
    // ---------------------------------------------------------------------------

    #[kani::proof]
    fn kani_validate_advance_rip() {
        let is_user: bool = kani::any();
        let next_rip: u64 = kani::any();
        let origin = if is_user {
            ExceptionOrigin::User
        } else {
            ExceptionOrigin::Supervisor
        };
        match validate_advance_rip(origin, next_rip) {
            Ok(()) => {
                assert!(is_canonical_va(next_rip));
                if is_user {
                    assert!(next_rip < USER_VA_LIMIT);
                }
            }
            Err(_) => {
                assert!(!is_canonical_va(next_rip) || (is_user && next_rip >= USER_VA_LIMIT));
            }
        }
    }

    // ---------------------------------------------------------------------------
    // TDX #VE / TDCALL / MapGPA / PT-scan harnesses
    // ---------------------------------------------------------------------------

    #[kani::proof]
    fn kani_tdx_is_allowed_cpuid() {
        let leaf: u32 = kani::any();
        let allowed = is_allowed_tdx_cpuid(leaf);
        assert!(allowed == (0x4000_0000..=0x4FFF_FFFF).contains(&leaf));
    }

    #[kani::proof]
    fn kani_tdx_sanitize_vmcall_args() {
        let expose_mask: u64 = kani::any();
        let args = TdcallArgs {
            rcx: kani::any(),
            rdx: kani::any(),
            rbx: kani::any(),
            rsi: kani::any(),
            rdi: kani::any(),
            r8: kani::any(),
            r9: kani::any(),
            r10: kani::any(),
            r11: kani::any(),
            r12: kani::any(),
            r13: kani::any(),
            r14: kani::any(),
            r15: kani::any(),
        };
        match sanitize_vmcall_args(expose_mask, args) {
            Ok(out) => {
                assert!((expose_mask & !TDVMCALL_ALLOWED_EXPOSE_MASK) == 0);
                assert!(out.rcx == expose_mask);
                if (expose_mask & TDVMCALL_REG_RDX) == 0 {
                    assert!(out.rdx == 0);
                }
                if (expose_mask & TDVMCALL_REG_RBX) == 0 {
                    assert!(out.rbx == 0);
                }
                if (expose_mask & TDVMCALL_REG_RSI) == 0 {
                    assert!(out.rsi == 0);
                }
                if (expose_mask & TDVMCALL_REG_RDI) == 0 {
                    assert!(out.rdi == 0);
                }
                if (expose_mask & TDVMCALL_REG_R8) == 0 {
                    assert!(out.r8 == 0);
                }
                if (expose_mask & TDVMCALL_REG_R9) == 0 {
                    assert!(out.r9 == 0);
                }
                if (expose_mask & TDVMCALL_REG_R10) == 0 {
                    assert!(out.r10 == 0);
                }
                if (expose_mask & TDVMCALL_REG_R11) == 0 {
                    assert!(out.r11 == 0);
                }
                if (expose_mask & TDVMCALL_REG_R12) == 0 {
                    assert!(out.r12 == 0);
                }
                if (expose_mask & TDVMCALL_REG_R13) == 0 {
                    assert!(out.r13 == 0);
                }
                if (expose_mask & TDVMCALL_REG_R14) == 0 {
                    assert!(out.r14 == 0);
                }
                if (expose_mask & TDVMCALL_REG_R15) == 0 {
                    assert!(out.r15 == 0);
                }
            }
            Err(_) => {
                assert!((expose_mask & !TDVMCALL_ALLOWED_EXPOSE_MASK) != 0);
            }
        }
    }

    #[kani::proof]
    fn kani_tdx_validate_map_gpa_request() {
        let map = kani_partition_map();
        let gpaw_52: bool = kani::any();
        let shared_bit = if gpaw_52 {
            1u64 << (TDX_GPAW_52 - 1)
        } else {
            1u64 << (TDX_GPAW_48 - 1)
        };
        let raw_gpa: u64 = kani::any();
        let len: u64 = kani::any();
        let to_shared: bool = kani::any();

        if let Ok(base) = validate_map_gpa_against_validated_map(
            &map,
            map.swiotlb,
            shared_bit,
            raw_gpa,
            len,
            to_shared,
        ) {
            assert!(is_valid_shared_gpa_bit(shared_bit));
            assert!(((raw_gpa & shared_bit) != 0) == to_shared);
            assert!(base == (raw_gpa & !shared_bit));
            assert!(len > 0);
            assert!((base & (PAGE_SIZE - 1)) == 0);
            assert!((len & (PAGE_SIZE - 1)) == 0);
            let end = base.checked_add(len).expect("no overflow on Ok");
            assert!(end <= shared_bit);
            let r = HpaRange::new(base, len);
            assert!(map.swiotlb.contains_range(&r));
            assert!(!r.overlaps(&map.hv_reserved));
            assert!(!r.overlaps(&map.pt_pool.hpa));
            assert!(!r.overlaps(&map.partitions[0].unwrap().hpa));
            assert!(!r.overlaps(&map.partitions[1].unwrap().hpa));
        }
    }

    #[kani::proof]
    fn kani_tdx_validate_pte_shared_bit_policy() {
        let map = kani_partition_map();
        let gpaw_52: bool = kani::any();
        let shared_bit = if gpaw_52 {
            1u64 << (TDX_GPAW_52 - 1)
        } else {
            1u64 << (TDX_GPAW_48 - 1)
        };
        let pte: u64 = kani::any();
        let level: u8 = kani::any();

        if validate_pte_shared_bit_policy(pte, shared_bit, map.swiotlb, level).is_ok() {
            assert!((1..=4).contains(&level));
            if (pte & PTE_PRESENT) != 0 && (pte & shared_bit) != 0 {
                assert!(level == 1 || (level == 2 && (pte & PTE_HUGE) != 0));
                let (phys, size) = if level == 2 {
                    (
                        ((pte & PTE_ADDR_MASK) & !(0x20_0000 - 1)) & !shared_bit,
                        0x20_0000u64,
                    )
                } else {
                    ((pte & PTE_ADDR_MASK) & !shared_bit, PAGE_SIZE)
                };
                assert!(phys < shared_bit);
                assert!(is_hpa_range_in_swiotlb(map.swiotlb, phys, size));
            }
        }
    }

    struct KaniSingleEntryPtMem {
        root_entry0: u64,
        leaf_entry0: u64,
    }

    impl PageTableMemory for KaniSingleEntryPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<u64, HvStatus> {
            Err(HvStatus::Enomem)
        }
        fn free_frame(&mut self, _frame_hpa: u64) {}
        fn read_entry(&self, table_hpa: u64, index: usize) -> u64 {
            if index != 0 {
                return 0;
            }
            if table_hpa == 0x1000 {
                self.root_entry0
            } else {
                self.leaf_entry0
            }
        }
        fn write_entry(&mut self, _table_hpa: u64, _index: usize, _entry: u64) {}
        fn live_count(&self, _table_hpa: u64) -> u16 {
            0
        }
        fn set_live_count(&mut self, _table_hpa: u64, _count: u16) {}
    }

    #[kani::proof]
    fn kani_tdx_validate_pt_root_bounds() {
        let shared_bit = 1u64 << (TDX_GPAW_48 - 1);
        let mem = KaniSingleEntryPtMem {
            root_entry0: 0,
            leaf_entry0: 0,
        };
        let bad_root: u64 = kani::any();
        kani::assume(bad_root >= shared_bit || (bad_root & (PAGE_SIZE - 1)) != 0);
        assert!(validate_private_page_table_tree(&mem, bad_root, shared_bit, 4).is_err());
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn kani_tdx_validate_pt_budget_rejects() {
        let shared_bit = 1u64 << (TDX_GPAW_48 - 1);
        let root_entry0: u64 = kani::any();
        // Constrain entry 0 to be present and max_entries_scanned = 0 so `scan_pt_level`
        // always returns `Err(PtScanBudgetExceeded)` on index 0 without unwinding 512 slots.
        kani::assume((root_entry0 & PTE_PRESENT) != 0);
        let mem = KaniSingleEntryPtMem {
            root_entry0,
            leaf_entry0: 0,
        };
        assert!(validate_private_page_table_tree(&mem, 0x1000, shared_bit, 0).is_err());
    }

    // ---------------------------------------------------------------------------
    // Batch & BounceArena bounds harnesses
    // ---------------------------------------------------------------------------

    #[kani::proof]
    fn kani_mmu_decode_op_words_no_panic() {
        let words: [u32; 6] = kani::any();
        let op = decode_mmu_op_words(words);
        assert!(op.vaddr == u64::from(words[0]) | (u64::from(words[1]) << 32));
        assert!(op.gpa == u64::from(words[2]) | (u64::from(words[3]) << 32));
        assert!(op.flags == words[4]);
        assert!(op.pad == words[5]);
    }

    #[kani::proof]
    fn kani_mmu_batch_staging_bounds() {
        let batch_dma_off: u32 = kani::any();
        let count: u16 = kani::any();
        match crate::mmu_batch::validate_batch_staging(batch_dma_off, count) {
            Ok(n) => {
                assert!(n == count as usize);
                assert!(n <= MMU_WORK_BUDGET as usize);
                assert!(n <= 64);
                let off = batch_dma_off as usize;
                assert!(off.is_multiple_of(core::mem::align_of::<MmuOp>()));
                let byte_len = n
                    .checked_mul(core::mem::size_of::<MmuOp>())
                    .expect("no mul overflow");
                let end = off.checked_add(byte_len).expect("no add overflow");
                assert!(end <= STATIC_DMA_ARENA_SIZE);
            }
            Err(status) => {
                assert!(status == HvStatus::Einval);
                let n = count as usize;
                let off = batch_dma_off as usize;
                let valid_end = n
                    .checked_mul(core::mem::size_of::<MmuOp>())
                    .and_then(|bytes| off.checked_add(bytes))
                    .is_some_and(|end| end <= STATIC_DMA_ARENA_SIZE);
                assert!(
                    !(n <= MMU_WORK_BUDGET as usize
                        && off.is_multiple_of(core::mem::align_of::<MmuOp>())
                        && valid_end)
                );
            }
        }
    }

    #[kani::proof]
    fn kani_bounce_swiotlb_range_and_pfn_bounds() {
        let sw_base: u64 = kani::any();
        let sw_len: u64 = kani::any();
        let addr: u64 = kani::any();
        let len: u64 = kani::any();
        let swiotlb = HpaRange::new(sw_base, sw_len);

        if is_hpa_range_in_swiotlb(swiotlb, addr, len) {
            assert!(len > 0 && sw_len > 0);
            let sw_end = sw_base.checked_add(sw_len).expect("no overflow");
            let end = addr.checked_add(len).expect("no overflow");
            assert!(addr >= sw_base && end <= sw_end);
        }

        let pfn: u64 = kani::any();
        if swiotlb_contains_pfn(swiotlb, pfn) {
            let frame_base = pfn
                .checked_mul(SWIOTLB_FRAME_SIZE)
                .expect("no mul overflow");
            let frame_end = frame_base
                .checked_add(SWIOTLB_FRAME_SIZE)
                .expect("no add overflow");
            let sw_end = sw_base.checked_add(sw_len).expect("no sw overflow");
            assert!(frame_base >= sw_base && frame_end <= sw_end);
        }
    }

    #[kani::proof]
    fn kani_bounce_validate_p0_buffer_bounds() {
        let map = kani_partition_map();
        let p0 = map.p0_slice().unwrap();
        let p0_rodata_end: u64 = 0x1_0000;
        let buf_gpa: u64 = kani::any();
        let byte_len: usize = kani::any();
        let align: usize = kani::any();
        kani::assume(align == 1 || align == 8 || align == 4096);
        let dir_sel: u8 = kani::any();
        let direction = match dir_sel & 3 {
            0 => BounceDirection::ToDevice,
            1 => BounceDirection::FromDevice,
            _ => BounceDirection::Bidirectional,
        };

        if let Ok(hpa) = validate_p0_bounce_buffer(
            &map,
            p0_rodata_end,
            None,
            buf_gpa,
            byte_len,
            align,
            direction,
        ) {
            if direction.copies_out() {
                assert!(buf_gpa >= p0_rodata_end);
            }
            let len_u64 = byte_len as u64;
            let gpa_end = buf_gpa.checked_add(len_u64).expect("no gpa overflow");
            assert!(gpa_end <= p0.hpa.len);
            assert!(hpa.base == p0.hpa.base + buf_gpa);
            assert!(hpa.len == len_u64);
            if len_u64 > 0 {
                assert!(p0.hpa.contains_range(&hpa));
                assert!(!hpa.overlaps(&map.hv_reserved));
                assert!(!hpa.overlaps(&map.swiotlb));
                assert!(!hpa.overlaps(&map.pt_pool.hpa));
                assert!(!hpa.overlaps(&map.partitions[1].unwrap().hpa));
            }
        }
    }

    #[kani::proof]
    fn kani_bounce_extent_arithmetic_bounds() {
        let byte_len: usize = kani::any();
        let total_frames: usize = kani::any();
        kani::assume(total_frames <= SWIOTLB_MAX_FRAMES);
        match bounce_extent_frames_needed(byte_len, total_frames) {
            Ok(frames) => {
                assert!(byte_len > 0);
                assert!(frames >= 1 && frames <= total_frames);
                let frame_size = SWIOTLB_FRAME_SIZE as usize;
                let rounded = byte_len
                    .checked_add(frame_size - 1)
                    .expect("no round overflow");
                assert!(frames == rounded / frame_size);
            }
            Err(BounceIoError::InvalidAllocationLength { .. }) => {
                let frame_size = SWIOTLB_FRAME_SIZE as usize;
                let valid = byte_len > 0
                    && byte_len
                        .checked_add(frame_size - 1)
                        .is_some_and(|r| (r / frame_size) >= 1 && (r / frame_size) <= total_frames);
                assert!(!valid);
            }
            Err(_) => unreachable!("unexpected error variant"),
        }

        let sw_base: u64 = kani::any();
        let sw_len: u64 = kani::any();
        let start_frame: usize = kani::any();
        let frames_needed: usize = kani::any();
        let swiotlb = HpaRange::new(sw_base, sw_len);
        if let Ok((offset, reserved_bytes, hpa)) =
            bounce_extent_byte_bounds(swiotlb, start_frame, frames_needed)
        {
            let frame_size = SWIOTLB_FRAME_SIZE as usize;
            assert!(offset == start_frame.checked_mul(frame_size).expect("no mul"));
            assert!(reserved_bytes == frames_needed.checked_mul(frame_size).expect("no mul"));
            assert!(hpa == sw_base.checked_add(offset as u64).expect("no add"));
            assert!(is_hpa_range_in_swiotlb(swiotlb, hpa, reserved_bytes as u64));
        }
    }
}
