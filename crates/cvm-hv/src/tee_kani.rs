//! Bounded Kani proof harnesses for `cvm-hv` (`HV45-proof-swiotlb-kani`, design §3.3 & §4.3).
//!
//! Covers real production functions with `kani::cover!` reachability guards and
//! `Err`-branch completeness checks (zero `BounceArena` struct unwinding in CBMC):
//! - SEV-SNP `#VC` / GHCB decoders, guards, and handlers (`snp.rs`, `#[cfg(feature = "tee")]`):
//!   - `decode_ghcb_msr_cpuid_resp` (bits `31:30` selector & `29:12` MBZ) and
//!     `encode_ghcb_msr_cpuid_req` round-trip
//!   - `decode_ghcb_msr_sev_info_resp` (bits `23:12` MBZ, C-bit, version range, `Err` completeness)
//!   - `verify_shared_range_against_validated_map` (strict `L0_SWIOTLB` confinement,
//!     overflow, alignment, disjointness, plus symbolic partition-overlap rejection)
//!   - `SnpPageStateEntry::new` encoding bounds & round-trip
//!   - `decode_ioio_insn` & `decode_msr_insn` panic-freedom over 15-byte (`MAX_VC_INSN_LEN`) inputs
//!   - `is_allowed_cpuid_leaf` exact 12-leaf allowlist (leaf `0xD` and leaf `6` excluded)
//!   - `handle_vc_cpuid`, `handle_vc_ioio`, `handle_vc_msr` driven with a fully symbolic
//!     `SnpHardwareOps` snapshot (validates `sw_exit_info`, valid bitmap, SNP/C-bit spoof check,
//!     width masking, and GPR immutability on `Err`)
//!   - `handle_vc_exception` pre-map guards (bad vector, invalid core ID, nested `#VC`,
//!     uninitialized `VcCoreState`); post-map execution is covered by the leaf handlers above
//!   - `check_register_ghcb_response`, `check_psc_msr_response`, `check_psc_batch_response`
//! - Shared RIP return validation (`exceptions.rs`):
//!   - `validate_advance_rip` (canonical VA + `< USER_VA_LIMIT` for `CPL3`)
//! - TDX `#VE` / `TDCALL` / `MapGPA` / PT-guard helpers (`tdx.rs`):
//!   - `is_allowed_tdx_cpuid` (strictly `0x4000_0000..=0x4FFF_FFFF`)
//!   - `sanitize_vmcall_args` (rejects disallowed bits, zeroes all unexposed GPRs)
//!   - `validate_map_gpa_against_validated_map` (both polarities, overflow, alignment,
//!     `L0_SWIOTLB` confinement)
//!   - `validate_pte_shared_bit_policy` (no shared intermediate entries, level 1 & 2 leaves confined)
//!   - `validate_private_page_table_tree`: bad-root early return (`kani_tdx_validate_pt_root_bounds`)
//!     and budget-0 rejection on a present entry (`kani_tdx_validate_pt_budget_rejects`)
//! - Batch & `BounceArena` **arithmetic-helper** bounds (`mmu_batch.rs`, `bounce_io.rs`):
//!   - `decode_mmu_op_words` panic-freedom and exact field unpacking
//!   - `validate_batch_staging` `MMU_WORK_BUDGET` (`<= 64`), alignment, and arena bounds
//!   - `is_hpa_range_in_swiotlb` and `swiotlb_contains_pfn` overflow & containment safety
//!   - `validate_p0_bounce_buffer` bounds, `p0_rodata_end`, overflow, and disjointness
//!   - `bounce_extent_frames_needed` & `bounce_extent_byte_bounds` overflow/capacity safety
//!     (**arithmetic helpers only** — does not unwind `BounceArena` struct, bitmap, `alloc_extent`,
//!     `find_contiguous_free`, copy paths, or TOCTOU single-copy)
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
use crate::exceptions::{
    validate_advance_rip, ExceptionFrame, ExceptionOrigin, SavedExceptionGprs,
};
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
use crate::smp::CpuidResult;
#[cfg(all(kani, feature = "tee"))]
use crate::snp::{
    check_psc_batch_response, check_psc_msr_response, check_register_ghcb_response,
    decode_ghcb_msr_cpuid_resp, decode_ghcb_msr_sev_info_resp, decode_ioio_insn, decode_msr_insn,
    encode_ghcb_msr_cpuid_req, handle_vc_cpuid, handle_vc_exception, handle_vc_ioio, handle_vc_msr,
    is_allowed_cpuid_leaf, verify_shared_range_against_validated_map, GhcbPage, GhcbRequest,
    GhcbResponseSnapshot, MmioAllowlist, PscOp, PvalidateHwResult, PvalidatePageSize, SnpError,
    SnpHardwareOps, SnpPageStateEntry, SnpPageStateHeader, VcContext, VcCoreState,
    CPUID_AMD_MEM_ENCRYPT_LEAF, CPUID_SNP_REQUIRED_EAX, GHCB_MSR_CPUID_REQ, GHCB_MSR_CPUID_RESP,
    GHCB_MSR_GPA_REGISTER_ERROR, GHCB_MSR_INFO_MASK, GHCB_MSR_PAGE_STATE_CHANGE_RESP,
    GHCB_MSR_SEV_INFO_RESP, GHCB_MSR_SNP_GPA_REGISTER_RESP, GHCB_OFF_RAX, GHCB_OFF_RBX,
    GHCB_OFF_RCX, GHCB_OFF_RDX, GHCB_PROTOCOL_VERSION_MAX, GHCB_PROTOCOL_VERSION_MIN,
    MAX_VC_INSN_LEN,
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
        vcpu_count: 1,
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
        vcpu_count: 1,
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

    // -----------------------------------------------------------------------
    // SEV-SNP #VC / GHCB decoders, guards, and handlers
    // -----------------------------------------------------------------------

    #[cfg(feature = "tee")]
    struct SymbolicSnpOps {
        snap: GhcbResponseSnapshot,
        write_ok: bool,
        exit_ok: bool,
        zero_ok: bool,
        terminated: bool,
    }

    #[cfg(feature = "tee")]
    impl SymbolicSnpOps {
        fn symbolic() -> Self {
            Self {
                snap: GhcbResponseSnapshot {
                    valid_bitmap: kani::any(),
                    sw_exit_info_1: kani::any(),
                    sw_exit_info_2: kani::any(),
                    rax: kani::any(),
                    rbx: kani::any(),
                    rcx: kani::any(),
                    rdx: kani::any(),
                    shared_head: kani::any(),
                },
                write_ok: kani::any(),
                exit_ok: kani::any(),
                zero_ok: kani::any(),
                terminated: false,
            }
        }
    }

    #[cfg(feature = "tee")]
    impl SnpHardwareOps for SymbolicSnpOps {
        fn cpuid(&self, _leaf: u32, _subleaf: u32) -> CpuidResult {
            CpuidResult {
                eax: 0,
                ebx: 0,
                ecx: 0,
                edx: 0,
            }
        }
        fn rdmsr(&mut self, _msr: u32) -> Result<u64, SnpError> {
            Err(SnpError::GhcbNotInitialized)
        }
        fn wrmsr(&mut self, _msr: u32, _val: u64) -> Result<(), SnpError> {
            Ok(())
        }
        fn pvalidate(
            &mut self,
            _gpa: u64,
            _size: PvalidatePageSize,
            _validate: bool,
        ) -> PvalidateHwResult {
            PvalidateHwResult {
                error_code: 1,
                cf: false,
            }
        }
        fn vmgexit_msr(&mut self, _req: u64) -> Result<u64, SnpError> {
            self.terminated = true;
            Ok(0)
        }
        fn ghcb_write_request(&mut self, _req: &GhcbRequest) -> Result<(), SnpError> {
            if self.write_ok {
                Ok(())
            } else {
                Err(SnpError::GhcbNotInitialized)
            }
        }
        fn vmgexit_ghcb(&mut self) -> Result<(), SnpError> {
            if self.exit_ok {
                Ok(())
            } else {
                Err(SnpError::GhcbNotInitialized)
            }
        }
        fn ghcb_read_snapshot(&self) -> GhcbResponseSnapshot {
            self.snap
        }
        fn ghcb_zeroize(&mut self) -> Result<(), SnpError> {
            if self.zero_ok {
                Ok(())
            } else {
                Err(SnpError::GhcbNotInitialized)
            }
        }
        fn zeroize_range(&mut self, _range: HpaRange) -> Result<(), SnpError> {
            Ok(())
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_decode_ghcb_msr_cpuid_resp() {
        let resp: u64 = kani::any();
        let expected_reg: u8 = kani::any();
        match decode_ghcb_msr_cpuid_resp(resp, expected_reg) {
            Ok(val) => {
                kani::cover!(true, "decode_ghcb_msr_cpuid_resp Ok reachable");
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
        match decode_ghcb_msr_sev_info_resp(resp, expected_c_bit) {
            Ok(info) => {
                kani::cover!(true, "decode_ghcb_msr_sev_info_resp Ok reachable");
                assert!((resp & GHCB_MSR_INFO_MASK) == GHCB_MSR_SEV_INFO_RESP);
                assert!(((resp >> 12) & 0xFFF) == 0);
                assert!(info.c_bit_pos == expected_c_bit);
                assert!(info.min_version <= info.max_version);
                assert!(info.min_version <= GHCB_PROTOCOL_VERSION_MAX);
                assert!(info.max_version >= GHCB_PROTOCOL_VERSION_MIN);
                assert!(info.negotiated_version == GHCB_PROTOCOL_VERSION_MIN);
            }
            Err(_) => {
                let min_v = ((resp >> 32) & 0xFFFF) as u16;
                let max_v = ((resp >> 48) & 0xFFFF) as u16;
                let valid = (resp & GHCB_MSR_INFO_MASK) == GHCB_MSR_SEV_INFO_RESP
                    && ((resp >> 12) & 0xFFF) == 0
                    && ((resp >> 24) & 0xFF) as u8 == expected_c_bit
                    && min_v <= max_v
                    && max_v >= GHCB_PROTOCOL_VERSION_MIN
                    && min_v <= GHCB_PROTOCOL_VERSION_MAX;
                assert!(!valid);
            }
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
            kani::cover!(
                true,
                "verify_shared_range_against_validated_map Ok reachable"
            );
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

    /// Directly tests the partition-overlap rejection loop with a symbolic
    /// overlapping `partitions[1].hpa` (kills the dropped-overlap-loop mutant).
    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_verify_shared_range_rejects_symbolic_partition_overlap() {
        let mut map = kani_partition_map();
        let p_base: u64 = kani::any();
        let p_len: u64 = kani::any();
        let sw_start = map.swiotlb.base;
        let sw_end = sw_start + map.swiotlb.len;
        kani::assume(p_len > 0);
        let p_end = p_base.checked_add(p_len);
        kani::assume(p_end.is_some());
        let p_end = p_end.unwrap();
        let req = HpaRange::new(sw_start, PAGE_SIZE);
        // Force partitions[1].hpa to overlap req.
        kani::assume(p_base < sw_start + PAGE_SIZE && sw_start < p_end);
        kani::assume(p_base <= sw_end);
        if let Some(ref mut part) = map.partitions[1] {
            part.hpa = HpaRange::new(p_base, p_len);
        }
        assert!(verify_shared_range_against_validated_map(req, &map, map.swiotlb).is_err());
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
                kani::cover!(true, "SnpPageStateEntry::new Some reachable");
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
        let buf: [u8; MAX_VC_INSN_LEN] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= MAX_VC_INSN_LEN);
        let slice: &[u8] = match len {
            0 => &[],
            1 => &buf[..1],
            2 => &buf[..2],
            3 => &buf[..3],
            4 => &buf[..4],
            5 => &buf[..5],
            6 => &buf[..6],
            7 => &buf[..7],
            8 => &buf[..8],
            9 => &buf[..9],
            10 => &buf[..10],
            11 => &buf[..11],
            12 => &buf[..12],
            13 => &buf[..13],
            14 => &buf[..14],
            _ => &buf[..15],
        };
        if let Ok((_is_in, size, _port, insn_len)) = decode_ioio_insn(slice) {
            kani::cover!(insn_len == 3, "decode_ioio_insn insn_len == 3 reachable");
            assert!(size == 1 || size == 2 || size == 4);
            assert!(insn_len >= 1 && insn_len <= len);
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_decode_msr_no_panic() {
        let buf: [u8; MAX_VC_INSN_LEN] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= MAX_VC_INSN_LEN);
        let slice: &[u8] = match len {
            0 => &[],
            1 => &buf[..1],
            2 => &buf[..2],
            3 => &buf[..3],
            4 => &buf[..4],
            5 => &buf[..5],
            6 => &buf[..6],
            7 => &buf[..7],
            8 => &buf[..8],
            9 => &buf[..9],
            10 => &buf[..10],
            11 => &buf[..11],
            12 => &buf[..12],
            13 => &buf[..13],
            14 => &buf[..14],
            _ => &buf[..15],
        };
        if let Ok((_is_write, insn_len)) = decode_msr_insn(slice) {
            kani::cover!(true, "decode_msr_insn Ok reachable");
            assert!(insn_len == 2 && len >= 2);
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_is_allowed_cpuid_leaf() {
        let leaf: u32 = kani::any();
        let expected = matches!(
            leaf,
            0x0000_0000
                | 0x0000_0001
                | 0x0000_0007
                | 0x0000_000B
                | 0x0000_0015
                | 0x0000_0016
                | 0x0000_001F
                | 0x8000_0000
                | 0x8000_0001
                | 0x8000_0008
                | 0x8000_001E
                | 0x8000_001F
        );
        let allowed = is_allowed_cpuid_leaf(leaf);
        assert!(allowed == expected);
        kani::cover!(allowed, "is_allowed_cpuid_leaf true reachable");
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_handle_vc_cpuid() {
        let mut ops = SymbolicSnpOps::symbolic();
        let c_bit_pos: u8 = kani::any();
        let mut core_state = VcCoreState::new(0);
        core_state.c_bit_pos = c_bit_pos;
        let orig_rax: u64 = kani::any();
        let orig_rbx: u64 = kani::any();
        let orig_rcx: u64 = kani::any();
        let orig_rdx: u64 = kani::any();
        let mut gprs = SavedExceptionGprs::default();
        gprs.rax = orig_rax;
        gprs.rbx = orig_rbx;
        gprs.rcx = orig_rcx;
        gprs.rdx = orig_rdx;
        let leaf = orig_rax as u32;
        let insn = [0x0Fu8, 0xA2u8];
        match handle_vc_cpuid(&insn, &mut gprs, &core_state, &mut ops) {
            Ok(n) => {
                kani::cover!(true, "handle_vc_cpuid Ok reachable");
                assert!(n == 2);
                assert!(is_allowed_cpuid_leaf(leaf));
                assert!(ops.write_ok && ops.exit_ok && ops.zero_ok);
                assert!(ops.snap.sw_exit_info_1 == 0 && ops.snap.sw_exit_info_2 == 0);
                assert!(GhcbPage::bitmap_is_valid(
                    &ops.snap.valid_bitmap,
                    GHCB_OFF_RAX
                ));
                assert!(GhcbPage::bitmap_is_valid(
                    &ops.snap.valid_bitmap,
                    GHCB_OFF_RBX
                ));
                assert!(GhcbPage::bitmap_is_valid(
                    &ops.snap.valid_bitmap,
                    GHCB_OFF_RCX
                ));
                assert!(GhcbPage::bitmap_is_valid(
                    &ops.snap.valid_bitmap,
                    GHCB_OFF_RDX
                ));
                if leaf == CPUID_AMD_MEM_ENCRYPT_LEAF {
                    assert!(
                        ((ops.snap.rax as u32) & CPUID_SNP_REQUIRED_EAX) == CPUID_SNP_REQUIRED_EAX
                    );
                    assert!(((ops.snap.rbx as u32) & 0x3F) as u8 == c_bit_pos);
                }
                assert!(gprs.rax == u64::from(ops.snap.rax as u32));
                assert!(gprs.rbx == u64::from(ops.snap.rbx as u32));
                assert!(gprs.rcx == u64::from(ops.snap.rcx as u32));
                assert!(gprs.rdx == u64::from(ops.snap.rdx as u32));
            }
            Err(_) => {
                assert!(gprs.rax == orig_rax);
                assert!(gprs.rbx == orig_rbx);
                assert!(gprs.rcx == orig_rcx);
                assert!(gprs.rdx == orig_rdx);
            }
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_handle_vc_ioio() {
        let mut ops = SymbolicSnpOps::symbolic();
        let is_user: bool = kani::any();
        let orig_rax: u64 = kani::any();
        let orig_rdx: u64 = kani::any();
        let mut gprs = SavedExceptionGprs::default();
        gprs.rax = orig_rax;
        gprs.rdx = orig_rdx;
        // OUT DX, EAX (0xEF) and IN AL, DX (0xEC)
        let is_in_choice: bool = kani::any();
        let insn: [u8; 1] = if is_in_choice { [0xEC] } else { [0xEF] };
        match handle_vc_ioio(&insn, is_user, &mut gprs, &mut ops) {
            Ok(n) => {
                kani::cover!(true, "handle_vc_ioio Ok reachable");
                assert!(n == 1);
                assert!(!is_user);
                assert!(ops.write_ok && ops.exit_ok && ops.zero_ok);
                assert!(ops.snap.sw_exit_info_1 == 0 && ops.snap.sw_exit_info_2 == 0);
                if is_in_choice {
                    assert!(GhcbPage::bitmap_is_valid(
                        &ops.snap.valid_bitmap,
                        GHCB_OFF_RAX
                    ));
                    assert!(gprs.rax == ((orig_rax & !0xFF) | (ops.snap.rax & 0xFF)));
                } else {
                    assert!(gprs.rax == orig_rax);
                }
            }
            Err(_) => {
                assert!(gprs.rax == orig_rax);
                assert!(gprs.rdx == orig_rdx);
            }
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_handle_vc_msr() {
        let mut ops = SymbolicSnpOps::symbolic();
        let is_user: bool = kani::any();
        let is_write: bool = kani::any();
        let orig_rax: u64 = kani::any();
        let orig_rcx: u64 = kani::any();
        let orig_rdx: u64 = kani::any();
        let mut gprs = SavedExceptionGprs::default();
        gprs.rax = orig_rax;
        gprs.rcx = orig_rcx;
        gprs.rdx = orig_rdx;
        let insn: [u8; 2] = if is_write { [0x0F, 0x30] } else { [0x0F, 0x32] };
        match handle_vc_msr(&insn, is_user, &mut gprs, &mut ops) {
            Ok(n) => {
                kani::cover!(true, "handle_vc_msr Ok reachable");
                assert!(n == 2);
                assert!(!is_user);
                assert!((orig_rcx >> 32) == 0);
                assert!(ops.write_ok && ops.exit_ok && ops.zero_ok);
                assert!(ops.snap.sw_exit_info_1 == 0 && ops.snap.sw_exit_info_2 == 0);
                if !is_write {
                    assert!(GhcbPage::bitmap_is_valid(
                        &ops.snap.valid_bitmap,
                        GHCB_OFF_RAX
                    ));
                    assert!(GhcbPage::bitmap_is_valid(
                        &ops.snap.valid_bitmap,
                        GHCB_OFF_RDX
                    ));
                    assert!(gprs.rax == (ops.snap.rax & 0xFFFF_FFFF));
                    assert!(gprs.rdx == (ops.snap.rdx & 0xFFFF_FFFF));
                } else {
                    assert!(gprs.rax == orig_rax && gprs.rdx == orig_rdx);
                }
            }
            Err(_) => {
                assert!(gprs.rax == orig_rax);
                assert!(gprs.rcx == orig_rcx);
                assert!(gprs.rdx == orig_rdx);
            }
        }
    }

    /// Verifies `handle_vc_exception` pre-map fail-closed guards (bad vector,
    /// invalid core ID, nested `#VC`, uninitialized `VcCoreState`).
    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_handle_vc_exception_pre_map_guards() {
        let map = kani_partition_map();
        let allowlist = MmioAllowlist::empty();
        let ctx = VcContext {
            map: &map,
            mmio_allowlist: &allowlist,
        };
        let mut ops = SymbolicSnpOps::symbolic();
        let mut gprs = SavedExceptionGprs::default();
        let mut frame = ExceptionFrame {
            vector: kani::any(),
            error_code: 0,
            cr2: 0,
            rip: 0,
            cs: 0x08,
            rflags: 0,
            rsp: 0,
            ss: 0x10,
            saved_cr3: 0,
            from_user: 0,
        };
        let core_id: usize = kani::any();
        let already_in_vc: bool = kani::any();
        // Keep core_state uninitialized so every path returns before `map.validate()`.
        let core_state = VcCoreState::new(core_id);
        if already_in_vc {
            core_state
                .in_vc
                .store(true, core::sync::atomic::Ordering::Release);
        }
        let res = handle_vc_exception(
            &mut frame,
            &mut gprs,
            &[0x0F, 0xA2],
            &core_state,
            &ctx,
            &mut ops,
        );
        assert!(res.is_err());
        if frame.vector != (crate::entry_area::VEC_VC as u64) {
            assert!(matches!(res, Err(SnpError::InvalidVcVector { .. })));
        } else if core_id >= crate::partition_map::MAX_CORES {
            assert!(matches!(res, Err(SnpError::InvalidCoreId { .. })));
        } else if already_in_vc {
            assert!(matches!(res, Err(SnpError::NestedVc { .. })));
            assert!(ops.terminated);
            // Must NOT clear the outer handler's in_vc flag.
            assert!(core_state.in_vc.load(core::sync::atomic::Ordering::Acquire));
        } else {
            assert!(matches!(res, Err(SnpError::GhcbNotInitialized)));
            assert!(ops.terminated);
            assert!(!core_state.in_vc.load(core::sync::atomic::Ordering::Acquire));
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_check_register_ghcb_response() {
        let ghcb_gpa: u64 = kani::any();
        let resp: u64 = kani::any();
        match check_register_ghcb_response(ghcb_gpa, resp) {
            Ok(()) => {
                kani::cover!(true, "check_register_ghcb_response Ok reachable");
                assert!(resp != GHCB_MSR_GPA_REGISTER_ERROR);
                assert!((resp & GHCB_MSR_INFO_MASK) == GHCB_MSR_SNP_GPA_REGISTER_RESP);
                assert!((resp & !GHCB_MSR_INFO_MASK) == ghcb_gpa);
            }
            Err(_) => {
                let valid = resp != GHCB_MSR_GPA_REGISTER_ERROR
                    && (resp & GHCB_MSR_INFO_MASK) == GHCB_MSR_SNP_GPA_REGISTER_RESP
                    && (resp & !GHCB_MSR_INFO_MASK) == ghcb_gpa;
                assert!(!valid);
            }
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_check_psc_msr_response() {
        let resp: u64 = kani::any();
        match check_psc_msr_response(resp) {
            Ok(()) => {
                kani::cover!(true, "check_psc_msr_response Ok reachable");
                assert!((resp & GHCB_MSR_INFO_MASK) == GHCB_MSR_PAGE_STATE_CHANGE_RESP);
                assert!((resp >> 12) == 0);
            }
            Err(_) => {
                let valid = (resp & GHCB_MSR_INFO_MASK) == GHCB_MSR_PAGE_STATE_CHANGE_RESP
                    && (resp >> 12) == 0;
                assert!(!valid);
            }
        }
    }

    #[cfg(feature = "tee")]
    #[kani::proof]
    fn kani_snp_check_psc_batch_response() {
        let snap = GhcbResponseSnapshot {
            valid_bitmap: [0; 16],
            sw_exit_info_1: kani::any(),
            sw_exit_info_2: kani::any(),
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            shared_head: kani::any(),
        };
        let entry_count: usize = kani::any();
        kani::assume(entry_count >= 1 && entry_count <= crate::snp::MAX_PSC_ENTRIES);
        let end_entry = (entry_count - 1) as u16;
        let hdr = SnpPageStateHeader::from_le_bytes(snap.shared_head);
        match check_psc_batch_response(&snap, entry_count, end_entry) {
            Ok(()) => {
                kani::cover!(true, "check_psc_batch_response Ok reachable");
                assert!(snap.sw_exit_info_1 == 0 && snap.sw_exit_info_2 == 0);
                assert!(hdr.cur_entry == entry_count as u16);
                assert!(hdr.end_entry == end_entry);
            }
            Err(_) => {
                let valid = snap.sw_exit_info_1 == 0
                    && snap.sw_exit_info_2 == 0
                    && hdr.cur_entry == entry_count as u16
                    && hdr.end_entry == end_entry;
                assert!(!valid);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Shared RIP return validation harness (SNP #VC & TDX #VE)
    // -----------------------------------------------------------------------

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
                kani::cover!(true, "validate_advance_rip Ok reachable");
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

    // -----------------------------------------------------------------------
    // TDX #VE / TDCALL / MapGPA / PTE & PT-guard helpers
    // -----------------------------------------------------------------------

    #[kani::proof]
    fn kani_tdx_is_allowed_cpuid() {
        let leaf: u32 = kani::any();
        let allowed = is_allowed_tdx_cpuid(leaf);
        assert!(allowed == (0x4000_0000..=0x4FFF_FFFF).contains(&leaf));
        kani::cover!(allowed, "is_allowed_tdx_cpuid true reachable");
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
                kani::cover!(true, "sanitize_vmcall_args Ok reachable");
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
            kani::cover!(to_shared, "MapGPA to_shared=true Ok reachable");
            kani::cover!(!to_shared, "MapGPA to_shared=false Ok reachable");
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
                kani::cover!(level == 1, "shared 4K leaf (level 1) Ok reachable");
                kani::cover!(level == 2, "shared 2M huge leaf (level 2) Ok reachable");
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

    /// Proves only the bad-root early return (`root >= shared_bit` or unaligned).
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

    /// Proves only that `max_entries_scanned = 0` rejects a present entry at index 0.
    #[kani::proof]
    #[kani::unwind(2)]
    fn kani_tdx_validate_pt_budget_rejects() {
        let shared_bit = 1u64 << (TDX_GPAW_48 - 1);
        let root_entry0: u64 = kani::any();
        kani::assume((root_entry0 & PTE_PRESENT) != 0);
        let mem = KaniSingleEntryPtMem {
            root_entry0,
            leaf_entry0: 0,
        };
        assert!(validate_private_page_table_tree(&mem, 0x1000, shared_bit, 0).is_err());
    }

    // -----------------------------------------------------------------------
    // Batch & BounceArena arithmetic-helper bounds (no BounceArena struct unwinding)
    // -----------------------------------------------------------------------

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
                kani::cover!(n > 0, "validate_batch_staging Ok (n > 0) reachable");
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

        let in_sw = is_hpa_range_in_swiotlb(swiotlb, addr, len);
        kani::cover!(in_sw, "is_hpa_range_in_swiotlb true reachable");
        if in_sw {
            assert!(len > 0 && sw_len > 0);
            let sw_end = sw_base.checked_add(sw_len).expect("no overflow");
            let end = addr.checked_add(len).expect("no overflow");
            assert!(addr >= sw_base && end <= sw_end);
        }

        let pfn: u64 = kani::any();
        let pfn_ok = swiotlb_contains_pfn(swiotlb, pfn);
        kani::cover!(pfn_ok, "swiotlb_contains_pfn true reachable");
        if pfn_ok {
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
            kani::cover!(
                byte_len > 0,
                "validate_p0_bounce_buffer Ok (byte_len > 0) reachable"
            );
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
                kani::cover!(true, "bounce_extent_frames_needed Ok reachable");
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
            kani::cover!(true, "bounce_extent_byte_bounds Ok reachable");
            let frame_size = SWIOTLB_FRAME_SIZE as usize;
            assert!(offset == start_frame.checked_mul(frame_size).expect("no mul"));
            assert!(reserved_bytes == frames_needed.checked_mul(frame_size).expect("no mul"));
            assert!(hpa == sw_base.checked_add(offset as u64).expect("no add"));
            assert!(is_hpa_range_in_swiotlb(swiotlb, hpa, reserved_bytes as u64));
        }
    }
}
