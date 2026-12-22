//! Verus ghost model and proofs for GPR/`XSAVE` context non-interference and
//! unmaskable host-quantum preemption (`HV44-proof-context-quantum`).
//!
//! # Mirrored Source Commit & Files
//!
//! - Mirrored commit SHA: `abfe33b` (`main`)
//! - `crates/cvm-hv/src/context_switch.rs` (`HV10-context-switch`)
//! - `crates/cvm-hv/src/scheduler.rs` (`HV11-scheduler-host-quantum`)
//! - `crates/cvm-hv/src/exceptions.rs` (`HV07-exception-ist-handlers`)
//! - `crates/cvm-hv/src/run_user.rs` (`HV14-run-user-asid`)
//! - `crates/cvm-hv/src/partition_map.rs` (`HV02-static-partition-map`)
//! - `crates/cvm-hv/src/smp.rs` (`HOST_QUANTUM_NS`)
//! - `crates/cvm-hv/src/syscall.rs` (`RFLAGS_*`, `validate_sysret_frame`,
//!   `validate_iretq_frame`)
//! - `crates/hv-abi/src/shared.rs` (`EV_TIMER`, `EV_ALL_VALID`)
//! - `docs/skyuos-design.md` §3.3 (Invariant 3: GPR/`XSAVE` non-interference)
//!   and §4.2 (unmaskable 2 ms host quantum preemption)
//!
//! Note: Each file in `verify/verus/` is checked standalone by
//! `scripts/run-verus.sh`, so architectural constants matching `hv_disjointness.rs`
//! and `crates/cvm-hv` are duplicated directly below rather than imported.
//!
//! # Explicit Scope Limits
//!
//! 1. **Model-level correspondence by inspection:** This file does not
//!    automatically extract or formally link against `crates/cvm-hv` Rust or
//!    `global_asm!` code; correspondence is checked by manual inspection against
//!    commit `abfe33b`.
//! 2. **Single-core share-nothing model:** `CoreState` models one physical core
//!    with its own `hv_cr3`, entry/IST stacks, `CoreScheduler`, and per-partition
//!    `PartitionContext` slots. Cross-core isolation of per-core structures and
//!    spatial HPA disjointness of partition memory live in `HV40`
//!    (`verify/verus/hv_disjointness.rs`), not here.
//! 3. **Abstract `XSAVE` state:** `XsaveArea` models structured component state
//!    (`fcw`, `x87_data`, `mxcsr`, `mxcsr_mask`, `xmm`, `ymm_hi`, `opmask`,
//!    `zmm_hi256`, `hi16_zmm`, `xstate_bv`, `xcomp_bv`, `header_reserved_zero`,
//!    `aligned_64`) rather than the 4096-byte raw FXSAVE/XSAVE byte layout.
//!    `XRSTOR64` init-state semantics (resetting any component enabled in
//!    `xcr0_mask` whose bit is `0` in `xstate_bv`, and zeroing disabled
//!    components) are modeled directly in `xrstor_apply`. Hardware `#GP` checks
//!    on malformed buffers, `XSAVEOPT` elision assumptions, and
//!    microarchitectural side channels (MDS/TAA/Spectre, timing) are out of
//!    scope.
//! 4. **Abstract stack scrubbing:** The 6 entry/IST stacks are modeled as
//!    per-stack cleanliness booleans (`CoreEntryStacks`), not byte-level
//!    `write_volatile` / `compiler_fence(Ordering::SeqCst)` machine instructions.
//! 5. **`CR3` and page tables:** `CR3` confinement tracks physical PML4 base
//!    addresses (`cr3 & CR3_ADDR_MASK`) and pairwise distinctness between
//!    `hv_cr3` and every partition's `kernel_cr3` / `user_cr3`. Full 4-level
//!    page-table `U/S = 1` confinement and entry-area mappings belong to
//!    `HV41`/`HV43`.
//! 6. **`RFLAGS` and trampoline prologues:** Return-frame checks mirror
//!    `validate_iretq_frame` / `validate_sysret_frame` flag and canonical-VA
//!    rules; full `SYSCALL`/`SYSRETQ`/IST assembly prologue safety (including
//!    CVE-2018-8897 and `SWAPGS`-free `#VC`/`#VE`) belongs to `HV43`.
//! 7. **Timer delivery and L0 availability:** The preemption (`<= quantum_ticks`)
//!    and starvation-free round-robin (`<= N * quantum_ticks`) bounds assume
//!    unmasked one-shot LAPIC timer ticks continue to arrive (the untrusted L0
//!    hypervisor can always deny service by withholding CPU time, per §9).
//! 8. **RunUserAsid abstraction:** `Step::RunUserAsid` models the single
//!    atomic trampoline transition between a partition's `kernel_cr3` and
//!    `user_cr3` via `hv_cr3`, abstracting away arena `regs_gpa` byte decoding.
//!
//! All proofs discharge in Verus with zero `assume`, `admit`, `external_body`,
//! or `axiom`.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// 1. Architectural and ABI constants (mirrored from commit abfe33b)
// ---------------------------------------------------------------------------

/// Exclusive architectural upper bound for x86-64 52-bit physical addresses (`2^52`).
pub const MAX_HPA_END: u64 = 1u64 << 52;

/// 4 KiB base page size.
pub const PAGE_SIZE: u64 = 4096;

/// Exclusive upper bound for canonical user-space virtual addresses (`2^47`).
pub const USER_VA_LIMIT: u64 = 1u64 << 47;

/// Mask selecting physical PML4 frame bits (`12..52`) from `CR3`.
pub const CR3_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Maximum number of concurrent agent partitions (`crates/cvm-hv/src/partition_map.rs`).
pub const MAX_AGENTS: usize = 64;

/// Maximum number of total partition slots (`Partition 0` + `MAX_AGENTS`).
pub const MAX_PARTITIONS: usize = 1 + MAX_AGENTS;

/// Maximum partition slots per core scheduler (`crates/cvm-hv/src/scheduler.rs`).
pub const MAX_CORE_PARTITIONS: usize = MAX_PARTITIONS;

/// Unmaskable host quantum in nanoseconds (`2 ms`, `crates/cvm-hv/src/smp.rs`).
pub const HOST_QUANTUM_NS: u64 = 2_000_000;

/// Guest monotonic timer event bit (`crates/hv-abi/src/shared.rs`).
pub const EV_TIMER: u32 = 1 << 0;

/// Bitmask of all valid guest event bits (`crates/hv-abi/src/shared.rs`).
pub const EV_ALL_VALID: u32 = 0x0F;

/// Entry-area stack size (`16 KiB`, `crates/cvm-hv/src/entry_area.rs`).
pub const ENTRY_AREA_STACK_SIZE: usize = 16 * 1024;

/// `RFLAGS` bit constants (`crates/cvm-hv/src/syscall.rs`).
pub const RFLAGS_ALWAYS_1: u64 = 1 << 1;
pub const RFLAGS_TF: u64 = 1 << 8;
pub const RFLAGS_IF: u64 = 1 << 9;
pub const RFLAGS_DF: u64 = 1 << 10;
pub const RFLAGS_IOPL_MASK: u64 = 0b11 << 12;
pub const RFLAGS_NT: u64 = 1 << 14;
pub const RFLAGS_RF: u64 = 1 << 16;
pub const RFLAGS_AC: u64 = 1 << 18;
pub const RFLAGS_SYSRET_FORBIDDEN_MASK: u64 =
    RFLAGS_TF | RFLAGS_IOPL_MASK | RFLAGS_NT | RFLAGS_RF | RFLAGS_AC;

/// `XSAVE` layout and feature constants (`crates/cvm-hv/src/context_switch.rs`).
pub const XSAVE_AREA_ALIGN: usize = 64;
pub const XSAVE_LEGACY_SIZE: usize = 512;
pub const XSAVE_HEADER_OFFSET: usize = 512;
pub const XSAVE_HEADER_SIZE: usize = 64;
pub const XSAVE_MIN_SIZE: usize = 576;
pub const XSAVE_AVX_SIZE: usize = 832;
pub const XSAVE_AVX512_SIZE: usize = 2688;
pub const XSAVE_MAX_AREA_SIZE: usize = 4096;

pub const DEFAULT_FCW: u16 = 0x037F;
pub const DEFAULT_MXCSR: u32 = 0x1F80;
pub const DEFAULT_MXCSR_MASK: u32 = 0x0000_FFFF;
pub const FALLBACK_MXCSR_MASK: u32 = 0x0000_FFBF;

pub const XCR0_X87: u64 = 1 << 0;
pub const XCR0_SSE: u64 = 1 << 1;
pub const XCR0_AVX: u64 = 1 << 2;
pub const XCR0_OPMASK: u64 = 1 << 5;
pub const XCR0_ZMM_HI256: u64 = 1 << 6;
pub const XCR0_HI16_ZMM: u64 = 1 << 7;
pub const XCR0_AVX512_MASK: u64 = XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM;
pub const XCR0_SUPPORTED_MASK: u64 = XCR0_X87 | XCR0_SSE | XCR0_AVX | XCR0_AVX512_MASK;

/// Register bank counts in the structured `XSAVE` model.
pub spec const XMM_COUNT: int = 16;
pub spec const YMM_HI_COUNT: int = 16;
pub spec const OPMASK_COUNT: int = 8;
pub spec const ZMM_HI256_COUNT: int = 16;
pub spec const HI16_ZMM_COUNT: int = 32;

// ---------------------------------------------------------------------------
// 2. Context data types, validation, and XRSTOR init-state semantics
// ---------------------------------------------------------------------------

/// Physical PML4 base bits from `CR3` (stripping PCID/flags and `NOFLUSH`).
pub open spec fn cr3_base(cr3: u64) -> u64 {
    cr3 & CR3_ADDR_MASK
}

/// True iff `addr` is a non-zero 4 KiB-aligned 52-bit physical root address.
pub open spec fn valid_cr3(cr3: u64) -> bool {
    let base = cr3_base(cr3);
    base != 0 && base < MAX_HPA_END && (base & ((PAGE_SIZE - 1) as u64)) == 0
}

/// Canonical 48-bit x86-64 virtual address (sign-extension of bit 47).
pub open spec fn is_canonical_va(addr: u64) -> bool {
    let upper = addr >> 47;
    upper == 0 || upper == 0x1FFFFu64
}

/// Canonical lower-half user VA (`< USER_VA_LIMIT`).
pub open spec fn is_canonical_user_va(addr: u64) -> bool {
    is_canonical_va(addr) && addr < USER_VA_LIMIT
}

/// Mirrors `cvm_hv::context_switch::SavedGprs` (all 18 architectural fields).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SavedGprs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rsp: u64,
    pub rip: u64,
    pub rflags: u64,
}

impl SavedGprs {
    pub open spec fn zeroed() -> Self {
        Self {
            rax: 0, rbx: 0, rcx: 0, rdx: 0, rsi: 0, rdi: 0, rbp: 0,
            r8: 0, r9: 0, r10: 0, r11: 0, r12: 0, r13: 0, r14: 0, r15: 0,
            rsp: 0, rip: 0, rflags: 0,
        }
    }

    /// Mirrors `validate_iretq_frame` + `validate_sysret_frame` + user `RSP`.
    pub open spec fn valid_user_return(self) -> bool {
        is_canonical_user_va(self.rip)
            && is_canonical_user_va(self.rsp)
            && (self.rflags & RFLAGS_IF) != 0
            && (self.rflags & RFLAGS_SYSRET_FORBIDDEN_MASK) == 0
    }
}

/// Mirrors `cvm_hv::context_switch::SegmentBases`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SegmentBases {
    pub fs_base: u64,
    pub gs_base: u64,
    pub kernel_gs_base: u64,
}

impl SegmentBases {
    pub open spec fn zeroed() -> Self {
        Self { fs_base: 0, gs_base: 0, kernel_gs_base: 0 }
    }

    /// Mirrors `SegmentBases::validate_user`.
    pub open spec fn validate_user(self) -> bool {
        is_canonical_user_va(self.fs_base)
            && is_canonical_user_va(self.gs_base)
            && is_canonical_user_va(self.kernel_gs_base)
    }
}

/// Mirrors `cvm_hv::context_switch::min_xsave_area_size`.
pub open spec fn min_xsave_area_size(xcr0_mask: u64) -> usize {
    if (xcr0_mask & XCR0_AVX512_MASK) != 0 {
        XSAVE_AVX512_SIZE
    } else if (xcr0_mask & XCR0_AVX) != 0 {
        XSAVE_AVX_SIZE
    } else {
        XSAVE_MIN_SIZE
    }
}

/// Mirrors `cvm_hv::context_switch::XsaveConfig`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct XsaveConfig {
    pub xcr0_mask: u64,
    pub area_size: usize,
    pub mxcsr_mask: u32,
    pub use_xsaveopt: bool,
}

impl XsaveConfig {
    /// Mirrors `XsaveConfig::validate`.
    pub open spec fn validate(self) -> bool {
        let base_ok = (self.xcr0_mask & (XCR0_X87 | XCR0_SSE)) == (XCR0_X87 | XCR0_SSE);
        let supp_ok = (self.xcr0_mask & !XCR0_SUPPORTED_MASK) == 0;
        let avx512_bits = self.xcr0_mask & XCR0_AVX512_MASK;
        let avx512_ok = avx512_bits == 0
            || (avx512_bits == XCR0_AVX512_MASK && (self.xcr0_mask & XCR0_AVX) != 0);
        let size_ok = self.area_size <= XSAVE_MAX_AREA_SIZE
            && (self.area_size & ((XSAVE_AREA_ALIGN - 1) as usize)) == 0
            && self.area_size >= min_xsave_area_size(self.xcr0_mask);
        let mxcsr_ok = (DEFAULT_MXCSR & !self.mxcsr_mask) == 0;
        base_ok && supp_ok && avx512_ok && size_ok && mxcsr_ok
    }

    pub open spec fn avx512_default() -> Self {
        Self {
            xcr0_mask: XCR0_SUPPORTED_MASK,
            area_size: XSAVE_AVX512_SIZE,
            mxcsr_mask: DEFAULT_MXCSR_MASK,
            use_xsaveopt: true,
        }
    }
}

/// Structured model of `cvm_hv::context_switch::XsaveArea` covering x87, SSE,
/// AVX, AVX-512, `MXCSR`, and `XSAVE` header validation fields.
pub struct XsaveArea {
    pub fcw: u16,
    pub x87_data: u64,
    pub mxcsr: u32,
    pub mxcsr_mask: u32,
    pub xstate_bv: u64,
    pub xcomp_bv: u64,
    pub header_reserved_zero: bool,
    pub aligned_64: bool,
    pub area_size: usize,
    pub xmm: Seq<u64>,
    pub ymm_hi: Seq<u64>,
    pub opmask: Seq<u64>,
    pub zmm_hi256: Seq<u64>,
    pub hi16_zmm: Seq<u64>,
}

pub open spec fn zero_seq(len: int) -> Seq<u64> {
    Seq::new(len as nat, |_i: int| 0u64)
}

impl XsaveArea {
    pub open spec fn wf_shape(self) -> bool {
        self.xmm.len() == XMM_COUNT
            && self.ymm_hi.len() == YMM_HI_COUNT
            && self.opmask.len() == OPMASK_COUNT
            && self.zmm_hi256.len() == ZMM_HI256_COUNT
            && self.hi16_zmm.len() == HI16_ZMM_COUNT
    }

    /// Mirrors `XsaveArea::new_init(cfg)`.
    pub open spec fn new_init(cfg: XsaveConfig) -> Self {
        Self {
            fcw: DEFAULT_FCW,
            x87_data: 0,
            mxcsr: DEFAULT_MXCSR,
            mxcsr_mask: cfg.mxcsr_mask,
            xstate_bv: XCR0_X87 | XCR0_SSE,
            xcomp_bv: 0,
            header_reserved_zero: true,
            aligned_64: true,
            area_size: cfg.area_size,
            xmm: zero_seq(XMM_COUNT),
            ymm_hi: zero_seq(YMM_HI_COUNT),
            opmask: zero_seq(OPMASK_COUNT),
            zmm_hi256: zero_seq(ZMM_HI256_COUNT),
            hi16_zmm: zero_seq(HI16_ZMM_COUNT),
        }
    }

    /// Mirrors `XsaveArea::validate(cfg)`.
    pub open spec fn validate(self, cfg: XsaveConfig) -> bool {
        cfg.validate()
            && self.wf_shape()
            && self.aligned_64
            && self.area_size >= cfg.area_size
            && self.area_size <= XSAVE_MAX_AREA_SIZE
            && (self.xstate_bv & !cfg.xcr0_mask) == 0
            && self.xcomp_bv == 0
            && self.header_reserved_zero
            && (self.mxcsr & !cfg.mxcsr_mask) == 0
    }
}

/// Architectural `XRSTOR64` load semantics over a validated `XsaveArea`:
/// - For each component bit in `cfg.xcr0_mask`: if set in `area.xstate_bv`,
///   loads the component from `area`; if clear, resets that component to its
///   architectural init value (`DEFAULT_FCW` / `0` for x87, `DEFAULT_MXCSR` /
///   `0` for SSE, `0` for AVX / AVX-512).
/// - Any component disabled in `cfg.xcr0_mask` is strictly reset to its
///   init/zero value so zero residue can survive from a prior tenant.
pub open spec fn xrstor_apply(cfg: XsaveConfig, area: XsaveArea) -> XsaveArea {
    let x87_load = (cfg.xcr0_mask & XCR0_X87) != 0 && (area.xstate_bv & XCR0_X87) != 0;
    let sse_load = (cfg.xcr0_mask & XCR0_SSE) != 0 && (area.xstate_bv & XCR0_SSE) != 0;
    let avx_load = (cfg.xcr0_mask & XCR0_AVX) != 0 && (area.xstate_bv & XCR0_AVX) != 0;
    let op_load = (cfg.xcr0_mask & XCR0_OPMASK) != 0 && (area.xstate_bv & XCR0_OPMASK) != 0;
    let zmm_load = (cfg.xcr0_mask & XCR0_ZMM_HI256) != 0 && (area.xstate_bv & XCR0_ZMM_HI256) != 0;
    let hi16_load = (cfg.xcr0_mask & XCR0_HI16_ZMM) != 0 && (area.xstate_bv & XCR0_HI16_ZMM) != 0;
    XsaveArea {
        fcw: if x87_load { area.fcw } else { DEFAULT_FCW },
        x87_data: if x87_load { area.x87_data } else { 0 },
        mxcsr: if sse_load { area.mxcsr } else { DEFAULT_MXCSR },
        mxcsr_mask: cfg.mxcsr_mask,
        xstate_bv: area.xstate_bv & cfg.xcr0_mask,
        xcomp_bv: 0,
        header_reserved_zero: true,
        aligned_64: true,
        area_size: cfg.area_size,
        xmm: if sse_load { area.xmm } else { zero_seq(XMM_COUNT) },
        ymm_hi: if avx_load { area.ymm_hi } else { zero_seq(YMM_HI_COUNT) },
        opmask: if op_load { area.opmask } else { zero_seq(OPMASK_COUNT) },
        zmm_hi256: if zmm_load { area.zmm_hi256 } else { zero_seq(ZMM_HI256_COUNT) },
        hi16_zmm: if hi16_load { area.hi16_zmm } else { zero_seq(HI16_ZMM_COUNT) },
    }
}

/// True iff `area` is already normalized under `XRSTOR64` for `cfg`.
pub open spec fn is_xrstor_normalized(cfg: XsaveConfig, area: XsaveArea) -> bool {
    xrstor_apply(cfg, area) == area
}

proof fn lemma_bv_and_not_zero(bv: u64, mask: u64)
    ensures
        ((bv & mask) & !mask) == 0,
        ((bv & mask) & mask) == (bv & mask),
{
    assert(((bv & mask) & !mask) == 0) by (bit_vector);
    assert(((bv & mask) & mask) == (bv & mask)) by (bit_vector);
}

proof fn lemma_bv_subset(bv: u64, mask: u64)
    requires
        (bv & !mask) == 0,
    ensures
        (bv & mask) == bv,
{
    assert((bv & mask) == bv) by (bit_vector)
        requires (bv & !mask) == 0;
}

proof fn lemma_bv_init_xcr0(m: u64)
    requires
        (m & (XCR0_X87 | XCR0_SSE)) == (XCR0_X87 | XCR0_SSE),
    ensures
        ((XCR0_X87 | XCR0_SSE) & !m) == 0,
        ((XCR0_X87 | XCR0_SSE) & m) == (XCR0_X87 | XCR0_SSE),
        (m & XCR0_X87) != 0,
        (m & XCR0_SSE) != 0,
        ((XCR0_X87 | XCR0_SSE) & XCR0_X87) != 0,
        ((XCR0_X87 | XCR0_SSE) & XCR0_SSE) != 0,
        ((XCR0_X87 | XCR0_SSE) & XCR0_AVX) == 0,
        ((XCR0_X87 | XCR0_SSE) & XCR0_OPMASK) == 0,
        ((XCR0_X87 | XCR0_SSE) & XCR0_ZMM_HI256) == 0,
        ((XCR0_X87 | XCR0_SSE) & XCR0_HI16_ZMM) == 0,
{
    assert(((XCR0_X87 | XCR0_SSE) & !m) == 0) by (bit_vector)
        requires (m & (XCR0_X87 | XCR0_SSE)) == (XCR0_X87 | XCR0_SSE);
    assert(((XCR0_X87 | XCR0_SSE) & m) == (XCR0_X87 | XCR0_SSE)) by (bit_vector)
        requires (m & (XCR0_X87 | XCR0_SSE)) == (XCR0_X87 | XCR0_SSE);
    assert((m & XCR0_X87) != 0) by (bit_vector)
        requires (m & (XCR0_X87 | XCR0_SSE)) == (XCR0_X87 | XCR0_SSE);
    assert((m & XCR0_SSE) != 0) by (bit_vector)
        requires (m & (XCR0_X87 | XCR0_SSE)) == (XCR0_X87 | XCR0_SSE);
    assert(((XCR0_X87 | XCR0_SSE) & XCR0_X87) != 0) by (bit_vector);
    assert(((XCR0_X87 | XCR0_SSE) & XCR0_SSE) != 0) by (bit_vector);
    assert(((XCR0_X87 | XCR0_SSE) & XCR0_AVX) == 0) by (bit_vector);
    assert(((XCR0_X87 | XCR0_SSE) & XCR0_OPMASK) == 0) by (bit_vector);
    assert(((XCR0_X87 | XCR0_SSE) & XCR0_ZMM_HI256) == 0) by (bit_vector);
    assert(((XCR0_X87 | XCR0_SSE) & XCR0_HI16_ZMM) == 0) by (bit_vector);
}

proof fn lemma_xrstor_apply_valid(cfg: XsaveConfig, area: XsaveArea)
    requires
        area.validate(cfg),
    ensures
        xrstor_apply(cfg, area).validate(cfg),
{
    let r = xrstor_apply(cfg, area);
    lemma_bv_and_not_zero(area.xstate_bv, cfg.xcr0_mask);
    if (cfg.xcr0_mask & XCR0_SSE) != 0 && (area.xstate_bv & XCR0_SSE) != 0 {
        assert((r.mxcsr & !cfg.mxcsr_mask) == 0);
    } else {
        assert(r.mxcsr == DEFAULT_MXCSR);
        assert((DEFAULT_MXCSR & !cfg.mxcsr_mask) == 0);
    }
    assert(r.wf_shape());
    assert(r.validate(cfg));
}

/// `xrstor_apply` is idempotent: re-restoring a normalized `XsaveArea` yields
/// the exact same state bit-for-bit.
proof fn lemma_xrstor_apply_idempotent(cfg: XsaveConfig, area: XsaveArea)
    requires
        area.validate(cfg),
    ensures
        is_xrstor_normalized(cfg, xrstor_apply(cfg, area)),
{
    let r = xrstor_apply(cfg, area);
    lemma_bv_subset(area.xstate_bv, cfg.xcr0_mask);
    lemma_bv_and_not_zero(area.xstate_bv, cfg.xcr0_mask);
    assert(xrstor_apply(cfg, r) == r);
}

proof fn lemma_new_init_valid_and_normalized(cfg: XsaveConfig)
    requires
        cfg.validate(),
    ensures
        XsaveArea::new_init(cfg).validate(cfg),
        is_xrstor_normalized(cfg, XsaveArea::new_init(cfg)),
{
    let init = XsaveArea::new_init(cfg);
    lemma_bv_init_xcr0(cfg.xcr0_mask);
    assert(init.validate(cfg));
    assert(xrstor_apply(cfg, init) == init);
}

/// Mirrors `cvm_hv::context_switch::PartitionContext`, plus `saved_in_user`
/// recording whether the partition was preempted in its user ASID.
pub struct PartitionContext {
    pub gprs: SavedGprs,
    pub segment_bases: SegmentBases,
    pub xsave: XsaveArea,
    pub saved_in_user: bool,
}

impl PartitionContext {
    pub open spec fn new_clean(cfg: XsaveConfig) -> Self {
        Self {
            gprs: SavedGprs::zeroed(),
            segment_bases: SegmentBases::zeroed(),
            xsave: XsaveArea::new_init(cfg),
            saved_in_user: false,
        }
    }

    /// Mirrors `PartitionContext::validate`.
    pub open spec fn validate(self, cfg: XsaveConfig) -> bool {
        self.segment_bases.validate_user() && self.xsave.validate(cfg)
    }
}

/// Models all six `HV04` per-core entry/IST stacks (`CoreEntryStacks`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CoreEntryStacks {
    pub entry_clean: bool,
    pub ist_nmi_clean: bool,
    pub ist_db_clean: bool,
    pub ist_df_clean: bool,
    pub ist_mc_clean: bool,
    pub ist_vc_ve_clean: bool,
}

impl CoreEntryStacks {
    pub open spec fn scrubbed() -> Self {
        Self {
            entry_clean: true,
            ist_nmi_clean: true,
            ist_db_clean: true,
            ist_df_clean: true,
            ist_mc_clean: true,
            ist_vc_ve_clean: true,
        }
    }

    pub open spec fn all_clean(self) -> bool {
        self.entry_clean
            && self.ist_nmi_clean
            && self.ist_db_clean
            && self.ist_df_clean
            && self.ist_mc_clean
            && self.ist_vc_ve_clean
    }
}

/// Execution privilege / address-space mode of the physical core.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CpuMode {
    PartitionKernel,
    PartitionUser,
    Hypervisor,
}

/// Architectural state of one physical core.
pub struct CpuState {
    pub gprs: SavedGprs,
    pub segment_bases: SegmentBases,
    pub xsave: XsaveArea,
    pub xcr0: u64,
    pub active_cr3: u64,
    pub saved_cr3: u64,
    pub saved_was_user: bool,
    pub mode: CpuMode,
    pub stacks: CoreEntryStacks,
}

pub open spec fn cpu_context_snapshot(cpu: CpuState) -> PartitionContext {
    let in_user = match cpu.mode {
        CpuMode::PartitionUser => true,
        CpuMode::PartitionKernel => false,
        CpuMode::Hypervisor => cpu.saved_was_user,
    };
    PartitionContext {
        gprs: cpu.gprs,
        segment_bases: cpu.segment_bases,
        xsave: cpu.xsave,
        saved_in_user: in_user,
    }
}

// ---------------------------------------------------------------------------
// 3. Scheduler types and §4.2 effective LAPIC deadline clamping
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PartitionRunState {
    Runnable,
    Halted,
}

/// Mirrors `cvm_hv::scheduler::PartitionSlot`, paired with static `CR3` roots.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PartitionSlot {
    pub partition_id: u16,
    pub state: PartitionRunState,
    pub guest_evt_masked: bool,
    pub guest_timer_deadline_ns: Option<u64>,
    pub pending_events: u32,
    pub run_quanta: nat,
    pub kernel_cr3: u64,
    pub user_cr3: u64,
}

/// Mirrors `cvm_hv::scheduler::normalize_guest_deadline`.
pub open spec fn normalize_guest_deadline(d: Option<u64>) -> Option<u64> {
    match d {
        Some(0) | None => None,
        Some(ns) => Some(ns),
    }
}

/// Saturating `u64` addition.
pub open spec fn sat_add_u64(a: u64, b: u64) -> u64 {
    if (a as nat) + (b as nat) > u64::MAX as nat {
        u64::MAX
    } else {
        (a + b) as u64
    }
}

/// Mirrors `cvm_hv::scheduler::effective_lapic_deadline_ns` verbatim (§4.2).
pub open spec fn effective_lapic_deadline_ns(
    now_ns: u64,
    host_quantum_deadline_ns: u64,
    guest_timer_deadline_ns: Option<u64>,
) -> u64 {
    let max_host = sat_add_u64(now_ns, HOST_QUANTUM_NS);
    let capped_host = if host_quantum_deadline_ns < max_host {
        host_quantum_deadline_ns
    } else {
        max_host
    };
    let raw = match guest_timer_deadline_ns {
        Some(guest_ns) => {
            if guest_ns != 0 && guest_ns < capped_host {
                guest_ns
            } else {
                capped_host
            }
        }
        None => capped_host,
    };
    let min_deadline = sat_add_u64(now_ns, 1);
    if raw < min_deadline {
        min_deadline
    } else {
        raw
    }
}

/// §4.2: Effective LAPIC deadline never exceeds `now_ns.saturating_add(HOST_QUANTUM_NS)`.
pub proof fn lemma_effective_deadline_bounded_by_host_quantum(
    now_ns: u64,
    host_quantum_deadline_ns: u64,
    guest_timer_deadline_ns: Option<u64>,
)
    ensures
        effective_lapic_deadline_ns(now_ns, host_quantum_deadline_ns, guest_timer_deadline_ns)
            <= sat_add_u64(now_ns, HOST_QUANTUM_NS),
{
}

/// §4.2: Effective LAPIC deadline is strictly `> now_ns` (saturating at `u64::MAX`).
pub proof fn lemma_effective_deadline_strictly_gt_now(
    now_ns: u64,
    host_quantum_deadline_ns: u64,
    guest_timer_deadline_ns: Option<u64>,
)
    ensures
        now_ns < u64::MAX ==>
            effective_lapic_deadline_ns(now_ns, host_quantum_deadline_ns, guest_timer_deadline_ns)
                > now_ns,
        effective_lapic_deadline_ns(now_ns, host_quantum_deadline_ns, guest_timer_deadline_ns)
            >= now_ns,
{
}

/// §4.2: Neither `None`, `Some(0)`, `Some(u64::MAX)`, nor any far-future guest
/// `SetTimer` deadline can postpone or disarm the capped host quantum deadline.
pub proof fn lemma_guest_timer_cannot_postpone_or_disarm_quantum(
    now_ns: u64,
    host_quantum_deadline_ns: u64,
    guest_ns: u64,
)
    ensures
        effective_lapic_deadline_ns(now_ns, host_quantum_deadline_ns, None)
            == effective_lapic_deadline_ns(now_ns, host_quantum_deadline_ns, Some(0)),
        effective_lapic_deadline_ns(now_ns, host_quantum_deadline_ns, Some(u64::MAX))
            == effective_lapic_deadline_ns(now_ns, host_quantum_deadline_ns, None),
        guest_ns >= sat_add_u64(now_ns, HOST_QUANTUM_NS) ==>
            effective_lapic_deadline_ns(now_ns, host_quantum_deadline_ns, Some(guest_ns))
                == effective_lapic_deadline_ns(now_ns, host_quantum_deadline_ns, None),
{
}

/// §4.2: An earlier nonzero guest timer is honored without exceeding the host quantum.
pub proof fn lemma_earlier_guest_timer_honored_without_moving_quantum(
    now_ns: u64,
    host_quantum_deadline_ns: u64,
    guest_ns: u64,
)
    requires
        guest_ns > now_ns,
        guest_ns < host_quantum_deadline_ns,
        guest_ns < sat_add_u64(now_ns, HOST_QUANTUM_NS),
    ensures
        effective_lapic_deadline_ns(now_ns, host_quantum_deadline_ns, Some(guest_ns)) == guest_ns,
{
}

// ---------------------------------------------------------------------------
// 4. Unified state machine: CoreState, enum Step, next, reachable
// ---------------------------------------------------------------------------

pub struct CoreState {
    pub hv_cr3: u64,
    pub xsave_config: XsaveConfig,
    pub quantum_ticks: nat,
    pub now_ns: u64,
    pub host_quantum_deadline_ns: u64,
    pub quantum_remaining: nat,
    pub current: Option<u16>,
    pub ready: Seq<u16>,
    pub slots: Map<u16, PartitionSlot>,
    pub contexts: Map<u16, PartitionContext>,
    pub cpu: CpuState,
}

/// Opaque duplicate-free predicate on `Seq<u16>` to keep Z3 instantiation linear.
#[verifier::opaque]
pub open spec fn seq_no_dups_u16(q: Seq<u16>) -> bool {
    forall |i: int, j: int|
        0 <= i < q.len() && 0 <= j < q.len() && i != j ==> q[i] != q[j]
}

proof fn lemma_no_dups_empty()
    ensures
        seq_no_dups_u16(Seq::empty()),
{
    reveal(seq_no_dups_u16);
}

proof fn lemma_no_dups_push_back(q: Seq<u16>, x: u16)
    requires
        seq_no_dups_u16(q),
        !q.contains(x),
    ensures
        seq_no_dups_u16(q.push(x)),
{
    reveal(seq_no_dups_u16);
    assert forall |i: int, j: int|
        0 <= i < q.push(x).len() && 0 <= j < q.push(x).len() && i != j
        implies q.push(x)[i] != q.push(x)[j] by {
        if i == q.len() {
            assert(q[j] != x);
        } else if j == q.len() {
            assert(q[i] != x);
        } else {
            assert(q[i] != q[j]);
        }
    }
}

proof fn lemma_no_dups_pop_front(q: Seq<u16>)
    requires
        seq_no_dups_u16(q),
        q.len() >= 1,
    ensures
        seq_no_dups_u16(q.subrange(1, q.len() as int)),
        !q.subrange(1, q.len() as int).contains(q[0]),
{
    reveal(seq_no_dups_u16);
    let tail = q.subrange(1, q.len() as int);
    assert forall |i: int, j: int|
        0 <= i < tail.len() && 0 <= j < tail.len() && i != j
        implies tail[i] != tail[j] by {
        assert(tail[i] == q[i + 1]);
        assert(tail[j] == q[j + 1]);
    }
    if tail.contains(q[0]) {
        let k = choose |k: int| 0 <= k < tail.len() && tail[k] == q[0];
        assert(q[k + 1] == q[0]);
        assert(false);
    }
}

proof fn lemma_no_dups_remove_at(q: Seq<u16>, idx: int)
    requires
        seq_no_dups_u16(q),
        0 <= idx < q.len(),
    ensures
        seq_no_dups_u16(q.remove(idx)),
        !q.remove(idx).contains(q[idx]),
        forall |x: u16| x != q[idx] ==> (q.remove(idx).contains(x) == q.contains(x)),
{
    reveal(seq_no_dups_u16);
    let r = q.remove(idx);
    assert forall |i: int, j: int|
        0 <= i < r.len() && 0 <= j < r.len() && i != j
        implies r[i] != r[j] by {
        let qi = if i < idx { i } else { i + 1 };
        let qj = if j < idx { j } else { j + 1 };
        assert(r[i] == q[qi]);
        assert(r[j] == q[qj]);
        assert(qi != qj);
    }
    if r.contains(q[idx]) {
        let k = choose |k: int| 0 <= k < r.len() && r[k] == q[idx];
        let qk = if k < idx { k } else { k + 1 };
        assert(q[qk] == q[idx]);
        assert(qk != idx);
        assert(false);
    }
    assert forall |x: u16| x != q[idx]
        implies r.contains(x) == q.contains(x) by {
        if r.contains(x) {
            let k = choose |k: int| 0 <= k < r.len() && r[k] == x;
            let qk = if k < idx { k } else { k + 1 };
            assert(q[qk] == x);
        }
        if q.contains(x) {
            let k = choose |k: int| 0 <= k < q.len() && q[k] == x;
            assert(k != idx);
            let rk = if k < idx { k } else { k - 1 };
            assert(0 <= rk < r.len());
            assert(r[rk] == x);
        }
    }
}

proof fn lemma_no_dups_remove_value_eq(q: Seq<u16>, i: int, j: int)
    requires
        seq_no_dups_u16(q),
        0 <= i < q.len(),
        0 <= j < q.len(),
        q[i] == q[j],
    ensures
        i == j,
{
    reveal(seq_no_dups_u16);
}

pub open spec fn queue_index(q: Seq<u16>, p: u16) -> int {
    choose |i: int| 0 <= i < q.len() && q[i] == p
}

proof fn lemma_queue_index_spec(q: Seq<u16>, p: u16)
    requires
        q.contains(p),
    ensures
        0 <= queue_index(q, p) < q.len(),
        q[queue_index(q, p)] == p,
{
    let idx = queue_index(q, p);
    assert(0 <= idx < q.len() && q[idx] == p);
}

proof fn lemma_queue_index_unique(q: Seq<u16>, p: u16, k: int)
    requires
        seq_no_dups_u16(q),
        0 <= k < q.len(),
        q[k] == p,
    ensures
        q.contains(p),
        queue_index(q, p) == k,
{
    assert(q.contains(p));
    lemma_queue_index_spec(q, p);
    lemma_no_dups_remove_value_eq(q, queue_index(q, p), k);
}

/// Remove `x` from `q` (returning `q` unchanged if not present).
pub open spec fn seq_remove_u16(q: Seq<u16>, x: u16) -> Seq<u16> {
    if q.contains(x) {
        q.remove(queue_index(q, x))
    } else {
        q
    }
}

/// Number of runnable partitions on the core (including `current`).
pub open spec fn runnable_count(s: CoreState) -> nat {
    (if s.current.is_some() { 1nat } else { 0nat }) + s.ready.len()
}

/// True iff `p` is registered and `Runnable`.
pub open spec fn is_runnable(s: CoreState, p: u16) -> bool {
    s.slots.contains_key(p) && s.slots[p].state == PartitionRunState::Runnable
}

/// Pairwise distinctness of `hv_cr3` and every partition's `(kernel_cr3, user_cr3)`.
pub open spec fn wf_cr3_distinctness(s: CoreState) -> bool {
    valid_cr3(s.hv_cr3)
        && (forall |p: u16| #[trigger] s.slots.contains_key(p) ==> (
            valid_cr3(s.slots[p].kernel_cr3)
                && valid_cr3(s.slots[p].user_cr3)
                && cr3_base(s.slots[p].kernel_cr3) != cr3_base(s.slots[p].user_cr3)
                && cr3_base(s.slots[p].kernel_cr3) != cr3_base(s.hv_cr3)
                && cr3_base(s.slots[p].user_cr3) != cr3_base(s.hv_cr3)
        ))
        && (forall |p: u16, q: u16|
            #[trigger] s.slots.contains_key(p) && #[trigger] s.slots.contains_key(q) && p != q ==> (
                cr3_base(s.slots[p].kernel_cr3) != cr3_base(s.slots[q].kernel_cr3)
                    && cr3_base(s.slots[p].kernel_cr3) != cr3_base(s.slots[q].user_cr3)
                    && cr3_base(s.slots[p].user_cr3) != cr3_base(s.slots[q].kernel_cr3)
                    && cr3_base(s.slots[p].user_cr3) != cr3_base(s.slots[q].user_cr3)
            ))
}

/// Scheduler queue & context-slot invariants (matching `scheduler.rs`).
pub open spec fn wf_scheduler(s: CoreState) -> bool {
    s.quantum_ticks >= 1
        && 1 <= s.quantum_remaining
        && s.quantum_remaining <= s.quantum_ticks
        && s.xsave_config.validate()
        && s.slots.dom() =~= s.contexts.dom()
        && seq_no_dups_u16(s.ready)
        && (match s.current {
            Some(p) => (p as usize) < MAX_CORE_PARTITIONS
                && is_runnable(s, p)
                && !s.ready.contains(p),
            None => s.ready.len() == 0,
        })
        && (forall |i: int| 0 <= i < s.ready.len() ==> (
            (#[trigger] s.ready[i] as usize) < MAX_CORE_PARTITIONS
                && is_runnable(s, s.ready[i])
                && s.current != Some(s.ready[i])
        ))
        && (forall |p: u16| #[trigger] s.slots.contains_key(p) ==> (
            (p as usize) < MAX_CORE_PARTITIONS
                && s.slots[p].partition_id == p
                && (s.slots[p].pending_events & !EV_ALL_VALID) == 0
                && s.contexts[p].validate(s.xsave_config)
                && (s.slots[p].state == PartitionRunState::Runnable
                    ==> (s.current == Some(p) || s.ready.contains(p)))
                && (s.slots[p].state == PartitionRunState::Halted
                    ==> (s.current != Some(p) && !s.ready.contains(p)))
        ))
}

/// Live CPU architectural state invariants.
pub open spec fn wf_cpu(s: CoreState) -> bool {
    s.cpu.xcr0 == s.xsave_config.xcr0_mask
        && s.cpu.segment_bases.validate_user()
        && s.cpu.xsave.validate(s.xsave_config)
        && match s.current {
            None => s.cpu.mode == CpuMode::Hypervisor
                && cr3_base(s.cpu.active_cr3) == cr3_base(s.hv_cr3)
                && s.cpu.stacks.all_clean()
                && s.cpu.gprs == SavedGprs::zeroed()
                && s.cpu.segment_bases == SegmentBases::zeroed()
                && s.cpu.xsave == XsaveArea::new_init(s.xsave_config),
            Some(p) => s.slots.contains_key(p) && match s.cpu.mode {
                CpuMode::PartitionKernel =>
                    cr3_base(s.cpu.active_cr3) == cr3_base(s.slots[p].kernel_cr3),
                CpuMode::PartitionUser =>
                    cr3_base(s.cpu.active_cr3) == cr3_base(s.slots[p].user_cr3),
                CpuMode::Hypervisor =>
                    cr3_base(s.cpu.active_cr3) == cr3_base(s.hv_cr3)
                        && (if s.cpu.saved_was_user {
                            cr3_base(s.cpu.saved_cr3) == cr3_base(s.slots[p].user_cr3)
                        } else {
                            cr3_base(s.cpu.saved_cr3) == cr3_base(s.slots[p].kernel_cr3)
                        }),
            },
        }
}

/// Composed well-formedness invariant for `CoreState`.
pub open spec fn wf(s: CoreState) -> bool {
    wf_cr3_distinctness(s) && wf_scheduler(s) && wf_cpu(s)
}

pub open spec fn init_params_ok(hv_cr3: u64, cfg: XsaveConfig, quantum_ticks: nat) -> bool {
    valid_cr3(hv_cr3) && cfg.validate() && quantum_ticks >= 1
}

pub open spec fn init_state(hv_cr3: u64, cfg: XsaveConfig, quantum_ticks: nat) -> CoreState {
    CoreState {
        hv_cr3,
        xsave_config: cfg,
        quantum_ticks,
        now_ns: 0,
        host_quantum_deadline_ns: HOST_QUANTUM_NS,
        quantum_remaining: quantum_ticks,
        current: None,
        ready: Seq::empty(),
        slots: Map::empty(),
        contexts: Map::empty(),
        cpu: CpuState {
            gprs: SavedGprs::zeroed(),
            segment_bases: SegmentBases::zeroed(),
            xsave: XsaveArea::new_init(cfg),
            xcr0: cfg.xcr0_mask,
            active_cr3: hv_cr3,
            saved_cr3: hv_cr3,
            saved_was_user: false,
            mode: CpuMode::Hypervisor,
            stacks: CoreEntryStacks::scrubbed(),
        },
    }
}

pub open spec fn is_init(s: CoreState) -> bool {
    exists |hv_cr3: u64, cfg: XsaveConfig, quantum_ticks: nat|
        init_params_ok(hv_cr3, cfg, quantum_ticks)
            && s == init_state(hv_cr3, cfg, quantum_ticks)
}

/// Helper: `CPU` state immediately after restoring `incoming` for partition `next`.
pub open spec fn load_partition_cpu(
    s: CoreState,
    incoming: PartitionContext,
    slot: PartitionSlot,
) -> CpuState {
    let target_cr3 = if incoming.saved_in_user { slot.user_cr3 } else { slot.kernel_cr3 };
    let target_mode = if incoming.saved_in_user {
        CpuMode::PartitionUser
    } else {
        CpuMode::PartitionKernel
    };
    CpuState {
        gprs: incoming.gprs,
        segment_bases: incoming.segment_bases,
        xsave: xrstor_apply(s.xsave_config, incoming.xsave),
        xcr0: s.xsave_config.xcr0_mask,
        active_cr3: target_cr3,
        saved_cr3: target_cr3,
        saved_was_user: incoming.saved_in_user,
        mode: target_mode,
        stacks: CoreEntryStacks::scrubbed(),
    }
}

/// Helper: `CPU` state when no partition is runnable (idle on `hv_cr3`).
pub open spec fn idle_hv_cpu(s: CoreState) -> CpuState {
    CpuState {
        gprs: SavedGprs::zeroed(),
        segment_bases: SegmentBases::zeroed(),
        xsave: XsaveArea::new_init(s.xsave_config),
        xcr0: s.xsave_config.xcr0_mask,
        active_cr3: s.hv_cr3,
        saved_cr3: s.hv_cr3,
        saved_was_user: false,
        mode: CpuMode::Hypervisor,
        stacks: CoreEntryStacks::scrubbed(),
    }
}

/// Helper: CR3 candidate does not collide with `hv_cr3` or any existing partition.
pub open spec fn cr3_pair_fresh(s: CoreState, kernel_cr3: u64, user_cr3: u64) -> bool {
    valid_cr3(kernel_cr3)
        && valid_cr3(user_cr3)
        && cr3_base(kernel_cr3) != cr3_base(user_cr3)
        && cr3_base(kernel_cr3) != cr3_base(s.hv_cr3)
        && cr3_base(user_cr3) != cr3_base(s.hv_cr3)
        && (forall |q: u16| #[trigger] s.slots.contains_key(q) ==> (
            cr3_base(kernel_cr3) != cr3_base(s.slots[q].kernel_cr3)
                && cr3_base(kernel_cr3) != cr3_base(s.slots[q].user_cr3)
                && cr3_base(user_cr3) != cr3_base(s.slots[q].kernel_cr3)
                && cr3_base(user_cr3) != cr3_base(s.slots[q].user_cr3)
        ))
}

/// Single unified step enum for `HV44`.
pub enum Step {
    RegisterPartition {
        pid: u16,
        ctx: PartitionContext,
        kernel_cr3: u64,
        user_cr3: u64,
        initial_runnable: bool,
    },
    MarkRunnable {
        pid: u16,
    },
    MarkHalted {
        pid: u16,
    },
    GuestCompute {
        new_gprs: SavedGprs,
        new_segs: SegmentBases,
        new_xsave: XsaveArea,
    },
    GuestSetEvtMasked {
        masked: bool,
    },
    GuestSetTimer {
        deadline_ns: Option<u64>,
    },
    EnterHv,
    ExitHvToCurrent,
    RunUserAsid {
        enter_user: bool,
        new_gprs: SavedGprs,
        new_segs: SegmentBases,
        new_xsave: XsaveArea,
    },
    Yield {
        now_ns: u64,
    },
    TimerTick {
        now_ns: u64,
    },
    SwitchFailed {
        bad_ctx: PartitionContext,
    },
}

/// Exact transition relation `step_rel(s, s2, step)`.
pub open spec fn step_rel(s: CoreState, s2: CoreState, step: Step) -> bool {
    match step {
        Step::RegisterPartition { pid, ctx, kernel_cr3, user_cr3, initial_runnable } => {
            let slot = PartitionSlot {
                partition_id: pid,
                state: if initial_runnable {
                    PartitionRunState::Runnable
                } else {
                    PartitionRunState::Halted
                },
                guest_evt_masked: false,
                guest_timer_deadline_ns: None,
                pending_events: 0,
                run_quanta: 0,
                kernel_cr3,
                user_cr3,
            };
            (pid as usize) < MAX_CORE_PARTITIONS
                && !s.slots.contains_key(pid)
                && ctx.validate(s.xsave_config)
                && cr3_pair_fresh(s, kernel_cr3, user_cr3)
                && s2 == if initial_runnable && s.current.is_none() {
                    CoreState {
                        current: Some(pid),
                        slots: s.slots.insert(pid, slot),
                        contexts: s.contexts.insert(pid, ctx),
                        cpu: load_partition_cpu(s, ctx, slot),
                        ..s
                    }
                } else if initial_runnable {
                    CoreState {
                        ready: s.ready.push(pid),
                        slots: s.slots.insert(pid, slot),
                        contexts: s.contexts.insert(pid, ctx),
                        ..s
                    }
                } else {
                    CoreState {
                        slots: s.slots.insert(pid, slot),
                        contexts: s.contexts.insert(pid, ctx),
                        ..s
                    }
                }
        }

        Step::MarkRunnable { pid } => {
            s.slots.contains_key(pid)
                && s.slots[pid].state == PartitionRunState::Halted
                && {
                    let slot2 = PartitionSlot { state: PartitionRunState::Runnable, ..s.slots[pid] };
                    s2 == if s.current.is_none() {
                        CoreState {
                            current: Some(pid),
                            slots: s.slots.insert(pid, slot2),
                            cpu: load_partition_cpu(s, s.contexts[pid], slot2),
                            ..s
                        }
                    } else {
                        CoreState {
                            ready: s.ready.push(pid),
                            slots: s.slots.insert(pid, slot2),
                            ..s
                        }
                    }
                }
        }

        Step::MarkHalted { pid } => {
            s.slots.contains_key(pid)
                && s.slots[pid].state == PartitionRunState::Runnable
                && {
                    let slot2 = PartitionSlot { state: PartitionRunState::Halted, ..s.slots[pid] };
                    s2 == if s.current == Some(pid) {
                        let saved_ctx = cpu_context_snapshot(s.cpu);
                        let contexts2 = s.contexts.insert(pid, saved_ctx);
                        if s.ready.len() >= 1 {
                            let next = s.ready[0];
                            CoreState {
                                current: Some(next),
                                ready: s.ready.subrange(1, s.ready.len() as int),
                                slots: s.slots.insert(pid, slot2),
                                contexts: contexts2,
                                cpu: load_partition_cpu(s, contexts2[next], s.slots[next]),
                                ..s
                            }
                        } else {
                            CoreState {
                                current: None,
                                ready: Seq::empty(),
                                slots: s.slots.insert(pid, slot2),
                                contexts: contexts2,
                                cpu: idle_hv_cpu(s),
                                ..s
                            }
                        }
                    } else {
                        CoreState {
                            ready: seq_remove_u16(s.ready, pid),
                            slots: s.slots.insert(pid, slot2),
                            ..s
                        }
                    }
                }
        }

        Step::GuestCompute { new_gprs, new_segs, new_xsave } => {
            s.current.is_some()
                && s.cpu.mode != CpuMode::Hypervisor
                && new_segs.validate_user()
                && new_xsave.validate(s.xsave_config)
                && s2 == CoreState {
                    cpu: CpuState {
                        gprs: new_gprs,
                        segment_bases: new_segs,
                        xsave: new_xsave,
                        ..s.cpu
                    },
                    ..s
                }
        }

        Step::GuestSetEvtMasked { masked } => {
            match s.current {
                Some(p) => {
                    let slot2 = PartitionSlot { guest_evt_masked: masked, ..s.slots[p] };
                    s2 == CoreState {
                        slots: s.slots.insert(p, slot2),
                        ..s
                    }
                }
                None => false,
            }
        }

        Step::GuestSetTimer { deadline_ns } => {
            match s.current {
                Some(p) => {
                    let slot2 = PartitionSlot {
                        guest_timer_deadline_ns: normalize_guest_deadline(deadline_ns),
                        ..s.slots[p]
                    };
                    s2 == CoreState {
                        slots: s.slots.insert(p, slot2),
                        ..s
                    }
                }
                None => false,
            }
        }

        Step::EnterHv => {
            s.current.is_some()
                && s.cpu.mode != CpuMode::Hypervisor
                && s2 == CoreState {
                    cpu: CpuState {
                        active_cr3: s.hv_cr3,
                        saved_cr3: s.cpu.active_cr3,
                        saved_was_user: s.cpu.mode == CpuMode::PartitionUser,
                        mode: CpuMode::Hypervisor,
                        stacks: CoreEntryStacks { entry_clean: false, ..s.cpu.stacks },
                        ..s.cpu
                    },
                    ..s
                }
        }

        Step::ExitHvToCurrent => {
            match s.current {
                Some(p) => {
                    s.cpu.mode == CpuMode::Hypervisor
                        && s.cpu.gprs.valid_user_return()
                        && s2 == CoreState {
                            cpu: CpuState {
                                active_cr3: s.cpu.saved_cr3,
                                mode: if s.cpu.saved_was_user {
                                    CpuMode::PartitionUser
                                } else {
                                    CpuMode::PartitionKernel
                                },
                                ..s.cpu
                            },
                            ..s
                        }
                }
                None => false,
            }
        }

        Step::RunUserAsid { enter_user, new_gprs, new_segs, new_xsave } => {
            match s.current {
                Some(p) => {
                    let target_cr3 = if enter_user {
                        s.slots[p].user_cr3
                    } else {
                        s.slots[p].kernel_cr3
                    };
                    let target_mode = if enter_user {
                        CpuMode::PartitionUser
                    } else {
                        CpuMode::PartitionKernel
                    };
                    new_gprs.valid_user_return()
                        && new_segs.validate_user()
                        && new_xsave.validate(s.xsave_config)
                        && s2 == CoreState {
                            cpu: CpuState {
                                gprs: new_gprs,
                                segment_bases: new_segs,
                                xsave: xrstor_apply(s.xsave_config, new_xsave),
                                xcr0: s.xsave_config.xcr0_mask,
                                active_cr3: target_cr3,
                                saved_cr3: target_cr3,
                                saved_was_user: enter_user,
                                mode: target_mode,
                                stacks: CoreEntryStacks::scrubbed(),
                            },
                            ..s
                        }
                }
                None => false,
            }
        }

        Step::Yield { now_ns } => {
            match s.current {
                Some(prev) => {
                    now_ns >= s.now_ns
                        && s.ready.len() >= 1
                        && {
                            let next = s.ready[0];
                            let saved_ctx = cpu_context_snapshot(s.cpu);
                            let contexts2 = s.contexts.insert(prev, saved_ctx);
                            s2 == CoreState {
                                now_ns,
                                host_quantum_deadline_ns: sat_add_u64(now_ns, HOST_QUANTUM_NS),
                                quantum_remaining: s.quantum_ticks,
                                current: Some(next),
                                ready: s.ready.subrange(1, s.ready.len() as int).push(prev),
                                contexts: contexts2,
                                cpu: load_partition_cpu(s, contexts2[next], s.slots[next]),
                                ..s
                            }
                        }
                }
                None => false,
            }
        }

        Step::TimerTick { now_ns } => {
            now_ns >= s.now_ns
                && match s.current {
                    None => s2 == CoreState {
                        now_ns,
                        host_quantum_deadline_ns: sat_add_u64(now_ns, HOST_QUANTUM_NS),
                        quantum_remaining: s.quantum_ticks,
                        ..s
                    },
                    Some(prev) => {
                        let slot = s.slots[prev];
                        let guest_expired = match slot.guest_timer_deadline_ns {
                            Some(d) => now_ns >= d,
                            None => false,
                        };
                        let host_preempt = s.quantum_remaining == 1;
                        let slot2 = PartitionSlot {
                            guest_timer_deadline_ns: if guest_expired {
                                None
                            } else {
                                slot.guest_timer_deadline_ns
                            },
                            pending_events: if guest_expired {
                                slot.pending_events | EV_TIMER
                            } else {
                                slot.pending_events
                            },
                            run_quanta: if host_preempt {
                                slot.run_quanta + 1
                            } else {
                                slot.run_quanta
                            },
                            ..slot
                        };
                        let slots2 = s.slots.insert(prev, slot2);
                        if host_preempt {
                            let new_deadline = sat_add_u64(now_ns, HOST_QUANTUM_NS);
                            if s.ready.len() >= 1 {
                                let next = s.ready[0];
                                let saved_ctx = cpu_context_snapshot(s.cpu);
                                let contexts2 = s.contexts.insert(prev, saved_ctx);
                                s2 == CoreState {
                                    now_ns,
                                    host_quantum_deadline_ns: new_deadline,
                                    quantum_remaining: s.quantum_ticks,
                                    current: Some(next),
                                    ready: s.ready.subrange(1, s.ready.len() as int).push(prev),
                                    slots: slots2,
                                    contexts: contexts2,
                                    cpu: load_partition_cpu(s, contexts2[next], slots2[next]),
                                    ..s
                                }
                            } else {
                                s2 == CoreState {
                                    now_ns,
                                    host_quantum_deadline_ns: new_deadline,
                                    quantum_remaining: s.quantum_ticks,
                                    slots: slots2,
                                    ..s
                                }
                            }
                        } else {
                            s2 == CoreState {
                                now_ns,
                                quantum_remaining: (s.quantum_remaining - 1) as nat,
                                slots: slots2,
                                ..s
                            }
                        }
                    }
                }
        }

        Step::SwitchFailed { bad_ctx } => {
            !bad_ctx.validate(s.xsave_config)
                && s2 == CoreState {
                    cpu: CpuState {
                        stacks: CoreEntryStacks::scrubbed(),
                        ..s.cpu
                    },
                    ..s
                }
        }
    }
}

/// Single-step transition relation `next(s, s2)`.
pub open spec fn next(s: CoreState, s2: CoreState) -> bool {
    exists |step: Step| step_rel(s, s2, step)
}

/// Inductive `n`-step reachability from `is_init`.
pub open spec fn reachable_in(s: CoreState, n: nat) -> bool
    decreases n,
{
    if n == 0 {
        is_init(s)
    } else {
        exists |mid: CoreState| reachable_in(mid, (n - 1) as nat) && next(mid, s)
    }
}

/// Reflexive-transitive reachability from `is_init`.
pub open spec fn reachable(s: CoreState) -> bool {
    exists |n: nat| reachable_in(s, n)
}

// ---------------------------------------------------------------------------
// 5. Inductive invariant preservation (`lemma_next_preserves_wf`)
// ---------------------------------------------------------------------------

proof fn lemma_bv_user_va_top(addr: u64)
    requires
        addr < USER_VA_LIMIT,
    ensures
        is_canonical_user_va(addr),
{
    assert((addr >> 47) == 0) by (bit_vector)
        requires addr < (1u64 << 47);
}

proof fn lemma_zero_segment_bases_valid()
    ensures
        SegmentBases::zeroed().validate_user(),
{
    assert(USER_VA_LIMIT == 0x0000_8000_0000_0000u64) by (bit_vector);
    lemma_bv_user_va_top(0u64);
    assert(SegmentBases::zeroed().validate_user());
}

pub proof fn lemma_init_wf(hv_cr3: u64, cfg: XsaveConfig, quantum_ticks: nat)
    requires
        init_params_ok(hv_cr3, cfg, quantum_ticks),
    ensures
        wf(init_state(hv_cr3, cfg, quantum_ticks)),
{
    lemma_no_dups_empty();
    lemma_new_init_valid_and_normalized(cfg);
    lemma_zero_segment_bases_valid();
    let s = init_state(hv_cr3, cfg, quantum_ticks);
    assert(s.slots.dom() =~= s.contexts.dom());
    assert(wf_cr3_distinctness(s));
    assert(wf_scheduler(s));
    assert(wf_cpu(s));
}

proof fn lemma_load_partition_cpu_wf(s: CoreState, s2: CoreState, pid: u16, ctx: PartitionContext, slot: PartitionSlot)
    requires
        s2.xsave_config == s.xsave_config,
        s2.xsave_config.validate(),
        s2.current == Some(pid),
        s2.slots.contains_key(pid),
        s2.slots[pid] == slot,
        ctx.validate(s.xsave_config),
        s2.cpu == load_partition_cpu(s, ctx, slot),
    ensures
        wf_cpu(s2),
{
    lemma_xrstor_apply_valid(s.xsave_config, ctx.xsave);
    assert(wf_cpu(s2));
}

proof fn lemma_register_preserves_wf(
    s: CoreState,
    s2: CoreState,
    pid: u16,
    ctx: PartitionContext,
    kernel_cr3: u64,
    user_cr3: u64,
    initial_runnable: bool,
)
    requires
        wf(s),
        step_rel(
            s,
            s2,
            Step::RegisterPartition { pid, ctx, kernel_cr3, user_cr3, initial_runnable },
        ),
    ensures
        wf(s2),
{
    let slot = s2.slots[pid];
    assert((0u32 & !EV_ALL_VALID) == 0) by (bit_vector);
    assert(s2.slots.dom() =~= s2.contexts.dom());
    if initial_runnable && s.current.is_none() {
        assert(s2.ready =~= Seq::empty());
        lemma_no_dups_empty();
        lemma_load_partition_cpu_wf(s, s2, pid, ctx, slot);
    } else if initial_runnable {
        assert(s.current.is_some());
        let cur = s.current.unwrap();
        assert(cur != pid);
        assert(!s.ready.contains(pid)) by {
            if s.ready.contains(pid) {
                let i = choose |i: int| 0 <= i < s.ready.len() && s.ready[i] == pid;
                assert(is_runnable(s, s.ready[i]));
                assert(false);
            }
        };
        lemma_no_dups_push_back(s.ready, pid);
        assert(s2.ready[s.ready.len() as int] == pid);
        assert(!s2.ready.contains(cur)) by {
            if s2.ready.contains(cur) {
                let k = choose |k: int| 0 <= k < s2.ready.len() && s2.ready[k] == cur;
                if k == s.ready.len() {
                    assert(pid == cur);
                } else {
                    assert(s.ready[k] == cur);
                    assert(s.ready.contains(cur));
                }
                assert(false);
            }
        };
        assert forall |i: int| 0 <= i < s2.ready.len() implies
            (s2.ready[i] as usize) < MAX_CORE_PARTITIONS
                && is_runnable(s2, s2.ready[i])
                && s2.current != Some(s2.ready[i]) by {
            if i == s.ready.len() {
                assert(s2.ready[i] == pid);
            } else {
                assert(s2.ready[i] == s.ready[i]);
                assert(is_runnable(s, s.ready[i]));
            }
        }
        assert forall |p: u16| s2.slots.contains_key(p) && s2.slots[p].state == PartitionRunState::Runnable
            implies (s2.current == Some(p) || s2.ready.contains(p)) by {
            if p == pid {
                assert(s2.ready[s.ready.len() as int] == pid);
            } else if s.current == Some(p) {
                assert(s2.current == Some(p));
            } else {
                assert(s.ready.contains(p));
                let k = choose |k: int| 0 <= k < s.ready.len() && s.ready[k] == p;
                assert(s2.ready[k] == p);
            }
        }
        assert(s2.cpu == s.cpu);
        assert(wf_cpu(s2));
    } else {
        assert(s2.ready == s.ready);
        assert(s2.cpu == s.cpu);
        assert(wf_cpu(s2));
    }
    assert(wf_cr3_distinctness(s2));
    assert(wf_scheduler(s2));
}

proof fn lemma_mark_runnable_preserves_wf(s: CoreState, s2: CoreState, pid: u16)
    requires
        wf(s),
        step_rel(s, s2, Step::MarkRunnable { pid }),
    ensures
        wf(s2),
{
    let slot2 = s2.slots[pid];
    assert(s2.slots.dom() =~= s2.contexts.dom());
    assert(s.current != Some(pid));
    assert(!s.ready.contains(pid));
    if s.current.is_none() {
        lemma_no_dups_empty();
        lemma_load_partition_cpu_wf(s, s2, pid, s.contexts[pid], slot2);
    } else {
        lemma_no_dups_push_back(s.ready, pid);
        assert(s2.ready[s.ready.len() as int] == pid);
        assert forall |p: u16| s2.slots.contains_key(p) && s2.slots[p].state == PartitionRunState::Runnable
            implies (s2.current == Some(p) || s2.ready.contains(p)) by {
            if p == pid {
                assert(s2.ready[s.ready.len() as int] == pid);
            } else if s.current == Some(p) {
                assert(s2.current == Some(p));
            } else {
                assert(s.ready.contains(p));
                let k = choose |k: int| 0 <= k < s.ready.len() && s.ready[k] == p;
                assert(s2.ready[k] == p);
            }
        }
        assert(s2.cpu == s.cpu);
        assert(wf_cpu(s2));
    }
    assert(wf_cr3_distinctness(s2));
    assert(wf_scheduler(s2));
}

proof fn lemma_mark_halted_preserves_wf(s: CoreState, s2: CoreState, pid: u16)
    requires
        wf(s),
        step_rel(s, s2, Step::MarkHalted { pid }),
    ensures
        wf(s2),
{
    assert(s2.slots.dom() =~= s2.contexts.dom());
    if s.current == Some(pid) {
        let saved_ctx = cpu_context_snapshot(s.cpu);
        assert(saved_ctx.validate(s.xsave_config));
        if s.ready.len() >= 1 {
            let next = s.ready[0];
            assert(is_runnable(s, next));
            assert(next != pid);
            lemma_no_dups_pop_front(s.ready);
            lemma_load_partition_cpu_wf(s, s2, next, s2.contexts[next], s2.slots[next]);
            assert forall |p: u16| s2.slots.contains_key(p) && s2.slots[p].state == PartitionRunState::Runnable
                implies (s2.current == Some(p) || s2.ready.contains(p)) by {
                assert(p != pid);
                assert(s.slots[p].state == PartitionRunState::Runnable);
                assert(s.ready.contains(p));
                let k = choose |k: int| 0 <= k < s.ready.len() && s.ready[k] == p;
                if k == 0 {
                    assert(p == next);
                } else {
                    assert(s2.ready[k - 1] == p);
                }
            }
        } else {
            lemma_no_dups_empty();
            lemma_new_init_valid_and_normalized(s.xsave_config);
            lemma_zero_segment_bases_valid();
            assert(wf_cpu(s2));
            assert forall |p: u16| s2.slots.contains_key(p) && s2.slots[p].state == PartitionRunState::Runnable
                implies false by {
                assert(p != pid);
                assert(s.slots[p].state == PartitionRunState::Runnable);
                assert(s.ready.contains(p));
            }
        }
    } else {
        assert(s.ready.contains(pid));
        let idx = queue_index(s.ready, pid);
        lemma_queue_index_spec(s.ready, pid);
        lemma_no_dups_remove_at(s.ready, idx);
        assert(s2.cpu == s.cpu);
        assert(wf_cpu(s2));
    }
    assert(wf_cr3_distinctness(s2));
    assert(wf_scheduler(s2));
}

proof fn lemma_rotate_preserves_wf(s: CoreState, s2: CoreState, prev: u16, next: u16)
    requires
        wf(s),
        s.current == Some(prev),
        s.ready.len() >= 1,
        next == s.ready[0],
        s2.hv_cr3 == s.hv_cr3,
        s2.xsave_config == s.xsave_config,
        s2.quantum_ticks == s.quantum_ticks,
        1 <= s2.quantum_remaining && s2.quantum_remaining <= s2.quantum_ticks,
        s2.current == Some(next),
        s2.ready == s.ready.subrange(1, s.ready.len() as int).push(prev),
        s2.slots.dom() =~= s.slots.dom(),
        forall |p: u16| s.slots.contains_key(p) ==> (
            s2.slots[p].partition_id == s.slots[p].partition_id
                && s2.slots[p].state == s.slots[p].state
                && s2.slots[p].kernel_cr3 == s.slots[p].kernel_cr3
                && s2.slots[p].user_cr3 == s.slots[p].user_cr3
                && (s2.slots[p].pending_events & !EV_ALL_VALID) == 0
        ),
        s2.contexts == s.contexts.insert(prev, cpu_context_snapshot(s.cpu)),
        s2.cpu == load_partition_cpu(s, s2.contexts[next], s2.slots[next]),
    ensures
        wf(s2),
{
    let tail = s.ready.subrange(1, s.ready.len() as int);
    lemma_no_dups_pop_front(s.ready);
    assert(!s.ready.contains(prev));
    assert(!tail.contains(prev)) by {
        if tail.contains(prev) {
            let k = choose |k: int| 0 <= k < tail.len() && tail[k] == prev;
            assert(s.ready[k + 1] == prev);
            assert(false);
        }
    };
    lemma_no_dups_push_back(tail, prev);
    assert(next != prev);
    assert(!s2.ready.contains(next)) by {
        if s2.ready.contains(next) {
            let k = choose |k: int| 0 <= k < s2.ready.len() && s2.ready[k] == next;
            if k == tail.len() {
                assert(prev == next);
            } else {
                assert(tail[k] == next);
            }
            assert(false);
        }
    };
    assert(s2.slots.dom() =~= s2.contexts.dom());
    assert forall |p: u16| s2.slots.contains_key(p) && s2.slots[p].state == PartitionRunState::Runnable
        implies (s2.current == Some(p) || s2.ready.contains(p)) by {
        if p == prev {
            assert(s2.ready[tail.len() as int] == prev);
        } else {
            assert(s.ready.contains(p));
            let k = choose |k: int| 0 <= k < s.ready.len() && s.ready[k] == p;
            if k == 0 {
                assert(p == next);
            } else {
                assert(s2.ready[k - 1] == p);
            }
        }
    }
    assert forall |i: int| 0 <= i < s2.ready.len() implies
        (s2.ready[i] as usize) < MAX_CORE_PARTITIONS
            && is_runnable(s2, s2.ready[i])
            && s2.current != Some(s2.ready[i]) by {
        if i == tail.len() {
            assert(s2.ready[i] == prev);
        } else {
            assert(s2.ready[i] == s.ready[i + 1]);
            assert(is_runnable(s, s.ready[i + 1]));
        }
    }
    assert(cpu_context_snapshot(s.cpu).validate(s.xsave_config));
    lemma_load_partition_cpu_wf(s, s2, next, s2.contexts[next], s2.slots[next]);
    assert(wf_cr3_distinctness(s2));
    assert(wf_scheduler(s2));
}

/// Master inductive step preservation lemma.
pub proof fn lemma_step_preserves_wf(s: CoreState, s2: CoreState, step: Step)
    requires
        wf(s),
        step_rel(s, s2, step),
    ensures
        wf(s2),
{
    match step {
        Step::RegisterPartition { pid, ctx, kernel_cr3, user_cr3, initial_runnable } => {
            lemma_register_preserves_wf(s, s2, pid, ctx, kernel_cr3, user_cr3, initial_runnable);
        }
        Step::MarkRunnable { pid } => {
            lemma_mark_runnable_preserves_wf(s, s2, pid);
        }
        Step::MarkHalted { pid } => {
            lemma_mark_halted_preserves_wf(s, s2, pid);
        }
        Step::GuestCompute { .. } => {
            assert(wf(s2));
        }
        Step::GuestSetEvtMasked { .. } => {
            assert(s2.slots.dom() =~= s.slots.dom());
            assert(wf(s2));
        }
        Step::GuestSetTimer { .. } => {
            assert(s2.slots.dom() =~= s.slots.dom());
            assert(wf(s2));
        }
        Step::EnterHv => {
            assert(wf(s2));
        }
        Step::ExitHvToCurrent => {
            assert(wf(s2));
        }
        Step::RunUserAsid { new_xsave, .. } => {
            lemma_xrstor_apply_valid(s.xsave_config, new_xsave);
            assert(wf(s2));
        }
        Step::Yield { .. } => {
            let prev = s.current.unwrap();
            let next = s.ready[0];
            lemma_rotate_preserves_wf(s, s2, prev, next);
        }
        Step::TimerTick { now_ns } => {
            match s.current {
                None => {
                    assert(wf(s2));
                }
                Some(prev) => {
                    let slot = s.slots[prev];
                    let guest_expired = match slot.guest_timer_deadline_ns {
                        Some(d) => now_ns >= d,
                        None => false,
                    };
                    if guest_expired {
                        let pe = slot.pending_events;
                        assert(((pe | EV_TIMER) & !EV_ALL_VALID) == 0) by (bit_vector)
                            requires (pe & !EV_ALL_VALID) == 0;
                    }
                    assert(s2.slots.dom() =~= s.slots.dom());
                    if s.quantum_remaining == 1 && s.ready.len() >= 1 {
                        let next = s.ready[0];
                        lemma_rotate_preserves_wf(s, s2, prev, next);
                    } else {
                        assert(wf(s2));
                    }
                }
            }
        }
        Step::SwitchFailed { .. } => {
            assert(wf(s2));
        }
    }
}

pub proof fn lemma_next_preserves_wf(s: CoreState, s2: CoreState)
    requires
        wf(s),
        next(s, s2),
    ensures
        wf(s2),
{
    let step = choose |step: Step| step_rel(s, s2, step);
    lemma_step_preserves_wf(s, s2, step);
}

pub proof fn lemma_reachable_in_wf(s: CoreState, n: nat)
    requires
        reachable_in(s, n),
    ensures
        wf(s),
    decreases n,
{
    if n == 0 {
        let (hv_cr3, cfg, qt) = choose |hv_cr3: u64, cfg: XsaveConfig, qt: nat|
            init_params_ok(hv_cr3, cfg, qt) && s == init_state(hv_cr3, cfg, qt);
        lemma_init_wf(hv_cr3, cfg, qt);
    } else {
        let mid = choose |mid: CoreState| reachable_in(mid, (n - 1) as nat) && next(mid, s);
        lemma_reachable_in_wf(mid, (n - 1) as nat);
        lemma_next_preserves_wf(mid, s);
    }
}

/// Trace-level invariant theorem: every reachable state satisfies `wf(s)`.
pub proof fn lemma_reachable_wf(s: CoreState)
    requires
        reachable(s),
    ensures
        wf(s),
{
    let n = choose |n: nat| reachable_in(s, n);
    lemma_reachable_in_wf(s, n);
}

// ---------------------------------------------------------------------------
// 6. GPR, segment-base, XSAVE, stack-scrub, and CR3 non-interference theorems
// ---------------------------------------------------------------------------

/// Direct corollary of `wf`: while partition `p` runs, `cpu.active_cr3` never
/// aliases any other partition `q != p`'s kernel or user `CR3`.
pub proof fn lemma_active_cr3_disjoint_from_other_partitions(s: CoreState, p: u16, q: u16)
    requires
        reachable(s),
        s.current == Some(p),
        s.slots.contains_key(q),
        q != p,
    ensures
        cr3_base(s.cpu.active_cr3) != cr3_base(s.slots[q].kernel_cr3),
        cr3_base(s.cpu.active_cr3) != cr3_base(s.slots[q].user_cr3),
{
    lemma_reachable_wf(s);
}

/// Master cross-partition switch non-interference theorem:
/// For ANY reachable state and ANY step (`TimerTick`, `Yield`, or `MarkHalted`)
/// that switches from `prev` to a distinct partition `next`:
/// 1. Outgoing `prev`'s full GPR, segment-base, and `XSAVE` state is saved in
///    `s2.contexts[prev]`.
/// 2. Incoming `next`'s GPRs and segment bases are loaded verbatim into `s2.cpu`
///    (zero leakage from `prev`).
/// 3. Incoming `next`'s `XSAVE` state is loaded via `xrstor_apply` (every
///    component enabled in `xcr0_mask` and `xstate_bv` comes strictly from
///    `s.contexts[next].xsave`; every other component is reset to its
///    architectural init/zero value, never retaining `prev`'s values).
/// 4. All six entry/IST stacks are unconditionally scrubbed (`all_clean()`).
/// 5. `s2.cpu.active_cr3` matches `next`'s own `CR3` and differs from `prev`'s
///    kernel/user `CR3` and from `hv_cr3`.
/// 6. Every bystander partition `r != prev && r != next` has its saved context
///    completely untouched (`s2.contexts[r] == s.contexts[r]`).
pub proof fn lemma_cross_partition_switch_non_interference(
    s: CoreState,
    s2: CoreState,
    step: Step,
    prev: u16,
    next: u16,
)
    requires
        reachable(s),
        step_rel(s, s2, step),
        s.current == Some(prev),
        s2.current == Some(next),
        prev != next,
        match step {
            Step::TimerTick { .. } | Step::Yield { .. } | Step::MarkHalted { .. } => true,
            _ => false,
        },
    ensures
        s2.contexts.contains_key(prev),
        s2.contexts[prev] == cpu_context_snapshot(s.cpu),
        s2.cpu.gprs == s.contexts[next].gprs,
        s2.cpu.segment_bases == s.contexts[next].segment_bases,
        s2.cpu.xsave == xrstor_apply(s.xsave_config, s.contexts[next].xsave),
        s2.cpu.stacks.all_clean(),
        cr3_base(s2.cpu.active_cr3) != cr3_base(s.slots[prev].kernel_cr3),
        cr3_base(s2.cpu.active_cr3) != cr3_base(s.slots[prev].user_cr3),
        cr3_base(s2.cpu.active_cr3) != cr3_base(s.hv_cr3),
        forall |r: u16| s.contexts.contains_key(r) && r != prev && r != next ==>
            s2.contexts[r] == s.contexts[r],
{
    lemma_reachable_wf(s);
    lemma_step_preserves_wf(s, s2, step);
    assert(s.contexts.contains_key(next));
    assert(s2.contexts[next] == s.contexts[next]);
    assert(s2.cpu == load_partition_cpu(s, s.contexts[next], s2.slots[next]));
}

/// Non-interference for every single execution/hypercall/fault step: a running
/// partition can never modify any other partition's saved context slot.
pub proof fn lemma_running_partition_cannot_corrupt_others(
    s: CoreState,
    s2: CoreState,
    step: Step,
    other: u16,
)
    requires
        reachable(s),
        step_rel(s, s2, step),
        s.contexts.contains_key(other),
        s.current != Some(other),
        match step {
            Step::RegisterPartition { .. } => false,
            _ => true,
        },
    ensures
        s2.contexts[other] == s.contexts[other],
{
    lemma_reachable_wf(s);
}

/// Round-trip exact save/restore theorem:
/// Switching `A -> B`, allowing `B` to execute arbitrary `GuestCompute` (with
/// any secret GPRs, segment bases, and valid `XSAVE` state), and switching back
/// `B -> A` restores `A`'s exact saved GPRs, segment bases, and normalized
/// `XSAVE` state bit-for-bit.
pub proof fn lemma_round_trip_exact_restore(
    s0: CoreState,
    s1: CoreState,
    s2: CoreState,
    s3: CoreState,
    sw1: Step,
    b_work: Step,
    sw2: Step,
    a: u16,
    b: u16,
)
    requires
        reachable(s0),
        step_rel(s0, s1, sw1),
        step_rel(s1, s2, b_work),
        step_rel(s2, s3, sw2),
        s0.current == Some(a),
        s1.current == Some(b),
        s2.current == Some(b),
        s3.current == Some(a),
        a != b,
        match sw1 {
            Step::TimerTick { .. } | Step::Yield { .. } => true,
            _ => false,
        },
        match b_work {
            Step::GuestCompute { .. }
            | Step::GuestSetEvtMasked { .. }
            | Step::GuestSetTimer { .. }
            | Step::RunUserAsid { .. }
            | Step::EnterHv
            | Step::ExitHvToCurrent => true,
            _ => false,
        },
        match sw2 {
            Step::TimerTick { .. } | Step::Yield { .. } => true,
            _ => false,
        },
    ensures
        s3.cpu.gprs == s0.cpu.gprs,
        s3.cpu.segment_bases == s0.cpu.segment_bases,
        s3.cpu.xsave == xrstor_apply(s0.xsave_config, s0.cpu.xsave),
        is_xrstor_normalized(s0.xsave_config, s0.cpu.xsave) ==> s3.cpu.xsave == s0.cpu.xsave,
        s3.cpu.stacks.all_clean(),
{
    lemma_reachable_wf(s0);
    lemma_cross_partition_switch_non_interference(s0, s1, sw1, a, b);
    lemma_step_preserves_wf(s0, s1, sw1);
    assert(s1.contexts[a] == cpu_context_snapshot(s0.cpu));
    lemma_step_preserves_wf(s1, s2, b_work);
    assert(s2.contexts[a] == s1.contexts[a]);
    assert(s2.xsave_config == s0.xsave_config);
    lemma_step_preserves_wf(s2, s3, sw2);
    assert(s3.contexts[a] == s2.contexts[a]);
    assert(s3.cpu == load_partition_cpu(s2, s2.contexts[a], s3.slots[a]));
}

/// Failed validation of an incoming context unconditionally scrubs all 6
/// entry/IST stacks and leaves scheduler, contexts, and live CPU registers
/// untouched (mirroring `context_switch.rs:1087` and `scheduler.rs:938-951`).
pub proof fn lemma_failed_switch_scrubs_and_preserves_state(
    s: CoreState,
    s2: CoreState,
    bad_ctx: PartitionContext,
)
    requires
        reachable(s),
        step_rel(s, s2, Step::SwitchFailed { bad_ctx }),
    ensures
        s2.cpu.stacks.all_clean(),
        s2.current == s.current,
        s2.ready == s.ready,
        s2.quantum_remaining == s.quantum_remaining,
        s2.contexts == s.contexts,
        s2.cpu.gprs == s.cpu.gprs,
        s2.cpu.segment_bases == s.cpu.segment_bases,
        s2.cpu.xsave == s.cpu.xsave,
        s2.cpu.active_cr3 == s.cpu.active_cr3,
{
}

// ---------------------------------------------------------------------------
// 7. Host quantum preemption and starvation-free round-robin liveness bounds
// ---------------------------------------------------------------------------

/// When `quantum_remaining == 1`, `TimerTick` always preempts `current`
/// regardless of `guest_evt_masked`, `guest_timer_deadline_ns`, or `cpu.mode`,
/// rotates to `ready[0]` if any partition waits, and never latches `EV_TIMER`
/// unless the partition's own `guest_timer_deadline_ns` elapsed.
pub proof fn lemma_timer_tick_preempt_ignores_mask_and_guest_timer(
    s: CoreState,
    s2: CoreState,
    now_ns: u64,
    prev: u16,
)
    requires
        reachable(s),
        step_rel(s, s2, Step::TimerTick { now_ns }),
        s.current == Some(prev),
        s.quantum_remaining == 1,
    ensures
        s2.quantum_remaining == s.quantum_ticks,
        s2.host_quantum_deadline_ns == sat_add_u64(now_ns, HOST_QUANTUM_NS),
        s2.slots[prev].run_quanta == s.slots[prev].run_quanta + 1,
        s.ready.len() >= 1 ==> (
            s2.current == Some(s.ready[0])
                && s2.current != Some(prev)
                && s2.cpu.stacks.all_clean()
        ),
        match s.slots[prev].guest_timer_deadline_ns {
            Some(d) => now_ns < d ==> s2.slots[prev].pending_events == s.slots[prev].pending_events,
            None => s2.slots[prev].pending_events == s.slots[prev].pending_events,
        },
{
    lemma_reachable_wf(s);
}

/// Number of `TimerTick` steps in a trace.
pub open spec fn count_ticks(steps: Seq<Step>) -> nat
    decreases steps.len(),
{
    if steps.len() == 0 {
        0
    } else {
        let head = match steps[0] {
            Step::TimerTick { .. } => 1nat,
            _ => 0nat,
        };
        head + count_ticks(steps.subrange(1, steps.len() as int))
    }
}

/// Valid execution trace `s0 --steps--> sf`.
pub open spec fn valid_trace(s0: CoreState, steps: Seq<Step>, sf: CoreState) -> bool
    decreases steps.len(),
{
    if steps.len() == 0 {
        sf == s0
    } else {
        exists |mid: CoreState|
            step_rel(s0, mid, steps[0])
                && valid_trace(mid, steps.subrange(1, steps.len() as int), sf)
    }
}

/// Trace contains no `MarkHalted { pid: p }` step.
pub open spec fn trace_never_halts(steps: Seq<Step>, p: u16) -> bool
    decreases steps.len(),
{
    if steps.len() == 0 {
        true
    } else {
        (match steps[0] {
            Step::MarkHalted { pid } => pid != p,
            _ => true,
        }) && trace_never_halts(steps.subrange(1, steps.len() as int), p)
    }
}

/// Trace contains no `Yield` step (used for pure timer-driven preemption proof).
pub open spec fn trace_never_yields(steps: Seq<Step>) -> bool
    decreases steps.len(),
{
    if steps.len() == 0 {
        true
    } else {
        (match steps[0] {
            Step::Yield { .. } => false,
            _ => true,
        }) && trace_never_yields(steps.subrange(1, steps.len() as int))
    }
}

/// True iff partition `p` experienced a host-quantum preemption (either
/// `current != Some(p)` or `run_quanta` incremented) at some state along `steps`.
pub open spec fn trace_preempts_partition(
    s0: CoreState,
    steps: Seq<Step>,
    p: u16,
    initial_quanta: nat,
) -> bool
    decreases steps.len(),
{
    (s0.current != Some(p) || (s0.slots.contains_key(p) && s0.slots[p].run_quanta > initial_quanta))
        || (steps.len() > 0 && exists |mid: CoreState|
            step_rel(s0, mid, steps[0])
                && trace_preempts_partition(
                    mid,
                    steps.subrange(1, steps.len() as int),
                    p,
                    initial_quanta,
                ))
}

/// Preemption bound theorem: from ANY well-formed state where `p` is running,
/// along ANY valid trace containing at least `s0.quantum_remaining` (a fortiori
/// `>= s0.quantum_ticks`) timer ticks, `p` MUST be preempted within at most
/// `s0.quantum_remaining <= s0.quantum_ticks` timer ticks — even if `p` masks
/// events, sets `SetTimer(u64::MAX)` or `SetTimer(0)`, or spins forever in user
/// or kernel ASID.
pub proof fn lemma_current_partition_preempted_within_quantum(
    s0: CoreState,
    steps: Seq<Step>,
    sf: CoreState,
    p: u16,
    initial_quanta: nat,
)
    requires
        wf(s0),
        valid_trace(s0, steps, sf),
        s0.current == Some(p),
        s0.slots[p].run_quanta >= initial_quanta,
        count_ticks(steps) >= s0.quantum_remaining,
    ensures
        trace_preempts_partition(s0, steps, p, initial_quanta),
    decreases steps.len(),
{
    if s0.slots[p].run_quanta > initial_quanta {
        assert(trace_preempts_partition(s0, steps, p, initial_quanta));
        return;
    }
    assert(steps.len() > 0);
    let mid = choose |mid: CoreState|
        step_rel(s0, mid, steps[0])
            && valid_trace(mid, steps.subrange(1, steps.len() as int), sf);
    lemma_step_preserves_wf(s0, mid, steps[0]);
    let tail = steps.subrange(1, steps.len() as int);
    if mid.current != Some(p) {
        assert(trace_preempts_partition(mid, tail, p, initial_quanta));
        assert(trace_preempts_partition(s0, steps, p, initial_quanta));
    } else if mid.slots.contains_key(p) && mid.slots[p].run_quanta > initial_quanta {
        assert(trace_preempts_partition(mid, tail, p, initial_quanta));
        assert(trace_preempts_partition(s0, steps, p, initial_quanta));
    } else {
        match steps[0] {
            Step::TimerTick { .. } => {
                assert(s0.quantum_remaining > 1);
                assert(mid.quantum_remaining == s0.quantum_remaining - 1);
                assert(count_ticks(tail) == count_ticks(steps) - 1);
                assert(count_ticks(tail) >= mid.quantum_remaining);
            }
            _ => {
                assert(mid.quantum_remaining == s0.quantum_remaining);
                assert(count_ticks(tail) == count_ticks(steps));
            }
        }
        assert(mid.slots[p].run_quanta >= initial_quanta);
        lemma_current_partition_preempted_within_quantum(mid, tail, sf, p, initial_quanta);
        assert(trace_preempts_partition(s0, steps, p, initial_quanta));
    }
}

/// Exact worst-case remaining timer ticks until waiting runnable partition `p`
/// becomes `current`.
pub open spec fn ticks_until_scheduled(s: CoreState, p: u16) -> nat {
    if s.current == Some(p) {
        0
    } else {
        s.quantum_remaining + (queue_index(s.ready, p) as nat) * s.quantum_ticks
    }
}

/// For any waiting runnable partition `p` on a core with `N = runnable_count(s)`
/// runnable partitions, `ticks_until_scheduled(s, p) <= (N - 1) * quantum_ticks < N * quantum_ticks`.
pub proof fn lemma_ticks_until_scheduled_upper_bound(s: CoreState, p: u16)
    requires
        wf(s),
        is_runnable(s, p),
    ensures
        ticks_until_scheduled(s, p) <= (runnable_count(s) - 1) * s.quantum_ticks,
        ticks_until_scheduled(s, p) < runnable_count(s) * s.quantum_ticks,
{
    if s.current == Some(p) {
        assert(runnable_count(s) >= 1);
        assert(0 < runnable_count(s) * s.quantum_ticks) by (nonlinear_arith)
            requires runnable_count(s) >= 1, s.quantum_ticks >= 1;
    } else {
        assert(s.current.is_some());
        assert(s.ready.contains(p));
        let k = queue_index(s.ready, p);
        lemma_queue_index_spec(s.ready, p);
        let kn = k as nat;
        let rl = s.ready.len();
        let qt = s.quantum_ticks;
        let qr = s.quantum_remaining;
        assert(runnable_count(s) == 1 + rl);
        assert(kn + 1 <= rl);
        assert(qr + kn * qt <= (kn + 1) * qt) by (nonlinear_arith)
            requires qr <= qt;
        assert((kn + 1) * qt <= rl * qt) by (nonlinear_arith)
            requires kn + 1 <= rl, qt >= 1;
        assert(rl * qt < (rl + 1) * qt) by (nonlinear_arith)
            requires qt >= 1;
    }
}

/// Helper: removing `q != p` from `ready` never increases `queue_index(ready, p)`.
proof fn lemma_remove_other_index_le(q: Seq<u16>, x: u16, p: u16)
    requires
        seq_no_dups_u16(q),
        q.contains(x),
        q.contains(p),
        x != p,
    ensures
        seq_remove_u16(q, x).contains(p),
        queue_index(seq_remove_u16(q, x), p) <= queue_index(q, p),
{
    let ix = queue_index(q, x);
    let ip = queue_index(q, p);
    lemma_queue_index_spec(q, x);
    lemma_queue_index_spec(q, p);
    let r = q.remove(ix);
    assert(seq_remove_u16(q, x) == r);
    assert(ip != ix);
    if ip < ix {
        assert(r[ip] == q[ip]);
        lemma_no_dups_remove_at(q, ix);
        lemma_queue_index_unique(r, p, ip);
    } else {
        assert(r[ip - 1] == q[ip]);
        lemma_no_dups_remove_at(q, ix);
        lemma_queue_index_unique(r, p, ip - 1);
    }
}

/// Key potential-function lemma: for every waiting runnable partition `p`:
/// - Any `TimerTick` either schedules `p` immediately or decreases
///   `ticks_until_scheduled` by **exactly 1**.
/// - Every other step that does not halt `p` (including `RegisterPartition`,
///   `MarkRunnable`, `MarkHalted(q != p)`, `Yield`, `GuestCompute`,
///   `GuestSetEvtMasked`, `GuestSetTimer`, `EnterHv`, `ExitHvToCurrent`,
///   `RunUserAsid`, `SwitchFailed`) either schedules `p` immediately or leaves
///   `ticks_until_scheduled` **non-increasing**.
proof fn lemma_step_ticks_until_scheduled_monotone(
    s: CoreState,
    s2: CoreState,
    step: Step,
    p: u16,
)
    requires
        wf(s),
        step_rel(s, s2, step),
        is_runnable(s, p),
        s.ready.contains(p),
        match step {
            Step::MarkHalted { pid } => pid != p,
            _ => true,
        },
    ensures
        is_runnable(s2, p),
        s2.current == Some(p) || s2.ready.contains(p),
        match step {
            Step::TimerTick { .. } =>
                s2.current == Some(p)
                    || ticks_until_scheduled(s2, p) == ticks_until_scheduled(s, p) - 1,
            _ =>
                s2.current == Some(p)
                    || ticks_until_scheduled(s2, p) <= ticks_until_scheduled(s, p),
        },
{
    lemma_step_preserves_wf(s, s2, step);
    let k = queue_index(s.ready, p);
    lemma_queue_index_spec(s.ready, p);
    assert(s.current.is_some());
    assert(s.current != Some(p));
    assert(s.ready.len() >= 1);

    match step {
        Step::RegisterPartition { pid, initial_runnable, .. } => {
            assert(pid != p);
            if initial_runnable {
                assert(s2.ready == s.ready.push(pid));
                assert(s2.ready[k] == p);
                lemma_queue_index_unique(s2.ready, p, k);
            } else {
                assert(s2.ready == s.ready);
            }
        }
        Step::MarkRunnable { pid } => {
            assert(pid != p);
            assert(s2.ready == s.ready.push(pid));
            assert(s2.ready[k] == p);
            lemma_queue_index_unique(s2.ready, p, k);
        }
        Step::MarkHalted { pid } => {
            assert(pid != p);
            if s.current == Some(pid) {
                let tail = s.ready.subrange(1, s.ready.len() as int);
                assert(s2.ready == tail);
                if k == 0 {
                    assert(s2.current == Some(p));
                } else {
                    assert(s2.ready[k - 1] == p);
                    lemma_queue_index_unique(s2.ready, p, k - 1);
                    assert(((k - 1) as nat) * s.quantum_ticks <= (k as nat) * s.quantum_ticks)
                        by (nonlinear_arith)
                        requires k >= 1, s.quantum_ticks >= 1;
                }
            } else {
                assert(s.ready.contains(pid));
                lemma_remove_other_index_le(s.ready, pid, p);
                let k2 = queue_index(s2.ready, p);
                assert((k2 as nat) * s.quantum_ticks <= (k as nat) * s.quantum_ticks)
                    by (nonlinear_arith)
                    requires 0 <= k2 <= k, s.quantum_ticks >= 1;
            }
        }
        Step::Yield { .. } => {
            let prev = s.current.unwrap();
            let tail = s.ready.subrange(1, s.ready.len() as int);
            assert(s2.ready == tail.push(prev));
            if k == 0 {
                assert(s2.current == Some(p));
            } else {
                assert(s2.ready[k - 1] == p);
                lemma_queue_index_unique(s2.ready, p, k - 1);
                let qt = s.quantum_ticks;
                let qr = s.quantum_remaining;
                let kn = k as nat;
                assert(qt + ((k - 1) as nat) * qt == kn * qt) by (nonlinear_arith)
                    requires k >= 1, kn == k as nat;
                assert(kn * qt < qr + kn * qt);
            }
        }
        Step::TimerTick { .. } => {
            if s.quantum_remaining == 1 {
                let prev = s.current.unwrap();
                let tail = s.ready.subrange(1, s.ready.len() as int);
                assert(s2.ready == tail.push(prev));
                if k == 0 {
                    assert(s2.current == Some(p));
                } else {
                    assert(s2.ready[k - 1] == p);
                    lemma_queue_index_unique(s2.ready, p, k - 1);
                    let qt = s.quantum_ticks;
                    let kn = k as nat;
                    assert(qt + ((k - 1) as nat) * qt == kn * qt) by (nonlinear_arith)
                        requires k >= 1, kn == k as nat;
                    assert(ticks_until_scheduled(s, p) == 1 + kn * qt);
                    assert(ticks_until_scheduled(s2, p) == kn * qt);
                }
            } else {
                assert(s2.ready == s.ready);
                assert(s2.quantum_remaining == s.quantum_remaining - 1);
                assert(ticks_until_scheduled(s2, p) == ticks_until_scheduled(s, p) - 1);
            }
        }
        Step::GuestCompute { .. }
        | Step::GuestSetEvtMasked { .. }
        | Step::GuestSetTimer { .. }
        | Step::EnterHv
        | Step::ExitHvToCurrent
        | Step::RunUserAsid { .. }
        | Step::SwitchFailed { .. } => {
            assert(s2.current == s.current);
            assert(s2.ready == s.ready);
            assert(s2.quantum_remaining == s.quantum_remaining);
            assert(s2.quantum_ticks == s.quantum_ticks);
        }
    }
}

/// True iff `p` is scheduled (`current == Some(p)`) at some state along `steps`.
pub open spec fn trace_schedules_partition(s0: CoreState, steps: Seq<Step>, p: u16) -> bool
    decreases steps.len(),
{
    s0.current == Some(p)
        || (steps.len() > 0 && exists |mid: CoreState|
            step_rel(s0, mid, steps[0])
                && trace_schedules_partition(mid, steps.subrange(1, steps.len() as int), p))
}

/// Starvation-free round-robin progress theorem:
/// Starting from any well-formed state where `p` is runnable, along ANY valid
/// trace that does not halt `p` and contains at least `ticks_until_scheduled(s0, p)`
/// timer ticks (which is strictly less than `runnable_count(s0) * quantum_ticks`),
/// partition `p` MUST be scheduled as `current` along the trace.
pub proof fn lemma_waiting_partition_scheduled_within_bound(
    s0: CoreState,
    steps: Seq<Step>,
    sf: CoreState,
    p: u16,
)
    requires
        wf(s0),
        valid_trace(s0, steps, sf),
        trace_never_halts(steps, p),
        is_runnable(s0, p),
        count_ticks(steps) >= ticks_until_scheduled(s0, p),
    ensures
        trace_schedules_partition(s0, steps, p),
    decreases steps.len(),
{
    if s0.current == Some(p) {
        return;
    }
    assert(s0.ready.contains(p));
    assert(ticks_until_scheduled(s0, p) >= 1);
    assert(steps.len() > 0);
    let mid = choose |mid: CoreState|
        step_rel(s0, mid, steps[0])
            && valid_trace(mid, steps.subrange(1, steps.len() as int), sf);
    let tail = steps.subrange(1, steps.len() as int);
    lemma_step_preserves_wf(s0, mid, steps[0]);
    lemma_step_ticks_until_scheduled_monotone(s0, mid, steps[0], p);
    if mid.current == Some(p) {
        assert(trace_schedules_partition(mid, tail, p));
        assert(trace_schedules_partition(s0, steps, p));
    } else {
        match steps[0] {
            Step::TimerTick { .. } => {
                assert(count_ticks(tail) == count_ticks(steps) - 1);
                assert(ticks_until_scheduled(mid, p) == ticks_until_scheduled(s0, p) - 1);
            }
            _ => {
                assert(count_ticks(tail) == count_ticks(steps));
                assert(ticks_until_scheduled(mid, p) <= ticks_until_scheduled(s0, p));
            }
        }
        lemma_waiting_partition_scheduled_within_bound(mid, tail, sf, p);
        assert(trace_schedules_partition(s0, steps, p));
    }
}

/// Top-level trace theorem combining `reachable(s0)` and the `N * QUANTUM_TICKS`
/// starvation-free bound.
pub proof fn lemma_starvation_free_round_robin(
    s0: CoreState,
    steps: Seq<Step>,
    sf: CoreState,
    p: u16,
)
    requires
        reachable(s0),
        valid_trace(s0, steps, sf),
        trace_never_halts(steps, p),
        is_runnable(s0, p),
        count_ticks(steps) >= runnable_count(s0) * s0.quantum_ticks,
    ensures
        trace_schedules_partition(s0, steps, p),
{
    lemma_reachable_wf(s0);
    lemma_ticks_until_scheduled_upper_bound(s0, p);
    lemma_waiting_partition_scheduled_within_bound(s0, steps, sf, p);
}

// ---------------------------------------------------------------------------
// 8. Concrete reachable(s) non-vacuity witnesses
// ---------------------------------------------------------------------------

pub const WITNESS_HV_CR3: u64 = 0x10_0000;
pub const WITNESS_A_KCR3: u64 = 0x20_0000;
pub const WITNESS_A_UCR3: u64 = 0x20_1000;
pub const WITNESS_B_KCR3: u64 = 0x30_0000;
pub const WITNESS_B_UCR3: u64 = 0x30_1000;
pub spec const WITNESS_QUANTUM_TICKS: nat = 4;
pub const WITNESS_TICK_NS: u64 = 500_000;

pub open spec fn witness_seq(len: int, val: u64) -> Seq<u64> {
    Seq::new(len as nat, |_i: int| val)
}

pub open spec fn witness_secret_gprs(tag: u64) -> SavedGprs {
    SavedGprs {
        rax: (0xAA00_0000_0000_0000u64 + tag) as u64,
        rbx: (0xBB00_0000_0000_0000u64 + tag) as u64,
        rcx: (0xCC00_0000_0000_0000u64 + tag) as u64,
        rdx: (0xDD00_0000_0000_0000u64 + tag) as u64,
        rsi: (0xEE00_0000_0000_0000u64 + tag) as u64,
        rdi: (0xFF00_0000_0000_0000u64 + tag) as u64,
        rbp: (0x1100_0000_0000_0000u64 + tag) as u64,
        r8: (0x0800_0000_0000_0000u64 + tag) as u64,
        r9: (0x0900_0000_0000_0000u64 + tag) as u64,
        r10: (0x0A00_0000_0000_0000u64 + tag) as u64,
        r11: (0x0B00_0000_0000_0000u64 + tag) as u64,
        r12: (0x0C00_0000_0000_0000u64 + tag) as u64,
        r13: (0x0D00_0000_0000_0000u64 + tag) as u64,
        r14: (0x0E00_0000_0000_0000u64 + tag) as u64,
        r15: (0x0F00_0000_0000_0000u64 + tag) as u64,
        rsp: (0x0000_0000_0080_0000u64 + tag * 0x100) as u64,
        rip: (0x0000_0000_0040_0000u64 + tag * 0x100) as u64,
        rflags: RFLAGS_IF | RFLAGS_ALWAYS_1,
    }
}

pub open spec fn witness_secret_segs(tag: u64) -> SegmentBases {
    SegmentBases {
        fs_base: (0x0000_0000_0100_0000u64 + tag * 0x1000) as u64,
        gs_base: (0x0000_0000_0200_0000u64 + tag * 0x1000) as u64,
        kernel_gs_base: (0x0000_0000_0300_0000u64 + tag * 0x1000) as u64,
    }
}

pub open spec fn witness_secret_xsave(cfg: XsaveConfig, tag: u64) -> XsaveArea {
    XsaveArea {
        fcw: DEFAULT_FCW,
        x87_data: (0x7700u64 + tag) as u64,
        mxcsr: DEFAULT_MXCSR | (if tag == 1 { 1u32 } else { 2u32 }),
        mxcsr_mask: cfg.mxcsr_mask,
        xstate_bv: cfg.xcr0_mask,
        xcomp_bv: 0,
        header_reserved_zero: true,
        aligned_64: true,
        area_size: cfg.area_size,
        xmm: witness_seq(XMM_COUNT, (0x1000u64 + tag) as u64),
        ymm_hi: witness_seq(YMM_HI_COUNT, (0x2000u64 + tag) as u64),
        opmask: witness_seq(OPMASK_COUNT, (0x3000u64 + tag) as u64),
        zmm_hi256: witness_seq(ZMM_HI256_COUNT, (0x4000u64 + tag) as u64),
        hi16_zmm: witness_seq(HI16_ZMM_COUNT, (0x5000u64 + tag) as u64),
    }
}

proof fn lemma_witness_cfg_valid()
    ensures
        XsaveConfig::avx512_default().validate(),
        valid_cr3(WITNESS_HV_CR3),
        valid_cr3(WITNESS_A_KCR3),
        valid_cr3(WITNESS_A_UCR3),
        valid_cr3(WITNESS_B_KCR3),
        valid_cr3(WITNESS_B_UCR3),
        cr3_base(WITNESS_HV_CR3) == WITNESS_HV_CR3,
        cr3_base(WITNESS_A_KCR3) == WITNESS_A_KCR3,
        cr3_base(WITNESS_A_UCR3) == WITNESS_A_UCR3,
        cr3_base(WITNESS_B_KCR3) == WITNESS_B_KCR3,
        cr3_base(WITNESS_B_UCR3) == WITNESS_B_UCR3,
{
    assert((XCR0_SUPPORTED_MASK & (XCR0_X87 | XCR0_SSE)) == (XCR0_X87 | XCR0_SSE)) by (bit_vector);
    assert((XCR0_SUPPORTED_MASK & !XCR0_SUPPORTED_MASK) == 0) by (bit_vector);
    assert((XCR0_SUPPORTED_MASK & XCR0_AVX512_MASK) == XCR0_AVX512_MASK) by (bit_vector);
    assert((XCR0_SUPPORTED_MASK & XCR0_AVX) != 0) by (bit_vector);
    assert((XSAVE_AVX512_SIZE & ((XSAVE_AREA_ALIGN - 1) as usize)) == 0) by (bit_vector);
    assert((DEFAULT_MXCSR & !DEFAULT_MXCSR_MASK) == 0) by (bit_vector);
    assert(XsaveConfig::avx512_default().validate());

    assert((WITNESS_HV_CR3 & CR3_ADDR_MASK) == WITNESS_HV_CR3) by (bit_vector);
    assert((WITNESS_A_KCR3 & CR3_ADDR_MASK) == WITNESS_A_KCR3) by (bit_vector);
    assert((WITNESS_A_UCR3 & CR3_ADDR_MASK) == WITNESS_A_UCR3) by (bit_vector);
    assert((WITNESS_B_KCR3 & CR3_ADDR_MASK) == WITNESS_B_KCR3) by (bit_vector);
    assert((WITNESS_B_UCR3 & CR3_ADDR_MASK) == WITNESS_B_UCR3) by (bit_vector);
    assert((WITNESS_HV_CR3 & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector);
    assert((WITNESS_A_KCR3 & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector);
    assert((WITNESS_A_UCR3 & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector);
    assert((WITNESS_B_KCR3 & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector);
    assert((WITNESS_B_UCR3 & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector);
    assert(WITNESS_HV_CR3 < MAX_HPA_END) by (bit_vector);
    assert(WITNESS_A_KCR3 < MAX_HPA_END) by (bit_vector);
    assert(WITNESS_A_UCR3 < MAX_HPA_END) by (bit_vector);
    assert(WITNESS_B_KCR3 < MAX_HPA_END) by (bit_vector);
    assert(WITNESS_B_UCR3 < MAX_HPA_END) by (bit_vector);
}

proof fn lemma_bv_user_va(addr: u64)
    requires
        addr < USER_VA_LIMIT,
    ensures
        is_canonical_user_va(addr),
{
    assert((addr >> 47) == 0) by (bit_vector)
        requires addr < (1u64 << 47);
}

proof fn lemma_witness_secret_valid(tag: u64)
    requires
        tag == 1 || tag == 2,
    ensures
        witness_secret_gprs(tag).valid_user_return(),
        witness_secret_segs(tag).validate_user(),
        witness_secret_xsave(XsaveConfig::avx512_default(), tag)
            .validate(XsaveConfig::avx512_default()),
        is_xrstor_normalized(
            XsaveConfig::avx512_default(),
            witness_secret_xsave(XsaveConfig::avx512_default(), tag),
        ),
{
    lemma_witness_cfg_valid();
    let cfg = XsaveConfig::avx512_default();
    let g = witness_secret_gprs(tag);
    let sg = witness_secret_segs(tag);
    let xs = witness_secret_xsave(cfg, tag);
    assert(USER_VA_LIMIT == 0x0000_8000_0000_0000u64) by (bit_vector);
    lemma_bv_user_va(g.rip);
    lemma_bv_user_va(g.rsp);
    assert(((RFLAGS_IF | RFLAGS_ALWAYS_1) & RFLAGS_IF) != 0) by (bit_vector);
    assert(((RFLAGS_IF | RFLAGS_ALWAYS_1) & RFLAGS_SYSRET_FORBIDDEN_MASK) == 0) by (bit_vector);
    assert(g.valid_user_return());

    lemma_bv_user_va(sg.fs_base);
    lemma_bv_user_va(sg.gs_base);
    lemma_bv_user_va(sg.kernel_gs_base);
    assert(sg.validate_user());

    assert((XCR0_SUPPORTED_MASK & !XCR0_SUPPORTED_MASK) == 0) by (bit_vector);
    assert((XCR0_SUPPORTED_MASK & XCR0_SUPPORTED_MASK) == XCR0_SUPPORTED_MASK) by (bit_vector);
    assert((XCR0_SUPPORTED_MASK & XCR0_X87) != 0) by (bit_vector);
    assert((XCR0_SUPPORTED_MASK & XCR0_SSE) != 0) by (bit_vector);
    assert((XCR0_SUPPORTED_MASK & XCR0_AVX) != 0) by (bit_vector);
    assert((XCR0_SUPPORTED_MASK & XCR0_OPMASK) != 0) by (bit_vector);
    assert((XCR0_SUPPORTED_MASK & XCR0_ZMM_HI256) != 0) by (bit_vector);
    assert((XCR0_SUPPORTED_MASK & XCR0_HI16_ZMM) != 0) by (bit_vector);
    let mx: u32 = xs.mxcsr;
    let mm: u32 = DEFAULT_MXCSR_MASK;
    assert((mx & !mm) == 0) by (bit_vector)
        requires
            tag == 1 || tag == 2,
            mm == DEFAULT_MXCSR_MASK,
            mx == (DEFAULT_MXCSR | (if tag == 1 { 1u32 } else { 2u32 }));
    assert(xs.wf_shape());
    assert(xs.validate(cfg));
    assert(xrstor_apply(cfg, xs) == xs);
}

proof fn lemma_step_reachable_in(s: CoreState, s2: CoreState, step: Step, n: nat)
    requires
        reachable_in(s, n),
        step_rel(s, s2, step),
    ensures
        reachable_in(s2, n + 1),
{
    assert(next(s, s2));
    assert(reachable_in(s2, n + 1));
}

/// Concrete witness (a): 2-partition `reachable(s)` trace verifying secret GPR,
/// `fs_base`/`gs_base`, and full `XSAVE` (x87/SSE/AVX/AVX-512/`MXCSR`)
/// non-interference on `A -> B`, protection while `B` computes secrets, and
/// exact restore on `B -> A`.
#[verifier::spinoff_prover]
pub proof fn lemma_witness_two_partition_switch_and_restore()
    ensures
        exists |s_after_ab: CoreState, s_after_ba: CoreState|
            reachable(s_after_ab)
                && reachable(s_after_ba)
                && s_after_ab.current == Some(2u16)
                && s_after_ab.cpu.gprs == SavedGprs::zeroed()
                && s_after_ab.cpu.segment_bases == SegmentBases::zeroed()
                && s_after_ab.cpu.xsave == XsaveArea::new_init(XsaveConfig::avx512_default())
                && s_after_ab.cpu.stacks.all_clean()
                && cr3_base(s_after_ab.cpu.active_cr3) == WITNESS_B_KCR3
                && s_after_ba.current == Some(1u16)
                && s_after_ba.cpu.gprs == witness_secret_gprs(1)
                && s_after_ba.cpu.segment_bases == witness_secret_segs(1)
                && s_after_ba.cpu.xsave == witness_secret_xsave(XsaveConfig::avx512_default(), 1)
                && s_after_ba.cpu.stacks.all_clean()
                && cr3_base(s_after_ba.cpu.active_cr3) == WITNESS_A_KCR3,
{
    let cfg = XsaveConfig::avx512_default();
    lemma_witness_cfg_valid();
    lemma_new_init_valid_and_normalized(cfg);
    lemma_zero_segment_bases_valid();
    lemma_witness_secret_valid(1);
    lemma_witness_secret_valid(2);

    let s0 = init_state(WITNESS_HV_CR3, cfg, WITNESS_QUANTUM_TICKS);
    assert(init_params_ok(WITNESS_HV_CR3, cfg, WITNESS_QUANTUM_TICKS));
    assert(is_init(s0));
    assert(reachable_in(s0, 0));

    let clean = PartitionContext::new_clean(cfg);
    let slot1 = PartitionSlot {
        partition_id: 1u16,
        state: PartitionRunState::Runnable,
        guest_evt_masked: false,
        guest_timer_deadline_ns: None,
        pending_events: 0,
        run_quanta: 0,
        kernel_cr3: WITNESS_A_KCR3,
        user_cr3: WITNESS_A_UCR3,
    };
    let s1 = CoreState {
        current: Some(1u16),
        slots: s0.slots.insert(1u16, slot1),
        contexts: s0.contexts.insert(1u16, clean),
        cpu: load_partition_cpu(s0, clean, slot1),
        ..s0
    };
    let step1 = Step::RegisterPartition {
        pid: 1u16,
        ctx: clean,
        kernel_cr3: WITNESS_A_KCR3,
        user_cr3: WITNESS_A_UCR3,
        initial_runnable: true,
    };
    assert(step_rel(s0, s1, step1));
    lemma_step_reachable_in(s0, s1, step1, 0);

    let slot2 = PartitionSlot {
        partition_id: 2u16,
        state: PartitionRunState::Runnable,
        guest_evt_masked: false,
        guest_timer_deadline_ns: None,
        pending_events: 0,
        run_quanta: 0,
        kernel_cr3: WITNESS_B_KCR3,
        user_cr3: WITNESS_B_UCR3,
    };
    let s2 = CoreState {
        ready: s1.ready.push(2u16),
        slots: s1.slots.insert(2u16, slot2),
        contexts: s1.contexts.insert(2u16, clean),
        ..s1
    };
    let step2 = Step::RegisterPartition {
        pid: 2u16,
        ctx: clean,
        kernel_cr3: WITNESS_B_KCR3,
        user_cr3: WITNESS_B_UCR3,
        initial_runnable: true,
    };
    assert(step_rel(s1, s2, step2));
    lemma_step_reachable_in(s1, s2, step2, 1);

    let a_gprs = witness_secret_gprs(1);
    let a_segs = witness_secret_segs(1);
    let a_xsave = witness_secret_xsave(cfg, 1);
    let s3 = CoreState {
        cpu: CpuState { gprs: a_gprs, segment_bases: a_segs, xsave: a_xsave, ..s2.cpu },
        ..s2
    };
    let step3 = Step::GuestCompute { new_gprs: a_gprs, new_segs: a_segs, new_xsave: a_xsave };
    assert(step_rel(s2, s3, step3));
    lemma_step_reachable_in(s2, s3, step3, 2);

    // Yield A -> B
    let saved_a = cpu_context_snapshot(s3.cpu);
    let contexts4 = s3.contexts.insert(1u16, saved_a);
    let s4 = CoreState {
        now_ns: WITNESS_TICK_NS,
        host_quantum_deadline_ns: sat_add_u64(WITNESS_TICK_NS, HOST_QUANTUM_NS),
        quantum_remaining: WITNESS_QUANTUM_TICKS,
        current: Some(2u16),
        ready: s3.ready.subrange(1, s3.ready.len() as int).push(1u16),
        contexts: contexts4,
        cpu: load_partition_cpu(s3, contexts4[2u16], s3.slots[2u16]),
        ..s3
    };
    let step4 = Step::Yield { now_ns: WITNESS_TICK_NS };
    assert(s3.ready.len() == 1);
    assert(s3.ready[0] == 2u16);
    assert(step_rel(s3, s4, step4));
    lemma_step_reachable_in(s3, s4, step4, 3);
    assert(reachable(s4));

    // B overwrites registers and XSAVE with B's own secrets.
    let b_gprs = witness_secret_gprs(2);
    let b_segs = witness_secret_segs(2);
    let b_xsave = witness_secret_xsave(cfg, 2);
    let s5 = CoreState {
        cpu: CpuState { gprs: b_gprs, segment_bases: b_segs, xsave: b_xsave, ..s4.cpu },
        ..s4
    };
    let step5 = Step::GuestCompute { new_gprs: b_gprs, new_segs: b_segs, new_xsave: b_xsave };
    assert(step_rel(s4, s5, step5));
    lemma_step_reachable_in(s4, s5, step5, 4);

    // Yield B -> A
    let saved_b = cpu_context_snapshot(s5.cpu);
    let contexts6 = s5.contexts.insert(2u16, saved_b);
    let s6 = CoreState {
        now_ns: (2 * WITNESS_TICK_NS) as u64,
        host_quantum_deadline_ns: sat_add_u64((2 * WITNESS_TICK_NS) as u64, HOST_QUANTUM_NS),
        quantum_remaining: WITNESS_QUANTUM_TICKS,
        current: Some(1u16),
        ready: s5.ready.subrange(1, s5.ready.len() as int).push(2u16),
        contexts: contexts6,
        cpu: load_partition_cpu(s5, contexts6[1u16], s5.slots[1u16]),
        ..s5
    };
    let step6 = Step::Yield { now_ns: (2 * WITNESS_TICK_NS) as u64 };
    assert(s5.ready.len() == 1);
    assert(s5.ready[0] == 1u16);
    assert(step_rel(s5, s6, step6));
    lemma_step_reachable_in(s5, s6, step6, 5);
    assert(reachable(s6));

    // Verify exact non-interference on A -> B and exact restore on B -> A.
    assert(s4.cpu.gprs == SavedGprs::zeroed());
    assert(s4.cpu.segment_bases == SegmentBases::zeroed());
    assert(s4.cpu.xsave == XsaveArea::new_init(cfg));
    assert(s6.contexts[1u16] == saved_a);
    assert(s6.cpu.gprs == a_gprs);
    assert(s6.cpu.segment_bases == a_segs);
    assert(s6.cpu.xsave == a_xsave);
    assert(cr3_base(s4.cpu.active_cr3) == WITNESS_B_KCR3);
    assert(cr3_base(s6.cpu.active_cr3) == WITNESS_A_KCR3);
}

/// Concrete witness (b): full-quantum timer preemption trace switching a
/// spinning partition A (with `evt_masked = true`, `SetTimer(u64::MAX)`, and
/// executing inside its user ASID `WITNESS_A_UCR3`) to waiting partition B at
/// exactly `2 ms` (`4 * 500_000 ns`) with zero spurious `EV_TIMER`.
#[verifier::spinoff_prover]
pub proof fn lemma_witness_full_quantum_preemption_spinning_masked()
    ensures
        exists |s_preempt: CoreState|
            reachable(s_preempt)
                && s_preempt.now_ns == HOST_QUANTUM_NS
                && s_preempt.current == Some(2u16)
                && s_preempt.ready == seq![1u16]
                && s_preempt.slots[1u16].guest_evt_masked
                && s_preempt.slots[1u16].pending_events == 0
                && s_preempt.slots[1u16].run_quanta == 1
                && s_preempt.quantum_remaining == WITNESS_QUANTUM_TICKS
                && s_preempt.cpu.stacks.all_clean()
                && cr3_base(s_preempt.cpu.active_cr3) == WITNESS_B_KCR3,
{
    let cfg = XsaveConfig::avx512_default();
    lemma_witness_cfg_valid();
    lemma_new_init_valid_and_normalized(cfg);
    lemma_zero_segment_bases_valid();
    lemma_witness_secret_valid(1);

    let s0 = init_state(WITNESS_HV_CR3, cfg, WITNESS_QUANTUM_TICKS);
    assert(init_params_ok(WITNESS_HV_CR3, cfg, WITNESS_QUANTUM_TICKS));
    assert(is_init(s0));
    assert(reachable_in(s0, 0));

    let clean = PartitionContext::new_clean(cfg);
    let slot1 = PartitionSlot {
        partition_id: 1u16,
        state: PartitionRunState::Runnable,
        guest_evt_masked: false,
        guest_timer_deadline_ns: None,
        pending_events: 0,
        run_quanta: 0,
        kernel_cr3: WITNESS_A_KCR3,
        user_cr3: WITNESS_A_UCR3,
    };
    let s1 = CoreState {
        current: Some(1u16),
        slots: s0.slots.insert(1u16, slot1),
        contexts: s0.contexts.insert(1u16, clean),
        cpu: load_partition_cpu(s0, clean, slot1),
        ..s0
    };
    let step1 = Step::RegisterPartition {
        pid: 1u16, ctx: clean, kernel_cr3: WITNESS_A_KCR3, user_cr3: WITNESS_A_UCR3, initial_runnable: true,
    };
    assert(step_rel(s0, s1, step1));
    lemma_step_reachable_in(s0, s1, step1, 0);

    let slot2 = PartitionSlot {
        partition_id: 2u16,
        state: PartitionRunState::Runnable,
        guest_evt_masked: false,
        guest_timer_deadline_ns: None,
        pending_events: 0,
        run_quanta: 0,
        kernel_cr3: WITNESS_B_KCR3,
        user_cr3: WITNESS_B_UCR3,
    };
    let s2 = CoreState {
        ready: s1.ready.push(2u16),
        slots: s1.slots.insert(2u16, slot2),
        contexts: s1.contexts.insert(2u16, clean),
        ..s1
    };
    let step2 = Step::RegisterPartition {
        pid: 2u16, ctx: clean, kernel_cr3: WITNESS_B_KCR3, user_cr3: WITNESS_B_UCR3, initial_runnable: true,
    };
    assert(step_rel(s1, s2, step2));
    lemma_step_reachable_in(s1, s2, step2, 1);

    // Partition A masks guest events.
    let slot1_m = PartitionSlot { guest_evt_masked: true, ..s2.slots[1u16] };
    let s3 = CoreState { slots: s2.slots.insert(1u16, slot1_m), ..s2 };
    let step3 = Step::GuestSetEvtMasked { masked: true };
    assert(step_rel(s2, s3, step3));
    lemma_step_reachable_in(s2, s3, step3, 2);

    // Partition A tries to postpone timer with u64::MAX.
    let slot1_t = PartitionSlot { guest_timer_deadline_ns: Some(u64::MAX), ..s3.slots[1u16] };
    let s4 = CoreState { slots: s3.slots.insert(1u16, slot1_t), ..s3 };
    let step4 = Step::GuestSetTimer { deadline_ns: Some(u64::MAX) };
    assert(step_rel(s3, s4, step4));
    lemma_step_reachable_in(s3, s4, step4, 3);

    // Partition A enters its user ASID.
    let a_gprs = witness_secret_gprs(1);
    let a_segs = witness_secret_segs(1);
    let a_xsave = witness_secret_xsave(cfg, 1);
    let s5 = CoreState {
        cpu: CpuState {
            gprs: a_gprs,
            segment_bases: a_segs,
            xsave: xrstor_apply(cfg, a_xsave),
            xcr0: cfg.xcr0_mask,
            active_cr3: WITNESS_A_UCR3,
            saved_cr3: WITNESS_A_UCR3,
            saved_was_user: true,
            mode: CpuMode::PartitionUser,
            stacks: CoreEntryStacks::scrubbed(),
        },
        ..s4
    };
    let step5 = Step::RunUserAsid {
        enter_user: true, new_gprs: a_gprs, new_segs: a_segs, new_xsave: a_xsave,
    };
    assert(step_rel(s4, s5, step5));
    lemma_step_reachable_in(s4, s5, step5, 4);

    // Tick 1 (0.5 ms): quantum 4 -> 3.
    let s6 = CoreState { now_ns: 500_000, quantum_remaining: 3, ..s5 };
    assert(s5.slots.insert(1u16, s5.slots[1u16]) =~= s5.slots);
    assert(step_rel(s5, s6, Step::TimerTick { now_ns: 500_000 }));
    lemma_step_reachable_in(s5, s6, Step::TimerTick { now_ns: 500_000 }, 5);

    // Partition A spins in user mode between ticks.
    let spin_gprs = SavedGprs { rax: 0x1234, ..a_gprs };
    let s7 = CoreState { cpu: CpuState { gprs: spin_gprs, ..s6.cpu }, ..s6 };
    let step7 = Step::GuestCompute {
        new_gprs: spin_gprs, new_segs: a_segs, new_xsave: a_xsave,
    };
    assert(step_rel(s6, s7, step7));
    lemma_step_reachable_in(s6, s7, step7, 6);

    // Tick 2 (1.0 ms): quantum 3 -> 2.
    let s8 = CoreState { now_ns: 1_000_000, quantum_remaining: 2, ..s7 };
    assert(s7.slots.insert(1u16, s7.slots[1u16]) =~= s7.slots);
    assert(step_rel(s7, s8, Step::TimerTick { now_ns: 1_000_000 }));
    lemma_step_reachable_in(s7, s8, Step::TimerTick { now_ns: 1_000_000 }, 7);

    // Tick 3 (1.5 ms): quantum 2 -> 1.
    let s9 = CoreState { now_ns: 1_500_000, quantum_remaining: 1, ..s8 };
    assert(s8.slots.insert(1u16, s8.slots[1u16]) =~= s8.slots);
    assert(step_rel(s8, s9, Step::TimerTick { now_ns: 1_500_000 }));
    lemma_step_reachable_in(s8, s9, Step::TimerTick { now_ns: 1_500_000 }, 8);

    // Tick 4 (2.0 ms): host quantum expires, preempting A -> B despite evt_masked & u64::MAX!
    let slot1_done = PartitionSlot { run_quanta: 1, ..s9.slots[1u16] };
    let slots10 = s9.slots.insert(1u16, slot1_done);
    let saved_a = cpu_context_snapshot(s9.cpu);
    let contexts10 = s9.contexts.insert(1u16, saved_a);
    let s10 = CoreState {
        now_ns: HOST_QUANTUM_NS,
        host_quantum_deadline_ns: sat_add_u64(HOST_QUANTUM_NS, HOST_QUANTUM_NS),
        quantum_remaining: WITNESS_QUANTUM_TICKS,
        current: Some(2u16),
        ready: s9.ready.subrange(1, s9.ready.len() as int).push(1u16),
        slots: slots10,
        contexts: contexts10,
        cpu: load_partition_cpu(s9, contexts10[2u16], slots10[2u16]),
        ..s9
    };
    assert(s9.ready.len() == 1);
    assert(s9.ready[0] == 2u16);
    assert(step_rel(s9, s10, Step::TimerTick { now_ns: HOST_QUANTUM_NS }));
    lemma_step_reachable_in(s9, s10, Step::TimerTick { now_ns: HOST_QUANTUM_NS }, 9);
    assert(reachable(s10));
    assert(s10.ready =~= seq![1u16]);
    assert(s10.slots[1u16].guest_evt_masked);
    assert(s10.slots[1u16].pending_events == 0);
    assert(s10.slots[1u16].run_quanta == 1);
    assert(s10.cpu.stacks.all_clean());
    assert(cr3_base(s10.cpu.active_cr3) == WITNESS_B_KCR3);
}

} // verus!

fn main() {}
