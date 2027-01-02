//! Intel TDX guest runtime support: detection, `TDCALL` ABI, `L0_SWIOTLB`
//! shared-GPA bit confinement, and `#VE` (vector `20`) handling on `IST5`
//! (`HV22-tdx-boot-ve`, design §2.2 & §3.3).
//!
//! # Security Invariants
//!
//! 1. **Safe no-op outside TDX:** [`is_tdx_guest_with`] checks `CPUID(0, 0).eax >= 0x21`
//!    and compares `CPUID(0x21, 0)` against the 12-byte signature `"IntelTDX    "`.
//!    On plain QEMU TCG or non-TDX hosts it returns `false` without executing `TDCALL`.
//! 2. **Exact GPAW-derived shared-GPA bit:** [`td_vp_info`] validates that
//!    `TDG.VP.INFO` reports `gpaw` equal to `48` (`shared_bit = 1 << 47`) or `52`
//!    (`shared_bit = 1 << 51`) with all reserved upper bits in `RCX` zero.
//!    Any other value fails closed with [`TdxError::UnsupportedGpaw`].
//! 3. **Sole shared-GPA region (`L0_SWIOTLB`, §3.3 Invariant 4):**
//!    [`validate_map_gpa_request`] and [`map_gpa_range`] permit setting the TDX
//!    shared-GPA bit **only** for aligned, non-overflowing ranges strictly inside
//!    `StaticPartitionMap::swiotlb` and disjoint from `hv_reserved`, `pt_pool`,
//!    and all partition slices `R_0..=R_N`. [`validate_private_page_table_tree`]
//!    and [`validate_pte_shared_bit_policy`] enforce that private mappings never
//!    set `shared_gpa_bit`.
//! 4. **Bounded `MapGPA` retries:** `TDVMCALL_STATUS_RETRY` validates polarity,
//!    alignment, non-regression, and range bounds, and stops after
//!    [`MAX_MAP_GPA_RETRIES`] iterations so a hostile L0 cannot livelock `cvm-hv`.
//! 5. **Strict register sanitization on `TDG.VP.VMCALL`:**
//!    [`sanitize_vmcall_args`] restricts `RCX` to [`TDVMCALL_ALLOWED_EXPOSE_MASK`]
//!    (never exposing `RAX`, `RCX`, `RSP`, `RBP`, or `XMM0..15`) and explicitly
//!    zeroes every non-ABI GPR before invoking `TDCALL`. On bare metal,
//!    `cvm_hv_tdcall_raw` also zeroes `RBP` and restores all callee-saved GPRs.
//! 6. **Non-nested `#VE` handler logic (vector `20`, `IST_VC_VE` / `IST5`, zero `GSBASE` reliance):**
//!    [`VeNestingGuard`] rejects any nested `#VE` on the same core fail-closed.
//!    `TDG.VP.VEINFO.GET` is called exactly once per `#VE` into private stack
//!    state. Only hypervisor-range `CPUID` (`0x4000_0000..=0x4FFF_FFFF`),
//!    allowlisted `RDMSR`/`WRMSR` (L0 `RDMSR` values are untrusted), validated
//!    upstream `MMIO` (with `shared_gpa_bit` set and decoder-supplied `instr_len`),
//!    and `test-console`-gated `IO` exits are handled; `RIP` advances strictly by
//!    validated `instr_len` (`1..=15`) only after the operation succeeds. All other
//!    exits fail closed. Note: this is `#VE` handler logic and is **not** yet
//!    wired to a live mutable `HV07` hook (`tee` feature gating and `VcExceptionHook`
//!    reuse follow `#122`).
//!
//! # Bare-Metal `HV07` Hook Note
//!
//! `HV07`'s `exceptions::ExceptionGprsHook` currently receives
//! `&SavedExceptionGprs` (immutable) and its assembly tail only writes back
//! `frame.rip` on `STUB_ACTION_RESUME`. Therefore:
//! - [`handle_ve_with_backend`] performs full mutable GPR writeback on
//!   `&mut SavedExceptionGprs` for `CPUID`, `RDMSR`, `IN`, and `MMIO` reads.
//! - [`ve_exception_gprs_hook`] (installed via [`install_ve_exception_hook`]
//!   using `exceptions::swap_exception_gprs_hook`, preserving any prior hook)
//!   currently fails closed (`FatalHvPanic`) on vector `20` until `#122`'s
//!   mutable `VcExceptionHook` path is reused for `#VE` and a verified `VePolicy`
//!   is registered.

use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use hv_abi::{HvStatus, LARGE_PAGE_SIZE, PAGE_SIZE};

use crate::bounce_io::{
    is_hpa_range_in_swiotlb, is_range_disjoint_from_private_regions, verify_swiotlb_disjoint,
};
use crate::exceptions::{
    validate_advance_rip, ExceptionAction, ExceptionFrame, ExceptionGprsHook, ExceptionOrigin,
    ExceptionVector, SavedExceptionGprs,
};
use crate::page_table::{
    is_valid_phys_4k, PageTableEntry, PageTableMemory, ENTRIES_PER_TABLE, PTE_ADDR_MASK, PTE_HUGE,
    PTE_PRESENT,
};
use crate::partition_map::{HpaRange, PartitionMapError, StaticPartitionMap, MAX_CORES};
use crate::smp::CpuidResult;

/// CPUID leaf returning the `"IntelTDX    "` identification signature.
pub const TDX_CPUID_LEAF: u32 = 0x21;

/// Expected `EBX` from `CPUID(0x21, 0)` (`"Inte"` in little-endian).
pub const TDX_CPUID_EBX: u32 = 0x6574_6E49;
/// Expected `EDX` from `CPUID(0x21, 0)` (`"lTDX"` in little-endian).
pub const TDX_CPUID_EDX: u32 = 0x5844_546C;
/// Expected `ECX` from `CPUID(0x21, 0)` (`"    "` in little-endian).
pub const TDX_CPUID_ECX: u32 = 0x2020_2020;

/// Intel TDX Module v1.5 `TDCALL` leaf IDs (passed in `RAX`).
pub const TDG_VP_VMCALL: u64 = 0;
/// `TDG.VP.INFO` leaf ID: queries TD GPAW, attributes, and vCPU topology.
pub const TDG_VP_INFO: u64 = 1;
/// `TDG.VP.VEINFO.GET` leaf ID: atomically reads and clears `#VE` info.
pub const TDG_VP_VEINFO_GET: u64 = 3;
/// `TDG.MR.REPORT` leaf ID: generates a local `TDREPORT_STRUCT` binding `REPORTDATA`.
pub const TDG_MR_REPORT: u64 = 4;
/// `TDG.MEM.PAGE.ACCEPT` leaf ID: accepts a pending private GPA page.
pub const TDG_MEM_PAGE_ACCEPT: u64 = 6;

/// Mask extracting the TDX Module status class/code (upper 32 bits of `RAX`).
pub const TDX_STATUS_CODE_MASK: u64 = 0xFFFF_FFFF_0000_0000;
/// `TDCALL` completion status: success.
pub const TDX_SUCCESS: u64 = 0x0000_0000_0000_0000;
/// `TDCALL` completion status: invalid operand.
pub const TDX_OPERAND_INVALID: u64 = 0xC000_0100_0000_0000;
/// `TDCALL` completion status: operand busy (retryable).
pub const TDX_OPERAND_BUSY: u64 = 0x8000_0200_0000_0000;
/// `TDCALL` completion status: page is already accepted (safe no-op).
pub const TDX_PAGE_ALREADY_ACCEPTED: u64 = 0x0000_0B0A_0000_0000;
/// `TDCALL` completion status: page-size mismatch (split 2 MiB -> 512 × 4 KiB).
pub const TDX_PAGE_SIZE_MISMATCH: u64 = 0xC000_0B0B_0000_0000;

/// Standard `TDG.VP.VMCALL` control value passed in `R10` (GHCI v1.5 §2.4).
pub const TDX_HYPERCALL_STANDARD: u64 = 0;

/// `TDG.VP.VMCALL` sub-function: `GetTdVmCallInfo` (`0x10000`).
pub const TDVMCALL_GET_TD_VM_CALL_INFO: u64 = 0x10000;
/// `TDG.VP.VMCALL` sub-function: `MapGPA` (`0x10001`).
pub const TDVMCALL_MAP_GPA: u64 = 0x10001;
/// `TDG.VP.VMCALL` sub-function: `GetQuote` (`0x10002`, GHCI v1.5 §3.3).
pub const TDVMCALL_GET_QUOTE: u64 = 0x10002;

/// `TDG.VP.VMCALL` status (returned in `R10`): success.
pub const TDVMCALL_STATUS_SUCCESS: u64 = 0x0000_0000_0000_0000;
/// `TDG.VP.VMCALL` status (returned in `R10`): partial progress / retry from `R11`.
pub const TDVMCALL_STATUS_RETRY: u64 = 0x0000_0000_0000_0001;
/// `TDG.VP.VMCALL` status (returned in `R10`): invalid operand.
pub const TDVMCALL_STATUS_INVALID_OPERAND: u64 = 0x8000_0000_0000_0000;
/// `TDG.VP.VMCALL` status (returned in `R10`): alignment error.
pub const TDVMCALL_STATUS_ALIGN_ERROR: u64 = 0x8000_0000_0000_0002;
/// `TDG.VP.VMCALL` status (returned in `R10`): sub-function unsupported.
pub const TDVMCALL_STATUS_SUBFUNC_UNSUPPORTED: u64 = 0x8000_0000_0000_0003;

/// `TDG.VP.VMCALL` register exposure bitmap bits (`RCX`, GHCI v1.5 Table 2-3).
pub const TDVMCALL_REG_RDX: u64 = 1 << 2;
pub const TDVMCALL_REG_RBX: u64 = 1 << 3;
pub const TDVMCALL_REG_RSI: u64 = 1 << 6;
pub const TDVMCALL_REG_RDI: u64 = 1 << 7;
pub const TDVMCALL_REG_R8: u64 = 1 << 8;
pub const TDVMCALL_REG_R9: u64 = 1 << 9;
pub const TDVMCALL_REG_R10: u64 = 1 << 10;
pub const TDVMCALL_REG_R11: u64 = 1 << 11;
pub const TDVMCALL_REG_R12: u64 = 1 << 12;
pub const TDVMCALL_REG_R13: u64 = 1 << 13;
pub const TDVMCALL_REG_R14: u64 = 1 << 14;
pub const TDVMCALL_REG_R15: u64 = 1 << 15;

/// Strict upper bound on `TDG.VP.VMCALL` exposed registers (`RCX`).
/// Excludes `RAX`, `RCX`, `RSP`, `RBP`, and all `XMM0..XMM15` bits.
pub const TDVMCALL_ALLOWED_EXPOSE_MASK: u64 = TDVMCALL_REG_RDX
    | TDVMCALL_REG_RBX
    | TDVMCALL_REG_RSI
    | TDVMCALL_REG_RDI
    | TDVMCALL_REG_R8
    | TDVMCALL_REG_R9
    | TDVMCALL_REG_R10
    | TDVMCALL_REG_R11
    | TDVMCALL_REG_R12
    | TDVMCALL_REG_R13
    | TDVMCALL_REG_R14
    | TDVMCALL_REG_R15;

/// TD attribute bit 0: debuggable TD (`ATTRIBUTES.DEBUG`).
pub const TDX_ATTR_DEBUG: u64 = 1 << 0;
/// TD attribute bit 28: suppress `#VE` on pending private EPT violations.
pub const TDX_ATTR_SEPT_VE_DISABLE: u64 = 1 << 28;

/// TDX page-size level encoding for 4 KiB pages (`TDG.MEM.PAGE.ACCEPT`).
pub const TDX_PAGE_LEVEL_4K: u64 = 0;
/// TDX page-size level encoding for 2 MiB pages (`TDG.MEM.PAGE.ACCEPT`).
pub const TDX_PAGE_LEVEL_2M: u64 = 1;
/// Number of 4 KiB pages covered by a single 2 MiB page.
pub const PAGES_PER_2M: usize = (LARGE_PAGE_SIZE / PAGE_SIZE) as usize;

/// Supported TDX Guest Physical Address Width values.
pub const TDX_GPAW_48: u8 = 48;
/// Supported TDX 5-level Guest Physical Address Width value.
pub const TDX_GPAW_52: u8 = 52;

/// Intel VMX basic exit reasons shared by `#VE` and `TDG.VP.VMCALL`.
pub const VMX_EXIT_CPUID: u32 = 10;
pub const VMX_EXIT_HLT: u32 = 12;
pub const VMX_EXIT_VMCALL: u32 = 18;
pub const VMX_EXIT_CR_ACCESS: u32 = 28;
pub const VMX_EXIT_DR_ACCESS: u32 = 29;
pub const VMX_EXIT_IO_INSTRUCTION: u32 = 30;
pub const VMX_EXIT_MSR_READ: u32 = 31;
pub const VMX_EXIT_MSR_WRITE: u32 = 32;
pub const VMX_EXIT_MWAIT: u32 = 36;
pub const VMX_EXIT_MONITOR: u32 = 39;
pub const VMX_EXIT_EPT_VIOLATION: u32 = 48;
pub const VMX_EXIT_WBINVD: u32 = 54;

/// VMX exit-reason bit indicating a failed VM-entry (always rejected).
pub const VMX_EXIT_FAILED_VMENTRY_BIT: u32 = 1 << 31;
/// Mask extracting the 16-bit basic VMX exit reason.
pub const VMX_EXIT_BASIC_REASON_MASK: u32 = 0xFFFF;

/// Maximum architectural x86-64 instruction length in bytes (`1..=15`).
pub const MAX_X86_INSTR_LEN: u32 = 15;

/// Upper bound on `TDVMCALL_MAP_GPA` retries to prevent hostile-L0 livelocks.
pub const MAX_MAP_GPA_RETRIES: usize = 64;

/// Upper bound on `TDX_OPERAND_BUSY` retries per `TDG.MEM.PAGE.ACCEPT` call.
pub const MAX_ACCEPT_BUSY_RETRIES: usize = 16;

/// Default node budget for [`validate_private_page_table_tree`].
pub const DEFAULT_MAX_PT_SCAN_ENTRIES: usize = 131_072;

/// Architectural MSR indices allowlisted for `#VE` pass-through.
pub const MSR_IA32_APIC_BASE: u32 = 0x0000_001B;
pub const MSR_IA32_TSC_DEADLINE: u32 = 0x0000_06E0;
pub const MSR_IA32_X2APIC_ID: u32 = 0x0000_0802;
pub const MSR_IA32_X2APIC_VERSION: u32 = 0x0000_0803;
pub const MSR_IA32_X2APIC_TPR: u32 = 0x0000_0808;
pub const MSR_IA32_X2APIC_EOI: u32 = 0x0000_080B;
pub const MSR_IA32_X2APIC_SIVR: u32 = 0x0000_080F;
pub const MSR_IA32_X2APIC_ESR: u32 = 0x0000_0828;
pub const MSR_IA32_X2APIC_ICR: u32 = 0x0000_0830;
pub const MSR_IA32_X2APIC_LVT_TIMER: u32 = 0x0000_0832;
pub const MSR_IA32_X2APIC_INIT_COUNT: u32 = 0x0000_0838;
pub const MSR_IA32_X2APIC_CUR_COUNT: u32 = 0x0000_0839;
pub const MSR_IA32_X2APIC_DIV_CONF: u32 = 0x0000_083E;

/// `TDG.VP.VMCALL<Instruction.IO>` direction values (GHCI v1.5 §3.4).
pub const TDVMCALL_IO_READ: u64 = 0;
pub const TDVMCALL_IO_WRITE: u64 = 1;

/// `TDG.VP.VMCALL<Instruction.MMIO>` direction values (GHCI v1.5 §3.9).
pub const TDVMCALL_MMIO_READ: u64 = 0;
pub const TDVMCALL_MMIO_WRITE: u64 = 1;

/// Register bag exchanged with the TDX Module via `TDCALL` (`13 * 8 = 104` bytes).
///
/// Matches the exact field order used by `cvm_hv_tdcall_raw`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TdcallArgs {
    pub rcx: u64,
    pub rdx: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rbx: u64,
    pub rdi: u64,
    pub rsi: u64,
}

impl TdcallArgs {
    /// Returns a zeroed [`TdcallArgs`].
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            rcx: 0,
            rdx: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rbx: 0,
            rdi: 0,
            rsi: 0,
        }
    }
}

/// Host-testable seam over the bare-metal `TDCALL` instruction.
pub trait TdcallBackend {
    /// Executes `TDCALL` with `RAX = leaf` and registers in `args`, returning
    /// the completion status from `RAX` and updating `args` with outputs.
    fn tdcall(&mut self, leaf: u64, args: &mut TdcallArgs) -> u64;
}

/// Validated metadata returned by `TDG.VP.INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TdVpInfo {
    /// Validated GPA width (`48` or `52`).
    pub gpaw: u8,
    /// Exact shared-GPA selector bit (`1u64 << (gpaw - 1)`).
    pub shared_gpa_bit: u64,
    /// Mask selecting all private GPA bits below `shared_gpa_bit`.
    pub private_gpa_mask: u64,
    /// TD `ATTRIBUTES` bitfield.
    pub attributes: u64,
    /// Configured vCPU count.
    pub num_vcpus: u32,
    /// Maximum vCPU count.
    pub max_vcpus: u32,
    /// Current vCPU index.
    pub vcpu_index: u32,
}

impl TdVpInfo {
    /// Returns `true` if `ATTRIBUTES.DEBUG` is set.
    #[must_use]
    pub const fn is_debug_td(&self) -> bool {
        (self.attributes & TDX_ATTR_DEBUG) != 0
    }

    /// Returns `true` if `ATTRIBUTES.SEPT_VE_DISABLE` is set.
    #[must_use]
    pub const fn has_sept_ve_disable(&self) -> bool {
        (self.attributes & TDX_ATTR_SEPT_VE_DISABLE) != 0
    }
}

/// Private-stack snapshot returned once by `TDG.VP.VEINFO.GET`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TdVeInfo {
    /// Full `exit_reason` value (`RCX[31:0]`).
    pub exit_reason_raw: u32,
    /// VMX exit qualification (`RDX`).
    pub exit_qualification: u64,
    /// Guest linear address (`R8`).
    pub guest_linear_address: u64,
    /// Guest physical address (`R9`, may include `shared_gpa_bit`).
    pub guest_physical_address: u64,
    /// Instruction length in bytes (`R10[31:0]`).
    pub instr_len: u32,
    /// VMX exit instruction information (`R10[63:32]`).
    pub instr_info: u32,
}

impl TdVeInfo {
    /// Returns the 16-bit basic VMX exit reason.
    #[must_use]
    pub const fn basic_exit_reason(&self) -> u32 {
        self.exit_reason_raw & VMX_EXIT_BASIC_REASON_MASK
    }

    /// Returns `true` if the `FAILED_VMENTRY` bit is set.
    #[must_use]
    pub const fn failed_vmentry(&self) -> bool {
        (self.exit_reason_raw & VMX_EXIT_FAILED_VMENTRY_BIT) != 0
    }
}

/// Information returned by `TDG.VP.VMCALL<GetTdVmCallInfo>`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TdVmCallInfo {
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
}

/// Summary counters returned by [`accept_private_range`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcceptStats {
    /// Number of 2 MiB pages freshly accepted.
    pub accepted_2m: u64,
    /// Number of 4 KiB pages freshly accepted.
    pub accepted_4k: u64,
    /// Number of pages that returned `TDX_PAGE_ALREADY_ACCEPTED`.
    pub already_accepted: u64,
    /// Number of 2 MiB attempts split into `512 × 4 KiB` on `TDX_PAGE_SIZE_MISMATCH`.
    pub splits_2m_to_4k: u64,
    /// Number of `TDX_OPERAND_BUSY` retries performed.
    pub busy_retries: u64,
}

/// Summary counters returned by [`map_gpa_range`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapGpaStats {
    /// Number of `TDG.VP.VMCALL<MapGPA>` calls issued.
    pub calls: usize,
    /// Number of `TDVMCALL_STATUS_RETRY` responses handled.
    pub retries: usize,
}

/// Decoded destination/value for a validated MMIO `#VE` exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmioAccess {
    /// Access width in bytes (`1`, `2`, `4`, or `8`).
    pub size: u8,
    /// `true` for MMIO write, `false` for MMIO read.
    pub is_write: bool,
    /// Decoded faulting instruction length in bytes (`1..=15`).
    ///
    /// Required from the decoder because TDX leaves `VEINFO` instruction length
    /// undefined for EPT-violation `#VE` exits.
    pub instr_len: u8,
    /// Data written for `is_write == true` (ignored for reads).
    pub write_data: u64,
    /// Destination GPR slot updated for `is_write == false`.
    pub dst_reg: MmioDstReg,
}

/// Architectural GPR target for an emulated MMIO read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmioDstReg {
    Rax,
    Rbx,
    Rcx,
    Rdx,
    Rsi,
    Rdi,
    Rbp,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
}

impl MmioDstReg {
    /// Writes `value` (masked to `size` bytes; 32-bit zero-extends to 64 bits)
    /// into the selected register inside `gprs`.
    pub fn store_into(self, gprs: &mut SavedExceptionGprs, size: u8, value: u64) {
        let masked = match size {
            1 => value & 0xFF,
            2 => value & 0xFFFF,
            4 => value & 0xFFFF_FFFF,
            _ => value,
        };
        let slot = match self {
            Self::Rax => &mut gprs.rax,
            Self::Rbx => &mut gprs.rbx,
            Self::Rcx => &mut gprs.rcx,
            Self::Rdx => &mut gprs.rdx,
            Self::Rsi => &mut gprs.rsi,
            Self::Rdi => &mut gprs.rdi,
            Self::Rbp => &mut gprs.rbp,
            Self::R8 => &mut gprs.r8,
            Self::R9 => &mut gprs.r9,
            Self::R10 => &mut gprs.r10,
            Self::R11 => &mut gprs.r11,
            Self::R12 => &mut gprs.r12,
            Self::R13 => &mut gprs.r13,
            Self::R14 => &mut gprs.r14,
            Self::R15 => &mut gprs.r15,
        };
        match size {
            1 => *slot = (*slot & !0xFF) | masked,
            2 => *slot = (*slot & !0xFFFF) | masked,
            4 | 8 => *slot = masked,
            _ => {}
        }
    }
}

/// Optional decoder seam providing validated [`MmioAccess`] metadata for an
/// `EPT_VIOLATION` `#VE` exit (keeps `cvm-hv` free of an untrusted instruction decoder).
pub trait MmioAccessDecoder {
    /// Resolves the MMIO access operands for `(frame, gprs, ve_info)`, or returns
    /// `None` to reject the `#VE` fail-closed.
    fn decode_mmio(
        &self,
        frame: &ExceptionFrame,
        gprs: &SavedExceptionGprs,
        ve_info: &TdVeInfo,
    ) -> Option<MmioAccess>;
}

/// Fail-closed default decoder rejecting all MMIO `#VE` exits without an explicit decoder.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAllMmioDecoder;

impl MmioAccessDecoder for DenyAllMmioDecoder {
    fn decode_mmio(
        &self,
        _frame: &ExceptionFrame,
        _gprs: &SavedExceptionGprs,
        _ve_info: &TdVeInfo,
    ) -> Option<MmioAccess> {
        None
    }
}

/// Security policy governing `#VE` exits on a TDX guest core.
pub struct VePolicy<'a> {
    /// Validated `StaticPartitionMap` proving private/SWIOTLB disjointness.
    pub map: &'a StaticPartitionMap,
    /// GPAW-derived shared-GPA bit (`1 << 47` or `1 << 51`).
    pub shared_gpa_bit: u64,
    /// Allowlisted upstream device MMIO windows (each must be disjoint from
    /// `hv_reserved`, `swiotlb`, `pt_pool`, and all partition slices).
    pub allowed_mmio: &'a [HpaRange],
}

/// Result of processing a single `#VE` (vector `20`) exception.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VeOutcome {
    /// Exit was validated, serviced, and `next_rip` is safe to resume via `IRETQ`.
    Handled {
        /// Validated next instruction pointer (`frame.rip + ve_info.instr_len`).
        next_rip: u64,
        /// `true` if `gprs` was modified (`CPUID`, `RDMSR`, `IN`, `MMIO` read).
        gprs_modified: bool,
    },
    /// Nested `#VE` detected on the same physical core (must halt/panic immediately).
    FatalNestedVe,
    /// `#VE` failed validation or was disallowed (must halt/panic immediately).
    FatalRejected(TdxError),
}

/// Typed errors returned by `HV22` TDX primitives and guards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TdxError {
    /// Underlying [`StaticPartitionMap`] validation failed.
    InvalidPartitionMap(PartitionMapError),
    /// `L0_SWIOTLB` overlaps a private region.
    SwiotlbOverlap,
    /// `TDG.VP.INFO` returned an unsupported or malformed `gpaw` (`!= 48 && != 52`).
    UnsupportedGpaw(u64),
    /// `TDCALL` module call failed with raw status in `RAX`.
    TdcallFailed { leaf: u64, status: u64 },
    /// `TDG.VP.VMCALL` sub-function failed with raw status in `R10`.
    VmcallFailed { subfunc: u64, status: u64 },
    /// `TDG.VP.VMCALL` requested disallowed register-exposure bits in `RCX`.
    InvalidExposeMask(u64),
    /// Range is empty, unaligned, overflows `u64`, or exceeds `shared_gpa_bit`.
    InvalidGpaRange { gpa: u64, len: u64 },
    /// Attempted to set or clear `shared_gpa_bit` on non-`L0_SWIOTLB` memory.
    SharedRangeOutsideSwiotlb { gpa: u64, len: u64 },
    /// Caller supplied a GPA with the wrong `shared_gpa_bit` polarity.
    UnexpectedSharedBitPolarity { gpa: u64, expected_shared: bool },
    /// `TDVMCALL_MAP_GPA` retry response returned an invalid or regressed GPA.
    InvalidMapGpaRetry { next_gpa: u64 },
    /// `TDVMCALL_MAP_GPA` exceeded [`MAX_MAP_GPA_RETRIES`].
    MapGpaRetryLimitExceeded { retries: usize },
    /// `TDG.VP.INFO` did not set `ATTRIBUTES.SEPT_VE_DISABLE` (refused fail-closed).
    MissingSeptVeDisable,
    /// `TDG.VP.INFO` reported `ATTRIBUTES.DEBUG == 1` (refused fail-closed).
    DebugTdRejected,
    /// `TDG.MEM.PAGE.ACCEPT` returned `TDX_PAGE_ALREADY_ACCEPTED` under strict policy.
    PageAlreadyAccepted { gpa: u64 },
    /// `TDG.MEM.PAGE.ACCEPT` exceeded [`MAX_ACCEPT_BUSY_RETRIES`].
    AcceptBusyLimitExceeded { gpa: u64 },
    /// `TDG.MEM.PAGE.ACCEPT` received an invalid level or misaligned GPA.
    InvalidAcceptArgs { gpa: u64, level: u64 },
    /// Private page-table entry unexpectedly set `shared_gpa_bit` or bits above `gpaw`.
    SharedBitInPrivatePte { pte: u64, shared_bit: u64 },
    /// Shared-bit leaf PTE pointed outside `L0_SWIOTLB`.
    SharedPteOutsideSwiotlb { phys: u64, size: u64 },
    /// Intermediate page-table entry points at a zero or out-of-range child frame.
    InvalidIntermediateTableAddr { pte: u64, level: u8 },
    /// Page-table level passed to validator is outside `1..=4`.
    InvalidPageTableLevel(u8),
    /// Huge leaf PTE has non-zero architectural reserved address bits.
    InvalidHugePteReservedBits { pte: u64, level: u8 },
    /// Unsupported `PTE_HUGE` entry encountered at `level` (only 2 MiB at level 2 is allowed for shared leaves).
    UnsupportedHugePageLevel { pte: u64, level: u8 },
    /// Page-table scan exceeded its explicit node budget.
    PtScanBudgetExceeded,
    /// Invalid or non-canonical root HPA passed to page-table validator.
    InvalidPageTableRoot(u64),
    /// Core index out of bounds (`>= MAX_CORES`).
    InvalidCoreId(usize),
    /// Nested `#VE` occurred while a `#VE` handler was already active.
    NestedVe,
    /// Disallowed, malformed, or hostile `#VE` exit reason.
    DisallowedVeExit { exit_reason: u32 },
    /// `#VE` `instr_len` is `0` or exceeds `15`.
    InvalidVeInstrLen(u32),
    /// `#VE` attempted to advance `RIP` to an invalid or non-canonical target.
    InvalidNextRip(u64),
    /// Disallowed `CPUID` leaf requested via `#VE`.
    DisallowedCpuidLeaf(u32),
    /// Disallowed `RDMSR` or `WRMSR` requested via `#VE`.
    DisallowedMsr { msr: u32, is_write: bool },
    /// Disallowed `IO` port access (or `test-console` disabled).
    DisallowedIoPort { port: u16, size: u8, is_in: bool },
    /// Disallowed, private, unaligned, or oversized `MMIO` access.
    DisallowedMmio { gpa: u64, size: u8, is_write: bool },
    /// Privileged `#VE` operation (`MSR`/`IO`/`MMIO`) originated from `CPL3`.
    UserOriginDenied { exit_reason: u32 },
    /// `frame.cs` privilege level disagrees with `frame.from_user` (or `from_user > 1`).
    OriginMismatch { cs: u64, from_user: u64 },
    /// `ExceptionFrame` passed to `#VE` handler was not vector `20`.
    WrongVector(u64),
}

impl fmt::Display for TdxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for TdxError {}

impl From<PartitionMapError> for TdxError {
    fn from(err: PartitionMapError) -> Self {
        Self::InvalidPartitionMap(err)
    }
}

impl From<TdxError> for HvStatus {
    fn from(err: TdxError) -> Self {
        match err {
            TdxError::SharedRangeOutsideSwiotlb { .. }
            | TdxError::SharedBitInPrivatePte { .. }
            | TdxError::SharedPteOutsideSwiotlb { .. }
            | TdxError::MissingSeptVeDisable
            | TdxError::DebugTdRejected
            | TdxError::UserOriginDenied { .. }
            | TdxError::OriginMismatch { .. }
            | TdxError::DisallowedVeExit { .. }
            | TdxError::DisallowedCpuidLeaf(_)
            | TdxError::DisallowedMsr { .. }
            | TdxError::DisallowedIoPort { .. }
            | TdxError::DisallowedMmio { .. } => Self::Eperm,
            TdxError::MapGpaRetryLimitExceeded { .. }
            | TdxError::AcceptBusyLimitExceeded { .. }
            | TdxError::PtScanBudgetExceeded => Self::Ebusy,
            TdxError::TdcallFailed { .. }
            | TdxError::VmcallFailed { .. }
            | TdxError::PageAlreadyAccepted { .. }
            | TdxError::InvalidMapGpaRetry { .. }
            | TdxError::NestedVe => Self::Eio,
            _ => Self::Einval,
        }
    }
}

/// Computes the exact TDX shared-GPA bit for `gpaw` (`48` or `52`), rejecting
/// all other values.
pub const fn tdx_shared_gpa_bit(gpaw: u8) -> Result<u64, TdxError> {
    match gpaw {
        TDX_GPAW_48 => Ok(1u64 << (TDX_GPAW_48 - 1)),
        TDX_GPAW_52 => Ok(1u64 << (TDX_GPAW_52 - 1)),
        _ => Err(TdxError::UnsupportedGpaw(gpaw as u64)),
    }
}

/// Returns `true` iff `shared_bit` equals a valid TDX shared-GPA bit (`1 << 47` or `1 << 51`).
#[must_use]
pub const fn is_valid_shared_gpa_bit(shared_bit: u64) -> bool {
    shared_bit == (1u64 << 47) || shared_bit == (1u64 << 51)
}

/// Returns `true` iff `gpa` has `shared_bit` set.
#[must_use]
pub const fn has_shared_gpa_bit(gpa: u64, shared_bit: u64) -> bool {
    (gpa & shared_bit) != 0
}

/// Clears `shared_bit` from `gpa`.
#[must_use]
pub const fn strip_shared_gpa_bit(gpa: u64, shared_bit: u64) -> u64 {
    gpa & !shared_bit
}

/// Pure, host-testable TDX guest detection using `CPUID` leaf `0x21`.
///
/// Checks `CPUID(0, 0).eax >= 0x21` before querying leaf `0x21` so older CPUs
/// and plain QEMU TCG never read a stale repeated leaf.
#[must_use]
pub fn is_tdx_guest_with<F: Fn(u32, u32) -> CpuidResult>(cpuid: F) -> bool {
    let max_leaf = cpuid(0, 0).eax;
    if max_leaf < TDX_CPUID_LEAF {
        return false;
    }
    let sig = cpuid(TDX_CPUID_LEAF, 0);
    sig.ebx == TDX_CPUID_EBX && sig.edx == TDX_CPUID_EDX && sig.ecx == TDX_CPUID_ECX
}

/// Extracts the status class/code in `RAX[63:32]`.
#[must_use]
pub const fn tdx_status_code(raw_status: u64) -> u64 {
    raw_status & TDX_STATUS_CODE_MASK
}

/// Executes `TDG.VP.INFO` and validates `gpaw` (`48` or `52`), deriving the
/// exact `shared_gpa_bit`.
pub fn td_vp_info(backend: &mut impl TdcallBackend) -> Result<TdVpInfo, TdxError> {
    let mut args = TdcallArgs::zeroed();
    let status = backend.tdcall(TDG_VP_INFO, &mut args);
    if status != TDX_SUCCESS {
        return Err(TdxError::TdcallFailed {
            leaf: TDG_VP_INFO,
            status,
        });
    }
    let raw_gpaw = args.rcx;
    if raw_gpaw != u64::from(TDX_GPAW_48) && raw_gpaw != u64::from(TDX_GPAW_52) {
        return Err(TdxError::UnsupportedGpaw(raw_gpaw));
    }
    let gpaw = raw_gpaw as u8;
    let shared_gpa_bit = tdx_shared_gpa_bit(gpaw)?;
    let num_vcpus = args.r8 as u32;
    let max_vcpus = (args.r8 >> 32) as u32;
    let vcpu_index = args.r9 as u32;
    Ok(TdVpInfo {
        gpaw,
        shared_gpa_bit,
        private_gpa_mask: shared_gpa_bit - 1,
        attributes: args.rdx,
        num_vcpus,
        max_vcpus,
        vcpu_index,
    })
}

/// Executes `TDG.VP.VEINFO.GET` once, returning the cleared `#VE` info into
/// private state.
pub fn td_ve_info_get(backend: &mut impl TdcallBackend) -> Result<TdVeInfo, TdxError> {
    let mut args = TdcallArgs::zeroed();
    let status = backend.tdcall(TDG_VP_VEINFO_GET, &mut args);
    if status != TDX_SUCCESS {
        return Err(TdxError::TdcallFailed {
            leaf: TDG_VP_VEINFO_GET,
            status,
        });
    }
    Ok(TdVeInfo {
        exit_reason_raw: args.rcx as u32,
        exit_qualification: args.rdx,
        guest_linear_address: args.r8,
        guest_physical_address: args.r9,
        instr_len: args.r10 as u32,
        instr_info: (args.r10 >> 32) as u32,
    })
}

/// Validates and sanitizes a `TDG.VP.VMCALL` argument bag, explicitly zeroing
/// every register not included in `expose_mask` so no hypervisor register
/// secrets can leak to L0.
pub fn sanitize_vmcall_args(
    expose_mask: u64,
    mut args: TdcallArgs,
) -> Result<TdcallArgs, TdxError> {
    if (expose_mask & !TDVMCALL_ALLOWED_EXPOSE_MASK) != 0 {
        return Err(TdxError::InvalidExposeMask(expose_mask));
    }
    args.rcx = expose_mask;
    if (expose_mask & TDVMCALL_REG_RDX) == 0 {
        args.rdx = 0;
    }
    if (expose_mask & TDVMCALL_REG_RBX) == 0 {
        args.rbx = 0;
    }
    if (expose_mask & TDVMCALL_REG_RSI) == 0 {
        args.rsi = 0;
    }
    if (expose_mask & TDVMCALL_REG_RDI) == 0 {
        args.rdi = 0;
    }
    if (expose_mask & TDVMCALL_REG_R8) == 0 {
        args.r8 = 0;
    }
    if (expose_mask & TDVMCALL_REG_R9) == 0 {
        args.r9 = 0;
    }
    if (expose_mask & TDVMCALL_REG_R10) == 0 {
        args.r10 = 0;
    }
    if (expose_mask & TDVMCALL_REG_R11) == 0 {
        args.r11 = 0;
    }
    if (expose_mask & TDVMCALL_REG_R12) == 0 {
        args.r12 = 0;
    }
    if (expose_mask & TDVMCALL_REG_R13) == 0 {
        args.r13 = 0;
    }
    if (expose_mask & TDVMCALL_REG_R14) == 0 {
        args.r14 = 0;
    }
    if (expose_mask & TDVMCALL_REG_R15) == 0 {
        args.r15 = 0;
    }
    Ok(args)
}

/// Executes a standard `TDG.VP.VMCALL` after sanitizing all non-exposed GPRs.
pub fn td_vmcall(
    backend: &mut impl TdcallBackend,
    expose_mask: u64,
    args: &mut TdcallArgs,
) -> Result<(), TdxError> {
    let required = TDVMCALL_REG_R10 | TDVMCALL_REG_R11;
    let mask = expose_mask | required;
    let mut sanitized = sanitize_vmcall_args(mask, *args)?;
    sanitized.r10 = TDX_HYPERCALL_STANDARD;
    let status = backend.tdcall(TDG_VP_VMCALL, &mut sanitized);
    *args = sanitized;
    if status != TDX_SUCCESS {
        return Err(TdxError::TdcallFailed {
            leaf: TDG_VP_VMCALL,
            status,
        });
    }
    Ok(())
}

/// Calls `TDG.VP.VMCALL<GetTdVmCallInfo>` (`0x10000`).
pub fn tdvmcall_get_info(backend: &mut impl TdcallBackend) -> Result<TdVmCallInfo, TdxError> {
    let mut args = TdcallArgs::zeroed();
    args.r11 = TDVMCALL_GET_TD_VM_CALL_INFO;
    let mask = TDVMCALL_REG_R10
        | TDVMCALL_REG_R11
        | TDVMCALL_REG_R12
        | TDVMCALL_REG_R13
        | TDVMCALL_REG_R14;
    td_vmcall(backend, mask, &mut args)?;
    if args.r10 != TDVMCALL_STATUS_SUCCESS {
        return Err(TdxError::VmcallFailed {
            subfunc: TDVMCALL_GET_TD_VM_CALL_INFO,
            status: args.r10,
        });
    }
    Ok(TdVmCallInfo {
        r11: args.r11,
        r12: args.r12,
        r13: args.r13,
        r14: args.r14,
    })
}

/// Validates a private GPA range `[gpa, gpa + len)` for `TDG.MEM.PAGE.ACCEPT`.
fn validate_private_page_range(shared_bit: u64, gpa: u64, len: u64) -> Result<u64, TdxError> {
    if !is_valid_shared_gpa_bit(shared_bit) {
        return Err(TdxError::UnsupportedGpaw(shared_bit));
    }
    if len == 0 || (gpa & (PAGE_SIZE - 1)) != 0 || (len & (PAGE_SIZE - 1)) != 0 {
        return Err(TdxError::InvalidGpaRange { gpa, len });
    }
    if has_shared_gpa_bit(gpa, shared_bit) {
        return Err(TdxError::UnexpectedSharedBitPolarity {
            gpa,
            expected_shared: false,
        });
    }
    let end = gpa
        .checked_add(len)
        .ok_or(TdxError::InvalidGpaRange { gpa, len })?;
    if end > shared_bit {
        return Err(TdxError::InvalidGpaRange { gpa, len });
    }
    Ok(end)
}

/// Executes a single `TDG.MEM.PAGE.ACCEPT` call with bounded retry on
/// `TDX_OPERAND_BUSY`.
fn accept_single_page(
    backend: &mut impl TdcallBackend,
    shared_bit: u64,
    gpa: u64,
    level: u64,
    stats: &mut AcceptStats,
) -> Result<u64, TdxError> {
    let align = match level {
        TDX_PAGE_LEVEL_4K => PAGE_SIZE,
        TDX_PAGE_LEVEL_2M => LARGE_PAGE_SIZE,
        _ => return Err(TdxError::InvalidAcceptArgs { gpa, level }),
    };
    if (gpa & (align - 1)) != 0 || gpa >= shared_bit {
        return Err(TdxError::InvalidAcceptArgs { gpa, level });
    }

    for attempt in 0..=MAX_ACCEPT_BUSY_RETRIES {
        let mut args = TdcallArgs::zeroed();
        args.rcx = gpa | level;
        let status = backend.tdcall(TDG_MEM_PAGE_ACCEPT, &mut args);
        let code = tdx_status_code(status);
        if status == TDX_SUCCESS
            || code == TDX_PAGE_ALREADY_ACCEPTED
            || code == TDX_PAGE_SIZE_MISMATCH
        {
            return Ok(status);
        }
        if code == TDX_OPERAND_BUSY {
            if attempt == MAX_ACCEPT_BUSY_RETRIES {
                return Err(TdxError::AcceptBusyLimitExceeded { gpa });
            }
            stats.busy_retries += 1;
            continue;
        }
        return Err(TdxError::TdcallFailed {
            leaf: TDG_MEM_PAGE_ACCEPT,
            status,
        });
    }
    unreachable!("loop returns on attempt == MAX_ACCEPT_BUSY_RETRIES")
}

/// Accepts private guest memory `[start_gpa, start_gpa + len)` via
/// `TDG.MEM.PAGE.ACCEPT`, controlling whether `TDX_PAGE_ALREADY_ACCEPTED` is
/// permitted (`allow_already_accepted`).
///
/// Prefers 2 MiB accepts when aligned and automatically falls back to
/// `512 × 4 KiB` accepts on `TDX_PAGE_SIZE_MISMATCH`.
pub fn accept_private_range_with_policy(
    backend: &mut impl TdcallBackend,
    shared_bit: u64,
    start_gpa: u64,
    len: u64,
    allow_already_accepted: bool,
) -> Result<AcceptStats, TdxError> {
    let end = validate_private_page_range(shared_bit, start_gpa, len)?;
    let mut stats = AcceptStats::default();
    let mut cur = start_gpa;

    while cur < end {
        let remaining = end - cur;
        if (cur & (LARGE_PAGE_SIZE - 1)) == 0 && remaining >= LARGE_PAGE_SIZE {
            let status =
                accept_single_page(backend, shared_bit, cur, TDX_PAGE_LEVEL_2M, &mut stats)?;
            let code = tdx_status_code(status);
            if status == TDX_SUCCESS {
                stats.accepted_2m += 1;
                cur += LARGE_PAGE_SIZE;
                continue;
            }
            if code == TDX_PAGE_ALREADY_ACCEPTED {
                if !allow_already_accepted {
                    return Err(TdxError::PageAlreadyAccepted { gpa: cur });
                }
                stats.already_accepted += 1;
                cur += LARGE_PAGE_SIZE;
                continue;
            }
            if code == TDX_PAGE_SIZE_MISMATCH {
                stats.splits_2m_to_4k += 1;
                for i in 0..PAGES_PER_2M {
                    let sub_gpa = cur + (i as u64) * PAGE_SIZE;
                    let sub_status = accept_single_page(
                        backend,
                        shared_bit,
                        sub_gpa,
                        TDX_PAGE_LEVEL_4K,
                        &mut stats,
                    )?;
                    let sub_code = tdx_status_code(sub_status);
                    if sub_status == TDX_SUCCESS {
                        stats.accepted_4k += 1;
                    } else if sub_code == TDX_PAGE_ALREADY_ACCEPTED {
                        if !allow_already_accepted {
                            return Err(TdxError::PageAlreadyAccepted { gpa: sub_gpa });
                        }
                        stats.already_accepted += 1;
                    } else {
                        return Err(TdxError::TdcallFailed {
                            leaf: TDG_MEM_PAGE_ACCEPT,
                            status: sub_status,
                        });
                    }
                }
                cur += LARGE_PAGE_SIZE;
                continue;
            }
            return Err(TdxError::TdcallFailed {
                leaf: TDG_MEM_PAGE_ACCEPT,
                status,
            });
        }

        let status = accept_single_page(backend, shared_bit, cur, TDX_PAGE_LEVEL_4K, &mut stats)?;
        let code = tdx_status_code(status);
        if status == TDX_SUCCESS {
            stats.accepted_4k += 1;
        } else if code == TDX_PAGE_ALREADY_ACCEPTED {
            if !allow_already_accepted {
                return Err(TdxError::PageAlreadyAccepted { gpa: cur });
            }
            stats.already_accepted += 1;
        } else {
            return Err(TdxError::TdcallFailed {
                leaf: TDG_MEM_PAGE_ACCEPT,
                status,
            });
        }
        cur += PAGE_SIZE;
    }

    Ok(stats)
}

/// Accepts private guest memory `[start_gpa, start_gpa + len)` via
/// `TDG.MEM.PAGE.ACCEPT`, treating `TDX_PAGE_ALREADY_ACCEPTED` as a safe no-op.
pub fn accept_private_range(
    backend: &mut impl TdcallBackend,
    shared_bit: u64,
    start_gpa: u64,
    len: u64,
) -> Result<AcceptStats, TdxError> {
    accept_private_range_with_policy(backend, shared_bit, start_gpa, len, true)
}

/// Accepts private guest memory `[start_gpa, start_gpa + len)` strictly,
/// failing closed with [`TdxError::PageAlreadyAccepted`] if any page reports
/// `TDX_PAGE_ALREADY_ACCEPTED` (prevents a hostile L0 from skipping re-accept
/// / zeroization on reclaim or initial boot accept).
pub fn accept_private_range_strict(
    backend: &mut impl TdcallBackend,
    shared_bit: u64,
    start_gpa: u64,
    len: u64,
) -> Result<AcceptStats, TdxError> {
    accept_private_range_with_policy(backend, shared_bit, start_gpa, len, false)
}

/// Performs TDX boot-time policy verification and accepts all private regions
/// described by `map` (`hv_reserved`, `pt_pool`, and all active partition slices,
/// strictly excluding `L0_SWIOTLB`).
///
/// Fails closed unless:
/// - `TDG.VP.INFO` succeeds with `gpaw` in `{48, 52}` (reserved `RCX` bits zero).
/// - `ATTRIBUTES.SEPT_VE_DISABLE` is set (prevents L0 from injecting `#VE` on
///   private memory accesses).
/// - `ATTRIBUTES.DEBUG` is clear (refuses debuggable TDs).
/// - `map` passes validation and `map.swiotlb` is disjoint from private memory.
/// - Every private page accepts strictly (no `TDX_PAGE_ALREADY_ACCEPTED`).
pub fn tdx_boot_init(
    backend: &mut impl TdcallBackend,
    map: &StaticPartitionMap,
) -> Result<(TdVpInfo, AcceptStats), TdxError> {
    let info = td_vp_info(backend)?;
    if !info.has_sept_ve_disable() {
        return Err(TdxError::MissingSeptVeDisable);
    }
    if info.is_debug_td() {
        return Err(TdxError::DebugTdRejected);
    }
    verify_swiotlb_disjoint(map).map_err(|_| TdxError::SwiotlbOverlap)?;

    let mut total = AcceptStats::default();
    let merge = |dst: &mut AcceptStats, src: AcceptStats| {
        dst.accepted_2m = dst.accepted_2m.saturating_add(src.accepted_2m);
        dst.accepted_4k = dst.accepted_4k.saturating_add(src.accepted_4k);
        dst.already_accepted = dst.already_accepted.saturating_add(src.already_accepted);
        dst.splits_2m_to_4k = dst.splits_2m_to_4k.saturating_add(src.splits_2m_to_4k);
        dst.busy_retries = dst.busy_retries.saturating_add(src.busy_retries);
    };

    let s = accept_private_range_strict(
        backend,
        info.shared_gpa_bit,
        map.hv_reserved.base,
        map.hv_reserved.len,
    )?;
    merge(&mut total, s);

    let s = accept_private_range_strict(
        backend,
        info.shared_gpa_bit,
        map.pt_pool.hpa.base,
        map.pt_pool.hpa.len,
    )?;
    merge(&mut total, s);

    let limit = map.partition_count.min(map.partitions.len());
    for part in map.partitions[..limit].iter().flatten() {
        let s =
            accept_private_range_strict(backend, info.shared_gpa_bit, part.hpa.base, part.hpa.len)?;
        merge(&mut total, s);
    }

    Ok((info, total))
}

/// Core confinement checks for [`validate_map_gpa_request`] given an
/// already-validated `map` and `swiotlb`.
pub(crate) fn validate_map_gpa_against_validated_map(
    map: &StaticPartitionMap,
    swiotlb: HpaRange,
    shared_bit: u64,
    raw_gpa: u64,
    len: u64,
    to_shared: bool,
) -> Result<u64, TdxError> {
    if !is_valid_shared_gpa_bit(shared_bit) {
        return Err(TdxError::UnsupportedGpaw(shared_bit));
    }
    let has_shared = has_shared_gpa_bit(raw_gpa, shared_bit);
    if has_shared != to_shared {
        return Err(TdxError::UnexpectedSharedBitPolarity {
            gpa: raw_gpa,
            expected_shared: to_shared,
        });
    }
    let base = strip_shared_gpa_bit(raw_gpa, shared_bit);
    if len == 0 || (base & (PAGE_SIZE - 1)) != 0 || (len & (PAGE_SIZE - 1)) != 0 {
        return Err(TdxError::InvalidGpaRange { gpa: base, len });
    }
    let end = base
        .checked_add(len)
        .ok_or(TdxError::InvalidGpaRange { gpa: base, len })?;
    if end > shared_bit {
        return Err(TdxError::InvalidGpaRange { gpa: base, len });
    }
    if !is_hpa_range_in_swiotlb(swiotlb, base, len) {
        return Err(TdxError::SharedRangeOutsideSwiotlb { gpa: base, len });
    }
    if !is_range_disjoint_from_private_regions(map, HpaRange::new(base, len)) {
        return Err(TdxError::SharedRangeOutsideSwiotlb { gpa: base, len });
    }
    Ok(base)
}

/// Strict `L0_SWIOTLB` confinement guard for `TDG.VP.VMCALL<MapGPA>` (`HV45`).
///
/// Validates:
/// - `map` passes full validation and `map.swiotlb` is disjoint from `hv_reserved`,
///   `pt_pool`, and all partition slices `R_0..=R_N`.
/// - `shared_bit` is exact (`1 << 47` or `1 << 51`).
/// - `len > 0`, 4 KiB-aligned `gpa` and `len`, no overflow, and base end `<= shared_bit`.
/// - Input `gpa` matches `to_shared` polarity (`shared_bit` set iff transitioning
///   an already-shared range, or callers pass raw canonical GPA to
///   [`map_swiotlb_to_shared`]).
/// - The entire unmasked range lies strictly inside `map.swiotlb` AND is disjoint
///   from all private regions.
///
/// Returns the unmasked base GPA on success.
pub fn validate_map_gpa_request(
    map: &StaticPartitionMap,
    shared_bit: u64,
    raw_gpa: u64,
    len: u64,
    to_shared: bool,
) -> Result<u64, TdxError> {
    // Deliberate fail-fast check before verify_swiotlb_disjoint; also
    // re-checked in validate_map_gpa_against_validated_map for direct callers.
    if !is_valid_shared_gpa_bit(shared_bit) {
        return Err(TdxError::UnsupportedGpaw(shared_bit));
    }
    let swiotlb = verify_swiotlb_disjoint(map).map_err(|_| TdxError::SwiotlbOverlap)?;
    validate_map_gpa_against_validated_map(map, swiotlb, shared_bit, raw_gpa, len, to_shared)
}

/// Converts a range strictly inside `L0_SWIOTLB` to shared (`to_shared = true`)
/// or back to private (`to_shared = false`) via `TDG.VP.VMCALL<MapGPA>`, with
/// bounded **no-progress** retry handling on `TDVMCALL_STATUS_RETRY`.
///
/// Legitimate forward-progressing retries (e.g., L0 converting a large
/// `L0_SWIOTLB` chunk by chunk) reset the consecutive no-progress counter while
/// remaining bounded by `pages + MAX_MAP_GPA_RETRIES`.
///
/// The caller supplies `base_gpa` **without** `shared_gpa_bit`; this function
/// validates strict `L0_SWIOTLB` confinement before applying `shared_gpa_bit`
/// (when `to_shared == true`).
pub fn map_gpa_range(
    backend: &mut impl TdcallBackend,
    map: &StaticPartitionMap,
    shared_bit: u64,
    base_gpa: u64,
    len: u64,
    to_shared: bool,
) -> Result<MapGpaStats, TdxError> {
    if has_shared_gpa_bit(base_gpa, shared_bit) {
        return Err(TdxError::UnexpectedSharedBitPolarity {
            gpa: base_gpa,
            expected_shared: false,
        });
    }
    let tagged_start = if to_shared {
        base_gpa | shared_bit
    } else {
        base_gpa
    };
    let start = validate_map_gpa_request(map, shared_bit, tagged_start, len, to_shared)?;
    let end = start + len;

    let mut cur = start;
    let mut stats = MapGpaStats::default();
    let mut no_progress_retries = 0usize;
    let expose = TDVMCALL_REG_R10 | TDVMCALL_REG_R11 | TDVMCALL_REG_R12 | TDVMCALL_REG_R13;

    loop {
        let remaining = end - cur;
        let tagged_cur = if to_shared { cur | shared_bit } else { cur };
        let mut args = TdcallArgs::zeroed();
        args.r11 = TDVMCALL_MAP_GPA;
        args.r12 = tagged_cur;
        args.r13 = remaining;

        stats.calls += 1;
        td_vmcall(backend, expose, &mut args)?;

        match args.r10 {
            TDVMCALL_STATUS_SUCCESS => return Ok(stats),
            TDVMCALL_STATUS_RETRY => {
                let next_tagged = args.r11;
                if has_shared_gpa_bit(next_tagged, shared_bit) != to_shared {
                    return Err(TdxError::InvalidMapGpaRetry {
                        next_gpa: next_tagged,
                    });
                }
                let next_base = strip_shared_gpa_bit(next_tagged, shared_bit);
                if (next_base & (PAGE_SIZE - 1)) != 0 || next_base < cur || next_base >= end {
                    return Err(TdxError::InvalidMapGpaRetry {
                        next_gpa: next_tagged,
                    });
                }
                if next_base == cur {
                    if no_progress_retries >= MAX_MAP_GPA_RETRIES {
                        return Err(TdxError::MapGpaRetryLimitExceeded {
                            retries: no_progress_retries,
                        });
                    }
                    no_progress_retries += 1;
                } else {
                    no_progress_retries = 0;
                    cur = next_base;
                }
                stats.retries += 1;
            }
            status => {
                return Err(TdxError::VmcallFailed {
                    subfunc: TDVMCALL_MAP_GPA,
                    status,
                });
            }
        }
    }
}

/// Converts a validated `L0_SWIOTLB` sub-range from private to shared via
/// `TDG.VP.VMCALL<MapGPA>`.
pub fn map_swiotlb_to_shared(
    backend: &mut impl TdcallBackend,
    map: &StaticPartitionMap,
    shared_bit: u64,
    base_gpa: u64,
    len: u64,
) -> Result<MapGpaStats, TdxError> {
    map_gpa_range(backend, map, shared_bit, base_gpa, len, true)
}

/// Converts a validated `L0_SWIOTLB` sub-range back from shared to private and
/// accepts the private pages **strictly** via [`accept_private_range_strict`]
/// (rejecting `TDX_PAGE_ALREADY_ACCEPTED` so a lying L0 cannot leave stale,
/// unzeroed bytes behind).
pub fn reclaim_swiotlb_to_private(
    backend: &mut impl TdcallBackend,
    map: &StaticPartitionMap,
    shared_bit: u64,
    base_gpa: u64,
    len: u64,
) -> Result<(MapGpaStats, AcceptStats), TdxError> {
    let map_stats = map_gpa_range(backend, map, shared_bit, base_gpa, len, false)?;
    let accept_stats = accept_private_range_strict(backend, shared_bit, base_gpa, len)?;
    Ok((map_stats, accept_stats))
}

/// Reserved address-bit mask for a 2 MiB huge PDE (bits `20:13`; bit `12` is `PAT`).
const HUGE_2M_RESERVED_MASK: u64 = 0x0000_0000_001F_E000;
/// Reserved address-bit mask for a 1 GiB huge PDPTE (bits `29:13`; bit `12` is `PAT`).
const HUGE_1G_RESERVED_MASK: u64 = 0x0000_0000_3FFF_E000;
/// 1 GiB page span for architectural validation of PDPT huge leaves.
const HUGE_1G_SIZE: u64 = 1u64 << 30;

/// Verifies that a single page-table entry does **not** set `shared_bit` or
/// any physical address bit above `gpaw` (e.g., bits `51:48` when `gpaw = 48`).
pub const fn validate_private_pte(pte: u64, shared_bit: u64) -> Result<(), TdxError> {
    if !is_valid_shared_gpa_bit(shared_bit) {
        return Err(TdxError::UnsupportedGpaw(shared_bit));
    }
    if (pte & PTE_PRESENT) != 0 && (pte & PTE_ADDR_MASK) >= shared_bit {
        return Err(TdxError::SharedBitInPrivatePte { pte, shared_bit });
    }
    Ok(())
}

/// Enforces the `L0_SWIOTLB` shared-GPA invariant on a single page-table entry
/// at page-table `level` (`4` = PML4, `3` = PDPT, `2` = PD, `1` = PT).
///
/// - Absent entries pass.
/// - `PTE_HUGE` is rejected at `level == 4` and `level == 3` (only 4 KiB and
///   2 MiB leaves are supported).
/// - Intermediate entries (non-leaf) must never set `shared_bit` or any address
///   bit `>= shared_bit`.
/// - On 2 MiB `PTE_HUGE` leaves (`level == 2`), reserved bits `20:13` must be
///   zero and architectural `PAT` (bit `12`) is masked out before checking
///   `L0_SWIOTLB` containment.
/// - Both private and shared entries reject physical address bits above `gpaw`
///   (`phys >= shared_bit`, e.g., bits `51:48` under `GPAW = 48`).
pub const fn validate_pte_shared_bit_policy(
    pte: u64,
    shared_bit: u64,
    swiotlb: HpaRange,
    level: u8,
) -> Result<(), TdxError> {
    if !is_valid_shared_gpa_bit(shared_bit) {
        return Err(TdxError::UnsupportedGpaw(shared_bit));
    }
    if level == 0 || level > 4 {
        return Err(TdxError::InvalidPageTableLevel(level));
    }
    if (pte & PTE_PRESENT) == 0 {
        return Ok(());
    }

    let is_huge = (pte & PTE_HUGE) != 0;
    let is_leaf = match level {
        1 => true,
        2 => is_huge,
        3 | 4 => {
            if is_huge {
                return Err(TdxError::UnsupportedHugePageLevel { pte, level });
            }
            false
        }
        _ => return Err(TdxError::InvalidPageTableLevel(level)),
    };

    if !is_leaf {
        if (pte & PTE_ADDR_MASK) >= shared_bit {
            return Err(TdxError::SharedBitInPrivatePte { pte, shared_bit });
        }
        return Ok(());
    }

    let (phys_masked, size) = if level == 2 {
        if (pte & HUGE_2M_RESERVED_MASK) != 0 {
            return Err(TdxError::InvalidHugePteReservedBits { pte, level });
        }
        let base_with_shared = (pte & PTE_ADDR_MASK) & !(LARGE_PAGE_SIZE - 1);
        (base_with_shared, LARGE_PAGE_SIZE)
    } else {
        (pte & PTE_ADDR_MASK, PAGE_SIZE)
    };

    if (pte & shared_bit) == 0 {
        if phys_masked >= shared_bit {
            return Err(TdxError::SharedBitInPrivatePte { pte, shared_bit });
        }
        return Ok(());
    }

    let phys = phys_masked & !shared_bit;
    if phys >= shared_bit {
        return Err(TdxError::SharedBitInPrivatePte { pte, shared_bit });
    }
    if !is_hpa_range_in_swiotlb(swiotlb, phys, size) {
        return Err(TdxError::SharedPteOutsideSwiotlb { phys, size });
    }
    Ok(())
}

/// Recursively walks a 4-level x86-64 page-table tree rooted at `root_hpa` and
/// proves that **no** present entry (intermediate or leaf) sets `shared_bit` or
/// any physical address bit above `gpaw`.
///
/// Bounded by `max_entries_scanned` to guarantee termination. Returns the
/// number of present entries inspected.
pub fn validate_private_page_table_tree<M: PageTableMemory>(
    mem: &M,
    root_hpa: u64,
    shared_bit: u64,
    max_entries_scanned: usize,
) -> Result<usize, TdxError> {
    if !is_valid_shared_gpa_bit(shared_bit) {
        return Err(TdxError::UnsupportedGpaw(shared_bit));
    }
    if root_hpa >= shared_bit || !is_valid_phys_4k(root_hpa) {
        return Err(TdxError::InvalidPageTableRoot(root_hpa));
    }
    let mut scanned = 0usize;
    scan_pt_level(
        mem,
        root_hpa,
        4,
        shared_bit,
        max_entries_scanned,
        &mut scanned,
    )?;
    Ok(scanned)
}

fn scan_pt_level<M: PageTableMemory>(
    mem: &M,
    table_hpa: u64,
    level: u8,
    shared_bit: u64,
    max_entries: usize,
    scanned: &mut usize,
) -> Result<(), TdxError> {
    for idx in 0..ENTRIES_PER_TABLE {
        let raw = mem.read_entry(table_hpa, idx);
        let entry = PageTableEntry(raw);
        if !entry.is_present() {
            continue;
        }
        *scanned = scanned
            .checked_add(1)
            .ok_or(TdxError::PtScanBudgetExceeded)?;
        if *scanned > max_entries {
            return Err(TdxError::PtScanBudgetExceeded);
        }
        validate_private_pte(raw, shared_bit)?;
        if level == 4 && entry.is_huge() {
            return Err(TdxError::UnsupportedHugePageLevel { pte: raw, level });
        }
        if level == 3 && entry.is_huge() {
            if (raw & HUGE_1G_RESERVED_MASK) != 0 {
                return Err(TdxError::InvalidHugePteReservedBits { pte: raw, level });
            }
            let base = (raw & PTE_ADDR_MASK) & !(HUGE_1G_SIZE - 1);
            if base >= shared_bit {
                return Err(TdxError::SharedBitInPrivatePte {
                    pte: raw,
                    shared_bit,
                });
            }
            continue;
        }
        if level == 2 && entry.is_huge() {
            if (raw & HUGE_2M_RESERVED_MASK) != 0 {
                return Err(TdxError::InvalidHugePteReservedBits { pte: raw, level });
            }
            let base = (raw & PTE_ADDR_MASK) & !(LARGE_PAGE_SIZE - 1);
            if base >= shared_bit {
                return Err(TdxError::SharedBitInPrivatePte {
                    pte: raw,
                    shared_bit,
                });
            }
            continue;
        }
        if level > 1 {
            let child = entry.addr();
            if child == 0 || child >= shared_bit {
                return Err(TdxError::InvalidIntermediateTableAddr { pte: raw, level });
            }
            scan_pt_level(mem, child, level - 1, shared_bit, max_entries, scanned)?;
        }
    }
    Ok(())
}

/// Returns `true` if `leaf` is allowlisted for `#VE` `CPUID` pass-through to L0.
///
/// Matches Linux's TDX policy: only hypervisor leaves (`0x4000_0000..=0x4FFF_FFFF`)
/// are forwarded to the untrusted VMM so L0 cannot spoof architectural CPUID
/// leaves (`0x0`, `0x1`, `0x7`, `0xD`, `0x21`, `0x8000_000x`).
#[must_use]
pub const fn is_allowed_tdx_cpuid(leaf: u32) -> bool {
    leaf >= 0x4000_0000 && leaf <= 0x4FFF_FFFF
}

/// Returns `true` if `(msr, is_write)` is allowlisted for `#VE` MSR access.
#[must_use]
pub const fn is_allowed_tdx_msr(msr: u32, is_write: bool) -> bool {
    match msr {
        MSR_IA32_APIC_BASE
        | MSR_IA32_X2APIC_ID
        | MSR_IA32_X2APIC_VERSION
        | MSR_IA32_X2APIC_CUR_COUNT => !is_write,
        MSR_IA32_X2APIC_EOI => is_write,
        MSR_IA32_TSC_DEADLINE
        | MSR_IA32_X2APIC_TPR
        | MSR_IA32_X2APIC_SIVR
        | MSR_IA32_X2APIC_ESR
        | MSR_IA32_X2APIC_ICR
        | MSR_IA32_X2APIC_LVT_TIMER
        | MSR_IA32_X2APIC_INIT_COUNT
        | MSR_IA32_X2APIC_DIV_CONF => true,
        _ => false,
    }
}

/// Returns `true` if `(port, size, is_in)` is allowed under `test-console`.
///
/// Without the `test-console` feature, **all** `#VE` I/O port exits are denied.
#[must_use]
pub const fn is_allowed_tdx_io_port(port: u16, size: u8, is_in: bool) -> bool {
    #[cfg(feature = "test-console")]
    {
        if port >= crate::COM1_PORT && port < crate::COM1_PORT + 8 {
            return size == 1;
        }
        if !is_in && port == crate::DEBUG_EXIT_PORT && size == 4 {
            return true;
        }
        false
    }
    #[cfg(not(feature = "test-console"))]
    {
        let _ = (port, size, is_in);
        false
    }
}

/// Per-core non-nested `#VE` guard array (zero `GSBASE` reliance).
pub struct VeNestingTracker {
    active: [AtomicBool; MAX_CORES],
}

impl Default for VeNestingTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl VeNestingTracker {
    /// Creates an idle [`VeNestingTracker`] with all cores outside `#VE`.
    #[must_use]
    pub const fn new() -> Self {
        #[allow(clippy::declare_interior_mutable_const)]
        const FALSE: AtomicBool = AtomicBool::new(false);
        Self {
            active: [FALSE; MAX_CORES],
        }
    }

    /// Acquires the non-nested `#VE` guard for `core_id`, returning
    /// [`TdxError::NestedVe`] if a `#VE` is already active on that core.
    pub fn enter(&self, core_id: usize) -> Result<VeNestingGuard<'_>, TdxError> {
        let slot = self
            .active
            .get(core_id)
            .ok_or(TdxError::InvalidCoreId(core_id))?;
        if slot
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(TdxError::NestedVe);
        }
        Ok(VeNestingGuard { slot })
    }

    /// Returns `true` if `core_id` is currently inside a `#VE` handler.
    #[must_use]
    pub fn is_active(&self, core_id: usize) -> bool {
        self.active
            .get(core_id)
            .is_some_and(|s| s.load(Ordering::Acquire))
    }
}

/// RAII guard clearing the per-core `#VE` nesting flag on exit.
pub struct VeNestingGuard<'a> {
    slot: &'a AtomicBool,
}

impl Drop for VeNestingGuard<'_> {
    fn drop(&mut self) {
        self.slot.store(false, Ordering::Release);
    }
}

/// Validates and handles a single `#VE` (vector `20`) exception using
/// `backend`, `tracker`, `policy`, and `mmio_decoder`.
///
/// Enforces:
/// 1. `frame.vector == 20` (`ExceptionVector::VirtualizationException`).
/// 2. Non-nested `#VE` guard per `core_id`.
/// 3. Single `TDG.VP.VEINFO.GET` read into private state.
/// 4. Valid `instr_len` (`1..=15`) and canonical `next_rip`.
/// 5. Strict allowlisting for `CPUID`, `RDMSR`/`WRMSR`, validated shared-GPA
///    upstream `MMIO`, and `test-console`-gated `IO`.
/// 6. All disallowed/hostile exits fail closed without advancing `RIP` or
///    mutating `gprs`.
pub fn handle_ve_with_backend(
    core_id: usize,
    tracker: &VeNestingTracker,
    backend: &mut impl TdcallBackend,
    policy: &VePolicy<'_>,
    mmio_decoder: &impl MmioAccessDecoder,
    frame: &ExceptionFrame,
    gprs: &mut SavedExceptionGprs,
) -> VeOutcome {
    if frame.vector != u64::from(ExceptionVector::VirtualizationException.as_u8()) {
        return VeOutcome::FatalRejected(TdxError::WrongVector(frame.vector));
    }

    let _guard = match tracker.enter(core_id) {
        Ok(guard) => guard,
        Err(TdxError::NestedVe) => return VeOutcome::FatalNestedVe,
        Err(err) => return VeOutcome::FatalRejected(err),
    };

    if !is_valid_shared_gpa_bit(policy.shared_gpa_bit) {
        return VeOutcome::FatalRejected(TdxError::UnsupportedGpaw(policy.shared_gpa_bit));
    }

    let ve_info = match td_ve_info_get(backend) {
        Ok(info) => info,
        Err(err) => return VeOutcome::FatalRejected(err),
    };

    if ve_info.failed_vmentry() {
        return VeOutcome::FatalRejected(TdxError::DisallowedVeExit {
            exit_reason: ve_info.exit_reason_raw,
        });
    }

    if (frame.from_user != 0 && frame.from_user != 1)
        || ExceptionOrigin::from_cs(frame.cs).is_user() != (frame.from_user == 1)
    {
        return VeOutcome::FatalRejected(TdxError::OriginMismatch {
            cs: frame.cs,
            from_user: frame.from_user,
        });
    }
    let origin = ExceptionOrigin::from_cs(frame.cs);

    let reason = ve_info.basic_exit_reason();
    let res = match reason {
        VMX_EXIT_CPUID => validate_next_rip(origin, frame.rip, ve_info.instr_len)
            .and_then(|next_rip| handle_ve_cpuid(backend, gprs).map(|m| (next_rip, m))),
        VMX_EXIT_MSR_READ => {
            if origin.is_user() {
                Err(TdxError::UserOriginDenied {
                    exit_reason: reason,
                })
            } else {
                validate_next_rip(origin, frame.rip, ve_info.instr_len)
                    .and_then(|next_rip| handle_ve_msr_read(backend, gprs).map(|m| (next_rip, m)))
            }
        }
        VMX_EXIT_MSR_WRITE => {
            if origin.is_user() {
                Err(TdxError::UserOriginDenied {
                    exit_reason: reason,
                })
            } else {
                validate_next_rip(origin, frame.rip, ve_info.instr_len)
                    .and_then(|next_rip| handle_ve_msr_write(backend, gprs).map(|m| (next_rip, m)))
            }
        }
        VMX_EXIT_IO_INSTRUCTION => {
            if origin.is_user() {
                Err(TdxError::UserOriginDenied {
                    exit_reason: reason,
                })
            } else {
                validate_next_rip(origin, frame.rip, ve_info.instr_len).and_then(|next_rip| {
                    handle_ve_io(backend, &ve_info, gprs).map(|m| (next_rip, m))
                })
            }
        }
        VMX_EXIT_EPT_VIOLATION => {
            if origin.is_user() {
                Err(TdxError::UserOriginDenied {
                    exit_reason: reason,
                })
            } else {
                // Note: TDX leaves `ve_info.instr_len` undefined on EPT-violation `#VE`,
                // so `handle_ve_mmio` validates `access.instr_len` from `mmio_decoder`
                // strictly before issuing `TDG.VP.VMCALL`.
                handle_ve_mmio(backend, policy, mmio_decoder, origin, frame, &ve_info, gprs)
            }
        }
        _ => Err(TdxError::DisallowedVeExit {
            exit_reason: ve_info.exit_reason_raw,
        }),
    };

    match res {
        Ok((next_rip, gprs_modified)) => VeOutcome::Handled {
            next_rip,
            gprs_modified,
        },
        Err(err) => VeOutcome::FatalRejected(err),
    }
}

fn validate_next_rip(origin: ExceptionOrigin, rip: u64, instr_len: u32) -> Result<u64, TdxError> {
    if instr_len == 0 || instr_len > MAX_X86_INSTR_LEN {
        return Err(TdxError::InvalidVeInstrLen(instr_len));
    }
    let Some(next_rip) = rip.checked_add(u64::from(instr_len)) else {
        return Err(TdxError::InvalidNextRip(u64::MAX));
    };
    if validate_advance_rip(origin, next_rip).is_err() {
        return Err(TdxError::InvalidNextRip(next_rip));
    }
    Ok(next_rip)
}

fn handle_ve_cpuid(
    backend: &mut impl TdcallBackend,
    gprs: &mut SavedExceptionGprs,
) -> Result<bool, TdxError> {
    let leaf = gprs.rax as u32;
    let subleaf = gprs.rcx as u32;
    if !is_allowed_tdx_cpuid(leaf) {
        return Err(TdxError::DisallowedCpuidLeaf(leaf));
    }
    let mut args = TdcallArgs::zeroed();
    args.r11 = u64::from(VMX_EXIT_CPUID);
    args.r12 = u64::from(leaf);
    args.r13 = u64::from(subleaf);
    let expose = TDVMCALL_REG_R10
        | TDVMCALL_REG_R11
        | TDVMCALL_REG_R12
        | TDVMCALL_REG_R13
        | TDVMCALL_REG_R14
        | TDVMCALL_REG_R15;
    td_vmcall(backend, expose, &mut args)?;
    if args.r10 != TDVMCALL_STATUS_SUCCESS {
        return Err(TdxError::VmcallFailed {
            subfunc: u64::from(VMX_EXIT_CPUID),
            status: args.r10,
        });
    }
    gprs.rax = args.r12 & 0xFFFF_FFFF;
    gprs.rbx = args.r13 & 0xFFFF_FFFF;
    gprs.rcx = args.r14 & 0xFFFF_FFFF;
    gprs.rdx = args.r15 & 0xFFFF_FFFF;
    Ok(true)
}

/// Note: MSR values returned by `TDG.VP.VMCALL<Instruction.RDMSR>` come from
/// the untrusted L0 VMM (including `IA32_APIC_BASE` and `IA32_X2APIC_ID`) and
/// are **not** validated here; callers must treat them as untrusted input.
fn handle_ve_msr_read(
    backend: &mut impl TdcallBackend,
    gprs: &mut SavedExceptionGprs,
) -> Result<bool, TdxError> {
    let msr = gprs.rcx as u32;
    if !is_allowed_tdx_msr(msr, false) {
        return Err(TdxError::DisallowedMsr {
            msr,
            is_write: false,
        });
    }
    let mut args = TdcallArgs::zeroed();
    args.r11 = u64::from(VMX_EXIT_MSR_READ);
    args.r12 = u64::from(msr);
    let expose = TDVMCALL_REG_R10 | TDVMCALL_REG_R11 | TDVMCALL_REG_R12;
    td_vmcall(backend, expose, &mut args)?;
    if args.r10 != TDVMCALL_STATUS_SUCCESS {
        return Err(TdxError::VmcallFailed {
            subfunc: u64::from(VMX_EXIT_MSR_READ),
            status: args.r10,
        });
    }
    let val = args.r11;
    gprs.rax = val & 0xFFFF_FFFF;
    gprs.rdx = val >> 32;
    Ok(true)
}

fn handle_ve_msr_write(
    backend: &mut impl TdcallBackend,
    gprs: &SavedExceptionGprs,
) -> Result<bool, TdxError> {
    let msr = gprs.rcx as u32;
    if !is_allowed_tdx_msr(msr, true) {
        return Err(TdxError::DisallowedMsr {
            msr,
            is_write: true,
        });
    }
    let val = ((gprs.rdx & 0xFFFF_FFFF) << 32) | (gprs.rax & 0xFFFF_FFFF);
    let mut args = TdcallArgs::zeroed();
    args.r11 = u64::from(VMX_EXIT_MSR_WRITE);
    args.r12 = u64::from(msr);
    args.r13 = val;
    let expose = TDVMCALL_REG_R10 | TDVMCALL_REG_R11 | TDVMCALL_REG_R12 | TDVMCALL_REG_R13;
    td_vmcall(backend, expose, &mut args)?;
    if args.r10 != TDVMCALL_STATUS_SUCCESS {
        return Err(TdxError::VmcallFailed {
            subfunc: u64::from(VMX_EXIT_MSR_WRITE),
            status: args.r10,
        });
    }
    Ok(false)
}

fn handle_ve_io(
    backend: &mut impl TdcallBackend,
    ve_info: &TdVeInfo,
    gprs: &mut SavedExceptionGprs,
) -> Result<bool, TdxError> {
    let qual = ve_info.exit_qualification;
    let is_in = ((qual >> 3) & 1) != 0;
    let is_string = ((qual >> 4) & 1) != 0;
    let is_rep = ((qual >> 5) & 1) != 0;
    let is_imm = ((qual >> 6) & 1) != 0;
    let port = if is_imm {
        ((qual >> 16) & 0xFFFF) as u16
    } else {
        (gprs.rdx & 0xFFFF) as u16
    };
    let size_code = (qual & 0x7) as u8;
    let size = match size_code {
        0 => 1u8,
        1 => 2u8,
        3 => 4u8,
        _ => {
            return Err(TdxError::DisallowedIoPort {
                port,
                size: 0,
                is_in,
            });
        }
    };
    if is_string || is_rep || !is_allowed_tdx_io_port(port, size, is_in) {
        return Err(TdxError::DisallowedIoPort { port, size, is_in });
    }

    let mut args = TdcallArgs::zeroed();
    args.r11 = u64::from(VMX_EXIT_IO_INSTRUCTION);
    args.r12 = u64::from(size);
    // Note: VMX IO qual bit 3 is 0=OUT/1=IN, whereas GHCI v1.5 R13 is 0=READ/1=WRITE.
    args.r13 = if is_in {
        TDVMCALL_IO_READ
    } else {
        TDVMCALL_IO_WRITE
    };
    args.r14 = u64::from(port);
    if !is_in {
        args.r15 = match size {
            1 => gprs.rax & 0xFF,
            2 => gprs.rax & 0xFFFF,
            4 => gprs.rax & 0xFFFF_FFFF,
            _ => unreachable!(),
        };
    }
    let expose = TDVMCALL_REG_R10
        | TDVMCALL_REG_R11
        | TDVMCALL_REG_R12
        | TDVMCALL_REG_R13
        | TDVMCALL_REG_R14
        | TDVMCALL_REG_R15;
    td_vmcall(backend, expose, &mut args)?;
    if args.r10 != TDVMCALL_STATUS_SUCCESS {
        return Err(TdxError::VmcallFailed {
            subfunc: u64::from(VMX_EXIT_IO_INSTRUCTION),
            status: args.r10,
        });
    }
    if is_in {
        match size {
            1 => gprs.rax = (gprs.rax & !0xFF) | (args.r11 & 0xFF),
            2 => gprs.rax = (gprs.rax & !0xFFFF) | (args.r11 & 0xFFFF),
            4 => gprs.rax = args.r11 & 0xFFFF_FFFF,
            _ => unreachable!(),
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

fn handle_ve_mmio(
    backend: &mut impl TdcallBackend,
    policy: &VePolicy<'_>,
    mmio_decoder: &impl MmioAccessDecoder,
    origin: ExceptionOrigin,
    frame: &ExceptionFrame,
    ve_info: &TdVeInfo,
    gprs: &mut SavedExceptionGprs,
) -> Result<(u64, bool), TdxError> {
    let qual = ve_info.exit_qualification;
    let is_read = (qual & 1) != 0;
    let is_write = (qual & 2) != 0;
    let is_fetch = (qual & 4) != 0;
    if is_fetch || is_read == is_write {
        return Err(TdxError::DisallowedMmio {
            gpa: ve_info.guest_physical_address,
            size: 0,
            is_write,
        });
    }

    // Must access a shared GPA (never a faulting private RAM page).
    if !has_shared_gpa_bit(ve_info.guest_physical_address, policy.shared_gpa_bit) {
        return Err(TdxError::DisallowedMmio {
            gpa: ve_info.guest_physical_address,
            size: 0,
            is_write,
        });
    }
    let mmio_gpa = strip_shared_gpa_bit(ve_info.guest_physical_address, policy.shared_gpa_bit);

    let Some(access) = mmio_decoder.decode_mmio(frame, gprs, ve_info) else {
        return Err(TdxError::DisallowedMmio {
            gpa: mmio_gpa,
            size: 0,
            is_write,
        });
    };
    let next_rip = validate_next_rip(origin, frame.rip, u32::from(access.instr_len))?;
    if access.is_write != is_write || !matches!(access.size, 1 | 2 | 4 | 8) {
        return Err(TdxError::DisallowedMmio {
            gpa: mmio_gpa,
            size: access.size,
            is_write,
        });
    }
    let size_u64 = u64::from(access.size);
    if (mmio_gpa & (size_u64 - 1)) != 0 {
        return Err(TdxError::DisallowedMmio {
            gpa: mmio_gpa,
            size: access.size,
            is_write,
        });
    }
    let mmio_range = HpaRange::new(mmio_gpa, size_u64);
    if mmio_range.end().is_none_or(|e| e > policy.shared_gpa_bit)
        || !policy
            .allowed_mmio
            .iter()
            .any(|win| win.contains_range(&mmio_range))
        || !is_range_disjoint_from_private_regions(policy.map, mmio_range)
        || mmio_range.overlaps(&policy.map.swiotlb)
    {
        return Err(TdxError::DisallowedMmio {
            gpa: mmio_gpa,
            size: access.size,
            is_write,
        });
    }

    let mut args = TdcallArgs::zeroed();
    args.r11 = u64::from(VMX_EXIT_EPT_VIOLATION);
    args.r12 = size_u64;
    args.r13 = if is_write {
        TDVMCALL_MMIO_WRITE
    } else {
        TDVMCALL_MMIO_READ
    };
    args.r14 = mmio_gpa | policy.shared_gpa_bit;
    if is_write {
        args.r15 = match access.size {
            1 => access.write_data & 0xFF,
            2 => access.write_data & 0xFFFF,
            4 => access.write_data & 0xFFFF_FFFF,
            8 => access.write_data,
            _ => unreachable!(),
        };
    }
    let expose = TDVMCALL_REG_R10
        | TDVMCALL_REG_R11
        | TDVMCALL_REG_R12
        | TDVMCALL_REG_R13
        | TDVMCALL_REG_R14
        | TDVMCALL_REG_R15;
    td_vmcall(backend, expose, &mut args)?;
    if args.r10 != TDVMCALL_STATUS_SUCCESS {
        return Err(TdxError::VmcallFailed {
            subfunc: u64::from(VMX_EXIT_EPT_VIOLATION),
            status: args.r10,
        });
    }
    if !is_write {
        access.dst_reg.store_into(gprs, access.size, args.r11);
        Ok((next_rip, true))
    } else {
        Ok((next_rip, false))
    }
}

/// Converts a [`VeOutcome`] into `HV07`'s [`ExceptionAction`], failing closed
/// whenever a handled exit required GPR writeback that cannot flow through
/// `HV07`'s immutable `&SavedExceptionGprs` hook.
#[must_use]
pub const fn ve_outcome_to_exception_action(outcome: VeOutcome) -> ExceptionAction {
    match outcome {
        VeOutcome::Handled {
            next_rip,
            gprs_modified: false,
        } => ExceptionAction::AdvanceRip { next_rip },
        VeOutcome::Handled {
            gprs_modified: true,
            next_rip: _,
        }
        | VeOutcome::FatalNestedVe
        | VeOutcome::FatalRejected(_) => ExceptionAction::FatalHvPanic {
            vector: ExceptionVector::VirtualizationException,
            error_code: 0,
        },
    }
}

static PREV_EXCEPTION_GPRS_HOOK: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Installs the `#VE` (vector `20`) exception hook via `HV07`'s
/// `swap_exception_gprs_hook`, preserving any previously installed hook (such
/// as `HV14`'s `run_user_exception_hook`).
pub fn install_ve_exception_hook() {
    match crate::exceptions::swap_exception_gprs_hook(Some(ve_exception_gprs_hook)) {
        Some(prev) if prev as *const () == ve_exception_gprs_hook as *const () => {}
        Some(prev) => {
            PREV_EXCEPTION_GPRS_HOOK.store(prev as *const () as *mut (), Ordering::Release);
        }
        None => {
            PREV_EXCEPTION_GPRS_HOOK.store(core::ptr::null_mut(), Ordering::Release);
        }
    }
}

/// Default `HV07` `ExceptionGprsHook` intercepting vector `20` (`#VE`).
///
/// On non-TDX targets or outside bare-metal TDX initialization, vector `20`
/// fails closed (`FatalHvPanic`) rather than silently resuming with stale GPRs.
pub fn ve_exception_gprs_hook(
    frame: &ExceptionFrame,
    gprs: &SavedExceptionGprs,
) -> Option<ExceptionAction> {
    if frame.vector != u64::from(ExceptionVector::VirtualizationException.as_u8()) {
        let ptr = PREV_EXCEPTION_GPRS_HOOK.load(Ordering::Acquire);
        if !ptr.is_null() {
            // Safety: PREV_EXCEPTION_GPRS_HOOK only stores ExceptionGprsHook fn pointers.
            let prev: ExceptionGprsHook = unsafe { core::mem::transmute(ptr) };
            return prev(frame, gprs);
        }
        return None;
    }

    let _ = gprs;
    // Fail closed on any `#VE` until `#122`'s mutable `VcExceptionHook` path is
    // reused for vector `20` and a verified `VePolicy` is registered.
    Some(ExceptionAction::FatalHvPanic {
        vector: ExceptionVector::VirtualizationException,
        error_code: 0,
    })
}

/// Bare-metal Intel TDX `TDCALL` backend and runtime probe.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod arch {
    use core::arch::global_asm;
    use core::mem::offset_of;

    use super::{is_tdx_guest_with, TdcallArgs, TdcallBackend};
    use crate::entry_area::{TrampolineMeta, ENTRY_AREA_META_VA};
    use crate::smp::cpuid_count;

    global_asm!(
        r#"
        .section .text.tdcall, "ax", @progbits
        .p2align 4
        .global cvm_hv_tdcall_raw
        // System V ABI: rdi = leaf (u64), rsi = args_ptr (*mut TdcallArgs) -> rax = status
        cvm_hv_tdcall_raw:
            push rbx
            push rbp
            push r12
            push r13
            push r14
            push r15
            push rsi

            mov rax, rdi
            mov rcx, qword ptr [rsi + {off_rcx}]
            mov rdx, qword ptr [rsi + {off_rdx}]
            mov r8,  qword ptr [rsi + {off_r8}]
            mov r9,  qword ptr [rsi + {off_r9}]
            mov r10, qword ptr [rsi + {off_r10}]
            mov r11, qword ptr [rsi + {off_r11}]
            mov r12, qword ptr [rsi + {off_r12}]
            mov r13, qword ptr [rsi + {off_r13}]
            mov r14, qword ptr [rsi + {off_r14}]
            mov r15, qword ptr [rsi + {off_r15}]
            mov rbx, qword ptr [rsi + {off_rbx}]
            mov rdi, qword ptr [rsi + {off_rdi}]
            mov rsi, qword ptr [rsi + {off_rsi}]
            xor ebp, ebp

            // Architectural `tdcall` opcode (0x66 0x0F 0x01 0xCC).
            .byte 0x66, 0x0f, 0x01, 0xcc

            // Preserve return status in rax while retrieving args_ptr from stack.
            push rax
            mov rax, qword ptr [rsp + 8]
            mov qword ptr [rax + {off_rcx}], rcx
            mov qword ptr [rax + {off_rdx}], rdx
            mov qword ptr [rax + {off_r8}],  r8
            mov qword ptr [rax + {off_r9}],  r9
            mov qword ptr [rax + {off_r10}], r10
            mov qword ptr [rax + {off_r11}], r11
            mov qword ptr [rax + {off_r12}], r12
            mov qword ptr [rax + {off_r13}], r13
            mov qword ptr [rax + {off_r14}], r14
            mov qword ptr [rax + {off_r15}], r15
            mov qword ptr [rax + {off_rbx}], rbx
            mov qword ptr [rax + {off_rdi}], rdi
            mov qword ptr [rax + {off_rsi}], rsi
            pop rax

            pop rsi
            pop r15
            pop r14
            pop r13
            pop r12
            pop rbp
            pop rbx
            ret
        "#,
        off_rcx = const offset_of!(TdcallArgs, rcx),
        off_rdx = const offset_of!(TdcallArgs, rdx),
        off_r8 = const offset_of!(TdcallArgs, r8),
        off_r9 = const offset_of!(TdcallArgs, r9),
        off_r10 = const offset_of!(TdcallArgs, r10),
        off_r11 = const offset_of!(TdcallArgs, r11),
        off_r12 = const offset_of!(TdcallArgs, r12),
        off_r13 = const offset_of!(TdcallArgs, r13),
        off_r14 = const offset_of!(TdcallArgs, r14),
        off_r15 = const offset_of!(TdcallArgs, r15),
        off_rbx = const offset_of!(TdcallArgs, rbx),
        off_rdi = const offset_of!(TdcallArgs, rdi),
        off_rsi = const offset_of!(TdcallArgs, rsi),
    );

    extern "C" {
        fn cvm_hv_tdcall_raw(leaf: u64, args: *mut TdcallArgs) -> u64;
    }

    /// Bare-metal [`TdcallBackend`] executing the architectural `tdcall` instruction.
    ///
    /// Construction is restricted to `pub(crate)` and [`Self::tdcall`] enforces
    /// an explicit leaf allowlist plus [`sanitize_vmcall_args`] for `TDG.VP.VMCALL`
    /// so external safe callers cannot invoke arbitrary or unsanitized leaves.
    #[derive(Clone, Copy, Debug)]
    pub struct HardwareTdcallBackend(());

    impl HardwareTdcallBackend {
        /// Creates a bare-metal [`HardwareTdcallBackend`] inside `cvm-hv`.
        #[allow(dead_code)]
        #[must_use]
        pub(crate) const fn new() -> Self {
            Self(())
        }
    }

    impl TdcallBackend for HardwareTdcallBackend {
        fn tdcall(&mut self, leaf: u64, args: &mut TdcallArgs) -> u64 {
            match leaf {
                super::TDG_VP_INFO
                | super::TDG_VP_VEINFO_GET
                | super::TDG_MR_REPORT
                | super::TDG_MEM_PAGE_ACCEPT => {}
                super::TDG_VP_VMCALL => match super::sanitize_vmcall_args(args.rcx, *args) {
                    Ok(sanitized) => *args = sanitized,
                    Err(_) => return super::TDX_OPERAND_INVALID,
                },
                _ => return super::TDX_OPERAND_INVALID,
            }
            // Safety: `leaf` is strictly allowlisted above, `TDG.VP.VMCALL` arguments
            // have been sanitized against `TDVMCALL_ALLOWED_EXPOSE_MASK`, and `args`
            // is a valid exclusively owned `TdcallArgs`.
            unsafe { cvm_hv_tdcall_raw(leaf, args as *mut TdcallArgs) }
        }
    }

    /// Runtime probe returning `true` only when executing inside an Intel TDX guest.
    #[must_use]
    pub fn is_tdx_guest() -> bool {
        is_tdx_guest_with(cpuid_count)
    }

    /// Reads the current physical core ID from `ENTRY_AREA_META_VA` with zero
    /// `GSBASE` reliance.
    #[must_use]
    pub fn current_core_id_from_entry_area() -> usize {
        let ptr = (ENTRY_AREA_META_VA + offset_of!(TrampolineMeta, core_id) as u64) as *const u64;
        // Safety: ENTRY_AREA_META_VA maps this core's read/write TrampolineMeta page
        // in both `hv_cr3[c]` and every guest CR3.
        unsafe { core::ptr::read_volatile(ptr) as usize }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::BTreeMap;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::entry_area::{HV_CODE64_SELECTOR, USER_CODE64_SELECTOR};
    use crate::partition_map::{
        PartitionKind, PartitionSlice, PtFramePool, StaticPartitionMap, AGENT_FIXED_KERNEL_MEM,
        MAX_P0_WORKERS, MAX_PARTITIONS,
    };

    const HV_BASE: u64 = 0x0020_0000;
    const HV_LEN: u64 = 8 * 1024 * 1024;
    const SWIOTLB_BASE: u64 = 0x00A0_0000;
    const SWIOTLB_LEN: u64 = 64 * 1024 * 1024;
    const PT_POOL_BASE: u64 = 0x04A0_0000;
    const PT_POOL_LEN: u64 = 6 * 1024 * 1024;
    const P0_BASE: u64 = 0x0500_0000;
    const P0_LEN: u64 = 16 * 1024 * 1024;
    const AGENT1_BASE: u64 = 0x0600_0000;
    const AGENT1_LEN: u64 = 64 * 1024 * 1024;
    const MMIO_WIN_BASE: u64 = 0x0000_0000_FE00_0000;
    const MMIO_WIN_LEN: u64 = 0x0000_0000_0010_0000;

    fn test_map() -> StaticPartitionMap {
        let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;
        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(P0_BASE, P0_LEN),
            dma_offset: 0,
            kernel_typed_len: 0,
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 512,
        });
        partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(AGENT1_BASE, AGENT1_LEN),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 1,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 512,
        });
        StaticPartitionMap {
            hv_reserved: HpaRange::new(HV_BASE, HV_LEN),
            swiotlb: HpaRange::new(SWIOTLB_BASE, SWIOTLB_LEN),
            pt_pool: PtFramePool::new(HpaRange::new(PT_POOL_BASE, PT_POOL_LEN)),
            p0_worker_cores,
            p0_worker_count: 1,
            total_cores: 2,
            partitions,
            partition_count: 2,
        }
    }

    struct MockTdcallBackend {
        calls: Vec<(u64, TdcallArgs)>,
        responses: Vec<(u64, TdcallArgs)>,
    }

    impl MockTdcallBackend {
        fn with_responses(responses: Vec<(u64, TdcallArgs)>) -> Self {
            Self {
                calls: Vec::new(),
                responses,
            }
        }
    }

    impl TdcallBackend for MockTdcallBackend {
        fn tdcall(&mut self, leaf: u64, args: &mut TdcallArgs) -> u64 {
            self.calls.push((leaf, *args));
            let (status, out) = self
                .responses
                .drain(0..1)
                .next()
                .expect("unexpected extra tdcall");
            *args = out;
            status
        }
    }

    struct MockPtMem {
        frames: BTreeMap<u64, [u64; ENTRIES_PER_TABLE]>,
        live: BTreeMap<u64, u16>,
    }

    impl MockPtMem {
        fn new() -> Self {
            Self {
                frames: BTreeMap::new(),
                live: BTreeMap::new(),
            }
        }

        fn insert_zeroed(&mut self, hpa: u64) {
            self.frames.insert(hpa, [0u64; ENTRIES_PER_TABLE]);
            self.live.insert(hpa, 0);
        }
    }

    impl PageTableMemory for MockPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<u64, HvStatus> {
            Err(HvStatus::Enomem)
        }

        fn free_frame(&mut self, _frame_hpa: u64) {}

        fn read_entry(&self, table_hpa: u64, index: usize) -> u64 {
            self.frames[&table_hpa][index]
        }

        fn write_entry(&mut self, table_hpa: u64, index: usize, entry: u64) {
            self.frames.get_mut(&table_hpa).unwrap()[index] = entry;
        }

        fn live_count(&self, table_hpa: u64) -> u16 {
            self.live[&table_hpa]
        }

        fn set_live_count(&mut self, table_hpa: u64, count: u16) {
            *self.live.get_mut(&table_hpa).unwrap() = count;
        }
    }

    fn supervisor_frame(rip: u64) -> ExceptionFrame {
        ExceptionFrame {
            vector: u64::from(ExceptionVector::VirtualizationException.as_u8()),
            error_code: 0,
            rip,
            cs: u64::from(HV_CODE64_SELECTOR),
            rflags: 0x202,
            rsp: 0xFFFF_FFFF_C002_1FF0,
            ss: 0x10,
            cr2: 0,
            saved_cr3: 0x1000,
            from_user: 0,
        }
    }

    #[test]
    fn tdx_cpuid_detection_checks_max_leaf_and_signature() {
        let non_tdx = |leaf: u32, _sub: u32| match leaf {
            0 => CpuidResult {
                eax: 0x20,
                ebx: 0,
                ecx: 0,
                edx: 0,
            },
            _ => CpuidResult {
                eax: 0,
                ebx: TDX_CPUID_EBX,
                ecx: TDX_CPUID_ECX,
                edx: TDX_CPUID_EDX,
            },
        };
        assert!(!is_tdx_guest_with(non_tdx));

        let wrong_sig = |leaf: u32, _sub: u32| match leaf {
            0 => CpuidResult {
                eax: 0x21,
                ebx: 0,
                ecx: 0,
                edx: 0,
            },
            _ => CpuidResult {
                eax: 0,
                ebx: TDX_CPUID_EBX,
                ecx: 0,
                edx: TDX_CPUID_EDX,
            },
        };
        assert!(!is_tdx_guest_with(wrong_sig));

        let tdx = |leaf: u32, _sub: u32| match leaf {
            0 => CpuidResult {
                eax: 0x21,
                ebx: 0,
                ecx: 0,
                edx: 0,
            },
            TDX_CPUID_LEAF => CpuidResult {
                eax: 0,
                ebx: TDX_CPUID_EBX,
                ecx: TDX_CPUID_ECX,
                edx: TDX_CPUID_EDX,
            },
            _ => CpuidResult {
                eax: 0,
                ebx: 0,
                ecx: 0,
                edx: 0,
            },
        };
        assert!(is_tdx_guest_with(tdx));
    }

    #[test]
    fn td_vp_info_derives_shared_bit_for_48_and_52_and_rejects_invalid_gpaw() {
        assert_eq!(tdx_shared_gpa_bit(48), Ok(1u64 << 47));
        assert_eq!(tdx_shared_gpa_bit(52), Ok(1u64 << 51));
        for bad in [0u8, 36, 47, 49, 51, 53, 64] {
            assert_eq!(
                tdx_shared_gpa_bit(bad),
                Err(TdxError::UnsupportedGpaw(bad as u64))
            );
        }

        let mut backend48 = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                rcx: 48,
                rdx: TDX_ATTR_SEPT_VE_DISABLE,
                r8: (4u64 << 32) | 2,
                r9: 1,
                ..TdcallArgs::zeroed()
            },
        )]);
        let info48 = td_vp_info(&mut backend48).expect("gpaw 48 valid");
        assert_eq!(info48.gpaw, 48);
        assert_eq!(info48.shared_gpa_bit, 1u64 << 47);
        assert_eq!(info48.private_gpa_mask, (1u64 << 47) - 1);
        assert!(!info48.is_debug_td());
        assert!(info48.has_sept_ve_disable());
        assert_eq!(info48.num_vcpus, 2);
        assert_eq!(info48.max_vcpus, 4);
        assert_eq!(info48.vcpu_index, 1);

        let mut backend52 = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                rcx: 52,
                rdx: TDX_ATTR_DEBUG,
                ..TdcallArgs::zeroed()
            },
        )]);
        let info52 = td_vp_info(&mut backend52).expect("gpaw 52 valid");
        assert_eq!(info52.gpaw, 52);
        assert_eq!(info52.shared_gpa_bit, 1u64 << 51);
        assert!(info52.is_debug_td());

        for bad_rcx in [0u64, 47, 49, 50, 53, (1u64 << 8) | 48] {
            let mut bad_backend = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: bad_rcx,
                    ..TdcallArgs::zeroed()
                },
            )]);
            assert_eq!(
                td_vp_info(&mut bad_backend),
                Err(TdxError::UnsupportedGpaw(bad_rcx))
            );
        }
    }

    #[test]
    fn accept_private_range_splits_2m_and_handles_already_accepted_and_busy() {
        let shared = 1u64 << 47;
        let start = 0x0040_0000; // 2 MiB-aligned
        let mut responses = Vec::new();
        // First call: 2 MiB attempt -> BUSY, then retry -> SIZE_MISMATCH
        responses.push((TDX_OPERAND_BUSY | 1, TdcallArgs::zeroed()));
        responses.push((TDX_PAGE_SIZE_MISMATCH | 1, TdcallArgs::zeroed()));
        // 512 x 4 KiB fallback: even pages succeed, odd pages already accepted.
        for i in 0..PAGES_PER_2M {
            let st = if i % 2 == 0 {
                TDX_SUCCESS
            } else {
                TDX_PAGE_ALREADY_ACCEPTED | 0x2
            };
            responses.push((st, TdcallArgs::zeroed()));
        }

        let mut backend = MockTdcallBackend::with_responses(responses);
        let stats = accept_private_range(&mut backend, shared, start, LARGE_PAGE_SIZE)
            .expect("split accept succeeds");
        assert_eq!(stats.accepted_2m, 0);
        assert_eq!(stats.splits_2m_to_4k, 1);
        assert_eq!(stats.busy_retries, 1);
        assert_eq!(stats.accepted_4k, 256);
        assert_eq!(stats.already_accepted, 256);
        assert_eq!(backend.calls.len(), 2 + PAGES_PER_2M);
        assert_eq!(backend.calls[0].1.rcx, start | TDX_PAGE_LEVEL_2M);
        assert_eq!(backend.calls[2].1.rcx, start | TDX_PAGE_LEVEL_4K);
        assert_eq!(
            backend.calls[2 + PAGES_PER_2M - 1].1.rcx,
            (start + (PAGES_PER_2M as u64 - 1) * PAGE_SIZE) | TDX_PAGE_LEVEL_4K
        );

        // Reject shared-GPA bit on accept.
        let mut noop = MockTdcallBackend::with_responses(vec![]);
        assert!(matches!(
            accept_private_range(&mut noop, shared, start | shared, PAGE_SIZE),
            Err(TdxError::UnexpectedSharedBitPolarity {
                expected_shared: false,
                ..
            })
        ));
        assert!(noop.calls.is_empty());

        // Reject persistent busy beyond retry cap.
        let busy_resps =
            vec![(TDX_OPERAND_BUSY, TdcallArgs::zeroed()); MAX_ACCEPT_BUSY_RETRIES + 1];
        let mut busy_backend = MockTdcallBackend::with_responses(busy_resps);
        assert_eq!(
            accept_private_range(&mut busy_backend, shared, start, PAGE_SIZE),
            Err(TdxError::AcceptBusyLimitExceeded { gpa: start })
        );
    }

    #[test]
    fn map_gpa_confined_strictly_to_swiotlb_with_bounded_retries() {
        let map = test_map();
        let shared = 1u64 << 47;

        // Valid SWIOTLB conversion succeeds with partial retry offset.
        let mut backend = MockTdcallBackend::with_responses(vec![
            (
                TDX_SUCCESS,
                TdcallArgs {
                    r10: TDVMCALL_STATUS_RETRY,
                    r11: (SWIOTLB_BASE + PAGE_SIZE) | shared,
                    ..TdcallArgs::zeroed()
                },
            ),
            (
                TDX_SUCCESS,
                TdcallArgs {
                    r10: TDVMCALL_STATUS_SUCCESS,
                    ..TdcallArgs::zeroed()
                },
            ),
        ]);
        let stats = map_swiotlb_to_shared(&mut backend, &map, shared, SWIOTLB_BASE, 4 * PAGE_SIZE)
            .expect("swiotlb map succeeds");
        assert_eq!(stats.calls, 2);
        assert_eq!(stats.retries, 1);
        assert_eq!(backend.calls[0].1.r12, SWIOTLB_BASE | shared);
        assert_eq!(backend.calls[0].1.r13, 4 * PAGE_SIZE);
        assert_eq!(backend.calls[1].1.r12, (SWIOTLB_BASE + PAGE_SIZE) | shared);
        assert_eq!(backend.calls[1].1.r13, 3 * PAGE_SIZE);

        // Reject HV, PT-pool, P0, Agent, partial overlap, unaligned, overflow.
        let forbidden = [
            (HV_BASE, PAGE_SIZE),
            (PT_POOL_BASE, PAGE_SIZE),
            (P0_BASE, PAGE_SIZE),
            (AGENT1_BASE, PAGE_SIZE),
            (SWIOTLB_BASE - PAGE_SIZE, 2 * PAGE_SIZE),
            (SWIOTLB_BASE + SWIOTLB_LEN - PAGE_SIZE, 2 * PAGE_SIZE),
            (SWIOTLB_BASE + 16, PAGE_SIZE),
            (SWIOTLB_BASE, 0),
            (u64::MAX - PAGE_SIZE + 1, 2 * PAGE_SIZE),
        ];
        for (gpa, len) in forbidden {
            let mut noop = MockTdcallBackend::with_responses(vec![]);
            assert!(
                map_swiotlb_to_shared(&mut noop, &map, shared, gpa, len).is_err(),
                "expected rejection for gpa={gpa:#x} len={len:#x}"
            );
            assert!(noop.calls.is_empty());
        }

        // Livelock retry cap rejects infinite retries from hostile L0.
        let retry_resps = vec![
            (
                TDX_SUCCESS,
                TdcallArgs {
                    r10: TDVMCALL_STATUS_RETRY,
                    r11: SWIOTLB_BASE | shared,
                    ..TdcallArgs::zeroed()
                },
            );
            MAX_MAP_GPA_RETRIES + 1
        ];
        let mut livelock = MockTdcallBackend::with_responses(retry_resps);
        assert_eq!(
            map_swiotlb_to_shared(&mut livelock, &map, shared, SWIOTLB_BASE, 2 * PAGE_SIZE),
            Err(TdxError::MapGpaRetryLimitExceeded {
                retries: MAX_MAP_GPA_RETRIES
            })
        );

        // Hostile L0 flipping shared-bit polarity on retry is rejected.
        let mut flip = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                r10: TDVMCALL_STATUS_RETRY,
                r11: SWIOTLB_BASE + PAGE_SIZE, // missing shared bit!
                ..TdcallArgs::zeroed()
            },
        )]);
        assert!(matches!(
            map_swiotlb_to_shared(&mut flip, &map, shared, SWIOTLB_BASE, 2 * PAGE_SIZE),
            Err(TdxError::InvalidMapGpaRetry { .. })
        ));

        // Reclaim back to private executes MapGPA(private) then TDG.MEM.PAGE.ACCEPT.
        let mut reclaim_backend = MockTdcallBackend::with_responses(vec![
            (TDX_SUCCESS, TdcallArgs::zeroed()),
            (TDX_SUCCESS, TdcallArgs::zeroed()),
        ]);
        let (mstats, astats) =
            reclaim_swiotlb_to_private(&mut reclaim_backend, &map, shared, SWIOTLB_BASE, PAGE_SIZE)
                .expect("reclaim succeeds");
        assert_eq!(mstats.calls, 1);
        assert_eq!(astats.accepted_4k, 1);
        assert_eq!(reclaim_backend.calls[0].1.r12, SWIOTLB_BASE);
    }

    #[test]
    fn private_pte_and_page_table_tree_reject_shared_bit() {
        let map = test_map();
        let shared48 = 1u64 << 47;
        let shared52 = 1u64 << 51;

        assert_eq!(
            validate_private_pte(P0_BASE | PTE_PRESENT, shared48),
            Ok(())
        );
        assert!(matches!(
            validate_private_pte(P0_BASE | shared48 | PTE_PRESENT, shared48),
            Err(TdxError::SharedBitInPrivatePte { .. })
        ));
        assert!(matches!(
            validate_private_pte(P0_BASE | shared52 | PTE_PRESENT, shared52),
            Err(TdxError::SharedBitInPrivatePte { .. })
        ));
        // Bits 51:48 above shared_bit under GPAW=48 must be rejected on private PTEs.
        for bit in 48..=51 {
            let high_bit = 1u64 << bit;
            assert!(matches!(
                validate_private_pte(P0_BASE | high_bit | PTE_PRESENT, shared48),
                Err(TdxError::SharedBitInPrivatePte { .. })
            ));
        }

        // Shared leaf policy allows ONLY L0_SWIOTLB leaf frames (never intermediate).
        assert_eq!(
            validate_pte_shared_bit_policy(
                SWIOTLB_BASE | shared48 | PTE_PRESENT,
                shared48,
                map.swiotlb,
                1
            ),
            Ok(())
        );
        // 2 MiB shared leaf inside SWIOTLB succeeds, including when PAT (bit 12) is set.
        const PTE_HUGE_PAT: u64 = 1 << 12;
        assert_eq!(
            validate_pte_shared_bit_policy(
                SWIOTLB_BASE | PTE_HUGE | PTE_HUGE_PAT | shared48 | PTE_PRESENT,
                shared48,
                map.swiotlb,
                2
            ),
            Ok(())
        );
        // 2 MiB shared leaf with reserved address bits (20:13) rejected.
        assert!(matches!(
            validate_pte_shared_bit_policy(
                SWIOTLB_BASE | PTE_HUGE | (1 << 13) | shared48 | PTE_PRESENT,
                shared48,
                map.swiotlb,
                2
            ),
            Err(TdxError::InvalidHugePteReservedBits { level: 2, .. })
        ));
        // 1 GiB PDPT huge leaf (level 3) and PML4 huge entry (level 4) rejected.
        assert!(matches!(
            validate_pte_shared_bit_policy(
                SWIOTLB_BASE | PTE_HUGE | shared48 | PTE_PRESENT,
                shared48,
                map.swiotlb,
                3
            ),
            Err(TdxError::UnsupportedHugePageLevel { level: 3, .. })
        ));
        assert!(matches!(
            validate_pte_shared_bit_policy(
                SWIOTLB_BASE | PTE_HUGE | shared48 | PTE_PRESENT,
                shared48,
                map.swiotlb,
                4
            ),
            Err(TdxError::UnsupportedHugePageLevel { level: 4, .. })
        ));
        // Invalid levels rejected.
        assert_eq!(
            validate_pte_shared_bit_policy(P0_BASE | PTE_PRESENT, shared48, map.swiotlb, 0),
            Err(TdxError::InvalidPageTableLevel(0))
        );
        assert_eq!(
            validate_pte_shared_bit_policy(P0_BASE | PTE_PRESENT, shared48, map.swiotlb, 5),
            Err(TdxError::InvalidPageTableLevel(5))
        );
        // Intermediate entry with shared_bit or bits 51:48 rejected.
        assert!(matches!(
            validate_pte_shared_bit_policy(
                SWIOTLB_BASE | shared48 | PTE_PRESENT,
                shared48,
                map.swiotlb,
                2
            ),
            Err(TdxError::SharedBitInPrivatePte { .. })
        ));
        assert!(matches!(
            validate_pte_shared_bit_policy(
                P0_BASE | (1u64 << 49) | PTE_PRESENT,
                shared48,
                map.swiotlb,
                1
            ),
            Err(TdxError::SharedBitInPrivatePte { .. })
        ));
        assert!(matches!(
            validate_pte_shared_bit_policy(
                SWIOTLB_BASE | shared48 | (1u64 << 50) | PTE_PRESENT,
                shared48,
                map.swiotlb,
                1
            ),
            Err(TdxError::SharedBitInPrivatePte { .. })
        ));
        assert!(matches!(
            validate_pte_shared_bit_policy(
                P0_BASE | shared48 | PTE_PRESENT,
                shared48,
                map.swiotlb,
                1
            ),
            Err(TdxError::SharedPteOutsideSwiotlb { .. })
        ));

        // Full 4-level tree walk catches poisoned leaf, high bits on root_hpa, and bits 51:48.
        let mut pt = MockPtMem::new();
        pt.insert_zeroed(0x10_0000);
        pt.insert_zeroed(0x10_1000);
        pt.insert_zeroed(0x10_2000);
        pt.insert_zeroed(0x10_3000);
        pt.write_entry(0x10_0000, 0, 0x10_1000 | PTE_PRESENT);
        pt.write_entry(0x10_1000, 0, 0x10_2000 | PTE_PRESENT);
        pt.write_entry(0x10_2000, 0, 0x10_3000 | PTE_PRESENT);
        pt.write_entry(0x10_3000, 5, P0_BASE | PTE_PRESENT);
        assert_eq!(
            validate_private_page_table_tree(&pt, 0x10_0000, shared48, 64),
            Ok(4)
        );
        assert!(matches!(
            validate_private_page_table_tree(&pt, 0x10_0000 | (1u64 << 48), shared48, 64),
            Err(TdxError::InvalidPageTableRoot(_))
        ));
        pt.write_entry(0x10_3000, 5, P0_BASE | shared48 | PTE_PRESENT);
        assert!(matches!(
            validate_private_page_table_tree(&pt, 0x10_0000, shared48, 64),
            Err(TdxError::SharedBitInPrivatePte { .. })
        ));
        pt.write_entry(0x10_3000, 5, P0_BASE | (1u64 << 50) | PTE_PRESENT);
        assert!(matches!(
            validate_private_page_table_tree(&pt, 0x10_0000, shared48, 64),
            Err(TdxError::SharedBitInPrivatePte { .. })
        ));
    }

    #[test]
    fn vmcall_sanitizes_all_non_exposed_gprs_and_rejects_bad_mask() {
        let secret = 0xDEAD_BEEF_CAFE_BABEu64;
        let dirty = TdcallArgs {
            rcx: 0,
            rdx: secret,
            r8: secret,
            r9: secret,
            r10: secret,
            r11: TDVMCALL_GET_TD_VM_CALL_INFO,
            r12: secret,
            r13: secret,
            r14: secret,
            r15: secret,
            rbx: secret,
            rdi: secret,
            rsi: secret,
        };
        let clean = sanitize_vmcall_args(TDVMCALL_REG_R10 | TDVMCALL_REG_R11, dirty)
            .expect("sanitize succeeds");
        assert_eq!(clean.rcx, TDVMCALL_REG_R10 | TDVMCALL_REG_R11);
        assert_eq!(clean.r11, TDVMCALL_GET_TD_VM_CALL_INFO);
        assert_eq!(clean.rdx, 0);
        assert_eq!(clean.rbx, 0);
        assert_eq!(clean.rsi, 0);
        assert_eq!(clean.rdi, 0);
        assert_eq!(clean.r8, 0);
        assert_eq!(clean.r9, 0);
        assert_eq!(clean.r12, 0);
        assert_eq!(clean.r13, 0);
        assert_eq!(clean.r14, 0);
        assert_eq!(clean.r15, 0);

        // Reject exposing RBP, RSP, RAX, RCX, or XMM bits.
        for bad in [1u64 << 0, 1u64 << 1, 1u64 << 4, 1u64 << 5, 1u64 << 16] {
            assert_eq!(
                sanitize_vmcall_args(bad, dirty),
                Err(TdxError::InvalidExposeMask(bad))
            );
        }
    }

    #[test]
    fn ve_handles_cpuid_msr_mmio_and_fails_closed_on_nested_and_disallowed() {
        let map = test_map();
        let shared = 1u64 << 47;
        let allowed_mmio = [HpaRange::new(MMIO_WIN_BASE, MMIO_WIN_LEN)];
        let policy = VePolicy {
            map: &map,
            shared_gpa_bit: shared,
            allowed_mmio: &allowed_mmio,
        };
        let tracker = VeNestingTracker::new();
        let frame = supervisor_frame(0xFFFF_FFFF_8010_0000);

        // 1. CPUID #VE: advances RIP by instr_len=2 and updates EAX/EBX/ECX/EDX.
        let mut backend = MockTdcallBackend::with_responses(vec![
            (
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_CPUID),
                    r10: 2,
                    ..TdcallArgs::zeroed()
                },
            ),
            (
                TDX_SUCCESS,
                TdcallArgs {
                    r10: TDVMCALL_STATUS_SUCCESS,
                    r12: 0x1111_2222,
                    r13: 0x3333_4444,
                    r14: 0x5555_6666,
                    r15: 0x7777_8888,
                    ..TdcallArgs::zeroed()
                },
            ),
        ]);
        let mut gprs = SavedExceptionGprs {
            rax: 0x4000_0000,
            rcx: 0x00,
            ..SavedExceptionGprs::default()
        };
        let outcome = handle_ve_with_backend(
            0,
            &tracker,
            &mut backend,
            &policy,
            &DenyAllMmioDecoder,
            &frame,
            &mut gprs,
        );
        assert_eq!(
            outcome,
            VeOutcome::Handled {
                next_rip: frame.rip + 2,
                gprs_modified: true
            }
        );
        assert_eq!(gprs.rax, 0x1111_2222);
        assert_eq!(gprs.rbx, 0x3333_4444);
        assert_eq!(gprs.rcx, 0x5555_6666);
        assert_eq!(gprs.rdx, 0x7777_8888);
        assert_eq!(
            ve_outcome_to_exception_action(outcome),
            ExceptionAction::FatalHvPanic {
                vector: ExceptionVector::VirtualizationException,
                error_code: 0
            }
        );

        // 2. Allowlisted WRMSR (EOI) returns gprs_modified=false -> AdvanceRip.
        let mut wrmsr_backend = MockTdcallBackend::with_responses(vec![
            (
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_MSR_WRITE),
                    r10: 2,
                    ..TdcallArgs::zeroed()
                },
            ),
            (
                TDX_SUCCESS,
                TdcallArgs {
                    r10: TDVMCALL_STATUS_SUCCESS,
                    ..TdcallArgs::zeroed()
                },
            ),
        ]);
        let mut wrmsr_gprs = SavedExceptionGprs {
            rcx: u64::from(MSR_IA32_X2APIC_EOI),
            rax: 0,
            rdx: 0,
            ..SavedExceptionGprs::default()
        };
        let wrmsr_out = handle_ve_with_backend(
            0,
            &tracker,
            &mut wrmsr_backend,
            &policy,
            &DenyAllMmioDecoder,
            &frame,
            &mut wrmsr_gprs,
        );
        assert_eq!(
            wrmsr_out,
            VeOutcome::Handled {
                next_rip: frame.rip + 2,
                gprs_modified: false
            }
        );
        assert_eq!(
            ve_outcome_to_exception_action(wrmsr_out),
            ExceptionAction::AdvanceRip {
                next_rip: frame.rip + 2
            }
        );

        // 3. Disallowed MSR (IA32_LSTAR) fails closed.
        let mut bad_msr_backend = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                rcx: u64::from(VMX_EXIT_MSR_WRITE),
                r10: 2,
                ..TdcallArgs::zeroed()
            },
        )]);
        let mut bad_msr_gprs = SavedExceptionGprs {
            rcx: 0xC000_0082,
            ..SavedExceptionGprs::default()
        };
        assert_eq!(
            handle_ve_with_backend(
                0,
                &tracker,
                &mut bad_msr_backend,
                &policy,
                &DenyAllMmioDecoder,
                &frame,
                &mut bad_msr_gprs,
            ),
            VeOutcome::FatalRejected(TdxError::DisallowedMsr {
                msr: 0xC000_0082,
                is_write: true
            })
        );

        // 4. Validated MMIO read inside allowed_mmio succeeds; private GPA fails.
        struct FixedMmioRead;
        impl MmioAccessDecoder for FixedMmioRead {
            fn decode_mmio(
                &self,
                _frame: &ExceptionFrame,
                _gprs: &SavedExceptionGprs,
                _ve_info: &TdVeInfo,
            ) -> Option<MmioAccess> {
                Some(MmioAccess {
                    size: 4,
                    is_write: false,
                    instr_len: 3,
                    write_data: 0,
                    dst_reg: MmioDstReg::Rax,
                })
            }
        }
        let mut mmio_backend = MockTdcallBackend::with_responses(vec![
            (
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_EPT_VIOLATION),
                    rdx: 1, // read
                    r9: (MMIO_WIN_BASE + 0x10) | shared,
                    r10: 0, // intentionally undefined/0: decoder supplies instr_len=3
                    ..TdcallArgs::zeroed()
                },
            ),
            (
                TDX_SUCCESS,
                TdcallArgs {
                    r10: TDVMCALL_STATUS_SUCCESS,
                    r11: 0x7472_6976,
                    ..TdcallArgs::zeroed()
                },
            ),
        ]);
        let mut mmio_gprs = SavedExceptionGprs::default();
        assert_eq!(
            handle_ve_with_backend(
                0,
                &tracker,
                &mut mmio_backend,
                &policy,
                &FixedMmioRead,
                &frame,
                &mut mmio_gprs,
            ),
            VeOutcome::Handled {
                next_rip: frame.rip + 3,
                gprs_modified: true
            }
        );
        assert_eq!(mmio_gprs.rax, 0x7472_6976);

        // Private GPA EPT violation rejected.
        let mut priv_ept = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                rcx: u64::from(VMX_EXIT_EPT_VIOLATION),
                rdx: 1,
                r9: P0_BASE, // missing shared bit
                r10: 3,
                ..TdcallArgs::zeroed()
            },
        )]);
        assert!(matches!(
            handle_ve_with_backend(
                0,
                &tracker,
                &mut priv_ept,
                &policy,
                &FixedMmioRead,
                &frame,
                &mut mmio_gprs,
            ),
            VeOutcome::FatalRejected(TdxError::DisallowedMmio { .. })
        ));

        // 5. Nested #VE halts fail-closed without issuing TDG.VP.VEINFO.GET.
        let _active = tracker.enter(0).expect("first #VE enters");
        let mut nested_backend = MockTdcallBackend::with_responses(vec![]);
        assert_eq!(
            handle_ve_with_backend(
                0,
                &tracker,
                &mut nested_backend,
                &policy,
                &DenyAllMmioDecoder,
                &frame,
                &mut mmio_gprs,
            ),
            VeOutcome::FatalNestedVe
        );
        assert!(nested_backend.calls.is_empty());
        drop(_active);

        // 6. Disallowed exit reasons (HLT, WBINVD, unknown) and invalid instr_len fail closed.
        for bad_reason in [VMX_EXIT_HLT, VMX_EXIT_WBINVD, 0x9999] {
            let mut bad_exit = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(bad_reason),
                    r10: 1,
                    ..TdcallArgs::zeroed()
                },
            )]);
            assert!(matches!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut bad_exit,
                    &policy,
                    &DenyAllMmioDecoder,
                    &frame,
                    &mut mmio_gprs,
                ),
                VeOutcome::FatalRejected(TdxError::DisallowedVeExit { .. })
            ));
        }

        // User-origin MSR denied.
        let user_frame = ExceptionFrame {
            cs: u64::from(USER_CODE64_SELECTOR),
            from_user: 1,
            rip: 0x40_0000,
            ..frame
        };
        let mut user_msr = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                rcx: u64::from(VMX_EXIT_MSR_READ),
                r10: 2,
                ..TdcallArgs::zeroed()
            },
        )]);
        assert_eq!(
            handle_ve_with_backend(
                0,
                &tracker,
                &mut user_msr,
                &policy,
                &DenyAllMmioDecoder,
                &user_frame,
                &mut mmio_gprs,
            ),
            VeOutcome::FatalRejected(TdxError::UserOriginDenied {
                exit_reason: VMX_EXIT_MSR_READ
            })
        );
    }

    #[test]
    fn ve_io_port_gated_by_test_console_feature() {
        let map = test_map();
        let shared = 1u64 << 47;
        let policy = VePolicy {
            map: &map,
            shared_gpa_bit: shared,
            allowed_mmio: &[],
        };
        let tracker = VeNestingTracker::new();
        let frame = supervisor_frame(0xFFFF_FFFF_8010_0000);
        // Immediate 1-byte OUT to COM1 (0x3F8): size=0, dir=0(OUT), imm=1, port=0x3F8.
        let qual = (1u64 << 6) | (u64::from(crate::COM1_PORT) << 16);
        let mut responses = vec![(
            TDX_SUCCESS,
            TdcallArgs {
                rcx: u64::from(VMX_EXIT_IO_INSTRUCTION),
                rdx: qual,
                r10: 2,
                ..TdcallArgs::zeroed()
            },
        )];
        if cfg!(feature = "test-console") {
            responses.push((
                TDX_SUCCESS,
                TdcallArgs {
                    r10: TDVMCALL_STATUS_SUCCESS,
                    ..TdcallArgs::zeroed()
                },
            ));
        }
        let mut backend = MockTdcallBackend::with_responses(responses);
        let mut gprs = SavedExceptionGprs {
            rax: u64::from(b'A'),
            ..SavedExceptionGprs::default()
        };
        let outcome = handle_ve_with_backend(
            0,
            &tracker,
            &mut backend,
            &policy,
            &DenyAllMmioDecoder,
            &frame,
            &mut gprs,
        );
        if cfg!(feature = "test-console") {
            assert_eq!(
                outcome,
                VeOutcome::Handled {
                    next_rip: frame.rip + 2,
                    gprs_modified: false
                }
            );
            assert_eq!(backend.calls[1].1.r13, TDVMCALL_IO_WRITE);
            assert_eq!(backend.calls[1].1.r14, u64::from(crate::COM1_PORT));
            assert_eq!(backend.calls[1].1.r15, u64::from(b'A'));
        } else {
            assert_eq!(
                outcome,
                VeOutcome::FatalRejected(TdxError::DisallowedIoPort {
                    port: crate::COM1_PORT,
                    size: 1,
                    is_in: false
                })
            );
        }
    }

    #[test]
    fn ve_origin_mismatch_fails_closed() {
        let map = test_map();
        let shared = 1u64 << 47;
        let policy = VePolicy {
            map: &map,
            shared_gpa_bit: shared,
            allowed_mmio: &[],
        };
        let tracker = VeNestingTracker::new();
        let base_frame = supervisor_frame(0xFFFF_FFFF_8010_0000);
        let mismatched = [
            // CS says CPL3, from_user says 0
            ExceptionFrame {
                cs: u64::from(USER_CODE64_SELECTOR),
                from_user: 0,
                rip: 0x40_0000,
                ..base_frame
            },
            // CS says CPL0, from_user says 1
            ExceptionFrame {
                cs: u64::from(HV_CODE64_SELECTOR),
                from_user: 1,
                ..base_frame
            },
            // Invalid from_user value (> 1)
            ExceptionFrame {
                cs: u64::from(HV_CODE64_SELECTOR),
                from_user: 2,
                ..base_frame
            },
        ];

        for frame in mismatched {
            let mut backend = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_MSR_WRITE),
                    r10: 2,
                    ..TdcallArgs::zeroed()
                },
            )]);
            let mut gprs = SavedExceptionGprs {
                rcx: u64::from(MSR_IA32_X2APIC_EOI),
                ..SavedExceptionGprs::default()
            };
            assert_eq!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut backend,
                    &policy,
                    &DenyAllMmioDecoder,
                    &frame,
                    &mut gprs,
                ),
                VeOutcome::FatalRejected(TdxError::OriginMismatch {
                    cs: frame.cs,
                    from_user: frame.from_user,
                })
            );
        }
    }

    #[test]
    fn debug_exit_port_rejects_partial_spill_past_window() {
        if cfg!(feature = "test-console") {
            assert!(is_allowed_tdx_io_port(crate::DEBUG_EXIT_PORT, 4, false));
            assert!(!is_allowed_tdx_io_port(crate::DEBUG_EXIT_PORT, 4, true));
            for spilled in [0xF5u16, 0xF6, 0xF7] {
                assert!(!is_allowed_tdx_io_port(spilled, 4, false));
            }
            assert!(!is_allowed_tdx_io_port(crate::DEBUG_EXIT_PORT, 1, false));
            assert!(!is_allowed_tdx_io_port(crate::DEBUG_EXIT_PORT, 2, false));
        } else {
            assert!(!is_allowed_tdx_io_port(crate::DEBUG_EXIT_PORT, 4, false));
        }
    }

    #[test]
    fn ve_mmio_rejects_range_extending_past_shared_gpa_bit() {
        struct FixedMmioRead8;
        impl MmioAccessDecoder for FixedMmioRead8 {
            fn decode_mmio(
                &self,
                _frame: &ExceptionFrame,
                _gprs: &SavedExceptionGprs,
                _ve_info: &TdVeInfo,
            ) -> Option<MmioAccess> {
                Some(MmioAccess {
                    size: 8,
                    is_write: false,
                    instr_len: 3,
                    write_data: 0,
                    dst_reg: MmioDstReg::Rax,
                })
            }
        }
        let map = test_map();
        let shared = 1u64 << 47;
        // Window intentionally placed at/past shared_gpa_bit to test the guard directly.
        let bad_win = [HpaRange::new(shared, 16), HpaRange::new(1u64 << 48, 16)];
        let policy = VePolicy {
            map: &map,
            shared_gpa_bit: shared,
            allowed_mmio: &bad_win,
        };
        let tracker = VeNestingTracker::new();
        let frame = supervisor_frame(0xFFFF_FFFF_8010_0000);

        for bad_gpa in [shared, 1u64 << 48] {
            let mut backend = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_EPT_VIOLATION),
                    rdx: 1,
                    r9: shared | bad_gpa,
                    r10: 3,
                    ..TdcallArgs::zeroed()
                },
            )]);
            let mut gprs = SavedExceptionGprs::default();
            // Stripping bit 47 from `shared | bad_gpa` produces `0` for `bad_gpa == shared`
            // (outside `bad_win`) and `1 << 48` for `bad_gpa == 1 << 48` (inside `bad_win`
            // but `end > shared_gpa_bit`). Both MUST fail closed with DisallowedMmio.
            assert!(matches!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut backend,
                    &policy,
                    &FixedMmioRead8,
                    &frame,
                    &mut gprs,
                ),
                VeOutcome::FatalRejected(TdxError::DisallowedMmio {
                    size: 8,
                    is_write: false,
                    ..
                })
            ));
            assert_eq!(backend.calls.len(), 1);
        }
    }

    struct DynamicMmioDecoder(Option<MmioAccess>);
    impl MmioAccessDecoder for DynamicMmioDecoder {
        fn decode_mmio(
            &self,
            _frame: &ExceptionFrame,
            _gprs: &SavedExceptionGprs,
            _ve_info: &TdVeInfo,
        ) -> Option<MmioAccess> {
            self.0
        }
    }

    #[test]
    fn hostile_tdcall_and_vmcall_status_codes_fail_closed() {
        let map = test_map();
        let shared = 1u64 << 47;
        let allowed_mmio = [HpaRange::new(MMIO_WIN_BASE, MMIO_WIN_LEN)];
        let policy = VePolicy {
            map: &map,
            shared_gpa_bit: shared,
            allowed_mmio: &allowed_mmio,
        };
        let tracker = VeNestingTracker::new();
        let frame = supervisor_frame(0xFFFF_FFFF_8010_0000);

        // M01: TDG.VP.INFO non-zero RAX.
        let mut b = MockTdcallBackend::with_responses(vec![(
            TDX_OPERAND_INVALID,
            TdcallArgs {
                rcx: 48,
                ..TdcallArgs::zeroed()
            },
        )]);
        assert_eq!(
            td_vp_info(&mut b),
            Err(TdxError::TdcallFailed {
                leaf: TDG_VP_INFO,
                status: TDX_OPERAND_INVALID
            })
        );

        // M02: TDG.VP.VEINFO.GET non-zero RAX.
        let mut b =
            MockTdcallBackend::with_responses(vec![(TDX_OPERAND_INVALID, TdcallArgs::zeroed())]);
        assert_eq!(
            td_ve_info_get(&mut b),
            Err(TdxError::TdcallFailed {
                leaf: TDG_VP_VEINFO_GET,
                status: TDX_OPERAND_INVALID
            })
        );

        // M03: td_vmcall non-zero RAX.
        let mut b =
            MockTdcallBackend::with_responses(vec![(TDX_OPERAND_INVALID, TdcallArgs::zeroed())]);
        let mut args = TdcallArgs::zeroed();
        assert_eq!(
            td_vmcall(&mut b, TDVMCALL_REG_R10 | TDVMCALL_REG_R11, &mut args),
            Err(TdxError::TdcallFailed {
                leaf: TDG_VP_VMCALL,
                status: TDX_OPERAND_INVALID
            })
        );

        // M04: GetTdVmCallInfo non-zero R10 + happy path.
        let mut b = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                r10: TDVMCALL_STATUS_SUBFUNC_UNSUPPORTED,
                ..TdcallArgs::zeroed()
            },
        )]);
        assert_eq!(
            tdvmcall_get_info(&mut b),
            Err(TdxError::VmcallFailed {
                subfunc: TDVMCALL_GET_TD_VM_CALL_INFO,
                status: TDVMCALL_STATUS_SUBFUNC_UNSUPPORTED
            })
        );
        let mut ok_info = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                r10: TDVMCALL_STATUS_SUCCESS,
                r11: 1,
                r12: 2,
                r13: 3,
                r14: 4,
                ..TdcallArgs::zeroed()
            },
        )]);
        assert_eq!(
            tdvmcall_get_info(&mut ok_info),
            Ok(TdVmCallInfo {
                r11: 1,
                r12: 2,
                r13: 3,
                r14: 4
            })
        );

        // M05-M08: Non-zero R10 for CPUID, RDMSR, WRMSR, MMIO fails closed.
        let err_r10 = TDVMCALL_STATUS_INVALID_OPERAND;
        let cases: [(u32, u64, u64, SavedExceptionGprs, Option<MmioAccess>); 4] = [
            (
                VMX_EXIT_CPUID,
                0,
                0,
                SavedExceptionGprs {
                    rax: 0x4000_0000,
                    ..SavedExceptionGprs::default()
                },
                None,
            ),
            (
                VMX_EXIT_MSR_READ,
                0,
                0,
                SavedExceptionGprs {
                    rcx: u64::from(MSR_IA32_TSC_DEADLINE),
                    ..SavedExceptionGprs::default()
                },
                None,
            ),
            (
                VMX_EXIT_MSR_WRITE,
                0,
                0,
                SavedExceptionGprs {
                    rcx: u64::from(MSR_IA32_X2APIC_EOI),
                    ..SavedExceptionGprs::default()
                },
                None,
            ),
            (
                VMX_EXIT_EPT_VIOLATION,
                1,
                (MMIO_WIN_BASE + 0x20) | shared,
                SavedExceptionGprs::default(),
                Some(MmioAccess {
                    size: 4,
                    is_write: false,
                    instr_len: 3,
                    write_data: 0,
                    dst_reg: MmioDstReg::Rax,
                }),
            ),
        ];
        for (reason, qual, gpa, mut gprs, dec) in cases {
            let mut b = MockTdcallBackend::with_responses(vec![
                (
                    TDX_SUCCESS,
                    TdcallArgs {
                        rcx: u64::from(reason),
                        rdx: qual,
                        r9: gpa,
                        r10: 2,
                        ..TdcallArgs::zeroed()
                    },
                ),
                (
                    TDX_SUCCESS,
                    TdcallArgs {
                        r10: err_r10,
                        ..TdcallArgs::zeroed()
                    },
                ),
            ]);
            assert_eq!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut b,
                    &policy,
                    &DynamicMmioDecoder(dec),
                    &frame,
                    &mut gprs,
                ),
                VeOutcome::FatalRejected(TdxError::VmcallFailed {
                    subfunc: u64::from(reason),
                    status: err_r10,
                })
            );
        }

        // M09: Non-zero R10 for IO under test-console.
        #[cfg(feature = "test-console")]
        {
            let qual = (1u64 << 6) | (u64::from(crate::COM1_PORT) << 16);
            let mut b = MockTdcallBackend::with_responses(vec![
                (
                    TDX_SUCCESS,
                    TdcallArgs {
                        rcx: u64::from(VMX_EXIT_IO_INSTRUCTION),
                        rdx: qual,
                        r10: 2,
                        ..TdcallArgs::zeroed()
                    },
                ),
                (
                    TDX_SUCCESS,
                    TdcallArgs {
                        r10: err_r10,
                        ..TdcallArgs::zeroed()
                    },
                ),
            ]);
            let mut gprs = SavedExceptionGprs::default();
            assert_eq!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut b,
                    &policy,
                    &DenyAllMmioDecoder,
                    &frame,
                    &mut gprs,
                ),
                VeOutcome::FatalRejected(TdxError::VmcallFailed {
                    subfunc: u64::from(VMX_EXIT_IO_INSTRUCTION),
                    status: err_r10,
                })
            );
        }
    }

    #[test]
    fn map_gpa_hostile_retries_swiotlb_overlap_and_forward_progress() {
        let map = test_map();
        let shared = 1u64 << 47;

        // M11-M13: regression, beyond-end, and unaligned retry GPAs rejected.
        let bad_retries = [
            SWIOTLB_BASE | shared, // after advancing to +PAGE_SIZE -> regression
            (SWIOTLB_BASE + 2 * PAGE_SIZE) | shared, // == end -> out of range
            (SWIOTLB_BASE + PAGE_SIZE + 0x10) | shared, // unaligned
        ];
        for (idx, bad_next) in bad_retries.into_iter().enumerate() {
            let responses = if idx == 0 {
                vec![
                    (
                        TDX_SUCCESS,
                        TdcallArgs {
                            r10: TDVMCALL_STATUS_RETRY,
                            r11: (SWIOTLB_BASE + PAGE_SIZE) | shared,
                            ..TdcallArgs::zeroed()
                        },
                    ),
                    (
                        TDX_SUCCESS,
                        TdcallArgs {
                            r10: TDVMCALL_STATUS_RETRY,
                            r11: bad_next,
                            ..TdcallArgs::zeroed()
                        },
                    ),
                ]
            } else {
                vec![(
                    TDX_SUCCESS,
                    TdcallArgs {
                        r10: TDVMCALL_STATUS_RETRY,
                        r11: bad_next,
                        ..TdcallArgs::zeroed()
                    },
                )]
            };
            let mut b = MockTdcallBackend::with_responses(responses);
            assert_eq!(
                map_swiotlb_to_shared(&mut b, &map, shared, SWIOTLB_BASE, 2 * PAGE_SIZE),
                Err(TdxError::InvalidMapGpaRetry { next_gpa: bad_next })
            );
        }

        // M15: unknown R10 status rejected.
        let mut b = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                r10: 0x42,
                ..TdcallArgs::zeroed()
            },
        )]);
        assert_eq!(
            map_swiotlb_to_shared(&mut b, &map, shared, SWIOTLB_BASE, PAGE_SIZE),
            Err(TdxError::VmcallFailed {
                subfunc: TDVMCALL_MAP_GPA,
                status: 0x42
            })
        );

        // M60: overlapping SWIOTLB map fails SwiotlbOverlap.
        let mut bad_map = test_map();
        bad_map.swiotlb = HpaRange::new(HV_BASE, SWIOTLB_LEN);
        let mut noop = MockTdcallBackend::with_responses(vec![]);
        assert_eq!(
            map_swiotlb_to_shared(&mut noop, &bad_map, shared, HV_BASE, PAGE_SIZE),
            Err(TdxError::SwiotlbOverlap)
        );
        assert!(noop.calls.is_empty());

        // Forward-progressing chunked retries exceeding MAX_MAP_GPA_RETRIES total succeed!
        let chunks = MAX_MAP_GPA_RETRIES + 5;
        let mut resps = Vec::with_capacity(chunks + 1);
        for i in 1..=chunks {
            resps.push((
                TDX_SUCCESS,
                TdcallArgs {
                    r10: TDVMCALL_STATUS_RETRY,
                    r11: (SWIOTLB_BASE + (i as u64) * PAGE_SIZE) | shared,
                    ..TdcallArgs::zeroed()
                },
            ));
        }
        resps.push((
            TDX_SUCCESS,
            TdcallArgs {
                r10: TDVMCALL_STATUS_SUCCESS,
                ..TdcallArgs::zeroed()
            },
        ));
        let mut chunked = MockTdcallBackend::with_responses(resps);
        let stats = map_swiotlb_to_shared(
            &mut chunked,
            &map,
            shared,
            SWIOTLB_BASE,
            ((chunks + 1) as u64) * PAGE_SIZE,
        )
        .expect("forward progress retries should succeed");
        assert_eq!(stats.retries, chunks);
        assert_eq!(stats.calls, chunks + 1);

        // Reclaim strictly rejects TDX_PAGE_ALREADY_ACCEPTED.
        let mut lying = MockTdcallBackend::with_responses(vec![
            (
                TDX_SUCCESS,
                TdcallArgs {
                    r10: TDVMCALL_STATUS_SUCCESS,
                    ..TdcallArgs::zeroed()
                },
            ),
            (TDX_PAGE_ALREADY_ACCEPTED, TdcallArgs::zeroed()),
        ]);
        assert_eq!(
            reclaim_swiotlb_to_private(&mut lying, &map, shared, SWIOTLB_BASE, PAGE_SIZE),
            Err(TdxError::PageAlreadyAccepted { gpa: SWIOTLB_BASE })
        );
    }

    #[test]
    fn accept_private_range_errors_strict_mode_and_boot_init() {
        let shared = 1u64 << 47;
        let start = 0x0040_0000;

        // M19 & M20: 4 KiB error and unknown status fail closed.
        for bad_status in [TDX_OPERAND_INVALID, 0x0000_0F0F_0000_0000] {
            let mut b = MockTdcallBackend::with_responses(vec![(bad_status, TdcallArgs::zeroed())]);
            assert_eq!(
                accept_private_range(&mut b, shared, start, PAGE_SIZE),
                Err(TdxError::TdcallFailed {
                    leaf: TDG_MEM_PAGE_ACCEPT,
                    status: bad_status
                })
            );
        }

        // M21: split 2 MiB -> 4 KiB sub-page error fails closed.
        let mut b = MockTdcallBackend::with_responses(vec![
            (TDX_PAGE_SIZE_MISMATCH, TdcallArgs::zeroed()),
            (TDX_SUCCESS, TdcallArgs::zeroed()),
            (TDX_OPERAND_INVALID, TdcallArgs::zeroed()),
        ]);
        assert_eq!(
            accept_private_range(&mut b, shared, start, LARGE_PAGE_SIZE),
            Err(TdxError::TdcallFailed {
                leaf: TDG_MEM_PAGE_ACCEPT,
                status: TDX_OPERAND_INVALID
            })
        );

        // M23: end above shared_bit rejected.
        let mut noop = MockTdcallBackend::with_responses(vec![]);
        assert!(matches!(
            accept_private_range(&mut noop, shared, shared - PAGE_SIZE, 2 * PAGE_SIZE),
            Err(TdxError::InvalidGpaRange { .. })
        ));
        assert!(noop.calls.is_empty());

        // Strict mode rejects TDX_PAGE_ALREADY_ACCEPTED.
        let mut b = MockTdcallBackend::with_responses(vec![(
            TDX_PAGE_ALREADY_ACCEPTED,
            TdcallArgs::zeroed(),
        )]);
        assert_eq!(
            accept_private_range_strict(&mut b, shared, start, PAGE_SIZE),
            Err(TdxError::PageAlreadyAccepted { gpa: start })
        );

        // tdx_boot_init rejects missing SEPT_VE_DISABLE and DEBUG=1.
        let map = test_map();
        let mut no_sept = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                rcx: 48,
                rdx: 0,
                ..TdcallArgs::zeroed()
            },
        )]);
        assert_eq!(
            tdx_boot_init(&mut no_sept, &map),
            Err(TdxError::MissingSeptVeDisable)
        );
        let mut debug_td = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                rcx: 48,
                rdx: TDX_ATTR_SEPT_VE_DISABLE | TDX_ATTR_DEBUG,
                ..TdcallArgs::zeroed()
            },
        )]);
        assert_eq!(
            tdx_boot_init(&mut debug_td, &map),
            Err(TdxError::DebugTdRejected)
        );

        // tdx_boot_init accepts all private 2 MiB chunks and skips L0_SWIOTLB.
        let expected_2m = ((HV_LEN + PT_POOL_LEN + P0_LEN + AGENT1_LEN) / LARGE_PAGE_SIZE) as usize;
        let mut resps = vec![(
            TDX_SUCCESS,
            TdcallArgs {
                rcx: 48,
                rdx: TDX_ATTR_SEPT_VE_DISABLE,
                ..TdcallArgs::zeroed()
            },
        )];
        for _ in 0..expected_2m {
            resps.push((TDX_SUCCESS, TdcallArgs::zeroed()));
        }
        let mut ok_boot = MockTdcallBackend::with_responses(resps);
        let (info, stats) = tdx_boot_init(&mut ok_boot, &map).expect("boot init succeeds");
        assert_eq!(info.shared_gpa_bit, shared);
        assert_eq!(stats.accepted_2m, expected_2m as u64);
        assert_eq!(stats.already_accepted, 0);
        // Verify no TDG.MEM.PAGE.ACCEPT targeted L0_SWIOTLB.
        for (leaf, call_args) in &ok_boot.calls[1..] {
            assert_eq!(*leaf, TDG_MEM_PAGE_ACCEPT);
            let gpa = call_args.rcx & !0xFFF;
            assert!(!is_hpa_range_in_swiotlb(map.swiotlb, gpa, LARGE_PAGE_SIZE));
        }
    }

    #[test]
    fn ve_core_bounds_user_denials_and_wrong_vector() {
        let map = test_map();
        let shared = 1u64 << 47;
        let policy = VePolicy {
            map: &map,
            shared_gpa_bit: shared,
            allowed_mmio: &[],
        };
        let tracker = VeNestingTracker::new();
        let frame = supervisor_frame(0xFFFF_FFFF_8010_0000);
        let mut gprs = SavedExceptionGprs::default();

        // M34: wrong vector.
        let mut noop = MockTdcallBackend::with_responses(vec![]);
        let wrong_vec = ExceptionFrame {
            vector: 14,
            ..frame
        };
        assert_eq!(
            handle_ve_with_backend(
                0,
                &tracker,
                &mut noop,
                &policy,
                &DenyAllMmioDecoder,
                &wrong_vec,
                &mut gprs,
            ),
            VeOutcome::FatalRejected(TdxError::WrongVector(14))
        );

        // M24: FAILED_VMENTRY bit set.
        let mut b = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                rcx: u64::from(VMX_EXIT_CPUID | VMX_EXIT_FAILED_VMENTRY_BIT),
                r10: 2,
                ..TdcallArgs::zeroed()
            },
        )]);
        assert!(matches!(
            handle_ve_with_backend(
                0,
                &tracker,
                &mut b,
                &policy,
                &DenyAllMmioDecoder,
                &frame,
                &mut gprs,
            ),
            VeOutcome::FatalRejected(TdxError::DisallowedVeExit { .. })
        ));

        // M25 & M26: instr_len == 0 and instr_len == 16 rejected before VMCALL.
        for bad_len in [0u64, 16] {
            let mut b = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_CPUID),
                    r10: bad_len,
                    ..TdcallArgs::zeroed()
                },
            )]);
            assert_eq!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut b,
                    &policy,
                    &DenyAllMmioDecoder,
                    &frame,
                    &mut gprs,
                ),
                VeOutcome::FatalRejected(TdxError::InvalidVeInstrLen(bad_len as u32))
            );
            assert_eq!(b.calls.len(), 1);
        }

        // MMIO decoder instr_len bounds (0 and 16) rejected before VMCALL.
        for bad_len in [0u8, 16] {
            let mut b = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_EPT_VIOLATION),
                    rdx: 1,
                    r9: MMIO_WIN_BASE | shared,
                    r10: 3,
                    ..TdcallArgs::zeroed()
                },
            )]);
            let dec = DynamicMmioDecoder(Some(MmioAccess {
                size: 4,
                is_write: false,
                instr_len: bad_len,
                write_data: 0,
                dst_reg: MmioDstReg::Rax,
            }));
            assert_eq!(
                handle_ve_with_backend(0, &tracker, &mut b, &policy, &dec, &frame, &mut gprs),
                VeOutcome::FatalRejected(TdxError::InvalidVeInstrLen(u32::from(bad_len)))
            );
            assert_eq!(b.calls.len(), 1);
        }

        // M27: next_rip non-canonical / overflow / user >= USER_VA_LIMIT.
        let bad_rip_cases = [
            (frame, 0x0000_7FFF_FFFF_FFFFu64, ExceptionOrigin::Supervisor),
            (
                ExceptionFrame {
                    cs: u64::from(USER_CODE64_SELECTOR),
                    from_user: 1,
                    ..frame
                },
                hv_abi::USER_VA_LIMIT - 1,
                ExceptionOrigin::User,
            ),
            (frame, u64::MAX - 1, ExceptionOrigin::Supervisor),
        ];
        for (mut f, rip, _origin) in bad_rip_cases {
            f.rip = rip;
            let mut b = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_CPUID),
                    r10: 2,
                    ..TdcallArgs::zeroed()
                },
            )]);
            assert!(matches!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut b,
                    &policy,
                    &DenyAllMmioDecoder,
                    &f,
                    &mut gprs,
                ),
                VeOutcome::FatalRejected(TdxError::InvalidNextRip(_))
            ));
        }

        // M30-M32: user-origin WRMSR, IO, and MMIO denied.
        let user_frame = ExceptionFrame {
            cs: u64::from(USER_CODE64_SELECTOR),
            from_user: 1,
            rip: 0x40_0000,
            ..frame
        };
        for reason in [
            VMX_EXIT_MSR_WRITE,
            VMX_EXIT_IO_INSTRUCTION,
            VMX_EXIT_EPT_VIOLATION,
        ] {
            let mut b = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(reason),
                    r10: 2,
                    ..TdcallArgs::zeroed()
                },
            )]);
            assert_eq!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut b,
                    &policy,
                    &DenyAllMmioDecoder,
                    &user_frame,
                    &mut gprs,
                ),
                VeOutcome::FatalRejected(TdxError::UserOriginDenied {
                    exit_reason: reason
                })
            );
        }
    }

    #[test]
    fn ve_cpuid_and_msr_hostile_cases() {
        let map = test_map();
        let shared = 1u64 << 47;
        let policy = VePolicy {
            map: &map,
            shared_gpa_bit: shared,
            allowed_mmio: &[],
        };
        let tracker = VeNestingTracker::new();
        let frame = supervisor_frame(0xFFFF_FFFF_8010_0000);

        // M36: non-hypervisor CPUID leaves rejected.
        for bad_leaf in [
            0x0u32,
            0x1,
            0xD,
            TDX_CPUID_LEAF,
            0x3FFF_FFFF,
            0x5000_0000,
            0x8000_0001,
        ] {
            let mut b = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_CPUID),
                    r10: 2,
                    ..TdcallArgs::zeroed()
                },
            )]);
            let mut gprs = SavedExceptionGprs {
                rax: u64::from(bad_leaf),
                ..SavedExceptionGprs::default()
            };
            assert_eq!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut b,
                    &policy,
                    &DenyAllMmioDecoder,
                    &frame,
                    &mut gprs,
                ),
                VeOutcome::FatalRejected(TdxError::DisallowedCpuidLeaf(bad_leaf))
            );
        }

        // M37: upper 32 bits of L0 CPUID output are masked off.
        let mut b = MockTdcallBackend::with_responses(vec![
            (
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_CPUID),
                    r10: 2,
                    ..TdcallArgs::zeroed()
                },
            ),
            (
                TDX_SUCCESS,
                TdcallArgs {
                    r10: TDVMCALL_STATUS_SUCCESS,
                    r12: 0xFFFF_FFFF_1111_2222,
                    r13: 0xDEAD_BEEF_3333_4444,
                    r14: 0xCAFE_BABE_5555_6666,
                    r15: 0x0123_4567_7777_8888,
                    ..TdcallArgs::zeroed()
                },
            ),
        ]);
        let mut gprs = SavedExceptionGprs {
            rax: 0x4000_0001,
            ..SavedExceptionGprs::default()
        };
        assert!(matches!(
            handle_ve_with_backend(
                0,
                &tracker,
                &mut b,
                &policy,
                &DenyAllMmioDecoder,
                &frame,
                &mut gprs,
            ),
            VeOutcome::Handled {
                gprs_modified: true,
                ..
            }
        ));
        assert_eq!(gprs.rax, 0x1111_2222);
        assert_eq!(gprs.rbx, 0x3333_4444);
        assert_eq!(gprs.rcx, 0x5555_6666);
        assert_eq!(gprs.rdx, 0x7777_8888);

        // M38: read-only MSRs reject WRMSR.
        for ro_msr in [
            MSR_IA32_APIC_BASE,
            MSR_IA32_X2APIC_ID,
            MSR_IA32_X2APIC_VERSION,
            MSR_IA32_X2APIC_CUR_COUNT,
        ] {
            let mut b = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_MSR_WRITE),
                    r10: 2,
                    ..TdcallArgs::zeroed()
                },
            )]);
            let mut gprs = SavedExceptionGprs {
                rcx: u64::from(ro_msr),
                ..SavedExceptionGprs::default()
            };
            assert_eq!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut b,
                    &policy,
                    &DenyAllMmioDecoder,
                    &frame,
                    &mut gprs,
                ),
                VeOutcome::FatalRejected(TdxError::DisallowedMsr {
                    msr: ro_msr,
                    is_write: true
                })
            );
        }

        // M40: write-only EOI and unknown MSR reject RDMSR.
        for wo_msr in [MSR_IA32_X2APIC_EOI, 0x1234] {
            let mut b = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_MSR_READ),
                    r10: 2,
                    ..TdcallArgs::zeroed()
                },
            )]);
            let mut gprs = SavedExceptionGprs {
                rcx: u64::from(wo_msr),
                ..SavedExceptionGprs::default()
            };
            assert_eq!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut b,
                    &policy,
                    &DenyAllMmioDecoder,
                    &frame,
                    &mut gprs,
                ),
                VeOutcome::FatalRejected(TdxError::DisallowedMsr {
                    msr: wo_msr,
                    is_write: false
                })
            );
        }

        // M73: RDMSR EDX:EAX split ordering.
        let mut b = MockTdcallBackend::with_responses(vec![
            (
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_MSR_READ),
                    r10: 2,
                    ..TdcallArgs::zeroed()
                },
            ),
            (
                TDX_SUCCESS,
                TdcallArgs {
                    r10: TDVMCALL_STATUS_SUCCESS,
                    r11: 0x1122_3344_AABB_CCDD,
                    ..TdcallArgs::zeroed()
                },
            ),
        ]);
        let mut gprs = SavedExceptionGprs {
            rcx: u64::from(MSR_IA32_TSC_DEADLINE),
            ..SavedExceptionGprs::default()
        };
        assert!(matches!(
            handle_ve_with_backend(
                0,
                &tracker,
                &mut b,
                &policy,
                &DenyAllMmioDecoder,
                &frame,
                &mut gprs,
            ),
            VeOutcome::Handled {
                gprs_modified: true,
                ..
            }
        ));
        assert_eq!(gprs.rax, 0xAABB_CCDD);
        assert_eq!(gprs.rdx, 0x1122_3344);
    }

    #[test]
    fn ve_mmio_io_sanitization_pt_and_hook_hostile_cases() {
        let map = test_map();
        let shared = 1u64 << 47;
        // Include P0 and SWIOTLB inside allowed_mmio to prove explicit disjointness checks fire.
        let allowed_mmio = [
            HpaRange::new(MMIO_WIN_BASE, MMIO_WIN_LEN),
            HpaRange::new(P0_BASE, PAGE_SIZE),
            HpaRange::new(SWIOTLB_BASE, PAGE_SIZE),
        ];
        let policy = VePolicy {
            map: &map,
            shared_gpa_bit: shared,
            allowed_mmio: &allowed_mmio,
        };
        let tracker = VeNestingTracker::new();
        let frame = supervisor_frame(0xFFFF_FFFF_8010_0000);

        // M41-M47: hostile MMIO qualifiers, windows, overlap, alignment, and direction mismatch.
        let read4 = Some(MmioAccess {
            size: 4,
            is_write: false,
            instr_len: 3,
            write_data: 0,
            dst_reg: MmioDstReg::Rax,
        });
        let mmio_reject_cases = [
            (0u64, MMIO_WIN_BASE | shared, read4),               // R==W==0
            (3, MMIO_WIN_BASE | shared, read4),                  // R==W==1
            (4, MMIO_WIN_BASE | shared, read4),                  // fetch
            (1, MMIO_WIN_BASE, read4),                           // missing shared bit
            (1, (MMIO_WIN_BASE + MMIO_WIN_LEN) | shared, read4), // outside window
            (1, P0_BASE | shared, read4),                        // overlaps private P0
            (1, SWIOTLB_BASE | shared, read4),                   // overlaps SWIOTLB
            (1, (MMIO_WIN_BASE + 2) | shared, read4),            // unaligned 4-byte access
            (
                1,
                MMIO_WIN_BASE | shared,
                Some(MmioAccess {
                    size: 4,
                    is_write: true, // mismatch with qual=read
                    instr_len: 3,
                    write_data: 0,
                    dst_reg: MmioDstReg::Rax,
                }),
            ),
        ];
        for (qual, gpa, access) in mmio_reject_cases {
            let mut b = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_EPT_VIOLATION),
                    rdx: qual,
                    r9: gpa,
                    r10: 0,
                    ..TdcallArgs::zeroed()
                },
            )]);
            let mut gprs = SavedExceptionGprs::default();
            assert!(matches!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut b,
                    &policy,
                    &DynamicMmioDecoder(access),
                    &frame,
                    &mut gprs,
                ),
                VeOutcome::FatalRejected(TdxError::DisallowedMmio { .. })
            ));
            assert_eq!(b.calls.len(), 1);
        }

        // M48 & M49: MMIO write sets shared_bit on R14 and masks 4-byte write_data.
        let mut mw = MockTdcallBackend::with_responses(vec![
            (
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_EPT_VIOLATION),
                    rdx: 2, // write
                    r9: (MMIO_WIN_BASE + 0x40) | shared,
                    r10: 0,
                    ..TdcallArgs::zeroed()
                },
            ),
            (
                TDX_SUCCESS,
                TdcallArgs {
                    r10: TDVMCALL_STATUS_SUCCESS,
                    ..TdcallArgs::zeroed()
                },
            ),
        ]);
        let mut gprs = SavedExceptionGprs::default();
        let wdec = DynamicMmioDecoder(Some(MmioAccess {
            size: 4,
            is_write: true,
            instr_len: 4,
            write_data: 0xDEAD_BEEF_1234_5678,
            dst_reg: MmioDstReg::Rax,
        }));
        assert_eq!(
            handle_ve_with_backend(0, &tracker, &mut mw, &policy, &wdec, &frame, &mut gprs),
            VeOutcome::Handled {
                next_rip: frame.rip + 4,
                gprs_modified: false
            }
        );
        assert_eq!(mw.calls[1].1.r14, (MMIO_WIN_BASE + 0x40) | shared);
        assert_eq!(mw.calls[1].1.r15, 0x1234_5678);

        // M50 & M53 + bad IO size port reporting.
        let bad_size_qual = (2u64) | (1u64 << 6) | (0x80u64 << 16);
        let mut b = MockTdcallBackend::with_responses(vec![(
            TDX_SUCCESS,
            TdcallArgs {
                rcx: u64::from(VMX_EXIT_IO_INSTRUCTION),
                rdx: bad_size_qual,
                r10: 2,
                ..TdcallArgs::zeroed()
            },
        )]);
        assert_eq!(
            handle_ve_with_backend(
                0,
                &tracker,
                &mut b,
                &policy,
                &DenyAllMmioDecoder,
                &frame,
                &mut gprs,
            ),
            VeOutcome::FatalRejected(TdxError::DisallowedIoPort {
                port: 0x80,
                size: 0,
                is_in: false
            })
        );
        for extra_qual in [
            (1u64 << 4) | (1u64 << 6) | (u64::from(crate::COM1_PORT) << 16), // string
            (1u64 << 5) | (1u64 << 6) | (u64::from(crate::COM1_PORT) << 16), // REP
            (1u64 << 6) | (0x80u64 << 16),                                   // disallowed port
        ] {
            let mut b = MockTdcallBackend::with_responses(vec![(
                TDX_SUCCESS,
                TdcallArgs {
                    rcx: u64::from(VMX_EXIT_IO_INSTRUCTION),
                    rdx: extra_qual,
                    r10: 2,
                    ..TdcallArgs::zeroed()
                },
            )]);
            assert!(matches!(
                handle_ve_with_backend(
                    0,
                    &tracker,
                    &mut b,
                    &policy,
                    &DenyAllMmioDecoder,
                    &frame,
                    &mut gprs,
                ),
                VeOutcome::FatalRejected(TdxError::DisallowedIoPort { .. })
            ));
        }

        // M54: td_vmcall itself sanitizes non-exposed GPRs before reaching backend.
        let mut b = MockTdcallBackend::with_responses(vec![(TDX_SUCCESS, TdcallArgs::zeroed())]);
        let secret = 0xDEAD_BEEF_CAFE_BABEu64;
        let mut dirty = TdcallArgs {
            rcx: 0,
            rdx: secret,
            r8: secret,
            r9: secret,
            r10: secret,
            r11: TDVMCALL_GET_TD_VM_CALL_INFO,
            r12: secret,
            r13: secret,
            r14: secret,
            r15: secret,
            rbx: secret,
            rdi: secret,
            rsi: secret,
        };
        td_vmcall(&mut b, TDVMCALL_REG_R10 | TDVMCALL_REG_R11, &mut dirty)
            .expect("td_vmcall succeeds");
        assert_eq!(b.calls[0].1.r12, 0);
        assert_eq!(b.calls[0].1.rdx, 0);
        assert_eq!(b.calls[0].1.rbx, 0);
        assert_eq!(b.calls[0].1.rsi, 0);
        assert_eq!(b.calls[0].1.rdi, 0);

        // M62-M64: PT scan budget enforcement and invalid intermediate child address (0).
        let mut pt = MockPtMem::new();
        pt.insert_zeroed(0x10_0000);
        pt.insert_zeroed(0x10_1000);
        pt.write_entry(0x10_0000, 0, 0x10_1000 | PTE_PRESENT);
        pt.write_entry(0x10_1000, 0, PTE_PRESENT); // child == 0
        assert_eq!(
            validate_private_page_table_tree(&pt, 0x10_0000, shared, 1),
            Err(TdxError::PtScanBudgetExceeded)
        );
        assert!(matches!(
            validate_private_page_table_tree(&pt, 0x10_0000, shared, 16),
            Err(TdxError::InvalidIntermediateTableAddr { level: 3, .. })
        ));

        // M72: ve_exception_gprs_hook returns FatalHvPanic (never None) on vector 20.
        assert_eq!(
            ve_exception_gprs_hook(&frame, &gprs),
            Some(ExceptionAction::FatalHvPanic {
                vector: ExceptionVector::VirtualizationException,
                error_code: 0,
            })
        );
    }
}
