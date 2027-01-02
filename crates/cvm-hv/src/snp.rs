//! AMD SEV-SNP boot `PVALIDATE`, GHCB v2 MSR/page protocols, `#VC` (vector `29`)
//! IST handler, and strict `L0_SWIOTLB` RMP sharing confinement
//! (`HV20-snp-boot-vc`, design §2.2 & §3.3).
//!
//! # Security Invariants
//!
//! 1. **Sole shared-RMP region (§3.3 Invariant 4):** Every `Private -> Shared`
//!    Page-State Change (`PSC`) and GHCB page registration verifies that the
//!    entire guest-physical range lies strictly inside
//!    [`StaticPartitionMap::swiotlb`] and disjoint from `hv_reserved`,
//!    `pt_pool`, and every partition slice `R_0..=R_N`. Any attempt to share
//!    non-`L0_SWIOTLB` memory fails closed with
//!    [`SnpError::SharedRangeOutsideSwiotlb`].
//! 2. **Strict `Shared -> Private` revocation:** Revoking a shared `L0_SWIOTLB`
//!    range back to private zeroizes the range **before** issuing
//!    `PSC(Private)` and `PVALIDATE(validate = true)`, matching AMD SEV-SNP
//!    ordering and failing closed if zeroization fails.
//! 3. **Non-nested `#VC` without `GSBASE`:** `#VC` (vector `29`) runs on
//!    `IST_VC_VE` (`5`) with per-core state keyed by `core_id` (read from
//!    [`crate::entry_area::TrampolineMeta`] on bare metal, never `GSBASE`). An atomic
//!    compare-exchange guards against nested `#VC`, terminating immediately via
//!    `GHCB_MSR_TERMINATE_REQ` on contention.
//! 4. **Single-read GHCB responses & zeroize:** Hypervisor-mutable GHCB fields
//!    (`valid_bitmap`, `sw_exit_info_1/2`, GPR outputs, `shared_buffer`) are
//!    snapshotted **once** into private stack locals via
//!    [`SnpHardwareOps::ghcb_read_snapshot`] before validation (preventing
//!    TOCTOU double fetches), and sensitive GHCB fields are wiped after every
//!    `VMGEXIT`.
//! 5. **Confined `unsafe`:** All bare-metal inline assembly (`pvalidate`,
//!    `vmgexit`, `rdmsr`/`wrmsr`, volatile shared-page accesses) lives strictly
//!    under `#[cfg(all(target_arch = "x86_64", target_os = "none"))]` inside
//!    `BareMetalSnpOps`. Host builds and unit tests contain zero `unsafe`.

use core::fmt;
use core::mem::{align_of, offset_of, size_of};
use core::sync::atomic::{compiler_fence, AtomicBool, Ordering};

use hv_abi::{HvStatus, LARGE_PAGE_SIZE, PAGE_SIZE};

use crate::bounce_io::{is_hpa_range_in_swiotlb, verify_swiotlb_disjoint};
use crate::exceptions::{
    validate_advance_rip, ExceptionFrame, ExceptionOrigin, SavedExceptionGprs,
};
use crate::partition_map::{
    HpaRange, PartitionMapError, StaticPartitionMap, MAX_CORES, MAX_HPA_END,
};
use crate::smp::CpuidResult;
use crate::{COM1_PORT, DEBUG_EXIT_PORT};

/// Maximum extended CPUID leaf query selector.
pub const CPUID_EXT_MAX_LEAF: u32 = 0x8000_0000;

/// AMD Encrypted Memory Capabilities CPUID leaf (`0x8000_001F`).
pub const CPUID_AMD_MEM_ENCRYPT_LEAF: u32 = 0x8000_001F;

/// `CPUID 0x8000_001F EAX` bit 0: SME supported.
pub const CPUID_8000_001F_EAX_SME: u32 = 1 << 0;
/// `CPUID 0x8000_001F EAX` bit 1: SEV supported.
pub const CPUID_8000_001F_EAX_SEV: u32 = 1 << 1;
/// `CPUID 0x8000_001F EAX` bit 3: SEV-ES supported.
pub const CPUID_8000_001F_EAX_SEV_ES: u32 = 1 << 3;
/// `CPUID 0x8000_001F EAX` bit 4: SEV-SNP supported.
pub const CPUID_8000_001F_EAX_SEV_SNP: u32 = 1 << 4;

/// Required `CPUID 0x8000_001F EAX` bits for an active SEV-SNP guest.
pub const CPUID_SNP_REQUIRED_EAX: u32 =
    CPUID_8000_001F_EAX_SEV | CPUID_8000_001F_EAX_SEV_ES | CPUID_8000_001F_EAX_SEV_SNP;

/// AMD `MSR_AMD64_SEV_ES_GHCB` (`0xC001_0130`): GHCB GPA & MSR protocol register.
pub const MSR_AMD64_SEV_ES_GHCB: u32 = 0xC001_0130;

/// AMD `MSR_AMD64_SEV` (`0xC001_0131`): active SEV/SEV-ES/SEV-SNP status bits.
pub const MSR_AMD64_SEV: u32 = 0xC001_0131;

/// `MSR_AMD64_SEV` bit 0: SEV enabled.
pub const SEV_STATUS_SEV_ENABLED: u64 = 1 << 0;
/// `MSR_AMD64_SEV` bit 1: SEV-ES enabled.
pub const SEV_STATUS_SEV_ES_ENABLED: u64 = 1 << 1;
/// `MSR_AMD64_SEV` bit 2: SEV-SNP enabled.
pub const SEV_STATUS_SEV_SNP_ENABLED: u64 = 1 << 2;
/// `MSR_AMD64_SEV` bit 3: Virtual Top-of-Memory (`vTOM`) enabled.
pub const SEV_STATUS_VTOM_ENABLED: u64 = 1 << 3;
/// `MSR_AMD64_SEV` bit 4: Reflect `#VC` debug feature enabled.
pub const SEV_STATUS_REFLECT_VC: u64 = 1 << 4;

/// Required `MSR_AMD64_SEV` bits when SEV-SNP is active.
pub const SEV_STATUS_SNP_REQUIRED: u64 =
    SEV_STATUS_SEV_ENABLED | SEV_STATUS_SEV_ES_ENABLED | SEV_STATUS_SEV_SNP_ENABLED;

/// `PVALIDATE` return code: success.
pub const PVALIDATE_OK: u32 = 0;
/// `PVALIDATE` return code: invalid input parameters.
pub const PVALIDATE_FAIL_INPUT: u32 = 1;
/// `PVALIDATE` return code: RMP entry page size mismatch (split 2 MiB -> 4 KiB).
pub const PVALIDATE_FAIL_SIZEMISMATCH: u32 = 6;

/// `PVALIDATE` `RCX` encoding for a 4 KiB page.
pub const PVALIDATE_SIZE_4K: u64 = 0;
/// `PVALIDATE` `RCX` encoding for a 2 MiB page.
pub const PVALIDATE_SIZE_2M: u64 = 1;

/// Number of 4 KiB pages contained in one 2 MiB large page.
pub const PAGES_PER_2M: u64 = LARGE_PAGE_SIZE / PAGE_SIZE;

/// Default bounded operation limit for a single `PVALIDATE` range walk.
pub const MAX_PVALIDATE_OPS: usize = 65_536;

/// Minimum GHCB protocol version accepted by `cvm-hv` (v2 required for SNP).
pub const GHCB_PROTOCOL_VERSION_MIN: u16 = 2;
/// Maximum GHCB protocol version negotiated by `cvm-hv`.
pub const GHCB_PROTOCOL_VERSION_MAX: u16 = 2;

/// Default GHCB page usage identifier (`GHCB_DEFAULT_USAGE = 0`).
pub const GHCB_DEFAULT_USAGE: u32 = 0;

/// Byte offset of `shared_buffer` within a 4 KiB [`GhcbPage`].
pub const GHCB_SHARED_BUF_OFFSET: usize = 0x800;
/// Byte length of `shared_buffer` within a 4 KiB [`GhcbPage`] (`0x7F0`).
pub const GHCB_SHARED_BUF_SIZE: usize = 2032;

/// Maximum number of [`SnpPageStateEntry`] records fitting in `shared_buffer`
/// after the 8-byte [`SnpPageStateHeader`]: `(2032 - 8) / 8 = 253`.
pub const MAX_PSC_ENTRIES: usize = (GHCB_SHARED_BUF_SIZE - 8) / 8;

/// GHCB MSR protocol request/response code mask (bits `11:0`).
pub const GHCB_MSR_INFO_MASK: u64 = 0xFFF;

/// GHCB MSR protocol: `SEV_INFO_RESP` (`0x001`).
pub const GHCB_MSR_SEV_INFO_RESP: u64 = 0x001;
/// GHCB MSR protocol: `SEV_INFO_REQ` (`0x002`).
pub const GHCB_MSR_SEV_INFO_REQ: u64 = 0x002;
/// GHCB MSR protocol: `CPUID_REQ` (`0x004`).
pub const GHCB_MSR_CPUID_REQ: u64 = 0x004;
/// GHCB MSR protocol: `CPUID_RESP` (`0x005`).
pub const GHCB_MSR_CPUID_RESP: u64 = 0x005;
/// GHCB MSR protocol: `SNP_GPA_REGISTER_REQ` (`0x012`).
pub const GHCB_MSR_SNP_GPA_REGISTER_REQ: u64 = 0x012;
/// GHCB MSR protocol: `SNP_GPA_REGISTER_RESP` (`0x013`).
pub const GHCB_MSR_SNP_GPA_REGISTER_RESP: u64 = 0x013;
/// GHCB MSR protocol: `PAGE_STATE_CHANGE_REQ` (`0x014`).
pub const GHCB_MSR_PAGE_STATE_CHANGE_REQ: u64 = 0x014;
/// GHCB MSR protocol: `PAGE_STATE_CHANGE_RESP` (`0x015`).
pub const GHCB_MSR_PAGE_STATE_CHANGE_RESP: u64 = 0x015;
/// GHCB MSR protocol: `TERMINATE_REQ` (`0x100`).
pub const GHCB_MSR_TERMINATE_REQ: u64 = 0x100;

/// GHCB MSR error sentinel for rejected GPA registration (`0xFFFF_FFFF_FFFF_F013`).
pub const GHCB_MSR_GPA_REGISTER_ERROR: u64 = 0xFFFF_FFFF_FFFF_F013;

/// GHCB MSR Page-State Change operation shift (bits `55:52`).
pub const GHCB_MSR_PSC_OP_SHIFT: u32 = 52;
/// GHCB MSR Page-State Change GFN shift (bits `51:12`).
pub const GHCB_MSR_PSC_GFN_SHIFT: u32 = 12;
/// GHCB MSR Page-State Change 40-bit GFN mask.
pub const GHCB_MSR_PSC_GFN_MASK: u64 = (1u64 << 40) - 1;

/// AMD SVM exit code: `CPUID` (`0x072`).
pub const SVM_EXIT_CPUID: u64 = 0x072;
/// AMD SVM exit code: `IOIO` (`0x07B`).
pub const SVM_EXIT_IOIO: u64 = 0x07B;
/// AMD SVM exit code: `MSR` (`0x07C`).
pub const SVM_EXIT_MSR: u64 = 0x07C;
/// AMD SVM exit code: Nested Page Fault (`0x400`).
pub const SVM_EXIT_NPF: u64 = 0x400;

/// GHCB NAE exit code: `MMIO_READ` (`0x8000_0001`).
pub const SVM_VMGEXIT_MMIO_READ: u64 = 0x8000_0001;
/// GHCB NAE exit code: `MMIO_WRITE` (`0x8000_0002`).
pub const SVM_VMGEXIT_MMIO_WRITE: u64 = 0x8000_0002;
/// GHCB NAE exit code: Page-State Change (`0x8000_0010`).
pub const SVM_VMGEXIT_PSC: u64 = 0x8000_0010;

/// `IOIO` `sw_exit_info_1` bit 0: `IN` instruction (`0` = `OUT`).
pub const IOIO_TYPE_IN: u64 = 1 << 0;
/// `IOIO` `sw_exit_info_1` bit 2: string I/O (`INS`/`OUTS`, rejected).
pub const IOIO_STR: u64 = 1 << 2;
/// `IOIO` `sw_exit_info_1` bit 3: `REP`-prefixed I/O (rejected).
pub const IOIO_REP: u64 = 1 << 3;
/// `IOIO` `sw_exit_info_1` bit 4: 8-bit operand.
pub const IOIO_SZ8: u64 = 1 << 4;
/// `IOIO` `sw_exit_info_1` bit 5: 16-bit operand.
pub const IOIO_SZ16: u64 = 1 << 5;
/// `IOIO` `sw_exit_info_1` bit 6: 32-bit operand.
pub const IOIO_SZ32: u64 = 1 << 6;

/// `MSR` `sw_exit_info_1` value for `RDMSR`.
pub const MSR_EXIT_READ: u64 = 0;
/// `MSR` `sw_exit_info_1` value for `WRMSR`.
pub const MSR_EXIT_WRITE: u64 = 1;

/// `IA32_APIC_BASE` MSR index (read-only allowlisted for `#VC`).
pub const IA32_APIC_BASE_MSR: u32 = 0x1B;
/// First x2APIC MSR index (`0x800`).
pub const X2APIC_MSR_START: u32 = 0x800;
/// Last x2APIC MSR index (`0x83F`).
pub const X2APIC_MSR_END: u32 = 0x83F;

/// Maximum number of validated upstream MMIO windows tracked by [`MmioAllowlist`].
pub const MAX_MMIO_ALLOWLIST_ENTRIES: usize = 16;

/// Maximum x86-64 instruction length inspected during minimal `#VC` decoding.
pub const MAX_VC_INSN_LEN: usize = 15;

/// GHCB `valid_bitmap` byte offsets for standard save-area fields (each bit
/// index is `offset / 8`).
pub const GHCB_OFF_CPL: usize = 0x0CB;
pub const GHCB_OFF_DR7: usize = 0x160;
pub const GHCB_OFF_RAX: usize = 0x1F8;
pub const GHCB_OFF_RCX: usize = 0x308;
pub const GHCB_OFF_RDX: usize = 0x310;
pub const GHCB_OFF_RBX: usize = 0x318;
pub const GHCB_OFF_RBP: usize = 0x328;
pub const GHCB_OFF_RSI: usize = 0x330;
pub const GHCB_OFF_RDI: usize = 0x338;
pub const GHCB_OFF_R8: usize = 0x340;
pub const GHCB_OFF_R9: usize = 0x348;
pub const GHCB_OFF_R10: usize = 0x350;
pub const GHCB_OFF_R11: usize = 0x358;
pub const GHCB_OFF_R12: usize = 0x360;
pub const GHCB_OFF_R13: usize = 0x368;
pub const GHCB_OFF_R14: usize = 0x370;
pub const GHCB_OFF_R15: usize = 0x378;
pub const GHCB_OFF_SW_EXIT_CODE: usize = 0x390;
pub const GHCB_OFF_SW_EXIT_INFO_1: usize = 0x398;
pub const GHCB_OFF_SW_EXIT_INFO_2: usize = 0x3A0;
pub const GHCB_OFF_SW_SCRATCH: usize = 0x3A8;
pub const GHCB_OFF_XCR0: usize = 0x3E8;
pub const GHCB_OFF_VALID_BITMAP: usize = 0x3F0;
pub const GHCB_OFF_X87_STATE_GPA: usize = 0x400;
pub const GHCB_OFF_PROTOCOL_VERSION: usize = 0xFFA;
pub const GHCB_OFF_USAGE: usize = 0xFFC;

/// Termination reason code set `0` (GHCB general termination set).
pub const GHCB_TERMINATE_REASON_SET: u8 = 0;

/// Termination reason codes written into `GHCB_MSR_TERMINATE_REQ[23:16]`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminateReason {
    /// Generic unrecoverable guest termination.
    General = 0x00,
    /// Hypervisor does not support GHCB protocol version 2.
    GhcbVersionUnsupported = 0x01,
    /// Required SEV-SNP architectural feature missing or tampered.
    SnpFeatureUnsupported = 0x02,
    /// Nested `#VC` exception detected on a core already servicing `#VC`.
    NestedVc = 0x10,
    /// GHCB protocol check failed (malformed response or bitmap tampering).
    ProtocolError = 0x11,
    /// Disallowed or unvalidated `#VC` exit code / operation.
    InvalidVcExit = 0x12,
}

/// Page-State Change (`PSC`) operation codes (GHCB v2 §4.1.6 & MSR `0x014`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PscOp {
    /// Transition page from shared back to private.
    Private = 1,
    /// Transition page from private to shared (`L0_SWIOTLB` only).
    Shared = 2,
}

impl PscOp {
    /// Parses a raw 4-bit operation code.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Private),
            2 => Some(Self::Shared),
            _ => None,
        }
    }
}

/// Page granularity for `PVALIDATE` and `PSC` operations.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PvalidatePageSize {
    /// 4 KiB page (`RCX = 0`).
    Size4K = 0,
    /// 2 MiB large page (`RCX = 1`).
    Size2M = 1,
}

impl PvalidatePageSize {
    /// Returns the byte length represented by this page size.
    #[must_use]
    pub const fn byte_len(self) -> u64 {
        match self {
            Self::Size4K => PAGE_SIZE,
            Self::Size2M => LARGE_PAGE_SIZE,
        }
    }

    /// Returns the `PVALIDATE` `RCX` register value.
    #[must_use]
    pub const fn rcx_value(self) -> u64 {
        self as u64
    }
}

/// Hardware result of a single `PVALIDATE` instruction execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PvalidateHwResult {
    /// Architectural `EAX` return code (`0`, `1`, `6`, ...).
    pub error_code: u32,
    /// `RFLAGS.CF`: `true` when no RMP update occurred (already in target state).
    pub cf: bool,
}

impl PvalidateHwResult {
    /// Convenience constructor for a clean successful validation (`EAX = 0, CF = false`).
    #[must_use]
    pub const fn ok() -> Self {
        Self {
            error_code: PVALIDATE_OK,
            cf: false,
        }
    }
}

/// Summary counters returned by bounded `PVALIDATE` walks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PvalidateSummary {
    /// Number of 4 KiB pages successfully processed.
    pub pages_4k: u64,
    /// Number of 2 MiB pages successfully processed.
    pub pages_2m: u64,
    /// Number of 2 MiB pages split into `512 × 4 KiB` on `PVALIDATE_FAIL_SIZEMISMATCH`.
    pub split_2m_to_4k: u64,
    /// Total bytes successfully processed.
    pub validated_bytes: u64,
}

impl PvalidateSummary {
    /// Returns a zeroed summary used for non-SNP no-op boot paths.
    #[must_use]
    pub const fn noop() -> Self {
        Self {
            pages_4k: 0,
            pages_2m: 0,
            split_2m_to_4k: 0,
            validated_bytes: 0,
        }
    }

    fn merge(&mut self, other: Self) {
        self.pages_4k = self.pages_4k.saturating_add(other.pages_4k);
        self.pages_2m = self.pages_2m.saturating_add(other.pages_2m);
        self.split_2m_to_4k = self.split_2m_to_4k.saturating_add(other.split_2m_to_4k);
        self.validated_bytes = self.validated_bytes.saturating_add(other.validated_bytes);
    }
}

/// Result of runtime SEV-SNP detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnpDetection {
    /// Running on a non-SNP CPU/VM (e.g., plain QEMU TCG or bare metal).
    Inactive,
    /// Running inside an active AMD SEV-SNP confidential VM.
    Active {
        /// Physical address bit position of the encryption C-bit (`32..52`).
        c_bit_pos: u8,
        /// Bit mask `1u64 << c_bit_pos`.
        c_bit_mask: u64,
        /// Raw `MSR_AMD64_SEV` value observed during detection.
        sev_status: u64,
    },
}

/// Validated response from GHCB MSR protocol `SEV_INFO_REQ`/`SEV_INFO_RESP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GhcbSevInfo {
    /// Minimum GHCB protocol version supported by the hypervisor.
    pub min_version: u16,
    /// Maximum GHCB protocol version supported by the hypervisor.
    pub max_version: u16,
    /// Negotiated protocol version (currently always `2`).
    pub negotiated_version: u16,
    /// Encryption C-bit position confirmed by the hypervisor.
    pub c_bit_pos: u8,
}

/// Typed errors returned by SEV-SNP boot validation, GHCB protocol, `PSC`
/// confinement, and `#VC` handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnpError {
    /// `CPUID 0x8000_001F EBX[5:0]` reported an invalid C-bit position.
    InvalidCBitPosition { bit: u8 },
    /// `MSR_AMD64_SEV` reported `SNP` active without `SEV` and `SEV-ES`.
    InconsistentSevStatus { sev_status: u64 },
    /// Range passed to `PVALIDATE` is empty, overflows, exceeds `MAX_HPA_END`,
    /// or is not 4 KiB-aligned.
    PvalidateUnaligned { base: u64, len: u64 },
    /// `PVALIDATE` returned `PVALIDATE_FAIL_INPUT` (`1`).
    PvalidateInvalidInput { gpa: u64, size: PvalidatePageSize },
    /// `PVALIDATE` set `CF = 1` (page was already in the requested RMP state).
    PvalidateAlreadyInState { gpa: u64, size: PvalidatePageSize },
    /// `PVALIDATE` returned `PVALIDATE_FAIL_SIZEMISMATCH` on a 4 KiB page.
    PvalidateSizeMismatchOn4K { gpa: u64 },
    /// `PVALIDATE` returned an unknown architectural error code.
    PvalidateUnexpectedError {
        gpa: u64,
        size: PvalidatePageSize,
        code: u32,
    },
    /// Private boot `PVALIDATE` attempted on a range overlapping `L0_SWIOTLB`.
    PvalidateRangeOverlapsSwiotlb { base: u64, len: u64 },
    /// Bounded `PVALIDATE` step budget was exhausted before range completion.
    PvalidateBudgetExceeded { max_ops: usize },
    /// Hypervisor does not support GHCB protocol version 2.
    GhcbVersionUnsupported { min_version: u16, max_version: u16 },
    /// GHCB MSR `SEV_INFO_RESP` had unexpected code or nonzero reserved bits.
    GhcbInfoInvalidResponse { raw: u64 },
    /// Hypervisor `SEV_INFO_RESP` C-bit disagreed with `CPUID 0x8000_001F`.
    GhcbCBitMismatch { expected: u8, actual: u8 },
    /// GHCB page GPA is zero, unaligned, or exceeds `MAX_HPA_END`.
    GhcbGpaNotAligned { gpa: u64 },
    /// GHCB page GPA lies outside `L0_SWIOTLB` (§3.3 Invariant 4).
    GhcbGpaOutsideSwiotlb { gpa: u64 },
    /// Hypervisor rejected `SNP_GPA_REGISTER_REQ` or echoed a different GPA.
    GhcbRegisterRejected { expected_gpa: u64, resp: u64 },
    /// GHCB MSR `PAGE_STATE_CHANGE_RESP` reported wrong code or nonzero error.
    GhcbPscMsrFailed { resp: u64 },
    /// Hypervisor GHCB response omitted a required bit in `valid_bitmap`.
    GhcbResponseMissingBits { exit_code: u64, field_offset: usize },
    /// Hypervisor GHCB response carried an invalid status or tampered value.
    GhcbResponseInvalidInfo {
        exit_code: u64,
        info1: u64,
        info2: u64,
    },
    /// `Private -> Shared` or revocation target is not strictly within
    /// `L0_SWIOTLB` (or overlaps private HV/PT-pool/partition memory).
    SharedRangeOutsideSwiotlb { base: u64, len: u64 },
    /// `PSC` target range is empty or overflows `u64` / `MAX_HPA_END`.
    SharedRangeEmptyOrOverflow { base: u64, len: u64 },
    /// `PSC` target range is not 4 KiB-aligned.
    SharedRangeNotPageAligned { base: u64, len: u64 },
    /// Zeroizing a range before share/revoke failed; caller must abort.
    ZeroizeFailed { base: u64, len: u64 },
    /// `PSC` batch exceeded [`MAX_PSC_ENTRIES`] (`253`).
    PscTooManyEntries { count: usize },
    /// `PSC` `VMGEXIT` failed or stopped short of `end_entry`.
    PscPageError {
        cur_entry: u16,
        end_entry: u16,
        info1: u64,
        info2: u64,
    },
    /// Nested `#VC` arrived while the current core was already servicing `#VC`.
    NestedVc { core_id: usize },
    /// `#VC` dispatcher invoked with a vector other than `29` (`#VC`).
    InvalidVcVector { vector: u64 },
    /// Disallowed or unsupported `#VC` SVM exit code.
    DisallowedExitCode { exit_code: u64 },
    /// Disallowed `CPUID` leaf requested via `#VC`.
    DisallowedCpuidLeaf { leaf: u32, subleaf: u32 },
    /// Disallowed I/O port, direction, width, or CPL3 port access via `#VC`.
    DisallowedIoPort {
        port: u16,
        is_in: bool,
        size: u8,
        is_user: bool,
    },
    /// Disallowed MSR access (or CPL3 MSR access) via `#VC`.
    DisallowedMsr {
        msr: u32,
        is_write: bool,
        is_user: bool,
    },
    /// Unsupported/unrecognized instruction encoding at faulting `#VC` `RIP`.
    UnsupportedInstructionEncoding { exit_code: u64 },
    /// MMIO access width is not in `{1, 2, 4, 8}`.
    InvalidMmioWidth { width: u8 },
    /// MMIO physical address is unaligned for width or overflows `u64`.
    UnalignedMmioAddress { gpa: u64, width: u8 },
    /// MMIO range falls outside the validated upstream [`MmioAllowlist`].
    MmioAddressOutOfAllowlist { gpa: u64, width: u8 },
    /// Candidate MMIO allowlist overlaps private memory or `L0_SWIOTLB`.
    MmioAllowlistOverlapsPrivateMemory { base: u64, len: u64 },
    /// `core_id` is out of bounds (`>= MAX_CORES`).
    InvalidCoreId { core_id: usize },
    /// GHCB page not initialized or missing.
    GhcbNotInitialized,
    /// Underlying [`StaticPartitionMap`] validation failed.
    PartitionMap(PartitionMapError),
    /// Return `RIP` failed [`validate_advance_rip`].
    InvalidAdvanceRip { next_rip: u64 },
    /// Hardware MSR access failed (e.g., `#GP` in mock/unsupported environment).
    MsrFault { msr: u32 },
    /// `#VC` frame `CS` privilege level disagreed with `from_user` flag (or
    /// `from_user` was not `0` or `1`).
    OriginMismatch { cs: u64, from_user: u64 },
    /// `SnpPageStateEntry` carried nonzero `cur_page` or reserved bits `63:57`.
    InvalidPscEntry { entry: u64 },
    /// Candidate MMIO allowlist exceeded [`MAX_MMIO_ALLOWLIST_ENTRIES`].
    MmioAllowlistFull { count: usize, max: usize },
    /// Candidate MMIO allowlist window is empty, overflows, or exceeds `MAX_HPA_END`.
    InvalidMmioWindow { base: u64, len: u64 },
    /// GHCB MSR `CPUID_RESP` had unexpected code or nonzero reserved bits.
    GhcbCpuidInvalidResponse { raw: u64 },
}

impl From<PartitionMapError> for SnpError {
    fn from(err: PartitionMapError) -> Self {
        Self::PartitionMap(err)
    }
}

impl From<SnpError> for HvStatus {
    fn from(err: SnpError) -> Self {
        match err {
            SnpError::DisallowedIoPort { is_user: true, .. }
            | SnpError::DisallowedMsr { is_user: true, .. }
            | SnpError::SharedRangeOutsideSwiotlb { .. }
            | SnpError::GhcbGpaOutsideSwiotlb { .. }
            | SnpError::MmioAddressOutOfAllowlist { .. }
            | SnpError::OriginMismatch { .. } => Self::Eperm,
            SnpError::PvalidateInvalidInput { .. }
            | SnpError::PvalidateUnaligned { .. }
            | SnpError::GhcbGpaNotAligned { .. }
            | SnpError::SharedRangeEmptyOrOverflow { .. }
            | SnpError::SharedRangeNotPageAligned { .. }
            | SnpError::InvalidMmioWidth { .. }
            | SnpError::UnalignedMmioAddress { .. }
            | SnpError::PscTooManyEntries { .. }
            | SnpError::InvalidPscEntry { .. }
            | SnpError::MmioAllowlistFull { .. }
            | SnpError::InvalidMmioWindow { .. }
            | SnpError::InvalidCoreId { .. }
            | SnpError::InvalidVcVector { .. }
            | SnpError::InvalidAdvanceRip { .. }
            | SnpError::MmioAllowlistOverlapsPrivateMemory { .. }
            | SnpError::PvalidateRangeOverlapsSwiotlb { .. }
            | SnpError::PartitionMap(_) => Self::Einval,
            _ => Self::Eio,
        }
    }
}

impl fmt::Display for SnpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for SnpError {}

/// GHCB v2 page layout (`4096` bytes, 4 KiB-aligned, AMD Publication #56421 Table 3).
#[repr(C, align(4096))]
#[derive(Clone, Copy)]
pub struct GhcbPage {
    _res_000: [u8; 0x0CB],
    /// Current Privilege Level (`0x0CB`).
    pub cpl: u8,
    _res_0cc: [u8; 0x094],
    /// Debug control register `DR7` (`0x160`).
    pub dr7: u64,
    _res_168: [u8; 0x090],
    /// `RAX` register (`0x1F8`).
    pub rax: u64,
    _res_200: [u8; 0x108],
    /// `RCX` register (`0x308`).
    pub rcx: u64,
    /// `RDX` register (`0x310`).
    pub rdx: u64,
    /// `RBX` register (`0x318`).
    pub rbx: u64,
    _res_320: u64,
    /// `RBP` register (`0x328`).
    pub rbp: u64,
    /// `RSI` register (`0x330`).
    pub rsi: u64,
    /// `RDI` register (`0x338`).
    pub rdi: u64,
    /// `R8` register (`0x340`).
    pub r8: u64,
    /// `R9` register (`0x348`).
    pub r9: u64,
    /// `R10` register (`0x350`).
    pub r10: u64,
    /// `R11` register (`0x358`).
    pub r11: u64,
    /// `R12` register (`0x360`).
    pub r12: u64,
    /// `R13` register (`0x368`).
    pub r13: u64,
    /// `R14` register (`0x370`).
    pub r14: u64,
    /// `R15` register (`0x378`).
    pub r15: u64,
    _res_380: [u8; 0x010],
    /// Software exit code (`0x390`).
    pub sw_exit_code: u64,
    /// Software exit info 1 (`0x398`).
    pub sw_exit_info_1: u64,
    /// Software exit info 2 (`0x3A0`).
    pub sw_exit_info_2: u64,
    /// Software scratch GPA (`0x3A8`).
    pub sw_scratch: u64,
    _res_3b0: [u8; 0x038],
    /// Extended Control Register 0 (`0x3E8`).
    pub xcr0: u64,
    /// 128-bit bitmap indicating valid 8-byte fields in `0x000..0x400` (`0x3F0`).
    pub valid_bitmap: [u8; 16],
    /// Guest physical address of optional x87 state (`0x400`).
    pub x87_state_gpa: u64,
    _res_408: [u8; 0x3F8],
    /// Shared hypervisor communication buffer (`0x800..0xFF0`, 2032 bytes).
    pub shared_buffer: [u8; GHCB_SHARED_BUF_SIZE],
    _res_ff0: [u8; 0x00A],
    /// Negotiated GHCB protocol version (`0xFFA`).
    pub ghcb_protocol_version: u16,
    /// GHCB page usage code (`0xFFC`, `0` = default).
    pub ghcb_usage: u32,
}

const _: () = {
    assert!(size_of::<GhcbPage>() == 4096);
    assert!(align_of::<GhcbPage>() == 4096);
    assert!(offset_of!(GhcbPage, cpl) == GHCB_OFF_CPL);
    assert!(offset_of!(GhcbPage, dr7) == GHCB_OFF_DR7);
    assert!(offset_of!(GhcbPage, rax) == GHCB_OFF_RAX);
    assert!(offset_of!(GhcbPage, rcx) == GHCB_OFF_RCX);
    assert!(offset_of!(GhcbPage, rdx) == GHCB_OFF_RDX);
    assert!(offset_of!(GhcbPage, rbx) == GHCB_OFF_RBX);
    assert!(offset_of!(GhcbPage, rbp) == GHCB_OFF_RBP);
    assert!(offset_of!(GhcbPage, rsi) == GHCB_OFF_RSI);
    assert!(offset_of!(GhcbPage, rdi) == GHCB_OFF_RDI);
    assert!(offset_of!(GhcbPage, r8) == GHCB_OFF_R8);
    assert!(offset_of!(GhcbPage, r9) == GHCB_OFF_R9);
    assert!(offset_of!(GhcbPage, r10) == GHCB_OFF_R10);
    assert!(offset_of!(GhcbPage, r11) == GHCB_OFF_R11);
    assert!(offset_of!(GhcbPage, r12) == GHCB_OFF_R12);
    assert!(offset_of!(GhcbPage, r13) == GHCB_OFF_R13);
    assert!(offset_of!(GhcbPage, r14) == GHCB_OFF_R14);
    assert!(offset_of!(GhcbPage, r15) == GHCB_OFF_R15);
    assert!(offset_of!(GhcbPage, sw_exit_code) == GHCB_OFF_SW_EXIT_CODE);
    assert!(offset_of!(GhcbPage, sw_exit_info_1) == GHCB_OFF_SW_EXIT_INFO_1);
    assert!(offset_of!(GhcbPage, sw_exit_info_2) == GHCB_OFF_SW_EXIT_INFO_2);
    assert!(offset_of!(GhcbPage, sw_scratch) == GHCB_OFF_SW_SCRATCH);
    assert!(offset_of!(GhcbPage, xcr0) == GHCB_OFF_XCR0);
    assert!(offset_of!(GhcbPage, valid_bitmap) == GHCB_OFF_VALID_BITMAP);
    assert!(offset_of!(GhcbPage, x87_state_gpa) == GHCB_OFF_X87_STATE_GPA);
    assert!(offset_of!(GhcbPage, shared_buffer) == GHCB_SHARED_BUF_OFFSET);
    assert!(offset_of!(GhcbPage, ghcb_protocol_version) == GHCB_OFF_PROTOCOL_VERSION);
    assert!(offset_of!(GhcbPage, ghcb_usage) == GHCB_OFF_USAGE);
};

impl Default for GhcbPage {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl GhcbPage {
    /// Returns a zero-initialized [`GhcbPage`].
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            _res_000: [0; 0x0CB],
            cpl: 0,
            _res_0cc: [0; 0x094],
            dr7: 0,
            _res_168: [0; 0x090],
            rax: 0,
            _res_200: [0; 0x108],
            rcx: 0,
            rdx: 0,
            rbx: 0,
            _res_320: 0,
            rbp: 0,
            rsi: 0,
            rdi: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            _res_380: [0; 0x010],
            sw_exit_code: 0,
            sw_exit_info_1: 0,
            sw_exit_info_2: 0,
            sw_scratch: 0,
            _res_3b0: [0; 0x038],
            xcr0: 0,
            valid_bitmap: [0; 16],
            x87_state_gpa: 0,
            _res_408: [0; 0x3F8],
            shared_buffer: [0; GHCB_SHARED_BUF_SIZE],
            _res_ff0: [0; 0x00A],
            ghcb_protocol_version: 0,
            ghcb_usage: GHCB_DEFAULT_USAGE,
        }
    }

    /// Marks the 8-byte save-area field at byte `offset` valid in `valid_bitmap`.
    pub fn set_valid(&mut self, offset: usize) {
        if offset < GHCB_OFF_VALID_BITMAP {
            let bit = offset / 8;
            self.valid_bitmap[bit / 8] |= 1u8 << (bit & 7);
        }
    }

    /// Returns `true` if `offset` is marked valid in `bitmap`.
    #[must_use]
    pub const fn bitmap_is_valid(bitmap: &[u8; 16], offset: usize) -> bool {
        if offset >= GHCB_OFF_VALID_BITMAP {
            return false;
        }
        let bit = offset / 8;
        (bitmap[bit / 8] & (1u8 << (bit & 7))) != 0
    }

    /// Returns `true` if the 8-byte save-area field at `offset` is marked valid.
    #[must_use]
    pub const fn is_valid(&self, offset: usize) -> bool {
        Self::bitmap_is_valid(&self.valid_bitmap, offset)
    }

    /// Clears all register, exit-info, scratch, bitmap, and shared-buffer bytes.
    pub fn zeroize_sensitive(&mut self) {
        self.rax = 0;
        self.rcx = 0;
        self.rdx = 0;
        self.rbx = 0;
        self.rbp = 0;
        self.rsi = 0;
        self.rdi = 0;
        self.r8 = 0;
        self.r9 = 0;
        self.r10 = 0;
        self.r11 = 0;
        self.r12 = 0;
        self.r13 = 0;
        self.r14 = 0;
        self.r15 = 0;
        self.sw_exit_code = 0;
        self.sw_exit_info_1 = 0;
        self.sw_exit_info_2 = 0;
        self.sw_scratch = 0;
        self.xcr0 = 0;
        self.valid_bitmap = [0; 16];
        self.shared_buffer.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Header at offset `0` of the GHCB `shared_buffer` for `SVM_VMGEXIT_PSC`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnpPageStateHeader {
    /// Index of the next entry to process (updated by the hypervisor).
    pub cur_entry: u16,
    /// Index of the last valid entry (inclusive).
    pub end_entry: u16,
    /// Reserved (must be `0`).
    pub reserved: u32,
}

const _: () = {
    assert!(size_of::<SnpPageStateHeader>() == 8);
};

impl SnpPageStateHeader {
    /// Encodes header into 8 little-endian bytes.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        let cur = self.cur_entry.to_le_bytes();
        let end = self.end_entry.to_le_bytes();
        let res = self.reserved.to_le_bytes();
        out[0] = cur[0];
        out[1] = cur[1];
        out[2] = end[0];
        out[3] = end[1];
        out[4] = res[0];
        out[5] = res[1];
        out[6] = res[2];
        out[7] = res[3];
        out
    }

    /// Decodes header from 8 little-endian bytes.
    #[must_use]
    pub const fn from_le_bytes(bytes: [u8; 8]) -> Self {
        Self {
            cur_entry: u16::from_le_bytes([bytes[0], bytes[1]]),
            end_entry: u16::from_le_bytes([bytes[2], bytes[3]]),
            reserved: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }
}

/// Encoded 8-byte entry inside the GHCB `PSC` table (GHCB v2 §4.1.6).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnpPageStateEntry(pub u64);

impl SnpPageStateEntry {
    /// Builds a `PSC` entry for `gpa` with `op` and `size` (`cur_page = 0`).
    #[must_use]
    pub const fn new(gpa: u64, op: PscOp, size: PvalidatePageSize) -> Option<Self> {
        let align = size.byte_len();
        if (gpa & (align - 1)) != 0 || gpa >= MAX_HPA_END {
            return None;
        }
        let gfn = (gpa >> 12) & GHCB_MSR_PSC_GFN_MASK;
        let raw = (gfn << 12) | ((op as u64) << 52) | ((size as u64) << 56);
        Some(Self(raw))
    }

    /// Returns the `cur_page` sub-page index (`bits 11:0`).
    #[must_use]
    pub const fn cur_page(self) -> u16 {
        (self.0 & 0xFFF) as u16
    }

    /// Returns the 40-bit guest physical frame number (`bits 51:12`).
    #[must_use]
    pub const fn gfn(self) -> u64 {
        (self.0 >> 12) & GHCB_MSR_PSC_GFN_MASK
    }

    /// Returns the decoded [`PscOp`] (`bits 55:52`).
    #[must_use]
    pub const fn op(self) -> Option<PscOp> {
        PscOp::from_u8(((self.0 >> 52) & 0xF) as u8)
    }

    /// Returns the page size (`bit 56`).
    #[must_use]
    pub const fn page_size(self) -> PvalidatePageSize {
        if ((self.0 >> 56) & 1) == 0 {
            PvalidatePageSize::Size4K
        } else {
            PvalidatePageSize::Size2M
        }
    }
}

/// Private request descriptor written into the GHCB page before `VMGEXIT`.
#[derive(Clone, Copy, Debug)]
pub struct GhcbRequest {
    pub sw_exit_code: u64,
    pub sw_exit_info_1: u64,
    pub sw_exit_info_2: u64,
    pub sw_scratch: u64,
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub xcr0: u64,
    pub valid_bitmap: [u8; 16],
    pub ghcb_protocol_version: u16,
    pub shared_buf_len: usize,
    pub shared_buf: [u8; GHCB_SHARED_BUF_SIZE],
}

impl GhcbRequest {
    /// Constructs an empty request header for `sw_exit_code`.
    #[must_use]
    pub const fn new(sw_exit_code: u64) -> Self {
        let mut req = Self {
            sw_exit_code,
            sw_exit_info_1: 0,
            sw_exit_info_2: 0,
            sw_scratch: 0,
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            xcr0: 0,
            valid_bitmap: [0; 16],
            ghcb_protocol_version: GHCB_PROTOCOL_VERSION_MAX,
            shared_buf_len: 0,
            shared_buf: [0; GHCB_SHARED_BUF_SIZE],
        };
        req.set_valid(GHCB_OFF_SW_EXIT_CODE);
        req.set_valid(GHCB_OFF_SW_EXIT_INFO_1);
        req.set_valid(GHCB_OFF_SW_EXIT_INFO_2);
        req
    }

    /// Marks the 8-byte save-area field at `offset` valid in the outgoing request.
    pub const fn set_valid(&mut self, offset: usize) {
        if offset < GHCB_OFF_VALID_BITMAP {
            let bit = offset / 8;
            self.valid_bitmap[bit / 8] |= 1u8 << (bit & 7);
        }
    }
}

/// Private by-value snapshot of hypervisor-writable GHCB response fields read
/// **once** after `VMGEXIT` (prevents TOCTOU double fetches).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GhcbResponseSnapshot {
    pub valid_bitmap: [u8; 16],
    pub sw_exit_info_1: u64,
    pub sw_exit_info_2: u64,
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    /// First 8 bytes of `shared_buffer` (used by `MMIO_READ` and `PSC` header).
    pub shared_head: [u8; 8],
}

impl GhcbResponseSnapshot {
    /// Checks that `offset` is set in the snapshotted `valid_bitmap`.
    pub const fn require_valid(&self, exit_code: u64, offset: usize) -> Result<(), SnpError> {
        if GhcbPage::bitmap_is_valid(&self.valid_bitmap, offset) {
            Ok(())
        } else {
            Err(SnpError::GhcbResponseMissingBits {
                exit_code,
                field_offset: offset,
            })
        }
    }
}

/// Safe hardware abstraction seam for SEV-SNP detection, `PVALIDATE`, GHCB
/// MSR/page calls, and range zeroization.
///
/// Host unit tests implement this trait in pure safe Rust with adversarial
/// hypervisor mocks.
pub trait SnpHardwareOps {
    /// Executes `CPUID(leaf, subleaf)`.
    fn cpuid(&self, leaf: u32, subleaf: u32) -> CpuidResult;
    /// Reads an architectural/AMD MSR.
    fn rdmsr(&mut self, msr: u32) -> Result<u64, SnpError>;
    /// Writes an architectural/AMD MSR.
    fn wrmsr(&mut self, msr: u32, val: u64) -> Result<(), SnpError>;
    /// Executes `PVALIDATE` on `gpa` (`validate = true` validates private).
    fn pvalidate(&mut self, gpa: u64, size: PvalidatePageSize, validate: bool)
        -> PvalidateHwResult;
    /// Writes `req` to `MSR_AMD64_SEV_ES_GHCB`, executes `VMGEXIT`, and reads
    /// back the response from `MSR_AMD64_SEV_ES_GHCB`.
    fn vmgexit_msr(&mut self, req: u64) -> Result<u64, SnpError>;
    /// Writes `req` into the shared GHCB page.
    fn ghcb_write_request(&mut self, req: &GhcbRequest) -> Result<(), SnpError>;
    /// Executes `VMGEXIT` using the registered GHCB page.
    fn vmgexit_ghcb(&mut self) -> Result<(), SnpError>;
    /// Reads a single consistent by-value snapshot of hypervisor response fields.
    fn ghcb_read_snapshot(&self) -> GhcbResponseSnapshot;
    /// Zeroizes sensitive fields in the shared GHCB page.
    fn ghcb_zeroize(&mut self) -> Result<(), SnpError>;
    /// Zeroizes the given host physical address range before sharing or
    /// re-validating as private.
    fn zeroize_range(&mut self, range: HpaRange) -> Result<(), SnpError>;
}

/// Validated allowlist of upstream device MMIO windows permitted via `#VC` /
/// GHCB `MMIO_READ` and `MMIO_WRITE`.
#[derive(Clone, Copy, Debug)]
pub struct MmioAllowlist {
    ranges: [Option<HpaRange>; MAX_MMIO_ALLOWLIST_ENTRIES],
    count: usize,
}

impl MmioAllowlist {
    /// Constructs an empty allowlist (denies every MMIO access).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            ranges: [None; MAX_MMIO_ALLOWLIST_ENTRIES],
            count: 0,
        }
    }

    /// Builds a validated allowlist ensuring every window is non-empty, does
    /// not overflow, stays below [`MAX_HPA_END`], and is strictly disjoint from
    /// `hv_reserved`, `swiotlb`, `pt_pool`, and all partition RAM slices.
    pub fn build(map: &StaticPartitionMap, windows: &[HpaRange]) -> Result<Self, SnpError> {
        map.validate()?;
        if windows.len() > MAX_MMIO_ALLOWLIST_ENTRIES {
            return Err(SnpError::MmioAllowlistFull {
                count: windows.len(),
                max: MAX_MMIO_ALLOWLIST_ENTRIES,
            });
        }
        let mut out = Self::empty();
        for &w in windows {
            let Some(end) = w.end() else {
                return Err(SnpError::InvalidMmioWindow {
                    base: w.base,
                    len: w.len,
                });
            };
            if w.is_empty() || end > MAX_HPA_END {
                return Err(SnpError::InvalidMmioWindow {
                    base: w.base,
                    len: w.len,
                });
            }
            if w.overlaps(&map.hv_reserved)
                || w.overlaps(&map.swiotlb)
                || w.overlaps(&map.pt_pool.hpa)
            {
                return Err(SnpError::MmioAllowlistOverlapsPrivateMemory {
                    base: w.base,
                    len: w.len,
                });
            }
            for slice in map.partitions[..map.partition_count].iter().flatten() {
                if w.overlaps(&slice.hpa) {
                    return Err(SnpError::MmioAllowlistOverlapsPrivateMemory {
                        base: w.base,
                        len: w.len,
                    });
                }
            }
            out.ranges[out.count] = Some(w);
            out.count += 1;
        }
        Ok(out)
    }

    /// Returns `true` if `[gpa, gpa + width)` lies completely within one
    /// allowlisted upstream device MMIO window.
    #[must_use]
    pub fn contains_access(&self, gpa: u64, width: u8) -> bool {
        let len = u64::from(width);
        let req = HpaRange::new(gpa, len);
        if req.is_empty() || req.end().is_none() {
            return false;
        }
        let mut i = 0;
        while i < self.count {
            if let Some(w) = self.ranges[i] {
                if w.contains_range(&req) {
                    return true;
                }
            }
            i += 1;
        }
        false
    }
}

/// Validated MMIO request issued via GHCB `SVM_VMGEXIT_MMIO_READ/WRITE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmioRequest {
    /// Target physical address (must be naturally aligned to `width`).
    pub gpa: u64,
    /// Access width in bytes (`1`, `2`, `4`, or `8`).
    pub width: u8,
    /// `None` for read, `Some(value)` for write.
    pub write_data: Option<u64>,
}

/// Per-core `#VC` re-entrancy guard and GHCB binding (never uses `GSBASE`).
#[repr(C, align(64))]
pub struct VcCoreState {
    /// Logical core ID (`0..MAX_CORES`).
    pub core_id: usize,
    /// Non-nested `#VC` guard (`true` while this core is executing `#VC`).
    pub in_vc: AtomicBool,
    /// Registered GHCB page GPA inside `L0_SWIOTLB`.
    pub ghcb_gpa: u64,
    /// Encryption C-bit position verified during boot detection.
    pub c_bit_pos: u8,
    /// Whether this core's GHCB page has been negotiated and registered.
    pub initialized: bool,
}

impl VcCoreState {
    /// Creates an uninitialized per-core `#VC` state slot.
    #[must_use]
    pub const fn new(core_id: usize) -> Self {
        Self {
            core_id,
            in_vc: AtomicBool::new(false),
            ghcb_gpa: 0,
            c_bit_pos: 0,
            initialized: false,
        }
    }

    /// Marks this core initialized with a verified GHCB GPA and C-bit position.
    pub fn configure(&mut self, ghcb_gpa: u64, c_bit_pos: u8) {
        self.ghcb_gpa = ghcb_gpa;
        self.c_bit_pos = c_bit_pos;
        self.initialized = true;
    }
}

/// RAII guard releasing `VcCoreState::in_vc` when the outer `#VC` handler exits.
struct VcNestGuard<'a>(&'a AtomicBool);

impl Drop for VcNestGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Execution context passed to [`handle_vc_exception`].
pub struct VcContext<'a> {
    /// Validated static partition layout.
    pub map: &'a StaticPartitionMap,
    /// Validated upstream device MMIO allowlist.
    pub mmio_allowlist: &'a MmioAllowlist,
}

/// Detects whether execution is currently inside an active AMD SEV-SNP CVM.
///
/// Safe on plain QEMU TCG and Intel hosts: `MSR_AMD64_SEV` is read **only**
/// after `CPUID` confirms `AuthenticAMD` and `0x8000_001F` advertises `SEV`,
/// `SEV-ES`, and `SEV-SNP`.
pub fn detect_sev_snp<O: SnpHardwareOps>(ops: &mut O) -> Result<SnpDetection, SnpError> {
    let leaf0 = ops.cpuid(0, 0);
    // "AuthenticAMD" in EBX, EDX, ECX.
    if leaf0.ebx != 0x6874_7541 || leaf0.edx != 0x6974_6E65 || leaf0.ecx != 0x444D_4163 {
        return Ok(SnpDetection::Inactive);
    }
    let max_ext = ops.cpuid(CPUID_EXT_MAX_LEAF, 0).eax;
    if max_ext < CPUID_AMD_MEM_ENCRYPT_LEAF {
        return Ok(SnpDetection::Inactive);
    }
    let leaf1f = ops.cpuid(CPUID_AMD_MEM_ENCRYPT_LEAF, 0);
    if (leaf1f.eax & CPUID_SNP_REQUIRED_EAX) != CPUID_SNP_REQUIRED_EAX {
        return Ok(SnpDetection::Inactive);
    }
    let sev_status = ops.rdmsr(MSR_AMD64_SEV)?;
    if (sev_status & SEV_STATUS_SEV_SNP_ENABLED) == 0 {
        return Ok(SnpDetection::Inactive);
    }
    if (sev_status & SEV_STATUS_SNP_REQUIRED) != SEV_STATUS_SNP_REQUIRED {
        return Err(SnpError::InconsistentSevStatus { sev_status });
    }
    let c_bit_pos = (leaf1f.ebx & 0x3F) as u8;
    if !(32..52).contains(&c_bit_pos) {
        return Err(SnpError::InvalidCBitPosition { bit: c_bit_pos });
    }
    Ok(SnpDetection::Active {
        c_bit_pos,
        c_bit_mask: 1u64 << c_bit_pos,
        sev_status,
    })
}

/// Encodes `GHCB_MSR_SEV_INFO_REQ`.
#[must_use]
pub const fn encode_ghcb_msr_sev_info_req() -> u64 {
    GHCB_MSR_SEV_INFO_REQ
}

/// Decodes and validates `GHCB_MSR_SEV_INFO_RESP` against our supported
/// protocol version (`2`) and CPUID-reported `expected_c_bit`.
pub const fn decode_ghcb_msr_sev_info_resp(
    resp: u64,
    expected_c_bit: u8,
) -> Result<GhcbSevInfo, SnpError> {
    if (resp & GHCB_MSR_INFO_MASK) != GHCB_MSR_SEV_INFO_RESP {
        return Err(SnpError::GhcbInfoInvalidResponse { raw: resp });
    }
    // Bits [23:12] must be zero per GHCB v2 Table 3.
    if ((resp >> 12) & 0xFFF) != 0 {
        return Err(SnpError::GhcbInfoInvalidResponse { raw: resp });
    }
    let c_bit_pos = ((resp >> 24) & 0xFF) as u8;
    if c_bit_pos != expected_c_bit {
        return Err(SnpError::GhcbCBitMismatch {
            expected: expected_c_bit,
            actual: c_bit_pos,
        });
    }
    let min_version = ((resp >> 32) & 0xFFFF) as u16;
    let max_version = ((resp >> 48) & 0xFFFF) as u16;
    if min_version > max_version
        || max_version < GHCB_PROTOCOL_VERSION_MIN
        || min_version > GHCB_PROTOCOL_VERSION_MAX
    {
        return Err(SnpError::GhcbVersionUnsupported {
            min_version,
            max_version,
        });
    }
    Ok(GhcbSevInfo {
        min_version,
        max_version,
        negotiated_version: GHCB_PROTOCOL_VERSION_MIN,
        c_bit_pos,
    })
}

/// Executes GHCB MSR protocol version negotiation and confirms the hypervisor
/// supports GHCB v2 and agrees on the encryption C-bit position.
pub fn negotiate_ghcb_version<O: SnpHardwareOps>(
    ops: &mut O,
    expected_c_bit: u8,
) -> Result<GhcbSevInfo, SnpError> {
    let resp = ops.vmgexit_msr(encode_ghcb_msr_sev_info_req())?;
    decode_ghcb_msr_sev_info_resp(resp, expected_c_bit)
}

/// Encodes a GHCB MSR protocol `CPUID_REQ` (`0x004`) for `leaf` and register
/// selector `reg_idx` (`0 = EAX`, `1 = EBX`, `2 = ECX`, `3 = EDX`).
#[must_use]
pub const fn encode_ghcb_msr_cpuid_req(leaf: u32, reg_idx: u8) -> u64 {
    GHCB_MSR_CPUID_REQ | (((reg_idx & 0x3) as u64) << 30) | ((leaf as u64) << 32)
}

/// Decodes a GHCB MSR protocol `CPUID_RESP` (`0x005`) per AMD GHCB Spec v2.04
/// §2.3.1:
/// - `GHCBData[63:32]`: returned 32-bit register value
/// - `GHCBData[31:30]`: returned register selector (`0 = EAX`, `1 = EBX`, `2 = ECX`, `3 = EDX`)
/// - `GHCBData[29:12]`: reserved (must be zero)
/// - `GHCBData[11:0]`: `0x005`
pub const fn decode_ghcb_msr_cpuid_resp(resp: u64, expected_reg_idx: u8) -> Result<u32, SnpError> {
    if (resp & GHCB_MSR_INFO_MASK) != GHCB_MSR_CPUID_RESP
        || ((resp >> 12) & 0x3_FFFF) != 0
        || expected_reg_idx > 3
        || ((resp >> 30) & 0x3) != (expected_reg_idx as u64)
    {
        return Err(SnpError::GhcbCpuidInvalidResponse { raw: resp });
    }
    Ok((resp >> 32) as u32)
}

/// Queries all four registers (`EAX`, `EBX`, `ECX`, `EDX`) of `leaf` via the
/// GHCB MSR protocol (`0x004`/`0x005`).
///
/// Production SNP boot (`IT07`) must cross-check or serve `CPUID` from the
/// PSP-validated SNP CPUID page rather than trusting unvalidated host values.
pub fn ghcb_msr_cpuid<O: SnpHardwareOps>(ops: &mut O, leaf: u32) -> Result<CpuidResult, SnpError> {
    let eax = decode_ghcb_msr_cpuid_resp(ops.vmgexit_msr(encode_ghcb_msr_cpuid_req(leaf, 0))?, 0)?;
    let ebx = decode_ghcb_msr_cpuid_resp(ops.vmgexit_msr(encode_ghcb_msr_cpuid_req(leaf, 1))?, 1)?;
    let ecx = decode_ghcb_msr_cpuid_resp(ops.vmgexit_msr(encode_ghcb_msr_cpuid_req(leaf, 2))?, 2)?;
    let edx = decode_ghcb_msr_cpuid_resp(ops.vmgexit_msr(encode_ghcb_msr_cpuid_req(leaf, 3))?, 3)?;
    Ok(CpuidResult { eax, ebx, ecx, edx })
}

/// Installs `hook` as the dedicated `#VC` (vector `29`) exception handler via
/// [`crate::exceptions::swap_vc_exception_hook`], returning the previously
/// installed hook (if any).
pub fn install_vc_exception_hook(
    hook: crate::exceptions::VcExceptionHook,
) -> Option<crate::exceptions::VcExceptionHook> {
    crate::exceptions::swap_vc_exception_hook(Some(hook))
}

/// Encodes `GHCB_MSR_TERMINATE_REQ` for `reason`.
#[must_use]
pub const fn encode_ghcb_terminate_req(reason: TerminateReason) -> u64 {
    GHCB_MSR_TERMINATE_REQ | ((GHCB_TERMINATE_REASON_SET as u64) << 12) | ((reason as u64) << 16)
}

/// Sends a fail-closed `GHCB_MSR_TERMINATE_REQ` `VMGEXIT` to the L0 hypervisor.
pub fn request_terminate<O: SnpHardwareOps>(
    ops: &mut O,
    reason: TerminateReason,
) -> Result<(), SnpError> {
    let _ = ops.vmgexit_msr(encode_ghcb_terminate_req(reason))?;
    Ok(())
}

/// Core confinement checks for [`verify_shared_range_in_swiotlb`] given an
/// already-validated `map` and `swiotlb`.
pub(crate) fn verify_shared_range_against_validated_map(
    range: HpaRange,
    map: &StaticPartitionMap,
    swiotlb: HpaRange,
) -> Result<(), SnpError> {
    verify_shared_range_bounds(range)?;
    if !is_hpa_range_in_swiotlb(swiotlb, range.base, range.len) {
        return Err(SnpError::SharedRangeOutsideSwiotlb {
            base: range.base,
            len: range.len,
        });
    }
    if range.overlaps(&map.hv_reserved) || range.overlaps(&map.pt_pool.hpa) {
        return Err(SnpError::SharedRangeOutsideSwiotlb {
            base: range.base,
            len: range.len,
        });
    }
    let limit = map.partition_count.min(map.partitions.len());
    let mut i = 0usize;
    while i < limit {
        if let Some(ref slice) = map.partitions[i] {
            if range.overlaps(&slice.hpa) {
                return Err(SnpError::SharedRangeOutsideSwiotlb {
                    base: range.base,
                    len: range.len,
                });
            }
        }
        i += 1;
    }
    Ok(())
}

fn verify_shared_range_bounds(range: HpaRange) -> Result<(), SnpError> {
    if range.is_empty() {
        return Err(SnpError::SharedRangeEmptyOrOverflow {
            base: range.base,
            len: range.len,
        });
    }
    let Some(end) = range.end() else {
        return Err(SnpError::SharedRangeEmptyOrOverflow {
            base: range.base,
            len: range.len,
        });
    };
    if end > MAX_HPA_END {
        return Err(SnpError::SharedRangeEmptyOrOverflow {
            base: range.base,
            len: range.len,
        });
    }
    if !range.is_aligned_to(PAGE_SIZE) {
        return Err(SnpError::SharedRangeNotPageAligned {
            base: range.base,
            len: range.len,
        });
    }
    Ok(())
}

/// Verifies that `range` is non-empty, 4 KiB-aligned, non-overflowing, below
/// [`MAX_HPA_END`], strictly inside [`StaticPartitionMap::swiotlb`], and
/// disjoint from `hv_reserved`, `pt_pool`, and every partition slice.
///
/// This is the core §3.3 Invariant 4 confinement gate enforced on every
/// `Private -> Shared` transition, GHCB registration, and shared-page revocation.
pub fn verify_shared_range_in_swiotlb(
    range: HpaRange,
    map: &StaticPartitionMap,
) -> Result<(), SnpError> {
    // Deliberate fail-fast check before scanning the partition map; also
    // re-checked in verify_shared_range_against_validated_map for direct callers.
    verify_shared_range_bounds(range)?;
    map.validate()?;
    let swiotlb =
        verify_swiotlb_disjoint(map).map_err(|_| SnpError::SharedRangeOutsideSwiotlb {
            base: range.base,
            len: range.len,
        })?;
    verify_shared_range_against_validated_map(range, map, swiotlb)
}

/// Registers a single 4 KiB GHCB page GPA via the GHCB MSR protocol
/// (`SNP_GPA_REGISTER_REQ`).
///
/// Enforces §3.3 Invariant 4: the GHCB page itself must lie strictly inside
/// `map.swiotlb`.
pub fn register_ghcb_gpa<O: SnpHardwareOps>(
    ops: &mut O,
    ghcb_gpa: u64,
    map: &StaticPartitionMap,
) -> Result<(), SnpError> {
    if ghcb_gpa == 0 || (ghcb_gpa & (PAGE_SIZE - 1)) != 0 || ghcb_gpa >= MAX_HPA_END {
        return Err(SnpError::GhcbGpaNotAligned { gpa: ghcb_gpa });
    }
    let range = HpaRange::new(ghcb_gpa, PAGE_SIZE);
    if verify_shared_range_in_swiotlb(range, map).is_err() {
        return Err(SnpError::GhcbGpaOutsideSwiotlb { gpa: ghcb_gpa });
    }
    let req = ghcb_gpa | GHCB_MSR_SNP_GPA_REGISTER_REQ;
    let resp = ops.vmgexit_msr(req)?;
    check_register_ghcb_response(ghcb_gpa, resp)?;
    ops.wrmsr(MSR_AMD64_SEV_ES_GHCB, ghcb_gpa)?;
    Ok(())
}

/// Validates a `SNP_GPA_REGISTER_RESP` (`0x013`) MSR response against `ghcb_gpa`.
pub(crate) const fn check_register_ghcb_response(ghcb_gpa: u64, resp: u64) -> Result<(), SnpError> {
    if resp == GHCB_MSR_GPA_REGISTER_ERROR
        || (resp & GHCB_MSR_INFO_MASK) != GHCB_MSR_SNP_GPA_REGISTER_RESP
        || (resp & !GHCB_MSR_INFO_MASK) != ghcb_gpa
    {
        return Err(SnpError::GhcbRegisterRejected {
            expected_gpa: ghcb_gpa,
            resp,
        });
    }
    Ok(())
}

/// Validates a GHCB MSR `PAGE_STATE_CHANGE_RESP` (`0x015`) response.
pub(crate) const fn check_psc_msr_response(resp: u64) -> Result<(), SnpError> {
    if (resp & GHCB_MSR_INFO_MASK) != GHCB_MSR_PAGE_STATE_CHANGE_RESP
        || (resp >> 32) != 0
        || ((resp >> 12) & 0xF_FFFF) != 0
    {
        return Err(SnpError::GhcbPscMsrFailed { resp });
    }
    Ok(())
}

/// Single-page GHCB MSR protocol Page-State Change (`0x014` / `0x015`).
///
/// Strictly enforces [`verify_shared_range_in_swiotlb`] so non-`L0_SWIOTLB`
/// pages can never be marked shared (or spuriously revoked via this path).
pub fn msr_page_state_change<O: SnpHardwareOps>(
    ops: &mut O,
    gpa: u64,
    op: PscOp,
    map: &StaticPartitionMap,
) -> Result<(), SnpError> {
    let range = HpaRange::new(gpa, PAGE_SIZE);
    verify_shared_range_in_swiotlb(range, map)?;
    let gfn = (gpa >> GHCB_MSR_PSC_GFN_SHIFT) & GHCB_MSR_PSC_GFN_MASK;
    let req = GHCB_MSR_PAGE_STATE_CHANGE_REQ
        | (gfn << GHCB_MSR_PSC_GFN_SHIFT)
        | ((op as u64) << GHCB_MSR_PSC_OP_SHIFT);
    let resp = ops.vmgexit_msr(req)?;
    check_psc_msr_response(resp)
}

fn pvalidate_single_4k<O: SnpHardwareOps>(
    gpa: u64,
    validate: bool,
    ops: &mut O,
    ops_used: &mut usize,
    max_ops: usize,
) -> Result<(), SnpError> {
    if *ops_used >= max_ops {
        return Err(SnpError::PvalidateBudgetExceeded { max_ops });
    }
    *ops_used += 1;
    let res = ops.pvalidate(gpa, PvalidatePageSize::Size4K, validate);
    match res.error_code {
        PVALIDATE_OK => {
            if res.cf {
                Err(SnpError::PvalidateAlreadyInState {
                    gpa,
                    size: PvalidatePageSize::Size4K,
                })
            } else {
                Ok(())
            }
        }
        PVALIDATE_FAIL_INPUT => Err(SnpError::PvalidateInvalidInput {
            gpa,
            size: PvalidatePageSize::Size4K,
        }),
        PVALIDATE_FAIL_SIZEMISMATCH => Err(SnpError::PvalidateSizeMismatchOn4K { gpa }),
        code => Err(SnpError::PvalidateUnexpectedError {
            gpa,
            size: PvalidatePageSize::Size4K,
            code,
        }),
    }
}

/// Bounded `PVALIDATE` walker over `range`, using 2 MiB pages when aligned and
/// splitting `2 MiB -> 512 × 4 KiB` on `PVALIDATE_FAIL_SIZEMISMATCH`.
///
/// Fails closed on `PVALIDATE_FAIL_INPUT`, unknown error codes, `CF = 1`
/// (double-validate / double-invalidate), or budget exhaustion.
fn pvalidate_range_inner<O: SnpHardwareOps>(
    range: HpaRange,
    validate: bool,
    ops_used: &mut usize,
    max_ops: usize,
    ops: &mut O,
) -> Result<PvalidateSummary, SnpError> {
    let Some(end) = range.end() else {
        return Err(SnpError::PvalidateUnaligned {
            base: range.base,
            len: range.len,
        });
    };
    if range.is_empty() || end > MAX_HPA_END || !range.is_aligned_to(PAGE_SIZE) {
        return Err(SnpError::PvalidateUnaligned {
            base: range.base,
            len: range.len,
        });
    }

    let mut summary = PvalidateSummary::default();
    let mut cur = range.base;

    while cur < end {
        let remaining = end - cur;
        if (cur & (LARGE_PAGE_SIZE - 1)) == 0 && remaining >= LARGE_PAGE_SIZE {
            if *ops_used >= max_ops {
                return Err(SnpError::PvalidateBudgetExceeded { max_ops });
            }
            *ops_used += 1;
            let res = ops.pvalidate(cur, PvalidatePageSize::Size2M, validate);
            match res.error_code {
                PVALIDATE_OK => {
                    if res.cf {
                        return Err(SnpError::PvalidateAlreadyInState {
                            gpa: cur,
                            size: PvalidatePageSize::Size2M,
                        });
                    }
                    summary.pages_2m += 1;
                    summary.validated_bytes += LARGE_PAGE_SIZE;
                    cur += LARGE_PAGE_SIZE;
                }
                PVALIDATE_FAIL_SIZEMISMATCH => {
                    summary.split_2m_to_4k += 1;
                    let mut i = 0u64;
                    while i < PAGES_PER_2M {
                        let sub_gpa = cur + i * PAGE_SIZE;
                        pvalidate_single_4k(sub_gpa, validate, ops, ops_used, max_ops)?;
                        summary.pages_4k += 1;
                        summary.validated_bytes += PAGE_SIZE;
                        i += 1;
                    }
                    cur += LARGE_PAGE_SIZE;
                }
                PVALIDATE_FAIL_INPUT => {
                    return Err(SnpError::PvalidateInvalidInput {
                        gpa: cur,
                        size: PvalidatePageSize::Size2M,
                    });
                }
                code => {
                    return Err(SnpError::PvalidateUnexpectedError {
                        gpa: cur,
                        size: PvalidatePageSize::Size2M,
                        code,
                    });
                }
            }
        } else {
            pvalidate_single_4k(cur, validate, ops, ops_used, max_ops)?;
            summary.pages_4k += 1;
            summary.validated_bytes += PAGE_SIZE;
            cur += PAGE_SIZE;
        }
    }

    Ok(summary)
}

fn pvalidate_range_excluding<O: SnpHardwareOps>(
    range: HpaRange,
    skip: Option<HpaRange>,
    ops_used: &mut usize,
    max_ops: usize,
    ops: &mut O,
) -> Result<PvalidateSummary, SnpError> {
    let Some(skip) = skip else {
        return pvalidate_range_inner(range, true, ops_used, max_ops, ops);
    };
    if !range.overlaps(&skip) {
        return pvalidate_range_inner(range, true, ops_used, max_ops, ops);
    }
    let range_end = range.end().ok_or(SnpError::PvalidateUnaligned {
        base: range.base,
        len: range.len,
    })?;
    let skip_end = skip.end().ok_or(SnpError::PvalidateUnaligned {
        base: skip.base,
        len: skip.len,
    })?;
    let mut total = PvalidateSummary::default();
    if skip.base > range.base {
        let prefix = HpaRange::new(range.base, skip.base - range.base);
        total.merge(pvalidate_range_inner(prefix, true, ops_used, max_ops, ops)?);
    }
    if skip_end < range_end {
        let suffix = HpaRange::new(skip_end, range_end - skip_end);
        total.merge(pvalidate_range_inner(suffix, true, ops_used, max_ops, ops)?);
    }
    Ok(total)
}

/// Validates a private RAM range via `PVALIDATE(validate = true)`, refusing any
/// overlap with `map.swiotlb`.
pub fn pvalidate_private_range<O: SnpHardwareOps>(
    range: HpaRange,
    map: &StaticPartitionMap,
    max_ops: usize,
    ops: &mut O,
) -> Result<PvalidateSummary, SnpError> {
    map.validate()?;
    if range.overlaps(&map.swiotlb) {
        return Err(SnpError::PvalidateRangeOverlapsSwiotlb {
            base: range.base,
            len: range.len,
        });
    }
    let mut ops_used = 0usize;
    pvalidate_range_inner(range, true, &mut ops_used, max_ops, ops)
}

/// Validates all private RAM regions in `map` (`hv_reserved`, `pt_pool`, and
/// every static partition slice `R_0..=R_N`) under a single shared `max_ops`
/// budget while strictly skipping `map.swiotlb` and any optional
/// `pre_validated_launch_range` (firmware-measured image already validated at
/// launch, avoiding `CF = 1` double-validate failures).
pub fn validate_boot_private_ram<O: SnpHardwareOps>(
    map: &StaticPartitionMap,
    pre_validated_launch_range: Option<HpaRange>,
    max_ops: usize,
    ops: &mut O,
) -> Result<PvalidateSummary, SnpError> {
    map.validate()?;
    if let Some(skip) = pre_validated_launch_range {
        let Some(end) = skip.end() else {
            return Err(SnpError::PvalidateUnaligned {
                base: skip.base,
                len: skip.len,
            });
        };
        if skip.is_empty() || end > MAX_HPA_END || !skip.is_aligned_to(PAGE_SIZE) {
            return Err(SnpError::PvalidateUnaligned {
                base: skip.base,
                len: skip.len,
            });
        }
    }

    let mut total = PvalidateSummary::default();
    let mut ops_used = 0usize;

    let hv_sum = pvalidate_range_excluding(
        map.hv_reserved,
        pre_validated_launch_range,
        &mut ops_used,
        max_ops,
        ops,
    )?;
    total.merge(hv_sum);

    let pt_sum = pvalidate_range_excluding(
        map.pt_pool.hpa,
        pre_validated_launch_range,
        &mut ops_used,
        max_ops,
        ops,
    )?;
    total.merge(pt_sum);

    for slice in map.partitions[..map.partition_count].iter().flatten() {
        let part_sum = pvalidate_range_excluding(
            slice.hpa,
            pre_validated_launch_range,
            &mut ops_used,
            max_ops,
            ops,
        )?;
        total.merge(part_sum);
    }

    Ok(total)
}

/// Detects SEV-SNP at boot and runs [`validate_boot_private_ram`] only when
/// active; cleanly returns `(SnpDetection::Inactive, PvalidateSummary::noop())`
/// on plain QEMU TCG / non-SNP platforms.
pub fn validate_boot_private_ram_if_snp<O: SnpHardwareOps>(
    map: &StaticPartitionMap,
    pre_validated_launch_range: Option<HpaRange>,
    max_ops: usize,
    ops: &mut O,
) -> Result<(SnpDetection, PvalidateSummary), SnpError> {
    let det = detect_sev_snp(ops)?;
    match det {
        SnpDetection::Inactive => Ok((det, PvalidateSummary::noop())),
        SnpDetection::Active { .. } => {
            let summary = validate_boot_private_ram(map, pre_validated_launch_range, max_ops, ops)?;
            Ok((det, summary))
        }
    }
}

/// Builds and submits one GHCB Page-State Change (`SVM_VMGEXIT_PSC`) batch of
/// `<= MAX_PSC_ENTRIES` entries, validating single-read completion status and
/// zeroizing the GHCB page afterward.
///
/// **Partial progress policy:** `cvm-hv` fails closed with
/// [`SnpError::PscPageError`] whenever the hypervisor returns nonzero
/// `sw_exit_info_1`/`sw_exit_info_2` or `cur_entry != entries.len()` (rather
/// than looping on untrusted progress counters). Callers must abort the
/// transition or quarantine the range on error.
///
/// Note: `GhcbRequest` is `~2.2 KiB` on the stack, well inside the `16 KiB`
/// `IST_VC_VE` and `64 KiB` private hypervisor stacks.
pub fn submit_psc_batch<O: SnpHardwareOps>(
    entries: &[SnpPageStateEntry],
    ghcb_gpa: u64,
    map: &StaticPartitionMap,
    ops: &mut O,
) -> Result<(), SnpError> {
    if entries.is_empty() {
        return Ok(());
    }
    if entries.len() > MAX_PSC_ENTRIES {
        return Err(SnpError::PscTooManyEntries {
            count: entries.len(),
        });
    }
    verify_shared_range_in_swiotlb(HpaRange::new(ghcb_gpa, PAGE_SIZE), map)?;

    // Validate every entry targets L0_SWIOTLB with valid encoding and alignment
    // before sending anything to L0.
    for entry in entries {
        if entry.cur_page() != 0 || (entry.0 >> 57) != 0 {
            return Err(SnpError::InvalidPscEntry { entry: entry.0 });
        }
        if entry.op().is_none() {
            return Err(SnpError::SharedRangeEmptyOrOverflow {
                base: entry.gfn() << 12,
                len: 0,
            });
        }
        let entry_gpa = entry.gfn() << 12;
        let entry_len = entry.page_size().byte_len();
        if (entry_gpa & (entry_len - 1)) != 0 {
            return Err(SnpError::SharedRangeNotPageAligned {
                base: entry_gpa,
                len: entry_len,
            });
        }
        verify_shared_range_in_swiotlb(HpaRange::new(entry_gpa, entry_len), map)?;
    }

    let mut req = GhcbRequest::new(SVM_VMGEXIT_PSC);
    let end_entry = (entries.len() - 1) as u16;
    let hdr = SnpPageStateHeader {
        cur_entry: 0,
        end_entry,
        reserved: 0,
    };
    req.shared_buf[..8].copy_from_slice(&hdr.to_le_bytes());
    for (i, entry) in entries.iter().enumerate() {
        let off = 8 + i * 8;
        req.shared_buf[off..off + 8].copy_from_slice(&entry.0.to_le_bytes());
    }
    req.shared_buf_len = 8 + entries.len() * 8;
    req.sw_scratch = ghcb_gpa + (GHCB_SHARED_BUF_OFFSET as u64);
    req.set_valid(GHCB_OFF_SW_SCRATCH);

    ops.ghcb_write_request(&req)?;
    let exit_res = ops.vmgexit_ghcb();
    let snap = ops.ghcb_read_snapshot();
    let zero_res = ops.ghcb_zeroize();
    exit_res?;
    zero_res?;

    check_psc_batch_response(&snap, entries.len(), end_entry)
}

/// Validates a snapshotted `SVM_VMGEXIT_PSC` response against the submitted batch.
pub(crate) const fn check_psc_batch_response(
    snap: &GhcbResponseSnapshot,
    entry_count: usize,
    end_entry: u16,
) -> Result<(), SnpError> {
    let resp_hdr = SnpPageStateHeader::from_le_bytes(snap.shared_head);
    if snap.sw_exit_info_1 != 0 || snap.sw_exit_info_2 != 0 {
        return Err(SnpError::PscPageError {
            cur_entry: resp_hdr.cur_entry,
            end_entry,
            info1: snap.sw_exit_info_1,
            info2: snap.sw_exit_info_2,
        });
    }
    if resp_hdr.cur_entry != (entry_count as u16) || resp_hdr.end_entry != end_entry {
        return Err(SnpError::PscPageError {
            cur_entry: resp_hdr.cur_entry,
            end_entry,
            info1: snap.sw_exit_info_1,
            info2: snap.sw_exit_info_2,
        });
    }
    Ok(())
}

fn send_psc_range<O: SnpHardwareOps>(
    range: HpaRange,
    op: PscOp,
    ghcb_gpa: u64,
    map: &StaticPartitionMap,
    ops: &mut O,
) -> Result<usize, SnpError> {
    let end = range.end().ok_or(SnpError::SharedRangeEmptyOrOverflow {
        base: range.base,
        len: range.len,
    })?;
    let mut batch = [SnpPageStateEntry(0); MAX_PSC_ENTRIES];
    let mut batch_len = 0usize;
    let mut total_entries = 0usize;
    let mut cur = range.base;

    while cur < end {
        let remaining = end - cur;
        let size = if (cur & (LARGE_PAGE_SIZE - 1)) == 0 && remaining >= LARGE_PAGE_SIZE {
            PvalidatePageSize::Size2M
        } else {
            PvalidatePageSize::Size4K
        };
        let entry =
            SnpPageStateEntry::new(cur, op, size).ok_or(SnpError::SharedRangeEmptyOrOverflow {
                base: cur,
                len: size.byte_len(),
            })?;
        batch[batch_len] = entry;
        batch_len += 1;
        total_entries += 1;
        cur += size.byte_len();

        if batch_len == MAX_PSC_ENTRIES {
            submit_psc_batch(&batch[..batch_len], ghcb_gpa, map, ops)?;
            batch_len = 0;
        }
    }
    if batch_len > 0 {
        submit_psc_batch(&batch[..batch_len], ghcb_gpa, map, ops)?;
    }
    Ok(total_entries)
}

/// Transitions a range strictly inside `L0_SWIOTLB` from `Private` to `Shared`:
/// 1. Enforces [`verify_shared_range_in_swiotlb`].
/// 2. Zeroizes the range so stale private bytes never leak to L0.
/// 3. Rescinds RMP validation via `PVALIDATE(validate = false)` bounded by `max_ops`.
/// 4. Submits batched `SVM_VMGEXIT_PSC(Shared)` entries.
pub fn transition_range_to_shared<O: SnpHardwareOps>(
    range: HpaRange,
    ghcb_gpa: u64,
    map: &StaticPartitionMap,
    max_ops: usize,
    ops: &mut O,
) -> Result<usize, SnpError> {
    verify_shared_range_in_swiotlb(range, map)?;
    verify_shared_range_in_swiotlb(HpaRange::new(ghcb_gpa, PAGE_SIZE), map)?;

    if ops.zeroize_range(range).is_err() {
        return Err(SnpError::ZeroizeFailed {
            base: range.base,
            len: range.len,
        });
    }
    let mut ops_used = 0usize;
    pvalidate_range_inner(range, false, &mut ops_used, max_ops, ops)?;
    send_psc_range(range, PscOp::Shared, ghcb_gpa, map, ops)
}

/// Revokes a shared `L0_SWIOTLB` range back to `Private`:
/// 1. Enforces [`verify_shared_range_in_swiotlb`].
/// 2. Submits batched `SVM_VMGEXIT_PSC(Private)` entries (removes L0 access).
/// 3. Re-validates the range private via `PVALIDATE(validate = true)` bounded by `max_ops`.
/// 4. Zeroizes the range **after** `PVALIDATE(true)` so ciphertext garbage from
///    the shared-to-private transition is cleared without exposing concurrent
///    L0 writes.
pub fn transition_range_to_private<O: SnpHardwareOps>(
    range: HpaRange,
    ghcb_gpa: u64,
    map: &StaticPartitionMap,
    max_ops: usize,
    ops: &mut O,
) -> Result<PvalidateSummary, SnpError> {
    verify_shared_range_in_swiotlb(range, map)?;
    verify_shared_range_in_swiotlb(HpaRange::new(ghcb_gpa, PAGE_SIZE), map)?;

    send_psc_range(range, PscOp::Private, ghcb_gpa, map, ops)?;
    let mut ops_used = 0usize;
    let summary = pvalidate_range_inner(range, true, &mut ops_used, max_ops, ops)?;
    if ops.zeroize_range(range).is_err() {
        return Err(SnpError::ZeroizeFailed {
            base: range.base,
            len: range.len,
        });
    }
    Ok(summary)
}

/// Strict `CPUID` leaf allowlist permitted to exit to L0 via `#VC`.
///
/// Leaf `0x0000_000D` (XSAVE enumeration) is intentionally excluded because
/// AMD GHCB v2 requires a valid guest-supplied `XCR0` for leaf `0xD`.
/// Production SNP boot (`IT07`) must serve `CPUID` and derive `c_bit_pos` from
/// the PSP-validated SNP CPUID page rather than trusting unvalidated host
/// responses.
#[must_use]
pub const fn is_allowed_cpuid_leaf(leaf: u32) -> bool {
    matches!(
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
    )
}

/// Strict port-I/O allowlist permitted via `#VC(IOIO)`.
///
/// Never permits `CPL3` port I/O. COM1 (`0x3F8..=0x3FF`) is allowed strictly
/// when Cargo feature `test-console` is enabled.
#[must_use]
pub const fn is_allowed_io_port(port: u16, is_in: bool, size: u8, is_user: bool) -> bool {
    if is_user {
        return false;
    }
    if port == DEBUG_EXIT_PORT && !is_in && size == 4 {
        return true;
    }
    #[cfg(feature = "test-console")]
    {
        if port >= COM1_PORT && port < COM1_PORT + 8 && size == 1 {
            return true;
        }
    }
    #[cfg(not(feature = "test-console"))]
    let _ = COM1_PORT;
    false
}

/// Strict MSR allowlist permitted via `#VC(MSR)`.
///
/// Never permits `CPL3` MSR exits or writes to security-critical MSRs
/// (`IA32_EFER`, `IA32_LSTAR`, `MSR_AMD64_SEV`, `MSR_AMD64_SEV_ES_GHCB`).
#[must_use]
pub const fn is_allowed_msr(msr: u32, is_write: bool, is_user: bool) -> bool {
    if is_user {
        return false;
    }
    if msr == IA32_APIC_BASE_MSR && !is_write {
        return true;
    }
    msr >= X2APIC_MSR_START && msr <= X2APIC_MSR_END
}

/// Minimal fixed-encoding decoder for non-string, non-`REP` port-I/O
/// instructions (`in/out` with `DX` or `imm8`).
///
/// Returns `(is_in, size_bytes, imm_port, insn_len)`. Rejects `INS`/`OUTS`,
/// `REP`, and any unrecognized prefix/opcode.
pub fn decode_ioio_insn(bytes: &[u8]) -> Result<(bool, u8, Option<u16>, usize), SnpError> {
    if bytes.is_empty() {
        return Err(SnpError::UnsupportedInstructionEncoding {
            exit_code: SVM_EXIT_IOIO,
        });
    }
    let (size16, op_idx) = if bytes[0] == 0x66 {
        (true, 1)
    } else {
        (false, 0)
    };
    let Some(&op) = bytes.get(op_idx) else {
        return Err(SnpError::UnsupportedInstructionEncoding {
            exit_code: SVM_EXIT_IOIO,
        });
    };
    match op {
        0xEC if !size16 => Ok((true, 1, None, op_idx + 1)),
        0xED => Ok((true, if size16 { 2 } else { 4 }, None, op_idx + 1)),
        0xEE if !size16 => Ok((false, 1, None, op_idx + 1)),
        0xEF => Ok((false, if size16 { 2 } else { 4 }, None, op_idx + 1)),
        0xE4 if !size16 => {
            let &p = bytes
                .get(op_idx + 1)
                .ok_or(SnpError::UnsupportedInstructionEncoding {
                    exit_code: SVM_EXIT_IOIO,
                })?;
            Ok((true, 1, Some(u16::from(p)), op_idx + 2))
        }
        0xE5 => {
            let &p = bytes
                .get(op_idx + 1)
                .ok_or(SnpError::UnsupportedInstructionEncoding {
                    exit_code: SVM_EXIT_IOIO,
                })?;
            Ok((
                true,
                if size16 { 2 } else { 4 },
                Some(u16::from(p)),
                op_idx + 2,
            ))
        }
        0xE6 if !size16 => {
            let &p = bytes
                .get(op_idx + 1)
                .ok_or(SnpError::UnsupportedInstructionEncoding {
                    exit_code: SVM_EXIT_IOIO,
                })?;
            Ok((false, 1, Some(u16::from(p)), op_idx + 2))
        }
        0xE7 => {
            let &p = bytes
                .get(op_idx + 1)
                .ok_or(SnpError::UnsupportedInstructionEncoding {
                    exit_code: SVM_EXIT_IOIO,
                })?;
            Ok((
                false,
                if size16 { 2 } else { 4 },
                Some(u16::from(p)),
                op_idx + 2,
            ))
        }
        _ => Err(SnpError::UnsupportedInstructionEncoding {
            exit_code: SVM_EXIT_IOIO,
        }),
    }
}

/// Minimal fixed-encoding decoder for `RDMSR` (`0F 32`) and `WRMSR` (`0F 30`).
///
/// Returns `(is_write, insn_len)`.
pub fn decode_msr_insn(bytes: &[u8]) -> Result<(bool, usize), SnpError> {
    if bytes.len() < 2 || bytes[0] != 0x0F {
        return Err(SnpError::UnsupportedInstructionEncoding {
            exit_code: SVM_EXIT_MSR,
        });
    }
    match bytes[1] {
        0x30 => Ok((true, 2)),
        0x32 => Ok((false, 2)),
        _ => Err(SnpError::UnsupportedInstructionEncoding {
            exit_code: SVM_EXIT_MSR,
        }),
    }
}

/// Performs a validated, naturally aligned, allowlisted MMIO read or write
/// through GHCB `SVM_VMGEXIT_MMIO_READ` / `SVM_VMGEXIT_MMIO_WRITE`.
///
/// Returns the zero-extended read value for reads or `0` for writes.
pub fn handle_mmio_vmgexit<O: SnpHardwareOps>(
    req_mmio: MmioRequest,
    ghcb_gpa: u64,
    map: &StaticPartitionMap,
    allowlist: &MmioAllowlist,
    ops: &mut O,
) -> Result<u64, SnpError> {
    if !matches!(req_mmio.width, 1 | 2 | 4 | 8) {
        return Err(SnpError::InvalidMmioWidth {
            width: req_mmio.width,
        });
    }
    let width_u64 = u64::from(req_mmio.width);
    if (req_mmio.gpa & (width_u64 - 1)) != 0 || req_mmio.gpa.checked_add(width_u64).is_none() {
        return Err(SnpError::UnalignedMmioAddress {
            gpa: req_mmio.gpa,
            width: req_mmio.width,
        });
    }
    if !allowlist.contains_access(req_mmio.gpa, req_mmio.width) {
        return Err(SnpError::MmioAddressOutOfAllowlist {
            gpa: req_mmio.gpa,
            width: req_mmio.width,
        });
    }
    verify_shared_range_in_swiotlb(HpaRange::new(ghcb_gpa, PAGE_SIZE), map)?;

    let (exit_code, is_write) = match req_mmio.write_data {
        Some(_) => (SVM_VMGEXIT_MMIO_WRITE, true),
        None => (SVM_VMGEXIT_MMIO_READ, false),
    };
    let mut req = GhcbRequest::new(exit_code);
    req.sw_exit_info_1 = req_mmio.gpa;
    req.sw_exit_info_2 = width_u64;
    req.sw_scratch = ghcb_gpa + (GHCB_SHARED_BUF_OFFSET as u64);
    req.set_valid(GHCB_OFF_SW_SCRATCH);

    if let Some(val) = req_mmio.write_data {
        let bytes = val.to_le_bytes();
        let w = usize::from(req_mmio.width);
        req.shared_buf[..w].copy_from_slice(&bytes[..w]);
        req.shared_buf_len = w;
    }

    ops.ghcb_write_request(&req)?;
    let exit_res = ops.vmgexit_ghcb();
    let snap = ops.ghcb_read_snapshot();
    let zero_res = ops.ghcb_zeroize();
    exit_res?;
    zero_res?;

    if snap.sw_exit_info_1 != 0 || snap.sw_exit_info_2 != 0 {
        return Err(SnpError::GhcbResponseInvalidInfo {
            exit_code,
            info1: snap.sw_exit_info_1,
            info2: snap.sw_exit_info_2,
        });
    }

    if is_write {
        Ok(0)
    } else {
        let mut buf = [0u8; 8];
        let w = usize::from(req_mmio.width);
        buf[..w].copy_from_slice(&snap.shared_head[..w]);
        Ok(u64::from_le_bytes(buf))
    }
}

pub(crate) fn handle_vc_cpuid<O: SnpHardwareOps>(
    insn_bytes: &[u8],
    gprs: &mut SavedExceptionGprs,
    core_state: &VcCoreState,
    ops: &mut O,
) -> Result<usize, SnpError> {
    if insn_bytes.len() < 2 || insn_bytes[0] != 0x0F || insn_bytes[1] != 0xA2 {
        return Err(SnpError::UnsupportedInstructionEncoding {
            exit_code: SVM_EXIT_CPUID,
        });
    }
    let leaf = gprs.rax as u32;
    let subleaf = gprs.rcx as u32;
    if !is_allowed_cpuid_leaf(leaf) {
        return Err(SnpError::DisallowedCpuidLeaf { leaf, subleaf });
    }

    let mut req = GhcbRequest::new(SVM_EXIT_CPUID);
    req.rax = u64::from(leaf);
    req.rcx = u64::from(subleaf);
    req.set_valid(GHCB_OFF_RAX);
    req.set_valid(GHCB_OFF_RCX);

    ops.ghcb_write_request(&req)?;
    let exit_res = ops.vmgexit_ghcb();
    let snap = ops.ghcb_read_snapshot();
    let zero_res = ops.ghcb_zeroize();
    exit_res?;
    zero_res?;

    if snap.sw_exit_info_1 != 0 || snap.sw_exit_info_2 != 0 {
        return Err(SnpError::GhcbResponseInvalidInfo {
            exit_code: SVM_EXIT_CPUID,
            info1: snap.sw_exit_info_1,
            info2: snap.sw_exit_info_2,
        });
    }
    snap.require_valid(SVM_EXIT_CPUID, GHCB_OFF_RAX)?;
    snap.require_valid(SVM_EXIT_CPUID, GHCB_OFF_RBX)?;
    snap.require_valid(SVM_EXIT_CPUID, GHCB_OFF_RCX)?;
    snap.require_valid(SVM_EXIT_CPUID, GHCB_OFF_RDX)?;

    let out_eax = snap.rax as u32;
    let out_ebx = snap.rbx as u32;
    let out_ecx = snap.rcx as u32;
    let out_edx = snap.rdx as u32;

    // Prevent an adversarial hypervisor from hiding SNP bits or spoofing C-bit.
    if leaf == CPUID_AMD_MEM_ENCRYPT_LEAF
        && ((out_eax & CPUID_SNP_REQUIRED_EAX) != CPUID_SNP_REQUIRED_EAX
            || ((out_ebx & 0x3F) as u8) != core_state.c_bit_pos)
    {
        return Err(SnpError::GhcbResponseInvalidInfo {
            exit_code: SVM_EXIT_CPUID,
            info1: u64::from(out_eax),
            info2: u64::from(out_ebx),
        });
    }

    gprs.rax = u64::from(out_eax);
    gprs.rbx = u64::from(out_ebx);
    gprs.rcx = u64::from(out_ecx);
    gprs.rdx = u64::from(out_edx);
    Ok(2)
}

pub(crate) fn handle_vc_ioio<O: SnpHardwareOps>(
    insn_bytes: &[u8],
    is_user: bool,
    gprs: &mut SavedExceptionGprs,
    ops: &mut O,
) -> Result<usize, SnpError> {
    let (is_in, size, imm_port, insn_len) = decode_ioio_insn(insn_bytes)?;
    let port = imm_port.unwrap_or(gprs.rdx as u16);
    if !is_allowed_io_port(port, is_in, size, is_user) {
        return Err(SnpError::DisallowedIoPort {
            port,
            is_in,
            size,
            is_user,
        });
    }

    let size_flag = match size {
        1 => IOIO_SZ8,
        2 => IOIO_SZ16,
        4 => IOIO_SZ32,
        _ => {
            return Err(SnpError::DisallowedIoPort {
                port,
                is_in,
                size,
                is_user,
            })
        }
    };
    let mut info1 = size_flag | (u64::from(port) << 16);
    if is_in {
        info1 |= IOIO_TYPE_IN;
    }

    let mut req = GhcbRequest::new(SVM_EXIT_IOIO);
    req.sw_exit_info_1 = info1;
    if !is_in {
        let mask = match size {
            1 => 0xFF,
            2 => 0xFFFF,
            _ => 0xFFFF_FFFF,
        };
        req.rax = gprs.rax & mask;
        req.set_valid(GHCB_OFF_RAX);
    }

    ops.ghcb_write_request(&req)?;
    let exit_res = ops.vmgexit_ghcb();
    let snap = ops.ghcb_read_snapshot();
    let zero_res = ops.ghcb_zeroize();
    exit_res?;
    zero_res?;

    if snap.sw_exit_info_1 != 0 || snap.sw_exit_info_2 != 0 {
        return Err(SnpError::GhcbResponseInvalidInfo {
            exit_code: SVM_EXIT_IOIO,
            info1: snap.sw_exit_info_1,
            info2: snap.sw_exit_info_2,
        });
    }

    if is_in {
        snap.require_valid(SVM_EXIT_IOIO, GHCB_OFF_RAX)?;
        match size {
            1 => gprs.rax = (gprs.rax & !0xFF) | (snap.rax & 0xFF),
            2 => gprs.rax = (gprs.rax & !0xFFFF) | (snap.rax & 0xFFFF),
            4 => gprs.rax = snap.rax & 0xFFFF_FFFF,
            _ => unreachable!(),
        }
    }
    Ok(insn_len)
}

pub(crate) fn handle_vc_msr<O: SnpHardwareOps>(
    insn_bytes: &[u8],
    is_user: bool,
    gprs: &mut SavedExceptionGprs,
    ops: &mut O,
) -> Result<usize, SnpError> {
    let (is_write, insn_len) = decode_msr_insn(insn_bytes)?;
    if (gprs.rcx >> 32) != 0 {
        return Err(SnpError::DisallowedMsr {
            msr: gprs.rcx as u32,
            is_write,
            is_user,
        });
    }
    let msr = gprs.rcx as u32;
    if !is_allowed_msr(msr, is_write, is_user) {
        return Err(SnpError::DisallowedMsr {
            msr,
            is_write,
            is_user,
        });
    }

    let mut req = GhcbRequest::new(SVM_EXIT_MSR);
    req.sw_exit_info_1 = if is_write {
        MSR_EXIT_WRITE
    } else {
        MSR_EXIT_READ
    };
    req.rcx = u64::from(msr);
    req.set_valid(GHCB_OFF_RCX);
    if is_write {
        req.rax = gprs.rax & 0xFFFF_FFFF;
        req.rdx = gprs.rdx & 0xFFFF_FFFF;
        req.set_valid(GHCB_OFF_RAX);
        req.set_valid(GHCB_OFF_RDX);
    }

    ops.ghcb_write_request(&req)?;
    let exit_res = ops.vmgexit_ghcb();
    let snap = ops.ghcb_read_snapshot();
    let zero_res = ops.ghcb_zeroize();
    exit_res?;
    zero_res?;

    if snap.sw_exit_info_1 != 0 || snap.sw_exit_info_2 != 0 {
        return Err(SnpError::GhcbResponseInvalidInfo {
            exit_code: SVM_EXIT_MSR,
            info1: snap.sw_exit_info_1,
            info2: snap.sw_exit_info_2,
        });
    }

    if !is_write {
        snap.require_valid(SVM_EXIT_MSR, GHCB_OFF_RAX)?;
        snap.require_valid(SVM_EXIT_MSR, GHCB_OFF_RDX)?;
        gprs.rax = snap.rax & 0xFFFF_FFFF;
        gprs.rdx = snap.rdx & 0xFFFF_FFFF;
    }
    Ok(insn_len)
}

/// Handles an architectural `#VC` (vector `29`) exception on its dedicated IST
/// stack using per-core state (no `GSBASE` reliance).
///
/// Enforces:
/// - `frame.vector == VEC_VC` (`29`)
/// - `core_state.core_id < MAX_CORES`
/// - Non-nested `#VC` guard (`in_vc` CAS `false -> true`; terminates via
///   `GHCB_MSR_TERMINATE_REQ` on nested `#VC`)
/// - Strict allowlist on exit codes (`CPUID`, `IOIO`, `MSR`; all others fail
///   closed — unvalidated `NPF`, `VMMCALL`, `HLT`, etc. are rejected)
/// - Validated `next_rip` via [`validate_advance_rip`] before returning
///   `Ok(next_rip)`.
pub fn handle_vc_exception<O: SnpHardwareOps>(
    frame: &mut ExceptionFrame,
    gprs: &mut SavedExceptionGprs,
    insn_bytes: &[u8],
    core_state: &VcCoreState,
    ctx: &VcContext<'_>,
    ops: &mut O,
) -> Result<u64, SnpError> {
    if frame.vector != (crate::entry_area::VEC_VC as u64) {
        return Err(SnpError::InvalidVcVector {
            vector: frame.vector,
        });
    }
    if core_state.core_id >= MAX_CORES {
        return Err(SnpError::InvalidCoreId {
            core_id: core_state.core_id,
        });
    }
    // Non-nested #VC guard: fail closed via GHCB terminate without clearing the
    // outer handler's flag.
    if core_state
        .in_vc
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        let _ = request_terminate(ops, TerminateReason::NestedVc);
        return Err(SnpError::NestedVc {
            core_id: core_state.core_id,
        });
    }
    let _guard = VcNestGuard(&core_state.in_vc);

    if !core_state.initialized {
        let _ = request_terminate(ops, TerminateReason::ProtocolError);
        return Err(SnpError::GhcbNotInitialized);
    }
    verify_shared_range_in_swiotlb(HpaRange::new(core_state.ghcb_gpa, PAGE_SIZE), ctx.map)?;

    if frame.from_user != 0 && frame.from_user != 1 {
        return Err(SnpError::OriginMismatch {
            cs: frame.cs,
            from_user: frame.from_user,
        });
    }
    let origin = ExceptionOrigin::from_cs(frame.cs);
    if origin.is_user() != (frame.from_user == 1) {
        return Err(SnpError::OriginMismatch {
            cs: frame.cs,
            from_user: frame.from_user,
        });
    }
    let is_user = origin.is_user();

    // Validate exit code, instruction encoding, and return RIP strictly before
    // issuing any VMGEXIT or mutating saved GPRs.
    let pre_insn_len = match frame.error_code {
        SVM_EXIT_CPUID => {
            if insn_bytes.len() < 2 || insn_bytes[0] != 0x0F || insn_bytes[1] != 0xA2 {
                return Err(SnpError::UnsupportedInstructionEncoding {
                    exit_code: SVM_EXIT_CPUID,
                });
            }
            2usize
        }
        SVM_EXIT_IOIO => decode_ioio_insn(insn_bytes)?.3,
        SVM_EXIT_MSR => decode_msr_insn(insn_bytes)?.1,
        other => {
            return Err(SnpError::DisallowedExitCode { exit_code: other });
        }
    };
    let next_rip = frame
        .rip
        .checked_add(pre_insn_len as u64)
        .ok_or(SnpError::InvalidAdvanceRip { next_rip: u64::MAX })?;
    if validate_advance_rip(origin, next_rip).is_err() {
        return Err(SnpError::InvalidAdvanceRip { next_rip });
    }

    let insn_len = match frame.error_code {
        SVM_EXIT_CPUID => handle_vc_cpuid(insn_bytes, gprs, core_state, ops)?,
        SVM_EXIT_IOIO => handle_vc_ioio(insn_bytes, is_user, gprs, ops)?,
        SVM_EXIT_MSR => handle_vc_msr(insn_bytes, is_user, gprs, ops)?,
        _ => unreachable!(),
    };
    debug_assert_eq!(insn_len, pre_insn_len);
    Ok(next_rip)
}

/// Bare-metal AMD SEV-SNP hardware implementation using inline assembly
/// (`pvalidate`, `vmgexit`, `rdmsr`/`wrmsr`) and volatile GHCB accesses.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub struct BareMetalSnpOps {
    ghcb_va: *mut GhcbPage,
    direct_map_offset: u64,
    initialized: bool,
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl BareMetalSnpOps {
    /// Creates an uninitialized backend suitable only for runtime detection
    /// (`detect_sev_snp`) on plain QEMU TCG before any GHCB or direct map is
    /// established. Calls to `pvalidate`, `zeroize_range`, or GHCB-page methods
    /// fail closed while uninitialized.
    #[must_use]
    pub const fn uninitialized() -> Self {
        Self {
            ghcb_va: core::ptr::null_mut(),
            direct_map_offset: 0,
            initialized: false,
        }
    }

    /// Creates a backend bound to a mapped 4 KiB-aligned GHCB page in
    /// `L0_SWIOTLB` and a valid direct-map offset for `pvalidate`/`zeroize_range`.
    ///
    /// # Safety
    ///
    /// - `ghcb_va` must point to an exclusively owned, mapped, 4 KiB-aligned
    ///   [`GhcbPage`] residing in `L0_SWIOTLB` (shared/unencrypted).
    /// - `direct_map_offset` must map every GPA passed to `pvalidate` or
    ///   `zeroize_range` linearly into valid writable Ring-0 virtual memory.
    #[must_use]
    pub const unsafe fn new(ghcb_va: *mut GhcbPage, direct_map_offset: u64) -> Self {
        Self {
            ghcb_va,
            direct_map_offset,
            initialized: true,
        }
    }

    /// Reads the current core ID from [`crate::entry_area::TrampolineMeta`] at
    /// [`crate::entry_area::ENTRY_AREA_META_VA`] without touching `GSBASE`.
    ///
    /// # Safety
    ///
    /// Caller must run at CPL0 with the per-core entry area mapped.
    #[must_use]
    pub unsafe fn read_current_core_id() -> usize {
        let meta_ptr =
            crate::entry_area::ENTRY_AREA_META_VA as *const crate::entry_area::TrampolineMeta;
        core::ptr::read_volatile(core::ptr::addr_of!((*meta_ptr).core_id)) as usize
    }

    /// Issues `GHCB_MSR_TERMINATE_REQ` via `MSR_AMD64_SEV_ES_GHCB` + `vmgexit`,
    /// then halts indefinitely. Never returns to an interrupted context (used
    /// for nested or uninitialized `#VC` on bare metal).
    pub fn terminate_halt(reason: TerminateReason) -> ! {
        let val = encode_ghcb_terminate_req(reason);
        // Safety: writes GHCB_MSR_TERMINATE_REQ and executes VMGEXIT to abort
        // execution unconditionally; falls through to cli; hlt if it returns.
        unsafe {
            crate::syscall::wrmsr(MSR_AMD64_SEV_ES_GHCB, val);
            core::arch::asm!(".byte 0xf3, 0x0f, 0x01, 0xd9", options(nostack));
        }
        crate::halt_loop()
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl SnpHardwareOps for BareMetalSnpOps {
    fn cpuid(&self, leaf: u32, subleaf: u32) -> CpuidResult {
        crate::smp::cpuid_count(leaf, subleaf)
    }

    fn rdmsr(&mut self, msr: u32) -> Result<u64, SnpError> {
        // Safety: `detect_sev_snp` verifies AuthenticAMD and CPUID 0x8000_001F
        // before calling `rdmsr(MSR_AMD64_SEV)`.
        Ok(unsafe { crate::syscall::rdmsr(msr) })
    }

    fn wrmsr(&mut self, msr: u32, val: u64) -> Result<(), SnpError> {
        // Safety: callers validate the MSR index and value against the GHCB v2
        // MSR protocol before invoking `wrmsr`.
        unsafe { crate::syscall::wrmsr(msr, val) };
        Ok(())
    }

    fn pvalidate(
        &mut self,
        gpa: u64,
        size: PvalidatePageSize,
        validate: bool,
    ) -> PvalidateHwResult {
        if !self.initialized {
            return PvalidateHwResult {
                error_code: PVALIDATE_FAIL_INPUT,
                cf: false,
            };
        }
        let Some(va) = gpa.checked_add(self.direct_map_offset) else {
            return PvalidateHwResult {
                error_code: PVALIDATE_FAIL_INPUT,
                cf: false,
            };
        };
        let size_code = size.rcx_value();
        let val_flag = u64::from(validate);
        let err_code: u32;
        let cf_byte: u8;
        // Safety: `self.initialized` is true so `BareMetalSnpOps::new`'s caller
        // guaranteed `va = gpa + direct_map_offset` maps an aligned, valid
        // guest-physical page in Ring-0 memory.
        unsafe {
            core::arch::asm!(
                ".byte 0xf2, 0x0f, 0x01, 0xff",
                "setc {cf}",
                in("rax") va,
                in("rcx") size_code,
                in("rdx") val_flag,
                lateout("eax") err_code,
                cf = lateout(reg_byte) cf_byte,
                options(nostack),
            );
        }
        PvalidateHwResult {
            error_code: err_code,
            cf: cf_byte != 0,
        }
    }

    fn vmgexit_msr(&mut self, req: u64) -> Result<u64, SnpError> {
        // Safety: saves the registered GHCB GPA, executes the GHCB MSR
        // protocol VMGEXIT (F3 0F 01 D9), reads the response, and restores the
        // previous MSR_AMD64_SEV_ES_GHCB value so subsequent GHCB-page exits
        // continue using the registered page.
        unsafe {
            let saved_ghcb = crate::syscall::rdmsr(MSR_AMD64_SEV_ES_GHCB);
            crate::syscall::wrmsr(MSR_AMD64_SEV_ES_GHCB, req);
            core::arch::asm!(".byte 0xf3, 0x0f, 0x01, 0xd9", options(nostack));
            let resp = crate::syscall::rdmsr(MSR_AMD64_SEV_ES_GHCB);
            crate::syscall::wrmsr(MSR_AMD64_SEV_ES_GHCB, saved_ghcb);
            Ok(resp)
        }
    }

    fn ghcb_write_request(&mut self, req: &GhcbRequest) -> Result<(), SnpError> {
        if self.ghcb_va.is_null() {
            return Err(SnpError::GhcbNotInitialized);
        }
        let len = req.shared_buf_len.min(GHCB_SHARED_BUF_SIZE);
        // Safety: `ghcb_va` references a valid, exclusively owned, mapped GHCB page.
        unsafe {
            let p = self.ghcb_va;
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).sw_exit_code), req.sw_exit_code);
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*p).sw_exit_info_1),
                req.sw_exit_info_1,
            );
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*p).sw_exit_info_2),
                req.sw_exit_info_2,
            );
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).sw_scratch), req.sw_scratch);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).rax), req.rax);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).rbx), req.rbx);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).rcx), req.rcx);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).rdx), req.rdx);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).xcr0), req.xcr0);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).valid_bitmap), req.valid_bitmap);
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*p).ghcb_protocol_version),
                req.ghcb_protocol_version,
            );
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).ghcb_usage), GHCB_DEFAULT_USAGE);
            let buf_ptr = core::ptr::addr_of_mut!((*p).shared_buffer) as *mut u8;
            let mut i = 0;
            while i < len {
                core::ptr::write_volatile(buf_ptr.add(i), req.shared_buf[i]);
                i += 1;
            }
        }
        compiler_fence(Ordering::SeqCst);
        Ok(())
    }

    fn vmgexit_ghcb(&mut self) -> Result<(), SnpError> {
        if self.ghcb_va.is_null() {
            return Err(SnpError::GhcbNotInitialized);
        }
        // Safety: invokes GHCB page VMGEXIT (`rep vmmcall`).
        unsafe {
            core::arch::asm!(".byte 0xf3, 0x0f, 0x01, 0xd9", options(nostack));
        }
        compiler_fence(Ordering::SeqCst);
        Ok(())
    }

    fn ghcb_read_snapshot(&self) -> GhcbResponseSnapshot {
        if self.ghcb_va.is_null() {
            return GhcbResponseSnapshot::default();
        }
        // Safety: reads each hypervisor-mutable field once via volatile load.
        unsafe {
            let p = self.ghcb_va;
            let buf_ptr = core::ptr::addr_of!((*p).shared_buffer) as *const u8;
            let mut shared_head = [0u8; 8];
            let mut i = 0;
            while i < 8 {
                shared_head[i] = core::ptr::read_volatile(buf_ptr.add(i));
                i += 1;
            }
            GhcbResponseSnapshot {
                valid_bitmap: core::ptr::read_volatile(core::ptr::addr_of!((*p).valid_bitmap)),
                sw_exit_info_1: core::ptr::read_volatile(core::ptr::addr_of!((*p).sw_exit_info_1)),
                sw_exit_info_2: core::ptr::read_volatile(core::ptr::addr_of!((*p).sw_exit_info_2)),
                rax: core::ptr::read_volatile(core::ptr::addr_of!((*p).rax)),
                rbx: core::ptr::read_volatile(core::ptr::addr_of!((*p).rbx)),
                rcx: core::ptr::read_volatile(core::ptr::addr_of!((*p).rcx)),
                rdx: core::ptr::read_volatile(core::ptr::addr_of!((*p).rdx)),
                shared_head,
            }
        }
    }

    fn ghcb_zeroize(&mut self) -> Result<(), SnpError> {
        if self.ghcb_va.is_null() {
            return Err(SnpError::GhcbNotInitialized);
        }
        // Safety: wipes the entire shared GHCB page via volatile byte stores.
        unsafe {
            let ptr = self.ghcb_va as *mut u8;
            let mut i = 0;
            while i < size_of::<GhcbPage>() {
                core::ptr::write_volatile(ptr.add(i), 0);
                i += 1;
            }
        }
        compiler_fence(Ordering::SeqCst);
        Ok(())
    }

    fn zeroize_range(&mut self, range: HpaRange) -> Result<(), SnpError> {
        if !self.initialized || range.end().is_none() || !range.is_aligned_to(PAGE_SIZE) {
            return Err(SnpError::ZeroizeFailed {
                base: range.base,
                len: range.len,
            });
        }
        let va_addr =
            range
                .base
                .checked_add(self.direct_map_offset)
                .ok_or(SnpError::ZeroizeFailed {
                    base: range.base,
                    len: range.len,
                })?;
        let len = usize::try_from(range.len).map_err(|_| SnpError::ZeroizeFailed {
            base: range.base,
            len: range.len,
        })?;
        if va_addr.checked_add(range.len).is_none() {
            return Err(SnpError::ZeroizeFailed {
                base: range.base,
                len: range.len,
            });
        }
        let va = va_addr as *mut u8;
        // Safety: `self.initialized` is true and checked addition succeeded, so
        // `BareMetalSnpOps::new`'s caller guarantees `[va, va + len)` is mapped
        // writable and exclusively owned.
        unsafe {
            let mut i = 0;
            while i < len {
                core::ptr::write_volatile(va.add(i), 0);
                i += 1;
            }
        }
        compiler_fence(Ordering::SeqCst);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry_area::{HV_CODE64_SELECTOR, USER_CODE64_SELECTOR, VEC_VC};
    use crate::partition_map::{
        PartitionKind, PartitionSlice, PtFramePool, AGENT_DMA_ARENA_SIZE, AGENT_FIXED_KERNEL_MEM,
        AGENT_PT_QUOTA_FRAMES, P0_PT_QUOTA_FRAMES,
    };

    const HV_BASE: u64 = 0x0020_0000;
    const HV_LEN: u64 = 0x0020_0000; // 2 MiB
    const SWIOTLB_BASE: u64 = 0x0040_0000;
    const SWIOTLB_LEN: u64 = 0x0040_0000; // 4 MiB
    const PT_POOL_BASE: u64 = 0x0080_0000;
    const PT_POOL_LEN: u64 = 0x0020_0000; // 2 MiB
    const P0_BASE: u64 = 0x00A0_0000;
    const P0_LEN: u64 = 0x0040_0000; // 4 MiB
    const AGENT_BASE: u64 = 0x00E0_0000;
    const AGENT_LEN: u64 = 0x0240_0000; // 36 MiB
    const GHCB_GPA: u64 = SWIOTLB_BASE + 0x1000;
    const MMIO_DEV_BASE: u64 = 0xFE00_0000;
    const MMIO_DEV_LEN: u64 = 0x0001_0000;
    const TEST_CBIT: u8 = 51;

    fn test_map() -> StaticPartitionMap {
        let mut partitions = [None; crate::partition_map::MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(P0_BASE, P0_LEN),
            dma_offset: 0,
            kernel_typed_len: 0,
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 256,
        });
        partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(AGENT_BASE, AGENT_LEN),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 1,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 256,
        });
        let map = StaticPartitionMap {
            hv_reserved: HpaRange::new(HV_BASE, HV_LEN),
            swiotlb: HpaRange::new(SWIOTLB_BASE, SWIOTLB_LEN),
            pt_pool: PtFramePool::new(HpaRange::new(PT_POOL_BASE, PT_POOL_LEN)),
            p0_worker_cores: [0; crate::partition_map::MAX_P0_WORKERS],
            p0_worker_count: 1,
            total_cores: 2,
            partitions,
            partition_count: 2,
        };
        let _ = (
            AGENT_DMA_ARENA_SIZE,
            AGENT_PT_QUOTA_FRAMES,
            P0_PT_QUOTA_FRAMES,
        );
        map.validate().expect("test_map must validate");
        map
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum MockOp {
        Pvalidate {
            gpa: u64,
            size: PvalidatePageSize,
            validate: bool,
        },
        Psc {
            op: PscOp,
        },
        Zeroize {
            range: HpaRange,
        },
    }

    struct MockSnpOps {
        amd_vendor: bool,
        max_ext: u32,
        leaf1f_eax: u32,
        leaf1f_ebx: u32,
        sev_status: u64,
        rdmsr_err: bool,
        pvalidate_calls: usize,
        pvalidate_2m_result: PvalidateHwResult,
        pvalidate_4k_result: PvalidateHwResult,
        split_at_gpa: Option<u64>,
        cf_at_gpa: Option<u64>,
        fail_input_at_gpa: Option<u64>,
        msr_resp: u64,
        msr_reqs: [u64; 8],
        msr_req_count: usize,
        ghcb_req: Option<GhcbRequest>,
        ghcb_snap: GhcbResponseSnapshot,
        ghcb_zeroized: usize,
        zeroized_ranges: [Option<HpaRange>; 8],
        zeroize_count: usize,
        fail_zeroize: bool,
        vmgexit_count: usize,
        op_log: [Option<MockOp>; 16],
        op_log_len: usize,
    }

    impl MockSnpOps {
        fn active_snp() -> Self {
            Self {
                amd_vendor: true,
                max_ext: CPUID_AMD_MEM_ENCRYPT_LEAF,
                leaf1f_eax: CPUID_SNP_REQUIRED_EAX,
                leaf1f_ebx: u32::from(TEST_CBIT),
                sev_status: SEV_STATUS_SNP_REQUIRED,
                rdmsr_err: false,
                pvalidate_calls: 0,
                pvalidate_2m_result: PvalidateHwResult::ok(),
                pvalidate_4k_result: PvalidateHwResult::ok(),
                split_at_gpa: None,
                cf_at_gpa: None,
                fail_input_at_gpa: None,
                msr_resp: 0,
                msr_reqs: [0; 8],
                msr_req_count: 0,
                ghcb_req: None,
                ghcb_snap: GhcbResponseSnapshot::default(),
                ghcb_zeroized: 0,
                zeroized_ranges: [None; 8],
                zeroize_count: 0,
                fail_zeroize: false,
                vmgexit_count: 0,
                op_log: [None; 16],
                op_log_len: 0,
            }
        }

        fn push_op(&mut self, op: MockOp) {
            if self.op_log_len < self.op_log.len() {
                self.op_log[self.op_log_len] = Some(op);
                self.op_log_len += 1;
            }
        }

        fn clear_op_log(&mut self) {
            self.op_log = [None; 16];
            self.op_log_len = 0;
        }

        fn set_snap_valid(snap: &mut GhcbResponseSnapshot, offset: usize) {
            let bit = offset / 8;
            snap.valid_bitmap[bit / 8] |= 1u8 << (bit & 7);
        }
    }

    impl SnpHardwareOps for MockSnpOps {
        fn cpuid(&self, leaf: u32, _subleaf: u32) -> CpuidResult {
            match leaf {
                0 => {
                    if self.amd_vendor {
                        CpuidResult {
                            eax: 0xD,
                            ebx: 0x6874_7541,
                            ecx: 0x444D_4163,
                            edx: 0x6974_6E65,
                        }
                    } else {
                        CpuidResult {
                            eax: 0xD,
                            ebx: 0x756E_6547,
                            ecx: 0x6C65_746E,
                            edx: 0x4965_6E69,
                        }
                    }
                }
                CPUID_EXT_MAX_LEAF => CpuidResult {
                    eax: self.max_ext,
                    ebx: 0,
                    ecx: 0,
                    edx: 0,
                },
                CPUID_AMD_MEM_ENCRYPT_LEAF => CpuidResult {
                    eax: self.leaf1f_eax,
                    ebx: self.leaf1f_ebx,
                    ecx: 0,
                    edx: 0,
                },
                _ => CpuidResult {
                    eax: 0,
                    ebx: 0,
                    ecx: 0,
                    edx: 0,
                },
            }
        }

        fn rdmsr(&mut self, msr: u32) -> Result<u64, SnpError> {
            if self.rdmsr_err {
                return Err(SnpError::MsrFault { msr });
            }
            if msr == MSR_AMD64_SEV {
                Ok(self.sev_status)
            } else {
                Ok(0)
            }
        }

        fn wrmsr(&mut self, _msr: u32, _val: u64) -> Result<(), SnpError> {
            Ok(())
        }

        fn pvalidate(
            &mut self,
            gpa: u64,
            size: PvalidatePageSize,
            validate: bool,
        ) -> PvalidateHwResult {
            self.pvalidate_calls += 1;
            self.push_op(MockOp::Pvalidate {
                gpa,
                size,
                validate,
            });
            if self.fail_input_at_gpa == Some(gpa) {
                return PvalidateHwResult {
                    error_code: PVALIDATE_FAIL_INPUT,
                    cf: false,
                };
            }
            if self.cf_at_gpa == Some(gpa) {
                return PvalidateHwResult {
                    error_code: PVALIDATE_OK,
                    cf: true,
                };
            }
            match size {
                PvalidatePageSize::Size2M => {
                    if self.split_at_gpa == Some(gpa) {
                        PvalidateHwResult {
                            error_code: PVALIDATE_FAIL_SIZEMISMATCH,
                            cf: false,
                        }
                    } else {
                        self.pvalidate_2m_result
                    }
                }
                PvalidatePageSize::Size4K => self.pvalidate_4k_result,
            }
        }

        fn vmgexit_msr(&mut self, req: u64) -> Result<u64, SnpError> {
            self.vmgexit_count += 1;
            if self.msr_req_count < self.msr_reqs.len() {
                self.msr_reqs[self.msr_req_count] = req;
                self.msr_req_count += 1;
            }
            Ok(self.msr_resp)
        }

        fn ghcb_write_request(&mut self, req: &GhcbRequest) -> Result<(), SnpError> {
            self.ghcb_req = Some(*req);
            Ok(())
        }

        fn vmgexit_ghcb(&mut self) -> Result<(), SnpError> {
            self.vmgexit_count += 1;
            if let Some(req) = self.ghcb_req {
                if req.sw_exit_code == SVM_VMGEXIT_PSC && req.shared_buf_len >= 16 {
                    let raw = u64::from_le_bytes([
                        req.shared_buf[8],
                        req.shared_buf[9],
                        req.shared_buf[10],
                        req.shared_buf[11],
                        req.shared_buf[12],
                        req.shared_buf[13],
                        req.shared_buf[14],
                        req.shared_buf[15],
                    ]);
                    if let Some(op) = SnpPageStateEntry(raw).op() {
                        self.push_op(MockOp::Psc { op });
                    }
                }
            }
            Ok(())
        }

        fn ghcb_read_snapshot(&self) -> GhcbResponseSnapshot {
            self.ghcb_snap
        }

        fn ghcb_zeroize(&mut self) -> Result<(), SnpError> {
            self.ghcb_zeroized += 1;
            Ok(())
        }

        fn zeroize_range(&mut self, range: HpaRange) -> Result<(), SnpError> {
            self.push_op(MockOp::Zeroize { range });
            if self.fail_zeroize {
                return Err(SnpError::ZeroizeFailed {
                    base: range.base,
                    len: range.len,
                });
            }
            if self.zeroize_count < self.zeroized_ranges.len() {
                self.zeroized_ranges[self.zeroize_count] = Some(range);
                self.zeroize_count += 1;
            }
            Ok(())
        }
    }

    #[test]
    fn detect_sev_snp_handles_inactive_active_and_invalid_states() {
        let mut ops = MockSnpOps::active_snp();
        assert_eq!(
            detect_sev_snp(&mut ops),
            Ok(SnpDetection::Active {
                c_bit_pos: TEST_CBIT,
                c_bit_mask: 1u64 << TEST_CBIT,
                sev_status: SEV_STATUS_SNP_REQUIRED,
            })
        );

        // Non-AMD host (e.g., Intel / QEMU TCG): never touches MSR_AMD64_SEV.
        let mut intel = MockSnpOps::active_snp();
        intel.amd_vendor = false;
        intel.rdmsr_err = true;
        assert_eq!(detect_sev_snp(&mut intel), Ok(SnpDetection::Inactive));

        // Missing SNP CPUID bit: safe no-op without reading MSR.
        let mut no_snp_cpuid = MockSnpOps::active_snp();
        no_snp_cpuid.leaf1f_eax = CPUID_8000_001F_EAX_SEV | CPUID_8000_001F_EAX_SEV_ES;
        no_snp_cpuid.rdmsr_err = true;
        assert_eq!(
            detect_sev_snp(&mut no_snp_cpuid),
            Ok(SnpDetection::Inactive)
        );

        // Inconsistent MSR_AMD64_SEV (SNP without SEV-ES).
        let mut bad_msr = MockSnpOps::active_snp();
        bad_msr.sev_status = SEV_STATUS_SEV_SNP_ENABLED;
        assert_eq!(
            detect_sev_snp(&mut bad_msr),
            Err(SnpError::InconsistentSevStatus {
                sev_status: SEV_STATUS_SEV_SNP_ENABLED
            })
        );

        // Invalid C-bit position (>= 52).
        let mut bad_cbit = MockSnpOps::active_snp();
        bad_cbit.leaf1f_ebx = 52;
        assert_eq!(
            detect_sev_snp(&mut bad_cbit),
            Err(SnpError::InvalidCBitPosition { bit: 52 })
        );
    }

    #[test]
    fn pvalidate_splits_2m_to_512x4k_and_fails_closed_on_errors() {
        let map = test_map();
        let mut ops = MockSnpOps::active_snp();
        ops.split_at_gpa = Some(HV_BASE);

        let sum = pvalidate_private_range(map.hv_reserved, &map, MAX_PVALIDATE_OPS, &mut ops)
            .expect("split 2M -> 512x4K succeeds");
        assert_eq!(sum.split_2m_to_4k, 1);
        assert_eq!(sum.pages_2m, 0);
        assert_eq!(sum.pages_4k, 512);
        assert_eq!(sum.validated_bytes, LARGE_PAGE_SIZE);
        assert_eq!(ops.pvalidate_calls, 1 + 512);

        // CF=1 (double validate) fails closed.
        let mut cf_ops = MockSnpOps::active_snp();
        cf_ops.cf_at_gpa = Some(HV_BASE);
        assert_eq!(
            pvalidate_private_range(map.hv_reserved, &map, MAX_PVALIDATE_OPS, &mut cf_ops),
            Err(SnpError::PvalidateAlreadyInState {
                gpa: HV_BASE,
                size: PvalidatePageSize::Size2M,
            })
        );

        // PVALIDATE_FAIL_INPUT fails closed.
        let mut fail_ops = MockSnpOps::active_snp();
        fail_ops.fail_input_at_gpa = Some(HV_BASE);
        assert_eq!(
            pvalidate_private_range(map.hv_reserved, &map, MAX_PVALIDATE_OPS, &mut fail_ops),
            Err(SnpError::PvalidateInvalidInput {
                gpa: HV_BASE,
                size: PvalidatePageSize::Size2M,
            })
        );

        // Boot private RAM validator strictly skips L0_SWIOTLB.
        let mut boot_ops = MockSnpOps::active_snp();
        let boot_sum = validate_boot_private_ram(&map, None, MAX_PVALIDATE_OPS, &mut boot_ops)
            .expect("boot private ram validates");
        let expected_bytes = HV_LEN + PT_POOL_LEN + P0_LEN + AGENT_LEN;
        assert_eq!(boot_sum.validated_bytes, expected_bytes);
        assert_eq!(boot_sum.pages_2m, expected_bytes / LARGE_PAGE_SIZE);

        // Skipping pre_validated_launch_range avoids double-validating firmware-measured memory.
        let mut skip_ops = MockSnpOps::active_snp();
        skip_ops.cf_at_gpa = Some(HV_BASE);
        let skip_sum = validate_boot_private_ram(
            &map,
            Some(map.hv_reserved),
            MAX_PVALIDATE_OPS,
            &mut skip_ops,
        )
        .expect("launch-measured range skipped cleanly");
        assert_eq!(skip_sum.validated_bytes, expected_bytes - HV_LEN);

        // Shared global budget across all boot regions fails closed when exhausted.
        let mut global_budget_ops = MockSnpOps::active_snp();
        assert_eq!(
            validate_boot_private_ram(&map, None, 2, &mut global_budget_ops),
            Err(SnpError::PvalidateBudgetExceeded { max_ops: 2 })
        );

        // Direct private PVALIDATE on L0_SWIOTLB is rejected.
        assert_eq!(
            pvalidate_private_range(map.swiotlb, &map, MAX_PVALIDATE_OPS, &mut boot_ops),
            Err(SnpError::PvalidateRangeOverlapsSwiotlb {
                base: SWIOTLB_BASE,
                len: SWIOTLB_LEN,
            })
        );

        // Budget exhaustion fails closed.
        let mut budget_ops = MockSnpOps::active_snp();
        budget_ops.split_at_gpa = Some(HV_BASE);
        assert_eq!(
            pvalidate_private_range(map.hv_reserved, &map, 10, &mut budget_ops),
            Err(SnpError::PvalidateBudgetExceeded { max_ops: 10 })
        );
    }

    #[test]
    fn ghcb_msr_version_negotiation_and_rejection() {
        let mut ops = MockSnpOps::active_snp();
        ops.msr_resp =
            GHCB_MSR_SEV_INFO_RESP | (u64::from(TEST_CBIT) << 24) | (2u64 << 32) | (2u64 << 48);
        let info = negotiate_ghcb_version(&mut ops, TEST_CBIT).expect("v2 accepted");
        assert_eq!(info.negotiated_version, 2);
        assert_eq!(info.c_bit_pos, TEST_CBIT);
        assert_eq!(ops.msr_reqs[0], GHCB_MSR_SEV_INFO_REQ);

        // Version 1 only must be rejected.
        ops.msr_resp =
            GHCB_MSR_SEV_INFO_RESP | (u64::from(TEST_CBIT) << 24) | (1u64 << 32) | (1u64 << 48);
        assert_eq!(
            negotiate_ghcb_version(&mut ops, TEST_CBIT),
            Err(SnpError::GhcbVersionUnsupported {
                min_version: 1,
                max_version: 1,
            })
        );

        // Spoofed C-bit must be rejected.
        ops.msr_resp =
            GHCB_MSR_SEV_INFO_RESP | (u64::from(TEST_CBIT - 1) << 24) | (2u64 << 32) | (2u64 << 48);
        assert_eq!(
            negotiate_ghcb_version(&mut ops, TEST_CBIT),
            Err(SnpError::GhcbCBitMismatch {
                expected: TEST_CBIT,
                actual: TEST_CBIT - 1,
            })
        );

        // Nonzero reserved bits [23:12] must be rejected.
        let bad_res = GHCB_MSR_SEV_INFO_RESP
            | (1u64 << 12)
            | (u64::from(TEST_CBIT) << 24)
            | (2u64 << 32)
            | (2u64 << 48);
        assert_eq!(
            decode_ghcb_msr_sev_info_resp(bad_res, TEST_CBIT),
            Err(SnpError::GhcbInfoInvalidResponse { raw: bad_res })
        );
    }

    #[test]
    fn shared_rmp_confinement_accepts_only_l0_swiotlb() {
        let map = test_map();

        // Inside L0_SWIOTLB: accepted.
        assert_eq!(
            verify_shared_range_in_swiotlb(HpaRange::new(SWIOTLB_BASE, PAGE_SIZE), &map),
            Ok(())
        );
        assert_eq!(verify_shared_range_in_swiotlb(map.swiotlb, &map), Ok(()));

        // HV, PT-pool, P0, Agent, partial overlap, overflow: ALL rejected.
        for bad in [
            HpaRange::new(HV_BASE, PAGE_SIZE),
            HpaRange::new(PT_POOL_BASE, PAGE_SIZE),
            HpaRange::new(P0_BASE, PAGE_SIZE),
            HpaRange::new(AGENT_BASE, PAGE_SIZE),
            HpaRange::new(SWIOTLB_BASE - PAGE_SIZE, 2 * PAGE_SIZE),
            HpaRange::new(SWIOTLB_BASE + SWIOTLB_LEN - PAGE_SIZE, 2 * PAGE_SIZE),
        ] {
            assert_eq!(
                verify_shared_range_in_swiotlb(bad, &map),
                Err(SnpError::SharedRangeOutsideSwiotlb {
                    base: bad.base,
                    len: bad.len,
                })
            );
        }
        assert_eq!(
            verify_shared_range_in_swiotlb(HpaRange::new(u64::MAX - 0xFFF, 0x2000), &map),
            Err(SnpError::SharedRangeEmptyOrOverflow {
                base: u64::MAX - 0xFFF,
                len: 0x2000,
            })
        );

        // GHCB registration outside L0_SWIOTLB rejected.
        let mut ops = MockSnpOps::active_snp();
        assert_eq!(
            register_ghcb_gpa(&mut ops, P0_BASE, &map),
            Err(SnpError::GhcbGpaOutsideSwiotlb { gpa: P0_BASE })
        );

        // Valid GHCB registration inside L0_SWIOTLB succeeds.
        ops.msr_resp = GHCB_GPA | GHCB_MSR_SNP_GPA_REGISTER_RESP;
        assert_eq!(register_ghcb_gpa(&mut ops, GHCB_GPA, &map), Ok(()));

        // Private -> Shared inside L0_SWIOTLB: zeroize -> PVALIDATE(false) -> PSC(Shared).
        let target = HpaRange::new(SWIOTLB_BASE + 0x2000, 2 * PAGE_SIZE);
        let hdr = SnpPageStateHeader {
            cur_entry: 2,
            end_entry: 1,
            reserved: 0,
        };
        ops.ghcb_snap.shared_head = hdr.to_le_bytes();
        ops.clear_op_log();
        let count = transition_range_to_shared(target, GHCB_GPA, &map, MAX_PVALIDATE_OPS, &mut ops)
            .expect("share inside swiotlb succeeds");
        assert_eq!(count, 2);
        assert_eq!(ops.zeroize_count, 1);
        assert_eq!(ops.zeroized_ranges[0], Some(target));
        assert_eq!(ops.ghcb_zeroized, 1);
        assert_eq!(
            &ops.op_log[..ops.op_log_len],
            &[
                Some(MockOp::Zeroize { range: target }),
                Some(MockOp::Pvalidate {
                    gpa: target.base,
                    size: PvalidatePageSize::Size4K,
                    validate: false,
                }),
                Some(MockOp::Pvalidate {
                    gpa: target.base + PAGE_SIZE,
                    size: PvalidatePageSize::Size4K,
                    validate: false,
                }),
                Some(MockOp::Psc { op: PscOp::Shared }),
            ]
        );

        // Revocation runs PSC(Private) -> PVALIDATE(true) -> zeroize, and fails
        // closed if the final zeroize fails after L0 loses access.
        ops.fail_zeroize = true;
        ops.clear_op_log();
        assert_eq!(
            transition_range_to_private(target, GHCB_GPA, &map, MAX_PVALIDATE_OPS, &mut ops),
            Err(SnpError::ZeroizeFailed {
                base: target.base,
                len: target.len,
            })
        );
        assert_eq!(
            &ops.op_log[..ops.op_log_len],
            &[
                Some(MockOp::Psc { op: PscOp::Private }),
                Some(MockOp::Pvalidate {
                    gpa: target.base,
                    size: PvalidatePageSize::Size4K,
                    validate: true,
                }),
                Some(MockOp::Pvalidate {
                    gpa: target.base + PAGE_SIZE,
                    size: PvalidatePageSize::Size4K,
                    validate: true,
                }),
                Some(MockOp::Zeroize { range: target }),
            ]
        );

        ops.fail_zeroize = false;
        ops.clear_op_log();
        let rev_sum =
            transition_range_to_private(target, GHCB_GPA, &map, MAX_PVALIDATE_OPS, &mut ops)
                .expect("revoke inside swiotlb succeeds");
        assert_eq!(rev_sum.pages_4k, 2);
        assert_eq!(rev_sum.validated_bytes, 2 * PAGE_SIZE);
        assert_eq!(
            &ops.op_log[..ops.op_log_len],
            &[
                Some(MockOp::Psc { op: PscOp::Private }),
                Some(MockOp::Pvalidate {
                    gpa: target.base,
                    size: PvalidatePageSize::Size4K,
                    validate: true,
                }),
                Some(MockOp::Pvalidate {
                    gpa: target.base + PAGE_SIZE,
                    size: PvalidatePageSize::Size4K,
                    validate: true,
                }),
                Some(MockOp::Zeroize { range: target }),
            ]
        );
    }

    #[test]
    fn psc_entry_validation_and_vc_origin_and_pre_rip_checks() {
        let map = test_map();
        let mut ops = MockSnpOps::active_snp();

        // Unaligned 2 MiB PSC entry inside L0_SWIOTLB must fail with zero VMGEXITs.
        let unaligned_2m_gpa = SWIOTLB_BASE + PAGE_SIZE;
        let unaligned_2m = SnpPageStateEntry(
            ((unaligned_2m_gpa >> 12) << 12)
                | ((PscOp::Shared as u64) << 52)
                | ((PvalidatePageSize::Size2M as u64) << 56),
        );
        assert_eq!(
            submit_psc_batch(&[unaligned_2m], GHCB_GPA, &map, &mut ops),
            Err(SnpError::SharedRangeNotPageAligned {
                base: unaligned_2m_gpa,
                len: LARGE_PAGE_SIZE,
            })
        );
        assert_eq!(ops.vmgexit_count, 0);

        // Nonzero cur_page must be rejected.
        let valid_4k = SnpPageStateEntry::new(
            SWIOTLB_BASE + 0x2000,
            PscOp::Shared,
            PvalidatePageSize::Size4K,
        )
        .unwrap();
        let bad_cur_page = SnpPageStateEntry(valid_4k.0 | 1);
        assert_eq!(
            submit_psc_batch(&[bad_cur_page], GHCB_GPA, &map, &mut ops),
            Err(SnpError::InvalidPscEntry {
                entry: bad_cur_page.0,
            })
        );
        assert_eq!(ops.vmgexit_count, 0);

        // Nonzero reserved bits [63:57] must be rejected.
        let bad_reserved = SnpPageStateEntry(valid_4k.0 | (1u64 << 57));
        assert_eq!(
            submit_psc_batch(&[bad_reserved], GHCB_GPA, &map, &mut ops),
            Err(SnpError::InvalidPscEntry {
                entry: bad_reserved.0,
            })
        );
        assert_eq!(ops.vmgexit_count, 0);

        // #VC origin mismatch checks (CS vs from_user) and non-binary from_user.
        let allowlist = MmioAllowlist::empty();
        let ctx = VcContext {
            map: &map,
            mmio_allowlist: &allowlist,
        };
        let mut core_state = VcCoreState::new(0);
        core_state.configure(GHCB_GPA, TEST_CBIT);
        let mut gprs = SavedExceptionGprs {
            rax: 0x1234,
            ..SavedExceptionGprs::default()
        };

        for (cs, from_user) in [
            (u64::from(USER_CODE64_SELECTOR), 0),
            (u64::from(HV_CODE64_SELECTOR), 1),
            (u64::from(HV_CODE64_SELECTOR), 2),
        ] {
            let mut frame = ExceptionFrame {
                vector: VEC_VC as u64,
                error_code: SVM_EXIT_CPUID,
                rip: 0x40_1000,
                cs,
                from_user,
                ..ExceptionFrame::default()
            };
            assert_eq!(
                handle_vc_exception(
                    &mut frame,
                    &mut gprs,
                    &[0x0F, 0xA2],
                    &core_state,
                    &ctx,
                    &mut ops
                ),
                Err(SnpError::OriginMismatch { cs, from_user })
            );
            assert_eq!(ops.vmgexit_count, 0);
        }

        // Invalid next_rip must fail BEFORE executing VMGEXIT or mutating GPRs.
        let mut bad_rip_frame = ExceptionFrame {
            vector: VEC_VC as u64,
            error_code: SVM_EXIT_CPUID,
            rip: hv_abi::USER_VA_LIMIT - 1,
            cs: u64::from(USER_CODE64_SELECTOR),
            from_user: 1,
            ..ExceptionFrame::default()
        };
        let orig_rax = gprs.rax;
        assert_eq!(
            handle_vc_exception(
                &mut bad_rip_frame,
                &mut gprs,
                &[0x0F, 0xA2],
                &core_state,
                &ctx,
                &mut ops
            ),
            Err(SnpError::InvalidAdvanceRip {
                next_rip: hv_abi::USER_VA_LIMIT + 1,
            })
        );
        assert_eq!(ops.vmgexit_count, 0);
        assert_eq!(gprs.rax, orig_rax);
    }

    #[test]
    fn vc_handles_cpuid_msr_ioio_and_rejects_disallowed_or_tampered_exits() {
        let map = test_map();
        let allowlist = MmioAllowlist::build(&map, &[HpaRange::new(MMIO_DEV_BASE, MMIO_DEV_LEN)])
            .expect("mmio allowlist valid");
        let ctx = VcContext {
            map: &map,
            mmio_allowlist: &allowlist,
        };
        let mut core_state = VcCoreState::new(0);
        core_state.configure(GHCB_GPA, TEST_CBIT);

        // 1. Valid CPUID leaf 0x8000_001F.
        let mut ops = MockSnpOps::active_snp();
        ops.ghcb_snap.rax = u64::from(CPUID_SNP_REQUIRED_EAX);
        ops.ghcb_snap.rbx = u64::from(TEST_CBIT);
        ops.ghcb_snap.rcx = 0x10;
        ops.ghcb_snap.rdx = 0x1;
        MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RAX);
        MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RBX);
        MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RCX);
        MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RDX);

        let mut frame = ExceptionFrame {
            vector: VEC_VC as u64,
            error_code: SVM_EXIT_CPUID,
            rip: 0xFFFF_FFFF_C000_0100,
            cs: u64::from(HV_CODE64_SELECTOR),
            from_user: 0,
            ..ExceptionFrame::default()
        };
        let mut gprs = SavedExceptionGprs {
            rax: u64::from(CPUID_AMD_MEM_ENCRYPT_LEAF),
            rcx: 0,
            ..SavedExceptionGprs::default()
        };
        let next_rip = handle_vc_exception(
            &mut frame,
            &mut gprs,
            &[0x0F, 0xA2],
            &core_state,
            &ctx,
            &mut ops,
        )
        .expect("valid CPUID #VC succeeds");
        assert_eq!(next_rip, frame.rip + 2);
        assert_eq!(gprs.rax, u64::from(CPUID_SNP_REQUIRED_EAX));
        assert_eq!(gprs.rbx, u64::from(TEST_CBIT));
        assert_eq!(ops.ghcb_zeroized, 1);

        // 2. Tampered valid_bitmap (missing RDX) fails closed.
        ops.ghcb_snap.valid_bitmap = [0; 16];
        MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RAX);
        MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RBX);
        MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RCX);
        gprs.rax = u64::from(CPUID_AMD_MEM_ENCRYPT_LEAF);
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0xA2],
                &core_state,
                &ctx,
                &mut ops
            ),
            Err(SnpError::GhcbResponseMissingBits {
                exit_code: SVM_EXIT_CPUID,
                field_offset: GHCB_OFF_RDX,
            })
        );

        // 3. Tampered C-bit in CPUID 0x8000_001F response fails closed.
        MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RDX);
        ops.ghcb_snap.rbx = u64::from(TEST_CBIT - 1);
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0xA2],
                &core_state,
                &ctx,
                &mut ops
            ),
            Err(SnpError::GhcbResponseInvalidInfo {
                exit_code: SVM_EXIT_CPUID,
                info1: u64::from(CPUID_SNP_REQUIRED_EAX),
                info2: u64::from(TEST_CBIT - 1),
            })
        );

        // 4. Disallowed MSR write (IA32_EFER) and CPL3 MSR read fail closed.
        frame.error_code = SVM_EXIT_MSR;
        gprs.rcx = u64::from(crate::syscall::IA32_EFER_MSR);
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0x30],
                &core_state,
                &ctx,
                &mut ops
            ),
            Err(SnpError::DisallowedMsr {
                msr: crate::syscall::IA32_EFER_MSR,
                is_write: true,
                is_user: false,
            })
        );
        // Allowed supervisor RDMSR on IA32_APIC_BASE succeeds.
        gprs.rcx = u64::from(IA32_APIC_BASE_MSR);
        ops.ghcb_snap = GhcbResponseSnapshot::default();
        ops.ghcb_snap.rax = 0xFEE0_0900;
        ops.ghcb_snap.rdx = 0;
        MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RAX);
        MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RDX);
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0x32],
                &core_state,
                &ctx,
                &mut ops
            ),
            Ok(frame.rip + 2)
        );
        assert_eq!(gprs.rax, 0xFEE0_0900);

        // 5. CPL3 disallowed IOIO fails closed; supervisor DEBUG_EXIT_PORT OUT 32-bit succeeds.
        frame.error_code = SVM_EXIT_IOIO;
        frame.cs = u64::from(USER_CODE64_SELECTOR);
        frame.from_user = 1;
        frame.rip = 0x40_1000;
        gprs.rdx = u64::from(DEBUG_EXIT_PORT);
        assert_eq!(
            handle_vc_exception(&mut frame, &mut gprs, &[0xEF], &core_state, &ctx, &mut ops),
            Err(SnpError::DisallowedIoPort {
                port: DEBUG_EXIT_PORT,
                is_in: false,
                size: 4,
                is_user: true,
            })
        );

        // 6. Disallowed exit code (e.g., unvalidated NPF 0x400 / VMMCALL 0x81).
        frame.cs = u64::from(HV_CODE64_SELECTOR);
        frame.from_user = 0;
        frame.rip = 0xFFFF_FFFF_C000_0100;
        frame.error_code = SVM_EXIT_NPF;
        assert_eq!(
            handle_vc_exception(&mut frame, &mut gprs, &[], &core_state, &ctx, &mut ops),
            Err(SnpError::DisallowedExitCode {
                exit_code: SVM_EXIT_NPF,
            })
        );

        // 7. Nested #VC fails closed with GHCB_MSR_TERMINATE_REQ.
        core_state.in_vc.store(true, Ordering::Release);
        ops.msr_req_count = 0;
        assert_eq!(
            handle_vc_exception(&mut frame, &mut gprs, &[], &core_state, &ctx, &mut ops),
            Err(SnpError::NestedVc { core_id: 0 })
        );
        assert_eq!(
            ops.msr_reqs[0],
            encode_ghcb_terminate_req(TerminateReason::NestedVc)
        );
        assert!(core_state.in_vc.load(Ordering::Acquire));
        core_state.in_vc.store(false, Ordering::Release);
    }

    #[test]
    fn mmio_vmgexit_enforces_width_alignment_and_allowlist() {
        let map = test_map();
        assert_eq!(
            MmioAllowlist::build(&map, &[HpaRange::new(P0_BASE, PAGE_SIZE)]).unwrap_err(),
            SnpError::MmioAllowlistOverlapsPrivateMemory {
                base: P0_BASE,
                len: PAGE_SIZE,
            }
        );
        let allowlist = MmioAllowlist::build(&map, &[HpaRange::new(MMIO_DEV_BASE, MMIO_DEV_LEN)])
            .expect("valid allowlist");
        let mut ops = MockSnpOps::active_snp();
        ops.ghcb_snap.shared_head = [0xEF, 0xBE, 0xAD, 0xDE, 0, 0, 0, 0];

        let val = handle_mmio_vmgexit(
            MmioRequest {
                gpa: MMIO_DEV_BASE + 4,
                width: 4,
                write_data: None,
            },
            GHCB_GPA,
            &map,
            &allowlist,
            &mut ops,
        )
        .expect("allowlisted aligned MMIO read succeeds");
        assert_eq!(val, 0xDEAD_BEEF);

        // Allowlisted aligned MMIO write populates shared buffer and zeroizes afterward.
        let prev_zero = ops.ghcb_zeroized;
        assert_eq!(
            handle_mmio_vmgexit(
                MmioRequest {
                    gpa: MMIO_DEV_BASE + 8,
                    width: 4,
                    write_data: Some(0x1234_5678),
                },
                GHCB_GPA,
                &map,
                &allowlist,
                &mut ops,
            ),
            Ok(0)
        );
        let written = ops.ghcb_req.unwrap();
        assert_eq!(written.sw_exit_code, SVM_VMGEXIT_MMIO_WRITE);
        assert_eq!(&written.shared_buf[..4], &0x1234_5678u32.to_le_bytes());
        assert_eq!(ops.ghcb_zeroized, prev_zero + 1);

        assert_eq!(
            handle_mmio_vmgexit(
                MmioRequest {
                    gpa: MMIO_DEV_BASE,
                    width: 3,
                    write_data: None,
                },
                GHCB_GPA,
                &map,
                &allowlist,
                &mut ops,
            ),
            Err(SnpError::InvalidMmioWidth { width: 3 })
        );
        assert_eq!(
            handle_mmio_vmgexit(
                MmioRequest {
                    gpa: MMIO_DEV_BASE + 2,
                    width: 4,
                    write_data: None,
                },
                GHCB_GPA,
                &map,
                &allowlist,
                &mut ops,
            ),
            Err(SnpError::UnalignedMmioAddress {
                gpa: MMIO_DEV_BASE + 2,
                width: 4,
            })
        );
        assert_eq!(
            handle_mmio_vmgexit(
                MmioRequest {
                    gpa: P0_BASE,
                    width: 4,
                    write_data: None,
                },
                GHCB_GPA,
                &map,
                &allowlist,
                &mut ops,
            ),
            Err(SnpError::MmioAddressOutOfAllowlist {
                gpa: P0_BASE,
                width: 4,
            })
        );
    }

    #[test]
    fn vc_ioio_decoder_and_psc_batch_limits() {
        // Minimal IOIO decoder accepts direct in/out and rejects REP/INS/OUTS.
        assert_eq!(decode_ioio_insn(&[0xEF]), Ok((false, 4, None, 1)));
        assert_eq!(decode_ioio_insn(&[0x66, 0xED]), Ok((true, 2, None, 2)));
        assert_eq!(
            decode_ioio_insn(&[0xE6, 0x80]),
            Ok((false, 1, Some(0x80), 2))
        );
        assert!(decode_ioio_insn(&[0xF3, 0x6E]).is_err()); // REP OUTSB
        assert!(decode_ioio_insn(&[0x6C]).is_err()); // INSB
        assert!(decode_ioio_insn(&[0x6F]).is_err()); // OUTSD

        // test-console gating for COM1.
        #[cfg(feature = "test-console")]
        assert!(is_allowed_io_port(COM1_PORT, false, 1, false));
        #[cfg(not(feature = "test-console"))]
        assert!(!is_allowed_io_port(COM1_PORT, false, 1, false));
        assert!(!is_allowed_io_port(COM1_PORT, false, 1, true));
        assert!(is_allowed_io_port(DEBUG_EXIT_PORT, false, 4, false));
        assert!(!is_allowed_io_port(DEBUG_EXIT_PORT, true, 4, false));

        // Supervisor DEBUG_EXIT_PORT OUT 32-bit succeeds via #VC.
        let map = test_map();
        let allowlist = MmioAllowlist::empty();
        let ctx = VcContext {
            map: &map,
            mmio_allowlist: &allowlist,
        };
        let mut core_state = VcCoreState::new(0);
        core_state.configure(GHCB_GPA, TEST_CBIT);
        let mut ops = MockSnpOps::active_snp();
        let mut frame = ExceptionFrame {
            vector: VEC_VC as u64,
            error_code: SVM_EXIT_IOIO,
            rip: 0xFFFF_FFFF_C000_0200,
            cs: u64::from(HV_CODE64_SELECTOR),
            from_user: 0,
            ..ExceptionFrame::default()
        };
        let mut gprs = SavedExceptionGprs {
            rax: u64::from(crate::EXIT_SUCCESS),
            rdx: u64::from(DEBUG_EXIT_PORT),
            ..SavedExceptionGprs::default()
        };
        assert_eq!(
            handle_vc_exception(&mut frame, &mut gprs, &[0xEF], &core_state, &ctx, &mut ops),
            Ok(frame.rip + 1)
        );
        assert_eq!(ops.ghcb_req.unwrap().sw_exit_code, SVM_EXIT_IOIO);

        // PSC batch > MAX_PSC_ENTRIES rejected.
        let too_many = [SnpPageStateEntry(0); MAX_PSC_ENTRIES + 1];
        assert_eq!(
            submit_psc_batch(&too_many, GHCB_GPA, &map, &mut ops),
            Err(SnpError::PscTooManyEntries {
                count: MAX_PSC_ENTRIES + 1,
            })
        );

        // Shared -> Private outside L0_SWIOTLB rejected without zeroizing/exiting.
        let prev_exits = ops.vmgexit_count;
        assert_eq!(
            transition_range_to_private(
                HpaRange::new(AGENT_BASE, PAGE_SIZE),
                GHCB_GPA,
                &map,
                MAX_PVALIDATE_OPS,
                &mut ops,
            ),
            Err(SnpError::SharedRangeOutsideSwiotlb {
                base: AGENT_BASE,
                len: PAGE_SIZE,
            })
        );
        assert_eq!(ops.vmgexit_count, prev_exits);
    }

    #[test]
    fn hostile_response_and_mutant_killing_tests() {
        let map = test_map();
        let allowlist = MmioAllowlist::build(&map, &[HpaRange::new(MMIO_DEV_BASE, MMIO_DEV_LEN)])
            .expect("valid allowlist");
        let ctx = VcContext {
            map: &map,
            mmio_allowlist: &allowlist,
        };
        let mut core_state = VcCoreState::new(0);
        core_state.configure(GHCB_GPA, TEST_CBIT);

        // 1. MmioAllowlist::build typed errors (too many windows, overflow).
        let too_many_windows =
            [HpaRange::new(MMIO_DEV_BASE, PAGE_SIZE); MAX_MMIO_ALLOWLIST_ENTRIES + 1];
        assert_eq!(
            MmioAllowlist::build(&map, &too_many_windows).unwrap_err(),
            SnpError::MmioAllowlistFull {
                count: MAX_MMIO_ALLOWLIST_ENTRIES + 1,
                max: MAX_MMIO_ALLOWLIST_ENTRIES,
            }
        );
        assert_eq!(
            MmioAllowlist::build(&map, &[HpaRange::new(u64::MAX - 0x100, 0x1000)]).unwrap_err(),
            SnpError::InvalidMmioWindow {
                base: u64::MAX - 0x100,
                len: 0x1000,
            }
        );

        // 2. Nonzero sw_exit_info1/info2 on CPUID, IOIO, MSR, MMIO, PSC.
        let mut ops = MockSnpOps::active_snp();
        for (info1, info2) in [(1, 0), (0, 1)] {
            ops.ghcb_snap = GhcbResponseSnapshot {
                sw_exit_info_1: info1,
                sw_exit_info_2: info2,
                ..GhcbResponseSnapshot::default()
            };
            MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RAX);
            MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RBX);
            MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RCX);
            MockSnpOps::set_snap_valid(&mut ops.ghcb_snap, GHCB_OFF_RDX);

            let mut frame = ExceptionFrame {
                vector: VEC_VC as u64,
                error_code: SVM_EXIT_CPUID,
                rip: 0xFFFF_FFFF_C000_0100,
                cs: u64::from(HV_CODE64_SELECTOR),
                from_user: 0,
                ..ExceptionFrame::default()
            };
            let mut gprs = SavedExceptionGprs {
                rax: 0,
                rcx: 0,
                ..SavedExceptionGprs::default()
            };
            assert_eq!(
                handle_vc_exception(
                    &mut frame,
                    &mut gprs,
                    &[0x0F, 0xA2],
                    &core_state,
                    &ctx,
                    &mut ops
                ),
                Err(SnpError::GhcbResponseInvalidInfo {
                    exit_code: SVM_EXIT_CPUID,
                    info1,
                    info2,
                })
            );

            frame.error_code = SVM_EXIT_IOIO;
            gprs.rdx = u64::from(DEBUG_EXIT_PORT);
            assert_eq!(
                handle_vc_exception(&mut frame, &mut gprs, &[0xEF], &core_state, &ctx, &mut ops),
                Err(SnpError::GhcbResponseInvalidInfo {
                    exit_code: SVM_EXIT_IOIO,
                    info1,
                    info2,
                })
            );

            frame.error_code = SVM_EXIT_MSR;
            gprs.rcx = u64::from(IA32_APIC_BASE_MSR);
            assert_eq!(
                handle_vc_exception(
                    &mut frame,
                    &mut gprs,
                    &[0x0F, 0x32],
                    &core_state,
                    &ctx,
                    &mut ops
                ),
                Err(SnpError::GhcbResponseInvalidInfo {
                    exit_code: SVM_EXIT_MSR,
                    info1,
                    info2,
                })
            );

            assert_eq!(
                handle_mmio_vmgexit(
                    MmioRequest {
                        gpa: MMIO_DEV_BASE,
                        width: 4,
                        write_data: None,
                    },
                    GHCB_GPA,
                    &map,
                    &allowlist,
                    &mut ops,
                ),
                Err(SnpError::GhcbResponseInvalidInfo {
                    exit_code: SVM_VMGEXIT_MMIO_READ,
                    info1,
                    info2,
                })
            );

            let valid_entry = SnpPageStateEntry::new(
                SWIOTLB_BASE + 0x2000,
                PscOp::Shared,
                PvalidatePageSize::Size4K,
            )
            .unwrap();
            assert!(matches!(
                submit_psc_batch(&[valid_entry], GHCB_GPA, &map, &mut ops),
                Err(SnpError::PscPageError { .. })
            ));
        }

        // 3. PSC response header tampering (cur_entry != len, end_entry != len - 1).
        let valid_entry = SnpPageStateEntry::new(
            SWIOTLB_BASE + 0x2000,
            PscOp::Shared,
            PvalidatePageSize::Size4K,
        )
        .unwrap();
        for bad_hdr in [
            SnpPageStateHeader {
                cur_entry: 0,
                end_entry: 0,
                reserved: 0,
            },
            SnpPageStateHeader {
                cur_entry: 1,
                end_entry: 5,
                reserved: 0,
            },
        ] {
            ops.ghcb_snap = GhcbResponseSnapshot {
                shared_head: bad_hdr.to_le_bytes(),
                ..GhcbResponseSnapshot::default()
            };
            assert!(matches!(
                submit_psc_batch(&[valid_entry], GHCB_GPA, &map, &mut ops),
                Err(SnpError::PscPageError { .. })
            ));
        }

        // 4. 4 KiB PVALIDATE CF=1, FAIL_INPUT, unknown code, and 2 MiB budget exhaustion.
        let one_4k = HpaRange::new(HV_BASE, PAGE_SIZE);
        let mut p4k = MockSnpOps::active_snp();
        p4k.cf_at_gpa = Some(HV_BASE);
        assert_eq!(
            pvalidate_private_range(one_4k, &map, MAX_PVALIDATE_OPS, &mut p4k),
            Err(SnpError::PvalidateAlreadyInState {
                gpa: HV_BASE,
                size: PvalidatePageSize::Size4K,
            })
        );
        p4k.cf_at_gpa = None;
        p4k.fail_input_at_gpa = Some(HV_BASE);
        assert_eq!(
            pvalidate_private_range(one_4k, &map, MAX_PVALIDATE_OPS, &mut p4k),
            Err(SnpError::PvalidateInvalidInput {
                gpa: HV_BASE,
                size: PvalidatePageSize::Size4K,
            })
        );
        p4k.fail_input_at_gpa = None;
        p4k.pvalidate_4k_result = PvalidateHwResult {
            error_code: 99,
            cf: false,
        };
        assert_eq!(
            pvalidate_private_range(one_4k, &map, MAX_PVALIDATE_OPS, &mut p4k),
            Err(SnpError::PvalidateUnexpectedError {
                gpa: HV_BASE,
                size: PvalidatePageSize::Size4K,
                code: 99,
            })
        );
        assert_eq!(
            pvalidate_private_range(HpaRange::new(HV_BASE, LARGE_PAGE_SIZE), &map, 0, &mut p4k),
            Err(SnpError::PvalidateBudgetExceeded { max_ops: 0 })
        );

        // 5. register_ghcb_gpa and msr_page_state_change bad responses + unaligned GPA.
        let mut msr_ops = MockSnpOps::active_snp();
        assert_eq!(
            register_ghcb_gpa(&mut msr_ops, GHCB_GPA + 1, &map),
            Err(SnpError::GhcbGpaNotAligned { gpa: GHCB_GPA + 1 })
        );
        for bad_resp in [
            GHCB_MSR_GPA_REGISTER_ERROR,
            GHCB_GPA | 0x001,
            (GHCB_GPA + PAGE_SIZE) | GHCB_MSR_SNP_GPA_REGISTER_RESP,
        ] {
            msr_ops.msr_resp = bad_resp;
            assert_eq!(
                register_ghcb_gpa(&mut msr_ops, GHCB_GPA, &map),
                Err(SnpError::GhcbRegisterRejected {
                    expected_gpa: GHCB_GPA,
                    resp: bad_resp,
                })
            );
        }
        for bad_psc in [
            GHCB_MSR_PAGE_STATE_CHANGE_RESP | (1u64 << 32),
            GHCB_MSR_PAGE_STATE_CHANGE_RESP | (1u64 << 12),
            0x013,
        ] {
            msr_ops.msr_resp = bad_psc;
            assert_eq!(
                msr_page_state_change(&mut msr_ops, GHCB_GPA, PscOp::Shared, &map),
                Err(SnpError::GhcbPscMsrFailed { resp: bad_psc })
            );
        }

        // 6. User RDMSR, MSR RCX high bits, IA32_APIC_BASE write, missing RAX valid bit.
        let mut vc_ops = MockSnpOps::active_snp();
        let mut frame = ExceptionFrame {
            vector: VEC_VC as u64,
            error_code: SVM_EXIT_MSR,
            rip: 0x40_1000,
            cs: u64::from(USER_CODE64_SELECTOR),
            from_user: 1,
            ..ExceptionFrame::default()
        };
        let mut gprs = SavedExceptionGprs {
            rcx: u64::from(IA32_APIC_BASE_MSR),
            ..SavedExceptionGprs::default()
        };
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0x32],
                &core_state,
                &ctx,
                &mut vc_ops
            ),
            Err(SnpError::DisallowedMsr {
                msr: IA32_APIC_BASE_MSR,
                is_write: false,
                is_user: true,
            })
        );
        frame.cs = u64::from(HV_CODE64_SELECTOR);
        frame.from_user = 0;
        frame.rip = 0xFFFF_FFFF_C000_0100;
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0x30],
                &core_state,
                &ctx,
                &mut vc_ops
            ),
            Err(SnpError::DisallowedMsr {
                msr: IA32_APIC_BASE_MSR,
                is_write: true,
                is_user: false,
            })
        );
        gprs.rcx = (1u64 << 32) | u64::from(IA32_APIC_BASE_MSR);
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0x32],
                &core_state,
                &ctx,
                &mut vc_ops
            ),
            Err(SnpError::DisallowedMsr {
                msr: IA32_APIC_BASE_MSR,
                is_write: false,
                is_user: false,
            })
        );
        gprs.rcx = u64::from(IA32_APIC_BASE_MSR);
        vc_ops.ghcb_snap = GhcbResponseSnapshot::default();
        MockSnpOps::set_snap_valid(&mut vc_ops.ghcb_snap, GHCB_OFF_RDX);
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0x32],
                &core_state,
                &ctx,
                &mut vc_ops
            ),
            Err(SnpError::GhcbResponseMissingBits {
                exit_code: SVM_EXIT_MSR,
                field_offset: GHCB_OFF_RAX,
            })
        );

        // 7. Missing RAX on CPUID, SNP-bit tampering on 0x8000_001F, disallowed leaf 0xD,
        //    bad CPUID opcode, wrong vector, uninitialized core, non-canonical RIP.
        frame.error_code = SVM_EXIT_CPUID;
        gprs.rax = u64::from(CPUID_AMD_MEM_ENCRYPT_LEAF);
        vc_ops.ghcb_snap = GhcbResponseSnapshot::default();
        MockSnpOps::set_snap_valid(&mut vc_ops.ghcb_snap, GHCB_OFF_RBX);
        MockSnpOps::set_snap_valid(&mut vc_ops.ghcb_snap, GHCB_OFF_RCX);
        MockSnpOps::set_snap_valid(&mut vc_ops.ghcb_snap, GHCB_OFF_RDX);
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0xA2],
                &core_state,
                &ctx,
                &mut vc_ops
            ),
            Err(SnpError::GhcbResponseMissingBits {
                exit_code: SVM_EXIT_CPUID,
                field_offset: GHCB_OFF_RAX,
            })
        );
        MockSnpOps::set_snap_valid(&mut vc_ops.ghcb_snap, GHCB_OFF_RAX);
        vc_ops.ghcb_snap.rax = u64::from(CPUID_8000_001F_EAX_SEV | CPUID_8000_001F_EAX_SEV_ES);
        vc_ops.ghcb_snap.rbx = u64::from(TEST_CBIT);
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0xA2],
                &core_state,
                &ctx,
                &mut vc_ops
            ),
            Err(SnpError::GhcbResponseInvalidInfo {
                exit_code: SVM_EXIT_CPUID,
                info1: u64::from(CPUID_8000_001F_EAX_SEV | CPUID_8000_001F_EAX_SEV_ES),
                info2: u64::from(TEST_CBIT),
            })
        );
        gprs.rax = 0x0000_000D;
        gprs.rcx = 0;
        assert!(!is_allowed_cpuid_leaf(0x0000_000D));
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0xA2],
                &core_state,
                &ctx,
                &mut vc_ops
            ),
            Err(SnpError::DisallowedCpuidLeaf {
                leaf: 0x0000_000D,
                subleaf: 0,
            })
        );
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x90, 0x90],
                &core_state,
                &ctx,
                &mut vc_ops
            ),
            Err(SnpError::UnsupportedInstructionEncoding {
                exit_code: SVM_EXIT_CPUID,
            })
        );
        frame.vector = 14;
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0xA2],
                &core_state,
                &ctx,
                &mut vc_ops
            ),
            Err(SnpError::InvalidVcVector { vector: 14 })
        );
        frame.vector = VEC_VC as u64;
        frame.rip = u64::MAX;
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0xA2],
                &core_state,
                &ctx,
                &mut vc_ops
            ),
            Err(SnpError::InvalidAdvanceRip { next_rip: u64::MAX })
        );
        let uninit_core = VcCoreState::new(0);
        vc_ops.msr_req_count = 0;
        assert_eq!(
            handle_vc_exception(
                &mut frame,
                &mut gprs,
                &[0x0F, 0xA2],
                &uninit_core,
                &ctx,
                &mut vc_ops
            ),
            Err(SnpError::GhcbNotInitialized)
        );
        assert_eq!(
            vc_ops.msr_reqs[0],
            encode_ghcb_terminate_req(TerminateReason::ProtocolError)
        );

        // 8. Unassigned GPA outside L0_SWIOTLB (not overlapping HV/pt_pool/partition)
        //    and valid-count PSC entry outside L0_SWIOTLB rejected before VMGEXIT.
        let unassigned = HpaRange::new(0x1000_0000, PAGE_SIZE);
        assert_eq!(
            verify_shared_range_in_swiotlb(unassigned, &map),
            Err(SnpError::SharedRangeOutsideSwiotlb {
                base: unassigned.base,
                len: unassigned.len,
            })
        );
        let bad_entry =
            SnpPageStateEntry::new(unassigned.base, PscOp::Shared, PvalidatePageSize::Size4K)
                .unwrap();
        let prev_exits = vc_ops.vmgexit_count;
        assert_eq!(
            submit_psc_batch(&[bad_entry], GHCB_GPA, &map, &mut vc_ops),
            Err(SnpError::SharedRangeOutsideSwiotlb {
                base: unassigned.base,
                len: unassigned.len,
            })
        );
        assert_eq!(vc_ops.vmgexit_count, prev_exits);
    }

    #[test]
    fn ghcb_msr_cpuid_works() {
        struct EchoCpuidOps {
            inner: MockSnpOps,
            values: [u32; 4],
            override_reg: Option<u8>,
        }
        impl SnpHardwareOps for EchoCpuidOps {
            fn cpuid(&self, leaf: u32, subleaf: u32) -> CpuidResult {
                self.inner.cpuid(leaf, subleaf)
            }
            fn rdmsr(&mut self, msr: u32) -> Result<u64, SnpError> {
                self.inner.rdmsr(msr)
            }
            fn wrmsr(&mut self, msr: u32, val: u64) -> Result<(), SnpError> {
                self.inner.wrmsr(msr, val)
            }
            fn pvalidate(
                &mut self,
                gpa: u64,
                size: PvalidatePageSize,
                validate: bool,
            ) -> PvalidateHwResult {
                self.inner.pvalidate(gpa, size, validate)
            }
            fn vmgexit_msr(&mut self, req: u64) -> Result<u64, SnpError> {
                let _ = self.inner.vmgexit_msr(req)?;
                let reg_idx = ((req >> 30) & 0x3) as u8;
                let resp_reg = self.override_reg.unwrap_or(reg_idx);
                Ok(GHCB_MSR_CPUID_RESP
                    | (u64::from(resp_reg & 0x3) << 30)
                    | (u64::from(self.values[usize::from(reg_idx)]) << 32))
            }
            fn ghcb_write_request(&mut self, req: &GhcbRequest) -> Result<(), SnpError> {
                self.inner.ghcb_write_request(req)
            }
            fn vmgexit_ghcb(&mut self) -> Result<(), SnpError> {
                self.inner.vmgexit_ghcb()
            }
            fn ghcb_read_snapshot(&self) -> GhcbResponseSnapshot {
                self.inner.ghcb_read_snapshot()
            }
            fn ghcb_zeroize(&mut self) -> Result<(), SnpError> {
                self.inner.ghcb_zeroize()
            }
            fn zeroize_range(&mut self, range: HpaRange) -> Result<(), SnpError> {
                self.inner.zeroize_range(range)
            }
        }

        let mut ops = EchoCpuidOps {
            inner: MockSnpOps::active_snp(),
            values: [0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444],
            override_reg: None,
        };
        let res = ghcb_msr_cpuid(&mut ops, 0x8000_001F).expect("ghcb msr cpuid ok");
        assert_eq!(res.eax, 0x1111_1111);
        assert_eq!(res.ebx, 0x2222_2222);
        assert_eq!(res.ecx, 0x3333_3333);
        assert_eq!(res.edx, 0x4444_4444);
        assert_eq!(
            ops.inner.msr_reqs[0],
            encode_ghcb_msr_cpuid_req(0x8000_001F, 0)
        );
        assert_eq!(
            ops.inner.msr_reqs[3],
            encode_ghcb_msr_cpuid_req(0x8000_001F, 3)
        );

        // Reserved bit in [29:12] rejected.
        let bad_res = GHCB_MSR_CPUID_RESP | (1u64 << 29) | (1u64 << 30);
        assert_eq!(
            decode_ghcb_msr_cpuid_resp(bad_res, 1),
            Err(SnpError::GhcbCpuidInvalidResponse { raw: bad_res })
        );

        // Mismatched register selector in [31:30] rejected.
        let bad_sel = GHCB_MSR_CPUID_RESP | (2u64 << 30) | (0xCAFE_BABEu64 << 32);
        assert_eq!(
            decode_ghcb_msr_cpuid_resp(bad_sel, 1),
            Err(SnpError::GhcbCpuidInvalidResponse { raw: bad_sel })
        );
        ops.override_reg = Some(3);
        assert!(matches!(
            ghcb_msr_cpuid(&mut ops, 0x8000_001F),
            Err(SnpError::GhcbCpuidInvalidResponse { .. })
        ));
    }
}
