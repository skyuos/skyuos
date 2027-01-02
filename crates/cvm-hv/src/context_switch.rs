//! Per-partition CPU context save/restore and entry/IST stack scrubbing
//! (`HV10-context-switch`, design §3.3).
//!
//! Switching execution from partition A to partition B must:
//! 1. Save outgoing GPRs, `FSBASE`/`GSBASE`/`KERNEL_GS_BASE`, and `XSAVE`
//!    FP/SIMD/extended state.
//! 2. Volatile-zero the per-core `SYSCALL`/`RSP0` entry stack and all IST
//!    stacks with a `SeqCst` compiler fence so zero residue crosses the
//!    partition boundary.
//! 3. Validate and restore incoming `XSAVE` state (header `xstate_bv`,
//!    `xcomp_bv`, reserved header bytes, and `MXCSR` reserved bits), canonical
//!    lower-half `FSBASE`/`GSBASE`/`KERNEL_GS_BASE`, and GPRs.
//!
//! All state transitions sit behind host-testable backend traits
//! ([`GprBackend`], [`MsrBackend`], [`XsaveBackend`]), while bare-metal
//! `x86_64-unknown-none` builds also provide `rdmsr`/`wrmsr` segment-base
//! helpers, `XSAVE`/`XSAVEOPT`/`XRSTOR` wrappers, and
//! `iretq_restore_gprs`.

use core::fmt;
use core::mem::offset_of;
use core::sync::atomic::{compiler_fence, Ordering};

use hv_abi::{HvStatus, UserRegs, USER_VA_LIMIT};

use crate::entry_area::{
    OFF_IST_DB_STACK, OFF_IST_DF_STACK, OFF_IST_MC_STACK, OFF_IST_NMI_STACK, OFF_IST_VC_VE_STACK,
    OFF_SYSCALL_STACK, STACK_SIZE, USER_CODE64_SELECTOR, USER_DATA_SELECTOR,
};
use crate::page_table::is_canonical_va;
use crate::syscall::{validate_iretq_frame, validate_sysret_frame, IretqFrame};

/// Architectural MSR address for `IA32_FS_BASE`.
pub const IA32_FS_BASE_MSR: u32 = 0xC000_0100;
/// Architectural MSR address for `IA32_GS_BASE`.
pub const IA32_GS_BASE_MSR: u32 = 0xC000_0101;
/// Architectural MSR address for `IA32_KERNEL_GS_BASE`.
pub const IA32_KERNEL_GS_BASE_MSR: u32 = 0xC000_0102;

/// Required 64-byte alignment of an `XSAVE`/`XSAVEOPT`/`XRSTOR` save area.
pub const XSAVE_AREA_ALIGN: usize = 64;
/// Byte size of the legacy FXSAVE region (x87 + SSE state) in an `XSAVE` area.
pub const XSAVE_LEGACY_SIZE: usize = 512;
/// Byte offset of the 64-byte `XSAVE` header (`xstate_bv`, `xcomp_bv`, reserved).
pub const XSAVE_HEADER_OFFSET: usize = 512;
/// Byte size of the `XSAVE` header.
pub const XSAVE_HEADER_SIZE: usize = 64;
/// Byte offset of `xstate_bv` inside an `XSAVE` area.
pub const XSAVE_OFF_XSTATE_BV: usize = 512;
/// Byte offset of `xcomp_bv` inside an `XSAVE` area.
pub const XSAVE_OFF_XCOMP_BV: usize = 520;
/// Byte offset of the 48 reserved header bytes inside an `XSAVE` area.
pub const XSAVE_OFF_HEADER_RESERVED: usize = 528;
/// Byte size of the reserved field inside the `XSAVE` header.
pub const XSAVE_HEADER_RESERVED_LEN: usize = 48;
/// Minimum standard `XSAVE` area size (legacy 512 B + 64 B header).
pub const XSAVE_MIN_SIZE: usize = XSAVE_LEGACY_SIZE + XSAVE_HEADER_SIZE;
/// Minimum standard `XSAVE` area size when AVX (`YMM0..YMM15` upper halves) is enabled.
pub const XSAVE_AVX_SIZE: usize = 832;
/// Minimum standard `XSAVE` area size when AVX-512 (`OPMASK` + `ZMM_HI256` + `HI16_ZMM`) is enabled.
pub const XSAVE_AVX512_SIZE: usize = 2688;
/// Fixed capacity of [`XsaveArea`] (one 4 KiB page, covering x87/SSE/AVX/AVX-512 with zero heap).
pub const XSAVE_MAX_AREA_SIZE: usize = 4096;

/// Byte offset of the x87 FPU control word (`FCW`) in the legacy FXSAVE region.
pub const FXSAVE_OFF_FCW: usize = 0x00;
/// Byte offset of the SSE `MXCSR` register in the legacy FXSAVE region.
pub const FXSAVE_OFF_MXCSR: usize = 0x18;
/// Byte offset of the hardware `MXCSR_MASK` field in the legacy FXSAVE region.
pub const FXSAVE_OFF_MXCSR_MASK: usize = 0x1C;

/// Architectural initial x87 FPU control word (all exceptions masked, 64-bit precision).
pub const DEFAULT_FCW: u16 = 0x037F;
/// Architectural initial SSE `MXCSR` value (all exceptions masked, round-to-nearest, no sticky flags).
pub const DEFAULT_MXCSR: u32 = 0x1F80;
/// Default `MXCSR_MASK` when hardware supports bits `0..=15` (Intel/AMD default mask).
pub const DEFAULT_MXCSR_MASK: u32 = 0x0000_FFFF;
/// Architectural fallback `MXCSR_MASK` when CPU/FXSAVE reports `0` (Intel SDM Vol. 1 §11.6.6).
pub const FALLBACK_MXCSR_MASK: u32 = 0x0000_FFBF;

/// `XCR0` bit 0: x87 FPU state (architecturally mandatory).
pub const XCR0_X87: u64 = 1 << 0;
/// `XCR0` bit 1: SSE (`XMM0..XMM15` + `MXCSR`) state.
pub const XCR0_SSE: u64 = 1 << 1;
/// `XCR0` bit 2: AVX (`YMM0..YMM15` upper halves) state.
pub const XCR0_AVX: u64 = 1 << 2;
/// `XCR0` bit 5: AVX-512 opmask (`k0..k7`) state.
pub const XCR0_OPMASK: u64 = 1 << 5;
/// `XCR0` bit 6: AVX-512 `ZMM0..ZMM15` upper 256-bit halves.
pub const XCR0_ZMM_HI256: u64 = 1 << 6;
/// `XCR0` bit 7: AVX-512 `ZMM16..ZMM31` full 512-bit registers.
pub const XCR0_HI16_ZMM: u64 = 1 << 7;
/// Combined AVX-512 `XCR0` bits that Intel/AMD require to be enabled together.
pub const XCR0_AVX512_MASK: u64 = XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM;
/// Complete set of `XCR0` state components supported by the fixed 4 KiB [`XsaveArea`].
pub const XCR0_SUPPORTED_MASK: u64 = XCR0_X87 | XCR0_SSE | XCR0_AVX | XCR0_AVX512_MASK;
/// Reserved `XCR0` bit 63 (must never be set).
pub const XCR0_RESERVED_BIT63: u64 = 1 << 63;

/// `HV04` entry-area stack size (`16 KiB`).
pub const ENTRY_AREA_STACK_SIZE: usize = STACK_SIZE as usize;

/// Offsets of all six `HV04` entry-area stacks relative to `ENTRY_AREA_VA`.
pub const ENTRY_AREA_CORE_STACK_OFFSETS: [u64; 6] = [
    OFF_SYSCALL_STACK,
    OFF_IST_NMI_STACK,
    OFF_IST_DB_STACK,
    OFF_IST_DF_STACK,
    OFF_IST_MC_STACK,
    OFF_IST_VC_VE_STACK,
];

/// Errors returned during context validation, `XSAVE`/`XRSTOR`, segment-base
/// updates, or stack scrubbing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextSwitchError {
    /// `IA32_FS_BASE` is not a canonical x86-64 virtual address.
    NonCanonicalFsBase(u64),
    /// `IA32_GS_BASE` is not a canonical x86-64 virtual address.
    NonCanonicalGsBase(u64),
    /// `IA32_KERNEL_GS_BASE` is not a canonical x86-64 virtual address.
    NonCanonicalKernelGsBase(u64),
    /// `IA32_FS_BASE` lies at or above [`USER_VA_LIMIT`] (`2^47`).
    NonUserFsBase(u64),
    /// `IA32_GS_BASE` lies at or above [`USER_VA_LIMIT`] (`2^47`).
    NonUserGsBase(u64),
    /// `IA32_KERNEL_GS_BASE` lies at or above [`USER_VA_LIMIT`] (`2^47`).
    NonUserKernelGsBase(u64),
    /// `XCR0` feature mask is invalid (missing `X87|SSE`, unsupported bits, or partial AVX-512).
    InvalidXcr0Mask(u64),
    /// `MXCSR_MASK` cannot represent [`DEFAULT_MXCSR`].
    InvalidMxcsrMask(u32),
    /// Configured `XSAVE` area size is smaller than required for `xcr0_mask` or buffer capacity.
    XsaveAreaTooSmall { required: usize, actual: usize },
    /// Configured `XSAVE` area size exceeds [`XSAVE_MAX_AREA_SIZE`] or is not 64-byte aligned.
    XsaveAreaInvalidSize { size: usize, max_capacity: usize },
    /// `XSAVE` buffer pointer is not 64-byte aligned.
    XsaveAreaUnaligned { addr: usize },
    /// `XSAVE` header `xstate_bv` has bits outside the configured `XCR0` mask.
    InvalidXstateBv { xstate_bv: u64, enabled_mask: u64 },
    /// `XSAVE` header `xcomp_bv` is non-zero (only standard uncompacted format is accepted).
    InvalidXcompBv { xcomp_bv: u64 },
    /// `XSAVE` header bytes `528..576` contain a non-zero reserved byte.
    ReservedXsaveHeaderBytes,
    /// `MXCSR` has reserved bits set outside the configured `mxcsr_mask`.
    InvalidMxcsr { mxcsr: u32, mxcsr_mask: u32 },
    /// Raw memory range passed to [`scrub_raw_region`] is null (with non-zero len) or wraps.
    InvalidStackRange { addr: usize, len: usize },
    /// Initial CPL3 entry frame (`rip`, `rsp`, or `rflags`) failed safe-return validation.
    InvalidReturnFrame(HvStatus),
}

impl fmt::Display for ContextSwitchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NonCanonicalFsBase(v) => write!(f, "non-canonical FSBASE {v:#x}"),
            Self::NonCanonicalGsBase(v) => write!(f, "non-canonical GSBASE {v:#x}"),
            Self::NonCanonicalKernelGsBase(v) => write!(f, "non-canonical KERNEL_GS_BASE {v:#x}"),
            Self::NonUserFsBase(v) => write!(f, "FSBASE {v:#x} >= USER_VA_LIMIT"),
            Self::NonUserGsBase(v) => write!(f, "GSBASE {v:#x} >= USER_VA_LIMIT"),
            Self::NonUserKernelGsBase(v) => write!(f, "KERNEL_GS_BASE {v:#x} >= USER_VA_LIMIT"),
            Self::InvalidXcr0Mask(m) => write!(f, "invalid XCR0 mask {m:#x}"),
            Self::InvalidMxcsrMask(m) => write!(f, "invalid MXCSR_MASK {m:#x}"),
            Self::XsaveAreaTooSmall { required, actual } => {
                write!(f, "XSAVE area too small: need {required} B, got {actual} B")
            }
            Self::XsaveAreaInvalidSize { size, max_capacity } => write!(
                f,
                "invalid XSAVE area size {size} B (must be 64-byte aligned and <= {max_capacity} B)"
            ),
            Self::XsaveAreaUnaligned { addr } => {
                write!(f, "XSAVE area pointer {addr:#x} is not 64-byte aligned")
            }
            Self::InvalidXstateBv {
                xstate_bv,
                enabled_mask,
            } => write!(
                f,
                "invalid XSTATE_BV {xstate_bv:#x} for enabled XCR0 {enabled_mask:#x}"
            ),
            Self::InvalidXcompBv { xcomp_bv } => {
                write!(f, "unsupported non-zero XCOMP_BV {xcomp_bv:#x}")
            }
            Self::ReservedXsaveHeaderBytes => write!(f, "non-zero reserved bytes in XSAVE header"),
            Self::InvalidMxcsr { mxcsr, mxcsr_mask } => {
                write!(f, "MXCSR {mxcsr:#x} violates mask {mxcsr_mask:#x}")
            }
            Self::InvalidStackRange { addr, len } => {
                write!(f, "invalid stack scrub range {addr:#x}..+{len:#x}")
            }
            Self::InvalidReturnFrame(status) => {
                write!(f, "invalid CPL3 return frame ({status:?})")
            }
        }
    }
}

impl core::error::Error for ContextSwitchError {}

impl From<ContextSwitchError> for HvStatus {
    fn from(_err: ContextSwitchError) -> Self {
        Self::Einval
    }
}

/// Returns `true` if `addr` is canonical and strictly below [`USER_VA_LIMIT`].
#[must_use]
pub const fn is_canonical_user_va(addr: u64) -> bool {
    is_canonical_va(addr) && addr < USER_VA_LIMIT
}

/// Saved general-purpose registers plus `RSP`, `RIP`, and `RFLAGS` for a
/// partition execution context.
///
/// Layout: `rax, rbx, rcx, rdx, rsi, rdi, rbp, r8..=r15, rsp, rip, rflags`
/// (`18 * 8 = 144` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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

/// Byte offset of [`SavedGprs::rax`].
pub const GPR_OFF_RAX: usize = offset_of!(SavedGprs, rax);
/// Byte offset of [`SavedGprs::rbx`].
pub const GPR_OFF_RBX: usize = offset_of!(SavedGprs, rbx);
/// Byte offset of [`SavedGprs::rcx`].
pub const GPR_OFF_RCX: usize = offset_of!(SavedGprs, rcx);
/// Byte offset of [`SavedGprs::rdx`].
pub const GPR_OFF_RDX: usize = offset_of!(SavedGprs, rdx);
/// Byte offset of [`SavedGprs::rsi`].
pub const GPR_OFF_RSI: usize = offset_of!(SavedGprs, rsi);
/// Byte offset of [`SavedGprs::rdi`].
pub const GPR_OFF_RDI: usize = offset_of!(SavedGprs, rdi);
/// Byte offset of [`SavedGprs::rbp`].
pub const GPR_OFF_RBP: usize = offset_of!(SavedGprs, rbp);
/// Byte offset of [`SavedGprs::r8`].
pub const GPR_OFF_R8: usize = offset_of!(SavedGprs, r8);
/// Byte offset of [`SavedGprs::r9`].
pub const GPR_OFF_R9: usize = offset_of!(SavedGprs, r9);
/// Byte offset of [`SavedGprs::r10`].
pub const GPR_OFF_R10: usize = offset_of!(SavedGprs, r10);
/// Byte offset of [`SavedGprs::r11`].
pub const GPR_OFF_R11: usize = offset_of!(SavedGprs, r11);
/// Byte offset of [`SavedGprs::r12`].
pub const GPR_OFF_R12: usize = offset_of!(SavedGprs, r12);
/// Byte offset of [`SavedGprs::r13`].
pub const GPR_OFF_R13: usize = offset_of!(SavedGprs, r13);
/// Byte offset of [`SavedGprs::r14`].
pub const GPR_OFF_R14: usize = offset_of!(SavedGprs, r14);
/// Byte offset of [`SavedGprs::r15`].
pub const GPR_OFF_R15: usize = offset_of!(SavedGprs, r15);
/// Byte offset of [`SavedGprs::rsp`].
pub const GPR_OFF_RSP: usize = offset_of!(SavedGprs, rsp);
/// Byte offset of [`SavedGprs::rip`].
pub const GPR_OFF_RIP: usize = offset_of!(SavedGprs, rip);
/// Byte offset of [`SavedGprs::rflags`].
pub const GPR_OFF_RFLAGS: usize = offset_of!(SavedGprs, rflags);

impl SavedGprs {
    /// Returns an all-zero register snapshot.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rsp: 0,
            rip: 0,
            rflags: 0,
        }
    }

    /// Constructs a clean initial CPL3 register frame with all GPRs zeroed.
    #[must_use]
    pub const fn new_user_entry(rip: u64, rsp: u64, rflags: u64) -> Self {
        let mut regs = Self::zeroed();
        regs.rsp = rsp;
        regs.rip = rip;
        regs.rflags = rflags;
        regs
    }

    /// Converts an [`hv_abi::UserRegs`] frame into [`SavedGprs`], discarding
    /// `fs_base` and `gs_base` (which live in [`SegmentBases`]).
    #[must_use]
    pub const fn from_user_regs(regs: &UserRegs) -> Self {
        Self {
            rax: regs.rax,
            rbx: regs.rbx,
            rcx: regs.rcx,
            rdx: regs.rdx,
            rsi: regs.rsi,
            rdi: regs.rdi,
            rbp: regs.rbp,
            r8: regs.r8,
            r9: regs.r9,
            r10: regs.r10,
            r11: regs.r11,
            r12: regs.r12,
            r13: regs.r13,
            r14: regs.r14,
            r15: regs.r15,
            rsp: regs.rsp,
            rip: regs.rip,
            rflags: regs.rflags,
        }
    }

    /// Packs these registers and `(fs_base, gs_base)` back into [`hv_abi::UserRegs`].
    #[must_use]
    pub const fn to_user_regs(&self, fs_base: u64, gs_base: u64) -> UserRegs {
        UserRegs {
            rax: self.rax,
            rbx: self.rbx,
            rcx: self.rcx,
            rdx: self.rdx,
            rsi: self.rsi,
            rdi: self.rdi,
            rbp: self.rbp,
            rsp: self.rsp,
            r8: self.r8,
            r9: self.r9,
            r10: self.r10,
            r11: self.r11,
            r12: self.r12,
            r13: self.r13,
            r14: self.r14,
            r15: self.r15,
            rip: self.rip,
            rflags: self.rflags,
            fs_base,
            gs_base,
        }
    }

    /// Returns the CPL3 [`IretqFrame`] corresponding to `(rip, rflags, rsp)`.
    #[must_use]
    pub const fn to_iretq_frame(&self) -> IretqFrame {
        IretqFrame {
            rip: self.rip,
            cs: USER_CODE64_SELECTOR as u64,
            rflags: self.rflags,
            rsp: self.rsp,
            ss: USER_DATA_SELECTOR as u64,
        }
    }

    /// Validates `(rip, rflags, rsp)` for returning to CPL3 via `IRETQ`.
    pub const fn validate_iretq_return(&self) -> Result<(), HvStatus> {
        validate_iretq_frame(&self.to_iretq_frame())
    }

    /// Validates `(rip, rflags)` for returning to CPL3 via fast `SYSRETQ`.
    pub const fn validate_sysret_return(&self) -> Result<(), HvStatus> {
        validate_sysret_frame(self.rip, self.rflags)
    }

    /// Volatile-zeroes all saved general-purpose registers, `RSP`, `RIP`, and
    /// `RFLAGS` followed by a `SeqCst` compiler fence.
    pub fn scrub(&mut self) {
        // SAFETY: every field is uniquely borrowed through `&mut self`.
        unsafe {
            core::ptr::write_volatile(&mut self.rax, 0);
            core::ptr::write_volatile(&mut self.rbx, 0);
            core::ptr::write_volatile(&mut self.rcx, 0);
            core::ptr::write_volatile(&mut self.rdx, 0);
            core::ptr::write_volatile(&mut self.rsi, 0);
            core::ptr::write_volatile(&mut self.rdi, 0);
            core::ptr::write_volatile(&mut self.rbp, 0);
            core::ptr::write_volatile(&mut self.r8, 0);
            core::ptr::write_volatile(&mut self.r9, 0);
            core::ptr::write_volatile(&mut self.r10, 0);
            core::ptr::write_volatile(&mut self.r11, 0);
            core::ptr::write_volatile(&mut self.r12, 0);
            core::ptr::write_volatile(&mut self.r13, 0);
            core::ptr::write_volatile(&mut self.r14, 0);
            core::ptr::write_volatile(&mut self.r15, 0);
            core::ptr::write_volatile(&mut self.rsp, 0);
            core::ptr::write_volatile(&mut self.rip, 0);
            core::ptr::write_volatile(&mut self.rflags, 0);
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl From<&UserRegs> for SavedGprs {
    fn from(regs: &UserRegs) -> Self {
        Self::from_user_regs(regs)
    }
}

impl From<UserRegs> for SavedGprs {
    fn from(regs: UserRegs) -> Self {
        Self::from_user_regs(&regs)
    }
}

/// Host-testable trait for saving and restoring general-purpose registers.
pub trait GprBackend {
    /// Captures the outgoing context's GPRs into `out`.
    fn save_gprs(&mut self, out: &mut SavedGprs);
    /// Installs the incoming context's GPRs.
    fn restore_gprs(&mut self, gprs: &SavedGprs);
}

/// Per-partition segment-base MSR state (`FSBASE`, `GSBASE`, `KERNEL_GS_BASE`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SegmentBases {
    pub fs_base: u64,
    pub gs_base: u64,
    pub kernel_gs_base: u64,
}

impl SegmentBases {
    /// Returns zeroed segment bases.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            fs_base: 0,
            gs_base: 0,
            kernel_gs_base: 0,
        }
    }

    /// Extracts `(fs_base, gs_base)` from [`hv_abi::UserRegs`] with `kernel_gs_base = 0`.
    #[must_use]
    pub const fn from_user_regs(regs: &UserRegs) -> Self {
        Self {
            fs_base: regs.fs_base,
            gs_base: regs.gs_base,
            kernel_gs_base: 0,
        }
    }

    /// Validates that all three MSR values are canonical 48-bit x86-64 addresses.
    pub const fn validate_canonical(&self) -> Result<(), ContextSwitchError> {
        if !is_canonical_va(self.fs_base) {
            return Err(ContextSwitchError::NonCanonicalFsBase(self.fs_base));
        }
        if !is_canonical_va(self.gs_base) {
            return Err(ContextSwitchError::NonCanonicalGsBase(self.gs_base));
        }
        if !is_canonical_va(self.kernel_gs_base) {
            return Err(ContextSwitchError::NonCanonicalKernelGsBase(
                self.kernel_gs_base,
            ));
        }
        Ok(())
    }

    /// Validates that all three MSR values are canonical and strictly below
    /// [`USER_VA_LIMIT`] (`0x0000_8000_0000_0000`).
    ///
    /// Both agent partitions and Partition 0 execute in CPL3 below `2^47`;
    /// upper-half addresses belong exclusively to `cvm-hv`.
    pub const fn validate_user(&self) -> Result<(), ContextSwitchError> {
        if !is_canonical_va(self.fs_base) {
            return Err(ContextSwitchError::NonCanonicalFsBase(self.fs_base));
        }
        if self.fs_base >= USER_VA_LIMIT {
            return Err(ContextSwitchError::NonUserFsBase(self.fs_base));
        }
        if !is_canonical_va(self.gs_base) {
            return Err(ContextSwitchError::NonCanonicalGsBase(self.gs_base));
        }
        if self.gs_base >= USER_VA_LIMIT {
            return Err(ContextSwitchError::NonUserGsBase(self.gs_base));
        }
        if !is_canonical_va(self.kernel_gs_base) {
            return Err(ContextSwitchError::NonCanonicalKernelGsBase(
                self.kernel_gs_base,
            ));
        }
        if self.kernel_gs_base >= USER_VA_LIMIT {
            return Err(ContextSwitchError::NonUserKernelGsBase(self.kernel_gs_base));
        }
        Ok(())
    }

    /// Saves `IA32_FS_BASE`, `IA32_GS_BASE`, and `IA32_KERNEL_GS_BASE` via `msr`.
    #[must_use]
    pub fn save<M: MsrBackend + ?Sized>(msr: &M) -> Self {
        Self {
            fs_base: msr.read_msr(IA32_FS_BASE_MSR),
            gs_base: msr.read_msr(IA32_GS_BASE_MSR),
            kernel_gs_base: msr.read_msr(IA32_KERNEL_GS_BASE_MSR),
        }
    }

    /// Validates all three bases as canonical addresses, then restores them via `msr`.
    ///
    /// No MSR is written if validation fails.
    pub fn restore<M: MsrBackend + ?Sized>(&self, msr: &mut M) -> Result<(), ContextSwitchError> {
        self.validate_canonical()?;
        msr.write_msr(IA32_FS_BASE_MSR, self.fs_base);
        msr.write_msr(IA32_GS_BASE_MSR, self.gs_base);
        msr.write_msr(IA32_KERNEL_GS_BASE_MSR, self.kernel_gs_base);
        Ok(())
    }

    /// Validates all three bases as canonical user-half addresses (`< USER_VA_LIMIT`),
    /// then restores them via `msr`.
    ///
    /// No MSR is written if validation fails.
    pub fn restore_user<M: MsrBackend + ?Sized>(
        &self,
        msr: &mut M,
    ) -> Result<(), ContextSwitchError> {
        self.validate_user()?;
        msr.write_msr(IA32_FS_BASE_MSR, self.fs_base);
        msr.write_msr(IA32_GS_BASE_MSR, self.gs_base);
        msr.write_msr(IA32_KERNEL_GS_BASE_MSR, self.kernel_gs_base);
        Ok(())
    }

    /// Volatile-zeroes `FSBASE`, `GSBASE`, and `KERNEL_GS_BASE` followed by a
    /// `SeqCst` compiler fence.
    pub fn scrub(&mut self) {
        // SAFETY: every field is uniquely borrowed through `&mut self`.
        unsafe {
            core::ptr::write_volatile(&mut self.fs_base, 0);
            core::ptr::write_volatile(&mut self.gs_base, 0);
            core::ptr::write_volatile(&mut self.kernel_gs_base, 0);
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Host-testable trait seam over `RDMSR`/`WRMSR` for segment-base MSRs.
pub trait MsrBackend {
    /// Reads a 64-bit MSR value.
    fn read_msr(&self, msr: u32) -> u64;
    /// Writes a 64-bit MSR value.
    fn write_msr(&mut self, msr: u32, value: u64);
}

/// Normalizes a hardware-reported `MXCSR_MASK` (replacing `0` with
/// [`FALLBACK_MXCSR_MASK`] per Intel SDM Vol. 1 §11.6.6).
#[must_use]
pub const fn normalize_mxcsr_mask(raw: u32) -> u32 {
    if raw == 0 {
        FALLBACK_MXCSR_MASK
    } else {
        raw
    }
}

/// Returns the minimum standard uncompacted `XSAVE` buffer size required for
/// `xcr0_mask`.
#[must_use]
pub const fn min_xsave_area_size(xcr0_mask: u64) -> usize {
    if (xcr0_mask & XCR0_AVX512_MASK) != 0 {
        XSAVE_AVX512_SIZE
    } else if (xcr0_mask & XCR0_AVX) != 0 {
        XSAVE_AVX_SIZE
    } else {
        XSAVE_MIN_SIZE
    }
}

/// Configuration describing the CPU's enabled `XSAVE` feature mask, area size,
/// and `MXCSR_MASK`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XsaveConfig {
    /// Bitmask of `XCR0` state components saved/restored per partition.
    pub xcr0_mask: u64,
    /// Required standard uncompacted `XSAVE` area byte size (64-byte multiple).
    pub area_size: usize,
    /// Valid `MXCSR` bits accepted by `XRSTOR` (must include [`DEFAULT_MXCSR`]).
    pub mxcsr_mask: u32,
    /// Prefer `XSAVEOPT` over `XSAVE` when saving into an already-owned partition buffer.
    ///
    /// Note: never enable `XSAVEOPT` when writing into a freshly zeroed or
    /// unrelated buffer because hardware may elide writing unmodified
    /// components.
    pub use_xsaveopt: bool,
}

impl XsaveConfig {
    /// Constructs and validates an [`XsaveConfig`].
    pub const fn new(
        xcr0_mask: u64,
        area_size: usize,
        mxcsr_mask: u32,
        use_xsaveopt: bool,
    ) -> Result<Self, ContextSwitchError> {
        let cfg = Self {
            xcr0_mask,
            area_size,
            mxcsr_mask: normalize_mxcsr_mask(mxcsr_mask),
            use_xsaveopt,
        };
        if let Err(err) = cfg.validate() {
            return Err(err);
        }
        Ok(cfg)
    }

    /// Default configuration for baseline x87 + SSE (`576` B, `XSAVE`).
    #[must_use]
    pub const fn sse_default() -> Self {
        Self {
            xcr0_mask: XCR0_X87 | XCR0_SSE,
            area_size: XSAVE_MIN_SIZE,
            mxcsr_mask: DEFAULT_MXCSR_MASK,
            use_xsaveopt: false,
        }
    }

    /// Default configuration for x87 + SSE + AVX (`832` B, `XSAVEOPT`).
    #[must_use]
    pub const fn avx_default() -> Self {
        Self {
            xcr0_mask: XCR0_X87 | XCR0_SSE | XCR0_AVX,
            area_size: XSAVE_AVX_SIZE,
            mxcsr_mask: DEFAULT_MXCSR_MASK,
            use_xsaveopt: true,
        }
    }

    /// Validates `xcr0_mask`, `area_size`, and `mxcsr_mask`.
    pub const fn validate(&self) -> Result<(), ContextSwitchError> {
        if (self.xcr0_mask & (XCR0_X87 | XCR0_SSE)) != (XCR0_X87 | XCR0_SSE) {
            return Err(ContextSwitchError::InvalidXcr0Mask(self.xcr0_mask));
        }
        if (self.xcr0_mask & !XCR0_SUPPORTED_MASK) != 0 {
            return Err(ContextSwitchError::InvalidXcr0Mask(self.xcr0_mask));
        }
        let avx512_bits = self.xcr0_mask & XCR0_AVX512_MASK;
        if avx512_bits != 0 && (avx512_bits != XCR0_AVX512_MASK || (self.xcr0_mask & XCR0_AVX) == 0)
        {
            return Err(ContextSwitchError::InvalidXcr0Mask(self.xcr0_mask));
        }
        if self.area_size > XSAVE_MAX_AREA_SIZE || (self.area_size & (XSAVE_AREA_ALIGN - 1)) != 0 {
            return Err(ContextSwitchError::XsaveAreaInvalidSize {
                size: self.area_size,
                max_capacity: XSAVE_MAX_AREA_SIZE,
            });
        }
        let required = min_xsave_area_size(self.xcr0_mask);
        if self.area_size < required {
            return Err(ContextSwitchError::XsaveAreaTooSmall {
                required,
                actual: self.area_size,
            });
        }
        if (DEFAULT_MXCSR & !self.mxcsr_mask) != 0 {
            return Err(ContextSwitchError::InvalidMxcsrMask(self.mxcsr_mask));
        }
        Ok(())
    }

    /// Validates that an arbitrary byte slice satisfies 64-byte alignment and
    /// is at least `self.area_size` bytes long.
    pub fn validate_buffer(&self, buf: &[u8]) -> Result<(), ContextSwitchError> {
        self.validate()?;
        let addr = buf.as_ptr() as usize;
        if (addr & (XSAVE_AREA_ALIGN - 1)) != 0 {
            return Err(ContextSwitchError::XsaveAreaUnaligned { addr });
        }
        if buf.len() < self.area_size {
            return Err(ContextSwitchError::XsaveAreaTooSmall {
                required: self.area_size,
                actual: buf.len(),
            });
        }
        Ok(())
    }
}

/// 64-byte aligned, fixed-capacity `XSAVE` state buffer for one partition.
///
/// Always stores standard uncompacted `XSAVE` format (`xcomp_bv == 0`).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XsaveArea {
    data: [u8; XSAVE_MAX_AREA_SIZE],
}

impl Default for XsaveArea {
    fn default() -> Self {
        Self::new_clean()
    }
}

impl XsaveArea {
    /// Returns a clean initial x87/SSE/extended state (`FCW = 0x037F`,
    /// `MXCSR = 0x1F80`, `MXCSR_MASK = 0xFFFF`, `xstate_bv = X87 | SSE`,
    /// `xcomp_bv = 0`, all other bytes zero).
    ///
    /// Restoring this state ensures a freshly created partition never inherits
    /// FP/SIMD/AVX registers from a previous tenant.
    #[must_use]
    pub const fn new_clean() -> Self {
        let mut data = [0u8; XSAVE_MAX_AREA_SIZE];
        let fcw = DEFAULT_FCW.to_le_bytes();
        data[FXSAVE_OFF_FCW] = fcw[0];
        data[FXSAVE_OFF_FCW + 1] = fcw[1];
        let mxcsr = DEFAULT_MXCSR.to_le_bytes();
        data[FXSAVE_OFF_MXCSR] = mxcsr[0];
        data[FXSAVE_OFF_MXCSR + 1] = mxcsr[1];
        data[FXSAVE_OFF_MXCSR + 2] = mxcsr[2];
        data[FXSAVE_OFF_MXCSR + 3] = mxcsr[3];
        let mask = DEFAULT_MXCSR_MASK.to_le_bytes();
        data[FXSAVE_OFF_MXCSR_MASK] = mask[0];
        data[FXSAVE_OFF_MXCSR_MASK + 1] = mask[1];
        data[FXSAVE_OFF_MXCSR_MASK + 2] = mask[2];
        data[FXSAVE_OFF_MXCSR_MASK + 3] = mask[3];
        let xstate_bv = (XCR0_X87 | XCR0_SSE).to_le_bytes();
        data[XSAVE_OFF_XSTATE_BV] = xstate_bv[0];
        data[XSAVE_OFF_XSTATE_BV + 1] = xstate_bv[1];
        data[XSAVE_OFF_XSTATE_BV + 2] = xstate_bv[2];
        data[XSAVE_OFF_XSTATE_BV + 3] = xstate_bv[3];
        data[XSAVE_OFF_XSTATE_BV + 4] = xstate_bv[4];
        data[XSAVE_OFF_XSTATE_BV + 5] = xstate_bv[5];
        data[XSAVE_OFF_XSTATE_BV + 6] = xstate_bv[6];
        data[XSAVE_OFF_XSTATE_BV + 7] = xstate_bv[7];
        Self { data }
    }

    /// Creates a clean initial [`XsaveArea`] validated against `config`,
    /// recording `config.mxcsr_mask`.
    pub const fn new_init(config: &XsaveConfig) -> Result<Self, ContextSwitchError> {
        if let Err(err) = config.validate() {
            return Err(err);
        }
        let mut area = Self::new_clean();
        let mask = config.mxcsr_mask.to_le_bytes();
        area.data[FXSAVE_OFF_MXCSR_MASK] = mask[0];
        area.data[FXSAVE_OFF_MXCSR_MASK + 1] = mask[1];
        area.data[FXSAVE_OFF_MXCSR_MASK + 2] = mask[2];
        area.data[FXSAVE_OFF_MXCSR_MASK + 3] = mask[3];
        Ok(area)
    }

    /// Returns `true` if the backing buffer is 64-byte aligned.
    #[must_use]
    pub fn is_aligned_64(&self) -> bool {
        ((self.data.as_ptr() as usize) & (XSAVE_AREA_ALIGN - 1)) == 0
    }

    /// Returns an immutable view over the backing buffer.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; XSAVE_MAX_AREA_SIZE] {
        &self.data
    }

    /// Returns a mutable view over the backing buffer.
    #[must_use]
    pub fn as_bytes_mut(&mut self) -> &mut [u8; XSAVE_MAX_AREA_SIZE] {
        &mut self.data
    }

    /// Returns the raw buffer pointer for `XSAVE`/`XSAVEOPT`/`XRSTOR`.
    #[must_use]
    pub fn as_ptr(&self) -> *const u8 {
        self.data.as_ptr()
    }

    /// Returns the mutable raw buffer pointer for `XSAVE`/`XSAVEOPT`.
    #[must_use]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.data.as_mut_ptr()
    }

    /// Reads the x87 FPU control word (`FCW`).
    #[must_use]
    pub fn fcw(&self) -> u16 {
        u16::from_le_bytes([self.data[FXSAVE_OFF_FCW], self.data[FXSAVE_OFF_FCW + 1]])
    }

    /// Writes the x87 FPU control word (`FCW`).
    pub fn set_fcw(&mut self, fcw: u16) {
        self.data[FXSAVE_OFF_FCW..FXSAVE_OFF_FCW + 2].copy_from_slice(&fcw.to_le_bytes());
    }

    /// Reads the SSE `MXCSR` register value.
    #[must_use]
    pub fn mxcsr(&self) -> u32 {
        read_u32_le(&self.data, FXSAVE_OFF_MXCSR)
    }

    /// Writes the SSE `MXCSR` register value.
    pub fn set_mxcsr(&mut self, mxcsr: u32) {
        self.data[FXSAVE_OFF_MXCSR..FXSAVE_OFF_MXCSR + 4].copy_from_slice(&mxcsr.to_le_bytes());
    }

    /// Reads the `MXCSR_MASK` field.
    #[must_use]
    pub fn mxcsr_mask(&self) -> u32 {
        read_u32_le(&self.data, FXSAVE_OFF_MXCSR_MASK)
    }

    /// Reads `xstate_bv` from the `XSAVE` header.
    #[must_use]
    pub fn xstate_bv(&self) -> u64 {
        read_u64_le(&self.data, XSAVE_OFF_XSTATE_BV)
    }

    /// Writes `xstate_bv` in the `XSAVE` header.
    pub fn set_xstate_bv(&mut self, xstate_bv: u64) {
        self.data[XSAVE_OFF_XSTATE_BV..XSAVE_OFF_XSTATE_BV + 8]
            .copy_from_slice(&xstate_bv.to_le_bytes());
    }

    /// Reads `xcomp_bv` from the `XSAVE` header.
    #[must_use]
    pub fn xcomp_bv(&self) -> u64 {
        read_u64_le(&self.data, XSAVE_OFF_XCOMP_BV)
    }

    /// Writes `xcomp_bv` in the `XSAVE` header.
    pub fn set_xcomp_bv(&mut self, xcomp_bv: u64) {
        self.data[XSAVE_OFF_XCOMP_BV..XSAVE_OFF_XCOMP_BV + 8]
            .copy_from_slice(&xcomp_bv.to_le_bytes());
    }

    /// Returns the 48 reserved header bytes (`528..576`).
    #[must_use]
    pub fn header_reserved(&self) -> &[u8] {
        &self.data[XSAVE_OFF_HEADER_RESERVED..XSAVE_OFF_HEADER_RESERVED + XSAVE_HEADER_RESERVED_LEN]
    }

    /// Returns mutable access to the 48 reserved header bytes (`528..576`).
    #[must_use]
    pub fn header_reserved_mut(&mut self) -> &mut [u8] {
        &mut self.data
            [XSAVE_OFF_HEADER_RESERVED..XSAVE_OFF_HEADER_RESERVED + XSAVE_HEADER_RESERVED_LEN]
    }

    /// Validates alignment, configured size, `xstate_bv`, `xcomp_bv`, reserved
    /// header bytes, and `MXCSR` reserved bits before calling `XRSTOR`.
    pub fn validate(&self, config: &XsaveConfig) -> Result<(), ContextSwitchError> {
        config.validate_buffer(&self.data)?;
        let xstate_bv = self.xstate_bv();
        if (xstate_bv & !config.xcr0_mask) != 0 {
            return Err(ContextSwitchError::InvalidXstateBv {
                xstate_bv,
                enabled_mask: config.xcr0_mask,
            });
        }
        let xcomp_bv = self.xcomp_bv();
        if xcomp_bv != 0 {
            return Err(ContextSwitchError::InvalidXcompBv { xcomp_bv });
        }
        if self.header_reserved().iter().any(|&b| b != 0) {
            return Err(ContextSwitchError::ReservedXsaveHeaderBytes);
        }
        let mxcsr = self.mxcsr();
        if (mxcsr & !config.mxcsr_mask) != 0 {
            return Err(ContextSwitchError::InvalidMxcsr {
                mxcsr,
                mxcsr_mask: config.mxcsr_mask,
            });
        }
        Ok(())
    }

    /// Volatile-zeroes the entire 4 KiB buffer and emits a `SeqCst` compiler fence.
    pub fn scrub(&mut self) {
        scrub_slice_volatile(&mut self.data);
    }
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Host-testable trait seam for `XSAVE`/`XSAVEOPT` and `XRSTOR`.
pub trait XsaveBackend {
    /// Saves the active CPU FP/SIMD/extended state enabled by `config` into `area`.
    fn save(
        &mut self,
        config: &XsaveConfig,
        area: &mut XsaveArea,
    ) -> Result<(), ContextSwitchError>;
    /// Restores CPU FP/SIMD/extended state enabled by `config` from `area`.
    fn restore(&mut self, config: &XsaveConfig, area: &XsaveArea)
        -> Result<(), ContextSwitchError>;
}

/// Mutable slices for one physical core's entry stack and IST stacks (§3.3).
///
/// The mandatory five stacks are the `SYSCALL`/`RSP0` entry stack and
/// `IST1..=IST4` (`#NMI`, `#DB`, `#DF`, `#MC`). `HV04` also provisions `IST5`
/// (`#VC`/`#VE`), which callers can attach via `ist_vc_ve` to scrub it in the
/// same pass.
pub struct CoreEntryStacks<'a> {
    /// `SYSCALL` / `RSP0` entry stack.
    pub entry_stack: &'a mut [u8],
    /// `IST1` (`#NMI`) stack.
    pub ist_nmi: &'a mut [u8],
    /// `IST2` (`#DB`) stack.
    pub ist_db: &'a mut [u8],
    /// `IST3` (`#DF`) stack.
    pub ist_df: &'a mut [u8],
    /// `IST4` (`#MC`) stack.
    pub ist_mc: &'a mut [u8],
    /// Optional `IST5` (`#VC` / `#VE`) stack provisioned by `HV04`.
    pub ist_vc_ve: Option<&'a mut [u8]>,
}

/// Zeroes every byte of `buf` using volatile writes (`u64` bulk loop plus byte
/// head/tail) followed by `compiler_fence(Ordering::SeqCst)` so the compiler
/// cannot dead-store-eliminate stack scrubbing.
pub fn scrub_slice_volatile(buf: &mut [u8]) {
    let len = buf.len();
    if len == 0 {
        compiler_fence(Ordering::SeqCst);
        return;
    }
    let ptr = buf.as_mut_ptr();
    // Safety: `ptr..ptr.add(len)` is uniquely borrowed for the duration of `buf`.
    unsafe {
        scrub_non_null_volatile(ptr, len);
    }
    compiler_fence(Ordering::SeqCst);
}

/// Zeroes `len` bytes starting at `base` using volatile writes and a `SeqCst`
/// compiler fence.
///
/// # Safety
///
/// If `len > 0`, `[base, base + len)` must be valid, writable, exclusively
/// owned memory (in particular, never the currently active stack frame), and
/// must not overlap any live Rust reference.
pub unsafe fn scrub_raw_region(base: *mut u8, len: usize) -> Result<(), ContextSwitchError> {
    let addr = base as usize;
    if len == 0 {
        compiler_fence(Ordering::SeqCst);
        return Ok(());
    }
    if base.is_null() || addr.checked_add(len).is_none() {
        return Err(ContextSwitchError::InvalidStackRange { addr, len });
    }
    scrub_non_null_volatile(base, len);
    compiler_fence(Ordering::SeqCst);
    Ok(())
}

/// # Safety
///
/// `[ptr, ptr + len)` must be non-null, writable, exclusively owned, and
/// non-wrapping.
unsafe fn scrub_non_null_volatile(ptr: *mut u8, len: usize) {
    let mut offset = 0usize;
    let align_pad = (ptr as usize).wrapping_neg() & 7;
    let head = align_pad.min(len);
    while offset < head {
        core::ptr::write_volatile(ptr.add(offset), 0u8);
        offset += 1;
    }
    let remaining = len - offset;
    let words = remaining / 8;
    let word_ptr = ptr.add(offset) as *mut u64;
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        // Safety: `[word_ptr, word_ptr + words)` is valid, aligned, writable,
        // and exclusively owned. `cld; rep stosq` is opaque to LLVM so it
        // cannot be dead-store-eliminated, and runs ~100x faster than scalar
        // unoptimized `write_volatile` loops under QEMU TCG debug builds.
        core::arch::asm!(
            "cld",
            "rep stosq",
            inout("rdi") word_ptr => _,
            inout("rcx") words => _,
            in("rax") 0u64,
            options(nostack),
        );
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let mut w = 0usize;
        while w < words {
            core::ptr::write_volatile(word_ptr.add(w), 0u64);
            w += 1;
        }
    }
    offset += words * 8;
    while offset < len {
        core::ptr::write_volatile(ptr.add(offset), 0u8);
        offset += 1;
    }
}

/// Mandatory §3.3 scrub executed before switching partitions: zeroes the entry
/// (`RSP0`/`SYSCALL`) stack and all IST stacks (`#NMI`, `#DB`, `#DF`, `#MC`,
/// plus `#VC`/`#VE` when provided) using volatile writes and a `SeqCst`
/// compiler fence.
pub fn scrub_entry_and_ist_stacks(stacks: &mut CoreEntryStacks<'_>) {
    scrub_slice_volatile(stacks.entry_stack);
    scrub_slice_volatile(stacks.ist_nmi);
    scrub_slice_volatile(stacks.ist_db);
    scrub_slice_volatile(stacks.ist_df);
    scrub_slice_volatile(stacks.ist_mc);
    if let Some(ist_vc_ve) = stacks.ist_vc_ve.as_deref_mut() {
        scrub_slice_volatile(ist_vc_ve);
    }
    compiler_fence(Ordering::SeqCst);
}

/// Full per-partition architectural execution context saved/restored across
/// partition switches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionContext {
    pub gprs: SavedGprs,
    pub segment_bases: SegmentBases,
    pub xsave: XsaveArea,
}

impl PartitionContext {
    /// Creates a clean initial partition context with zeroed GPRs, zeroed
    /// segment bases, and initialized `XSAVE` state (`FCW = 0x037F`,
    /// `MXCSR = 0x1F80`).
    pub const fn new_clean(config: &XsaveConfig) -> Result<Self, ContextSwitchError> {
        let xsave = match XsaveArea::new_init(config) {
            Ok(area) => area,
            Err(err) => return Err(err),
        };
        Ok(Self {
            gprs: SavedGprs::zeroed(),
            segment_bases: SegmentBases::zeroed(),
            xsave,
        })
    }

    /// Creates a validated initial CPL3 entry context for a partition.
    pub fn new_user_entry(
        rip: u64,
        rsp: u64,
        rflags: u64,
        segment_bases: SegmentBases,
        config: &XsaveConfig,
    ) -> Result<Self, ContextSwitchError> {
        let gprs = SavedGprs::new_user_entry(rip, rsp, rflags);
        gprs.validate_iretq_return()
            .map_err(ContextSwitchError::InvalidReturnFrame)?;
        if !is_canonical_user_va(rsp) {
            return Err(ContextSwitchError::InvalidReturnFrame(HvStatus::Einval));
        }
        segment_bases.validate_user()?;
        let xsave = XsaveArea::new_init(config)?;
        Ok(Self {
            gprs,
            segment_bases,
            xsave,
        })
    }

    /// Validates `segment_bases` (canonical user-half) and `xsave` header/state.
    pub fn validate(&self, config: &XsaveConfig) -> Result<(), ContextSwitchError> {
        self.segment_bases.validate_user()?;
        self.xsave.validate(config)?;
        Ok(())
    }

    /// Volatile-zeroes all GPRs, segment bases, and the full 4 KiB `XSAVE`
    /// buffer, followed by a `SeqCst` compiler fence.
    pub fn scrub(&mut self) {
        self.gprs.scrub();
        self.segment_bases.scrub();
        self.xsave.scrub();
        compiler_fence(Ordering::SeqCst);
    }
}

/// Borrowed hardware/mock backends used by [`switch_partition_context`].
pub struct ContextSwitchBackends<
    'a,
    G: GprBackend + ?Sized,
    M: MsrBackend + ?Sized,
    X: XsaveBackend + ?Sized,
> {
    pub gpr: &'a mut G,
    pub msr: &'a mut M,
    pub xsave: &'a mut X,
}

/// Executes the strict §3.3 partition context switch sequence:
/// 1. Save `outgoing` GPRs, `FSBASE`/`GSBASE`/`KERNEL_GS_BASE`, and `XSAVE`.
/// 2. Scrub the entry stack and all IST stacks unconditionally (even if saving
///    or validating `incoming` fails, so no sensitive stack residue survives).
/// 3. Validate `incoming` `segment_bases` (canonical `< USER_VA_LIMIT`) and
///    `incoming` `xsave` (`xstate_bv`, `xcomp_bv`, reserved header bytes,
///    `MXCSR`, alignment, capacity) **before** restoring any incoming state.
/// 4. Restore `incoming` `XSAVE`, `FSBASE`/`GSBASE`/`KERNEL_GS_BASE`, and GPRs.
///
/// Note: `HV11`/`HV14` perform the `CR3` switch (no PCID no-flush across
/// partitions) and final `IRETQ`/`SYSRETQ` tail inside `ENTRY_AREA_TRAMPOLINE_VA`.
pub fn switch_partition_context<G, M, X>(
    outgoing: &mut PartitionContext,
    incoming: &PartitionContext,
    xsave_config: &XsaveConfig,
    stacks: &mut CoreEntryStacks<'_>,
    backends: &mut ContextSwitchBackends<'_, G, M, X>,
) -> Result<(), ContextSwitchError>
where
    G: GprBackend + ?Sized,
    M: MsrBackend + ?Sized,
    X: XsaveBackend + ?Sized,
{
    // 1. Save outgoing GPRs, segment bases, and XSAVE state.
    backends.gpr.save_gprs(&mut outgoing.gprs);
    outgoing.segment_bases = SegmentBases::save(backends.msr);
    let save_res = backends.xsave.save(xsave_config, &mut outgoing.xsave);

    // 2. Always scrub entry and IST stacks before switching (or returning an error).
    scrub_entry_and_ist_stacks(stacks);
    save_res?;

    // 3. Validate incoming state completely before mutating any CPU register.
    incoming.validate(xsave_config)?;

    // 4. Restore incoming XSAVE, segment bases, and GPRs.
    backends.xsave.restore(xsave_config, &incoming.xsave)?;
    incoming.segment_bases.restore_user(backends.msr)?;
    backends.gpr.restore_gprs(&incoming.gprs);
    Ok(())
}

// Bare-metal x86-64 implementations for MSR segment bases, XSAVE/XRSTOR, and
// full-GPR IRETQ tail.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod arch {
    use hv_abi::HvStatus;

    use super::{
        ContextSwitchError, MsrBackend, SavedGprs, XsaveArea, XsaveBackend, XsaveConfig,
        GPR_OFF_R10, GPR_OFF_R11, GPR_OFF_R12, GPR_OFF_R13, GPR_OFF_R14, GPR_OFF_R15, GPR_OFF_R8,
        GPR_OFF_R9, GPR_OFF_RAX, GPR_OFF_RBP, GPR_OFF_RBX, GPR_OFF_RCX, GPR_OFF_RDI, GPR_OFF_RDX,
        GPR_OFF_RSI, IA32_FS_BASE_MSR, IA32_GS_BASE_MSR, IA32_KERNEL_GS_BASE_MSR, XSAVE_AREA_ALIGN,
    };
    use crate::entry_area::{USER_CODE64_SELECTOR, USER_DATA_SELECTOR};
    use crate::page_table::is_canonical_va;
    use crate::syscall::{rdmsr, wrmsr};

    /// Bare-metal [`MsrBackend`] restricted to `IA32_FS_BASE`, `IA32_GS_BASE`,
    /// and `IA32_KERNEL_GS_BASE`.
    pub struct HardwareMsrBackend {
        _priv: (),
    }

    impl HardwareMsrBackend {
        /// Creates a bare-metal MSR backend.
        ///
        /// # Safety
        ///
        /// Caller must execute at CPL0 on an x86-64 core implementing
        /// `IA32_FS_BASE`, `IA32_GS_BASE`, and `IA32_KERNEL_GS_BASE`.
        #[must_use]
        pub const unsafe fn new() -> Self {
            Self { _priv: () }
        }
    }

    impl MsrBackend for HardwareMsrBackend {
        fn read_msr(&self, msr: u32) -> u64 {
            if !matches!(
                msr,
                IA32_FS_BASE_MSR | IA32_GS_BASE_MSR | IA32_KERNEL_GS_BASE_MSR
            ) {
                return 0;
            }
            // Safety: `new()` guarantees CPL0 and `msr` is allowlisted above.
            unsafe { rdmsr(msr) }
        }

        fn write_msr(&mut self, msr: u32, value: u64) {
            if !matches!(
                msr,
                IA32_FS_BASE_MSR | IA32_GS_BASE_MSR | IA32_KERNEL_GS_BASE_MSR
            ) || !is_canonical_va(value)
            {
                return;
            }
            // Safety: `new()` guarantees CPL0, `msr` is allowlisted, and `value` is canonical.
            unsafe {
                wrmsr(msr, value);
            }
        }
    }

    /// Executes `XSAVE64` (REX.W 64-bit format, preserving full 64-bit x87
    /// `FIP`/`FDP` pointers) for component mask `mask` into the 64-byte aligned
    /// buffer at `buf_ptr`.
    ///
    /// # Safety
    ///
    /// - Caller must run with `CR4.OSXSAVE = 1` and `mask` must be a subset of
    ///   the active `XCR0`.
    /// - `buf_ptr` must be non-null, 64-byte aligned, writable, and large enough
    ///   for the `XSAVE` area required by `mask`.
    pub unsafe fn xsave(buf_ptr: *mut u8, mask: u64) {
        let lo = mask as u32;
        let hi = (mask >> 32) as u32;
        core::arch::asm!(
            "xsave64 [{ptr}]",
            ptr = in(reg) buf_ptr,
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags),
        );
    }

    /// Executes `XSAVEOPT64` (REX.W 64-bit format, preserving full 64-bit x87
    /// `FIP`/`FDP` pointers) for component mask `mask` into the 64-byte aligned
    /// buffer at `buf_ptr`.
    ///
    /// # Safety
    ///
    /// Same requirements as [`xsave`], plus the CPU must support `XSAVEOPT` and
    /// `buf_ptr` must already be owned by the outgoing partition (never use on
    /// a freshly zeroed or foreign buffer, as `XSAVEOPT` may elide writing
    /// unmodified components).
    pub unsafe fn xsaveopt(buf_ptr: *mut u8, mask: u64) {
        let lo = mask as u32;
        let hi = (mask >> 32) as u32;
        core::arch::asm!(
            "xsaveopt64 [{ptr}]",
            ptr = in(reg) buf_ptr,
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags),
        );
    }

    /// Executes `XRSTOR64` (REX.W 64-bit format, restoring full 64-bit x87
    /// `FIP`/`FDP` pointers) for component mask `mask` from the 64-byte aligned,
    /// validated buffer at `buf_ptr`.
    ///
    /// # Safety
    ///
    /// - Caller must run with `CR4.OSXSAVE = 1` and `mask` must be a subset of
    ///   the active `XCR0`.
    /// - `buf_ptr` must be non-null, 64-byte aligned, readable for the required
    ///   `XSAVE` area size, and pass header/`MXCSR` validation (otherwise
    ///   hardware raises `#GP`).
    pub unsafe fn xrstor(buf_ptr: *const u8, mask: u64) {
        let lo = mask as u32;
        let hi = (mask >> 32) as u32;
        core::arch::asm!(
            "xrstor64 [{ptr}]",
            ptr = in(reg) buf_ptr,
            in("eax") lo,
            in("edx") hi,
            options(readonly, nostack, preserves_flags),
        );
    }

    /// Bare-metal [`XsaveBackend`] wrapping `XSAVE`/`XSAVEOPT` and `XRSTOR`.
    pub struct HardwareXsaveBackend {
        _priv: (),
    }

    impl HardwareXsaveBackend {
        /// Creates a bare-metal `XSAVE` backend.
        ///
        /// # Safety
        ///
        /// Caller must have verified CPU support for `XSAVE` (and `XSAVEOPT` if
        /// `config.use_xsaveopt` is enabled), enabled `CR4.OSXSAVE`, and
        /// programmed `XCR0` to include every `config.xcr0_mask` bit used.
        #[must_use]
        pub const unsafe fn new() -> Self {
            Self { _priv: () }
        }
    }

    impl XsaveBackend for HardwareXsaveBackend {
        fn save(
            &mut self,
            config: &XsaveConfig,
            area: &mut XsaveArea,
        ) -> Result<(), ContextSwitchError> {
            config.validate()?;
            let addr = area.as_ptr() as usize;
            if (addr & (XSAVE_AREA_ALIGN - 1)) != 0 {
                return Err(ContextSwitchError::XsaveAreaUnaligned { addr });
            }
            // Safety: `new()` guarantees `CR4.OSXSAVE` and `XCR0`; `area` is
            // 64-byte aligned and sized at `XSAVE_MAX_AREA_SIZE`.
            unsafe {
                if config.use_xsaveopt {
                    xsaveopt(area.as_mut_ptr(), config.xcr0_mask);
                } else {
                    xsave(area.as_mut_ptr(), config.xcr0_mask);
                }
            }
            Ok(())
        }

        fn restore(
            &mut self,
            config: &XsaveConfig,
            area: &XsaveArea,
        ) -> Result<(), ContextSwitchError> {
            area.validate(config)?;
            // Safety: `area.validate(config)` guarantees alignment, size,
            // `xstate_bv`, `xcomp_bv == 0`, zero reserved header bytes, and
            // valid `MXCSR`.
            unsafe {
                xrstor(area.as_ptr(), config.xcr0_mask);
            }
            Ok(())
        }
    }

    /// Validates `(rip, rflags, rsp)` for CPL3, stages a 5-qword `IRETQ` frame,
    /// restores **all 15 non-`RSP` GPRs** from `gprs`, and executes `IRETQ` in
    /// one assembly tail.
    ///
    /// Returns [`HvStatus::Einval`] without modifying registers or executing
    /// `IRETQ` if `gprs` fails [`SavedGprs::validate_iretq_return`].
    ///
    /// # Safety
    ///
    /// Caller must run at CPL0 with the target partition's `CR3` active (or
    /// execute from `ENTRY_AREA_TRAMPOLINE_VA` after switching `CR3`) and
    /// `HV04`'s GDT loaded. `gprs` must describe a valid CPL3 execution state.
    pub unsafe fn iretq_restore_gprs(gprs: &SavedGprs) -> HvStatus {
        if let Err(err) = gprs.validate_iretq_return() {
            return err;
        }
        core::arch::asm!(
            "push {user_ss}",
            "push {user_rsp}",
            "push {user_rflags}",
            "push {user_cs}",
            "push {user_rip}",
            "mov rbx, qword ptr [rax + {off_rbx}]",
            "mov rcx, qword ptr [rax + {off_rcx}]",
            "mov rdx, qword ptr [rax + {off_rdx}]",
            "mov rsi, qword ptr [rax + {off_rsi}]",
            "mov rdi, qword ptr [rax + {off_rdi}]",
            "mov rbp, qword ptr [rax + {off_rbp}]",
            "mov r8,  qword ptr [rax + {off_r8}]",
            "mov r9,  qword ptr [rax + {off_r9}]",
            "mov r10, qword ptr [rax + {off_r10}]",
            "mov r11, qword ptr [rax + {off_r11}]",
            "mov r12, qword ptr [rax + {off_r12}]",
            "mov r13, qword ptr [rax + {off_r13}]",
            "mov r14, qword ptr [rax + {off_r14}]",
            "mov r15, qword ptr [rax + {off_r15}]",
            "mov rax, qword ptr [rax + {off_rax}]",
            "iretq",
            in("rax") gprs as *const SavedGprs,
            user_ss = in(reg) USER_DATA_SELECTOR as u64,
            user_rsp = in(reg) gprs.rsp,
            user_rflags = in(reg) gprs.rflags,
            user_cs = in(reg) USER_CODE64_SELECTOR as u64,
            user_rip = in(reg) gprs.rip,
            off_rax = const GPR_OFF_RAX,
            off_rbx = const GPR_OFF_RBX,
            off_rcx = const GPR_OFF_RCX,
            off_rdx = const GPR_OFF_RDX,
            off_rsi = const GPR_OFF_RSI,
            off_rdi = const GPR_OFF_RDI,
            off_rbp = const GPR_OFF_RBP,
            off_r8 = const GPR_OFF_R8,
            off_r9 = const GPR_OFF_R9,
            off_r10 = const GPR_OFF_R10,
            off_r11 = const GPR_OFF_R11,
            off_r12 = const GPR_OFF_R12,
            off_r13 = const GPR_OFF_R13,
            off_r14 = const GPR_OFF_R14,
            off_r15 = const GPR_OFF_R15,
            options(noreturn),
        );
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use arch::{
    iretq_restore_gprs, xrstor, xsave, xsaveopt, HardwareMsrBackend, HardwareXsaveBackend,
};

/// Fixed-capacity slot allocator keying per-task XSAVE buffers by monotonic task context ID
/// (`ctx_id > 0`), supporting explicit reset (on `execve`) and reclaim (on task exit) without
/// ever clobbering a live task's slot.
pub struct UserXsaveSlotTable<const N: usize> {
    keys: [u64; N],
    used: [bool; N],
}

impl<const N: usize> Default for UserXsaveSlotTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> UserXsaveSlotTable<N> {
    /// Creates an empty slot table with all `N` slots free.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: [0; N],
            used: [false; N],
        }
    }

    /// Resets all slots to empty.
    pub fn clear(&mut self) {
        self.keys = [0; N];
        self.used = [false; N];
    }

    /// Returns the number of currently occupied slots.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.used.iter().filter(|&&u| u).count()
    }

    /// Releases the slot owned by `ctx_id`, returning `true` if a slot was reclaimed.
    pub fn release(&mut self, ctx_id: u64) -> bool {
        if ctx_id == 0 {
            return false;
        }
        if let Some(idx) = self
            .used
            .iter()
            .zip(self.keys.iter())
            .position(|(&u, &k)| u && k == ctx_id)
        {
            self.used[idx] = false;
            self.keys[idx] = 0;
            true
        } else {
            false
        }
    }

    /// Returns the slot currently owned by `ctx_id`, if any.
    #[must_use]
    pub fn slot_of(&self, ctx_id: u64) -> Option<usize> {
        if ctx_id == 0 {
            return None;
        }
        self.used
            .iter()
            .zip(self.keys.iter())
            .position(|(&u, &k)| u && k == ctx_id)
    }

    /// Reads `hv_abi::XSAVE_SYNC_BYTES` for `ctx_id` into `dst`, falling back to a clean
    /// [`XsaveArea::new_clean`] when `ctx_id` has no live slot (never leaking slot 0).
    pub fn read_sync_bytes(
        &self,
        ctx_id: u64,
        dst: &mut [u8; hv_abi::XSAVE_SYNC_BYTES],
        copy_slot: impl FnOnce(usize, &mut [u8; hv_abi::XSAVE_SYNC_BYTES]),
    ) {
        if let Some(idx) = self.slot_of(ctx_id) {
            copy_slot(idx, dst);
        } else {
            let clean = XsaveArea::new_clean();
            dst.copy_from_slice(&clean.as_bytes()[..hv_abi::XSAVE_SYNC_BYTES]);
        }
    }

    /// Applies packed hypercall XSAVE tags in strict order:
    /// 1. [`Self::clone_and_free`], which snapshots the parent before any release and before the
    ///    parent or the caller runs.
    /// 2. Select/allocate caller's slot (`ctx_id`, `reset`).
    ///
    /// Returns `(caller_slot_idx, needs_clean_init)` or `None` if all `N` slots are occupied.
    pub fn apply_run_user_tags(
        &mut self,
        ctx_id: u64,
        reset: bool,
        free_ctx_id: u64,
        clone_pair: u64,
        copy_slot: impl FnMut(usize, usize),
    ) -> Option<(usize, bool)> {
        let _ = self.clone_and_free(free_ctx_id, clone_pair, copy_slot);
        self.select_or_alloc(ctx_id, reset)
    }

    /// Gives the child of `clone_pair = (parent << 32) | child` a copy of the slot of its parent,
    /// if it has none yet, and then releases the slot of `free_ctx_id`.
    ///
    /// Returns `false` if there was no slot for the child.
    #[must_use]
    pub fn clone_and_free(
        &mut self,
        free_ctx_id: u64,
        clone_pair: u64,
        mut copy_slot: impl FnMut(usize, usize),
    ) -> bool {
        let parent_id = clone_pair >> 32;
        let child_id = clone_pair & 0xFFFF_FFFF;
        let mut has_slot = true;
        if child_id != 0 && parent_id != child_id && self.slot_of(child_id).is_none() {
            if let Some(parent) = self.slot_of(parent_id) {
                match self.select_or_alloc(child_id, false) {
                    Some((child, _)) => copy_slot(parent, child),
                    None => has_slot = false,
                }
            }
        }
        let _ = self.release(free_ctx_id);
        has_slot
    }

    /// Looks up or allocates a slot for `ctx_id`, returning `(slot_index, needs_clean_init)`.
    ///
    /// Returns `None` if all `N` slots are currently occupied by live tasks.
    pub fn select_or_alloc(&mut self, ctx_id: u64, reset: bool) -> Option<(usize, bool)> {
        if let Some(idx) = self
            .used
            .iter()
            .zip(self.keys.iter())
            .position(|(&u, &k)| u && k == ctx_id)
        {
            return Some((idx, reset));
        }
        let idx = self.used.iter().position(|&u| !u)?;
        self.used[idx] = true;
        self.keys[idx] = ctx_id;
        Some((idx, true))
    }
}

/// Authorizes a caller partition to invoke synchronous `RunUserAsid` XSAVE sync operations.
///
/// Only agent partitions (`caller_partition_id != 0`) are permitted; Partition 0 (`0`) is denied
/// with [`hv_abi::HvStatus::Eperm`].
pub const fn xsave_sync_caller_allowed(caller_partition_id: u16) -> Result<(), hv_abi::HvStatus> {
    if caller_partition_id == 0 {
        Err(hv_abi::HvStatus::Eperm)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::mem::{align_of, size_of};

    use super::*;
    use crate::entry_area::ENTRY_AREA_VA;
    use crate::syscall::{RFLAGS_ALWAYS_1, RFLAGS_IF, RFLAGS_NT};

    const MAX_LOG: usize = 32;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        SaveGprs,
        ReadMsr(u32),
        Xsave { xcr0: u64, use_xsaveopt: bool },
        Xrstor { xcr0: u64 },
        WriteMsr(u32, u64),
        RestoreGprs,
    }

    struct StepLog {
        items: [Option<Step>; MAX_LOG],
        len: usize,
    }

    impl StepLog {
        const fn new() -> Self {
            Self {
                items: [None; MAX_LOG],
                len: 0,
            }
        }

        fn push(&mut self, step: Step) {
            assert!(self.len < MAX_LOG, "step log overflow");
            self.items[self.len] = Some(step);
            self.len += 1;
        }

        fn as_slice(&self) -> Vec<Step> {
            self.items[..self.len].iter().copied().flatten().collect()
        }
    }

    struct MockCpu {
        gprs: SavedGprs,
        fs_base: u64,
        gs_base: u64,
        kernel_gs_base: u64,
        xsave: XsaveArea,
    }

    impl MockCpu {
        fn new(gprs: SavedGprs, bases: SegmentBases, xsave: XsaveArea) -> Self {
            Self {
                gprs,
                fs_base: bases.fs_base,
                gs_base: bases.gs_base,
                kernel_gs_base: bases.kernel_gs_base,
                xsave,
            }
        }
    }

    struct MockGpr<'a> {
        gprs: &'a mut SavedGprs,
        log: &'a core::cell::RefCell<StepLog>,
    }
    impl GprBackend for MockGpr<'_> {
        fn save_gprs(&mut self, out: &mut SavedGprs) {
            self.log.borrow_mut().push(Step::SaveGprs);
            *out = *self.gprs;
        }

        fn restore_gprs(&mut self, gprs: &SavedGprs) {
            self.log.borrow_mut().push(Step::RestoreGprs);
            *self.gprs = *gprs;
        }
    }

    struct LoggingMsr<'a> {
        fs: &'a mut u64,
        gs: &'a mut u64,
        kgs: &'a mut u64,
        log: &'a core::cell::RefCell<StepLog>,
    }

    impl MsrBackend for LoggingMsr<'_> {
        fn read_msr(&self, msr: u32) -> u64 {
            self.log.borrow_mut().push(Step::ReadMsr(msr));
            match msr {
                IA32_FS_BASE_MSR => *self.fs,
                IA32_GS_BASE_MSR => *self.gs,
                IA32_KERNEL_GS_BASE_MSR => *self.kgs,
                other => panic!("unexpected rdmsr({other:#x})"),
            }
        }

        fn write_msr(&mut self, msr: u32, value: u64) {
            self.log.borrow_mut().push(Step::WriteMsr(msr, value));
            match msr {
                IA32_FS_BASE_MSR => *self.fs = value,
                IA32_GS_BASE_MSR => *self.gs = value,
                IA32_KERNEL_GS_BASE_MSR => *self.kgs = value,
                other => panic!("unexpected wrmsr({other:#x}, {value:#x})"),
            }
        }
    }

    struct MockXsave<'a> {
        area: &'a mut XsaveArea,
        log: &'a core::cell::RefCell<StepLog>,
    }
    impl XsaveBackend for MockXsave<'_> {
        fn save(
            &mut self,
            config: &XsaveConfig,
            area: &mut XsaveArea,
        ) -> Result<(), ContextSwitchError> {
            config.validate()?;
            self.log.borrow_mut().push(Step::Xsave {
                xcr0: config.xcr0_mask,
                use_xsaveopt: config.use_xsaveopt,
            });
            area.as_bytes_mut()[..config.area_size]
                .copy_from_slice(&self.area.as_bytes()[..config.area_size]);
            Ok(())
        }

        fn restore(
            &mut self,
            config: &XsaveConfig,
            area: &XsaveArea,
        ) -> Result<(), ContextSwitchError> {
            area.validate(config)?;
            self.log.borrow_mut().push(Step::Xrstor {
                xcr0: config.xcr0_mask,
            });
            self.area.as_bytes_mut().fill(0);
            self.area.as_bytes_mut()[..config.area_size]
                .copy_from_slice(&area.as_bytes()[..config.area_size]);
            Ok(())
        }
    }

    extern crate std;
    use std::vec::Vec;

    struct OwnedStacks {
        entry: [u8; ENTRY_AREA_STACK_SIZE],
        nmi: [u8; ENTRY_AREA_STACK_SIZE],
        db: [u8; ENTRY_AREA_STACK_SIZE],
        df: [u8; ENTRY_AREA_STACK_SIZE],
        mc: [u8; ENTRY_AREA_STACK_SIZE],
        vc_ve: [u8; ENTRY_AREA_STACK_SIZE],
    }

    impl OwnedStacks {
        fn filled(pattern: u8) -> Self {
            Self {
                entry: [pattern; ENTRY_AREA_STACK_SIZE],
                nmi: [pattern.wrapping_add(1); ENTRY_AREA_STACK_SIZE],
                db: [pattern.wrapping_add(2); ENTRY_AREA_STACK_SIZE],
                df: [pattern.wrapping_add(3); ENTRY_AREA_STACK_SIZE],
                mc: [pattern.wrapping_add(4); ENTRY_AREA_STACK_SIZE],
                vc_ve: [pattern.wrapping_add(5); ENTRY_AREA_STACK_SIZE],
            }
        }

        fn as_core_stacks(&mut self) -> CoreEntryStacks<'_> {
            CoreEntryStacks {
                entry_stack: &mut self.entry,
                ist_nmi: &mut self.nmi,
                ist_db: &mut self.db,
                ist_df: &mut self.df,
                ist_mc: &mut self.mc,
                ist_vc_ve: Some(&mut self.vc_ve),
            }
        }

        fn assert_all_zero(&self) {
            assert!(self.entry.iter().all(|&b| b == 0));
            assert!(self.nmi.iter().all(|&b| b == 0));
            assert!(self.db.iter().all(|&b| b == 0));
            assert!(self.df.iter().all(|&b| b == 0));
            assert!(self.mc.iter().all(|&b| b == 0));
            assert!(self.vc_ve.iter().all(|&b| b == 0));
        }

        fn assert_all_nonzero(&self) {
            assert!(self.entry.iter().all(|&b| b != 0));
            assert!(self.nmi.iter().all(|&b| b != 0));
            assert!(self.db.iter().all(|&b| b != 0));
            assert!(self.df.iter().all(|&b| b != 0));
            assert!(self.mc.iter().all(|&b| b != 0));
            assert!(self.vc_ve.iter().all(|&b| b != 0));
        }
    }

    fn sample_gprs(seed: u64) -> SavedGprs {
        SavedGprs {
            rax: seed.wrapping_add(1),
            rbx: seed.wrapping_add(2),
            rcx: seed.wrapping_add(3),
            rdx: seed.wrapping_add(4),
            rsi: seed.wrapping_add(5),
            rdi: seed.wrapping_add(6),
            rbp: seed.wrapping_add(7),
            r8: seed.wrapping_add(8),
            r9: seed.wrapping_add(9),
            r10: seed.wrapping_add(10),
            r11: seed.wrapping_add(11),
            r12: seed.wrapping_add(12),
            r13: seed.wrapping_add(13),
            r14: seed.wrapping_add(14),
            r15: seed.wrapping_add(15),
            rsp: 0x0000_0000_0080_0000 + seed,
            rip: 0x0000_0000_0040_0000 + seed,
            rflags: RFLAGS_IF | RFLAGS_ALWAYS_1,
        }
    }

    fn run_switch_with_cpu(
        cpu: &mut MockCpu,
        outgoing: &mut PartitionContext,
        incoming: &PartitionContext,
        cfg: &XsaveConfig,
        stacks: &mut OwnedStacks,
    ) -> (Result<(), ContextSwitchError>, Vec<Step>) {
        let log = core::cell::RefCell::new(StepLog::new());
        let mut core_stacks = stacks.as_core_stacks();
        let mut gpr_backend = MockGpr {
            gprs: &mut cpu.gprs,
            log: &log,
        };
        let mut msr_backend = LoggingMsr {
            fs: &mut cpu.fs_base,
            gs: &mut cpu.gs_base,
            kgs: &mut cpu.kernel_gs_base,
            log: &log,
        };
        let mut xsave_backend = MockXsave {
            area: &mut cpu.xsave,
            log: &log,
        };
        let mut backends = ContextSwitchBackends {
            gpr: &mut gpr_backend,
            msr: &mut msr_backend,
            xsave: &mut xsave_backend,
        };
        let res =
            switch_partition_context(outgoing, incoming, cfg, &mut core_stacks, &mut backends);
        let steps = log.borrow().as_slice();
        (res, steps)
    }

    #[test]
    fn saved_gprs_layout_and_user_regs_round_trip() {
        assert_eq!(size_of::<SavedGprs>(), 18 * 8);
        assert_eq!(align_of::<SavedGprs>(), 8);
        assert_eq!(GPR_OFF_RAX, 0);
        assert_eq!(GPR_OFF_RBP, 6 * 8);
        assert_eq!(GPR_OFF_R8, 7 * 8);
        assert_eq!(GPR_OFF_R15, 14 * 8);
        assert_eq!(GPR_OFF_RSP, 15 * 8);
        assert_eq!(GPR_OFF_RIP, 16 * 8);
        assert_eq!(GPR_OFF_RFLAGS, 17 * 8);

        let gprs = sample_gprs(0x1000);
        let user_regs = gprs.to_user_regs(0x1234_5000, 0x2345_6000);
        assert_eq!(user_regs.fs_base, 0x1234_5000);
        assert_eq!(user_regs.gs_base, 0x2345_6000);
        assert_eq!(user_regs.rsp, gprs.rsp);
        assert_eq!(user_regs.r8, gprs.r8);
        assert_eq!(SavedGprs::from_user_regs(&user_regs), gprs);
        assert_eq!(SavedGprs::from(&user_regs), gprs);
        assert_eq!(SavedGprs::from(user_regs), gprs);

        assert_eq!(gprs.validate_iretq_return(), Ok(()));
        assert_eq!(gprs.validate_sysret_return(), Ok(()));

        let mut bad_gprs = gprs;
        bad_gprs.rflags = RFLAGS_IF | RFLAGS_ALWAYS_1 | RFLAGS_NT;
        assert_eq!(bad_gprs.validate_iretq_return(), Err(HvStatus::Einval));
        assert_eq!(bad_gprs.validate_sysret_return(), Err(HvStatus::Einval));
    }

    #[test]
    fn segment_bases_save_restore_and_reject_non_canonical_or_kernel() {
        assert_eq!(IA32_FS_BASE_MSR, 0xC000_0100);
        assert_eq!(IA32_GS_BASE_MSR, 0xC000_0101);
        assert_eq!(IA32_KERNEL_GS_BASE_MSR, 0xC000_0102);

        let mut fs = 0x0000_0000_7000_1000;
        let mut gs = 0x0000_0000_7000_2000;
        let mut kgs = 0x0000_0000_7000_3000;
        let log = core::cell::RefCell::new(StepLog::new());
        let mut msr = LoggingMsr {
            fs: &mut fs,
            gs: &mut gs,
            kgs: &mut kgs,
            log: &log,
        };
        let saved = SegmentBases::save(&msr);
        assert_eq!(
            saved,
            SegmentBases {
                fs_base: 0x0000_0000_7000_1000,
                gs_base: 0x0000_0000_7000_2000,
                kernel_gs_base: 0x0000_0000_7000_3000,
            }
        );
        assert_eq!(
            log.borrow().as_slice(),
            [
                Step::ReadMsr(IA32_FS_BASE_MSR),
                Step::ReadMsr(IA32_GS_BASE_MSR),
                Step::ReadMsr(IA32_KERNEL_GS_BASE_MSR),
            ]
        );

        let next = SegmentBases {
            fs_base: 0x0000_7FFF_FFFF_F000,
            gs_base: 0x0000_0000_0001_0000,
            kernel_gs_base: 0,
        };
        assert_eq!(next.restore_user(&mut msr), Ok(()));
        assert_eq!(*msr.fs, next.fs_base);
        assert_eq!(*msr.gs, next.gs_base);
        assert_eq!(*msr.kgs, 0);

        // Non-canonical hole rejects without partial MSR writes.
        for bad_addr in [
            0x0000_8000_0000_0000,
            0x0001_0000_0000_0000,
            0xFFFF_7FFF_FFFF_FFFF,
        ] {
            let before = (*msr.fs, *msr.gs, *msr.kgs);
            let bad_fs = SegmentBases {
                fs_base: bad_addr,
                ..next
            };
            assert_eq!(
                bad_fs.restore(&mut msr),
                Err(ContextSwitchError::NonCanonicalFsBase(bad_addr))
            );
            assert_eq!((*msr.fs, *msr.gs, *msr.kgs), before);

            let bad_gs = SegmentBases {
                gs_base: bad_addr,
                ..next
            };
            assert_eq!(
                bad_gs.restore_user(&mut msr),
                Err(ContextSwitchError::NonCanonicalGsBase(bad_addr))
            );
            assert_eq!((*msr.fs, *msr.gs, *msr.kgs), before);

            let bad_kgs = SegmentBases {
                kernel_gs_base: bad_addr,
                ..next
            };
            assert_eq!(
                bad_kgs.restore(&mut msr),
                Err(ContextSwitchError::NonCanonicalKernelGsBase(bad_addr))
            );
            assert_eq!((*msr.fs, *msr.gs, *msr.kgs), before);
        }

        // Canonical upper-half kernel addresses are rejected by `restore_user`
        // (and accepted only by low-level `restore`).
        let upper = SegmentBases {
            fs_base: ENTRY_AREA_VA,
            gs_base: 0x0000_1000,
            kernel_gs_base: 0,
        };
        assert_eq!(
            upper.restore_user(&mut msr),
            Err(ContextSwitchError::NonUserFsBase(ENTRY_AREA_VA))
        );
        let upper_gs = SegmentBases {
            fs_base: 0,
            gs_base: ENTRY_AREA_VA,
            kernel_gs_base: 0,
        };
        assert_eq!(
            upper_gs.restore_user(&mut msr),
            Err(ContextSwitchError::NonUserGsBase(ENTRY_AREA_VA))
        );
        let upper_kgs = SegmentBases {
            fs_base: 0,
            gs_base: 0,
            kernel_gs_base: ENTRY_AREA_VA,
        };
        assert_eq!(
            upper_kgs.restore_user(&mut msr),
            Err(ContextSwitchError::NonUserKernelGsBase(ENTRY_AREA_VA))
        );
        assert_eq!(upper_kgs.restore(&mut msr), Ok(()));
    }

    #[test]
    fn xsave_alignment_init_state_and_config_validation() {
        assert_eq!(align_of::<XsaveArea>(), 64);
        assert_eq!(size_of::<XsaveArea>(), XSAVE_MAX_AREA_SIZE);

        let sse = XsaveConfig::sse_default();
        let avx = XsaveConfig::avx_default();
        assert_eq!(sse.validate(), Ok(()));
        assert_eq!(avx.validate(), Ok(()));

        let area = XsaveArea::new_init(&avx).expect("valid AVX init");
        assert!(area.is_aligned_64());
        assert_eq!(area.fcw(), DEFAULT_FCW);
        assert_eq!(area.mxcsr(), 0x1F80);
        assert_eq!(area.mxcsr_mask(), DEFAULT_MXCSR_MASK);
        assert_eq!(area.xstate_bv(), XCR0_X87 | XCR0_SSE);
        assert_eq!(area.xcomp_bv(), 0);
        assert!(area.header_reserved().iter().all(|&b| b == 0));
        assert_eq!(area.validate(&avx), Ok(()));
        assert_eq!(area.validate(&sse), Ok(()));

        // Reject missing X87/SSE, bit 63, partial AVX-512, undersized/oversized/unaligned sizes.
        assert_eq!(
            XsaveConfig::new(XCR0_X87, XSAVE_MIN_SIZE, 0, false),
            Err(ContextSwitchError::InvalidXcr0Mask(XCR0_X87))
        );
        assert_eq!(
            XsaveConfig::new(
                XCR0_X87 | XCR0_SSE | XCR0_RESERVED_BIT63,
                XSAVE_MIN_SIZE,
                0,
                false
            ),
            Err(ContextSwitchError::InvalidXcr0Mask(
                XCR0_X87 | XCR0_SSE | XCR0_RESERVED_BIT63
            ))
        );
        assert_eq!(
            XsaveConfig::new(
                XCR0_X87 | XCR0_SSE | XCR0_AVX | XCR0_OPMASK,
                XSAVE_AVX512_SIZE,
                0,
                false
            ),
            Err(ContextSwitchError::InvalidXcr0Mask(
                XCR0_X87 | XCR0_SSE | XCR0_AVX | XCR0_OPMASK
            ))
        );
        assert_eq!(
            XsaveConfig::new(XCR0_X87 | XCR0_SSE | XCR0_AVX, XSAVE_MIN_SIZE, 0, false),
            Err(ContextSwitchError::XsaveAreaTooSmall {
                required: XSAVE_AVX_SIZE,
                actual: XSAVE_MIN_SIZE,
            })
        );
        assert_eq!(
            XsaveConfig::new(XCR0_X87 | XCR0_SSE, XSAVE_MIN_SIZE + 8, 0, false),
            Err(ContextSwitchError::XsaveAreaInvalidSize {
                size: XSAVE_MIN_SIZE + 8,
                max_capacity: XSAVE_MAX_AREA_SIZE,
            })
        );
        assert_eq!(
            XsaveConfig::new(XCR0_X87 | XCR0_SSE, XSAVE_MAX_AREA_SIZE + 64, 0, false),
            Err(ContextSwitchError::XsaveAreaInvalidSize {
                size: XSAVE_MAX_AREA_SIZE + 64,
                max_capacity: XSAVE_MAX_AREA_SIZE,
            })
        );
        assert_eq!(
            XsaveConfig::new(XCR0_X87 | XCR0_SSE, XSAVE_MIN_SIZE, 0x00FF, false),
            Err(ContextSwitchError::InvalidMxcsrMask(0x00FF))
        );
        assert_eq!(normalize_mxcsr_mask(0), FALLBACK_MXCSR_MASK);

        // Unaligned subslice and undersized buffer rejection.
        let unaligned_slice = &area.as_bytes()[1..];
        assert!(matches!(
            sse.validate_buffer(unaligned_slice),
            Err(ContextSwitchError::XsaveAreaUnaligned { .. })
        ));
        assert_eq!(
            avx.validate_buffer(&area.as_bytes()[..XSAVE_MIN_SIZE]),
            Err(ContextSwitchError::XsaveAreaTooSmall {
                required: XSAVE_AVX_SIZE,
                actual: XSAVE_MIN_SIZE,
            })
        );
    }

    #[test]
    fn xsave_validation_rejects_malformed_headers_and_mxcsr() {
        let cfg = XsaveConfig::sse_default();

        let mut bad_bv = XsaveArea::new_init(&cfg).unwrap();
        bad_bv.set_xstate_bv(XCR0_X87 | XCR0_SSE | XCR0_AVX);
        assert_eq!(
            bad_bv.validate(&cfg),
            Err(ContextSwitchError::InvalidXstateBv {
                xstate_bv: XCR0_X87 | XCR0_SSE | XCR0_AVX,
                enabled_mask: cfg.xcr0_mask,
            })
        );

        let mut bad_xcomp = XsaveArea::new_init(&cfg).unwrap();
        bad_xcomp.set_xcomp_bv(1u64 << 63);
        assert_eq!(
            bad_xcomp.validate(&cfg),
            Err(ContextSwitchError::InvalidXcompBv {
                xcomp_bv: 1u64 << 63
            })
        );

        let mut bad_res = XsaveArea::new_init(&cfg).unwrap();
        bad_res.header_reserved_mut()[17] = 0x42;
        assert_eq!(
            bad_res.validate(&cfg),
            Err(ContextSwitchError::ReservedXsaveHeaderBytes)
        );

        let mut bad_mxcsr = XsaveArea::new_init(&cfg).unwrap();
        bad_mxcsr.set_mxcsr(DEFAULT_MXCSR | 0x0001_0000);
        assert_eq!(
            bad_mxcsr.validate(&cfg),
            Err(ContextSwitchError::InvalidMxcsr {
                mxcsr: DEFAULT_MXCSR | 0x0001_0000,
                mxcsr_mask: cfg.mxcsr_mask,
            })
        );
    }

    #[test]
    fn scrub_entry_and_ist_stacks_zeroes_every_byte_including_unaligned_edges() {
        let mut stacks = OwnedStacks::filled(0xA5);
        stacks.assert_all_nonzero();
        scrub_entry_and_ist_stacks(&mut stacks.as_core_stacks());
        stacks.assert_all_zero();

        // Unaligned leading/trailing byte ranges via scrub_slice_volatile.
        let mut odd = [0xEEu8; 37];
        scrub_slice_volatile(&mut odd[3..34]);
        assert!(odd[..3].iter().all(|&b| b == 0xEE));
        assert!(odd[3..34].iter().all(|&b| b == 0));
        assert!(odd[34..].iter().all(|&b| b == 0xEE));

        // Raw pointer scrub validation.
        assert_eq!(
            unsafe { scrub_raw_region(core::ptr::null_mut(), 16) },
            Err(ContextSwitchError::InvalidStackRange { addr: 0, len: 16 })
        );
        assert_eq!(
            unsafe { scrub_raw_region(core::ptr::null_mut(), 0) },
            Ok(())
        );
    }

    #[test]
    fn full_partition_context_round_trip_a_to_b_to_a_with_zero_leakage() {
        let cfg = XsaveConfig::avx_default();
        let mut xsave_a = XsaveArea::new_init(&cfg).unwrap();
        xsave_a.set_xstate_bv(XCR0_X87 | XCR0_SSE | XCR0_AVX);
        xsave_a.set_mxcsr(0x1F80 | 0x0002);
        // Distinct XMM + YMM bytes for partition A.
        xsave_a.as_bytes_mut()[160..176].fill(0xAA);
        xsave_a.as_bytes_mut()[576..608].fill(0xA1);

        let bases_a = SegmentBases {
            fs_base: 0x0000_0000_1000_1000,
            gs_base: 0x0000_0000_1000_2000,
            kernel_gs_base: 0x0000_0000_1000_3000,
        };
        let gprs_a = sample_gprs(0xAAAA);

        let mut part_a = PartitionContext::new_clean(&cfg).unwrap();
        let mut part_b = PartitionContext::new_user_entry(
            0x0000_0000_0050_0000,
            0x0000_0000_0090_0000,
            RFLAGS_IF | RFLAGS_ALWAYS_1,
            SegmentBases {
                fs_base: 0x0000_0000_2000_1000,
                gs_base: 0x0000_0000_2000_2000,
                kernel_gs_base: 0,
            },
            &cfg,
        )
        .unwrap();
        let initial_b = part_b;

        let mut cpu = MockCpu::new(gprs_a, bases_a, xsave_a);
        let mut stacks = OwnedStacks::filled(0x5A);

        // Switch A -> B: A saved, stacks scrubbed, B clean state loaded (no A leakage).
        let (res, steps) = run_switch_with_cpu(&mut cpu, &mut part_a, &part_b, &cfg, &mut stacks);
        assert_eq!(res, Ok(()));
        assert_eq!(
            steps,
            [
                Step::SaveGprs,
                Step::ReadMsr(IA32_FS_BASE_MSR),
                Step::ReadMsr(IA32_GS_BASE_MSR),
                Step::ReadMsr(IA32_KERNEL_GS_BASE_MSR),
                Step::Xsave {
                    xcr0: cfg.xcr0_mask,
                    use_xsaveopt: true,
                },
                Step::Xrstor {
                    xcr0: cfg.xcr0_mask,
                },
                Step::WriteMsr(IA32_FS_BASE_MSR, initial_b.segment_bases.fs_base),
                Step::WriteMsr(IA32_GS_BASE_MSR, initial_b.segment_bases.gs_base),
                Step::WriteMsr(IA32_KERNEL_GS_BASE_MSR, 0),
                Step::RestoreGprs,
            ]
        );
        stacks.assert_all_zero();
        assert_eq!(part_a.gprs, gprs_a);
        assert_eq!(part_a.segment_bases, bases_a);
        assert_eq!(part_a.xsave.as_bytes()[160..176], [0xAA; 16]);
        assert_eq!(part_a.xsave.as_bytes()[576..608], [0xA1; 32]);

        assert_eq!(cpu.gprs, initial_b.gprs);
        assert_eq!(cpu.fs_base, initial_b.segment_bases.fs_base);
        assert_eq!(cpu.gs_base, initial_b.segment_bases.gs_base);
        assert_eq!(cpu.kernel_gs_base, 0);
        assert_eq!(cpu.xsave.mxcsr(), DEFAULT_MXCSR);
        assert!(cpu.xsave.as_bytes()[160..176].iter().all(|&b| b == 0));
        assert!(cpu.xsave.as_bytes()[576..608].iter().all(|&b| b == 0));

        // Mutate B's CPU state and fill stacks with new tenant secrets.
        cpu.gprs = sample_gprs(0xBBBB);
        cpu.fs_base = 0x0000_0000_2000_9990;
        cpu.gs_base = 0x0000_0000_2000_AAA0;
        cpu.xsave.as_bytes_mut()[160..176].fill(0xBB);
        cpu.xsave.as_bytes_mut()[576..608].fill(0xB2);
        cpu.xsave.set_xstate_bv(XCR0_X87 | XCR0_SSE | XCR0_AVX);
        stacks = OwnedStacks::filled(0xC3);

        // Switch B -> A: B saved, stacks scrubbed, A restored identically.
        let (res, _) = run_switch_with_cpu(&mut cpu, &mut part_b, &part_a, &cfg, &mut stacks);
        assert_eq!(res, Ok(()));
        stacks.assert_all_zero();
        assert_eq!(cpu.gprs, gprs_a);
        assert_eq!(cpu.fs_base, bases_a.fs_base);
        assert_eq!(cpu.gs_base, bases_a.gs_base);
        assert_eq!(cpu.kernel_gs_base, bases_a.kernel_gs_base);
        assert_eq!(cpu.xsave.as_bytes()[160..176], [0xAA; 16]);
        assert_eq!(cpu.xsave.as_bytes()[576..608], [0xA1; 32]);
        assert_eq!(part_b.xsave.as_bytes()[160..176], [0xBB; 16]);
        assert_eq!(part_b.xsave.as_bytes()[576..608], [0xB2; 32]);
        assert_eq!(part_b.segment_bases.fs_base, 0x0000_0000_2000_9990);
    }

    #[test]
    fn failed_incoming_validation_still_scrubs_stacks_and_leaves_cpu_unclobbered() {
        let cfg = XsaveConfig::sse_default();
        let gprs_a = sample_gprs(0x111);
        let bases_a = SegmentBases {
            fs_base: 0x0000_1111_0000,
            gs_base: 0x0000_2222_0000,
            kernel_gs_base: 0,
        };
        let xsave_a = XsaveArea::new_init(&cfg).unwrap();
        let mut cpu = MockCpu::new(gprs_a, bases_a, xsave_a);
        let mut outgoing = PartitionContext::new_clean(&cfg).unwrap();

        let mut bad_incoming = PartitionContext::new_clean(&cfg).unwrap();
        bad_incoming.segment_bases.fs_base = 0x0000_8000_0000_0000;
        let mut stacks = OwnedStacks::filled(0x77);
        let (res, steps) =
            run_switch_with_cpu(&mut cpu, &mut outgoing, &bad_incoming, &cfg, &mut stacks);
        assert_eq!(
            res,
            Err(ContextSwitchError::NonCanonicalFsBase(
                0x0000_8000_0000_0000
            ))
        );
        assert_eq!(
            steps,
            [
                Step::SaveGprs,
                Step::ReadMsr(IA32_FS_BASE_MSR),
                Step::ReadMsr(IA32_GS_BASE_MSR),
                Step::ReadMsr(IA32_KERNEL_GS_BASE_MSR),
                Step::Xsave {
                    xcr0: cfg.xcr0_mask,
                    use_xsaveopt: false,
                },
            ]
        );
        stacks.assert_all_zero();
        assert_eq!(outgoing.gprs, gprs_a);
        assert_eq!(outgoing.segment_bases, bases_a);
        // Incoming was rejected before any restore step.
        assert_eq!(cpu.fs_base, bases_a.fs_base);
        assert_eq!(cpu.gprs, gprs_a);

        let mut bad_xsave = PartitionContext::new_clean(&cfg).unwrap();
        bad_xsave
            .xsave
            .set_xstate_bv(XCR0_X87 | XCR0_SSE | XCR0_AVX);
        let mut stacks = OwnedStacks::filled(0x88);
        let (res, steps) =
            run_switch_with_cpu(&mut cpu, &mut outgoing, &bad_xsave, &cfg, &mut stacks);
        assert_eq!(
            res,
            Err(ContextSwitchError::InvalidXstateBv {
                xstate_bv: XCR0_X87 | XCR0_SSE | XCR0_AVX,
                enabled_mask: cfg.xcr0_mask,
            })
        );
        assert_eq!(
            steps,
            [
                Step::SaveGprs,
                Step::ReadMsr(IA32_FS_BASE_MSR),
                Step::ReadMsr(IA32_GS_BASE_MSR),
                Step::ReadMsr(IA32_KERNEL_GS_BASE_MSR),
                Step::Xsave {
                    xcr0: cfg.xcr0_mask,
                    use_xsaveopt: false,
                },
            ]
        );
        stacks.assert_all_zero();
        assert_eq!(cpu.fs_base, bases_a.fs_base);
    }

    #[test]
    fn xsave_rejects_unsupported_mpx_pkru_and_amx_xcr0_bits() {
        let base = XCR0_X87 | XCR0_SSE | XCR0_AVX;
        let mpx_bndregs = 1u64 << 3;
        let mpx_bndcsr = 1u64 << 4;
        let pkru = 1u64 << 9;
        let amx_tilecfg = 1u64 << 17;
        let amx_tiledata = 1u64 << 18;
        for unsupported in [
            mpx_bndregs,
            mpx_bndcsr,
            mpx_bndregs | mpx_bndcsr,
            pkru,
            amx_tilecfg,
            amx_tiledata,
            amx_tilecfg | amx_tiledata,
        ] {
            let mask = base | unsupported;
            assert_eq!(
                XsaveConfig::new(mask, XSAVE_MAX_AREA_SIZE, 0, false),
                Err(ContextSwitchError::InvalidXcr0Mask(mask)),
                "unsupported XCR0 mask {mask:#x} must be rejected"
            );
        }
        assert_eq!(
            XsaveConfig::new(
                XCR0_SUPPORTED_MASK,
                XSAVE_AVX512_SIZE,
                DEFAULT_MXCSR_MASK,
                false
            )
            .map(|c| c.xcr0_mask),
            Ok(XCR0_SUPPORTED_MASK)
        );
    }

    #[test]
    fn new_user_entry_rejects_invalid_rip_rsp_and_rflags() {
        let cfg = XsaveConfig::sse_default();
        let bases = SegmentBases::zeroed();
        let valid_rip = 0x0000_0000_0040_0000;
        let valid_rsp = 0x0000_0000_0080_0000;
        let valid_rflags = RFLAGS_IF | RFLAGS_ALWAYS_1;

        assert!(PartitionContext::new_clean(&cfg).is_ok());
        assert!(
            PartitionContext::new_user_entry(valid_rip, valid_rsp, valid_rflags, bases, &cfg)
                .is_ok()
        );

        for bad_rip in [
            0x0000_8000_0000_0000,
            0xFFFF_7FFF_FFFF_FFFF,
            ENTRY_AREA_VA,
            u64::MAX,
        ] {
            assert_eq!(
                PartitionContext::new_user_entry(bad_rip, valid_rsp, valid_rflags, bases, &cfg),
                Err(ContextSwitchError::InvalidReturnFrame(HvStatus::Einval)),
                "bad rip={bad_rip:#x}"
            );
        }

        for bad_rsp in [
            0x0000_8000_0000_0000,
            0xFFFF_7FFF_FFFF_FFFF,
            ENTRY_AREA_VA,
            u64::MAX,
        ] {
            assert_eq!(
                PartitionContext::new_user_entry(valid_rip, bad_rsp, valid_rflags, bases, &cfg),
                Err(ContextSwitchError::InvalidReturnFrame(HvStatus::Einval)),
                "bad rsp={bad_rsp:#x}"
            );
        }

        for bad_rflags in [
            0,
            RFLAGS_ALWAYS_1,
            valid_rflags | RFLAGS_NT,
            valid_rflags | (3 << 12),
        ] {
            assert_eq!(
                PartitionContext::new_user_entry(valid_rip, valid_rsp, bad_rflags, bases, &cfg),
                Err(ContextSwitchError::InvalidReturnFrame(HvStatus::Einval)),
                "bad rflags={bad_rflags:#x}"
            );
        }
    }

    #[test]
    fn context_switch_error_maps_to_einval_and_formats() {
        let err = ContextSwitchError::ReservedXsaveHeaderBytes;
        assert_eq!(HvStatus::from(err), HvStatus::Einval);
        assert!(!std::format!("{err}").is_empty());
        assert_eq!(
            HvStatus::from(ContextSwitchError::InvalidReturnFrame(HvStatus::Einval)),
            HvStatus::Einval
        );
        assert!(!std::format!(
            "{}",
            ContextSwitchError::InvalidReturnFrame(HvStatus::Einval)
        )
        .is_empty());
        assert_eq!(ENTRY_AREA_CORE_STACK_OFFSETS[0], OFF_SYSCALL_STACK);
        assert_eq!(ENTRY_AREA_CORE_STACK_OFFSETS[1], OFF_IST_NMI_STACK);
        assert_eq!(ENTRY_AREA_CORE_STACK_OFFSETS[2], OFF_IST_DB_STACK);
        assert_eq!(ENTRY_AREA_CORE_STACK_OFFSETS[3], OFF_IST_DF_STACK);
        assert_eq!(ENTRY_AREA_CORE_STACK_OFFSETS[4], OFF_IST_MC_STACK);
        assert_eq!(ENTRY_AREA_CORE_STACK_OFFSETS[5], OFF_IST_VC_VE_STACK);
    }

    #[test]
    fn user_xsave_slot_table_isolates_shared_asid_fs_resets_and_reclaims_over_64() {
        // Two tasks sharing identical ASID and FS base receive distinct slots via unique ctx_id.
        let mut tbl = UserXsaveSlotTable::<64>::new();
        let (slot_a, init_a) = tbl.select_or_alloc(1, false).unwrap();
        let (slot_b, init_b) = tbl.select_or_alloc(2, false).unwrap();
        assert!(init_a && init_b);
        assert_ne!(slot_a, slot_b);

        // Simulated XMM buffers across alternating yields stay isolated.
        let mut xmm_storage = [[0u8; 16]; 64];
        xmm_storage[slot_a] = [0xAA; 16];
        xmm_storage[slot_b] = [0xBB; 16];
        let (slot_a2, init_a2) = tbl.select_or_alloc(1, false).unwrap();
        assert!(!init_a2 && slot_a2 == slot_a);
        assert_eq!(xmm_storage[slot_a2], [0xAA; 16]);
        let (slot_b2, init_b2) = tbl.select_or_alloc(2, false).unwrap();
        assert!(!init_b2 && slot_b2 == slot_b);
        assert_eq!(xmm_storage[slot_b2], [0xBB; 16]);

        // Exec reset re-initializes only the calling task's slot without disturbing siblings.
        let (slot_a_exec, init_a_exec) = tbl.select_or_alloc(1, true).unwrap();
        assert!(init_a_exec && slot_a_exec == slot_a);
        xmm_storage[slot_a_exec] = [0u8; 16];
        assert_eq!(xmm_storage[slot_b], [0xBB; 16]);

        // Release both live tasks, then run 200 sequential task lifetimes (> 64 slot capacity).
        assert!(tbl.release(1));
        assert!(tbl.release(2));
        for ctx_id in 3u64..=202 {
            let (slot, needs_init) = tbl.select_or_alloc(ctx_id, false).unwrap();
            assert!(needs_init);
            assert!(slot < 64);
            assert!(tbl.release(ctx_id));
        }
        assert_eq!(tbl.live_count(), 0);

        // Ordering A: parent resumes and mutates MXCSR (0x5f80 -> 0x3f80) BEFORE child runs.
        // Because apply_run_user_tags executes clone_pair = (parent << 32) | child FIRST,
        // child retains the fork-time 0x5f80 snapshot.
        let mut areas = [[0u8; 64]; 64];
        let mut f_tbl = UserXsaveSlotTable::<64>::new();
        let (p_idx, p_init) = f_tbl
            .apply_run_user_tags(10, false, 0, 0, |_, _| {})
            .unwrap();
        assert!(p_init);
        areas[p_idx][24..28].copy_from_slice(&0x5f80u32.to_le_bytes());
        let pair_a = (10u64 << 32) | 11u64;
        let (p_resume, p_resume_init) = f_tbl
            .apply_run_user_tags(10, false, 0, pair_a, |src, dst| {
                areas[dst] = areas[src];
            })
            .unwrap();
        assert!(!p_resume_init && p_resume == p_idx);
        areas[p_resume][24..28].copy_from_slice(&0x3f80u32.to_le_bytes());
        let (c_idx, c_init) = f_tbl
            .apply_run_user_tags(11, false, 0, 0, |_, _| {})
            .unwrap();
        assert!(!c_init);
        assert_eq!(
            u32::from_le_bytes(areas[c_idx][24..28].try_into().unwrap()),
            0x5f80
        );

        // Ordering B: parent exits BEFORE child runs, with R8=parent and R9=(parent<<32)|child.
        // Snapshot runs BEFORE R8 releases parent so child gets 0x3f80 (never clean 0x1f80),
        // and parent's slot is reclaimed afterward.
        let pair_b = (10u64 << 32) | 12u64;
        let (c2_idx, c2_init) = f_tbl
            .apply_run_user_tags(12, false, 10, pair_b, |src, dst| {
                areas[dst] = areas[src];
            })
            .unwrap();
        assert!(!c2_init);
        assert_eq!(f_tbl.slot_of(10), None);
        assert_eq!(
            u32::from_le_bytes(areas[c2_idx][24..28].try_into().unwrap()),
            0x3f80
        );
        areas[c2_idx][24..28].copy_from_slice(&0x7f80u32.to_le_bytes());
        assert_eq!(
            u32::from_le_bytes(areas[c_idx][24..28].try_into().unwrap()),
            0x5f80
        );

        // Exhaustion refuses to clobber live slots (returns None instead of round-robin evict).
        for ctx_id in 1000u64..1064 {
            assert!(tbl.select_or_alloc(ctx_id, false).is_some());
        }
        assert_eq!(tbl.live_count(), 64);
        assert!(tbl.select_or_alloc(2000, false).is_none());
    }

    #[test]
    fn xsave_sync_write_validates_untrusted_guest_buffers() {
        let sse_cfg = XsaveConfig::sse_default();
        let avx_cfg = XsaveConfig::avx_default();

        // 1. Valid SSE clean area passes on both SSE-only and AVX configs.
        let mut area = XsaveArea::new_clean();
        area.as_bytes_mut()[XSAVE_OFF_XSTATE_BV..XSAVE_OFF_XSTATE_BV + 8]
            .copy_from_slice(&(XCR0_X87 | XCR0_SSE).to_le_bytes());
        assert_eq!(area.validate(&sse_cfg), Ok(()));
        assert_eq!(area.validate(&avx_cfg), Ok(()));

        // 2. Valid AVX area passes on AVX config but fails on SSE-only config (unsupported xstate_bv).
        let mut avx_area = area;
        avx_area.as_bytes_mut()[XSAVE_OFF_XSTATE_BV..XSAVE_OFF_XSTATE_BV + 8]
            .copy_from_slice(&(XCR0_X87 | XCR0_SSE | XCR0_AVX).to_le_bytes());
        assert_eq!(avx_area.validate(&avx_cfg), Ok(()));
        assert!(matches!(
            avx_area.validate(&sse_cfg),
            Err(ContextSwitchError::InvalidXstateBv { .. })
        ));

        // 3. Nonzero xcomp_bv rejected fail-closed.
        let mut bad_xcomp = area;
        bad_xcomp.as_bytes_mut()[XSAVE_OFF_XCOMP_BV..XSAVE_OFF_XCOMP_BV + 8]
            .copy_from_slice(&1u64.to_le_bytes());
        assert!(matches!(
            bad_xcomp.validate(&avx_cfg),
            Err(ContextSwitchError::InvalidXcompBv { xcomp_bv: 1 })
        ));

        // 4. Nonzero reserved XSAVE header byte rejected fail-closed.
        let mut bad_hdr = area;
        bad_hdr.as_bytes_mut()[XSAVE_OFF_HEADER_RESERVED] = 0x01;
        assert_eq!(
            bad_hdr.validate(&avx_cfg),
            Err(ContextSwitchError::ReservedXsaveHeaderBytes)
        );

        // 5. Reserved MXCSR bit outside mxcsr_mask rejected fail-closed.
        let mut bad_mxcsr = area;
        let illegal_mxcsr = DEFAULT_MXCSR | 0x0001_0000;
        bad_mxcsr.as_bytes_mut()[FXSAVE_OFF_MXCSR..FXSAVE_OFF_MXCSR + 4]
            .copy_from_slice(&illegal_mxcsr.to_le_bytes());
        assert!(matches!(
            bad_mxcsr.validate(&avx_cfg),
            Err(ContextSwitchError::InvalidMxcsr { .. })
        ));
    }

    #[test]
    fn xsave_sync_rejects_p0_and_returns_clean_for_unallocated_slot() {
        // 1. Shared caller gate denies Partition 0 (Eperm) and allows agent partitions.
        assert_eq!(xsave_sync_caller_allowed(0), Err(hv_abi::HvStatus::Eperm));
        assert_eq!(xsave_sync_caller_allowed(1), Ok(()));

        // 2. Shared read_sync_bytes returns clean XsaveArea::new_clean() for unallocated ctx_id
        //    and copies the live slot for allocated ctx_id (never leaking slot 0 / PID 1).
        let mut tbl: UserXsaveSlotTable<64> = UserXsaveSlotTable::new();
        let mut slots = [XsaveArea::new_clean(); 64];
        let (slot0, _) = tbl.select_or_alloc(1, false).unwrap();
        assert_eq!(slot0, 0);
        // Dirty PID 1's slot 0 XMM0/MXCSR.
        slots[0].as_bytes_mut()[FXSAVE_OFF_MXCSR..FXSAVE_OFF_MXCSR + 4]
            .copy_from_slice(&0x1fa0u32.to_le_bytes());
        slots[0].as_bytes_mut()[160] = 0xAA;

        let mut got = [0u8; hv_abi::XSAVE_SYNC_BYTES];
        tbl.read_sync_bytes(2, &mut got, |idx, dst| {
            dst.copy_from_slice(&slots[idx].as_bytes()[..hv_abi::XSAVE_SYNC_BYTES]);
        });
        assert_eq!(got[160], 0);
        assert_eq!(
            u32::from_le_bytes(
                got[FXSAVE_OFF_MXCSR..FXSAVE_OFF_MXCSR + 4]
                    .try_into()
                    .unwrap()
            ),
            DEFAULT_MXCSR
        );

        tbl.read_sync_bytes(1, &mut got, |idx, dst| {
            dst.copy_from_slice(&slots[idx].as_bytes()[..hv_abi::XSAVE_SYNC_BYTES]);
        });
        assert_eq!(got[160], 0xAA);
        assert_eq!(
            u32::from_le_bytes(
                got[FXSAVE_OFF_MXCSR..FXSAVE_OFF_MXCSR + 4]
                    .try_into()
                    .unwrap()
            ),
            0x1fa0
        );
    }
}
