//! Exception routing, IDT verification, and `CR3`-switching IST handlers for
//! `#NMI`, `#DB`, `#DF`, `#MC`, and architectural vectors `0..=31`
//! (`HV07-exception-ist-handlers`, design §3.3).
//!
//! # Critical §3.3 Entry Sequence
//!
//! Every exception entry stub (including `#NMI` on `IST1`, `#DB` on `IST2`,
//! `#DF` on `IST3`, `#MC` on `IST4`, and `#VE`/`#VC` on `IST5`) executes out of
//! the supervisor-only `R-X` entry-area page at
//! [`ENTRY_AREA_TRAMPOLINE_VA`] + [`EXCEPTION_STUB_OFFSET`], so it remains
//! mapped across both `hv_cr3[c]` and every guest `CR3`:
//!
//! 1. Normalize the hardware frame with a synthetic `error_code = 0` for
//!    no-error-code vectors, push the vector number, and save all 15 GPRs.
//! 2. Immediately read and save the caller's active `CR3` onto the IST stack.
//!    The stub **never** infers whether to switch `CR3` from `CS & 3` because
//!    an `#NMI` or deferred `#DB` (CVE-2018-8897) can arrive in the `SYSCALL`
//!    prologue at `CPL0` while the guest's `CR3` is still loaded.
//! 3. Unconditionally load `hv_cr3[c]` from
//!    [`crate::entry_area::ENTRY_AREA_META_VA`] using sign-extended 32-bit
//!    absolute addressing (zero `SWAPGS`, zero `CPUID`, zero intercepted MSRs,
//!    zero MMIO before copying the frame).
//! 4. Capture `CR2` only for `#PF` (vector 14), select the private stack
//!    (never trusting guest `RSP`, nor interrupted `RSP` on `#DF`/`#MC`, while
//!    nesting safely below a live hypervisor stack frame), and copy the full
//!    [`ExceptionFrame`] (`80` bytes, 16-byte aligned) onto the private stack
//!    **before** calling any Rust code, logging, or raising anything.
//! 5. Invoke [`cvm_hv_exception_dispatch`] with
//!    `(vector, error_code, copied_frame_ptr, saved_cr3, from_user)`.
//! 6. Only if the router explicitly returns [`STUB_ACTION_RESUME`] (never for
//!    `#DF`, fatal `#MC`, or supervisor panics), copy back any updated `RIP`
//!    (for [`ExceptionAction::AdvanceRip`]), restore the caller's saved `CR3`,
//!    restore all 15 GPRs, drop `vector` and `error_code`, and execute `IRETQ`.
//!
//! Note on stub encoding: the 32 vector stubs and common handler are emitted as
//! a single contiguous position-independent `global_asm!` section (mirroring
//! [`crate::syscall`]) so `install_exception_stubs` can copy them directly
//! into the upper half of the 4 KiB entry-area trampoline page without modifying
//! `entry_area.rs` or `syscall.rs`.

use core::mem::offset_of;
use core::sync::atomic::{AtomicPtr, Ordering};

use hv_abi::{HvStatus, PAGE_SIZE, USER_VA_LIMIT};

use crate::entry_area::{
    Idt, IdtEntry, IstHandlers, ENTRY_AREA_TRAMPOLINE_VA, HV_CODE64_SELECTOR, IDT_ENTRIES,
    IDT_TYPE_INTERRUPT_GATE, IST_DB, IST_DF, IST_MC, IST_NMI, IST_VC_VE, VEC_DB, VEC_DF, VEC_MC,
    VEC_NMI, VEC_VC, VEC_VE,
};
use crate::page_table::is_canonical_va;

/// Number of architectural x86-64 exception vectors (`0..=31`).
pub const EXCEPTION_COUNT: usize = 32;

/// Architectural x86-64 error-code bitmap for exception vectors `0..=31`.
///
/// Bits set: `#DF` (8), `#TS` (10), `#NP` (11), `#SS` (12), `#GP` (13),
/// `#PF` (14), `#AC` (17), `#CP` (21), `#VC` (29), and `#SX` (30).
pub const EXCEPTION_ERROR_CODE_BITMAP: u32 = (1 << 8)
    | (1 << 10)
    | (1 << 11)
    | (1 << 12)
    | (1 << 13)
    | (1 << 14)
    | (1 << 17)
    | (1 << 21)
    | (1 << 29)
    | (1 << 30);

/// Mask selecting the physical PML4 frame address bits (`12..52`) from `CR3`,
/// ignoring PCID/flag bits (`0..11`) and the `NOFLUSH` bit (`63`).
pub const CR3_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Maximum depth below `TrampolineMeta::hv_stack_top` considered a live
/// hypervisor private stack frame for safe nested exception copying (`48 KiB`,
/// leaving headroom inside a 64 KiB private stack).
pub const HV_PRIVATE_STACK_NEST_LIMIT: u64 = 48 * 1024;

/// Byte offset inside the 4 KiB `ENTRY_AREA_TRAMPOLINE_VA` page where the
/// `HV07` exception/IST stubs are installed (leaving `[0..0x800)` for `HV06`'s
/// `SYSCALL`/`SYSRETQ` trampoline).
pub const EXCEPTION_STUB_OFFSET: usize = 0x800;

/// Fixed byte stride of each per-vector exception entry shim (`0..=31`).
pub const EXCEPTION_STUB_STRIDE: usize = 16;

/// Stub return code telling the assembly tail to restore `saved_cr3`, restore
/// GPRs, and return via `IRETQ`.
pub const STUB_ACTION_RESUME: u64 = 1;

/// Stub return code telling the assembly tail **never** to restore `saved_cr3`
/// or return, halting the core with interrupts disabled (`cli; hlt`).
pub const STUB_ACTION_FATAL_HALT: u64 = 0;

/// Architectural x86-64 exception vectors (`0..=31`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExceptionVector {
    /// `#DE` (vector 0): Divide Error.
    DivideError = 0,
    /// `#DB` (vector 1): Debug exception (`IST_DB = 2`).
    Debug = 1,
    /// `#NMI` (vector 2): Non-Maskable Interrupt (`IST_NMI = 1`).
    NonMaskableInterrupt = 2,
    /// `#BP` (vector 3): Breakpoint (`INT3`).
    Breakpoint = 3,
    /// `#OF` (vector 4): Overflow (`INTO`).
    Overflow = 4,
    /// `#BR` (vector 5): BOUND Range Exceeded.
    BoundRangeExceeded = 5,
    /// `#UD` (vector 6): Invalid Opcode.
    InvalidOpcode = 6,
    /// `#NM` (vector 7): Device Not Available (no math coprocessor).
    DeviceNotAvailable = 7,
    /// `#DF` (vector 8): Double Fault (pushes error code `0`, `IST_DF = 3`).
    DoubleFault = 8,
    /// Legacy Coprocessor Segment Overrun (vector 9).
    CoprocessorSegmentOverrun = 9,
    /// `#TS` (vector 10): Invalid TSS (pushes error code).
    InvalidTss = 10,
    /// `#NP` (vector 11): Segment Not Present (pushes error code).
    SegmentNotPresent = 11,
    /// `#SS` (vector 12): Stack-Segment Fault (pushes error code).
    StackSegmentFault = 12,
    /// `#GP` (vector 13): General Protection Fault (pushes error code).
    GeneralProtection = 13,
    /// `#PF` (vector 14): Page Fault (pushes error code, captures `CR2`).
    PageFault = 14,
    /// Reserved vector 15.
    Reserved15 = 15,
    /// `#MF` (vector 16): x87 Floating-Point Error.
    X87FloatingPoint = 16,
    /// `#AC` (vector 17): Alignment Check (pushes error code `0`).
    AlignmentCheck = 17,
    /// `#MC` (vector 18): Machine Check (`IST_MC = 4`).
    MachineCheck = 18,
    /// `#XM`/`#XF` (vector 19): SIMD Floating-Point Exception.
    SimdFloatingPoint = 19,
    /// `#VE` (vector 20): TDX Virtualization Exception (`IST_VC_VE = 5`).
    VirtualizationException = 20,
    /// `#CP` (vector 21): Control Protection Exception (pushes error code).
    ControlProtection = 21,
    /// Reserved vector 22.
    Reserved22 = 22,
    /// Reserved vector 23.
    Reserved23 = 23,
    /// Reserved vector 24.
    Reserved24 = 24,
    /// Reserved vector 25.
    Reserved25 = 25,
    /// Reserved vector 26.
    Reserved26 = 26,
    /// Reserved vector 27.
    Reserved27 = 27,
    /// `#HV` (vector 28): Hypervisor Injection Exception.
    HvInjectionException = 28,
    /// `#VC` (vector 29): SEV-SNP VMM Communication Exception (pushes error code, `IST_VC_VE = 5`).
    VmmCommunication = 29,
    /// `#SX` (vector 30): Security Exception (pushes error code).
    SecurityException = 30,
    /// Reserved vector 31.
    Reserved31 = 31,
}

/// Architectural classification of an x86-64 exception vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExceptionClass {
    /// Restartable exception with `RIP` pointing at the faulting instruction.
    Fault,
    /// Exception reported after the trapping instruction (`RIP` points past it).
    Trap,
    /// Unrecoverable abort (`#DF`, `#MC`); execution cannot resume safely.
    Abort,
    /// Asynchronous non-maskable interrupt (`#NMI`, `#HV`).
    Interrupt,
    /// Intel/AMD reserved vector.
    Reserved,
}

/// Execution privilege level of the interrupted context.
///
/// **Security invariant (§3.3):** This is inspected **only** by the Rust
/// routing policy after the assembly stub has already unconditionally saved the
/// caller's `CR3`, switched to `hv_cr3[c]`, and copied the exception frame onto
/// the private stack. The assembly stub never skips the `CR3` switch based on
/// `CS & 3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExceptionOrigin {
    /// Interrupted context was executing in `CPL3` guest code (`CS & 3 == 3`).
    User,
    /// Interrupted context was executing in `CPL0` (`cvm-hv` or `SYSCALL` prologue).
    Supervisor,
}

impl ExceptionOrigin {
    /// Derives origin from a hardware-pushed `CS` selector value.
    #[must_use]
    pub const fn from_cs(cs: u64) -> Self {
        if (cs & 3) == 3 {
            Self::User
        } else {
            Self::Supervisor
        }
    }

    /// Returns `true` when the interrupted context ran in `CPL3`.
    #[must_use]
    pub const fn is_user(self) -> bool {
        matches!(self, Self::User)
    }
}

impl ExceptionVector {
    /// Converts a raw vector number `0..=31` into an [`ExceptionVector`].
    #[must_use]
    pub const fn from_u8(vec: u8) -> Option<Self> {
        match vec {
            0 => Some(Self::DivideError),
            1 => Some(Self::Debug),
            2 => Some(Self::NonMaskableInterrupt),
            3 => Some(Self::Breakpoint),
            4 => Some(Self::Overflow),
            5 => Some(Self::BoundRangeExceeded),
            6 => Some(Self::InvalidOpcode),
            7 => Some(Self::DeviceNotAvailable),
            8 => Some(Self::DoubleFault),
            9 => Some(Self::CoprocessorSegmentOverrun),
            10 => Some(Self::InvalidTss),
            11 => Some(Self::SegmentNotPresent),
            12 => Some(Self::StackSegmentFault),
            13 => Some(Self::GeneralProtection),
            14 => Some(Self::PageFault),
            15 => Some(Self::Reserved15),
            16 => Some(Self::X87FloatingPoint),
            17 => Some(Self::AlignmentCheck),
            18 => Some(Self::MachineCheck),
            19 => Some(Self::SimdFloatingPoint),
            20 => Some(Self::VirtualizationException),
            21 => Some(Self::ControlProtection),
            22 => Some(Self::Reserved22),
            23 => Some(Self::Reserved23),
            24 => Some(Self::Reserved24),
            25 => Some(Self::Reserved25),
            26 => Some(Self::Reserved26),
            27 => Some(Self::Reserved27),
            28 => Some(Self::HvInjectionException),
            29 => Some(Self::VmmCommunication),
            30 => Some(Self::SecurityException),
            31 => Some(Self::Reserved31),
            _ => None,
        }
    }

    /// Returns the numeric vector index (`0..=31`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the architectural mnemonic (e.g. `"#PF"`, `"#DF"`, `"#NMI"`).
    #[must_use]
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::DivideError => "#DE",
            Self::Debug => "#DB",
            Self::NonMaskableInterrupt => "#NMI",
            Self::Breakpoint => "#BP",
            Self::Overflow => "#OF",
            Self::BoundRangeExceeded => "#BR",
            Self::InvalidOpcode => "#UD",
            Self::DeviceNotAvailable => "#NM",
            Self::DoubleFault => "#DF",
            Self::CoprocessorSegmentOverrun => "#CSO",
            Self::InvalidTss => "#TS",
            Self::SegmentNotPresent => "#NP",
            Self::StackSegmentFault => "#SS",
            Self::GeneralProtection => "#GP",
            Self::PageFault => "#PF",
            Self::Reserved15 => "RES15",
            Self::X87FloatingPoint => "#MF",
            Self::AlignmentCheck => "#AC",
            Self::MachineCheck => "#MC",
            Self::SimdFloatingPoint => "#XM",
            Self::VirtualizationException => "#VE",
            Self::ControlProtection => "#CP",
            Self::Reserved22 => "RES22",
            Self::Reserved23 => "RES23",
            Self::Reserved24 => "RES24",
            Self::Reserved25 => "RES25",
            Self::Reserved26 => "RES26",
            Self::Reserved27 => "RES27",
            Self::HvInjectionException => "#HV",
            Self::VmmCommunication => "#VC",
            Self::SecurityException => "#SX",
            Self::Reserved31 => "RES31",
        }
    }

    /// Returns `true` if the CPU pushes a hardware error code for this vector.
    #[must_use]
    pub const fn has_error_code(self) -> bool {
        (EXCEPTION_ERROR_CODE_BITMAP & (1u32 << (self as u8))) != 0
    }

    /// Returns the architectural [`ExceptionClass`] for this vector.
    #[must_use]
    pub const fn class(self) -> ExceptionClass {
        match self {
            Self::Debug | Self::Breakpoint | Self::Overflow => ExceptionClass::Trap,
            Self::NonMaskableInterrupt | Self::HvInjectionException => ExceptionClass::Interrupt,
            Self::DoubleFault | Self::MachineCheck => ExceptionClass::Abort,
            Self::Reserved15
            | Self::Reserved22
            | Self::Reserved23
            | Self::Reserved24
            | Self::Reserved25
            | Self::Reserved26
            | Self::Reserved27
            | Self::Reserved31 => ExceptionClass::Reserved,
            Self::DivideError
            | Self::BoundRangeExceeded
            | Self::InvalidOpcode
            | Self::DeviceNotAvailable
            | Self::CoprocessorSegmentOverrun
            | Self::InvalidTss
            | Self::SegmentNotPresent
            | Self::StackSegmentFault
            | Self::GeneralProtection
            | Self::PageFault
            | Self::X87FloatingPoint
            | Self::AlignmentCheck
            | Self::SimdFloatingPoint
            | Self::VirtualizationException
            | Self::ControlProtection
            | Self::VmmCommunication
            | Self::SecurityException => ExceptionClass::Fault,
        }
    }

    /// Returns the 1-based `HV04` TSS IST stack index for this vector, or `0`
    /// for non-IST vectors.
    #[must_use]
    pub const fn ist_index(self) -> u8 {
        match self {
            Self::NonMaskableInterrupt => IST_NMI,
            Self::Debug => IST_DB,
            Self::DoubleFault => IST_DF,
            Self::MachineCheck => IST_MC,
            Self::VirtualizationException | Self::VmmCommunication => IST_VC_VE,
            _ => 0,
        }
    }

    /// Returns `true` for unrecoverable aborts (`#DF`, `#MC`).
    #[must_use]
    pub const fn is_fatal_abort(self) -> bool {
        matches!(self, Self::DoubleFault | Self::MachineCheck)
    }

    /// Returns `true` if `CR2` carries the faulting linear address (`#PF`).
    #[must_use]
    pub const fn captures_cr2(self) -> bool {
        matches!(self, Self::PageFault)
    }
}

/// Normalized 48-byte hardware exception frame on an x86-64 stack (with a
/// synthetic `error_code = 0` pushed by stubs for no-error-code vectors).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HardwareExceptionFrame {
    /// Hardware-pushed error code (or synthetic `0` for no-error-code vectors).
    pub error_code: u64,
    /// Interrupted instruction pointer (`RIP`).
    pub rip: u64,
    /// Interrupted code segment selector (`CS`).
    pub cs: u64,
    /// Interrupted processor flags (`RFLAGS`).
    pub rflags: u64,
    /// Interrupted stack pointer (`RSP`).
    pub rsp: u64,
    /// Interrupted stack segment selector (`SS`).
    pub ss: u64,
}

/// Private-stack exception frame copied strictly **before** any Rust routing,
/// logging, allocation, or potentially faulting operation (§3.3).
///
/// Exact size is `80` bytes (a multiple of `16` bytes so the private stack stays
/// System V ABI 16-byte aligned before calling [`cvm_hv_exception_dispatch`]).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExceptionFrame {
    /// Exception vector (`0..=31`).
    pub vector: u64,
    /// Hardware error code (`0` for no-error-code vectors).
    pub error_code: u64,
    /// Interrupted instruction pointer (`RIP`).
    pub rip: u64,
    /// Interrupted code segment selector (`CS`).
    pub cs: u64,
    /// Interrupted processor flags (`RFLAGS`).
    pub rflags: u64,
    /// Interrupted stack pointer (`RSP`).
    pub rsp: u64,
    /// Interrupted stack segment selector (`SS`).
    pub ss: u64,
    /// Captured `CR2` faulting linear address for `#PF` (`0` otherwise).
    pub cr2: u64,
    /// Caller's `CR3` captured unconditionally before switching to `hv_cr3[c]`.
    pub saved_cr3: u64,
    /// `1` if `CS & 3 == 3` (`CPL3` origin), `0` otherwise (`CPL0`).
    pub from_user: u64,
}

/// Offset of [`ExceptionFrame::rip`] used by the bare-metal assembly tail when
/// applying [`ExceptionAction::AdvanceRip`].
pub const FRAME_OFF_RIP: usize = offset_of!(ExceptionFrame, rip);

/// Routing decision produced by [`route_exception`] for a copied [`ExceptionFrame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExceptionAction {
    /// Deliver the fault/trap to the owning guest partition (never used for
    /// supervisor-origin faults, `#DF`, or `#MC`).
    DeliverToPartition {
        /// Faulting exception vector.
        vector: ExceptionVector,
        /// Hardware error code (`0` when architectural error code is absent).
        error_code: u64,
        /// Faulting linear address (`CR2` for `#PF`, `0` otherwise).
        fault_addr: u64,
    },
    /// Advance the interrupted `RIP` to `next_rip` and resume via `IRETQ` after
    /// restoring `saved_cr3` (validated by [`validate_advance_rip`]).
    AdvanceRip {
        /// Validated target instruction pointer.
        next_rip: u64,
    },
    /// Unrecoverable hypervisor panic (`#DF`, fatal `#MC`, reserved vectors, or
    /// unexpected supervisor fault). Never restores caller `CR3` and never leaks
    /// supervisor state to a guest.
    FatalHvPanic {
        /// Exception vector causing the fatal panic.
        vector: ExceptionVector,
        /// Associated error code.
        error_code: u64,
    },
    /// Disable interrupts and halt the physical core indefinitely (`cli; hlt`).
    Halt,
}

/// Pure, host-testable policy router mapping `(vector, error_code, cr2, origin)`
/// to an [`ExceptionAction`].
///
/// Policy invariants:
/// - `#DF` (8) and `#MC` (18) are always [`ExceptionAction::FatalHvPanic`],
///   regardless of `origin`.
/// - Reserved vectors (`15`, `22..=27`, `31`), `#NMI` (2), `#HV` (28), `#VE`
///   (20), and `#VC` (29) default to [`ExceptionAction::FatalHvPanic`] until
///   `HV11`/`HV20`/`HV22` install platform hooks.
/// - Any unexpected `CPL0` (`ExceptionOrigin::Supervisor`) exception is routed
///   to [`ExceptionAction::FatalHvPanic`] so supervisor state never leaks to a
///   guest.
/// - User-mode (`ExceptionOrigin::User`) architectural faults/traps (`#DE`,
///   `#DB`, `#BP`, `#OF`, `#BR`, `#UD`, `#NM`, `#CSO`, `#TS`, `#NP`, `#SS`,
///   `#GP`, `#PF` with `CR2`, `#MF`, `#AC`, `#XM`, `#CP`, `#SX`) route to
///   [`ExceptionAction::DeliverToPartition`].
#[must_use]
pub const fn route_exception_with_origin(
    vector: ExceptionVector,
    error_code: u64,
    cr2: u64,
    origin: ExceptionOrigin,
) -> ExceptionAction {
    if vector.is_fatal_abort() {
        return ExceptionAction::FatalHvPanic { vector, error_code };
    }

    match vector {
        ExceptionVector::NonMaskableInterrupt
        | ExceptionVector::VirtualizationException
        | ExceptionVector::HvInjectionException
        | ExceptionVector::VmmCommunication
        | ExceptionVector::Reserved15
        | ExceptionVector::Reserved22
        | ExceptionVector::Reserved23
        | ExceptionVector::Reserved24
        | ExceptionVector::Reserved25
        | ExceptionVector::Reserved26
        | ExceptionVector::Reserved27
        | ExceptionVector::Reserved31 => {
            return ExceptionAction::FatalHvPanic { vector, error_code };
        }
        _ => {}
    }

    match origin {
        ExceptionOrigin::Supervisor => ExceptionAction::FatalHvPanic { vector, error_code },
        ExceptionOrigin::User => {
            let fault_addr = if vector.captures_cr2() { cr2 } else { 0 };
            ExceptionAction::DeliverToPartition {
                vector,
                error_code,
                fault_addr,
            }
        }
    }
}

/// Routes a copied [`ExceptionFrame`] using [`route_exception_with_origin`].
///
/// As defense in depth, if `frame.from_user` disagrees with
/// `ExceptionOrigin::from_cs(frame.cs)`, the frame is treated as
/// [`ExceptionOrigin::Supervisor`] (forcing [`ExceptionAction::FatalHvPanic`]).
#[must_use]
pub const fn route_exception(frame: &ExceptionFrame) -> ExceptionAction {
    let Some(vector) = ExceptionVector::from_u8(frame.vector as u8) else {
        return ExceptionAction::FatalHvPanic {
            vector: ExceptionVector::Reserved31,
            error_code: frame.error_code,
        };
    };
    if frame.vector >= EXCEPTION_COUNT as u64 {
        return ExceptionAction::FatalHvPanic {
            vector: ExceptionVector::Reserved31,
            error_code: frame.error_code,
        };
    }

    let cs_origin = ExceptionOrigin::from_cs(frame.cs);
    let flag_user = frame.from_user == 1;
    let origin = if cs_origin.is_user() && flag_user {
        ExceptionOrigin::User
    } else {
        ExceptionOrigin::Supervisor
    };

    route_exception_with_origin(vector, frame.error_code, frame.cr2, origin)
}

/// Validates a target `RIP` for [`ExceptionAction::AdvanceRip`] per §3.3 safe
/// return rules (`canonical`, and strictly below [`USER_VA_LIMIT`] for `CPL3`).
pub const fn validate_advance_rip(origin: ExceptionOrigin, next_rip: u64) -> Result<(), HvStatus> {
    if !is_canonical_va(next_rip) {
        return Err(HvStatus::Einval);
    }
    if origin.is_user() && next_rip >= USER_VA_LIMIT {
        return Err(HvStatus::Einval);
    }
    Ok(())
}

/// Pure model mirroring the assembly stub's private-stack selection rule.
///
/// - When `saved_cr3` differs from `hv_cr3` (comparing only physical PML4 base
///   bits via [`CR3_ADDR_MASK`]), always select `hv_stack_top`. This covers
///   both `CPL3` entry and entry during the `SYSCALL` prologue before `CR3`
///   loads `hv_cr3[c]`.
/// - When already on `hv_cr3`, `#DF` (8) and `#MC` (18) never trust either
///   `current_rsp` or `interrupted_rsp` and always select `hv_stack_top`.
/// - Otherwise, if `current_rsp` lies within
///   `(hv_stack_top - HV_PRIVATE_STACK_NEST_LIMIT, hv_stack_top)`, nest below
///   `current_rsp` so a non-IST CPL0 exception never overwrites its own live
///   saved-register / hardware frame `[current_rsp .. interrupted_rsp)`.
/// - Otherwise, for IST vectors (`#DB`, `#NMI`, `#VE`, `#VC`) that switched
///   onto a separate IST stack while `cvm-hv` ran on `hv_stack_top`, if
///   `interrupted_rsp` lies within
///   `(hv_stack_top - HV_PRIVATE_STACK_NEST_LIMIT, hv_stack_top)`, nest below
///   `interrupted_rsp` to preserve the live hypervisor call frame.
/// - The returned pointer is always aligned down to 16 bytes and reserves
///   `size_of::<ExceptionFrame>()` (`80`) bytes.
#[must_use]
pub const fn select_private_frame_slot(
    vector: u64,
    saved_cr3: u64,
    hv_cr3: u64,
    hv_stack_top: u64,
    current_rsp: u64,
    interrupted_rsp: u64,
) -> u64 {
    let mut base = hv_stack_top;
    if (saved_cr3 & CR3_ADDR_MASK) == (hv_cr3 & CR3_ADDR_MASK)
        && vector != (VEC_DF as u64)
        && vector != (VEC_MC as u64)
    {
        if current_rsp < hv_stack_top && (hv_stack_top - current_rsp) <= HV_PRIVATE_STACK_NEST_LIMIT
        {
            base = current_rsp;
        } else if (vector == (VEC_DB as u64)
            || vector == (VEC_NMI as u64)
            || vector == (VEC_VE as u64)
            || vector == (VEC_VC as u64))
            && interrupted_rsp < hv_stack_top
            && (hv_stack_top - interrupted_rsp) <= HV_PRIVATE_STACK_NEST_LIMIT
        {
            base = interrupted_rsp;
        }
    }
    (base & !0xFu64).wrapping_sub(core::mem::size_of::<ExceptionFrame>() as u64)
}

/// Complete table of entry-point virtual addresses for exception vectors `0..=31`.
///
/// Exposed so `HV05` (AP cores) and `HV11` (scheduler/trap bring-up) can build
/// identical per-core IDTs cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExceptionIdtHandlers {
    /// Entry-point VAs indexed by architectural exception vector `0..=31`.
    pub handlers: [u64; EXCEPTION_COUNT],
}

impl ExceptionIdtHandlers {
    /// Returns the handler table computed for the fixed entry-area placement
    /// `[ENTRY_AREA_TRAMPOLINE_VA + EXCEPTION_STUB_OFFSET ..]`.
    #[must_use]
    pub const fn for_entry_area() -> Self {
        let mut handlers = [0u64; EXCEPTION_COUNT];
        let mut i = 0;
        while i < EXCEPTION_COUNT {
            handlers[i] = ENTRY_AREA_TRAMPOLINE_VA
                + (EXCEPTION_STUB_OFFSET as u64)
                + ((i * EXCEPTION_STUB_STRIDE) as u64);
            i += 1;
        }
        Self { handlers }
    }

    /// Returns the handler VA for `vector`.
    #[must_use]
    pub const fn for_vector(&self, vector: ExceptionVector) -> u64 {
        self.handlers[vector as usize]
    }

    /// Returns the `#DB` (vector 1) handler VA.
    #[must_use]
    pub const fn db(&self) -> u64 {
        self.handlers[VEC_DB]
    }

    /// Returns the `#NMI` (vector 2) handler VA.
    #[must_use]
    pub const fn nmi(&self) -> u64 {
        self.handlers[VEC_NMI]
    }

    /// Returns the `#DF` (vector 8) handler VA.
    #[must_use]
    pub const fn df(&self) -> u64 {
        self.handlers[VEC_DF]
    }

    /// Returns the `#MC` (vector 18) handler VA.
    #[must_use]
    pub const fn mc(&self) -> u64 {
        self.handlers[VEC_MC]
    }

    /// Returns the `#VE` (vector 20) handler VA.
    #[must_use]
    pub const fn ve(&self) -> u64 {
        self.handlers[VEC_VE]
    }

    /// Returns the `#VC` (vector 29) handler VA.
    #[must_use]
    pub const fn vc(&self) -> u64 {
        self.handlers[VEC_VC]
    }

    /// Converts the IST-backed subset into `HV04`'s [`IstHandlers`] struct.
    #[must_use]
    pub const fn to_ist_handlers(&self, default_handler: u64) -> IstHandlers {
        IstHandlers {
            default_handler,
            db: self.db(),
            nmi: self.nmi(),
            df: self.df(),
            mc: self.mc(),
            ve: self.ve(),
            vc: self.vc(),
        }
    }
}

/// Builds a full 256-entry core [`Idt`] with `DPL=0` 64-bit interrupt gates for
/// all exception vectors `0..=31` (assigning exact `IST1..=IST5` indices for
/// `#NMI`, `#DB`, `#DF`, `#MC`, `#VE`, and `#VC`).
///
/// Vectors `32..=255` use `default_irq_handler` when non-zero, else remain
/// [`IdtEntry::MISSING`].
#[must_use]
pub const fn build_core_idt(handlers: &ExceptionIdtHandlers, default_irq_handler: u64) -> Idt {
    let mut entries = [IdtEntry::MISSING; IDT_ENTRIES];
    if default_irq_handler != 0 {
        let irq_gate = IdtEntry::interrupt_gate(default_irq_handler, 0);
        let mut i = EXCEPTION_COUNT;
        while i < IDT_ENTRIES {
            entries[i] = irq_gate;
            i += 1;
        }
    }

    let mut v = 0;
    while v < EXCEPTION_COUNT {
        let addr = handlers.handlers[v];
        if addr != 0 {
            let ist = match ExceptionVector::from_u8(v as u8) {
                Some(ev) => ev.ist_index(),
                None => 0,
            };
            entries[v] = IdtEntry::interrupt_gate(addr, ist);
        }
        v += 1;
    }

    Idt { entries }
}

/// Error returned by [`verify_exception_idt`] or [`verify_entry_area_exception_idt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExceptionIdtError {
    /// Gate is missing or its `Present` bit (bit 7 of `type_attr`) is clear.
    NotPresent { vector: u8 },
    /// Gate selector does not match [`HV_CODE64_SELECTOR`] (`0x08`).
    WrongSelector { vector: u8, actual: u16 },
    /// Gate `type_attr` is not a ring-0 64-bit interrupt gate (`0x8E`:
    /// `P=1`, `DPL=0`, `S=0`, `Type=0xE`).
    WrongTypeAttr { vector: u8, actual: u8 },
    /// Gate IST index does not match the vector's required `HV04` TSS IST slot.
    WrongIst {
        vector: u8,
        expected: u8,
        actual: u8,
    },
    /// Gate reserved field is non-zero.
    NonZeroReserved { vector: u8, actual: u32 },
    /// Gate handler offset is zero or non-canonical.
    InvalidOffset { vector: u8, offset: u64 },
    /// Gate handler offset falls outside the supervisor-only
    /// `[ENTRY_AREA_TRAMPOLINE_VA, ENTRY_AREA_TRAMPOLINE_VA + PAGE_SIZE)` page.
    OffsetOutsideEntryArea { vector: u8, offset: u64 },
}

/// Validates all 32 architectural exception gates (`0..=31`) in `idt`:
/// - `Present = 1`, `DPL = 0` (so `INT n` from `CPL3` raises `#GP`), `S = 0`,
///   `Type = 0xE` (64-bit interrupt gate, clearing `IF` on entry)
/// - `selector == HV_CODE64_SELECTOR` (`0x08`)
/// - exact IST slot assignment (`#NMI = 1`, `#DB = 2`, `#DF = 3`, `#MC = 4`,
///   `#VE = 5`, `#VC = 5`, all others `= 0`)
/// - zero reserved field and non-zero canonical handler address.
pub const fn verify_exception_idt(idt: &Idt) -> Result<(), ExceptionIdtError> {
    let mut v = 0;
    while v < EXCEPTION_COUNT {
        let entry = idt.entries[v];
        let vec = v as u8;
        if (entry.type_attr & 0x80) == 0 {
            return Err(ExceptionIdtError::NotPresent { vector: vec });
        }
        if entry.type_attr != IDT_TYPE_INTERRUPT_GATE {
            return Err(ExceptionIdtError::WrongTypeAttr {
                vector: vec,
                actual: entry.type_attr,
            });
        }
        if entry.selector != HV_CODE64_SELECTOR {
            return Err(ExceptionIdtError::WrongSelector {
                vector: vec,
                actual: entry.selector,
            });
        }
        let expected_ist = match ExceptionVector::from_u8(vec) {
            Some(ev) => ev.ist_index(),
            None => 0,
        };
        if entry.ist != expected_ist {
            return Err(ExceptionIdtError::WrongIst {
                vector: vec,
                expected: expected_ist,
                actual: entry.ist,
            });
        }
        if entry.reserved != 0 {
            return Err(ExceptionIdtError::NonZeroReserved {
                vector: vec,
                actual: entry.reserved,
            });
        }
        let offset = entry.offset();
        if offset == 0 || !is_canonical_va(offset) {
            return Err(ExceptionIdtError::InvalidOffset {
                vector: vec,
                offset,
            });
        }
        v += 1;
    }
    Ok(())
}

/// Runs [`verify_exception_idt`] and additionally enforces that every vector
/// `0..=31` points inside the supervisor-only `R-X` entry-area trampoline page
/// (`[ENTRY_AREA_TRAMPOLINE_VA, ENTRY_AREA_TRAMPOLINE_VA + PAGE_SIZE)`).
pub const fn verify_entry_area_exception_idt(idt: &Idt) -> Result<(), ExceptionIdtError> {
    if let Err(err) = verify_exception_idt(idt) {
        return Err(err);
    }
    let start = ENTRY_AREA_TRAMPOLINE_VA;
    let end = ENTRY_AREA_TRAMPOLINE_VA + PAGE_SIZE;
    let mut v = 0;
    while v < EXCEPTION_COUNT {
        let offset = idt.entries[v].offset();
        if offset < start || offset >= end {
            return Err(ExceptionIdtError::OffsetOutsideEntryArea {
                vector: v as u8,
                offset,
            });
        }
        v += 1;
    }
    Ok(())
}

/// Optional runtime hook installed by `HV10`/`HV11`/`HV14`/`HV20`/`HV22` to
/// handle routed exceptions (e.g., delivering a user `#PF` back to the kernel
/// ASID, servicing `#NMI`/`#VC`/`#VE`, or emulating an instruction).
///
/// Returning `Some(action)` overrides the default [`route_exception`] decision;
/// returning `None` falls through to [`route_exception`].
pub type ExceptionHook = fn(&ExceptionFrame) -> Option<ExceptionAction>;

/// All 15 general-purpose registers saved on the IST/entry stack by `HV07`'s
/// exception prologue, copied onto the private hypervisor stack strictly
/// before calling Rust (`120` bytes, matching exact push order).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SavedExceptionGprs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
}

/// Optional runtime hook receiving both the copied [`ExceptionFrame`] and all
/// 15 live interrupted GPRs ([`SavedExceptionGprs`]).
///
/// Returning `Some(action)` overrides the default hook/router decision;
/// returning `None` falls through to [`resolve_exception`].
pub type ExceptionGprsHook = fn(&ExceptionFrame, &SavedExceptionGprs) -> Option<ExceptionAction>;

/// Optional runtime hook installed by `HV20` specifically for `#VC` (vector 29),
/// receiving mutable access to both the copied [`ExceptionFrame`] and all 15
/// saved GPRs so register-returning exits (`CPUID`, `IOIO IN`, `RDMSR`) can
/// update the private-stack copy before `IRETQ`.
///
/// Returning `Some(action)` overrides default routing; returning `None` falls
/// through to [`resolve_exception_with_gprs`].
pub type VcExceptionHook =
    fn(&mut ExceptionFrame, &mut SavedExceptionGprs) -> Option<ExceptionAction>;

static EXCEPTION_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static EXCEPTION_GPRS_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static VC_EXCEPTION_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Registers a runtime [`ExceptionHook`] invoked after the frame is copied onto
/// the private stack on `hv_cr3[c]`.
pub fn register_exception_hook(hook: ExceptionHook) {
    EXCEPTION_HOOK.store(hook as *const () as *mut (), Ordering::Release);
}

/// Clears any registered [`ExceptionHook`], reverting to [`route_exception`].
pub fn clear_exception_hook() {
    EXCEPTION_HOOK.store(core::ptr::null_mut(), Ordering::Release);
}

/// Atomically installs `hook` as the [`ExceptionGprsHook`], returning the
/// previously installed hook (if any) so callers can preserve/chain it rather
/// than clobbering global state.
pub fn swap_exception_gprs_hook(hook: Option<ExceptionGprsHook>) -> Option<ExceptionGprsHook> {
    let new_ptr = match hook {
        Some(f) => f as *const () as *mut (),
        None => core::ptr::null_mut(),
    };
    let prev = EXCEPTION_GPRS_HOOK.swap(new_ptr, Ordering::AcqRel);
    if prev.is_null() {
        None
    } else {
        // Safety: EXCEPTION_GPRS_HOOK stores only ExceptionGprsHook fn pointers.
        Some(unsafe { core::mem::transmute::<*mut (), ExceptionGprsHook>(prev) })
    }
}

/// Atomically installs `hook` as the [`VcExceptionHook`] invoked exclusively
/// for `#VC` (vector `29`), returning the previously installed hook (if any).
pub fn swap_vc_exception_hook(hook: Option<VcExceptionHook>) -> Option<VcExceptionHook> {
    let new_ptr = match hook {
        Some(f) => f as *const () as *mut (),
        None => core::ptr::null_mut(),
    };
    let prev = VC_EXCEPTION_HOOK.swap(new_ptr, Ordering::AcqRel);
    if prev.is_null() {
        None
    } else {
        // Safety: VC_EXCEPTION_HOOK stores only VcExceptionHook fn pointers.
        Some(unsafe { core::mem::transmute::<*mut (), VcExceptionHook>(prev) })
    }
}

/// Evaluates the registered [`ExceptionGprsHook`] (if any and `gprs` is
/// supplied), falling back to [`resolve_exception`].
#[must_use]
pub fn resolve_exception_with_gprs(
    frame: &ExceptionFrame,
    gprs: Option<&SavedExceptionGprs>,
) -> ExceptionAction {
    if let Some(gprs) = gprs {
        let ptr = EXCEPTION_GPRS_HOOK.load(Ordering::Acquire);
        if !ptr.is_null() {
            // Safety: EXCEPTION_GPRS_HOOK stores only ExceptionGprsHook fn pointers.
            let hook: ExceptionGprsHook = unsafe { core::mem::transmute(ptr) };
            if let Some(action) = hook(frame, gprs) {
                return action;
            }
        }
    }
    resolve_exception(frame)
}

/// Evaluates the registered [`ExceptionHook`] (if any), falling back to
/// [`route_exception`].
#[must_use]
pub fn resolve_exception(frame: &ExceptionFrame) -> ExceptionAction {
    let ptr = EXCEPTION_HOOK.load(Ordering::Acquire);
    if !ptr.is_null() {
        // Safety: EXCEPTION_HOOK is only ever populated via
        // `register_exception_hook`, which accepts an `ExceptionHook` fn pointer.
        let hook: ExceptionHook = unsafe { core::mem::transmute(ptr) };
        if let Some(action) = hook(frame) {
            return action;
        }
    }
    route_exception(frame)
}

/// C-ABI exception dispatch bridge receiving the private-stack copy of all 15
/// interrupted GPRs alongside the copied [`ExceptionFrame`].
///
/// For `#VC` (vector `29`), invokes any registered [`VcExceptionHook`] first
/// with mutable access to the private-stack frame and GPR copies. Otherwise
/// invokes any registered [`ExceptionGprsHook`], then falls through to
/// [`resolve_exception`] (leaving existing [`ExceptionHook`] behavior intact).
///
/// # Safety
///
/// `copied_frame_ptr` must be a valid, aligned, exclusively owned pointer to an
/// initialized [`ExceptionFrame`] on the current core's private stack. If
/// non-null, `saved_gprs_ptr` must be an aligned, exclusively owned pointer to
/// an initialized [`SavedExceptionGprs`] on that same private stack.
pub unsafe extern "C" fn cvm_hv_exception_dispatch_with_gprs(
    vector: u64,
    error_code: u64,
    copied_frame_ptr: *mut ExceptionFrame,
    saved_cr3: u64,
    from_user: u64,
    saved_gprs_ptr: *mut SavedExceptionGprs,
) -> u64 {
    debug_assert!(!copied_frame_ptr.is_null());
    let frame = &mut *copied_frame_ptr;
    debug_assert_eq!(frame.vector, vector);
    debug_assert_eq!(frame.error_code, error_code);
    debug_assert_eq!(frame.saved_cr3, saved_cr3);
    debug_assert_eq!(frame.from_user, from_user);

    let mut gprs_mut = if saved_gprs_ptr.is_null() {
        None
    } else {
        Some(&mut *saved_gprs_ptr)
    };

    let vc_action = if vector == (VEC_VC as u64) {
        if let Some(gprs) = gprs_mut.as_deref_mut() {
            let ptr = VC_EXCEPTION_HOOK.load(Ordering::Acquire);
            if !ptr.is_null() {
                // Safety: VC_EXCEPTION_HOOK stores only VcExceptionHook fn pointers.
                let hook: VcExceptionHook = core::mem::transmute(ptr);
                hook(frame, gprs)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let action = match vc_action {
        Some(action) => action,
        None => resolve_exception_with_gprs(frame, gprs_mut.as_deref()),
    };
    dispatch_exception_action(vector, error_code, frame, saved_cr3, action)
}

/// C-ABI exception dispatch bridge invoked by the entry-area stubs **only after**
/// `saved_cr3` is saved, `hv_cr3[c]` is loaded, and `frame` is copied onto the
/// core's private stack.
///
/// Returns [`STUB_ACTION_RESUME`] (`1`) only for a validated
/// [`ExceptionAction::AdvanceRip`]; every other action logs diagnostics (on
/// bare metal) and terminates/halts cleanly without restoring caller `CR3`.
///
/// # Safety
///
/// `copied_frame_ptr` must be a valid, aligned, exclusively owned pointer to an
/// initialized [`ExceptionFrame`] residing on the current core's private stack.
pub unsafe extern "C" fn cvm_hv_exception_dispatch(
    vector: u64,
    error_code: u64,
    copied_frame_ptr: *mut ExceptionFrame,
    saved_cr3: u64,
    from_user: u64,
) -> u64 {
    debug_assert!(!copied_frame_ptr.is_null());
    let frame = &mut *copied_frame_ptr;
    debug_assert_eq!(frame.vector, vector);
    debug_assert_eq!(frame.error_code, error_code);
    debug_assert_eq!(frame.saved_cr3, saved_cr3);
    debug_assert_eq!(frame.from_user, from_user);

    let action = resolve_exception(frame);
    dispatch_exception_action(vector, error_code, frame, saved_cr3, action)
}

fn dispatch_exception_action(
    vector: u64,
    error_code: u64,
    frame: &mut ExceptionFrame,
    saved_cr3: u64,
    action: ExceptionAction,
) -> u64 {
    let _ = saved_cr3;
    match action {
        ExceptionAction::AdvanceRip { next_rip } => {
            // Never permit an ExceptionHook to resume fatal abort vectors (#DF / #MC)
            // or unknown out-of-range vector numbers.
            let parsed_vec = u8::try_from(vector).ok().and_then(ExceptionVector::from_u8);
            if parsed_vec.is_none_or(ExceptionVector::is_fatal_abort) {
                return handle_fatal_exception(vector, error_code, frame, false);
            }
            let origin = if ExceptionOrigin::from_cs(frame.cs).is_user() && frame.from_user == 1 {
                ExceptionOrigin::User
            } else {
                ExceptionOrigin::Supervisor
            };
            if validate_advance_rip(origin, next_rip).is_ok() {
                frame.rip = next_rip;
                return STUB_ACTION_RESUME;
            }
            handle_fatal_exception(vector, error_code, frame, true)
        }
        ExceptionAction::DeliverToPartition {
            vector: vec,
            error_code: ec,
            fault_addr,
        } => {
            #[cfg(all(target_arch = "x86_64", target_os = "none"))]
            {
                crate::serial::write_fmt(format_args!(
                    "cvm-hv: unhandled user exception {} (vec={} err={:#x} fault={:#x} rip={:#x} cr3={:#x})\n",
                    vec.mnemonic(),
                    vec.as_u8(),
                    ec,
                    fault_addr,
                    frame.rip,
                    saved_cr3,
                ));
                crate::exit_qemu(crate::EXIT_FAILURE)
            }
            #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
            {
                let _ = (vec, ec, fault_addr);
                STUB_ACTION_FATAL_HALT
            }
        }
        ExceptionAction::FatalHvPanic {
            vector: vec,
            error_code: ec,
        } => handle_fatal_exception(u64::from(vec.as_u8()), ec, frame, false),
        ExceptionAction::Halt => {
            #[cfg(all(target_arch = "x86_64", target_os = "none"))]
            {
                crate::halt_loop()
            }
            #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
            {
                STUB_ACTION_FATAL_HALT
            }
        }
    }
}

fn handle_fatal_exception(
    vector: u64,
    error_code: u64,
    frame: &ExceptionFrame,
    invalid_rip: bool,
) -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let mnemonic = ExceptionVector::from_u8(vector as u8)
            .map(ExceptionVector::mnemonic)
            .unwrap_or("UNKNOWN");
        let reason = if invalid_rip {
            "invalid AdvanceRip target"
        } else {
            "fatal exception"
        };
        crate::serial::write_fmt(format_args!(
            "cvm-hv: {reason} {mnemonic} (vec={vector} err={error_code:#x} rip={:#x} cs={:#x} cr2={:#x} cr3={:#x} user={})\n",
            frame.rip, frame.cs, frame.cr2, frame.saved_cr3, frame.from_user,
        ));
        crate::exit_qemu(crate::EXIT_FAILURE)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let _ = (vector, error_code, frame, invalid_rip);
        STUB_ACTION_FATAL_HALT
    }
}

// Bare-metal position-independent exception/IST stubs copied into
// ENTRY_AREA_TRAMPOLINE_VA + EXCEPTION_STUB_OFFSET.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod arch {
    use core::arch::global_asm;

    use hv_abi::{HvStatus, PAGE_SIZE};

    use super::{
        cvm_hv_exception_dispatch_with_gprs, ExceptionIdtHandlers, CR3_ADDR_MASK, EXCEPTION_COUNT,
        EXCEPTION_STUB_OFFSET, EXCEPTION_STUB_STRIDE, FRAME_OFF_RIP, HV_PRIVATE_STACK_NEST_LIMIT,
        STUB_ACTION_RESUME,
    };
    use crate::entry_area::{ENTRY_AREA_META_VA, VEC_DB, VEC_DF, VEC_MC, VEC_NMI, VEC_VC, VEC_VE};
    use crate::page_table::is_valid_phys_4k;
    use crate::syscall::{META_OFF_HV_CR3, META_OFF_HV_STACK_TOP};

    global_asm!(
        r#"
        .section .text.exceptions, "ax", @progbits
        .p2align 4
        .global cvm_hv_exception_stubs_start
        cvm_hv_exception_stubs_start:

        // Fixed 16-byte stride per vector (0..=31).
        // Each stub normalizes the stack to [vector, error_code, rip, cs, rflags, rsp, ss]
        // and jumps into the shared §3.3 CR3-switching entry handler.
        .macro EXC_NOERR vec
            .p2align 4
            push 0
            push \vec
            jmp .Lexc_common
            .p2align 4
        .endm

        .macro EXC_ERR vec
            .p2align 4
            push \vec
            jmp .Lexc_common
            .p2align 4
        .endm

        EXC_NOERR 0   // #DE
        EXC_NOERR 1   // #DB  (IST2)
        EXC_NOERR 2   // #NMI (IST1)
        EXC_NOERR 3   // #BP
        EXC_NOERR 4   // #OF
        EXC_NOERR 5   // #BR
        EXC_NOERR 6   // #UD
        EXC_NOERR 7   // #NM
        EXC_ERR   8   // #DF  (IST3, pushes error code 0)
        EXC_NOERR 9   // #CSO
        EXC_ERR   10  // #TS
        EXC_ERR   11  // #NP
        EXC_ERR   12  // #SS
        EXC_ERR   13  // #GP
        EXC_ERR   14  // #PF
        EXC_NOERR 15  // RES15
        EXC_NOERR 16  // #MF
        EXC_ERR   17  // #AC
        EXC_NOERR 18  // #MC  (IST4)
        EXC_NOERR 19  // #XM
        EXC_NOERR 20  // #VE  (IST5)
        EXC_ERR   21  // #CP
        EXC_NOERR 22  // RES22
        EXC_NOERR 23  // RES23
        EXC_NOERR 24  // RES24
        EXC_NOERR 25  // RES25
        EXC_NOERR 26  // RES26
        EXC_NOERR 27  // RES27
        EXC_NOERR 28  // #HV
        EXC_ERR   29  // #VC  (IST5, pushes error code)
        EXC_ERR   30  // #SX
        EXC_NOERR 31  // RES31

        .global cvm_hv_exception_table_end
        cvm_hv_exception_table_end:

        .Lexc_common:
            // Save all 15 GPRs on the IST / entry stack.
            // Stack on arrival:
            //   [rsp + 0]  = vector
            //   [rsp + 8]  = error_code
            //   [rsp + 16] = rip
            //   [rsp + 24] = cs
            //   [rsp + 32] = rflags
            //   [rsp + 40] = rsp
            //   [rsp + 48] = ss
            push rax
            push rbx
            push rcx
            push rdx
            push rsi
            push rdi
            push rbp
            push r8
            push r9
            push r10
            push r11
            push r12
            push r13
            push r14
            push r15

            // Critical §3.3 step 1: unconditionally read and save caller CR3.
            // Never branch on CS & 3 here (#NMI / deferred #DB in SYSCALL prologue).
            // Execute zero CPUID, zero MSR accesses, zero MMIO, zero SWAPGS.
            mov r12, cr3
            push r12

            // Stack offsets from rsp after pushing 15 GPRs (120 B) + saved_cr3 (8 B) = 128 B:
            //   [rsp + 0]   = saved_cr3
            //   [rsp + 128] = vector
            //   [rsp + 136] = error_code
            //   [rsp + 144] = rip
            //   [rsp + 152] = cs
            //   [rsp + 160] = rflags
            //   [rsp + 168] = rsp
            //   [rsp + 176] = ss

            // Critical §3.3 step 2: unconditionally switch to core's private hv_cr3[c].
            mov r13, qword ptr [{meta_hv_cr3}]
            mov cr3, r13

            // Capture CR2 strictly for #PF (vector 14); 0 otherwise.
            xor r14d, r14d
            cmp qword ptr [rsp + 128], 14
            jne 1f
            mov r14, cr2
        1:
            // Select private stack top without trusting guest RSP or abort stacks.
            mov r15, qword ptr [{meta_hv_stack_top}]
            mov rax, r12
            mov rcx, {cr3_addr_mask}
            and rax, rcx
            mov rdx, r13
            and rdx, rcx
            cmp rax, rdx
            jne 2f

            mov rax, qword ptr [rsp + 128]
            cmp rax, {vec_df}
            je 2f
            cmp rax, {vec_mc}
            je 2f

            // 1. Check current_rsp (rsp): handles non-IST CPL0 exceptions on live
            //    hv_stack_top without overwriting [rsp .. interrupted_rsp).
            cmp rsp, r15
            jae 4f
            mov rdx, r15
            sub rdx, rsp
            cmp rdx, {hv_stack_nest_limit}
            ja 4f
            mov r15, rsp
            jmp 2f

        4:
            // 2. For IST vectors (#DB/#NMI/#VE/#VC) that switched onto a separate
            //    IST stack while cvm-hv ran on hv_stack_top, nest below
            //    interrupted_rsp ([rsp + 168]) to preserve the live call frame.
            //    Non-IST vectors missing check (1) fall back to hv_stack_top.
            cmp rax, {vec_db}
            je 5f
            cmp rax, {vec_nmi}
            je 5f
            cmp rax, {vec_ve}
            je 5f
            cmp rax, {vec_vc}
            jne 2f

        5:
            mov rax, qword ptr [rsp + 168]
            cmp rax, r15
            jae 2f
            mov rdx, r15
            sub rdx, rax
            cmp rdx, {hv_stack_nest_limit}
            ja 2f
            mov r15, rax

        2:
            and r15, -16
            sub r15, 208

            // Critical §3.3 step 3: copy ExceptionFrame (80 B) and all 15 saved
            // GPRs (120 B) to the private stack BEFORE calling any Rust code.
            mov rdi, qword ptr [rsp + 128]      // vector
            mov rsi, qword ptr [rsp + 136]      // error_code
            mov qword ptr [r15 + 0],  rdi
            mov qword ptr [r15 + 8],  rsi
            mov rax, qword ptr [rsp + 144]      // rip
            mov qword ptr [r15 + 16], rax
            mov rax, qword ptr [rsp + 152]      // cs
            mov qword ptr [r15 + 24], rax
            mov rax, qword ptr [rsp + 160]      // rflags
            mov qword ptr [r15 + 32], rax
            mov rax, qword ptr [rsp + 168]      // rsp
            mov qword ptr [r15 + 40], rax
            mov rax, qword ptr [rsp + 176]      // ss
            mov qword ptr [r15 + 48], rax
            mov qword ptr [r15 + 56], r14       // cr2
            mov qword ptr [r15 + 64], r12       // saved_cr3
            mov r8,  qword ptr [rsp + 152]      // cs
            and r8d, 3
            cmp r8d, 3
            sete r8b
            movzx r8d, r8b
            mov qword ptr [r15 + 72], r8        // from_user

            // Copy SavedExceptionGprs (15 qwords, exact push order) from
            // [rsp + 8 .. rsp + 128) to [r15 + 80 .. r15 + 200).
            xor ecx, ecx
        6:
            mov rax, qword ptr [rsp + rcx*8 + 8]
            mov qword ptr [r15 + rcx*8 + 80], rax
            inc ecx
            cmp ecx, 15
            jne 6b

            // Critical §3.3 step 4: call Rust exception router on private stack.
            // System V ABI: (rdi=vector, rsi=error_code, rdx=copied_frame_ptr,
            //                rcx=saved_cr3, r8=from_user, r9=saved_gprs_ptr).
            mov rbx, rsp                        // callee-saved: remember IST rsp
            mov rsp, r15                        // 16-byte aligned private stack
            mov rdx, r15
            mov rcx, r12
            lea r9, [r15 + 80]
            cld
            call qword ptr [rip + cvm_hv_exception_dispatch_slot]

            // Critical §3.3 step 5: restore caller CR3 ONLY when resuming.
            cmp rax, {stub_action_resume}
            jne 3f

            mov r14, qword ptr [rsp + {frame_off_rip}]
            // Copy back private-stack SavedExceptionGprs (15 qwords) strictly
            // for #VC (vector 29) so CPUID/IOIO IN/RDMSR return updated
            // registers without altering CS/RFLAGS/RSP/SS or touching non-#VC
            // resume paths.
            cmp qword ptr [rsp], {vec_vc}
            jne 8f
            xor ecx, ecx
        7:
            mov rax, qword ptr [rsp + rcx*8 + 80]
            mov qword ptr [rbx + rcx*8 + 8], rax
            inc ecx
            cmp ecx, 15
            jne 7b
        8:
            mov rsp, rbx
            mov qword ptr [rsp + 144], r14

            pop r12
            mov cr3, r12

            pop r15
            pop r14
            pop r13
            pop r12
            pop r11
            pop r10
            pop r9
            pop r8
            pop rbp
            pop rdi
            pop rsi
            pop rdx
            pop rcx
            pop rbx
            pop rax

            add rsp, 16
            iretq

        3:
            cli
            hlt
            jmp 3b

            .p2align 3
        .global cvm_hv_exception_dispatch_slot
        cvm_hv_exception_dispatch_slot:
            .quad 0
        .global cvm_hv_exception_stubs_end
        cvm_hv_exception_stubs_end:
        .section .data.exception_pre_rust, "aw", @progbits
        .p2align 3
        .global cvm_hv_exception_pre_rust_fn
        cvm_hv_exception_pre_rust_fn:
            .quad 0

        .section .text.exception_pre_rust, "ax", @progbits
        .p2align 4
        .global cvm_hv_exception_dispatch_entry
        cvm_hv_exception_dispatch_entry:
            // Runs strictly on hv_cr3[c] before ANY Rust prologue executes.
            mov rax, qword ptr [rip + cvm_hv_exception_pre_rust_fn]
            test rax, rax
            jz 1f
            call rax
        1:
            jmp {dispatch_with_gprs}
        "#,
        meta_hv_cr3 = const (ENTRY_AREA_META_VA + META_OFF_HV_CR3 as u64) as i32,
        meta_hv_stack_top = const (ENTRY_AREA_META_VA + META_OFF_HV_STACK_TOP as u64) as i32,
        cr3_addr_mask = const CR3_ADDR_MASK,
        vec_db = const VEC_DB as u64,
        vec_nmi = const VEC_NMI as u64,
        vec_df = const VEC_DF as u64,
        vec_mc = const VEC_MC as u64,
        vec_ve = const VEC_VE as u64,
        vec_vc = const VEC_VC as u64,
        hv_stack_nest_limit = const HV_PRIVATE_STACK_NEST_LIMIT,
        frame_off_rip = const FRAME_OFF_RIP,
        stub_action_resume = const STUB_ACTION_RESUME,
        dispatch_with_gprs = sym cvm_hv_exception_dispatch_with_gprs,
    );

    extern "C" {
        static cvm_hv_exception_stubs_start: u8;
        static cvm_hv_exception_table_end: u8;
        static cvm_hv_exception_dispatch_slot: u8;
        static cvm_hv_exception_stubs_end: u8;
        static mut cvm_hv_exception_pre_rust_fn: u64;
        fn cvm_hv_exception_dispatch_entry();
    }

    /// Atomically installs a pure-assembly pre-Rust hook invoked strictly
    /// after `HV07` loads `hv_cr3[c]` and before any Rust prologue executes,
    /// returning the previous hook address.
    pub fn swap_exception_pre_rust_hook(hook_addr: u64) -> u64 {
        use core::sync::atomic::{AtomicU64, Ordering};
        // Safety: cvm_hv_exception_pre_rust_fn is an 8-byte aligned `.data` qword.
        let slot =
            unsafe { AtomicU64::from_ptr(core::ptr::addr_of_mut!(cvm_hv_exception_pre_rust_fn)) };
        slot.swap(hook_addr, Ordering::AcqRel)
    }

    /// Returns the raw assembled position-independent exception/IST stub bytes.
    #[must_use]
    pub fn exception_stub_bytes() -> &'static [u8] {
        let start = core::ptr::addr_of!(cvm_hv_exception_stubs_start) as usize;
        let end = core::ptr::addr_of!(cvm_hv_exception_stubs_end) as usize;
        let len = end.checked_sub(start).expect("exception stubs end < start");
        // Safety: symbols bracket immutable `.text.exceptions` bytes linked into the image.
        unsafe { core::slice::from_raw_parts(start as *const u8, len) }
    }

    /// Copies the position-independent `HV07` exception/IST stubs into
    /// `trampoline_direct_va + EXCEPTION_STUB_OFFSET`, patches the indirect
    /// [`cvm_hv_exception_dispatch`] slot, and returns the resulting
    /// [`ExceptionIdtHandlers`] table pointing at `ENTRY_AREA_TRAMPOLINE_VA`.
    ///
    /// Must be called **after** [`crate::syscall::install_trampoline`] so the
    /// `SYSCALL` trampoline at `[0..EXCEPTION_STUB_OFFSET)` stays intact.
    ///
    /// # Safety
    ///
    /// `trampoline_direct_va` must point to an exclusively owned, writable,
    /// 4 KiB-aligned backing frame mapped at `ENTRY_AREA_TRAMPOLINE_VA` (`R-X`).
    pub unsafe fn install_exception_stubs(
        trampoline_direct_va: u64,
    ) -> Result<ExceptionIdtHandlers, HvStatus> {
        if trampoline_direct_va == 0 || !is_valid_phys_4k(trampoline_direct_va) {
            return Err(HvStatus::Einval);
        }
        let syscall_len = crate::syscall::trampoline_bytes().len();
        if syscall_len > EXCEPTION_STUB_OFFSET {
            return Err(HvStatus::Einval);
        }

        let start = core::ptr::addr_of!(cvm_hv_exception_stubs_start) as usize;
        let table_end = core::ptr::addr_of!(cvm_hv_exception_table_end) as usize;
        let dispatch_slot = core::ptr::addr_of!(cvm_hv_exception_dispatch_slot) as usize;
        let code = exception_stub_bytes();

        let table_len = table_end.checked_sub(start).ok_or(HvStatus::Einval)?;
        if table_len != EXCEPTION_COUNT * EXCEPTION_STUB_STRIDE {
            return Err(HvStatus::Einval);
        }
        if code.is_empty() || EXCEPTION_STUB_OFFSET + code.len() > (PAGE_SIZE as usize) {
            return Err(HvStatus::Einval);
        }
        let dispatch_off = dispatch_slot.checked_sub(start).ok_or(HvStatus::Einval)?;
        if dispatch_off + 8 > code.len() {
            return Err(HvStatus::Einval);
        }

        let dst = (trampoline_direct_va as *mut u8).add(EXCEPTION_STUB_OFFSET);
        core::ptr::copy_nonoverlapping(code.as_ptr(), dst, code.len());
        let dispatch_addr = cvm_hv_exception_dispatch_entry as *const () as usize as u64;
        core::ptr::write_unaligned(dst.add(dispatch_off) as *mut u64, dispatch_addr);
        Ok(ExceptionIdtHandlers::for_entry_area())
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use arch::{exception_stub_bytes, install_exception_stubs, swap_exception_pre_rust_hook};

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;
    use crate::entry_area::{
        USER_CODE64_SELECTOR, USER_DATA_SELECTOR, VEC_DB, VEC_DF, VEC_MC, VEC_NMI, VEC_VC, VEC_VE,
    };

    #[test]
    fn exception_vectors_round_trip_and_classify_all_32() {
        for raw in 0u8..32u8 {
            let ev = ExceptionVector::from_u8(raw).expect("valid vector 0..=31");
            assert_eq!(ev.as_u8(), raw);
            assert!(!ev.mnemonic().is_empty());
        }
        assert_eq!(ExceptionVector::from_u8(32), None);
        assert_eq!(ExceptionVector::from_u8(255), None);

        assert_eq!(ExceptionVector::DivideError.class(), ExceptionClass::Fault);
        assert_eq!(ExceptionVector::Debug.class(), ExceptionClass::Trap);
        assert_eq!(
            ExceptionVector::NonMaskableInterrupt.class(),
            ExceptionClass::Interrupt
        );
        assert_eq!(ExceptionVector::Breakpoint.class(), ExceptionClass::Trap);
        assert_eq!(ExceptionVector::Overflow.class(), ExceptionClass::Trap);
        assert_eq!(ExceptionVector::DoubleFault.class(), ExceptionClass::Abort);
        assert_eq!(ExceptionVector::MachineCheck.class(), ExceptionClass::Abort);
        assert_eq!(ExceptionVector::PageFault.class(), ExceptionClass::Fault);
        assert_eq!(
            ExceptionVector::GeneralProtection.class(),
            ExceptionClass::Fault
        );
        assert_eq!(
            ExceptionVector::InvalidOpcode.class(),
            ExceptionClass::Fault
        );
        assert_eq!(
            ExceptionVector::Reserved15.class(),
            ExceptionClass::Reserved
        );
        assert_eq!(
            ExceptionVector::Reserved27.class(),
            ExceptionClass::Reserved
        );
        assert_eq!(
            ExceptionVector::Reserved31.class(),
            ExceptionClass::Reserved
        );
    }

    #[test]
    fn error_code_bitmap_matches_x86_64_architecture() {
        assert_eq!(EXCEPTION_ERROR_CODE_BITMAP, 0x6022_7D00);
        let expected_with_error: [u8; 10] = [8, 10, 11, 12, 13, 14, 17, 21, 29, 30];
        for raw in 0u8..32u8 {
            let ev = ExceptionVector::from_u8(raw).unwrap();
            assert_eq!(
                ev.has_error_code(),
                expected_with_error.contains(&raw),
                "wrong error-code flag for vector {raw} ({})",
                ev.mnemonic()
            );
        }
    }

    #[test]
    fn ist_index_assignment_matches_hv04_tss_slots() {
        assert_eq!(ExceptionVector::NonMaskableInterrupt.ist_index(), IST_NMI);
        assert_eq!(ExceptionVector::Debug.ist_index(), IST_DB);
        assert_eq!(ExceptionVector::DoubleFault.ist_index(), IST_DF);
        assert_eq!(ExceptionVector::MachineCheck.ist_index(), IST_MC);
        assert_eq!(
            ExceptionVector::VirtualizationException.ist_index(),
            IST_VC_VE
        );
        assert_eq!(ExceptionVector::VmmCommunication.ist_index(), IST_VC_VE);

        assert_eq!(IST_NMI, 1);
        assert_eq!(IST_DB, 2);
        assert_eq!(IST_DF, 3);
        assert_eq!(IST_MC, 4);
        assert_eq!(IST_VC_VE, 5);

        for raw in 0u8..32u8 {
            if !matches!(
                raw as usize,
                VEC_NMI | VEC_DB | VEC_DF | VEC_MC | VEC_VE | VEC_VC
            ) {
                assert_eq!(ExceptionVector::from_u8(raw).unwrap().ist_index(), 0);
            }
        }
    }

    #[test]
    fn idt_builder_and_validator_enforce_dpl0_interrupt_gates_and_ist_slots() {
        let handlers = ExceptionIdtHandlers::for_entry_area();
        let idt = build_core_idt(&handlers, 0xFFFF_FFFF_C000_0F00);
        assert_eq!(verify_exception_idt(&idt), Ok(()));
        assert_eq!(verify_entry_area_exception_idt(&idt), Ok(()));

        // Every exception gate is P=1, DPL=0, S=0, Type=0xE (0x8E), CS=0x08.
        for &e in idt.entries.iter().take(EXCEPTION_COUNT) {
            assert_eq!(e.type_attr, 0x8E);
            assert_eq!((e.type_attr >> 5) & 3, 0, "DPL must be 0");
            assert_eq!(e.selector, HV_CODE64_SELECTOR);
            assert_eq!(e.reserved, 0);
        }
        assert_eq!(idt.entries[VEC_NMI].ist, IST_NMI);
        assert_eq!(idt.entries[VEC_DB].ist, IST_DB);
        assert_eq!(idt.entries[VEC_DF].ist, IST_DF);
        assert_eq!(idt.entries[VEC_MC].ist, IST_MC);
        assert_eq!(idt.entries[VEC_VE].ist, IST_VC_VE);
        assert_eq!(idt.entries[VEC_VC].ist, IST_VC_VE);

        // Verify IRQ vectors 32..=255 use default handler with IST=0.
        assert_eq!(idt.entries[32].offset(), 0xFFFF_FFFF_C000_0F00);
        assert_eq!(idt.entries[32].ist, 0);
        assert_eq!(idt.entries[255].offset(), 0xFFFF_FFFF_C000_0F00);

        // Negative verification checks.
        let mut bad_dpl = idt;
        bad_dpl.entries[14].type_attr = 0xEE; // DPL=3 allows CPL3 `INT 14`
        assert_eq!(
            verify_exception_idt(&bad_dpl),
            Err(ExceptionIdtError::WrongTypeAttr {
                vector: 14,
                actual: 0xEE
            })
        );

        let mut bad_trap = idt;
        bad_trap.entries[2].type_attr = 0x8F; // trap gate leaves IF unchanged
        assert_eq!(
            verify_exception_idt(&bad_trap),
            Err(ExceptionIdtError::WrongTypeAttr {
                vector: 2,
                actual: 0x8F
            })
        );

        let mut bad_ist = idt;
        bad_ist.entries[VEC_DF].ist = 0;
        assert_eq!(
            verify_exception_idt(&bad_ist),
            Err(ExceptionIdtError::WrongIst {
                vector: VEC_DF as u8,
                expected: IST_DF,
                actual: 0,
            })
        );

        let mut bad_sel = idt;
        bad_sel.entries[VEC_MC].selector = USER_CODE64_SELECTOR;
        assert_eq!(
            verify_exception_idt(&bad_sel),
            Err(ExceptionIdtError::WrongSelector {
                vector: VEC_MC as u8,
                actual: USER_CODE64_SELECTOR,
            })
        );

        let mut bad_missing = idt;
        bad_missing.entries[VEC_NMI] = IdtEntry::MISSING;
        assert_eq!(
            verify_exception_idt(&bad_missing),
            Err(ExceptionIdtError::NotPresent {
                vector: VEC_NMI as u8
            })
        );

        let mut bad_outside = idt;
        bad_outside.entries[0] = IdtEntry::interrupt_gate(0x0020_1000, 0);
        assert_eq!(verify_exception_idt(&bad_outside), Ok(()));
        assert_eq!(
            verify_entry_area_exception_idt(&bad_outside),
            Err(ExceptionIdtError::OffsetOutsideEntryArea {
                vector: 0,
                offset: 0x0020_1000,
            })
        );
    }

    #[test]
    fn user_faults_deliver_to_partition_with_pf_cr2_capture() {
        let user_vectors = [
            ExceptionVector::DivideError,
            ExceptionVector::Debug,
            ExceptionVector::Breakpoint,
            ExceptionVector::Overflow,
            ExceptionVector::BoundRangeExceeded,
            ExceptionVector::InvalidOpcode,
            ExceptionVector::DeviceNotAvailable,
            ExceptionVector::InvalidTss,
            ExceptionVector::SegmentNotPresent,
            ExceptionVector::StackSegmentFault,
            ExceptionVector::GeneralProtection,
            ExceptionVector::PageFault,
            ExceptionVector::X87FloatingPoint,
            ExceptionVector::AlignmentCheck,
            ExceptionVector::SimdFloatingPoint,
            ExceptionVector::ControlProtection,
        ];

        for vec in user_vectors {
            let cr2 = 0x0000_0000_DEAD_BEE0;
            let err = if vec.has_error_code() { 0x05 } else { 0 };
            let frame = ExceptionFrame {
                vector: u64::from(vec.as_u8()),
                error_code: err,
                rip: 0x401000,
                cs: u64::from(USER_CODE64_SELECTOR),
                rflags: 0x202,
                rsp: 0x7FFF_0000,
                ss: u64::from(USER_DATA_SELECTOR),
                cr2,
                saved_cr3: 0x0080_0000_0000_0001,
                from_user: 1,
            };
            let expected_fault_addr = if vec == ExceptionVector::PageFault {
                cr2
            } else {
                0
            };
            assert_eq!(
                route_exception(&frame),
                ExceptionAction::DeliverToPartition {
                    vector: vec,
                    error_code: err,
                    fault_addr: expected_fault_addr,
                },
                "unexpected routing for user {}",
                vec.mnemonic()
            );
        }
    }

    #[test]
    fn supervisor_faults_df_mc_nmi_and_origin_mismatch_always_panic() {
        for raw in 0u8..32u8 {
            let vec = ExceptionVector::from_u8(raw).unwrap();
            let frame = ExceptionFrame {
                vector: u64::from(raw),
                error_code: 0x1234,
                rip: 0x0020_4000,
                cs: u64::from(HV_CODE64_SELECTOR),
                rflags: 0x02,
                rsp: 0x0021_F000,
                ss: 0x10,
                cr2: 0xFFFF_FFFF_CAFE_0000,
                saved_cr3: 0x0030_0000,
                from_user: 0,
            };
            assert_eq!(
                route_exception(&frame),
                ExceptionAction::FatalHvPanic {
                    vector: vec,
                    error_code: 0x1234,
                },
                "supervisor {} must never leak to guest",
                vec.mnemonic()
            );
        }

        // #DF, #MC, #NMI, #VE, #VC panic even when cs is CPL3.
        for vec in [
            ExceptionVector::DoubleFault,
            ExceptionVector::MachineCheck,
            ExceptionVector::NonMaskableInterrupt,
            ExceptionVector::VirtualizationException,
            ExceptionVector::VmmCommunication,
        ] {
            let frame = ExceptionFrame {
                vector: u64::from(vec.as_u8()),
                error_code: 0,
                rip: 0x4000,
                cs: u64::from(USER_CODE64_SELECTOR),
                rflags: 0x202,
                rsp: 0x8000,
                ss: u64::from(USER_DATA_SELECTOR),
                cr2: 0,
                saved_cr3: 0x0080_0000,
                from_user: 1,
            };
            assert_eq!(
                route_exception(&frame),
                ExceptionAction::FatalHvPanic {
                    vector: vec,
                    error_code: 0,
                }
            );
        }

        // Defense in depth: inconsistent cs vs from_user fails closed to FatalHvPanic.
        let mismatched = ExceptionFrame {
            vector: u64::from(ExceptionVector::PageFault.as_u8()),
            error_code: 2,
            rip: 0x4000,
            cs: u64::from(USER_CODE64_SELECTOR),
            rflags: 0x202,
            rsp: 0x8000,
            ss: u64::from(USER_DATA_SELECTOR),
            cr2: 0x1000,
            saved_cr3: 0x0080_0000,
            from_user: 0,
        };
        assert_eq!(
            route_exception(&mismatched),
            ExceptionAction::FatalHvPanic {
                vector: ExceptionVector::PageFault,
                error_code: 2,
            }
        );
    }

    #[test]
    fn frame_layouts_and_df_error_code_offsets_are_exact() {
        assert_eq!(size_of::<HardwareExceptionFrame>(), 48);
        assert_eq!(align_of::<HardwareExceptionFrame>(), 8);
        assert_eq!(offset_of!(HardwareExceptionFrame, error_code), 0);
        assert_eq!(offset_of!(HardwareExceptionFrame, rip), 8);
        assert_eq!(offset_of!(HardwareExceptionFrame, cs), 16);
        assert_eq!(offset_of!(HardwareExceptionFrame, rflags), 24);
        assert_eq!(offset_of!(HardwareExceptionFrame, rsp), 32);
        assert_eq!(offset_of!(HardwareExceptionFrame, ss), 40);

        assert_eq!(size_of::<ExceptionFrame>(), 80);
        assert_eq!(size_of::<ExceptionFrame>() % 16, 0);
        assert_eq!(offset_of!(ExceptionFrame, vector), 0);
        assert_eq!(offset_of!(ExceptionFrame, error_code), 8);
        assert_eq!(offset_of!(ExceptionFrame, rip), 16);
        assert_eq!(offset_of!(ExceptionFrame, cs), 24);
        assert_eq!(offset_of!(ExceptionFrame, rflags), 32);
        assert_eq!(offset_of!(ExceptionFrame, rsp), 40);
        assert_eq!(offset_of!(ExceptionFrame, ss), 48);
        assert_eq!(offset_of!(ExceptionFrame, cr2), 56);
        assert_eq!(offset_of!(ExceptionFrame, saved_cr3), 64);
        assert_eq!(offset_of!(ExceptionFrame, from_user), 72);
        assert_eq!(FRAME_OFF_RIP, 16);
    }

    #[test]
    fn cr3_save_restore_and_private_stack_selection_contract() {
        let hv_cr3 = 0x0020_0000;
        let guest_cr3 = 0x0090_0000 | 0x005; // PCID 5
        let hv_stack_top = 0x0022_0000;
        let ist_nmi_rsp = 0xFFFF_FFFF_C000_DF48;
        let ist_db_rsp = 0xFFFF_FFFF_C001_2F48;
        let ist_df_rsp = 0xFFFF_FFFF_C001_7F48;
        let ist_mc_rsp = 0xFFFF_FFFF_C001_CF48;

        // 1. Guest CR3 -> always copy to hv_stack_top - 80 (even if CS was CPL0!).
        let slot_guest = select_private_frame_slot(
            VEC_NMI as u64,
            guest_cr3,
            hv_cr3,
            hv_stack_top,
            ist_nmi_rsp,
            0x7FFF_0000,
        );
        assert_eq!(slot_guest, hv_stack_top - 80);
        assert_eq!(slot_guest % 16, 0);

        // 2. Non-IST CPL0 exception on live hv_stack_top -> nest strictly below current_rsp
        //    so [slot .. slot + 80) has zero overlap with [current_rsp .. interrupted_rsp).
        let interrupted_rsp = 0x0021_E128;
        let current_rsp = interrupted_rsp - 184;
        let slot_non_ist = select_private_frame_slot(
            u64::from(ExceptionVector::PageFault.as_u8()),
            hv_cr3,
            hv_cr3,
            hv_stack_top,
            current_rsp,
            interrupted_rsp,
        );
        assert_eq!(slot_non_ist % 16, 0);
        assert!(
            slot_non_ist + (size_of::<ExceptionFrame>() as u64) <= current_rsp,
            "copied ExceptionFrame must not overlap live saved-register/hw frame"
        );
        assert!(slot_non_ist + (size_of::<ExceptionFrame>() as u64) <= interrupted_rsp);

        // 3. Nested #NMI arriving on IST_NMI while already on hv_cr3 inside live hv stack ->
        //    nest below interrupted_rsp to preserve the live hypervisor call frame.
        let slot_nested_ist = select_private_frame_slot(
            VEC_NMI as u64,
            hv_cr3 | 0x001,
            hv_cr3,
            hv_stack_top,
            ist_nmi_rsp,
            0x0021_E128,
        );
        assert_eq!(slot_nested_ist, 0x0021_E120 - 80);
        assert_eq!(slot_nested_ist % 16, 0);

        // 4. Non-IST CPL0 exception whose 184 B push just crossed below the nest limit ->
        //    must NOT fall back to interrupted_rsp (which would overlap [current_rsp .. interrupted_rsp)).
        let boundary_interrupted = hv_stack_top - HV_PRIVATE_STACK_NEST_LIMIT + 16;
        let boundary_current = boundary_interrupted - 184;
        assert_eq!(
            select_private_frame_slot(
                u64::from(ExceptionVector::GeneralProtection.as_u8()),
                hv_cr3,
                hv_cr3,
                hv_stack_top,
                boundary_current,
                boundary_interrupted,
            ),
            hv_stack_top - 80
        );

        // 5. #DF and #MC on hv_cr3 -> never trust either RSP; always reset to hv_stack_top - 80.
        assert_eq!(
            select_private_frame_slot(
                VEC_DF as u64,
                hv_cr3,
                hv_cr3,
                hv_stack_top,
                ist_df_rsp,
                0x0021_E128
            ),
            hv_stack_top - 80
        );
        assert_eq!(
            select_private_frame_slot(
                VEC_MC as u64,
                hv_cr3,
                hv_cr3,
                hv_stack_top,
                ist_mc_rsp,
                0x0021_E128
            ),
            hv_stack_top - 80
        );

        // 6. Out-of-bounds RSPs (SYSCALL entry stack / overflow) -> reset to hv_stack_top - 80.
        assert_eq!(
            select_private_frame_slot(
                VEC_DB as u64,
                hv_cr3,
                hv_cr3,
                hv_stack_top,
                ist_db_rsp,
                0xFFFF_FFFF_C000_8FF0
            ),
            hv_stack_top - 80
        );
        assert_eq!(
            select_private_frame_slot(
                VEC_DB as u64,
                hv_cr3,
                hv_cr3,
                hv_stack_top,
                ist_db_rsp,
                hv_stack_top - HV_PRIVATE_STACK_NEST_LIMIT - 0x100
            ),
            hv_stack_top - 80
        );
    }

    #[test]
    fn advance_rip_validation_and_hook_dispatch() {
        assert_eq!(validate_advance_rip(ExceptionOrigin::User, 0x4000), Ok(()));
        assert_eq!(
            validate_advance_rip(ExceptionOrigin::User, USER_VA_LIMIT),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            validate_advance_rip(ExceptionOrigin::User, 0x0001_0000_0000_0000),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            validate_advance_rip(ExceptionOrigin::Supervisor, 0xFFFF_FFFF_C000_0000),
            Ok(())
        );
        assert_eq!(
            validate_advance_rip(ExceptionOrigin::Supervisor, 0x0001_0000_0000_0000),
            Err(HvStatus::Einval)
        );

        fn mock_hook(frame: &ExceptionFrame) -> Option<ExceptionAction> {
            // Attempt AdvanceRip on #BP (valid) and also on #DF/#MC (must be refused!).
            if matches!(
                frame.vector as u8,
                v if v == ExceptionVector::Breakpoint.as_u8()
                    || v == ExceptionVector::DoubleFault.as_u8()
                    || v == ExceptionVector::MachineCheck.as_u8()
            ) {
                Some(ExceptionAction::AdvanceRip {
                    next_rip: frame.rip + 1,
                })
            } else {
                None
            }
        }

        register_exception_hook(mock_hook);
        let mut bp_frame = ExceptionFrame {
            vector: u64::from(ExceptionVector::Breakpoint.as_u8()),
            rip: 0x401000,
            cs: u64::from(USER_CODE64_SELECTOR),
            from_user: 1,
            saved_cr3: 0x80_0000,
            ..ExceptionFrame::default()
        };
        let status = unsafe {
            cvm_hv_exception_dispatch(
                bp_frame.vector,
                0,
                &mut bp_frame,
                bp_frame.saved_cr3,
                bp_frame.from_user,
            )
        };
        assert_eq!(status, STUB_ACTION_RESUME);
        assert_eq!(bp_frame.rip, 0x401001);

        // Fatal #DF and #MC must NEVER resume even when an ExceptionHook returns AdvanceRip.
        for vec in [ExceptionVector::DoubleFault, ExceptionVector::MachineCheck] {
            let mut abort_frame = ExceptionFrame {
                vector: u64::from(vec.as_u8()),
                error_code: 0,
                rip: 0x401000,
                cs: u64::from(USER_CODE64_SELECTOR),
                from_user: 1,
                saved_cr3: 0x80_0000,
                ..ExceptionFrame::default()
            };
            let abort_status = unsafe {
                cvm_hv_exception_dispatch(
                    abort_frame.vector,
                    0,
                    &mut abort_frame,
                    abort_frame.saved_cr3,
                    abort_frame.from_user,
                )
            };
            assert_eq!(abort_status, STUB_ACTION_FATAL_HALT);
            assert_eq!(abort_frame.rip, 0x401000);
        }

        // Out-of-range vector must also fail closed.
        let mut bogus_frame = ExceptionFrame {
            vector: 256 + u64::from(ExceptionVector::Breakpoint.as_u8()),
            rip: 0x401000,
            cs: u64::from(USER_CODE64_SELECTOR),
            from_user: 1,
            saved_cr3: 0x80_0000,
            ..ExceptionFrame::default()
        };
        assert_eq!(
            unsafe {
                cvm_hv_exception_dispatch(
                    bogus_frame.vector,
                    0,
                    &mut bogus_frame,
                    bogus_frame.saved_cr3,
                    bogus_frame.from_user,
                )
            },
            STUB_ACTION_FATAL_HALT
        );
        clear_exception_hook();

        // Default routing for #DF never returns STUB_ACTION_RESUME.
        let mut df_frame = ExceptionFrame {
            vector: u64::from(ExceptionVector::DoubleFault.as_u8()),
            error_code: 0,
            cs: u64::from(HV_CODE64_SELECTOR),
            from_user: 0,
            saved_cr3: 0x20_0000,
            ..ExceptionFrame::default()
        };
        let df_status = unsafe {
            cvm_hv_exception_dispatch(
                df_frame.vector,
                0,
                &mut df_frame,
                df_frame.saved_cr3,
                df_frame.from_user,
            )
        };
        assert_eq!(df_status, STUB_ACTION_FATAL_HALT);
    }

    #[test]
    fn entry_area_stub_table_fits_inside_4k_trampoline_page() {
        let handlers = ExceptionIdtHandlers::for_entry_area();
        assert_eq!(handlers.handlers[0], ENTRY_AREA_TRAMPOLINE_VA + 0x800);
        assert_eq!(
            handlers.handlers[EXCEPTION_COUNT - 1],
            ENTRY_AREA_TRAMPOLINE_VA + 0x800 + (31 * EXCEPTION_STUB_STRIDE) as u64
        );
        let ist_subset = handlers.to_ist_handlers(0);
        assert_eq!(ist_subset.db, handlers.db());
        assert_eq!(ist_subset.nmi, handlers.nmi());
        assert_eq!(ist_subset.df, handlers.df());
        assert_eq!(ist_subset.mc, handlers.mc());
        assert_eq!(ist_subset.ve, handlers.ve());
        assert_eq!(ist_subset.vc, handlers.vc());
        assert_eq!(ist_subset.default_handler, 0);
    }

    #[test]
    fn vc_hook_dispatch_mutates_gprs_only_for_vector_29() {
        fn mock_vc_hook(
            frame: &mut ExceptionFrame,
            gprs: &mut SavedExceptionGprs,
        ) -> Option<ExceptionAction> {
            gprs.rax = 0xCAFE_BABE;
            Some(ExceptionAction::AdvanceRip {
                next_rip: frame.rip + 2,
            })
        }

        #[cfg(feature = "tee")]
        let prev = crate::snp::install_vc_exception_hook(mock_vc_hook);
        #[cfg(not(feature = "tee"))]
        let prev = swap_vc_exception_hook(Some(mock_vc_hook));
        let mut vc_frame = ExceptionFrame {
            vector: VEC_VC as u64,
            error_code: 0x72,
            rip: 0xFFFF_FFFF_C000_0100,
            cs: u64::from(HV_CODE64_SELECTOR),
            from_user: 0,
            saved_cr3: 0x20_0000,
            ..ExceptionFrame::default()
        };
        let mut gprs = SavedExceptionGprs::default();
        let status = unsafe {
            cvm_hv_exception_dispatch_with_gprs(
                vc_frame.vector,
                vc_frame.error_code,
                &mut vc_frame,
                vc_frame.saved_cr3,
                vc_frame.from_user,
                &mut gprs,
            )
        };
        assert_eq!(status, STUB_ACTION_RESUME);
        assert_eq!(vc_frame.rip, 0xFFFF_FFFF_C000_0102);
        assert_eq!(gprs.rax, 0xCAFE_BABE);

        // Non-#VC vector must NOT invoke the #VC hook or mutate GPRs.
        let mut pf_frame = ExceptionFrame {
            vector: u64::from(ExceptionVector::PageFault.as_u8()),
            error_code: 0,
            rip: 0x40_1000,
            cs: u64::from(USER_CODE64_SELECTOR),
            from_user: 1,
            saved_cr3: 0x80_0000,
            ..ExceptionFrame::default()
        };
        let mut pf_gprs = SavedExceptionGprs {
            rax: 0x1111,
            ..SavedExceptionGprs::default()
        };
        let pf_status = unsafe {
            cvm_hv_exception_dispatch_with_gprs(
                pf_frame.vector,
                pf_frame.error_code,
                &mut pf_frame,
                pf_frame.saved_cr3,
                pf_frame.from_user,
                &mut pf_gprs,
            )
        };
        assert_eq!(pf_status, STUB_ACTION_FATAL_HALT);
        assert_eq!(pf_gprs.rax, 0x1111);
        swap_vc_exception_hook(prev);
    }
}
