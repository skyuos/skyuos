//! No-`SWAPGS` `SYSCALL`/`SYSRETQ` trampoline, MSR setup, and safe-return
//! validation (`HV06-syscall-trampoline`, design §3.2 & §3.3).
//!
//! # Design Notes
//!
//! - Every per-core datum referenced before `CR3` switches to `hv_cr3[c]` lives
//!   in [`crate::entry_area::ENTRY_AREA_VA`] (top 2 GiB), addressed with
//!   sign-extended 32-bit absolute operands. The trampoline never executes
//!   `SWAPGS` and never reads or writes `GSBASE`.
//! - `IA32_FMASK` clears `TF`, `IF`, `DF`, and `AC` on `SYSCALL` entry so no
//!   maskable interrupt or single-step can land in the prologue window.
//! - Before switching `CR3` back to the guest or loading the guest `RSP`, the
//!   trampoline re-verifies [`validate_sysret_frame`] (`RIP` canonical and
//!   strictly below `USER_VA_LIMIT`, `RFLAGS` with `IF = 1`,
//!   `TF = RF = NT = AC = 0`, and `IOPL = 0`).
//! - Unused caller-saved output registers (`R8`, `R9`, `R10`) are zeroed before
//!   `SYSRETQ`, and callee-saved registers (`RBX`, `RBP`, `R12..R15`, `RSP`)
//!   are preserved.
//! - Contexts saved by host-quantum interrupts resume via `iretq_resume` on
//!   canonical hardware-pushed [`IretqFrame`] records.

use core::mem::offset_of;
use core::sync::atomic::{AtomicPtr, Ordering};

use hv_abi::{HvStatus, USER_VA_LIMIT};

use crate::entry_area::{
    TrampolineMeta, ENTRY_AREA_TRAMPOLINE_VA, HV_CODE64_SELECTOR, HV_DATA_SELECTOR,
    SYSCALL_STAR_KERNEL_BASE, SYSRET_STAR_USER_BASE, USER_CODE64_SELECTOR, USER_DATA_SELECTOR,
};
use crate::page_table::is_canonical_va;

/// Model-Specific Register address for `IA32_EFER`.
pub const IA32_EFER_MSR: u32 = 0xC000_0080;
/// Model-Specific Register address for `IA32_STAR`.
pub const IA32_STAR_MSR: u32 = 0xC000_0081;
/// Model-Specific Register address for `IA32_LSTAR`.
pub const IA32_LSTAR_MSR: u32 = 0xC000_0082;
/// Model-Specific Register address for `IA32_FMASK` (`SFMASK`).
pub const IA32_FMASK_MSR: u32 = 0xC000_0084;

/// `IA32_EFER.SCE` (bit 0): enables `SYSCALL`/`SYSRET`.
pub const EFER_SCE: u64 = 1 << 0;
/// `IA32_EFER.NXE` (bit 11): enables bit 63 (`PTE_NX`) in x86-64 page tables.
pub const EFER_NXE: u64 = 1 << 11;

/// `RFLAGS.ALWAYS_1` (architectural reserved bit 1, always set).
pub const RFLAGS_ALWAYS_1: u64 = 1 << 1;
/// `RFLAGS.TF` (bit 8): trap / single-step flag.
pub const RFLAGS_TF: u64 = 1 << 8;
/// `RFLAGS.IF` (bit 9): maskable interrupt enable flag.
pub const RFLAGS_IF: u64 = 1 << 9;
/// `RFLAGS.DF` (bit 10): string direction flag.
pub const RFLAGS_DF: u64 = 1 << 10;
/// `RFLAGS.IOPL` (bits 12..=13): I/O privilege level mask.
pub const RFLAGS_IOPL_MASK: u64 = 0b11 << 12;
/// `RFLAGS.NT` (bit 14): nested task flag.
pub const RFLAGS_NT: u64 = 1 << 14;
/// `RFLAGS.RF` (bit 16): resume flag.
pub const RFLAGS_RF: u64 = 1 << 16;
/// `RFLAGS.AC` (bit 18): alignment check / SMAP override flag.
pub const RFLAGS_AC: u64 = 1 << 18;

/// `IA32_FMASK` value clearing `TF | IF | DF | AC` on `SYSCALL` entry (§3.3).
pub const SYSCALL_FMASK: u64 = RFLAGS_TF | RFLAGS_IF | RFLAGS_DF | RFLAGS_AC;

/// `RFLAGS` bits that must be `0` before executing `SYSRETQ` (§3.3 "Safe return").
pub const RFLAGS_SYSRET_FORBIDDEN_MASK: u64 =
    RFLAGS_TF | RFLAGS_IOPL_MASK | RFLAGS_NT | RFLAGS_RF | RFLAGS_AC;

/// Default `IA32_STAR` encoding matching `HV04`'s GDT layout:
/// - `STAR[47:32] = 0x08` (`SYSCALL`: `CS = 0x08`, `SS = 0x10`)
/// - `STAR[63:48] = 0x10` (`SYSRETQ`: `SS = 0x1B`, `CS = 0x23`)
pub const DEFAULT_IA32_STAR: u64 =
    ((SYSRET_STAR_USER_BASE as u64) << 48) | ((SYSCALL_STAR_KERNEL_BASE as u64) << 32);

/// Byte offset of [`TrampolineMeta::hv_cr3`] within [`crate::entry_area::ENTRY_AREA_META_VA`].
pub const META_OFF_HV_CR3: usize = offset_of!(TrampolineMeta, hv_cr3);
/// Byte offset of [`TrampolineMeta::saved_guest_rsp`] within [`crate::entry_area::ENTRY_AREA_META_VA`].
pub const META_OFF_SAVED_GUEST_RSP: usize = offset_of!(TrampolineMeta, saved_guest_rsp);
/// Byte offset of [`TrampolineMeta::hv_stack_top`] within [`crate::entry_area::ENTRY_AREA_META_VA`].
pub const META_OFF_HV_STACK_TOP: usize = offset_of!(TrampolineMeta, hv_stack_top);
/// Byte offset of [`TrampolineMeta::core_id`] within [`crate::entry_area::ENTRY_AREA_META_VA`].
pub const META_OFF_CORE_ID: usize = offset_of!(TrampolineMeta, core_id);

/// Encodes `IA32_STAR` from `hv_code_sel` and `user_data_sel`, validating exact
/// selector arithmetic against `HV04`'s GDT layout.
///
/// - `SYSCALL` loads `CS = STAR[47:32]` (`HV_CODE64_SELECTOR = 0x08`) and
///   `SS = STAR[47:32] + 8` (`HV_DATA_SELECTOR = 0x10`).
/// - 64-bit `SYSRETQ` loads `SS = (STAR[63:48] + 8) | 3`
///   (`USER_DATA_SELECTOR = 0x1B`) and `CS = (STAR[63:48] + 16) | 3`
///   (`USER_CODE64_SELECTOR = 0x23`), so `STAR[63:48] = (user_data_sel & !3) - 8 = 0x10`.
///
/// Returns [`HvStatus::Einval`] if either selector violates `HV04`'s GDT layout
/// or RPL rules.
pub const fn star_value(hv_code_sel: u16, user_data_sel: u16) -> Result<u64, HvStatus> {
    if (hv_code_sel & 3) != 0 || hv_code_sel != HV_CODE64_SELECTOR {
        return Err(HvStatus::Einval);
    }
    if hv_code_sel.checked_add(8).is_none() || (hv_code_sel + 8) != HV_DATA_SELECTOR {
        return Err(HvStatus::Einval);
    }
    if (user_data_sel & 3) != 3 || user_data_sel != USER_DATA_SELECTOR {
        return Err(HvStatus::Einval);
    }
    let Some(sysret_base) = (user_data_sel & !3).checked_sub(8) else {
        return Err(HvStatus::Einval);
    };
    if sysret_base != SYSRET_STAR_USER_BASE {
        return Err(HvStatus::Einval);
    }
    if ((sysret_base + 8) | 3) != USER_DATA_SELECTOR
        || ((sysret_base + 16) | 3) != USER_CODE64_SELECTOR
    {
        return Err(HvStatus::Einval);
    }
    Ok(((sysret_base as u64) << 48) | ((hv_code_sel as u64) << 32))
}

/// Verifies that a raw `IA32_STAR` value matches `HV04`'s exact GDT selectors
/// and leaves the reserved low 32 bits zero.
pub const fn validate_star_for_hv04(star: u64) -> Result<(), HvStatus> {
    if (star & 0xFFFF_FFFF) != 0 {
        return Err(HvStatus::Einval);
    }
    let syscall_cs = ((star >> 32) & 0xFFFF) as u16;
    let sysret_base = ((star >> 48) & 0xFFFF) as u16;
    if syscall_cs != HV_CODE64_SELECTOR || syscall_cs.wrapping_add(8) != HV_DATA_SELECTOR {
        return Err(HvStatus::Einval);
    }
    if sysret_base != SYSRET_STAR_USER_BASE
        || ((sysret_base.wrapping_add(8)) | 3) != USER_DATA_SELECTOR
        || ((sysret_base.wrapping_add(16)) | 3) != USER_CODE64_SELECTOR
    {
        return Err(HvStatus::Einval);
    }
    Ok(())
}

/// Enables `IA32_EFER.SCE` (bit 0) without altering other `EFER` bits.
#[must_use]
pub const fn enable_efer_sce(efer: u64) -> u64 {
    efer | EFER_SCE
}

/// Applies `IA32_FMASK` to `rflags` as performed by hardware on `SYSCALL`.
#[must_use]
pub const fn apply_fmask(rflags: u64, fmask: u64) -> u64 {
    rflags & !fmask
}

/// Validates that `trampoline_va` is canonical and matches [`ENTRY_AREA_TRAMPOLINE_VA`].
pub const fn validate_lstar(trampoline_va: u64) -> Result<(), HvStatus> {
    if !is_canonical_va(trampoline_va) || trampoline_va != ENTRY_AREA_TRAMPOLINE_VA {
        return Err(HvStatus::Einval);
    }
    Ok(())
}

/// Validates that a `SYSRETQ` return frame satisfies §3.3 "Safe return".
///
/// - `rip` must be canonical and strictly below [`USER_VA_LIMIT`] (`1 << 47`).
/// - `rflags` must have `IF = 1`, `TF = 0`, `RF = 0`, `NT = 0`, `AC = 0`, and
///   `IOPL = 0`.
///
/// Rejects any invalid frame with [`HvStatus::Einval`].
pub const fn validate_sysret_frame(rip: u64, rflags: u64) -> Result<(), HvStatus> {
    if !is_canonical_va(rip) || rip >= USER_VA_LIMIT {
        return Err(HvStatus::Einval);
    }
    if (rflags & RFLAGS_IF) == 0 {
        return Err(HvStatus::Einval);
    }
    if (rflags & RFLAGS_SYSRET_FORBIDDEN_MASK) != 0 {
        return Err(HvStatus::Einval);
    }
    Ok(())
}

/// Input register snapshot captured by the `SYSCALL` trampoline before dispatch.
///
/// Mirrors the x86-64 `SYSCALL` ABI in `hv_abi::HvCall` (design §3.2) plus the
/// hardware-saved return `RIP` (`rcx`) and `RFLAGS` (`r11`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HypercallRegs {
    pub rax: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub r10: u64,
    pub r8: u64,
    pub r9: u64,
    pub rcx: u64,
    pub r11: u64,
}

impl HypercallRegs {
    /// Returns the five ABI input registers `[rax, rdi, rsi, rdx, r10]`.
    #[must_use]
    pub const fn as_raw_args(&self) -> [u64; 5] {
        [self.rax, self.rdi, self.rsi, self.rdx, self.r10]
    }
}

/// Output register values returned by a hypercall handler (design §3.2).
///
/// Unused caller-saved registers (`r8`, `r9`, `r10`) are always zeroed by the
/// trampoline before `SYSRETQ`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HypercallResult {
    pub rax: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
}

impl HypercallResult {
    /// Constructs a status-only result with `rdx = rsi = rdi = 0`.
    #[must_use]
    pub const fn status(status: HvStatus) -> Self {
        Self {
            rax: status.as_u64(),
            rdx: 0,
            rsi: 0,
            rdi: 0,
        }
    }

    /// Constructs a result from an [`HvStatus`] and `[rdx, rsi, rdi]` outputs.
    #[must_use]
    pub const fn with_outputs(status: HvStatus, rdx: u64, rsi: u64, rdi: u64) -> Self {
        Self {
            rax: status.as_u64(),
            rdx,
            rsi,
            rdi,
        }
    }

    /// Returns the four ABI output registers `[rax, rdx, rsi, rdi]`.
    #[must_use]
    pub const fn as_raw_outputs(&self) -> [u64; 4] {
        [self.rax, self.rdx, self.rsi, self.rdi]
    }
}

/// Hypercall dispatch function signature plugged in by `HV12`–`HV17`.
pub type HypercallHandler = fn(&HypercallRegs) -> HypercallResult;

/// Architectural x86-64 interrupt-return (`IRETQ`) frame on a 64-bit stack.
///
/// Used when resuming a context saved by a host-quantum interrupt (design §3.3),
/// where hardware-pushed frames are canonical by construction.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IretqFrame {
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

/// Registered hypercall handler pointer (`null` means [`default_syscall_handler`]).
static HYPERCALL_HANDLER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Default hypercall handler returning [`HvStatus::Enosys`] until `HV12`–`HV17`
/// register concrete dispatchers.
#[must_use]
pub const fn default_syscall_handler(_regs: &HypercallRegs) -> HypercallResult {
    HypercallResult::status(HvStatus::Enosys)
}

/// Registers the hypercall handler invoked by the `SYSCALL` trampoline.
pub fn register_hypercall_handler(handler: HypercallHandler) {
    HYPERCALL_HANDLER.store(handler as *const () as *mut (), Ordering::Release);
}

/// Clears any registered hypercall handler, reverting to [`HvStatus::Enosys`].
pub fn clear_hypercall_handler() {
    HYPERCALL_HANDLER.store(core::ptr::null_mut(), Ordering::Release);
}

/// Dispatches `regs` through an explicit `handler` (useful for host unit tests).
#[must_use]
pub fn dispatch_hypercall_with(handler: HypercallHandler, regs: &HypercallRegs) -> HypercallResult {
    handler(regs)
}

/// Dispatches `regs` through the currently registered hypercall handler, or
/// [`default_syscall_handler`] (`HvStatus::Enosys`) when none is registered.
#[must_use]
pub fn dispatch_hypercall(regs: &HypercallRegs) -> HypercallResult {
    let ptr = HYPERCALL_HANDLER.load(Ordering::Acquire);
    if ptr.is_null() {
        default_syscall_handler(regs)
    } else {
        // Safety: HYPERCALL_HANDLER is only ever populated via
        // `register_hypercall_handler`, which accepts a `HypercallHandler` fn pointer.
        let handler: HypercallHandler = unsafe { core::mem::transmute(ptr) };
        handler(regs)
    }
}

/// C-ABI trampoline bridge writing the dispatched [`HypercallResult`] to `out`.
pub extern "C" fn cvm_hv_syscall_dispatch(out: &mut HypercallResult, regs: &HypercallRegs) {
    *out = dispatch_hypercall(regs);
}

/// Fatal trap invoked by the trampoline if a `SYSRETQ` frame fails §3.3 checks.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
extern "C" fn bad_sysret_handler(rip: u64, rflags: u64) -> ! {
    panic!("cvm-hv: invalid SYSRETQ frame rip={rip:#x} rflags={rflags:#x}")
}

// Bare-metal MSR access, trampoline code blob, installer, and IRETQ resume.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod arch {
    use core::arch::global_asm;

    use hv_abi::{HvStatus, PAGE_SIZE};

    use super::{
        bad_sysret_handler, cvm_hv_syscall_dispatch, enable_efer_sce, validate_lstar,
        validate_star_for_hv04, IretqFrame, DEFAULT_IA32_STAR, IA32_EFER_MSR, IA32_FMASK_MSR,
        IA32_LSTAR_MSR, IA32_STAR_MSR, META_OFF_HV_CR3, META_OFF_HV_STACK_TOP,
        META_OFF_SAVED_GUEST_RSP, RFLAGS_IF, RFLAGS_SYSRET_FORBIDDEN_MASK, SYSCALL_FMASK,
    };
    use crate::entry_area::{ENTRY_AREA_META_VA, SYSCALL_STACK_TOP_VA};
    use crate::page_table::is_valid_phys_4k;

    // Position-independent SYSCALL/SYSRETQ trampoline copied into the R-X
    // entry-area page at ENTRY_AREA_TRAMPOLINE_VA (0xFFFF_FFFF_C000_0000).
    //
    // Invariants:
    // - Zero SWAPGS, zero GSBASE reads/writes.
    // - Before switching CR3 to hv_cr3[c], references only ENTRY_AREA_META_VA
    //   and SYSCALL_STACK_TOP_VA via sign-extended 32-bit absolute operands.
    // - Scrubs saved_guest_rsp and entry-stack scratch slots immediately after
    //   copying them onto hv_stack_top.
    // - Checks RIP < 2^47 (canonical user), IF == 1, and TF=RF=NT=AC=IOPL==0
    //   BEFORE switching back to guest CR3 or restoring guest RSP.
    // - Zeroes caller-saved R8, R9, R10 before SYSRETQ; preserves RBX, RBP,
    //   R12..R15, and guest RSP.
    global_asm!(
        r#"
        .section .text.trampoline, "ax", @progbits
        .p2align 4
        .global cvm_hv_syscall_trampoline_start
        cvm_hv_syscall_trampoline_start:
            // Save guest RSP into TrampolineMeta.saved_guest_rsp (no SWAPGS).
            mov qword ptr [{meta_saved_guest_rsp}], rsp
            // Switch to the core's 16-byte-aligned SYSCALL entry stack.
            mov rsp, {syscall_stack_top}

            // Preserve guest RAX and CR3 on the entry stack, then load hv_cr3[c].
            push rax
            mov rax, cr3
            push rax
            mov rax, qword ptr [{meta_hv_cr3}]
            mov cr3, rax

            // Now on hv_cr3[c]. Move saved guest state onto private hv_stack_top
            // and immediately scrub the entry-stack and metadata scratch slots.
            mov rax, rsp
            mov rsp, qword ptr [{meta_hv_stack_top}]
            push qword ptr [{meta_saved_guest_rsp}] // [hv_top - 8]  = guest_rsp
            push qword ptr [rax]                    // [hv_top - 16] = guest_cr3
            mov qword ptr [rax], 0                  // scrub entry_top - 16
            push r11                                // [hv_top - 24] = regs.r11
            push rcx                                // [hv_top - 32] = regs.rcx
            push r9                                 // [hv_top - 40] = regs.r9
            push r8                                 // [hv_top - 48] = regs.r8
            push r10                                // [hv_top - 56] = regs.r10
            push rdx                                // [hv_top - 64] = regs.rdx
            push rsi                                // [hv_top - 72] = regs.rsi
            push rdi                                // [hv_top - 80] = regs.rdi
            push qword ptr [rax + 8]                // [hv_top - 88] = regs.rax
            mov qword ptr [rax + 8], 0              // scrub entry_top - 8
            mov qword ptr [{meta_saved_guest_rsp}], 0

            // Reserve 32 B HypercallResult + 8 B pad -> hv_top - 128 (16 B aligned).
            sub rsp, 40
            mov rdi, rsp                            // arg0: &mut HypercallResult
            lea rsi, [rsp + 40]                     // arg1: &HypercallRegs
            call qword ptr [rip + cvm_hv_syscall_dispatch_slot]

            // Load return RIP (RCX) and RFLAGS (R11) and verify §3.3 Safe Return
            // BEFORE switching CR3 back to the guest or loading guest RSP.
            mov rcx, qword ptr [rsp + 96]
            mov r11, qword ptr [rsp + 104]

            mov rax, rcx
            shr rax, 47
            test rax, rax
            jnz 1f

            test r11, {rflags_if}
            jz 1f

            mov eax, {rflags_forbidden}
            test r11, rax
            jnz 1f

            // Load HypercallResult and saved guest CR3/RSP using R8..R10 as staging
            // so RAX/RDX/RSI/RDI/RCX/R11 are final before CR3 switches.
            mov r8,  qword ptr [rsp + 0]            // staged res.rax
            mov rdx, qword ptr [rsp + 8]            // res.rdx
            mov rsi, qword ptr [rsp + 16]           // res.rsi
            mov rdi, qword ptr [rsp + 24]           // res.rdi
            mov r9,  qword ptr [rsp + 112]          // guest_cr3
            mov r10, qword ptr [rsp + 120]          // guest_rsp

            // Switch back to guest CR3 while RIP is inside ENTRY_AREA_TRAMPOLINE_VA.
            mov cr3, r9
            mov rsp, r10
            mov rax, r8
            xor r8d, r8d
            xor r9d, r9d
            xor r10d, r10d
            sysretq

        1:
            mov rdi, rcx
            mov rsi, r11
            call qword ptr [rip + cvm_hv_syscall_bad_sysret_slot]
            ud2

            .p2align 3
        .global cvm_hv_syscall_dispatch_slot
        cvm_hv_syscall_dispatch_slot:
            .quad 0
        .global cvm_hv_syscall_bad_sysret_slot
        cvm_hv_syscall_bad_sysret_slot:
            .quad 0
        .global cvm_hv_syscall_trampoline_end
        cvm_hv_syscall_trampoline_end:
        "#,
        meta_hv_cr3 = const (ENTRY_AREA_META_VA + META_OFF_HV_CR3 as u64) as i32,
        meta_saved_guest_rsp = const (ENTRY_AREA_META_VA + META_OFF_SAVED_GUEST_RSP as u64) as i32,
        meta_hv_stack_top = const (ENTRY_AREA_META_VA + META_OFF_HV_STACK_TOP as u64) as i32,
        syscall_stack_top = const SYSCALL_STACK_TOP_VA as i32,
        rflags_if = const RFLAGS_IF,
        rflags_forbidden = const RFLAGS_SYSRET_FORBIDDEN_MASK,
    );

    extern "C" {
        static cvm_hv_syscall_trampoline_start: u8;
        static cvm_hv_syscall_trampoline_end: u8;
        static cvm_hv_syscall_dispatch_slot: u8;
        static cvm_hv_syscall_bad_sysret_slot: u8;
    }

    /// Reads a 64-bit Model-Specific Register.
    ///
    /// # Safety
    ///
    /// Caller must run at CPL0 and `msr` must be a valid implemented MSR address.
    #[must_use]
    pub unsafe fn rdmsr(msr: u32) -> u64 {
        let lo: u32;
        let hi: u32;
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
        (u64::from(hi) << 32) | u64::from(lo)
    }

    /// Writes a 64-bit value to a Model-Specific Register.
    ///
    /// # Safety
    ///
    /// Caller must run at CPL0 and `(msr, value)` must be valid for the CPU.
    pub unsafe fn wrmsr(msr: u32, value: u64) {
        let lo = value as u32;
        let hi = (value >> 32) as u32;
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }

    /// Returns the raw assembled `SYSCALL`/`SYSRETQ` trampoline machine code.
    #[must_use]
    pub fn trampoline_bytes() -> &'static [u8] {
        let start = core::ptr::addr_of!(cvm_hv_syscall_trampoline_start) as usize;
        let end = core::ptr::addr_of!(cvm_hv_syscall_trampoline_end) as usize;
        let len = end.checked_sub(start).expect("trampoline end < start");
        // Safety: symbols bracket immutable `.text.trampoline` bytes linked into the image.
        unsafe { core::slice::from_raw_parts(start as *const u8, len) }
    }

    /// Copies the `SYSCALL`/`SYSRETQ` trampoline into the writable direct-map
    /// alias `trampoline_direct_va` backing `ENTRY_AREA_TRAMPOLINE_VA` and
    /// patches its indirect dispatch and bad-`SYSRETQ` pointers.
    ///
    /// # Safety
    ///
    /// `trampoline_direct_va` must point to an exclusively owned, writable,
    /// 4 KiB-aligned backing frame mapped as `ENTRY_AREA_TRAMPOLINE_VA` (`R-X`).
    pub unsafe fn install_trampoline(trampoline_direct_va: u64) -> Result<(), HvStatus> {
        if !is_valid_phys_4k(trampoline_direct_va) {
            return Err(HvStatus::Einval);
        }
        let code = trampoline_bytes();
        if code.is_empty() || (code.len() as u64) > PAGE_SIZE {
            return Err(HvStatus::Einval);
        }

        let start = core::ptr::addr_of!(cvm_hv_syscall_trampoline_start) as usize;
        let dispatch_slot = core::ptr::addr_of!(cvm_hv_syscall_dispatch_slot) as usize;
        let bad_slot = core::ptr::addr_of!(cvm_hv_syscall_bad_sysret_slot) as usize;
        let dispatch_off = dispatch_slot.checked_sub(start).ok_or(HvStatus::Einval)?;
        let bad_off = bad_slot.checked_sub(start).ok_or(HvStatus::Einval)?;
        if dispatch_off + 8 > code.len() || bad_off + 8 > code.len() {
            return Err(HvStatus::Einval);
        }

        let dst = trampoline_direct_va as *mut u8;
        core::ptr::write_bytes(dst, 0, PAGE_SIZE as usize);
        core::ptr::copy_nonoverlapping(code.as_ptr(), dst, code.len());
        let dispatch_addr = cvm_hv_syscall_dispatch as *const () as usize as u64;
        let bad_addr = bad_sysret_handler as *const () as usize as u64;
        core::ptr::write_unaligned((dst.add(dispatch_off)) as *mut u64, dispatch_addr);
        core::ptr::write_unaligned((dst.add(bad_off)) as *mut u64, bad_addr);
        Ok(())
    }

    /// Configures `IA32_EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, and `IA32_FMASK`
    /// on the current physical core for `trampoline_va`.
    ///
    /// Returns [`HvStatus::Einval`] if `trampoline_va` or [`DEFAULT_IA32_STAR`]
    /// fails validation.
    ///
    /// # Safety
    ///
    /// Caller must run at CPL0 with `HV04`'s GDT loaded and the trampoline
    /// already installed at `trampoline_va` (`ENTRY_AREA_TRAMPOLINE_VA`).
    pub unsafe fn configure_syscall_msrs(trampoline_va: u64) -> Result<(), HvStatus> {
        validate_lstar(trampoline_va)?;
        validate_star_for_hv04(DEFAULT_IA32_STAR)?;

        let efer = rdmsr(IA32_EFER_MSR);
        wrmsr(IA32_EFER_MSR, enable_efer_sce(efer));
        wrmsr(IA32_STAR_MSR, DEFAULT_IA32_STAR);
        wrmsr(IA32_LSTAR_MSR, trampoline_va);
        wrmsr(IA32_FMASK_MSR, SYSCALL_FMASK);
        Ok(())
    }

    /// Resumes execution from a canonical hardware-pushed [`IretqFrame`] via `IRETQ`.
    ///
    /// Used for contexts interrupted by a host-quantum timer tick (§3.3).
    ///
    /// # Safety
    ///
    /// `frame` must describe a valid, canonical architectural return state
    /// (`rip`, `cs`, `rflags`, `rsp`, `ss`) valid under the active `CR3` and GDT.
    pub unsafe fn iretq_resume(frame: &IretqFrame) -> ! {
        core::arch::asm!(
            "push {ss}",
            "push {rsp_val}",
            "push {rflags}",
            "push {cs}",
            "push {rip}",
            "iretq",
            ss = in(reg) frame.ss,
            rsp_val = in(reg) frame.rsp,
            rflags = in(reg) frame.rflags,
            cs = in(reg) frame.cs,
            rip = in(reg) frame.rip,
            options(noreturn),
        );
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use arch::{
    configure_syscall_msrs, install_trampoline, iretq_resume, rdmsr, trampoline_bytes, wrmsr,
};

#[cfg(test)]
mod tests {
    use core::mem::{align_of, size_of};

    use hv_abi::{HvCall, ProtFlags, PAGE_SIZE};

    use super::*;
    use crate::entry_area::{ENTRY_AREA_META_VA, ENTRY_AREA_VA, TOP_2GIB_BASE};

    fn sign_ext_abs32(va: u64) -> u64 {
        let lo = va as u32 as i32;
        lo as i64 as u64
    }

    #[test]
    fn msr_constants_match_architectural_addresses() {
        assert_eq!(IA32_EFER_MSR, 0xC000_0080);
        assert_eq!(IA32_STAR_MSR, 0xC000_0081);
        assert_eq!(IA32_LSTAR_MSR, 0xC000_0082);
        assert_eq!(IA32_FMASK_MSR, 0xC000_0084);
        assert_eq!(EFER_SCE, 1 << 0);
        assert_eq!(EFER_NXE, 1 << 11);
    }

    #[test]
    fn star_encoding_matches_hv04_gdt_selectors() {
        let star = star_value(HV_CODE64_SELECTOR, USER_DATA_SELECTOR).expect("valid HV04 STAR");
        assert_eq!(star, DEFAULT_IA32_STAR);
        assert_eq!(star & 0xFFFF_FFFF, 0);

        let syscall_cs = ((star >> 32) & 0xFFFF) as u16;
        let sysret_base = ((star >> 48) & 0xFFFF) as u16;
        assert_eq!(syscall_cs, HV_CODE64_SELECTOR);
        assert_eq!(syscall_cs + 8, HV_DATA_SELECTOR);
        assert_eq!((sysret_base + 8) | 3, USER_DATA_SELECTOR);
        assert_eq!((sysret_base + 16) | 3, USER_CODE64_SELECTOR);
        assert_eq!(validate_star_for_hv04(star), Ok(()));

        // Reject bad selectors / RPLs / underflow.
        assert_eq!(
            star_value(HV_CODE64_SELECTOR | 3, USER_DATA_SELECTOR),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            star_value(HV_DATA_SELECTOR, USER_DATA_SELECTOR),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            star_value(HV_CODE64_SELECTOR, USER_DATA_SELECTOR & !3),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            star_value(HV_CODE64_SELECTOR, USER_CODE64_SELECTOR),
            Err(HvStatus::Einval)
        );
        assert_eq!(star_value(HV_CODE64_SELECTOR, 0x03), Err(HvStatus::Einval));

        // Reject corrupted STAR values.
        assert_eq!(validate_star_for_hv04(star | 1), Err(HvStatus::Einval));
        assert_eq!(
            validate_star_for_hv04(star ^ (0x08u64 << 32)),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            validate_star_for_hv04(star ^ (0x08u64 << 48)),
            Err(HvStatus::Einval)
        );
    }

    #[test]
    fn fmask_clears_tf_if_df_ac_and_efer_sets_sce() {
        assert_eq!(SYSCALL_FMASK, (1 << 8) | (1 << 9) | (1 << 10) | (1 << 18));
        assert_eq!(SYSCALL_FMASK, 0x0004_0700);

        let all_set = u64::MAX;
        let masked = apply_fmask(all_set, SYSCALL_FMASK);
        assert_eq!(masked & RFLAGS_TF, 0);
        assert_eq!(masked & RFLAGS_IF, 0);
        assert_eq!(masked & RFLAGS_DF, 0);
        assert_eq!(masked & RFLAGS_AC, 0);
        // Unrelated bits remain untouched.
        assert_eq!(masked & RFLAGS_ALWAYS_1, RFLAGS_ALWAYS_1);
        assert_eq!(masked & RFLAGS_RF, RFLAGS_RF);
        assert_eq!(masked & RFLAGS_NT, RFLAGS_NT);
        assert_eq!(masked & RFLAGS_IOPL_MASK, RFLAGS_IOPL_MASK);
        assert_eq!(masked & 1, 1);

        let base_efer = EFER_NXE | (1 << 8) | (1 << 10); // NXE | LME | LMA
        assert_eq!(enable_efer_sce(base_efer), base_efer | EFER_SCE);
        assert_eq!(enable_efer_sce(base_efer | EFER_SCE), base_efer | EFER_SCE);
    }

    #[test]
    fn validate_sysret_frame_boundaries() {
        // Valid user RIP and RFLAGS combinations.
        assert_eq!(validate_sysret_frame(0, RFLAGS_IF), Ok(()));
        assert_eq!(
            validate_sysret_frame(0x0040_0000, RFLAGS_IF | RFLAGS_ALWAYS_1),
            Ok(())
        );
        assert_eq!(
            validate_sysret_frame(USER_VA_LIMIT - 1, RFLAGS_IF | RFLAGS_ALWAYS_1 | RFLAGS_DF),
            Ok(())
        );
        // ALU / ID flags are permitted.
        assert_eq!(
            validate_sysret_frame(0x1000, RFLAGS_IF | RFLAGS_ALWAYS_1 | 0x0020_08D5),
            Ok(())
        );

        // RIP boundaries: USER_VA_LIMIT, non-canonical hole, upper-half canonical.
        for bad_rip in [
            USER_VA_LIMIT,
            USER_VA_LIMIT + 1,
            0x0000_8000_0000_0000,
            0xFFFF_7FFF_FFFF_FFFF,
            0xFFFF_8000_0000_0000,
            ENTRY_AREA_VA,
            u64::MAX,
        ] {
            assert_eq!(
                validate_sysret_frame(bad_rip, RFLAGS_IF | RFLAGS_ALWAYS_1),
                Err(HvStatus::Einval),
                "rip={bad_rip:#x} must be rejected"
            );
        }

        // RFLAGS violations: IF=0, TF=1, RF=1, NT=1, AC=1, IOPL != 0.
        for bad_rflags in [
            RFLAGS_ALWAYS_1,
            0,
            RFLAGS_IF | RFLAGS_TF,
            RFLAGS_IF | RFLAGS_RF,
            RFLAGS_IF | RFLAGS_NT,
            RFLAGS_IF | RFLAGS_AC,
            RFLAGS_IF | (1 << 12),
            RFLAGS_IF | (2 << 12),
            RFLAGS_IF | (3 << 12),
        ] {
            assert_eq!(
                validate_sysret_frame(0x4000, bad_rflags),
                Err(HvStatus::Einval),
                "rflags={bad_rflags:#x} must be rejected"
            );
        }
    }

    #[test]
    fn validate_lstar_accepts_only_entry_area_trampoline() {
        assert_eq!(validate_lstar(ENTRY_AREA_TRAMPOLINE_VA), Ok(()));
        assert_eq!(
            validate_lstar(ENTRY_AREA_TRAMPOLINE_VA + 1),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            validate_lstar(ENTRY_AREA_TRAMPOLINE_VA + PAGE_SIZE),
            Err(HvStatus::Einval)
        );
        assert_eq!(validate_lstar(0x0020_0000), Err(HvStatus::Einval));
        assert_eq!(validate_lstar(0x0000_8000_0000_0000), Err(HvStatus::Einval));
    }

    #[test]
    fn trampoline_meta_offsets_and_abs32_addressing() {
        assert_eq!(META_OFF_HV_CR3, 0);
        assert_eq!(META_OFF_SAVED_GUEST_RSP, 8);
        assert_eq!(META_OFF_HV_STACK_TOP, 16);
        assert_eq!(META_OFF_CORE_ID, 24);

        for va in [
            ENTRY_AREA_TRAMPOLINE_VA,
            ENTRY_AREA_META_VA + META_OFF_HV_CR3 as u64,
            ENTRY_AREA_META_VA + META_OFF_SAVED_GUEST_RSP as u64,
            ENTRY_AREA_META_VA + META_OFF_HV_STACK_TOP as u64,
            ENTRY_AREA_META_VA + META_OFF_CORE_ID as u64,
            crate::entry_area::SYSCALL_STACK_TOP_VA,
        ] {
            assert!(va >= TOP_2GIB_BASE);
            assert!(is_canonical_va(va));
            assert_eq!(sign_ext_abs32(va), va);
        }
    }

    #[test]
    fn hypercall_regs_and_result_abi_layout() {
        assert_eq!(size_of::<HypercallRegs>(), 72);
        assert_eq!(align_of::<HypercallRegs>(), 8);
        assert_eq!(offset_of!(HypercallRegs, rax), 0);
        assert_eq!(offset_of!(HypercallRegs, rdi), 8);
        assert_eq!(offset_of!(HypercallRegs, rsi), 16);
        assert_eq!(offset_of!(HypercallRegs, rdx), 24);
        assert_eq!(offset_of!(HypercallRegs, r10), 32);
        assert_eq!(offset_of!(HypercallRegs, r8), 40);
        assert_eq!(offset_of!(HypercallRegs, r9), 48);
        assert_eq!(offset_of!(HypercallRegs, rcx), 56);
        assert_eq!(offset_of!(HypercallRegs, r11), 64);

        assert_eq!(size_of::<HypercallResult>(), 32);
        assert_eq!(align_of::<HypercallResult>(), 8);
        assert_eq!(offset_of!(HypercallResult, rax), 0);
        assert_eq!(offset_of!(HypercallResult, rdx), 8);
        assert_eq!(offset_of!(HypercallResult, rsi), 16);
        assert_eq!(offset_of!(HypercallResult, rdi), 24);

        assert_eq!(size_of::<IretqFrame>(), 40);
        assert_eq!(align_of::<IretqFrame>(), 8);
        assert_eq!(offset_of!(IretqFrame, rip), 0);
        assert_eq!(offset_of!(IretqFrame, cs), 8);
        assert_eq!(offset_of!(IretqFrame, rflags), 16);
        assert_eq!(offset_of!(IretqFrame, rsp), 24);
        assert_eq!(offset_of!(IretqFrame, ss), 32);
    }

    #[test]
    fn hypercall_dispatch_plumbing_and_default_enosys() {
        let call = HvCall::MmuMap {
            asid: 3,
            vaddr: 0x1000,
            gpa: 0x2000,
            prot: ProtFlags::READ.union(ProtFlags::WRITE),
        };
        let [rax, rdi, rsi, rdx, r10] = call.to_raw_regs();
        let regs = HypercallRegs {
            rax,
            rdi,
            rsi,
            rdx,
            r10,
            r8: 0xDEAD,
            r9: 0xBEEF,
            rcx: 0x0040_1234,
            r11: RFLAGS_IF | RFLAGS_ALWAYS_1,
        };
        assert_eq!(regs.as_raw_args(), call.to_raw_regs());
        assert_eq!(
            default_syscall_handler(&regs),
            HypercallResult::status(HvStatus::Enosys)
        );
        assert_eq!(
            default_syscall_handler(&regs).as_raw_outputs(),
            [HvStatus::Enosys.as_u64(), 0, 0, 0]
        );

        fn echo_handler(r: &HypercallRegs) -> HypercallResult {
            assert!(HvCall::from_raw_regs(r.as_raw_args()).is_ok());
            HypercallResult::with_outputs(HvStatus::Ok, 1, r.rsi, r.rdi)
        }

        let res = dispatch_hypercall_with(echo_handler, &regs);
        assert_eq!(res.as_raw_outputs(), [HvStatus::Ok.as_u64(), 1, 0x1000, 3]);

        // Verify global register/dispatch/clear lifecycle (single test to avoid races).
        clear_hypercall_handler();
        let mut out = HypercallResult::default();
        cvm_hv_syscall_dispatch(&mut out, &regs);
        assert_eq!(out, HypercallResult::status(HvStatus::Enosys));

        register_hypercall_handler(echo_handler);
        cvm_hv_syscall_dispatch(&mut out, &regs);
        assert_eq!(out.as_raw_outputs(), [HvStatus::Ok.as_u64(), 1, 0x1000, 3]);
        clear_hypercall_handler();
    }
}
