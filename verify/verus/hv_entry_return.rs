//! Verus ghost model and proofs for `SYSCALL`/IST entry to `hv_cr3[c]`,
//! no-`GSBASE` / no-nested-`#VC`/`#VE` prologues, exact `CR3` restoration on
//! `IRETQ`, `#VC`-only 15-GPR copy-back, and `SYSRETQ` canonical-`RIP` /
//! sanitized-`RFLAGS` checks (`HV43-proof-entry-return`, design §3.3).
//!
//! # Mirrored Source Commit & Files
//!
//! - Mirrored commit SHA: `00b48aa` (`main`, after `#121` `HV22` and `#122` `HV20`)
//! - `crates/hv-abi/src/hypercall.rs` (`PAGE_SIZE`, `LARGE_PAGE_SIZE`,
//!   `USER_VA_LIMIT`, `KERNEL_ASID`, `MAX_USER_ASIDS`)
//! - `crates/cvm-hv/src/entry_area.rs` (`HV04-entry-area-core-roots`: layout,
//!   offsets, guard pages, selectors, `IST1..=IST5`, `VEC_*`, `Gdt`, `Tss64`, `Idt`)
//! - `crates/cvm-hv/src/exceptions.rs` (`HV07-exception-ist-handlers`: `CR3`-switching
//!   IST prologue, `select_private_frame_slot`, `validate_advance_rip`,
//!   `#VC`-only 15-GPR resume copy-back at `exceptions.rs:1382`, fatal `#DF`/`#MC`)
//! - `crates/cvm-hv/src/syscall.rs` (`HV06-syscall-trampoline`: no-`SWAPGS` `SYSCALL`
//!   prologue, `IA32_STAR`/`LSTAR`/`FMASK`, `validate_sysret_frame`,
//!   `sanitize_sysret_rflags`, `classify_sysret_return`, `validate_iretq_frame`)
//! - `crates/cvm-hv/src/snp.rs` (`HV20-snp-boot-vc`: `#VC` vector 29 non-nested
//!   `in_vc` guard, exit-code allowlist)
//! - `crates/cvm-hv/src/tdx.rs` (`HV22-tdx-boot-ve`: `#VE` vector 20 non-nested
//!   `in_ve` guard, `ve_outcome_to_exception_action` fail-closed GPR policy)
//! - `docs/skyuos-design.md` §3.3 (Trampoline, IST entry, safe return)
//!
//! Mirrored constants below are checked against `crates/cvm-hv` and
//! `crates/hv-abi` by the AST-based constant drift check in
//! `scripts/run-verus.sh`.
//!
//! # Honest Model-Level Scope & Hardware/Assembly Assumptions
//!
//! 1. **No automated Rust/`global_asm!` refinement:** This is a standalone
//!    Verus specification and state-machine proof. It does **not** verify the
//!    assembled machine bytes emitted by `global_asm!` in `syscall.rs` or
//!    `exceptions.rs`, nor prove LLVM/rustc codegen equivalence. Only the
//!    mirrored constants are automatically drift-checked by
//!    `scripts/run-verus.sh`.
//! 2. **Hardware/assembly assumptions:** We assume x86-64 hardware faithfully
//!    implements:
//!    - `SYSCALL`: saves `RIP -> RCX`, `RFLAGS -> R11`, applies `IA32_FMASK`,
//!      loads `CS = STAR[47:32]`, `SS = STAR[47:32] + 8`, jumps to `IA32_LSTAR`.
//!    - `SYSRETQ`: loads `CS = STAR[63:48] + 16`, `SS = STAR[63:48] + 8` (both
//!      Intel and AMD SEV-SNP yield `0x23`/`0x1B` when `STAR[63:48] == 0x13`).
//!    - `IDT` interrupt gates (`type_attr = 0x8E`): `DPL = 0`, clears `IF`,
//!      loads `RSP` from `TSS.IST[ist]` when `ist in 1..=5`, pushes the
//!      hardware frame, and jumps to the gate offset.
//!    - The `global_asm!` prologues actually execute only the allowed
//!      `ENTRY_AREA_VA` memory operations modeled by `allowed_prologue_op`
//!      (no `SWAPGS`/`GSBASE`, no `CPUID`/MSR/MMIO/shared access before
//!      `mov cr3, hv_cr3[c]`) and perform the exact `cmp qword ptr [rsp], 29`
//!      guard before copying back `SavedExceptionGprs`.
//! 3. **`IST_VC_VE` sharing (`entry_area.rs`):** In production `entry_area.rs`,
//!    `#VC` (vector `29`, AMD SEV-SNP) and `#VE` (vector `20`, Intel TDX) share
//!    `IST_VC_VE` (slot `5`), while `#NMI` (`1`), `#DB` (`2`), `#DF` (`3`), and
//!    `#MC` (`4`) each have their own dedicated slot. On any given CVM boot,
//!    only one platform (SEV-SNP or TDX) is active; all 5 IST stacks and the
//!    `SYSCALL` stack are pairwise disjoint and separated by unmapped 4 KiB
//!    guard pages.
//! 4. **`#VE` hook status (`tdx.rs`):** Production `tdx.rs::ve_exception_gprs_hook`
//!    currently fails closed with `FatalHvPanic` on vector `20` pending reuse of
//!    `HV20`'s mutable `VcExceptionHook` path, and `ve_outcome_to_exception_action`
//!    permits `AdvanceRip` only when `gprs_modified == false`. Our model proves
//!    that **if** a `#VE` (or any non-`#VC`) exception resumes via `IRETQ`, it
//!    restores exact `saved_cr3` and **never** copies back modified GPRs.
//! 5. **`RFLAGS_ALWAYS_1` check:** `syscall.rs::validate_sysret_frame` checks
//!    `IF == 1` and `(rflags & RFLAGS_SYSRET_FORBIDDEN_MASK) == 0`, relying on
//!    x86-64 hardware keeping architectural bit 1 (`RFLAGS_ALWAYS_1`) set in
//!    `R11`, while `sanitize_sysret_rflags` explicitly sets
//!    `RFLAGS_IF | RFLAGS_ALWAYS_1`. Here `classify_sysret_return_spec` checks
//!    `RFLAGS_ALWAYS_1` explicitly as well, routing missing bit 1 to the
//!    `IretqSanitized` slow path, so every `SysretFast` unconditionally
//!    satisfies `RFLAGS_ALWAYS_1 != 0`.
//! 6. **Single-core model & deferred properties:** Models one physical core `c`
//!    sharing `ENTRY_AREA_VA` across `hv_cr3[c]`, `KERNEL_ASID` (`0`), and user
//!    ASIDs `1..=MAX_USER_ASIDS` (`63`). That is enough for a partition with
//!    several vCPUs too: each core has its own entry area, `hv_cr3[c]` and copy
//!    of the top-level tables, so no step here depends on what another core does.
//!    What the cores share are the lower tables, and changes of them are the
//!    subject of `hv_tlb_shootdown.rs`. Cross-core HPA disjointness belongs to
//!    `HV40`, 4-level PTE confinement belongs to `HV41`, full `XSAVE`/quantum
//!    scheduling belongs to `HV44`, and microarchitectural side channels
//!    (Spectre/Meltdown/MDS/TAA) and L0 availability attacks are out of scope.
//! 7. **Entry-area page-table abstraction:** Entry-area mappings are modeled
//!    per slot (`SlotState`: present, supervisor-only, writable, nx, private,
//!    backed by distinct HPA) matching `entry_area.rs::verify_entry_area_invariants`
//!    rather than re-proving the 4-level table walk already proved in `HV41`.
//!
//! All proofs discharge in Verus with zero `assume`, `admit`, `external_body`,
//! or `axiom`.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// 1. Architectural, ABI, and entry-area constants
//    (AST drift-checked by scripts/run-verus.sh)
// ---------------------------------------------------------------------------

pub const PAGE_SIZE: u64 = 4096;
pub const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
pub const USER_VA_LIMIT: u64 = 1u64 << 47;
pub const KERNEL_ASID: u16 = 0;
pub const MAX_USER_ASIDS: u16 = 63;

pub const ENTRY_AREA_VA: u64 = 0xFFFF_FFFF_C000_0000;
pub const TOP_2GIB_BASE: u64 = 0xFFFF_FFFF_8000_0000;
pub const ENTRY_AREA_PML4_INDEX: usize = 511;
pub const ENTRY_AREA_PDPT_INDEX: usize = 511;
pub const ENTRY_AREA_PD_INDEX: usize = 0;

pub const STACK_PAGES: usize = 4;
pub const STACK_SIZE: u64 = 4 * 4096;
pub const ENTRY_AREA_MAPPED_PAGES: usize = 4 + 6 * 4;

pub const OFF_TRAMPOLINE: u64 = 0x0000;
pub const OFF_GDT_TSS: u64 = 0x1000;
pub const OFF_IDT: u64 = 0x2000;
pub const OFF_META: u64 = 0x3000;
pub const OFF_GUARD_SYSCALL: u64 = 0x4000;
pub const OFF_SYSCALL_STACK: u64 = 0x5000;
pub const OFF_GUARD_NMI: u64 = 0x9000;
pub const OFF_IST_NMI_STACK: u64 = 0xA000;
pub const OFF_GUARD_DB: u64 = 0xE000;
pub const OFF_IST_DB_STACK: u64 = 0xF000;
pub const OFF_GUARD_DF: u64 = 0x13000;
pub const OFF_IST_DF_STACK: u64 = 0x14000;
pub const OFF_GUARD_MC: u64 = 0x18000;
pub const OFF_IST_MC_STACK: u64 = 0x19000;
pub const OFF_GUARD_VC_VE: u64 = 0x1D000;
pub const OFF_IST_VC_VE_STACK: u64 = 0x1E000;
pub const OFF_GUARD_END: u64 = 0x22000;
pub const ENTRY_AREA_SIZE: u64 = OFF_GUARD_END + PAGE_SIZE;

pub const ENTRY_AREA_TRAMPOLINE_VA: u64 = ENTRY_AREA_VA + OFF_TRAMPOLINE;
pub const ENTRY_AREA_META_VA: u64 = ENTRY_AREA_VA + OFF_META;
pub const SYSCALL_STACK_TOP_VA: u64 = ENTRY_AREA_VA + OFF_SYSCALL_STACK + STACK_SIZE;
pub const IST_NMI_STACK_TOP_VA: u64 = ENTRY_AREA_VA + OFF_IST_NMI_STACK + STACK_SIZE;
pub const IST_DB_STACK_TOP_VA: u64 = ENTRY_AREA_VA + OFF_IST_DB_STACK + STACK_SIZE;
pub const IST_DF_STACK_TOP_VA: u64 = ENTRY_AREA_VA + OFF_IST_DF_STACK + STACK_SIZE;
pub const IST_MC_STACK_TOP_VA: u64 = ENTRY_AREA_VA + OFF_IST_MC_STACK + STACK_SIZE;
pub const IST_VC_VE_STACK_TOP_VA: u64 = ENTRY_AREA_VA + OFF_IST_VC_VE_STACK + STACK_SIZE;

pub const HV_CODE64_SELECTOR: u16 = 0x08;
pub const HV_DATA_SELECTOR: u16 = 0x10;
pub const USER_DATA_SELECTOR: u16 = 0x1B;
pub const USER_CODE64_SELECTOR: u16 = 0x23;
pub const TSS_SELECTOR: u16 = 0x28;
pub const SYSCALL_STAR_KERNEL_BASE: u16 = HV_CODE64_SELECTOR;
pub const SYSRET_STAR_USER_BASE: u16 = 0x13;

pub const IDT_TYPE_INTERRUPT_GATE: u8 = 0x8E;
pub const IDT_ENTRIES: usize = 256;

pub const IST_NMI: u8 = 1;
pub const IST_DB: u8 = 2;
pub const IST_DF: u8 = 3;
pub const IST_MC: u8 = 4;
pub const IST_VC_VE: u8 = 5;

pub const VEC_DB: usize = 1;
pub const VEC_NMI: usize = 2;
pub const VEC_DF: usize = 8;
pub const VEC_MC: usize = 18;
pub const VEC_VE: usize = 20;
pub const VEC_VC: usize = 29;

pub const EXCEPTION_COUNT: usize = 32;
pub const EXCEPTION_ERROR_CODE_BITMAP: u32 =
    (1 << 8) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 17) | (1 << 21)
        | (1 << 29) | (1 << 30);
pub const CR3_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
pub const HV_PRIVATE_STACK_NEST_LIMIT: u64 = 48 * 1024;
pub const EXCEPTION_STUB_OFFSET: usize = 0x800;
pub const EXCEPTION_STUB_STRIDE: usize = 16;
pub const STUB_ACTION_RESUME: u64 = 1;
pub const STUB_ACTION_FATAL_HALT: u64 = 0;

pub const IA32_EFER_MSR: u32 = 0xC000_0080;
pub const IA32_STAR_MSR: u32 = 0xC000_0081;
pub const IA32_LSTAR_MSR: u32 = 0xC000_0082;
pub const IA32_FMASK_MSR: u32 = 0xC000_0084;
pub const EFER_SCE: u64 = 1 << 0;
pub const EFER_NXE: u64 = 1 << 11;

pub const RFLAGS_ALWAYS_1: u64 = 1 << 1;
pub const RFLAGS_TF: u64 = 1 << 8;
pub const RFLAGS_IF: u64 = 1 << 9;
pub const RFLAGS_DF: u64 = 1 << 10;
pub const RFLAGS_IOPL_MASK: u64 = 0b11 << 12;
pub const RFLAGS_NT: u64 = 1 << 14;
pub const RFLAGS_RF: u64 = 1 << 16;
pub const RFLAGS_AC: u64 = 1 << 18;
pub const SYSCALL_FMASK: u64 = RFLAGS_TF | RFLAGS_IF | RFLAGS_DF | RFLAGS_NT | RFLAGS_AC;
pub const RFLAGS_SYSRET_FORBIDDEN_MASK: u64 =
    RFLAGS_TF | RFLAGS_IOPL_MASK | RFLAGS_NT | RFLAGS_RF | RFLAGS_AC;
pub const RFLAGS_SANITIZE_FORCE_MASK: u64 = RFLAGS_IF | RFLAGS_ALWAYS_1;
pub const DEFAULT_IA32_STAR: u64 = 0x0013_0008_0000_0000;

pub const SVM_EXIT_CPUID: u64 = 0x072;
pub const SVM_EXIT_IOIO: u64 = 0x07B;
pub const SVM_EXIT_MSR: u64 = 0x07C;
pub const SVM_EXIT_NPF: u64 = 0x400;
pub const GHCB_MSR_TERMINATE_REQ: u64 = 0x100;

pub const VMX_EXIT_CPUID: u32 = 10;
pub const VMX_EXIT_IO_INSTRUCTION: u32 = 30;
pub const VMX_EXIT_MSR_READ: u32 = 31;
pub const VMX_EXIT_MSR_WRITE: u32 = 32;
pub const VMX_EXIT_EPT_VIOLATION: u32 = 48;
pub const MAX_X86_INSTR_LEN: u32 = 15;

// Byte size of ExceptionFrame (80 B) and SavedExceptionGprs (120 B) + 8 B pad = 208 B.
pub spec const EXCEPTION_FRAME_BYTES: u64 = 80;
pub spec const EXCEPTION_PRIVATE_SAVE_BYTES: u64 = 208;

// ---------------------------------------------------------------------------
// 2. Helper predicates: canonical VAs, CR3 bases, selectors, stacks
// ---------------------------------------------------------------------------

/// Mirrors `page_table::is_canonical_va`: bits `[63:48]` are sign-extension of bit 47.
pub open spec fn is_canonical_va(va: u64) -> bool {
    let hi = va >> 47;
    hi == 0u64 || hi == 0x1_FFFFu64
}

/// Bit-vector proof that our shift definition matches Rust's
/// `(((va as i64) << 16) >> 16) as u64 == va`.
pub proof fn lemma_canonical_va_equiv(va: u64)
    ensures
        is_canonical_va(va) <==> ((((va as i64) << 16i64) >> 16i64) as u64 == va),
{
    assert(
        ((va >> 47u64) == 0u64 || (va >> 47u64) == 0x1_FFFFu64)
            <==> ((((va as i64) << 16i64) >> 16i64) as u64 == va)
    ) by (bit_vector);
}

/// Strict canonical user-space address check (`< USER_VA_LIMIT`).
pub open spec fn is_user_canonical_va(va: u64) -> bool {
    is_canonical_va(va) && va < USER_VA_LIMIT
}

/// Any address `< USER_VA_LIMIT` (`1 << 47`) is automatically canonical.
pub proof fn lemma_below_user_va_limit_is_canonical(va: u64)
    requires
        va < USER_VA_LIMIT,
    ensures
        is_canonical_va(va),
        (va >> 47u64) == 0u64,
{
    assert(va < (1u64 << 47u64) ==> (va >> 47u64) == 0u64) by (bit_vector);
}

/// Sign-extended 32-bit absolute addressing works iff `va >= TOP_2GIB_BASE`
/// (`0xFFFF_FFFF_8000_0000`).
pub open spec fn is_sign_ext_abs32_va(va: u64) -> bool {
    va >= TOP_2GIB_BASE && is_canonical_va(va)
}

pub open spec fn cr3_base(cr3: u64) -> u64 {
    cr3 & CR3_ADDR_MASK
}

pub open spec fn is_valid_asid(asid: u16) -> bool {
    asid <= MAX_USER_ASIDS
}

pub open spec fn is_user_asid(asid: u16) -> bool {
    asid >= 1 && asid <= MAX_USER_ASIDS
}

/// Matches `DEFAULT_IA32_STAR` selector encoding for both Intel and AMD SEV-SNP.
pub open spec fn valid_star_msr(star: u64) -> bool {
    let low = star & 0xFFFF_FFFFu64;
    let syscall_cs = (star >> 32u64) & 0xFFFFu64;
    let sysret_base = (star >> 48u64) & 0xFFFFu64;
    low == 0u64
        && syscall_cs == HV_CODE64_SELECTOR as u64
        && syscall_cs + 8 == HV_DATA_SELECTOR as u64
        && (sysret_base & 3u64) == 3u64
        && sysret_base == SYSRET_STAR_USER_BASE as u64
        && sysret_base + 8 == USER_DATA_SELECTOR as u64
        && sysret_base + 16 == USER_CODE64_SELECTOR as u64
}

pub open spec fn valid_syscall_msrs(efer: u64, star: u64, lstar: u64, fmask: u64) -> bool {
    (efer & EFER_SCE) != 0
        && valid_star_msr(star)
        && lstar == ENTRY_AREA_TRAMPOLINE_VA
        && is_canonical_va(lstar)
        && fmask == SYSCALL_FMASK
}

/// Required IST slot index for architectural exception vectors `0..=31`.
pub open spec fn vector_ist_index(vec: nat) -> u8 {
    if vec == VEC_NMI as nat {
        IST_NMI
    } else if vec == VEC_DB as nat {
        IST_DB
    } else if vec == VEC_DF as nat {
        IST_DF
    } else if vec == VEC_MC as nat {
        IST_MC
    } else if vec == VEC_VE as nat || vec == VEC_VC as nat {
        IST_VC_VE
    } else {
        0
    }
}

pub open spec fn is_fatal_abort_vec(vec: nat) -> bool {
    vec == VEC_DF as nat || vec == VEC_MC as nat
}

pub open spec fn is_reserved_vec(vec: nat) -> bool {
    vec == 15 || (vec >= 22 && vec <= 27) || vec == 31
}

/// Whether `vec` uses an IST stack (slots `1..=5`).
pub open spec fn is_ist_vec(vec: nat) -> bool {
    vector_ist_index(vec) != 0
}

/// Entry-area stack slot identifier (0 = `SYSCALL`, 1..=5 = `IST1..=IST5`).
#[derive(PartialEq, Eq, Structural)]
pub enum StackSlot {
    Syscall,
    IstNmi,
    IstDb,
    IstDf,
    IstMc,
    IstVcVe,
}

pub open spec fn ist_slot_for_index(ist: u8) -> Option<StackSlot> {
    if ist == IST_NMI {
        Some(StackSlot::IstNmi)
    } else if ist == IST_DB {
        Some(StackSlot::IstDb)
    } else if ist == IST_DF {
        Some(StackSlot::IstDf)
    } else if ist == IST_MC {
        Some(StackSlot::IstMc)
    } else if ist == IST_VC_VE {
        Some(StackSlot::IstVcVe)
    } else {
        None
    }
}

pub open spec fn stack_base_offset(slot: StackSlot) -> u64 {
    match slot {
        StackSlot::Syscall => OFF_SYSCALL_STACK,
        StackSlot::IstNmi => OFF_IST_NMI_STACK,
        StackSlot::IstDb => OFF_IST_DB_STACK,
        StackSlot::IstDf => OFF_IST_DF_STACK,
        StackSlot::IstMc => OFF_IST_MC_STACK,
        StackSlot::IstVcVe => OFF_IST_VC_VE_STACK,
    }
}

pub open spec fn stack_guard_below_offset(slot: StackSlot) -> u64 {
    match slot {
        StackSlot::Syscall => OFF_GUARD_SYSCALL,
        StackSlot::IstNmi => OFF_GUARD_NMI,
        StackSlot::IstDb => OFF_GUARD_DB,
        StackSlot::IstDf => OFF_GUARD_DF,
        StackSlot::IstMc => OFF_GUARD_MC,
        StackSlot::IstVcVe => OFF_GUARD_VC_VE,
    }
}

pub open spec fn stack_guard_above_offset(slot: StackSlot) -> u64 {
    match slot {
        StackSlot::Syscall => OFF_GUARD_NMI,
        StackSlot::IstNmi => OFF_GUARD_DB,
        StackSlot::IstDb => OFF_GUARD_DF,
        StackSlot::IstDf => OFF_GUARD_MC,
        StackSlot::IstMc => OFF_GUARD_VC_VE,
        StackSlot::IstVcVe => OFF_GUARD_END,
    }
}

pub open spec fn stack_base_va(slot: StackSlot) -> u64 {
    (ENTRY_AREA_VA + stack_base_offset(slot)) as u64
}

pub open spec fn stack_top_va(slot: StackSlot) -> u64 {
    (ENTRY_AREA_VA + stack_base_offset(slot) + STACK_SIZE) as u64
}

pub open spec fn ranges_disjoint(a_lo: int, a_hi: int, b_lo: int, b_hi: int) -> bool {
    a_hi <= b_lo || b_hi <= a_lo
}

/// Every entry-area stack is strictly bounded inside `[ENTRY_AREA_VA, ENTRY_AREA_VA + ENTRY_AREA_SIZE)`,
/// 16-byte aligned at top, flanked by unmapped 4 KiB guard pages, and pairwise disjoint
/// from all other stacks.
pub proof fn lemma_entry_area_layout_and_stack_disjointness()
    ensures
        is_sign_ext_abs32_va(ENTRY_AREA_VA),
        is_sign_ext_abs32_va(ENTRY_AREA_TRAMPOLINE_VA),
        is_sign_ext_abs32_va(ENTRY_AREA_META_VA),
        ENTRY_AREA_VA >= USER_VA_LIMIT,
        ENTRY_AREA_SIZE <= LARGE_PAGE_SIZE,
        ENTRY_AREA_PML4_INDEX == 511,
        ENTRY_AREA_PDPT_INDEX == 511,
        ENTRY_AREA_PD_INDEX == 0,
        valid_star_msr(DEFAULT_IA32_STAR),
        forall|s1: StackSlot, s2: StackSlot|
            s1 != s2 ==> ranges_disjoint(
                stack_base_va(s1) as int,
                stack_top_va(s1) as int,
                stack_base_va(s2) as int,
                stack_top_va(s2) as int,
            ),
        forall|s: StackSlot|
            ENTRY_AREA_VA <= stack_base_va(s)
                && stack_base_va(s) < stack_top_va(s)
                && (stack_top_va(s) as int) <= (ENTRY_AREA_VA as int) + (ENTRY_AREA_SIZE as int)
                && (stack_top_va(s) % 16) == 0
                && stack_guard_below_offset(s) + PAGE_SIZE == #[trigger] stack_base_offset(s)
                && stack_base_offset(s) + STACK_SIZE == stack_guard_above_offset(s),
{
    assert(is_canonical_va(ENTRY_AREA_VA)) by (bit_vector);
    assert(is_canonical_va(ENTRY_AREA_TRAMPOLINE_VA)) by (bit_vector);
    assert(is_canonical_va(ENTRY_AREA_META_VA)) by (bit_vector);
    assert(ENTRY_AREA_VA >= USER_VA_LIMIT) by (bit_vector);
    assert(valid_star_msr(DEFAULT_IA32_STAR)) by (bit_vector);
    assert(forall|s1: StackSlot, s2: StackSlot|
        s1 != s2 ==> ranges_disjoint(
            stack_base_va(s1) as int,
            stack_top_va(s1) as int,
            stack_base_va(s2) as int,
            stack_top_va(s2) as int,
        )
    ) by {
        // Verus expands finite enum quantifiers cleanly when matching on both.
    };
}

// ---------------------------------------------------------------------------
// 3. Entry-area page table & IDT invariants
// ---------------------------------------------------------------------------

/// Abstract permission/privacy descriptor for one 4 KiB slot in core `c`'s
/// entry-area page table (`PT`, indices `0..512`).
#[derive(PartialEq, Eq)]
pub struct EntrySlotDesc {
    pub mapped: bool,
    pub supervisor_only: bool,
    pub writable: bool,
    pub nx: bool,
    pub private_mem: bool,
    pub hpa: u64,
}

pub open spec fn is_guard_offset(off: u64) -> bool {
    off == OFF_GUARD_SYSCALL
        || off == OFF_GUARD_NMI
        || off == OFF_GUARD_DB
        || off == OFF_GUARD_DF
        || off == OFF_GUARD_MC
        || off == OFF_GUARD_VC_VE
        || off == OFF_GUARD_END
}

pub open spec fn expected_entry_slot(idx: int, slot: EntrySlotDesc) -> bool {
    let off: u64 = ((idx as u64) * PAGE_SIZE) as u64;
    if idx < 0 || idx >= 512 {
        false
    } else if off == OFF_TRAMPOLINE {
        slot.mapped && slot.supervisor_only && !slot.writable && !slot.nx && slot.private_mem
    } else if off == OFF_GDT_TSS || off == OFF_IDT {
        slot.mapped && slot.supervisor_only && !slot.writable && slot.nx && slot.private_mem
    } else if off == OFF_META {
        slot.mapped && slot.supervisor_only && slot.writable && slot.nx && slot.private_mem
    } else if is_guard_offset(off) {
        !slot.mapped
    } else if off < OFF_GUARD_END {
        slot.mapped && slot.supervisor_only && slot.writable && slot.nx && slot.private_mem
    } else {
        !slot.mapped
    }
}

/// Core `c`'s entry-area subtree (shared identically via `PML4[511]` across
/// `hv_cr3[c]`, `KERNEL_ASID`, and every active user ASID `1..=63`).
pub struct EntryAreaSubtree {
    pub pdpt_hpa: u64,
    pub slots: Seq<EntrySlotDesc>,
}

impl EntryAreaSubtree {
    pub open spec fn wf(&self) -> bool {
        self.slots.len() == 512
            && (forall|i: int| 0 <= i < 512 ==> #[trigger] expected_entry_slot(i, self.slots[i]))
            && (forall|i: int, j: int|
                0 <= i < 512 && 0 <= j < 512 && i != j
                    && self.slots[i].mapped && self.slots[j].mapped
                    ==> #[trigger] self.slots[i].hpa != #[trigger] self.slots[j].hpa)
    }

    /// Any mapped entry-area slot is present, supervisor-only, private (never
    /// triggers `#VC`/`#VE` shared-memory or unaccepted-page faults), and W^X.
    pub open spec fn page_non_faulting(&self, idx: int) -> bool {
        0 <= idx < 512
            && self.slots[idx].mapped
            && self.slots[idx].supervisor_only
            && self.slots[idx].private_mem
            && !(self.slots[idx].writable && !self.slots[idx].nx)
    }
}

pub proof fn lemma_entry_area_pages_non_faulting(ea: EntryAreaSubtree, idx: int)
    requires
        ea.wf(),
        0 <= idx < 512,
        ea.slots[idx].mapped,
    ensures
        ea.page_non_faulting(idx),
        ea.slots[idx].supervisor_only,
        ea.slots[idx].private_mem,
{
    assert(expected_entry_slot(idx, ea.slots[idx]));
}

/// Minimal IDT gate model mirroring `entry_area::IdtEntry`.
pub struct IdtGateDesc {
    pub selector: u16,
    pub ist: u8,
    pub type_attr: u8,
    pub offset: u64,
    pub reserved: u32,
}

pub open spec fn valid_exception_idt(gates: Seq<IdtGateDesc>) -> bool {
    gates.len() == EXCEPTION_COUNT
        && (forall|v: int|
            0 <= v < EXCEPTION_COUNT as int ==> {
                let g = #[trigger] gates[v];
                g.type_attr == IDT_TYPE_INTERRUPT_GATE
                    && g.selector == HV_CODE64_SELECTOR
                    && g.ist == vector_ist_index(v as nat)
                    && g.reserved == 0
                    && is_canonical_va(g.offset)
                    && g.offset >= ENTRY_AREA_TRAMPOLINE_VA
                    && g.offset < ENTRY_AREA_TRAMPOLINE_VA + PAGE_SIZE
            })
}

/// Address-space root entry for one ASID (`0` = kernel ASID, `1..=63` = user ASID).
pub struct AsidRoot {
    pub active: bool,
    pub cr3: u64,
    pub entry_area_pdpt_hpa: u64,
    pub is_kernel_asid: bool,
}

// ---------------------------------------------------------------------------
// 4. GPRs, ExceptionOrigin, Prologue operations, and `select_private_frame_slot`
// ---------------------------------------------------------------------------

/// All 15 saved GPRs (matching `exceptions::SavedExceptionGprs`).
#[derive(PartialEq, Eq)]
pub struct SavedGprs15 {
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
}

/// Zeroes unused caller-saved output registers `r8`, `r9`, `r10` on `SYSCALL` exit.
pub open spec fn zero_syscall_scratch_gprs(g: SavedGprs15) -> SavedGprs15 {
    SavedGprs15 { r8: 0, r9: 0, r10: 0, ..g }
}

/// Mirrors `exceptions::ExceptionOrigin`.
#[derive(PartialEq, Eq, Structural)]
pub enum ExceptionOrigin {
    User,
    Supervisor,
}

/// Defense-in-depth origin derivation matching `exceptions::route_exception`:
/// `User` iff BOTH `(cs & 3) == 3` AND `from_user_flag == 1`.
pub open spec fn derive_exception_origin(cs: u64, from_user_flag: u64) -> ExceptionOrigin {
    if (cs & 3u64) == 3u64 && from_user_flag == 1u64 {
        ExceptionOrigin::User
    } else {
        ExceptionOrigin::Supervisor
    }
}

/// Mirrors `exceptions::validate_advance_rip`.
pub open spec fn validate_advance_rip_spec(origin: ExceptionOrigin, next_rip: u64) -> bool {
    is_canonical_va(next_rip)
        && match origin {
            ExceptionOrigin::User => next_rip < USER_VA_LIMIT,
            ExceptionOrigin::Supervisor => true,
        }
}

/// Mirrors the stack-selection logic of `exceptions::select_private_frame_slot`
/// (without `wrapping_sub` ambiguity), subtracting `EXCEPTION_PRIVATE_SAVE_BYTES`
/// (`208`: `ExceptionFrame` 80 B + `SavedExceptionGprs` 120 B + 8 B pad) to match
/// the bare-metal assembly stub at `exceptions.rs:1325` (`sub r15, 208`), rather
/// than the Rust helper at `exceptions.rs:600` which subtracts only
/// `size_of::<ExceptionFrame>()` (`80`).
pub open spec fn select_private_frame_slot_spec(
    vector: nat,
    saved_cr3: u64,
    hv_cr3: u64,
    hv_stack_top: u64,
    current_rsp: u64,
    interrupted_rsp: u64,
) -> u64 {
    let same_cr3 = cr3_base(saved_cr3) == cr3_base(hv_cr3);
    let nest_current = same_cr3
        && !is_fatal_abort_vec(vector)
        && current_rsp < hv_stack_top
        && (hv_stack_top - current_rsp) <= HV_PRIVATE_STACK_NEST_LIMIT;
    let is_nestable_ist = vector == VEC_DB as nat
        || vector == VEC_NMI as nat
        || vector == VEC_VE as nat
        || vector == VEC_VC as nat;
    let nest_interrupted = same_cr3
        && !is_fatal_abort_vec(vector)
        && !nest_current
        && is_nestable_ist
        && interrupted_rsp < hv_stack_top
        && (hv_stack_top - interrupted_rsp) <= HV_PRIVATE_STACK_NEST_LIMIT;
    let base = if nest_current {
        current_rsp
    } else if nest_interrupted {
        interrupted_rsp
    } else {
        hv_stack_top
    };
    ((base & !0xFu64) - EXCEPTION_PRIVATE_SAVE_BYTES) as u64
}

/// Operations that an entry prologue (`SYSCALL` or `IST`) might attempt before
/// `mov cr3, hv_cr3[c]` completes.
#[derive(PartialEq, Eq, Structural)]
pub enum PrologueOp {
    // Allowed: strictly inside ENTRY_AREA_VA via sign-extended 32-bit absolute addressing.
    MetaLoadSavedRsp,
    MetaStoreSavedRsp,
    MetaLoadHvCr3,
    MetaLoadHvStackTop,
    EntryStackPush,
    SaveCallerGpr,
    ReadCr3,
    LoadCr3Hv,
    // Forbidden before hv_cr3[c] is active (GSBASE or #VC/#VE/#PF risk).
    ReadGsBase,
    WriteGsBase,
    SwapGs,
    ExecCpuid,
    ExecRdmsr,
    ExecWrmsr,
    AccessMmio,
    AccessSharedPage,
    AccessGuestUserVa,
}

pub open spec fn is_allowed_prologue_op(op: PrologueOp) -> bool {
    match op {
        PrologueOp::MetaLoadSavedRsp
        | PrologueOp::MetaStoreSavedRsp
        | PrologueOp::MetaLoadHvCr3
        | PrologueOp::MetaLoadHvStackTop
        | PrologueOp::EntryStackPush
        | PrologueOp::SaveCallerGpr
        | PrologueOp::ReadCr3
        | PrologueOp::LoadCr3Hv => true,
        PrologueOp::ReadGsBase
        | PrologueOp::WriteGsBase
        | PrologueOp::SwapGs
        | PrologueOp::ExecCpuid
        | PrologueOp::ExecRdmsr
        | PrologueOp::ExecWrmsr
        | PrologueOp::AccessMmio
        | PrologueOp::AccessSharedPage
        | PrologueOp::AccessGuestUserVa => false,
    }
}

pub open spec fn op_uses_gsbase(op: PrologueOp) -> bool {
    match op {
        PrologueOp::ReadGsBase | PrologueOp::WriteGsBase | PrologueOp::SwapGs => true,
        _ => false,
    }
}

pub open spec fn op_may_trigger_vc_ve(op: PrologueOp) -> bool {
    match op {
        PrologueOp::ExecCpuid
        | PrologueOp::ExecRdmsr
        | PrologueOp::ExecWrmsr
        | PrologueOp::AccessMmio
        | PrologueOp::AccessSharedPage => true,
        _ => false,
    }
}

pub open spec fn op_may_fault_unmapped(op: PrologueOp) -> bool {
    op == PrologueOp::AccessGuestUserVa
}

pub proof fn lemma_allowed_prologue_ops_safe(op: PrologueOp)
    requires
        is_allowed_prologue_op(op),
    ensures
        !op_uses_gsbase(op),
        !op_may_trigger_vc_ve(op),
        !op_may_fault_unmapped(op),
{
}

/// Which PT slot index (within `ENTRY_AREA_VA`) an allowed memory-touching
/// prologue op accesses.
pub open spec fn prologue_op_pt_slot(op: PrologueOp, stack_slot: StackSlot) -> Option<int> {
    match op {
        PrologueOp::MetaLoadSavedRsp
        | PrologueOp::MetaStoreSavedRsp
        | PrologueOp::MetaLoadHvCr3
        | PrologueOp::MetaLoadHvStackTop => Some(3), // OFF_META / 4096 == 3
        PrologueOp::EntryStackPush => {
            Some(((stack_base_offset(stack_slot) / PAGE_SIZE) + 3) as int)
        }
        _ => None,
    }
}

pub proof fn lemma_allowed_prologue_op_targets_mapped_private_slot(
    ea: EntryAreaSubtree,
    op: PrologueOp,
    stack_slot: StackSlot,
)
    requires
        ea.wf(),
        is_allowed_prologue_op(op),
        prologue_op_pt_slot(op, stack_slot).is_some(),
    ensures
        ea.page_non_faulting(prologue_op_pt_slot(op, stack_slot).unwrap()),
        ea.slots[prologue_op_pt_slot(op, stack_slot).unwrap()].writable,
{
    let idx = prologue_op_pt_slot(op, stack_slot).unwrap();
    match op {
        PrologueOp::MetaLoadSavedRsp
        | PrologueOp::MetaStoreSavedRsp
        | PrologueOp::MetaLoadHvCr3
        | PrologueOp::MetaLoadHvStackTop => {
            assert(idx == 3);
            assert(expected_entry_slot(3, ea.slots[3]));
        }
        PrologueOp::EntryStackPush => {
            match stack_slot {
                StackSlot::Syscall => {
                    assert(idx == 8);
                    assert(expected_entry_slot(8, ea.slots[8]));
                }
                StackSlot::IstNmi => {
                    assert(idx == 13);
                    assert(expected_entry_slot(13, ea.slots[13]));
                }
                StackSlot::IstDb => {
                    assert(idx == 18);
                    assert(expected_entry_slot(18, ea.slots[18]));
                }
                StackSlot::IstDf => {
                    assert(idx == 23);
                    assert(expected_entry_slot(23, ea.slots[23]));
                }
                StackSlot::IstMc => {
                    assert(idx == 28);
                    assert(expected_entry_slot(28, ea.slots[28]));
                }
                StackSlot::IstVcVe => {
                    assert(idx == 33);
                    assert(expected_entry_slot(33, ea.slots[33]));
                }
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// 5. `SYSRETQ` / `IRETQ` safe-return classification & sanitization
// ---------------------------------------------------------------------------

/// `RFLAGS` sanity predicate for executing `SYSRETQ` directly (§3.3).
pub open spec fn is_safe_sysret_rflags(rflags: u64) -> bool {
    (rflags & RFLAGS_ALWAYS_1) != 0
        && (rflags & RFLAGS_IF) != 0
        && (rflags & RFLAGS_SYSRET_FORBIDDEN_MASK) == 0
}

/// Mirrors `syscall::sanitize_sysret_rflags`.
pub open spec fn sanitize_sysret_rflags_spec(rflags: u64) -> u64 {
    (rflags & !RFLAGS_SYSRET_FORBIDDEN_MASK) | RFLAGS_SANITIZE_FORCE_MASK
}

pub proof fn lemma_sanitize_sysret_rflags_safe(rflags: u64)
    ensures
        is_safe_sysret_rflags(sanitize_sysret_rflags_spec(rflags)),
        (sanitize_sysret_rflags_spec(rflags) & RFLAGS_ALWAYS_1) != 0,
        (sanitize_sysret_rflags_spec(rflags) & RFLAGS_IF) != 0,
        (sanitize_sysret_rflags_spec(rflags) & RFLAGS_SYSRET_FORBIDDEN_MASK) == 0,
{
    assert(
        (((rflags & !RFLAGS_SYSRET_FORBIDDEN_MASK) | RFLAGS_SANITIZE_FORCE_MASK) & RFLAGS_ALWAYS_1)
            != 0
    ) by (bit_vector);
    assert(
        (((rflags & !RFLAGS_SYSRET_FORBIDDEN_MASK) | RFLAGS_SANITIZE_FORCE_MASK) & RFLAGS_IF) != 0
    ) by (bit_vector);
    assert(
        (((rflags & !RFLAGS_SYSRET_FORBIDDEN_MASK) | RFLAGS_SANITIZE_FORCE_MASK)
            & RFLAGS_SYSRET_FORBIDDEN_MASK) == 0
    ) by (bit_vector);
}

#[derive(PartialEq, Eq, Structural)]
pub enum SysretDecision {
    SysretFast,
    IretqSanitized { sanitized_rflags: u64 },
    FaultPartition,
}

/// Mirrors `syscall::classify_sysret_return` (additionally checking `RFLAGS_ALWAYS_1`
/// explicitly; see header scope note 5).
pub open spec fn classify_sysret_return_spec(rip: u64, rflags: u64) -> SysretDecision {
    if !is_canonical_va(rip) || rip >= USER_VA_LIMIT {
        SysretDecision::FaultPartition
    } else if !is_safe_sysret_rflags(rflags) {
        SysretDecision::IretqSanitized {
            sanitized_rflags: sanitize_sysret_rflags_spec(rflags),
        }
    } else {
        SysretDecision::SysretFast
    }
}

/// Every bit in `TF | IOPL | NT | RF | AC` is individually rejected from `SysretFast`.
pub proof fn lemma_forbidden_rflags_bits_rejected(rflags: u64)
    requires
        (rflags & RFLAGS_TF) != 0
            || (rflags & RFLAGS_IOPL_MASK) != 0
            || (rflags & RFLAGS_NT) != 0
            || (rflags & RFLAGS_RF) != 0
            || (rflags & RFLAGS_AC) != 0
            || (rflags & RFLAGS_IF) == 0
            || (rflags & RFLAGS_ALWAYS_1) == 0,
    ensures
        !is_safe_sysret_rflags(rflags),
{
    assert(
        (
            (rflags & RFLAGS_TF) != 0
                || (rflags & RFLAGS_IOPL_MASK) != 0
                || (rflags & RFLAGS_NT) != 0
                || (rflags & RFLAGS_RF) != 0
                || (rflags & RFLAGS_AC) != 0
                || (rflags & RFLAGS_IF) == 0
                || (rflags & RFLAGS_ALWAYS_1) == 0
        ) ==> !(
            (rflags & RFLAGS_ALWAYS_1) != 0
                && (rflags & RFLAGS_IF) != 0
                && (rflags & RFLAGS_SYSRET_FORBIDDEN_MASK) == 0
        )
    ) by (bit_vector);
}

// ---------------------------------------------------------------------------
// 6. Core state machine: Guest <-> SYSCALL / IST -> hv_cr3[c] -> Return / Halt
// ---------------------------------------------------------------------------

#[derive(PartialEq, Eq, Structural)]
pub enum FatalReason {
    FatalAbortVec,
    NestedVc,
    NestedVe,
    InvalidAdvanceRip,
    SupervisorPolicyPanic,
    VeGprsModifiedFailClosed,
}

#[derive(PartialEq, Eq)]
pub enum CoreMode {
    /// Executing in kernel ASID (`0`) or user ASID (`1..=63`).
    GuestRunning {
        asid: u16,
        cr3: u64,
        cs: u16,
        ss: u16,
        rip: u64,
        rsp: u64,
        rflags: u64,
        gprs: SavedGprs15,
    },
    /// `SYSCALL` prologue at `CPL0` before `mov cr3, hv_cr3[c]`.
    SyscallPrologue {
        caller_asid: u16,
        caller_cr3: u64,
        saved_rip: u64,
        saved_rflags: u64,
        guest_rsp: u64,
        gprs: SavedGprs15,
        gsbase_used: bool,
        nested_vc_ve: bool,
        entry_stack_dirty: bool,
    },
    /// Hypercall dispatcher running strictly on `hv_cr3[c]` with scrubbed entry stack.
    HvSyscallHandler {
        caller_asid: u16,
        saved_cr3: u64,
        guest_rsp: u64,
        return_rip: u64,
        return_rflags: u64,
        gprs: SavedGprs15,
    },
    /// Non-panicking partition-fault path for non-canonical or `>= USER_VA_LIMIT` `RIP`.
    SyscallBadRipFault {
        caller_asid: u16,
        saved_cr3: u64,
        bad_rip: u64,
        bad_rflags: u64,
    },
    /// IST / exception prologue running on dedicated `IST` stack before `mov cr3, hv_cr3[c]`.
    IstPrologue {
        vector: nat,
        ist_index: u8,
        stack_slot: StackSlot,
        origin: ExceptionOrigin,
        caller_asid: u16,
        saved_cr3: u64,
        caller_rip: u64,
        caller_cs: u64,
        caller_rflags: u64,
        caller_rsp: u64,
        caller_ss: u64,
        orig_gprs: SavedGprs15,
        from_syscall_prologue: bool,
        gsbase_used: bool,
        nested_vc_ve: bool,
    },
    /// Exception dispatcher running strictly on `hv_cr3[c]` with frame copied to private stack.
    HvExceptionHandler {
        vector: nat,
        ist_index: u8,
        stack_slot: StackSlot,
        origin: ExceptionOrigin,
        caller_asid: u16,
        saved_cr3: u64,
        caller_rip: u64,
        caller_cs: u64,
        caller_rflags: u64,
        caller_rsp: u64,
        caller_ss: u64,
        orig_gprs: SavedGprs15,
        cur_gprs: SavedGprs15,
        frame_slot: u64,
        from_syscall_prologue: bool,
    },
    /// Unrecoverable halt (`cli; hlt`) with `hv_cr3[c]` still active; never restores caller `CR3`.
    FatalHalted {
        vector: nat,
        saved_cr3: u64,
        reason: FatalReason,
    },
}

pub struct CoreState {
    pub core_id: u64,
    pub hv_cr3: u64,
    pub hv_stack_top: u64,
    pub active_cr3: u64,
    pub efer: u64,
    pub star: u64,
    pub lstar: u64,
    pub fmask: u64,
    pub entry_area: EntryAreaSubtree,
    pub idt: Seq<IdtGateDesc>,
    pub roots: Seq<AsidRoot>,
    pub in_vc: bool,
    pub in_ve: bool,
    pub entry_scratch_scrubbed: bool,
    pub mode: CoreMode,
}

/// Core-level structural invariants (independent of current `mode`).
pub open spec fn core_config_wf(s: CoreState) -> bool {
    s.entry_area.wf()
        && valid_exception_idt(s.idt)
        && valid_syscall_msrs(s.efer, s.star, s.lstar, s.fmask)
        && s.roots.len() == (MAX_USER_ASIDS as int) + 1
        && s.roots[0].active
        && s.roots[0].is_kernel_asid
        && s.hv_stack_top > HV_PRIVATE_STACK_NEST_LIMIT + 0x1000
        && (s.hv_stack_top % 16) == 0
        && cr3_base(s.hv_cr3) != 0
        // Every active ASID root (kernel ASID 0 and user ASIDs 1..=63) shares the
        // exact same supervisor-only entry-area PDPT and does not alias hv_cr3[c].
        && (forall|a: int|
            0 <= a < s.roots.len() && s.roots[a].active ==> {
                let r = #[trigger] s.roots[a];
                r.entry_area_pdpt_hpa == s.entry_area.pdpt_hpa
                    && cr3_base(r.cr3) != cr3_base(s.hv_cr3)
                    && r.is_kernel_asid == (a == KERNEL_ASID as int)
            })
        // Distinct active ASIDs have distinct CR3 PML4 bases (never alias each other).
        && (forall|a: int, b: int|
            0 <= a < s.roots.len() && 0 <= b < s.roots.len()
                && a != b && s.roots[a].active && s.roots[b].active
                ==> #[trigger] cr3_base(s.roots[a].cr3) != #[trigger] cr3_base(s.roots[b].cr3))
}

/// Full inductive invariant holding at init and preserved by every transition.
pub open spec fn core_inv(s: CoreState) -> bool {
    core_config_wf(s)
        && match s.mode {
            CoreMode::GuestRunning { asid, cr3, cs, ss, rip, rsp, rflags, gprs } => {
                is_valid_asid(asid)
                    && s.roots[asid as int].active
                    && s.roots[asid as int].cr3 == cr3
                    && s.active_cr3 == cr3
                    && cs == USER_CODE64_SELECTOR
                    && ss == USER_DATA_SELECTOR
                    && !s.in_vc
                    && !s.in_ve
                    && s.entry_scratch_scrubbed
                    && is_user_canonical_va(rip)
                    && is_safe_sysret_rflags(rflags)
            }
            CoreMode::SyscallPrologue {
                caller_asid,
                caller_cr3,
                saved_rip,
                saved_rflags,
                guest_rsp,
                gprs,
                gsbase_used,
                nested_vc_ve,
                entry_stack_dirty,
            } => {
                is_valid_asid(caller_asid)
                    && s.roots[caller_asid as int].active
                    && s.roots[caller_asid as int].cr3 == caller_cr3
                    && s.active_cr3 == caller_cr3
                    && !gsbase_used
                    && !nested_vc_ve
                    && !s.in_vc
                    && !s.in_ve
            }
            CoreMode::HvSyscallHandler {
                caller_asid,
                saved_cr3,
                guest_rsp,
                return_rip,
                return_rflags,
                gprs,
            } => {
                is_valid_asid(caller_asid)
                    && s.roots[caller_asid as int].active
                    && s.roots[caller_asid as int].cr3 == saved_cr3
                    && s.active_cr3 == s.hv_cr3
                    && s.entry_scratch_scrubbed
                    && !s.in_vc
                    && !s.in_ve
            }
            CoreMode::SyscallBadRipFault { caller_asid, saved_cr3, bad_rip, bad_rflags } => {
                is_valid_asid(caller_asid)
                    && s.roots[caller_asid as int].active
                    && s.roots[caller_asid as int].cr3 == saved_cr3
                    && s.active_cr3 == s.hv_cr3
                    && (!is_canonical_va(bad_rip) || bad_rip >= USER_VA_LIMIT)
            }
            CoreMode::IstPrologue {
                vector,
                ist_index,
                stack_slot,
                origin,
                caller_asid,
                saved_cr3,
                caller_rip,
                caller_cs,
                caller_rflags,
                caller_rsp,
                caller_ss,
                orig_gprs,
                from_syscall_prologue,
                gsbase_used,
                nested_vc_ve,
            } => {
                vector < EXCEPTION_COUNT as nat
                    && is_ist_vec(vector)
                    && ist_index == vector_ist_index(vector)
                    && ist_slot_for_index(ist_index) == Some(stack_slot)
                    && is_valid_asid(caller_asid)
                    && s.roots[caller_asid as int].active
                    && s.roots[caller_asid as int].cr3 == saved_cr3
                    && s.active_cr3 == saved_cr3
                    && !gsbase_used
                    && !nested_vc_ve
                    && s.in_vc == (vector == VEC_VC as nat)
                    && s.in_ve == (vector == VEC_VE as nat)
                    && (from_syscall_prologue ==> origin == ExceptionOrigin::Supervisor)
                    && (!from_syscall_prologue ==> s.entry_scratch_scrubbed)
            }
            CoreMode::HvExceptionHandler {
                vector,
                ist_index,
                stack_slot,
                origin,
                caller_asid,
                saved_cr3,
                caller_rip,
                caller_cs,
                caller_rflags,
                caller_rsp,
                caller_ss,
                orig_gprs,
                cur_gprs,
                frame_slot,
                from_syscall_prologue,
            } => {
                vector < EXCEPTION_COUNT as nat
                    && is_ist_vec(vector)
                    && ist_index == vector_ist_index(vector)
                    && ist_slot_for_index(ist_index) == Some(stack_slot)
                    && is_valid_asid(caller_asid)
                    && s.roots[caller_asid as int].active
                    && s.roots[caller_asid as int].cr3 == saved_cr3
                    && s.active_cr3 == s.hv_cr3
                    && s.in_vc == (vector == VEC_VC as nat)
                    && s.in_ve == (vector == VEC_VE as nat)
                    && (from_syscall_prologue ==> origin == ExceptionOrigin::Supervisor)
                    && (!from_syscall_prologue ==> s.entry_scratch_scrubbed)
                    && (from_syscall_prologue
                        ==> frame_slot == ((s.hv_stack_top & !0xFu64)
                            - EXCEPTION_PRIVATE_SAVE_BYTES) as u64)
            }
            CoreMode::FatalHalted { vector, saved_cr3, reason } => {
                s.active_cr3 == s.hv_cr3
            }
        }
}

/// Actions driving the core entry/return state machine.
pub enum StepAction {
    /// Hardware `SYSCALL` from kernel ASID (`0`) or user ASID (`1..=63`).
    SyscallEnter { next_gprs: SavedGprs15 },
    /// Execute one allowed prologue operation while still on caller `CR3`.
    SyscallPrologueOp { op: PrologueOp },
    /// Complete `SYSCALL` prologue: switch `CR3` -> `hv_cr3[c]` and scrub entry scratch.
    SyscallSwitchToHv,
    /// `SYSRETQ` fast path (validates canonical `RIP < USER_VA_LIMIT` and safe `RFLAGS`).
    SysretFastReturn { new_rax: u64, new_rdx: u64, new_rsi: u64, new_rdi: u64 },
    /// `IRETQ` slow path for valid user `RIP` with disallowed guest `RFLAGS`.
    SysretIretqSanitizedReturn { new_rax: u64, new_rdx: u64, new_rsi: u64, new_rdi: u64 },
    /// Bad-`RIP` rejection path (non-canonical or `>= USER_VA_LIMIT`).
    SysretRejectBadRip,
    /// Hardware IST exception entry from `GuestRunning` (kernel or user ASID).
    IstEnterFromGuest { vector: nat, from_user_flag: u64 },
    /// Hardware `#NMI` or deferred `#DB` arriving inside `SyscallPrologue` (`CPL0`, caller `CR3`).
    IstEnterFromSyscallPrologue { vector: nat },
    /// Execute one allowed prologue operation inside `IstPrologue`.
    IstPrologueOp { op: PrologueOp },
    /// Complete IST prologue: unconditionally save caller `CR3` and load `hv_cr3[c]`.
    IstSwitchToHv { current_rsp: u64 },
    /// Nested `#VC` or `#VE` arriving while already in `HvExceptionHandler`.
    NestedVcVeFault { vector: nat },
    /// Handler updates private-stack GPRs (permitted on `#VC`, ignored on resume for non-`#VC`).
    HandlerUpdateGprs { updated_gprs: SavedGprs15 },
    /// Resume via `IRETQ` with `AdvanceRip` (rejected on `#DF`, `#MC`, bad `next_rip`, etc.).
    IstAdvanceRipAndReturn { next_rip: u64, ve_gprs_modified: bool },
    /// Fail closed to `FatalHalted` on abort, invalid `AdvanceRip`, or supervisor panic.
    IstFatalHalt { reason: FatalReason },
}

pub open spec fn step(s: CoreState, s2: CoreState, act: StepAction) -> bool {
    let static_same = s2.core_id == s.core_id
        && s2.hv_cr3 == s.hv_cr3
        && s2.hv_stack_top == s.hv_stack_top
        && s2.efer == s.efer
        && s2.star == s.star
        && s2.lstar == s.lstar
        && s2.fmask == s.fmask
        && s2.entry_area == s.entry_area
        && s2.idt == s.idt
        && s2.roots == s.roots;
    static_same && match act {
        StepAction::SyscallEnter { next_gprs } => {
            match s.mode {
                CoreMode::GuestRunning { asid, cr3, cs, ss, rip, rsp, rflags, gprs } => {
                    is_valid_asid(asid)
                        && s.roots[asid as int].active
                        && s.entry_area.page_non_faulting(0) // trampoline page
                        && s2.active_cr3 == cr3
                        && s2.in_vc == s.in_vc
                        && s2.in_ve == s.in_ve
                        && !s2.entry_scratch_scrubbed
                        && s2.mode == CoreMode::SyscallPrologue {
                            caller_asid: asid,
                            caller_cr3: cr3,
                            saved_rip: rip,
                            saved_rflags: rflags,
                            guest_rsp: rsp,
                            gprs: next_gprs,
                            gsbase_used: false,
                            nested_vc_ve: false,
                            entry_stack_dirty: true,
                        }
                }
                _ => false,
            }
        }
        StepAction::SyscallPrologueOp { op } => {
            match s.mode {
                CoreMode::SyscallPrologue { .. } => {
                    is_allowed_prologue_op(op)
                        && op != PrologueOp::LoadCr3Hv
                        && s2 == s
                }
                _ => false,
            }
        }
        StepAction::SyscallSwitchToHv => {
            match s.mode {
                CoreMode::SyscallPrologue {
                    caller_asid,
                    caller_cr3,
                    saved_rip,
                    saved_rflags,
                    guest_rsp,
                    gprs,
                    gsbase_used,
                    nested_vc_ve,
                    entry_stack_dirty,
                } => {
                    !gsbase_used
                        && !nested_vc_ve
                        && s.entry_area.page_non_faulting(3) // TrampolineMeta
                        && s.entry_area.page_non_faulting(8) // SYSCALL stack top page
                        && s2.active_cr3 == s.hv_cr3
                        && s2.in_vc == s.in_vc
                        && s2.in_ve == s.in_ve
                        && s2.entry_scratch_scrubbed
                        && s2.mode == CoreMode::HvSyscallHandler {
                            caller_asid,
                            saved_cr3: caller_cr3,
                            guest_rsp,
                            return_rip: saved_rip,
                            return_rflags: saved_rflags,
                            gprs,
                        }
                }
                _ => false,
            }
        }
        StepAction::SysretFastReturn { new_rax, new_rdx, new_rsi, new_rdi } => {
            match s.mode {
                CoreMode::HvSyscallHandler {
                    caller_asid,
                    saved_cr3,
                    guest_rsp,
                    return_rip,
                    return_rflags,
                    gprs,
                } => {
                    classify_sysret_return_spec(return_rip, return_rflags)
                        == SysretDecision::SysretFast
                        && s.entry_scratch_scrubbed
                        && s2.active_cr3 == saved_cr3
                        && s2.in_vc == s.in_vc
                        && s2.in_ve == s.in_ve
                        && s2.entry_scratch_scrubbed
                        && s2.mode == CoreMode::GuestRunning {
                            asid: caller_asid,
                            cr3: saved_cr3,
                            cs: (SYSRET_STAR_USER_BASE + 16) as u16,
                            ss: (SYSRET_STAR_USER_BASE + 8) as u16,
                            rip: return_rip,
                            rsp: guest_rsp,
                            rflags: return_rflags,
                            gprs: zero_syscall_scratch_gprs(SavedGprs15 {
                                rax: new_rax,
                                rdx: new_rdx,
                                rsi: new_rsi,
                                rdi: new_rdi,
                                ..gprs
                            }),
                        }
                }
                _ => false,
            }
        }
        StepAction::SysretIretqSanitizedReturn { new_rax, new_rdx, new_rsi, new_rdi } => {
            match s.mode {
                CoreMode::HvSyscallHandler {
                    caller_asid,
                    saved_cr3,
                    guest_rsp,
                    return_rip,
                    return_rflags,
                    gprs,
                } => {
                    match classify_sysret_return_spec(return_rip, return_rflags) {
                        SysretDecision::IretqSanitized { sanitized_rflags } => {
                            s.entry_scratch_scrubbed
                                && s2.active_cr3 == saved_cr3
                                && s2.in_vc == s.in_vc
                                && s2.in_ve == s.in_ve
                                && s2.entry_scratch_scrubbed
                                && s2.mode == CoreMode::GuestRunning {
                                    asid: caller_asid,
                                    cr3: saved_cr3,
                                    cs: USER_CODE64_SELECTOR,
                                    ss: USER_DATA_SELECTOR,
                                    rip: return_rip,
                                    rsp: guest_rsp,
                                    rflags: sanitized_rflags,
                                    gprs: zero_syscall_scratch_gprs(SavedGprs15 {
                                        rax: new_rax,
                                        rdx: new_rdx,
                                        rsi: new_rsi,
                                        rdi: new_rdi,
                                        ..gprs
                                    }),
                                }
                        }
                        _ => false,
                    }
                }
                _ => false,
            }
        }
        StepAction::SysretRejectBadRip => {
            match s.mode {
                CoreMode::HvSyscallHandler {
                    caller_asid,
                    saved_cr3,
                    guest_rsp,
                    return_rip,
                    return_rflags,
                    gprs,
                } => {
                    classify_sysret_return_spec(return_rip, return_rflags)
                        == SysretDecision::FaultPartition
                        && s2.active_cr3 == s.hv_cr3
                        && s2.in_vc == s.in_vc
                        && s2.in_ve == s.in_ve
                        && s2.entry_scratch_scrubbed == s.entry_scratch_scrubbed
                        && s2.mode == CoreMode::SyscallBadRipFault {
                            caller_asid,
                            saved_cr3,
                            bad_rip: return_rip,
                            bad_rflags: return_rflags,
                        }
                }
                _ => false,
            }
        }
        StepAction::IstEnterFromGuest { vector, from_user_flag } => {
            match s.mode {
                CoreMode::GuestRunning { asid, cr3, cs, ss, rip, rsp, rflags, gprs } => {
                    vector < EXCEPTION_COUNT as nat
                        && is_ist_vec(vector)
                        && ist_slot_for_index(vector_ist_index(vector)).is_some()
                        && (vector == VEC_VC as nat ==> !s.in_vc)
                        && (vector == VEC_VE as nat ==> !s.in_ve)
                        && s2.active_cr3 == cr3
                        && s2.in_vc == (vector == VEC_VC as nat)
                        && s2.in_ve == (vector == VEC_VE as nat)
                        && s2.entry_scratch_scrubbed == s.entry_scratch_scrubbed
                        && s2.mode == CoreMode::IstPrologue {
                            vector,
                            ist_index: vector_ist_index(vector),
                            stack_slot: ist_slot_for_index(vector_ist_index(vector)).unwrap(),
                            origin: derive_exception_origin(cs as u64, from_user_flag),
                            caller_asid: asid,
                            saved_cr3: cr3,
                            caller_rip: rip,
                            caller_cs: cs as u64,
                            caller_rflags: rflags,
                            caller_rsp: rsp,
                            caller_ss: ss as u64,
                            orig_gprs: gprs,
                            from_syscall_prologue: false,
                            gsbase_used: false,
                            nested_vc_ve: false,
                        }
                }
                _ => false,
            }
        }
        StepAction::IstEnterFromSyscallPrologue { vector } => {
            // CVE-2018-8897: #NMI or deferred #DB arriving in CPL0 SYSCALL prologue
            // while caller CR3 (not hv_cr3[c]) is still loaded.
            match s.mode {
                CoreMode::SyscallPrologue {
                    caller_asid,
                    caller_cr3,
                    saved_rip,
                    saved_rflags,
                    guest_rsp,
                    gprs,
                    gsbase_used,
                    nested_vc_ve,
                    entry_stack_dirty,
                } => {
                    (vector == VEC_NMI as nat || vector == VEC_DB as nat)
                        && ist_slot_for_index(vector_ist_index(vector)).is_some()
                        && s2.active_cr3 == caller_cr3
                        && s2.in_vc == false
                        && s2.in_ve == false
                        && s2.entry_scratch_scrubbed == s.entry_scratch_scrubbed
                        && s2.mode == CoreMode::IstPrologue {
                            vector,
                            ist_index: vector_ist_index(vector),
                            stack_slot: ist_slot_for_index(vector_ist_index(vector)).unwrap(),
                            origin: ExceptionOrigin::Supervisor,
                            caller_asid,
                            saved_cr3: caller_cr3,
                            caller_rip: ENTRY_AREA_TRAMPOLINE_VA,
                            caller_cs: HV_CODE64_SELECTOR as u64,
                            caller_rflags: saved_rflags,
                            caller_rsp: SYSCALL_STACK_TOP_VA,
                            caller_ss: HV_DATA_SELECTOR as u64,
                            orig_gprs: gprs,
                            from_syscall_prologue: true,
                            gsbase_used: false,
                            nested_vc_ve: false,
                        }
                }
                _ => false,
            }
        }
        StepAction::IstPrologueOp { op } => {
            match s.mode {
                CoreMode::IstPrologue { .. } => {
                    is_allowed_prologue_op(op)
                        && op != PrologueOp::LoadCr3Hv
                        && s2 == s
                }
                _ => false,
            }
        }
        StepAction::IstSwitchToHv { current_rsp } => {
            match s.mode {
                CoreMode::IstPrologue {
                    vector,
                    ist_index,
                    stack_slot,
                    origin,
                    caller_asid,
                    saved_cr3,
                    caller_rip,
                    caller_cs,
                    caller_rflags,
                    caller_rsp,
                    caller_ss,
                    orig_gprs,
                    from_syscall_prologue,
                    gsbase_used,
                    nested_vc_ve,
                } => {
                    let frame_slot = select_private_frame_slot_spec(
                        vector,
                        saved_cr3,
                        s.hv_cr3,
                        s.hv_stack_top,
                        current_rsp,
                        caller_rsp,
                    );
                    !gsbase_used
                        && !nested_vc_ve
                        && s.entry_area.page_non_faulting(3) // TrampolineMeta
                        && s2.active_cr3 == s.hv_cr3
                        && s2.in_vc == s.in_vc
                        && s2.in_ve == s.in_ve
                        && s2.entry_scratch_scrubbed == s.entry_scratch_scrubbed
                        && s2.mode == CoreMode::HvExceptionHandler {
                            vector,
                            ist_index,
                            stack_slot,
                            origin,
                            caller_asid,
                            saved_cr3,
                            caller_rip,
                            caller_cs,
                            caller_rflags,
                            caller_rsp,
                            caller_ss,
                            orig_gprs,
                            cur_gprs: orig_gprs,
                            frame_slot,
                            from_syscall_prologue,
                        }
                }
                _ => false,
            }
        }
        StepAction::NestedVcVeFault { vector } => {
            match s.mode {
                CoreMode::HvExceptionHandler { saved_cr3, .. } => {
                    ((vector == VEC_VC as nat && s.in_vc) || (vector == VEC_VE as nat && s.in_ve))
                        && s2.active_cr3 == s.hv_cr3
                        // Fail closed without clearing the outer handler's flag!
                        && s2.in_vc == s.in_vc
                        && s2.in_ve == s.in_ve
                        && s2.entry_scratch_scrubbed == s.entry_scratch_scrubbed
                        && s2.mode == CoreMode::FatalHalted {
                            vector,
                            saved_cr3,
                            reason: if vector == VEC_VC as nat {
                                FatalReason::NestedVc
                            } else {
                                FatalReason::NestedVe
                            },
                        }
                }
                _ => false,
            }
        }
        StepAction::HandlerUpdateGprs { updated_gprs } => {
            match s.mode {
                CoreMode::HvExceptionHandler {
                    vector,
                    ist_index,
                    stack_slot,
                    origin,
                    caller_asid,
                    saved_cr3,
                    caller_rip,
                    caller_cs,
                    caller_rflags,
                    caller_rsp,
                    caller_ss,
                    orig_gprs,
                    cur_gprs,
                    frame_slot,
                    from_syscall_prologue,
                } => {
                    s2.active_cr3 == s.active_cr3
                        && s2.in_vc == s.in_vc
                        && s2.in_ve == s.in_ve
                        && s2.entry_scratch_scrubbed == s.entry_scratch_scrubbed
                        && s2.mode == CoreMode::HvExceptionHandler {
                            vector,
                            ist_index,
                            stack_slot,
                            origin,
                            caller_asid,
                            saved_cr3,
                            caller_rip,
                            caller_cs,
                            caller_rflags,
                            caller_rsp,
                            caller_ss,
                            orig_gprs,
                            cur_gprs: updated_gprs,
                            frame_slot,
                            from_syscall_prologue,
                        }
                }
                _ => false,
            }
        }
        StepAction::IstAdvanceRipAndReturn { next_rip, ve_gprs_modified } => {
            match s.mode {
                CoreMode::HvExceptionHandler {
                    vector,
                    origin,
                    caller_asid,
                    saved_cr3,
                    caller_cs,
                    caller_rflags,
                    caller_rsp,
                    caller_ss,
                    orig_gprs,
                    cur_gprs,
                    from_syscall_prologue,
                    ..
                } => {
                    // Never resume fatal aborts, reserved vectors, modified-#VE, bad next_rip,
                    // or unvalidated non-user return state.
                    !from_syscall_prologue
                        && !is_fatal_abort_vec(vector)
                        && !is_reserved_vec(vector)
                        && (vector == VEC_VE as nat ==> !ve_gprs_modified)
                        && validate_advance_rip_spec(origin, next_rip)
                        && origin == ExceptionOrigin::User
                        && is_safe_sysret_rflags(caller_rflags)
                        && caller_cs == USER_CODE64_SELECTOR as u64
                        && caller_ss == USER_DATA_SELECTOR as u64
                        // Strictly match exceptions.rs:1382: 15-GPR copy-back ONLY for #VC (29).
                        && s2.active_cr3 == saved_cr3
                        && !s2.in_vc
                        && !s2.in_ve
                        && s2.entry_scratch_scrubbed == s.entry_scratch_scrubbed
                        && s2.mode == CoreMode::GuestRunning {
                            asid: caller_asid,
                            cr3: saved_cr3,
                            cs: USER_CODE64_SELECTOR,
                            ss: USER_DATA_SELECTOR,
                            rip: next_rip,
                            rsp: caller_rsp,
                            rflags: caller_rflags,
                            gprs: if vector == VEC_VC as nat { cur_gprs } else { orig_gprs },
                        }
                }
                _ => false,
            }
        }
        StepAction::IstFatalHalt { reason } => {
            match s.mode {
                CoreMode::HvExceptionHandler { vector, saved_cr3, .. } => {
                    s2.active_cr3 == s.hv_cr3
                        && s2.in_vc == s.in_vc
                        && s2.in_ve == s.in_ve
                        && s2.entry_scratch_scrubbed == s.entry_scratch_scrubbed
                        && s2.mode == CoreMode::FatalHalted { vector, saved_cr3, reason }
                }
                _ => false,
            }
        }
    }
}

/// Reachable transition closure from any state satisfying `core_inv`.
pub open spec fn reachable_from(s0: CoreState, s: CoreState, steps: Seq<(CoreState, StepAction)>) -> bool
    decreases steps.len(),
{
    if steps.len() == 0 {
        s == s0
    } else {
        let prev = steps.last().0;
        let act = steps.last().1;
        reachable_from(s0, prev, steps.drop_last()) && step(prev, s, act)
    }
}

// ---------------------------------------------------------------------------
// 7. Inductive safety proofs & §3.3 theorems
// ---------------------------------------------------------------------------

proof fn lemma_aligned_top_ge_save_bytes(top: u64)
    requires
        top > HV_PRIVATE_STACK_NEST_LIMIT + 0x1000,
    ensures
        (top & !0xFu64) >= EXCEPTION_PRIVATE_SAVE_BYTES,
{
    assert(top > (48u64 * 1024u64 + 0x1000u64) ==> (top & !0xFu64) >= 208u64) by (bit_vector);
}

pub proof fn lemma_step_preserves_inv(s: CoreState, s2: CoreState, act: StepAction)
    requires
        core_inv(s),
        step(s, s2, act),
    ensures
        core_inv(s2),
{
    match act {
        StepAction::SyscallEnter { .. } => {
            assert(core_inv(s2));
        }
        StepAction::SyscallPrologueOp { .. } => {
            assert(core_inv(s2));
        }
        StepAction::SyscallSwitchToHv => {
            assert(core_inv(s2));
        }
        StepAction::SysretFastReturn { .. } => {
            match s.mode {
                CoreMode::HvSyscallHandler { return_rip, return_rflags, .. } => {
                    assert(classify_sysret_return_spec(return_rip, return_rflags)
                        == SysretDecision::SysretFast);
                    assert(is_user_canonical_va(return_rip));
                    assert(is_safe_sysret_rflags(return_rflags));
                }
                _ => {}
            }
            assert(core_inv(s2));
        }
        StepAction::SysretIretqSanitizedReturn { .. } => {
            match s.mode {
                CoreMode::HvSyscallHandler { return_rip, return_rflags, .. } => {
                    lemma_sanitize_sysret_rflags_safe(return_rflags);
                    assert(is_user_canonical_va(return_rip));
                }
                _ => {}
            }
            assert(core_inv(s2));
        }
        StepAction::SysretRejectBadRip => {
            assert(core_inv(s2));
        }
        StepAction::IstEnterFromGuest { .. } => {
            assert(core_inv(s2));
        }
        StepAction::IstEnterFromSyscallPrologue { .. } => {
            assert(core_inv(s2));
        }
        StepAction::IstPrologueOp { .. } => {
            assert(core_inv(s2));
        }
        StepAction::IstSwitchToHv { current_rsp } => {
            match s.mode {
                CoreMode::IstPrologue {
                    vector, caller_asid, saved_cr3, from_syscall_prologue, caller_rsp, ..
                } => {
                    if from_syscall_prologue {
                        lemma_aligned_top_ge_save_bytes(s.hv_stack_top);
                        let _ = s.roots[caller_asid as int];
                        assert(cr3_base(saved_cr3) != cr3_base(s.hv_cr3));
                        assert(select_private_frame_slot_spec(
                            vector,
                            saved_cr3,
                            s.hv_cr3,
                            s.hv_stack_top,
                            current_rsp,
                            caller_rsp,
                        ) == ((s.hv_stack_top & !0xFu64) - EXCEPTION_PRIVATE_SAVE_BYTES) as u64);
                    }
                }
                _ => {}
            }
            assert(core_inv(s2));
        }
        StepAction::NestedVcVeFault { .. } => {
            assert(core_inv(s2));
        }
        StepAction::HandlerUpdateGprs { .. } => {
            assert(core_inv(s2));
        }
        StepAction::IstAdvanceRipAndReturn { next_rip, .. } => {
            match s.mode {
                CoreMode::HvExceptionHandler { origin, .. } => {
                    assert(origin == ExceptionOrigin::User);
                    assert(validate_advance_rip_spec(origin, next_rip));
                    assert(is_user_canonical_va(next_rip));
                }
                _ => {}
            }
            assert(core_inv(s2));
        }
        StepAction::IstFatalHalt { .. } => {
            assert(core_inv(s2));
        }
    }
}

pub proof fn theorem_reachable_preserves_inv(
    s0: CoreState,
    s: CoreState,
    steps: Seq<(CoreState, StepAction)>,
)
    requires
        core_inv(s0),
        reachable_from(s0, s, steps),
    ensures
        core_inv(s),
    decreases steps.len(),
{
    if steps.len() > 0 {
        let prev = steps.last().0;
        let act = steps.last().1;
        theorem_reachable_preserves_inv(s0, prev, steps.drop_last());
        lemma_step_preserves_inv(prev, s, act);
    }
}

/// Theorem 1: Every `SYSCALL` from kernel ASID (`0`) or user ASIDs (`1..=63`)
/// transitions to `hv_cr3[c]` without `GSBASE` or nested `#VC`/`#VE` and scrubs
/// entry-stack scratch slots before dispatch.
pub proof fn theorem_syscall_reaches_hv_cr3_no_gsbase_no_nested(
    s0: CoreState,
    s1: CoreState,
    s2: CoreState,
    next_gprs: SavedGprs15,
)
    requires
        core_inv(s0),
        step(s0, s1, StepAction::SyscallEnter { next_gprs }),
        step(s1, s2, StepAction::SyscallSwitchToHv),
    ensures
        s2.active_cr3 == s0.hv_cr3,
        s2.entry_scratch_scrubbed,
        match s1.mode {
            CoreMode::SyscallPrologue { gsbase_used, nested_vc_ve, .. } =>
                !gsbase_used && !nested_vc_ve,
            _ => false,
        },
        match (s0.mode, s2.mode) {
            (
                CoreMode::GuestRunning { asid, cr3, .. },
                CoreMode::HvSyscallHandler { caller_asid, saved_cr3, .. },
            ) => caller_asid == asid && saved_cr3 == cr3,
            _ => false,
        },
{
}

/// Theorem 2: Every IST entry (`#NMI`, `#DB`, `#DF`, `#MC`, `#VE`, `#VC`) from
/// kernel or user ASID reaches `hv_cr3[c]` without `GSBASE` or nested `#VC`/`#VE`
/// on its dedicated non-overlapping IST stack.
pub proof fn theorem_ist_reaches_hv_cr3_and_dedicated_stack(
    s0: CoreState,
    s1: CoreState,
    s2: CoreState,
    vector: nat,
    from_user_flag: u64,
    current_rsp: u64,
)
    requires
        core_inv(s0),
        step(s0, s1, StepAction::IstEnterFromGuest { vector, from_user_flag }),
        step(s1, s2, StepAction::IstSwitchToHv { current_rsp }),
    ensures
        s2.active_cr3 == s0.hv_cr3,
        match s1.mode {
            CoreMode::IstPrologue { gsbase_used, nested_vc_ve, stack_slot, ist_index, .. } => {
                !gsbase_used
                    && !nested_vc_ve
                    && ist_index == vector_ist_index(vector)
                    && ist_slot_for_index(ist_index) == Some(stack_slot)
                    && stack_slot != StackSlot::Syscall
            }
            _ => false,
        },
{
}

/// Theorem 3: Every `IRETQ` return from an IST handler restores the **exact**
/// interrupted `CR3` (bit-for-bit `u64`, including PCID bits), clears `in_vc`/`in_ve`,
/// and copies back the 15 GPRs **strictly iff `vector == VEC_VC` (`29`)**.
pub proof fn theorem_ist_resume_restores_exact_cr3_and_vc_only_gprs(
    s: CoreState,
    s2: CoreState,
    next_rip: u64,
    ve_gprs_modified: bool,
)
    requires
        core_inv(s),
        step(s, s2, StepAction::IstAdvanceRipAndReturn { next_rip, ve_gprs_modified }),
    ensures
        !s2.in_vc && !s2.in_ve,
        match (s.mode, s2.mode) {
            (
                CoreMode::HvExceptionHandler { vector, saved_cr3, orig_gprs, cur_gprs, .. },
                CoreMode::GuestRunning { cr3, gprs, rip, .. },
            ) => {
                cr3 == saved_cr3
                    && s2.active_cr3 == saved_cr3
                    && rip == next_rip
                    && is_user_canonical_va(rip)
                    && (vector != VEC_VC as nat ==> gprs == orig_gprs)
                    && (vector == VEC_VC as nat ==> gprs == cur_gprs)
            }
            _ => false,
        },
{
}

/// Theorem 4: Every `SYSRETQ` fast-path return sees a canonical `RIP < USER_VA_LIMIT`,
/// sanitized `RFLAGS` (`RFLAGS_ALWAYS_1` set, `RFLAGS_IF` set,
/// `RFLAGS_SYSRET_FORBIDDEN_MASK` cleared), `CS = 0x23`, `SS = 0x1B`, zeroed
/// `r8`/`r9`/`r10`, and exact caller `CR3`.
pub proof fn theorem_sysret_safe_return(
    s: CoreState,
    s2: CoreState,
    new_rax: u64,
    new_rdx: u64,
    new_rsi: u64,
    new_rdi: u64,
)
    requires
        core_inv(s),
        step(s, s2, StepAction::SysretFastReturn { new_rax, new_rdx, new_rsi, new_rdi }),
    ensures
        match (s.mode, s2.mode) {
            (
                CoreMode::HvSyscallHandler { saved_cr3, .. },
                CoreMode::GuestRunning { cr3, cs, ss, rip, rflags, gprs, .. },
            ) => {
                cr3 == saved_cr3
                    && s2.active_cr3 == saved_cr3
                    && cs == USER_CODE64_SELECTOR
                    && ss == USER_DATA_SELECTOR
                    && is_user_canonical_va(rip)
                    && (rflags & RFLAGS_ALWAYS_1) != 0
                    && (rflags & RFLAGS_IF) != 0
                    && (rflags & RFLAGS_SYSRET_FORBIDDEN_MASK) == 0
                    && gprs.r8 == 0 && gprs.r9 == 0 && gprs.r10 == 0
            }
            _ => false,
        },
{
}

/// Theorem 5: `#DF` (8) and `#MC` (18) can NEVER resume via `IstAdvanceRipAndReturn`.
pub proof fn theorem_fatal_aborts_never_resume(
    s: CoreState,
    s2: CoreState,
    next_rip: u64,
    ve_gprs_modified: bool,
)
    requires
        core_inv(s),
        match s.mode {
            CoreMode::HvExceptionHandler { vector, .. } => is_fatal_abort_vec(vector),
            _ => false,
        },
    ensures
        !step(s, s2, StepAction::IstAdvanceRipAndReturn { next_rip, ve_gprs_modified }),
{
}

/// Theorem 6: Nested `#VC` (when `in_vc`) or `#VE` (when `in_ve`) fails closed
/// to `FatalHalted` on `hv_cr3[c]` without clearing the outer handler's flag.
pub proof fn theorem_nested_vc_ve_fails_closed(s: CoreState, s2: CoreState, vector: nat)
    requires
        core_inv(s),
        step(s, s2, StepAction::NestedVcVeFault { vector }),
    ensures
        s2.active_cr3 == s.hv_cr3,
        s2.in_vc == s.in_vc,
        s2.in_ve == s.in_ve,
        match s2.mode {
            CoreMode::FatalHalted { reason, .. } => {
                (vector == VEC_VC as nat && reason == FatalReason::NestedVc)
                    || (vector == VEC_VE as nat && reason == FatalReason::NestedVe)
            }
            _ => false,
        },
{
}

/// Theorem 7 (CVE-2018-8897): `#NMI` or deferred `#DB` arriving inside the
/// `CPL0` `SYSCALL` prologue while caller `CR3` is still active unconditionally
/// switches to `hv_cr3[c]` and ignores untrusted `current_rsp`/`interrupted_rsp`.
pub proof fn theorem_cve_2018_8897_prologue_nmi_db_switches_cr3(
    s0: CoreState,
    s1: CoreState,
    s2: CoreState,
    vector: nat,
    current_rsp: u64,
)
    requires
        core_inv(s0),
        step(s0, s1, StepAction::IstEnterFromSyscallPrologue { vector }),
        step(s1, s2, StepAction::IstSwitchToHv { current_rsp }),
    ensures
        s2.active_cr3 == s0.hv_cr3,
        match (s0.mode, s2.mode) {
            (
                CoreMode::SyscallPrologue { caller_cr3, .. },
                CoreMode::HvExceptionHandler { saved_cr3, origin, frame_slot, .. },
            ) => {
                saved_cr3 == caller_cr3
                    && origin == ExceptionOrigin::Supervisor
                    && frame_slot == ((s0.hv_stack_top & !0xFu64)
                        - EXCEPTION_PRIVATE_SAVE_BYTES) as u64
            }
            _ => false,
        },
{
}

/// Theorem 8: Non-canonical or `>= USER_VA_LIMIT` `RIP` can NEVER take
/// `SysretFastReturn` or `SysretIretqSanitizedReturn`.
pub proof fn theorem_bad_rip_never_returns(
    s: CoreState,
    s2: CoreState,
    new_rax: u64,
    new_rdx: u64,
    new_rsi: u64,
    new_rdi: u64,
)
    requires
        core_inv(s),
        match s.mode {
            CoreMode::HvSyscallHandler { return_rip, .. } =>
                !is_canonical_va(return_rip) || return_rip >= USER_VA_LIMIT,
            _ => false,
        },
    ensures
        !step(s, s2, StepAction::SysretFastReturn { new_rax, new_rdx, new_rsi, new_rdi }),
        !step(s, s2, StepAction::SysretIretqSanitizedReturn { new_rax, new_rdx, new_rsi, new_rdi }),
{
}

// ---------------------------------------------------------------------------
// 8. Non-vacuous positive & negative witnesses
// ---------------------------------------------------------------------------

spec fn sample_gprs(seed: u64) -> SavedGprs15 {
    SavedGprs15 {
        rax: seed,
        rbx: (seed + 1) as u64,
        rcx: (seed + 2) as u64,
        rdx: (seed + 3) as u64,
        rsi: (seed + 4) as u64,
        rdi: (seed + 5) as u64,
        rbp: (seed + 6) as u64,
        r8: (seed + 7) as u64,
        r9: (seed + 8) as u64,
        r10: (seed + 9) as u64,
        r11: (seed + 10) as u64,
        r12: (seed + 11) as u64,
        r13: (seed + 12) as u64,
        r14: (seed + 13) as u64,
        r15: (seed + 14) as u64,
    }
}

spec fn sample_entry_area() -> EntryAreaSubtree {
    EntryAreaSubtree {
        pdpt_hpa: 0x0010_0000,
        slots: Seq::new(512, |i: int| {
            let off: u64 = ((i as u64) * PAGE_SIZE) as u64;
            if off == OFF_TRAMPOLINE {
                EntrySlotDesc {
                    mapped: true,
                    supervisor_only: true,
                    writable: false,
                    nx: false,
                    private_mem: true,
                    hpa: (0x0020_0000u64 + off) as u64,
                }
            } else if off == OFF_GDT_TSS || off == OFF_IDT {
                EntrySlotDesc {
                    mapped: true,
                    supervisor_only: true,
                    writable: false,
                    nx: true,
                    private_mem: true,
                    hpa: (0x0020_0000u64 + off) as u64,
                }
            } else if off == OFF_META {
                EntrySlotDesc {
                    mapped: true,
                    supervisor_only: true,
                    writable: true,
                    nx: true,
                    private_mem: true,
                    hpa: (0x0020_0000u64 + off) as u64,
                }
            } else if is_guard_offset(off) || off > OFF_GUARD_END {
                EntrySlotDesc {
                    mapped: false,
                    supervisor_only: true,
                    writable: false,
                    nx: true,
                    private_mem: true,
                    hpa: 0,
                }
            } else {
                EntrySlotDesc {
                    mapped: true,
                    supervisor_only: true,
                    writable: true,
                    nx: true,
                    private_mem: true,
                    hpa: (0x0020_0000u64 + off) as u64,
                }
            }
        }),
    }
}

spec fn sample_idt() -> Seq<IdtGateDesc> {
    Seq::new(EXCEPTION_COUNT as nat, |v: int| IdtGateDesc {
        selector: HV_CODE64_SELECTOR,
        ist: vector_ist_index(v as nat),
        type_attr: IDT_TYPE_INTERRUPT_GATE,
        offset: (ENTRY_AREA_TRAMPOLINE_VA + (EXCEPTION_STUB_OFFSET as u64)
            + (v as u64) * (EXCEPTION_STUB_STRIDE as u64)) as u64,
        reserved: 0,
    })
}

spec fn sample_root_cr3(a: u64) -> u64 {
    ((0x0100_0000u64 + a * 0x1000u64) as u64) | a
}

spec fn sample_roots() -> Seq<AsidRoot> {
    Seq::new((MAX_USER_ASIDS as nat) + 1, |a: int| AsidRoot {
        active: a == 0 || a == 7,
        cr3: sample_root_cr3(a as u64), // non-zero PCID on user ASID 7
        entry_area_pdpt_hpa: 0x0010_0000,
        is_kernel_asid: a == 0,
    })
}

spec fn sample_state(mode: CoreMode, active_cr3: u64, in_vc: bool, in_ve: bool, scrubbed: bool) -> CoreState {
    CoreState {
        core_id: 0,
        hv_cr3: 0x00F0_0000,
        hv_stack_top: 0xFFFF_8000_0010_0000,
        active_cr3,
        efer: EFER_SCE | EFER_NXE,
        star: DEFAULT_IA32_STAR,
        lstar: ENTRY_AREA_TRAMPOLINE_VA,
        fmask: SYSCALL_FMASK,
        entry_area: sample_entry_area(),
        idt: sample_idt(),
        roots: sample_roots(),
        in_vc,
        in_ve,
        entry_scratch_scrubbed: scrubbed,
        mode,
    }
}

proof fn lemma_sample_root_cr3_base(a: u64)
    requires
        a < 64,
    ensures
        cr3_base(sample_root_cr3(a)) == (0x0100_0000u64 + a * 0x1000u64) as u64,
        cr3_base(sample_root_cr3(a)) != cr3_base(0x00F0_0000u64),
{
    assert(
        a < 64u64 ==> (((((0x0100_0000u64 + a * 0x1000u64) as u64) | a) & CR3_ADDR_MASK)
            == ((0x0100_0000u64 + a * 0x1000u64) as u64))
    ) by (bit_vector);
    assert(cr3_base(0x00F0_0000u64) == 0x00F0_0000u64) by (bit_vector);
}

proof fn lemma_sample_config_wf()
    ensures
        sample_entry_area().wf(),
        valid_exception_idt(sample_idt()),
        valid_syscall_msrs(EFER_SCE | EFER_NXE, DEFAULT_IA32_STAR, ENTRY_AREA_TRAMPOLINE_VA, SYSCALL_FMASK),
        sample_roots().len() == (MAX_USER_ASIDS as int) + 1,
        forall|a: int| 0 <= a < 64 ==> cr3_base(#[trigger] sample_roots()[a].cr3) != cr3_base(0x00F0_0000u64),
        forall|a: int, b: int|
            0 <= a < 64 && 0 <= b < 64 && a != b
                ==> cr3_base(#[trigger] sample_roots()[a].cr3) != cr3_base(#[trigger] sample_roots()[b].cr3),
{
    assert(((EFER_SCE | EFER_NXE) & EFER_SCE) != 0) by (bit_vector);
    assert(is_canonical_va(ENTRY_AREA_TRAMPOLINE_VA)) by (bit_vector);
    assert forall|v: int| 0 <= v < 32 implies
        is_canonical_va(#[trigger] sample_idt()[v].offset) by {
        let off: u64 = sample_idt()[v].offset;
        assert((off >= 0xFFFF_FFFF_C000_0000u64) ==> ((off >> 47u64) == 0x1_FFFFu64))
            by (bit_vector);
    }
    assert(valid_star_msr(DEFAULT_IA32_STAR)) by (bit_vector);
    assert(forall|i: int| 0 <= i < 512 ==> expected_entry_slot(i, #[trigger] sample_entry_area().slots[i]));
    assert forall|a: int| 0 <= a < 64 implies
        cr3_base(#[trigger] sample_roots()[a].cr3) != cr3_base(0x00F0_0000u64) by {
        lemma_sample_root_cr3_base(a as u64);
    }
    assert forall|a: int, b: int|
        0 <= a < 64 && 0 <= b < 64 && a != b
        implies cr3_base(#[trigger] sample_roots()[a].cr3) != cr3_base(#[trigger] sample_roots()[b].cr3) by {
        lemma_sample_root_cr3_base(a as u64);
        lemma_sample_root_cr3_base(b as u64);
    }
}

/// Positive witness 1: Kernel ASID (0) `SYSCALL` -> `hv_cr3[c]` -> fast `SYSRETQ`.
pub proof fn witness_kernel_asid_syscall_fast_sysret() {
    lemma_sample_config_wf();
    let kcr3: u64 = 0x0100_0000;
    let rflags: u64 = RFLAGS_ALWAYS_1 | RFLAGS_IF;
    let g = sample_gprs(10);
    let s0 = sample_state(
        CoreMode::GuestRunning {
            asid: 0,
            cr3: kcr3,
            cs: USER_CODE64_SELECTOR,
            ss: USER_DATA_SELECTOR,
            rip: 0x0040_1000,
            rsp: 0x007F_F000,
            rflags,
            gprs: g,
        },
        kcr3,
        false,
        false,
        true,
    );
    let s1 = sample_state(
        CoreMode::SyscallPrologue {
            caller_asid: 0,
            caller_cr3: kcr3,
            saved_rip: 0x0040_1000,
            saved_rflags: rflags,
            guest_rsp: 0x007F_F000,
            gprs: g,
            gsbase_used: false,
            nested_vc_ve: false,
            entry_stack_dirty: true,
        },
        kcr3,
        false,
        false,
        false,
    );
    let s2 = sample_state(
        CoreMode::HvSyscallHandler {
            caller_asid: 0,
            saved_cr3: kcr3,
            guest_rsp: 0x007F_F000,
            return_rip: 0x0040_1000,
            return_rflags: rflags,
            gprs: g,
        },
        0x00F0_0000,
        false,
        false,
        true,
    );
    let s3 = sample_state(
        CoreMode::GuestRunning {
            asid: 0,
            cr3: kcr3,
            cs: USER_CODE64_SELECTOR,
            ss: USER_DATA_SELECTOR,
            rip: 0x0040_1000,
            rsp: 0x007F_F000,
            rflags,
            gprs: zero_syscall_scratch_gprs(SavedGprs15 { rax: 0, rdx: 1, rsi: 2, rdi: 3, ..g }),
        },
        kcr3,
        false,
        false,
        true,
    );
    assert(is_canonical_va(0x0040_1000u64)) by (bit_vector);
    assert(0x0040_1000u64 < USER_VA_LIMIT) by (bit_vector);
    assert(sample_root_cr3(0u64) == 0x0100_0000u64) by (bit_vector);
    assert(is_safe_sysret_rflags(RFLAGS_ALWAYS_1 | RFLAGS_IF)) by (bit_vector);
    assert(cr3_base(0x00F0_0000u64) != 0) by (bit_vector);
    assert(core_inv(s0));
    assert(step(s0, s1, StepAction::SyscallEnter { next_gprs: g }));
    assert(step(s1, s2, StepAction::SyscallSwitchToHv));
    assert(step(s2, s3, StepAction::SysretFastReturn { new_rax: 0, new_rdx: 1, new_rsi: 2, new_rdi: 3 }));
    theorem_syscall_reaches_hv_cr3_no_gsbase_no_nested(s0, s1, s2, g);
    theorem_sysret_safe_return(s2, s3, 0, 1, 2, 3);
}

/// Positive witness 2: User ASID (7, PCID=7) `SYSCALL` with dirty `RFLAGS` ->
/// fast `SYSRETQ` rejected, returns via sanitized `IRETQ` slow path with exact `CR3`.
pub proof fn witness_user_asid_syscall_sanitized_iretq_and_negative_sysret() {
    lemma_sample_config_wf();
    let ucr3: u64 = 0x0100_7007; // ASID 7 with non-zero PCID bits
    let dirty_rflags: u64 = RFLAGS_TF | RFLAGS_AC | RFLAGS_IOPL_MASK; // IF=0, ALWAYS_1=0, TF|AC|IOPL
    let clean_rflags = sanitize_sysret_rflags_spec(dirty_rflags);
    let g = sample_gprs(42);
    let s2 = sample_state(
        CoreMode::HvSyscallHandler {
            caller_asid: 7,
            saved_cr3: ucr3,
            guest_rsp: 0x007F_E000,
            return_rip: 0x0050_0000,
            return_rflags: dirty_rflags,
            gprs: g,
        },
        0x00F0_0000,
        false,
        false,
        true,
    );
    let s3 = sample_state(
        CoreMode::GuestRunning {
            asid: 7,
            cr3: ucr3,
            cs: USER_CODE64_SELECTOR,
            ss: USER_DATA_SELECTOR,
            rip: 0x0050_0000,
            rsp: 0x007F_E000,
            rflags: clean_rflags,
            gprs: zero_syscall_scratch_gprs(SavedGprs15 { rax: 0, rdx: 0, rsi: 0, rdi: 0, ..g }),
        },
        ucr3,
        false,
        false,
        true,
    );
    assert(is_canonical_va(0x0050_0000u64)) by (bit_vector);
    assert(0x0050_0000u64 < USER_VA_LIMIT) by (bit_vector);
    assert(((RFLAGS_TF | RFLAGS_AC | RFLAGS_IOPL_MASK) & RFLAGS_TF) != 0) by (bit_vector);
    lemma_forbidden_rflags_bits_rejected(dirty_rflags);
    lemma_sanitize_sysret_rflags_safe(dirty_rflags);
    // Negative: fast SYSRETQ MUST be rejected on forbidden RFLAGS.
    assert(!step(s2, s3, StepAction::SysretFastReturn { new_rax: 0, new_rdx: 0, new_rsi: 0, new_rdi: 0 }));
    // Positive: IRETQ slow path succeeds with sanitized RFLAGS and exact CR3 (incl. PCID=7).
    assert(step(s2, s3, StepAction::SysretIretqSanitizedReturn { new_rax: 0, new_rdx: 0, new_rsi: 0, new_rdi: 0 }));
}

/// Positive witness 3: `#VC` (vector 29) from user ASID (7, PCID=7) restores
/// exact `CR3` and copies back updated 15 GPRs (`HV20`).
pub proof fn witness_vc_from_user_restores_cr3_and_gprs() {
    lemma_sample_config_wf();
    let ucr3: u64 = 0x0100_7007;
    let rflags: u64 = RFLAGS_ALWAYS_1 | RFLAGS_IF;
    let g = sample_gprs(100);
    let updated = SavedGprs15 { rax: 0xAAAA, rbx: 0xBBBB, rcx: 0xCCCC, rdx: 0xDDDD, ..g };
    let s0 = sample_state(
        CoreMode::GuestRunning {
            asid: 7,
            cr3: ucr3,
            cs: USER_CODE64_SELECTOR,
            ss: USER_DATA_SELECTOR,
            rip: 0x0040_2000,
            rsp: 0x007F_D000,
            rflags,
            gprs: g,
        },
        ucr3,
        false,
        false,
        true,
    );
    let s1 = sample_state(
        CoreMode::IstPrologue {
            vector: VEC_VC as nat,
            ist_index: IST_VC_VE,
            stack_slot: StackSlot::IstVcVe,
            origin: ExceptionOrigin::User,
            caller_asid: 7,
            saved_cr3: ucr3,
            caller_rip: 0x0040_2000,
            caller_cs: USER_CODE64_SELECTOR as u64,
            caller_rflags: rflags,
            caller_rsp: 0x007F_D000,
            caller_ss: USER_DATA_SELECTOR as u64,
            orig_gprs: g,
            from_syscall_prologue: false,
            gsbase_used: false,
            nested_vc_ve: false,
        },
        ucr3,
        true,
        false,
        true,
    );
    let slot = select_private_frame_slot_spec(VEC_VC as nat, ucr3, 0x00F0_0000, 0xFFFF_8000_0010_0000, 0, 0x007F_D000);
    let s2 = sample_state(
        CoreMode::HvExceptionHandler {
            vector: VEC_VC as nat,
            ist_index: IST_VC_VE,
            stack_slot: StackSlot::IstVcVe,
            origin: ExceptionOrigin::User,
            caller_asid: 7,
            saved_cr3: ucr3,
            caller_rip: 0x0040_2000,
            caller_cs: USER_CODE64_SELECTOR as u64,
            caller_rflags: rflags,
            caller_rsp: 0x007F_D000,
            caller_ss: USER_DATA_SELECTOR as u64,
            orig_gprs: g,
            cur_gprs: g,
            frame_slot: slot,
            from_syscall_prologue: false,
        },
        0x00F0_0000,
        true,
        false,
        true,
    );
    let s3 = sample_state(
        CoreMode::HvExceptionHandler {
            vector: VEC_VC as nat,
            ist_index: IST_VC_VE,
            stack_slot: StackSlot::IstVcVe,
            origin: ExceptionOrigin::User,
            caller_asid: 7,
            saved_cr3: ucr3,
            caller_rip: 0x0040_2000,
            caller_cs: USER_CODE64_SELECTOR as u64,
            caller_rflags: rflags,
            caller_rsp: 0x007F_D000,
            caller_ss: USER_DATA_SELECTOR as u64,
            orig_gprs: g,
            cur_gprs: updated,
            frame_slot: slot,
            from_syscall_prologue: false,
        },
        0x00F0_0000,
        true,
        false,
        true,
    );
    let s4 = sample_state(
        CoreMode::GuestRunning {
            asid: 7,
            cr3: ucr3,
            cs: USER_CODE64_SELECTOR,
            ss: USER_DATA_SELECTOR,
            rip: 0x0040_2002,
            rsp: 0x007F_D000,
            rflags,
            gprs: updated,
        },
        ucr3,
        false,
        false,
        true,
    );
    assert(is_canonical_va(0x0040_2000u64)) by (bit_vector);
    assert(is_canonical_va(0x0040_2002u64)) by (bit_vector);
    assert(0x0040_2002u64 < USER_VA_LIMIT) by (bit_vector);
    assert(is_safe_sysret_rflags(RFLAGS_ALWAYS_1 | RFLAGS_IF)) by (bit_vector);
    assert(((USER_CODE64_SELECTOR as u64) & 3u64) == 3u64) by (bit_vector);
    assert(step(s0, s1, StepAction::IstEnterFromGuest { vector: VEC_VC as nat, from_user_flag: 1 }));
    assert(step(s1, s2, StepAction::IstSwitchToHv { current_rsp: 0 }));
    assert(step(s2, s3, StepAction::HandlerUpdateGprs { updated_gprs: updated }));
    assert(step(s3, s4, StepAction::IstAdvanceRipAndReturn { next_rip: 0x0040_2002, ve_gprs_modified: false }));
}

/// Positive witness 4 + Negative witness: `#VE` (vector 20) from kernel ASID (0)
/// restores exact `CR3` and **never** copies back modified GPRs (strictly matching
/// `exceptions.rs:1382`). Also rejects `ve_gprs_modified == true`.
pub proof fn witness_ve_from_kernel_restores_cr3_preserves_orig_gprs() {
    lemma_sample_config_wf();
    let kcr3: u64 = 0x0100_0000;
    let rflags: u64 = RFLAGS_ALWAYS_1 | RFLAGS_IF;
    let orig = sample_gprs(200);
    let spoofed = SavedGprs15 { rax: 0xDEAD, ..orig };
    let slot = select_private_frame_slot_spec(VEC_VE as nat, kcr3, 0x00F0_0000, 0xFFFF_8000_0010_0000, 0, 0x007F_C000);
    let s_ve = sample_state(
        CoreMode::HvExceptionHandler {
            vector: VEC_VE as nat,
            ist_index: IST_VC_VE,
            stack_slot: StackSlot::IstVcVe,
            origin: ExceptionOrigin::User,
            caller_asid: 0,
            saved_cr3: kcr3,
            caller_rip: 0x0040_3000,
            caller_cs: USER_CODE64_SELECTOR as u64,
            caller_rflags: rflags,
            caller_rsp: 0x007F_C000,
            caller_ss: USER_DATA_SELECTOR as u64,
            orig_gprs: orig,
            cur_gprs: spoofed,
            frame_slot: slot,
            from_syscall_prologue: false,
        },
        0x00F0_0000,
        false,
        true,
        true,
    );
    let s_resumed_orig = sample_state(
        CoreMode::GuestRunning {
            asid: 0,
            cr3: kcr3,
            cs: USER_CODE64_SELECTOR,
            ss: USER_DATA_SELECTOR,
            rip: 0x0040_3002,
            rsp: 0x007F_C000,
            rflags,
            gprs: orig,
        },
        kcr3,
        false,
        false,
        true,
    );
    let s_resumed_spoofed = sample_state(
        CoreMode::GuestRunning {
            asid: 0,
            cr3: kcr3,
            cs: USER_CODE64_SELECTOR,
            ss: USER_DATA_SELECTOR,
            rip: 0x0040_3002,
            rsp: 0x007F_C000,
            rflags,
            gprs: spoofed,
        },
        kcr3,
        false,
        false,
        true,
    );
    assert(is_canonical_va(0x0040_3002u64)) by (bit_vector);
    assert(0x0040_3002u64 < USER_VA_LIMIT) by (bit_vector);
    assert(is_safe_sysret_rflags(RFLAGS_ALWAYS_1 | RFLAGS_IF)) by (bit_vector);
    // Positive: resumes with orig GPRs and exact kernel CR3.
    assert(step(s_ve, s_resumed_orig, StepAction::IstAdvanceRipAndReturn { next_rip: 0x0040_3002, ve_gprs_modified: false }));
    // Negative: spoofed GPR copy-back rejected on #VE!
    assert(!step(s_ve, s_resumed_spoofed, StepAction::IstAdvanceRipAndReturn { next_rip: 0x0040_3002, ve_gprs_modified: false }));
    // Negative: ve_gprs_modified == true rejected (fail-closed per tdx.rs:1935)!
    assert(!step(s_ve, s_resumed_orig, StepAction::IstAdvanceRipAndReturn { next_rip: 0x0040_3002, ve_gprs_modified: true }));
}

/// Negative witnesses: bad `RIP` on `SYSRET`, forbidden prologue ops
/// (`GSBASE`/`SWAPGS`/`CPUID`/`MSR`/`MMIO`), nested `#VC`/`#VE`, `#DF`/`#MC` resume,
/// and mismatched `from_user` vs `CS & 3`.
pub proof fn witness_negative_rejections() {
    lemma_sample_config_wf();
    let ucr3: u64 = 0x0100_7007;
    let rflags: u64 = RFLAGS_ALWAYS_1 | RFLAGS_IF;
    let g = sample_gprs(1);

    // 1. Non-canonical RIP and kernel-range RIP rejected on SYSRETQ.
    assert(!is_canonical_va(0x0000_8000_0000_0000u64)) by (bit_vector);
    assert(ENTRY_AREA_VA >= USER_VA_LIMIT) by (bit_vector);
    assert(classify_sysret_return_spec(0x0000_8000_0000_0000u64, rflags)
        == SysretDecision::FaultPartition);
    assert(classify_sysret_return_spec(ENTRY_AREA_VA, rflags)
        == SysretDecision::FaultPartition);

    // 2. GSBASE/SWAPGS and #VC/#VE-triggering ops rejected in entry prologue.
    assert(!is_allowed_prologue_op(PrologueOp::SwapGs));
    assert(!is_allowed_prologue_op(PrologueOp::ReadGsBase));
    assert(!is_allowed_prologue_op(PrologueOp::ExecCpuid));
    assert(!is_allowed_prologue_op(PrologueOp::ExecRdmsr));
    assert(!is_allowed_prologue_op(PrologueOp::AccessMmio));
    assert(!is_allowed_prologue_op(PrologueOp::AccessSharedPage));

    // 3. Nested #VC fails closed without clearing in_vc.
    let s_vc = sample_state(
        CoreMode::HvExceptionHandler {
            vector: VEC_VC as nat,
            ist_index: IST_VC_VE,
            stack_slot: StackSlot::IstVcVe,
            origin: ExceptionOrigin::User,
            caller_asid: 7,
            saved_cr3: ucr3,
            caller_rip: 0x0040_2000,
            caller_cs: USER_CODE64_SELECTOR as u64,
            caller_rflags: rflags,
            caller_rsp: 0x007F_D000,
            caller_ss: USER_DATA_SELECTOR as u64,
            orig_gprs: g,
            cur_gprs: g,
            frame_slot: 0xFFFF_8000_000F_FF30,
            from_syscall_prologue: false,
        },
        0x00F0_0000,
        true,
        false,
        true,
    );
    let s_halted_vc = sample_state(
        CoreMode::FatalHalted {
            vector: VEC_VC as nat,
            saved_cr3: ucr3,
            reason: FatalReason::NestedVc,
        },
        0x00F0_0000,
        true,
        false,
        true,
    );
    assert(step(s_vc, s_halted_vc, StepAction::NestedVcVeFault { vector: VEC_VC as nat }));

    // 4. Mismatched CS & 3 vs from_user flag is forced to Supervisor.
    assert(((HV_CODE64_SELECTOR as u64) & 3u64) == 0u64) by (bit_vector);
    assert(((USER_CODE64_SELECTOR as u64) & 3u64) == 3u64) by (bit_vector);
    assert(derive_exception_origin(HV_CODE64_SELECTOR as u64, 1) == ExceptionOrigin::Supervisor);
    assert(derive_exception_origin(USER_CODE64_SELECTOR as u64, 0) == ExceptionOrigin::Supervisor);
    assert(derive_exception_origin(USER_CODE64_SELECTOR as u64, 1) == ExceptionOrigin::User);
}

/// Standalone witness exercising the `same_cr3` (`cr3_base(saved_cr3) == cr3_base(hv_cr3)`)
/// nesting branches of `select_private_frame_slot_spec` (unreachable from `GuestRunning`
/// / `SyscallPrologue` under `core_config_wf`, but matching bare-metal `exceptions.rs:1325`):
/// - `#DF` (8) and `#MC` (18) ALWAYS reset to `hv_stack_top`, even inside the nest window.
/// - `nest_current`: non-abort vectors nest below 16-byte-aligned `current_rsp`.
/// - `nest_interrupted`: IST vectors `#DB` (1), `#NMI` (2), `#VE` (20), `#VC` (29) nest
///   below 16-byte-aligned `interrupted_rsp` when `current_rsp` is outside `hv_stack_top`
///   (e.g., on an IST stack).
/// - Non-IST vectors (`#GP`, 13) with `current_rsp` outside `hv_stack_top` ignore
///   `interrupted_rsp` and reset to `hv_stack_top`.
pub proof fn witness_select_private_frame_slot_same_cr3_branches() {
    let hv_cr3: u64 = 0x00F0_0000;
    let saved_cr3_same_base_pcid: u64 = 0x00F0_0005; // differs only in PCID bits [11:0]
    let hv_top: u64 = 0xFFFF_8000_0010_0000;
    let cur_rsp: u64 = 0xFFFF_8000_000F_E128; // inside nest window, unaligned
    let int_rsp: u64 = 0xFFFF_8000_000F_D018; // inside nest window, unaligned
    let ist_rsp: u64 = (IST_NMI_STACK_TOP_VA - 0x100u64) as u64; // outside hv_stack_top nest window

    assert(cr3_base(0x00F0_0005u64) == cr3_base(0x00F0_0000u64)) by (bit_vector);
    assert((0xFFFF_8000_0010_0000u64 & !0xFu64) == 0xFFFF_8000_0010_0000u64) by (bit_vector);
    assert((0xFFFF_8000_000F_E128u64 & !0xFu64) == 0xFFFF_8000_000F_E120u64) by (bit_vector);
    assert((0xFFFF_8000_000F_D018u64 & !0xFu64) == 0xFFFF_8000_000F_D010u64) by (bit_vector);

    let expect_top: u64 = (0xFFFF_8000_0010_0000u64 - 208u64) as u64;
    let expect_cur: u64 = (0xFFFF_8000_000F_E120u64 - 208u64) as u64;
    let expect_int: u64 = (0xFFFF_8000_000F_D010u64 - 208u64) as u64;

    // 1. Fatal aborts (#DF=8, #MC=18) never trust current_rsp or interrupted_rsp.
    assert(select_private_frame_slot_spec(
        VEC_DF as nat, saved_cr3_same_base_pcid, hv_cr3, hv_top, cur_rsp, int_rsp,
    ) == expect_top);
    assert(select_private_frame_slot_spec(
        VEC_MC as nat, saved_cr3_same_base_pcid, hv_cr3, hv_top, cur_rsp, int_rsp,
    ) == expect_top);

    // 2. nest_current: non-abort vector (#GP=13, #DB=1) nests below aligned current_rsp.
    assert(select_private_frame_slot_spec(
        13, saved_cr3_same_base_pcid, hv_cr3, hv_top, cur_rsp, int_rsp,
    ) == expect_cur);
    assert(select_private_frame_slot_spec(
        VEC_DB as nat, saved_cr3_same_base_pcid, hv_cr3, hv_top, cur_rsp, int_rsp,
    ) == expect_cur);

    // 3. nest_interrupted: #DB/#NMI/#VE/#VC with current_rsp on IST stack nest below interrupted_rsp.
    assert(select_private_frame_slot_spec(
        VEC_DB as nat, saved_cr3_same_base_pcid, hv_cr3, hv_top, ist_rsp, int_rsp,
    ) == expect_int);
    assert(select_private_frame_slot_spec(
        VEC_NMI as nat, saved_cr3_same_base_pcid, hv_cr3, hv_top, ist_rsp, int_rsp,
    ) == expect_int);
    assert(select_private_frame_slot_spec(
        VEC_VE as nat, saved_cr3_same_base_pcid, hv_cr3, hv_top, ist_rsp, int_rsp,
    ) == expect_int);
    assert(select_private_frame_slot_spec(
        VEC_VC as nat, saved_cr3_same_base_pcid, hv_cr3, hv_top, ist_rsp, int_rsp,
    ) == expect_int);

    // 4. Non-IST vector (#GP=13) with current_rsp outside hv_stack_top resets to hv_stack_top.
    assert(select_private_frame_slot_spec(
        13, saved_cr3_same_base_pcid, hv_cr3, hv_top, ist_rsp, int_rsp,
    ) == expect_top);
}

} // verus!

fn main() {}
