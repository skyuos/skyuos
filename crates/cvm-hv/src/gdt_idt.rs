//! Minimal bare-metal x86-64 helpers for loading descriptor tables, TSS,
//! `CR3`, and `IA32_EFER.NXE`.

#![cfg(all(target_arch = "x86_64", target_os = "none"))]

use crate::entry_area::DescriptorTablePointer;
use crate::syscall::{EFER_NXE, IA32_EFER_MSR};

/// Enables `IA32_EFER.NXE` so page-table entries with [`crate::PTE_NX`] are
/// architecturally valid rather than triggering `#PF` with `RSVD = 1`.
///
/// # Safety
///
/// Caller must run at CPL0 on a CPU supporting the NX/XD feature bit.
pub unsafe fn enable_nxe() {
    let lo: u32;
    let hi: u32;
    core::arch::asm!(
        "rdmsr",
        in("ecx") IA32_EFER_MSR,
        out("eax") lo,
        out("edx") hi,
        options(nomem, nostack, preserves_flags),
    );
    let efer = (u64::from(hi) << 32) | u64::from(lo) | EFER_NXE;
    let new_lo = efer as u32;
    let new_hi = (efer >> 32) as u32;
    core::arch::asm!(
        "wrmsr",
        in("ecx") IA32_EFER_MSR,
        in("eax") new_lo,
        in("edx") new_hi,
        options(nomem, nostack, preserves_flags),
    );
}

/// Reads the current `CR3` register value.
///
/// # Safety
///
/// Caller must run at CPL0.
#[must_use]
pub unsafe fn read_cr3() -> u64 {
    let cr3: u64;
    core::arch::asm!(
        "mov {}, cr3",
        out(reg) cr3,
        options(nomem, nostack, preserves_flags),
    );
    cr3
}

/// Writes `cr3` to the hardware `CR3` register.
///
/// # Safety
///
/// `cr3` must reference a valid, 4 KiB-aligned four-level page-table root that
/// maps the currently executing code, stack, and active descriptor tables.
pub unsafe fn write_cr3(cr3: u64) {
    core::arch::asm!(
        "mov cr3, {}",
        in(reg) cr3,
        options(nostack, preserves_flags),
    );
}

/// Reads the current `CR2` register value (faulting linear address on `#PF`).
///
/// # Safety
///
/// Caller must run at CPL0.
#[must_use]
pub unsafe fn read_cr2() -> u64 {
    let cr2: u64;
    core::arch::asm!(
        "mov {}, cr2",
        out(reg) cr2,
        options(nomem, nostack, preserves_flags),
    );
    cr2
}

/// Loads `GDTR` from `ptr`.
///
/// # Safety
///
/// `ptr` must point to a valid 10-byte `GDTR` descriptor whose base and limit
/// reference an initialized GDT containing the active `CS`/`DS`/`SS` selectors.
pub unsafe fn lgdt(ptr: &DescriptorTablePointer) {
    core::arch::asm!(
        "lgdt [{}]",
        in(reg) ptr.bytes.as_ptr(),
        options(readonly, nostack, preserves_flags),
    );
}

/// Loads `IDTR` from `ptr`.
///
/// # Safety
///
/// `ptr` must point to a valid 10-byte `IDTR` descriptor referencing an
/// initialized 256-entry IDT mapped in the active address space.
pub unsafe fn lidt(ptr: &DescriptorTablePointer) {
    core::arch::asm!(
        "lidt [{}]",
        in(reg) ptr.bytes.as_ptr(),
        options(readonly, nostack, preserves_flags),
    );
}

/// Loads the Task Register (`TR`) with `selector`.
///
/// # Safety
///
/// `selector` must index an available (non-busy) 64-bit TSS descriptor in the
/// active GDT, and the active GDT mapping must be writable so hardware can set
/// the Busy bit (`0x9 -> 0xB`).
pub unsafe fn ltr(selector: u16) {
    core::arch::asm!(
        "ltr {0:x}",
        in(reg) selector,
        options(nostack, preserves_flags),
    );
}

/// Reloads `CS` via far return and loads `data_sel` into `DS`, `ES`, `FS`, `GS`, and `SS`.
///
/// # Safety
///
/// `code_sel` and `data_sel` must be valid ring-0 64-bit code and flat data
/// selectors in the active GDT.
pub unsafe fn reload_segments(code_sel: u16, data_sel: u16) {
    core::arch::asm!(
        "push {code}",
        "lea {tmp}, [rip + 2f]",
        "push {tmp}",
        "retfq",
        "2:",
        "mov ds, {data:x}",
        "mov es, {data:x}",
        "mov fs, {data:x}",
        "mov gs, {data:x}",
        "mov ss, {data:x}",
        code = in(reg) u64::from(code_sel),
        data = in(reg) data_sel,
        tmp = out(reg) _,
        options(preserves_flags),
    );
}

/// Loads a core's GDT, TSS, and IDT, leaving `GDTR` and `IDTR` pointing at the
/// read-only entry-area mappings.
///
/// `ltr` is issued while `GDTR` temporarily points at the writable direct-map
/// alias so hardware can set the TSS Busy bit safely even with `CR0.WP = 1`,
/// after which `GDTR` switches to the read-only entry-area mapping.
///
/// # Safety
///
/// Caller must run at CPL0 with `hv_cr3[c]` active (mapping both the direct
/// alias and `ENTRY_AREA_VA`). `gdt_direct_ptr` and `gdt_entry_ptr` must alias
/// the exact same initialized GDT backing frame, and `idt_entry_ptr` must point
/// to the initialized read-only IDT frame.
pub unsafe fn load_core_tables(
    gdt_direct_ptr: &DescriptorTablePointer,
    gdt_entry_ptr: &DescriptorTablePointer,
    idt_entry_ptr: &DescriptorTablePointer,
    code_sel: u16,
    data_sel: u16,
    tss_sel: u16,
) {
    lgdt(gdt_direct_ptr);
    ltr(tss_sel);
    lgdt(gdt_entry_ptr);
    reload_segments(code_sel, data_sel);
    lidt(idt_entry_ptr);
}
