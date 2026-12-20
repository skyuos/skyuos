//! Per-core supervisor-only entry area, GDT/IDT/TSS encoders, and `hv_cr3[c]`
//! subtree builder (`HV04-entry-area-core-roots`, design §3.3 & §7.3).
//!
//! This module is pure, `#![no_std]`, zero-heap, and forbids `unsafe` code.
//!
//! # Layout at [`ENTRY_AREA_VA`] (`0xFFFF_FFFF_C000_0000`)
//!
//! Placed in the top 2 GiB (sign-extended 32-bit absolute addressing) and
//! aligned to 2 MiB so every core's entire entry area lives inside a single
//! 4 KiB page-table frame (`PT`), linked via one dedicated `PD` and `PDPT`
//! under `PML4[511]`. Every `CR3` root belonging to a partition scheduled on
//! core `c` (including `hv_cr3[c]`) points `PML4[511]` at core `c`'s subtree
//! using [`link_entry_area`].
//!
//! Note on GDT/TSS/IDT page split: a full architectural 256-entry 64-bit IDT
//! occupies exactly `256 * 16 = 4096` bytes (one full 4 KiB page), so GDT+TSS
//! and IDT cannot share a single 4 KiB page. They occupy two adjacent
//! supervisor-only read-only (`R--`, `NX`, `U/S = 0`) pages:
//!
//! | Offset | Size | Perms | Contents |
//! | :--- | :--- | :--- | :--- |
//! | `+0x0000` | 4 KiB | `R-X`, `U/S=0` | Trampoline code page |
//! | `+0x1000` | 4 KiB | `R--`, `NX`, `U/S=0` | GDT (`+0x000`, 56 B) and TSS64 (`+0x100`, 104 B) |
//! | `+0x2000` | 4 KiB | `R--`, `NX`, `U/S=0` | IDT (256 × 16 B = 4096 B) |
//! | `+0x3000` | 4 KiB | `RW-`, `NX`, `U/S=0` | [`TrampolineMeta`] page |
//! | `+0x4000` | 4 KiB | unmapped | Guard page |
//! | `+0x5000` | 16 KiB | `RW-`, `NX`, `U/S=0` | `SYSCALL` entry stack |
//! | `+0x9000` | 4 KiB | unmapped | Guard page |
//! | `+0xA000` | 16 KiB | `RW-`, `NX`, `U/S=0` | `IST_NMI` (1) stack |
//! | `+0xE000` | 4 KiB | unmapped | Guard page |
//! | `+0xF000` | 16 KiB | `RW-`, `NX`, `U/S=0` | `IST_DB` (2) stack |
//! | `+0x13000` | 4 KiB | unmapped | Guard page |
//! | `+0x14000` | 16 KiB | `RW-`, `NX`, `U/S=0` | `IST_DF` (3) stack |
//! | `+0x18000` | 4 KiB | unmapped | Guard page |
//! | `+0x19000` | 16 KiB | `RW-`, `NX`, `U/S=0` | `IST_MC` (4) stack |
//! | `+0x1D000` | 4 KiB | unmapped | Guard page |
//! | `+0x1E000` | 16 KiB | `RW-`, `NX`, `U/S=0` | `IST_VC_VE` (5) stack |
//! | `+0x22000` | 4 KiB | unmapped | Trailing guard page |
//!
//! Total span is `0x23000` (140 KiB = 35 pages), well inside 2 MiB. All
//! remaining PT slots (`35..512`) are left unmapped.

#![forbid(unsafe_code)]

use core::mem::{align_of, offset_of, size_of};

use hv_abi::{HvStatus, LARGE_PAGE_SIZE, PAGE_SIZE, USER_VA_LIMIT};

use crate::page_table::{
    encode_intermediate, is_canonical_va, is_valid_phys_4k, pd_index, pdpt_index, pml4_index,
    pt_index, FrameId, PageTableEntry, PageTableMemory, ENTRIES_PER_TABLE, PTE_ADDR_MASK, PTE_NX,
    PTE_PRESENT, PTE_WRITABLE,
};

/// Fixed virtual base address of the supervisor-only entry area (top 2 GiB, 2 MiB-aligned).
///
/// Placed at `-1 GiB` (`0xFFFF_FFFF_C000_0000`) so the entry trampoline can
/// reference every per-core datum with sign-extended 32-bit absolute operands
/// without `SWAPGS` (§3.3).
pub const ENTRY_AREA_VA: u64 = 0xFFFF_FFFF_C000_0000;

/// Architectural floor for sign-extended 32-bit absolute addressing (`-2 GiB`).
pub const TOP_2GIB_BASE: u64 = 0xFFFF_FFFF_8000_0000;

/// `PML4` index covering [`ENTRY_AREA_VA`] (`511`).
pub const ENTRY_AREA_PML4_INDEX: usize = pml4_index(ENTRY_AREA_VA);

/// `PDPT` index covering [`ENTRY_AREA_VA`] (`511`).
pub const ENTRY_AREA_PDPT_INDEX: usize = pdpt_index(ENTRY_AREA_VA);

/// `PD` index covering [`ENTRY_AREA_VA`] (`0`).
pub const ENTRY_AREA_PD_INDEX: usize = pd_index(ENTRY_AREA_VA);

/// Number of 4 KiB pages backing each entry-area stack (`16 KiB`).
pub const STACK_PAGES: usize = 4;

/// Byte size of each entry-area stack (`16 KiB`).
pub const STACK_SIZE: u64 = (STACK_PAGES as u64) * PAGE_SIZE;

/// Total number of mapped 4 KiB frames in one core's entry area (4 fixed + 6 × 4 stack pages).
pub const ENTRY_AREA_MAPPED_PAGES: usize = 4 + 6 * STACK_PAGES;

/// Offset of the `R-X` trampoline code page.
pub const OFF_TRAMPOLINE: u64 = 0x0000;
/// Offset of the `R--` GDT + TSS page.
pub const OFF_GDT_TSS: u64 = 0x1000;
/// Offset of the `R--` 256-entry IDT page.
pub const OFF_IDT: u64 = 0x2000;
/// Offset of the `RW-` [`TrampolineMeta`] page.
pub const OFF_META: u64 = 0x3000;
/// Offset of the unmapped guard page preceding the `SYSCALL` entry stack.
pub const OFF_GUARD_SYSCALL: u64 = 0x4000;
/// Offset of the 16 KiB `RW-` `SYSCALL` entry stack.
pub const OFF_SYSCALL_STACK: u64 = 0x5000;
/// Offset of the unmapped guard page preceding the `IST_NMI` stack.
pub const OFF_GUARD_NMI: u64 = 0x9000;
/// Offset of the 16 KiB `RW-` `IST_NMI` stack.
pub const OFF_IST_NMI_STACK: u64 = 0xA000;
/// Offset of the unmapped guard page preceding the `IST_DB` stack.
pub const OFF_GUARD_DB: u64 = 0xE000;
/// Offset of the 16 KiB `RW-` `IST_DB` stack.
pub const OFF_IST_DB_STACK: u64 = 0xF000;
/// Offset of the unmapped guard page preceding the `IST_DF` stack.
pub const OFF_GUARD_DF: u64 = 0x13000;
/// Offset of the 16 KiB `RW-` `IST_DF` stack.
pub const OFF_IST_DF_STACK: u64 = 0x14000;
/// Offset of the unmapped guard page preceding the `IST_MC` stack.
pub const OFF_GUARD_MC: u64 = 0x18000;
/// Offset of the 16 KiB `RW-` `IST_MC` stack.
pub const OFF_IST_MC_STACK: u64 = 0x19000;
/// Offset of the unmapped guard page preceding the `IST_VC_VE` stack.
pub const OFF_GUARD_VC_VE: u64 = 0x1D000;
/// Offset of the 16 KiB `RW-` `IST_VC_VE` stack.
pub const OFF_IST_VC_VE_STACK: u64 = 0x1E000;
/// Offset of the trailing unmapped guard page above the `IST_VC_VE` stack.
pub const OFF_GUARD_END: u64 = 0x22000;
/// Total byte span of the entry-area layout including guard pages (`140 KiB`, < 2 MiB).
pub const ENTRY_AREA_SIZE: u64 = OFF_GUARD_END + PAGE_SIZE;

/// Byte offset of [`Gdt`] inside the `OFF_GDT_TSS` page.
pub const GDT_OFFSET_IN_PAGE: u64 = 0x000;
/// Byte offset of [`Tss64`] inside the `OFF_GDT_TSS` page.
pub const TSS_OFFSET_IN_PAGE: u64 = 0x100;

/// Virtual address of the `R-X` trampoline code page.
pub const ENTRY_AREA_TRAMPOLINE_VA: u64 = ENTRY_AREA_VA + OFF_TRAMPOLINE;
/// Virtual address of the `R--` GDT + TSS page.
pub const ENTRY_AREA_GDT_TSS_VA: u64 = ENTRY_AREA_VA + OFF_GDT_TSS;
/// Virtual address of the core's read-only [`Gdt`].
pub const ENTRY_AREA_GDT_VA: u64 = ENTRY_AREA_GDT_TSS_VA + GDT_OFFSET_IN_PAGE;
/// Virtual address of the core's read-only [`Tss64`].
pub const ENTRY_AREA_TSS_VA: u64 = ENTRY_AREA_GDT_TSS_VA + TSS_OFFSET_IN_PAGE;
/// Virtual address of the `R--` 256-entry [`Idt`] page.
pub const ENTRY_AREA_IDT_VA: u64 = ENTRY_AREA_VA + OFF_IDT;
/// Virtual address of the `RW-` [`TrampolineMeta`] page.
pub const ENTRY_AREA_META_VA: u64 = ENTRY_AREA_VA + OFF_META;

/// Top (exclusive) virtual address of the `SYSCALL` entry stack (16-byte aligned).
pub const SYSCALL_STACK_TOP_VA: u64 = ENTRY_AREA_VA + OFF_SYSCALL_STACK + STACK_SIZE;
/// Top (exclusive) virtual address of the `IST_NMI` stack (16-byte aligned).
pub const IST_NMI_STACK_TOP_VA: u64 = ENTRY_AREA_VA + OFF_IST_NMI_STACK + STACK_SIZE;
/// Top (exclusive) virtual address of the `IST_DB` stack (16-byte aligned).
pub const IST_DB_STACK_TOP_VA: u64 = ENTRY_AREA_VA + OFF_IST_DB_STACK + STACK_SIZE;
/// Top (exclusive) virtual address of the `IST_DF` stack (16-byte aligned).
pub const IST_DF_STACK_TOP_VA: u64 = ENTRY_AREA_VA + OFF_IST_DF_STACK + STACK_SIZE;
/// Top (exclusive) virtual address of the `IST_MC` stack (16-byte aligned).
pub const IST_MC_STACK_TOP_VA: u64 = ENTRY_AREA_VA + OFF_IST_MC_STACK + STACK_SIZE;
/// Top (exclusive) virtual address of the `IST_VC_VE` stack (16-byte aligned).
pub const IST_VC_VE_STACK_TOP_VA: u64 = ENTRY_AREA_VA + OFF_IST_VC_VE_STACK + STACK_SIZE;

/// Null segment selector (`0x00`).
pub const GDT_NULL_SELECTOR: u16 = 0x00;
/// `cvm-hv` 64-bit code segment selector (`CPL0`, `0x08`).
pub const HV_CODE64_SELECTOR: u16 = 0x08;
/// `cvm-hv` flat data/stack segment selector (`CPL0`, `0x10`).
pub const HV_DATA_SELECTOR: u16 = 0x10;
/// Guest 64-bit/compat data/stack segment selector (`CPL3`, GDT offset `0x18`, RPL `3`).
pub const USER_DATA_SELECTOR: u16 = 0x1B;
/// Guest 64-bit code segment selector (`CPL3`, GDT offset `0x20`, RPL `3`).
pub const USER_CODE64_SELECTOR: u16 = 0x23;
/// 64-bit TSS descriptor selector (16-byte descriptor at GDT offset `0x28..0x38`).
pub const TSS_SELECTOR: u16 = 0x28;

/// Value for `IA32_STAR[47:32]`: `SYSCALL` loads `CS = 0x08`, `SS = 0x10`.
pub const SYSCALL_STAR_KERNEL_BASE: u16 = HV_CODE64_SELECTOR;
/// Value for `IA32_STAR[63:48]`: `0x13` (`0x10 | 3`) so 64-bit `SYSRET` loads
/// `SS = 0x13 + 8 = 0x1B` and `CS = 0x13 + 16 = 0x23` with RPL `3` on both
/// Intel (which ORs in `3`) and AMD SEV-SNP (which adds `8` without OR-ing RPL).
pub const SYSRET_STAR_USER_BASE: u16 = 0x13;

/// GDT descriptor: 64-bit supervisor code (`P=1, DPL=0, S=1, RX, A=1, L=1, G=1`).
///
/// The Accessed bit (`A=1`) is pre-set so reloading `CS` never attempts a
/// hardware write to the read-only entry-area GDT page.
pub const DESC_HV_CODE64: u64 = 0x00AF_9B00_0000_FFFF;
/// GDT descriptor: flat supervisor data (`P=1, DPL=0, S=1, RW, A=1, D/B=1, G=1`).
pub const DESC_HV_DATA: u64 = 0x00CF_9300_0000_FFFF;
/// GDT descriptor: flat user data (`P=1, DPL=3, S=1, RW, A=1, D/B=1, G=1`).
pub const DESC_USER_DATA: u64 = 0x00CF_F300_0000_FFFF;
/// GDT descriptor: 64-bit user code (`P=1, DPL=3, S=1, RX, A=1, L=1, G=1`).
pub const DESC_USER_CODE64: u64 = 0x00AF_FB00_0000_FFFF;

/// Architectural byte size of the 64-bit Task State Segment (`0x68`).
pub const TSS64_SIZE: usize = 104;

/// 64-bit interrupt gate `type_attr` byte (`P=1, DPL=0, S=0, Type=0xE`).
pub const IDT_TYPE_INTERRUPT_GATE: u8 = 0x8E;

/// Number of entries in an x86-64 Interrupt Descriptor Table.
pub const IDT_ENTRIES: usize = 256;

/// 1-based IST index for Non-Maskable Interrupt (`#NMI`).
pub const IST_NMI: u8 = 1;
/// 1-based IST index for Debug exception (`#DB`).
pub const IST_DB: u8 = 2;
/// 1-based IST index for Double Fault (`#DF`).
pub const IST_DF: u8 = 3;
/// 1-based IST index for Machine Check (`#MC`).
pub const IST_MC: u8 = 4;
/// 1-based IST index shared by SEV-SNP `#VC` and TDX `#VE`.
pub const IST_VC_VE: u8 = 5;

/// x86-64 exception vector for `#DB` (Debug).
pub const VEC_DB: usize = 1;
/// x86-64 exception vector for `#NMI` (Non-Maskable Interrupt).
pub const VEC_NMI: usize = 2;
/// x86-64 exception vector for `#DF` (Double Fault).
pub const VEC_DF: usize = 8;
/// x86-64 exception vector for `#MC` (Machine Check).
pub const VEC_MC: usize = 18;
/// x86-64 exception vector for `#VE` (TDX Virtualization Exception).
pub const VEC_VE: usize = 20;
/// x86-64 exception vector for `#VC` (SEV-SNP VMM Communication Exception).
pub const VEC_VC: usize = 29;

/// Per-core metadata page layout mapped `RW-` (`NX`, `U/S = 0`) at [`ENTRY_AREA_META_VA`].
///
/// The trampoline uses these fields via sign-extended 32-bit absolute addressing
/// with no `SWAPGS` (§3.3).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrampolineMeta {
    /// Physical address of this core's private hypervisor `CR3` root (`hv_cr3[c]`).
    pub hv_cr3: u64,
    /// Scratch slot holding the interrupted guest `RSP` during the `SYSCALL` window.
    pub saved_guest_rsp: u64,
    /// Top virtual address of `cvm-hv`'s private per-core stack.
    pub hv_stack_top: u64,
    /// Physical CPU core identifier (`c`).
    pub core_id: u64,
    /// Zero padding filling out the 64-byte cache line.
    pub _reserved: [u64; 4],
}

impl TrampolineMeta {
    /// Constructs a zero-padded [`TrampolineMeta`] for `core_id`.
    #[must_use]
    pub const fn new(hv_cr3: u64, hv_stack_top: u64, core_id: u64) -> Self {
        Self {
            hv_cr3,
            saved_guest_rsp: 0,
            hv_stack_top,
            core_id,
            _reserved: [0; 4],
        }
    }
}

/// 10-byte x86-64 `GDTR` / `IDTR` pseudo-descriptor encoded cleanly without
/// packed references (`limit: u16` at `0..2`, `base: u64` at `2..10`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DescriptorTablePointer {
    /// Raw little-endian bytes (`[limit_lo, limit_hi, base_0..base_7]`).
    pub bytes: [u8; 10],
}

impl DescriptorTablePointer {
    /// Encodes a 16-bit byte limit and 64-bit linear base address.
    #[must_use]
    pub const fn new(limit: u16, base: u64) -> Self {
        let lim = limit.to_le_bytes();
        let b = base.to_le_bytes();
        Self {
            bytes: [
                lim[0], lim[1], b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ],
        }
    }

    /// Decodes the 16-bit byte limit.
    #[must_use]
    pub const fn limit(&self) -> u16 {
        u16::from_le_bytes([self.bytes[0], self.bytes[1]])
    }

    /// Decodes the 64-bit linear base address.
    #[must_use]
    pub const fn base(&self) -> u64 {
        u64::from_le_bytes([
            self.bytes[2],
            self.bytes[3],
            self.bytes[4],
            self.bytes[5],
            self.bytes[6],
            self.bytes[7],
            self.bytes[8],
            self.bytes[9],
        ])
    }
}

/// Encodes a 16-byte 64-bit Available TSS system descriptor (`S=0, DPL=0, P=1, Type=0x9`).
#[must_use]
pub const fn encode_tss_descriptor(tss_base: u64, tss_limit: u32) -> (u64, u64) {
    let lim_lo = (tss_limit & 0xFFFF) as u64;
    let lim_hi = ((tss_limit >> 16) & 0x0F) as u64;
    let base_0_15 = tss_base & 0xFFFF;
    let base_16_23 = (tss_base >> 16) & 0xFF;
    let base_24_31 = (tss_base >> 24) & 0xFF;
    let base_32_63 = tss_base >> 32;
    let access: u64 = 0x89; // P=1, DPL=0, S=0, Type=0x9 (available 64-bit TSS)
    let low = lim_lo
        | (base_0_15 << 16)
        | (base_16_23 << 32)
        | (access << 40)
        | (lim_hi << 48)
        | (base_24_31 << 56);
    let high = base_32_63;
    (low, high)
}

/// Per-core Global Descriptor Table (`7 * 8 = 56` bytes).
///
/// Layout:
/// - `0x00`: null descriptor
/// - `0x08`: `hv_code64` (`CPL0`, `RX`, `L=1`)
/// - `0x10`: `hv_data` (`CPL0`, `RW`)
/// - `0x18`: `user_data` (`CPL3`, `RW`, selector `0x1B`, `STAR[63:48] + 8`)
/// - `0x20`: `user_code64` (`CPL3`, `RX`, `L=1`, selector `0x23`, `STAR[63:48] + 16`)
/// - `0x28..0x38`: 16-byte 64-bit TSS descriptor (selector `0x28`)
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gdt {
    /// Raw 8-byte descriptor slots.
    pub entries: [u64; 7],
}

impl Gdt {
    /// Builds a per-core [`Gdt`] whose TSS descriptor points at `tss_va`.
    #[must_use]
    pub const fn new(tss_va: u64) -> Self {
        let (tss_lo, tss_hi) = encode_tss_descriptor(tss_va, (TSS64_SIZE - 1) as u32);
        Self {
            entries: [
                0,
                DESC_HV_CODE64,
                DESC_HV_DATA,
                DESC_USER_DATA,
                DESC_USER_CODE64,
                tss_lo,
                tss_hi,
            ],
        }
    }

    /// Returns a [`DescriptorTablePointer`] referencing this GDT at linear address `gdt_va`.
    #[must_use]
    pub const fn pointer(gdt_va: u64) -> DescriptorTablePointer {
        DescriptorTablePointer::new((size_of::<Self>() - 1) as u16, gdt_va)
    }
}

/// Byte-exact 104-byte x86-64 Task State Segment (`Tss64`).
///
/// Stored in little-endian architectural byte order without `#[repr(packed)]`
/// so all accessors remain safe with zero alignment hazards.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tss64 {
    bytes: [u8; TSS64_SIZE],
}

impl Tss64 {
    /// Offset of `rsp[0]` in `Tss64`.
    pub const OFF_RSP0: usize = 0x04;
    /// Offset of `ist[0]` (`IST1`) in `Tss64`.
    pub const OFF_IST0: usize = 0x24;
    /// Offset of `iomap_base` in `Tss64`.
    pub const OFF_IOMAP_BASE: usize = 0x66;

    /// Builds a `Tss64` with `rsp0`, the 5 dedicated IST stack tops, and an
    /// empty I/O permission bitmap (`iomap_base == 104`).
    #[must_use]
    pub const fn new(
        rsp0: u64,
        ist_nmi: u64,
        ist_db: u64,
        ist_df: u64,
        ist_mc: u64,
        ist_vc_ve: u64,
    ) -> Self {
        let mut bytes = [0u8; TSS64_SIZE];
        write_u64_le(&mut bytes, Self::OFF_RSP0, rsp0);
        write_u64_le(
            &mut bytes,
            Self::OFF_IST0 + (IST_NMI as usize - 1) * 8,
            ist_nmi,
        );
        write_u64_le(
            &mut bytes,
            Self::OFF_IST0 + (IST_DB as usize - 1) * 8,
            ist_db,
        );
        write_u64_le(
            &mut bytes,
            Self::OFF_IST0 + (IST_DF as usize - 1) * 8,
            ist_df,
        );
        write_u64_le(
            &mut bytes,
            Self::OFF_IST0 + (IST_MC as usize - 1) * 8,
            ist_mc,
        );
        write_u64_le(
            &mut bytes,
            Self::OFF_IST0 + (IST_VC_VE as usize - 1) * 8,
            ist_vc_ve,
        );
        let iomap = (TSS64_SIZE as u16).to_le_bytes();
        bytes[Self::OFF_IOMAP_BASE] = iomap[0];
        bytes[Self::OFF_IOMAP_BASE + 1] = iomap[1];
        Self { bytes }
    }

    /// Builds a `Tss64` populated with the canonical [`ENTRY_AREA_VA`] stack tops.
    #[must_use]
    pub const fn for_entry_area() -> Self {
        Self::new(
            SYSCALL_STACK_TOP_VA,
            IST_NMI_STACK_TOP_VA,
            IST_DB_STACK_TOP_VA,
            IST_DF_STACK_TOP_VA,
            IST_MC_STACK_TOP_VA,
            IST_VC_VE_STACK_TOP_VA,
        )
    }

    /// Returns the raw 104-byte TSS image.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; TSS64_SIZE] {
        &self.bytes
    }

    /// Reads `rsp[0]`.
    #[must_use]
    pub const fn rsp0(&self) -> u64 {
        read_u64_le(&self.bytes, Self::OFF_RSP0)
    }

    /// Reads 1-based IST stack pointer `ist_index` (`1..=7`), returning `None` if out of range.
    #[must_use]
    pub const fn ist(&self, ist_index: u8) -> Option<u64> {
        if ist_index >= 1 && ist_index <= 7 {
            Some(read_u64_le(
                &self.bytes,
                Self::OFF_IST0 + (ist_index as usize - 1) * 8,
            ))
        } else {
            None
        }
    }

    /// Reads `iomap_base`.
    #[must_use]
    pub const fn iomap_base(&self) -> u16 {
        u16::from_le_bytes([
            self.bytes[Self::OFF_IOMAP_BASE],
            self.bytes[Self::OFF_IOMAP_BASE + 1],
        ])
    }
}

const fn write_u64_le(buf: &mut [u8], offset: usize, value: u64) {
    let b = value.to_le_bytes();
    let mut i = 0;
    while i < 8 {
        buf[offset + i] = b[i];
        i += 1;
    }
}

const fn read_u64_le(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ])
}

/// 16-byte 64-bit IDT interrupt/trap gate descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdtEntry {
    /// Handler virtual address bits `0..16`.
    pub offset_low: u16,
    /// Target code segment selector (`HV_CODE64_SELECTOR = 0x08`).
    pub selector: u16,
    /// Interrupt Stack Table index (`0..=7`, upper 5 bits must be `0`).
    pub ist: u8,
    /// Gate type and attributes (`0x8E` for a ring-0 64-bit interrupt gate).
    pub type_attr: u8,
    /// Handler virtual address bits `16..32`.
    pub offset_mid: u16,
    /// Handler virtual address bits `32..64`.
    pub offset_high: u32,
    /// Reserved; must be `0`.
    pub reserved: u32,
}

impl IdtEntry {
    /// Non-present zero IDT entry.
    pub const MISSING: Self = Self {
        offset_low: 0,
        selector: 0,
        ist: 0,
        type_attr: 0,
        offset_mid: 0,
        offset_high: 0,
        reserved: 0,
    };

    /// Encodes a ring-0 64-bit interrupt gate (`selector = 0x08`, `type_attr = 0x8E`).
    ///
    /// # Panics
    ///
    /// Panics if `ist > 5` (only IST slots `1..=5` are provisioned in the entry area).
    #[must_use]
    pub const fn interrupt_gate(offset: u64, ist: u8) -> Self {
        assert!(
            ist <= IST_VC_VE,
            "IST index exceeds provisioned entry-area stacks"
        );
        Self {
            offset_low: (offset & 0xFFFF) as u16,
            selector: HV_CODE64_SELECTOR,
            ist,
            type_attr: IDT_TYPE_INTERRUPT_GATE,
            offset_mid: ((offset >> 16) & 0xFFFF) as u16,
            offset_high: ((offset >> 32) & 0xFFFF_FFFF) as u32,
            reserved: 0,
        }
    }

    /// Reconstructs the 64-bit handler virtual address.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        (self.offset_low as u64)
            | ((self.offset_mid as u64) << 16)
            | ((self.offset_high as u64) << 32)
    }

    /// Encodes this entry into its 16 architectural little-endian bytes.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; 16] {
        let lo = self.offset_low.to_le_bytes();
        let sel = self.selector.to_le_bytes();
        let mid = self.offset_mid.to_le_bytes();
        let hi = self.offset_high.to_le_bytes();
        let res = self.reserved.to_le_bytes();
        [
            lo[0],
            lo[1],
            sel[0],
            sel[1],
            self.ist,
            self.type_attr,
            mid[0],
            mid[1],
            hi[0],
            hi[1],
            hi[2],
            hi[3],
            res[0],
            res[1],
            res[2],
            res[3],
        ]
    }
}

/// Entry-point virtual addresses for the five IST-backed exception vectors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IstHandlers {
    /// Default ring-0 handler for non-IST vectors (leave `0` for `MISSING` entries).
    pub default_handler: u64,
    /// `#DB` (vector 1) handler -> `IST_DB` (2).
    pub db: u64,
    /// `#NMI` (vector 2) handler -> `IST_NMI` (1).
    pub nmi: u64,
    /// `#DF` (vector 8) handler -> `IST_DF` (3).
    pub df: u64,
    /// `#MC` (vector 18) handler -> `IST_MC` (4).
    pub mc: u64,
    /// `#VE` (vector 20, TDX) handler -> `IST_VC_VE` (5).
    pub ve: u64,
    /// `#VC` (vector 29, SEV-SNP) handler -> `IST_VC_VE` (5).
    pub vc: u64,
}

/// Full 256-entry x86-64 Interrupt Descriptor Table (`4096` bytes).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Idt {
    /// Interrupt gate descriptors indexed by vector `0..256`.
    pub entries: [IdtEntry; IDT_ENTRIES],
}

impl Idt {
    /// Creates an empty IDT with all 256 entries marked not-present.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            entries: [IdtEntry::MISSING; IDT_ENTRIES],
        }
    }

    /// Populates all 256 vectors from `handlers`, assigning exact IST indices
    /// to `#DB`, `#NMI`, `#DF`, `#MC`, `#VE`, and `#VC`. Any handler left as
    /// `0` remains [`IdtEntry::MISSING`] rather than pointing at RIP `0x0`.
    #[must_use]
    pub const fn new_with_ist_handlers(handlers: &IstHandlers) -> Self {
        let mut entries = [IdtEntry::MISSING; IDT_ENTRIES];
        if handlers.default_handler != 0 {
            let default_gate = IdtEntry::interrupt_gate(handlers.default_handler, 0);
            let mut i = 0;
            while i < IDT_ENTRIES {
                entries[i] = default_gate;
                i += 1;
            }
        }
        entries[VEC_DB] = if handlers.db != 0 {
            IdtEntry::interrupt_gate(handlers.db, IST_DB)
        } else {
            IdtEntry::MISSING
        };
        entries[VEC_NMI] = if handlers.nmi != 0 {
            IdtEntry::interrupt_gate(handlers.nmi, IST_NMI)
        } else {
            IdtEntry::MISSING
        };
        entries[VEC_DF] = if handlers.df != 0 {
            IdtEntry::interrupt_gate(handlers.df, IST_DF)
        } else {
            IdtEntry::MISSING
        };
        entries[VEC_MC] = if handlers.mc != 0 {
            IdtEntry::interrupt_gate(handlers.mc, IST_MC)
        } else {
            IdtEntry::MISSING
        };
        entries[VEC_VE] = if handlers.ve != 0 {
            IdtEntry::interrupt_gate(handlers.ve, IST_VC_VE)
        } else {
            IdtEntry::MISSING
        };
        entries[VEC_VC] = if handlers.vc != 0 {
            IdtEntry::interrupt_gate(handlers.vc, IST_VC_VE)
        } else {
            IdtEntry::MISSING
        };
        Self { entries }
    }

    /// Returns a [`DescriptorTablePointer`] referencing this IDT at linear address `idt_va`.
    #[must_use]
    pub const fn pointer(idt_va: u64) -> DescriptorTablePointer {
        DescriptorTablePointer::new((size_of::<Self>() - 1) as u16, idt_va)
    }
}

/// Physical 4 KiB frames backing one physical core's supervisor entry area.
///
/// Every frame must be 4 KiB-aligned, fit within 52 bits, and be pairwise
/// distinct (no physical aliasing across trampoline, tables, metadata, or stacks).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryAreaFrames {
    /// `R-X` trampoline code page (`+0x0000`).
    pub trampoline_hpa: FrameId,
    /// `R--` GDT + TSS page (`+0x1000`).
    pub gdt_tss_hpa: FrameId,
    /// `R--` 256-entry IDT page (`+0x2000`).
    pub idt_hpa: FrameId,
    /// `RW-` [`TrampolineMeta`] page (`+0x3000`).
    pub meta_hpa: FrameId,
    /// 4 pages backing the `SYSCALL` entry stack (`+0x5000..+0x9000`).
    pub syscall_stack_hpas: [FrameId; STACK_PAGES],
    /// 4 pages backing the `IST_NMI` stack (`+0xA000..+0xE000`).
    pub ist_nmi_stack_hpas: [FrameId; STACK_PAGES],
    /// 4 pages backing the `IST_DB` stack (`+0xF000..+0x13000`).
    pub ist_db_stack_hpas: [FrameId; STACK_PAGES],
    /// 4 pages backing the `IST_DF` stack (`+0x14000..+0x18000`).
    pub ist_df_stack_hpas: [FrameId; STACK_PAGES],
    /// 4 pages backing the `IST_MC` stack (`+0x19000..+0x1D000`).
    pub ist_mc_stack_hpas: [FrameId; STACK_PAGES],
    /// 4 pages backing the `IST_VC_VE` stack (`+0x1E000..+0x22000`).
    pub ist_vc_ve_stack_hpas: [FrameId; STACK_PAGES],
}

impl EntryAreaFrames {
    /// Returns every `(entry_area_offset, hpa, writable, exec)` mapping descriptor
    /// in ascending virtual-address order.
    #[must_use]
    pub const fn mappings(&self) -> [(u64, FrameId, bool, bool); ENTRY_AREA_MAPPED_PAGES] {
        let mut out = [(0u64, 0u64, false, false); ENTRY_AREA_MAPPED_PAGES];
        out[0] = (OFF_TRAMPOLINE, self.trampoline_hpa, false, true);
        out[1] = (OFF_GDT_TSS, self.gdt_tss_hpa, false, false);
        out[2] = (OFF_IDT, self.idt_hpa, false, false);
        out[3] = (OFF_META, self.meta_hpa, true, false);

        let mut i = 0;
        while i < STACK_PAGES {
            let off = (i as u64) * PAGE_SIZE;
            out[4 + i] = (
                OFF_SYSCALL_STACK + off,
                self.syscall_stack_hpas[i],
                true,
                false,
            );
            out[4 + STACK_PAGES + i] = (
                OFF_IST_NMI_STACK + off,
                self.ist_nmi_stack_hpas[i],
                true,
                false,
            );
            out[4 + 2 * STACK_PAGES + i] = (
                OFF_IST_DB_STACK + off,
                self.ist_db_stack_hpas[i],
                true,
                false,
            );
            out[4 + 3 * STACK_PAGES + i] = (
                OFF_IST_DF_STACK + off,
                self.ist_df_stack_hpas[i],
                true,
                false,
            );
            out[4 + 4 * STACK_PAGES + i] = (
                OFF_IST_MC_STACK + off,
                self.ist_mc_stack_hpas[i],
                true,
                false,
            );
            out[4 + 5 * STACK_PAGES + i] = (
                OFF_IST_VC_VE_STACK + off,
                self.ist_vc_ve_stack_hpas[i],
                true,
                false,
            );
            i += 1;
        }
        out
    }

    /// Validates that every frame is 4 KiB-aligned, 52-bit-bounded, and pairwise distinct.
    pub fn validate(&self) -> Result<(), HvStatus> {
        let list = self.mappings();
        let mut i = 0;
        while i < list.len() {
            let hpa_i = list[i].1;
            if !is_valid_phys_4k(hpa_i) {
                return Err(HvStatus::Einval);
            }
            let mut j = i + 1;
            while j < list.len() {
                if hpa_i == list[j].1 {
                    return Err(HvStatus::Einval);
                }
                j += 1;
            }
            i += 1;
        }
        Ok(())
    }

    /// Returns `true` if `hpa` matches any frame inside this entry area.
    #[must_use]
    pub fn contains_frame(&self, hpa: FrameId) -> bool {
        let list = self.mappings();
        list.iter().any(|&(_, f, _, _)| f == hpa)
    }
}

/// Encodes a 4 KiB supervisor-only (`U/S = 0`) leaf PTE, rejecting `W+X`.
pub const fn encode_supervisor_leaf_4k(
    hpa: FrameId,
    writable: bool,
    exec: bool,
) -> Result<u64, HvStatus> {
    if !is_valid_phys_4k(hpa) || (writable && exec) {
        return Err(HvStatus::Einval);
    }
    let mut entry = (hpa & PTE_ADDR_MASK) | PTE_PRESENT;
    if writable {
        entry |= PTE_WRITABLE;
    }
    if !exec {
        entry |= PTE_NX;
    }
    Ok(entry)
}

/// Builds a standalone supervisor-only (`U/S = 0`) `PDPT -> PD -> PT` subtree
/// mapping [`ENTRY_AREA_VA`] and returns the `PDPT` frame HPA.
///
/// The returned `PDPT` can be linked into `hv_cr3[c]` and every partition root
/// scheduled on physical core `c` via [`link_entry_area`]. On error (including
/// [`HvStatus::Enomem`] or aliasing with an allocated table frame), all newly
/// allocated table frames are freed before returning.
pub fn build_entry_area_pdpt<M: PageTableMemory>(
    mem: &mut M,
    frames: &EntryAreaFrames,
) -> Result<FrameId, HvStatus> {
    build_entry_area_pdpt_excluding_root(mem, frames, None)
}

fn build_entry_area_pdpt_excluding_root<M: PageTableMemory>(
    mem: &mut M,
    frames: &EntryAreaFrames,
    forbidden_root: Option<FrameId>,
) -> Result<FrameId, HvStatus> {
    frames.validate()?;

    let aliases_forbidden = |f: FrameId| frames.contains_frame(f) || forbidden_root == Some(f);

    let pdpt_hpa = alloc_checked_table(mem)?;
    if aliases_forbidden(pdpt_hpa) {
        if forbidden_root != Some(pdpt_hpa) {
            mem.free_frame(pdpt_hpa);
        }
        return Err(HvStatus::Einval);
    }

    let pd_hpa = match alloc_checked_table(mem) {
        Ok(f) if !aliases_forbidden(f) && f != pdpt_hpa => f,
        Ok(f) => {
            if forbidden_root != Some(f) {
                mem.free_frame(f);
            }
            mem.free_frame(pdpt_hpa);
            return Err(HvStatus::Einval);
        }
        Err(err) => {
            mem.free_frame(pdpt_hpa);
            return Err(err);
        }
    };

    let pt_hpa = match alloc_checked_table(mem) {
        Ok(f) if !aliases_forbidden(f) && f != pdpt_hpa && f != pd_hpa => f,
        Ok(f) => {
            if forbidden_root != Some(f) {
                mem.free_frame(f);
            }
            mem.free_frame(pd_hpa);
            mem.free_frame(pdpt_hpa);
            return Err(HvStatus::Einval);
        }
        Err(err) => {
            mem.free_frame(pd_hpa);
            mem.free_frame(pdpt_hpa);
            return Err(err);
        }
    };

    let mappings = frames.mappings();
    for &(offset, hpa, writable, exec) in &mappings {
        let pte = match encode_supervisor_leaf_4k(hpa, writable, exec) {
            Ok(bits) => bits,
            Err(err) => {
                mem.free_frame(pt_hpa);
                mem.free_frame(pd_hpa);
                mem.free_frame(pdpt_hpa);
                return Err(err);
            }
        };
        let idx = pt_index(ENTRY_AREA_VA + offset);
        mem.write_entry(pt_hpa, idx, pte);
    }
    mem.set_live_count(pt_hpa, ENTRY_AREA_MAPPED_PAGES as u16);

    // Link bottom-up with supervisor-only intermediate entries (`U/S = 0`).
    mem.write_entry(
        pd_hpa,
        ENTRY_AREA_PD_INDEX,
        encode_intermediate(pt_hpa, false),
    );
    mem.set_live_count(pd_hpa, 1);

    mem.write_entry(
        pdpt_hpa,
        ENTRY_AREA_PDPT_INDEX,
        encode_intermediate(pd_hpa, false),
    );
    mem.set_live_count(pdpt_hpa, 1);

    Ok(pdpt_hpa)
}

/// Links a core's supervisor-only entry-area `PDPT` into `target_root_hpa` at
/// `PML4[ENTRY_AREA_PML4_INDEX]` (`511`).
///
/// Rejects invalid/unaligned addresses, self-linking, or overwriting an already
/// populated `PML4[511]` slot with [`HvStatus::Einval`].
///
/// `HV08` calls this once per partition root (kernel ASID, Partition 0 workers,
/// and user ASIDs) pinned to core `c` so every root shares core `c`'s exact
/// [`ENTRY_AREA_VA`] subtree.
pub fn link_entry_area<M: PageTableMemory>(
    mem: &mut M,
    target_root_hpa: FrameId,
    entry_area_pdpt_hpa: FrameId,
) -> Result<(), HvStatus> {
    if !is_valid_phys_4k(target_root_hpa)
        || !is_valid_phys_4k(entry_area_pdpt_hpa)
        || target_root_hpa == entry_area_pdpt_hpa
    {
        return Err(HvStatus::Einval);
    }

    let existing = PageTableEntry(mem.read_entry(target_root_hpa, ENTRY_AREA_PML4_INDEX));
    if existing.is_present() {
        return Err(HvStatus::Einval);
    }

    mem.write_entry(
        target_root_hpa,
        ENTRY_AREA_PML4_INDEX,
        encode_intermediate(entry_area_pdpt_hpa, false),
    );
    let live = mem.live_count(target_root_hpa);
    debug_assert!(usize::from(live) < ENTRIES_PER_TABLE);
    mem.set_live_count(target_root_hpa, live.saturating_add(1));
    Ok(())
}

/// Builds supervisor-only (`U/S = 0`) four-level mappings for [`ENTRY_AREA_VA`]
/// in `root_hpa` using the backing physical frames in `frames`.
///
/// Rejects overlapping or unaligned frames, aliasing with `root_hpa` or any
/// newly allocated table frame, or an already-occupied `PML4[511]` slot.
pub fn build_entry_area_tables<M: PageTableMemory>(
    mem: &mut M,
    root_hpa: FrameId,
    frames: &EntryAreaFrames,
) -> Result<(), HvStatus> {
    if !is_valid_phys_4k(root_hpa) || frames.contains_frame(root_hpa) {
        return Err(HvStatus::Einval);
    }
    let existing = PageTableEntry(mem.read_entry(root_hpa, ENTRY_AREA_PML4_INDEX));
    if existing.is_present() {
        return Err(HvStatus::Einval);
    }

    let pdpt_hpa = build_entry_area_pdpt_excluding_root(mem, frames, Some(root_hpa))?;
    link_entry_area(mem, root_hpa, pdpt_hpa)
}

/// Error returned by [`verify_entry_area_invariants`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryAreaError {
    /// `root_hpa` is not a valid 4 KiB-aligned 52-bit physical frame address.
    InvalidRootAddress,
    /// `PML4[ENTRY_AREA_PML4_INDEX]` is absent.
    MissingPml4Entry,
    /// `PDPT[ENTRY_AREA_PDPT_INDEX]` is absent.
    MissingPdptEntry,
    /// `PD[ENTRY_AREA_PD_INDEX]` is absent.
    MissingPdEntry,
    /// An intermediate or leaf entry has `U/S = 1` (user-accessible).
    UnexpectedUserBit { level: &'static str, vaddr: u64 },
    /// An intermediate entry has `PS = 1` (huge page).
    UnexpectedHugeBit { level: &'static str, vaddr: u64 },
    /// A required entry-area page is absent.
    MissingPage { vaddr: u64 },
    /// A guard page is unexpectedly mapped.
    UnexpectedMappedGuard { vaddr: u64 },
    /// A padding slot beyond [`ENTRY_AREA_SIZE`] inside the 2 MiB PT is mapped.
    UnexpectedMappedPadding { vaddr: u64 },
    /// A mapped entry-area page violates W^X (`WRITABLE && !NX`).
    WritableExecutablePage { vaddr: u64 },
    /// A mapped page's `WRITABLE` or `NX` bit does not match the specification.
    WrongPermissions {
        vaddr: u64,
        expected_writable: bool,
        expected_nx: bool,
        actual_writable: bool,
        actual_nx: bool,
    },
    /// An intermediate entry (`PML4E`/`PDPTE`/`PDE`) lacks `WRITABLE` or sets `NX`,
    /// which would override effective permissions of the mixed entry-area subtree.
    WrongParentPermissions {
        level: &'static str,
        vaddr: u64,
        actual_writable: bool,
        actual_nx: bool,
    },
    /// A sibling slot inside the entry-area `PDPT` or `PD` is unexpectedly present.
    UnexpectedSiblingEntry { level: &'static str, index: usize },
}

/// Expected slot classification inside the single 2 MiB entry-area `PT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotExpectation {
    Mapped { writable: bool, nx: bool },
    Guard,
    Padding,
}

const fn expected_pt_slot(idx: usize) -> SlotExpectation {
    let offset = (idx as u64) * PAGE_SIZE;
    if offset == OFF_TRAMPOLINE {
        SlotExpectation::Mapped {
            writable: false,
            nx: false,
        }
    } else if offset == OFF_GDT_TSS || offset == OFF_IDT {
        SlotExpectation::Mapped {
            writable: false,
            nx: true,
        }
    } else if offset == OFF_META {
        SlotExpectation::Mapped {
            writable: true,
            nx: true,
        }
    } else if offset == OFF_GUARD_SYSCALL
        || offset == OFF_GUARD_NMI
        || offset == OFF_GUARD_DB
        || offset == OFF_GUARD_DF
        || offset == OFF_GUARD_MC
        || offset == OFF_GUARD_VC_VE
        || offset == OFF_GUARD_END
    {
        SlotExpectation::Guard
    } else if offset < OFF_GUARD_END {
        SlotExpectation::Mapped {
            writable: true,
            nx: true,
        }
    } else {
        SlotExpectation::Padding
    }
}

/// Verifies all hardware page-table invariants for [`ENTRY_AREA_VA`] in `root_hpa`:
///
/// - `PML4[511]`, `PDPT[511]`, and `PD[0]` are present, non-huge, supervisor-only
///   (`U/S = 0`), `WRITABLE`, and `!NX` so leaf entries control effective R-X / R-- / RW-.
/// - All sibling slots in the entry-area `PDPT` (`0..511`) and `PD` (`1..512`) are absent.
/// - Trampoline (`+0x0000`) is `R-X` (`!writable && !nx`).
/// - GDT/TSS (`+0x1000`) and IDT (`+0x2000`) are `R--` (`!writable && nx`).
/// - `TrampolineMeta` (`+0x3000`) and all 6 stacks are `RW-` (`writable && nx`).
/// - Every guard page and every remaining slot in the 2 MiB `PT` is unmapped.
/// - Zero `W+X` pages and zero `U/S = 1` entries exist anywhere in [`ENTRY_AREA_VA`].
pub fn verify_entry_area_invariants<M: PageTableMemory>(
    mem: &M,
    root_hpa: FrameId,
) -> Result<(), EntryAreaError> {
    if !is_valid_phys_4k(root_hpa) {
        return Err(EntryAreaError::InvalidRootAddress);
    }

    let pml4e = PageTableEntry(mem.read_entry(root_hpa, ENTRY_AREA_PML4_INDEX));
    verify_parent_entry(pml4e, "PML4", EntryAreaError::MissingPml4Entry)?;

    let pdpt_hpa = pml4e.addr();
    let pdpte = PageTableEntry(mem.read_entry(pdpt_hpa, ENTRY_AREA_PDPT_INDEX));
    verify_parent_entry(pdpte, "PDPT", EntryAreaError::MissingPdptEntry)?;
    for idx in 0..ENTRIES_PER_TABLE {
        if idx != ENTRY_AREA_PDPT_INDEX
            && PageTableEntry(mem.read_entry(pdpt_hpa, idx)).is_present()
        {
            return Err(EntryAreaError::UnexpectedSiblingEntry {
                level: "PDPT",
                index: idx,
            });
        }
    }

    let pd_hpa = pdpte.addr();
    let pde = PageTableEntry(mem.read_entry(pd_hpa, ENTRY_AREA_PD_INDEX));
    verify_parent_entry(pde, "PD", EntryAreaError::MissingPdEntry)?;
    for idx in 0..ENTRIES_PER_TABLE {
        if idx != ENTRY_AREA_PD_INDEX && PageTableEntry(mem.read_entry(pd_hpa, idx)).is_present() {
            return Err(EntryAreaError::UnexpectedSiblingEntry {
                level: "PD",
                index: idx,
            });
        }
    }

    let pt_hpa = pde.addr();
    for idx in 0..ENTRIES_PER_TABLE {
        let vaddr = ENTRY_AREA_VA + (idx as u64) * PAGE_SIZE;
        let pte = PageTableEntry(mem.read_entry(pt_hpa, idx));
        match expected_pt_slot(idx) {
            SlotExpectation::Guard => {
                if pte.is_present() {
                    return Err(EntryAreaError::UnexpectedMappedGuard { vaddr });
                }
            }
            SlotExpectation::Padding => {
                if pte.is_present() {
                    return Err(EntryAreaError::UnexpectedMappedPadding { vaddr });
                }
            }
            SlotExpectation::Mapped {
                writable: expected_writable,
                nx: expected_nx,
            } => {
                if !pte.is_present() {
                    return Err(EntryAreaError::MissingPage { vaddr });
                }
                if pte.is_user() {
                    return Err(EntryAreaError::UnexpectedUserBit { level: "PT", vaddr });
                }
                let actual_writable = pte.is_writable();
                let actual_nx = pte.is_nx();
                if actual_writable && !actual_nx {
                    return Err(EntryAreaError::WritableExecutablePage { vaddr });
                }
                if actual_writable != expected_writable || actual_nx != expected_nx {
                    return Err(EntryAreaError::WrongPermissions {
                        vaddr,
                        expected_writable,
                        expected_nx,
                        actual_writable,
                        actual_nx,
                    });
                }
            }
        }
    }

    Ok(())
}

const fn verify_parent_entry(
    entry: PageTableEntry,
    level: &'static str,
    missing_err: EntryAreaError,
) -> Result<(), EntryAreaError> {
    if !entry.is_present() {
        return Err(missing_err);
    }
    if entry.is_user() {
        return Err(EntryAreaError::UnexpectedUserBit {
            level,
            vaddr: ENTRY_AREA_VA,
        });
    }
    if entry.is_huge() {
        return Err(EntryAreaError::UnexpectedHugeBit {
            level,
            vaddr: ENTRY_AREA_VA,
        });
    }
    let actual_writable = entry.is_writable();
    let actual_nx = entry.is_nx();
    if !actual_writable || actual_nx {
        return Err(EntryAreaError::WrongParentPermissions {
            level,
            vaddr: ENTRY_AREA_VA,
            actual_writable,
            actual_nx,
        });
    }
    Ok(())
}

fn alloc_checked_table<M: PageTableMemory>(mem: &mut M) -> Result<FrameId, HvStatus> {
    let frame = mem.alloc_zeroed_frame()?;
    if !is_valid_phys_4k(frame) {
        mem.free_frame(frame);
        return Err(HvStatus::Einval);
    }
    Ok(frame)
}

// Compile-time architectural layout assertions.
const _: () = {
    assert!(is_canonical_va(ENTRY_AREA_VA));
    assert!(ENTRY_AREA_VA >= TOP_2GIB_BASE);
    assert!(ENTRY_AREA_VA >= USER_VA_LIMIT);
    assert!((ENTRY_AREA_VA & (LARGE_PAGE_SIZE - 1)) == 0);
    assert!(ENTRY_AREA_SIZE <= LARGE_PAGE_SIZE);
    assert!(ENTRY_AREA_PML4_INDEX == 511);
    assert!(ENTRY_AREA_PDPT_INDEX == 511);
    assert!(ENTRY_AREA_PD_INDEX == 0);

    // Selector / SYSRET invariants:
    //   STAR[47:32] = 0x08 -> SYSCALL CS=0x08, SS=0x10
    //   STAR[63:48] = 0x13 -> SYSRET SS=0x13+8=0x1B, CS=0x13+16=0x23 (RPL 3 on AMD & Intel)
    assert!(SYSCALL_STAR_KERNEL_BASE == HV_CODE64_SELECTOR);
    assert!(HV_DATA_SELECTOR == SYSCALL_STAR_KERNEL_BASE + 8);
    assert!((SYSRET_STAR_USER_BASE & 3) == 3);
    assert!(USER_DATA_SELECTOR == SYSRET_STAR_USER_BASE + 8);
    assert!(USER_CODE64_SELECTOR == SYSRET_STAR_USER_BASE + 16);
    assert!(USER_CODE64_SELECTOR == USER_DATA_SELECTOR + 8);
    assert!((USER_DATA_SELECTOR & 3) == 3);
    assert!((USER_CODE64_SELECTOR & 3) == 3);
    assert!(TSS_SELECTOR == 0x28);

    // Descriptor and metadata structure sizes / offsets.
    assert!(size_of::<Gdt>() == 56);
    assert!(size_of::<Tss64>() == TSS64_SIZE);
    assert!(TSS64_SIZE == 104);
    assert!(GDT_OFFSET_IN_PAGE + size_of::<Gdt>() as u64 <= TSS_OFFSET_IN_PAGE);
    assert!(TSS_OFFSET_IN_PAGE + size_of::<Tss64>() as u64 <= PAGE_SIZE);
    assert!(size_of::<IdtEntry>() == 16);
    assert!(size_of::<Idt>() == PAGE_SIZE as usize);
    assert!(size_of::<TrampolineMeta>() == 64);
    assert!(align_of::<TrampolineMeta>() == 64);
    assert!(offset_of!(TrampolineMeta, hv_cr3) == 0);
    assert!(offset_of!(TrampolineMeta, saved_guest_rsp) == 8);
    assert!(offset_of!(TrampolineMeta, hv_stack_top) == 16);
    assert!(offset_of!(TrampolineMeta, core_id) == 24);
    assert!(offset_of!(TrampolineMeta, _reserved) == 32);
    assert!(size_of::<DescriptorTablePointer>() == 10);

    // Stack tops are 16-byte aligned.
    assert!((SYSCALL_STACK_TOP_VA & 0xF) == 0);
    assert!((IST_NMI_STACK_TOP_VA & 0xF) == 0);
    assert!((IST_DB_STACK_TOP_VA & 0xF) == 0);
    assert!((IST_DF_STACK_TOP_VA & 0xF) == 0);
    assert!((IST_MC_STACK_TOP_VA & 0xF) == 0);
    assert!((IST_VC_VE_STACK_TOP_VA & 0xF) == 0);
};

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::BTreeMap;

    use crate::page_table::{PageTableRoot, PTE_USER};

    use super::*;

    struct MockPtMem {
        frames: BTreeMap<FrameId, [u64; ENTRIES_PER_TABLE]>,
        live_counts: BTreeMap<FrameId, u16>,
        next_hpa: FrameId,
        limit_frames: usize,
        alloc_count: usize,
        free_count: usize,
    }

    impl MockPtMem {
        fn new(limit_frames: usize) -> Self {
            Self {
                frames: BTreeMap::new(),
                live_counts: BTreeMap::new(),
                next_hpa: 0x0010_0000,
                limit_frames,
                alloc_count: 0,
                free_count: 0,
            }
        }

        fn alloc_root(&mut self) -> FrameId {
            let hpa = self.next_hpa;
            self.next_hpa += PAGE_SIZE;
            assert!(self.frames.insert(hpa, [0u64; ENTRIES_PER_TABLE]).is_none());
            assert!(self.live_counts.insert(hpa, 0).is_none());
            hpa
        }

        fn live_tables(&self) -> usize {
            self.alloc_count - self.free_count
        }
    }

    impl PageTableMemory for MockPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            if self.live_tables() >= self.limit_frames {
                return Err(HvStatus::Enomem);
            }
            let hpa = self.next_hpa;
            self.next_hpa += PAGE_SIZE;
            self.alloc_count += 1;
            assert!(self.frames.insert(hpa, [0u64; ENTRIES_PER_TABLE]).is_none());
            assert!(self.live_counts.insert(hpa, 0).is_none());
            Ok(hpa)
        }

        fn free_frame(&mut self, frame_hpa: FrameId) {
            let live = self.live_counts.remove(&frame_hpa).expect("known frame");
            assert_eq!(live, 0, "freed non-empty frame {frame_hpa:#x}");
            assert!(self.frames.remove(&frame_hpa).is_some());
            self.free_count += 1;
        }

        fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
            self.frames[&table_hpa][index]
        }

        fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
            self.frames.get_mut(&table_hpa).unwrap()[index] = entry;
        }

        fn live_count(&self, table_hpa: FrameId) -> u16 {
            self.live_counts[&table_hpa]
        }

        fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
            *self.live_counts.get_mut(&table_hpa).unwrap() = count;
        }
    }

    fn sample_frames(base: u64) -> EntryAreaFrames {
        let mut cursor = base;
        let mut next = || {
            let f = cursor;
            cursor += PAGE_SIZE;
            f
        };
        let trampoline_hpa = next();
        let gdt_tss_hpa = next();
        let idt_hpa = next();
        let meta_hpa = next();
        let mut stack = || [next(), next(), next(), next()];
        EntryAreaFrames {
            trampoline_hpa,
            gdt_tss_hpa,
            idt_hpa,
            meta_hpa,
            syscall_stack_hpas: stack(),
            ist_nmi_stack_hpas: stack(),
            ist_db_stack_hpas: stack(),
            ist_df_stack_hpas: stack(),
            ist_mc_stack_hpas: stack(),
            ist_vc_ve_stack_hpas: stack(),
        }
    }

    #[test]
    fn entry_area_va_is_top_2gib_and_fits_in_single_pt() {
        assert!(is_canonical_va(ENTRY_AREA_VA));
        const {
            assert!(ENTRY_AREA_VA >= TOP_2GIB_BASE);
            assert!(ENTRY_AREA_SIZE <= LARGE_PAGE_SIZE);
        }
        assert_eq!(ENTRY_AREA_VA, 0xFFFF_FFFF_C000_0000);
        // Sign-extended 32-bit operand round-trip.
        assert_eq!((ENTRY_AREA_VA as i32) as i64 as u64, ENTRY_AREA_VA);
        assert_eq!(ENTRY_AREA_PML4_INDEX, 511);
        assert_eq!(ENTRY_AREA_PDPT_INDEX, 511);
        assert_eq!(ENTRY_AREA_PD_INDEX, 0);
        assert_eq!(ENTRY_AREA_SIZE, 0x23000);
        assert_eq!(ENTRY_AREA_MAPPED_PAGES, 28);
    }

    #[test]
    fn gdt_selectors_and_sysret_offsets_match_x86_64_abi() {
        assert_eq!(GDT_NULL_SELECTOR, 0x00);
        assert_eq!(HV_CODE64_SELECTOR, 0x08);
        assert_eq!(HV_DATA_SELECTOR, 0x10);
        assert_eq!(USER_DATA_SELECTOR, 0x1B);
        assert_eq!(USER_CODE64_SELECTOR, 0x23);
        assert_eq!(TSS_SELECTOR, 0x28);

        assert_eq!(HV_DATA_SELECTOR, SYSCALL_STAR_KERNEL_BASE + 8);
        assert_eq!(SYSRET_STAR_USER_BASE, 0x13);
        assert_eq!(USER_DATA_SELECTOR, SYSRET_STAR_USER_BASE + 8);
        assert_eq!(USER_CODE64_SELECTOR, SYSRET_STAR_USER_BASE + 16);
        assert_eq!(USER_CODE64_SELECTOR, USER_DATA_SELECTOR + 8);
        assert_eq!(USER_DATA_SELECTOR & 3, 3);
        assert_eq!(USER_CODE64_SELECTOR & 3, 3);

        let gdt = Gdt::new(ENTRY_AREA_TSS_VA);
        assert_eq!(size_of::<Gdt>(), 56);
        assert_eq!(gdt.entries[0], 0);
        assert_eq!(gdt.entries[1], DESC_HV_CODE64);
        assert_eq!(gdt.entries[2], DESC_HV_DATA);
        assert_eq!(gdt.entries[3], DESC_USER_DATA);
        assert_eq!(gdt.entries[4], DESC_USER_CODE64);

        // Verify 16-byte TSS descriptor encoding decodes back to ENTRY_AREA_TSS_VA and limit 103.
        let lo = gdt.entries[5];
        let hi = gdt.entries[6];
        let decoded_limit = (lo & 0xFFFF) | (((lo >> 48) & 0x0F) << 16);
        let decoded_base = ((lo >> 16) & 0xFFFF)
            | (((lo >> 32) & 0xFF) << 16)
            | (((lo >> 56) & 0xFF) << 24)
            | (hi << 32);
        let decoded_access = ((lo >> 40) & 0xFF) as u8;
        assert_eq!(decoded_limit, 103);
        assert_eq!(decoded_base, ENTRY_AREA_TSS_VA);
        assert_eq!(decoded_access, 0x89); // P=1, DPL=0, S=0, Type=0x9 (available 64-bit TSS)

        let gdtr = Gdt::pointer(ENTRY_AREA_GDT_VA);
        assert_eq!(gdtr.limit(), 55);
        assert_eq!(gdtr.base(), ENTRY_AREA_GDT_VA);
    }

    #[test]
    fn tss64_layout_and_aligned_ist_stacks() {
        let tss = Tss64::for_entry_area();
        assert_eq!(size_of::<Tss64>(), 104);
        assert_eq!(tss.as_bytes().len(), 104);
        assert_eq!(tss.rsp0(), SYSCALL_STACK_TOP_VA);
        assert_eq!(tss.ist(IST_NMI), Some(IST_NMI_STACK_TOP_VA));
        assert_eq!(tss.ist(IST_DB), Some(IST_DB_STACK_TOP_VA));
        assert_eq!(tss.ist(IST_DF), Some(IST_DF_STACK_TOP_VA));
        assert_eq!(tss.ist(IST_MC), Some(IST_MC_STACK_TOP_VA));
        assert_eq!(tss.ist(IST_VC_VE), Some(IST_VC_VE_STACK_TOP_VA));
        assert_eq!(tss.ist(6), Some(0));
        assert_eq!(tss.ist(7), Some(0));
        assert_eq!(tss.ist(0), None);
        assert_eq!(tss.ist(8), None);
        assert_eq!(tss.iomap_base(), 104);

        for top in [
            SYSCALL_STACK_TOP_VA,
            IST_NMI_STACK_TOP_VA,
            IST_DB_STACK_TOP_VA,
            IST_DF_STACK_TOP_VA,
            IST_MC_STACK_TOP_VA,
            IST_VC_VE_STACK_TOP_VA,
        ] {
            assert_eq!(top & 0xF, 0, "stack top {top:#x} is not 16-byte aligned");
        }
    }

    #[test]
    fn idt_encodes_all_ist_vectors_correctly() {
        let handlers = IstHandlers {
            default_handler: 0xFFFF_FFFF_C000_0100,
            db: 0xFFFF_FFFF_C000_0200,
            nmi: 0xFFFF_FFFF_C000_0300,
            df: 0xFFFF_FFFF_C000_0400,
            mc: 0xFFFF_FFFF_C000_0500,
            ve: 0xFFFF_FFFF_C000_0600,
            vc: 0xFFFF_FFFF_C000_0700,
        };
        let idt = Idt::new_with_ist_handlers(&handlers);
        assert_eq!(size_of::<Idt>(), 4096);
        assert_eq!(Idt::pointer(ENTRY_AREA_IDT_VA).limit(), 4095);
        assert_eq!(Idt::pointer(ENTRY_AREA_IDT_VA).base(), ENTRY_AREA_IDT_VA);

        let expected = [
            (VEC_DB, handlers.db, IST_DB),
            (VEC_NMI, handlers.nmi, IST_NMI),
            (VEC_DF, handlers.df, IST_DF),
            (VEC_MC, handlers.mc, IST_MC),
            (VEC_VE, handlers.ve, IST_VC_VE),
            (VEC_VC, handlers.vc, IST_VC_VE),
        ];
        for (vec, addr, ist) in expected {
            let e = idt.entries[vec];
            assert_eq!(e.offset(), addr);
            assert_eq!(e.selector, HV_CODE64_SELECTOR);
            assert_eq!(e.ist, ist);
            assert_eq!(e.type_attr, 0x8E);
            assert_eq!(e.reserved, 0);
            let raw = e.to_bytes();
            assert_eq!(raw[4], ist);
            assert_eq!(raw[5], 0x8E);
            assert_eq!(&raw[12..16], &[0, 0, 0, 0]);
        }

        // Non-IST vector uses default handler with IST = 0.
        assert_eq!(idt.entries[14].offset(), handlers.default_handler);
        assert_eq!(idt.entries[14].ist, 0);
        assert_eq!(idt.entries[14].type_attr, 0x8E);

        // Default (all-zero) handlers leave every entry MISSING rather than targeting RIP 0.
        let empty_idt = Idt::new_with_ist_handlers(&IstHandlers::default());
        assert_eq!(empty_idt, Idt::empty());
        assert!(empty_idt.entries.iter().all(|&e| e == IdtEntry::MISSING));

        // Zero IST handler stays MISSING even when default_handler is non-zero.
        let partial = IstHandlers {
            default_handler: 0xFFFF_FFFF_C000_0100,
            mc: 0,
            ..handlers
        };
        let partial_idt = Idt::new_with_ist_handlers(&partial);
        assert_eq!(partial_idt.entries[VEC_MC], IdtEntry::MISSING);
        assert_eq!(partial_idt.entries[VEC_DF].offset(), handlers.df);
    }

    #[test]
    fn trampoline_meta_size_and_offsets() {
        let meta = TrampolineMeta::new(0x0040_0000, 0x0050_0000, 3);
        assert_eq!(size_of::<TrampolineMeta>(), 64);
        assert_eq!(align_of::<TrampolineMeta>(), 64);
        assert_eq!(offset_of!(TrampolineMeta, hv_cr3), 0);
        assert_eq!(offset_of!(TrampolineMeta, saved_guest_rsp), 8);
        assert_eq!(offset_of!(TrampolineMeta, hv_stack_top), 16);
        assert_eq!(offset_of!(TrampolineMeta, core_id), 24);
        assert_eq!(offset_of!(TrampolineMeta, _reserved), 32);
        assert_eq!(meta.saved_guest_rsp, 0);
        assert_eq!(meta._reserved, [0; 4]);
    }

    #[test]
    fn build_and_verify_entry_area_invariants_and_sharing() {
        let mut mem = MockPtMem::new(16);
        let hv_root = mem.alloc_root();
        let part_root = mem.alloc_root();
        let frames = sample_frames(0x0200_0000);

        // Build standalone core-0 PDPT and link into both hv_cr3[0] and a partition root.
        let pdpt = build_entry_area_pdpt(&mut mem, &frames).expect("build pdpt");
        assert_eq!(mem.live_tables(), 3); // PDPT + PD + PT

        assert_eq!(link_entry_area(&mut mem, hv_root, pdpt), Ok(()));
        assert_eq!(link_entry_area(&mut mem, part_root, pdpt), Ok(()));

        // Double-linking slot 511 fails.
        assert_eq!(
            link_entry_area(&mut mem, hv_root, pdpt),
            Err(HvStatus::Einval)
        );

        assert_eq!(verify_entry_area_invariants(&mem, hv_root), Ok(()));
        assert_eq!(verify_entry_area_invariants(&mem, part_root), Ok(()));

        // Verify both roots resolve the trampoline and metadata to the exact same HPAs.
        let (tramp_a, flags_a) =
            PageTableRoot::translate(&mem, hv_root, ENTRY_AREA_TRAMPOLINE_VA).unwrap();
        let (tramp_b, flags_b) =
            PageTableRoot::translate(&mem, part_root, ENTRY_AREA_TRAMPOLINE_VA).unwrap();
        assert_eq!(tramp_a, frames.trampoline_hpa);
        assert_eq!(tramp_a, tramp_b);
        assert_eq!(flags_a, flags_b);
        assert_eq!(flags_a & (PTE_WRITABLE | PTE_USER | PTE_NX), 0);

        // Guard pages are unmapped.
        for guard_off in [
            OFF_GUARD_SYSCALL,
            OFF_GUARD_NMI,
            OFF_GUARD_DB,
            OFF_GUARD_DF,
            OFF_GUARD_MC,
            OFF_GUARD_VC_VE,
            OFF_GUARD_END,
        ] {
            assert_eq!(
                PageTableRoot::translate(&mem, hv_root, ENTRY_AREA_VA + guard_off),
                None
            );
        }

        // build_entry_area_tables convenience wrapper also succeeds on a fresh root.
        let root2 = mem.alloc_root();
        let frames2 = sample_frames(0x0300_0000);
        assert_eq!(build_entry_area_tables(&mut mem, root2, &frames2), Ok(()));
        assert_eq!(verify_entry_area_invariants(&mem, root2), Ok(()));
    }

    #[test]
    fn build_rejects_bad_overlapping_and_aliased_frames_and_enomem_rolls_back() {
        let mut mem = MockPtMem::new(16);
        let root = mem.alloc_root();

        // Overlapping stack frame.
        let mut bad = sample_frames(0x0200_0000);
        bad.ist_mc_stack_hpas[2] = bad.trampoline_hpa;
        assert_eq!(
            build_entry_area_tables(&mut mem, root, &bad),
            Err(HvStatus::Einval)
        );
        assert_eq!(mem.live_tables(), 0);

        // Unaligned frame.
        let mut unaligned = sample_frames(0x0200_0000);
        unaligned.meta_hpa |= 0x100;
        assert_eq!(
            build_entry_area_tables(&mut mem, root, &unaligned),
            Err(HvStatus::Einval)
        );
        assert_eq!(mem.live_tables(), 0);

        // Frame aliasing root_hpa.
        let mut aliases_root = sample_frames(0x0200_0000);
        aliases_root.idt_hpa = root;
        assert_eq!(
            build_entry_area_tables(&mut mem, root, &aliases_root),
            Err(HvStatus::Einval)
        );
        assert_eq!(mem.live_tables(), 0);

        // W+X encoding rejected.
        assert_eq!(
            encode_supervisor_leaf_4k(0x0200_0000, true, true),
            Err(HvStatus::Einval)
        );

        // Enomem rolls back all intermediate frames.
        let mut tiny = MockPtMem::new(2);
        let tiny_root = tiny.alloc_root();
        let good = sample_frames(0x0200_0000);
        assert_eq!(
            build_entry_area_tables(&mut tiny, tiny_root, &good),
            Err(HvStatus::Enomem)
        );
        assert_eq!(tiny.live_tables(), 0);
    }

    #[test]
    fn verify_detects_wx_user_bit_and_mapped_guard() {
        let mut mem = MockPtMem::new(16);
        let root = mem.alloc_root();
        let frames = sample_frames(0x0200_0000);
        build_entry_area_tables(&mut mem, root, &frames).unwrap();
        let pdpt = PageTableEntry(mem.read_entry(root, ENTRY_AREA_PML4_INDEX)).addr();
        let pd = PageTableEntry(mem.read_entry(pdpt, ENTRY_AREA_PDPT_INDEX)).addr();
        let pt = PageTableEntry(mem.read_entry(pd, ENTRY_AREA_PD_INDEX)).addr();

        // Plant W+X on trampoline page.
        let orig_tramp = mem.read_entry(pt, 0);
        mem.write_entry(pt, 0, orig_tramp | PTE_WRITABLE);
        assert_eq!(
            verify_entry_area_invariants(&mem, root),
            Err(EntryAreaError::WritableExecutablePage {
                vaddr: ENTRY_AREA_TRAMPOLINE_VA
            })
        );
        mem.write_entry(pt, 0, orig_tramp);

        // Plant U/S = 1 on meta page.
        let meta_idx = pt_index(ENTRY_AREA_META_VA);
        let orig_meta = mem.read_entry(pt, meta_idx);
        mem.write_entry(pt, meta_idx, orig_meta | PTE_USER);
        assert_eq!(
            verify_entry_area_invariants(&mem, root),
            Err(EntryAreaError::UnexpectedUserBit {
                level: "PT",
                vaddr: ENTRY_AREA_META_VA
            })
        );
        mem.write_entry(pt, meta_idx, orig_meta);

        // Map a guard page.
        let guard_idx = pt_index(ENTRY_AREA_VA + OFF_GUARD_DB);
        mem.write_entry(pt, guard_idx, 0x0500_0000 | PTE_PRESENT | PTE_NX);
        assert_eq!(
            verify_entry_area_invariants(&mem, root),
            Err(EntryAreaError::UnexpectedMappedGuard {
                vaddr: ENTRY_AREA_VA + OFF_GUARD_DB
            })
        );
        mem.write_entry(pt, guard_idx, 0);

        // Map a padding slot beyond ENTRY_AREA_SIZE.
        mem.write_entry(pt, 500, 0x0500_0000 | PTE_PRESENT | PTE_NX);
        assert_eq!(
            verify_entry_area_invariants(&mem, root),
            Err(EntryAreaError::UnexpectedMappedPadding {
                vaddr: ENTRY_AREA_VA + 500 * PAGE_SIZE
            })
        );
        mem.write_entry(pt, 500, 0);

        // Plant U/S = 1 on PML4[511].
        let orig_pml4 = mem.read_entry(root, ENTRY_AREA_PML4_INDEX);
        mem.write_entry(root, ENTRY_AREA_PML4_INDEX, orig_pml4 | PTE_USER);
        assert_eq!(
            verify_entry_area_invariants(&mem, root),
            Err(EntryAreaError::UnexpectedUserBit {
                level: "PML4",
                vaddr: ENTRY_AREA_VA
            })
        );
        mem.write_entry(root, ENTRY_AREA_PML4_INDEX, orig_pml4);

        // Flip PTE_NX on and PTE_WRITABLE off at every parent level (PML4E, PDPTE, PDE).
        for (level, table_hpa, idx) in [
            ("PML4", root, ENTRY_AREA_PML4_INDEX),
            ("PDPT", pdpt, ENTRY_AREA_PDPT_INDEX),
            ("PD", pd, ENTRY_AREA_PD_INDEX),
        ] {
            let orig = mem.read_entry(table_hpa, idx);

            mem.write_entry(table_hpa, idx, orig | PTE_NX);
            assert_eq!(
                verify_entry_area_invariants(&mem, root),
                Err(EntryAreaError::WrongParentPermissions {
                    level,
                    vaddr: ENTRY_AREA_VA,
                    actual_writable: true,
                    actual_nx: true,
                })
            );

            mem.write_entry(table_hpa, idx, orig & !PTE_WRITABLE);
            assert_eq!(
                verify_entry_area_invariants(&mem, root),
                Err(EntryAreaError::WrongParentPermissions {
                    level,
                    vaddr: ENTRY_AREA_VA,
                    actual_writable: false,
                    actual_nx: false,
                })
            );

            mem.write_entry(table_hpa, idx, orig);
        }

        // Plant present sibling entries in PDPT and PD.
        mem.write_entry(pdpt, 0, encode_intermediate(0x0600_0000, false));
        assert_eq!(
            verify_entry_area_invariants(&mem, root),
            Err(EntryAreaError::UnexpectedSiblingEntry {
                level: "PDPT",
                index: 0,
            })
        );
        mem.write_entry(pdpt, 0, 0);

        mem.write_entry(pd, 1, encode_intermediate(0x0600_0000, false));
        assert_eq!(
            verify_entry_area_invariants(&mem, root),
            Err(EntryAreaError::UnexpectedSiblingEntry {
                level: "PD",
                index: 1,
            })
        );
        mem.write_entry(pd, 1, 0);

        assert_eq!(verify_entry_area_invariants(&mem, root), Ok(()));
    }
}
