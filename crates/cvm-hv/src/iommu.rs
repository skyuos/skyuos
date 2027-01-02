//! Static boot-time Intel VT-d and AMD-Vi IOMMU confinement (`HV26-static-iommu`,
//! design §2.2 & §3.3).
//!
//! This module is `#![no_std]` and zero-heap. All host-testable logic is safe
//! Rust over the [`IommuTableMemory`] and [`IommuMmioBus`] traits; the minimal
//! bare-metal volatile MMIO implementation (`arch::BareMetalIommuMmioBus`,
//! constructed via `unsafe fn new(base, len)` with per-access bounds checks)
//! lives strictly under `#[cfg(all(target_arch = "x86_64", target_os = "none"))]`.
//!
//! # Security Invariants & Residual Risks
//!
//! 1. **DMA confined exclusively to `L0_SWIOTLB` (§3.3):** Every present leaf
//!    in Intel VT-d Second-Level (4-level / 5-level) tables and AMD-Vi v1 4-level
//!    I/O page tables identity-maps only `StaticPartitionMap::swiotlb` (`R/W`,
//!    non-executable), with zero mappings for `hv_reserved`, `pt_pool`, static
//!    partition slices `R_0..=R_N`, or MMIO windows.
//! 2. **IOMMU tables strictly outside `L0_SWIOTLB`:** Root tables, context
//!    tables, device tables, command/event rings, and every I/O page-table frame
//!    must reside inside `hv_reserved` or `pt_pool` (never inside `swiotlb` or
//!    guest partition memory), preventing PCIe DMA from mutating IOMMU state.
//! 3. **Fail-closed firmware validation:** Any VT-d `RMRR` or AMD-Vi `IVMD`
//!    overlapping `hv_reserved`, `pt_pool`, or any partition slice is rejected,
//!    as is any `DRHD`/`IVHD` MMIO register window overlapping private memory or
//!    `L0_SWIOTLB`.
//! 4. **Multi-unit programming & read-only attestation:** Use
//!    [`program_and_lock_all_vtd`] / [`program_and_lock_all_amdvi`] to ensure
//!    every discovered `DRHD`/`IVHD` unit is programmed and verified; both
//!    re-verify static tables *after* enabling translation to close post-verify
//!    TOCTOU tampering, and return a read-only [`LockedIommuSet`] attestation
//!    handle that exposes no mutation API.
//! 5. **Residual risks (not yet covered by this module):**
//!    - **Pre-enable DMA window:** Before translation is enabled (or briefly if
//!      firmware-enabled `TE`/`IommuEn` must be disabled to reprogram root/device
//!      table registers), devices with PCI Bus Master Enable set can DMA freely.
//!      Bare-metal boot integration (`bin/cvm-hv.rs`, follow-up) must keep BME
//!      disabled until all units lock.
//!    - **Interrupt / MSI injection:** DMA remapping restricts memory writes to
//!      `L0_SWIOTLB`, but interrupt remapping tables are not yet programmed
//!      (AMD-Vi sets `IV=0`; VT-d preserves/does not install an IR table), so
//!      blocking hostile device MSIs requires a follow-up IR implementation.
//!    - **Bare-metal boot wiring:** Concrete bare-metal `IommuTableMemory` and
//!      `bin/cvm-hv.rs` invocation are deferred to the bare-metal boot follow-up.

use core::fmt;

use hv_abi::{HvStatus, LARGE_PAGE_SIZE, PAGE_SIZE};

use crate::bounce_io::{
    is_hpa_range_in_swiotlb, is_range_disjoint_from_private_regions, verify_swiotlb_disjoint,
    BounceIoError,
};
use crate::partition_map::{HpaRange, PartitionMapError, StaticPartitionMap, MAX_HPA_END};
use crate::uefi_acpi::{
    acpi_checksum_valid, parse_rsdp_with, AcpiTableReader, DmarDrhd, DmarSummary, RootSdtKind,
    UefiAcpiError, DRHD_REGISTER_SIZE, IVRS_SIGNATURE, MAX_ACPI_TABLE_LEN, MAX_SDT_ENTRIES,
    RSDT_SIGNATURE, SDT_HEADER_LEN, XSDT_SIGNATURE,
};

// ---------------------------------------------------------------------------
// Common constants
// ---------------------------------------------------------------------------

const PAGE_SIZE_U64: u64 = PAGE_SIZE;
const PAGE_MASK_U64: u64 = PAGE_SIZE_U64 - 1;
const LARGE_PAGE_SIZE_U64: u64 = LARGE_PAGE_SIZE;
const LARGE_PAGE_MASK_U64: u64 = LARGE_PAGE_SIZE_U64 - 1;
const GIGA_PAGE_SIZE_U64: u64 = 1u64 << 30;
const GIGA_PAGE_MASK_U64: u64 = GIGA_PAGE_SIZE_U64 - 1;
const PHYS_ADDR_MASK_52: u64 = 0x000F_FFFF_FFFF_F000;
const INDEX_MASK: u64 = 0x1FF;

/// Number of 64-bit entries per 4 KiB page-table frame.
pub const IOMMU_PT_ENTRIES: usize = 512;

/// Number of entries in a VT-d Root Table (one per PCI bus `0..=255`).
pub const VTD_ROOT_ENTRIES: usize = 256;

/// Number of entries in a VT-d Context Table (one per PCI `devfn` `0..=255`).
pub const VTD_CONTEXT_ENTRIES: usize = 256;

/// Default bounded poll iterations for IOMMU status/invalidation registers.
pub const DEFAULT_IOMMU_POLL_LIMIT: u32 = 100_000;

// ---------------------------------------------------------------------------
// ACPI IVRS (AMD-Vi) constants
// ---------------------------------------------------------------------------

/// Fixed byte length of the ACPI `IVRS` table header (`36` SDT + `4` IVinfo + `8` reserved).
pub const IVRS_HEADER_LEN: usize = 48;

/// AMD-Vi `IVHD` entry type `0x10` (fixed 24-byte header).
pub const IVRS_TYPE_IVHD_10: u8 = 0x10;

/// AMD-Vi `IVHD` entry type `0x11` (fixed 40-byte header with EFR image).
pub const IVRS_TYPE_IVHD_11: u8 = 0x11;

/// AMD-Vi `IVHD` entry type `0x40` (fixed 40-byte header with extended attributes).
pub const IVRS_TYPE_IVHD_40: u8 = 0x40;

/// AMD-Vi `IVMD` entry type `0x20` (all peripherals).
pub const IVRS_TYPE_IVMD_ALL: u8 = 0x20;

/// AMD-Vi `IVMD` entry type `0x21` (specified peripheral).
pub const IVRS_TYPE_IVMD_SPECIFIED: u8 = 0x21;

/// AMD-Vi `IVMD` entry type `0x22` (peripheral range).
pub const IVRS_TYPE_IVMD_RANGE: u8 = 0x22;

/// AMD-Vi `IVMD` entry type `0x23` (exclusion range).
pub const IVRS_TYPE_IVMD_EXCLUSION_RANGE: u8 = 0x23;

/// Fixed byte length of every AMD-Vi `IVMD` entry.
pub const IVMD_ENTRY_LEN: usize = 32;

/// Fixed MMIO register aperture size for an AMD-Vi IOMMU unit (`16 KiB`).
pub const IVHD_REGISTER_SIZE: u64 = 16 * 1024;

/// Fixed capacity for `IVHD` units in [`IvrsSummary`].
pub const MAX_IVRS_IVHDS: usize = 16;

/// Fixed capacity for `IVMD` blocks in [`IvrsSummary`].
pub const MAX_IVRS_IVMDS: usize = 16;

/// Fixed capacity for non-padding device entries captured per [`IvrsIvhd`].
pub const MAX_IVRS_DEVICE_ENTRIES: usize = 64;

/// Maximum number of locked IOMMU units held inside [`LockedIommuSet`].
pub const MAX_LOCKED_IOMMU_UNITS: usize = 16;

/// AMD-Vi `IVMD` flag bit 0: `Unity`.
pub const IVMD_FLAG_UNITY: u8 = 1 << 0;

/// AMD-Vi `IVMD` flag bit 1: `IR` (readable by IOMMU).
pub const IVMD_FLAG_IR: u8 = 1 << 1;

/// AMD-Vi `IVMD` flag bit 2: `IW` (writable by IOMMU).
pub const IVMD_FLAG_IW: u8 = 1 << 2;

/// AMD-Vi `IVMD` flag bit 3: `ExclusionRange`.
pub const IVMD_FLAG_EXCLUSION_RANGE: u8 = 1 << 3;

/// AMD-Vi `IVHD` device entry type: Padding (`0x00`).
pub const IVHD_DEV_PADDING: u8 = 0x00;

/// AMD-Vi `IVHD` device entry type: Variable-length ACPI HID (`0xF0`).
pub const IVHD_DEV_ACPI_HID: u8 = 0xF0;

// ---------------------------------------------------------------------------
// Intel VT-d register and descriptor constants (VT-d Rev 4.x)
// ---------------------------------------------------------------------------

/// VT-d Version Register offset (`32-bit`).
pub const VTD_REG_VER: u64 = 0x00;
/// VT-d Capability Register offset (`64-bit`).
pub const VTD_REG_CAP: u64 = 0x08;
/// VT-d Extended Capability Register offset (`64-bit`).
pub const VTD_REG_ECAP: u64 = 0x10;
/// VT-d Global Command Register offset (`32-bit`, write-only).
pub const VTD_REG_GCMD: u64 = 0x18;
/// VT-d Global Status Register offset (`32-bit`, read-only).
pub const VTD_REG_GSTS: u64 = 0x1C;
/// VT-d Root Table Address Register offset (`64-bit`).
pub const VTD_REG_RTADDR: u64 = 0x20;
/// VT-d Context Command Register offset (`64-bit`).
pub const VTD_REG_CCMD: u64 = 0x28;
/// VT-d Fault Status Register offset (`32-bit`).
pub const VTD_REG_FSTS: u64 = 0x34;

/// `CAP.RWBF` (bit 4): Required Write-Buffer Flushing.
pub const VTD_CAP_RWBF: u64 = 1 << 4;
/// `CAP.SAGAW` bit for 3-level (39-bit AGAW) second-level paging.
pub const VTD_CAP_SAGAW_3LEVEL: u64 = 1 << 1;
/// `CAP.SAGAW` bit for 4-level (48-bit AGAW) second-level paging.
pub const VTD_CAP_SAGAW_4LEVEL: u64 = 1 << 2;
/// `CAP.SAGAW` bit for 5-level (57-bit AGAW) second-level paging.
pub const VTD_CAP_SAGAW_5LEVEL: u64 = 1 << 3;
/// `CAP.SLLPS` bit 0 (bit 34): 2 MiB Second-Level superpages supported.
pub const VTD_CAP_SLLPS_2M: u64 = 1 << 34;
/// `CAP.SLLPS` bit 1 (bit 35): 1 GiB Second-Level superpages supported.
pub const VTD_CAP_SLLPS_1G: u64 = 1 << 35;
/// `CAP.DWD` (bit 54): Drain Writes supported on IOTLB invalidations.
pub const VTD_CAP_DWD: u64 = 1 << 54;
/// `CAP.DRD` (bit 55): Drain Reads supported on IOTLB invalidations.
pub const VTD_CAP_DRD: u64 = 1 << 55;
/// `FSTS` fatal/logged error bits (`PFO | PPF | AFO | APF | IQE | ICE | ITE`).
pub const VTD_FSTS_ERROR_MASK: u32 = 0x7F;

/// `GCMD` / `GSTS` mask of persistent enable bits preserved across `GCMD` writes
/// (VT-d §11.4.4: bits `31`, `28`, `26`, `25`, `23` — excludes one-shot bits and
/// `RsvdZ` bits `22:0`).
pub const VTD_GSTS_PERSISTENT_MASK: u32 = 0x9680_0000;
/// `GCMD.TE` (bit 31): Translation Enable.
pub const VTD_GCMD_TE: u32 = 1 << 31;
/// `GCMD.SRTP` (bit 30): Set Root Table Pointer.
pub const VTD_GCMD_SRTP: u32 = 1 << 30;
/// `GCMD.WBF` (bit 27): Write Buffer Flush.
pub const VTD_GCMD_WBF: u32 = 1 << 27;
/// `GCMD.QIE` (bit 26): Queued Invalidation Enable.
pub const VTD_GCMD_QIE: u32 = 1 << 26;
/// `GSTS.TES` (bit 31): Translation Enable Status.
pub const VTD_GSTS_TES: u32 = 1 << 31;
/// `GSTS.RTPS` (bit 30): Root Table Pointer Status.
pub const VTD_GSTS_RTPS: u32 = 1 << 30;
/// `GSTS.WBFS` (bit 27): Write Buffer Flush Status.
pub const VTD_GSTS_WBFS: u32 = 1 << 27;
/// `GSTS.QIES` (bit 26): Queued Invalidation Enable Status.
pub const VTD_GSTS_QIES: u32 = 1 << 26;

/// `RTADDR_REG.TTM` bits (`11:10`) selecting legacy Root/Context mode (`0b00`).
pub const VTD_RTADDR_TTM_MASK: u64 = 0b11 << 10;

/// `CCMD.ICC` (bit 63): Invalidate Context-Cache.
pub const VTD_CCMD_ICC: u64 = 1 << 63;
/// `CCMD.CIRG` = `01` (bits `62:61`): Global context-cache invalidation.
pub const VTD_CCMD_CIRG_GLOBAL: u64 = 0b01 << 61;
/// `CCMD.CAIG` (bits `60:59`): Actual invalidation granularity reported by hardware.
pub const VTD_CCMD_CAIG_MASK: u64 = 0b11 << 59;

/// `IOTLB_REG.IVT` (bit 63): Invalidate IOTLB.
pub const VTD_IOTLB_IVT: u64 = 1 << 63;
/// `IOTLB_REG.IIRG` = `01` (bits `61:60`): Global IOTLB invalidation.
pub const VTD_IOTLB_IIRG_GLOBAL: u64 = 0b01 << 60;
/// `IOTLB_REG.IAIG` (bits `58:57`): Actual invalidation granularity reported by hardware.
pub const VTD_IOTLB_IAIG_MASK: u64 = 0b11 << 57;
/// `IOTLB_REG.DR` (bit 49): Drain Reads.
pub const VTD_IOTLB_DR: u64 = 1 << 49;
/// `IOTLB_REG.DW` (bit 48): Drain Writes.
pub const VTD_IOTLB_DW: u64 = 1 << 48;

/// VT-d Root/Context entry Present bit (`bit 0`).
pub const VTD_ENTRY_PRESENT: u64 = 1 << 0;
/// VT-d Context entry Fault Processing Disable bit (`bit 1`, must remain `0`).
pub const VTD_CTX_FPD: u64 = 1 << 1;
/// VT-d Context entry Translation Type mask (`bits 3:2`; `0b00` = multi-level SL).
pub const VTD_CTX_TT_MASK: u64 = 0b11 << 2;
/// VT-d Context entry `AW` value for 48-bit 4-level Second-Level paging (`0b010`).
pub const VTD_CTX_AW_4LEVEL: u64 = 0b010;
/// VT-d Context entry `AW` value for 57-bit 5-level Second-Level paging (`0b011`).
pub const VTD_CTX_AW_5LEVEL: u64 = 0b011;

/// VT-d Second-Level PTE Read permission (`bit 0`).
pub const VTD_SL_READ: u64 = 1 << 0;
/// VT-d Second-Level PTE Write permission (`bit 1`).
pub const VTD_SL_WRITE: u64 = 1 << 1;
/// VT-d Second-Level PTE Execute permission (`bit 2`, kept `0` for DMA confinement).
pub const VTD_SL_EXEC: u64 = 1 << 2;
/// VT-d Second-Level PDE/PDPTE Page Size bit (`bit 7`, marks 2 MiB / 1 GiB leaf).
pub const VTD_SL_SUPERPAGE: u64 = 1 << 7;

/// Default non-zero VT-d domain ID assigned to the shared `L0_SWIOTLB` domain.
pub const VTD_DEFAULT_DOMAIN_ID: u16 = 1;

// ---------------------------------------------------------------------------
// AMD-Vi register, DTE, v1 I/O PT, and command constants (AMD-Vi Rev 3.09)
// ---------------------------------------------------------------------------

/// AMD-Vi Device Table Base Address Register (`64-bit`).
pub const AMDVI_REG_DEVTAB_BASE: u64 = 0x0000;
/// AMD-Vi Command Buffer Base Address Register (`64-bit`).
pub const AMDVI_REG_CMDBUF_BASE: u64 = 0x0008;
/// AMD-Vi Event Log Base Address Register (`64-bit`).
pub const AMDVI_REG_EVTLOG_BASE: u64 = 0x0010;
/// AMD-Vi Control Register (`64-bit`).
pub const AMDVI_REG_CONTROL: u64 = 0x0018;
/// AMD-Vi Exclusion Base Register (`64-bit`).
pub const AMDVI_REG_EXCL_BASE: u64 = 0x0020;
/// AMD-Vi Exclusion Limit Register (`64-bit`).
pub const AMDVI_REG_EXCL_LIMIT: u64 = 0x0028;
/// AMD-Vi Extended Feature Register (`64-bit`).
pub const AMDVI_REG_EXT_FEATURES: u64 = 0x0030;
/// AMD-Vi Command Buffer Head Pointer Register (`64-bit`).
pub const AMDVI_REG_CMDBUF_HEAD: u64 = 0x2000;
/// AMD-Vi Command Buffer Tail Pointer Register (`64-bit`).
pub const AMDVI_REG_CMDBUF_TAIL: u64 = 0x2008;
/// AMD-Vi Event Log Head Pointer Register (`64-bit`).
pub const AMDVI_REG_EVTLOG_HEAD: u64 = 0x2010;
/// AMD-Vi Event Log Tail Pointer Register (`64-bit`).
pub const AMDVI_REG_EVTLOG_TAIL: u64 = 0x2018;
/// AMD-Vi Status Register (`64-bit`).
pub const AMDVI_REG_STATUS: u64 = 0x2020;

/// `Control.IommuEn` (bit 0).
pub const AMDVI_CTRL_IOMMU_EN: u64 = 1 << 0;
/// `Control.EventLogEn` (bit 2).
pub const AMDVI_CTRL_EVENT_LOG_EN: u64 = 1 << 2;
/// `Control.CmdBufEn` (bit 12).
pub const AMDVI_CTRL_CMD_BUF_EN: u64 = 1 << 12;

/// `Status.EventOverflow` (bit 0, W1C).
pub const AMDVI_STATUS_EVENT_OVERFLOW: u64 = 1 << 0;
/// `Status.EventLogInt` (bit 1, W1C).
pub const AMDVI_STATUS_EVENT_LOG_INT: u64 = 1 << 1;
/// `Status.ComWaitInt` (bit 2, W1C).
pub const AMDVI_STATUS_COM_WAIT_INT: u64 = 1 << 2;
/// `Status.CmdBufRun` (bit 4, read-only): Command Buffer running.
pub const AMDVI_STATUS_CMD_BUF_RUN: u64 = 1 << 4;

/// `Extended Feature Register` bit 6: `IASup` (`INVALIDATE_IOMMU_ALL` supported;
/// bit 5 is reserved — QEMU 8.2.2 `amd-iommu` reports `0x29d3`).
pub const AMDVI_EXT_FEAT_IA_SUP: u64 = 1 << 6;

/// `ComLen` / `EventLen` encoding for 256 16-byte entries (`4 KiB`, `2^8 = 256`).
pub const AMDVI_RING_LEN_256: u64 = 8;

/// Number of 32-byte Device Table Entries per 4 KiB frame (`4096 / 32 = 128`).
pub const AMDVI_DTES_PER_PAGE: usize = 128;

/// Full 2 MiB Device Table page count covering all 65,536 PCI DeviceIDs (`0x0000..=0xFFFF`).
pub const AMDVI_FULL_DEVTAB_PAGES: usize = 512;

/// Byte size of one AMD-Vi Device Table Entry (`DTE`).
pub const AMDVI_DTE_BYTES: usize = 32;

/// `DTE` word 0 bit 0: `V` (Entry Valid).
pub const AMDVI_DTE_V: u64 = 1 << 0;
/// `DTE` word 0 bit 1: `TV` (Translation Information Valid).
pub const AMDVI_DTE_TV: u64 = 1 << 1;
/// `DTE` word 0 bits `11:9`: `Mode` shift (`4` = 4-level v1 I/O page table).
pub const AMDVI_DTE_MODE_SHIFT: u32 = 9;
/// `DTE` word 0 `Mode` field mask.
pub const AMDVI_DTE_MODE_MASK: u64 = 0b111 << AMDVI_DTE_MODE_SHIFT;
/// `DTE` word 0 `Mode = 4` (4-level v1 I/O page table).
pub const AMDVI_DTE_MODE_4LEVEL: u64 = 4;
/// `DTE` word 0 bit 61: `IR` (I/O Read permission).
pub const AMDVI_DTE_IR: u64 = 1 << 61;
/// `DTE` word 0 bit 62: `IW` (I/O Write permission).
pub const AMDVI_DTE_IW: u64 = 1 << 62;
/// `DTE` word 1 bits `41:40`: `SysMgt` mask (must be `0`).
pub const AMDVI_DTE_W1_SYSMGT_MASK: u64 = 0b11 << 40;
/// `DTE` word 2 bit 0: `IV` (Interrupt remapping valid, kept `0`).
pub const AMDVI_DTE_W2_IV: u64 = 1 << 0;
/// `DTE` word 2 bits `61:60`: `IntCtl` mask (must be `0`).
pub const AMDVI_DTE_W2_INTCTL_MASK: u64 = 0b11 << 60;

/// AMD-Vi v1 I/O PTE bit 0: `PR` (Present).
pub const AMDVI_PTE_PR: u64 = 1 << 0;
/// AMD-Vi v1 I/O PTE bits `11:9`: `NextLevel` shift.
pub const AMDVI_PTE_NEXT_LEVEL_SHIFT: u32 = 9;
/// AMD-Vi v1 I/O PTE `NextLevel` mask.
pub const AMDVI_PTE_NEXT_LEVEL_MASK: u64 = 0b111 << AMDVI_PTE_NEXT_LEVEL_SHIFT;
/// AMD-Vi v1 I/O PTE `NextLevel = 7` (variable huge-page leaf encoding).
pub const AMDVI_PTE_NEXT_LEVEL_HUGE: u64 = 7;
/// AMD-Vi v1 I/O PTE bit 61: `IR` (Read permission).
pub const AMDVI_PTE_IR: u64 = 1 << 61;
/// AMD-Vi v1 I/O PTE bit 62: `IW` (Write permission).
pub const AMDVI_PTE_IW: u64 = 1 << 62;

/// AMD-Vi Command opcode: `COMPLETION_WAIT` (`0x01`).
pub const AMDVI_CMD_COMPLETION_WAIT: u32 = 0x01;
/// AMD-Vi Command opcode: `INVALIDATE_DEVTAB_ENTRY` (`0x02`).
pub const AMDVI_CMD_INVALIDATE_DEVTAB_ENTRY: u32 = 0x02;
/// AMD-Vi Command opcode: `INVALIDATE_IOMMU_ALL` (`0x08`).
pub const AMDVI_CMD_INVALIDATE_IOMMU_ALL: u32 = 0x08;
/// `COMPLETION_WAIT` dw0 bit 0: `s` (store completion data to memory).
pub const AMDVI_CMD_CW_STORE: u32 = 1 << 0;
/// `COMPLETION_WAIT` dw0 bit 1: `i` (set `Status.ComWaitInt`).
pub const AMDVI_CMD_CW_INT: u32 = 1 << 1;

/// Default non-zero AMD-Vi DomainID assigned to the shared `L0_SWIOTLB` domain.
pub const AMDVI_DEFAULT_DOMAIN_ID: u16 = 1;

// ---------------------------------------------------------------------------
// Error & Report Types
// ---------------------------------------------------------------------------

/// Detailed reason a static IOMMU confinement check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfinementViolation {
    /// An IOMMU table or ring frame was placed inside `L0_SWIOTLB`.
    TableFrameInsideSwiotlb {
        /// Logical table level or ring name.
        level: &'static str,
        /// Offending physical frame address.
        frame_hpa: u64,
    },
    /// An IOMMU table or ring frame was misaligned, zero, out of range, or
    /// outside private hypervisor/PT-pool memory.
    InvalidTableFrameAddr {
        /// Logical table level or ring name.
        level: &'static str,
        /// Offending physical frame address.
        frame_hpa: u64,
    },
    /// A VT-d Root Entry was not present, had unexpected reserved bits, or
    /// had non-zero upper 64 bits.
    InvalidRootEntry {
        /// PCI bus index (`0..=255`).
        bus: u8,
        /// Observed low 64-bit word.
        entry_lo: u64,
        /// Observed high 64-bit word.
        entry_hi: u64,
    },
    /// A VT-d Context Entry was not present or set `FPD` / unexpected bits.
    InvalidContextEntry {
        /// PCI bus index (`0..=255`).
        bus: u8,
        /// PCI `devfn` index (`0..=255`).
        devfn: u8,
        /// Observed low 64-bit word.
        entry_lo: u64,
        /// Observed high 64-bit word.
        entry_hi: u64,
    },
    /// A VT-d Context Entry did not use multi-level SL translation (`T = 00`).
    InvalidContextTranslationType {
        /// PCI bus index.
        bus: u8,
        /// PCI `devfn` index.
        devfn: u8,
        /// Observed 2-bit `T` field.
        tt: u8,
    },
    /// A VT-d Context Entry `AW` field did not match the configured level count.
    InvalidContextAddressWidth {
        /// PCI bus index.
        bus: u8,
        /// PCI `devfn` index.
        devfn: u8,
        /// Observed 3-bit `AW` field.
        aw: u8,
    },
    /// An AMD-Vi Device Table Entry failed validity, mode, permission, or
    /// control-bit confinement checks.
    InvalidDte {
        /// PCI DeviceID (`0..=0xFFFF`).
        device_id: u16,
        /// Human-readable violation reason.
        reason: &'static str,
    },
    /// An AMD-Vi DTE had non-zero `SysMgt`, `IntCtl`, or `IV`.
    DteUnexpectedInterruptMode {
        /// PCI DeviceID (`0..=0xFFFF`).
        device_id: u16,
        /// Observed 2-bit `IntCtl` field.
        int_ctl: u8,
        /// Observed 2-bit `SysMgt` field.
        sys_mgt: u8,
    },
    /// A present IOMMU page-table entry was malformed (e.g., invalid `NextLevel`,
    /// wrong alignment, or forbidden exec bit).
    InvalidPageTableEntry {
        /// Table level (`1` = PT, `2` = PD, `3` = PDPT, `4` = PML4, `5` = PML5).
        level: u8,
        /// Mapped IOVA base address.
        iova: u64,
        /// Raw 64-bit PTE value.
        entry: u64,
    },
    /// A present leaf PTE mapped outside `L0_SWIOTLB` or was not identity-mapped.
    InvalidLeafTarget {
        /// Mapped IOVA base address.
        iova: u64,
        /// Leaf target HPA.
        hpa: u64,
        /// Leaf byte span (`4 KiB`, `2 MiB`, or `1 GiB`).
        len: u64,
    },
    /// A present leaf PTE overlapped `hv_reserved`, `pt_pool`, or a partition slice.
    LeafOverlapsPrivateMemory {
        /// Mapped IOVA base address.
        iova: u64,
        /// Leaf target HPA.
        hpa: u64,
        /// Leaf byte span.
        len: u64,
    },
    /// Verified leaf coverage did not match `map.swiotlb.len` exactly.
    SwiotlbCoverageMismatch {
        /// Total leaf bytes mapped inside `L0_SWIOTLB`.
        mapped_bytes: u64,
        /// Expected byte length of `L0_SWIOTLB`.
        expected_bytes: u64,
    },
}

/// Errors produced by IVRS parsing, IOMMU table construction, hardware
/// programming, confinement verification, and post-lock mutation attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IommuError {
    /// Underlying [`StaticPartitionMap`] failed validation.
    InvalidPartitionMap(PartitionMapError),
    /// `L0_SWIOTLB` is empty, misaligned, overflows, or overlaps private memory.
    SwiotlbInvalid,
    /// Underlying ACPI helper returned an error.
    Acpi(UefiAcpiError),
    /// IVRS 4-byte signature did not equal `"IVRS"`.
    BadIvrsSignature {
        /// Observed signature bytes.
        actual: [u8; 4],
    },
    /// IVRS checksum validation failed.
    BadIvrsChecksum,
    /// IVRS buffer ended before the declared header or sub-entry length.
    IvrsTruncated,
    /// IVRS declared length violated spec or cap bounds.
    InvalidIvrsLength {
        /// Rejected length in bytes.
        length: usize,
    },
    /// An `IVHD`/`IVMD` sub-entry inside `IVRS` was malformed.
    InvalidIvrsEntry {
        /// Sub-entry type byte.
        entry_type: u8,
    },
    /// An `IVHD`/`IVMD` physical address range was unaligned, zero, inverted, or out of bounds.
    InvalidIvrsAddressRange {
        /// Range start address.
        base: u64,
        /// Range exclusive end address.
        end: u64,
    },
    /// Two `IVHD` MMIO windows overlapped each other.
    OverlappingIvrsRange,
    /// Parsed `IVRS` entries exceeded fixed-capacity owned arrays.
    IvrsCapacityExceeded {
        /// Capacity limit hit.
        limit: usize,
    },
    /// RSDT/XSDT contained more than one `"IVRS"` table.
    DuplicateIvrsTable,
    /// An AMD-Vi `IVMD` overlapped `hv_reserved`, `pt_pool`, or a partition slice.
    IvmdOverlapsPrivateMemory {
        /// Offending `IVMD` start address.
        base: u64,
        /// Offending `IVMD` byte length.
        len: u64,
    },
    /// An Intel VT-d `RMRR` overlapped `hv_reserved`, `pt_pool`, or a partition slice.
    RmrrOverlapsPrivateMemory {
        /// Offending `RMRR` start address.
        base: u64,
        /// Offending `RMRR` byte length.
        len: u64,
    },
    /// A `DRHD` or `IVHD` MMIO window overlapped private memory or `L0_SWIOTLB`.
    MmioWindowOverlapsPrivateMemory {
        /// Offending MMIO base address.
        base: u64,
        /// Offending MMIO byte length.
        len: u64,
    },
    /// `DMAR` had zero `DRHD` units or `IVRS` had zero `IVHD` units.
    MissingIommuUnits,
    /// `DMAR` `host_address_width_bits` was unsupported or too narrow for `swiotlb`.
    UnsupportedAddressWidth {
        /// Reported host address width in bits.
        width_bits: u8,
    },
    /// VT-d `CAP.SAGAW` does not support the requested page-table depth.
    UnsupportedSagaw {
        /// Required level count (`4` or `5`).
        required_levels: u8,
        /// Raw 5-bit `CAP.SAGAW` mask.
        sagaw: u8,
    },
    /// VT-d `CAP` / `ECAP` read as invalid (`0`, `u64::MAX`, or bad `IRO` offset).
    InvalidVtdCapabilities {
        /// Observed `CAP` value.
        cap: u64,
        /// Observed `ECAP` value.
        ecap: u64,
    },
    /// VT-d domain ID exceeds hardware `CAP.ND` capacity or is `0`.
    InvalidDomainId {
        /// Requested domain ID.
        domain_id: u16,
    },
    /// An allocated or supplied IOMMU table/ring frame landed inside `L0_SWIOTLB`.
    TableFrameInSwiotlb {
        /// Offending frame HPA.
        frame_hpa: u64,
    },
    /// An allocated or supplied IOMMU table/ring frame was misaligned, zero,
    /// out of range, or outside private HV/PT memory.
    InvalidTableFrame {
        /// Offending frame HPA.
        frame_hpa: u64,
    },
    /// Backing [`IommuTableMemory`] ran out of frames.
    OutOfTableFrames,
    /// An MMIO read returned `None`.
    MmioReadFailed {
        /// Physical MMIO address.
        addr: u64,
    },
    /// An MMIO write failed.
    MmioWriteFailed {
        /// Physical MMIO address.
        addr: u64,
        /// Underlying bus status.
        status: HvStatus,
    },
    /// Bounded MMIO status or invalidation poll expired without observing `expected_mask`.
    MmioTimeout {
        /// Register offset relative to IOMMU MMIO base.
        reg_offset: u64,
        /// Bitmask awaited.
        expected_mask: u64,
        /// Last value read before timeout.
        last_val: u64,
    },
    /// AMD-Vi device table geometry was invalid (zero or exceeding 512 pages).
    InvalidDeviceTableConfig {
        /// Requested page count.
        pages: usize,
    },
    /// AMD-Vi reported an event/command error or failed to latch `Control.IommuEn`.
    AmdViStatusError {
        /// Observed status, control, or event-log register value.
        value: u64,
    },
    /// Required AMD-Vi extended feature bit (e.g., `EXT_FEATURES.IASup`) is unsupported.
    UnsupportedAmdViFeature {
        /// Missing feature name.
        feature: &'static str,
        /// Observed `EXT_FEATURES` register value.
        ext_features: u64,
    },
    /// Required VT-d Second-Level superpage size (`CAP.SLLPS`) is not advertised.
    UnsupportedSuperpage {
        /// Superpage order in bits (`21` for 2 MiB, `30` for 1 GiB).
        page_size_bits: u8,
        /// Observed `CAP` register value.
        cap: u64,
    },
    /// VT-d `CCMD.CAIG` or `IOTLB_REG.IAIG` reported zero/invalid granularity,
    /// or `RTADDR_REG` readback did not match the programmed pointer.
    InvalidVtdInvalidation {
        /// Register offset (`VTD_REG_CCMD`, `VTD_REG_RTADDR`, or `iotlb_reg_offset`).
        reg_offset: u64,
        /// Observed register value.
        value: u64,
    },
    /// VT-d `FSTS` reported a fatal/logged fault bit after enabling translation.
    VtdFaultStatus {
        /// Observed `FSTS` register value.
        fsts: u32,
    },
    /// `tables.swiotlb` did not match `map.swiotlb`.
    SwiotlbMismatch {
        /// Range recorded in static tables.
        tables: HpaRange,
        /// Range in `StaticPartitionMap`.
        expected: HpaRange,
    },
    /// Number of MMIO bus handles did not match discovered ACPI IOMMU units
    /// (or exceeded [`MAX_LOCKED_IOMMU_UNITS`]).
    UnitCountMismatch {
        /// Discovered ACPI unit count.
        expected: usize,
        /// Provided MMIO bus count.
        actual: usize,
    },
    /// Verification encountered more distinct table frames than the fixed dedup cache.
    RootCacheOverflow,
    /// Operation attempted on a read-only attestation handle.
    IommuLocked,
    /// Static confinement verifier rejected constructed tables.
    Confinement(ConfinementViolation),
}

impl fmt::Display for IommuError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for IommuError {}

impl From<PartitionMapError> for IommuError {
    fn from(err: PartitionMapError) -> Self {
        Self::InvalidPartitionMap(err)
    }
}

impl From<BounceIoError> for IommuError {
    fn from(err: BounceIoError) -> Self {
        match err {
            BounceIoError::InvalidPartitionMap(p) => Self::InvalidPartitionMap(p),
            _ => Self::SwiotlbInvalid,
        }
    }
}

impl From<UefiAcpiError> for IommuError {
    fn from(err: UefiAcpiError) -> Self {
        Self::Acpi(err)
    }
}

impl From<ConfinementViolation> for IommuError {
    fn from(v: ConfinementViolation) -> Self {
        Self::Confinement(v)
    }
}

/// Summary metrics returned by static IOMMU confinement verifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfinementReport {
    /// Total PCI device slots verified (`65,536` for full bus coverage).
    pub verified_devices: usize,
    /// Total unique IOMMU table/ring frames validated outside `L0_SWIOTLB`.
    pub verified_table_frames: usize,
    /// Total present leaf translations checked.
    pub verified_leaves: usize,
    /// Total bytes covered inside `map.swiotlb` (equals `map.swiotlb.len`).
    pub mapped_bytes: u64,
    /// Whether any 1 GiB superpage leaf was encountered during verification.
    pub uses_1g_leaf: bool,
}

// ---------------------------------------------------------------------------
// Host-testable traits (table memory & MMIO bus)
// ---------------------------------------------------------------------------

/// Abstract backing frame storage for static boot-time IOMMU tables and rings.
///
/// Host unit tests implement this over an in-memory map with zero `unsafe`.
pub trait IommuTableMemory {
    /// Allocates one 4 KiB-aligned, zero-initialized physical frame and returns its HPA.
    fn alloc_zeroed_frame(&mut self) -> Result<u64, IommuError>;

    /// Allocates `count` physically contiguous 4 KiB-aligned, zero-initialized
    /// frames and returns the base HPA of the first frame.
    fn alloc_zeroed_contiguous_frames(&mut self, count: usize) -> Result<u64, IommuError>;

    /// Reads an 8-byte little-endian word at `frame_hpa + byte_off`.
    fn read_u64(&self, frame_hpa: u64, byte_off: usize) -> Result<u64, IommuError>;

    /// Writes an 8-byte little-endian word at `frame_hpa + byte_off`.
    fn write_u64(&mut self, frame_hpa: u64, byte_off: usize, val: u64) -> Result<(), IommuError>;
}

/// Abstract MMIO register bus for host-testable Intel VT-d and AMD-Vi programming.
///
/// Mirrors [`crate::bounce_io::MmioBus`], adding 64-bit register helpers used by
/// IOMMU register blocks (`CAP`, `ECAP`, `RTADDR_REG`, `IOTLB_REG`, AMD-Vi
/// `DEVTAB_BASE`/`CONTROL`/`STATUS`).
pub trait IommuMmioBus {
    /// Reads a 32-bit little-endian register at physical address `addr`.
    fn read_u32(&self, addr: u64) -> Option<u32>;

    /// Writes a 32-bit little-endian register at physical address `addr`.
    fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), HvStatus>;

    /// Reads a 64-bit little-endian register at physical address `addr`.
    fn read_u64(&self, addr: u64) -> Option<u64> {
        let lo = u64::from(self.read_u32(addr)?);
        let hi = u64::from(self.read_u32(addr.checked_add(4)?)?);
        Some(lo | (hi << 32))
    }

    /// Writes a 64-bit little-endian register at physical address `addr`.
    fn write_u64(&mut self, addr: u64, val: u64) -> Result<(), HvStatus> {
        self.write_u32(addr, val as u32)?;
        self.write_u32(
            addr.checked_add(4).ok_or(HvStatus::Einval)?,
            (val >> 32) as u32,
        )
    }
}

/// Bare-metal volatile MMIO implementation strictly gated to `x86_64-unknown-none`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod arch {
    use core::ptr::{read_volatile, write_volatile};

    use hv_abi::HvStatus;

    use super::{IommuMmioBus, MAX_HPA_END};

    /// Direct physical volatile MMIO bus bound to one validated IOMMU register window.
    pub struct BareMetalIommuMmioBus {
        base: u64,
        end: u64,
    }

    impl BareMetalIommuMmioBus {
        /// Constructs a bounded volatile MMIO handle over `[base, base + len)`.
        ///
        /// Returns `None` if `base == 0`, `len == 0`, `base + len` overflows, or
        /// the window exceeds `MAX_HPA_END`.
        ///
        /// # Safety
        ///
        /// Caller must ensure `[base, base + len)` is a mapped, UC-typed IOMMU
        /// MMIO register window valid for the entire lifetime of this handle,
        /// with no aliasing mutable accesses.
        #[must_use]
        pub const unsafe fn new(base: u64, len: u64) -> Option<Self> {
            if base == 0 || len == 0 {
                return None;
            }
            let Some(end) = base.checked_add(len) else {
                return None;
            };
            if end > MAX_HPA_END {
                return None;
            }
            Some(Self { base, end })
        }

        const fn in_window(&self, addr: u64, width: u64) -> bool {
            if (addr & (width - 1)) != 0 || addr < self.base {
                return false;
            }
            match addr.checked_add(width) {
                Some(access_end) => access_end <= self.end,
                None => false,
            }
        }
    }

    impl IommuMmioBus for BareMetalIommuMmioBus {
        fn read_u32(&self, addr: u64) -> Option<u32> {
            if !self.in_window(addr, 4) {
                return None;
            }
            // Safety: `BareMetalIommuMmioBus::new` guarantees `[base, end)` is mapped
            // UC-typed IOMMU MMIO and `in_window` guarantees 4-byte alignment & bounds.
            Some(unsafe { read_volatile(addr as *const u32) })
        }

        fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), HvStatus> {
            if !self.in_window(addr, 4) {
                return Err(HvStatus::Einval);
            }
            // Safety: `BareMetalIommuMmioBus::new` guarantees `[base, end)` is mapped
            // UC-typed IOMMU MMIO and `in_window` guarantees 4-byte alignment & bounds.
            unsafe { write_volatile(addr as *mut u32, val) };
            Ok(())
        }

        fn read_u64(&self, addr: u64) -> Option<u64> {
            if !self.in_window(addr, 8) {
                return None;
            }
            // Safety: `BareMetalIommuMmioBus::new` guarantees `[base, end)` is mapped
            // UC-typed IOMMU MMIO and `in_window` guarantees 8-byte alignment & bounds.
            Some(unsafe { read_volatile(addr as *const u64) })
        }

        fn write_u64(&mut self, addr: u64, val: u64) -> Result<(), HvStatus> {
            if !self.in_window(addr, 8) {
                return Err(HvStatus::Einval);
            }
            // Safety: `BareMetalIommuMmioBus::new` guarantees `[base, end)` is mapped
            // UC-typed IOMMU MMIO and `in_window` guarantees 8-byte alignment & bounds.
            unsafe { write_volatile(addr as *mut u64, val) };
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Small internal helpers
// ---------------------------------------------------------------------------

fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

const fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

fn is_in_private_hv_or_pt(map: &StaticPartitionMap, range: HpaRange) -> bool {
    map.hv_reserved.contains_range(&range) || map.pt_pool.hpa.contains_range(&range)
}

fn validate_table_frame_for_alloc(
    frame_hpa: u64,
    map: &StaticPartitionMap,
) -> Result<u64, IommuError> {
    if frame_hpa == 0
        || (frame_hpa & PAGE_MASK_U64) != 0
        || frame_hpa
            .checked_add(PAGE_SIZE_U64)
            .is_none_or(|e| e > MAX_HPA_END)
    {
        return Err(IommuError::InvalidTableFrame { frame_hpa });
    }
    let frame = HpaRange::new(frame_hpa, PAGE_SIZE_U64);
    if frame.overlaps(&map.swiotlb) {
        return Err(IommuError::TableFrameInSwiotlb { frame_hpa });
    }
    if !is_in_private_hv_or_pt(map, frame) {
        return Err(IommuError::InvalidTableFrame { frame_hpa });
    }
    Ok(frame_hpa)
}

fn validate_table_frame_for_verify(
    frame_hpa: u64,
    map: &StaticPartitionMap,
    level: &'static str,
) -> Result<(), ConfinementViolation> {
    if frame_hpa == 0
        || (frame_hpa & PAGE_MASK_U64) != 0
        || frame_hpa
            .checked_add(PAGE_SIZE_U64)
            .is_none_or(|e| e > MAX_HPA_END)
    {
        return Err(ConfinementViolation::InvalidTableFrameAddr { level, frame_hpa });
    }
    let frame = HpaRange::new(frame_hpa, PAGE_SIZE_U64);
    if frame.overlaps(&map.swiotlb) {
        return Err(ConfinementViolation::TableFrameInsideSwiotlb { level, frame_hpa });
    }
    if !is_in_private_hv_or_pt(map, frame) {
        return Err(ConfinementViolation::InvalidTableFrameAddr { level, frame_hpa });
    }
    Ok(())
}

fn alloc_private_frame(
    mem: &mut impl IommuTableMemory,
    map: &StaticPartitionMap,
) -> Result<u64, IommuError> {
    let frame = mem.alloc_zeroed_frame()?;
    validate_table_frame_for_alloc(frame, map)
}

fn alloc_private_contiguous_frames(
    mem: &mut impl IommuTableMemory,
    map: &StaticPartitionMap,
    count: usize,
) -> Result<u64, IommuError> {
    if count == 0 {
        return Err(IommuError::InvalidDeviceTableConfig { pages: 0 });
    }
    let base = mem.alloc_zeroed_contiguous_frames(count)?;
    let len = (count as u64)
        .checked_mul(PAGE_SIZE_U64)
        .ok_or(IommuError::InvalidTableFrame { frame_hpa: base })?;
    if base == 0
        || (base & PAGE_MASK_U64) != 0
        || base.checked_add(len).is_none_or(|e| e > MAX_HPA_END)
    {
        return Err(IommuError::InvalidTableFrame { frame_hpa: base });
    }
    let span = HpaRange::new(base, len);
    if span.overlaps(&map.swiotlb) {
        return Err(IommuError::TableFrameInSwiotlb { frame_hpa: base });
    }
    if !is_in_private_hv_or_pt(map, span) {
        return Err(IommuError::InvalidTableFrame { frame_hpa: base });
    }
    Ok(base)
}

fn check_mmio_window_disjoint(
    map: &StaticPartitionMap,
    base: u64,
    len: u64,
) -> Result<(), IommuError> {
    let range = HpaRange::new(base, len);
    if range.overlaps(&map.swiotlb) || !is_range_disjoint_from_private_regions(map, range) {
        return Err(IommuError::MmioWindowOverlapsPrivateMemory { base, len });
    }
    Ok(())
}

/// Fixed-capacity deduplication set for verified table root HPAs (avoids re-walking
/// shared Context/SL/v1-PT roots across all 65,536 PCI DeviceIDs).
struct SeenRoots<const N: usize> {
    addrs: [u64; N],
    len: usize,
}

impl<const N: usize> SeenRoots<N> {
    const fn new() -> Self {
        Self {
            addrs: [0u64; N],
            len: 0,
        }
    }

    fn contains(&self, addr: u64) -> bool {
        self.addrs[..self.len].contains(&addr)
    }

    /// Inserts `addr`. Returns `Ok(true)` if newly recorded, `Ok(false)` if
    /// already present, or `Err(IommuError::RootCacheOverflow)` if capacity `N` is exhausted.
    fn insert(&mut self, addr: u64) -> Result<bool, IommuError> {
        if self.contains(addr) {
            return Ok(false);
        }
        if self.len >= N {
            return Err(IommuError::RootCacheOverflow);
        }
        self.addrs[self.len] = addr;
        self.len += 1;
        Ok(true)
    }
}

/// Returns `true` if `val` is a valid leaf target for `[iova, iova + len)`.
fn check_leaf_confinement(
    map: &StaticPartitionMap,
    iova: u64,
    hpa: u64,
    len: u64,
) -> Result<(), ConfinementViolation> {
    let align_mask = len - 1;
    if (hpa & align_mask) != 0 || (iova & align_mask) != 0 {
        return Err(ConfinementViolation::InvalidLeafTarget { iova, hpa, len });
    }
    let leaf = HpaRange::new(hpa, len);
    if !is_range_disjoint_from_private_regions(map, leaf) {
        return Err(ConfinementViolation::LeafOverlapsPrivateMemory { iova, hpa, len });
    }
    if hpa != iova || !is_hpa_range_in_swiotlb(map.swiotlb, hpa, len) {
        return Err(ConfinementViolation::InvalidLeafTarget { iova, hpa, len });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ACPI IVRS Parser (AMD-Vi)
// ---------------------------------------------------------------------------

/// One non-padding device entry extracted from an AMD-Vi `IVHD` block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IvrsDeviceEntry {
    /// Entry type byte (`0x01` All, `0x02` Select, `0x03` Start, `0x04` End, `0x42..`, `0xF0`).
    pub entry_type: u8,
    /// PCI DeviceID (`bus << 8 | dev << 3 | func`).
    pub device_id: u16,
    /// Raw Data Setting byte from the entry header.
    pub data_setting: u8,
    /// Optional extended/alias DeviceID (for 8-byte entries such as Alias Select).
    pub ext_device_id: u16,
}

/// Owned summary of one AMD-Vi `IVHD` hardware definition unit (`0x10`/`0x11`/`0x40`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IvrsIvhd {
    /// `IVHD` sub-type (`0x10`, `0x11`, or `0x40`).
    pub ivhd_type: u8,
    /// `IVHD` flags byte.
    pub flags: u8,
    /// DeviceID of the IOMMU capability function itself.
    pub device_id: u16,
    /// PCI capability offset for the IOMMU block.
    pub capability_offset: u16,
    /// Page-aligned MMIO physical base address (`16 KiB` aperture).
    pub mmio_base: u64,
    /// PCI segment group served by this IOMMU unit.
    pub pci_segment: u16,
    /// Raw `IOMMU Info` field.
    pub iommu_info: u16,
    /// Extended feature/attribute register image word (present on `0x11`/`0x40`, else `0`).
    pub efr_image: u64,
    device_entries: [IvrsDeviceEntry; MAX_IVRS_DEVICE_ENTRIES],
    device_entry_count: usize,
}

impl Default for IvrsIvhd {
    fn default() -> Self {
        Self::empty()
    }
}

impl IvrsIvhd {
    /// Constructs an empty `IVHD` descriptor.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            ivhd_type: 0,
            flags: 0,
            device_id: 0,
            capability_offset: 0,
            mmio_base: 0,
            pci_segment: 0,
            iommu_info: 0,
            efr_image: 0,
            device_entries: [IvrsDeviceEntry {
                entry_type: 0,
                device_id: 0,
                data_setting: 0,
                ext_device_id: 0,
            }; MAX_IVRS_DEVICE_ENTRIES],
            device_entry_count: 0,
        }
    }

    /// Returns the exclusive end address of this IOMMU unit's 16 KiB MMIO aperture.
    #[must_use]
    pub const fn mmio_end(&self) -> Option<u64> {
        self.mmio_base.checked_add(IVHD_REGISTER_SIZE)
    }

    /// Returns the parsed non-padding device entries.
    #[must_use]
    pub fn device_entries(&self) -> &[IvrsDeviceEntry] {
        &self.device_entries[..self.device_entry_count]
    }
}

/// Owned summary of one AMD-Vi `IVMD` memory definition block (`0x20`..=`0x23`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IvrsIvmd {
    /// `IVMD` sub-type (`IVRS_TYPE_IVMD_*`).
    pub ivmd_type: u8,
    /// `IVMD` flags (`IVMD_FLAG_*`).
    pub flags: u8,
    /// Target PCI DeviceID (or start DeviceID for `IVRS_TYPE_IVMD_RANGE`).
    pub device_id: u16,
    /// Auxiliary data (end DeviceID for `IVRS_TYPE_IVMD_RANGE`).
    pub aux_data: u16,
    /// 4 KiB-aligned start physical address of the memory block.
    pub start_address: u64,
    /// Non-zero, 4 KiB-aligned byte length of the memory block.
    pub length: u64,
}

impl IvrsIvmd {
    /// Returns this block's physical range as an [`HpaRange`].
    #[must_use]
    pub const fn range(&self) -> HpaRange {
        HpaRange::new(self.start_address, self.length)
    }
}

/// Owned summary of an ACPI `IVRS` table (zero retained references).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IvrsSummary {
    /// ACPI table revision byte.
    pub revision: u8,
    /// Raw `IVinfo` field (`offset 36..40`).
    pub iv_info: u32,
    ivhds: [IvrsIvhd; MAX_IVRS_IVHDS],
    ivhd_count: usize,
    ivmds: [IvrsIvmd; MAX_IVRS_IVMDS],
    ivmd_count: usize,
}

impl Default for IvrsSummary {
    fn default() -> Self {
        Self::empty()
    }
}

impl IvrsSummary {
    /// Constructs an empty `IVRS` summary.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            revision: 0,
            iv_info: 0,
            ivhds: [IvrsIvhd::empty(); MAX_IVRS_IVHDS],
            ivhd_count: 0,
            ivmds: [IvrsIvmd {
                ivmd_type: 0,
                flags: 0,
                device_id: 0,
                aux_data: 0,
                start_address: 0,
                length: 0,
            }; MAX_IVRS_IVMDS],
            ivmd_count: 0,
        }
    }

    /// Decoded physical address size (`PASize`, bits `14:8`, encoded directly in bits).
    #[must_use]
    pub const fn pa_size_bits(&self) -> u8 {
        ((self.iv_info >> 8) & 0x7F) as u8
    }

    /// Decoded virtual address size (`VASize`, bits `21:15`, encoded directly in bits;
    /// `0` means unspecified/legacy).
    #[must_use]
    pub const fn va_size_bits(&self) -> u8 {
        ((self.iv_info >> 15) & 0x7F) as u8
    }

    /// Returns parsed `IVHD` units.
    #[must_use]
    pub fn ivhds(&self) -> &[IvrsIvhd] {
        &self.ivhds[..self.ivhd_count]
    }

    /// Returns parsed `IVMD` memory blocks.
    #[must_use]
    pub fn ivmds(&self) -> &[IvrsIvmd] {
        &self.ivmds[..self.ivmd_count]
    }
}

fn parse_ivhd_device_entries(
    bytes: &[u8],
    ivhd_type: u8,
    out: &mut [IvrsDeviceEntry; MAX_IVRS_DEVICE_ENTRIES],
) -> Result<usize, IommuError> {
    let mut off = 0usize;
    let mut count = 0usize;
    while off < bytes.len() {
        let dev_type = bytes[off];
        let entry_len = if dev_type == IVHD_DEV_ACPI_HID {
            if off.checked_add(22).is_none_or(|e| e > bytes.len()) {
                return Err(IommuError::IvrsTruncated);
            }
            let uid_len = usize::from(bytes[off + 21]);
            22usize
                .checked_add(uid_len)
                .ok_or(IommuError::InvalidIvrsEntry {
                    entry_type: ivhd_type,
                })?
        } else {
            4usize << usize::from(dev_type >> 6)
        };
        let next = off
            .checked_add(entry_len)
            .ok_or(IommuError::IvrsTruncated)?;
        if next > bytes.len() {
            return Err(IommuError::IvrsTruncated);
        }
        if dev_type != IVHD_DEV_PADDING {
            if count >= MAX_IVRS_DEVICE_ENTRIES {
                return Err(IommuError::IvrsCapacityExceeded {
                    limit: MAX_IVRS_DEVICE_ENTRIES,
                });
            }
            let device_id = read_u16_le(bytes, off + 1);
            let data_setting = bytes[off + 3];
            let ext_device_id = if entry_len >= 8 && dev_type != IVHD_DEV_ACPI_HID {
                read_u16_le(bytes, off + 5)
            } else {
                0
            };
            out[count] = IvrsDeviceEntry {
                entry_type: dev_type,
                device_id,
                data_setting,
                ext_device_id,
            };
            count += 1;
        }
        off = next;
    }
    Ok(count)
}

/// Validates and parses an ACPI `IVRS` table (AMD-Vi) into an owned [`IvrsSummary`].
pub fn parse_ivrs(bytes: &[u8]) -> Result<IvrsSummary, IommuError> {
    if bytes.len() < IVRS_HEADER_LEN {
        return Err(IommuError::IvrsTruncated);
    }
    let sig = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if sig != IVRS_SIGNATURE {
        return Err(IommuError::BadIvrsSignature { actual: sig });
    }
    let length = read_u32_le(bytes, 4) as usize;
    if !(IVRS_HEADER_LEN..=MAX_ACPI_TABLE_LEN).contains(&length) {
        return Err(IommuError::InvalidIvrsLength { length });
    }
    if length > bytes.len() {
        return Err(IommuError::IvrsTruncated);
    }
    if !acpi_checksum_valid(&bytes[..length]) {
        return Err(IommuError::BadIvrsChecksum);
    }

    let mut summary = IvrsSummary::empty();
    summary.revision = bytes[8];
    summary.iv_info = read_u32_le(bytes, 36);

    let mut offset = IVRS_HEADER_LEN;
    while offset < length {
        if offset.checked_add(4).is_none_or(|end| end > length) {
            return Err(IommuError::IvrsTruncated);
        }
        let entry_type = bytes[offset];
        let entry_len = read_u16_le(bytes, offset + 2) as usize;
        if entry_len < 4 {
            return Err(IommuError::InvalidIvrsEntry { entry_type });
        }
        let next = offset
            .checked_add(entry_len)
            .ok_or(IommuError::IvrsTruncated)?;
        if next > length {
            return Err(IommuError::IvrsTruncated);
        }

        match entry_type {
            IVRS_TYPE_IVHD_10 | IVRS_TYPE_IVHD_11 | IVRS_TYPE_IVHD_40 => {
                let hdr_len = if entry_type == IVRS_TYPE_IVHD_10 {
                    24usize
                } else {
                    40usize
                };
                if entry_len < hdr_len {
                    return Err(IommuError::InvalidIvrsEntry { entry_type });
                }
                let mmio_base = read_u64_le(bytes, offset + 8);
                if mmio_base == 0 || (mmio_base & PAGE_MASK_U64) != 0 {
                    return Err(IommuError::InvalidIvrsAddressRange {
                        base: mmio_base,
                        end: mmio_base,
                    });
                }
                let mmio_end = mmio_base.checked_add(IVHD_REGISTER_SIZE).ok_or(
                    IommuError::InvalidIvrsAddressRange {
                        base: mmio_base,
                        end: u64::MAX,
                    },
                )?;
                if mmio_end > MAX_HPA_END {
                    return Err(IommuError::InvalidIvrsAddressRange {
                        base: mmio_base,
                        end: mmio_end,
                    });
                }
                let pci_segment = read_u16_le(bytes, offset + 16);
                let mut duplicate_idx: Option<usize> = None;
                for (i, existing) in summary.ivhds().iter().enumerate() {
                    if existing.pci_segment == pci_segment && existing.mmio_base == mmio_base {
                        duplicate_idx = Some(i);
                        break;
                    }
                    if let Some(ex_end) = existing.mmio_end() {
                        if ranges_overlap(mmio_base, mmio_end, existing.mmio_base, ex_end) {
                            return Err(IommuError::OverlappingIvrsRange);
                        }
                    }
                }
                if duplicate_idx.is_none() && summary.ivhd_count >= MAX_IVRS_IVHDS {
                    return Err(IommuError::IvrsCapacityExceeded {
                        limit: MAX_IVRS_IVHDS,
                    });
                }
                let mut ivhd = IvrsIvhd::empty();
                ivhd.ivhd_type = entry_type;
                ivhd.flags = bytes[offset + 1];
                ivhd.device_id = read_u16_le(bytes, offset + 4);
                ivhd.capability_offset = read_u16_le(bytes, offset + 6);
                ivhd.mmio_base = mmio_base;
                ivhd.pci_segment = pci_segment;
                ivhd.iommu_info = read_u16_le(bytes, offset + 18);
                if entry_type != IVRS_TYPE_IVHD_10 {
                    ivhd.efr_image = read_u64_le(bytes, offset + 24);
                }
                ivhd.device_entry_count = parse_ivhd_device_entries(
                    &bytes[offset + hdr_len..next],
                    entry_type,
                    &mut ivhd.device_entries,
                )?;
                if let Some(idx) = duplicate_idx {
                    if entry_type > summary.ivhds[idx].ivhd_type {
                        summary.ivhds[idx] = ivhd;
                    }
                } else {
                    summary.ivhds[summary.ivhd_count] = ivhd;
                    summary.ivhd_count += 1;
                }
            }
            IVRS_TYPE_IVMD_ALL
            | IVRS_TYPE_IVMD_SPECIFIED
            | IVRS_TYPE_IVMD_RANGE
            | IVRS_TYPE_IVMD_EXCLUSION_RANGE => {
                if entry_len != IVMD_ENTRY_LEN {
                    return Err(IommuError::InvalidIvrsEntry { entry_type });
                }
                if summary.ivmd_count >= MAX_IVRS_IVMDS {
                    return Err(IommuError::IvrsCapacityExceeded {
                        limit: MAX_IVRS_IVMDS,
                    });
                }
                let start_address = read_u64_le(bytes, offset + 16);
                let block_len = read_u64_le(bytes, offset + 24);
                if block_len == 0
                    || (start_address & PAGE_MASK_U64) != 0
                    || (block_len & PAGE_MASK_U64) != 0
                {
                    return Err(IommuError::InvalidIvrsAddressRange {
                        base: start_address,
                        end: start_address.saturating_add(block_len),
                    });
                }
                let block_end = start_address.checked_add(block_len).ok_or(
                    IommuError::InvalidIvrsAddressRange {
                        base: start_address,
                        end: u64::MAX,
                    },
                )?;
                if block_end > MAX_HPA_END {
                    return Err(IommuError::InvalidIvrsAddressRange {
                        base: start_address,
                        end: block_end,
                    });
                }
                summary.ivmds[summary.ivmd_count] = IvrsIvmd {
                    ivmd_type: entry_type,
                    flags: bytes[offset + 1],
                    device_id: read_u16_le(bytes, offset + 4),
                    aux_data: read_u16_le(bytes, offset + 6),
                    start_address,
                    length: block_len,
                };
                summary.ivmd_count += 1;
            }
            _ => {}
        }
        offset = next;
    }

    Ok(summary)
}

/// Discovers and parses the ACPI `IVRS` table starting from `rsdp_phys` via `reader`.
///
/// Reuses [`crate::uefi_acpi::parse_rsdp_with`] and [`AcpiTableReader`]. Returns
/// `Ok(None)` when the platform RSDT/XSDT does not contain an `"IVRS"` table.
pub fn discover_ivrs<R: AcpiTableReader + ?Sized>(
    reader: &R,
    rsdp_phys: u64,
) -> Result<Option<IvrsSummary>, IommuError> {
    let rsdp = parse_rsdp_with(reader, rsdp_phys)?;
    let (expected_sig, entry_size) = match rsdp.root_kind {
        RootSdtKind::Rsdt => (RSDT_SIGNATURE, 4usize),
        RootSdtKind::Xsdt => (XSDT_SIGNATURE, 8usize),
    };
    let root_hdr = reader
        .read_bytes(rsdp.root_sdt_phys, SDT_HEADER_LEN)
        .ok_or(UefiAcpiError::TableReadFailed {
            phys_addr: rsdp.root_sdt_phys,
            len: SDT_HEADER_LEN,
        })?;
    let actual_sig = [root_hdr[0], root_hdr[1], root_hdr[2], root_hdr[3]];
    if actual_sig != expected_sig {
        return Err(UefiAcpiError::BadSignature {
            expected: expected_sig,
            actual: actual_sig,
        }
        .into());
    }
    let root_len = read_u32_le(root_hdr, 4) as usize;
    if !(SDT_HEADER_LEN..=MAX_ACPI_TABLE_LEN).contains(&root_len) {
        return Err(UefiAcpiError::InvalidLength {
            table: expected_sig,
            length: root_len,
        }
        .into());
    }
    let root_table =
        reader
            .read_bytes(rsdp.root_sdt_phys, root_len)
            .ok_or(UefiAcpiError::TableReadFailed {
                phys_addr: rsdp.root_sdt_phys,
                len: root_len,
            })?;
    if !acpi_checksum_valid(root_table) {
        return Err(UefiAcpiError::BadChecksum {
            table: expected_sig,
        }
        .into());
    }
    let entries_bytes = &root_table[SDT_HEADER_LEN..];
    if !entries_bytes.len().is_multiple_of(entry_size) {
        return Err(UefiAcpiError::InvalidLength {
            table: expected_sig,
            length: root_len,
        }
        .into());
    }
    let entry_count = entries_bytes.len() / entry_size;
    if entry_count > MAX_SDT_ENTRIES {
        return Err(UefiAcpiError::TooManySdtEntries(entry_count).into());
    }

    let mut seen_addrs = [0u64; MAX_SDT_ENTRIES];
    let mut seen_count = 0usize;
    let mut ivrs: Option<IvrsSummary> = None;

    for i in 0..entry_count {
        let off = i * entry_size;
        let entry_paddr = if entry_size == 8 {
            read_u64_le(entries_bytes, off)
        } else {
            u64::from(read_u32_le(entries_bytes, off))
        };
        if entry_paddr == 0 {
            continue;
        }
        if entry_paddr == rsdp.root_sdt_phys
            || entry_paddr == rsdp_phys
            || seen_addrs[..seen_count].contains(&entry_paddr)
        {
            return Err(UefiAcpiError::SdtCycle {
                phys_addr: entry_paddr,
            }
            .into());
        }
        seen_addrs[seen_count] = entry_paddr;
        seen_count += 1;

        if entry_paddr >= MAX_HPA_END {
            return Err(UefiAcpiError::InvalidAddressRange {
                table: expected_sig,
                base: entry_paddr,
                end: entry_paddr,
            }
            .into());
        }
        let sig_bytes =
            reader
                .read_bytes(entry_paddr, 4)
                .ok_or(UefiAcpiError::TableReadFailed {
                    phys_addr: entry_paddr,
                    len: 4,
                })?;
        if sig_bytes != IVRS_SIGNATURE {
            continue;
        }
        if ivrs.is_some() {
            return Err(IommuError::DuplicateIvrsTable);
        }
        let hdr = reader
            .read_bytes(entry_paddr, IVRS_HEADER_LEN)
            .ok_or(IommuError::IvrsTruncated)?;
        let table_len = read_u32_le(hdr, 4) as usize;
        if !(IVRS_HEADER_LEN..=MAX_ACPI_TABLE_LEN).contains(&table_len) {
            return Err(IommuError::InvalidIvrsLength { length: table_len });
        }
        let table_bytes = reader
            .read_bytes(entry_paddr, table_len)
            .ok_or(IommuError::IvrsTruncated)?;
        ivrs = Some(parse_ivrs(table_bytes)?);
    }

    Ok(ivrs)
}

/// Validates an [`IvrsSummary`] against `map`, failing closed on any `IVHD`
/// MMIO window or `IVMD` memory block that overlaps private memory.
pub fn validate_ivrs_against_map(
    ivrs: &IvrsSummary,
    map: &StaticPartitionMap,
) -> Result<(), IommuError> {
    let swiotlb = verify_swiotlb_disjoint(map)?;
    if ivrs.ivhds().is_empty() {
        return Err(IommuError::MissingIommuUnits);
    }
    let swiotlb_end = swiotlb.end().ok_or(IommuError::SwiotlbInvalid)?;
    let pa_bits = ivrs.pa_size_bits();
    if !(36..=64).contains(&pa_bits) || (pa_bits < 64 && swiotlb_end > (1u64 << pa_bits)) {
        return Err(IommuError::UnsupportedAddressWidth {
            width_bits: pa_bits,
        });
    }
    let va_bits = ivrs.va_size_bits();
    if va_bits != 0
        && (!(36..=64).contains(&va_bits) || (va_bits < 64 && swiotlb_end > (1u64 << va_bits)))
    {
        return Err(IommuError::UnsupportedAddressWidth {
            width_bits: va_bits,
        });
    }
    for ivhd in ivrs.ivhds() {
        check_mmio_window_disjoint(map, ivhd.mmio_base, IVHD_REGISTER_SIZE)?;
    }
    for ivmd in ivrs.ivmds() {
        let range = ivmd.range();
        if !is_range_disjoint_from_private_regions(map, range) {
            return Err(IommuError::IvmdOverlapsPrivateMemory {
                base: ivmd.start_address,
                len: ivmd.length,
            });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Intel VT-d static DMA confinement
// ---------------------------------------------------------------------------

/// Second-Level page-table depth for Intel VT-d translation structures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VtdPageTableLevels {
    /// 4-level Second-Level paging (48-bit AGAW, `AW = 0b010`).
    Level4,
    /// 5-level Second-Level paging (57-bit AGAW, `AW = 0b011`).
    Level5,
}

impl VtdPageTableLevels {
    /// Returns the numeric level count (`4` or `5`).
    #[must_use]
    pub const fn count(self) -> u8 {
        match self {
            Self::Level4 => 4,
            Self::Level5 => 5,
        }
    }

    /// Returns the Context Entry `AW` field encoding.
    #[must_use]
    pub const fn context_aw(self) -> u64 {
        match self {
            Self::Level4 => VTD_CTX_AW_4LEVEL,
            Self::Level5 => VTD_CTX_AW_5LEVEL,
        }
    }

    /// Returns the required `CAP.SAGAW` bit.
    #[must_use]
    pub const fn sagaw_bit(self) -> u64 {
        match self {
            Self::Level4 => VTD_CAP_SAGAW_4LEVEL,
            Self::Level5 => VTD_CAP_SAGAW_5LEVEL,
        }
    }

    /// Returns the exclusive maximum IOVA address covered by this depth.
    #[must_use]
    pub const fn max_iova_end(self) -> u64 {
        match self {
            Self::Level4 => 1u64 << 48,
            Self::Level5 => 1u64 << 57,
        }
    }
}

/// Configuration for building immutable Intel VT-d DMA confinement tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VtdBuildConfig {
    /// Second-Level page-table depth (`Level4` or `Level5`).
    pub levels: VtdPageTableLevels,
    /// Non-zero domain identifier programmed into all Context Entries.
    pub domain_id: u16,
}

impl Default for VtdBuildConfig {
    fn default() -> Self {
        Self {
            levels: VtdPageTableLevels::Level4,
            domain_id: VTD_DEFAULT_DOMAIN_ID,
        }
    }
}

/// Descriptor of constructed static Intel VT-d tables (all frames in private HV/PT memory).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VtdStaticTables {
    /// 4 KiB-aligned HPA of the Root Table (`256` entries).
    pub root_table_hpa: u64,
    /// 4 KiB-aligned HPA of the shared immutable Context Table (`256` entries).
    pub context_table_hpa: u64,
    /// 4 KiB-aligned HPA of the Second-Level root table (PML4 or PML5).
    pub sl_root_hpa: u64,
    /// Depth of the Second-Level page table (`Level4` or `Level5`).
    pub levels: VtdPageTableLevels,
    /// Domain ID written into every Context Entry.
    pub domain_id: u16,
    /// Confined `L0_SWIOTLB` range mapped `R/W` (identity IOVA == HPA).
    pub swiotlb: HpaRange,
    /// Total private frames allocated for Root + Context + SL tables.
    pub allocated_frames: usize,
}

/// Validates a [`DmarSummary`] against `map`:
/// - Requires at least one `DRHD` unit.
/// - Validates `host_address_width_bits` covers `map.swiotlb`.
/// - Rejects any `DRHD` MMIO aperture overlapping private memory or `L0_SWIOTLB`.
/// - Fails closed on any `RMRR` overlapping `hv_reserved`, `pt_pool`, or any partition slice.
pub fn validate_dmar_against_map(
    dmar: &DmarSummary,
    map: &StaticPartitionMap,
) -> Result<(), IommuError> {
    let swiotlb = verify_swiotlb_disjoint(map)?;
    if dmar.drhds().is_empty() {
        return Err(IommuError::MissingIommuUnits);
    }
    let haw = dmar.host_address_width_bits();
    if !(36..=57).contains(&haw) {
        return Err(IommuError::UnsupportedAddressWidth { width_bits: haw });
    }
    let swiotlb_end = swiotlb.end().ok_or(IommuError::SwiotlbInvalid)?;
    if haw < 64 && swiotlb_end > (1u64 << haw) {
        return Err(IommuError::UnsupportedAddressWidth { width_bits: haw });
    }
    for drhd in dmar.drhds() {
        check_mmio_window_disjoint(map, drhd.register_base_address, DRHD_REGISTER_SIZE)?;
    }
    for rmrr in dmar.rmrrs() {
        let Some(end) = rmrr.end_address() else {
            return Err(IommuError::RmrrOverlapsPrivateMemory {
                base: rmrr.base_address,
                len: u64::MAX,
            });
        };
        let len = end.saturating_sub(rmrr.base_address);
        let range = HpaRange::new(rmrr.base_address, len);
        if !is_range_disjoint_from_private_regions(map, range) {
            return Err(IommuError::RmrrOverlapsPrivateMemory {
                base: rmrr.base_address,
                len,
            });
        }
    }
    Ok(())
}

/// Computes the maximum VT-d domain count advertised by `CAP.ND` (bits `2:0`).
#[must_use]
pub const fn vtd_max_domains_from_cap(cap: u64) -> u32 {
    match cap & 0b111 {
        0 => 16,
        1 => 64,
        2 => 256,
        3 => 1024,
        4 => 4096,
        5 => 16_384,
        6 => 65_536,
        _ => 0,
    }
}

/// Encodes a VT-d Second-Level 2 MiB huge leaf entry (`R | W | PS`, no `X`).
#[must_use]
pub const fn encode_vtd_sl_leaf_2m(hpa: u64) -> u64 {
    (hpa & PHYS_ADDR_MASK_52 & !LARGE_PAGE_MASK_U64) | VTD_SL_READ | VTD_SL_WRITE | VTD_SL_SUPERPAGE
}

/// Encodes a VT-d Second-Level intermediate table entry (`R | W`, no `X`, no `PS`).
#[must_use]
pub const fn encode_vtd_sl_intermediate(next_table_hpa: u64) -> u64 {
    (next_table_hpa & PHYS_ADDR_MASK_52) | VTD_SL_READ | VTD_SL_WRITE
}

fn ensure_vtd_sl_child(
    mem: &mut impl IommuTableMemory,
    map: &StaticPartitionMap,
    table_hpa: u64,
    index: usize,
    allocated: &mut usize,
) -> Result<u64, IommuError> {
    let existing = mem.read_u64(table_hpa, index * 8)?;
    if existing != 0 {
        return Ok(existing & PHYS_ADDR_MASK_52);
    }
    let child = alloc_private_frame(mem, map)?;
    *allocated += 1;
    mem.write_u64(table_hpa, index * 8, encode_vtd_sl_intermediate(child))?;
    Ok(child)
}

/// Constructs static boot-time Intel VT-d Root, Context, and Second-Level tables
/// mapping **only** `map.swiotlb` (`R/W`, identity IOVA == HPA) for every PCI BDF.
pub fn build_vtd_static_tables(
    mem: &mut impl IommuTableMemory,
    map: &StaticPartitionMap,
    dmar: &DmarSummary,
    config: VtdBuildConfig,
) -> Result<VtdStaticTables, IommuError> {
    validate_dmar_against_map(dmar, map)?;
    if config.domain_id == 0 {
        return Err(IommuError::InvalidDomainId { domain_id: 0 });
    }
    let swiotlb = map.swiotlb;
    let swiotlb_end = swiotlb.end().ok_or(IommuError::SwiotlbInvalid)?;
    if swiotlb_end > config.levels.max_iova_end() {
        return Err(IommuError::UnsupportedAddressWidth {
            width_bits: match config.levels {
                VtdPageTableLevels::Level4 => 48,
                VtdPageTableLevels::Level5 => 57,
            },
        });
    }

    let mut allocated = 0usize;
    let root_table_hpa = alloc_private_frame(mem, map)?;
    allocated += 1;
    let context_table_hpa = alloc_private_frame(mem, map)?;
    allocated += 1;
    let sl_root_hpa = alloc_private_frame(mem, map)?;
    allocated += 1;

    // Populate Second-Level tables with 2 MiB identity leaves covering ONLY `map.swiotlb`.
    let mut addr = swiotlb.base;
    while addr < swiotlb_end {
        let mut table = sl_root_hpa;
        if config.levels == VtdPageTableLevels::Level5 {
            let pml5_idx = ((addr >> 48) & INDEX_MASK) as usize;
            table = ensure_vtd_sl_child(mem, map, table, pml5_idx, &mut allocated)?;
        }
        let pml4_idx = ((addr >> 39) & INDEX_MASK) as usize;
        table = ensure_vtd_sl_child(mem, map, table, pml4_idx, &mut allocated)?;
        let pdpt_idx = ((addr >> 30) & INDEX_MASK) as usize;
        table = ensure_vtd_sl_child(mem, map, table, pdpt_idx, &mut allocated)?;
        let pd_idx = ((addr >> 21) & INDEX_MASK) as usize;
        mem.write_u64(table, pd_idx * 8, encode_vtd_sl_leaf_2m(addr))?;
        addr += LARGE_PAGE_SIZE_U64;
    }

    // All 256 Context Entries: P=1, FPD=0, T=00 (multi-level SL), AW, DID.
    let ctx_lo = (sl_root_hpa & PHYS_ADDR_MASK_52) | VTD_ENTRY_PRESENT;
    let ctx_hi = config.levels.context_aw() | (u64::from(config.domain_id) << 8);
    for devfn in 0..VTD_CONTEXT_ENTRIES {
        mem.write_u64(context_table_hpa, devfn * 16, ctx_lo)?;
        mem.write_u64(context_table_hpa, devfn * 16 + 8, ctx_hi)?;
    }

    // All 256 Root Entries point to the immutable shared Context Table.
    let root_lo = (context_table_hpa & PHYS_ADDR_MASK_52) | VTD_ENTRY_PRESENT;
    for bus in 0..VTD_ROOT_ENTRIES {
        mem.write_u64(root_table_hpa, bus * 16, root_lo)?;
        mem.write_u64(root_table_hpa, bus * 16 + 8, 0)?;
    }

    Ok(VtdStaticTables {
        root_table_hpa,
        context_table_hpa,
        sl_root_hpa,
        levels: config.levels,
        domain_id: config.domain_id,
        swiotlb,
        allocated_frames: allocated,
    })
}

/// Walks an Intel VT-d Second-Level table subtree iteratively and verifies every
/// intermediate frame resides in private HV/PT memory and every present leaf maps
/// strictly within `map.swiotlb` (identity-mapped, disjoint from private regions).
fn verify_vtd_sl_tree(
    mem: &impl IommuTableMemory,
    sl_root_hpa: u64,
    levels: VtdPageTableLevels,
    map: &StaticPartitionMap,
    seen_frames: &mut SeenRoots<256>,
) -> Result<(usize, usize, u64, bool), IommuError> {
    validate_table_frame_for_verify(sl_root_hpa, map, "vtd_sl_root")?;
    let mut table_frames = 0usize;
    let mut leaves = 0usize;
    let mut mapped_bytes = 0u64;
    let mut uses_1g_leaf = false;

    if seen_frames.insert(sl_root_hpa)? {
        table_frames += 1;
    }

    // Iterative DFS stack: (table_hpa, level, iova_base, next_index).
    let mut stack = [(0u64, 0u8, 0u64, 0usize); 5];
    let mut sp = 1usize;
    stack[0] = (sl_root_hpa, levels.count(), 0u64, 0usize);

    while sp > 0 {
        let top = &mut stack[sp - 1];
        if top.3 >= IOMMU_PT_ENTRIES {
            sp -= 1;
            continue;
        }
        let table_hpa = top.0;
        let level = top.1;
        let base_iova = top.2;
        let idx = top.3;
        top.3 += 1;

        let entry = mem.read_u64(table_hpa, idx * 8)?;
        if entry == 0 {
            continue;
        }
        let shift = 12u32 + (u32::from(level) - 1) * 9;
        let span = 1u64 << shift;
        let iova = base_iova | ((idx as u64) << shift);

        // Must have R or W set, and never X.
        if (entry & (VTD_SL_READ | VTD_SL_WRITE)) == 0 || (entry & VTD_SL_EXEC) != 0 {
            return Err(ConfinementViolation::InvalidPageTableEntry { level, iova, entry }.into());
        }

        let is_leaf = level == 1 || ((level == 2 || level == 3) && (entry & VTD_SL_SUPERPAGE) != 0);
        if is_leaf {
            let allowed = PHYS_ADDR_MASK_52
                | VTD_SL_READ
                | VTD_SL_WRITE
                | if level == 2 || level == 3 {
                    VTD_SL_SUPERPAGE
                } else {
                    0
                };
            if (entry & !allowed) != 0 {
                return Err(
                    ConfinementViolation::InvalidPageTableEntry { level, iova, entry }.into(),
                );
            }
            if level == 3 {
                uses_1g_leaf = true;
            }
            let hpa = entry & PHYS_ADDR_MASK_52;
            check_leaf_confinement(map, iova, hpa, span)?;
            leaves += 1;
            mapped_bytes =
                mapped_bytes
                    .checked_add(span)
                    .ok_or(ConfinementViolation::InvalidLeafTarget {
                        iova,
                        hpa,
                        len: span,
                    })?;
        } else {
            let allowed = PHYS_ADDR_MASK_52 | VTD_SL_READ | VTD_SL_WRITE;
            if (entry & !allowed) != 0 {
                return Err(
                    ConfinementViolation::InvalidPageTableEntry { level, iova, entry }.into(),
                );
            }
            let next_hpa = entry & PHYS_ADDR_MASK_52;
            validate_table_frame_for_verify(next_hpa, map, "vtd_sl_table")?;
            if seen_frames.insert(next_hpa)? {
                table_frames += 1;
            }
            stack[sp] = (next_hpa, level - 1, iova, 0usize);
            sp += 1;
        }
    }

    Ok((table_frames, leaves, mapped_bytes, uses_1g_leaf))
}

/// Independently walks the entire VT-d Root -> Context -> Second-Level structure
/// and verifies:
/// - `tables.swiotlb == map.swiotlb`.
/// - Every table frame lies inside private HV/PT memory (never `map.swiotlb`).
/// - All 256 buses x 256 devfns use multi-level SL translation (`T = 00`, `FPD = 0`).
/// - Every present leaf maps strictly within `map.swiotlb`, disjoint from private
///   regions, covering `map.swiotlb` exactly.
pub fn verify_vtd_confines_dma_to_swiotlb(
    mem: &impl IommuTableMemory,
    tables: &VtdStaticTables,
    map: &StaticPartitionMap,
) -> Result<ConfinementReport, IommuError> {
    verify_swiotlb_disjoint(map)?;
    if tables.swiotlb != map.swiotlb {
        return Err(IommuError::SwiotlbMismatch {
            tables: tables.swiotlb,
            expected: map.swiotlb,
        });
    }
    validate_table_frame_for_verify(tables.root_table_hpa, map, "vtd_root_table")?;

    let mut seen_frames = SeenRoots::<256>::new();
    let mut seen_ctx = SeenRoots::<256>::new();
    let mut seen_sl = SeenRoots::<64>::new();
    let mut verified_table_frames = 1usize; // root table
    let _ = seen_frames.insert(tables.root_table_hpa)?;
    let mut verified_devices = 0usize;
    let mut total_leaves = 0usize;
    let mut uses_1g_leaf = false;
    let expected_aw = tables.levels.context_aw() as u8;
    let mut first_sl_mapped = None;

    for bus in 0..VTD_ROOT_ENTRIES {
        let lo = mem.read_u64(tables.root_table_hpa, bus * 16)?;
        let hi = mem.read_u64(tables.root_table_hpa, bus * 16 + 8)?;
        if (lo & VTD_ENTRY_PRESENT) == 0 || (lo & 0xFFE) != 0 || (lo >> 52) != 0 || hi != 0 {
            return Err(ConfinementViolation::InvalidRootEntry {
                bus: bus as u8,
                entry_lo: lo,
                entry_hi: hi,
            }
            .into());
        }
        let ctx_hpa = lo & PHYS_ADDR_MASK_52;
        validate_table_frame_for_verify(ctx_hpa, map, "vtd_context_table")?;
        if seen_ctx.insert(ctx_hpa)? {
            if seen_frames.insert(ctx_hpa)? {
                verified_table_frames += 1;
            }
            for devfn in 0..VTD_CONTEXT_ENTRIES {
                let clo = mem.read_u64(ctx_hpa, devfn * 16)?;
                let chi = mem.read_u64(ctx_hpa, devfn * 16 + 8)?;
                if (clo & VTD_ENTRY_PRESENT) == 0
                    || (clo & VTD_CTX_FPD) != 0
                    || (clo & 0xFF0) != 0
                    || (clo >> 52) != 0
                {
                    return Err(ConfinementViolation::InvalidContextEntry {
                        bus: bus as u8,
                        devfn: devfn as u8,
                        entry_lo: clo,
                        entry_hi: chi,
                    }
                    .into());
                }
                let tt = ((clo & VTD_CTX_TT_MASK) >> 2) as u8;
                if tt != 0 {
                    return Err(ConfinementViolation::InvalidContextTranslationType {
                        bus: bus as u8,
                        devfn: devfn as u8,
                        tt,
                    }
                    .into());
                }
                let aw = (chi & 0b111) as u8;
                if aw != expected_aw {
                    return Err(ConfinementViolation::InvalidContextAddressWidth {
                        bus: bus as u8,
                        devfn: devfn as u8,
                        aw,
                    }
                    .into());
                }
                let did = (chi >> 8) & 0xFFFF;
                if (chi & 0xF8) != 0 || (chi >> 24) != 0 || did != u64::from(tables.domain_id) {
                    return Err(ConfinementViolation::InvalidContextEntry {
                        bus: bus as u8,
                        devfn: devfn as u8,
                        entry_lo: clo,
                        entry_hi: chi,
                    }
                    .into());
                }
                let sl_root = clo & PHYS_ADDR_MASK_52;
                if seen_sl.insert(sl_root)? {
                    let (frames, leaves, mapped, sl_1g) =
                        verify_vtd_sl_tree(mem, sl_root, tables.levels, map, &mut seen_frames)?;
                    if mapped != map.swiotlb.len {
                        return Err(ConfinementViolation::SwiotlbCoverageMismatch {
                            mapped_bytes: mapped,
                            expected_bytes: map.swiotlb.len,
                        }
                        .into());
                    }
                    verified_table_frames += frames;
                    total_leaves += leaves;
                    uses_1g_leaf |= sl_1g;
                    first_sl_mapped = Some(mapped);
                }
                verified_devices += 1;
            }
        } else {
            verified_devices += VTD_CONTEXT_ENTRIES;
        }
    }

    let mapped_bytes = first_sl_mapped.unwrap_or(0);
    if mapped_bytes != map.swiotlb.len {
        return Err(ConfinementViolation::SwiotlbCoverageMismatch {
            mapped_bytes,
            expected_bytes: map.swiotlb.len,
        }
        .into());
    }

    Ok(ConfinementReport {
        verified_devices,
        verified_table_frames,
        verified_leaves: total_leaves,
        mapped_bytes,
        uses_1g_leaf,
    })
}

fn poll_u32_mask(
    bus: &impl IommuMmioBus,
    base: u64,
    reg_offset: u64,
    mask: u32,
    expect_set: bool,
    max_polls: u32,
) -> Result<u32, IommuError> {
    let addr = base
        .checked_add(reg_offset)
        .ok_or(IommuError::MmioReadFailed { addr: base })?;
    let mut last = 0u32;
    for _ in 0..max_polls.max(1) {
        last = bus
            .read_u32(addr)
            .ok_or(IommuError::MmioReadFailed { addr })?;
        let is_set = (last & mask) != 0;
        if is_set == expect_set {
            return Ok(last);
        }
        core::hint::spin_loop();
    }
    Err(IommuError::MmioTimeout {
        reg_offset,
        expected_mask: u64::from(mask),
        last_val: u64::from(last),
    })
}

fn poll_u64_mask(
    bus: &impl IommuMmioBus,
    base: u64,
    reg_offset: u64,
    mask: u64,
    expect_set: bool,
    max_polls: u32,
) -> Result<u64, IommuError> {
    let addr = base
        .checked_add(reg_offset)
        .ok_or(IommuError::MmioReadFailed { addr: base })?;
    let mut last = 0u64;
    for _ in 0..max_polls.max(1) {
        last = bus
            .read_u64(addr)
            .ok_or(IommuError::MmioReadFailed { addr })?;
        let is_set = (last & mask) != 0;
        if is_set == expect_set {
            return Ok(last);
        }
        core::hint::spin_loop();
    }
    Err(IommuError::MmioTimeout {
        reg_offset,
        expected_mask: mask,
        last_val: last,
    })
}

/// Verifies `tables`, validates `CAP`/`ECAP` (`SAGAW`, `ND`, `IRO`), programs
/// `RTADDR_REG`, latches `GCMD.SRTP`, issues global context-cache & IOTLB
/// invalidations, enables `GCMD.TE`, verifies `GSTS.TES`, and locks immutable.
pub fn program_and_lock_vtd(
    mem: &impl IommuTableMemory,
    bus: &mut impl IommuMmioBus,
    drhd: &DmarDrhd,
    tables: &VtdStaticTables,
    map: &StaticPartitionMap,
    max_polls: u32,
) -> Result<LockedIommu, IommuError> {
    let report = verify_vtd_confines_dma_to_swiotlb(mem, tables, map)?;
    let base = drhd.register_base_address;
    check_mmio_window_disjoint(map, base, DRHD_REGISTER_SIZE)?;

    let cap = bus
        .read_u64(base + VTD_REG_CAP)
        .ok_or(IommuError::MmioReadFailed {
            addr: base + VTD_REG_CAP,
        })?;
    let ecap = bus
        .read_u64(base + VTD_REG_ECAP)
        .ok_or(IommuError::MmioReadFailed {
            addr: base + VTD_REG_ECAP,
        })?;
    if cap == 0 || cap == u64::MAX || ecap == u64::MAX {
        return Err(IommuError::InvalidVtdCapabilities { cap, ecap });
    }
    if (cap & VTD_CAP_SLLPS_2M) == 0 {
        return Err(IommuError::UnsupportedSuperpage {
            page_size_bits: 21,
            cap,
        });
    }
    if report.uses_1g_leaf && (cap & VTD_CAP_SLLPS_1G) == 0 {
        return Err(IommuError::UnsupportedSuperpage {
            page_size_bits: 30,
            cap,
        });
    }
    // Check CAP.MGAW (bits 21:16 + 1) covers map.swiotlb when advertised non-zero.
    let mgaw_raw = ((cap >> 16) & 0x3F) as u8;
    if mgaw_raw != 0 {
        let mgaw_bits = mgaw_raw.saturating_add(1);
        let swiotlb_end = map.swiotlb.end().ok_or(IommuError::SwiotlbInvalid)?;
        if mgaw_bits < 64 && swiotlb_end > (1u64 << mgaw_bits) {
            return Err(IommuError::UnsupportedAddressWidth {
                width_bits: mgaw_bits,
            });
        }
    }
    let sagaw = ((cap >> 8) & 0x1F) as u8;
    if (u64::from(sagaw) & tables.levels.sagaw_bit()) == 0 {
        return Err(IommuError::UnsupportedSagaw {
            required_levels: tables.levels.count(),
            sagaw,
        });
    }
    let max_domains = vtd_max_domains_from_cap(cap);
    if tables.domain_id == 0 || u32::from(tables.domain_id) >= max_domains {
        return Err(IommuError::InvalidDomainId {
            domain_id: tables.domain_id,
        });
    }
    let iro_bytes = ((ecap >> 8) & 0x3FF) * 16;
    let iotlb_reg_offset = iro_bytes
        .checked_add(8)
        .ok_or(IommuError::InvalidVtdCapabilities { cap, ecap })?;
    if iotlb_reg_offset + 8 > DRHD_REGISTER_SIZE {
        return Err(IommuError::InvalidVtdCapabilities { cap, ecap });
    }

    // Read GSTS and ensure TE and QIE are disabled before updating RTADDR_REG.TTM
    // or issuing register-based CCMD/IOTLB invalidations (VT-d §11.4.4/§11.4.6/§11.4.8).
    // Note: disabling firmware-enabled TE briefly drops pre-boot protection unless
    // PCI Bus Master Enable is kept cleared until all units lock (boot follow-up).
    let mut gsts = bus
        .read_u32(base + VTD_REG_GSTS)
        .ok_or(IommuError::MmioReadFailed {
            addr: base + VTD_REG_GSTS,
        })?;
    if (gsts & VTD_GSTS_TES) != 0 {
        let cmd = (gsts & VTD_GSTS_PERSISTENT_MASK) & !VTD_GCMD_TE;
        bus.write_u32(base + VTD_REG_GCMD, cmd)
            .map_err(|status| IommuError::MmioWriteFailed {
                addr: base + VTD_REG_GCMD,
                status,
            })?;
        gsts = poll_u32_mask(bus, base, VTD_REG_GSTS, VTD_GSTS_TES, false, max_polls)?;
    }
    if (gsts & VTD_GSTS_QIES) != 0 {
        let cmd = (gsts & VTD_GSTS_PERSISTENT_MASK) & !VTD_GCMD_QIE;
        bus.write_u32(base + VTD_REG_GCMD, cmd)
            .map_err(|status| IommuError::MmioWriteFailed {
                addr: base + VTD_REG_GCMD,
                status,
            })?;
        gsts = poll_u32_mask(bus, base, VTD_REG_GSTS, VTD_GSTS_QIES, false, max_polls)?;
    }

    // Program Root Table Pointer (TTM = 0b00 legacy Root/Context mode) and verify readback.
    let rtaddr = tables.root_table_hpa & !VTD_RTADDR_TTM_MASK;
    bus.write_u64(base + VTD_REG_RTADDR, rtaddr)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + VTD_REG_RTADDR,
            status,
        })?;
    let rtaddr_rb = bus
        .read_u64(base + VTD_REG_RTADDR)
        .ok_or(IommuError::MmioReadFailed {
            addr: base + VTD_REG_RTADDR,
        })?;
    if rtaddr_rb != rtaddr {
        return Err(IommuError::InvalidVtdInvalidation {
            reg_offset: VTD_REG_RTADDR,
            value: rtaddr_rb,
        });
    }

    // Latch Root Table Pointer with SRTP and wait for RTPS.
    let srtp_cmd = (gsts & VTD_GSTS_PERSISTENT_MASK) | VTD_GCMD_SRTP;
    bus.write_u32(base + VTD_REG_GCMD, srtp_cmd)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + VTD_REG_GCMD,
            status,
        })?;
    let mut gsts = poll_u32_mask(bus, base, VTD_REG_GSTS, VTD_GSTS_RTPS, true, max_polls)?;

    // Flush internal write buffers when CAP.RWBF == 1 (VT-d §11.4.4).
    if (cap & VTD_CAP_RWBF) != 0 {
        let wbf_cmd = (gsts & VTD_GSTS_PERSISTENT_MASK) | VTD_GCMD_WBF;
        bus.write_u32(base + VTD_REG_GCMD, wbf_cmd)
            .map_err(|status| IommuError::MmioWriteFailed {
                addr: base + VTD_REG_GCMD,
                status,
            })?;
        gsts = poll_u32_mask(bus, base, VTD_REG_GSTS, VTD_GSTS_WBFS, false, max_polls)?;
    }

    // Global context-cache invalidation + verify non-zero CAIG.
    bus.write_u64(base + VTD_REG_CCMD, VTD_CCMD_ICC | VTD_CCMD_CIRG_GLOBAL)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + VTD_REG_CCMD,
            status,
        })?;
    let ccmd_done = poll_u64_mask(bus, base, VTD_REG_CCMD, VTD_CCMD_ICC, false, max_polls)?;
    if (ccmd_done & VTD_CCMD_CAIG_MASK) == 0 {
        return Err(IommuError::InvalidVtdInvalidation {
            reg_offset: VTD_REG_CCMD,
            value: ccmd_done,
        });
    }

    // Global IOTLB invalidation (DR/DW gated on CAP.DRD/DWD) + verify non-zero IAIG.
    let mut iotlb_cmd = VTD_IOTLB_IVT | VTD_IOTLB_IIRG_GLOBAL;
    if (cap & VTD_CAP_DRD) != 0 {
        iotlb_cmd |= VTD_IOTLB_DR;
    }
    if (cap & VTD_CAP_DWD) != 0 {
        iotlb_cmd |= VTD_IOTLB_DW;
    }
    bus.write_u64(base + iotlb_reg_offset, iotlb_cmd)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + iotlb_reg_offset,
            status,
        })?;
    let iotlb_done = poll_u64_mask(bus, base, iotlb_reg_offset, VTD_IOTLB_IVT, false, max_polls)?;
    if (iotlb_done & VTD_IOTLB_IAIG_MASK) == 0 {
        return Err(IommuError::InvalidVtdInvalidation {
            reg_offset: iotlb_reg_offset,
            value: iotlb_done,
        });
    }

    // Enable DMA translation and confirm GSTS.TES.
    let te_cmd = (gsts & VTD_GSTS_PERSISTENT_MASK) | VTD_GCMD_TE;
    bus.write_u32(base + VTD_REG_GCMD, te_cmd)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + VTD_REG_GCMD,
            status,
        })?;
    let _ = poll_u32_mask(bus, base, VTD_REG_GSTS, VTD_GSTS_TES, true, max_polls)?;

    // Check FSTS for logged faults after enabling translation (unit stays enabled on error).
    let fsts = bus
        .read_u32(base + VTD_REG_FSTS)
        .ok_or(IommuError::MmioReadFailed {
            addr: base + VTD_REG_FSTS,
        })?;
    if (fsts & VTD_FSTS_ERROR_MASK) != 0 {
        return Err(IommuError::VtdFaultStatus { fsts });
    }

    // Re-verify static tables AFTER translation is enabled to detect pre-enable TOCTOU tampering.
    let post_report = verify_vtd_confines_dma_to_swiotlb(mem, tables, map)?;

    Ok(LockedIommu {
        backend: IommuBackend::IntelVtd,
        mmio_base: base,
        root_table_hpa: tables.root_table_hpa,
        io_pt_root_hpa: tables.sl_root_hpa,
        swiotlb: map.swiotlb,
        domain_id: tables.domain_id,
        report: post_report,
        locked: true,
    })
}

/// Programs, verifies, and locks **every** `DRHD` unit in `dmar`, failing closed
/// unless `buses.len() == dmar.drhds().len()` and every unit succeeds.
pub fn program_and_lock_all_vtd<B: IommuMmioBus>(
    mem: &impl IommuTableMemory,
    buses: &mut [B],
    dmar: &DmarSummary,
    tables: &VtdStaticTables,
    map: &StaticPartitionMap,
    max_polls: u32,
) -> Result<LockedIommuSet, IommuError> {
    let drhds = dmar.drhds();
    if drhds.is_empty() {
        return Err(IommuError::MissingIommuUnits);
    }
    if buses.len() != drhds.len() || drhds.len() > MAX_LOCKED_IOMMU_UNITS {
        return Err(IommuError::UnitCountMismatch {
            expected: drhds.len(),
            actual: buses.len(),
        });
    }
    let mut set = LockedIommuSet::empty();
    for (drhd, bus) in drhds.iter().zip(buses.iter_mut()) {
        let locked = program_and_lock_vtd(mem, bus, drhd, tables, map, max_polls)?;
        set.push(locked)?;
    }
    Ok(set)
}

// ---------------------------------------------------------------------------
// AMD-Vi static DMA confinement
// ---------------------------------------------------------------------------

/// Configuration for building immutable AMD-Vi DMA confinement tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdViBuildConfig {
    /// Number of contiguous 4 KiB Device Table pages (`512` covers all 65,536 BDFs).
    pub devtab_pages: usize,
    /// Non-zero DomainID programmed into every Device Table Entry.
    pub domain_id: u16,
}

impl Default for AmdViBuildConfig {
    fn default() -> Self {
        Self {
            devtab_pages: AMDVI_FULL_DEVTAB_PAGES,
            domain_id: AMDVI_DEFAULT_DOMAIN_ID,
        }
    }
}

/// Descriptor of constructed static AMD-Vi tables and command/event rings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdViStaticTables {
    /// Base HPA of the contiguous 4 KiB-aligned Device Table.
    pub devtab_base_hpa: u64,
    /// Number of 4 KiB pages in the Device Table (`1..=512`, default `512`).
    pub devtab_pages: usize,
    /// 4 KiB-aligned HPA of the shared 4-level v1 I/O Page Table root.
    pub io_pt_root_hpa: u64,
    /// 4 KiB-aligned HPA of the 256-entry Command Buffer ring.
    pub cmdbuf_hpa: u64,
    /// 4 KiB-aligned HPA of the 256-entry Event Log ring.
    pub evtlog_hpa: u64,
    /// DomainID written into every DTE.
    pub domain_id: u16,
    /// Confined `L0_SWIOTLB` range mapped `R/W` (identity IOVA == HPA).
    pub swiotlb: HpaRange,
    /// Total private 4 KiB frames allocated.
    pub allocated_frames: usize,
}

/// Encodes an AMD-Vi v1 I/O intermediate PTE (`PR | NextLevel | IR | IW`).
#[must_use]
pub const fn encode_amdvi_pt_intermediate(next_table_hpa: u64, next_level: u8) -> u64 {
    (next_table_hpa & PHYS_ADDR_MASK_52)
        | AMDVI_PTE_PR
        | ((next_level as u64) << AMDVI_PTE_NEXT_LEVEL_SHIFT)
        | AMDVI_PTE_IR
        | AMDVI_PTE_IW
}

/// Encodes an AMD-Vi v1 2 MiB leaf PTE (`PR | NextLevel=7 | bits 19:12 = 0xFF | IR | IW`).
#[must_use]
pub const fn encode_amdvi_pt_leaf_2m(hpa: u64) -> u64 {
    (hpa & PHYS_ADDR_MASK_52 & !LARGE_PAGE_MASK_U64)
        | 0x000F_F000
        | AMDVI_PTE_PR
        | (AMDVI_PTE_NEXT_LEVEL_HUGE << AMDVI_PTE_NEXT_LEVEL_SHIFT)
        | AMDVI_PTE_IR
        | AMDVI_PTE_IW
}

/// Encodes an AMD-Vi 128-bit `INVALIDATE_DEVTAB_ENTRY` command (`0x02`).
#[must_use]
pub const fn encode_amdvi_cmd_invalidate_devtab_entry(device_id: u16) -> (u64, u64) {
    let w0 = (device_id as u64) | ((AMDVI_CMD_INVALIDATE_DEVTAB_ENTRY as u64) << 60);
    (w0, 0)
}

/// Encodes an AMD-Vi 128-bit `INVALIDATE_IOMMU_ALL` command (`0x08`).
#[must_use]
pub const fn encode_amdvi_cmd_invalidate_iommu_all() -> (u64, u64) {
    let w0 = (AMDVI_CMD_INVALIDATE_IOMMU_ALL as u64) << 60;
    (w0, 0)
}

/// Encodes an AMD-Vi 128-bit `COMPLETION_WAIT` command (`0x01`).
#[must_use]
pub const fn encode_amdvi_cmd_completion_wait(set_com_wait_int: bool) -> (u64, u64) {
    let flags = if set_com_wait_int {
        AMDVI_CMD_CW_INT as u64
    } else {
        0
    };
    let w0 = flags | ((AMDVI_CMD_COMPLETION_WAIT as u64) << 60);
    (w0, 0)
}

fn ensure_amdvi_pt_child(
    mem: &mut impl IommuTableMemory,
    map: &StaticPartitionMap,
    table_hpa: u64,
    index: usize,
    child_level: u8,
    allocated: &mut usize,
) -> Result<u64, IommuError> {
    let existing = mem.read_u64(table_hpa, index * 8)?;
    if existing != 0 {
        return Ok(existing & PHYS_ADDR_MASK_52);
    }
    let child = alloc_private_frame(mem, map)?;
    *allocated += 1;
    mem.write_u64(
        table_hpa,
        index * 8,
        encode_amdvi_pt_intermediate(child, child_level),
    )?;
    Ok(child)
}

/// Constructs static boot-time AMD-Vi Device Table, 4-level v1 I/O Page Table
/// mapping **only** `map.swiotlb` (`R/W`, identity IOVA == HPA), Command Buffer,
/// and Event Log rings in private HV/PT memory.
pub fn build_amdvi_static_tables(
    mem: &mut impl IommuTableMemory,
    map: &StaticPartitionMap,
    ivrs: &IvrsSummary,
    config: AmdViBuildConfig,
) -> Result<AmdViStaticTables, IommuError> {
    validate_ivrs_against_map(ivrs, map)?;
    if config.devtab_pages == 0 || config.devtab_pages > AMDVI_FULL_DEVTAB_PAGES {
        return Err(IommuError::InvalidDeviceTableConfig {
            pages: config.devtab_pages,
        });
    }
    if config.domain_id == 0 {
        return Err(IommuError::InvalidDomainId { domain_id: 0 });
    }
    let swiotlb = map.swiotlb;
    let swiotlb_end = swiotlb.end().ok_or(IommuError::SwiotlbInvalid)?;
    if swiotlb_end > (1u64 << 48) {
        return Err(IommuError::UnsupportedAddressWidth { width_bits: 48 });
    }

    let mut allocated = 0usize;
    let devtab_base_hpa = alloc_private_contiguous_frames(mem, map, config.devtab_pages)?;
    allocated += config.devtab_pages;
    let io_pt_root_hpa = alloc_private_frame(mem, map)?;
    allocated += 1;
    let cmdbuf_hpa = alloc_private_frame(mem, map)?;
    allocated += 1;
    let evtlog_hpa = alloc_private_frame(mem, map)?;
    allocated += 1;

    // Build 4-level v1 I/O Page Table mapping ONLY `map.swiotlb` with 2 MiB leaves.
    let mut addr = swiotlb.base;
    while addr < swiotlb_end {
        let l4_idx = ((addr >> 39) & INDEX_MASK) as usize;
        let l3 = ensure_amdvi_pt_child(mem, map, io_pt_root_hpa, l4_idx, 3, &mut allocated)?;
        let l3_idx = ((addr >> 30) & INDEX_MASK) as usize;
        let l2 = ensure_amdvi_pt_child(mem, map, l3, l3_idx, 2, &mut allocated)?;
        let l2_idx = ((addr >> 21) & INDEX_MASK) as usize;
        mem.write_u64(l2, l2_idx * 8, encode_amdvi_pt_leaf_2m(addr))?;
        addr += LARGE_PAGE_SIZE_U64;
    }

    // Populate every DTE: V=1, TV=1, Mode=4, IR=1, IW=1, DomainID, SysMgt=0, IntCtl=0.
    let dte_w0 = (io_pt_root_hpa & PHYS_ADDR_MASK_52)
        | AMDVI_DTE_V
        | AMDVI_DTE_TV
        | (AMDVI_DTE_MODE_4LEVEL << AMDVI_DTE_MODE_SHIFT)
        | AMDVI_DTE_IR
        | AMDVI_DTE_IW;
    let dte_w1 = u64::from(config.domain_id);

    for page in 0..config.devtab_pages {
        let frame = devtab_base_hpa + (page as u64) * PAGE_SIZE_U64;
        for slot in 0..AMDVI_DTES_PER_PAGE {
            let off = slot * AMDVI_DTE_BYTES;
            mem.write_u64(frame, off, dte_w0)?;
            mem.write_u64(frame, off + 8, dte_w1)?;
            mem.write_u64(frame, off + 16, 0)?;
            mem.write_u64(frame, off + 24, 0)?;
        }
    }

    Ok(AmdViStaticTables {
        devtab_base_hpa,
        devtab_pages: config.devtab_pages,
        io_pt_root_hpa,
        cmdbuf_hpa,
        evtlog_hpa,
        domain_id: config.domain_id,
        swiotlb,
        allocated_frames: allocated,
    })
}

fn verify_amdvi_v1_pt(
    mem: &impl IommuTableMemory,
    root_hpa: u64,
    map: &StaticPartitionMap,
    seen_frames: &mut SeenRoots<256>,
) -> Result<(usize, usize, u64, bool), IommuError> {
    validate_table_frame_for_verify(root_hpa, map, "amdvi_pt_root")?;
    let mut table_frames = 0usize;
    let mut leaves = 0usize;
    let mut mapped_bytes = 0u64;
    let mut uses_1g_leaf = false;
    if seen_frames.insert(root_hpa)? {
        table_frames += 1;
    }

    // Iterative DFS stack: (table_hpa, level, iova_base, next_index).
    let mut stack = [(0u64, 0u8, 0u64, 0usize); 4];
    let mut sp = 1usize;
    stack[0] = (root_hpa, 4u8, 0u64, 0usize);

    while sp > 0 {
        let top = &mut stack[sp - 1];
        if top.3 >= IOMMU_PT_ENTRIES {
            sp -= 1;
            continue;
        }
        let table_hpa = top.0;
        let level = top.1;
        let base_iova = top.2;
        let idx = top.3;
        top.3 += 1;

        let entry = mem.read_u64(table_hpa, idx * 8)?;
        if entry == 0 {
            continue;
        }
        let shift = 12u32 + (u32::from(level) - 1) * 9;
        let iova = base_iova | ((idx as u64) << shift);
        let allowed = PHYS_ADDR_MASK_52
            | AMDVI_PTE_PR
            | AMDVI_PTE_NEXT_LEVEL_MASK
            | AMDVI_PTE_IR
            | AMDVI_PTE_IW;
        if (entry & !allowed) != 0
            || (entry & AMDVI_PTE_PR) == 0
            || (entry & (AMDVI_PTE_IR | AMDVI_PTE_IW)) == 0
        {
            return Err(ConfinementViolation::InvalidPageTableEntry { level, iova, entry }.into());
        }
        let next_level = (entry & AMDVI_PTE_NEXT_LEVEL_MASK) >> AMDVI_PTE_NEXT_LEVEL_SHIFT;

        if next_level == 0 && (1..=3).contains(&level) {
            // AMD-Vi Rev 3.09 §2.2.3.1: NextLevel = 0 encodes a leaf at this level
            // (4 KiB at L1, 2 MiB at L2, 1 GiB at L3).
            let (span, mask) = match level {
                1 => (PAGE_SIZE_U64, PAGE_MASK_U64),
                2 => (LARGE_PAGE_SIZE_U64, LARGE_PAGE_MASK_U64),
                _ => {
                    uses_1g_leaf = true;
                    (GIGA_PAGE_SIZE_U64, GIGA_PAGE_MASK_U64)
                }
            };
            let hpa = entry & PHYS_ADDR_MASK_52;
            if (hpa & mask) != 0 {
                return Err(
                    ConfinementViolation::InvalidPageTableEntry { level, iova, entry }.into(),
                );
            }
            check_leaf_confinement(map, iova, hpa, span)?;
            leaves += 1;
            mapped_bytes =
                mapped_bytes
                    .checked_add(span)
                    .ok_or(ConfinementViolation::InvalidLeafTarget {
                        iova,
                        hpa,
                        len: span,
                    })?;
        } else if next_level == AMDVI_PTE_NEXT_LEVEL_HUGE {
            // AMD-Vi Rev 3.09 §2.2.3.1 Table 14/15: NextLevel = 7 encodes variable
            // power-of-two pages via trailing 1-bits below bit (order - 1).
            let (span, expected_ones, zero_bit) = match level {
                2 => (LARGE_PAGE_SIZE_U64, 0x000F_F000u64, 1u64 << 20),
                3 => {
                    uses_1g_leaf = true;
                    (GIGA_PAGE_SIZE_U64, 0x1FFF_F000u64, 1u64 << 29)
                }
                _ => {
                    return Err(
                        ConfinementViolation::InvalidPageTableEntry { level, iova, entry }.into(),
                    );
                }
            };
            if (entry & expected_ones) != expected_ones || (entry & zero_bit) != 0 {
                return Err(
                    ConfinementViolation::InvalidPageTableEntry { level, iova, entry }.into(),
                );
            }
            let mask = if level == 2 {
                LARGE_PAGE_MASK_U64
            } else {
                GIGA_PAGE_MASK_U64
            };
            let hpa = entry & PHYS_ADDR_MASK_52 & !mask;
            check_leaf_confinement(map, iova, hpa, span)?;
            leaves += 1;
            mapped_bytes =
                mapped_bytes
                    .checked_add(span)
                    .ok_or(ConfinementViolation::InvalidLeafTarget {
                        iova,
                        hpa,
                        len: span,
                    })?;
        } else if level > 1 && next_level == u64::from(level - 1) {
            let next_hpa = entry & PHYS_ADDR_MASK_52;
            validate_table_frame_for_verify(next_hpa, map, "amdvi_pt_table")?;
            if seen_frames.insert(next_hpa)? {
                table_frames += 1;
            }
            stack[sp] = (next_hpa, level - 1, iova, 0usize);
            sp += 1;
        } else {
            return Err(ConfinementViolation::InvalidPageTableEntry { level, iova, entry }.into());
        }
    }

    Ok((table_frames, leaves, mapped_bytes, uses_1g_leaf))
}

/// Independently walks the AMD-Vi Device Table and v1 I/O Page Table(s),
/// verifying `tables.swiotlb == map.swiotlb`, all table/ring frames lie inside
/// private HV/PT memory (never `map.swiotlb`), every DTE matches exact clean
/// translation words (`V=1, TV=1, Mode=4, IR=1, IW=1, DomainID`, `w2=0`, `w3=0`
/// — rejecting ATS/`I`, `EX`, `IoCtl`, `GV`/`PPR`/`HAD`, `SysMgt`, `IntCtl`,
/// `IV`, and pass-through bits), and every present leaf maps strictly within
/// `map.swiotlb`.
pub fn verify_amdvi_confines_dma_to_swiotlb(
    mem: &impl IommuTableMemory,
    tables: &AmdViStaticTables,
    map: &StaticPartitionMap,
) -> Result<ConfinementReport, IommuError> {
    verify_swiotlb_disjoint(map)?;
    if tables.swiotlb != map.swiotlb {
        return Err(IommuError::SwiotlbMismatch {
            tables: tables.swiotlb,
            expected: map.swiotlb,
        });
    }
    if tables.devtab_pages == 0 || tables.devtab_pages > AMDVI_FULL_DEVTAB_PAGES {
        return Err(IommuError::InvalidDeviceTableConfig {
            pages: tables.devtab_pages,
        });
    }
    for page in 0..tables.devtab_pages {
        let frame = tables.devtab_base_hpa + (page as u64) * PAGE_SIZE_U64;
        validate_table_frame_for_verify(frame, map, "amdvi_devtab")?;
    }
    validate_table_frame_for_verify(tables.cmdbuf_hpa, map, "amdvi_cmdbuf")?;
    validate_table_frame_for_verify(tables.evtlog_hpa, map, "amdvi_evtlog")?;

    let mut seen_frames = SeenRoots::<256>::new();
    let mut seen_pts = SeenRoots::<64>::new();
    let mut verified_table_frames = tables.devtab_pages + 2; // devtab + cmdbuf + evtlog
    let mut verified_devices = 0usize;
    let mut total_leaves = 0usize;
    let mut uses_1g_leaf = false;
    let mut first_mapped = None;
    let expected_w1 = u64::from(tables.domain_id);

    for page in 0..tables.devtab_pages {
        let frame = tables.devtab_base_hpa + (page as u64) * PAGE_SIZE_U64;
        for slot in 0..AMDVI_DTES_PER_PAGE {
            let device_id = (page * AMDVI_DTES_PER_PAGE + slot) as u16;
            let off = slot * AMDVI_DTE_BYTES;
            let w0 = mem.read_u64(frame, off)?;
            let w1 = mem.read_u64(frame, off + 8)?;
            let w2 = mem.read_u64(frame, off + 16)?;
            let w3 = mem.read_u64(frame, off + 24)?;

            let pt_root = w0 & PHYS_ADDR_MASK_52;
            let expected_w0 = pt_root
                | AMDVI_DTE_V
                | AMDVI_DTE_TV
                | (AMDVI_DTE_MODE_4LEVEL << AMDVI_DTE_MODE_SHIFT)
                | AMDVI_DTE_IR
                | AMDVI_DTE_IW;
            if w0 != expected_w0 {
                let reason = if (w0 & AMDVI_DTE_V) == 0 {
                    "V=0"
                } else if (w0 & AMDVI_DTE_TV) == 0 {
                    "TV=0"
                } else if ((w0 & AMDVI_DTE_MODE_MASK) >> AMDVI_DTE_MODE_SHIFT)
                    != AMDVI_DTE_MODE_4LEVEL
                {
                    "Mode!=4"
                } else if (w0 & (AMDVI_DTE_IR | AMDVI_DTE_IW)) != (AMDVI_DTE_IR | AMDVI_DTE_IW) {
                    "missing IR/IW"
                } else {
                    "unexpected w0 control/reserved bits"
                };
                return Err(ConfinementViolation::InvalidDte { device_id, reason }.into());
            }
            let sys_mgt = ((w1 & AMDVI_DTE_W1_SYSMGT_MASK) >> 40) as u8;
            let int_ctl = ((w2 & AMDVI_DTE_W2_INTCTL_MASK) >> 60) as u8;
            if sys_mgt != 0 || int_ctl != 0 || (w2 & AMDVI_DTE_W2_IV) != 0 {
                return Err(ConfinementViolation::DteUnexpectedInterruptMode {
                    device_id,
                    int_ctl,
                    sys_mgt,
                }
                .into());
            }
            if w1 != expected_w1 {
                return Err(ConfinementViolation::InvalidDte {
                    device_id,
                    reason: "unexpected w1 DomainID/bypass/reserved bits",
                }
                .into());
            }
            if w2 != 0 {
                return Err(ConfinementViolation::InvalidDte {
                    device_id,
                    reason: "unexpected w2 interrupt/passthrough bits",
                }
                .into());
            }
            if w3 != 0 {
                return Err(ConfinementViolation::InvalidDte {
                    device_id,
                    reason: "nonzero w3",
                }
                .into());
            }
            if seen_pts.insert(pt_root)? {
                let (frames, leaves, mapped, pt_1g) =
                    verify_amdvi_v1_pt(mem, pt_root, map, &mut seen_frames)?;
                if mapped != map.swiotlb.len {
                    return Err(ConfinementViolation::SwiotlbCoverageMismatch {
                        mapped_bytes: mapped,
                        expected_bytes: map.swiotlb.len,
                    }
                    .into());
                }
                verified_table_frames += frames;
                total_leaves += leaves;
                uses_1g_leaf |= pt_1g;
                first_mapped = Some(mapped);
            }
            verified_devices += 1;
        }
    }

    let mapped_bytes = first_mapped.unwrap_or(0);
    if mapped_bytes != map.swiotlb.len {
        return Err(ConfinementViolation::SwiotlbCoverageMismatch {
            mapped_bytes,
            expected_bytes: map.swiotlb.len,
        }
        .into());
    }

    Ok(ConfinementReport {
        verified_devices,
        verified_table_frames,
        verified_leaves: total_leaves,
        mapped_bytes,
        uses_1g_leaf,
    })
}

fn amdvi_check_health(bus: &impl IommuMmioBus, base: u64) -> Result<(), IommuError> {
    let status = bus
        .read_u64(base + AMDVI_REG_STATUS)
        .ok_or(IommuError::MmioReadFailed {
            addr: base + AMDVI_REG_STATUS,
        })?;
    if (status & (AMDVI_STATUS_EVENT_OVERFLOW | AMDVI_STATUS_EVENT_LOG_INT)) != 0
        || (status & AMDVI_STATUS_CMD_BUF_RUN) == 0
    {
        return Err(IommuError::AmdViStatusError { value: status });
    }
    let evt_head =
        bus.read_u64(base + AMDVI_REG_EVTLOG_HEAD)
            .ok_or(IommuError::MmioReadFailed {
                addr: base + AMDVI_REG_EVTLOG_HEAD,
            })?;
    let evt_tail =
        bus.read_u64(base + AMDVI_REG_EVTLOG_TAIL)
            .ok_or(IommuError::MmioReadFailed {
                addr: base + AMDVI_REG_EVTLOG_TAIL,
            })?;
    if evt_head != evt_tail {
        return Err(IommuError::AmdViStatusError { value: evt_tail });
    }
    Ok(())
}

fn amdvi_invalidate_all_and_wait(
    mem: &mut impl IommuTableMemory,
    bus: &mut impl IommuMmioBus,
    base: u64,
    cmdbuf_hpa: u64,
    slot_offset: usize,
    max_polls: u32,
) -> Result<(), IommuError> {
    let (inv_w0, inv_w1) = encode_amdvi_cmd_invalidate_iommu_all();
    mem.write_u64(cmdbuf_hpa, slot_offset, inv_w0)?;
    mem.write_u64(cmdbuf_hpa, slot_offset + 8, inv_w1)?;
    let (cw_w0, cw_w1) = encode_amdvi_cmd_completion_wait(true);
    mem.write_u64(cmdbuf_hpa, slot_offset + 16, cw_w0)?;
    mem.write_u64(cmdbuf_hpa, slot_offset + 24, cw_w1)?;
    let new_tail = (slot_offset + 32) as u64;
    bus.write_u64(base + AMDVI_REG_CMDBUF_TAIL, new_tail)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + AMDVI_REG_CMDBUF_TAIL,
            status,
        })?;

    let _ = poll_u64_mask(
        bus,
        base,
        AMDVI_REG_STATUS,
        AMDVI_STATUS_COM_WAIT_INT,
        true,
        max_polls,
    )?;
    // Acknowledge ComWaitInt (W1C).
    bus.write_u64(base + AMDVI_REG_STATUS, AMDVI_STATUS_COM_WAIT_INT)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + AMDVI_REG_STATUS,
            status,
        })?;
    Ok(())
}

/// Verifies `tables`, checks `EXT_FEATURES.IASup` (bit 6; fails closed if absent),
/// programs AMD-Vi Device Table Base, Command Buffer, and Event Log, enables
/// `Control = IommuEn | EventLogEn | CmdBufEn` (`0x1005`, required by QEMU 8.2.2
/// before commands execute), waits for `Status.CmdBufRun`, issues
/// `INVALIDATE_IOMMU_ALL` + `COMPLETION_WAIT`, verifies event-log/command-buffer
/// health, re-verifies tables post-enable, and returns a read-only [`LockedIommu`]
/// attestation handle.
///
/// **Abort behavior:** If a post-enable health check or table re-verification fails,
/// `Control.IommuEn` is intentionally left set (fail-closed) rather than dropping
/// DMA confinement.
pub fn program_and_lock_amdvi(
    mem: &mut impl IommuTableMemory,
    bus: &mut impl IommuMmioBus,
    ivhd: &IvrsIvhd,
    tables: &AmdViStaticTables,
    map: &StaticPartitionMap,
    max_polls: u32,
) -> Result<LockedIommu, IommuError> {
    let _pre_report = verify_amdvi_confines_dma_to_swiotlb(mem, tables, map)?;
    let base = ivhd.mmio_base;
    check_mmio_window_disjoint(map, base, IVHD_REGISTER_SIZE)?;

    // INVALIDATE_IOMMU_ALL (0x08) is optional and requires EXT_FEATURES.IASup (bit 6).
    let ext_features =
        bus.read_u64(base + AMDVI_REG_EXT_FEATURES)
            .ok_or(IommuError::MmioReadFailed {
                addr: base + AMDVI_REG_EXT_FEATURES,
            })?;
    if ext_features == u64::MAX || (ext_features & AMDVI_EXT_FEAT_IA_SUP) == 0 {
        return Err(IommuError::UnsupportedAmdViFeature {
            feature: "IASup",
            ext_features,
        });
    }

    // Quiesce IOMMU before rewriting base registers.
    // Note: if firmware enabled IommuEn, disabling it briefly opens a pre-enable
    // DMA window unless PCI Bus Master Enable is kept cleared until all units lock.
    bus.write_u64(base + AMDVI_REG_CONTROL, 0)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + AMDVI_REG_CONTROL,
            status,
        })?;

    let devtab_size_field = (tables.devtab_pages - 1) as u64;
    bus.write_u64(
        base + AMDVI_REG_DEVTAB_BASE,
        tables.devtab_base_hpa | devtab_size_field,
    )
    .map_err(|status| IommuError::MmioWriteFailed {
        addr: base + AMDVI_REG_DEVTAB_BASE,
        status,
    })?;
    bus.write_u64(
        base + AMDVI_REG_CMDBUF_BASE,
        tables.cmdbuf_hpa | (AMDVI_RING_LEN_256 << 56),
    )
    .map_err(|status| IommuError::MmioWriteFailed {
        addr: base + AMDVI_REG_CMDBUF_BASE,
        status,
    })?;
    bus.write_u64(
        base + AMDVI_REG_EVTLOG_BASE,
        tables.evtlog_hpa | (AMDVI_RING_LEN_256 << 56),
    )
    .map_err(|status| IommuError::MmioWriteFailed {
        addr: base + AMDVI_REG_EVTLOG_BASE,
        status,
    })?;
    // Disable exclusion range (no bypass window).
    bus.write_u64(base + AMDVI_REG_EXCL_BASE, 0)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + AMDVI_REG_EXCL_BASE,
            status,
        })?;
    bus.write_u64(base + AMDVI_REG_EXCL_LIMIT, 0)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + AMDVI_REG_EXCL_LIMIT,
            status,
        })?;
    bus.write_u64(base + AMDVI_REG_CMDBUF_HEAD, 0)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + AMDVI_REG_CMDBUF_HEAD,
            status,
        })?;
    bus.write_u64(base + AMDVI_REG_CMDBUF_TAIL, 0)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + AMDVI_REG_CMDBUF_TAIL,
            status,
        })?;
    bus.write_u64(base + AMDVI_REG_EVTLOG_HEAD, 0)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + AMDVI_REG_EVTLOG_HEAD,
            status,
        })?;
    bus.write_u64(base + AMDVI_REG_EVTLOG_TAIL, 0)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + AMDVI_REG_EVTLOG_TAIL,
            status,
        })?;

    // Clear stale W1C status bits before enabling.
    bus.write_u64(
        base + AMDVI_REG_STATUS,
        AMDVI_STATUS_EVENT_OVERFLOW | AMDVI_STATUS_EVENT_LOG_INT | AMDVI_STATUS_COM_WAIT_INT,
    )
    .map_err(|status| IommuError::MmioWriteFailed {
        addr: base + AMDVI_REG_STATUS,
        status,
    })?;

    // Enable IOMMU + event log + command buffer together (0x1005). Measured on
    // QEMU 8.2.2 `amd-iommu`, `0x1004` (without IommuEn) leaves the command buffer
    // stalled at head=0; DTEs are already populated and deny everything outside swiotlb.
    let enable_val = AMDVI_CTRL_IOMMU_EN | AMDVI_CTRL_EVENT_LOG_EN | AMDVI_CTRL_CMD_BUF_EN;
    bus.write_u64(base + AMDVI_REG_CONTROL, enable_val)
        .map_err(|status| IommuError::MmioWriteFailed {
            addr: base + AMDVI_REG_CONTROL,
            status,
        })?;
    let ctrl_readback =
        bus.read_u64(base + AMDVI_REG_CONTROL)
            .ok_or(IommuError::MmioReadFailed {
                addr: base + AMDVI_REG_CONTROL,
            })?;
    if (ctrl_readback & AMDVI_CTRL_IOMMU_EN) == 0 {
        return Err(IommuError::AmdViStatusError {
            value: ctrl_readback,
        });
    }

    // Wait for CmdBufRun before submitting INVALIDATE_IOMMU_ALL + COMPLETION_WAIT.
    let _ = poll_u64_mask(
        bus,
        base,
        AMDVI_REG_STATUS,
        AMDVI_STATUS_CMD_BUF_RUN,
        true,
        max_polls,
    )?;

    amdvi_invalidate_all_and_wait(mem, bus, base, tables.cmdbuf_hpa, 0, max_polls)?;
    amdvi_check_health(bus, base)?;

    // Re-verify static tables AFTER translation is enabled to detect pre-enable TOCTOU tampering.
    let post_report = verify_amdvi_confines_dma_to_swiotlb(mem, tables, map)?;

    Ok(LockedIommu {
        backend: IommuBackend::AmdVi,
        mmio_base: base,
        root_table_hpa: tables.devtab_base_hpa,
        io_pt_root_hpa: tables.io_pt_root_hpa,
        swiotlb: map.swiotlb,
        domain_id: tables.domain_id,
        report: post_report,
        locked: true,
    })
}

/// Programs, verifies, and locks **every** `IVHD` unit in `ivrs`, failing closed
/// unless `buses.len() == ivrs.ivhds().len()` and every unit succeeds.
pub fn program_and_lock_all_amdvi<B: IommuMmioBus>(
    mem: &mut impl IommuTableMemory,
    buses: &mut [B],
    ivrs: &IvrsSummary,
    tables: &AmdViStaticTables,
    map: &StaticPartitionMap,
    max_polls: u32,
) -> Result<LockedIommuSet, IommuError> {
    let ivhds = ivrs.ivhds();
    if ivhds.is_empty() {
        return Err(IommuError::MissingIommuUnits);
    }
    if buses.len() != ivhds.len() || ivhds.len() > MAX_LOCKED_IOMMU_UNITS {
        return Err(IommuError::UnitCountMismatch {
            expected: ivhds.len(),
            actual: buses.len(),
        });
    }
    let mut set = LockedIommuSet::empty();
    for (ivhd, bus) in ivhds.iter().zip(buses.iter_mut()) {
        let locked = program_and_lock_amdvi(mem, bus, ivhd, tables, map, max_polls)?;
        set.push(locked)?;
    }
    Ok(set)
}

// ---------------------------------------------------------------------------
// Read-only attestation handles
// ---------------------------------------------------------------------------

/// Hardware IOMMU backend backing a [`LockedIommu`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IommuBackend {
    /// Intel VT-d (`DMAR` / `DRHD` / Root -> Context -> Second-Level).
    IntelVtd,
    /// AMD-Vi (`IVRS` / `IVHD` / DTE -> v1 4-level I/O page table).
    AmdVi,
}

/// Read-only post-boot attestation handle for one programmed IOMMU unit.
///
/// This handle exposes no mutation API (and holds no `&mut` access to MMIO or
/// table frames); hardware-level locking relies on the caller withholding
/// post-boot write access to the IOMMU MMIO aperture and private table frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockedIommu {
    backend: IommuBackend,
    mmio_base: u64,
    root_table_hpa: u64,
    io_pt_root_hpa: u64,
    swiotlb: HpaRange,
    domain_id: u16,
    report: ConfinementReport,
    locked: bool,
}

impl LockedIommu {
    /// Returns the active IOMMU hardware backend.
    #[must_use]
    pub const fn backend(&self) -> IommuBackend {
        self.backend
    }

    /// Always returns `true` for a handle produced by `program_and_lock_*`.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Returns the MMIO base physical address of the programmed IOMMU unit.
    #[must_use]
    pub const fn mmio_base(&self) -> u64 {
        self.mmio_base
    }

    /// Returns the root/device table physical base address.
    #[must_use]
    pub const fn root_table_hpa(&self) -> u64 {
        self.root_table_hpa
    }

    /// Returns the Second-Level / v1 I/O page-table root physical address.
    #[must_use]
    pub const fn io_pt_root_hpa(&self) -> u64 {
        self.io_pt_root_hpa
    }

    /// Returns the sole DMA-permitted `L0_SWIOTLB` range.
    #[must_use]
    pub const fn swiotlb_range(&self) -> HpaRange {
        self.swiotlb
    }

    /// Returns the configured non-zero domain identifier.
    #[must_use]
    pub const fn domain_id(&self) -> u16 {
        self.domain_id
    }

    /// Returns the post-enable confinement verification metrics.
    #[must_use]
    pub const fn confinement_report(&self) -> ConfinementReport {
        self.report
    }

    /// Always returns `Err(IommuError::IommuLocked)` (no mutation API exposed).
    pub fn try_remap_page(&mut self, _iova: u64, _hpa: u64) -> Result<(), IommuError> {
        Err(IommuError::IommuLocked)
    }

    /// Always returns `Err(IommuError::IommuLocked)` (no mutation API exposed).
    pub fn try_update_root_pointer(&mut self, _new_root_hpa: u64) -> Result<(), IommuError> {
        Err(IommuError::IommuLocked)
    }

    /// Always returns `Err(IommuError::IommuLocked)` (no mutation API exposed).
    pub fn try_disable_translation(&mut self) -> Result<(), IommuError> {
        Err(IommuError::IommuLocked)
    }
}

/// Fixed-capacity collection of read-only [`LockedIommu`] attestations produced
/// by [`program_and_lock_all_vtd`] or [`program_and_lock_all_amdvi`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockedIommuSet {
    units: [Option<LockedIommu>; MAX_LOCKED_IOMMU_UNITS],
    count: usize,
}

impl LockedIommuSet {
    /// Constructs an empty [`LockedIommuSet`].
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            units: [None; MAX_LOCKED_IOMMU_UNITS],
            count: 0,
        }
    }

    fn push(&mut self, unit: LockedIommu) -> Result<(), IommuError> {
        if self.count >= MAX_LOCKED_IOMMU_UNITS {
            return Err(IommuError::UnitCountMismatch {
                expected: MAX_LOCKED_IOMMU_UNITS,
                actual: self.count + 1,
            });
        }
        self.units[self.count] = Some(unit);
        self.count += 1;
        Ok(())
    }

    /// Returns the number of locked IOMMU units attested in this set.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no units are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the attested unit at `index`, if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&LockedIommu> {
        self.units.get(index)?.as_ref()
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::BTreeMap;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::partition_map::{
        PartitionKind, PartitionSlice, PtFramePool, AGENT_FIXED_KERNEL_MEM, MAX_P0_WORKERS,
        MAX_PARTITIONS,
    };
    use crate::uefi_acpi::{
        parse_dmar, DMAR_HEADER_LEN, DMAR_SIGNATURE, DMAR_STRUCT_TYPE_DRHD, DMAR_STRUCT_TYPE_RMRR,
        DRHD_FLAG_INCLUDE_PCI_ALL, RSDP_SIGNATURE,
    };

    fn test_partition_map() -> StaticPartitionMap {
        let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;
        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(0x0500_0000, 16 * 1024 * 1024),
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
            hpa: HpaRange::new(0x0600_0000, 64 * 1024 * 1024),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 1,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 512,
        });
        StaticPartitionMap {
            hv_reserved: HpaRange::new(0x0020_0000, 8 * 1024 * 1024),
            swiotlb: HpaRange::new(0x00A0_0000, 64 * 1024 * 1024),
            pt_pool: PtFramePool::new(HpaRange::new(0x04A0_0000, 6 * 1024 * 1024)),
            p0_worker_cores,
            p0_worker_count: 1,
            total_cores: 2,
            partitions,
            partition_count: 2,
        }
    }

    struct MockIommuMem {
        next_frame: u64,
        limit: u64,
        frames: BTreeMap<u64, [u64; IOMMU_PT_ENTRIES]>,
    }

    impl MockIommuMem {
        fn new(range: HpaRange) -> Self {
            Self {
                next_frame: range.base,
                limit: range.end().unwrap(),
                frames: BTreeMap::new(),
            }
        }
    }

    impl IommuTableMemory for MockIommuMem {
        fn alloc_zeroed_frame(&mut self) -> Result<u64, IommuError> {
            self.alloc_zeroed_contiguous_frames(1)
        }

        fn alloc_zeroed_contiguous_frames(&mut self, count: usize) -> Result<u64, IommuError> {
            let bytes = (count as u64) * PAGE_SIZE_U64;
            if self.next_frame + bytes > self.limit {
                return Err(IommuError::OutOfTableFrames);
            }
            let base = self.next_frame;
            self.next_frame += bytes;
            for i in 0..count {
                self.frames
                    .insert(base + (i as u64) * PAGE_SIZE_U64, [0u64; IOMMU_PT_ENTRIES]);
            }
            Ok(base)
        }

        fn read_u64(&self, frame_hpa: u64, byte_off: usize) -> Result<u64, IommuError> {
            assert!(byte_off.is_multiple_of(8) && byte_off < PAGE_SIZE as usize);
            let frame = self
                .frames
                .get(&frame_hpa)
                .ok_or(IommuError::InvalidTableFrame { frame_hpa })?;
            Ok(frame[byte_off / 8])
        }

        fn write_u64(
            &mut self,
            frame_hpa: u64,
            byte_off: usize,
            val: u64,
        ) -> Result<(), IommuError> {
            assert!(byte_off.is_multiple_of(8) && byte_off < PAGE_SIZE as usize);
            let frame = self
                .frames
                .get_mut(&frame_hpa)
                .ok_or(IommuError::InvalidTableFrame { frame_hpa })?;
            frame[byte_off / 8] = val;
            Ok(())
        }
    }

    struct MockVtdBus {
        base: u64,
        cap: u64,
        ecap: u64,
        gsts: u32,
        fsts: Option<u32>,
        rtaddr: u64,
        rtaddr_readback_override: Option<u64>,
        last_gcmd: u32,
        last_ccmd: u64,
        last_iotlb: u64,
        ccmd_caig: u64,
        iotlb_iaig: u64,
        wbf_writes: u32,
        ccmd_writes: u32,
        iotlb_writes: u32,
        stuck_rtps: bool,
        stuck_wbfs: bool,
        stuck_ccmd: bool,
        stuck_iotlb: bool,
        stuck_tes: bool,
        iotlb_offset: u64,
        events: Vec<&'static str>,
    }

    impl MockVtdBus {
        fn new(base: u64, sagaw: u64) -> Self {
            // IRO = 0x10 -> 0x100, IOTLB_REG at 0x108; advertise SLLPS[0], DRD, DWD, MGAW=48 (47<<16).
            Self {
                base,
                cap: VTD_CAP_SLLPS_2M
                    | VTD_CAP_DRD
                    | VTD_CAP_DWD
                    | (47u64 << 16)
                    | (sagaw << 8)
                    | 0b010, // up to 256 domains
                ecap: 0x10 << 8,
                gsts: 0,
                fsts: Some(0),
                rtaddr: 0,
                rtaddr_readback_override: None,
                last_gcmd: 0,
                last_ccmd: 0,
                last_iotlb: 0,
                ccmd_caig: 0b01 << 59,
                iotlb_iaig: 0b01 << 57,
                wbf_writes: 0,
                ccmd_writes: 0,
                iotlb_writes: 0,
                stuck_rtps: false,
                stuck_wbfs: false,
                stuck_ccmd: false,
                stuck_iotlb: false,
                stuck_tes: false,
                iotlb_offset: 0x108,
                events: Vec::new(),
            }
        }
    }

    impl IommuMmioBus for MockVtdBus {
        fn read_u32(&self, addr: u64) -> Option<u32> {
            let off = addr.checked_sub(self.base)?;
            match off {
                VTD_REG_GSTS => Some(self.gsts),
                VTD_REG_FSTS => self.fsts,
                _ => None,
            }
        }

        fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), HvStatus> {
            let off = addr.checked_sub(self.base).ok_or(HvStatus::Einval)?;
            match off {
                VTD_REG_GCMD => {
                    self.last_gcmd = val;
                    if (val & VTD_GCMD_TE) == 0 && (self.gsts & VTD_GSTS_TES) != 0 {
                        self.gsts &= !VTD_GSTS_TES;
                        self.events.push("disable_te");
                    }
                    if (val & VTD_GCMD_QIE) == 0 && (self.gsts & VTD_GSTS_QIES) != 0 {
                        self.gsts &= !VTD_GSTS_QIES;
                        self.events.push("disable_qie");
                    }
                    if (val & VTD_GCMD_SRTP) != 0 && !self.stuck_rtps {
                        self.gsts |= VTD_GSTS_RTPS;
                        self.events.push("srtp");
                    }
                    if (val & VTD_GCMD_WBF) != 0 {
                        self.wbf_writes += 1;
                        if self.stuck_wbfs {
                            self.gsts |= VTD_GSTS_WBFS;
                        } else {
                            self.gsts &= !VTD_GSTS_WBFS;
                        }
                        self.events.push("wbf");
                    }
                    if (val & VTD_GCMD_TE) != 0 && !self.stuck_tes {
                        self.gsts |= VTD_GSTS_TES;
                        self.events.push("enable_te");
                    }
                    Ok(())
                }
                _ => Err(HvStatus::Einval),
            }
        }

        fn read_u64(&self, addr: u64) -> Option<u64> {
            let off = addr.checked_sub(self.base)?;
            match off {
                VTD_REG_CAP => Some(self.cap),
                VTD_REG_ECAP => Some(self.ecap),
                VTD_REG_RTADDR => Some(self.rtaddr_readback_override.unwrap_or(self.rtaddr)),
                VTD_REG_CCMD => Some(if self.stuck_ccmd {
                    VTD_CCMD_ICC
                } else {
                    self.ccmd_caig
                }),
                o if o == self.iotlb_offset => Some(if self.stuck_iotlb {
                    VTD_IOTLB_IVT
                } else {
                    self.iotlb_iaig
                }),
                _ => None,
            }
        }

        fn write_u64(&mut self, addr: u64, val: u64) -> Result<(), HvStatus> {
            let off = addr.checked_sub(self.base).ok_or(HvStatus::Einval)?;
            match off {
                VTD_REG_RTADDR => {
                    self.rtaddr = val;
                    self.events.push("rtaddr");
                    Ok(())
                }
                VTD_REG_CCMD => {
                    self.last_ccmd = val;
                    self.ccmd_writes += 1;
                    self.events.push("ccmd");
                    Ok(())
                }
                o if o == self.iotlb_offset => {
                    self.last_iotlb = val;
                    self.iotlb_writes += 1;
                    self.events.push("iotlb");
                    Ok(())
                }
                _ => Err(HvStatus::Einval),
            }
        }
    }

    struct MockAmdViBus {
        base: u64,
        devtab: u64,
        cmdbuf: u64,
        evtlog: u64,
        ext_features: u64,
        control: u64,
        status: u64,
        cmd_tail: u64,
        evt_head: u64,
        evt_tail: u64,
        stuck_wait: bool,
        drop_enable: bool,
        event_overflow: bool,
        event_log_int: bool,
        halt_cmdbuf: bool,
        inject_event_tail: u64,
        cleared_status_mask: u64,
        events: Vec<&'static str>,
    }

    impl MockAmdViBus {
        fn new(base: u64) -> Self {
            // Exact EFR reported by QEMU 8.2.2 `amd-iommu` (bit 5 clear, bit 6 IASup set).
            Self {
                base,
                devtab: 0,
                cmdbuf: 0,
                evtlog: 0,
                ext_features: 0x29D3,
                control: 0,
                status: 0,
                cmd_tail: 0,
                evt_head: 0,
                evt_tail: 0,
                stuck_wait: false,
                drop_enable: false,
                event_overflow: false,
                event_log_int: false,
                halt_cmdbuf: false,
                inject_event_tail: 0,
                cleared_status_mask: 0,
                events: Vec::new(),
            }
        }
    }

    impl IommuMmioBus for MockAmdViBus {
        fn read_u32(&self, _addr: u64) -> Option<u32> {
            None
        }
        fn write_u32(&mut self, _addr: u64, _val: u32) -> Result<(), HvStatus> {
            Err(HvStatus::Enosys)
        }
        fn read_u64(&self, addr: u64) -> Option<u64> {
            let off = addr.checked_sub(self.base)?;
            match off {
                AMDVI_REG_DEVTAB_BASE => Some(self.devtab),
                AMDVI_REG_CMDBUF_BASE => Some(self.cmdbuf),
                AMDVI_REG_EVTLOG_BASE => Some(self.evtlog),
                AMDVI_REG_EXT_FEATURES => Some(self.ext_features),
                AMDVI_REG_CONTROL => Some(self.control),
                AMDVI_REG_STATUS => Some(self.status),
                AMDVI_REG_CMDBUF_TAIL => Some(self.cmd_tail),
                AMDVI_REG_EVTLOG_HEAD => Some(self.evt_head),
                AMDVI_REG_EVTLOG_TAIL => Some(self.evt_tail),
                _ => Some(0),
            }
        }
        fn write_u64(&mut self, addr: u64, val: u64) -> Result<(), HvStatus> {
            let off = addr.checked_sub(self.base).ok_or(HvStatus::Einval)?;
            match off {
                AMDVI_REG_DEVTAB_BASE => self.devtab = val,
                AMDVI_REG_CMDBUF_BASE => self.cmdbuf = val,
                AMDVI_REG_EVTLOG_BASE => self.evtlog = val,
                AMDVI_REG_EVTLOG_HEAD => self.evt_head = val,
                AMDVI_REG_EVTLOG_TAIL => self.evt_tail = val,
                AMDVI_REG_CONTROL => {
                    self.control = if self.drop_enable {
                        val & !AMDVI_CTRL_IOMMU_EN
                    } else {
                        val
                    };
                    // Match QEMU 8.2.2: commands execute only when BOTH IommuEn and CmdBufEn are set.
                    let run_bits = AMDVI_CTRL_IOMMU_EN | AMDVI_CTRL_CMD_BUF_EN;
                    if (self.control & run_bits) == run_bits && !self.halt_cmdbuf {
                        self.status |= AMDVI_STATUS_CMD_BUF_RUN;
                        self.events.push("enable_0x1005");
                    } else {
                        self.status &= !AMDVI_STATUS_CMD_BUF_RUN;
                    }
                    if self.event_overflow && (val & AMDVI_CTRL_IOMMU_EN) != 0 {
                        self.status |= AMDVI_STATUS_EVENT_OVERFLOW;
                    }
                    if self.event_log_int && (val & AMDVI_CTRL_IOMMU_EN) != 0 {
                        self.status |= AMDVI_STATUS_EVENT_LOG_INT;
                    }
                    if self.inject_event_tail != 0 && (val & AMDVI_CTRL_IOMMU_EN) != 0 {
                        self.evt_tail = self.inject_event_tail;
                    }
                }
                AMDVI_REG_STATUS => {
                    self.cleared_status_mask |= val;
                    self.status &= !val; // W1C
                }
                AMDVI_REG_CMDBUF_TAIL => {
                    self.cmd_tail = val;
                    if val >= 32 {
                        self.events.push("cmd_tail");
                        if !self.stuck_wait && (self.status & AMDVI_STATUS_CMD_BUF_RUN) != 0 {
                            self.status |= AMDVI_STATUS_COM_WAIT_INT;
                        }
                    }
                }
                _ => {}
            }
            Ok(())
        }
    }

    fn finalize_sdt(buf: &mut [u8], sig: [u8; 4], rev: u8) {
        buf[0..4].copy_from_slice(&sig);
        let len = buf.len() as u32;
        buf[4..8].copy_from_slice(&len.to_le_bytes());
        buf[8] = rev;
        buf[9] = 0;
        let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[9] = 0u8.wrapping_sub(sum);
    }

    fn build_dmar(rmrr_range: Option<(u64, u64)>, drhd_base: u64) -> Vec<u8> {
        let mut buf = vec![0u8; DMAR_HEADER_LEN + 16 + if rmrr_range.is_some() { 24 } else { 0 }];
        buf[36] = 47; // 48-bit HAW
        let off = DMAR_HEADER_LEN;
        buf[off..off + 2].copy_from_slice(&DMAR_STRUCT_TYPE_DRHD.to_le_bytes());
        buf[off + 2..off + 4].copy_from_slice(&16u16.to_le_bytes());
        buf[off + 4] = DRHD_FLAG_INCLUDE_PCI_ALL;
        buf[off + 8..off + 16].copy_from_slice(&drhd_base.to_le_bytes());
        if let Some((base, limit)) = rmrr_range {
            let r = off + 16;
            buf[r..r + 2].copy_from_slice(&DMAR_STRUCT_TYPE_RMRR.to_le_bytes());
            buf[r + 2..r + 4].copy_from_slice(&24u16.to_le_bytes());
            buf[r + 8..r + 16].copy_from_slice(&base.to_le_bytes());
            buf[r + 16..r + 24].copy_from_slice(&limit.to_le_bytes());
        }
        finalize_sdt(&mut buf, DMAR_SIGNATURE, 1);
        buf
    }

    fn build_ivrs(ivhd_type: u8, mmio_base: u64, ivmd: Option<(u64, u64)>) -> Vec<u8> {
        let ivhd_hdr = if ivhd_type == IVRS_TYPE_IVHD_10 {
            24
        } else {
            40
        };
        let dev_bytes = 4 + 8; // padding + alias select
        let ivhd_len = ivhd_hdr + dev_bytes;
        let ivmd_len = if ivmd.is_some() { IVMD_ENTRY_LEN } else { 0 };
        let mut buf = vec![0u8; IVRS_HEADER_LEN + ivhd_len + ivmd_len];
        // IVinfo: PASize=48 (48<<8), VASize=48 (48<<15) — encoded directly in bits.
        let iv_info = (48u32 << 8) | (48u32 << 15);
        buf[36..40].copy_from_slice(&iv_info.to_le_bytes());

        let off = IVRS_HEADER_LEN;
        buf[off] = ivhd_type;
        buf[off + 1] = 0x10;
        buf[off + 2..off + 4].copy_from_slice(&(ivhd_len as u16).to_le_bytes());
        buf[off + 4..off + 6].copy_from_slice(&0x0002u16.to_le_bytes()); // devid
        buf[off + 6..off + 8].copy_from_slice(&0x40u16.to_le_bytes()); // cap off
        buf[off + 8..off + 16].copy_from_slice(&mmio_base.to_le_bytes());
        buf[off + 16..off + 18].copy_from_slice(&0u16.to_le_bytes()); // segment
        if ivhd_type != IVRS_TYPE_IVHD_10 {
            buf[off + 24..off + 32].copy_from_slice(&0xCAFE_BABEu64.to_le_bytes());
        }
        // Padding (4 bytes) + Alias Select (0x42, 8 bytes).
        let d = off + ivhd_hdr;
        buf[d] = IVHD_DEV_PADDING;
        buf[d + 4] = 0x42;
        buf[d + 5..d + 7].copy_from_slice(&0x0100u16.to_le_bytes());
        buf[d + 7] = 0x05;
        buf[d + 9..d + 11].copy_from_slice(&0x0200u16.to_le_bytes());

        if let Some((start, len)) = ivmd {
            let m = off + ivhd_len;
            buf[m] = IVRS_TYPE_IVMD_ALL;
            buf[m + 1] = IVMD_FLAG_UNITY | IVMD_FLAG_IR | IVMD_FLAG_IW;
            buf[m + 2..m + 4].copy_from_slice(&(IVMD_ENTRY_LEN as u16).to_le_bytes());
            buf[m + 16..m + 24].copy_from_slice(&start.to_le_bytes());
            buf[m + 24..m + 32].copy_from_slice(&len.to_le_bytes());
        }
        finalize_sdt(&mut buf, IVRS_SIGNATURE, 2);
        buf
    }

    struct MemReader {
        entries: Vec<(u64, Vec<u8>)>,
    }

    impl AcpiTableReader for MemReader {
        fn read_bytes(&self, phys_addr: u64, len: usize) -> Option<&[u8]> {
            for (base, data) in &self.entries {
                let end = base.checked_add(data.len() as u64)?;
                let req_end = phys_addr.checked_add(len as u64)?;
                if phys_addr >= *base && req_end <= end {
                    let off = (phys_addr - *base) as usize;
                    return Some(&data[off..off + len]);
                }
            }
            None
        }
    }

    #[test]
    fn ivrs_parser_accepts_ivhd_10_11_40_and_ivmd_and_discovers_via_xsdt() {
        for ty in [IVRS_TYPE_IVHD_10, IVRS_TYPE_IVHD_11, IVRS_TYPE_IVHD_40] {
            let ivrs_bytes = build_ivrs(ty, 0xFEB0_0000, Some((0x7000_0000, 0x2000)));
            let ivrs = parse_ivrs(&ivrs_bytes).unwrap();
            assert_eq!(ivrs.pa_size_bits(), 48);
            assert_eq!(ivrs.va_size_bits(), 48);
            assert_eq!(ivrs.ivhds().len(), 1);
            assert_eq!(ivrs.ivhds()[0].ivhd_type, ty);
            assert_eq!(ivrs.ivhds()[0].mmio_base, 0xFEB0_0000);
            assert_eq!(ivrs.ivhds()[0].device_entries().len(), 1);
            assert_eq!(ivrs.ivhds()[0].device_entries()[0].device_id, 0x0100);
            assert_eq!(ivrs.ivhds()[0].device_entries()[0].ext_device_id, 0x0200);
            assert_eq!(ivrs.ivmds().len(), 1);
            assert_eq!(ivrs.ivmds()[0].start_address, 0x7000_0000);
            assert_eq!(ivrs.ivmds()[0].length, 0x2000);
        }

        // Full XSDT discovery path via `uefi_acpi::AcpiTableReader`.
        let ivrs_bytes = build_ivrs(IVRS_TYPE_IVHD_11, 0xFEB0_0000, None);
        let mut xsdt = vec![0u8; SDT_HEADER_LEN + 8];
        xsdt[36..44].copy_from_slice(&0x4000u64.to_le_bytes());
        finalize_sdt(&mut xsdt, XSDT_SIGNATURE, 1);

        let mut rsdp = [0u8; 36];
        rsdp[0..8].copy_from_slice(&RSDP_SIGNATURE);
        rsdp[15] = 2;
        let s1 = rsdp[..20].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        rsdp[8] = 0u8.wrapping_sub(s1);
        rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
        rsdp[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        let s2 = rsdp.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        rsdp[32] = 0u8.wrapping_sub(s2);

        let reader = MemReader {
            entries: vec![
                (0x0800, rsdp.to_vec()),
                (0x1000, xsdt),
                (0x4000, ivrs_bytes),
            ],
        };
        let discovered = discover_ivrs(&reader, 0x0800).unwrap().unwrap();
        assert_eq!(discovered.ivhds()[0].mmio_base, 0xFEB0_0000);
    }

    #[test]
    fn ivrs_parser_rejects_bad_checksum_truncation_and_private_ivmd_overlap() {
        let mut bad = build_ivrs(IVRS_TYPE_IVHD_10, 0xFEB0_0000, None);
        bad[10] ^= 0xFF;
        assert_eq!(parse_ivrs(&bad), Err(IommuError::BadIvrsChecksum));
        assert_eq!(parse_ivrs(&bad[..20]), Err(IommuError::IvrsTruncated));

        let map = test_partition_map();
        // IVMD overlapping hv_reserved.
        let ivrs_hv = parse_ivrs(&build_ivrs(
            IVRS_TYPE_IVHD_10,
            0xFEB0_0000,
            Some((map.hv_reserved.base, 0x1000)),
        ))
        .unwrap();
        assert!(matches!(
            validate_ivrs_against_map(&ivrs_hv, &map),
            Err(IommuError::IvmdOverlapsPrivateMemory { .. })
        ));
        // IVMD overlapping agent partition slice.
        let ivrs_agent = parse_ivrs(&build_ivrs(
            IVRS_TYPE_IVHD_10,
            0xFEB0_0000,
            Some((0x0610_0000, 0x2000)),
        ))
        .unwrap();
        assert!(matches!(
            validate_ivrs_against_map(&ivrs_agent, &map),
            Err(IommuError::IvmdOverlapsPrivateMemory { .. })
        ));
        // IVHD MMIO overlapping L0_SWIOTLB.
        let ivrs_mmio = parse_ivrs(&build_ivrs(IVRS_TYPE_IVHD_10, map.swiotlb.base, None)).unwrap();
        assert!(matches!(
            validate_ivrs_against_map(&ivrs_mmio, &map),
            Err(IommuError::MmioWindowOverlapsPrivateMemory { .. })
        ));
    }

    #[test]
    fn vtd_rejects_rmrr_overlap_and_sagaw_mismatch() {
        let map = test_partition_map();
        let dmar_rmrr = parse_dmar(&build_dmar(
            Some((map.pt_pool.hpa.base, map.pt_pool.hpa.base + 0xFFF)),
            0xFED9_0000,
        ))
        .unwrap();
        assert!(matches!(
            validate_dmar_against_map(&dmar_rmrr, &map),
            Err(IommuError::RmrrOverlapsPrivateMemory { .. })
        ));

        let dmar_ok = parse_dmar(&build_dmar(None, 0xFED9_0000)).unwrap();
        let mut mem = MockIommuMem::new(map.pt_pool.hpa);
        let tables =
            build_vtd_static_tables(&mut mem, &map, &dmar_ok, VtdBuildConfig::default()).unwrap();
        // Advertise only 3-level SAGAW, requiring 4-level.
        let mut bus = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_3LEVEL);
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut bus, &dmar_ok.drhds()[0], &tables, &map, 16),
            Err(IommuError::UnsupportedSagaw {
                required_levels: 4,
                ..
            })
        ));
    }

    #[test]
    fn vtd_build_verify_program_lock_and_post_lock_mutation_rejection() {
        let map = test_partition_map();
        let dmar = parse_dmar(&build_dmar(None, 0xFED9_0000)).unwrap();
        let mut mem = MockIommuMem::new(map.pt_pool.hpa);
        let tables =
            build_vtd_static_tables(&mut mem, &map, &dmar, VtdBuildConfig::default()).unwrap();
        let report = verify_vtd_confines_dma_to_swiotlb(&mem, &tables, &map).unwrap();
        assert_eq!(report.verified_devices, 256 * 256);
        assert_eq!(report.verified_leaves, 32); // 64 MiB / 2 MiB
        assert_eq!(report.mapped_bytes, map.swiotlb.len);

        let mut bus = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        let mut locked =
            program_and_lock_vtd(&mem, &mut bus, &dmar.drhds()[0], &tables, &map, 32).unwrap();
        assert!(locked.is_locked());
        assert_eq!(locked.backend(), IommuBackend::IntelVtd);
        assert_eq!(bus.rtaddr, tables.root_table_hpa);
        assert_eq!(bus.ccmd_writes, 1);
        assert_eq!(bus.iotlb_writes, 1);
        assert_ne!(bus.gsts & VTD_GSTS_RTPS, 0);
        assert_ne!(bus.gsts & VTD_GSTS_TES, 0);

        assert_eq!(
            locked.try_remap_page(map.swiotlb.base, 0x0600_0000),
            Err(IommuError::IommuLocked)
        );
        assert_eq!(
            locked.try_update_root_pointer(0x04A0_0000),
            Err(IommuError::IommuLocked)
        );
        assert_eq!(
            locked.try_disable_translation(),
            Err(IommuError::IommuLocked)
        );
    }

    #[test]
    fn vtd_verifier_catches_tampered_leaf_and_table_inside_swiotlb() {
        let map = test_partition_map();
        let dmar = parse_dmar(&build_dmar(None, 0xFED9_0000)).unwrap();
        let mut mem = MockIommuMem::new(map.pt_pool.hpa);
        let tables =
            build_vtd_static_tables(&mut mem, &map, &dmar, VtdBuildConfig::default()).unwrap();

        // Walk down to PD for `swiotlb.base` and retarget leaf into agent RAM.
        let pml4_e = mem.read_u64(tables.sl_root_hpa, 0).unwrap();
        let pdpt_hpa = pml4_e & PHYS_ADDR_MASK_52;
        let pdpt_e = mem.read_u64(pdpt_hpa, 0).unwrap();
        let pd_hpa = pdpt_e & PHYS_ADDR_MASK_52;
        let pd_idx = ((map.swiotlb.base >> 21) & INDEX_MASK) as usize;
        let orig = mem.read_u64(pd_hpa, pd_idx * 8).unwrap();
        mem.write_u64(pd_hpa, pd_idx * 8, encode_vtd_sl_leaf_2m(0x0600_0000))
            .unwrap();
        assert!(matches!(
            verify_vtd_confines_dma_to_swiotlb(&mem, &tables, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::LeafOverlapsPrivateMemory { .. }
            ))
        ));
        // Restore leaf, tamper root table pointer into `L0_SWIOTLB`.
        mem.write_u64(pd_hpa, pd_idx * 8, orig).unwrap();
        let mut bad_tables = tables;
        bad_tables.root_table_hpa = map.swiotlb.base;
        assert!(matches!(
            verify_vtd_confines_dma_to_swiotlb(&mem, &bad_tables, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::TableFrameInsideSwiotlb { .. }
            ))
        ));
    }

    #[test]
    fn vtd_mmio_poll_timeout_fails_closed() {
        let map = test_partition_map();
        let dmar = parse_dmar(&build_dmar(None, 0xFED9_0000)).unwrap();
        let mut mem = MockIommuMem::new(map.pt_pool.hpa);
        let tables =
            build_vtd_static_tables(&mut mem, &map, &dmar, VtdBuildConfig::default()).unwrap();

        let mut bus = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        bus.stuck_rtps = true;
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut bus, &dmar.drhds()[0], &tables, &map, 8),
            Err(IommuError::MmioTimeout {
                reg_offset: VTD_REG_GSTS,
                ..
            })
        ));

        let mut bus2 = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        bus2.stuck_iotlb = true;
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut bus2, &dmar.drhds()[0], &tables, &map, 8),
            Err(IommuError::MmioTimeout { .. })
        ));
    }

    #[test]
    fn amdvi_build_verify_program_lock_and_tamper_detection() {
        let map = test_partition_map();
        let ivrs = parse_ivrs(&build_ivrs(IVRS_TYPE_IVHD_11, 0xFEB0_0000, None)).unwrap();
        let mut mem = MockIommuMem::new(map.pt_pool.hpa);
        let tables = build_amdvi_static_tables(
            &mut mem,
            &map,
            &ivrs,
            AmdViBuildConfig {
                devtab_pages: 4, // 512 BDFs for fast unit test
                domain_id: 1,
            },
        )
        .unwrap();
        let report = verify_amdvi_confines_dma_to_swiotlb(&mem, &tables, &map).unwrap();
        assert_eq!(report.verified_devices, 4 * AMDVI_DTES_PER_PAGE);
        assert_eq!(report.verified_leaves, 32);
        assert_eq!(report.mapped_bytes, map.swiotlb.len);

        let mut bus = MockAmdViBus::new(0xFEB0_0000);
        let mut locked =
            program_and_lock_amdvi(&mut mem, &mut bus, &ivrs.ivhds()[0], &tables, &map, 32)
                .unwrap();
        assert!(locked.is_locked());
        assert_eq!(locked.backend(), IommuBackend::AmdVi);
        assert_eq!(bus.devtab, tables.devtab_base_hpa | 3);
        assert_ne!(bus.control & AMDVI_CTRL_IOMMU_EN, 0);
        assert_eq!(bus.cmd_tail, 32);
        assert_eq!(
            mem.read_u64(tables.cmdbuf_hpa, 0).unwrap(),
            encode_amdvi_cmd_invalidate_iommu_all().0
        );
        assert_eq!(
            mem.read_u64(tables.cmdbuf_hpa, 16).unwrap(),
            encode_amdvi_cmd_completion_wait(true).0
        );
        let en_pos = bus
            .events
            .iter()
            .position(|&e| e == "enable_0x1005")
            .unwrap();
        let tail_pos = bus.events.iter().position(|&e| e == "cmd_tail").unwrap();
        assert!(en_pos < tail_pos);
        assert_ne!(bus.cleared_status_mask & AMDVI_STATUS_EVENT_OVERFLOW, 0);
        assert_ne!(bus.cleared_status_mask & AMDVI_STATUS_EVENT_LOG_INT, 0);
        assert_ne!(bus.cleared_status_mask & AMDVI_STATUS_COM_WAIT_INT, 0);
        assert_eq!(locked.try_remap_page(0, 0), Err(IommuError::IommuLocked));
        assert_eq!(
            locked.try_disable_translation(),
            Err(IommuError::IommuLocked)
        );

        // Tamper DTE SysMgt=1 -> caught by verifier.
        let orig_w1 = mem.read_u64(tables.devtab_base_hpa, 8).unwrap();
        mem.write_u64(tables.devtab_base_hpa, 8, orig_w1 | (1 << 40))
            .unwrap();
        assert!(matches!(
            verify_amdvi_confines_dma_to_swiotlb(&mem, &tables, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::DteUnexpectedInterruptMode { sys_mgt: 1, .. }
            ))
        ));
        mem.write_u64(tables.devtab_base_hpa, 8, orig_w1).unwrap();

        // Tamper v1 leaf into hv_reserved -> caught by verifier.
        let l3 = mem.read_u64(tables.io_pt_root_hpa, 0).unwrap() & PHYS_ADDR_MASK_52;
        let l2 = mem.read_u64(l3, 0).unwrap() & PHYS_ADDR_MASK_52;
        let pd_idx = ((map.swiotlb.base >> 21) & INDEX_MASK) as usize;
        let orig_leaf = mem.read_u64(l2, pd_idx * 8).unwrap();
        mem.write_u64(
            l2,
            pd_idx * 8,
            encode_amdvi_pt_leaf_2m(map.hv_reserved.base),
        )
        .unwrap();
        assert!(matches!(
            verify_amdvi_confines_dma_to_swiotlb(&mem, &tables, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::LeafOverlapsPrivateMemory { .. }
            ))
        ));
        mem.write_u64(l2, pd_idx * 8, orig_leaf).unwrap();

        // Ring inside swiotlb -> caught by verifier.
        let mut bad_tables = tables;
        bad_tables.cmdbuf_hpa = map.swiotlb.base;
        assert!(matches!(
            verify_amdvi_confines_dma_to_swiotlb(&mem, &bad_tables, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::TableFrameInsideSwiotlb { .. }
            ))
        ));

        // Stuck COMPLETION_WAIT times out cleanly.
        let mut stuck_bus = MockAmdViBus::new(0xFEB0_0000);
        stuck_bus.stuck_wait = true;
        assert!(matches!(
            program_and_lock_amdvi(&mut mem, &mut stuck_bus, &ivrs.ivhds()[0], &tables, &map, 8),
            Err(IommuError::MmioTimeout {
                reg_offset: AMDVI_REG_STATUS,
                ..
            })
        ));
    }

    #[test]
    fn vtd_5level_build_and_verify_succeeds() {
        let map = test_partition_map();
        let dmar = parse_dmar(&build_dmar(None, 0xFED9_0000)).unwrap();
        let mut mem = MockIommuMem::new(map.pt_pool.hpa);
        let tables = build_vtd_static_tables(
            &mut mem,
            &map,
            &dmar,
            VtdBuildConfig {
                levels: VtdPageTableLevels::Level5,
                domain_id: 2,
            },
        )
        .unwrap();
        let mut bus = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_5LEVEL);
        let locked =
            program_and_lock_vtd(&mem, &mut bus, &dmar.drhds()[0], &tables, &map, 16).unwrap();
        assert_eq!(locked.domain_id(), 2);
        assert_eq!(locked.confinement_report().mapped_bytes, map.swiotlb.len);
    }

    #[test]
    fn vtd_verifier_catches_passthrough_fpd_did_and_sl_frame_in_swiotlb() {
        let map = test_partition_map();
        let dmar = parse_dmar(&build_dmar(None, 0xFED9_0000)).unwrap();
        let mut mem = MockIommuMem::new(map.pt_pool.hpa);
        let tables =
            build_vtd_static_tables(&mut mem, &map, &dmar, VtdBuildConfig::default()).unwrap();

        // Tamper Context Entry Translation Type to passthrough (T = 0b10).
        let orig_clo = mem.read_u64(tables.context_table_hpa, 0).unwrap();
        mem.write_u64(tables.context_table_hpa, 0, orig_clo | (0b10 << 2))
            .unwrap();
        assert!(matches!(
            verify_vtd_confines_dma_to_swiotlb(&mem, &tables, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::InvalidContextTranslationType { tt: 2, .. }
            ))
        ));

        // Tamper Context Entry FPD = 1.
        mem.write_u64(tables.context_table_hpa, 0, orig_clo | VTD_CTX_FPD)
            .unwrap();
        assert!(matches!(
            verify_vtd_confines_dma_to_swiotlb(&mem, &tables, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::InvalidContextEntry { .. }
            ))
        ));
        mem.write_u64(tables.context_table_hpa, 0, orig_clo)
            .unwrap();

        // Tamper Context Entry domain ID mismatch.
        let orig_chi = mem.read_u64(tables.context_table_hpa, 8).unwrap();
        mem.write_u64(
            tables.context_table_hpa,
            8,
            (orig_chi & !0xFFFF00) | (9 << 8),
        )
        .unwrap();
        assert!(matches!(
            verify_vtd_confines_dma_to_swiotlb(&mem, &tables, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::InvalidContextEntry { .. }
            ))
        ));
        mem.write_u64(tables.context_table_hpa, 8, orig_chi)
            .unwrap();

        // Tamper SL intermediate pointer into L0_SWIOTLB.
        let orig_pml4 = mem.read_u64(tables.sl_root_hpa, 0).unwrap();
        mem.write_u64(
            tables.sl_root_hpa,
            0,
            encode_vtd_sl_intermediate(map.swiotlb.base),
        )
        .unwrap();
        assert!(matches!(
            verify_vtd_confines_dma_to_swiotlb(&mem, &tables, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::TableFrameInsideSwiotlb { .. }
            ))
        ));
        mem.write_u64(tables.sl_root_hpa, 0, orig_pml4).unwrap();

        // DRHD MMIO window overlapping L0_SWIOTLB is rejected.
        let bad_dmar = parse_dmar(&build_dmar(None, map.swiotlb.base)).unwrap();
        assert!(matches!(
            validate_dmar_against_map(&bad_dmar, &map),
            Err(IommuError::MmioWindowOverlapsPrivateMemory { .. })
        ));
    }

    #[test]
    fn amdvi_full_devtab_and_status_error_checks() {
        assert_eq!(
            encode_amdvi_cmd_invalidate_devtab_entry(0x0123),
            (0x0123u64 | (0x02u64 << 60), 0)
        );
        let map = test_partition_map();
        let ivrs = parse_ivrs(&build_ivrs(IVRS_TYPE_IVHD_40, 0xFEB0_0000, None)).unwrap();
        let mut mem = MockIommuMem::new(map.pt_pool.hpa);
        let tables =
            build_amdvi_static_tables(&mut mem, &map, &ivrs, AmdViBuildConfig::default()).unwrap();
        let report = verify_amdvi_confines_dma_to_swiotlb(&mem, &tables, &map).unwrap();
        assert_eq!(report.verified_devices, 65_536);

        let mut drop_bus = MockAmdViBus::new(0xFEB0_0000);
        drop_bus.drop_enable = true;
        assert!(matches!(
            program_and_lock_amdvi(&mut mem, &mut drop_bus, &ivrs.ivhds()[0], &tables, &map, 16),
            Err(IommuError::AmdViStatusError { .. })
        ));

        let mut ovf_bus = MockAmdViBus::new(0xFEB0_0000);
        ovf_bus.event_overflow = true;
        assert!(matches!(
            program_and_lock_amdvi(&mut mem, &mut ovf_bus, &ivrs.ivhds()[0], &tables, &map, 16),
            Err(IommuError::AmdViStatusError { .. })
        ));
    }

    #[test]
    fn discover_ivrs_returns_none_when_absent_and_rejects_duplicates() {
        let mut xsdt_empty = vec![0u8; SDT_HEADER_LEN];
        finalize_sdt(&mut xsdt_empty, XSDT_SIGNATURE, 1);
        let mut rsdp = [0u8; 36];
        rsdp[0..8].copy_from_slice(&RSDP_SIGNATURE);
        rsdp[15] = 2;
        let s1 = rsdp[..20].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        rsdp[8] = 0u8.wrapping_sub(s1);
        rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
        rsdp[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        let s2 = rsdp.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        rsdp[32] = 0u8.wrapping_sub(s2);

        let reader = MemReader {
            entries: vec![(0x0800, rsdp.to_vec()), (0x1000, xsdt_empty)],
        };
        assert_eq!(discover_ivrs(&reader, 0x0800), Ok(None));

        let ivrs1 = build_ivrs(IVRS_TYPE_IVHD_10, 0xFEB0_0000, None);
        let ivrs2 = build_ivrs(IVRS_TYPE_IVHD_10, 0xFEB1_0000, None);
        let mut xsdt_dup = vec![0u8; SDT_HEADER_LEN + 16];
        xsdt_dup[36..44].copy_from_slice(&0x4000u64.to_le_bytes());
        xsdt_dup[44..52].copy_from_slice(&0x5000u64.to_le_bytes());
        finalize_sdt(&mut xsdt_dup, XSDT_SIGNATURE, 1);
        let reader_dup = MemReader {
            entries: vec![
                (0x0800, rsdp.to_vec()),
                (0x1000, xsdt_dup),
                (0x4000, ivrs1),
                (0x5000, ivrs2),
            ],
        };
        assert_eq!(
            discover_ivrs(&reader_dup, 0x0800),
            Err(IommuError::DuplicateIvrsTable)
        );
    }

    #[test]
    fn amdvi_verifier_rejects_dte_ats_ex_ioctl_nmipass_wrong_did_gv_and_nonzero_w3() {
        let map = test_partition_map();
        let ivrs = parse_ivrs(&build_ivrs(IVRS_TYPE_IVHD_11, 0xFEB0_0000, None)).unwrap();
        let mut mem = MockIommuMem::new(map.pt_pool.hpa);
        let tables = build_amdvi_static_tables(
            &mut mem,
            &map,
            &ivrs,
            AmdViBuildConfig {
                devtab_pages: 1,
                domain_id: 3,
            },
        )
        .unwrap();
        let base = tables.devtab_base_hpa;
        let orig_w0 = mem.read_u64(base, 0).unwrap();
        let orig_w1 = mem.read_u64(base, 8).unwrap();

        // w0: GV=1 (nested guest translation, bit 55).
        mem.write_u64(base, 0, orig_w0 | (1u64 << 55)).unwrap();
        assert!(matches!(
            verify_amdvi_confines_dma_to_swiotlb(&mem, &tables, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::InvalidDte { .. }
            ))
        ));
        mem.write_u64(base, 0, orig_w0).unwrap();

        // w1: I/ATS (bit 32), IoCtl (bits 36:35), EX (bit 39), wrong DomainID.
        for bad_w1 in [
            orig_w1 | (1u64 << 32),
            orig_w1 | (1u64 << 35),
            orig_w1 | (1u64 << 39),
            9u64,
        ] {
            mem.write_u64(base, 8, bad_w1).unwrap();
            assert!(matches!(
                verify_amdvi_confines_dma_to_swiotlb(&mem, &tables, &map),
                Err(IommuError::Confinement(
                    ConfinementViolation::InvalidDte { .. }
                ))
            ));
        }
        mem.write_u64(base, 8, orig_w1).unwrap();

        // w2: InitPass (bit 56), NMIPass (bit 58), Lint0Pass (bit 62).
        for bad_w2 in [1u64 << 56, 1u64 << 58, 1u64 << 62] {
            mem.write_u64(base, 16, bad_w2).unwrap();
            assert!(matches!(
                verify_amdvi_confines_dma_to_swiotlb(&mem, &tables, &map),
                Err(IommuError::Confinement(
                    ConfinementViolation::InvalidDte { .. }
                ))
            ));
        }
        mem.write_u64(base, 16, 0).unwrap();

        // w3: nonzero.
        mem.write_u64(base, 24, 1).unwrap();
        assert!(matches!(
            verify_amdvi_confines_dma_to_swiotlb(&mem, &tables, &map),
            Err(IommuError::Confinement(ConfinementViolation::InvalidDte {
                reason: "nonzero w3",
                ..
            }))
        ));
        mem.write_u64(base, 24, 0).unwrap();
    }

    #[test]
    fn vtd_preconditions_sllps_qies_tes_rwbf_and_persistent_mask() {
        assert_eq!(VTD_GSTS_PERSISTENT_MASK, 0x9680_0000);
        let map = test_partition_map();
        let dmar = parse_dmar(&build_dmar(None, 0xFED9_0000)).unwrap();
        let mut mem = MockIommuMem::new(map.pt_pool.hpa);
        let tables =
            build_vtd_static_tables(&mut mem, &map, &dmar, VtdBuildConfig::default()).unwrap();

        // Missing CAP.SLLPS[0] (2 MiB superpages) fails closed with UnsupportedSuperpage.
        let mut no_sllps = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        no_sllps.cap &= !VTD_CAP_SLLPS_2M;
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut no_sllps, &dmar.drhds()[0], &tables, &map, 16),
            Err(IommuError::UnsupportedSuperpage {
                page_size_bits: 21,
                ..
            })
        ));

        // Active TE and QIE are disabled before RTADDR/SRTP/CCMD/IOTLB; RWBF triggers WBF.
        let mut bus = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        bus.cap |= VTD_CAP_RWBF;
        bus.gsts = VTD_GSTS_TES | VTD_GSTS_QIES | 0x007F_FFFF; // include RsvdZ bits 22:0
        let locked =
            program_and_lock_vtd(&mem, &mut bus, &dmar.drhds()[0], &tables, &map, 16).unwrap();
        assert!(locked.is_locked());
        assert_eq!(bus.wbf_writes, 1);
        assert_eq!(bus.last_gcmd & 0x007F_FFFF, 0);
        assert_eq!(bus.last_ccmd, VTD_CCMD_ICC | VTD_CCMD_CIRG_GLOBAL);
        assert_eq!(
            bus.last_iotlb,
            VTD_IOTLB_IVT | VTD_IOTLB_IIRG_GLOBAL | VTD_IOTLB_DR | VTD_IOTLB_DW
        );
        let idx_dis_te = bus.events.iter().position(|&e| e == "disable_te").unwrap();
        let idx_dis_qie = bus.events.iter().position(|&e| e == "disable_qie").unwrap();
        let idx_rtaddr = bus.events.iter().position(|&e| e == "rtaddr").unwrap();
        let idx_wbf = bus.events.iter().position(|&e| e == "wbf").unwrap();
        let idx_ccmd = bus.events.iter().position(|&e| e == "ccmd").unwrap();
        let idx_en_te = bus.events.iter().position(|&e| e == "enable_te").unwrap();
        assert!(idx_dis_te < idx_rtaddr);
        assert!(idx_dis_qie < idx_ccmd);
        assert!(idx_wbf < idx_ccmd);
        assert!(idx_ccmd < idx_en_te);

        // Stuck WBFS times out cleanly.
        let mut stuck_wbf = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        stuck_wbf.cap |= VTD_CAP_RWBF;
        stuck_wbf.stuck_wbfs = true;
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut stuck_wbf, &dmar.drhds()[0], &tables, &map, 8),
            Err(IommuError::MmioTimeout {
                reg_offset: VTD_REG_GSTS,
                expected_mask: 0x0800_0000,
                ..
            })
        ));
    }

    #[test]
    fn amdvi_iasup_event_log_cmdbuf_run_and_ivrs_width_checks() {
        let map = test_partition_map();
        let ivrs = parse_ivrs(&build_ivrs(IVRS_TYPE_IVHD_11, 0xFEB0_0000, None)).unwrap();
        let mut mem = MockIommuMem::new(map.pt_pool.hpa);
        let tables = build_amdvi_static_tables(
            &mut mem,
            &map,
            &ivrs,
            AmdViBuildConfig {
                devtab_pages: 1,
                domain_id: 1,
            },
        )
        .unwrap();

        // Reserved bit 5 set with IASup (bit 6) clear MUST fail closed!
        let mut no_iasup = MockAmdViBus::new(0xFEB0_0000);
        no_iasup.ext_features = 1u64 << 5;
        assert!(matches!(
            program_and_lock_amdvi(&mut mem, &mut no_iasup, &ivrs.ivhds()[0], &tables, &map, 16),
            Err(IommuError::UnsupportedAmdViFeature {
                feature: "IASup",
                ..
            })
        ));

        // EventLogInt set -> rejected.
        let mut evt_int = MockAmdViBus::new(0xFEB0_0000);
        evt_int.event_log_int = true;
        assert!(matches!(
            program_and_lock_amdvi(&mut mem, &mut evt_int, &ivrs.ivhds()[0], &tables, &map, 16),
            Err(IommuError::AmdViStatusError { .. })
        ));

        // EVTLOG_HEAD != EVTLOG_TAIL -> rejected.
        let mut evt_tail = MockAmdViBus::new(0xFEB0_0000);
        evt_tail.inject_event_tail = 16;
        assert!(matches!(
            program_and_lock_amdvi(&mut mem, &mut evt_tail, &ivrs.ivhds()[0], &tables, &map, 16),
            Err(IommuError::AmdViStatusError { value: 16 })
        ));

        // CmdBufRun == 0 (halted command buffer) -> rejected.
        let mut halted = MockAmdViBus::new(0xFEB0_0000);
        halted.halt_cmdbuf = true;
        assert!(matches!(
            program_and_lock_amdvi(&mut mem, &mut halted, &ivrs.ivhds()[0], &tables, &map, 16),
            Err(IommuError::MmioTimeout {
                reg_offset: AMDVI_REG_STATUS,
                expected_mask: AMDVI_STATUS_CMD_BUF_RUN,
                ..
            })
        ));

        // QEMU 8.2.2 IVinfo = 0x2800 (PASize=40, VASize=0 unspecified) is accepted.
        let mut qemu_ivrs = ivrs;
        qemu_ivrs.iv_info = 0x2800;
        assert_eq!(qemu_ivrs.pa_size_bits(), 40);
        assert_eq!(qemu_ivrs.va_size_bits(), 0);
        assert_eq!(validate_ivrs_against_map(&qemu_ivrs, &map), Ok(()));

        // IVRS PASize/VASize narrower than swiotlb.end() -> rejected with direct bit width.
        let mut narrow_pa = ivrs;
        narrow_pa.iv_info = (20u32 << 8) | (48u32 << 15);
        assert!(matches!(
            validate_ivrs_against_map(&narrow_pa, &map),
            Err(IommuError::UnsupportedAddressWidth { width_bits: 20 })
        ));
        let mut narrow_va = ivrs;
        narrow_va.iv_info = (48u32 << 8) | (20u32 << 15);
        assert!(matches!(
            validate_ivrs_against_map(&narrow_va, &map),
            Err(IommuError::UnsupportedAddressWidth { width_bits: 20 })
        ));
    }

    #[test]
    fn verifiers_reject_reserved_and_upper_bits_on_vtd_and_amdvi_entries() {
        let map = test_partition_map();
        let dmar = parse_dmar(&build_dmar(None, 0xFED9_0000)).unwrap();
        let mut vtd_mem = MockIommuMem::new(map.pt_pool.hpa);
        let vtd =
            build_vtd_static_tables(&mut vtd_mem, &map, &dmar, VtdBuildConfig::default()).unwrap();

        // VT-d Root Entry bit 52.
        let orig_root = vtd_mem.read_u64(vtd.root_table_hpa, 0).unwrap();
        vtd_mem
            .write_u64(vtd.root_table_hpa, 0, orig_root | (1u64 << 52))
            .unwrap();
        assert!(matches!(
            verify_vtd_confines_dma_to_swiotlb(&vtd_mem, &vtd, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::InvalidRootEntry { .. }
            ))
        ));
        vtd_mem.write_u64(vtd.root_table_hpa, 0, orig_root).unwrap();

        // VT-d Context Entry bit 52.
        let orig_ctx = vtd_mem.read_u64(vtd.context_table_hpa, 0).unwrap();
        vtd_mem
            .write_u64(vtd.context_table_hpa, 0, orig_ctx | (1u64 << 52))
            .unwrap();
        assert!(matches!(
            verify_vtd_confines_dma_to_swiotlb(&vtd_mem, &vtd, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::InvalidContextEntry { .. }
            ))
        ));
        vtd_mem
            .write_u64(vtd.context_table_hpa, 0, orig_ctx)
            .unwrap();

        // VT-d SL intermediate bit 52.
        let orig_pml4 = vtd_mem.read_u64(vtd.sl_root_hpa, 0).unwrap();
        vtd_mem
            .write_u64(vtd.sl_root_hpa, 0, orig_pml4 | (1u64 << 52))
            .unwrap();
        assert!(matches!(
            verify_vtd_confines_dma_to_swiotlb(&vtd_mem, &vtd, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::InvalidPageTableEntry { .. }
            ))
        ));
        vtd_mem.write_u64(vtd.sl_root_hpa, 0, orig_pml4).unwrap();

        // VT-d SL leaf SNP (bit 11), TM (bit 62), reserved (bit 63).
        let pdpt = orig_pml4 & PHYS_ADDR_MASK_52;
        let pd = vtd_mem.read_u64(pdpt, 0).unwrap() & PHYS_ADDR_MASK_52;
        let pd_idx = ((map.swiotlb.base >> 21) & INDEX_MASK) as usize;
        let orig_leaf = vtd_mem.read_u64(pd, pd_idx * 8).unwrap();
        for bad_bit in [1u64 << 11, 1u64 << 62, 1u64 << 63] {
            vtd_mem
                .write_u64(pd, pd_idx * 8, orig_leaf | bad_bit)
                .unwrap();
            assert!(matches!(
                verify_vtd_confines_dma_to_swiotlb(&vtd_mem, &vtd, &map),
                Err(IommuError::Confinement(
                    ConfinementViolation::InvalidPageTableEntry { .. }
                ))
            ));
        }
        vtd_mem.write_u64(pd, pd_idx * 8, orig_leaf).unwrap();

        // AMD-Vi v1 PT entry FC/U (bit 52), reserved (bit 63), bit 2.
        let ivrs = parse_ivrs(&build_ivrs(IVRS_TYPE_IVHD_11, 0xFEB0_0000, None)).unwrap();
        let mut amd_mem = MockIommuMem::new(map.pt_pool.hpa);
        let amd = build_amdvi_static_tables(
            &mut amd_mem,
            &map,
            &ivrs,
            AmdViBuildConfig {
                devtab_pages: 1,
                domain_id: 1,
            },
        )
        .unwrap();
        let orig_l4 = amd_mem.read_u64(amd.io_pt_root_hpa, 0).unwrap();
        for bad_bit in [1u64 << 2, 1u64 << 52, 1u64 << 63] {
            amd_mem
                .write_u64(amd.io_pt_root_hpa, 0, orig_l4 | bad_bit)
                .unwrap();
            assert!(matches!(
                verify_amdvi_confines_dma_to_swiotlb(&amd_mem, &amd, &map),
                Err(IommuError::Confinement(
                    ConfinementViolation::InvalidPageTableEntry { .. }
                ))
            ));
        }
        amd_mem.write_u64(amd.io_pt_root_hpa, 0, orig_l4).unwrap();
    }

    // Independent test-only hardware table walkers (never share logic with production verifiers).
    fn oracle_vtd_translate(
        mem: &MockIommuMem,
        root_hpa: u64,
        levels: VtdPageTableLevels,
        bus: u8,
        devfn: u8,
        iova: u64,
        write: bool,
    ) -> Option<u64> {
        let r_lo = mem.read_u64(root_hpa, usize::from(bus) * 16).ok()?;
        if (r_lo & 1) == 0 {
            return None;
        }
        let ctx = r_lo & 0x000F_FFFF_FFFF_F000;
        let c_lo = mem.read_u64(ctx, usize::from(devfn) * 16).ok()?;
        if (c_lo & 1) == 0 || ((c_lo >> 2) & 0b11) != 0 {
            return None;
        }
        let mut table = c_lo & 0x000F_FFFF_FFFF_F000;
        let mut lvl = levels.count();
        loop {
            let shift = 12 + (u32::from(lvl) - 1) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let pte = mem.read_u64(table, idx * 8).ok()?;
            let perm_ok = if write {
                (pte & 0b10) != 0
            } else {
                (pte & 0b01) != 0
            };
            if !perm_ok {
                return None;
            }
            if lvl == 1 || ((lvl == 2 || lvl == 3) && (pte & (1 << 7)) != 0) {
                let mask = (1u64 << shift) - 1;
                return Some((pte & 0x000F_FFFF_FFFF_F000 & !mask) | (iova & mask));
            }
            table = pte & 0x000F_FFFF_FFFF_F000;
            lvl -= 1;
        }
    }

    fn oracle_amdvi_translate(
        mem: &MockIommuMem,
        devtab_hpa: u64,
        devtab_pages: usize,
        device_id: u16,
        iova: u64,
        write: bool,
    ) -> Option<u64> {
        let page = usize::from(device_id) / 128;
        if page >= devtab_pages {
            return None;
        }
        let slot = usize::from(device_id) % 128;
        let w0 = mem
            .read_u64(devtab_hpa + (page as u64) * 4096, slot * 32)
            .ok()?;
        if (w0 & 0b11) != 0b11 || ((w0 >> 9) & 0b111) != 4 {
            return None;
        }
        let mut table = w0 & 0x000F_FFFF_FFFF_F000;
        let mut lvl = 4u8;
        loop {
            let shift = 12 + (u32::from(lvl) - 1) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let pte = mem.read_u64(table, idx * 8).ok()?;
            if (pte & 1) == 0 {
                return None;
            }
            let perm_ok = if write {
                (pte & (1 << 62)) != 0
            } else {
                (pte & (1 << 61)) != 0
            };
            if !perm_ok {
                return None;
            }
            let nl = (pte >> 9) & 0b111;
            if nl == 0 {
                let mask = (1u64 << shift) - 1;
                return Some((pte & 0x000F_FFFF_FFFF_F000 & !mask) | (iova & mask));
            }
            if nl == 7 && lvl == 2 && (pte & 0x000F_F000) == 0x000F_F000 && (pte & (1 << 20)) == 0 {
                let mask = (1u64 << 21) - 1;
                return Some((pte & 0x000F_FFFF_FFFF_F000 & !mask) | (iova & mask));
            }
            table = pte & 0x000F_FFFF_FFFF_F000;
            lvl -= 1;
        }
    }

    #[test]
    fn independent_translate_oracle_probe_matrix_vtd_and_amdvi() {
        let map = test_partition_map();
        let sw_start = map.swiotlb.base;
        let sw_last = map.swiotlb.end().unwrap() - 1;
        let allow_probes = [sw_start, sw_start + 4096, sw_last];
        let deny_probes = [
            sw_start - 4096,
            sw_last + 1,
            map.hv_reserved.base,
            map.pt_pool.hpa.base,
            map.p0_slice().unwrap().hpa.base,
            map.partition(1).unwrap().hpa.base,
        ];
        let bdfs: [u16; 4] = [0x0000, 0x0010, 0x0100, 0xFFFF];

        // VT-d probe matrix.
        let dmar = parse_dmar(&build_dmar(None, 0xFED9_0000)).unwrap();
        let mut vtd_mem = MockIommuMem::new(map.pt_pool.hpa);
        let vtd =
            build_vtd_static_tables(&mut vtd_mem, &map, &dmar, VtdBuildConfig::default()).unwrap();
        for bdf in bdfs {
            let bus = (bdf >> 8) as u8;
            let devfn = bdf as u8;
            for write in [false, true] {
                for addr in allow_probes {
                    assert_eq!(
                        oracle_vtd_translate(
                            &vtd_mem,
                            vtd.root_table_hpa,
                            vtd.levels,
                            bus,
                            devfn,
                            addr,
                            write
                        ),
                        Some(addr)
                    );
                }
                for addr in deny_probes {
                    assert_eq!(
                        oracle_vtd_translate(
                            &vtd_mem,
                            vtd.root_table_hpa,
                            vtd.levels,
                            bus,
                            devfn,
                            addr,
                            write
                        ),
                        None
                    );
                }
            }
        }

        // Full AMD-Vi probe matrix (including BDF 0xFFFF).
        let ivrs = parse_ivrs(&build_ivrs(IVRS_TYPE_IVHD_11, 0xFEB0_0000, None)).unwrap();
        let mut amd_mem = MockIommuMem::new(map.pt_pool.hpa);
        let amd = build_amdvi_static_tables(&mut amd_mem, &map, &ivrs, AmdViBuildConfig::default())
            .unwrap();
        for bdf in bdfs {
            for write in [false, true] {
                for addr in allow_probes {
                    assert_eq!(
                        oracle_amdvi_translate(
                            &amd_mem,
                            amd.devtab_base_hpa,
                            amd.devtab_pages,
                            bdf,
                            addr,
                            write
                        ),
                        Some(addr)
                    );
                }
                for addr in deny_probes {
                    assert_eq!(
                        oracle_amdvi_translate(
                            &amd_mem,
                            amd.devtab_base_hpa,
                            amd.devtab_pages,
                            bdf,
                            addr,
                            write
                        ),
                        None
                    );
                }
            }
        }
    }

    #[test]
    fn ivrs_deduplicates_same_segment_and_base_preferring_highest_type() {
        let len_10 = 24usize;
        let len_11 = 40usize;
        let mut buf = vec![0u8; IVRS_HEADER_LEN + len_10 + len_11];
        buf[36..40].copy_from_slice(&((48u32 << 8) | (48u32 << 15)).to_le_bytes());

        let o10 = IVRS_HEADER_LEN;
        buf[o10] = IVRS_TYPE_IVHD_10;
        buf[o10 + 2..o10 + 4].copy_from_slice(&(len_10 as u16).to_le_bytes());
        buf[o10 + 8..o10 + 16].copy_from_slice(&0xFEB0_0000u64.to_le_bytes());

        let o11 = o10 + len_10;
        buf[o11] = IVRS_TYPE_IVHD_11;
        buf[o11 + 2..o11 + 4].copy_from_slice(&(len_11 as u16).to_le_bytes());
        buf[o11 + 8..o11 + 16].copy_from_slice(&0xFEB0_0000u64.to_le_bytes());
        buf[o11 + 24..o11 + 32].copy_from_slice(&0x29D3u64.to_le_bytes());

        finalize_sdt(&mut buf, IVRS_SIGNATURE, 2);
        let ivrs = parse_ivrs(&buf).unwrap();
        assert_eq!(ivrs.ivhds().len(), 1);
        assert_eq!(ivrs.ivhds()[0].ivhd_type, IVRS_TYPE_IVHD_11);
        assert_eq!(ivrs.ivhds()[0].efr_image, 0x29D3);
    }

    #[test]
    fn program_and_lock_all_vtd_and_amdvi_multi_unit_and_mutant_killers() {
        let map = test_partition_map();
        let dmar = parse_dmar(&build_dmar(None, 0xFED9_0000)).unwrap();
        let mut mem = MockIommuMem::new(map.pt_pool.hpa);
        let tables =
            build_vtd_static_tables(&mut mem, &map, &dmar, VtdBuildConfig::default()).unwrap();

        // Tampered table rejected by program_and_lock_vtd (kills skip-verify mutant).
        let orig_root = mem.read_u64(tables.root_table_hpa, 0).unwrap();
        mem.write_u64(tables.root_table_hpa, 0, 0).unwrap();
        let mut bus = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        assert!(program_and_lock_vtd(&mem, &mut bus, &dmar.drhds()[0], &tables, &map, 16).is_err());
        mem.write_u64(tables.root_table_hpa, 0, orig_root).unwrap();

        // Swiotlb mismatch rejected.
        let mut bad_sw = tables;
        bad_sw.swiotlb = HpaRange::new(0x00A0_0000, 32 * 1024 * 1024);
        assert!(matches!(
            verify_vtd_confines_dma_to_swiotlb(&mem, &bad_sw, &map),
            Err(IommuError::SwiotlbMismatch { .. })
        ));

        // RTADDR readback mismatch, zero CAIG/IAIG, FSTS error, domain_id >= ND, narrow MGAW, stuck CCMD/TES.
        let mut rb_bad = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        rb_bad.rtaddr_readback_override = Some(0x1234_0000);
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut rb_bad, &dmar.drhds()[0], &tables, &map, 16),
            Err(IommuError::InvalidVtdInvalidation {
                reg_offset: VTD_REG_RTADDR,
                ..
            })
        ));
        let mut caig_zero = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        caig_zero.ccmd_caig = 0;
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut caig_zero, &dmar.drhds()[0], &tables, &map, 16),
            Err(IommuError::InvalidVtdInvalidation {
                reg_offset: VTD_REG_CCMD,
                ..
            })
        ));
        let mut iaig_zero = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        iaig_zero.iotlb_iaig = 0;
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut iaig_zero, &dmar.drhds()[0], &tables, &map, 16),
            Err(IommuError::InvalidVtdInvalidation { .. })
        ));
        let mut fsts_bad = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        fsts_bad.fsts = Some(1 << 1);
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut fsts_bad, &dmar.drhds()[0], &tables, &map, 16),
            Err(IommuError::VtdFaultStatus { fsts: 2 })
        ));
        let mut fsts_none = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        fsts_none.fsts = None;
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut fsts_none, &dmar.drhds()[0], &tables, &map, 16),
            Err(IommuError::MmioReadFailed { addr }) if addr == 0xFED9_0000 + VTD_REG_FSTS
        ));
        let mut no_drd_dwd = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        no_drd_dwd.cap &= !(VTD_CAP_DRD | VTD_CAP_DWD);
        assert!(
            program_and_lock_vtd(&mem, &mut no_drd_dwd, &dmar.drhds()[0], &tables, &map, 16)
                .is_ok()
        );
        assert_eq!(no_drd_dwd.last_iotlb & (VTD_IOTLB_DR | VTD_IOTLB_DW), 0);

        let mut narrow_mgaw = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        narrow_mgaw.cap = (narrow_mgaw.cap & !(0x3F << 16)) | (19u64 << 16); // MGAW=20
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut narrow_mgaw, &dmar.drhds()[0], &tables, &map, 16),
            Err(IommuError::UnsupportedAddressWidth { width_bits: 20 })
        ));
        let mut stuck_ccmd = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        stuck_ccmd.stuck_ccmd = true;
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut stuck_ccmd, &dmar.drhds()[0], &tables, &map, 4),
            Err(IommuError::MmioTimeout {
                reg_offset: VTD_REG_CCMD,
                ..
            })
        ));
        let mut stuck_tes = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL);
        stuck_tes.stuck_tes = true;
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut stuck_tes, &dmar.drhds()[0], &tables, &map, 4),
            Err(IommuError::MmioTimeout {
                reg_offset: VTD_REG_GSTS,
                ..
            })
        ));
        let mut high_did = tables;
        high_did.domain_id = 300;
        let orig_chi = mem.read_u64(tables.context_table_hpa, 8).unwrap();
        let new_chi = (orig_chi & !0xFFFF00) | (300u64 << 8);
        for devfn in 0..VTD_CONTEXT_ENTRIES {
            mem.write_u64(tables.context_table_hpa, devfn * 16 + 8, new_chi)
                .unwrap();
        }
        let mut bus_nd = MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL); // ND=256
        assert!(matches!(
            program_and_lock_vtd(&mem, &mut bus_nd, &dmar.drhds()[0], &high_did, &map, 16),
            Err(IommuError::InvalidDomainId { domain_id: 300 })
        ));
        for devfn in 0..VTD_CONTEXT_ENTRIES {
            mem.write_u64(tables.context_table_hpa, devfn * 16 + 8, orig_chi)
                .unwrap();
        }

        // program_and_lock_all_vtd unit-count mismatch + success.
        let mut empty_buses: [MockVtdBus; 0] = [];
        assert!(matches!(
            program_and_lock_all_vtd(&mem, &mut empty_buses, &dmar, &tables, &map, 16),
            Err(IommuError::UnitCountMismatch {
                expected: 1,
                actual: 0
            })
        ));
        let mut one_bus = [MockVtdBus::new(0xFED9_0000, VTD_CAP_SAGAW_4LEVEL)];
        let set = program_and_lock_all_vtd(&mem, &mut one_bus, &dmar, &tables, &map, 16).unwrap();
        assert_eq!(set.len(), 1);
        assert!(set.get(0).unwrap().is_locked());

        // AMD-Vi: canonical NextLevel=0 L2 leaf accepted by verifier & oracle; DTE V=0/TV=0/Mode!=4 rejected.
        let ivrs = parse_ivrs(&build_ivrs(IVRS_TYPE_IVHD_11, 0xFEB0_0000, None)).unwrap();
        let mut amem = MockIommuMem::new(map.pt_pool.hpa);
        let atables = build_amdvi_static_tables(
            &mut amem,
            &map,
            &ivrs,
            AmdViBuildConfig {
                devtab_pages: 1,
                domain_id: 1,
            },
        )
        .unwrap();
        let l3 = amem.read_u64(atables.io_pt_root_hpa, 0).unwrap() & PHYS_ADDR_MASK_52;
        let l2 = amem.read_u64(l3, 0).unwrap() & PHYS_ADDR_MASK_52;
        let pd_idx = ((map.swiotlb.base >> 21) & INDEX_MASK) as usize;
        let canonical_2m =
            (map.swiotlb.base & PHYS_ADDR_MASK_52) | AMDVI_PTE_PR | AMDVI_PTE_IR | AMDVI_PTE_IW;
        let saved_leaf = amem.read_u64(l2, pd_idx * 8).unwrap();
        amem.write_u64(l2, pd_idx * 8, canonical_2m).unwrap();
        assert!(verify_amdvi_confines_dma_to_swiotlb(&amem, &atables, &map).is_ok());
        assert_eq!(
            oracle_amdvi_translate(
                &amem,
                atables.devtab_base_hpa,
                1,
                0,
                map.swiotlb.base + 123,
                true
            ),
            Some(map.swiotlb.base + 123)
        );
        // Non-identity leaf rejected.
        let non_id = ((map.swiotlb.base + LARGE_PAGE_SIZE_U64) & PHYS_ADDR_MASK_52)
            | AMDVI_PTE_PR
            | AMDVI_PTE_IR
            | AMDVI_PTE_IW;
        amem.write_u64(l2, pd_idx * 8, non_id).unwrap();
        assert!(matches!(
            verify_amdvi_confines_dma_to_swiotlb(&amem, &atables, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::InvalidLeafTarget { .. }
            ))
        ));
        amem.write_u64(l2, pd_idx * 8, saved_leaf).unwrap();

        // DTE V=0, TV=0, Mode!=4.
        let orig_dte0 = amem.read_u64(atables.devtab_base_hpa, 0).unwrap();
        for (bad, reason) in [
            (orig_dte0 & !AMDVI_DTE_V, "V=0"),
            (orig_dte0 & !AMDVI_DTE_TV, "TV=0"),
            (orig_dte0 & !AMDVI_DTE_MODE_MASK, "Mode!=4"),
        ] {
            amem.write_u64(atables.devtab_base_hpa, 0, bad).unwrap();
            assert!(matches!(
                verify_amdvi_confines_dma_to_swiotlb(&amem, &atables, &map),
                Err(IommuError::Confinement(ConfinementViolation::InvalidDte {
                    reason: r,
                    ..
                })) if r == reason
            ));
        }
        amem.write_u64(atables.devtab_base_hpa, 0, orig_dte0)
            .unwrap();

        // program_and_lock_all_amdvi.
        let mut amd_buses = [MockAmdViBus::new(0xFEB0_0000)];
        let aset = program_and_lock_all_amdvi(&mut amem, &mut amd_buses, &ivrs, &atables, &map, 16)
            .unwrap();
        assert_eq!(aset.len(), 1);
        assert!(aset.get(0).unwrap().is_locked());

        // Table frame in partition RAM rejected by allocator/verifier.
        let mut bad_tbl = atables;
        bad_tbl.evtlog_hpa = map.partition(1).unwrap().hpa.base;
        assert!(matches!(
            verify_amdvi_confines_dma_to_swiotlb(&amem, &bad_tbl, &map),
            Err(IommuError::Confinement(
                ConfinementViolation::InvalidTableFrameAddr { .. }
            ))
        ));

        // SeenRoots overflow returns Err instead of double-counting.
        let mut seen = SeenRoots::<2>::new();
        assert_eq!(seen.insert(0x1000), Ok(true));
        assert_eq!(seen.insert(0x1000), Ok(false));
        assert_eq!(seen.insert(0x2000), Ok(true));
        assert_eq!(seen.insert(0x3000), Err(IommuError::RootCacheOverflow));
    }
}
