//! Discard-after-boot UEFI memory-map and ACPI (`MADT`, `MCFG`, `DMAR`) loader
//! for bare-metal `cvm-hv` (`HV25-uefi-acpi-loader`, design §2.2).
//!
//! This module is `#![no_std]`, zero-heap, and `#![forbid(unsafe_code)]`. All
//! physical-memory reads flow through the caller-supplied [`AcpiTableReader`]
//! trait, and [`BootPlatformSession::discard_boot_tables`] consumes that reader
//! by value so the resulting [`DiscardedBootPlatform`] /
//! [`BareMetalPlatformInfo`] retains zero pointers or borrows to UEFI Boot
//! Services or reclaimable ACPI memory.
//!
//! MADT parsing reuses `HV05` constants and [`crate::smp::acpi_checksum_valid`]
//! / [`crate::smp::select_secondary_apic_id`] directly without duplicating
//! checksum or APIC-selection logic.
//!
//! AMD-Vi (`IVRS`) note: [`IVRS_SIGNATURE`] is recognized as a presence flag
//! ([`AcpiTablesSummary::ivrs_present`]) so `HV26` (`static_iommu`) can detect
//! AMD-Vi platforms without bloating this loader with an unrequested IVRS parser.

#![forbid(unsafe_code)]

use core::fmt;

use hv_abi::PAGE_SIZE;

use crate::partition_map::MAX_HPA_END;
pub use crate::smp::{
    acpi_checksum_valid, select_secondary_apic_id, ACPI_LAPIC_FLAG_ENABLED,
    ACPI_LAPIC_FLAG_ONLINE_CAPABLE, ACPI_MADT_TYPE_LOCAL_APIC, MADT_HEADER_LEN, MADT_SIGNATURE,
    MAX_CORES, RSDP_SIGNATURE, SDT_HEADER_LEN,
};

/// ACPI RSDT 4-byte signature (`"RSDT"`).
pub const RSDT_SIGNATURE: [u8; 4] = *b"RSDT";

/// ACPI XSDT 4-byte signature (`"XSDT"`).
pub const XSDT_SIGNATURE: [u8; 4] = *b"XSDT";

/// ACPI MCFG 4-byte signature (`"MCFG"`).
pub const MCFG_SIGNATURE: [u8; 4] = *b"MCFG";

/// ACPI DMAR 4-byte signature (`"DMAR"`).
pub const DMAR_SIGNATURE: [u8; 4] = *b"DMAR";

/// ACPI AMD-Vi IVRS 4-byte signature (`"IVRS"`), detected as a presence flag for `HV26`.
pub const IVRS_SIGNATURE: [u8; 4] = *b"IVRS";

/// Pseudo-table tag used in [`UefiAcpiError`] for RSDP validation failures.
pub const RSDP_ERROR_TAG: [u8; 4] = *b"RSDP";

/// Pseudo-table tag used in [`UefiAcpiError`] for UEFI memory-map failures.
pub const UEFI_MMAP_ERROR_TAG: [u8; 4] = *b"MMAP";

/// RSDP v1 (ACPI 1.0) byte length.
pub const RSDP_V1_LEN: usize = 20;

/// Minimum RSDP v2+ (ACPI 2.0+) byte length.
pub const RSDP_V2_MIN_LEN: usize = 36;

/// Maximum accepted RSDP v2+ extended length.
pub const RSDP_V2_MAX_LEN: usize = 1024;

/// ACPI MCFG fixed header byte length (`36` SDT header + `8` reserved bytes).
pub const MCFG_HEADER_LEN: usize = 44;

/// Byte length of each MCFG PCIe ECAM configuration space allocation entry.
pub const MCFG_ALLOC_ENTRY_LEN: usize = 16;

/// ACPI DMAR fixed header byte length (`36` SDT header + `1` HAW + `1` flags + `10` reserved).
pub const DMAR_HEADER_LEN: usize = 48;

/// Maximum accepted byte length for any single ACPI SDT table (`64 KiB`).
pub const MAX_ACPI_TABLE_LEN: usize = 65_536;

/// Maximum number of SDT pointer entries walked inside RSDT/XSDT.
pub const MAX_SDT_ENTRIES: usize = 256;

/// PCIe ECAM MMIO bytes per PCI bus (`32` devices * `8` functions * `4 KiB` = `1 MiB`).
pub const ECAM_BYTES_PER_BUS: u64 = 1 << 20;

/// Maximum UEFI `EFI_MEMORY_DESCRIPTOR` size accepted during validation.
pub const MAX_UEFI_DESCRIPTOR_SIZE: usize = 4096;

/// Minimum UEFI `EFI_MEMORY_DESCRIPTOR` size (ACPI/UEFI v1 layout).
pub const MIN_UEFI_DESCRIPTOR_SIZE: usize = 40;

/// Supported UEFI `EFI_MEMORY_DESCRIPTOR` format version.
pub const UEFI_MEMORY_DESCRIPTOR_VERSION: u32 = 1;

/// ACPI MADT ICS type: I/O APIC (`1`).
pub const ACPI_MADT_TYPE_IO_APIC: u8 = 1;

/// ACPI MADT ICS type: Interrupt Source Override (`2`).
pub const ACPI_MADT_TYPE_INT_SRC_OVERRIDE: u8 = 2;

/// ACPI MADT ICS type: Local APIC Address Override (`5`).
pub const ACPI_MADT_TYPE_LAPIC_ADDR_OVERRIDE: u8 = 5;

/// ACPI MADT ICS type: Processor Local x2APIC (`9`).
pub const ACPI_MADT_TYPE_LOCAL_X2APIC: u8 = 9;

/// ACPI MADT flags bit 0: Dual-8259 PICs are installed (`PCAT_COMPAT`).
pub const ACPI_MADT_FLAG_PCAT_COMPAT: u32 = 1 << 0;

/// Intel VT-d DMAR header flag bit 0: `INTR_REMAP`.
pub const DMAR_FLAG_INTR_REMAP: u8 = 1 << 0;

/// Intel VT-d DMAR header flag bit 1: `X2APIC_OPT_OUT`.
pub const DMAR_FLAG_X2APIC_OPT_OUT: u8 = 1 << 1;

/// Intel VT-d DMAR header flag bit 2: `DMA_CTRL_PLATFORM_OPT_IN_FLAG`.
pub const DMAR_FLAG_DMA_CTRL_PLATFORM_OPT_IN: u8 = 1 << 2;

/// Intel VT-d DMAR remapping structure type: Hardware Unit Definition (`DRHD`).
pub const DMAR_STRUCT_TYPE_DRHD: u16 = 0;

/// Intel VT-d DMAR remapping structure type: Reserved Memory Region Reporting (`RMRR`).
pub const DMAR_STRUCT_TYPE_RMRR: u16 = 1;

/// Intel VT-d DRHD flag bit 0: `INCLUDE_PCI_ALL`.
pub const DRHD_FLAG_INCLUDE_PCI_ALL: u8 = 1 << 0;

/// Fixed byte size of an Intel VT-d `DRHD` register aperture (`4 KiB`).
pub const DRHD_REGISTER_SIZE: u64 = PAGE_SIZE;

/// Intel VT-d Device Scope type: PCI Endpoint Device (`1`).
pub const DMAR_SCOPE_PCI_ENDPOINT: u8 = 1;

/// Intel VT-d Device Scope type: PCI Sub-hierarchy (`2`).
pub const DMAR_SCOPE_PCI_SUB_HIERARCHY: u8 = 2;

/// Intel VT-d Device Scope type: I/O APIC (`3`).
pub const DMAR_SCOPE_IOAPIC: u8 = 3;

/// Intel VT-d Device Scope type: `MSI_CAPABLE_HPET` (`4`).
pub const DMAR_SCOPE_MSI_CAPABLE_HPET: u8 = 4;

/// Intel VT-d Device Scope type: `ACPI_NAMESPACE_DEVICE` (`5`).
pub const DMAR_SCOPE_ACPI_NAMESPACE: u8 = 5;

/// Fixed capacity for owned UEFI memory-map entries.
pub const MAX_UEFI_MMAP_ENTRIES: usize = 128;

/// Fixed capacity for enabled xAPIC and x2APIC entries in [`MadtSummary`].
pub const MAX_MADT_APICS: usize = MAX_CORES;

/// Fixed capacity for I/O APIC entries in [`MadtSummary`].
pub const MAX_IO_APICS: usize = 8;

/// Fixed capacity for Interrupt Source Override entries in [`MadtSummary`].
pub const MAX_INTERRUPT_OVERRIDES: usize = 24;

/// Fixed capacity for PCIe ECAM allocation entries in [`McfgSummary`].
pub const MAX_MCFG_ENTRIES: usize = 16;

/// Fixed capacity for Intel VT-d `DRHD` units in [`DmarSummary`].
pub const MAX_DMAR_DRHDS: usize = 8;

/// Fixed capacity for Intel VT-d `RMRR` regions in [`DmarSummary`].
pub const MAX_DMAR_RMRRS: usize = 8;

/// Fixed capacity for device-scope entries per `DRHD` or `RMRR` structure.
pub const MAX_DMAR_DEVICE_SCOPES: usize = 8;

/// Fixed capacity for `(device, function)` PCI path hops per [`DmarDeviceScope`].
pub const MAX_DMAR_SCOPE_PATH: usize = 8;

const PAGE_SIZE_U64: u64 = PAGE_SIZE;
const PAGE_MASK_U64: u64 = PAGE_SIZE_U64 - 1;

/// Compile-time proof that a summary type owns all its state (no borrowed boot-table references).
const fn assert_owned_static<T: 'static + Send + Sync>() {}

/// UEFI memory region types defined by UEFI Specification §7.2.
pub mod uefi_mem_type {
    /// Reserved memory not usable by the OS/hypervisor.
    pub const RESERVED: u32 = 0;
    /// Code pages of the loaded UEFI application.
    pub const LOADER_CODE: u32 = 1;
    /// Data pages of the loaded UEFI application.
    pub const LOADER_DATA: u32 = 2;
    /// Boot Services driver code (reclaimable after `ExitBootServices`).
    pub const BOOT_SERVICES_CODE: u32 = 3;
    /// Boot Services driver data (reclaimable after `ExitBootServices`).
    pub const BOOT_SERVICES_DATA: u32 = 4;
    /// Runtime Services driver code.
    pub const RUNTIME_SERVICES_CODE: u32 = 5;
    /// Runtime Services driver data.
    pub const RUNTIME_SERVICES_DATA: u32 = 6;
    /// Free conventional RAM.
    pub const CONVENTIONAL: u32 = 7;
    /// Memory with detected errors.
    pub const UNUSABLE: u32 = 8;
    /// ACPI tables reclaimable once parsed by [`crate::uefi_acpi`].
    pub const ACPI_RECLAIM: u32 = 9;
    /// ACPI Non-Volatile-Sleeping memory (must be preserved).
    pub const ACPI_NVS: u32 = 10;
    /// Memory-mapped I/O region.
    pub const MMIO: u32 = 11;
    /// Memory-mapped I/O port space.
    pub const MMIO_PORT_SPACE: u32 = 12;
    /// Processor PAL code region.
    pub const PAL_CODE: u32 = 13;
    /// Persistent memory region.
    pub const PERSISTENT: u32 = 14;
    /// Unaccepted memory region (confidential VMs).
    pub const UNACCEPTED: u32 = 15;
}

/// Errors produced by UEFI memory-map and ACPI table validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UefiAcpiError {
    /// SDT signature did not match the expected 4-byte tag.
    BadSignature {
        /// Expected 4-byte ASCII signature.
        expected: [u8; 4],
        /// Observed 4-byte signature.
        actual: [u8; 4],
    },
    /// RSDP 8-byte signature did not equal `"RSD PTR "`.
    BadRsdpSignature,
    /// Primary ACPI table or RSDP v1 checksum failed.
    BadChecksum {
        /// Table signature tag (or [`RSDP_ERROR_TAG`]).
        table: [u8; 4],
    },
    /// RSDP v2+ extended checksum failed.
    BadExtendedChecksum,
    /// Unsupported RSDP revision (e.g., reserved revision `1`).
    UnsupportedRsdpRevision(u8),
    /// Unsupported UEFI memory descriptor version.
    UnsupportedUefiDescriptorVersion(u32),
    /// Input buffer was shorter than the required header or declared table length.
    Truncated {
        /// Table signature tag.
        table: [u8; 4],
    },
    /// Declared header/table/descriptor length violated spec or cap bounds.
    InvalidLength {
        /// Table signature tag.
        table: [u8; 4],
        /// Rejected byte length.
        length: usize,
    },
    /// A sub-structure entry inside a table was malformed.
    InvalidEntry {
        /// Table signature tag.
        table: [u8; 4],
        /// Sub-structure type identifier.
        entry_type: u16,
    },
    /// Physical address range was unaligned, inverted, zero, or exceeded 52-bit HPA bounds.
    InvalidAddressRange {
        /// Table signature tag.
        table: [u8; 4],
        /// Range start address.
        base: u64,
        /// Range end (exclusive) or limit address.
        end: u64,
    },
    /// Two entries in the same table described overlapping ranges.
    OverlappingRange {
        /// Table signature tag.
        table: [u8; 4],
    },
    /// RSDT/XSDT contained more than one table with the same signature.
    DuplicateTable([u8; 4]),
    /// Two `DRHD` units in the same PCI segment both set `INCLUDE_PCI_ALL`.
    DuplicateIncludePciAll {
        /// PCI segment group number.
        segment: u16,
    },
    /// RSDT/XSDT entry pointed back to the root table or repeated a previously visited address.
    SdtCycle {
        /// Offending physical table address.
        phys_addr: u64,
    },
    /// RSDP contained neither a usable XSDT nor RSDT physical address.
    MissingRootSdt,
    /// [`AcpiTableReader::read_bytes`] failed to read a requested physical region.
    TableReadFailed {
        /// Physical start address.
        phys_addr: u64,
        /// Requested byte length.
        len: usize,
    },
    /// RSDT/XSDT contained more entries than [`MAX_SDT_ENTRIES`].
    TooManySdtEntries(usize),
    /// Parsed entries exceeded a fixed-capacity owned array.
    CapacityExceeded {
        /// Table signature tag.
        table: [u8; 4],
        /// Maximum supported entry count.
        limit: usize,
    },
    /// UEFI memory map had zero/misaligned descriptor size or invalid map length.
    InvalidUefiMemoryMap,
}

impl fmt::Display for UefiAcpiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadSignature { expected, actual } => {
                write!(
                    f,
                    "ACPI signature mismatch: expected {:?}, got {:?}",
                    expected, actual
                )
            }
            Self::BadRsdpSignature => f.write_str("bad RSDP signature"),
            Self::BadChecksum { table } => write!(f, "bad ACPI checksum for {:?}", table),
            Self::BadExtendedChecksum => f.write_str("bad RSDP extended checksum"),
            Self::UnsupportedRsdpRevision(rev) => write!(f, "unsupported RSDP revision {rev}"),
            Self::UnsupportedUefiDescriptorVersion(ver) => {
                write!(f, "unsupported UEFI memory descriptor version {ver}")
            }
            Self::Truncated { table } => write!(f, "truncated table {:?}", table),
            Self::InvalidLength { table, length } => {
                write!(f, "invalid length {length} for {:?}", table)
            }
            Self::InvalidEntry { table, entry_type } => {
                write!(f, "invalid entry type {entry_type} in {:?}", table)
            }
            Self::InvalidAddressRange { table, base, end } => {
                write!(
                    f,
                    "invalid physical range [{base:#x}, {end:#x}] in {:?}",
                    table
                )
            }
            Self::OverlappingRange { table } => {
                write!(f, "overlapping range in {:?}", table)
            }
            Self::DuplicateTable(sig) => write!(f, "duplicate ACPI table {:?}", sig),
            Self::DuplicateIncludePciAll { segment } => {
                write!(f, "duplicate DRHD INCLUDE_PCI_ALL in PCI segment {segment}")
            }
            Self::SdtCycle { phys_addr } => {
                write!(f, "SDT cycle or duplicate pointer at {phys_addr:#x}")
            }
            Self::MissingRootSdt => f.write_str("RSDP has no usable RSDT or XSDT address"),
            Self::TableReadFailed { phys_addr, len } => {
                write!(f, "failed to read {len} bytes at physical {phys_addr:#x}")
            }
            Self::TooManySdtEntries(count) => {
                write!(f, "SDT has {count} entries (max {MAX_SDT_ENTRIES})")
            }
            Self::CapacityExceeded { table, limit } => {
                write!(f, "{:?} exceeded fixed capacity {limit}", table)
            }
            Self::InvalidUefiMemoryMap => f.write_str("invalid UEFI memory map geometry"),
        }
    }
}

impl core::error::Error for UefiAcpiError {}

/// Safe physical-memory reader seam used strictly during boot discovery.
///
/// Implementors map or expose firmware table bytes for the duration of
/// [`BootPlatformSession::discover`]. The reader is dropped inside
/// [`BootPlatformSession::discard_boot_tables`].
pub trait AcpiTableReader {
    /// Returns a slice of `len` bytes starting at `phys_addr`, or `None` if unreadable.
    fn read_bytes(&self, phys_addr: u64, len: usize) -> Option<&[u8]>;
}

/// Validated root SDT pointer kind extracted from RSDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootSdtKind {
    /// 32-bit pointer table (`"RSDT"`).
    Rsdt,
    /// 64-bit pointer table (`"XSDT"`).
    Xsdt,
}

/// Parsed ACPI RSDP summary (zero retained references).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsdpInfo {
    /// RSDP revision (`0` for ACPI 1.0, `>= 2` for ACPI 2.0+).
    pub revision: u8,
    /// 6-byte ASCII OEM identifier.
    pub oem_id: [u8; 6],
    /// Selected root SDT kind (`XSDT` preferred when `revision >= 2` and `xsdt_addr != 0`).
    pub root_kind: RootSdtKind,
    /// Physical address of the selected root SDT.
    pub root_sdt_phys: u64,
}

/// Owned summary of one UEFI memory descriptor (`EFI_MEMORY_DESCRIPTOR`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UefiMemoryDescriptor {
    /// UEFI memory type constant (see [`uefi_mem_type`]).
    pub memory_type: u32,
    /// Page-aligned physical start address.
    pub physical_start: u64,
    /// Length in 4 KiB pages (always `>= 1`).
    pub number_of_pages: u64,
    /// UEFI memory attribute bitmask.
    pub attribute: u64,
}

impl UefiMemoryDescriptor {
    /// Returns the byte length of this region, checked against `u64` overflow.
    #[must_use]
    pub const fn byte_len(&self) -> Option<u64> {
        self.number_of_pages.checked_mul(PAGE_SIZE_U64)
    }

    /// Returns the exclusive physical end address of this region.
    #[must_use]
    pub const fn physical_end(&self) -> Option<u64> {
        match self.byte_len() {
            Some(len) => self.physical_start.checked_add(len),
            None => None,
        }
    }

    /// Returns `true` if this region is `BootServicesCode` or `BootServicesData`.
    #[must_use]
    pub const fn is_boot_services_reclaimable(&self) -> bool {
        matches!(
            self.memory_type,
            uefi_mem_type::BOOT_SERVICES_CODE | uefi_mem_type::BOOT_SERVICES_DATA
        )
    }

    /// Returns `true` if this region is `ACPIReclaimMemory`.
    #[must_use]
    pub const fn is_acpi_reclaimable(&self) -> bool {
        self.memory_type == uefi_mem_type::ACPI_RECLAIM
    }
}

/// Fixed-capacity owned summary of the UEFI memory map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UefiMemoryMapSummary {
    entries: [UefiMemoryDescriptor; MAX_UEFI_MMAP_ENTRIES],
    count: usize,
    /// Opaque `MapKey` returned by UEFI `GetMemoryMap` (audit metadata only).
    pub map_key: u64,
    /// Total bytes marked `ConventionalMemory`.
    pub conventional_bytes: u64,
    /// Total bytes marked `LoaderCode` or `LoaderData`.
    pub loader_bytes: u64,
    /// Total bytes marked `BootServicesCode` or `BootServicesData` (reclaimable post-exit).
    pub boot_services_reclaim_bytes: u64,
    /// Total bytes marked `ACPIReclaimMemory` (reclaimable after discard).
    pub acpi_reclaim_bytes: u64,
}

impl Default for UefiMemoryMapSummary {
    fn default() -> Self {
        Self::empty()
    }
}

impl UefiMemoryMapSummary {
    /// Constructs an empty memory-map summary.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            entries: [UefiMemoryDescriptor {
                memory_type: 0,
                physical_start: 0,
                number_of_pages: 0,
                attribute: 0,
            }; MAX_UEFI_MMAP_ENTRIES],
            count: 0,
            map_key: 0,
            conventional_bytes: 0,
            loader_bytes: 0,
            boot_services_reclaim_bytes: 0,
            acpi_reclaim_bytes: 0,
        }
    }

    /// Returns the validated descriptor slice.
    #[must_use]
    pub fn entries(&self) -> &[UefiMemoryDescriptor] {
        &self.entries[..self.count]
    }

    /// Returns total reclaimable bytes from Boot Services and ACPI reclaim regions.
    #[must_use]
    pub const fn total_reclaimable_bytes(&self) -> u64 {
        self.boot_services_reclaim_bytes
            .saturating_add(self.acpi_reclaim_bytes)
    }
}

/// Enabled or online-capable MADT Processor Local APIC entry (`type 0`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MadtLocalApic {
    /// ACPI processor UID (8-bit).
    pub acpi_processor_uid: u8,
    /// Local xAPIC ID (8-bit).
    pub apic_id: u8,
    /// MADT processor flags (`ACPI_LAPIC_FLAG_*`).
    pub flags: u32,
}

/// Enabled or online-capable MADT Processor Local x2APIC entry (`type 9`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MadtLocalX2Apic {
    /// Local x2APIC ID (32-bit).
    pub x2apic_id: u32,
    /// MADT processor flags (`ACPI_LAPIC_FLAG_*`).
    pub flags: u32,
    /// ACPI processor UID (32-bit).
    pub acpi_processor_uid: u32,
}

/// MADT I/O APIC entry (`type 1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MadtIoApic {
    /// I/O APIC ID.
    pub io_apic_id: u8,
    /// Physical MMIO base address of the I/O APIC.
    pub io_apic_address: u32,
    /// First Global System Interrupt handled by this I/O APIC.
    pub global_system_interrupt_base: u32,
}

/// MADT Interrupt Source Override entry (`type 2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MadtInterruptOverride {
    /// Bus identifier (`0` = ISA).
    pub bus: u8,
    /// Bus-relative interrupt source (IRQ).
    pub source: u8,
    /// Global System Interrupt this source maps to.
    pub global_system_interrupt: u32,
    /// MPS INTI polarity/trigger flags.
    pub flags: u16,
}

/// Owned summary of an ACPI `MADT` (`"APIC"`) table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MadtSummary {
    /// Local APIC MMIO physical base address (with type 5 override applied if present).
    pub local_apic_addr: u64,
    /// MADT header flags (`ACPI_MADT_FLAG_*`).
    pub flags: u32,
    /// Number of disabled (neither enabled nor online-capable) CPU entries skipped.
    pub disabled_cpu_count: usize,
    local_apics: [MadtLocalApic; MAX_MADT_APICS],
    local_apic_count: usize,
    x2apics: [MadtLocalX2Apic; MAX_MADT_APICS],
    x2apic_count: usize,
    io_apics: [MadtIoApic; MAX_IO_APICS],
    io_apic_count: usize,
    interrupt_overrides: [MadtInterruptOverride; MAX_INTERRUPT_OVERRIDES],
    iso_count: usize,
}

impl Default for MadtSummary {
    fn default() -> Self {
        Self::empty()
    }
}

impl MadtSummary {
    /// Constructs an empty MADT summary.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            local_apic_addr: 0,
            flags: 0,
            disabled_cpu_count: 0,
            local_apics: [MadtLocalApic {
                acpi_processor_uid: 0,
                apic_id: 0,
                flags: 0,
            }; MAX_MADT_APICS],
            local_apic_count: 0,
            x2apics: [MadtLocalX2Apic {
                x2apic_id: 0,
                flags: 0,
                acpi_processor_uid: 0,
            }; MAX_MADT_APICS],
            x2apic_count: 0,
            io_apics: [MadtIoApic {
                io_apic_id: 0,
                io_apic_address: 0,
                global_system_interrupt_base: 0,
            }; MAX_IO_APICS],
            io_apic_count: 0,
            interrupt_overrides: [MadtInterruptOverride {
                bus: 0,
                source: 0,
                global_system_interrupt: 0,
                flags: 0,
            }; MAX_INTERRUPT_OVERRIDES],
            iso_count: 0,
        }
    }

    /// Returns enabled/online-capable xAPIC entries (`type 0`).
    #[must_use]
    pub fn local_apics(&self) -> &[MadtLocalApic] {
        &self.local_apics[..self.local_apic_count]
    }

    /// Returns enabled/online-capable x2APIC entries (`type 9`).
    #[must_use]
    pub fn x2apics(&self) -> &[MadtLocalX2Apic] {
        &self.x2apics[..self.x2apic_count]
    }

    /// Returns discovered I/O APIC entries (`type 1`).
    #[must_use]
    pub fn io_apics(&self) -> &[MadtIoApic] {
        &self.io_apics[..self.io_apic_count]
    }

    /// Returns discovered Interrupt Source Override entries (`type 2`).
    #[must_use]
    pub fn interrupt_overrides(&self) -> &[MadtInterruptOverride] {
        &self.interrupt_overrides[..self.iso_count]
    }

    /// Returns `true` if dual-8259 legacy PICs are reported (`PCAT_COMPAT`).
    #[must_use]
    pub const fn has_legacy_pic(&self) -> bool {
        (self.flags & ACPI_MADT_FLAG_PCAT_COMPAT) != 0
    }

    /// Copies enabled/online-capable APIC IDs (xAPIC first, then x2APIC) into `out`
    /// and returns the total number written (capped at `out.len()`).
    pub fn collect_enabled_apic_ids(&self, out: &mut [u32]) -> usize {
        let mut written = 0usize;
        for entry in self.local_apics() {
            if written >= out.len() {
                return written;
            }
            out[written] = u32::from(entry.apic_id);
            written += 1;
        }
        for entry in self.x2apics() {
            if written >= out.len() {
                return written;
            }
            out[written] = entry.x2apic_id;
            written += 1;
        }
        written
    }

    /// Selects a valid point-to-point secondary xAPIC ID using `HV05`'s
    /// [`crate::smp::select_secondary_apic_id`].
    #[must_use]
    pub fn select_secondary_apic_id(&self, bsp_apic_id: u32, smt_shift: u8) -> Option<u32> {
        let mut ids = [0u32; MAX_MADT_APICS];
        let mut count = 0usize;
        for entry in self.local_apics() {
            ids[count] = u32::from(entry.apic_id);
            count += 1;
        }
        select_secondary_apic_id(bsp_apic_id, &ids[..count], smt_shift)
    }
}

/// One PCIe ECAM configuration space allocation entry from ACPI `MCFG`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct McfgEntry {
    /// Physical base address corresponding to bus `0` of this segment group.
    pub base_address: u64,
    /// PCI segment group number.
    pub segment_group: u16,
    /// First PCI bus number covered (inclusive).
    pub start_bus: u8,
    /// Last PCI bus number covered (inclusive, always `>= start_bus`).
    pub end_bus: u8,
}

impl McfgEntry {
    /// Returns the actual mapped physical MMIO window `(start, end_exclusive)` for
    /// `[start_bus..=end_bus]`.
    #[must_use]
    pub const fn mmio_window(&self) -> Option<(u64, u64)> {
        if self.start_bus > self.end_bus {
            return None;
        }
        let start_off = (self.start_bus as u64) * ECAM_BYTES_PER_BUS;
        let start = match self.base_address.checked_add(start_off) {
            Some(v) => v,
            None => return None,
        };
        let bus_count = (self.end_bus as u64) - (self.start_bus as u64) + 1;
        let len = bus_count * ECAM_BYTES_PER_BUS;
        let end = match start.checked_add(len) {
            Some(v) => v,
            None => return None,
        };
        Some((start, end))
    }

    /// Computes the physical ECAM configuration page address for `(bus, device, function)`.
    #[must_use]
    pub const fn ecam_addr(&self, bus: u8, device: u8, function: u8) -> Option<u64> {
        if bus < self.start_bus || bus > self.end_bus || device > 31 || function > 7 {
            return None;
        }
        let offset = ((bus as u64) << 20) | ((device as u64) << 15) | ((function as u64) << 12);
        self.base_address.checked_add(offset)
    }
}

/// Owned summary of an ACPI `MCFG` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McfgSummary {
    entries: [McfgEntry; MAX_MCFG_ENTRIES],
    count: usize,
}

impl Default for McfgSummary {
    fn default() -> Self {
        Self::empty()
    }
}

impl McfgSummary {
    /// Constructs an empty MCFG summary.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            entries: [McfgEntry {
                base_address: 0,
                segment_group: 0,
                start_bus: 0,
                end_bus: 0,
            }; MAX_MCFG_ENTRIES],
            count: 0,
        }
    }

    /// Returns validated PCIe ECAM allocation entries.
    #[must_use]
    pub fn entries(&self) -> &[McfgEntry] {
        &self.entries[..self.count]
    }

    /// Looks up the ECAM entry covering `(segment_group, bus)`.
    #[must_use]
    pub fn find_entry(&self, segment_group: u16, bus: u8) -> Option<&McfgEntry> {
        self.entries()
            .iter()
            .find(|e| e.segment_group == segment_group && bus >= e.start_bus && bus <= e.end_bus)
    }
}

/// One `(device, function)` PCI path hop inside an Intel VT-d [`DmarDeviceScope`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DmarPciPathHop {
    /// PCI device number (`0..=31`).
    pub device: u8,
    /// PCI function number (`0..=7`).
    pub function: u8,
}

/// Intel VT-d `DMAR` Device Scope entry (VT-d Spec §8.3.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DmarDeviceScope {
    /// Scope type (`DMAR_SCOPE_*`).
    pub scope_type: u8,
    /// Enumeration ID (e.g., I/O APIC ID for `DMAR_SCOPE_IOAPIC`).
    pub enumeration_id: u8,
    /// Starting PCI bus number for the path walk.
    pub start_bus: u8,
    path_len: u8,
    path: [DmarPciPathHop; MAX_DMAR_SCOPE_PATH],
}

impl DmarDeviceScope {
    /// Returns the validated PCI path hops from `start_bus`.
    #[must_use]
    pub fn path(&self) -> &[DmarPciPathHop] {
        &self.path[..usize::from(self.path_len)]
    }
}

/// Intel VT-d DMA Remapping Hardware Unit Definition (`DRHD`, VT-d Spec §8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmarDrhd {
    /// `DRHD` flags (`DRHD_FLAG_INCLUDE_PCI_ALL`).
    pub flags: u8,
    /// PCI segment group associated with this remapping unit.
    pub segment_number: u16,
    /// Page-aligned physical base address of the VT-d register set (`4 KiB` page).
    pub register_base_address: u64,
    scopes: [DmarDeviceScope; MAX_DMAR_DEVICE_SCOPES],
    scope_count: usize,
}

impl Default for DmarDrhd {
    fn default() -> Self {
        Self::empty()
    }
}

impl DmarDrhd {
    /// Constructs an empty `DRHD` entry.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            flags: 0,
            segment_number: 0,
            register_base_address: 0,
            scopes: [DmarDeviceScope {
                scope_type: 0,
                enumeration_id: 0,
                start_bus: 0,
                path_len: 0,
                path: [DmarPciPathHop {
                    device: 0,
                    function: 0,
                }; MAX_DMAR_SCOPE_PATH],
            }; MAX_DMAR_DEVICE_SCOPES],
            scope_count: 0,
        }
    }

    /// Returns `true` if `INCLUDE_PCI_ALL` is set on this remapping unit.
    #[must_use]
    pub const fn include_pci_all(&self) -> bool {
        (self.flags & DRHD_FLAG_INCLUDE_PCI_ALL) != 0
    }

    /// Returns the fixed VT-d register aperture byte size (`4096`).
    #[must_use]
    pub const fn register_size_bytes(&self) -> u64 {
        DRHD_REGISTER_SIZE
    }

    /// Returns the exclusive end address of this unit's fixed 4 KiB register window.
    #[must_use]
    pub const fn register_end_address(&self) -> Option<u64> {
        self.register_base_address.checked_add(DRHD_REGISTER_SIZE)
    }

    /// Returns the device-scope entries associated with this `DRHD`.
    #[must_use]
    pub fn scopes(&self) -> &[DmarDeviceScope] {
        &self.scopes[..self.scope_count]
    }
}

/// Intel VT-d Reserved Memory Region Reporting structure (`RMRR`, VT-d Spec §8.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmarRmrr {
    /// PCI segment group associated with this reserved region.
    pub segment_number: u16,
    /// Page-aligned physical base address (inclusive).
    pub base_address: u64,
    /// Physical limit address (inclusive, ends on `0xFFF` boundary).
    pub limit_address: u64,
    scopes: [DmarDeviceScope; MAX_DMAR_DEVICE_SCOPES],
    scope_count: usize,
}

impl Default for DmarRmrr {
    fn default() -> Self {
        Self::empty()
    }
}

impl DmarRmrr {
    /// Constructs an empty `RMRR` entry.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            segment_number: 0,
            base_address: 0,
            limit_address: 0,
            scopes: [DmarDeviceScope {
                scope_type: 0,
                enumeration_id: 0,
                start_bus: 0,
                path_len: 0,
                path: [DmarPciPathHop {
                    device: 0,
                    function: 0,
                }; MAX_DMAR_SCOPE_PATH],
            }; MAX_DMAR_DEVICE_SCOPES],
            scope_count: 0,
        }
    }

    /// Returns the exclusive end address (`limit_address + 1`).
    #[must_use]
    pub const fn end_address(&self) -> Option<u64> {
        self.limit_address.checked_add(1)
    }

    /// Returns the device-scope entries permitted to access this reserved memory region.
    #[must_use]
    pub fn scopes(&self) -> &[DmarDeviceScope] {
        &self.scopes[..self.scope_count]
    }
}

/// Owned summary of an Intel VT-d `DMAR` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmarSummary {
    /// Raw ACPI `Host Address Width` field (`host_address_width_bits = raw + 1`).
    pub host_address_width_raw: u8,
    /// DMAR header flags (`DMAR_FLAG_*`).
    pub flags: u8,
    drhds: [DmarDrhd; MAX_DMAR_DRHDS],
    drhd_count: usize,
    rmrrs: [DmarRmrr; MAX_DMAR_RMRRS],
    rmrr_count: usize,
}

impl Default for DmarSummary {
    fn default() -> Self {
        Self::empty()
    }
}

impl DmarSummary {
    /// Constructs an empty `DMAR` summary.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            host_address_width_raw: 0,
            flags: 0,
            drhds: [DmarDrhd::empty(); MAX_DMAR_DRHDS],
            drhd_count: 0,
            rmrrs: [DmarRmrr::empty(); MAX_DMAR_RMRRS],
            rmrr_count: 0,
        }
    }

    /// Returns the decoded host physical address width in bits (`raw + 1`).
    #[must_use]
    pub const fn host_address_width_bits(&self) -> u8 {
        self.host_address_width_raw.saturating_add(1)
    }

    /// Returns `true` if platform firmware reports interrupt remapping support (`INTR_REMAP`).
    #[must_use]
    pub const fn intr_remap_supported(&self) -> bool {
        (self.flags & DMAR_FLAG_INTR_REMAP) != 0
    }

    /// Returns `true` if `X2APIC_OPT_OUT` is set.
    #[must_use]
    pub const fn x2apic_opt_out(&self) -> bool {
        (self.flags & DMAR_FLAG_X2APIC_OPT_OUT) != 0
    }

    /// Returns discovered `DRHD` remapping hardware units.
    #[must_use]
    pub fn drhds(&self) -> &[DmarDrhd] {
        &self.drhds[..self.drhd_count]
    }

    /// Returns discovered `RMRR` reserved memory regions.
    #[must_use]
    pub fn rmrrs(&self) -> &[DmarRmrr] {
        &self.rmrrs[..self.rmrr_count]
    }
}

/// Owned summary of all ACPI tables discovered during bare-metal boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpiTablesSummary {
    /// Validated RSDP summary.
    pub rsdp: RsdpInfo,
    /// Optional parsed `MADT` (`"APIC"`) summary.
    pub madt: Option<MadtSummary>,
    /// Optional parsed `MCFG` summary.
    pub mcfg: Option<McfgSummary>,
    /// Optional parsed Intel VT-d `DMAR` summary.
    pub dmar: Option<DmarSummary>,
    /// `true` if an AMD-Vi `IVRS` table signature was observed in RSDT/XSDT.
    pub ivrs_present: bool,
    /// Total valid SDT entries scanned in the root RSDT/XSDT.
    pub scanned_table_count: usize,
}

/// Complete owned, pointer-free bare-metal platform summary consumed by `HV26`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BareMetalPlatformInfo {
    /// Optional validated UEFI memory-map summary.
    pub uefi_mmap: Option<UefiMemoryMapSummary>,
    /// Validated ACPI tables summary.
    pub acpi: AcpiTablesSummary,
}

impl BareMetalPlatformInfo {
    /// Returns the Intel VT-d `DMAR` summary if present, otherwise returns `None`.
    #[must_use]
    pub const fn dmar(&self) -> Option<&DmarSummary> {
        self.acpi.dmar.as_ref()
    }

    /// Returns the `MADT` summary if present.
    #[must_use]
    pub const fn madt(&self) -> Option<&MadtSummary> {
        self.acpi.madt.as_ref()
    }

    /// Returns the `MCFG` summary if present.
    #[must_use]
    pub const fn mcfg(&self) -> Option<&McfgSummary> {
        self.acpi.mcfg.as_ref()
    }

    /// Returns total reclaimable UEFI Boot Services + ACPI reclaim memory bytes.
    #[must_use]
    pub const fn reclaimable_boot_bytes(&self) -> u64 {
        match &self.uefi_mmap {
            Some(mmap) => mmap.total_reclaimable_bytes(),
            None => 0,
        }
    }
}

/// Post-discard handle proving transient boot-table readers were dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscardedBootPlatform {
    info: BareMetalPlatformInfo,
    boot_tables_discarded: bool,
}

impl DiscardedBootPlatform {
    /// Always returns `true` once constructed by [`BootPlatformSession::discard_boot_tables`].
    #[must_use]
    pub const fn boot_tables_discarded(&self) -> bool {
        self.boot_tables_discarded
    }

    /// Borrows the owned [`BareMetalPlatformInfo`].
    #[must_use]
    pub const fn info(&self) -> &BareMetalPlatformInfo {
        &self.info
    }

    /// Consumes this wrapper and returns the owned [`BareMetalPlatformInfo`].
    #[must_use]
    pub const fn into_info(self) -> BareMetalPlatformInfo {
        self.info
    }
}

/// Transient boot discovery session holding the firmware table reader until discarded.
pub struct BootPlatformSession<R> {
    reader: R,
    info: BareMetalPlatformInfo,
}

impl<R: AcpiTableReader> BootPlatformSession<R> {
    /// Parses the optional UEFI memory map and walks ACPI starting at `rsdp_phys`,
    /// returning an active session that still holds `reader`.
    pub fn discover(
        reader: R,
        rsdp_phys: u64,
        uefi_mmap: Option<(&[u8], usize, u32, u64)>,
    ) -> Result<Self, UefiAcpiError> {
        let mmap_summary = match uefi_mmap {
            Some((bytes, desc_size, desc_version, map_key)) => Some(parse_uefi_memory_map(
                bytes,
                desc_size,
                desc_version,
                map_key,
            )?),
            None => None,
        };
        let acpi = discover_acpi_tables(&reader, rsdp_phys)?;
        Ok(Self {
            reader,
            info: BareMetalPlatformInfo {
                uefi_mmap: mmap_summary,
                acpi,
            },
        })
    }

    /// Returns a read-only reference to the parsed platform info before discard.
    #[must_use]
    pub const fn info(&self) -> &BareMetalPlatformInfo {
        &self.info
    }

    /// Returns a reference to the transient table reader prior to discard.
    #[must_use]
    pub const fn reader(&self) -> &R {
        &self.reader
    }

    /// Consumes this session, drops the transient firmware table reader, and returns
    /// an owned, pointer-free [`DiscardedBootPlatform`].
    #[must_use]
    pub fn discard_boot_tables(self) -> DiscardedBootPlatform {
        let BootPlatformSession { reader, info } = self;
        drop(reader);
        DiscardedBootPlatform {
            info,
            boot_tables_discarded: true,
        }
    }
}

const _: () = {
    assert_owned_static::<UefiMemoryMapSummary>();
    assert_owned_static::<MadtSummary>();
    assert_owned_static::<McfgSummary>();
    assert_owned_static::<DmarSummary>();
    assert_owned_static::<AcpiTablesSummary>();
    assert_owned_static::<BareMetalPlatformInfo>();
    assert_owned_static::<DiscardedBootPlatform>();
};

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

fn validate_sdt_header(
    bytes: &[u8],
    expected_sig: [u8; 4],
    min_len: usize,
) -> Result<(usize, u8), UefiAcpiError> {
    if bytes.len() < min_len || bytes.len() < SDT_HEADER_LEN {
        return Err(UefiAcpiError::Truncated {
            table: expected_sig,
        });
    }
    let actual_sig = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if actual_sig != expected_sig {
        return Err(UefiAcpiError::BadSignature {
            expected: expected_sig,
            actual: actual_sig,
        });
    }
    let length = read_u32_le(bytes, 4) as usize;
    if length < min_len || length > MAX_ACPI_TABLE_LEN {
        return Err(UefiAcpiError::InvalidLength {
            table: expected_sig,
            length,
        });
    }
    if length > bytes.len() {
        return Err(UefiAcpiError::Truncated {
            table: expected_sig,
        });
    }
    if !acpi_checksum_valid(&bytes[..length]) {
        return Err(UefiAcpiError::BadChecksum {
            table: expected_sig,
        });
    }
    Ok((length, bytes[8]))
}

/// Validates and summarizes a raw UEFI `GetMemoryMap` buffer.
pub fn parse_uefi_memory_map(
    bytes: &[u8],
    descriptor_size: usize,
    descriptor_version: u32,
    map_key: u64,
) -> Result<UefiMemoryMapSummary, UefiAcpiError> {
    if descriptor_version != UEFI_MEMORY_DESCRIPTOR_VERSION {
        return Err(UefiAcpiError::UnsupportedUefiDescriptorVersion(
            descriptor_version,
        ));
    }
    if !(MIN_UEFI_DESCRIPTOR_SIZE..=MAX_UEFI_DESCRIPTOR_SIZE).contains(&descriptor_size)
        || !descriptor_size.is_multiple_of(8)
    {
        return Err(UefiAcpiError::InvalidUefiMemoryMap);
    }
    if bytes.is_empty() || !bytes.len().is_multiple_of(descriptor_size) {
        return Err(UefiAcpiError::InvalidUefiMemoryMap);
    }

    let entry_count = bytes.len() / descriptor_size;
    if entry_count > MAX_UEFI_MMAP_ENTRIES {
        return Err(UefiAcpiError::CapacityExceeded {
            table: UEFI_MMAP_ERROR_TAG,
            limit: MAX_UEFI_MMAP_ENTRIES,
        });
    }

    let mut summary = UefiMemoryMapSummary::empty();
    summary.map_key = map_key;

    for i in 0..entry_count {
        let base = i * descriptor_size;
        let desc_bytes = &bytes[base..base + descriptor_size];
        let memory_type = read_u32_le(desc_bytes, 0);
        let physical_start = read_u64_le(desc_bytes, 8);
        let number_of_pages = read_u64_le(desc_bytes, 24);
        let attribute = read_u64_le(desc_bytes, 32);

        if number_of_pages == 0 || (physical_start & PAGE_MASK_U64) != 0 {
            return Err(UefiAcpiError::InvalidAddressRange {
                table: UEFI_MMAP_ERROR_TAG,
                base: physical_start,
                end: physical_start,
            });
        }
        let Some(byte_len) = number_of_pages.checked_mul(PAGE_SIZE_U64) else {
            return Err(UefiAcpiError::InvalidAddressRange {
                table: UEFI_MMAP_ERROR_TAG,
                base: physical_start,
                end: u64::MAX,
            });
        };
        let Some(phys_end) = physical_start.checked_add(byte_len) else {
            return Err(UefiAcpiError::InvalidAddressRange {
                table: UEFI_MMAP_ERROR_TAG,
                base: physical_start,
                end: u64::MAX,
            });
        };
        if phys_end > MAX_HPA_END {
            return Err(UefiAcpiError::InvalidAddressRange {
                table: UEFI_MMAP_ERROR_TAG,
                base: physical_start,
                end: phys_end,
            });
        }

        for existing in &summary.entries[..summary.count] {
            let existing_end = existing.physical_end().unwrap_or(0);
            if ranges_overlap(
                physical_start,
                phys_end,
                existing.physical_start,
                existing_end,
            ) {
                return Err(UefiAcpiError::OverlappingRange {
                    table: UEFI_MMAP_ERROR_TAG,
                });
            }
        }

        match memory_type {
            uefi_mem_type::CONVENTIONAL => {
                summary.conventional_bytes = summary
                    .conventional_bytes
                    .checked_add(byte_len)
                    .ok_or(UefiAcpiError::InvalidAddressRange {
                        table: UEFI_MMAP_ERROR_TAG,
                        base: physical_start,
                        end: phys_end,
                    })?;
            }
            uefi_mem_type::LOADER_CODE | uefi_mem_type::LOADER_DATA => {
                summary.loader_bytes = summary.loader_bytes.checked_add(byte_len).ok_or(
                    UefiAcpiError::InvalidAddressRange {
                        table: UEFI_MMAP_ERROR_TAG,
                        base: physical_start,
                        end: phys_end,
                    },
                )?;
            }
            uefi_mem_type::BOOT_SERVICES_CODE | uefi_mem_type::BOOT_SERVICES_DATA => {
                summary.boot_services_reclaim_bytes = summary
                    .boot_services_reclaim_bytes
                    .checked_add(byte_len)
                    .ok_or(UefiAcpiError::InvalidAddressRange {
                        table: UEFI_MMAP_ERROR_TAG,
                        base: physical_start,
                        end: phys_end,
                    })?;
            }
            uefi_mem_type::ACPI_RECLAIM => {
                summary.acpi_reclaim_bytes = summary
                    .acpi_reclaim_bytes
                    .checked_add(byte_len)
                    .ok_or(UefiAcpiError::InvalidAddressRange {
                        table: UEFI_MMAP_ERROR_TAG,
                        base: physical_start,
                        end: phys_end,
                    })?;
            }
            _ => {}
        }

        summary.entries[summary.count] = UefiMemoryDescriptor {
            memory_type,
            physical_start,
            number_of_pages,
            attribute,
        };
        summary.count += 1;
    }

    Ok(summary)
}

/// Validates an ACPI RSDP v1 or v2+ structure read from `rsdp_phys` via `reader`.
pub fn parse_rsdp_with<R: AcpiTableReader + ?Sized>(
    reader: &R,
    rsdp_phys: u64,
) -> Result<RsdpInfo, UefiAcpiError> {
    if rsdp_phys == 0 || rsdp_phys >= MAX_HPA_END {
        return Err(UefiAcpiError::InvalidAddressRange {
            table: RSDP_ERROR_TAG,
            base: rsdp_phys,
            end: rsdp_phys,
        });
    }
    let rsdp20 =
        reader
            .read_bytes(rsdp_phys, RSDP_V1_LEN)
            .ok_or(UefiAcpiError::TableReadFailed {
                phys_addr: rsdp_phys,
                len: RSDP_V1_LEN,
            })?;
    if rsdp20[0..8] != RSDP_SIGNATURE {
        return Err(UefiAcpiError::BadRsdpSignature);
    }
    if !acpi_checksum_valid(rsdp20) {
        return Err(UefiAcpiError::BadChecksum {
            table: RSDP_ERROR_TAG,
        });
    }
    let mut oem_id = [0u8; 6];
    oem_id.copy_from_slice(&rsdp20[9..15]);
    let revision = rsdp20[15];
    let rsdt_addr = u64::from(read_u32_le(rsdp20, 16));

    if revision == 1 {
        return Err(UefiAcpiError::UnsupportedRsdpRevision(revision));
    }

    if revision >= 2 {
        let rsdp36 =
            reader
                .read_bytes(rsdp_phys, RSDP_V2_MIN_LEN)
                .ok_or(UefiAcpiError::Truncated {
                    table: RSDP_ERROR_TAG,
                })?;
        let ext_len = read_u32_le(rsdp36, 20) as usize;
        if !(RSDP_V2_MIN_LEN..=RSDP_V2_MAX_LEN).contains(&ext_len) {
            return Err(UefiAcpiError::InvalidLength {
                table: RSDP_ERROR_TAG,
                length: ext_len,
            });
        }
        let full_rsdp = reader
            .read_bytes(rsdp_phys, ext_len)
            .ok_or(UefiAcpiError::Truncated {
                table: RSDP_ERROR_TAG,
            })?;
        if !acpi_checksum_valid(full_rsdp) {
            return Err(UefiAcpiError::BadExtendedChecksum);
        }
        let xsdt_addr = read_u64_le(rsdp36, 24);
        if xsdt_addr != 0 {
            if xsdt_addr >= MAX_HPA_END {
                return Err(UefiAcpiError::InvalidAddressRange {
                    table: RSDP_ERROR_TAG,
                    base: xsdt_addr,
                    end: xsdt_addr,
                });
            }
            return Ok(RsdpInfo {
                revision,
                oem_id,
                root_kind: RootSdtKind::Xsdt,
                root_sdt_phys: xsdt_addr,
            });
        }
    }

    if rsdt_addr == 0 {
        return Err(UefiAcpiError::MissingRootSdt);
    }
    Ok(RsdpInfo {
        revision,
        oem_id,
        root_kind: RootSdtKind::Rsdt,
        root_sdt_phys: rsdt_addr,
    })
}

/// Validates and parses an ACPI `MADT` (`"APIC"`) table into an owned [`MadtSummary`].
pub fn parse_madt(bytes: &[u8]) -> Result<MadtSummary, UefiAcpiError> {
    let (length, _rev) = validate_sdt_header(bytes, MADT_SIGNATURE, MADT_HEADER_LEN)?;
    let mut summary = MadtSummary::empty();
    summary.local_apic_addr = u64::from(read_u32_le(bytes, 36));
    summary.flags = read_u32_le(bytes, 40);

    let mut offset = MADT_HEADER_LEN;
    while offset < length {
        if offset.checked_add(2).is_none_or(|end| end > length) {
            return Err(UefiAcpiError::Truncated {
                table: MADT_SIGNATURE,
            });
        }
        let entry_type = bytes[offset];
        let entry_len = bytes[offset + 1] as usize;
        if entry_len < 2 {
            return Err(UefiAcpiError::InvalidEntry {
                table: MADT_SIGNATURE,
                entry_type: u16::from(entry_type),
            });
        }
        let next = offset
            .checked_add(entry_len)
            .ok_or(UefiAcpiError::InvalidLength {
                table: MADT_SIGNATURE,
                length: entry_len,
            })?;
        if next > length {
            return Err(UefiAcpiError::Truncated {
                table: MADT_SIGNATURE,
            });
        }

        match entry_type {
            ACPI_MADT_TYPE_LOCAL_APIC => {
                if entry_len != 8 {
                    return Err(UefiAcpiError::InvalidEntry {
                        table: MADT_SIGNATURE,
                        entry_type: u16::from(entry_type),
                    });
                }
                let acpi_processor_uid = bytes[offset + 2];
                let apic_id = bytes[offset + 3];
                let flags = read_u32_le(bytes, offset + 4);
                if (flags & (ACPI_LAPIC_FLAG_ENABLED | ACPI_LAPIC_FLAG_ONLINE_CAPABLE)) != 0 {
                    if summary.local_apic_count >= MAX_MADT_APICS {
                        return Err(UefiAcpiError::CapacityExceeded {
                            table: MADT_SIGNATURE,
                            limit: MAX_MADT_APICS,
                        });
                    }
                    summary.local_apics[summary.local_apic_count] = MadtLocalApic {
                        acpi_processor_uid,
                        apic_id,
                        flags,
                    };
                    summary.local_apic_count += 1;
                } else {
                    summary.disabled_cpu_count += 1;
                }
            }
            ACPI_MADT_TYPE_IO_APIC => {
                if entry_len != 12 {
                    return Err(UefiAcpiError::InvalidEntry {
                        table: MADT_SIGNATURE,
                        entry_type: u16::from(entry_type),
                    });
                }
                if summary.io_apic_count >= MAX_IO_APICS {
                    return Err(UefiAcpiError::CapacityExceeded {
                        table: MADT_SIGNATURE,
                        limit: MAX_IO_APICS,
                    });
                }
                summary.io_apics[summary.io_apic_count] = MadtIoApic {
                    io_apic_id: bytes[offset + 2],
                    io_apic_address: read_u32_le(bytes, offset + 4),
                    global_system_interrupt_base: read_u32_le(bytes, offset + 8),
                };
                summary.io_apic_count += 1;
            }
            ACPI_MADT_TYPE_INT_SRC_OVERRIDE => {
                if entry_len != 10 {
                    return Err(UefiAcpiError::InvalidEntry {
                        table: MADT_SIGNATURE,
                        entry_type: u16::from(entry_type),
                    });
                }
                if summary.iso_count >= MAX_INTERRUPT_OVERRIDES {
                    return Err(UefiAcpiError::CapacityExceeded {
                        table: MADT_SIGNATURE,
                        limit: MAX_INTERRUPT_OVERRIDES,
                    });
                }
                summary.interrupt_overrides[summary.iso_count] = MadtInterruptOverride {
                    bus: bytes[offset + 2],
                    source: bytes[offset + 3],
                    global_system_interrupt: read_u32_le(bytes, offset + 4),
                    flags: read_u16_le(bytes, offset + 8),
                };
                summary.iso_count += 1;
            }
            ACPI_MADT_TYPE_LAPIC_ADDR_OVERRIDE => {
                if entry_len != 12 {
                    return Err(UefiAcpiError::InvalidEntry {
                        table: MADT_SIGNATURE,
                        entry_type: u16::from(entry_type),
                    });
                }
                let addr = read_u64_le(bytes, offset + 4);
                if addr == 0 || addr >= MAX_HPA_END {
                    return Err(UefiAcpiError::InvalidAddressRange {
                        table: MADT_SIGNATURE,
                        base: addr,
                        end: addr,
                    });
                }
                summary.local_apic_addr = addr;
            }
            ACPI_MADT_TYPE_LOCAL_X2APIC => {
                if entry_len != 16 {
                    return Err(UefiAcpiError::InvalidEntry {
                        table: MADT_SIGNATURE,
                        entry_type: u16::from(entry_type),
                    });
                }
                let x2apic_id = read_u32_le(bytes, offset + 4);
                let flags = read_u32_le(bytes, offset + 8);
                let acpi_processor_uid = read_u32_le(bytes, offset + 12);
                if (flags & (ACPI_LAPIC_FLAG_ENABLED | ACPI_LAPIC_FLAG_ONLINE_CAPABLE)) != 0 {
                    if summary.x2apic_count >= MAX_MADT_APICS {
                        return Err(UefiAcpiError::CapacityExceeded {
                            table: MADT_SIGNATURE,
                            limit: MAX_MADT_APICS,
                        });
                    }
                    summary.x2apics[summary.x2apic_count] = MadtLocalX2Apic {
                        x2apic_id,
                        flags,
                        acpi_processor_uid,
                    };
                    summary.x2apic_count += 1;
                } else {
                    summary.disabled_cpu_count += 1;
                }
            }
            _ => {}
        }

        offset = next;
    }

    Ok(summary)
}

/// Validates and parses an ACPI `MCFG` table into an owned [`McfgSummary`].
pub fn parse_mcfg(bytes: &[u8]) -> Result<McfgSummary, UefiAcpiError> {
    let (length, _rev) = validate_sdt_header(bytes, MCFG_SIGNATURE, MCFG_HEADER_LEN)?;
    let payload_len = length - MCFG_HEADER_LEN;
    if !payload_len.is_multiple_of(MCFG_ALLOC_ENTRY_LEN) {
        return Err(UefiAcpiError::InvalidLength {
            table: MCFG_SIGNATURE,
            length,
        });
    }
    let entry_count = payload_len / MCFG_ALLOC_ENTRY_LEN;
    if entry_count > MAX_MCFG_ENTRIES {
        return Err(UefiAcpiError::CapacityExceeded {
            table: MCFG_SIGNATURE,
            limit: MAX_MCFG_ENTRIES,
        });
    }

    let mut summary = McfgSummary::empty();
    for i in 0..entry_count {
        let off = MCFG_HEADER_LEN + i * MCFG_ALLOC_ENTRY_LEN;
        let base_address = read_u64_le(bytes, off);
        let segment_group = read_u16_le(bytes, off + 8);
        let start_bus = bytes[off + 10];
        let end_bus = bytes[off + 11];

        let candidate = McfgEntry {
            base_address,
            segment_group,
            start_bus,
            end_bus,
        };
        if base_address == 0 || (base_address & PAGE_MASK_U64) != 0 {
            return Err(UefiAcpiError::InvalidAddressRange {
                table: MCFG_SIGNATURE,
                base: base_address,
                end: base_address,
            });
        }
        let Some((win_start, win_end)) = candidate.mmio_window() else {
            return Err(UefiAcpiError::InvalidAddressRange {
                table: MCFG_SIGNATURE,
                base: base_address,
                end: u64::MAX,
            });
        };
        if win_end > MAX_HPA_END {
            return Err(UefiAcpiError::InvalidAddressRange {
                table: MCFG_SIGNATURE,
                base: win_start,
                end: win_end,
            });
        }

        for existing in summary.entries() {
            // Check both segment/bus range overlap and physical ECAM MMIO overlap.
            if existing.segment_group == segment_group
                && start_bus <= existing.end_bus
                && existing.start_bus <= end_bus
            {
                return Err(UefiAcpiError::OverlappingRange {
                    table: MCFG_SIGNATURE,
                });
            }
            if let Some((ex_start, ex_end)) = existing.mmio_window() {
                if ranges_overlap(win_start, win_end, ex_start, ex_end) {
                    return Err(UefiAcpiError::OverlappingRange {
                        table: MCFG_SIGNATURE,
                    });
                }
            }
        }

        summary.entries[summary.count] = candidate;
        summary.count += 1;
    }

    Ok(summary)
}

fn parse_dmar_device_scopes(
    bytes: &[u8],
    parent_type: u16,
    out: &mut [DmarDeviceScope; MAX_DMAR_DEVICE_SCOPES],
) -> Result<usize, UefiAcpiError> {
    let mut off = 0usize;
    let mut count = 0usize;
    while off < bytes.len() {
        if off.checked_add(2).is_none_or(|end| end > bytes.len()) {
            return Err(UefiAcpiError::Truncated {
                table: DMAR_SIGNATURE,
            });
        }
        let scope_type = bytes[off];
        let scope_len = bytes[off + 1] as usize;
        if scope_len < 6 || !(scope_len - 6).is_multiple_of(2) {
            return Err(UefiAcpiError::InvalidEntry {
                table: DMAR_SIGNATURE,
                entry_type: parent_type,
            });
        }
        let next = off
            .checked_add(scope_len)
            .ok_or(UefiAcpiError::InvalidLength {
                table: DMAR_SIGNATURE,
                length: scope_len,
            })?;
        if next > bytes.len() {
            return Err(UefiAcpiError::Truncated {
                table: DMAR_SIGNATURE,
            });
        }
        let hop_count = (scope_len - 6) / 2;
        if hop_count > MAX_DMAR_SCOPE_PATH {
            return Err(UefiAcpiError::CapacityExceeded {
                table: DMAR_SIGNATURE,
                limit: MAX_DMAR_SCOPE_PATH,
            });
        }
        if count >= MAX_DMAR_DEVICE_SCOPES {
            return Err(UefiAcpiError::CapacityExceeded {
                table: DMAR_SIGNATURE,
                limit: MAX_DMAR_DEVICE_SCOPES,
            });
        }

        let mut scope = DmarDeviceScope {
            scope_type,
            enumeration_id: bytes[off + 4],
            start_bus: bytes[off + 5],
            path_len: hop_count as u8,
            path: [DmarPciPathHop {
                device: 0,
                function: 0,
            }; MAX_DMAR_SCOPE_PATH],
        };
        for h in 0..hop_count {
            let dev = bytes[off + 6 + h * 2];
            let func = bytes[off + 6 + h * 2 + 1];
            if dev > 31 || func > 7 {
                return Err(UefiAcpiError::InvalidEntry {
                    table: DMAR_SIGNATURE,
                    entry_type: parent_type,
                });
            }
            scope.path[h] = DmarPciPathHop {
                device: dev,
                function: func,
            };
        }
        out[count] = scope;
        count += 1;
        off = next;
    }
    Ok(count)
}

/// Validates and parses an Intel VT-d `DMAR` table into an owned [`DmarSummary`].
pub fn parse_dmar(bytes: &[u8]) -> Result<DmarSummary, UefiAcpiError> {
    let (length, _rev) = validate_sdt_header(bytes, DMAR_SIGNATURE, DMAR_HEADER_LEN)?;
    let host_address_width_raw = bytes[36];
    if host_address_width_raw >= 64 {
        return Err(UefiAcpiError::InvalidEntry {
            table: DMAR_SIGNATURE,
            entry_type: u16::MAX,
        });
    }
    let flags = bytes[37];
    let mut summary = DmarSummary::empty();
    summary.host_address_width_raw = host_address_width_raw;
    summary.flags = flags;

    let mut offset = DMAR_HEADER_LEN;
    while offset < length {
        if offset.checked_add(4).is_none_or(|end| end > length) {
            return Err(UefiAcpiError::Truncated {
                table: DMAR_SIGNATURE,
            });
        }
        let struct_type = read_u16_le(bytes, offset);
        let struct_len = read_u16_le(bytes, offset + 2) as usize;
        if struct_len < 4 {
            return Err(UefiAcpiError::InvalidEntry {
                table: DMAR_SIGNATURE,
                entry_type: struct_type,
            });
        }
        let next = offset
            .checked_add(struct_len)
            .ok_or(UefiAcpiError::InvalidLength {
                table: DMAR_SIGNATURE,
                length: struct_len,
            })?;
        if next > length {
            return Err(UefiAcpiError::Truncated {
                table: DMAR_SIGNATURE,
            });
        }

        match struct_type {
            DMAR_STRUCT_TYPE_DRHD => {
                if struct_len < 16 {
                    return Err(UefiAcpiError::InvalidEntry {
                        table: DMAR_SIGNATURE,
                        entry_type: struct_type,
                    });
                }
                if summary.drhd_count >= MAX_DMAR_DRHDS {
                    return Err(UefiAcpiError::CapacityExceeded {
                        table: DMAR_SIGNATURE,
                        limit: MAX_DMAR_DRHDS,
                    });
                }
                let drhd_flags = bytes[offset + 4];
                if bytes[offset + 5] != 0 {
                    return Err(UefiAcpiError::InvalidEntry {
                        table: DMAR_SIGNATURE,
                        entry_type: struct_type,
                    });
                }
                let segment_number = read_u16_le(bytes, offset + 6);
                let register_base_address = read_u64_le(bytes, offset + 8);

                let mut drhd = DmarDrhd::empty();
                drhd.flags = drhd_flags;
                drhd.segment_number = segment_number;
                drhd.register_base_address = register_base_address;

                if register_base_address == 0 || (register_base_address & PAGE_MASK_U64) != 0 {
                    return Err(UefiAcpiError::InvalidAddressRange {
                        table: DMAR_SIGNATURE,
                        base: register_base_address,
                        end: register_base_address,
                    });
                }
                let Some(reg_end) = drhd.register_end_address() else {
                    return Err(UefiAcpiError::InvalidAddressRange {
                        table: DMAR_SIGNATURE,
                        base: register_base_address,
                        end: u64::MAX,
                    });
                };
                if reg_end > MAX_HPA_END {
                    return Err(UefiAcpiError::InvalidAddressRange {
                        table: DMAR_SIGNATURE,
                        base: register_base_address,
                        end: reg_end,
                    });
                }

                for existing in summary.drhds() {
                    if let Some(ex_end) = existing.register_end_address() {
                        if ranges_overlap(
                            register_base_address,
                            reg_end,
                            existing.register_base_address,
                            ex_end,
                        ) {
                            return Err(UefiAcpiError::OverlappingRange {
                                table: DMAR_SIGNATURE,
                            });
                        }
                    }
                    if drhd.include_pci_all()
                        && existing.include_pci_all()
                        && existing.segment_number == segment_number
                    {
                        return Err(UefiAcpiError::DuplicateIncludePciAll {
                            segment: segment_number,
                        });
                    }
                }

                drhd.scope_count = parse_dmar_device_scopes(
                    &bytes[offset + 16..next],
                    struct_type,
                    &mut drhd.scopes,
                )?;
                summary.drhds[summary.drhd_count] = drhd;
                summary.drhd_count += 1;
            }
            DMAR_STRUCT_TYPE_RMRR => {
                if struct_len < 24 {
                    return Err(UefiAcpiError::InvalidEntry {
                        table: DMAR_SIGNATURE,
                        entry_type: struct_type,
                    });
                }
                if summary.rmrr_count >= MAX_DMAR_RMRRS {
                    return Err(UefiAcpiError::CapacityExceeded {
                        table: DMAR_SIGNATURE,
                        limit: MAX_DMAR_RMRRS,
                    });
                }
                let segment_number = read_u16_le(bytes, offset + 6);
                let base_address = read_u64_le(bytes, offset + 8);
                let limit_address = read_u64_le(bytes, offset + 16);

                if (base_address & PAGE_MASK_U64) != 0
                    || limit_address < base_address
                    || (limit_address & PAGE_MASK_U64) != PAGE_MASK_U64
                {
                    return Err(UefiAcpiError::InvalidAddressRange {
                        table: DMAR_SIGNATURE,
                        base: base_address,
                        end: limit_address,
                    });
                }
                let Some(end_address) = limit_address.checked_add(1) else {
                    return Err(UefiAcpiError::InvalidAddressRange {
                        table: DMAR_SIGNATURE,
                        base: base_address,
                        end: u64::MAX,
                    });
                };
                if end_address > MAX_HPA_END {
                    return Err(UefiAcpiError::InvalidAddressRange {
                        table: DMAR_SIGNATURE,
                        base: base_address,
                        end: end_address,
                    });
                }

                let mut rmrr = DmarRmrr::empty();
                rmrr.segment_number = segment_number;
                rmrr.base_address = base_address;
                rmrr.limit_address = limit_address;
                rmrr.scope_count = parse_dmar_device_scopes(
                    &bytes[offset + 24..next],
                    struct_type,
                    &mut rmrr.scopes,
                )?;
                summary.rmrrs[summary.rmrr_count] = rmrr;
                summary.rmrr_count += 1;
            }
            _ => {}
        }

        offset = next;
    }

    Ok(summary)
}

fn read_validated_sdt<R: AcpiTableReader + ?Sized>(
    reader: &R,
    phys_addr: u64,
    expected_sig: Option<[u8; 4]>,
) -> Result<([u8; 4], &[u8]), UefiAcpiError> {
    if phys_addr == 0 || phys_addr >= MAX_HPA_END {
        return Err(UefiAcpiError::InvalidAddressRange {
            table: expected_sig.unwrap_or(RSDP_ERROR_TAG),
            base: phys_addr,
            end: phys_addr,
        });
    }
    let hdr =
        reader
            .read_bytes(phys_addr, SDT_HEADER_LEN)
            .ok_or(UefiAcpiError::TableReadFailed {
                phys_addr,
                len: SDT_HEADER_LEN,
            })?;
    let sig = [hdr[0], hdr[1], hdr[2], hdr[3]];
    if let Some(expected) = expected_sig {
        if sig != expected {
            return Err(UefiAcpiError::BadSignature {
                expected,
                actual: sig,
            });
        }
    }
    let length = read_u32_le(hdr, 4) as usize;
    if !(SDT_HEADER_LEN..=MAX_ACPI_TABLE_LEN).contains(&length) {
        return Err(UefiAcpiError::InvalidLength { table: sig, length });
    }
    let table = reader
        .read_bytes(phys_addr, length)
        .ok_or(UefiAcpiError::TableReadFailed {
            phys_addr,
            len: length,
        })?;
    if !acpi_checksum_valid(table) {
        return Err(UefiAcpiError::BadChecksum { table: sig });
    }
    Ok((sig, table))
}

/// Discovers and validates ACPI (`RSDT`/`XSDT` -> `MADT`, `MCFG`, `DMAR`) starting
/// at `rsdp_phys`, rejecting cycles, duplicates, bad checksums, and malformed lengths.
pub fn discover_acpi_tables<R: AcpiTableReader + ?Sized>(
    reader: &R,
    rsdp_phys: u64,
) -> Result<AcpiTablesSummary, UefiAcpiError> {
    let rsdp = parse_rsdp_with(reader, rsdp_phys)?;
    let (expected_sig, entry_size) = match rsdp.root_kind {
        RootSdtKind::Rsdt => (RSDT_SIGNATURE, 4usize),
        RootSdtKind::Xsdt => (XSDT_SIGNATURE, 8usize),
    };
    let (_, root_table) = read_validated_sdt(reader, rsdp.root_sdt_phys, Some(expected_sig))?;
    let entries_bytes = &root_table[SDT_HEADER_LEN..];
    if !entries_bytes.len().is_multiple_of(entry_size) {
        return Err(UefiAcpiError::InvalidLength {
            table: expected_sig,
            length: root_table.len(),
        });
    }
    let entry_count = entries_bytes.len() / entry_size;
    if entry_count > MAX_SDT_ENTRIES {
        return Err(UefiAcpiError::TooManySdtEntries(entry_count));
    }

    let mut seen_addrs = [0u64; MAX_SDT_ENTRIES];
    let mut seen_count = 0usize;
    let mut madt: Option<MadtSummary> = None;
    let mut mcfg: Option<McfgSummary> = None;
    let mut dmar: Option<DmarSummary> = None;
    let mut ivrs_present = false;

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
            });
        }
        seen_addrs[seen_count] = entry_paddr;
        seen_count += 1;

        if entry_paddr >= MAX_HPA_END {
            return Err(UefiAcpiError::InvalidAddressRange {
                table: expected_sig,
                base: entry_paddr,
                end: entry_paddr,
            });
        }
        let sig_bytes =
            reader
                .read_bytes(entry_paddr, 4)
                .ok_or(UefiAcpiError::TableReadFailed {
                    phys_addr: entry_paddr,
                    len: 4,
                })?;
        let sig = [sig_bytes[0], sig_bytes[1], sig_bytes[2], sig_bytes[3]];
        match sig {
            MADT_SIGNATURE => {
                if madt.is_some() {
                    return Err(UefiAcpiError::DuplicateTable(MADT_SIGNATURE));
                }
                let (_, table) = read_validated_sdt(reader, entry_paddr, Some(MADT_SIGNATURE))?;
                madt = Some(parse_madt(table)?);
            }
            MCFG_SIGNATURE => {
                if mcfg.is_some() {
                    return Err(UefiAcpiError::DuplicateTable(MCFG_SIGNATURE));
                }
                let (_, table) = read_validated_sdt(reader, entry_paddr, Some(MCFG_SIGNATURE))?;
                mcfg = Some(parse_mcfg(table)?);
            }
            DMAR_SIGNATURE => {
                if dmar.is_some() {
                    return Err(UefiAcpiError::DuplicateTable(DMAR_SIGNATURE));
                }
                let (_, table) = read_validated_sdt(reader, entry_paddr, Some(DMAR_SIGNATURE))?;
                dmar = Some(parse_dmar(table)?);
            }
            IVRS_SIGNATURE => {
                let _ = read_validated_sdt(reader, entry_paddr, Some(IVRS_SIGNATURE))?;
                ivrs_present = true;
            }
            _ => {}
        }
    }

    Ok(AcpiTablesSummary {
        rsdp,
        madt,
        mcfg,
        dmar,
        ivrs_present,
        scanned_table_count: seen_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_SLOTS: usize = 8;

    #[derive(Clone, Copy)]
    struct PhysSlot {
        phys_addr: u64,
        len: usize,
        data: [u8; 512],
    }

    impl PhysSlot {
        const fn empty() -> Self {
            Self {
                phys_addr: 0,
                len: 0,
                data: [0u8; 512],
            }
        }
    }

    struct MockPhysMem {
        slots: [PhysSlot; MAX_SLOTS],
        count: usize,
    }

    impl MockPhysMem {
        const fn new() -> Self {
            Self {
                slots: [PhysSlot::empty(); MAX_SLOTS],
                count: 0,
            }
        }

        fn insert(&mut self, phys_addr: u64, bytes: &[u8]) {
            assert!(bytes.len() <= 512);
            let slot = &mut self.slots[self.count];
            slot.phys_addr = phys_addr;
            slot.len = bytes.len();
            slot.data[..bytes.len()].copy_from_slice(bytes);
            self.count += 1;
        }
    }

    impl AcpiTableReader for MockPhysMem {
        fn read_bytes(&self, phys_addr: u64, len: usize) -> Option<&[u8]> {
            for slot in &self.slots[..self.count] {
                let end = slot.phys_addr.checked_add(slot.len as u64)?;
                let req_end = phys_addr.checked_add(len as u64)?;
                if phys_addr >= slot.phys_addr && req_end <= end {
                    let off = (phys_addr - slot.phys_addr) as usize;
                    return Some(&slot.data[off..off + len]);
                }
            }
            None
        }
    }

    fn finalize_sdt(buf: &mut [u8], sig: [u8; 4], revision: u8) {
        buf[0..4].copy_from_slice(&sig);
        let len = buf.len() as u32;
        buf[4..8].copy_from_slice(&len.to_le_bytes());
        buf[8] = revision;
        buf[9] = 0;
        let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[9] = 0u8.wrapping_sub(sum);
    }

    fn finalize_rsdp_v1(buf: &mut [u8; 20], rsdt_addr: u32) {
        buf[0..8].copy_from_slice(&RSDP_SIGNATURE);
        buf[8] = 0;
        buf[9..15].copy_from_slice(b"SKYUOS");
        buf[15] = 0;
        buf[16..20].copy_from_slice(&rsdt_addr.to_le_bytes());
        let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[8] = 0u8.wrapping_sub(sum);
    }

    fn finalize_rsdp_v2(buf: &mut [u8; 36], rsdt_addr: u32, xsdt_addr: u64) {
        buf[0..8].copy_from_slice(&RSDP_SIGNATURE);
        buf[8] = 0;
        buf[9..15].copy_from_slice(b"SKYUOS");
        buf[15] = 2;
        buf[16..20].copy_from_slice(&rsdt_addr.to_le_bytes());
        let sum1 = buf[..20].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[8] = 0u8.wrapping_sub(sum1);

        buf[20..24].copy_from_slice(&36u32.to_le_bytes());
        buf[24..32].copy_from_slice(&xsdt_addr.to_le_bytes());
        buf[32] = 0;
        let sum2 = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[32] = 0u8.wrapping_sub(sum2);
    }

    fn build_sample_madt() -> [u8; MADT_HEADER_LEN + 8 + 8 + 8 + 12 + 10 + 12 + 16 + 16] {
        let mut buf = [0u8; MADT_HEADER_LEN + 8 + 8 + 8 + 12 + 10 + 12 + 16 + 16];
        buf[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        buf[40..44].copy_from_slice(&ACPI_MADT_FLAG_PCAT_COMPAT.to_le_bytes());

        let mut off = MADT_HEADER_LEN;
        // Type 0: enabled xAPIC ID 0.
        buf[off] = ACPI_MADT_TYPE_LOCAL_APIC;
        buf[off + 1] = 8;
        buf[off + 2] = 0;
        buf[off + 3] = 0;
        buf[off + 4..off + 8].copy_from_slice(&ACPI_LAPIC_FLAG_ENABLED.to_le_bytes());
        off += 8;

        // Type 0: disabled xAPIC ID 1.
        buf[off] = ACPI_MADT_TYPE_LOCAL_APIC;
        buf[off + 1] = 8;
        buf[off + 2] = 1;
        buf[off + 3] = 1;
        buf[off + 4..off + 8].copy_from_slice(&0u32.to_le_bytes());
        off += 8;

        // Type 0: online-capable xAPIC ID 2.
        buf[off] = ACPI_MADT_TYPE_LOCAL_APIC;
        buf[off + 1] = 8;
        buf[off + 2] = 2;
        buf[off + 3] = 2;
        buf[off + 4..off + 8].copy_from_slice(&ACPI_LAPIC_FLAG_ONLINE_CAPABLE.to_le_bytes());
        off += 8;

        // Type 1: I/O APIC ID 8.
        buf[off] = ACPI_MADT_TYPE_IO_APIC;
        buf[off + 1] = 12;
        buf[off + 2] = 8;
        buf[off + 4..off + 8].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&0u32.to_le_bytes());
        off += 12;

        // Type 2: ISO IRQ0 -> GSI 2.
        buf[off] = ACPI_MADT_TYPE_INT_SRC_OVERRIDE;
        buf[off + 1] = 10;
        buf[off + 2] = 0;
        buf[off + 3] = 0;
        buf[off + 4..off + 8].copy_from_slice(&2u32.to_le_bytes());
        buf[off + 8..off + 10].copy_from_slice(&0x0005u16.to_le_bytes());
        off += 10;

        // Type 5: 64-bit LAPIC address override.
        buf[off] = ACPI_MADT_TYPE_LAPIC_ADDR_OVERRIDE;
        buf[off + 1] = 12;
        buf[off + 4..off + 12].copy_from_slice(&0x0000_0001_FEE0_0000u64.to_le_bytes());
        off += 12;

        // Type 9: enabled x2APIC ID 0x100.
        buf[off] = ACPI_MADT_TYPE_LOCAL_X2APIC;
        buf[off + 1] = 16;
        buf[off + 4..off + 8].copy_from_slice(&0x100u32.to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&ACPI_LAPIC_FLAG_ENABLED.to_le_bytes());
        buf[off + 12..off + 16].copy_from_slice(&100u32.to_le_bytes());
        off += 16;

        // Type 9: disabled x2APIC ID 0x101.
        buf[off] = ACPI_MADT_TYPE_LOCAL_X2APIC;
        buf[off + 1] = 16;
        buf[off + 4..off + 8].copy_from_slice(&0x101u32.to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&0u32.to_le_bytes());
        buf[off + 12..off + 16].copy_from_slice(&101u32.to_le_bytes());

        finalize_sdt(&mut buf, MADT_SIGNATURE, 4);
        buf
    }

    fn build_sample_mcfg_multi() -> [u8; MCFG_HEADER_LEN + 2 * MCFG_ALLOC_ENTRY_LEN] {
        let mut buf = [0u8; MCFG_HEADER_LEN + 2 * MCFG_ALLOC_ENTRY_LEN];
        let off0 = MCFG_HEADER_LEN;
        buf[off0..off0 + 8].copy_from_slice(&0xE000_0000u64.to_le_bytes());
        buf[off0 + 8..off0 + 10].copy_from_slice(&0u16.to_le_bytes());
        buf[off0 + 10] = 0;
        buf[off0 + 11] = 0x3F;

        let off1 = off0 + MCFG_ALLOC_ENTRY_LEN;
        buf[off1..off1 + 8].copy_from_slice(&0xF000_0000u64.to_le_bytes());
        buf[off1 + 8..off1 + 10].copy_from_slice(&1u16.to_le_bytes());
        buf[off1 + 10] = 0x10;
        buf[off1 + 11] = 0x7F;

        finalize_sdt(&mut buf, MCFG_SIGNATURE, 1);
        buf
    }

    fn build_sample_dmar() -> [u8; DMAR_HEADER_LEN + 24 + 24 + 32] {
        let mut buf = [0u8; DMAR_HEADER_LEN + 24 + 24 + 32];
        buf[36] = 47; // 48-bit host address width
        buf[37] = DMAR_FLAG_INTR_REMAP | DMAR_FLAG_X2APIC_OPT_OUT;

        // DRHD 0 (specific device scope: IOAPIC enum_id=8, bus 0x00, 0x1F.0).
        let mut off = DMAR_HEADER_LEN;
        buf[off..off + 2].copy_from_slice(&DMAR_STRUCT_TYPE_DRHD.to_le_bytes());
        buf[off + 2..off + 4].copy_from_slice(&24u16.to_le_bytes());
        buf[off + 4] = 0;
        buf[off + 5] = 0; // 4 KiB register set
        buf[off + 6..off + 8].copy_from_slice(&0u16.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        buf[off + 16] = DMAR_SCOPE_IOAPIC;
        buf[off + 17] = 8;
        buf[off + 20] = 8;
        buf[off + 21] = 0;
        buf[off + 22] = 0x1F;
        buf[off + 23] = 0;
        off += 24;

        // DRHD 1 (INCLUDE_PCI_ALL on segment 0, 4 KiB register set, 1 PCI endpoint scope).
        buf[off..off + 2].copy_from_slice(&DMAR_STRUCT_TYPE_DRHD.to_le_bytes());
        buf[off + 2..off + 4].copy_from_slice(&24u16.to_le_bytes());
        buf[off + 4] = DRHD_FLAG_INCLUDE_PCI_ALL;
        buf[off + 5] = 0; // Reserved, must be 0 per Intel VT-d §8.3
        buf[off + 6..off + 8].copy_from_slice(&0u16.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&0xFED9_4000u64.to_le_bytes());
        buf[off + 16] = DMAR_SCOPE_PCI_ENDPOINT;
        buf[off + 17] = 8;
        buf[off + 20] = 0;
        buf[off + 21] = 0;
        buf[off + 22] = 0x02;
        buf[off + 23] = 1;
        off += 24;

        // RMRR (segment 0, [0x7B00_0000, 0x7B00_FFFF], bus 0, 0x1D.0).
        buf[off..off + 2].copy_from_slice(&DMAR_STRUCT_TYPE_RMRR.to_le_bytes());
        buf[off + 2..off + 4].copy_from_slice(&32u16.to_le_bytes());
        buf[off + 6..off + 8].copy_from_slice(&0u16.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&0x7B00_0000u64.to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&0x7B00_FFFFu64.to_le_bytes());
        buf[off + 24] = DMAR_SCOPE_PCI_ENDPOINT;
        buf[off + 25] = 8;
        buf[off + 28] = 0;
        buf[off + 29] = 0;
        buf[off + 30] = 0x1D;
        buf[off + 31] = 0;

        finalize_sdt(&mut buf, DMAR_SIGNATURE, 1);
        buf
    }

    fn build_sample_uefi_mmap() -> [u8; 4 * 48] {
        let mut buf = [0u8; 4 * 48];
        let entries = [
            (uefi_mem_type::CONVENTIONAL, 0x0010_0000u64, 256u64, 0x0Fu64),
            (
                uefi_mem_type::BOOT_SERVICES_DATA,
                0x0020_0000u64,
                64u64,
                0x0Fu64,
            ),
            (uefi_mem_type::ACPI_RECLAIM, 0x0024_0000u64, 16u64, 0x0Fu64),
            (uefi_mem_type::LOADER_CODE, 0x0025_0000u64, 32u64, 0x0Fu64),
        ];
        for (i, (mtype, start, pages, attr)) in entries.into_iter().enumerate() {
            let off = i * 48;
            buf[off..off + 4].copy_from_slice(&mtype.to_le_bytes());
            buf[off + 8..off + 16].copy_from_slice(&start.to_le_bytes());
            buf[off + 24..off + 32].copy_from_slice(&pages.to_le_bytes());
            buf[off + 32..off + 40].copy_from_slice(&attr.to_le_bytes());
        }
        buf
    }

    #[test]
    fn rsdp_v1_rsdt_discovers_madt_mcfg_dmar_and_discards_reader() {
        let madt = build_sample_madt();
        let mcfg = build_sample_mcfg_multi();
        let dmar = build_sample_dmar();
        let mut ivrs = [0u8; SDT_HEADER_LEN];
        finalize_sdt(&mut ivrs, IVRS_SIGNATURE, 2);

        let mut rsdt = [0u8; SDT_HEADER_LEN + 4 * 4];
        rsdt[36..40].copy_from_slice(&0x2000u32.to_le_bytes());
        rsdt[40..44].copy_from_slice(&0x3000u32.to_le_bytes());
        rsdt[44..48].copy_from_slice(&0x4000u32.to_le_bytes());
        rsdt[48..52].copy_from_slice(&0x5000u32.to_le_bytes());
        finalize_sdt(&mut rsdt, RSDT_SIGNATURE, 1);

        let mut rsdp = [0u8; 20];
        finalize_rsdp_v1(&mut rsdp, 0x1000);

        let mut mem = MockPhysMem::new();
        mem.insert(0x0800, &rsdp);
        mem.insert(0x1000, &rsdt);
        mem.insert(0x2000, &madt);
        mem.insert(0x3000, &mcfg);
        mem.insert(0x4000, &dmar);
        mem.insert(0x5000, &ivrs);

        let mmap = build_sample_uefi_mmap();
        let session =
            BootPlatformSession::discover(mem, 0x0800, Some((&mmap, 48, 1, 0xABCD))).unwrap();
        let discarded = session.discard_boot_tables();
        assert!(discarded.boot_tables_discarded());

        let info = discarded.into_info();
        assert_eq!(info.acpi.rsdp.revision, 0);
        assert_eq!(info.acpi.rsdp.root_kind, RootSdtKind::Rsdt);
        assert!(info.acpi.ivrs_present);
        assert_eq!(info.acpi.scanned_table_count, 4);

        let mmap_info = info.uefi_mmap.unwrap();
        assert_eq!(mmap_info.entries().len(), 4);
        assert_eq!(mmap_info.map_key, 0xABCD);
        assert_eq!(mmap_info.conventional_bytes, 256 * 4096);
        assert_eq!(mmap_info.boot_services_reclaim_bytes, 64 * 4096);
        assert_eq!(mmap_info.acpi_reclaim_bytes, 16 * 4096);
        assert_eq!(mmap_info.loader_bytes, 32 * 4096);
        assert_eq!(info.reclaimable_boot_bytes(), (64 + 16) * 4096);

        let m = info.madt().unwrap();
        assert_eq!(m.local_apic_addr, 0x0000_0001_FEE0_0000);
        assert!(m.has_legacy_pic());
        assert_eq!(m.disabled_cpu_count, 2);
        assert_eq!(m.local_apics().len(), 2);
        assert_eq!(m.x2apics().len(), 1);
        assert_eq!(m.x2apics()[0].x2apic_id, 0x100);
        assert_eq!(m.io_apics().len(), 1);
        assert_eq!(m.io_apics()[0].io_apic_id, 8);
        assert_eq!(m.interrupt_overrides().len(), 1);
        assert_eq!(m.interrupt_overrides()[0].global_system_interrupt, 2);
        assert_eq!(m.select_secondary_apic_id(0, 0), Some(2));
        let mut all_ids = [0u32; 8];
        let n = m.collect_enabled_apic_ids(&mut all_ids);
        assert_eq!(&all_ids[..n], &[0, 2, 0x100]);

        let c = info.mcfg().unwrap();
        assert_eq!(c.entries().len(), 2);
        assert_eq!(c.entries()[0].ecam_addr(0, 1, 2), Some(0xE000_A000));
        assert_eq!(c.entries()[1].segment_group, 1);
        assert_eq!(
            c.entries()[1].mmio_window(),
            Some((0xF100_0000, 0xF800_0000))
        );
        assert_eq!(c.find_entry(1, 0x20).unwrap().start_bus, 0x10);
        assert_eq!(c.find_entry(1, 0x0F), None);

        let d = info.dmar().unwrap();
        assert_eq!(d.host_address_width_bits(), 48);
        assert!(d.intr_remap_supported());
        assert!(d.x2apic_opt_out());
        assert_eq!(d.drhds().len(), 2);
        assert!(!d.drhds()[0].include_pci_all());
        assert_eq!(d.drhds()[0].register_size_bytes(), 4096);
        assert_eq!(d.drhds()[0].scopes()[0].scope_type, DMAR_SCOPE_IOAPIC);
        assert_eq!(d.drhds()[0].scopes()[0].enumeration_id, 8);
        assert!(d.drhds()[1].include_pci_all());
        assert_eq!(d.drhds()[1].register_size_bytes(), 4096);
        assert_eq!(d.drhds()[1].scopes()[0].path()[0].device, 0x02);
        assert_eq!(d.drhds()[1].scopes()[0].path()[0].function, 1);
        assert_eq!(d.rmrrs().len(), 1);
        assert_eq!(d.rmrrs()[0].base_address, 0x7B00_0000);
        assert_eq!(d.rmrrs()[0].end_address(), Some(0x7B01_0000));
    }

    #[test]
    fn rsdp_v2_xsdt_preferred_over_rsdt() {
        let mcfg = {
            let mut buf = [0u8; MCFG_HEADER_LEN + MCFG_ALLOC_ENTRY_LEN];
            buf[MCFG_HEADER_LEN..MCFG_HEADER_LEN + 8]
                .copy_from_slice(&0xE000_0000u64.to_le_bytes());
            buf[MCFG_HEADER_LEN + 11] = 0xFF;
            finalize_sdt(&mut buf, MCFG_SIGNATURE, 1);
            buf
        };
        let mut xsdt = [0u8; SDT_HEADER_LEN + 8];
        xsdt[36..44].copy_from_slice(&0x3000u64.to_le_bytes());
        finalize_sdt(&mut xsdt, XSDT_SIGNATURE, 1);

        let mut rsdp = [0u8; 36];
        finalize_rsdp_v2(&mut rsdp, 0x1000, 0x2000);

        let mut mem = MockPhysMem::new();
        mem.insert(0x0800, &rsdp);
        mem.insert(0x2000, &xsdt);
        mem.insert(0x3000, &mcfg);

        let acpi = discover_acpi_tables(&mem, 0x0800).unwrap();
        assert_eq!(acpi.rsdp.revision, 2);
        assert_eq!(acpi.rsdp.root_kind, RootSdtKind::Xsdt);
        assert_eq!(acpi.rsdp.root_sdt_phys, 0x2000);
        assert!(acpi.madt.is_none());
        assert!(acpi.dmar.is_none());
        assert_eq!(acpi.mcfg.unwrap().entries().len(), 1);
    }

    #[test]
    fn rejects_bad_signatures_checksums_truncation_and_cycles() {
        // Bad RSDP signature.
        let mut bad_rsdp = [0u8; 20];
        finalize_rsdp_v1(&mut bad_rsdp, 0x1000);
        bad_rsdp[0] = b'X';
        let mut mem = MockPhysMem::new();
        mem.insert(0x0800, &bad_rsdp);
        assert_eq!(
            parse_rsdp_with(&mem, 0x0800),
            Err(UefiAcpiError::BadRsdpSignature)
        );

        // Bad RSDP v2 extended checksum.
        let mut bad_v2 = [0u8; 36];
        finalize_rsdp_v2(&mut bad_v2, 0, 0x2000);
        bad_v2[32] = bad_v2[32].wrapping_add(1);
        let mut mem2 = MockPhysMem::new();
        mem2.insert(0x0800, &bad_v2);
        assert_eq!(
            parse_rsdp_with(&mem2, 0x0800),
            Err(UefiAcpiError::BadExtendedChecksum)
        );

        // Unsupported RSDP revision 1.
        let mut rev1 = [0u8; 20];
        finalize_rsdp_v1(&mut rev1, 0x1000);
        rev1[15] = 1;
        let sum = rev1
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != 8)
            .fold(0u8, |acc, (_, &b)| acc.wrapping_add(b));
        rev1[8] = 0u8.wrapping_sub(sum);
        let mut mem3 = MockPhysMem::new();
        mem3.insert(0x0800, &rev1);
        assert_eq!(
            parse_rsdp_with(&mem3, 0x0800),
            Err(UefiAcpiError::UnsupportedRsdpRevision(1))
        );

        // Self-referential XSDT cycle rejected.
        let mut xsdt = [0u8; SDT_HEADER_LEN + 8];
        xsdt[36..44].copy_from_slice(&0x2000u64.to_le_bytes());
        finalize_sdt(&mut xsdt, XSDT_SIGNATURE, 1);
        let mut rsdp = [0u8; 36];
        finalize_rsdp_v2(&mut rsdp, 0, 0x2000);
        let mut mem_cyc = MockPhysMem::new();
        mem_cyc.insert(0x0800, &rsdp);
        mem_cyc.insert(0x2000, &xsdt);
        assert_eq!(
            discover_acpi_tables(&mem_cyc, 0x0800),
            Err(UefiAcpiError::SdtCycle { phys_addr: 0x2000 })
        );

        // Duplicate MADT rejected.
        let madt = build_sample_madt();
        let mut xsdt_dup = [0u8; SDT_HEADER_LEN + 16];
        xsdt_dup[36..44].copy_from_slice(&0x3000u64.to_le_bytes());
        xsdt_dup[44..52].copy_from_slice(&0x4000u64.to_le_bytes());
        finalize_sdt(&mut xsdt_dup, XSDT_SIGNATURE, 1);
        let mut mem_dup = MockPhysMem::new();
        mem_dup.insert(0x0800, &rsdp);
        mem_dup.insert(0x2000, &xsdt_dup);
        mem_dup.insert(0x3000, &madt);
        mem_dup.insert(0x4000, &madt);
        assert_eq!(
            discover_acpi_tables(&mem_dup, 0x0800),
            Err(UefiAcpiError::DuplicateTable(MADT_SIGNATURE))
        );

        // Truncated MADT and bad checksum rejected.
        assert_eq!(
            parse_madt(&madt[..madt.len() - 1]),
            Err(UefiAcpiError::Truncated {
                table: MADT_SIGNATURE
            })
        );
        let mut bad_madt = madt;
        bad_madt[9] = bad_madt[9].wrapping_add(1);
        assert_eq!(
            parse_madt(&bad_madt),
            Err(UefiAcpiError::BadChecksum {
                table: MADT_SIGNATURE
            })
        );
    }

    #[test]
    fn mcfg_and_dmar_reject_overlaps_overflow_and_duplicate_include_all() {
        // Overlapping MCFG bus range in same segment.
        let mut mcfg = [0u8; MCFG_HEADER_LEN + 2 * MCFG_ALLOC_ENTRY_LEN];
        mcfg[MCFG_HEADER_LEN..MCFG_HEADER_LEN + 8].copy_from_slice(&0xE000_0000u64.to_le_bytes());
        mcfg[MCFG_HEADER_LEN + 10] = 0;
        mcfg[MCFG_HEADER_LEN + 11] = 0x20;
        let off1 = MCFG_HEADER_LEN + MCFG_ALLOC_ENTRY_LEN;
        mcfg[off1..off1 + 8].copy_from_slice(&0xF000_0000u64.to_le_bytes());
        mcfg[off1 + 10] = 0x10;
        mcfg[off1 + 11] = 0x30;
        finalize_sdt(&mut mcfg, MCFG_SIGNATURE, 1);
        assert_eq!(
            parse_mcfg(&mcfg),
            Err(UefiAcpiError::OverlappingRange {
                table: MCFG_SIGNATURE
            })
        );

        // MCFG window overflowing 52-bit HPA limit.
        let mut mcfg_ovf = [0u8; MCFG_HEADER_LEN + MCFG_ALLOC_ENTRY_LEN];
        mcfg_ovf[MCFG_HEADER_LEN..MCFG_HEADER_LEN + 8]
            .copy_from_slice(&(MAX_HPA_END - 0x10_0000).to_le_bytes());
        mcfg_ovf[MCFG_HEADER_LEN + 10] = 0;
        mcfg_ovf[MCFG_HEADER_LEN + 11] = 1;
        finalize_sdt(&mut mcfg_ovf, MCFG_SIGNATURE, 1);
        assert!(matches!(
            parse_mcfg(&mcfg_ovf),
            Err(UefiAcpiError::InvalidAddressRange {
                table: MCFG_SIGNATURE,
                ..
            })
        ));

        // Duplicate DRHD INCLUDE_PCI_ALL in segment 0.
        let mut dmar = [0u8; DMAR_HEADER_LEN + 16 + 16];
        dmar[36] = 38;
        let off0 = DMAR_HEADER_LEN;
        dmar[off0..off0 + 2].copy_from_slice(&DMAR_STRUCT_TYPE_DRHD.to_le_bytes());
        dmar[off0 + 2..off0 + 4].copy_from_slice(&16u16.to_le_bytes());
        dmar[off0 + 4] = DRHD_FLAG_INCLUDE_PCI_ALL;
        dmar[off0 + 8..off0 + 16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        let off2 = off0 + 16;
        dmar[off2..off2 + 2].copy_from_slice(&DMAR_STRUCT_TYPE_DRHD.to_le_bytes());
        dmar[off2 + 2..off2 + 4].copy_from_slice(&16u16.to_le_bytes());
        dmar[off2 + 4] = DRHD_FLAG_INCLUDE_PCI_ALL;
        dmar[off2 + 8..off2 + 16].copy_from_slice(&0xFED9_1000u64.to_le_bytes());
        finalize_sdt(&mut dmar, DMAR_SIGNATURE, 1);
        assert_eq!(
            parse_dmar(&dmar),
            Err(UefiAcpiError::DuplicateIncludePciAll { segment: 0 })
        );

        // Inverted RMRR range.
        let mut rmrr_bad = [0u8; DMAR_HEADER_LEN + 24];
        rmrr_bad[36] = 38;
        rmrr_bad[DMAR_HEADER_LEN..DMAR_HEADER_LEN + 2]
            .copy_from_slice(&DMAR_STRUCT_TYPE_RMRR.to_le_bytes());
        rmrr_bad[DMAR_HEADER_LEN + 2..DMAR_HEADER_LEN + 4].copy_from_slice(&24u16.to_le_bytes());
        rmrr_bad[DMAR_HEADER_LEN + 8..DMAR_HEADER_LEN + 16]
            .copy_from_slice(&0x7B01_0000u64.to_le_bytes());
        rmrr_bad[DMAR_HEADER_LEN + 16..DMAR_HEADER_LEN + 24]
            .copy_from_slice(&0x7B00_FFFFu64.to_le_bytes());
        finalize_sdt(&mut rmrr_bad, DMAR_SIGNATURE, 1);
        assert!(matches!(
            parse_dmar(&rmrr_bad),
            Err(UefiAcpiError::InvalidAddressRange {
                table: DMAR_SIGNATURE,
                ..
            })
        ));
    }

    #[test]
    fn rejects_excess_entries_and_bad_uefi_mmap() {
        // Excess MCFG entries (> MAX_MCFG_ENTRIES = 16).
        let mut mcfg = [0u8; MCFG_HEADER_LEN + (MAX_MCFG_ENTRIES + 1) * MCFG_ALLOC_ENTRY_LEN];
        finalize_sdt(&mut mcfg, MCFG_SIGNATURE, 1);
        assert_eq!(
            parse_mcfg(&mcfg),
            Err(UefiAcpiError::CapacityExceeded {
                table: MCFG_SIGNATURE,
                limit: MAX_MCFG_ENTRIES
            })
        );

        // Excess UEFI memory map entries.
        let mut big_mmap = [0u8; (MAX_UEFI_MMAP_ENTRIES + 1) * 40];
        for i in 0..=MAX_UEFI_MMAP_ENTRIES {
            let off = i * 40;
            let addr = 0x0010_0000u64 + (i as u64) * 4096;
            big_mmap[off + 8..off + 16].copy_from_slice(&addr.to_le_bytes());
            big_mmap[off + 24..off + 32].copy_from_slice(&1u64.to_le_bytes());
        }
        assert_eq!(
            parse_uefi_memory_map(&big_mmap, 40, 1, 0),
            Err(UefiAcpiError::CapacityExceeded {
                table: UEFI_MMAP_ERROR_TAG,
                limit: MAX_UEFI_MMAP_ENTRIES
            })
        );

        // Overlapping UEFI descriptors.
        let mut overlap = [0u8; 2 * 40];
        overlap[8..16].copy_from_slice(&0x0010_0000u64.to_le_bytes());
        overlap[24..32].copy_from_slice(&4u64.to_le_bytes());
        overlap[48..56].copy_from_slice(&0x0010_2000u64.to_le_bytes());
        overlap[64..72].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(
            parse_uefi_memory_map(&overlap, 40, 1, 0),
            Err(UefiAcpiError::OverlappingRange {
                table: UEFI_MMAP_ERROR_TAG
            })
        );
    }

    #[test]
    fn discard_boot_tables_drops_transient_reader() {
        use core::sync::atomic::{AtomicBool, Ordering};

        struct DropSpyReader<'a> {
            mem: MockPhysMem,
            dropped: &'a AtomicBool,
        }

        impl AcpiTableReader for DropSpyReader<'_> {
            fn read_bytes(&self, phys_addr: u64, len: usize) -> Option<&[u8]> {
                self.mem.read_bytes(phys_addr, len)
            }
        }

        impl Drop for DropSpyReader<'_> {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Release);
            }
        }

        let mut xsdt = [0u8; SDT_HEADER_LEN];
        finalize_sdt(&mut xsdt, XSDT_SIGNATURE, 1);
        let mut rsdp = [0u8; 36];
        finalize_rsdp_v2(&mut rsdp, 0, 0x2000);
        let mut mem = MockPhysMem::new();
        mem.insert(0x0800, &rsdp);
        mem.insert(0x2000, &xsdt);

        let dropped = AtomicBool::new(false);
        let reader = DropSpyReader {
            mem,
            dropped: &dropped,
        };
        let session = BootPlatformSession::discover(reader, 0x0800, None).unwrap();
        assert!(!dropped.load(Ordering::Acquire));

        let discarded = session.discard_boot_tables();
        assert!(dropped.load(Ordering::Acquire));
        assert!(discarded.boot_tables_discarded());
        assert_eq!(discarded.info().acpi.scanned_table_count, 0);
    }

    #[test]
    fn madt_mcfg_and_dmar_reject_malformed_substructures() {
        // MADT entry_len == 0 (infinite-loop guard) and excess xAPICs.
        let mut bad_madt = [0u8; MADT_HEADER_LEN + 8];
        bad_madt[MADT_HEADER_LEN] = ACPI_MADT_TYPE_LOCAL_APIC;
        bad_madt[MADT_HEADER_LEN + 1] = 0;
        finalize_sdt(&mut bad_madt, MADT_SIGNATURE, 4);
        assert_eq!(
            parse_madt(&bad_madt),
            Err(UefiAcpiError::InvalidEntry {
                table: MADT_SIGNATURE,
                entry_type: 0
            })
        );

        let mut many_apics = [0u8; MADT_HEADER_LEN + (MAX_MADT_APICS + 1) * 8];
        for i in 0..=MAX_MADT_APICS {
            let off = MADT_HEADER_LEN + i * 8;
            many_apics[off] = ACPI_MADT_TYPE_LOCAL_APIC;
            many_apics[off + 1] = 8;
            many_apics[off + 2] = i as u8;
            many_apics[off + 3] = i as u8;
            many_apics[off + 4..off + 8].copy_from_slice(&ACPI_LAPIC_FLAG_ENABLED.to_le_bytes());
        }
        finalize_sdt(&mut many_apics, MADT_SIGNATURE, 4);
        assert_eq!(
            parse_madt(&many_apics),
            Err(UefiAcpiError::CapacityExceeded {
                table: MADT_SIGNATURE,
                limit: MAX_MADT_APICS
            })
        );

        // MCFG unaligned base, inverted bus range, and cross-segment MMIO overlap.
        let mut unaligned = [0u8; MCFG_HEADER_LEN + MCFG_ALLOC_ENTRY_LEN];
        unaligned[MCFG_HEADER_LEN..MCFG_HEADER_LEN + 8]
            .copy_from_slice(&0xE000_0001u64.to_le_bytes());
        finalize_sdt(&mut unaligned, MCFG_SIGNATURE, 1);
        assert!(matches!(
            parse_mcfg(&unaligned),
            Err(UefiAcpiError::InvalidAddressRange {
                table: MCFG_SIGNATURE,
                ..
            })
        ));

        let mut inverted = [0u8; MCFG_HEADER_LEN + MCFG_ALLOC_ENTRY_LEN];
        inverted[MCFG_HEADER_LEN..MCFG_HEADER_LEN + 8]
            .copy_from_slice(&0xE000_0000u64.to_le_bytes());
        inverted[MCFG_HEADER_LEN + 10] = 5;
        inverted[MCFG_HEADER_LEN + 11] = 4;
        finalize_sdt(&mut inverted, MCFG_SIGNATURE, 1);
        assert!(matches!(
            parse_mcfg(&inverted),
            Err(UefiAcpiError::InvalidAddressRange {
                table: MCFG_SIGNATURE,
                ..
            })
        ));

        let mut cross_seg = [0u8; MCFG_HEADER_LEN + 2 * MCFG_ALLOC_ENTRY_LEN];
        cross_seg[MCFG_HEADER_LEN..MCFG_HEADER_LEN + 8]
            .copy_from_slice(&0xE000_0000u64.to_le_bytes());
        cross_seg[MCFG_HEADER_LEN + 10] = 0;
        cross_seg[MCFG_HEADER_LEN + 11] = 0x10;
        let off1 = MCFG_HEADER_LEN + MCFG_ALLOC_ENTRY_LEN;
        cross_seg[off1..off1 + 8].copy_from_slice(&0xE000_0000u64.to_le_bytes());
        cross_seg[off1 + 8..off1 + 10].copy_from_slice(&1u16.to_le_bytes());
        cross_seg[off1 + 10] = 0x08;
        cross_seg[off1 + 11] = 0x18;
        finalize_sdt(&mut cross_seg, MCFG_SIGNATURE, 1);
        assert_eq!(
            parse_mcfg(&cross_seg),
            Err(UefiAcpiError::OverlappingRange {
                table: MCFG_SIGNATURE
            })
        );

        // DMAR invalid PCI device number (> 31), nonzero reserved byte 5, and overlapping DRHD MMIO.
        let mut bad_scope = [0u8; DMAR_HEADER_LEN + 24];
        bad_scope[36] = 38;
        let o = DMAR_HEADER_LEN;
        bad_scope[o..o + 2].copy_from_slice(&DMAR_STRUCT_TYPE_DRHD.to_le_bytes());
        bad_scope[o + 2..o + 4].copy_from_slice(&24u16.to_le_bytes());
        bad_scope[o + 8..o + 16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        bad_scope[o + 16] = DMAR_SCOPE_PCI_ENDPOINT;
        bad_scope[o + 17] = 8;
        bad_scope[o + 22] = 32; // invalid PCI device > 31
        finalize_sdt(&mut bad_scope, DMAR_SIGNATURE, 1);
        assert_eq!(
            parse_dmar(&bad_scope),
            Err(UefiAcpiError::InvalidEntry {
                table: DMAR_SIGNATURE,
                entry_type: DMAR_STRUCT_TYPE_DRHD
            })
        );

        let mut bad_reserved = [0u8; DMAR_HEADER_LEN + 16];
        bad_reserved[36] = 38;
        bad_reserved[o..o + 2].copy_from_slice(&DMAR_STRUCT_TYPE_DRHD.to_le_bytes());
        bad_reserved[o + 2..o + 4].copy_from_slice(&16u16.to_le_bytes());
        bad_reserved[o + 5] = 2; // reserved byte 5 must be 0 per Intel VT-d §8.3
        bad_reserved[o + 8..o + 16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        finalize_sdt(&mut bad_reserved, DMAR_SIGNATURE, 1);
        assert_eq!(
            parse_dmar(&bad_reserved),
            Err(UefiAcpiError::InvalidEntry {
                table: DMAR_SIGNATURE,
                entry_type: DMAR_STRUCT_TYPE_DRHD
            })
        );

        let mut drhd_overlap = [0u8; DMAR_HEADER_LEN + 16 + 16];
        drhd_overlap[36] = 38;
        drhd_overlap[o..o + 2].copy_from_slice(&DMAR_STRUCT_TYPE_DRHD.to_le_bytes());
        drhd_overlap[o + 2..o + 4].copy_from_slice(&16u16.to_le_bytes());
        drhd_overlap[o + 5] = 0; // reserved byte 5 = 0; fixed 4 KiB [0xFED9_0000, 0xFED9_1000)
        drhd_overlap[o + 8..o + 16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        let o2 = o + 16;
        drhd_overlap[o2..o2 + 2].copy_from_slice(&DMAR_STRUCT_TYPE_DRHD.to_le_bytes());
        drhd_overlap[o2 + 2..o2 + 4].copy_from_slice(&16u16.to_le_bytes());
        drhd_overlap[o2 + 5] = 0; // collides with first unit's 4 KiB page
        drhd_overlap[o2 + 8..o2 + 16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        finalize_sdt(&mut drhd_overlap, DMAR_SIGNATURE, 1);
        assert_eq!(
            parse_dmar(&drhd_overlap),
            Err(UefiAcpiError::OverlappingRange {
                table: DMAR_SIGNATURE
            })
        );

        // RSDP physical address >= MAX_HPA_END rejected cleanly.
        let mem = MockPhysMem::new();
        assert!(matches!(
            parse_rsdp_with(&mem, MAX_HPA_END),
            Err(UefiAcpiError::InvalidAddressRange {
                table: RSDP_ERROR_TAG,
                ..
            })
        ));

        // UEFI bad version rejected.
        assert_eq!(
            parse_uefi_memory_map(&[0u8; 40], 40, 2, 0),
            Err(UefiAcpiError::UnsupportedUefiDescriptorVersion(2))
        );
    }

    #[test]
    fn ignores_large_unrecognized_xsdt_tables_over_64k() {
        // Ignored OEM SSDT header declaring length = 128 KiB (> MAX_ACPI_TABLE_LEN)
        // with an intentionally invalid checksum. Only the 4-byte signature should be peeked.
        let mut oversized_ssdt = [0u8; SDT_HEADER_LEN];
        oversized_ssdt[0..4].copy_from_slice(b"SSDT");
        oversized_ssdt[4..8].copy_from_slice(&(131_072u32).to_le_bytes());
        oversized_ssdt[9] = 0xAA; // bad checksum

        let mut mcfg = [0u8; MCFG_HEADER_LEN + MCFG_ALLOC_ENTRY_LEN];
        mcfg[MCFG_HEADER_LEN..MCFG_HEADER_LEN + 8].copy_from_slice(&0xE000_0000u64.to_le_bytes());
        mcfg[MCFG_HEADER_LEN + 11] = 0xFF;
        finalize_sdt(&mut mcfg, MCFG_SIGNATURE, 1);

        let mut xsdt = [0u8; SDT_HEADER_LEN + 16];
        xsdt[36..44].copy_from_slice(&0x3000u64.to_le_bytes());
        xsdt[44..52].copy_from_slice(&0x4000u64.to_le_bytes());
        finalize_sdt(&mut xsdt, XSDT_SIGNATURE, 1);

        let mut rsdp = [0u8; 36];
        finalize_rsdp_v2(&mut rsdp, 0, 0x2000);

        let mut mem = MockPhysMem::new();
        mem.insert(0x0800, &rsdp);
        mem.insert(0x2000, &xsdt);
        mem.insert(0x3000, &oversized_ssdt);
        mem.insert(0x4000, &mcfg);

        let acpi = discover_acpi_tables(&mem, 0x0800).unwrap();
        assert_eq!(acpi.scanned_table_count, 2);
        assert!(acpi.madt.is_none());
        assert!(acpi.dmar.is_none());
        assert_eq!(acpi.mcfg.unwrap().entries().len(), 1);
    }
}
