//! Validated 64-bit ELF loader, `BootInfo` staging, and `CPL3` entry-frame
//! construction (`HV09-elf-loader`, design §3.1, §3.3, §5).
//!
//! # Guarantees
//!
//! - **Zero panics on untrusted ELF bytes:** all header and program-header
//!   parsing uses checked slicing, explicit little-endian decoding, and checked
//!   arithmetic with zero heap allocation (`#![no_std]`).
//! - **W^X and user-half confinement:** rejects `ET_EXEC` mismatches,
//!   non-x86-64/non-64-bit/big-endian images, `PF_W | PF_X` segments,
//!   `p_filesz > p_memsz`, invalid `p_align`, overlapping page ranges,
//!   non-canonical or kernel-range virtual addresses, and entry points outside
//!   an executable `PT_LOAD` segment.
//! - **Safe composition with `HV06` and `HV08`:** constructs and validates the
//!   initial `CPL3` [`IretqFrame`] through `HV06`'s [`validate_iretq_frame`],
//!   maps `PT_LOAD` pages with exact W^X flags and `BootInfo` read-only via
//!   `HV03`'s [`PageTableRoot::map_4k`], and exposes
//!   [`ValidatedElf::prot_for_kernel_page`] for `HV08`'s
//!   [`crate::address_space::PartitionAddressSpace::new_agent`].
//! - **Minimal `unsafe` surface:** all ELF parsing, validation, copying, and
//!   `BootInfo` encoding are pure safe Rust. Only the bare-metal
//!   `enter_cpl3` helper (delegating to `HV06`'s `iretq_resume`) uses `unsafe`.

use core::mem::offset_of;

use hv_abi::{
    BootInfo, BootInfoError, HvStatus, ProtFlags, VcpuSharedState, BOOT_INFO_RESERVED1_LEN,
    INIT_CMDLINE_MAX, PAGE_SIZE, USER_VA_LIMIT,
};

use crate::entry_area::{USER_CODE64_SELECTOR, USER_DATA_SELECTOR};
use crate::page_table::{is_canonical_va, is_valid_phys_4k, PageTableMemory, PageTableRoot};
use crate::syscall::{validate_iretq_frame, IretqFrame, RFLAGS_ALWAYS_1, RFLAGS_IF};

/// ELF magic prefix (`\x7fELF`).
pub const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
/// `e_ident[EI_CLASS]` byte offset.
pub const EI_CLASS: usize = 4;
/// `e_ident[EI_DATA]` byte offset.
pub const EI_DATA: usize = 5;
/// `e_ident[EI_VERSION]` byte offset.
pub const EI_VERSION: usize = 6;
/// 64-bit ELF object class (`ELFCLASS64`).
pub const ELFCLASS64: u8 = 2;
/// Little-endian two's-complement encoding (`ELFDATA2LSB`).
pub const ELFDATA2LSB: u8 = 1;
/// Current ELF version (`EV_CURRENT`).
pub const EV_CURRENT: u8 = 1;
/// Executable ELF file type (`ET_EXEC`).
pub const ET_EXEC: u16 = 2;
/// AMD x86-64 machine architecture (`EM_X86_64`).
pub const EM_X86_64: u16 = 62;

/// Minimum size of an ELF64 file header (`Elf64_Ehdr`).
pub const ELF64_EHDR_SIZE: usize = 64;
/// Minimum size of an ELF64 program header entry (`Elf64_Phdr`).
pub const ELF64_PHDR_SIZE: usize = 56;

/// Loadable program segment type (`PT_LOAD`).
pub const PT_LOAD: u32 = 1;
/// Segment flag: executable (`PF_X`).
pub const PF_X: u32 = 1 << 0;
/// Segment flag: writable (`PF_W`).
pub const PF_W: u32 = 1 << 1;
/// Segment flag: readable (`PF_R`).
pub const PF_R: u32 = 1 << 2;

/// Maximum number of `PT_LOAD` segments supported without heap allocation.
pub const MAX_LOAD_SEGMENTS: usize = 16;

/// Initial `RFLAGS` value for a newly entered `CPL3` partition (`IF = 1`, bit 1 = `1`).
pub const INITIAL_CPL3_RFLAGS: u64 = RFLAGS_IF | RFLAGS_ALWAYS_1;

/// Byte size of one encoded [`BootInfo`] page (`4096`).
pub const BOOT_INFO_PAGE_LEN: usize = PAGE_SIZE as usize;

/// Error returned by ELF64 validation, `BootInfo` staging, mapping, and frame setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    /// Input buffer is shorter than [`ELF64_EHDR_SIZE`] (64 bytes).
    TooShort,
    /// `e_ident[0..4]` does not equal `\x7fELF`.
    BadMagic,
    /// `e_ident[EI_CLASS]` is not [`ELFCLASS64`].
    UnsupportedClass { class: u8 },
    /// `e_ident[EI_DATA]` is not [`ELFDATA2LSB`].
    UnsupportedEndian { data: u8 },
    /// `e_ident[EI_VERSION]` or `e_version` is not `1`.
    UnsupportedVersion { version: u32 },
    /// `e_type` is not [`ET_EXEC`].
    UnsupportedType { e_type: u16 },
    /// `e_machine` is not [`EM_X86_64`].
    UnsupportedMachine { machine: u16 },
    /// `e_ehsize` is smaller than [`ELF64_EHDR_SIZE`] or exceeds the buffer length.
    InvalidHeaderSize { ehsize: u16 },
    /// `e_phentsize` is smaller than [`ELF64_PHDR_SIZE`].
    InvalidPhdrEntrySize { phentsize: u16 },
    /// `e_phnum` is zero.
    NoProgramHeaders,
    /// Program header table offset/size overflows or exceeds the buffer length.
    ProgramHeaderTableOutOfBounds,
    /// `e_entry` is non-canonical or `>= USER_VA_LIMIT`.
    InvalidEntryPoint { entry: u64 },
    /// The ELF image contains more than [`MAX_LOAD_SEGMENTS`] `PT_LOAD` segments.
    TooManySegments { max: usize },
    /// No `PT_LOAD` segments were present in the program header table.
    NoLoadSegments,
    /// A `PT_LOAD` segment has `p_memsz == 0`.
    EmptySegment { index: usize },
    /// A `PT_LOAD` segment specifies none of `PF_R`, `PF_W`, or `PF_X`.
    EmptySegmentPermissions { index: usize },
    /// A `PT_LOAD` segment has `p_filesz > p_memsz`.
    FileSizeExceedsMemSize { index: usize },
    /// A `PT_LOAD` segment's `p_offset + p_filesz` overflows or exceeds the buffer.
    SegmentOutOfBounds { index: usize },
    /// A `PT_LOAD` segment's virtual address range is non-canonical, overflows,
    /// or reaches/exceeds [`USER_VA_LIMIT`].
    InvalidSegmentVaddr { index: usize },
    /// A `PT_LOAD` segment sets both `PF_W` and `PF_X` (violates W^X).
    WritableExecutableSegment { index: usize },
    /// A `PT_LOAD` segment has a nonzero `p_align` that is not a power of two.
    InvalidSegmentAlignment { index: usize },
    /// A `PT_LOAD` segment violates `(p_vaddr ^ p_offset) & (p_align - 1) == 0`.
    MisalignedSegment { index: usize },
    /// Two `PT_LOAD` segments overlap at 4 KiB page granularity.
    OverlappingSegments { first: usize, second: usize },
    /// `e_entry` does not lie inside any executable (`PF_X`) `PT_LOAD` segment.
    EntryNotExecutable { entry: u64 },
    /// [`BootInfo::validate`] rejected the supplied boot-info page.
    InvalidBootInfo(BootInfoError),
    /// `boot_info_gpa` is misaligned, overflows, reaches [`USER_VA_LIMIT`], or
    /// lies outside `[kernel_typed_base, kernel_typed_base + kernel_typed_len)`.
    InvalidBootInfoAddress { gpa: u64 },
    /// `[boot_info_gpa, boot_info_gpa + PAGE_SIZE)` overlaps a `PT_LOAD` segment page range.
    BootInfoOverlapsSegment { index: usize },
    /// `[boot_info_gpa, boot_info_gpa + PAGE_SIZE)` overlaps `VcpuSharedState`.
    BootInfoOverlapsSharedState,
    /// A `PT_LOAD` segment page range overlaps `VcpuSharedState`'s 4 KiB page range.
    SegmentOverlapsVcpuSharedState { index: usize },
    /// A `PT_LOAD` segment page range extends beyond `boot_info.ram_len`.
    SegmentExceedsRam {
        index: usize,
        page_end: u64,
        ram_len: u64,
    },
    /// A `PT_LOAD` segment page range lies outside `[KERNEL_TYPED_MEM]`.
    SegmentOutsideKernelTyped { index: usize },
    /// The supplied [`PartitionRam`] buffer is smaller than `boot_info.ram_len`.
    InvalidRamSize { expected: u64, actual: u64 },
    /// `initial_rsp` is zero, misaligned to 16 bytes, non-canonical, `>= USER_VA_LIMIT`,
    /// outside `(kernel_typed_base, kernel_typed_base + kernel_typed_len]`, or its
    /// top stack page overlaps `BootInfo`, `VcpuSharedState`, or a non-writable `PT_LOAD`.
    InvalidStackPointer { rsp: u64 },
    /// `slice_base_hpa` is zero, misaligned, exceeds 52-bit physical width, or overflows.
    InvalidBaseHpa { base_hpa: u64 },
    /// `HV06`'s [`validate_iretq_frame`] rejected the constructed `CPL3` entry frame.
    InvalidEntryFrame(HvStatus),
    /// A [`PageTableRoot`] operation failed while mapping the ELF or `BootInfo` page.
    PageTable(HvStatus),
    /// A [`PartitionRam`] zero-fill or copy operation exceeded the RAM bounds.
    RamWriteOutOfBounds,
    /// Partition 0 (`partition_id == 0`) must be loaded exclusively through
    /// `measured_p0::{stage_partition0_image, load_partition0_image}` (design §8.1).
    Partition0RequiresMeasuredImage,
}

/// Parsed fields of a validated ELF64 header (`Elf64_Ehdr`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Elf64Header {
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
}

/// Parsed and validated metadata for one `PT_LOAD` segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadSegment {
    /// Original program-header index in the ELF file.
    pub phdr_index: usize,
    /// File byte offset (`p_offset`).
    pub file_offset: u64,
    /// File byte length (`p_filesz <= p_memsz`).
    pub file_size: u64,
    /// Virtual / guest-physical load address (`p_vaddr`).
    pub vaddr: u64,
    /// Exclusive end virtual address (`p_vaddr + p_memsz`).
    pub vaddr_end: u64,
    /// Total in-memory segment size (`p_memsz > 0`).
    pub mem_size: u64,
    /// 4 KiB page-aligned start address (`vaddr & !(PAGE_SIZE - 1)`).
    pub page_start: u64,
    /// 4 KiB page-aligned exclusive end address (`align_up_4k(vaddr_end)`).
    pub page_end: u64,
    /// Required segment alignment (`p_align`).
    pub align: u64,
    /// Validated non-empty W^X protection flags derived from `p_flags`.
    pub prot: ProtFlags,
}

/// Borrowed view of a validated ELF64 executable with zero heap allocation.
#[derive(Clone, Copy, Debug)]
pub struct ValidatedElf<'a> {
    bytes: &'a [u8],
    header: Elf64Header,
    segments: [LoadSegment; MAX_LOAD_SEGMENTS],
    segment_count: usize,
}

impl<'a> ValidatedElf<'a> {
    /// Returns the validated ELF64 header.
    #[must_use]
    pub const fn header(&self) -> &Elf64Header {
        &self.header
    }

    /// Returns the validated executable entry point (`e_entry`).
    #[must_use]
    pub const fn entry_point(&self) -> u64 {
        self.header.e_entry
    }

    /// Returns the slice of validated `PT_LOAD` segments.
    #[must_use]
    pub fn segments(&self) -> &[LoadSegment] {
        &self.segments[..self.segment_count]
    }

    /// Returns the raw file bytes for `seg` (`p_offset..p_offset + p_filesz`).
    ///
    /// Returns `None` only if `seg` was not produced by this validator or its
    /// bounds exceed `self.bytes`.
    #[must_use]
    pub fn segment_bytes(&self, seg: &LoadSegment) -> Option<&'a [u8]> {
        let start = usize::try_from(seg.file_offset).ok()?;
        let len = usize::try_from(seg.file_size).ok()?;
        let end = start.checked_add(len)?;
        self.bytes.get(start..end)
    }

    /// Returns the highest page-aligned exclusive end VA across all `PT_LOAD` segments.
    #[must_use]
    pub fn max_page_end(&self) -> u64 {
        self.segments()
            .iter()
            .map(|seg| seg.page_end)
            .max()
            .unwrap_or(0)
    }

    /// Returns the exact W^X [`ProtFlags`] for a 4 KiB page inside `[KERNEL_TYPED_MEM]`
    /// so callers can feed this directly into
    /// [`crate::address_space::PartitionAddressSpace::new_agent`]:
    /// - `boot_info_gpa` -> `ProtFlags::READ` (`R--`, `NX`)
    /// - any `PT_LOAD` segment page -> that segment's validated W^X [`ProtFlags`]
    /// - any other `[KERNEL_TYPED_MEM]` page (stack, `VcpuSharedState`, heap) ->
    ///   `ProtFlags::READ | ProtFlags::WRITE` (`RW-`, `NX`).
    #[must_use]
    pub fn prot_for_kernel_page(&self, gpa: u64, boot_info_gpa: u64) -> ProtFlags {
        if gpa == boot_info_gpa {
            return ProtFlags::READ;
        }
        for seg in self.segments() {
            if gpa >= seg.page_start && gpa < seg.page_end {
                return seg.prot;
            }
        }
        ProtFlags::READ.union(ProtFlags::WRITE)
    }
}

/// Host-testable backing interface for copying ELF segments and staging
/// [`BootInfo`] into a partition's RAM slice `[0, len)`.
pub trait PartitionRam {
    /// Total length in bytes of the partition's RAM slice.
    fn len(&self) -> u64;

    /// Returns `true` if the RAM slice is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Zero-fills `[gpa, gpa + len)`.
    fn zero_range(&mut self, gpa: u64, len: u64) -> Result<(), ElfError>;

    /// Copies `src` into `[gpa, gpa + src.len())`.
    fn write_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), ElfError>;
}

/// Result returned after staging (and optionally mapping) an ELF image and its
/// [`BootInfo`] page into a partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedPartition {
    /// Validated `CPL3` [`IretqFrame`] ready for initial entry.
    pub entry_frame: IretqFrame,
    /// Guest virtual/physical address of the read-only [`BootInfo`] page.
    pub boot_info_va: u64,
    /// Guest entry point (`e_entry`).
    pub entry_point: u64,
    /// Number of `PT_LOAD` segments loaded.
    pub segment_count: usize,
    /// Total bytes copied from file-backed `p_filesz` regions.
    pub copied_bytes: u64,
    /// Total bytes zero-filled across BSS / sub-page padding within mapped pages.
    pub zeroed_pages_bytes: u64,
    /// Number of 4 KiB pages mapped (segments + `BootInfo` page; `0` if only staged).
    pub mapped_pages: u64,
}

const EMPTY_SEGMENT: LoadSegment = LoadSegment {
    phdr_index: 0,
    file_offset: 0,
    file_size: 0,
    vaddr: 0,
    vaddr_end: 0,
    mem_size: 0,
    page_start: 0,
    page_end: 0,
    align: 0,
    prot: ProtFlags::NONE,
};

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let bytes: [u8; 2] = buf.get(off..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(off..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let bytes: [u8; 8] = buf.get(off..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

const fn align_up_page_checked(addr: u64) -> Option<u64> {
    let mask = PAGE_SIZE - 1;
    match addr.checked_add(mask) {
        Some(rounded) => Some(rounded & !mask),
        None => None,
    }
}

const fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// Validates an untrusted ELF64 byte slice and returns a borrowed
/// [`ValidatedElf`] view without allocating or panicking.
pub fn validate_elf64(bytes: &[u8]) -> Result<ValidatedElf<'_>, ElfError> {
    if bytes.len() < ELF64_EHDR_SIZE {
        return Err(ElfError::TooShort);
    }
    if bytes.get(0..4) != Some(ELF_MAGIC.as_slice()) {
        return Err(ElfError::BadMagic);
    }
    let class = *bytes.get(EI_CLASS).ok_or(ElfError::TooShort)?;
    if class != ELFCLASS64 {
        return Err(ElfError::UnsupportedClass { class });
    }
    let data = *bytes.get(EI_DATA).ok_or(ElfError::TooShort)?;
    if data != ELFDATA2LSB {
        return Err(ElfError::UnsupportedEndian { data });
    }
    let ident_version = *bytes.get(EI_VERSION).ok_or(ElfError::TooShort)?;
    if ident_version != EV_CURRENT {
        return Err(ElfError::UnsupportedVersion {
            version: u32::from(ident_version),
        });
    }

    let e_type = read_u16_le(bytes, 16).ok_or(ElfError::TooShort)?;
    if e_type != ET_EXEC {
        return Err(ElfError::UnsupportedType { e_type });
    }
    let e_machine = read_u16_le(bytes, 18).ok_or(ElfError::TooShort)?;
    if e_machine != EM_X86_64 {
        return Err(ElfError::UnsupportedMachine { machine: e_machine });
    }
    let e_version = read_u32_le(bytes, 20).ok_or(ElfError::TooShort)?;
    if e_version != u32::from(EV_CURRENT) {
        return Err(ElfError::UnsupportedVersion { version: e_version });
    }
    let e_entry = read_u64_le(bytes, 24).ok_or(ElfError::TooShort)?;
    if !is_canonical_va(e_entry) || e_entry >= USER_VA_LIMIT {
        return Err(ElfError::InvalidEntryPoint { entry: e_entry });
    }
    let e_phoff = read_u64_le(bytes, 32).ok_or(ElfError::TooShort)?;
    let e_ehsize = read_u16_le(bytes, 52).ok_or(ElfError::TooShort)?;
    if (e_ehsize as usize) < ELF64_EHDR_SIZE || (e_ehsize as usize) > bytes.len() {
        return Err(ElfError::InvalidHeaderSize { ehsize: e_ehsize });
    }
    let e_phentsize = read_u16_le(bytes, 54).ok_or(ElfError::TooShort)?;
    if (e_phentsize as usize) < ELF64_PHDR_SIZE {
        return Err(ElfError::InvalidPhdrEntrySize {
            phentsize: e_phentsize,
        });
    }
    let e_phnum = read_u16_le(bytes, 56).ok_or(ElfError::TooShort)?;
    if e_phnum == 0 {
        return Err(ElfError::NoProgramHeaders);
    }

    let ph_bytes = u64::from(e_phnum)
        .checked_mul(u64::from(e_phentsize))
        .ok_or(ElfError::ProgramHeaderTableOutOfBounds)?;
    let ph_end = e_phoff
        .checked_add(ph_bytes)
        .ok_or(ElfError::ProgramHeaderTableOutOfBounds)?;
    if ph_end > (bytes.len() as u64) {
        return Err(ElfError::ProgramHeaderTableOutOfBounds);
    }

    let header = Elf64Header {
        e_type,
        e_machine,
        e_version,
        e_entry,
        e_phoff,
        e_ehsize,
        e_phentsize,
        e_phnum,
    };

    let mut segments = [EMPTY_SEGMENT; MAX_LOAD_SEGMENTS];
    let mut segment_count = 0usize;
    let mut entry_executable = false;

    for idx in 0..usize::from(e_phnum) {
        let ph_off_u64 = u64::from(e_phentsize)
            .checked_mul(idx as u64)
            .and_then(|rel| e_phoff.checked_add(rel))
            .ok_or(ElfError::ProgramHeaderTableOutOfBounds)?;
        let ph_off =
            usize::try_from(ph_off_u64).map_err(|_| ElfError::ProgramHeaderTableOutOfBounds)?;

        let p_type = read_u32_le(bytes, ph_off).ok_or(ElfError::ProgramHeaderTableOutOfBounds)?;
        if p_type != PT_LOAD {
            continue;
        }

        if segment_count >= MAX_LOAD_SEGMENTS {
            return Err(ElfError::TooManySegments {
                max: MAX_LOAD_SEGMENTS,
            });
        }

        let p_flags =
            read_u32_le(bytes, ph_off + 4).ok_or(ElfError::ProgramHeaderTableOutOfBounds)?;
        let p_offset =
            read_u64_le(bytes, ph_off + 8).ok_or(ElfError::ProgramHeaderTableOutOfBounds)?;
        let p_vaddr =
            read_u64_le(bytes, ph_off + 16).ok_or(ElfError::ProgramHeaderTableOutOfBounds)?;
        let p_filesz =
            read_u64_le(bytes, ph_off + 32).ok_or(ElfError::ProgramHeaderTableOutOfBounds)?;
        let p_memsz =
            read_u64_le(bytes, ph_off + 40).ok_or(ElfError::ProgramHeaderTableOutOfBounds)?;
        let p_align =
            read_u64_le(bytes, ph_off + 48).ok_or(ElfError::ProgramHeaderTableOutOfBounds)?;

        // Enforce W^X: reject any segment that is both writable and executable.
        if (p_flags & (PF_W | PF_X)) == (PF_W | PF_X) {
            return Err(ElfError::WritableExecutableSegment { index: idx });
        }

        let mut prot = ProtFlags::NONE;
        if (p_flags & PF_R) != 0 {
            prot = prot.union(ProtFlags::READ);
        }
        if (p_flags & PF_W) != 0 {
            prot = prot.union(ProtFlags::WRITE);
        }
        if (p_flags & PF_X) != 0 {
            prot = prot.union(ProtFlags::EXEC);
        }
        if prot == ProtFlags::NONE {
            return Err(ElfError::EmptySegmentPermissions { index: idx });
        }

        if p_filesz > p_memsz {
            return Err(ElfError::FileSizeExceedsMemSize { index: idx });
        }
        if p_memsz == 0 {
            return Err(ElfError::EmptySegment { index: idx });
        }

        let file_end = p_offset
            .checked_add(p_filesz)
            .ok_or(ElfError::SegmentOutOfBounds { index: idx })?;
        if file_end > (bytes.len() as u64) {
            return Err(ElfError::SegmentOutOfBounds { index: idx });
        }

        if !is_canonical_va(p_vaddr) || p_vaddr >= USER_VA_LIMIT {
            return Err(ElfError::InvalidSegmentVaddr { index: idx });
        }
        let vaddr_end = p_vaddr
            .checked_add(p_memsz)
            .ok_or(ElfError::InvalidSegmentVaddr { index: idx })?;
        if vaddr_end > USER_VA_LIMIT {
            return Err(ElfError::InvalidSegmentVaddr { index: idx });
        }

        let page_start = p_vaddr & !(PAGE_SIZE - 1);
        let page_end =
            align_up_page_checked(vaddr_end).ok_or(ElfError::InvalidSegmentVaddr { index: idx })?;
        if page_end > USER_VA_LIMIT {
            return Err(ElfError::InvalidSegmentVaddr { index: idx });
        }

        if p_align != 0 {
            if !p_align.is_power_of_two() {
                return Err(ElfError::InvalidSegmentAlignment { index: idx });
            }
            if p_align > 1 && ((p_vaddr ^ p_offset) & (p_align - 1)) != 0 {
                return Err(ElfError::MisalignedSegment { index: idx });
            }
        }

        // Reject overlapping 4 KiB page ranges across PT_LOAD segments so every
        // mapped page has unambiguous W^X flags and zero-fill semantics.
        for prev in &segments[..segment_count] {
            if ranges_overlap(page_start, page_end, prev.page_start, prev.page_end) {
                return Err(ElfError::OverlappingSegments {
                    first: prev.phdr_index,
                    second: idx,
                });
            }
        }

        if e_entry >= p_vaddr && e_entry < vaddr_end && prot.contains(ProtFlags::EXEC) {
            entry_executable = true;
        }

        segments[segment_count] = LoadSegment {
            phdr_index: idx,
            file_offset: p_offset,
            file_size: p_filesz,
            vaddr: p_vaddr,
            vaddr_end,
            mem_size: p_memsz,
            page_start,
            page_end,
            align: p_align,
            prot,
        };
        segment_count += 1;
    }

    if segment_count == 0 {
        return Err(ElfError::NoLoadSegments);
    }
    if !entry_executable {
        return Err(ElfError::EntryNotExecutable { entry: e_entry });
    }

    Ok(ValidatedElf {
        bytes,
        header,
        segments,
        segment_count,
    })
}

/// Validates and encodes a [`BootInfo`] struct into its canonical little-endian
/// 4,096-byte page image with zero `unsafe`.
pub fn encode_boot_info_page(boot_info: &BootInfo) -> Result<[u8; BOOT_INFO_PAGE_LEN], ElfError> {
    boot_info.validate().map_err(ElfError::InvalidBootInfo)?;

    let mut page = [0u8; BOOT_INFO_PAGE_LEN];
    write_u64_le(&mut page, 0, boot_info.magic);
    write_u32_le(&mut page, 8, boot_info.version);
    write_u32_le(&mut page, 12, boot_info.partition_id);
    write_u64_le(&mut page, 16, boot_info.ram_len);
    write_u64_le(&mut page, 24, boot_info.kernel_typed_base);
    write_u64_le(&mut page, 32, boot_info.kernel_typed_len);
    write_u64_le(&mut page, 40, boot_info.dma_arena_base);
    write_u64_le(&mut page, 48, boot_info.dma_arena_len);
    write_u64_le(&mut page, 56, boot_info.user_untyped_base);
    write_u64_le(&mut page, 64, boot_info.user_untyped_len);
    write_u64_le(&mut page, 72, boot_info.vcpu_shared_state_gpa);
    page[80..84].copy_from_slice(&boot_info.ipv4_addr);
    page[84] = boot_info.ipv4_prefix_len;
    page[85..88].copy_from_slice(&boot_info.ipv4_pad);
    page[88..92].copy_from_slice(&boot_info.ipv4_gateway);
    write_u16_le(&mut page, 92, boot_info.ext_mtu);
    write_u16_le(&mut page, 94, boot_info.ext_mss);
    write_u64_le(&mut page, 96, boot_info.blk_capacity_sectors);
    write_u64_le(&mut page, 104, boot_info.hold_reserve_blocks);
    write_u32_le(&mut page, 112, boot_info.tsc_mult);
    write_u32_le(&mut page, 116, boot_info.tsc_shift);
    write_u64_le(&mut page, 120, boot_info.tsc_khz);
    write_u32_le(&mut page, 128, boot_info.init_cmdline_len);
    write_u32_le(&mut page, 132, boot_info.extra_vcpus);
    page[136..136 + INIT_CMDLINE_MAX].copy_from_slice(&boot_info.init_cmdline);
    page[648..664].copy_from_slice(&boot_info.lineage_id);
    page[664..664 + BOOT_INFO_RESERVED1_LEN].copy_from_slice(&boot_info.reserved1);
    Ok(page)
}

/// Decodes a little-endian 4,096-byte page image into a validated [`BootInfo`]
/// with zero `unsafe`.
pub fn decode_boot_info_page(page: &[u8; BOOT_INFO_PAGE_LEN]) -> Result<BootInfo, ElfError> {
    let mut bi = BootInfo::zeroed();
    bi.magic = read_u64_le(page, 0).ok_or(ElfError::TooShort)?;
    bi.version = read_u32_le(page, 8).ok_or(ElfError::TooShort)?;
    bi.partition_id = read_u32_le(page, 12).ok_or(ElfError::TooShort)?;
    bi.ram_len = read_u64_le(page, 16).ok_or(ElfError::TooShort)?;
    bi.kernel_typed_base = read_u64_le(page, 24).ok_or(ElfError::TooShort)?;
    bi.kernel_typed_len = read_u64_le(page, 32).ok_or(ElfError::TooShort)?;
    bi.dma_arena_base = read_u64_le(page, 40).ok_or(ElfError::TooShort)?;
    bi.dma_arena_len = read_u64_le(page, 48).ok_or(ElfError::TooShort)?;
    bi.user_untyped_base = read_u64_le(page, 56).ok_or(ElfError::TooShort)?;
    bi.user_untyped_len = read_u64_le(page, 64).ok_or(ElfError::TooShort)?;
    bi.vcpu_shared_state_gpa = read_u64_le(page, 72).ok_or(ElfError::TooShort)?;
    bi.ipv4_addr.copy_from_slice(&page[80..84]);
    bi.ipv4_prefix_len = page[84];
    bi.ipv4_pad.copy_from_slice(&page[85..88]);
    bi.ipv4_gateway.copy_from_slice(&page[88..92]);
    bi.ext_mtu = read_u16_le(page, 92).ok_or(ElfError::TooShort)?;
    bi.ext_mss = read_u16_le(page, 94).ok_or(ElfError::TooShort)?;
    bi.blk_capacity_sectors = read_u64_le(page, 96).ok_or(ElfError::TooShort)?;
    bi.hold_reserve_blocks = read_u64_le(page, 104).ok_or(ElfError::TooShort)?;
    bi.tsc_mult = read_u32_le(page, 112).ok_or(ElfError::TooShort)?;
    bi.tsc_shift = read_u32_le(page, 116).ok_or(ElfError::TooShort)?;
    bi.tsc_khz = read_u64_le(page, 120).ok_or(ElfError::TooShort)?;
    bi.init_cmdline_len = read_u32_le(page, 128).ok_or(ElfError::TooShort)?;
    bi.extra_vcpus = read_u32_le(page, 132).ok_or(ElfError::TooShort)?;
    bi.init_cmdline
        .copy_from_slice(&page[136..136 + INIT_CMDLINE_MAX]);
    bi.lineage_id.copy_from_slice(&page[648..664]);
    bi.reserved1
        .copy_from_slice(&page[664..664 + BOOT_INFO_RESERVED1_LEN]);
    bi.validate().map_err(ElfError::InvalidBootInfo)?;
    Ok(bi)
}

/// Builds and validates the initial `CPL3` [`IretqFrame`] reusing `HV06`'s
/// [`validate_iretq_frame`].
///
/// Enforces:
/// - `initial_rsp != 0`, canonical, `< USER_VA_LIMIT`, and 16-byte aligned.
/// - `cs == USER_CODE64_SELECTOR` (`0x23`), `ss == USER_DATA_SELECTOR` (`0x1B`).
/// - `rflags == RFLAGS_IF | RFLAGS_ALWAYS_1` (`0x202`).
/// - `entry_rip` canonical and `< USER_VA_LIMIT` (checked by [`validate_iretq_frame`]).
pub const fn build_cpl3_entry_frame(
    entry_rip: u64,
    initial_rsp: u64,
) -> Result<IretqFrame, ElfError> {
    if initial_rsp == 0
        || !is_canonical_va(initial_rsp)
        || initial_rsp >= USER_VA_LIMIT
        || (initial_rsp & 0xF) != 0
    {
        return Err(ElfError::InvalidStackPointer { rsp: initial_rsp });
    }
    let frame = IretqFrame {
        rip: entry_rip,
        cs: USER_CODE64_SELECTOR as u64,
        rflags: INITIAL_CPL3_RFLAGS,
        rsp: initial_rsp,
        ss: USER_DATA_SELECTOR as u64,
    };
    match validate_iretq_frame(&frame) {
        Ok(()) => Ok(frame),
        Err(err) => Err(ElfError::InvalidEntryFrame(err)),
    }
}

/// Validates that all ELF segments, `boot_info_gpa`, and `initial_rsp` fit
/// cleanly within `boot_info` and `ram_len`.
fn validate_placement(
    elf: &ValidatedElf<'_>,
    boot_info: &BootInfo,
    boot_info_gpa: u64,
    initial_rsp: u64,
    ram_len: u64,
) -> Result<[u8; BOOT_INFO_PAGE_LEN], ElfError> {
    let encoded_boot_info = encode_boot_info_page(boot_info)?;

    if ram_len < boot_info.ram_len {
        return Err(ElfError::InvalidRamSize {
            expected: boot_info.ram_len,
            actual: ram_len,
        });
    }

    let kernel_base = boot_info.kernel_typed_base;
    let kernel_end =
        kernel_base
            .checked_add(boot_info.kernel_typed_len)
            .ok_or(ElfError::InvalidBootInfo(
                BootInfoError::InvalidSegmentBounds,
            ))?;

    for seg in elf.segments() {
        if seg.page_end > boot_info.ram_len {
            return Err(ElfError::SegmentExceedsRam {
                index: seg.phdr_index,
                page_end: seg.page_end,
                ram_len: boot_info.ram_len,
            });
        }
        if seg.page_start < kernel_base || seg.page_end > kernel_end {
            return Err(ElfError::SegmentOutsideKernelTyped {
                index: seg.phdr_index,
            });
        }
    }

    if (boot_info_gpa & (PAGE_SIZE - 1)) != 0 || boot_info_gpa >= USER_VA_LIMIT {
        return Err(ElfError::InvalidBootInfoAddress { gpa: boot_info_gpa });
    }
    let boot_info_end = boot_info_gpa
        .checked_add(PAGE_SIZE)
        .ok_or(ElfError::InvalidBootInfoAddress { gpa: boot_info_gpa })?;
    if boot_info_end > USER_VA_LIMIT
        || boot_info_end > boot_info.ram_len
        || boot_info_gpa < kernel_base
        || boot_info_end > kernel_end
    {
        return Err(ElfError::InvalidBootInfoAddress { gpa: boot_info_gpa });
    }

    let state_start = boot_info.vcpu_shared_state_gpa;
    let states_size = core::mem::size_of::<VcpuSharedState>() * boot_info.vcpu_count();
    let state_end =
        state_start
            .checked_add(states_size as u64)
            .ok_or(ElfError::InvalidBootInfo(
                BootInfoError::InvalidSharedStateGpa,
            ))?;
    let state_page_start = state_start & !(PAGE_SIZE - 1);
    let state_page_end = align_up_page_checked(state_end).ok_or(ElfError::InvalidBootInfo(
        BootInfoError::InvalidSharedStateGpa,
    ))?;
    if ranges_overlap(
        boot_info_gpa,
        boot_info_end,
        state_page_start,
        state_page_end,
    ) {
        return Err(ElfError::BootInfoOverlapsSharedState);
    }

    for seg in elf.segments() {
        if ranges_overlap(boot_info_gpa, boot_info_end, seg.page_start, seg.page_end) {
            return Err(ElfError::BootInfoOverlapsSegment {
                index: seg.phdr_index,
            });
        }
        if ranges_overlap(
            state_page_start,
            state_page_end,
            seg.page_start,
            seg.page_end,
        ) {
            return Err(ElfError::SegmentOverlapsVcpuSharedState {
                index: seg.phdr_index,
            });
        }
    }

    let _ = build_cpl3_entry_frame(elf.entry_point(), initial_rsp)?;
    if initial_rsp <= kernel_base || initial_rsp > kernel_end || initial_rsp > boot_info.ram_len {
        return Err(ElfError::InvalidStackPointer { rsp: initial_rsp });
    }
    // Check the top stack page (first push lands below initial_rsp) does not
    // collide with BootInfo, VcpuSharedState, or a non-writable PT_LOAD segment.
    let top_stack_page = (initial_rsp - 1) & !(PAGE_SIZE - 1);
    let top_stack_page_end = top_stack_page
        .checked_add(PAGE_SIZE)
        .ok_or(ElfError::InvalidStackPointer { rsp: initial_rsp })?;
    if ranges_overlap(
        top_stack_page,
        top_stack_page_end,
        boot_info_gpa,
        boot_info_end,
    ) || ranges_overlap(
        top_stack_page,
        top_stack_page_end,
        state_page_start,
        state_page_end,
    ) {
        return Err(ElfError::InvalidStackPointer { rsp: initial_rsp });
    }
    for seg in elf.segments() {
        if !seg.prot.contains(ProtFlags::WRITE)
            && ranges_overlap(
                top_stack_page,
                top_stack_page_end,
                seg.page_start,
                seg.page_end,
            )
        {
            return Err(ElfError::InvalidStackPointer { rsp: initial_rsp });
        }
    }

    Ok(encoded_boot_info)
}

/// Copies all validated `PT_LOAD` segments (zero-filling each mapped page range
/// including BSS and sub-page padding) and stages the encoded [`BootInfo`] page
/// into `ram`, returning a validated `CPL3` [`IretqFrame`].
///
/// Use this when `HV08`'s [`crate::address_space::PartitionAddressSpace::new_agent`]
/// has already constructed the kernel page table using
/// [`ValidatedElf::prot_for_kernel_page`].
///
/// Rejects Partition 0 (`boot_info.partition_id == 0`) with
/// [`ElfError::Partition0RequiresMeasuredImage`]; Partition 0 must be loaded
/// through [`crate::measured_p0::stage_partition0_image`] (design §8.1).
pub fn stage_elf_into_ram<R: PartitionRam>(
    elf: &ValidatedElf<'_>,
    boot_info: &BootInfo,
    boot_info_gpa: u64,
    initial_rsp: u64,
    ram: &mut R,
) -> Result<LoadedPartition, ElfError> {
    if boot_info.partition_id == 0 {
        return Err(ElfError::Partition0RequiresMeasuredImage);
    }
    stage_elf_into_ram_inner(elf, boot_info, boot_info_gpa, initial_rsp, ram)
}

/// Crate-internal ELF staging helper invoked after `measured_p0` verifies
/// Partition 0 launch-image provenance and digest (or by [`stage_elf_into_ram`]
/// for agent partitions).
pub(crate) fn stage_elf_into_ram_inner<R: PartitionRam>(
    elf: &ValidatedElf<'_>,
    boot_info: &BootInfo,
    boot_info_gpa: u64,
    initial_rsp: u64,
    ram: &mut R,
) -> Result<LoadedPartition, ElfError> {
    let encoded_boot_info =
        validate_placement(elf, boot_info, boot_info_gpa, initial_rsp, ram.len())?;
    let entry_frame = build_cpl3_entry_frame(elf.entry_point(), initial_rsp)?;
    let (copied_bytes, zeroed_pages_bytes) =
        copy_segments_and_boot_info(elf, &encoded_boot_info, boot_info_gpa, ram)?;

    Ok(LoadedPartition {
        entry_frame,
        boot_info_va: boot_info_gpa,
        entry_point: elf.entry_point(),
        segment_count: elf.segments().len(),
        copied_bytes,
        zeroed_pages_bytes,
        mapped_pages: 0,
    })
}

/// Validates placement, maps every `PT_LOAD` segment page with its exact W^X
/// [`ProtFlags`] (`U/S = 1`) and the [`BootInfo`] page read-only
/// ([`ProtFlags::READ`], `NX`, `U/S = 1`) via [`PageTableRoot::map_4k`], copies
/// and zero-fills segment contents into `ram`, writes the encoded [`BootInfo`]
/// page, and returns a validated `CPL3` [`IretqFrame`].
///
/// Rejects Partition 0 (`boot_info.partition_id == 0`) with
/// [`ElfError::Partition0RequiresMeasuredImage`]; Partition 0 must be loaded
/// through [`crate::measured_p0::load_partition0_image`] (design §8.1).
///
/// # Precondition
///
/// `root_hpa` must have **no pre-existing mappings** covering any `PT_LOAD`
/// segment page range or `boot_info_gpa` so that rollback via
/// [`PageTableRoot::unmap_4k`] removes only entries installed by this call.
///
/// If page-table mapping fails midway, all pages mapped by this call are
/// rolled back via [`PageTableRoot::unmap_4k`] and `ram` is left unmodified.
#[allow(clippy::too_many_arguments)]
pub fn load_elf_image<M: PageTableMemory, R: PartitionRam>(
    elf: &ValidatedElf<'_>,
    boot_info: &BootInfo,
    boot_info_gpa: u64,
    initial_rsp: u64,
    pt_mem: &mut M,
    ram: &mut R,
    root_hpa: u64,
    slice_base_hpa: u64,
) -> Result<LoadedPartition, ElfError> {
    if boot_info.partition_id == 0 {
        return Err(ElfError::Partition0RequiresMeasuredImage);
    }
    load_elf_image_inner(
        elf,
        boot_info,
        boot_info_gpa,
        initial_rsp,
        pt_mem,
        ram,
        root_hpa,
        slice_base_hpa,
    )
}

/// Crate-internal ELF map+load helper invoked after `measured_p0` verifies
/// Partition 0 launch-image provenance and digest (or by [`load_elf_image`]
/// for agent partitions).
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_elf_image_inner<M: PageTableMemory, R: PartitionRam>(
    elf: &ValidatedElf<'_>,
    boot_info: &BootInfo,
    boot_info_gpa: u64,
    initial_rsp: u64,
    pt_mem: &mut M,
    ram: &mut R,
    root_hpa: u64,
    slice_base_hpa: u64,
) -> Result<LoadedPartition, ElfError> {
    if slice_base_hpa == 0 || !is_valid_phys_4k(slice_base_hpa) {
        return Err(ElfError::InvalidBaseHpa {
            base_hpa: slice_base_hpa,
        });
    }
    if root_hpa == 0 || !is_valid_phys_4k(root_hpa) {
        return Err(ElfError::PageTable(HvStatus::Einval));
    }

    let encoded_boot_info =
        validate_placement(elf, boot_info, boot_info_gpa, initial_rsp, ram.len())?;
    let entry_frame = build_cpl3_entry_frame(elf.entry_point(), initial_rsp)?;

    // Validate HPA additions before mutating any page table entries.
    for seg in elf.segments() {
        let mut page_va = seg.page_start;
        while page_va < seg.page_end {
            let hpa = slice_base_hpa
                .checked_add(page_va)
                .ok_or(ElfError::InvalidBaseHpa {
                    base_hpa: slice_base_hpa,
                })?;
            if !is_valid_phys_4k(hpa) {
                return Err(ElfError::InvalidBaseHpa {
                    base_hpa: slice_base_hpa,
                });
            }
            page_va = page_va
                .checked_add(PAGE_SIZE)
                .ok_or(ElfError::InvalidSegmentVaddr {
                    index: seg.phdr_index,
                })?;
        }
    }
    let boot_info_hpa =
        slice_base_hpa
            .checked_add(boot_info_gpa)
            .ok_or(ElfError::InvalidBaseHpa {
                base_hpa: slice_base_hpa,
            })?;
    if !is_valid_phys_4k(boot_info_hpa) {
        return Err(ElfError::InvalidBaseHpa {
            base_hpa: slice_base_hpa,
        });
    }

    // Map all PT_LOAD pages first; roll back on error before touching RAM.
    let mut mapped_pages = 0u64;
    for (seg_idx, seg) in elf.segments().iter().enumerate() {
        let mut page_va = seg.page_start;
        while page_va < seg.page_end {
            let hpa = slice_base_hpa + page_va;
            if let Err(err) = PageTableRoot::map_4k(pt_mem, root_hpa, page_va, hpa, seg.prot) {
                rollback_mapped_pages(
                    pt_mem,
                    root_hpa,
                    elf.segments(),
                    seg_idx,
                    page_va,
                    false,
                    boot_info_gpa,
                );
                return Err(ElfError::PageTable(err));
            }
            mapped_pages += 1;
            page_va += PAGE_SIZE;
        }
    }

    // Map the BootInfo page strictly read-only, non-executable (U/S = 1, R--).
    if let Err(err) = PageTableRoot::map_4k(
        pt_mem,
        root_hpa,
        boot_info_gpa,
        boot_info_hpa,
        ProtFlags::READ,
    ) {
        rollback_mapped_pages(
            pt_mem,
            root_hpa,
            elf.segments(),
            elf.segments().len(),
            0,
            false,
            boot_info_gpa,
        );
        return Err(ElfError::PageTable(err));
    }
    mapped_pages += 1;

    let (copied_bytes, zeroed_pages_bytes) =
        copy_segments_and_boot_info(elf, &encoded_boot_info, boot_info_gpa, ram).inspect_err(
            |_| {
                rollback_mapped_pages(
                    pt_mem,
                    root_hpa,
                    elf.segments(),
                    elf.segments().len(),
                    0,
                    true,
                    boot_info_gpa,
                );
            },
        )?;

    Ok(LoadedPartition {
        entry_frame,
        boot_info_va: boot_info_gpa,
        entry_point: elf.entry_point(),
        segment_count: elf.segments().len(),
        copied_bytes,
        zeroed_pages_bytes,
        mapped_pages,
    })
}

fn rollback_mapped_pages<M: PageTableMemory>(
    pt_mem: &mut M,
    root_hpa: u64,
    segments: &[LoadSegment],
    completed_segs: usize,
    partial_seg_end_va: u64,
    boot_info_mapped: bool,
    boot_info_gpa: u64,
) {
    if boot_info_mapped {
        let _ = PageTableRoot::unmap_4k(pt_mem, root_hpa, boot_info_gpa);
    }
    for seg in &segments[..completed_segs.min(segments.len())] {
        let mut page_va = seg.page_start;
        while page_va < seg.page_end {
            let _ = PageTableRoot::unmap_4k(pt_mem, root_hpa, page_va);
            page_va += PAGE_SIZE;
        }
    }
    if completed_segs < segments.len() {
        let seg = &segments[completed_segs];
        let mut page_va = seg.page_start;
        while page_va < partial_seg_end_va {
            let _ = PageTableRoot::unmap_4k(pt_mem, root_hpa, page_va);
            page_va += PAGE_SIZE;
        }
    }
}

fn copy_segments_and_boot_info<R: PartitionRam>(
    elf: &ValidatedElf<'_>,
    encoded_boot_info: &[u8; BOOT_INFO_PAGE_LEN],
    boot_info_gpa: u64,
    ram: &mut R,
) -> Result<(u64, u64), ElfError> {
    let mut copied_bytes = 0u64;
    let mut zeroed_pages_bytes = 0u64;

    for seg in elf.segments() {
        let page_span = seg.page_end - seg.page_start;
        // Zero the full mapped page range so sub-page head/tail padding and
        // BSS (`p_memsz - p_filesz`) are guaranteed zero before copying file bytes.
        ram.zero_range(seg.page_start, page_span)?;
        zeroed_pages_bytes = zeroed_pages_bytes
            .checked_add(page_span)
            .ok_or(ElfError::RamWriteOutOfBounds)?;

        if seg.file_size > 0 {
            let data = elf.segment_bytes(seg).ok_or(ElfError::SegmentOutOfBounds {
                index: seg.phdr_index,
            })?;
            ram.write_bytes(seg.vaddr, data)?;
            copied_bytes = copied_bytes
                .checked_add(seg.file_size)
                .ok_or(ElfError::RamWriteOutOfBounds)?;
        }
    }

    ram.write_bytes(boot_info_gpa, encoded_boot_info)?;
    Ok((copied_bytes, zeroed_pages_bytes))
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod arch {
    use hv_abi::HvStatus;

    use crate::syscall::{iretq_resume, IretqFrame};

    /// Initial-entry `CPL3` trampoline helper delegating to `HV06`'s validated
    /// [`iretq_resume`] primitive on the currently active `CR3`.
    ///
    /// Does **not** switch `CR3` itself: because `cvm-hv` `.text` is mapped in
    /// `hv_cr3[c]` and not in guest roots, switching `CR3` to a partition root
    /// followed by `IRETQ` must execute from `ENTRY_AREA_TRAMPOLINE_VA`
    /// (completed alongside full GPR/SIMD restore in `HV10`).
    ///
    /// # Safety
    ///
    /// - Caller must run at CPL0 with `HV04`'s GDT/IDT/TSS loaded.
    /// - The active `CR3` must map both the currently executing entry code and
    ///   `entry_frame`'s target `rip` (executable, `U/S = 1`) and `rsp`
    ///   (writable, `NX`, `U/S = 1`).
    /// - `iretq_resume` is non-GPR-preserving; do not load guest GPRs before
    ///   calling it.
    pub unsafe fn enter_cpl3(entry_frame: &IretqFrame) -> HvStatus {
        iretq_resume(entry_frame)
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use arch::enter_cpl3;

// Compile-time verification that encode_boot_info_page / decode_boot_info_page
// match hv_abi::BootInfo's exact ABI layout.
const _: () = {
    assert!(core::mem::size_of::<BootInfo>() == BOOT_INFO_PAGE_LEN);
    assert!(offset_of!(BootInfo, magic) == 0);
    assert!(offset_of!(BootInfo, version) == 8);
    assert!(offset_of!(BootInfo, partition_id) == 12);
    assert!(offset_of!(BootInfo, ram_len) == 16);
    assert!(offset_of!(BootInfo, kernel_typed_base) == 24);
    assert!(offset_of!(BootInfo, kernel_typed_len) == 32);
    assert!(offset_of!(BootInfo, dma_arena_base) == 40);
    assert!(offset_of!(BootInfo, dma_arena_len) == 48);
    assert!(offset_of!(BootInfo, user_untyped_base) == 56);
    assert!(offset_of!(BootInfo, user_untyped_len) == 64);
    assert!(offset_of!(BootInfo, vcpu_shared_state_gpa) == 72);
    assert!(offset_of!(BootInfo, ipv4_addr) == 80);
    assert!(offset_of!(BootInfo, ipv4_prefix_len) == 84);
    assert!(offset_of!(BootInfo, ipv4_pad) == 85);
    assert!(offset_of!(BootInfo, ipv4_gateway) == 88);
    assert!(offset_of!(BootInfo, ext_mtu) == 92);
    assert!(offset_of!(BootInfo, ext_mss) == 94);
    assert!(offset_of!(BootInfo, blk_capacity_sectors) == 96);
    assert!(offset_of!(BootInfo, hold_reserve_blocks) == 104);
    assert!(offset_of!(BootInfo, tsc_mult) == 112);
    assert!(offset_of!(BootInfo, tsc_shift) == 116);
    assert!(offset_of!(BootInfo, tsc_khz) == 120);
    assert!(offset_of!(BootInfo, init_cmdline_len) == 128);
    assert!(offset_of!(BootInfo, extra_vcpus) == 132);
    assert!(offset_of!(BootInfo, init_cmdline) == 136);
    assert!(offset_of!(BootInfo, lineage_id) == 648);
    assert!(offset_of!(BootInfo, reserved1) == 664);
};

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::BTreeMap;
    use std::vec;
    use std::vec::Vec;

    use hv_abi::{BOOT_INFO_MAGIC, BOOT_INFO_VERSION, LARGE_PAGE_SIZE, STATIC_DMA_ARENA_SIZE};

    use super::*;
    use crate::page_table::{FrameId, PTE_HUGE, PTE_NX, PTE_USER, PTE_WRITABLE};
    use crate::syscall::{RFLAGS_IOPL_MASK, RFLAGS_NT};

    struct TestPtMem {
        frames: BTreeMap<FrameId, [u64; 512]>,
        live: BTreeMap<FrameId, u16>,
        next_frame: FrameId,
        max_frames: usize,
    }

    impl TestPtMem {
        fn new(max_frames: usize) -> Self {
            Self {
                frames: BTreeMap::new(),
                live: BTreeMap::new(),
                next_frame: 0x0010_0000,
                max_frames,
            }
        }

        fn allocated(&self) -> usize {
            self.frames.len()
        }
    }

    impl PageTableMemory for TestPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            if self.frames.len() >= self.max_frames {
                return Err(HvStatus::Enomem);
            }
            let frame = self.next_frame;
            self.next_frame += PAGE_SIZE;
            self.frames.insert(frame, [0u64; 512]);
            self.live.insert(frame, 0);
            Ok(frame)
        }

        fn free_frame(&mut self, frame: FrameId) {
            self.frames.remove(&frame);
            self.live.remove(&frame);
        }

        fn read_entry(&self, table: FrameId, index: usize) -> u64 {
            self.frames[&table][index]
        }

        fn write_entry(&mut self, table: FrameId, index: usize, value: u64) {
            self.frames.get_mut(&table).expect("table exists")[index] = value;
        }

        fn live_count(&self, table: FrameId) -> u16 {
            self.live[&table]
        }

        fn set_live_count(&mut self, table: FrameId, count: u16) {
            *self.live.get_mut(&table).expect("live exists") = count;
        }
    }

    struct VecRam {
        bytes: Vec<u8>,
    }

    impl VecRam {
        fn filled(size: usize, fill: u8) -> Self {
            Self {
                bytes: vec![fill; size],
            }
        }
    }

    impl PartitionRam for VecRam {
        fn len(&self) -> u64 {
            self.bytes.len() as u64
        }

        fn zero_range(&mut self, gpa: u64, len: u64) -> Result<(), ElfError> {
            let start = usize::try_from(gpa).map_err(|_| ElfError::RamWriteOutOfBounds)?;
            let count = usize::try_from(len).map_err(|_| ElfError::RamWriteOutOfBounds)?;
            let end = start
                .checked_add(count)
                .ok_or(ElfError::RamWriteOutOfBounds)?;
            let slice = self
                .bytes
                .get_mut(start..end)
                .ok_or(ElfError::RamWriteOutOfBounds)?;
            slice.fill(0);
            Ok(())
        }

        fn write_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), ElfError> {
            let start = usize::try_from(gpa).map_err(|_| ElfError::RamWriteOutOfBounds)?;
            let end = start
                .checked_add(src.len())
                .ok_or(ElfError::RamWriteOutOfBounds)?;
            let slice = self
                .bytes
                .get_mut(start..end)
                .ok_or(ElfError::RamWriteOutOfBounds)?;
            slice.copy_from_slice(src);
            Ok(())
        }
    }

    struct PhdrSpec {
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
        p_memsz: u64,
        p_align: u64,
    }

    fn build_elf(e_entry: u64, phdrs: &[PhdrSpec], payload: &[u8]) -> Vec<u8> {
        let phoff = ELF64_EHDR_SIZE;
        let total = phoff + phdrs.len() * ELF64_PHDR_SIZE + payload.len();
        let mut buf = vec![0u8; total];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[EI_CLASS] = ELFCLASS64;
        buf[EI_DATA] = ELFDATA2LSB;
        buf[EI_VERSION] = EV_CURRENT;
        write_u16_le(&mut buf, 16, ET_EXEC);
        write_u16_le(&mut buf, 18, EM_X86_64);
        write_u32_le(&mut buf, 20, u32::from(EV_CURRENT));
        write_u64_le(&mut buf, 24, e_entry);
        write_u64_le(&mut buf, 32, phoff as u64);
        write_u16_le(&mut buf, 52, ELF64_EHDR_SIZE as u16);
        write_u16_le(&mut buf, 54, ELF64_PHDR_SIZE as u16);
        write_u16_le(&mut buf, 56, phdrs.len() as u16);

        for (i, ph) in phdrs.iter().enumerate() {
            let off = phoff + i * ELF64_PHDR_SIZE;
            write_u32_le(&mut buf, off, ph.p_type);
            write_u32_le(&mut buf, off + 4, ph.p_flags);
            write_u64_le(&mut buf, off + 8, ph.p_offset);
            write_u64_le(&mut buf, off + 16, ph.p_vaddr);
            write_u64_le(&mut buf, off + 24, ph.p_vaddr);
            write_u64_le(&mut buf, off + 32, ph.p_filesz);
            write_u64_le(&mut buf, off + 40, ph.p_memsz);
            write_u64_le(&mut buf, off + 48, ph.p_align);
        }

        let payload_start = phoff + phdrs.len() * ELF64_PHDR_SIZE;
        buf[payload_start..].copy_from_slice(payload);
        buf
    }

    fn valid_boot_info(ram_len: u64, kernel_len: u64) -> BootInfo {
        let dma_len = STATIC_DMA_ARENA_SIZE as u64;
        let user_len = ram_len - kernel_len - dma_len;
        let mut bi = BootInfo::zeroed();
        bi.magic = BOOT_INFO_MAGIC;
        bi.version = BOOT_INFO_VERSION;
        bi.partition_id = 1;
        bi.ram_len = ram_len;
        bi.kernel_typed_base = 0;
        bi.kernel_typed_len = kernel_len;
        bi.dma_arena_base = kernel_len;
        bi.dma_arena_len = dma_len;
        bi.user_untyped_base = kernel_len + dma_len;
        bi.user_untyped_len = user_len;
        bi.vcpu_shared_state_gpa = 0x1000;
        bi.ipv4_addr = [10, 0, 2, 2];
        bi.ipv4_prefix_len = 30;
        bi.ipv4_gateway = [10, 0, 2, 1];
        bi.ext_mtu = 1500;
        bi.ext_mss = 1460;
        bi.blk_capacity_sectors = 65_536;
        bi.hold_reserve_blocks = 512;
        bi.tsc_mult = 1_000_000;
        bi.tsc_shift = 20;
        bi.tsc_khz = 3_000_000;
        let cmd = b"/bin/init\0--test\0";
        bi.init_cmdline_len = cmd.len() as u32;
        bi.init_cmdline[..cmd.len()].copy_from_slice(cmd);
        bi
    }

    fn sample_multi_segment_elf() -> Vec<u8> {
        // Place payload starting at file offset 0x1000 so page-aligned p_align = 0x1000 works cleanly.
        let text_bytes = b"\xf3\x0f\x1e\xfa\xc3"; // endbr64; ret
        let ro_bytes = b"SKYU_RODATA!";
        let data_bytes = b"INITDATA";
        let mut buf = vec![0u8; 0x4000];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[EI_CLASS] = ELFCLASS64;
        buf[EI_DATA] = ELFDATA2LSB;
        buf[EI_VERSION] = EV_CURRENT;
        write_u16_le(&mut buf, 16, ET_EXEC);
        write_u16_le(&mut buf, 18, EM_X86_64);
        write_u32_le(&mut buf, 20, u32::from(EV_CURRENT));
        write_u64_le(&mut buf, 24, 0x10_0000); // entry inside R-X text
        write_u64_le(&mut buf, 32, ELF64_EHDR_SIZE as u64);
        write_u16_le(&mut buf, 52, ELF64_EHDR_SIZE as u16);
        write_u16_le(&mut buf, 54, ELF64_PHDR_SIZE as u16);
        write_u16_le(&mut buf, 56, 4); // 3 PT_LOAD + 1 PT_NOTE (ignored)

        let phdrs = [
            // R-X .text
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0x1000,
                p_vaddr: 0x10_0000,
                p_filesz: text_bytes.len() as u64,
                p_memsz: text_bytes.len() as u64,
                p_align: PAGE_SIZE,
            },
            // R-- .rodata
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R,
                p_offset: 0x2000,
                p_vaddr: 0x10_1000,
                p_filesz: ro_bytes.len() as u64,
                p_memsz: ro_bytes.len() as u64,
                p_align: PAGE_SIZE,
            },
            // RW- .data + BSS spanning 2 pages (non-zero sub-page start offset 0x200)
            PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: 0x3200,
                p_vaddr: 0x10_2200,
                p_filesz: data_bytes.len() as u64,
                p_memsz: 0x1400, // spills into 0x10_3000..0x10_3600
                p_align: PAGE_SIZE,
            },
            // Non-PT_LOAD header (must be skipped cleanly)
            PhdrSpec {
                p_type: 4, // PT_NOTE
                p_flags: PF_R,
                p_offset: 0,
                p_vaddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 4,
            },
        ];

        for (i, ph) in phdrs.iter().enumerate() {
            let off = ELF64_EHDR_SIZE + i * ELF64_PHDR_SIZE;
            write_u32_le(&mut buf, off, ph.p_type);
            write_u32_le(&mut buf, off + 4, ph.p_flags);
            write_u64_le(&mut buf, off + 8, ph.p_offset);
            write_u64_le(&mut buf, off + 16, ph.p_vaddr);
            write_u64_le(&mut buf, off + 24, ph.p_vaddr);
            write_u64_le(&mut buf, off + 32, ph.p_filesz);
            write_u64_le(&mut buf, off + 40, ph.p_memsz);
            write_u64_le(&mut buf, off + 48, ph.p_align);
        }

        buf[0x1000..0x1000 + text_bytes.len()].copy_from_slice(text_bytes);
        buf[0x2000..0x2000 + ro_bytes.len()].copy_from_slice(ro_bytes);
        buf[0x3200..0x3200 + data_bytes.len()].copy_from_slice(data_bytes);
        buf
    }

    #[test]
    fn valid_elf_loads_wx_pages_bss_zero_fill_boot_info_and_cpl3_frame() {
        let elf_bytes = sample_multi_segment_elf();
        let elf = validate_elf64(&elf_bytes).expect("valid ELF64");
        assert_eq!(elf.entry_point(), 0x10_0000);
        assert_eq!(elf.segments().len(), 3);
        assert_eq!(elf.max_page_end(), 0x10_4000);

        let kernel_len = 16 * 1024 * 1024;
        let ram_len = kernel_len + STATIC_DMA_ARENA_SIZE as u64 + 4 * LARGE_PAGE_SIZE;
        let boot_info = valid_boot_info(ram_len, kernel_len);
        let boot_info_gpa = 0x2000u64;
        let initial_rsp = 0x20_0000u64;
        let slice_base_hpa = 0x0040_0000u64;

        let mut pt_mem = TestPtMem::new(64);
        let root_hpa = pt_mem.alloc_zeroed_frame().expect("root");
        // Fill RAM with 0xAA poison so BSS and sub-page zero-fill are proved.
        let mut ram = VecRam::filled(ram_len as usize, 0xAA);

        let loaded = load_elf_image(
            &elf,
            &boot_info,
            boot_info_gpa,
            initial_rsp,
            &mut pt_mem,
            &mut ram,
            root_hpa,
            slice_base_hpa,
        )
        .expect("load_elf_image succeeds");

        assert_eq!(loaded.segment_count, 3);
        assert_eq!(loaded.boot_info_va, boot_info_gpa);
        assert_eq!(loaded.entry_point, 0x10_0000);
        assert_eq!(loaded.mapped_pages, 5); // text + rodata + 2 data/bss + BootInfo
        assert_eq!(loaded.copied_bytes, (5 + 12 + 8) as u64);
        assert_eq!(loaded.zeroed_pages_bytes, 4 * PAGE_SIZE);
        assert_eq!(validate_iretq_frame(&loaded.entry_frame), Ok(()));
        assert_eq!(loaded.entry_frame.cs, USER_CODE64_SELECTOR as u64);
        assert_eq!(loaded.entry_frame.ss, USER_DATA_SELECTOR as u64);
        assert_eq!(loaded.entry_frame.rflags, RFLAGS_IF | RFLAGS_ALWAYS_1);
        assert_eq!(loaded.entry_frame.rsp, initial_rsp);

        // Verify copied bytes + zero-filled leading/trailing/BSS regions.
        assert_eq!(&ram.bytes[0x10_0000..0x10_0005], b"\xf3\x0f\x1e\xfa\xc3");
        assert!(ram.bytes[0x10_0005..0x10_1000].iter().all(|&b| b == 0));
        assert_eq!(&ram.bytes[0x10_1000..0x10_100C], b"SKYU_RODATA!");
        assert!(ram.bytes[0x10_100C..0x10_2000].iter().all(|&b| b == 0));
        assert!(ram.bytes[0x10_2000..0x10_2200].iter().all(|&b| b == 0));
        assert_eq!(&ram.bytes[0x10_2200..0x10_2208], b"INITDATA");
        assert!(ram.bytes[0x10_2208..0x10_4000].iter().all(|&b| b == 0));

        // Verify exact W^X PTE flags and user bit.
        let (hpa_text, f_text) = PageTableRoot::translate(&pt_mem, root_hpa, 0x10_0000).unwrap();
        assert_eq!(hpa_text, slice_base_hpa + 0x10_0000);
        assert_eq!(
            f_text & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER
        );

        let (hpa_ro, f_ro) = PageTableRoot::translate(&pt_mem, root_hpa, 0x10_1000).unwrap();
        assert_eq!(hpa_ro, slice_base_hpa + 0x10_1000);
        assert_eq!(
            f_ro & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_NX
        );

        for va in [0x10_2000u64, 0x10_3000u64] {
            let (hpa_rw, f_rw) = PageTableRoot::translate(&pt_mem, root_hpa, va).unwrap();
            assert_eq!(hpa_rw, slice_base_hpa + va);
            assert_eq!(
                f_rw & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
                PTE_USER | PTE_WRITABLE | PTE_NX
            );
        }

        let (hpa_bi, f_bi) = PageTableRoot::translate(&pt_mem, root_hpa, boot_info_gpa).unwrap();
        assert_eq!(hpa_bi, slice_base_hpa + boot_info_gpa);
        assert_eq!(
            f_bi & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_NX
        );

        // Verify encoded BootInfo page decodes identically.
        let raw_bi: &[u8; BOOT_INFO_PAGE_LEN] = ram.bytes
            [boot_info_gpa as usize..boot_info_gpa as usize + BOOT_INFO_PAGE_LEN]
            .try_into()
            .unwrap();
        assert_eq!(decode_boot_info_page(raw_bi), Ok(boot_info));

        // Verify HV08 prot_for_kernel_page integration helper.
        assert_eq!(
            elf.prot_for_kernel_page(boot_info_gpa, boot_info_gpa),
            ProtFlags::READ
        );
        assert_eq!(
            elf.prot_for_kernel_page(0x10_0000, boot_info_gpa),
            ProtFlags::READ.union(ProtFlags::EXEC)
        );
        assert_eq!(
            elf.prot_for_kernel_page(0x10_1000, boot_info_gpa),
            ProtFlags::READ
        );
        assert_eq!(
            elf.prot_for_kernel_page(0x10_2000, boot_info_gpa),
            ProtFlags::READ.union(ProtFlags::WRITE)
        );
    }

    #[test]
    fn header_validation_rejects_malformed_elf_without_panicking() {
        assert_eq!(validate_elf64(&[]).err(), Some(ElfError::TooShort));
        assert_eq!(validate_elf64(&[0u8; 63]).err(), Some(ElfError::TooShort));

        let base = build_elf(
            0x1000,
            &[PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x1000,
                p_filesz: 4,
                p_memsz: 4,
                p_align: 0,
            }],
            b"\x90\x90\x90\xc3",
        );

        // Bad magic
        let mut b = base.clone();
        b[0] = b'X';
        assert_eq!(validate_elf64(&b).err(), Some(ElfError::BadMagic));

        // Wrong class (32-bit)
        let mut b = base.clone();
        b[EI_CLASS] = 1;
        assert_eq!(
            validate_elf64(&b).err(),
            Some(ElfError::UnsupportedClass { class: 1 })
        );

        // Wrong endian (big-endian)
        let mut b = base.clone();
        b[EI_DATA] = 2;
        assert_eq!(
            validate_elf64(&b).err(),
            Some(ElfError::UnsupportedEndian { data: 2 })
        );

        // Wrong ident version
        let mut b = base.clone();
        b[EI_VERSION] = 2;
        assert_eq!(
            validate_elf64(&b).err(),
            Some(ElfError::UnsupportedVersion { version: 2 })
        );

        // Unsupported e_type (ET_DYN = 3)
        let mut b = base.clone();
        write_u16_le(&mut b, 16, 3);
        assert_eq!(
            validate_elf64(&b).err(),
            Some(ElfError::UnsupportedType { e_type: 3 })
        );

        // Wrong e_machine (ARM64 = 183)
        let mut b = base.clone();
        write_u16_le(&mut b, 18, 183);
        assert_eq!(
            validate_elf64(&b).err(),
            Some(ElfError::UnsupportedMachine { machine: 183 })
        );

        // Wrong e_version
        let mut b = base.clone();
        write_u32_le(&mut b, 20, 0);
        assert_eq!(
            validate_elf64(&b).err(),
            Some(ElfError::UnsupportedVersion { version: 0 })
        );

        // Invalid e_ehsize
        let mut b = base.clone();
        write_u16_le(&mut b, 52, 63);
        assert_eq!(
            validate_elf64(&b).err(),
            Some(ElfError::InvalidHeaderSize { ehsize: 63 })
        );

        // Invalid e_phentsize
        let mut b = base.clone();
        write_u16_le(&mut b, 54, 55);
        assert_eq!(
            validate_elf64(&b).err(),
            Some(ElfError::InvalidPhdrEntrySize { phentsize: 55 })
        );

        // Zero program headers
        let mut b = base.clone();
        write_u16_le(&mut b, 56, 0);
        assert_eq!(validate_elf64(&b).err(), Some(ElfError::NoProgramHeaders));

        // Program header table overflow / out of bounds
        let mut b = base.clone();
        write_u64_le(&mut b, 32, u64::MAX - 8);
        assert_eq!(
            validate_elf64(&b).err(),
            Some(ElfError::ProgramHeaderTableOutOfBounds)
        );
        let mut b = base.clone();
        write_u16_le(&mut b, 56, 100);
        assert_eq!(
            validate_elf64(&b).err(),
            Some(ElfError::ProgramHeaderTableOutOfBounds)
        );

        // Non-canonical and kernel-range e_entry
        let mut b = base.clone();
        write_u64_le(&mut b, 24, 0x0000_8000_0000_0000);
        assert_eq!(
            validate_elf64(&b).err(),
            Some(ElfError::InvalidEntryPoint {
                entry: 0x0000_8000_0000_0000
            })
        );
        let mut b = base;
        write_u64_le(&mut b, 24, 0xFFFF_FFFF_8000_0000);
        assert_eq!(
            validate_elf64(&b).err(),
            Some(ElfError::InvalidEntryPoint {
                entry: 0xFFFF_FFFF_8000_0000
            })
        );
    }

    #[test]
    fn segment_validation_rejects_wx_overflow_overlap_align_and_non_exec_entry() {
        // p_filesz > p_memsz
        let e = build_elf(
            0x1000,
            &[PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x1000,
                p_filesz: 8,
                p_memsz: 4,
                p_align: 0,
            }],
            b"12345678",
        );
        assert_eq!(
            validate_elf64(&e).err(),
            Some(ElfError::FileSizeExceedsMemSize { index: 0 })
        );

        // Integer overflow in p_offset + p_filesz
        let e = build_elf(
            0x1000,
            &[PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: u64::MAX - 2,
                p_vaddr: 0x1000,
                p_filesz: 4,
                p_memsz: 4,
                p_align: 0,
            }],
            b"1234",
        );
        assert_eq!(
            validate_elf64(&e).err(),
            Some(ElfError::SegmentOutOfBounds { index: 0 })
        );

        // Integer overflow in p_vaddr + p_memsz
        let e = build_elf(
            0x1000,
            &[PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x1000,
                p_filesz: 4,
                p_memsz: u64::MAX,
                p_align: 0,
            }],
            b"1234",
        );
        assert_eq!(
            validate_elf64(&e).err(),
            Some(ElfError::InvalidSegmentVaddr { index: 0 })
        );

        // W^X violation (PF_W | PF_X)
        let e = build_elf(
            0x1000,
            &[PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W | PF_X,
                p_offset: 0,
                p_vaddr: 0x1000,
                p_filesz: 4,
                p_memsz: 4,
                p_align: 0,
            }],
            b"1234",
        );
        assert_eq!(
            validate_elf64(&e).err(),
            Some(ElfError::WritableExecutableSegment { index: 0 })
        );

        // Non-power-of-two p_align
        let e = build_elf(
            0x1000,
            &[PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x1000,
                p_filesz: 4,
                p_memsz: 4,
                p_align: 3,
            }],
            b"1234",
        );
        assert_eq!(
            validate_elf64(&e).err(),
            Some(ElfError::InvalidSegmentAlignment { index: 0 })
        );

        // Misaligned (p_vaddr ^ p_offset) & (p_align - 1) != 0
        let e = build_elf(
            0x1000,
            &[PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0x80,
                p_vaddr: 0x1000,
                p_filesz: 4,
                p_memsz: 4,
                p_align: PAGE_SIZE,
            }],
            &[0u8; 64],
        );
        assert_eq!(
            validate_elf64(&e).err(),
            Some(ElfError::MisalignedSegment { index: 0 })
        );

        // Overlapping PT_LOAD page ranges
        let e = build_elf(
            0x1000,
            &[
                PhdrSpec {
                    p_type: PT_LOAD,
                    p_flags: PF_R | PF_X,
                    p_offset: 0,
                    p_vaddr: 0x1000,
                    p_filesz: 4,
                    p_memsz: 0x100,
                    p_align: 0,
                },
                PhdrSpec {
                    p_type: PT_LOAD,
                    p_flags: PF_R | PF_W,
                    p_offset: 0,
                    p_vaddr: 0x1200,
                    p_filesz: 4,
                    p_memsz: 0x100,
                    p_align: 0,
                },
            ],
            b"1234",
        );
        assert_eq!(
            validate_elf64(&e).err(),
            Some(ElfError::OverlappingSegments {
                first: 0,
                second: 1
            })
        );

        // Entry inside non-executable RW segment
        let e = build_elf(
            0x2000,
            &[
                PhdrSpec {
                    p_type: PT_LOAD,
                    p_flags: PF_R | PF_X,
                    p_offset: 0,
                    p_vaddr: 0x1000,
                    p_filesz: 4,
                    p_memsz: 4,
                    p_align: 0,
                },
                PhdrSpec {
                    p_type: PT_LOAD,
                    p_flags: PF_R | PF_W,
                    p_offset: 0,
                    p_vaddr: 0x2000,
                    p_filesz: 4,
                    p_memsz: 4,
                    p_align: 0,
                },
            ],
            b"1234",
        );
        assert_eq!(
            validate_elf64(&e).err(),
            Some(ElfError::EntryNotExecutable { entry: 0x2000 })
        );

        // No PT_LOAD segments at all (only PT_NOTE)
        let e = build_elf(
            0x1000,
            &[PhdrSpec {
                p_type: 4,
                p_flags: PF_R,
                p_offset: 0,
                p_vaddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 0,
            }],
            &[],
        );
        assert_eq!(validate_elf64(&e).err(), Some(ElfError::NoLoadSegments));

        // Empty segment (p_memsz == 0)
        let e = build_elf(
            0x1000,
            &[PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x1000,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 0,
            }],
            &[],
        );
        assert_eq!(
            validate_elf64(&e).err(),
            Some(ElfError::EmptySegment { index: 0 })
        );

        // Empty segment permissions (no R/W/X bits)
        let e = build_elf(
            0x1000,
            &[PhdrSpec {
                p_type: PT_LOAD,
                p_flags: 0,
                p_offset: 0,
                p_vaddr: 0x1000,
                p_filesz: 4,
                p_memsz: 4,
                p_align: 0,
            }],
            b"1234",
        );
        assert_eq!(
            validate_elf64(&e).err(),
            Some(ElfError::EmptySegmentPermissions { index: 0 })
        );

        // Kernel-range p_vaddr
        let e = build_elf(
            0x1000,
            &[PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: USER_VA_LIMIT,
                p_filesz: 4,
                p_memsz: 4,
                p_align: 0,
            }],
            b"1234",
        );
        assert_eq!(
            validate_elf64(&e).err(),
            Some(ElfError::InvalidSegmentVaddr { index: 0 })
        );

        // More than MAX_LOAD_SEGMENTS PT_LOAD segments
        let many: Vec<PhdrSpec> = (0..=MAX_LOAD_SEGMENTS)
            .map(|i| PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: ((i + 1) as u64) * PAGE_SIZE,
                p_filesz: 4,
                p_memsz: 4,
                p_align: 0,
            })
            .collect();
        let e = build_elf(PAGE_SIZE, &many, b"1234");
        assert_eq!(
            validate_elf64(&e).err(),
            Some(ElfError::TooManySegments {
                max: MAX_LOAD_SEGMENTS
            })
        );
    }

    #[test]
    fn boot_info_encoding_overlaps_and_mapping_rollback() {
        let kernel_len = 16 * 1024 * 1024;
        let ram_len = kernel_len + STATIC_DMA_ARENA_SIZE as u64 + 2 * LARGE_PAGE_SIZE;
        let bi = valid_boot_info(ram_len, kernel_len);
        let page = encode_boot_info_page(&bi).expect("encode");
        assert_eq!(decode_boot_info_page(&page), Ok(bi));

        let mut bad_bi = bi;
        bad_bi.magic = 0;
        assert_eq!(
            encode_boot_info_page(&bad_bi).err(),
            Some(ElfError::InvalidBootInfo(BootInfoError::BadMagic))
        );

        let elf_bytes = sample_multi_segment_elf();
        let elf = validate_elf64(&elf_bytes).expect("valid ELF");
        let mut ram = VecRam::filled(ram_len as usize, 0xCC);
        let mut pt_mem = TestPtMem::new(64);
        let root_hpa = pt_mem.alloc_zeroed_frame().expect("root");

        // BootInfo overlapping PT_LOAD rejected.
        assert_eq!(
            stage_elf_into_ram(&elf, &bi, 0x10_0000, 0x20_0000, &mut ram).err(),
            Some(ElfError::BootInfoOverlapsSegment { index: 0 })
        );

        // BootInfo overlapping VcpuSharedState rejected.
        assert_eq!(
            stage_elf_into_ram(&elf, &bi, 0x1000, 0x20_0000, &mut ram).err(),
            Some(ElfError::BootInfoOverlapsSharedState)
        );

        // The states of all vCPUs count, not just that of the first one.
        let mut last_state = bi;
        last_state.vcpu_shared_state_gpa = 0x1000 - 64;
        last_state.extra_vcpus = 1;
        assert_eq!(
            stage_elf_into_ram(&elf, &last_state, 0x1000, 0x20_0000, &mut ram).err(),
            Some(ElfError::BootInfoOverlapsSharedState)
        );

        // BootInfo outside [KERNEL_TYPED_MEM] rejected.
        assert_eq!(
            stage_elf_into_ram(&elf, &bi, kernel_len, 0x20_0000, &mut ram).err(),
            Some(ElfError::InvalidBootInfoAddress { gpa: kernel_len })
        );

        // Quota exhaustion mid-map rolls back all allocated intermediate tables and leaves RAM untouched.
        let mut tight_mem = TestPtMem::new(2); // root + PML4->PDPT only, fails on PD/PT
        let tight_root = tight_mem.alloc_zeroed_frame().expect("tight root");
        assert_eq!(
            load_elf_image(
                &elf,
                &bi,
                0x2000,
                0x20_0000,
                &mut tight_mem,
                &mut ram,
                tight_root,
                0x0040_0000,
            )
            .err(),
            Some(ElfError::PageTable(HvStatus::Enomem))
        );
        assert_eq!(tight_mem.allocated(), 1);
        assert!(ram.bytes[0x10_0000..0x10_0005].iter().all(|&b| b == 0xCC));

        // stage_elf_into_ram succeeds without remapping.
        let staged = stage_elf_into_ram(&elf, &bi, 0x2000, 0x20_0000, &mut ram).expect("stage");
        assert_eq!(staged.mapped_pages, 0);
        assert_eq!(validate_iretq_frame(&staged.entry_frame), Ok(()));
        let _ = root_hpa;
    }

    #[test]
    fn build_cpl3_entry_frame_validates_with_hv06() {
        let frame = build_cpl3_entry_frame(0x10_0000, 0x20_0000).expect("valid frame");
        assert_eq!(validate_iretq_frame(&frame), Ok(()));
        assert_eq!(frame.rip, 0x10_0000);
        assert_eq!(frame.rsp, 0x20_0000);
        assert_eq!(frame.cs, 0x23);
        assert_eq!(frame.ss, 0x1B);
        assert_eq!(frame.rflags, 0x202);
        assert_eq!(frame.rflags & RFLAGS_IOPL_MASK, 0);
        assert_eq!(frame.rflags & RFLAGS_NT, 0);

        // Reject misaligned / zero / kernel-range RSP.
        assert_eq!(
            build_cpl3_entry_frame(0x10_0000, 0).err(),
            Some(ElfError::InvalidStackPointer { rsp: 0 })
        );
        assert_eq!(
            build_cpl3_entry_frame(0x10_0000, 0x20_0008).err(),
            Some(ElfError::InvalidStackPointer { rsp: 0x20_0008 })
        );
        assert_eq!(
            build_cpl3_entry_frame(0x10_0000, USER_VA_LIMIT).err(),
            Some(ElfError::InvalidStackPointer { rsp: USER_VA_LIMIT })
        );

        // Reject invalid RIP via HV06's validate_iretq_frame.
        assert_eq!(
            build_cpl3_entry_frame(USER_VA_LIMIT, 0x20_0000).err(),
            Some(ElfError::InvalidEntryFrame(HvStatus::Einval))
        );
    }

    #[test]
    fn rejects_pt_load_overlapping_vcpu_shared_state() {
        let kernel_len = 16 * 1024 * 1024;
        let ram_len = kernel_len + STATIC_DMA_ARENA_SIZE as u64 + 2 * LARGE_PAGE_SIZE;
        let mut bi = valid_boot_info(ram_len, kernel_len);
        // Place VcpuSharedState inside a page at 0x1000..0x2000 (sub-page offset 0x40).
        bi.vcpu_shared_state_gpa = 0x1040;
        let mut ram = VecRam::filled(ram_len as usize, 0);

        // PF_R | PF_X segment overlapping the VcpuSharedState page.
        let rx_elf_bytes = build_elf(
            0x1000,
            &[PhdrSpec {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x1000,
                p_filesz: 4,
                p_memsz: 4,
                p_align: 0,
            }],
            b"\x90\x90\x90\xc3",
        );
        let rx_elf = validate_elf64(&rx_elf_bytes).expect("valid rx elf");
        assert_eq!(
            stage_elf_into_ram(&rx_elf, &bi, 0x2000, 0x20_0000, &mut ram).err(),
            Some(ElfError::SegmentOverlapsVcpuSharedState { index: 0 })
        );

        // PF_R segment overlapping the VcpuSharedState page (text elsewhere).
        let ro_elf_bytes = build_elf(
            0x4000,
            &[
                PhdrSpec {
                    p_type: PT_LOAD,
                    p_flags: PF_R | PF_X,
                    p_offset: 0,
                    p_vaddr: 0x4000,
                    p_filesz: 4,
                    p_memsz: 4,
                    p_align: 0,
                },
                PhdrSpec {
                    p_type: PT_LOAD,
                    p_flags: PF_R,
                    p_offset: 0,
                    p_vaddr: 0x1000,
                    p_filesz: 4,
                    p_memsz: 4,
                    p_align: 0,
                },
            ],
            b"\x90\x90\x90\xc3",
        );
        let ro_elf = validate_elf64(&ro_elf_bytes).expect("valid ro elf");
        assert_eq!(
            stage_elf_into_ram(&ro_elf, &bi, 0x2000, 0x20_0000, &mut ram).err(),
            Some(ElfError::SegmentOverlapsVcpuSharedState { index: 1 })
        );
    }

    #[test]
    fn rejects_invalid_initial_rsp_bounds_and_overlaps() {
        let kernel_len = 16 * 1024 * 1024;
        let ram_len = kernel_len + STATIC_DMA_ARENA_SIZE as u64 + 2 * LARGE_PAGE_SIZE;
        let mut bi = valid_boot_info(ram_len, kernel_len);
        // Shift kernel_typed_base up so initial_rsp < kernel_base is testable too.
        bi.kernel_typed_base = 0x10_0000;
        bi.kernel_typed_len = kernel_len - 0x10_0000;
        bi.vcpu_shared_state_gpa = 0x10_1000; // page 0x10_1000..0x10_2000
        let boot_info_gpa = 0x10_2000u64; // page 0x10_2000..0x10_3000
        let kernel_base = bi.kernel_typed_base;
        let kernel_end = kernel_base + bi.kernel_typed_len;

        // Build a dedicated ELF whose segments sit clear of VcpuSharedState/BootInfo.
        let clean_elf_bytes = build_elf(
            0x10_4000,
            &[
                PhdrSpec {
                    p_type: PT_LOAD,
                    p_flags: PF_R | PF_X,
                    p_offset: 0,
                    p_vaddr: 0x10_4000,
                    p_filesz: 4,
                    p_memsz: 4,
                    p_align: 0,
                },
                PhdrSpec {
                    p_type: PT_LOAD,
                    p_flags: PF_R,
                    p_offset: 0,
                    p_vaddr: 0x10_5000,
                    p_filesz: 4,
                    p_memsz: 4,
                    p_align: 0,
                },
            ],
            b"\x90\x90\x90\xc3",
        );
        let elf = validate_elf64(&clean_elf_bytes).expect("valid clean elf");
        let mut ram = VecRam::filled(ram_len as usize, 0);

        for bad_rsp in [
            kernel_base - 0x1000, // below kernel_base
            kernel_base,          // == kernel_base (first push would underflow)
            kernel_end + 0x1000,  // past kernel_end (into DMA arena)
            0x10_2000,            // top page is 0x10_1000 (VcpuSharedState)
            0x10_1010,            // top page is 0x10_1000 (VcpuSharedState)
            0x10_3000,            // top page is 0x10_2000 (BootInfo)
            0x10_2010,            // top page is 0x10_2000 (BootInfo)
            0x10_5000,            // top page is 0x10_4000 (R-X text)
            0x10_4010,            // top page is 0x10_4000 (R-X text)
            0x10_6000,            // top page is 0x10_5000 (R-- rodata)
            0x10_5010,            // top page is 0x10_5000 (R-- rodata)
        ] {
            assert_eq!(
                stage_elf_into_ram(&elf, &bi, boot_info_gpa, bad_rsp, &mut ram).err(),
                Some(ElfError::InvalidStackPointer { rsp: bad_rsp }),
                "expected InvalidStackPointer for rsp={bad_rsp:#x}"
            );
        }

        // Exact upper boundary (initial_rsp == kernel_end) succeeds because the
        // first push lands at kernel_end - 8 inside [kernel_base, kernel_end).
        let ok = stage_elf_into_ram(&elf, &bi, boot_info_gpa, kernel_end, &mut ram)
            .expect("kernel_end rsp valid");
        assert_eq!(ok.entry_frame.rsp, kernel_end);
    }
}
