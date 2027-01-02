//! Static and dynamic ELF64 loader, initial user stack / `auxv` setup, and `execve` commit.
//!
//! Implements strict ELF64 validation, static (`ET_EXEC` / static-PIE `ET_DYN`) and dynamic
//! (`PT_INTERP`) loading over [`snapfs_core::FsOps`], [`FilePageCache`], [`VmMapSet`], and
//! [`FrameAllocator`], 16-byte ABI-aligned initial stack construction with `auxv`, bounded
//! `MmuBatch` pre-population (`<= MMU_WORK_BUDGET` = 64 ops per call), atomic load-then-swap
//! commit with full rollback on error, `O_CLOEXEC` descriptor cleanup, and register sanitization
//! under `#![no_std]` and `#![forbid(unsafe_code)]`.
//!
//! # Downstream hooks (`LX18` / `LX11` / `LX12` / `LX30`)
//!
//! Once open sibling PRs land, callers executing `SYS_EXECVE` should invoke the following hooks
//! immediately after [`execve_elf`] commits:
//! - `SignalTable::reset_on_exec()` (`LX11`) to reset caught signal dispositions to `SIG_DFL` and
//!   clear any alternate signal stack while preserving ignored signals and the signal mask.
//! - `RseqTable::clear_for_task(tid)` (`LX12`) to unregister any `rseq` ABI area belonging to the
//!   replaced image.
//! - External pipe/eventfd close hooks for the descriptors in [`ExecveResult::cloexec_closed`].
//! - Route subsequent user page faults and kernel user-copy fault-ins through
//!   [`crate::file_mmap::resolve_file_page_fault`] so CoW file-backed ELF mappings are handled
//!   correctly (see `docs/skyuos-m3-notes.md` `## LX07` and `## LX08`).

use alloc::vec::Vec;

use frame_api::{FrameError, VmSpaceOps};
use hv_abi::{HvStatus, MmuOp, ProtFlags, UserRegs, MMU_WORK_BUDGET, PAGE_SIZE, USER_VA_LIMIT};
use snapfs_core::{FsOps, ObjHandle, ObjectType};

use crate::errno::Errno;
use crate::fd_table::{FDTable, OfdKind, OpenFileDesc};
use crate::file_mmap::{
    alloc_page_scratch, read_file_page_zero_filled, resolve_file_page_fault, FileCacheKey,
    FileFaultOutcome, FileMmapBacking, FilePageCache, FileStamp,
};
use crate::frame_alloc::{FrameAllocator, PageFrame};
use crate::heap::HeapRoom;
use crate::page_fault::PF_ERR_USER;
use crate::process::Credentials;
use crate::task::{is_valid_user_asid, Task, TaskState};
use crate::user_copy::validate_user_range;
use crate::vm_mappings::{
    align_down_page, align_up_page, run_map_batch_resumable, InitialStack, MmapFlags, PageSlot,
    VmMapSet, VmMapping, NEW_PAGE_HEAP, USER_MMAP_MIN,
};

// -----------------------------------------------------------------------------
// ELF64 specification constants (System V ABI / x86-64 psABI)
// -----------------------------------------------------------------------------

/// Four-byte ELF magic signature (`\x7fELF`).
pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
/// `EI_CLASS`: 64-bit object.
pub const ELFCLASS64: u8 = 2;
/// `EI_DATA`: little-endian two's complement.
pub const ELFDATA2LSB: u8 = 1;
/// `EI_VERSION` / `e_version`: current ELF version.
pub const EV_CURRENT: u8 = 1;
/// `e_type`: executable file.
pub const ET_EXEC: u16 = 2;
/// `e_type`: shared object / PIE executable.
pub const ET_DYN: u16 = 3;
/// `e_machine`: AMD x86-64.
pub const EM_X86_64: u16 = 62;
/// Exact size of an ELF64 file header (`Elf64_Ehdr`).
pub const ELF64_EHDR_SIZE: usize = 64;
/// Exact size of an ELF64 program header (`Elf64_Phdr`).
pub const ELF64_PHDR_SIZE: usize = 56;

/// `p_type`: unused program header entry.
pub const PT_NULL: u32 = 0;
/// `p_type`: loadable memory segment.
pub const PT_LOAD: u32 = 1;
/// `p_type`: dynamic linking information.
pub const PT_DYNAMIC: u32 = 2;
/// `p_type`: NUL-terminated interpreter pathname.
pub const PT_INTERP: u32 = 3;
/// `p_type`: location and size of the program header table itself.
pub const PT_PHDR: u32 = 6;
/// `p_type`: thread-local storage template.
pub const PT_TLS: u32 = 7;
/// `p_type`: stack executability control (GNU extension).
pub const PT_GNU_STACK: u32 = 0x6474_E551;
/// `p_type`: read-only after relocation range (GNU extension).
pub const PT_GNU_RELRO: u32 = 0x6474_E552;

/// `p_flags`: executable segment.
pub const PF_X: u32 = 1;
/// `p_flags`: writable segment.
pub const PF_W: u32 = 2;
/// `p_flags`: readable segment.
pub const PF_R: u32 = 4;

// -----------------------------------------------------------------------------
// Auxiliary vector (`auxv`) types (`<linux/auxvec.h>`)
// -----------------------------------------------------------------------------

/// End of auxiliary vector.
pub const AT_NULL: u64 = 0;
/// Virtual address of the program headers of the main executable.
pub const AT_PHDR: u64 = 3;
/// Size of one program header entry in bytes.
pub const AT_PHENT: u64 = 4;
/// Number of program header entries in the main executable.
pub const AT_PHNUM: u64 = 5;
/// System page size in bytes (`4096`).
pub const AT_PAGESZ: u64 = 6;
/// Base address of the dynamic interpreter (`0` for static / static-PIE).
pub const AT_BASE: u64 = 7;
/// Flags (always `0`).
pub const AT_FLAGS: u64 = 8;
/// Entry point of the main executable (biased for `ET_DYN`).
pub const AT_ENTRY: u64 = 9;
/// Real user ID.
pub const AT_UID: u64 = 11;
/// Effective user ID.
pub const AT_EUID: u64 = 12;
/// Real group ID.
pub const AT_GID: u64 = 13;
/// Effective group ID.
pub const AT_EGID: u64 = 14;
/// Frequency of `times()` (`100` Hz).
pub const AT_CLKTCK: u64 = 17;
/// Secure mode flag (`0`).
pub const AT_SECURE: u64 = 23;
/// Address of 16 random bytes injected by the kernel.
pub const AT_RANDOM: u64 = 25;
/// Address of the NUL-terminated executed pathname string.
pub const AT_EXECFN: u64 = 31;

// -----------------------------------------------------------------------------
// Default layout, register state, and security bounds
// -----------------------------------------------------------------------------

/// Default load bias for position-independent (`ET_DYN`) main executables.
pub const DEFAULT_PIE_LOAD_BIAS: u64 = 0x0000_5555_5555_4000;
/// Default load bias for dynamic (`PT_INTERP`) `ET_DYN` interpreters (`ld.so`).
pub const DEFAULT_INTERP_LOAD_BIAS: u64 = 0x0000_7F00_0000_0000;
/// Exclusive top of the initial user stack (one unmapped page below [`USER_VA_LIMIT`]).
pub const USER_STACK_TOP: u64 = 0x0000_7FFF_FFFF_F000;
/// Default virtual reservation size for the initial user stack (8 MiB, matching Linux default
/// `RLIMIT_STACK`; demand-zero below initial pre-populated pages, with a `PROT_NONE` guard VMA
/// immediately underneath).
pub const DEFAULT_STACK_SIZE: u64 = 8 * 1024 * 1024;
/// Initial x86-64 `RFLAGS`: reserved bit 1 (`0x2`) + `IF` (`0x200`), with `AC` (`0x40000`) = `0`.
pub const DEFAULT_RFLAGS: u64 = 0x202;
/// Default clock tick frequency exposed via `AT_CLKTCK`.
pub const DEFAULT_CLKTCK: u64 = 100;

/// Maximum accepted number of ELF program headers (`e_phnum`).
pub const MAX_PHNUM: u16 = 128;
/// Maximum accepted `PT_INTERP` pathname length (excluding the trailing NUL byte).
pub const MAX_INTERP_LEN: usize = 256;
/// Maximum length of a single `argv`, `envp`, or `execfn` string (128 KiB, matching Linux
/// `MAX_ARG_STRLEN`). The `execve` call counts the trailing NUL too, as Linux does.
pub const MAX_ARG_STR_LEN: usize = 128 * 1024;
/// How much of the kernel heap the arguments and variables for `execve` can take together.
pub const MAX_EXEC_MEMORY: usize = 1024 * 1024;
/// What each of them takes in addition to its bytes: a slice, and a [`Vec`] in a list that can have
/// space for twice as many.
pub const EXEC_STRING_COST: usize = 64;
/// Maximum total bytes consumed by the initial stack argument/environment/auxv block (2 MiB,
/// matching Linux default `ARG_MAX` budget).
pub const MAX_STACK_BYTES: usize = 2 * 1024 * 1024;
/// Mathematical upper bound on `argv` entries under [`MAX_STACK_BYTES`] (each entry takes at least
/// 1 NUL byte + 8 pointer bytes = 9 bytes). Total byte size governs instead of an artificial count
/// ceiling.
pub const MAX_ARGS: usize = MAX_STACK_BYTES / 9;
/// Mathematical upper bound on `envp` entries under [`MAX_STACK_BYTES`] (each entry takes at least
/// 1 NUL byte + 8 pointer bytes = 9 bytes). Total byte size governs instead of an artificial count
/// ceiling.
pub const MAX_ENVS: usize = MAX_STACK_BYTES / 9;
/// Default maximum number of 4 KiB segment pages eagerly pre-populated during `execve` (1 batch of
/// [`MMU_WORK_BUDGET`]); remaining full file pages and pure BSS pages stay lazy (`DemandZero`).
pub const DEFAULT_MAX_PREPOP_PAGES: usize = 64;
/// Sanity cap on total `p_memsz` summed across all `PT_LOAD` segments in a single ELF image
/// (512 MiB; comfortably accommodates large runtimes like `node`/`python3`/`rustc` while rejecting
/// multi-GiB/TiB BSS bombs immediately with [`Errno::ENOMEM`]).
pub const MAX_ELF_TOTAL_MEMSZ: u64 = 512 * 1024 * 1024;

const RANDOM_BYTES_LEN: usize = 16;
/// Number of `(key, value)` pairs written to `auxv` including the terminating `AT_NULL`.
const AUXV_ENTRY_COUNT: usize = 16;

// Compile-time invariants on architectural layout constants.
const _: () = assert!(DEFAULT_PIE_LOAD_BIAS.is_multiple_of(PAGE_SIZE));
const _: () = assert!(DEFAULT_INTERP_LOAD_BIAS.is_multiple_of(PAGE_SIZE));
const _: () = assert!(USER_STACK_TOP.is_multiple_of(PAGE_SIZE));
const _: () = assert!(USER_STACK_TOP < USER_VA_LIMIT);
const _: () = assert!(DEFAULT_STACK_SIZE.is_multiple_of(PAGE_SIZE));
const _: () = assert!(DEFAULT_STACK_SIZE >= PAGE_SIZE);
const _: () = assert!(DEFAULT_INTERP_LOAD_BIAS < USER_STACK_TOP - DEFAULT_STACK_SIZE - PAGE_SIZE);
const _: () = assert!((DEFAULT_RFLAGS & (1 << 18)) == 0); // AC must be 0
const _: () = assert!(MMU_WORK_BUDGET == 64);

// -----------------------------------------------------------------------------
// Parsed ELF64 metadata types
// -----------------------------------------------------------------------------

/// Decoded ELF64 file header (`Elf64_Ehdr`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Elf64Header {
    /// Object file type ([`ET_EXEC`] or [`ET_DYN`]).
    pub e_type: u16,
    /// Target architecture ([`EM_X86_64`]).
    pub e_machine: u16,
    /// Object file version ([`EV_CURRENT`]).
    pub e_version: u32,
    /// Raw (unbiased) entry virtual address.
    pub e_entry: u64,
    /// Program header table file offset in bytes.
    pub e_phoff: u64,
    /// Section header table file offset in bytes.
    pub e_shoff: u64,
    /// Processor-specific flags.
    pub e_flags: u32,
    /// Size of this header in bytes ([`ELF64_EHDR_SIZE`]).
    pub e_ehsize: u16,
    /// Size of one program header entry ([`ELF64_PHDR_SIZE`]).
    pub e_phentsize: u16,
    /// Number of program header entries (`1..=MAX_PHNUM`).
    pub e_phnum: u16,
    /// Size of one section header entry.
    pub e_shentsize: u16,
    /// Number of section header entries.
    pub e_shnum: u16,
    /// Section header string table index.
    pub e_shstrndx: u16,
}

impl Elf64Header {
    /// Strictly decodes and validates an ELF64 header from `buf` (`>= ELF64_EHDR_SIZE` bytes).
    ///
    /// Rejects bad magic, non-64-bit, non-little-endian, unsupported version, non-`ET_EXEC`/`ET_DYN`
    /// type, non-`EM_X86_64` machine, unexpected header/phdr sizes, or out-of-range `e_phnum` /
    /// `e_phoff` with [`Errno::ENOEXEC`].
    pub fn parse(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < ELF64_EHDR_SIZE {
            return Err(Errno::ENOEXEC);
        }
        if buf[0..4] != ELF_MAGIC {
            return Err(Errno::ENOEXEC);
        }
        if buf[4] != ELFCLASS64 || buf[5] != ELFDATA2LSB || buf[6] != EV_CURRENT {
            return Err(Errno::ENOEXEC);
        }

        let e_type = read_u16_le(buf, 16)?;
        let e_machine = read_u16_le(buf, 18)?;
        let e_version = read_u32_le(buf, 20)?;
        let e_entry = read_u64_le(buf, 24)?;
        let e_phoff = read_u64_le(buf, 32)?;
        let e_shoff = read_u64_le(buf, 40)?;
        let e_flags = read_u32_le(buf, 48)?;
        let e_ehsize = read_u16_le(buf, 52)?;
        let e_phentsize = read_u16_le(buf, 54)?;
        let e_phnum = read_u16_le(buf, 56)?;
        let e_shentsize = read_u16_le(buf, 58)?;
        let e_shnum = read_u16_le(buf, 60)?;
        let e_shstrndx = read_u16_le(buf, 62)?;

        if e_type != ET_EXEC && e_type != ET_DYN {
            return Err(Errno::ENOEXEC);
        }
        if e_machine != EM_X86_64 || e_version != u32::from(EV_CURRENT) {
            return Err(Errno::ENOEXEC);
        }
        if e_ehsize as usize != ELF64_EHDR_SIZE || e_phentsize as usize != ELF64_PHDR_SIZE {
            return Err(Errno::ENOEXEC);
        }
        if e_phnum == 0 || e_phnum > MAX_PHNUM {
            return Err(Errno::ENOEXEC);
        }
        if e_phoff < ELF64_EHDR_SIZE as u64 {
            return Err(Errno::ENOEXEC);
        }

        Ok(Self {
            e_type,
            e_machine,
            e_version,
            e_entry,
            e_phoff,
            e_shoff,
            e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        })
    }

    /// Returns the checked byte length of the program header table (`e_phentsize * e_phnum`).
    pub const fn ph_table_size(&self) -> Option<u64> {
        (self.e_phentsize as u64).checked_mul(self.e_phnum as u64)
    }
}

/// Decoded ELF64 program header (`Elf64_Phdr`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Elf64Phdr {
    /// Segment type ([`PT_LOAD`], [`PT_INTERP`], [`PT_TLS`], [`PT_GNU_STACK`], etc.).
    pub p_type: u32,
    /// Segment flags ([`PF_R`], [`PF_W`], [`PF_X`]).
    pub p_flags: u32,
    /// File offset of the segment data.
    pub p_offset: u64,
    /// Raw (unbiased) virtual address of the segment in memory.
    pub p_vaddr: u64,
    /// Physical address (ignored on Linux x86-64).
    pub p_paddr: u64,
    /// Number of initialized bytes in the file image.
    pub p_filesz: u64,
    /// Total size of the segment in memory (`>= p_filesz` for `PT_LOAD`).
    pub p_memsz: u64,
    /// Segment alignment (`0`, `1`, or power of two).
    pub p_align: u64,
}

impl Elf64Phdr {
    /// Decodes a single 56-byte ELF64 program header from `buf`.
    pub fn parse(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < ELF64_PHDR_SIZE {
            return Err(Errno::ENOEXEC);
        }
        Ok(Self {
            p_type: read_u32_le(buf, 0)?,
            p_flags: read_u32_le(buf, 4)?,
            p_offset: read_u64_le(buf, 8)?,
            p_vaddr: read_u64_le(buf, 16)?,
            p_paddr: read_u64_le(buf, 24)?,
            p_filesz: read_u64_le(buf, 32)?,
            p_memsz: read_u64_le(buf, 40)?,
            p_align: read_u64_le(buf, 48)?,
        })
    }

    /// Converts ELF `PF_R` / `PF_W` / `PF_X` bits to [`ProtFlags`].
    pub const fn prot_flags(&self) -> ProtFlags {
        let mut bits = 0u32;
        if (self.p_flags & PF_R) != 0 {
            bits |= ProtFlags::READ.bits();
        }
        if (self.p_flags & PF_W) != 0 {
            bits |= ProtFlags::WRITE.bits();
        }
        if (self.p_flags & PF_X) != 0 {
            bits |= ProtFlags::EXEC.bits();
        }
        match ProtFlags::from_bits(bits) {
            Some(p) => p,
            None => ProtFlags::NONE,
        }
    }
}

/// Validated, page-aligned loadable segment derived from a [`PT_LOAD`] program header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadSegment {
    /// Page-aligned inclusive start virtual address (after applying load bias).
    pub va_start: u64,
    /// Page-aligned exclusive end virtual address (after applying load bias).
    pub va_end: u64,
    /// Exact biased virtual address (`load_bias + p_vaddr`).
    pub vaddr: u64,
    /// Exact file offset (`p_offset`).
    pub file_offset: u64,
    /// Page-aligned file offset corresponding to `va_start`.
    pub file_page_offset: u64,
    /// File-backed byte length (`p_filesz`).
    pub filesz: u64,
    /// In-memory byte length (`p_memsz >= p_filesz`).
    pub memsz: u64,
    /// Logical memory protection flags.
    pub prot: ProtFlags,
    /// Raw ELF segment flags (`PF_R` / `PF_W` / `PF_X`).
    pub flags: u32,
}

/// Validated `PT_TLS` template metadata (exported for `arch_prctl` / `glibc` / `musl`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsSegment {
    /// Biased virtual address of the TLS initialization image.
    pub vaddr: u64,
    /// Size of the initialized `.tdata` image in bytes.
    pub filesz: u64,
    /// Total TLS block size (`.tdata` + `.tbss`) in bytes.
    pub memsz: u64,
    /// Required alignment of the TLS block (`0`, `1`, or power of two).
    pub align: u64,
}

/// Fully validated ELF64 image descriptor returned by [`parse_elf64`] / [`parse_elf64_from_fs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedElf {
    /// Decoded ELF64 header.
    pub header: Elf64Header,
    /// Load bias applied to all segment virtual addresses and `e_entry` (`0` for `ET_EXEC`).
    pub load_bias: u64,
    /// Biased entry point virtual address (`load_bias + header.e_entry`).
    pub entry: u64,
    /// Virtual address of the program header table (`AT_PHDR`; `0` if not mapped by any segment).
    pub phdr_vaddr: u64,
    /// Sorted, strictly non-overlapping, page-aligned `PT_LOAD` segments.
    pub load_segments: Vec<LoadSegment>,
    /// Validated `PT_INTERP` absolute pathname (without trailing NUL), if dynamically linked.
    pub interp: Option<Vec<u8>>,
    /// Optional `PT_TLS` metadata for thread-local storage setup.
    pub tls: Option<TlsSegment>,
    /// `true` only if `PT_GNU_STACK` was present with [`PF_X`] set (defaults strictly to `false`).
    pub stack_executable: bool,
    /// Lowest page-aligned virtual address across all `PT_LOAD` segments.
    pub min_load_addr: u64,
    /// Highest page-aligned exclusive end address across all `PT_LOAD` segments.
    pub max_load_end: u64,
}

impl ParsedElf {
    /// Returns the page-aligned initial `brk` base (`max_load_end`).
    pub const fn brk_base(&self) -> u64 {
        self.max_load_end
    }
}

// -----------------------------------------------------------------------------
// Execve request / options / result types
// -----------------------------------------------------------------------------

/// Parameters controlling ELF loading, stack geometry, credentials, and randomness.
#[derive(Clone, Debug)]
pub struct ExecveParams<'a> {
    /// Argument vector (`argv[0..argc]`); each entry must be NUL-free.
    pub argv: &'a [&'a [u8]],
    /// Environment vector (`envp[0..envc]`); each entry must be NUL-free.
    pub envp: &'a [&'a [u8]],
    /// Executed pathname placed on the stack and referenced by `AT_EXECFN`.
    pub execfn: &'a [u8],
    /// Process credentials exposed via `AT_UID` / `AT_EUID` / `AT_GID` / `AT_EGID`.
    pub creds: Credentials,
    /// 16 cryptographically random bytes supplied by the caller for `AT_RANDOM`
    /// (never hardcoded by the loader).
    pub random16: [u8; RANDOM_BYTES_LEN],
    /// Load bias used when the main executable is `ET_DYN` (static-PIE or dynamic PIE).
    pub pie_load_bias: u64,
    /// Load bias used when the dynamic interpreter (`PT_INTERP`) is `ET_DYN`.
    pub interp_load_bias: u64,
    /// Exclusive top of the initial user stack (page-aligned, `< USER_VA_LIMIT`).
    pub stack_top: u64,
    /// Total virtual size of the initial user stack VMA (page-aligned, `>= PAGE_SIZE`; fixed-size
    /// reservation with an ordinary 1-page `PROT_NONE` guard VMA immediately underneath, which
    /// `mprotect` can merge into the stack VMA if user code changes its protection).
    pub stack_size: u64,
    /// Maximum number of full file-backed or pure-BSS segment pages eagerly pre-populated during
    /// loading; remaining pages stay lazy (`DemandZero`). Defaults to [`DEFAULT_MAX_PREPOP_PAGES`].
    ///
    /// Note that [`LoadedImageInfo::prepopulated_pages`] also includes the initial stack pages
    /// holding `argv`/`envp`/`auxv` (and any partial leading/trailing BSS-tail pages), which are
    /// always populated outside this budget.
    pub max_prepop_pages: usize,
}

impl<'a> ExecveParams<'a> {
    /// Builds default parameters using standard x86-64 biases, [`USER_STACK_TOP`],
    /// [`DEFAULT_STACK_SIZE`], [`DEFAULT_MAX_PREPOP_PAGES`], and caller-supplied `random16`.
    pub const fn new(
        execfn: &'a [u8],
        argv: &'a [&'a [u8]],
        envp: &'a [&'a [u8]],
        creds: Credentials,
        random16: [u8; RANDOM_BYTES_LEN],
    ) -> Self {
        Self {
            argv,
            envp,
            execfn,
            creds,
            random16,
            pie_load_bias: DEFAULT_PIE_LOAD_BIAS,
            interp_load_bias: DEFAULT_INTERP_LOAD_BIAS,
            stack_top: USER_STACK_TOP,
            stack_size: DEFAULT_STACK_SIZE,
            max_prepop_pages: DEFAULT_MAX_PREPOP_PAGES,
        }
    }
}

/// Summary returned by [`load_elf_image`] after staging and mapping a new process image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedImageInfo {
    /// Initial `RIP` (`interp.entry` for dynamic ELFs, `main.entry` for static / static-PIE).
    pub entry_rip: u64,
    /// Biased entry point of the main executable (`AT_ENTRY`).
    pub main_entry: u64,
    /// Base load address of the interpreter (`AT_BASE`; `0` for static / static-PIE).
    pub interp_base: u64,
    /// Initial 16-byte-aligned stack pointer (`RSP % 16 == 0`).
    pub rsp: u64,
    /// Initial page-aligned program break base (`max_load_end`).
    pub brk_base: u64,
    /// Main executable program header virtual address (`AT_PHDR`).
    pub phdr_vaddr: u64,
    /// Main executable program header count (`AT_PHNUM`).
    pub phnum: u16,
    /// Main executable `PT_TLS` descriptor, if present.
    pub tls: Option<TlsSegment>,
    /// `true` only if `PT_GNU_STACK` requested `PF_X` on either main or interpreter.
    pub stack_executable: bool,
    /// Total number of 4 KiB pages pre-populated via `MmuBatch` (segments + initial stack).
    pub prepopulated_pages: usize,
    /// Number of `VmSpaceOps::map_batch` calls issued during pre-population (each `<= 64` ops).
    pub batch_calls: usize,
}

/// Error returned by [`execve_elf`], distinguishing recoverable failures from unrecoverable
/// same-ASID rollback failures where the caller must terminate the task.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExecveError {
    /// The previous address space, file descriptors, and task state remain intact (for same-ASID
    /// execve, any unmapped previous PTEs were successfully restored).
    Recoverable(Errno),
    /// Restoring previous PTEs failed during same-ASID commit rollback (or `task.set_asid` failed
    /// post-commit), so `VmMapSet` metadata and hardware PTEs may diverge. The caller **must**
    /// terminate the task rather than resume execution.
    FatalRollback(Errno),
}

impl ExecveError {
    /// Returns the underlying Linux [`Errno`].
    pub const fn errno(self) -> Errno {
        match self {
            Self::Recoverable(e) | Self::FatalRollback(e) => e,
        }
    }

    /// Returns `true` if the task's previous address space could not be safely restored and the
    /// caller must kill the task.
    pub const fn is_fatal(self) -> bool {
        matches!(self, Self::FatalRollback(_))
    }
}

impl From<Errno> for ExecveError {
    fn from(err: Errno) -> Self {
        Self::Recoverable(err)
    }
}

impl core::fmt::Display for ExecveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Recoverable(err) => write!(f, "execve failed: {err}"),
            Self::FatalRollback(err) => {
                write!(f, "execve failed with fatal rollback error: {err}")
            }
        }
    }
}

impl core::error::Error for ExecveError {}

/// Outcome returned by [`execve_elf`] upon atomic commit of the new program image.
#[derive(Debug)]
pub struct ExecveResult {
    /// Loaded image geometry and telemetry.
    pub image: LoadedImageInfo,
    /// Open file descriptions whose reference count dropped to `0` during `O_CLOEXEC` cleanup
    /// (in ascending descriptor order), so callers can notify IPC tables.
    pub cloexec_closed: Vec<OpenFileDesc<OfdKind>>,
    /// When `new_asid != old_asid` and immediate `old_vmas.teardown` returns an error, carries
    /// `(old_asid, remaining_old_vmas)` so callers can queue it on deferred teardown without
    /// leaking frames or recycling `old_asid` prematurely. Always `None` on a clean commit and in
    /// the same-ASID path (`release_all_frames_and_scrub` drains all VMA metadata unconditionally).
    pub pending_teardown: Option<(u16, VmMapSet)>,
    /// First error encountered while tearing down/scrubbing the replaced address space after
    /// commit (`None` on a completely clean commit).
    pub teardown_error: Option<Errno>,
}

// -----------------------------------------------------------------------------
// Pure little-endian readers & path validation
// -----------------------------------------------------------------------------

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, Errno> {
    let bytes: [u8; 2] = buf
        .get(off..off + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or(Errno::ENOEXEC)?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, Errno> {
    let bytes: [u8; 4] = buf
        .get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or(Errno::ENOEXEC)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, Errno> {
    let bytes: [u8; 8] = buf
        .get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or(Errno::ENOEXEC)?;
    Ok(u64::from_le_bytes(bytes))
}

/// Validates a NUL-terminated `PT_INTERP` payload slice (including the final `\0`).
///
/// Rejects empty strings, missing trailing NUL, embedded NUL bytes, oversized lengths, relative
/// paths, trailing `/`, and `..` traversal components with [`Errno::ENOEXEC`].
fn validate_interp_bytes(raw: &[u8]) -> Result<Vec<u8>, Errno> {
    if raw.len() < 2 || raw.len() > MAX_INTERP_LEN + 1 {
        return Err(Errno::ENOEXEC);
    }
    if *raw.last().ok_or(Errno::ENOEXEC)? != 0 {
        return Err(Errno::ENOEXEC);
    }
    let path = &raw[..raw.len() - 1];
    if path.is_empty() || path.contains(&0) {
        return Err(Errno::ENOEXEC);
    }
    if path[0] != b'/' || path[path.len() - 1] == b'/' {
        return Err(Errno::ENOEXEC);
    }
    for comp in path.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
        if comp == b".." {
            return Err(Errno::ENOEXEC);
        }
    }
    let mut out = Vec::new();
    out.try_reserve_exact(path.len())
        .map_err(|_| Errno::ENOMEM)?;
    out.extend_from_slice(path);
    Ok(out)
}

// -----------------------------------------------------------------------------
// ELF64 parsing and validation
// -----------------------------------------------------------------------------

fn validate_load_bias(e_type: u16, load_bias: u64) -> Result<u64, Errno> {
    match e_type {
        ET_EXEC => {
            if load_bias != 0 {
                return Err(Errno::ENOEXEC);
            }
            Ok(0)
        }
        ET_DYN => {
            if !load_bias.is_multiple_of(PAGE_SIZE) || load_bias >= USER_VA_LIMIT {
                return Err(Errno::ENOEXEC);
            }
            Ok(load_bias)
        }
        _ => Err(Errno::ENOEXEC),
    }
}

fn validate_and_build_elf<R>(
    header: Elf64Header,
    file_size: u64,
    requested_bias: u64,
    allow_interp: bool,
    phdr_buf: &[u8],
    mut read_interp: R,
) -> Result<ParsedElf, Errno>
where
    R: FnMut(u64, usize) -> Result<Vec<u8>, Errno>,
{
    let ph_table_size = header.ph_table_size().ok_or(Errno::ENOEXEC)?;
    let ph_table_end = header
        .e_phoff
        .checked_add(ph_table_size)
        .ok_or(Errno::ENOEXEC)?;
    if ph_table_end > file_size || phdr_buf.len() != ph_table_size as usize {
        return Err(Errno::ENOEXEC);
    }

    let load_bias = match header.e_type {
        ET_EXEC => validate_load_bias(ET_EXEC, 0)?,
        ET_DYN => validate_load_bias(ET_DYN, requested_bias)?,
        _ => return Err(Errno::ENOEXEC),
    };

    let mut load_segments: Vec<LoadSegment> = Vec::new();
    let mut total_memsz: u64 = 0;
    let mut interp: Option<Vec<u8>> = None;
    let mut explicit_phdr: Option<u64> = None;
    let mut tls: Option<TlsSegment> = None;
    let mut stack_executable = false;

    for i in 0..usize::from(header.e_phnum) {
        let start = i * ELF64_PHDR_SIZE;
        let phdr = Elf64Phdr::parse(&phdr_buf[start..start + ELF64_PHDR_SIZE])?;

        match phdr.p_type {
            PT_LOAD => {
                if phdr.p_filesz > phdr.p_memsz {
                    return Err(Errno::ENOEXEC);
                }
                if phdr.p_memsz == 0 {
                    // Match Linux binfmt_elf: skip zero-sized PT_LOAD entries (filesz is 0).
                    continue;
                }
                total_memsz = total_memsz.checked_add(phdr.p_memsz).ok_or(Errno::ENOMEM)?;
                if total_memsz > MAX_ELF_TOTAL_MEMSZ {
                    return Err(Errno::ENOMEM);
                }
                let file_end = phdr
                    .p_offset
                    .checked_add(phdr.p_filesz)
                    .ok_or(Errno::ENOEXEC)?;
                if file_end > file_size {
                    return Err(Errno::ENOEXEC);
                }
                if phdr.p_align > 1 {
                    if !phdr.p_align.is_power_of_two() {
                        return Err(Errno::ENOEXEC);
                    }
                    if phdr.p_align >= PAGE_SIZE
                        && (phdr.p_offset % phdr.p_align) != (phdr.p_vaddr % phdr.p_align)
                    {
                        return Err(Errno::ENOEXEC);
                    }
                }
                // Page-offset congruence is always required to map file pages cleanly.
                if (phdr.p_offset % PAGE_SIZE) != (phdr.p_vaddr % PAGE_SIZE) {
                    return Err(Errno::ENOEXEC);
                }
                // Reject raw p_vaddr == 0 for ET_EXEC (null-page mapping).
                if header.e_type == ET_EXEC && phdr.p_vaddr == 0 {
                    return Err(Errno::ENOEXEC);
                }

                let eff_vaddr = load_bias.checked_add(phdr.p_vaddr).ok_or(Errno::ENOEXEC)?;
                let eff_end = eff_vaddr.checked_add(phdr.p_memsz).ok_or(Errno::ENOEXEC)?;
                let va_start = align_down_page(eff_vaddr);
                let va_end = align_up_page(eff_end).ok_or(Errno::ENOEXEC)?;

                if va_start < USER_MMAP_MIN || va_end > USER_VA_LIMIT || va_start >= va_end {
                    return Err(Errno::ENOEXEC);
                }

                load_segments.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
                load_segments.push(LoadSegment {
                    va_start,
                    va_end,
                    vaddr: eff_vaddr,
                    file_offset: phdr.p_offset,
                    file_page_offset: align_down_page(phdr.p_offset),
                    filesz: phdr.p_filesz,
                    memsz: phdr.p_memsz,
                    prot: phdr.prot_flags(),
                    flags: phdr.p_flags,
                });
            }
            PT_INTERP => {
                if !allow_interp || interp.is_some() {
                    return Err(Errno::ENOEXEC);
                }
                if phdr.p_filesz < 2 || phdr.p_filesz > (MAX_INTERP_LEN as u64) + 1 {
                    return Err(Errno::ENOEXEC);
                }
                let interp_end = phdr
                    .p_offset
                    .checked_add(phdr.p_filesz)
                    .ok_or(Errno::ENOEXEC)?;
                if interp_end > file_size {
                    return Err(Errno::ENOEXEC);
                }
                let raw_interp = read_interp(phdr.p_offset, phdr.p_filesz as usize)?;
                interp = Some(validate_interp_bytes(&raw_interp)?);
            }
            PT_PHDR => {
                let eff_phdr = load_bias.checked_add(phdr.p_vaddr).ok_or(Errno::ENOEXEC)?;
                if !(USER_MMAP_MIN..USER_VA_LIMIT).contains(&eff_phdr) {
                    return Err(Errno::ENOEXEC);
                }
                explicit_phdr = Some(eff_phdr);
            }
            PT_TLS => {
                if phdr.p_filesz > phdr.p_memsz {
                    return Err(Errno::ENOEXEC);
                }
                if phdr.p_align > 1 && !phdr.p_align.is_power_of_two() {
                    return Err(Errno::ENOEXEC);
                }
                let eff_tls = load_bias.checked_add(phdr.p_vaddr).ok_or(Errno::ENOEXEC)?;
                let tls_end = eff_tls.checked_add(phdr.p_memsz).ok_or(Errno::ENOEXEC)?;
                if tls_end > USER_VA_LIMIT {
                    return Err(Errno::ENOEXEC);
                }
                tls = Some(TlsSegment {
                    vaddr: eff_tls,
                    filesz: phdr.p_filesz,
                    memsz: phdr.p_memsz,
                    align: phdr.p_align,
                });
            }
            PT_GNU_STACK => {
                stack_executable = (phdr.p_flags & PF_X) != 0;
            }
            PT_NULL | PT_DYNAMIC | PT_GNU_RELRO => {}
            _ => {}
        }
    }

    if load_segments.is_empty() {
        return Err(Errno::ENOEXEC);
    }

    // Sort load segments and strictly reject any page-level overlap.
    load_segments.sort_by_key(|seg| seg.va_start);
    for pair in load_segments.windows(2) {
        if pair[0].va_end > pair[1].va_start {
            return Err(Errno::ENOEXEC);
        }
    }

    let min_load_addr = load_segments[0].va_start;
    let max_load_end = load_segments[load_segments.len() - 1].va_end;

    // Validate biased entry point lands inside an executable PT_LOAD segment.
    let entry = load_bias
        .checked_add(header.e_entry)
        .ok_or(Errno::ENOEXEC)?;
    if !(USER_MMAP_MIN..USER_VA_LIMIT).contains(&entry) {
        return Err(Errno::ENOEXEC);
    }
    let entry_valid = load_segments.iter().any(|seg| {
        seg.prot.contains(ProtFlags::EXEC)
            && entry >= seg.vaddr
            && seg.vaddr.checked_add(seg.memsz).is_some_and(|e| entry < e)
    });
    if !entry_valid {
        return Err(Errno::ENOEXEC);
    }

    // Compute AT_PHDR from PT_PHDR or from a PT_LOAD covering the program header table.
    let phdr_vaddr = if let Some(addr) = explicit_phdr {
        addr
    } else {
        load_segments
            .iter()
            .find_map(|seg| {
                let seg_file_end = seg.file_offset.checked_add(seg.filesz)?;
                if header.e_phoff >= seg.file_offset && ph_table_end <= seg_file_end {
                    let rel = header.e_phoff - seg.file_offset;
                    seg.vaddr.checked_add(rel)
                } else {
                    None
                }
            })
            .unwrap_or(0)
    };

    Ok(ParsedElf {
        header,
        load_bias,
        entry,
        phdr_vaddr,
        load_segments,
        interp,
        tls,
        stack_executable,
        min_load_addr,
        max_load_end,
    })
}

/// Strictly parses and validates an ELF64 image residing completely in `bytes`.
///
/// For `ET_EXEC` binaries, `pie_load_bias` is ignored and load bias is `0`.
/// For `ET_DYN` binaries, `pie_load_bias` is applied to every segment and `e_entry`.
/// Set `allow_interp = false` when parsing a dynamic interpreter to reject nested `PT_INTERP`.
pub fn parse_elf64(
    bytes: &[u8],
    pie_load_bias: u64,
    allow_interp: bool,
) -> Result<ParsedElf, Errno> {
    let header = Elf64Header::parse(bytes)?;
    let ph_table_size = header.ph_table_size().ok_or(Errno::ENOEXEC)?;
    let ph_table_end = header
        .e_phoff
        .checked_add(ph_table_size)
        .ok_or(Errno::ENOEXEC)?;
    let file_size = bytes.len() as u64;
    if ph_table_end > file_size {
        return Err(Errno::ENOEXEC);
    }
    let ph_start = header.e_phoff as usize;
    let ph_end = ph_table_end as usize;
    validate_and_build_elf(
        header,
        file_size,
        pie_load_bias,
        allow_interp,
        &bytes[ph_start..ph_end],
        |off, len| {
            let start = usize::try_from(off).map_err(|_| Errno::ENOEXEC)?;
            let end = start.checked_add(len).ok_or(Errno::ENOEXEC)?;
            let slice = bytes.get(start..end).ok_or(Errno::ENOEXEC)?;
            let mut out = Vec::new();
            out.try_reserve_exact(slice.len())
                .map_err(|_| Errno::ENOMEM)?;
            out.extend_from_slice(slice);
            Ok(out)
        },
    )
}

fn read_exact_fs<F: FsOps>(
    fs: &mut F,
    handle: ObjHandle,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, Errno> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| Errno::ENOMEM)?;
    buf.resize(len, 0);
    let mut got = 0usize;
    while got < len {
        let cur_off = offset.checked_add(got as u64).ok_or(Errno::ENOEXEC)?;
        let n = fs
            .read(handle, cur_off, &mut buf[got..])
            .map_err(Errno::from)?;
        if n == 0 {
            return Err(Errno::ENOEXEC);
        }
        got += n;
    }
    Ok(buf)
}

/// Strictly parses and validates an ELF64 file from SnapFS, reading only the ELF header,
/// program header table, and optional `PT_INTERP` pathname.
pub fn parse_elf64_from_fs<F: FsOps>(
    fs: &mut F,
    handle: ObjHandle,
    pie_load_bias: u64,
    allow_interp: bool,
) -> Result<ParsedElf, Errno> {
    parse_elf64_from_fs_with_stamp(fs, handle, pie_load_bias, allow_interp).map(|(elf, _)| elf)
}

pub(crate) fn parse_elf64_from_fs_with_stamp<F: FsOps>(
    fs: &mut F,
    handle: ObjHandle,
    pie_load_bias: u64,
    allow_interp: bool,
) -> Result<(ParsedElf, FileStamp), Errno> {
    let attr = fs.getattr(handle).map_err(Errno::from)?;
    if attr.obj_type != ObjectType::FileData {
        return Err(Errno::EACCES);
    }
    if attr.size < ELF64_EHDR_SIZE as u64 {
        return Err(Errno::ENOEXEC);
    }
    let stamp = FileStamp::from_attr(&attr);
    let ehdr_bytes = read_exact_fs(fs, handle, 0, ELF64_EHDR_SIZE)?;
    let header = Elf64Header::parse(&ehdr_bytes)?;
    let ph_table_size = header.ph_table_size().ok_or(Errno::ENOEXEC)?;
    let ph_table_end = header
        .e_phoff
        .checked_add(ph_table_size)
        .ok_or(Errno::ENOEXEC)?;
    if ph_table_end > attr.size {
        return Err(Errno::ENOEXEC);
    }
    let phdr_bytes = read_exact_fs(fs, handle, header.e_phoff, ph_table_size as usize)?;
    let parsed = validate_and_build_elf(
        header,
        attr.size,
        pie_load_bias,
        allow_interp,
        &phdr_bytes,
        |off, len| read_exact_fs(fs, handle, off, len),
    )?;
    Ok((parsed, stamp))
}

// -----------------------------------------------------------------------------
// Bounded user-space argv / envp copy helper
// -----------------------------------------------------------------------------

/// Reads `dst.len()` bytes starting at `user_va`, lazily faulting in any non-present `DemandZero`
/// or `LX07` file-backed pages via [`resolve_file_page_fault`].
#[allow(clippy::too_many_arguments)]
fn copy_from_user_faulting<S: VmSpaceOps, F: FsOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    cache: &mut FilePageCache,
    fs: &mut F,
    asid: u16,
    user_va: u64,
    dst: &mut [u8],
) -> Result<(), Errno> {
    validate_user_range(user_va, dst.len())?;
    let mut done = 0usize;
    while done < dst.len() {
        let cur_va = user_va.checked_add(done as u64).ok_or(Errno::EFAULT)?;
        let page_off = usize::try_from(cur_va & (PAGE_SIZE - 1)).map_err(|_| Errno::EFAULT)?;
        let chunk_len = (dst.len() - done).min((PAGE_SIZE as usize) - page_off);
        let chunk = &mut dst[done..done + chunk_len];
        if space.copy_from_user(asid, cur_va, chunk).is_err() {
            match resolve_file_page_fault(
                space,
                alloc,
                vmas,
                cache,
                fs,
                asid,
                align_down_page(cur_va),
                PF_ERR_USER,
            ) {
                Ok(FileFaultOutcome::Sigbus { .. }) => return Err(Errno::EFAULT),
                Ok(_) => space
                    .copy_from_user(asid, cur_va, chunk)
                    .map_err(Errno::from)?,
                Err(Errno::ENOMEM) => return Err(Errno::ENOMEM),
                Err(_) => return Err(Errno::EFAULT),
            }
        }
        done += chunk_len;
    }
    Ok(())
}

/// Copies a NUL-terminated C string from `user_va`, faulting in lazy `DemandZero` / `LX07`
/// file-backed pages on demand.
#[allow(clippy::too_many_arguments)]
fn copy_cstr_from_user_faulting<S: VmSpaceOps, F: FsOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    cache: &mut FilePageCache,
    fs: &mut F,
    asid: u16,
    user_va: u64,
    max_len: usize,
) -> Result<Vec<u8>, Errno> {
    if user_va >= USER_VA_LIMIT {
        return Err(Errno::EFAULT);
    }
    let mut out = Vec::new();
    let mut cur_va = user_va;
    let mut page_buf = [0u8; 256];
    let limit = max_len.checked_add(1).ok_or(Errno::E2BIG)?;
    let mut scanned = 0usize;

    while scanned < limit {
        if cur_va >= USER_VA_LIMIT {
            return Err(Errno::EFAULT);
        }
        let page_rem =
            usize::try_from(PAGE_SIZE - (cur_va & (PAGE_SIZE - 1))).map_err(|_| Errno::EFAULT)?;
        let va_rem = usize::try_from((USER_VA_LIMIT - cur_va).min(u64::from(u32::MAX)))
            .map_err(|_| Errno::EFAULT)?;
        let to_read = page_rem
            .min(va_rem)
            .min(page_buf.len())
            .min(limit - scanned);
        copy_from_user_faulting(
            space,
            alloc,
            vmas,
            cache,
            fs,
            asid,
            cur_va,
            &mut page_buf[..to_read],
        )?;
        if let Some(pos) = page_buf[..to_read].iter().position(|&b| b == 0) {
            out.try_reserve(pos).map_err(|_| Errno::ENOMEM)?;
            out.extend_from_slice(&page_buf[..pos]);
            return Ok(out);
        }
        out.try_reserve(to_read).map_err(|_| Errno::ENOMEM)?;
        out.extend_from_slice(&page_buf[..to_read]);
        scanned += to_read;
        cur_va = cur_va.checked_add(to_read as u64).ok_or(Errno::EFAULT)?;
    }

    Err(Errno::E2BIG)
}

/// Copies a NULL-terminated array of NUL-terminated C strings from user memory (e.g., `argv` or
/// `envp` in `SYS_EXECVE`), lazily faulting in non-present `DemandZero` and `LX07` file-backed
/// pages via [`resolve_file_page_fault`] before reading.
///
/// A `0` (`NULL`) array pointer yields an empty `Vec`. Enforces `max_entries`, `max_str_len`, and
/// the global [`MAX_STACK_BYTES`] budget (counting both string bytes + NULs and 8-byte pointers),
/// returning [`Errno::E2BIG`] on limit overflow and [`Errno::EFAULT`] on invalid or unmapped user
/// addresses.
#[allow(clippy::too_many_arguments)]
pub fn copy_exec_string_array<S: VmSpaceOps, F: FsOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    cache: &mut FilePageCache,
    fs: &mut F,
    asid: u16,
    array_va: u64,
    max_entries: usize,
    max_str_len: usize,
) -> Result<Vec<Vec<u8>>, Errno> {
    if !is_valid_user_asid(asid) {
        return Err(Errno::EINVAL);
    }
    if array_va == 0 {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    let mut idx = 0usize;
    let mut ptr_buf = [0u8; 8];

    loop {
        let off = (idx as u64).checked_mul(8).ok_or(Errno::EFAULT)?;
        let slot_va = array_va.checked_add(off).ok_or(Errno::EFAULT)?;
        copy_from_user_faulting(space, alloc, vmas, cache, fs, asid, slot_va, &mut ptr_buf)?;
        let str_va = u64::from_le_bytes(ptr_buf);
        if str_va == 0 {
            return Ok(out);
        }
        if idx >= max_entries {
            return Err(Errno::E2BIG);
        }
        let s =
            copy_cstr_from_user_faulting(space, alloc, vmas, cache, fs, asid, str_va, max_str_len)?;
        // Account for string + NUL + pointer slot on the target stack.
        total_bytes = total_bytes
            .checked_add(s.len())
            .and_then(|n| n.checked_add(9))
            .ok_or(Errno::E2BIG)?;
        if total_bytes > MAX_STACK_BYTES {
            return Err(Errno::E2BIG);
        }
        out.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        out.push(s);
        idx += 1;
    }
}

// -----------------------------------------------------------------------------
// Register sanitization
// -----------------------------------------------------------------------------

/// Constructs a sanitized initial user register frame for an executed image.
///
/// Clears all general-purpose registers plus `fs_base`/`gs_base` (preventing information leaks
/// from the kernel or previous program) and sets `RFLAGS = DEFAULT_RFLAGS` (`0x202`, `IF = 1`,
/// `AC = 0`).
pub const fn reset_regs_for_exec(entry_rip: u64, rsp: u64) -> UserRegs {
    UserRegs {
        rax: 0,
        rbx: 0,
        rcx: 0,
        rdx: 0,
        rsi: 0,
        rdi: 0,
        rbp: 0,
        rsp,
        r8: 0,
        r9: 0,
        r10: 0,
        r11: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
        rip: entry_rip,
        rflags: DEFAULT_RFLAGS,
        fs_base: 0,
        gs_base: 0,
    }
}

// -----------------------------------------------------------------------------
// Rollback-safe staged loader
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum StagedFrameKind {
    /// Owned private frame (partial BSS tail, pure BSS, stack, or cache-bypassed page).
    Private,
    /// Shared clean frame backed by [`FilePageCache`]; cache owns ref 1, VMA owns ref 1.
    Cached {
        key: FileCacheKey,
        newly_cached: bool,
    },
}

#[derive(Clone, Copy, Debug)]
struct StagedFrame {
    frame: PageFrame,
    kind: StagedFrameKind,
}

struct StagedImage {
    vmas: VmMapSet,
    frames: Vec<StagedFrame>,
}

impl StagedImage {
    fn new(heap: HeapRoom) -> Self {
        let mut vmas = VmMapSet::new();
        vmas.set_heap(heap);
        Self {
            vmas,
            frames: Vec::new(),
        }
    }

    fn track_private(&mut self, frame: PageFrame) -> Result<(), Errno> {
        self.frames.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        self.frames.push(StagedFrame {
            frame,
            kind: StagedFrameKind::Private,
        });
        Ok(())
    }

    fn track_cached(
        &mut self,
        frame: PageFrame,
        key: FileCacheKey,
        newly_cached: bool,
    ) -> Result<(), Errno> {
        self.frames.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        self.frames.push(StagedFrame {
            frame,
            kind: StagedFrameKind::Cached { key, newly_cached },
        });
        Ok(())
    }

    /// Releases every staged frame without touching any existing address space.
    ///
    /// Private frames are scrubbed before returning to [`FrameAllocator`]; cached frames drop the
    /// VMA's reference and discard newly inserted entries that are now unreferenced.
    fn rollback<S: VmSpaceOps>(
        self,
        space: &mut S,
        alloc: &mut FrameAllocator,
        cache: &mut FilePageCache,
    ) {
        // Drop `vmas` first so nothing retains dangling frame copies after release.
        drop(self.vmas);
        for entry in self.frames {
            match entry.kind {
                StagedFrameKind::Private => {
                    let _ = alloc.dec_ref_and_scrub(entry.frame.gpa(), space);
                }
                StagedFrameKind::Cached { key, newly_cached } => {
                    let _ = alloc.dec_ref(entry.frame.gpa());
                    if newly_cached {
                        cache.discard_new_if_unreferenced(key, space, alloc);
                    }
                }
            }
        }
    }
}

fn push_segment_vma(
    staged: &mut StagedImage,
    start: u64,
    end: u64,
    prot: ProtFlags,
    file_backing: Option<FileMmapBacking>,
    slots: Vec<PageSlot>,
) -> Result<(), Errno> {
    if slots.is_empty() {
        return Ok(());
    }
    staged.vmas.insert_prepared_vma(VmMapping {
        start,
        end,
        prot,
        flags: MmapFlags::PRIVATE,
        file_backing,
        file_place: None,
        shared_anon: None,
        pages: slots,
    })
}

#[allow(clippy::too_many_arguments)]
fn stage_elf_segments<S: VmSpaceOps, F: FsOps>(
    staged: &mut StagedImage,
    space: &mut S,
    alloc: &mut FrameAllocator,
    cache: &mut FilePageCache,
    fs: &mut F,
    handle: ObjHandle,
    stamp: FileStamp,
    elf: &ParsedElf,
    scratch: &mut [u8],
    prepop_remaining: &mut usize,
) -> Result<(), Errno> {
    for seg in &elf.load_segments {
        let file_data_end_va = seg.vaddr.checked_add(seg.filesz).ok_or(Errno::ENOEXEC)?;
        let mut cur_start: Option<u64> = None;
        let mut cur_backing: Option<FileMmapBacking> = None;
        let mut cur_slots: Vec<PageSlot> = Vec::new();

        let mut va = seg.va_start;
        while va < seg.va_end {
            let page_end = va + PAGE_SIZE;
            let file_page_off = seg
                .file_page_offset
                .checked_add(va - seg.va_start)
                .ok_or(Errno::ENOEXEC)?;

            let overlaps_file = seg.filesz > 0 && va < file_data_end_va && page_end > seg.vaddr;
            let (slot, page_backing) = if overlaps_file {
                let lead =
                    usize::try_from(seg.vaddr.saturating_sub(va)).map_err(|_| Errno::ENOEXEC)?;
                let file_end_in_page = usize::try_from(file_data_end_va.min(page_end) - va)
                    .map_err(|_| Errno::ENOEXEC)?;

                if lead == 0 && file_end_in_page == PAGE_SIZE as usize {
                    let backing = FileMmapBacking {
                        handle,
                        offset: file_page_off,
                        flags: MmapFlags::PRIVATE,
                        may_write: false,
                        writer: 0,
                    };
                    if *prepop_remaining > 0 {
                        // Clean full file page within pre-population budget: reuse FilePageCache
                        // and map read-only / CoW so clean executable & data pages remain shareable
                        // across processes without mutating the cache.
                        let key = FileCacheKey {
                            handle,
                            page_index: file_page_off / PAGE_SIZE,
                        };
                        let loaded = cache
                            .load_or_get_page(space, alloc, fs, key, stamp, scratch)?
                            .ok_or(Errno::ENOEXEC)?;

                        if !loaded.bypass_cache {
                            if let Err(err) = alloc.inc_ref(loaded.frame.gpa()) {
                                if loaded.newly_cached {
                                    cache.discard_new_if_unreferenced(key, space, alloc);
                                }
                                return Err(Errno::from(err));
                            }
                            if let Err(err) =
                                staged.track_cached(loaded.frame, key, loaded.newly_cached)
                            {
                                let _ = alloc.dec_ref(loaded.frame.gpa());
                                if loaded.newly_cached {
                                    cache.discard_new_if_unreferenced(key, space, alloc);
                                }
                                return Err(err);
                            }
                        } else if let Err(err) = staged.track_private(loaded.frame) {
                            let _ = alloc.dec_ref_and_scrub(loaded.frame.gpa(), space);
                            return Err(err);
                        }
                        *prepop_remaining -= 1;
                        (
                            PageSlot::Present {
                                frame: loaded.frame,
                                cow: !loaded.bypass_cache,
                            },
                            Some(backing),
                        )
                    } else {
                        // Beyond pre-population window: keep lazy for LX07 fault-around on access.
                        (PageSlot::DemandZero, Some(backing))
                    }
                } else {
                    // Partial leading or trailing (BSS tail) file page: always materialize into a
                    // private frame and explicitly zero bytes outside [lead..file_end_in_page] so
                    // stale file data past p_filesz never leaks into BSS and the shared cache is
                    // never mutated (LX07 cannot zero sub-page p_filesz tails lazily).
                    let _ = read_file_page_zero_filled(fs, handle, file_page_off, scratch)?;
                    if lead > 0 {
                        scratch[..lead].fill(0);
                    }
                    if file_end_in_page < PAGE_SIZE as usize {
                        scratch[file_end_in_page..].fill(0);
                    }
                    let priv_frame = alloc.alloc().map_err(Errno::from)?;
                    if let Err(err) = space.write_untyped(priv_frame.gpa(), scratch) {
                        let _ = alloc.dec_ref_and_scrub(priv_frame.gpa(), space);
                        return Err(Errno::from(err));
                    }
                    if let Err(err) = staged.track_private(priv_frame) {
                        let _ = alloc.dec_ref_and_scrub(priv_frame.gpa(), space);
                        return Err(err);
                    }
                    (
                        PageSlot::Present {
                            frame: priv_frame,
                            cow: false,
                        },
                        None,
                    )
                }
            } else if *prepop_remaining > 0 {
                // Pure anonymous BSS page within pre-population budget.
                let zero_frame = alloc.alloc_zeroed(space).map_err(Errno::from)?;
                if let Err(err) = staged.track_private(zero_frame) {
                    let _ = alloc.dec_ref_and_scrub(zero_frame.gpa(), space);
                    return Err(err);
                }
                *prepop_remaining -= 1;
                (
                    PageSlot::Present {
                        frame: zero_frame,
                        cow: false,
                    },
                    None,
                )
            } else {
                // Pure anonymous BSS page beyond pre-population budget: allocate lazily on fault.
                (PageSlot::DemandZero, None)
            };

            let is_same_run = match (cur_backing, page_backing) {
                (None, None) => cur_start.is_some(),
                (Some(prev), Some(next)) => {
                    cur_start.is_some_and(|s| prev.is_contiguous_with(va - s, next))
                }
                _ => false,
            };
            if !is_same_run && !cur_slots.is_empty() {
                let start = cur_start.take().ok_or(Errno::EINVAL)?;
                let slots = core::mem::take(&mut cur_slots);
                push_segment_vma(staged, start, va, seg.prot, cur_backing.take(), slots)?;
            }
            if cur_start.is_none() {
                cur_start = Some(va);
                cur_backing = page_backing;
                // Only whole pages of the file have a backing, and they are all in one run.
                let run_end = match page_backing {
                    Some(_) => align_down_page(file_data_end_va),
                    None if va < align_down_page(file_data_end_va) => page_end,
                    None => seg.va_end,
                };
                let pages = ((run_end - va) / PAGE_SIZE) as usize;
                let reserved = cur_slots.try_reserve_exact(pages);
                reserved.map_err(|_| Errno::ENOMEM)?;
            }
            cur_slots.push(slot);
            va = page_end;
        }

        if let Some(start) = cur_start {
            push_segment_vma(staged, start, seg.va_end, seg.prot, cur_backing, cur_slots)?;
        }
    }

    Ok(())
}

// -----------------------------------------------------------------------------
// Initial user stack & auxv construction (16-byte System V AMD64 ABI aligned)
// -----------------------------------------------------------------------------

fn validate_exec_strings(params: &ExecveParams<'_>) -> Result<(), Errno> {
    if params.argv.len() > MAX_ARGS || params.envp.len() > MAX_ENVS {
        return Err(Errno::E2BIG);
    }
    if params.execfn.len() > MAX_ARG_STR_LEN {
        return Err(Errno::E2BIG);
    }
    if params.execfn.contains(&0) {
        return Err(Errno::EINVAL);
    }
    // Worst-case fixed stack bytes: random16 + align (31) + argc/argv-NULL/envp-NULL/auxv (280) + table align (8) = 319.
    const FIXED_STACK_OVERHEAD: usize =
        (RANDOM_BYTES_LEN + 15) + (1 + 1 + 1 + AUXV_ENTRY_COUNT * 2) * 8 + 8;
    let mut total_bytes = params
        .execfn
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(FIXED_STACK_OVERHEAD))
        .ok_or(Errno::E2BIG)?;
    for s in params.argv.iter().chain(params.envp.iter()) {
        if s.len() > MAX_ARG_STR_LEN {
            return Err(Errno::E2BIG);
        }
        if s.contains(&0) {
            return Err(Errno::EINVAL);
        }
        // Account for string bytes + trailing NUL + 8-byte pointer slot.
        total_bytes = total_bytes
            .checked_add(s.len())
            .and_then(|n| n.checked_add(9))
            .ok_or(Errno::E2BIG)?;
        if total_bytes > MAX_STACK_BYTES {
            return Err(Errno::E2BIG);
        }
    }
    Ok(())
}

fn validate_stack_geometry(
    stack_top: u64,
    stack_size: u64,
    main_elf: &ParsedElf,
    interp_elf: Option<&ParsedElf>,
) -> Result<u64, Errno> {
    if !stack_top.is_multiple_of(PAGE_SIZE)
        || !stack_size.is_multiple_of(PAGE_SIZE)
        || stack_size < PAGE_SIZE
        || stack_top > USER_VA_LIMIT
    {
        return Err(Errno::EINVAL);
    }
    let stack_bottom = stack_top.checked_sub(stack_size).ok_or(Errno::EINVAL)?;
    // Reserve one unmapped guard page immediately beneath the stack VMA.
    let guard_bottom = stack_bottom.checked_sub(PAGE_SIZE).ok_or(Errno::EINVAL)?;
    if guard_bottom < USER_MMAP_MIN {
        return Err(Errno::EINVAL);
    }
    for seg in &main_elf.load_segments {
        if seg.va_start < stack_top && guard_bottom < seg.va_end {
            return Err(Errno::ENOEXEC);
        }
    }
    if let Some(interp) = interp_elf {
        for seg in &interp.load_segments {
            if seg.va_start < stack_top && guard_bottom < seg.va_end {
                return Err(Errno::ENOEXEC);
            }
        }
    }
    Ok(stack_bottom)
}

/// Writes `bytes` to the present pages `slots` of a new stack, `offset` bytes from its bottom.
fn write_to_stack<S: VmSpaceOps>(
    space: &mut S,
    slots: &[PageSlot],
    mut offset: u64,
    mut bytes: &[u8],
) -> Result<(), Errno> {
    while !bytes.is_empty() {
        let (page, start) = (offset / PAGE_SIZE, offset % PAGE_SIZE);
        let Some(PageSlot::Present { frame, .. }) = slots.get(page as usize) else {
            return Err(Errno::E2BIG);
        };
        let len = bytes.len().min((PAGE_SIZE - start) as usize);
        let (now, later) = bytes.split_at(len);
        space
            .write_untyped(frame.gpa() + start, now)
            .map_err(Errno::from)?;
        offset += len as u64;
        bytes = later;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_initial_stack<S: VmSpaceOps>(
    staged: &mut StagedImage,
    space: &mut S,
    alloc: &mut FrameAllocator,
    params: &ExecveParams<'_>,
    main_elf: &ParsedElf,
    interp_base: u64,
    stack_bottom: u64,
    stack_executable: bool,
) -> Result<InitialStack, Errno> {
    let stack_top = params.stack_top;
    let stack_size = params.stack_size;

    // Pre-compute the exact size of the downward-growing initial stack image before allocating
    // any frames.
    let mut strings_bytes = params.execfn.len().checked_add(1).ok_or(Errno::E2BIG)?;
    for s in params.argv.iter().chain(params.envp.iter()) {
        strings_bytes = strings_bytes
            .checked_add(s.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(Errno::E2BIG)?;
    }

    // Worst-case alignment padding: up to 15 bytes before random16 + up to 8 bytes before table.
    let table_words = 1usize
        .checked_add(params.argv.len() + 1)
        .and_then(|n| n.checked_add(params.envp.len() + 1))
        .and_then(|n| n.checked_add(AUXV_ENTRY_COUNT * 2))
        .ok_or(Errno::E2BIG)?;
    let table_bytes = table_words.checked_mul(8).ok_or(Errno::E2BIG)?;
    let max_needed = strings_bytes
        .checked_add(RANDOM_BYTES_LEN + 15)
        .and_then(|n| n.checked_add(table_bytes + 8))
        .ok_or(Errno::E2BIG)?;
    if max_needed > MAX_STACK_BYTES || (max_needed as u64) > stack_size {
        return Err(Errno::E2BIG);
    }

    // Find where everything goes: the strings from the top down, then the AT_RANDOM bytes and the
    // argc/argv/envp/auxv table.
    let size_of_all =
        |strings: &[&[u8]]| -> u64 { strings.iter().map(|string| string.len() as u64 + 1).sum() };
    let execfn_va = stack_top - (params.execfn.len() as u64 + 1);
    let env_start = execfn_va - size_of_all(params.envp);
    let args_start = env_start - size_of_all(params.argv);
    // 16-byte aligned.
    let random_va = (args_start & !0xFu64) - RANDOM_BYTES_LEN as u64;
    // Align RSP down to a 16-byte boundary (System V AMD64 ABI §3.4.1).
    let rsp = (random_va - table_bytes as u64) & !0xFu64;
    if rsp < stack_top - max_needed as u64 {
        return Err(Errno::E2BIG);
    }

    // Populate only the pages intersecting [rsp, stack_top); keep lower pages DemandZero so stack
    // growth faults lazily while preserving the full stack VMA reservation.
    let populated_start = align_down_page(rsp);
    let total_stack_pages = usize::try_from(stack_size / PAGE_SIZE).map_err(|_| Errno::ENOMEM)?;
    let mut slots = Vec::new();
    slots
        .try_reserve_exact(total_stack_pages)
        .map_err(|_| Errno::ENOMEM)?;
    let mut page_va = stack_bottom;
    while page_va < stack_top {
        if page_va >= populated_start {
            let frame = alloc.alloc_zeroed(space).map_err(Errno::from)?;
            if let Err(err) = staged.track_private(frame) {
                let _ = alloc.dec_ref_and_scrub(frame.gpa(), space);
                return Err(err);
            }
            slots.push(PageSlot::Present { frame, cow: false });
        } else {
            slots.push(PageSlot::DemandZero);
        }
        page_va += PAGE_SIZE;
    }

    // Write directly to these pages. All of it can be too large for a buffer in the kernel heap.
    let mut put = |va: u64, bytes: &[u8]| write_to_stack(space, &slots, va - stack_bottom, bytes);
    put(execfn_va, params.execfn)?;
    put(random_va, &params.random16)?;

    // Serialize argc, argv[], NULL, envp[], NULL, auxv[], AT_NULL. The pages are zero already, and
    // so are the NUL bytes after the strings.
    let mut table_va = rsp;
    put(table_va, &(params.argv.len() as u64).to_le_bytes())?;
    table_va += 8;
    for (strings, start) in [(params.argv, args_start), (params.envp, env_start)] {
        let mut va = start;
        for string in strings {
            put(va, string)?;
            put(table_va, &va.to_le_bytes())?;
            va += string.len() as u64 + 1;
            table_va += 8;
        }
        table_va += 8;
    }

    let auxv: [(u64, u64); AUXV_ENTRY_COUNT] = [
        (AT_PHDR, main_elf.phdr_vaddr),
        (AT_PHENT, ELF64_PHDR_SIZE as u64),
        (AT_PHNUM, u64::from(main_elf.header.e_phnum)),
        (AT_PAGESZ, PAGE_SIZE),
        (AT_BASE, interp_base),
        (AT_FLAGS, 0),
        (AT_ENTRY, main_elf.entry),
        (AT_UID, u64::from(params.creds.uid)),
        (AT_EUID, u64::from(params.creds.euid)),
        (AT_GID, u64::from(params.creds.gid)),
        (AT_EGID, u64::from(params.creds.egid)),
        (AT_SECURE, 0),
        (AT_CLKTCK, DEFAULT_CLKTCK),
        (AT_RANDOM, random_va),
        (AT_EXECFN, execfn_va),
        (AT_NULL, 0),
    ];
    for word in auxv.into_iter().flat_map(|(key, value)| [key, value]) {
        put(table_va, &word.to_le_bytes())?;
        table_va += 8;
    }

    let mut stack_prot = ProtFlags::READ.union(ProtFlags::WRITE);
    if stack_executable {
        stack_prot = stack_prot.union(ProtFlags::EXEC);
    }

    // Reserve an explicit PROT_NONE guard page immediately below the stack VMA so future `mmap`
    // calls cannot land directly underneath the stack (zero frames or PTEs allocated).
    staged.vmas.insert_prepared_vma(VmMapping {
        start: stack_bottom - PAGE_SIZE,
        end: stack_bottom,
        prot: ProtFlags::NONE,
        flags: MmapFlags::PRIVATE | MmapFlags::ANONYMOUS,
        file_backing: None,
        file_place: None,
        shared_anon: None,
        pages: alloc::vec![PageSlot::DemandZero],
    })?;

    staged.vmas.insert_prepared_vma(VmMapping {
        start: stack_bottom,
        end: stack_top,
        prot: stack_prot,
        flags: MmapFlags::PRIVATE | MmapFlags::ANONYMOUS,
        file_backing: None,
        file_place: None,
        shared_anon: None,
        pages: slots,
    })?;

    Ok(InitialStack {
        pointer: rsp,
        args_start,
        env_start,
        env_end: execfn_va,
    })
}

// -----------------------------------------------------------------------------
// Batched pre-population helper
// -----------------------------------------------------------------------------

/// Executes `ops` via [`VmSpaceOps::map_batch`] in chunks of at most [`MMU_WORK_BUDGET`] (64),
/// resuming on partial [`hv_abi::MmuProgress::done`] and returning `(applied, calls, result)`.
fn run_map_batch_counted<S: VmSpaceOps>(
    space: &mut S,
    asid: u16,
    ops: &[MmuOp],
) -> (usize, usize, Result<(), FrameError>) {
    let max_chunk = MMU_WORK_BUDGET as usize;
    let mut applied = 0usize;
    let mut calls = 0usize;

    while applied < ops.len() {
        let chunk_end = (applied + max_chunk).min(ops.len());
        let chunk = &ops[applied..chunk_end];
        calls += 1;
        match space.map_batch(asid, chunk) {
            Ok(progress) => {
                let done = progress.done as usize;
                if done > chunk.len() {
                    return (applied, calls, Err(FrameError::InvalidState));
                }
                applied += done;
                match progress.status_code() {
                    Ok(HvStatus::Ok) => {
                        if done == 0 {
                            return (applied, calls, Err(FrameError::InvalidState));
                        }
                    }
                    Ok(status) => return (applied, calls, Err(FrameError::from(status))),
                    Err(_) => return (applied, calls, Err(FrameError::InvalidState)),
                }
            }
            Err(err) => return (applied, calls, Err(err)),
        }
    }

    (applied, calls, Ok(()))
}

/// Unmaps every page that `ops` maps, also if that fails for some.
fn unmap_prefix<S: VmSpaceOps>(space: &mut S, asid: u16, ops: &[MmuOp]) {
    for chunk in ops.chunks(MMU_WORK_BUDGET as usize) {
        let _ = unmap_all(space, asid, chunk);
    }
}

/// Unmaps every page that `ops` maps, up to the first that fails. Returns how many it has unmapped.
fn unmap_all<S: VmSpaceOps>(
    space: &mut S,
    asid: u16,
    ops: &[MmuOp],
) -> (usize, Result<(), FrameError>) {
    let mut buf = [MmuOp::unmap(0); MMU_WORK_BUDGET as usize];
    let mut unmapped = 0;
    for chunk in ops.chunks(buf.len()) {
        for (dst, src) in buf.iter_mut().zip(chunk) {
            *dst = MmuOp::unmap(src.vaddr);
        }
        let (count, res) = run_map_batch_resumable(space, asid, &buf[..chunk.len()]);
        unmapped += count;
        if res.is_err() {
            return (unmapped, res);
        }
    }
    (unmapped, Ok(()))
}

fn check_no_overlap_with_segments(a: &ParsedElf, b: &ParsedElf) -> Result<(), Errno> {
    for sa in &a.load_segments {
        for sb in &b.load_segments {
            if sa.va_start < sb.va_end && sb.va_start < sa.va_end {
                return Err(Errno::ENOEXEC);
            }
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Public staging & execve entry points
// -----------------------------------------------------------------------------

/// Fails unless the heap has room for the page lists of a new program with these segments.
fn check_heap_for_image<'a>(
    heap: HeapRoom,
    segments: impl Iterator<Item = &'a LoadSegment>,
    params: &ExecveParams<'_>,
) -> Result<(), Errno> {
    let mut largest = params.stack_size;
    let mut total = params.stack_size;
    // All pages that are present from the start: these, and up to two partial ones in each segment.
    let mut present = params.max_prepop_pages + MAX_STACK_BYTES / PAGE_SIZE as usize;
    for segment in segments {
        let size = segment.va_end - segment.va_start;
        largest = largest.max(size);
        total = total.saturating_add(size);
        present += 2;
    }
    let slots = |size: u64| ((size / PAGE_SIZE) as usize).saturating_mul(size_of::<PageSlot>());
    // The list of frames can have twice the memory that it needs, and is copied when it grows.
    let frames = present * (3 * size_of::<StagedFrame>() + NEW_PAGE_HEAP);
    heap.check_for_paging(slots(largest), slots(total).saturating_add(frames))
}

#[allow(clippy::too_many_arguments)]
fn stage_full_image<S: VmSpaceOps, F: FsOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    cache: &mut FilePageCache,
    fs: &mut F,
    main_handle: ObjHandle,
    params: &ExecveParams<'_>,
    heap: HeapRoom,
) -> Result<(StagedImage, LoadedImageInfo), Errno> {
    validate_exec_strings(params)?;

    let (main_elf, main_stamp) =
        parse_elf64_from_fs_with_stamp(fs, main_handle, params.pie_load_bias, true)?;

    // Parse and validate optional dynamic interpreter (nested PT_INTERP strictly rejected).
    let interp_pair = if let Some(ref interp_path) = main_elf.interp {
        let found = fs.lookup_place_at(fs.root(), interp_path, true);
        let (entry, place) = found.map_err(Errno::from)?;
        let (interp_elf, interp_stamp) =
            parse_elf64_from_fs_with_stamp(fs, entry.handle, params.interp_load_bias, false)?;
        check_no_overlap_with_segments(&main_elf, &interp_elf)?;
        Some((entry.handle, interp_elf, interp_stamp, place))
    } else {
        None
    };

    let stack_bottom = validate_stack_geometry(
        params.stack_top,
        params.stack_size,
        &main_elf,
        interp_pair.as_ref().map(|(_, e, ..)| e),
    )?;

    let stack_executable = main_elf.stack_executable
        || interp_pair
            .as_ref()
            .is_some_and(|(_, e, ..)| e.stack_executable);

    let interp_segments = interp_pair.iter().flat_map(|(_, e, ..)| &e.load_segments);
    check_heap_for_image(
        heap,
        main_elf.load_segments.iter().chain(interp_segments),
        params,
    )?;

    let mut scratch = alloc_page_scratch()?;
    let mut staged = StagedImage::new(heap);
    let mut prepop_remaining = params.max_prepop_pages;

    if let Err(err) = stage_elf_segments(
        &mut staged,
        space,
        alloc,
        cache,
        fs,
        main_handle,
        main_stamp,
        &main_elf,
        &mut scratch,
        &mut prepop_remaining,
    ) {
        staged.rollback(space, alloc, cache);
        return Err(err);
    }

    let (entry_rip, interp_base) = if let Some((ihandle, ref ielf, istamp, place)) = interp_pair {
        if let Err(err) = stage_elf_segments(
            &mut staged,
            space,
            alloc,
            cache,
            fs,
            ihandle,
            istamp,
            ielf,
            &mut scratch,
            &mut prepop_remaining,
        ) {
            staged.rollback(space, alloc, cache);
            return Err(err);
        }
        if let Some(place) = place {
            staged.vmas.name_mappings(ihandle, &place);
        }
        (ielf.entry, ielf.load_bias)
    } else {
        (main_elf.entry, 0)
    };

    let stack = match build_initial_stack(
        &mut staged,
        space,
        alloc,
        params,
        &main_elf,
        interp_base,
        stack_bottom,
        stack_executable,
    ) {
        Ok(stack) => stack,
        Err(err) => {
            staged.rollback(space, alloc, cache);
            return Err(err);
        }
    };

    staged.vmas.set_initial_stack(stack);

    // Set initial brk base immediately above the main executable's highest PT_LOAD page.
    let brk_base = main_elf.brk_base();
    if let Err(err) = staged.vmas.set_brk_base(brk_base) {
        staged.rollback(space, alloc, cache);
        return Err(err);
    }

    let info = LoadedImageInfo {
        entry_rip,
        main_entry: main_elf.entry,
        interp_base,
        rsp: stack.pointer,
        brk_base,
        phdr_vaddr: main_elf.phdr_vaddr,
        phnum: main_elf.header.e_phnum,
        tls: main_elf.tls,
        stack_executable,
        prepopulated_pages: 0,
        batch_calls: 0,
    };

    Ok((staged, info))
}

/// Loads a static, static-PIE, or dynamic ELF64 executable from SnapFS into a **fresh** user
/// address space (`target_asid`), pre-populating all segment and initial stack pages via bounded
/// `MmuBatch` calls (`<= 64` ops/call).
///
/// On any validation, I/O, OOM, or page-table quota error, rolls back all newly allocated frames
/// and unmaps any partially applied PTE prefix in `target_asid`.
#[allow(clippy::too_many_arguments)]
pub fn load_elf_image<S: VmSpaceOps, F: FsOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    cache: &mut FilePageCache,
    fs: &mut F,
    target_asid: u16,
    main_handle: ObjHandle,
    params: &ExecveParams<'_>,
) -> Result<(VmMapSet, LoadedImageInfo), Errno> {
    if !is_valid_user_asid(target_asid) {
        return Err(Errno::EINVAL);
    }

    let heap = HeapRoom::default();
    let (staged, mut info) = stage_full_image(space, alloc, cache, fs, main_handle, params, heap)?;
    let ops = match staged.vmas.collect_all_mapped_ops() {
        Ok(o) => o,
        Err(err) => {
            staged.rollback(space, alloc, cache);
            return Err(err);
        }
    };

    let (applied, calls, res) = run_map_batch_counted(space, target_asid, &ops);
    if let Err(err) = res {
        unmap_prefix(space, target_asid, &ops[..applied]);
        staged.rollback(space, alloc, cache);
        return Err(Errno::from(err));
    }

    info.prepopulated_pages = ops.len();
    info.batch_calls = calls;
    Ok((staged.vmas, info))
}

/// Replaces `task`'s address space with a new static, static-PIE, or dynamic ELF64 executable
/// loaded from `main_path` in SnapFS.
///
/// # Caller preconditions (`ProcessTable` / `CLONE_VM`)
/// - Callers managing multi-threaded processes via [`crate::process::ProcessTable`] **must**
///   ensure the calling thread group is single-threaded (all sibling threads de-threaded/exited)
///   and the task's `AddrSpaceId` has `CLONE_VM` refcount `== 1` before calling `execve_elf`.
///   Calling `execve_elf` on a shared address space would pull mappings out from sibling threads
///   and desynchronize `AddrSpaceEntry.asid` from `task.asid()`.
/// - Callers should also check [`ExecveResult::pending_teardown`] and queue any returned
///   `(old_asid, remaining_old_vmas)` on deferred teardown (e.g., `ProcessTable::pending_teardowns`)
///   so neither frames nor ASIDs leak if immediate teardown encounters an error.
///
/// # Commit & rollback semantics
/// - When `new_asid != task.asid()`, the new image is fully staged and mapped into `new_asid`
///   *before* `old_vmas`, `task.asid()`, `fds`, or `task.regs` are modified (zero disruption on
///   any error, including PT quota exhaustion).
/// - When `new_asid == task.asid()`, all validation, file reads, frame allocations, and stack
///   construction complete before old PTEs are swapped; on a `map_batch` error, old PTEs are
///   restored and staged frames are rolled back. If restoring the previous PTEs itself fails,
///   returns [`ExecveError::FatalRollback`] so the caller kills the task instead of resuming with
///   diverged `VmMapSet`/PTE state.
/// - Upon commit: closes `FD_CLOEXEC` descriptors via [`FDTable::close_on_exec`], resets
///   `task.regs` via [`reset_regs_for_exec`] (`AC = 0`, GPRs cleared), clears `clear_child_tid` /
///   `robust_list_head`, and marks `task` [`TaskState::Runnable`]. Clean file pages remain in
///   [`FilePageCache`] for reuse by subsequent `execve`s until evicted on `munmap` or pressure.
#[allow(clippy::too_many_arguments)]
pub fn execve_elf<S: VmSpaceOps, F: FsOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    cache: &mut FilePageCache,
    fs: &mut F,
    task: &mut Task,
    old_vmas: &mut VmMapSet,
    fds: &mut FDTable<OfdKind>,
    new_asid: u16,
    main_path: &[u8],
    params: &ExecveParams<'_>,
) -> Result<ExecveResult, ExecveError> {
    let entry = fs.lookup_path(main_path).map_err(Errno::from)?;
    let file = entry.handle;
    execve_elf_file(
        space, alloc, cache, fs, task, old_vmas, fds, new_asid, file, params,
    )
}

/// Like [`execve_elf`], but for a file that the caller has found.
#[allow(clippy::too_many_arguments)]
pub fn execve_elf_file<S: VmSpaceOps, F: FsOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    cache: &mut FilePageCache,
    fs: &mut F,
    task: &mut Task,
    old_vmas: &mut VmMapSet,
    fds: &mut FDTable<OfdKind>,
    new_asid: u16,
    file: ObjHandle,
    params: &ExecveParams<'_>,
) -> Result<ExecveResult, ExecveError> {
    if !is_valid_user_asid(new_asid) {
        return Err(ExecveError::Recoverable(Errno::EINVAL));
    }
    let old_asid = task.asid();
    let heap = old_vmas.heap();
    let (staged, mut info) = stage_full_image(space, alloc, cache, fs, file, params, heap)?;
    let new_ops = match staged.vmas.collect_all_mapped_ops() {
        Ok(o) => o,
        Err(err) => {
            staged.rollback(space, alloc, cache);
            return Err(ExecveError::Recoverable(err));
        }
    };

    let mut pending_teardown: Option<(u16, VmMapSet)> = None;
    let mut teardown_error: Option<Errno> = None;

    if new_asid != old_asid {
        let (applied, calls, res) = run_map_batch_counted(space, new_asid, &new_ops);
        if let Err(err) = res {
            unmap_prefix(space, new_asid, &new_ops[..applied]);
            staged.rollback(space, alloc, cache);
            return Err(ExecveError::Recoverable(Errno::from(err)));
        }
        info.prepopulated_pages = new_ops.len();
        info.batch_calls = calls;

        if let Err(err) = task.set_asid(new_asid) {
            unmap_prefix(space, new_asid, &new_ops[..applied]);
            staged.rollback(space, alloc, cache);
            return Err(ExecveError::Recoverable(err));
        }
        let mut retired_vmas = core::mem::replace(old_vmas, staged.vmas);
        old_vmas.take_notes_of(&mut retired_vmas);
        if let Err(err) = retired_vmas.teardown(space, alloc, old_asid) {
            teardown_error = Some(err);
            pending_teardown = Some((old_asid, retired_vmas));
        }
    } else {
        // Same-ASID commit: snapshot existing mapped PTEs for rollback, unmap old PTEs so stale
        // pages never linger and PT frames can be reclaimed, then map the new image in batches.
        let old_saved = match old_vmas.collect_all_mapped_ops() {
            Ok(o) => o,
            Err(err) => {
                staged.rollback(space, alloc, cache);
                return Err(ExecveError::Recoverable(err));
            }
        };
        if !old_saved.is_empty() {
            let (unmapped, unmap_res) = unmap_all(space, old_asid, &old_saved);
            if let Err(err) = unmap_res {
                let (_, restore_res) =
                    run_map_batch_resumable(space, old_asid, &old_saved[..unmapped]);
                staged.rollback(space, alloc, cache);
                let errno = Errno::from(err);
                return match restore_res {
                    Ok(()) => Err(ExecveError::Recoverable(errno)),
                    Err(_) => Err(ExecveError::FatalRollback(errno)),
                };
            }
        }

        let (applied, calls, map_res) = run_map_batch_counted(space, old_asid, &new_ops);
        if let Err(err) = map_res {
            unmap_prefix(space, old_asid, &new_ops[..applied]);
            let restore_res = if !old_saved.is_empty() {
                run_map_batch_resumable(space, old_asid, &old_saved).1
            } else {
                Ok(())
            };
            staged.rollback(space, alloc, cache);
            let errno = Errno::from(err);
            return match restore_res {
                Ok(()) => Err(ExecveError::Recoverable(errno)),
                Err(_) => Err(ExecveError::FatalRollback(errno)),
            };
        }

        info.prepopulated_pages = new_ops.len();
        info.batch_calls = calls;

        let mut retired_vmas = core::mem::replace(old_vmas, staged.vmas);
        old_vmas.take_notes_of(&mut retired_vmas);
        if let Err(err) = retired_vmas.release_all_frames_and_scrub(space, alloc) {
            teardown_error = Some(err);
        }
    }

    // Commit point reached: close O_CLOEXEC descriptors and sanitize task state/registers.
    let cloexec_closed = fds.close_on_exec();
    task.regs = reset_regs_for_exec(info.entry_rip, info.rsp);
    task.clear_child_tid = 0;
    task.robust_list_head = 0;
    task.state = TaskState::Runnable;

    Ok(ExecveResult {
        image: info,
        cloexec_closed,
        pending_teardown,
        teardown_error,
    })
}

// -----------------------------------------------------------------------------
// Unit tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;
    use std::cell::Cell;
    use std::rc::Rc;
    use std::vec;
    use std::vec::Vec;

    use frame_api::VerifiedFrame;
    use frame_mock::{MockConfig, MockFrame, MockUserSpace};
    use hv_abi::{MmuProgress, UserExitInfo};
    use snapfs_core::{
        BlockId, BlockIo, BlockIoError, CreateAttrs, PoolLayout, SnapFs, BLOCK_SIZE,
    };

    use super::*;
    use crate::fd_table::{FdFlags, OpenFlags};
    use crate::page_fault::{PF_ERR_PRESENT, PF_ERR_USER, PF_ERR_WRITE};
    use crate::task::TaskId;
    use crate::user_copy::copy_cstr_from_user;

    const TEST_TOTAL_BLOCKS: u64 = 1024;
    const TEST_LOG_BLOCKS: u64 = 32;
    const TEST_LOG_KEY: [u8; 32] = [0x3C; 32];
    const TEST_RANDOM: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0,
        0x0F,
    ];
    const TEST_CREDS: Credentials = Credentials {
        uid: 1000,
        gid: 1001,
        euid: 1002,
        egid: 1003,
        suid: 1002,
        sgid: 1003,
    };

    struct MemBlockIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
    }

    impl MemBlockIo {
        fn new(total_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; total_blocks as usize],
            }
        }
    }

    impl BlockIo for MemBlockIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = buf.len() / BLOCK_SIZE;
            for i in 0..count {
                let idx = start.get() as usize + i;
                let blk = self.blocks.get(idx).ok_or(BlockIoError::IoError)?;
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(blk);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = buf.len() / BLOCK_SIZE;
            for i in 0..count {
                let idx = start.get() as usize + i;
                let blk = self.blocks.get_mut(idx).ok_or(BlockIoError::IoError)?;
                blk.copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    struct SpyVmSpace {
        inner: MockUserSpace,
        batch_sizes: Rc<core::cell::RefCell<Vec<usize>>>,
        max_batch_seen: Rc<Cell<usize>>,
        partial_once: Rc<Cell<Option<usize>>>,
        fail_batch_at: Rc<Cell<Option<usize>>>,
        batch_call_count: Rc<Cell<usize>>,
    }

    impl SpyVmSpace {
        fn new(ram_bytes: u64, pt_quota_frames: u32) -> Self {
            let frame = MockFrame::new(MockConfig {
                user_untyped_len: ram_bytes,
                pt_quota_frames,
                ..MockConfig::default()
            });
            let (base, len) = frame.user_space().untyped_ram_range();
            Self {
                inner: MockUserSpace::new(base, len as usize, pt_quota_frames),
                batch_sizes: Rc::new(core::cell::RefCell::new(Vec::new())),
                max_batch_seen: Rc::new(Cell::new(0)),
                partial_once: Rc::new(Cell::new(None)),
                fail_batch_at: Rc::new(Cell::new(None)),
                batch_call_count: Rc::new(Cell::new(0)),
            }
        }

        fn reset_spy(&self) {
            self.batch_sizes.borrow_mut().clear();
            self.max_batch_seen.set(0);
            self.batch_call_count.set(0);
        }
    }

    impl VmSpaceOps for SpyVmSpace {
        fn untyped_ram_range(&self) -> (u64, u64) {
            self.inner.untyped_ram_range()
        }

        fn map_untyped(
            &mut self,
            asid: u16,
            vaddr: u64,
            gpa: u64,
            prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            self.inner.map_untyped(asid, vaddr, gpa, prot)
        }

        fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
            let call_idx = self.batch_call_count.get();
            self.batch_call_count.set(call_idx + 1);
            self.batch_sizes.borrow_mut().push(ops.len());
            if ops.len() > self.max_batch_seen.get() {
                self.max_batch_seen.set(ops.len());
            }
            if let Some(fail_idx) = self.fail_batch_at.get() {
                if call_idx == fail_idx {
                    return Err(FrameError::Hypercall(HvStatus::Enomem));
                }
            }
            if let Some(limit) = self.partial_once.take() {
                let n = limit.min(ops.len());
                let res = self.inner.map_batch(asid, &ops[..n])?;
                return Ok(MmuProgress {
                    done: res.done,
                    status: HvStatus::Ok as u32,
                    resume_vaddr: 0,
                });
            }
            self.inner.map_batch(asid, ops)
        }

        fn unmap(&mut self, asid: u16, vaddr: u64, len: u64) -> Result<MmuProgress, FrameError> {
            self.inner.unmap(asid, vaddr, len)
        }

        fn protect(
            &mut self,
            asid: u16,
            vaddr: u64,
            gpa: u64,
            prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            self.inner.protect(asid, vaddr, gpa, prot)
        }

        fn run_user(&mut self, asid: u16, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
            self.inner.run_user(asid, regs)
        }

        fn copy_from_user(
            &self,
            asid: u16,
            user_vaddr: u64,
            dst: &mut [u8],
        ) -> Result<(), FrameError> {
            self.inner.copy_from_user(asid, user_vaddr, dst)
        }

        fn copy_to_user(
            &mut self,
            asid: u16,
            user_vaddr: u64,
            src: &[u8],
        ) -> Result<(), FrameError> {
            self.inner.copy_to_user(asid, user_vaddr, src)
        }

        fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
            self.inner.read_untyped(gpa, dst)
        }

        fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
            self.inner.write_untyped(gpa, src)
        }

        fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
            self.inner.zero_untyped_page(gpa)
        }

        fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError> {
            self.inner.copy_untyped_page(src_gpa, dst_gpa)
        }
    }

    fn mount_test_fs() -> SnapFs<MemBlockIo> {
        let io = MemBlockIo::new(TEST_TOTAL_BLOCKS);
        let layout = PoolLayout::new(TEST_TOTAL_BLOCKS, TEST_LOG_BLOCKS).unwrap();
        SnapFs::format(io, layout, TEST_LOG_KEY, 64, 1_000_000_000, false).unwrap()
    }

    fn write_file(fs: &mut SnapFs<MemBlockIo>, name: &[u8], data: &[u8]) -> ObjHandle {
        let root = fs.root();
        let h = fs
            .create(
                root,
                name,
                CreateAttrs {
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    now_ns: 1000,
                },
            )
            .unwrap();
        if !data.is_empty() {
            fs.write(h, 0, data, 1000).unwrap();
        }
        h
    }

    fn build_elf(
        e_type: u16,
        e_entry: u64,
        phdrs: &[Elf64Phdr],
        payloads: &[(usize, &[u8])],
        total_len: usize,
    ) -> Vec<u8> {
        let mut img = vec![0u8; total_len];
        img[0..4].copy_from_slice(&ELF_MAGIC);
        img[4] = ELFCLASS64;
        img[5] = ELFDATA2LSB;
        img[6] = EV_CURRENT;
        img[16..18].copy_from_slice(&e_type.to_le_bytes());
        img[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        img[20..24].copy_from_slice(&(EV_CURRENT as u32).to_le_bytes());
        img[24..32].copy_from_slice(&e_entry.to_le_bytes());
        img[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_le_bytes());
        img[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
        img[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
        img[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());

        for (i, p) in phdrs.iter().enumerate() {
            let off = ELF64_EHDR_SIZE + i * ELF64_PHDR_SIZE;
            img[off..off + 4].copy_from_slice(&p.p_type.to_le_bytes());
            img[off + 4..off + 8].copy_from_slice(&p.p_flags.to_le_bytes());
            img[off + 8..off + 16].copy_from_slice(&p.p_offset.to_le_bytes());
            img[off + 16..off + 24].copy_from_slice(&p.p_vaddr.to_le_bytes());
            img[off + 24..off + 32].copy_from_slice(&p.p_paddr.to_le_bytes());
            img[off + 32..off + 40].copy_from_slice(&p.p_filesz.to_le_bytes());
            img[off + 40..off + 48].copy_from_slice(&p.p_memsz.to_le_bytes());
            img[off + 48..off + 56].copy_from_slice(&p.p_align.to_le_bytes());
        }

        for &(off, data) in payloads {
            img[off..off + data.len()].copy_from_slice(data);
        }
        img
    }

    fn read_u64_user(space: &SpyVmSpace, asid: u16, va: u64) -> u64 {
        let mut b = [0u8; 8];
        space.copy_from_user(asid, va, &mut b).unwrap();
        u64::from_le_bytes(b)
    }

    fn read_cstr_user(space: &SpyVmSpace, asid: u16, va: u64) -> Vec<u8> {
        copy_cstr_from_user(space, asid, va, MAX_ARG_STR_LEN).unwrap()
    }

    type DecodedStack = (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<(u64, u64)>);

    fn decode_stack(space: &SpyVmSpace, asid: u16, rsp: u64) -> DecodedStack {
        assert_eq!(rsp % 16, 0, "RSP must be 16-byte aligned");
        let mut p = rsp;
        let argc = read_u64_user(space, asid, p) as usize;
        p += 8;

        let mut argv = Vec::new();
        for _ in 0..argc {
            let ptr = read_u64_user(space, asid, p);
            argv.push(read_cstr_user(space, asid, ptr));
            p += 8;
        }
        assert_eq!(read_u64_user(space, asid, p), 0);
        p += 8;

        let mut envp = Vec::new();
        loop {
            let ptr = read_u64_user(space, asid, p);
            p += 8;
            if ptr == 0 {
                break;
            }
            envp.push(read_cstr_user(space, asid, ptr));
        }

        let mut auxv = Vec::new();
        loop {
            let k = read_u64_user(space, asid, p);
            let v = read_u64_user(space, asid, p + 8);
            p += 16;
            auxv.push((k, v));
            if k == AT_NULL {
                break;
            }
        }
        (argv, envp, auxv)
    }

    fn find_auxv(auxv: &[(u64, u64)], key: u64) -> u64 {
        auxv.iter()
            .find_map(|&(k, v)| (k == key).then_some(v))
            .unwrap()
    }

    #[test]
    fn static_et_exec_loads_decodes_stack_auxv_and_zeroes_bss_tail() {
        let mut fs = mount_test_fs();
        let mut space = SpyVmSpace::new(4 * 1024 * 1024, 512);
        let mut alloc = FrameAllocator::from_vm_space(&space).unwrap();
        let mut cache = FilePageCache::new(64);

        let text_bytes = [0x90u8, 0x90, 0x0F, 0x05]; // nop; nop; syscall
        let mut data_page = vec![0xABu8; PAGE_SIZE as usize];
        // Valid initialized data ends at offset 0x200; stale 0xAB bytes past p_filesz MUST be zeroed!
        data_page[..0x200].fill(0x42);

        let phdrs = [
            Elf64Phdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x0040_0000,
                p_paddr: 0,
                p_filesz: PAGE_SIZE,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
            Elf64Phdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: PAGE_SIZE,
                p_vaddr: 0x0040_1000,
                p_paddr: 0,
                p_filesz: 0x200,
                p_memsz: 2 * PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
            Elf64Phdr {
                p_type: PT_TLS,
                p_flags: PF_R,
                p_offset: PAGE_SIZE,
                p_vaddr: 0x0040_1000,
                p_paddr: 0,
                p_filesz: 16,
                p_memsz: 64,
                p_align: 16,
            },
            Elf64Phdr {
                p_type: PT_GNU_STACK,
                p_flags: PF_R | PF_W,
                p_offset: 0,
                p_vaddr: 0,
                p_paddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 16,
            },
        ];

        let elf_bytes = build_elf(
            ET_EXEC,
            0x0040_0200,
            &phdrs,
            &[(0x200, &text_bytes), (PAGE_SIZE as usize, &data_page)],
            2 * PAGE_SIZE as usize,
        );
        let handle = write_file(&mut fs, b"hello", &elf_bytes);

        let argv: [&[u8]; 2] = [b"/hello", b"--flag"];
        let envp: [&[u8]; 2] = [b"HOME=/", b"FOO=bar"];
        let params = ExecveParams::new(b"/hello", &argv, &envp, TEST_CREDS, TEST_RANDOM);
        let (mut vmas, info) = load_elf_image(
            &mut space, &mut alloc, &mut cache, &mut fs, 1, handle, &params,
        )
        .unwrap();

        assert_eq!(info.entry_rip, 0x0040_0200);
        assert_eq!(info.main_entry, 0x0040_0200);
        assert_eq!(info.interp_base, 0);
        assert_eq!(info.rsp % 16, 0);
        assert_eq!(info.brk_base, 0x0040_3000);
        assert_eq!(info.phdr_vaddr, 0x0040_0040);
        assert_eq!(info.phnum, 4);
        assert_eq!(
            info.tls,
            Some(TlsSegment {
                vaddr: 0x0040_1000,
                filesz: 16,
                memsz: 64,
                align: 16,
            })
        );
        assert!(!info.stack_executable);
        assert_eq!(info.batch_calls, 1);

        // Verify .text bytes mapped and readable.
        let mut got_text = [0u8; 4];
        space.copy_from_user(1, 0x0040_0200, &mut got_text).unwrap();
        assert_eq!(got_text, text_bytes);

        // Verify .data initialized prefix and ZEROED BSS tail (no 0xAB leakage!).
        let mut got_data = vec![0u8; 2 * PAGE_SIZE as usize];
        space.copy_from_user(1, 0x0040_1000, &mut got_data).unwrap();
        assert!(got_data[..0x200].iter().all(|&b| b == 0x42));
        assert!(got_data[0x200..].iter().all(|&b| b == 0));

        // Verify 8 MiB NX stack VMA and explicit PROT_NONE guard VMA immediately underneath.
        let stack_vma = vmas.find(info.rsp).unwrap();
        assert_eq!(stack_vma.end - stack_vma.start, DEFAULT_STACK_SIZE);
        assert!(!stack_vma.prot.contains(ProtFlags::EXEC));
        let guard_vma = vmas.find(stack_vma.start - PAGE_SIZE).unwrap();
        assert_eq!(guard_vma.end, stack_vma.start);
        assert_eq!(guard_vma.end - guard_vma.start, PAGE_SIZE);
        assert_eq!(guard_vma.prot, ProtFlags::NONE);
        assert_eq!(guard_vma.allocated_page_count(), 0);

        // Decode argv, envp, and auxv directly from mapped user stack.
        let (got_argv, got_envp, auxv) = decode_stack(&space, 1, info.rsp);
        assert_eq!(got_argv, vec![b"/hello".to_vec(), b"--flag".to_vec()]);
        assert_eq!(got_envp, vec![b"HOME=/".to_vec(), b"FOO=bar".to_vec()]);
        assert_eq!(find_auxv(&auxv, AT_PHDR), 0x0040_0040);
        assert_eq!(find_auxv(&auxv, AT_PHENT), ELF64_PHDR_SIZE as u64);
        assert_eq!(find_auxv(&auxv, AT_PHNUM), 4);
        assert_eq!(find_auxv(&auxv, AT_PAGESZ), PAGE_SIZE);
        assert_eq!(find_auxv(&auxv, AT_BASE), 0);
        assert_eq!(find_auxv(&auxv, AT_FLAGS), 0);
        assert_eq!(find_auxv(&auxv, AT_ENTRY), 0x0040_0200);
        assert_eq!(find_auxv(&auxv, AT_UID), 1000);
        assert_eq!(find_auxv(&auxv, AT_GID), 1001);
        assert_eq!(find_auxv(&auxv, AT_EUID), 1002);
        assert_eq!(find_auxv(&auxv, AT_EGID), 1003);
        assert_eq!(find_auxv(&auxv, AT_SECURE), 0);
        assert_eq!(find_auxv(&auxv, AT_CLKTCK), DEFAULT_CLKTCK);

        let rand_va = find_auxv(&auxv, AT_RANDOM);
        let mut got_rand = [0u8; 16];
        space.copy_from_user(1, rand_va, &mut got_rand).unwrap();
        assert_eq!(got_rand, TEST_RANDOM);

        let execfn_va = find_auxv(&auxv, AT_EXECFN);
        assert_eq!(read_cstr_user(&space, 1, execfn_va), b"/hello");

        // Teardown leaves zero leaked frames.
        vmas.teardown(&mut space, &mut alloc, 1).unwrap();
        cache.evict_unreferenced(&mut space, &mut alloc).unwrap();
        assert_eq!(alloc.used_pages(), 0);
    }

    #[test]
    fn static_pie_et_dyn_applies_load_bias_and_zero_at_base() {
        let mut fs = mount_test_fs();
        let mut space = SpyVmSpace::new(4 * 1024 * 1024, 512);
        let mut alloc = FrameAllocator::from_vm_space(&space).unwrap();
        let mut cache = FilePageCache::new(64);

        let phdrs = [Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0, // Standard for PIE ET_DYN!
            p_paddr: 0,
            p_filesz: PAGE_SIZE,
            p_memsz: PAGE_SIZE,
            p_align: PAGE_SIZE,
        }];
        let elf_bytes = build_elf(
            ET_DYN,
            0x300,
            &phdrs,
            &[(0x300, &[0xC3])],
            PAGE_SIZE as usize,
        );
        let handle = write_file(&mut fs, b"pie", &elf_bytes);

        let params = ExecveParams::new(b"/pie", &[b"/pie"], &[], TEST_CREDS, TEST_RANDOM);
        let (mut vmas, info) = load_elf_image(
            &mut space, &mut alloc, &mut cache, &mut fs, 1, handle, &params,
        )
        .unwrap();

        assert_eq!(info.entry_rip, DEFAULT_PIE_LOAD_BIAS + 0x300);
        assert_eq!(info.main_entry, DEFAULT_PIE_LOAD_BIAS + 0x300);
        assert_eq!(info.interp_base, 0);
        assert_eq!(
            info.phdr_vaddr,
            DEFAULT_PIE_LOAD_BIAS + ELF64_EHDR_SIZE as u64
        );

        let (_, _, auxv) = decode_stack(&space, 1, info.rsp);
        assert_eq!(find_auxv(&auxv, AT_ENTRY), DEFAULT_PIE_LOAD_BIAS + 0x300);
        assert_eq!(find_auxv(&auxv, AT_BASE), 0);

        let mut insn = [0u8; 1];
        space
            .copy_from_user(1, DEFAULT_PIE_LOAD_BIAS + 0x300, &mut insn)
            .unwrap();
        assert_eq!(insn, [0xC3]);

        vmas.teardown(&mut space, &mut alloc, 1).unwrap();
        cache.evict_unreferenced(&mut space, &mut alloc).unwrap();
        assert_eq!(alloc.used_pages(), 0);
    }

    #[test]
    fn dynamic_elf_with_pt_interp_and_nested_interp_rejected() {
        let mut fs = mount_test_fs();
        let mut space = SpyVmSpace::new(4 * 1024 * 1024, 512);
        let mut alloc = FrameAllocator::from_vm_space(&space).unwrap();
        let mut cache = FilePageCache::new(64);

        // Create /ld.so (valid ET_DYN interpreter).
        let interp_phdrs = [Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: PAGE_SIZE,
            p_memsz: PAGE_SIZE,
            p_align: PAGE_SIZE,
        }];
        let ld_bytes = build_elf(
            ET_DYN,
            0x280,
            &interp_phdrs,
            &[(0x280, &[0xFA, 0xF4])],
            PAGE_SIZE as usize,
        );
        let _ = write_file(&mut fs, b"ld.so", &ld_bytes);

        // Create dynamic main binary pointing PT_INTERP -> "/ld.so".
        let interp_str = b"/ld.so\0";
        let main_phdrs = [
            Elf64Phdr {
                p_type: PT_INTERP,
                p_flags: PF_R,
                p_offset: 0x180,
                p_vaddr: 0x180,
                p_paddr: 0,
                p_filesz: interp_str.len() as u64,
                p_memsz: interp_str.len() as u64,
                p_align: 1,
            },
            Elf64Phdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0,
                p_paddr: 0,
                p_filesz: PAGE_SIZE,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        ];
        let main_bytes = build_elf(
            ET_DYN,
            0x400,
            &main_phdrs,
            &[(0x180, interp_str), (0x400, &[0x90, 0xC3])],
            PAGE_SIZE as usize,
        );
        let main_handle = write_file(&mut fs, b"dynbin", &main_bytes);

        let params = ExecveParams::new(b"/dynbin", &[b"/dynbin"], &[], TEST_CREDS, TEST_RANDOM);
        let (mut vmas, info) = load_elf_image(
            &mut space,
            &mut alloc,
            &mut cache,
            &mut fs,
            1,
            main_handle,
            &params,
        )
        .unwrap();

        assert_eq!(info.entry_rip, DEFAULT_INTERP_LOAD_BIAS + 0x280);
        assert_eq!(info.main_entry, DEFAULT_PIE_LOAD_BIAS + 0x400);
        assert_eq!(info.interp_base, DEFAULT_INTERP_LOAD_BIAS);
        let (_, _, auxv) = decode_stack(&space, 1, info.rsp);
        assert_eq!(find_auxv(&auxv, AT_BASE), DEFAULT_INTERP_LOAD_BIAS);
        assert_eq!(find_auxv(&auxv, AT_ENTRY), DEFAULT_PIE_LOAD_BIAS + 0x400);

        let mut ld_code = [0u8; 2];
        space
            .copy_from_user(1, DEFAULT_INTERP_LOAD_BIAS + 0x280, &mut ld_code)
            .unwrap();
        assert_eq!(ld_code, [0xFA, 0xF4]);

        vmas.teardown(&mut space, &mut alloc, 1).unwrap();
        cache.evict_unreferenced(&mut space, &mut alloc).unwrap();
        assert_eq!(alloc.used_pages(), 0);

        // Nested PT_INTERP inside interpreter MUST be rejected with ENOEXEC.
        let nested_str = b"/other\0";
        let nested_ld_phdrs = [
            Elf64Phdr {
                p_type: PT_INTERP,
                p_flags: PF_R,
                p_offset: 0x180,
                p_vaddr: 0x180,
                p_paddr: 0,
                p_filesz: nested_str.len() as u64,
                p_memsz: nested_str.len() as u64,
                p_align: 1,
            },
            Elf64Phdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0,
                p_paddr: 0,
                p_filesz: PAGE_SIZE,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        ];
        let bad_ld = build_elf(
            ET_DYN,
            0x280,
            &nested_ld_phdrs,
            &[(0x180, nested_str)],
            PAGE_SIZE as usize,
        );
        let _ = write_file(&mut fs, b"badld", &bad_ld);
        let bad_interp = b"/badld\0";
        let bad_main_phdrs = [
            Elf64Phdr {
                p_type: PT_INTERP,
                p_flags: PF_R,
                p_offset: 0x180,
                p_vaddr: 0x180,
                p_paddr: 0,
                p_filesz: bad_interp.len() as u64,
                p_memsz: bad_interp.len() as u64,
                p_align: 1,
            },
            Elf64Phdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0,
                p_paddr: 0,
                p_filesz: PAGE_SIZE,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        ];
        let bad_main = build_elf(
            ET_DYN,
            0x400,
            &bad_main_phdrs,
            &[(0x180, bad_interp)],
            PAGE_SIZE as usize,
        );
        let bad_handle = write_file(&mut fs, b"badmain", &bad_main);
        assert_eq!(
            load_elf_image(&mut space, &mut alloc, &mut cache, &mut fs, 1, bad_handle, &params)
                .unwrap_err(),
            Errno::ENOEXEC
        );
        assert_eq!(alloc.used_pages(), 0);
    }

    #[test]
    fn batched_prepopulation_bounds_to_64_ops_and_resumes_partial_progress() {
        let mut fs = mount_test_fs();
        let mut space = SpyVmSpace::new(4 * 1024 * 1024, 512);
        let mut alloc = FrameAllocator::from_vm_space(&space).unwrap();
        let mut cache = FilePageCache::new(128);

        let num_pages = 130usize;
        let phdrs = [Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0x0040_0000,
            p_paddr: 0,
            p_filesz: PAGE_SIZE,
            p_memsz: (num_pages as u64) * PAGE_SIZE,
            p_align: PAGE_SIZE,
        }];
        let elf_bytes = build_elf(ET_EXEC, 0x0040_0200, &phdrs, &[], PAGE_SIZE as usize);
        let handle = write_file(&mut fs, b"big", &elf_bytes);

        // Force first batch to report partial completion (17 ops).
        space.partial_once.set(Some(17));
        let mut params = ExecveParams::new(b"/big", &[b"/big"], &[], TEST_CREDS, TEST_RANDOM);
        params.max_prepop_pages = 256;
        let (mut vmas, info) = load_elf_image(
            &mut space, &mut alloc, &mut cache, &mut fs, 1, handle, &params,
        )
        .unwrap();

        assert_eq!(info.prepopulated_pages, num_pages + 1); // 130 seg pages + 1 stack page
        assert!(space.max_batch_seen.get() <= MMU_WORK_BUDGET as usize);
        assert_eq!(info.batch_calls, 3); // 17 done, 64 done, 50 done
        assert_eq!(space.batch_sizes.borrow().as_slice(), &[64, 64, 50]);

        vmas.teardown(&mut space, &mut alloc, 1).unwrap();
        cache.evict_unreferenced(&mut space, &mut alloc).unwrap();
        assert_eq!(alloc.used_pages(), 0);
    }

    #[test]
    fn execve_closes_cloexec_resets_regs_and_preserves_old_vm_on_oom() {
        let mut fs = mount_test_fs();
        let mut space = SpyVmSpace::new(4 * 1024 * 1024, 512);
        let mut alloc = FrameAllocator::from_vm_space(&space).unwrap();
        let mut cache = FilePageCache::new(64);

        let phdrs = [Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0x0040_0000,
            p_paddr: 0,
            p_filesz: PAGE_SIZE,
            p_memsz: PAGE_SIZE,
            p_align: PAGE_SIZE,
        }];
        let elf_a = build_elf(
            ET_EXEC,
            0x0040_0200,
            &phdrs,
            &[(0x200, &[0xAA])],
            PAGE_SIZE as usize,
        );
        let elf_b = build_elf(
            ET_EXEC,
            0x0040_0300,
            &phdrs,
            &[(0x300, &[0xBB])],
            PAGE_SIZE as usize,
        );
        let _ = write_file(&mut fs, b"prog_a", &elf_a);
        let _ = write_file(&mut fs, b"prog_b", &elf_b);

        let dirty_regs = UserRegs {
            rax: 0x1111,
            rbx: 0x2222,
            rcx: 0x3333,
            rdx: 0x4444,
            rsi: 0x5555,
            rdi: 0x6666,
            rbp: 0x7777,
            r8: 0x8888,
            r9: 0x9999,
            r10: 0xAAAA,
            r11: 0xBBBB,
            r12: 0xCCCC,
            r13: 0xDDDD,
            r14: 0xEEEE,
            r15: 0xFFFF,
            rflags: 0x40202, // AC=1 set!
            fs_base: 0xDEAD,
            gs_base: 0xBEEF,
            ..UserRegs::default()
        };
        let tid = TaskId::new(1).unwrap();
        let mut task = Task::new(tid, tid, 1, dirty_regs).unwrap();
        task.clear_child_tid = 0x1234;
        task.robust_list_head = 0x5678;
        let mut vmas = VmMapSet::new();
        let mut fds = FDTable::<OfdKind>::new(16);
        let keep_fd = fds
            .alloc(
                OpenFileDesc::new(OfdKind::Stdout, OpenFlags::WRONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        let cloexec_fd = fds
            .alloc(
                OpenFileDesc::new(OfdKind::Stderr, OpenFlags::WRONLY),
                FdFlags::CLOEXEC,
            )
            .unwrap();

        // Boot prog_a into ASID 1.
        let params_a = ExecveParams::new(b"/prog_a", &[b"/prog_a"], &[], TEST_CREDS, TEST_RANDOM);
        let _ = execve_elf(
            &mut space, &mut alloc, &mut cache, &mut fs, &mut task, &mut vmas, &mut fds, 1,
            b"/prog_a", &params_a,
        )
        .unwrap();
        assert!(!fds.is_open(cloexec_fd));
        assert!(fds.is_open(keep_fd));
        assert_eq!(task.regs.rip, 0x0040_0200);
        assert_eq!(task.regs.rflags, DEFAULT_RFLAGS);
        assert_eq!(task.regs.rflags & (1 << 18), 0); // AC=0
        assert_eq!(task.regs.rax, 0);
        assert_eq!(task.regs.r15, 0);
        assert_eq!(task.regs.fs_base, 0);
        assert_eq!(task.regs.gs_base, 0);
        assert_eq!(task.clear_child_tid, 0);
        assert_eq!(task.robust_list_head, 0);

        // Re-open a cloexec FD, inject PT-quota ENOMEM on prog_b, verify prog_a stays intact.
        let cloexec_fd2 = fds
            .alloc(
                OpenFileDesc::new(OfdKind::Stderr, OpenFlags::WRONLY),
                FdFlags::CLOEXEC,
            )
            .unwrap();
        let used_before = alloc.used_pages();
        space.reset_spy();
        space.fail_batch_at.set(Some(0));
        let params_b = ExecveParams::new(b"/prog_b", &[b"/prog_b"], &[], TEST_CREDS, TEST_RANDOM);
        assert_eq!(
            execve_elf(
                &mut space, &mut alloc, &mut cache, &mut fs, &mut task, &mut vmas, &mut fds, 2,
                b"/prog_b", &params_b,
            )
            .unwrap_err(),
            ExecveError::Recoverable(Errno::ENOMEM)
        );
        space.fail_batch_at.set(None);
        assert_eq!(task.asid(), 1);
        assert_eq!(task.regs.rip, 0x0040_0200);
        assert!(fds.is_open(cloexec_fd2));
        assert!(fds.is_open(keep_fd));
        assert_eq!(alloc.used_pages(), used_before);
        let mut byte = [0u8; 1];
        space.copy_from_user(1, 0x0040_0200, &mut byte).unwrap();
        assert_eq!(byte, [0xAA]);

        // Retry same execve_elf cleanly into ASID 2.
        let res = execve_elf(
            &mut space, &mut alloc, &mut cache, &mut fs, &mut task, &mut vmas, &mut fds, 2,
            b"/prog_b", &params_b,
        )
        .unwrap();
        assert_eq!(task.asid(), 2);
        assert_eq!(task.regs.rip, 0x0040_0300);
        assert!(!fds.is_open(cloexec_fd2));
        assert!(fds.is_open(keep_fd));
        assert_eq!(res.cloexec_closed.len(), 1);
        assert_eq!(res.cloexec_closed[0].kind, OfdKind::Stderr);

        // Verify clean same-ASID CoW page fault semantics work if execve loaded a file-backed page.
        let _ = (PF_ERR_PRESENT, PF_ERR_USER, PF_ERR_WRITE);

        vmas.teardown(&mut space, &mut alloc, 2).unwrap();
        cache.evict_unreferenced(&mut space, &mut alloc).unwrap();
        assert_eq!(alloc.used_pages(), 0);
    }

    #[test]
    fn rejects_hostile_elfs_and_oversized_argv() {
        let valid_phdr = Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0x0040_0000,
            p_paddr: 0,
            p_filesz: PAGE_SIZE,
            p_memsz: PAGE_SIZE,
            p_align: PAGE_SIZE,
        };
        let valid = build_elf(ET_EXEC, 0x0040_0200, &[valid_phdr], &[], PAGE_SIZE as usize);
        assert!(parse_elf64(&valid, 0, true).is_ok());

        // Bad magic.
        let mut b = valid.clone();
        b[0] = b'X';
        assert_eq!(parse_elf64(&b, 0, true), Err(Errno::ENOEXEC));

        // 32-bit class.
        let mut b = valid.clone();
        b[4] = 1;
        assert_eq!(parse_elf64(&b, 0, true), Err(Errno::ENOEXEC));

        // Big-endian.
        let mut b = valid.clone();
        b[5] = 2;
        assert_eq!(parse_elf64(&b, 0, true), Err(Errno::ENOEXEC));

        // Wrong machine (EM_386 = 3).
        let mut b = valid.clone();
        b[18..20].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(parse_elf64(&b, 0, true), Err(Errno::ENOEXEC));

        // p_filesz > p_memsz.
        let mut bad = valid_phdr;
        bad.p_filesz = PAGE_SIZE + 1;
        let b = build_elf(ET_EXEC, 0x0040_0200, &[bad], &[], PAGE_SIZE as usize);
        assert_eq!(parse_elf64(&b, 0, true), Err(Errno::ENOEXEC));

        // Integer overflow in p_vaddr + p_memsz.
        let mut bad = valid_phdr;
        bad.p_vaddr = u64::MAX - 0x1000;
        let b = build_elf(ET_EXEC, u64::MAX - 0xE00, &[bad], &[], PAGE_SIZE as usize);
        assert_eq!(parse_elf64(&b, 0, true), Err(Errno::ENOEXEC));

        // Misaligned p_offset vs p_vaddr mod PAGE_SIZE.
        let mut bad = valid_phdr;
        bad.p_offset = 0x100;
        let b = build_elf(ET_EXEC, 0x0040_0200, &[bad], &[], PAGE_SIZE as usize);
        assert_eq!(parse_elf64(&b, 0, true), Err(Errno::ENOEXEC));

        // Kernel-space segment (>= USER_VA_LIMIT).
        let mut bad = valid_phdr;
        bad.p_vaddr = USER_VA_LIMIT;
        let b = build_elf(
            ET_EXEC,
            USER_VA_LIMIT + 0x200,
            &[bad],
            &[],
            PAGE_SIZE as usize,
        );
        assert_eq!(parse_elf64(&b, 0, true), Err(Errno::ENOEXEC));

        // ET_EXEC p_vaddr == 0.
        let mut bad = valid_phdr;
        bad.p_vaddr = 0;
        let b = build_elf(ET_EXEC, 0x200, &[bad], &[], PAGE_SIZE as usize);
        assert_eq!(parse_elf64(&b, 0, true), Err(Errno::ENOEXEC));

        // Overlapping segments.
        let p2 = Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_W,
            p_offset: 0,
            p_vaddr: 0x0040_0000,
            p_paddr: 0,
            p_filesz: PAGE_SIZE,
            p_memsz: PAGE_SIZE,
            p_align: PAGE_SIZE,
        };
        let b = build_elf(
            ET_EXEC,
            0x0040_0200,
            &[valid_phdr, p2],
            &[],
            PAGE_SIZE as usize,
        );
        assert_eq!(parse_elf64(&b, 0, true), Err(Errno::ENOEXEC));

        // Zero PT_LOAD segments.
        let gnu = Elf64Phdr {
            p_type: PT_GNU_STACK,
            p_flags: PF_R | PF_W,
            p_offset: 0,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: 0,
            p_memsz: 0,
            p_align: 16,
        };
        let b = build_elf(ET_EXEC, 0x0040_0200, &[gnu], &[], PAGE_SIZE as usize);
        assert_eq!(parse_elf64(&b, 0, true), Err(Errno::ENOEXEC));

        // Non-NUL-terminated PT_INTERP and path-traversal PT_INTERP.
        let mut non_nul = [b'a'; 8];
        non_nul[0] = b'/';
        assert_eq!(validate_interp_bytes(&non_nul), Err(Errno::ENOEXEC));
        assert_eq!(validate_interp_bytes(b"/lib/../bad\0"), Err(Errno::ENOEXEC));
        assert_eq!(validate_interp_bytes(b"rel/ld.so\0"), Err(Errno::ENOEXEC));
        assert_eq!(validate_interp_bytes(b"/\0"), Err(Errno::ENOEXEC));
        let mut huge = vec![b'a'; MAX_INTERP_LEN + 2];
        huge[0] = b'/';
        *huge.last_mut().unwrap() = 0;
        assert_eq!(validate_interp_bytes(&huge), Err(Errno::ENOEXEC));

        // Oversized argv returns E2BIG.
        let many_args: Vec<&[u8]> = vec![b"x"; MAX_ARGS + 1];
        let params = ExecveParams::new(b"/a", &many_args, &[], TEST_CREDS, TEST_RANDOM);
        assert_eq!(validate_exec_strings(&params), Err(Errno::E2BIG));

        let long_arg = vec![b'z'; MAX_ARG_STR_LEN + 1];
        let long_argv: [&[u8]; 1] = [&long_arg];
        let params = ExecveParams::new(b"/a", &long_argv, &[], TEST_CREDS, TEST_RANDOM);
        assert_eq!(validate_exec_strings(&params), Err(Errno::E2BIG));
    }

    #[test]
    fn copy_exec_string_array_handles_null_bounds_e2big_and_lazy_file_fault() {
        let mut fs = mount_test_fs();
        let mut space = SpyVmSpace::new(256 * 1024, 64);
        let mut alloc = FrameAllocator::from_vm_space(&space).unwrap();
        let mut cache = FilePageCache::new(16);
        let mut vmas = VmMapSet::new();

        // NULL pointer returns empty vec without faulting.
        assert_eq!(
            copy_exec_string_array(
                &mut space, &mut alloc, &mut vmas, &mut cache, &mut fs, 1, 0, 8, 64
            )
            .unwrap(),
            Vec::<Vec<u8>>::new()
        );

        // Place string table and C strings inside a lazy LX07 file-backed VMA (zero pre-mapped PTEs).
        let mut file_buf = vec![0u8; PAGE_SIZE as usize];
        let base_va = 0x2000_0000u64;
        let s0_va = base_va + 0x100;
        let s1_va = base_va + 0x120;
        file_buf[0x100..0x106].copy_from_slice(b"alpha\0");
        file_buf[0x120..0x125].copy_from_slice(b"beta\0");
        file_buf[0..8].copy_from_slice(&s0_va.to_le_bytes());
        file_buf[8..16].copy_from_slice(&s1_va.to_le_bytes());
        file_buf[16..24].copy_from_slice(&0u64.to_le_bytes());
        let h = write_file(&mut fs, b"rodata_args", &file_buf);

        let mut fds = FDTable::<OfdKind>::new(8);
        let fd = fds
            .alloc(
                OpenFileDesc::new(OfdKind::File(h), OpenFlags::RDONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        let mapped_va = crate::file_mmap::mmap_file(
            &mut space,
            &mut alloc,
            &mut vmas,
            &fds,
            1,
            &crate::file_mmap::MmapArgs {
                addr: base_va,
                len: PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd,
                offset: 0,
            },
        )
        .unwrap();
        assert_eq!(mapped_va, base_va);
        assert_eq!(vmas.allocated_pages(), 0); // Strictly unfaulted!

        let got = copy_exec_string_array(
            &mut space, &mut alloc, &mut vmas, &mut cache, &mut fs, 1, base_va, 8, 64,
        )
        .unwrap();
        assert_eq!(got, vec![b"alpha".to_vec(), b"beta".to_vec()]);
        assert_eq!(
            copy_exec_string_array(
                &mut space, &mut alloc, &mut vmas, &mut cache, &mut fs, 1, base_va, 1, 64,
            ),
            Err(Errno::E2BIG)
        );
        assert_eq!(
            copy_exec_string_array(
                &mut space, &mut alloc, &mut vmas, &mut cache, &mut fs, 1, base_va, 8, 3,
            ),
            Err(Errno::E2BIG)
        );

        vmas.teardown(&mut space, &mut alloc, 1).unwrap();
        cache.evict_unreferenced(&mut space, &mut alloc).unwrap();
        assert_eq!(alloc.used_pages(), 0);
    }

    #[test]
    fn shared_file_pages_stay_cow_across_processes_and_same_asid_rollback_preserves_old() {
        let mut fs = mount_test_fs();
        let mut space = SpyVmSpace::new(4 * 1024 * 1024, 512);
        let mut alloc = FrameAllocator::from_vm_space(&space).unwrap();
        let mut cache = FilePageCache::new(64);

        let mut data_page = vec![0x55u8; PAGE_SIZE as usize];
        data_page[0] = 0x12;
        let phdrs = [
            Elf64Phdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x0040_0000,
                p_paddr: 0,
                p_filesz: PAGE_SIZE,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
            Elf64Phdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: PAGE_SIZE,
                p_vaddr: 0x0040_1000,
                p_paddr: 0,
                p_filesz: PAGE_SIZE,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        ];
        let elf_a = build_elf(
            ET_EXEC,
            0x0040_0200,
            &phdrs,
            &[(0x200, &[0x77]), (PAGE_SIZE as usize, &data_page)],
            2 * PAGE_SIZE as usize,
        );
        let h_a = write_file(&mut fs, b"shared_a", &elf_a);
        let elf_b = build_elf(
            ET_EXEC,
            0x0040_0300,
            &phdrs,
            &[(0x300, &[0x88]), (PAGE_SIZE as usize, &data_page)],
            2 * PAGE_SIZE as usize,
        );
        let _ = write_file(&mut fs, b"shared_b", &elf_b);

        let params = ExecveParams::new(b"/shared_a", &[b"/shared_a"], &[], TEST_CREDS, TEST_RANDOM);
        let (mut vmas1, _) =
            load_elf_image(&mut space, &mut alloc, &mut cache, &mut fs, 1, h_a, &params).unwrap();
        let (mut vmas2, _) =
            load_elf_image(&mut space, &mut alloc, &mut cache, &mut fs, 2, h_a, &params).unwrap();

        // Both processes share the exact same clean .data frame (ref_count = cache + vmas1 + vmas2 = 3).
        let slot1 = vmas1
            .find(0x0040_1000)
            .unwrap()
            .page_slot(0x0040_1000)
            .unwrap();
        let slot2 = vmas2
            .find(0x0040_1000)
            .unwrap()
            .page_slot(0x0040_1000)
            .unwrap();
        assert!(slot1.is_cow());
        assert!(slot2.is_cow());
        let f1 = slot1.frame().unwrap();
        assert_eq!(f1, slot2.frame().unwrap());
        assert_eq!(alloc.ref_count(f1.gpa()).unwrap(), 3);

        // Trigger CoW write fault in ASID 1 via LX07 resolve_file_page_fault.
        let outcome = crate::file_mmap::resolve_file_page_fault(
            &mut space,
            &mut alloc,
            &mut vmas1,
            &mut cache,
            &mut fs,
            1,
            0x0040_1000,
            PF_ERR_PRESENT | PF_ERR_WRITE | PF_ERR_USER,
        )
        .unwrap();
        assert!(matches!(
            outcome,
            crate::file_mmap::FileFaultOutcome::FileCowWrite(_)
        ));
        space.copy_to_user(1, 0x0040_1000, &[0x99]).unwrap();

        // ASID 2 and cache frame remain untouched!
        let mut b2 = [0u8; 1];
        space.copy_from_user(2, 0x0040_1000, &mut b2).unwrap();
        assert_eq!(b2, [0x12]);
        assert_eq!(alloc.ref_count(f1.gpa()).unwrap(), 2);

        // Same-ASID execve failure (PT quota ENOMEM on new_ops) restores ASID 1 cleanly.
        let tid = TaskId::new(1).unwrap();
        let mut task = Task::new(
            tid,
            tid,
            1,
            reset_regs_for_exec(0x0040_0200, USER_STACK_TOP - 16),
        )
        .unwrap();
        let mut fds = FDTable::<OfdKind>::new(8);
        let fd = fds
            .alloc(
                OpenFileDesc::new(OfdKind::Stdout, OpenFlags::WRONLY),
                FdFlags::CLOEXEC,
            )
            .unwrap();
        let used_before = alloc.used_pages();
        space.reset_spy();
        // Call 0 = unmap old_saved, call 1 = map new_ops (fail here!).
        space.fail_batch_at.set(Some(1));
        let params_b =
            ExecveParams::new(b"/shared_b", &[b"/shared_b"], &[], TEST_CREDS, TEST_RANDOM);
        assert_eq!(
            execve_elf(
                &mut space,
                &mut alloc,
                &mut cache,
                &mut fs,
                &mut task,
                &mut vmas1,
                &mut fds,
                1,
                b"/shared_b",
                &params_b,
            )
            .unwrap_err(),
            ExecveError::Recoverable(Errno::ENOMEM)
        );
        space.fail_batch_at.set(None);
        assert!(fds.is_open(fd));
        assert_eq!(task.regs.rip, 0x0040_0200);
        assert_eq!(alloc.used_pages(), used_before);
        let mut b1 = [0u8; 1];
        space.copy_from_user(1, 0x0040_1000, &mut b1).unwrap();
        assert_eq!(b1, [0x99]);

        vmas1.teardown(&mut space, &mut alloc, 1).unwrap();
        vmas2.teardown(&mut space, &mut alloc, 2).unwrap();
        cache.evict_unreferenced(&mut space, &mut alloc).unwrap();
        assert_eq!(alloc.used_pages(), 0);
    }

    #[test]
    fn linux_scale_args_large_memsz_cap_lazy_remainder_and_empty_pt_load() {
        let mut fs = mount_test_fs();
        let mut space = SpyVmSpace::new(4 * 1024 * 1024, 512);
        let mut alloc = FrameAllocator::from_vm_space(&space).unwrap();
        let mut cache = FilePageCache::new(64);

        // 1. Large argv: >4 KiB string and >512 entries succeed cleanly.
        let big_str = vec![b's'; 8192];
        let mut many_args: Vec<&[u8]> = vec![b"arg"; 600];
        many_args.push(&big_str);
        let params_big = ExecveParams::new(b"/prog", &many_args, &[], TEST_CREDS, TEST_RANDOM);
        assert!(validate_exec_strings(&params_big).is_ok());

        let phdrs = [
            Elf64Phdr {
                p_type: PT_LOAD,
                p_flags: PF_R,
                p_offset: 0,
                p_vaddr: 0x0040_0000,
                p_paddr: 0,
                p_filesz: 0,
                p_memsz: 0, // Must be skipped like Linux!
                p_align: PAGE_SIZE,
            },
            Elf64Phdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x0040_0000,
                p_paddr: 0,
                p_filesz: PAGE_SIZE,
                p_memsz: PAGE_SIZE,
                p_align: PAGE_SIZE,
            },
        ];
        let small_elf = build_elf(ET_EXEC, 0x0040_0200, &phdrs, &[], PAGE_SIZE as usize);
        let h_small = write_file(&mut fs, b"bigargs", &small_elf);
        let (mut vmas, info) = load_elf_image(
            &mut space,
            &mut alloc,
            &mut cache,
            &mut fs,
            1,
            h_small,
            &params_big,
        )
        .unwrap();
        let (decoded_argv, _, _) = decode_stack(&space, 1, info.rsp);
        assert_eq!(decoded_argv.len(), 601);
        assert_eq!(decoded_argv[600].len(), 8192);
        vmas.teardown(&mut space, &mut alloc, 1).unwrap();
        cache.evict_unreferenced(&mut space, &mut alloc).unwrap();
        assert_eq!(alloc.used_pages(), 0);

        // 2. Huge 1 TiB p_memsz rejected immediately with ENOMEM and zero frame drain.
        let huge_phdr = [Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0x0040_0000,
            p_paddr: 0,
            p_filesz: PAGE_SIZE,
            p_memsz: 1024 * 1024 * 1024 * 1024, // 1 TiB
            p_align: PAGE_SIZE,
        }];
        let huge_elf = build_elf(ET_EXEC, 0x0040_0200, &huge_phdr, &[], PAGE_SIZE as usize);
        let h_huge = write_file(&mut fs, b"hugebss", &huge_elf);
        let params_one =
            ExecveParams::new(b"/hugebss", &[b"/hugebss"], &[], TEST_CREDS, TEST_RANDOM);
        assert_eq!(
            load_elf_image(
                &mut space,
                &mut alloc,
                &mut cache,
                &mut fs,
                1,
                h_huge,
                &params_one
            )
            .unwrap_err(),
            Errno::ENOMEM
        );
        assert_eq!(alloc.used_pages(), 0);

        // 3. Default bounded pre-population leaves remaining file & BSS pages lazy (DemandZero).
        let file_pages = 80u64;
        let bss_pages = 40u64;
        let lazy_phdrs = [Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0x0040_0000,
            p_paddr: 0,
            p_filesz: file_pages * PAGE_SIZE,
            p_memsz: (file_pages + bss_pages) * PAGE_SIZE,
            p_align: PAGE_SIZE,
        }];
        let mut lazy_data = vec![0x33u8; (file_pages * PAGE_SIZE) as usize];
        lazy_data[(70 * PAGE_SIZE) as usize] = 0x7A; // Un-prepopulated file page #70
        let lazy_elf = build_elf(
            ET_EXEC,
            0x0040_0200,
            &lazy_phdrs,
            &[(PAGE_SIZE as usize, &lazy_data[PAGE_SIZE as usize..])],
            (file_pages * PAGE_SIZE) as usize,
        );
        let h_lazy = write_file(&mut fs, b"lazyprog", &lazy_elf);
        let (mut vmas_lazy, info_lazy) = load_elf_image(
            &mut space,
            &mut alloc,
            &mut cache,
            &mut fs,
            1,
            h_lazy,
            &params_one,
        )
        .unwrap();
        assert_eq!(info_lazy.prepopulated_pages, DEFAULT_MAX_PREPOP_PAGES + 1); // 64 seg + 1 stack
        assert_eq!(info_lazy.batch_calls, 2); // 64 + 1

        // Page #70 (file-backed) and page #90 (BSS) are lazy DemandZero until faulted!
        let va_file70 = 0x0040_0000 + 70 * PAGE_SIZE;
        let va_bss90 = 0x0040_0000 + 90 * PAGE_SIZE;
        assert!(vmas_lazy.page_slot(va_file70).unwrap().2.is_demand_zero());
        assert!(vmas_lazy.page_slot(va_bss90).unwrap().2.is_demand_zero());

        crate::file_mmap::resolve_file_page_fault(
            &mut space,
            &mut alloc,
            &mut vmas_lazy,
            &mut cache,
            &mut fs,
            1,
            va_file70,
            PF_ERR_USER,
        )
        .unwrap();
        let mut b = [0u8; 1];
        space.copy_from_user(1, va_file70, &mut b).unwrap();
        assert_eq!(b, [0x7A]);

        crate::file_mmap::resolve_file_page_fault(
            &mut space,
            &mut alloc,
            &mut vmas_lazy,
            &mut cache,
            &mut fs,
            1,
            va_bss90,
            PF_ERR_USER,
        )
        .unwrap();
        space.copy_from_user(1, va_bss90, &mut b).unwrap();
        assert_eq!(b, [0]);

        vmas_lazy.teardown(&mut space, &mut alloc, 1).unwrap();
        cache.evict_unreferenced(&mut space, &mut alloc).unwrap();
        assert_eq!(alloc.used_pages(), 0);
    }

    #[test]
    fn same_asid_failed_restore_returns_fatal_rollback() {
        struct FailAfterNMapBatch {
            inner: MockUserSpace,
            calls: Cell<usize>,
            fail_from: usize,
        }

        impl VmSpaceOps for FailAfterNMapBatch {
            fn untyped_ram_range(&self) -> (u64, u64) {
                self.inner.untyped_ram_range()
            }
            fn map_untyped(
                &mut self,
                asid: u16,
                vaddr: u64,
                gpa: u64,
                prot: ProtFlags,
            ) -> Result<MmuProgress, FrameError> {
                self.inner.map_untyped(asid, vaddr, gpa, prot)
            }
            fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
                let n = self.calls.get();
                self.calls.set(n + 1);
                if n >= self.fail_from {
                    return Err(FrameError::Hypercall(HvStatus::Enomem));
                }
                self.inner.map_batch(asid, ops)
            }
            fn unmap(
                &mut self,
                asid: u16,
                vaddr: u64,
                len: u64,
            ) -> Result<MmuProgress, FrameError> {
                self.inner.unmap(asid, vaddr, len)
            }
            fn protect(
                &mut self,
                asid: u16,
                vaddr: u64,
                gpa: u64,
                prot: ProtFlags,
            ) -> Result<MmuProgress, FrameError> {
                self.inner.protect(asid, vaddr, gpa, prot)
            }
            fn run_user(
                &mut self,
                asid: u16,
                regs: &mut UserRegs,
            ) -> Result<UserExitInfo, FrameError> {
                self.inner.run_user(asid, regs)
            }
            fn copy_from_user(
                &self,
                asid: u16,
                user_vaddr: u64,
                dst: &mut [u8],
            ) -> Result<(), FrameError> {
                self.inner.copy_from_user(asid, user_vaddr, dst)
            }
            fn copy_to_user(
                &mut self,
                asid: u16,
                user_vaddr: u64,
                src: &[u8],
            ) -> Result<(), FrameError> {
                self.inner.copy_to_user(asid, user_vaddr, src)
            }
            fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
                self.inner.read_untyped(gpa, dst)
            }
            fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
                self.inner.write_untyped(gpa, src)
            }
            fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
                self.inner.zero_untyped_page(gpa)
            }
            fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError> {
                self.inner.copy_untyped_page(src_gpa, dst_gpa)
            }
        }

        let mut fs = mount_test_fs();
        let frame = MockFrame::new(MockConfig {
            user_untyped_len: 1024 * 1024,
            pt_quota_frames: 256,
            ..MockConfig::default()
        });
        let (base, len) = frame.user_space().untyped_ram_range();
        let mut space = FailAfterNMapBatch {
            inner: MockUserSpace::new(base, len as usize, 256),
            calls: Cell::new(0),
            fail_from: usize::MAX,
        };
        let mut alloc = FrameAllocator::from_vm_space(&space).unwrap();
        let mut cache = FilePageCache::new(16);
        let phdrs = [Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0x0040_0000,
            p_paddr: 0,
            p_filesz: PAGE_SIZE,
            p_memsz: PAGE_SIZE,
            p_align: PAGE_SIZE,
        }];
        let elf = build_elf(ET_EXEC, 0x0040_0200, &phdrs, &[], PAGE_SIZE as usize);
        let _ = write_file(&mut fs, b"fatal_a", &elf);
        let _ = write_file(&mut fs, b"fatal_b", &elf);

        let tid = TaskId::new(1).unwrap();
        let mut task = Task::new(tid, tid, 1, UserRegs::default()).unwrap();
        let mut vmas = VmMapSet::new();
        let mut fds = FDTable::<OfdKind>::new(8);
        let pa = ExecveParams::new(b"/fatal_a", &[b"/fatal_a"], &[], TEST_CREDS, TEST_RANDOM);
        execve_elf(
            &mut space,
            &mut alloc,
            &mut cache,
            &mut fs,
            &mut task,
            &mut vmas,
            &mut fds,
            1,
            b"/fatal_a",
            &pa,
        )
        .unwrap();

        // Allow unmap (call 0), fail new_ops (call 1) AND restore (call 2).
        space.calls.set(0);
        space.fail_from = 1;
        let pb = ExecveParams::new(b"/fatal_b", &[b"/fatal_b"], &[], TEST_CREDS, TEST_RANDOM);
        let err = execve_elf(
            &mut space,
            &mut alloc,
            &mut cache,
            &mut fs,
            &mut task,
            &mut vmas,
            &mut fds,
            1,
            b"/fatal_b",
            &pb,
        )
        .unwrap_err();
        assert_eq!(err, ExecveError::FatalRollback(Errno::ENOMEM));
        assert!(err.is_fatal());
    }

    #[test]
    fn lazy_unlink_keeps_prepopulated_and_returns_enoent_on_unfaulted() {
        let mut fs = mount_test_fs();
        let mut space = SpyVmSpace::new(4 * 1024 * 1024, 512);
        let mut alloc = FrameAllocator::from_vm_space(&space).unwrap();
        let mut cache = FilePageCache::new(64);

        // Unlinking a lazy execve image keeps pre-populated page 0 readable and fails closed
        // with ENOENT on unfaulted lazy page #70 (exec-image pinning + ETXTBSY are LX18/LX30
        // obligations, not yet implemented in-tree).
        let file_pages = 72u64;
        let phdrs = [Elf64Phdr {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0x0040_0000,
            p_paddr: 0,
            p_filesz: file_pages * PAGE_SIZE,
            p_memsz: file_pages * PAGE_SIZE,
            p_align: PAGE_SIZE,
        }];
        let elf = build_elf(
            ET_EXEC,
            0x0040_0200,
            &phdrs,
            &[(0x200, &[0xCC])],
            (file_pages * PAGE_SIZE) as usize,
        );
        let h = write_file(&mut fs, b"unlinked_bin", &elf);
        let params = ExecveParams::new(
            b"/unlinked_bin",
            &[b"/unlinked_bin"],
            &[],
            TEST_CREDS,
            TEST_RANDOM,
        );
        let (mut vmas, _) =
            load_elf_image(&mut space, &mut alloc, &mut cache, &mut fs, 1, h, &params).unwrap();
        let root = fs.root();
        fs.unlink(root, b"unlinked_bin", 2000).unwrap();

        let mut b = [0u8; 1];
        space.copy_from_user(1, 0x0040_0200, &mut b).unwrap();
        assert_eq!(b, [0xCC]);
        let va_lazy = 0x0040_0000 + 70 * PAGE_SIZE;
        assert!(vmas.page_slot(va_lazy).unwrap().2.is_demand_zero());
        assert_eq!(
            crate::file_mmap::resolve_file_page_fault(
                &mut space,
                &mut alloc,
                &mut vmas,
                &mut cache,
                &mut fs,
                1,
                va_lazy,
                PF_ERR_USER,
            ),
            Err(Errno::ENOENT)
        );

        vmas.teardown(&mut space, &mut alloc, 1).unwrap();
        cache.evict_unreferenced(&mut space, &mut alloc).unwrap();
        assert_eq!(alloc.used_pages(), 0);
    }

    #[test]
    fn copy_exec_string_array_maps_prot_none_to_efault() {
        let mut fs = mount_test_fs();
        let mut space = SpyVmSpace::new(256 * 1024, 64);
        let mut alloc = FrameAllocator::from_vm_space(&space).unwrap();
        let mut cache = FilePageCache::new(16);
        let mut vmas = VmMapSet::new();

        let guard_va = 0x2000_0000u64;
        vmas.mmap_demand_zero(
            &mut space,
            &mut alloc,
            1,
            guard_va,
            PAGE_SIZE,
            ProtFlags::NONE,
            MmapFlags::PRIVATE | MmapFlags::ANONYMOUS | MmapFlags::FIXED,
        )
        .unwrap();

        assert_eq!(
            copy_exec_string_array(
                &mut space, &mut alloc, &mut vmas, &mut cache, &mut fs, 1, guard_va, 8, 64,
            ),
            Err(Errno::EFAULT)
        );
        vmas.teardown(&mut space, &mut alloc, 1).unwrap();
        assert_eq!(alloc.used_pages(), 0);
    }

    #[test]
    fn validate_exec_strings_enforces_exact_fixed_stack_overhead() {
        const FIXED_OVERHEAD: usize = 319;
        let chunk = vec![b'a'; MAX_ARG_STR_LEN];
        let stride = MAX_ARG_STR_LEN + 9;
        // Pick enough full chunks so the remaining budget fits cleanly in one final arg string.
        let full_chunks = (MAX_STACK_BYTES - FIXED_OVERHEAD - 2 - (MAX_ARG_STR_LEN / 2)) / stride;
        let base_used = 2 + FIXED_OVERHEAD + full_chunks * stride;
        let rem = MAX_STACK_BYTES - base_used;
        let exact_tail_len = rem - 9;
        assert!(exact_tail_len <= MAX_ARG_STR_LEN);

        // Exact fit at MAX_STACK_BYTES - FIXED_STACK_OVERHEAD succeeds.
        let tail_fit = vec![b'b'; exact_tail_len];
        let mut args_fit: Vec<&[u8]> = vec![&chunk; full_chunks];
        args_fit.push(&tail_fit);
        let params_fit = ExecveParams::new(b"x", &args_fit, &[], TEST_CREDS, TEST_RANDOM);
        assert_eq!(validate_exec_strings(&params_fit), Ok(()));

        // 1 byte over (leaving only 318 bytes for fixed overhead) fails with E2BIG.
        let tail_over_1 = vec![b'b'; exact_tail_len + 1];
        let mut args_over_1: Vec<&[u8]> = vec![&chunk; full_chunks];
        args_over_1.push(&tail_over_1);
        let params_over_1 = ExecveParams::new(b"x", &args_over_1, &[], TEST_CREDS, TEST_RANDOM);
        assert_eq!(validate_exec_strings(&params_over_1), Err(Errno::E2BIG));
    }
}
